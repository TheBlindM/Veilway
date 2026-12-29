//! Guarded Redis RESP2/RESP3 command & key-prefix proxy (`ADR-0034`).
//!
//! Honors the application's own `tls` setting (supporting non-TLS internal/loopback
//! instances) and rejects denied commands or key prefixes locally with `-ERR VW_*`
//! before any byte reaches the upstream Redis server.

use std::time::Duration;

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream},
    time::{Instant, timeout},
};
use veilway_connect::ConnectionStream;

use crate::{
    GuardedOperationRequest, GuardedSessionContext,
    policy::{DeniedObject, RedisGuardPolicy, redis_command_group},
};

const MAX_ARGS: usize = 128;
const MAX_BULK_LEN: usize = 256 * 1024;
const CMD_IO_TIMEOUT: Duration = Duration::from_secs(5);

fn encode_resp_command(args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn read_crlf_line(
    stream: &mut (impl AsyncRead + Unpin),
    max_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut buf = Vec::with_capacity(32);
    loop {
        let b = match stream.read_u8().await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && buf.is_empty() => {
                return Err("eof");
            }
            Err(_) => return Err("io_error"),
        };
        buf.push(b);
        if buf.ends_with(b"\r\n") {
            return Ok(buf);
        }
        if buf.len() >= max_len {
            return Err("frame_limit");
        }
    }
}

async fn read_client_command(client: &mut DuplexStream) -> Result<Vec<Vec<u8>>, &'static str> {
    let header = read_crlf_line(client, 64).await?;
    if header.first() != Some(&b'*') {
        return Err("protocol_invalid");
    }
    let count_str =
        std::str::from_utf8(&header[1..header.len() - 2]).map_err(|_| "protocol_invalid")?;
    let count: usize = count_str.parse().map_err(|_| "protocol_invalid")?;
    if count == 0 || count > MAX_ARGS {
        return Err("frame_limit");
    }
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let bulk_hdr = read_crlf_line(client, 64).await?;
        if bulk_hdr.first() != Some(&b'$') {
            return Err("protocol_invalid");
        }
        let len: usize = std::str::from_utf8(&bulk_hdr[1..bulk_hdr.len() - 2])
            .map_err(|_| "protocol_invalid")?
            .parse()
            .map_err(|_| "protocol_invalid")?;
        if len > MAX_BULK_LEN {
            return Err("frame_limit");
        }
        let mut data = vec![0u8; len + 2];
        client.read_exact(&mut data).await.map_err(|_| "io_error")?;
        if !data.ends_with(b"\r\n") {
            return Err("protocol_invalid");
        }
        data.truncate(len);
        args.push(data);
    }
    Ok(args)
}

fn read_resp_frame<'a>(
    stream: &'a mut (impl AsyncRead + Unpin + Send),
    out: &'a mut Vec<u8>,
    max_bytes: usize,
    max_items: usize,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64, &'static str>> + Send + 'a>> {
    Box::pin(async move {
        if depth > 4 {
            return Err("protocol_invalid");
        }
        let line = read_crlf_line(stream, 4096).await?;
        if out.len() + line.len() > max_bytes {
            return Err("response_limit");
        }
        let prefix = line[0];
        let body = &line[1..line.len() - 2];
        out.extend_from_slice(&line);

        match prefix {
            b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => Ok(1),
            b'$' | b'=' | b'!' => {
                let text = std::str::from_utf8(body).map_err(|_| "protocol_invalid")?;
                if text == "-1" {
                    return Ok(1);
                }
                let len: usize = text.parse().map_err(|_| "protocol_invalid")?;
                if out.len() + len + 2 > max_bytes {
                    return Err("response_limit");
                }
                let start = out.len();
                out.resize(start + len + 2, 0);
                stream
                    .read_exact(&mut out[start..])
                    .await
                    .map_err(|_| "io_error")?;
                if !out.ends_with(b"\r\n") {
                    return Err("protocol_invalid");
                }
                Ok(1)
            }
            b'*' | b'~' | b'>' => {
                let text = std::str::from_utf8(body).map_err(|_| "protocol_invalid")?;
                if text == "-1" {
                    return Ok(0);
                }
                let count: usize = text.parse().map_err(|_| "protocol_invalid")?;
                if count > max_items {
                    return Err("response_limit");
                }
                let mut rows = 0u64;
                for _ in 0..count {
                    rows += read_resp_frame(stream, out, max_bytes, max_items, depth + 1).await?;
                }
                Ok(rows)
            }
            b'%' => {
                let count: usize = std::str::from_utf8(body)
                    .map_err(|_| "protocol_invalid")?
                    .parse()
                    .map_err(|_| "protocol_invalid")?;
                if count > max_items {
                    return Err("response_limit");
                }
                for _ in 0..(count * 2) {
                    read_resp_frame(stream, out, max_bytes, max_items, depth + 1).await?;
                }
                Ok(count as u64)
            }
            _ => Err("protocol_invalid"),
        }
    })
}

fn validate_command_and_keys(
    policy: &RedisGuardPolicy,
    cmd_upper: &str,
    args: &[Vec<u8>],
) -> Result<&'static str, (&'static str, Option<DeniedObject>)> {
    let Some(group) = redis_command_group(cmd_upper) else {
        return Err(("COMMAND_DENIED", None));
    };
    if !policy
        .commands
        .iter()
        .any(|c| c.eq_ignore_ascii_case(cmd_upper))
    {
        return Err(("COMMAND_DENIED", None));
    }

    let key_indices: Vec<usize> = match cmd_upper {
        "GET" | "TYPE" | "HGETALL" | "HLEN" | "TTL" | "PTTL" | "STRLEN" | "LLEN" | "SCARD"
        | "ZCARD" => {
            if args.len() != 2 {
                return Err(("COMMAND_DENIED", None));
            }
            vec![1]
        }
        "HGET" | "HEXISTS" => {
            if args.len() != 3 {
                return Err(("COMMAND_DENIED", None));
            }
            vec![1]
        }
        "HMGET" => {
            if args.len() < 3 || args.len() - 2 > policy.limits.rows as usize {
                return Err(("QUERY_LIMIT", None));
            }
            vec![1]
        }
        "MGET" | "EXISTS" => {
            if args.len() < 2 || args.len() - 1 > policy.limits.rows as usize {
                return Err(("QUERY_LIMIT", None));
            }
            (1..args.len()).collect()
        }
        _ => return Err(("COMMAND_DENIED", None)),
    };

    for idx in key_indices {
        let key_bytes = &args[idx];
        let matched = policy
            .key_prefixes
            .iter()
            .any(|prefix| key_bytes.starts_with(prefix.as_bytes()));
        if !matched {
            let preview =
                String::from_utf8_lossy(&key_bytes[..key_bytes.len().min(64)]).into_owned();
            return Err((
                "RESOURCE_DENIED",
                Some(DeniedObject::RedisKey {
                    command: cmd_upper.to_owned(),
                    key_prefix_miss: preview,
                }),
            ));
        }
    }
    Ok(group)
}

pub async fn serve(
    mut client: DuplexStream,
    mut upstream: Box<dyn ConnectionStream>,
    forwarded_hello: bool,
    policy: RedisGuardPolicy,
    session: GuardedSessionContext,
) -> &'static str {
    if forwarded_hello {
        let mut hello_reply = Vec::new();
        if timeout(
            CMD_IO_TIMEOUT,
            read_resp_frame(&mut upstream, &mut hello_reply, 16 * 1024, 64, 0),
        )
        .await
        .is_err_and(|_| true)
            || hello_reply.is_empty()
        {
            return "upstream_transport_error";
        }
        if client.write_all(&hello_reply).await.is_err() || client.flush().await.is_err() {
            return "client_closed";
        }
    }

    // Bind upstream session to the policy's configured Redis database index.
    let select_cmd =
        encode_resp_command(&[b"SELECT".to_vec(), policy.database.to_string().into_bytes()]);
    let select_ok = timeout(CMD_IO_TIMEOUT, async {
        upstream.write_all(&select_cmd).await.map_err(|_| ())?;
        upstream.flush().await.map_err(|_| ())?;
        read_crlf_line(&mut upstream, 256).await.map_err(|_| ())
    })
    .await;
    if !matches!(select_ok.as_ref().map(|r| r.as_deref()), Ok(Ok(b"+OK\r\n"))) {
        let _ = client
            .write_all(b"-ERR Veilway: Redis policy database selection failed\r\n")
            .await;
        return "experimental_guard_error";
    }

    loop {
        if !session.runtime.is_enabled() {
            return "experimental_feature_disabled";
        }
        let args = match read_client_command(&mut client).await {
            Ok(args) => args,
            Err("eof") => return "client_closed",
            Err(_) => {
                let _ = client.write_all(b"-ERR VW_PROTOCOL_INVALID\r\n").await;
                return "closed";
            }
        };
        let cmd_upper = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        if cmd_upper == "QUIT" && args.len() == 1 {
            let _ = client.write_all(b"+OK\r\n").await;
            let _ = client.flush().await;
            return "closed";
        }
        if cmd_upper == "PING" && args.len() <= 2 {
            let reply = if args.len() == 2 {
                let mut r = format!("${}\r\n", args[1].len()).into_bytes();
                r.extend_from_slice(&args[1]);
                r.extend_from_slice(b"\r\n");
                r
            } else {
                b"+PONG\r\n".to_vec()
            };
            if client.write_all(&reply).await.is_err() || client.flush().await.is_err() {
                return "client_closed";
            }
            continue;
        }

        let started = Instant::now();
        let (group, static_denial, denied_object) =
            match validate_command_and_keys(&policy, &cmd_upper, &args) {
                Ok(g) => (g, None, None),
                Err((code, obj)) => ("get", Some(code), obj),
            };

        let raw_preview = format!("{cmd_upper} ({} args)", args.len().saturating_sub(1));
        let eval = match session
            .evaluate_and_record(GuardedOperationRequest {
                protocol: "redis",
                operation: "redis_command",
                groups: &[group],
                statement_kind: Some(&cmd_upper),
                summary_label: raw_preview.clone(),
                raw_operation: Some(&raw_preview),
                static_denial,
                denied_object,
                reusable_ssh_command: false,
            })
            .await
        {
            Ok(eval) => eval,
            Err(stop) => return stop,
        };

        if let Some(reason) = eval.denial {
            let err_frame = format!("-ERR VW_{reason} ({})\r\n", eval.operation_id);
            let _ = session
                .complete_operation(
                    eval.operation_id,
                    "not_sent",
                    0,
                    0,
                    started.elapsed(),
                    false,
                )
                .await;
            if client.write_all(err_frame.as_bytes()).await.is_err()
                || client.flush().await.is_err()
            {
                return "client_closed";
            }
            continue;
        }

        let outbound = encode_resp_command(&args);
        let max_bytes = policy.limits.response_bytes as usize;
        let Ok(_buf_permit) = session.acquire_buffer_budget(max_bytes) else {
            let _ = session
                .complete_operation(
                    eval.operation_id,
                    "budget_exhausted",
                    0,
                    0,
                    started.elapsed(),
                    true,
                )
                .await;
            return "connection_budget_reached";
        };
        let max_rows = (policy.limits.rows as usize).saturating_mul(2).max(16);
        let op_timeout = Duration::from_millis(u64::from(policy.limits.timeout_ms));
        let mut reply_buf = Vec::with_capacity(256);

        let upstream_res = timeout(op_timeout, async {
            upstream
                .write_all(&outbound)
                .await
                .map_err(|_| "upstream_io")?;
            upstream.flush().await.map_err(|_| "upstream_io")?;
            read_resp_frame(&mut upstream, &mut reply_buf, max_bytes, max_rows, 0).await
        })
        .await;

        match upstream_res {
            Ok(Ok(rows)) => {
                if client.write_all(&reply_buf).await.is_err() || client.flush().await.is_err() {
                    let _ = session
                        .complete_operation(
                            eval.operation_id,
                            "interrupted",
                            rows,
                            reply_buf.len() as u64,
                            started.elapsed(),
                            true,
                        )
                        .await;
                    return "client_closed";
                }
                if let Err(stop) = session
                    .complete_operation(
                        eval.operation_id,
                        "ok",
                        rows,
                        reply_buf.len() as u64,
                        started.elapsed(),
                        false,
                    )
                    .await
                {
                    return stop;
                }
            }
            Ok(Err("response_limit")) => {
                let msg = format!("-ERR VW_RESULT_LIMIT ({})\r\n", eval.operation_id);
                let _ = client.write_all(msg.as_bytes()).await;
                let _ = client.flush().await;
                let _ = session
                    .complete_operation(
                        eval.operation_id,
                        "result_limit",
                        0,
                        0,
                        started.elapsed(),
                        true,
                    )
                    .await;
                return "closed";
            }
            _ => {
                let _ = session
                    .complete_operation(
                        eval.operation_id,
                        "upstream_error",
                        0,
                        0,
                        started.elapsed(),
                        true,
                    )
                    .await;
                return "relay_error";
            }
        }
    }
}
