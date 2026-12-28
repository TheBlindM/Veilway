//! Gateway-owned Redis protocol endpoint. Reconstruct each allowed request from
//! a fixed command name and binary-safe arguments. Never relay the input frame.
use super::{
    super::{
        client_auth,
        observers::truncate_utf8_summary,
        operation_guard::Guard,
        tcp::{Startup, Stream, Upstream},
    },
    Redis, command, line,
    wire::{self, Args, Fault, Shape},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::Semaphore,
    time::{Instant, timeout, timeout_at},
};
use veilway_domain::{DomainError, ErrorCode, RedisReadPolicy, SessionActivityPayload};
use zeroize::Zeroizing;

const SEND: Duration = Duration::from_millis(250);
const DELIVERY: Duration = Duration::from_secs(5);
static BUFFER: Semaphore = Semaphore::const_new(128 * 1024 * 1024);
type Stop<T> = Result<T, &'static str>;

async fn open(upstream: Upstream<'_>, policy: &RedisReadPolicy) -> Result<Stream, DomainError> {
    policy.validate()?;
    if !upstream.target.tls {
        return Err(DomainError::validation(
            "Redis query-only access requires TLS",
        ));
    }
    let mut stream = Redis::upstream(upstream).await?;
    let select = command(&[b"SELECT", policy.database.to_string().as_bytes()]);
    let initialized = async {
        stream.write_all(&select).await?;
        stream.flush().await?;
        line(&mut stream, 1024).await
    }
    .await;
    if !matches!(initialized.as_deref(), Ok(b"+OK\r\n")) {
        return Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            "Redis database selection failed",
        ));
    }
    Ok(stream)
}

pub(in super::super) async fn strict_check(
    upstream: Upstream<'_>,
    policy: &RedisReadPolicy,
) -> Result<(), DomainError> {
    open(upstream, policy).await?;
    Ok(())
}

pub(in super::super) struct StrictRedis {
    policy: RedisReadPolicy,
    stream: Stream,
    hello: Option<bool>,
}

fn hello(resp3: bool) -> Vec<u8> {
    let (header, proto) = if resp3 { ("%7", 3) } else { ("*14", 2) };
    format!(
        "{header}\r\n$6\r\nserver\r\n$5\r\nredis\r\n$7\r\nversion\r\n$5\r\n7.0.0\r\n\
        $5\r\nproto\r\n:{proto}\r\n$2\r\nid\r\n:0\r\n$4\r\nmode\r\n$10\r\nstandalone\r\n\
        $4\r\nrole\r\n$6\r\nmaster\r\n$7\r\nmodules\r\n*0\r\n"
    )
    .into_bytes()
}

async fn local_login(
    client: &mut DuplexStream,
    verifier: &client_auth::ClientVerifier,
) -> Result<Option<bool>, DomainError> {
    let first = client
        .read_u8()
        .await
        .map_err(|_| client_auth::rejected())?;
    let args = wire::request(client, first, true)
        .await
        .map_err(|_| client_auth::rejected())?;
    match args.as_slice() {
        [name, pass] | [name, _, pass]
            if name.eq_ignore_ascii_case(b"AUTH") && verifier.matches_password(pass) =>
        {
            Ok(None)
        }
        [name, version, auth, _, pass]
            if name.eq_ignore_ascii_case(b"HELLO")
                && matches!(version.as_slice(), b"2" | b"3")
                && auth.eq_ignore_ascii_case(b"AUTH")
                && verifier.matches_password(pass) =>
        {
            Ok(Some(version.as_slice() == b"3"))
        }
        _ => Err(client_auth::rejected()),
    }
}

pub(in super::super) async fn strict_login(
    client: &mut DuplexStream,
    startup: Startup<'_>,
    policy: &RedisReadPolicy,
) -> Result<StrictRedis, DomainError> {
    let result = async {
        let hello = local_login(client, startup.verifier).await?;
        let stream = open(startup.upstream, policy).await?;
        Ok(StrictRedis {
            policy: policy.clone(),
            stream,
            hello,
        })
    }
    .await;
    if result.is_err() {
        let _ = client
            .write_all(b"-NOAUTH Redis policy or authentication failed\r\n")
            .await;
    }
    result
}

enum Action {
    Ping,
    Select,
    Hello(bool),
    Quit,
    Read(Zeroizing<Vec<u8>>, Shape),
}

// Only fixed names enter the audit record; unknown command bytes may be sensitive.
const WRITES: &[&str] = &[
    "SET", "SETEX", "SETNX", "MSET", "MSETNX", "GETSET", "GETEX", "GETDEL", "APPEND", "DEL",
    "UNLINK", "INCR", "DECR", "INCRBY", "DECRBY", "HSET", "HDEL", "HMSET", "EXPIRE", "PEXPIRE",
    "PERSIST", "RENAME", "LPUSH", "RPUSH", "LPOP", "RPOP", "SADD", "SREM", "ZADD", "ZREM",
    "FLUSHDB", "FLUSHALL", "RESTORE", "PUBLISH", "XADD",
];
const CONTROL: &[&str] = &[
    "PING",
    "SELECT",
    "HELLO",
    "QUIT",
    "AUTH",
    "EVAL",
    "EVALSHA",
    "SCRIPT",
    "FUNCTION",
    "FCALL",
    "CONFIG",
    "CLIENT",
    "ACL",
    "MODULE",
    "MULTI",
    "EXEC",
    "WATCH",
    "SUBSCRIBE",
    "MONITOR",
    "SCAN",
    "KEYS",
    "INFO",
    "COMMAND",
    "RESET",
    "DEBUG",
    "SHUTDOWN",
];

fn kind(raw: &[u8]) -> &'static str {
    veilway_domain::access_policy::REDIS_COMMANDS
        .iter()
        .chain(WRITES)
        .chain(CONTROL)
        .find(|name| raw.eq_ignore_ascii_case(name.as_bytes()))
        .copied()
        .unwrap_or("OTHER")
}

// A RESP argument can be arbitrary binary data. Only the actual key positions
// of known reads are displayable. Never treat fields, values or control-command
// arguments as keys, even when the client supplied a malformed command.
fn command_activity(
    name: &'static str,
    args: &[Zeroizing<Vec<u8>>],
    allowed: bool,
    limit: usize,
) -> SessionActivityPayload {
    let key_count = if allowed && matches!(name, "MGET" | "EXISTS") {
        args.len()
    } else if veilway_domain::access_policy::REDIS_COMMANDS.contains(&name) {
        args.len().min(1)
    } else {
        0
    };
    let mut first = None;
    let mut preview = name.to_owned();
    let mut truncated = false;
    let mut redacted = args.len() > key_count || matches!(name, "OTHER" | "MALFORMED");
    for (index, arg) in args.iter().take(key_count).enumerate() {
        if preview.len() >= limit {
            truncated = true;
            break;
        }
        preview.push(' ');
        let safe = std::str::from_utf8(arg).is_ok_and(|key| {
            !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_alphanumeric() || ":_-./@#".contains(c))
        });
        if !safe {
            redacted = true;
            preview.push_str("[REDACTED]");
            continue;
        }
        let (text, cut) = truncate_utf8_summary(arg, limit.min(256), false);
        truncated |= cut;
        preview.push_str(&text);
        if index == 0 {
            first = Some(text);
        }
    }
    if args.len() > key_count {
        preview.push_str(" [REDACTED]");
    }
    let (preview, truncated) = truncate_utf8_summary(preview.as_bytes(), limit, truncated);
    SessionActivityPayload::RedisCommand {
        command: name.into(),
        key: first,
        arg_count: args.len(),
        preview,
        redacted,
        truncated,
        status: "interrupted".into(),
        error_message: None,
        latency_ms: None,
    }
}

fn record_command(
    guard: &mut Guard,
    name: &'static str,
    args: &[Zeroizing<Vec<u8>>],
    allowed: bool,
) {
    if let Some(limit) = guard.activity_limit() {
        guard.set_activity(command_activity(name, args, allowed, limit));
    }
}

fn plan(policy: &RedisReadPolicy, name: &'static str, args: &[Zeroizing<Vec<u8>>]) -> Stop<Action> {
    match (name, args) {
        ("PING", []) => return Ok(Action::Ping),
        ("QUIT", []) => return Ok(Action::Quit),
        ("SELECT", [db]) if db.as_slice() == policy.database.to_string().as_bytes() => {
            return Ok(Action::Select);
        }
        ("SELECT", [_]) => return Err("RESOURCE_DENIED"),
        ("HELLO", [proto]) if matches!(proto.as_slice(), b"2" | b"3") => {
            return Ok(Action::Hello(proto.as_slice() == b"3"));
        }
        _ if WRITES.contains(&name) => return Err("WRITE_DENIED"),
        _ if !policy.commands.iter().any(|c| c == name) => return Err("QUERY_UNSUPPORTED"),
        _ => {}
    }
    let shape = match (name, args.len()) {
        ("GET", 1) | ("HGET", 2) => Shape::Bulk,
        ("MGET", n) if n > 0 => Shape::List(n),
        ("HMGET", n) if n > 1 => Shape::List(n - 1),
        ("TYPE", 1) => Shape::Type,
        ("HGETALL", 1) => Shape::Hash,
        ("EXISTS", n) if n > 0 => Shape::Integer,
        ("HEXISTS", 2) | ("HLEN" | "TTL" | "PTTL" | "STRLEN" | "LLEN" | "SCARD" | "ZCARD", 1) => {
            Shape::Integer
        }
        _ => return Err("QUERY_UNSUPPORTED"),
    };
    let keys = if matches!(name, "MGET" | "EXISTS") {
        args
    } else {
        &args[..1]
    };
    if keys.len() > wire::MAX_ITEMS
        || matches!(shape, Shape::List(n) if n > wire::MAX_ITEMS || n > policy.limits.rows as usize)
    {
        return Err("QUERY_LIMIT");
    }
    if keys.iter().any(|k| {
        !policy
            .key_prefixes
            .iter()
            .any(|p| k.starts_with(p.as_bytes()))
    }) {
        return Err("RESOURCE_DENIED");
    }
    let mut outbound = vec![name.as_bytes()];
    outbound.extend(args.iter().map(|arg| arg.as_slice()));
    Ok(Action::Read(command(&outbound), shape))
}

async fn deny(guard: &mut Guard, name: &'static str, reason: &'static str) -> Stop<uuid::Uuid> {
    let denied = guard
        .begin("redis_command", Some(name), Some(reason))
        .await?;
    Ok(denied.id)
}

impl StrictRedis {
    async fn deliver(
        client: &mut DuplexStream,
        guard: &Guard,
        id: uuid::Uuid,
        payload: &[u8],
    ) -> Stop<()> {
        if !matches!(
            timeout(DELIVERY, client.write_all(payload)).await,
            Ok(Ok(()))
        ) {
            guard.interrupted(id).await;
            return Err("client_error");
        }
        Ok(())
    }

    async fn next(&mut self, client: &mut DuplexStream, first: u8, guard: &mut Guard) -> Stop<()> {
        let limits = &self.policy.limits;
        let deadline = Instant::now() + Duration::from_millis(limits.timeout_ms.into());
        let args: Args = match timeout_at(deadline, wire::request(client, first, false)).await {
            Ok(Ok(args)) => args,
            Ok(Err(fault)) => {
                let reason = if fault == Fault::Limit {
                    "REQUEST_TOO_LARGE"
                } else {
                    "PROTOCOL_INVALID"
                };
                record_command(guard, "MALFORMED", &[], false);
                deny(guard, "MALFORMED", reason).await?;
                return Err("redis_protocol_invalid");
            }
            Err(_) => {
                record_command(guard, "MALFORMED", &[], false);
                deny(guard, "MALFORMED", "TIMEOUT").await?;
                return Err("redis_query_timeout");
            }
        };
        let name = kind(&args[0]);
        let action = plan(&self.policy, name, &args[1..]);
        record_command(guard, name, &args[1..], action.is_ok());
        drop(args);
        let action = match action {
            Ok(action) => action,
            Err(reason) => {
                let id = deny(guard, name, reason).await?;
                let error = format!("-NOPERM VW_{reason} ({id})\r\n");
                return Self::deliver(client, guard, id, error.as_bytes()).await;
            }
        };
        let started = Instant::now();
        if matches!(action, Action::Read(..)) {
            let group = match name {
                "GET" => "get",
                "MGET" | "EXISTS" => "multi",
                "HGET" | "HMGET" | "HGETALL" | "HEXISTS" | "HLEN" => "hash",
                _ => "metadata",
            };
            if let Some(reason) = guard
                .review_groups(&[group], format!("{name} · DB {}", self.policy.database))
                .await?
            {
                let id = deny(guard, name, reason).await?;
                let error = format!("-NOPERM VW_{reason} ({id})\r\n");
                return Self::deliver(client, guard, id, error.as_bytes()).await;
            }
        }
        let deadline = deadline + started.elapsed();
        let permit = guard.begin("redis_command", Some(name), None).await?;
        let id = permit.id;
        if Instant::now() >= deadline {
            drop(permit);
            guard.finish(id, "not_sent", 0, 0).await?;
            return Err("redis_query_timeout");
        }
        let mut outcome = "local";
        let mut stop = None;
        let (payload, rows) = if let Action::Read(data, expected) = action {
            let send = async {
                self.stream.write_all(&data).await?;
                self.stream.flush().await
            };
            let sent = timeout_at(deadline.min(Instant::now() + SEND), send).await;
            // Release the revocation barrier before waiting for a server reply.
            drop(permit);
            if !matches!(sent, Ok(Ok(()))) {
                guard.finish(id, "interrupted", 0, 0).await?;
                return Err("redis_write_failed");
            }
            let read = wire::response(
                &mut self.stream,
                expected,
                limits.rows as usize,
                limits.response_bytes as usize,
                self.hello == Some(true),
            );
            let result = timeout_at(deadline, read).await;
            let raw = match &result {
                Ok(Ok(reply)) => Some(&reply.raw),
                Ok(Err(Fault::Denied(bytes) | Fault::Server(bytes))) => Some(bytes),
                _ => None,
            };
            if let Some(bytes) = raw
                && let Err(reason) = guard.record_content("redis", bytes).await
            {
                guard.finish(id, "interrupted", 0, 0).await?;
                return Err(reason);
            }
            match result {
                Ok(Ok(reply)) => {
                    outcome = "success";
                    reply.into_payload()
                }
                Ok(Err(fault @ (Fault::Denied(_) | Fault::Server(_)))) => {
                    outcome = if matches!(fault, Fault::Denied(_)) {
                        "upstream_denied"
                    } else {
                        "upstream_error"
                    };
                    (format!("-ERR VW_UPSTREAM_ERROR ({id})\r\n").into_bytes(), 0)
                }
                Ok(Err(Fault::Limit)) => {
                    outcome = "result_limit";
                    stop = Some("redis_result_limit");
                    (format!("-ERR VW_RESULT_LIMIT ({id})\r\n").into_bytes(), 0)
                }
                Ok(Err(Fault::Invalid)) | Err(_) => {
                    guard.finish(id, "interrupted", 0, 0).await?;
                    return Err("redis_upstream_interrupted");
                }
            }
        } else {
            drop(permit);
            let data = match action {
                Action::Ping => b"+PONG\r\n".to_vec(),
                Action::Select => b"+OK\r\n".to_vec(),
                Action::Hello(resp3) => {
                    self.hello = Some(resp3);
                    hello(resp3)
                }
                Action::Quit => {
                    stop = Some("closed");
                    b"+OK\r\n".to_vec()
                }
                Action::Read(_, _) => unreachable!(),
            };
            // These successful post-login commands are served locally. Record
            // the exact negotiated client reply, never the login exchange.
            if let Err(reason) = guard.record_content("redis", &data).await {
                guard.finish(id, "interrupted", 0, 0).await?;
                return Err(reason);
            }
            (data, 0)
        };
        guard
            .finish(id, outcome, rows, payload.len() as u64)
            .await?;
        Self::deliver(client, guard, id, &payload).await?;
        if let Some(reason) = stop {
            return Err(reason);
        }
        Ok(())
    }

    pub(in super::super) async fn serve(
        mut self,
        client: &mut DuplexStream,
        guard: &mut Guard,
    ) -> &'static str {
        let login = self.hello.map(hello).unwrap_or_else(|| b"+OK\r\n".to_vec());
        if !matches!(
            timeout(DELIVERY, client.write_all(&login)).await,
            Ok(Ok(()))
        ) {
            return "client_error";
        }
        while let Ok(first) = client.read_u8().await {
            // Covers the request, re-encoded frame and growing response buffer.
            let reserve = 4 * wire::MAX_REQUEST as u32 + 2 * self.policy.limits.response_bytes;
            let Ok(_capacity) = BUFFER.try_acquire_many(reserve) else {
                record_command(guard, "OTHER", &[], false);
                let _ = deny(guard, "OTHER", "QUERY_LIMIT").await;
                return "redis_capacity_reached";
            };
            if let Err(reason) = self.next(client, first, guard).await {
                return reason;
            }
        }
        "closed"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilway_domain::{MysqlLimits, access_policy::REDIS_COMMANDS};

    fn policy() -> RedisReadPolicy {
        RedisReadPolicy {
            kind: "redis_query_only".into(),
            database: 2,
            commands: REDIS_COMMANDS.iter().map(|s| String::from(*s)).collect(),
            key_prefixes: vec!["app:".into()],
            limits: MysqlLimits {
                rows: 3,
                response_bytes: 1024,
                timeout_ms: 1000,
            },
        }
    }

    fn compile(policy: &RedisReadPolicy, request: &[&[u8]]) -> Stop<Action> {
        let args = request[1..]
            .iter()
            .map(|a| Zeroizing::new(a.to_vec()))
            .collect::<Args>();
        plan(policy, kind(request[0]), &args)
    }

    fn activity(request: &[&[u8]], limit: usize) -> serde_json::Value {
        let name = kind(request[0]);
        let args = request[1..]
            .iter()
            .map(|arg| Zeroizing::new(arg.to_vec()))
            .collect::<Args>();
        let allowed = plan(&policy(), name, &args).is_ok();
        serde_json::to_value(command_activity(name, &args, allowed, limit)).unwrap()
    }

    #[test]
    fn activity_retains_only_bounded_read_key_previews() {
        let allowed = activity(&[b"mget", b"app:first", b"app:second"], 256);
        assert_eq!(allowed["command"], "MGET");
        assert_eq!(allowed["key"], "app:first");
        assert_eq!(allowed["arg_count"], 2);
        assert_eq!(allowed["preview"], "MGET app:first app:second");
        assert_eq!(allowed["redacted"], false);
        let denied = activity(&[b"EXISTS", b"app:first", b"private:marker"], 256);
        assert_eq!(denied["preview"], "EXISTS app:first [REDACTED]");
        assert!(!denied.to_string().contains("marker"));
        let fields = activity(&[b"HMGET", b"app:hash", b"private-field"], 256);
        assert_eq!(fields["key"], "app:hash");
        assert_eq!(fields["redacted"], true);
        assert!(!fields.to_string().contains("private-field"));
        let unicode = format!("app:{}", "猫".repeat(150));
        let long = activity(&[b"GET", unicode.as_bytes()], 256);
        assert_eq!(long["truncated"], true);
        for field in ["key", "preview"] {
            let text = long[field].as_str().unwrap();
            assert!(text.len() <= 256 && !text.contains('\u{fffd}'));
        }
    }

    #[test]
    fn activity_does_not_log_untrusted_verbs_credentials_or_write_payloads() {
        for verb in [
            "AUTH",
            "HELLO",
            "ACL",
            "CONFIG",
            "CLIENT",
            "SET",
            "HSET",
            "EVAL",
            "RESTORE",
            "MIGRATE",
            "unknown-marker",
        ] {
            let denied = activity(&[verb.as_bytes(), b"app:marker", b"secret-marker"], 256);
            assert_eq!(denied["redacted"], true);
            assert!(denied.get("key").is_none());
            assert!(!denied.to_string().contains("marker"));
        }
        for unsafe_key in [
            b"app:\xffmarker".as_slice(),
            b"app:\r\nmarker",
            b"app:Bearer marker",
        ] {
            let event = activity(&[b"GET", unsafe_key], 256);
            assert_eq!(event["preview"], "GET [REDACTED]");
            assert!(event.get("key").is_none());
        }
        let malformed = command_activity("MALFORMED", &[], false, 256);
        assert!(matches!(
            malformed,
            SessionActivityPayload::RedisCommand {
                arg_count: 0,
                key: None,
                redacted: true,
                ..
            }
        ));
    }

    #[test]
    fn writes_scripts_control_and_cross_scope_never_produce_a_request() {
        let mut p = policy();
        p.commands.retain(|c| c != "TTL");
        for args in [
            &[b"sEt".as_slice(), b"app:x", b"a"][..],
            &[b"GET", b"APP:x"],
            &[b"GET", b"other:app:"],
            &[b"GET", b"app:x", b"extra"],
            &[b"MGET", b"app:x", b"other:y"],
            &[b"EXISTS", b"x", b"app:y"],
            &[b"HGETALL", b"x"],
            &[b"HGET", b"x", b"app:y"],
            &[b"GET\0", b"app:x"],
            &[b"EVAL", b"return 'secret'", b"0"],
            &[b"SELECT", b"0"],
            &[b"CLIENT", b"SETNAME", b"x"],
            &[b"CONFIG", b"GET", b"*"],
            &[b"AUTH", b"password"],
            &[b"TTL", b"app:x"],
            &[b"KEYS", b"*"],
            &[b"HMGET", b"app:x", b"1", b"2", b"3", b"4"],
            &[b"PING", b"data"],
            &[b"MULTI"],
        ] {
            assert!(compile(&p, args).is_err());
        }
        assert_eq!(kind(b"customer-secret"), "OTHER");
        assert!(matches!(
            compile(&p, &[b"SELECT", b"2"]),
            Ok(Action::Select)
        ));
        assert!(matches!(
            compile(&p, &[b"HELLO", b"3"]),
            Ok(Action::Hello(true))
        ));
    }

    #[test]
    fn all_read_commands_use_closed_shapes_and_reencode() {
        let p = policy();
        p.validate().unwrap();
        for name in REDIS_COMMANDS {
            let mut args = vec![name.as_bytes(), b"app:\r\nSET x y\r\n\0"];
            if matches!(*name, "HGET" | "HEXISTS" | "HMGET") {
                args.push(b"field");
            }
            let canonical = command(&args);
            let lower = name.to_ascii_lowercase();
            args[0] = lower.as_bytes();
            let Action::Read(data, _) = compile(&p, &args).unwrap() else {
                panic!()
            };
            assert_eq!(data, canonical);
        }
    }

    #[tokio::test]
    async fn login_requires_local_auth_and_consumes_no_pipelined_command() {
        let verifier = client_auth::test_verifier(b"secret");
        for (args, expected) in [
            (&[b"AUTH".as_slice(), b"secret"][..], Some(None)),
            (&[b"AUTH", b"user", b"secret"], Some(None)),
            (
                &[b"HELLO", b"3", b"AUTH", b"default", b"secret"],
                Some(Some(true)),
            ),
            (
                &[b"HELLO", b"2", b"AUTH", b"default", b"secret"],
                Some(Some(false)),
            ),
            (&[b"AUTH", b"wrong"], None),
            (&[b"HELLO", b"3"], None),
            (&[b"HELLO", b"3", b"SETNAME", b"default", b"secret"], None),
            (
                &[
                    b"HELLO", b"3", b"AUTH", b"default", b"secret", b"SETNAME", b"x",
                ],
                None,
            ),
            (&[b"GET", b"secret"], None),
        ] {
            let (mut source, mut client) = tokio::io::duplex(2048);
            source.write_all(&command(args)).await.unwrap();
            source.write_all(&command(&[b"PING"])).await.unwrap();
            assert_eq!(local_login(&mut client, &verifier).await.ok(), expected);
            if expected.is_some() {
                assert_eq!(client.read_u8().await.unwrap(), b'*');
            }
        }
    }
}
