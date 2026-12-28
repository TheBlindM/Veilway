//! The disposable KoKo peer accepts every channel kind and never invokes a shell.
//! A restricted application must complete a real policy check before Agent login.
use super::*;

pub(super) fn policy() -> Value {
    json!({
        "kind":"ssh_restricted", "exec":"fixed", "commands":["id","uname -a"],
        "allow_shell":false, "allow_pty":false
    })
}

async fn get(app: &axum::Router, path: &str) -> Value {
    let (code, body) = call(app, "GET", path, ADMIN_SESSION, Value::Null).await;
    assert_eq!(code, 200, "{path}: {body}");
    body
}

pub(super) async fn verify_policy(app: &axum::Router, path: &str) {
    let checks = format!("{path}/ssh-checks");
    let (code, body) = call(app, "POST", &checks, ADMIN_SESSION, json!({})).await;
    assert_eq!(code, 202, "{body}");
    let id = body["check_id"].as_str().unwrap();
    let challenge = format!("/api/v1/account/ssh-challenges/{id}");
    loop {
        let state = get(app, &format!("{checks}/{id}")).await;
        if state["challenge_id"] == id {
            assert_eq!(get(app, &challenge).await["status"], "waiting");
            break;
        }
        assert!(
            !matches!(state["status"].as_str(), Some("cancelled" | "failed")),
            "{state}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    let (code, body) = call(
        app,
        "POST",
        &format!("{challenge}/answer"),
        ADMIN_SESSION,
        json!({"round":1,"answers":[OTP]}),
    )
    .await;
    assert_eq!(code, 204, "{body}");
    loop {
        let state = get(app, &format!("{checks}/{id}")).await;
        if state["status"] == "succeeded" {
            break;
        }
        assert!(
            !matches!(state["status"].as_str(), Some("cancelled" | "failed")),
            "{state}"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

const REJECTED: &[&str] = &[
    "id -u",
    "id; command-canary",
    "uname  -a",
    "id\n",
    "echo fixture-password",
];

fn long_request() -> String {
    format!("echo {} fixture-password", "x".repeat(5000))
}

pub(super) async fn denied(mut channel: Channel<client::Msg>) {
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Failure => return,
            ChannelMsg::WindowAdjusted { .. } => {}
            _ => panic!("unexpected reply to unauthorized SSH request: {message:?}"),
        }
    }
    panic!("expected SSH channel failure")
}

pub(super) async fn verify_denials(ssh: &client::Handle<GatewayKey>) {
    for command in REJECTED {
        let channel = ssh.channel_open_session().await.unwrap();
        channel.exec(true, *command).await.unwrap();
        denied(channel).await;
    }
    let channel = ssh.channel_open_session().await.unwrap();
    channel.exec(true, long_request()).await.unwrap();
    denied(channel).await;
    let channel = ssh.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    denied(channel).await;
    let channel = ssh.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    denied(channel).await;
    let channel = ssh.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    denied(channel).await;
}

async fn operations(app: &axum::Router, base: &str, connection: &str) -> Value {
    get(
        app,
        &format!("{base}/operation-audits?session_id={connection}&protocol=ssh"),
    )
    .await
}

pub(super) async fn wait_for_input_denial(app: &axum::Router, base: &str, connection: &str) {
    loop {
        let body = operations(app, base, connection).await;
        if body.as_array().unwrap().iter().any(|e| {
            e["operation"] == "ssh_stdin"
                && e["reason"] == "INPUT_DENIED"
                && e["outcome"] == "not_sent"
        }) {
            return;
        }
        sleep(Duration::from_millis(25)).await;
    }
}

pub(super) async fn verify_audits(
    app: &axum::Router,
    base: &str,
    application: &str,
    connection: &str,
    inventory: bool,
    record: &Value,
) {
    let body = operations(app, base, connection).await;
    let entries = body.as_array().unwrap();
    let count = |op: &str, reason: &str| {
        entries
            .iter()
            .filter(|e| e["operation"] == op && e["reason"] == reason)
            .count()
    };
    assert_eq!(
        count("ssh_exec", "COMMAND_DENIED"),
        REJECTED.len() + 1,
        "{body}"
    );
    assert_eq!(count("ssh_exec", "ALLOWED"), 2, "{body}");
    assert_eq!(count("ssh_stdin", "INPUT_DENIED"), usize::from(inventory));
    for operation in ["ssh_shell", "ssh_pty", "ssh_subsystem"] {
        assert_eq!(count(operation, "CHANNEL_DENIED"), 1, "{body}");
    }
    assert!(
        entries
            .iter()
            .all(|event| event["application_id"] == application
                && event["session_id"] == connection
                && event["protocol"] == "ssh"
                && event["policy_revision"] == 1
                && if event["decision"] == "deny" {
                    event["outcome"] == "not_sent"
                } else {
                    event["operation"] == "ssh_exec" && event["decision"] == "allow"
                })
    );
    for marker in [
        OTP,
        "fixture-password",
        "prompt-canary",
        "stdin-canary",
        "command-canary",
        "uname -a",
        ASSET,
    ] {
        assert!(
            !body.to_string().contains(marker),
            "SSH audit leaked a command, target or login value"
        );
    }

    // This reads the completed encrypted recording through the workspace API.
    // Any legacy duplicate event without an audit ID would also fail this check.
    let page = get(
        app,
        &format!("{base}/connection-sessions/{connection}/activities"),
    )
    .await;
    let serialized = page.to_string();
    for secret in [
        OTP,
        TEST_KEY,
        "fixture-password",
        "prompt-canary",
        "stdin-canary",
        ASSET,
    ] {
        assert!(
            !serialized.contains(secret),
            "SSH activity leaked private data"
        );
    }
    let events = page["events"].as_array().unwrap();
    assert_eq!(page["session_id"], connection);
    assert_eq!(page["total"], entries.len());
    assert_eq!(events.len(), entries.len());
    assert_eq!(record["activity_count"], entries.len());
    assert_eq!(record["dropped_events"], 0);
    assert_eq!(record["has_recording"], true);
    verify_activity(events, entries, inventory);
    verify_output(
        app,
        &format!("{base}/connection-sessions/{connection}"),
        events,
    )
    .await;
}

async fn verify_output(app: &axum::Router, session_path: &str, events: &[Value]) {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut ids = std::collections::BTreeSet::new();
    for event in events {
        let full_command = event["truncated"] == true;
        if event["kind"] != "ssh_exec" || (!full_command && event["audit"]["outcome"] != "success")
        {
            // The rejected requests and the fixture's interrupted command
            // did not produce any output. Never attach a sibling's stream.
            assert!(event.get("content").is_none());
            continue;
        }
        let command = event["command"].as_str().unwrap();
        let content = &event["content"];
        let id = content["id"].as_str().expect("missing recorded SSH output");
        assert!(ids.insert(id), "two commands shared an output stream");
        let page = get(app, &format!("{session_path}/content/{id}")).await;
        assert!(page["next"].is_null());
        let chunks = page["chunks"].as_array().unwrap();
        assert_eq!(content["chunks"], chunks.len());
        let mut output = Vec::new();
        for chunk in chunks {
            assert_eq!(
                chunk["stream"],
                if full_command { "command" } else { "stdout" }
            );
            assert!(chunk["elapsed_ms"].is_u64());
            output.extend(STANDARD.decode(chunk["data"].as_str().unwrap()).unwrap());
        }
        if full_command {
            assert_eq!(event["audit"]["denial"], "COMMAND_DENIED");
            assert_eq!(
                output,
                long_request()
                    .replace("fixture-password", "[REDACTED]")
                    .as_bytes()
            );
        } else {
            // The synthetic KoKo peer echoes exactly the command and no stdin.
            assert_eq!(output, command.as_bytes());
        }
        assert_eq!(content["bytes"], output.len());
    }
}

fn verify_activity(events: &[Value], entries: &[Value], inventory: bool) {
    use std::collections::{BTreeMap, BTreeSet};

    let mut by_id: BTreeMap<_, _> = entries
        .iter()
        .map(|row| (row["id"].as_str().unwrap(), row))
        .collect();
    let mut executed = BTreeSet::new();
    let mut blocked = BTreeSet::new();
    let mut long_denials = 0;
    for event in events {
        assert_eq!(event["protocol"], "ssh");
        let audit = &event["audit"];
        let id = audit["operation_id"]
            .as_str()
            .expect("missing operation link");
        let op = by_id
            .remove(id)
            .expect("duplicate event or unknown operation ID");
        assert_eq!(audit["operation"], op["operation"]);
        assert!(audit["latency_ms"].is_u64());
        assert_eq!(audit["rows"], 0);
        let denied = op["decision"] == "deny";
        if denied {
            assert_eq!(audit["denial"], op["reason"]);
            assert_eq!(audit["outcome"], "not_sent");
            assert_eq!(audit["bytes"], 0);
        } else {
            assert!(audit.get("denial").is_none());
        }
        match op["operation"].as_str().unwrap() {
            "ssh_exec" => {
                assert_eq!(event["kind"], "ssh_exec");
                assert_eq!(event["pty"], false);
                assert!(event["truncated"].is_boolean());
                assert_eq!(event["latency_ms"], audit["latency_ms"]);
                assert_eq!(event["bytes_out"], audit["bytes"]);
                let command = event["command"].as_str().unwrap();
                if event["truncated"] == true {
                    assert!(denied && !command.is_empty());
                    assert!(long_request().starts_with(command));
                    long_denials += 1;
                } else if denied {
                    assert!(blocked.insert(command));
                    assert!(event.get("exit_status").is_none());
                } else {
                    assert!(executed.insert(command));
                    if inventory && command == "uname -a" {
                        // Revocation cancels the pending operation. No terminal
                        // reply from KoKo can be inferred from the closed channel.
                        assert_eq!(audit["outcome"], "interrupted");
                        assert!(matches!(
                            op["outcome"].as_str(),
                            Some("unknown" | "interrupted")
                        ));
                        assert!(event.get("exit_status").is_none());
                    } else {
                        assert_eq!(audit["outcome"], "success");
                        assert_eq!(audit["outcome"], op["outcome"]);
                        assert_eq!(audit["bytes"], op["bytes"]);
                        assert_eq!(audit["bytes"], command.len());
                        assert_eq!(event["exit_status"], 0);
                    }
                }
            }
            "ssh_shell" => assert_eq!(event["kind"], "ssh_shell"),
            "ssh_subsystem" => {
                assert_eq!(event["kind"], "ssh_subsystem");
                assert_eq!(event["name"], "sftp");
            }
            "ssh_stdin" | "ssh_pty" => {
                assert_eq!(event["kind"], "protocol_operation");
                assert_eq!(event["operation"], op["operation"]);
            }
            _ => panic!("unexpected SSH operation"),
        }
    }
    assert!(by_id.is_empty());
    assert_eq!(long_denials, 1);
    assert_eq!(executed, BTreeSet::from(["id", "uname -a"]));
    assert_eq!(
        blocked,
        BTreeSet::from([
            "id -u",
            "id; command-canary",
            "uname  -a",
            "id\n",
            "echo [REDACTED]"
        ])
    );
}

#[tokio::test]
async fn direct_checks_fixed_commands_without_granting_shell_or_subsystems() {
    timeout(Duration::from_secs(20), exercise(Outcome::RestrictedDirect))
        .await
        .unwrap();
}

#[tokio::test]
async fn inventory_requires_grant_and_fixed_commands_and_revokes_an_active_session() {
    timeout(
        Duration::from_secs(20),
        exercise(Outcome::RestrictedInventory),
    )
    .await
    .unwrap();
}

pub(super) fn controlled_policy() -> Value {
    json!({"kind":"ssh_restricted","exec":"controlled","commands":[],"allow_shell":true,"allow_pty":true,
        "controlled":{"template":"diagnostic","services":[],"approve":["system"],"deny":["storage"],"ai":false}})
}
pub(super) async fn controlled(mut ch: Channel<client::Msg>, app: &axum::Router, base: &str) {
    ch.request_pty(true, "xterm", 82, 22, 0, 0, &[])
        .await
        .unwrap();
    assert!(matches!(ch.wait().await, Some(ChannelMsg::Success)));
    ch.request_shell(true).await.unwrap();
    assert!(matches!(ch.wait().await, Some(ChannelMsg::Success)));
    ch.window_change(97, 25, 0, 0).await.unwrap();
    ch.data_bytes(
        b"ix\x7fd\r\ndf -h\rid; uptime\ruptime\ruptime\ruptime\ruptime\rexit\r".as_slice(),
    )
    .await
    .unwrap();
    let reviews = format!("{base}/operation-reviews");
    for decision in ["reject", "once", "ten_minutes"] {
        let entry = loop {
            let list = get(app, &reviews).await;
            if let Some(first) = list.get(0) {
                break first.clone();
            }
            sleep(Duration::from_millis(15)).await;
        };
        assert_eq!(entry["command"], "uptime");
        let path = format!("{reviews}/{}", entry["id"].as_str().unwrap());
        let resolve = async || {
            call(
                app,
                "POST",
                &path,
                ADMIN_SESSION,
                json!({"decision":decision}),
            )
            .await
        };
        let (code, body) = resolve().await;
        assert_eq!(code, 200, "{body}");
        assert_ne!(resolve().await.0, 200);
    }
    let mut output = Vec::new();
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => output.extend_from_slice(&data),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("Denied by policy") && text.contains("Denied by reviewer"),
        "{text}"
    );
    assert_eq!(text.matches("[exit 0]").count(), 4, "{text}");
}
pub(super) async fn check_replay(app: &axum::Router, path: &str) {
    let page = get(app, &format!("{path}/activities")).await;
    assert_eq!(page["review_summary"]["commands"], 9);
    assert_eq!(page["review_summary"]["denied"], 4);
    assert_eq!(page["review_summary"]["approved"], 3);
    let events = page["events"].as_array().unwrap();
    for reason in [
        "policy_denied",
        "policy_allow",
        "approved_once",
        "review_rejected",
        "approved_10m",
        "approval_reused",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e["audit"]["review"]["decision"] == reason),
            "{reason} {page}"
        );
    }
    let shell = events.iter().find(|e| e["kind"] == "ssh_shell").unwrap();
    let id = shell["recording_id"].as_str().unwrap();
    let rec = get(app, &format!("{path}/recordings/{id}")).await;
    let frames = rec["frames"].as_array().unwrap();
    assert!(frames.iter().any(|f| f["cols"] == 97), "{rec}");
    let text = frames
        .iter()
        .filter_map(|f| f["data"].as_str())
        .collect::<String>();
    for expected in [
        "veilway> id",
        "Denied by policy",
        "[exit 0]",
        "Denied by reviewer",
        "veilway> exit",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert!(!text.contains("fixture-password"));
}
#[tokio::test]
async fn controlled_standard_shell_and_replay() {
    timeout(Duration::from_secs(20), exercise(Outcome::ControlledSsh))
        .await
        .unwrap();
}
#[tokio::test]
async fn controlled_inventory_shell_and_replay() {
    timeout(Duration::from_secs(20), exercise(Outcome::ControlledJump))
        .await
        .unwrap();
}
