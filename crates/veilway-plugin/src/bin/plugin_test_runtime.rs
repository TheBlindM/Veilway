//! Tiny protocol peer used only by integration tests for ProcessPluginHost.

use serde_json::{Value, json};
use std::io::{BufRead, Write};
use veilway_plugin::rpc::{PLUGIN_RPC_VERSION, PluginRpcRequest, PluginRpcResponse};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let always_crash_invoke = args.iter().any(|arg| arg == "--always-crash-invoke");
    let broker_roundtrip = args.iter().any(|arg| arg == "--broker-roundtrip");
    let broker_operation = args
        .iter()
        .position(|arg| arg == "--broker-operation")
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
        .unwrap_or("http");
    let broker_target = args
        .iter()
        .position(|arg| arg == "--broker-target")
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
        .unwrap_or("/customers/summary");
    let slow_invoke_ms = args
        .iter()
        .position(|arg| arg == "--slow-invoke-ms")
        .and_then(|index| args.get(index + 1))
        .and_then(|value| value.parse::<u64>().ok());
    let slow_resume_ms = args
        .iter()
        .position(|arg| arg == "--slow-resume-ms")
        .and_then(|index| args.get(index + 1))
        .and_then(|value| value.parse::<u64>().ok());
    let stall_once_method = args
        .iter()
        .position(|arg| arg == "--stall-once-method")
        .and_then(|index| args.get(index + 1));
    let stall_once_marker = args
        .iter()
        .position(|arg| arg == "--stall-once-marker")
        .and_then(|index| args.get(index + 1))
        .map(std::path::PathBuf::from);
    let crash_once_marker = args
        .iter()
        .position(|arg| arg == "--crash-once-marker")
        .and_then(|index| args.get(index + 1))
        .map(std::path::PathBuf::from);
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let mut pending_broker = false;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(request) = serde_json::from_str::<PluginRpcRequest>(&line) else {
            continue;
        };
        if stall_once_method == Some(&request.method)
            && let Some(marker) = stall_once_marker.as_ref()
            && !marker.exists()
        {
            std::fs::write(marker, b"entered").expect("test marker is writable");
            loop {
                std::thread::park();
            }
        }
        let mut should_stop = false;
        let response = if request.plugin_rpc != PLUGIN_RPC_VERSION {
            PluginRpcResponse::error(request.id, "VERSION", "unsupported plugin RPC version")
        } else {
            match request.method.as_str() {
                "initialize" => PluginRpcResponse::success(
                    request.id,
                    json!({
                        "plugin_api": request.params["plugin_api"],
                        "plugin_id": request.params["plugin_id"]
                    }),
                ),
                "invoke" if pending_broker => PluginRpcResponse::error(
                    request.id,
                    "PENDING",
                    "previous invocation is waiting for its broker response",
                ),
                "invoke" => {
                    if let Some(ms) = slow_invoke_ms {
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                    }
                    let crash_once = crash_once_marker
                        .as_ref()
                        .is_some_and(|marker| !marker.exists());
                    if crash_once {
                        let marker = crash_once_marker.as_ref().expect("checked above");
                        let _ = std::fs::write(marker, b"crashed");
                    }
                    if always_crash_invoke || crash_once {
                        std::process::exit(70);
                    }
                    if broker_roundtrip {
                        pending_broker = true;
                        PluginRpcResponse::success(
                            request.id,
                            json!({
                                "kind": "broker_request",
                                "request_id": "broker-1",
                                "credential_alias": "crm",
                                "operation": broker_operation,
                                "target": broker_target,
                                "params": {"customer_id": request.params["input"]["customer_id"]}
                            }),
                        )
                    } else {
                        PluginRpcResponse::success(
                            request.id,
                            json!({
                                "body": {
                                    "customer_id": request.params["input"]["customer_id"],
                                    "status": "active"
                                }
                            }),
                        )
                    }
                }
                "resume" => {
                    if let Some(ms) = slow_resume_ms {
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                    }
                    pending_broker = false;
                    PluginRpcResponse::success(
                        request.id,
                        json!({
                            "kind": "completed",
                            "body": {
                                "customer_id": request.params["broker_response"]["body"]["customer_id"],
                                "status": request.params["broker_response"]["body"]["status"]
                            }
                        }),
                    )
                }
                "health" => PluginRpcResponse::success(
                    request.id,
                    json!({ "status": "healthy", "detail": Value::Null }),
                ),
                "shutdown" => {
                    should_stop = true;
                    PluginRpcResponse::success(request.id, json!({}))
                }
                _ => PluginRpcResponse::error(request.id, "METHOD", "unknown method"),
            }
        };
        let encoded = serde_json::to_string(&response).expect("response serializes");
        if writeln!(stdout, "{encoded}").is_err() || stdout.flush().is_err() || should_stop {
            break;
        }
    }
}
