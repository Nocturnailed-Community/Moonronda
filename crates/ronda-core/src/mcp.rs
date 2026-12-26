//! The part of a read-only MCP server (stdio) that `ronda mcp` and `ronda-hub mcp` share.

use anyhow::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// What one server offers: its name, how to treat its data, and its tools.
pub struct Server<'a> {
    pub name: &'a str,
    pub instructions: &'a str,
    pub tools: Value,
}

/// A tool description. Every tool is marked read-only.
pub fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required},
        "annotations": {"readOnlyHint": true}
    })
}

/// Answer requests until the input ends. `call` returns `None` for a tool it does not know.
pub fn serve(
    input: impl BufRead,
    mut output: impl Write,
    server: &Server,
    call: impl Fn(&str, &Value) -> Option<Result<Value>>,
) -> Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(message) => handle(&message, server, &call),
            Err(_) => Some(error(Value::Null, -32700, "invalid JSON")),
        };
        if let Some(reply) = reply {
            writeln!(output, "{reply}")?;
            output.flush()?;
        }
    }
    Ok(())
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// `None` for a notification (a message without an id), which must not be answered.
fn handle(
    message: &Value,
    server: &Server,
    call: &impl Fn(&str, &Value) -> Option<Result<Value>>,
) -> Option<Value> {
    let id = message.get("id")?.clone();
    let params = &message["params"];
    let result = match message["method"].as_str() {
        Some("initialize") => {
            let asked = params["protocolVersion"].as_str().unwrap_or_default();
            json!({
                "protocolVersion": VERSIONS.iter().find(|v| **v == asked).unwrap_or(&VERSIONS[0]),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": server.name, "version": env!("CARGO_PKG_VERSION")},
                "instructions": server.instructions
            })
        }
        Some("ping") => json!({}),
        Some("tools/list") => json!({"tools": server.tools}),
        Some("tools/call") => {
            let name = params["name"].as_str().unwrap_or_default();
            match call(name, &params["arguments"]) {
                Some(Ok(data)) => content(&data.to_string(), false),
                Some(Err(e)) => content(&format!("{e:#}"), true),
                None => return Some(error(id, -32602, "unknown tool")),
            }
        }
        _ => return Some(error(id, -32601, "method not supported")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn content(text: &str, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}
