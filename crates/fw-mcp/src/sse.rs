//! Just enough of `text/event-stream` to read MCP replies.

use serde_json::Value;

/// The JSON payload of every `data` event, in order. Events that are not JSON
/// (comments, keep-alives) are skipped.
pub fn json_events(body: &str) -> Vec<Value> {
    let body = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = Vec::new();
    for event in body.split("\n\n") {
        let mut data = String::new();
        for line in event.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        if data.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(&data) {
            out.push(v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_events_comments_and_split_data_lines() {
        let body = ": keep-alive\n\nevent: message\ndata: {\"a\":1}\n\nid: 7\ndata: {\"b\":\ndata: 2}\n\ndata: not json\n\n";
        let evs = json_events(body);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0]["a"], 1);
        assert_eq!(evs[1]["b"], 2);
    }

    #[test]
    fn handles_crlf() {
        let evs = json_events("data: {\"x\":true}\r\n\r\ndata: {\"y\":false}\r\n\r\n");
        assert_eq!(evs.len(), 2);
    }
}
