//! Just enough of `text/event-stream` to read MCP replies.

use serde_json::Value;

/// The JSON payload of every `data` event, in order. Events that are not JSON
/// (comments, keep-alives) are skipped. `None` if all of them together have
/// more pieces than are read.
pub fn json_events(body: &str) -> Option<Vec<Value>> {
    let body = body.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = Vec::new();
    let mut pieces = 0;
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
        // One for the event itself.
        pieces += 1 + fw_schema::json_pieces(data.as_bytes());
        if pieces > fw_schema::MAX_JSON_PIECES {
            return None;
        }
        if let Ok(v) = serde_json::from_str::<Value>(&data) {
            out.push(v);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_events_comments_and_split_data_lines() {
        let body = ": keep-alive\n\nevent: message\ndata: {\"a\":1}\n\nid: 7\ndata: {\"b\":\ndata: 2}\n\ndata: not json\n\n";
        let evs = json_events(body).unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0]["a"], 1);
        assert_eq!(evs[1]["b"], 2);
    }

    #[test]
    fn handles_crlf() {
        let evs = json_events("data: {\"x\":true}\r\n\r\ndata: {\"y\":false}\r\n\r\n").unwrap();
        assert_eq!(evs.len(), 2);
    }

    #[test]
    fn many_events_count_together() {
        let half = format!(
            "data: [{}0]\n\n",
            "0,".repeat(fw_schema::MAX_JSON_PIECES / 2)
        );
        assert_eq!(json_events(&half).unwrap().len(), 1);
        assert!(json_events(&half.repeat(2)).is_none());
        assert!(json_events(&"data: 0\n\n".repeat(fw_schema::MAX_JSON_PIECES + 1)).is_none());
    }
}
