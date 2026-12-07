//! Shared framing wire codec for `herdr api-bridge --multi`.
//!
//! Both the bridge reply writer (`crate::remote::api_bridge_outbox`) and the
//! federation peer channel reader (`crate::api::peer_channel`) speak this exact
//! line-delimited JSON header format:
//!
//! ```text
//! {"frame":"<id>","len":<n>,"last":<bool>}\n<n bytes of reply payload>
//! ```
//!
//! Optional trailing markers:
//! - `"abort":true` (with `len: 0`) discards partial bytes for a cancelled reply.
//! - `"enc":"gzip"` marks frames whose concatenated bytes form one gzip member.

use std::io::Write as _;

use serde::{Deserialize, Serialize};

/// Control RPCs handled directly by `api-bridge --multi`.
pub(crate) const BRIDGE_HELLO_METHOD: &str = "bridge.hello";
pub(crate) const BRIDGE_CANCEL_METHOD: &str = "bridge.cancel";
pub(crate) const BRIDGE_HELLO_RESULT_TYPE: &str = "bridge_hello";

/// Header encoding label and preformatted wire fragments for framed replies.
pub(crate) const BRIDGE_FRAME_ENCODING_GZIP: &str = "gzip";
pub(crate) const BRIDGE_FRAME_ABORT_FIELD: &[u8] = b",\"abort\":true";
pub(crate) const BRIDGE_FRAME_GZIP_FIELD: &[u8] = b",\"enc\":\"gzip\"";

fn is_false(value: &bool) -> bool {
    !*value
}

/// Wire header preceding every framed `api-bridge --multi` reply chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BridgeFrameHeader {
    pub(crate) frame: String,
    pub(crate) len: usize,
    pub(crate) last: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) abort: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) enc: Option<String>,
}

impl BridgeFrameHeader {
    pub(crate) fn parse(line: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(line)
    }
}

/// Append a serialized frame header line (`<json>\n`) to `buf`.
pub(crate) fn write_frame_header(
    buf: &mut Vec<u8>,
    id: &str,
    len: usize,
    last: bool,
    abort: bool,
    gzip: bool,
) {
    buf.extend_from_slice(b"{\"frame\":");
    // Serializing a `&str` cannot fail.
    serde_json::to_writer(&mut *buf, id).expect("frame id serializes");
    let _ = write!(buf, ",\"len\":{len},\"last\":{last}");
    if abort {
        buf.extend_from_slice(BRIDGE_FRAME_ABORT_FIELD);
    }
    if gzip {
        buf.extend_from_slice(BRIDGE_FRAME_GZIP_FIELD);
    }
    buf.extend_from_slice(b"}\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_round_trips_plain_abort_and_gzip() {
        let mut buf = Vec::new();
        write_frame_header(&mut buf, "req-1", 128, false, false, false);
        assert_eq!(buf.pop(), Some(b'\n'));
        assert_eq!(
            BridgeFrameHeader::parse(&buf).unwrap(),
            BridgeFrameHeader {
                frame: "req-1".into(),
                len: 128,
                last: false,
                abort: false,
                enc: None,
            }
        );

        buf.clear();
        write_frame_header(&mut buf, "req-2", 0, true, true, false);
        assert_eq!(buf.pop(), Some(b'\n'));
        assert_eq!(
            BridgeFrameHeader::parse(&buf).unwrap(),
            BridgeFrameHeader {
                frame: "req-2".into(),
                len: 0,
                last: true,
                abort: true,
                enc: None,
            }
        );

        buf.clear();
        write_frame_header(&mut buf, "req-\"quoted\"", 42, true, false, true);
        assert_eq!(buf.pop(), Some(b'\n'));
        assert_eq!(
            BridgeFrameHeader::parse(&buf).unwrap(),
            BridgeFrameHeader {
                frame: "req-\"quoted\"".into(),
                len: 42,
                last: true,
                abort: false,
                enc: Some(BRIDGE_FRAME_ENCODING_GZIP.into()),
            }
        );
    }
}
