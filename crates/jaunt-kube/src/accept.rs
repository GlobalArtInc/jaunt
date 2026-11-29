use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha1::{Digest, Sha1};

const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(crate) fn websocket_key(key: &[u8]) -> String {
    STANDARD.encode(key)
}

pub(crate) fn accept_key(key: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(websocket_key(key).as_bytes());
    hasher.update(WEBSOCKET_GUID);
    STANDARD.encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_key_matches_the_websocket_specification_example() {
        assert_eq!(
            websocket_key(b"the sample nonce"),
            "dGhlIHNhbXBsZSBub25jZQ=="
        );
        assert_eq!(
            accept_key(b"the sample nonce"),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
