use std::io::{Cursor, Read};

/// A decoded body prefix. `truncated` is set when the decoder hit `limit`
/// before reaching the end of the stream.
#[derive(Debug)]
pub struct DecodedBody {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

/// Decodes a gzip, deflate, or brotli body up to `limit` bytes. Unknown or
/// unsupported encodings return `None`.
pub fn decode_body(data: &[u8], encoding: &str, limit: usize) -> Option<DecodedBody> {
    let layers: Vec<&str> = encoding
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect();
    if layers.is_empty() {
        return read_limited(Cursor::new(data), limit).ok();
    }
    let mut current = data.to_vec();
    // Content-Encoding lists layers in application order; decode in reverse.
    for encoding in layers.into_iter().rev() {
        let decoded = match encoding.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => {
                read_limited(flate2::read::GzDecoder::new(Cursor::new(&current)), limit).ok()?
            }
            "br" => read_limited(
                brotli::Decompressor::new(Cursor::new(&current), 8192),
                limit,
            )
            .ok()?,
            "deflate" => {
                read_limited(flate2::read::ZlibDecoder::new(Cursor::new(&current)), limit).ok()?
            }
            "identity" => read_limited(Cursor::new(&current), limit).ok()?,
            _ => return None,
        };
        current = decoded.bytes;
        if decoded.truncated {
            return Some(DecodedBody {
                bytes: current,
                truncated: true,
            });
        }
    }
    Some(DecodedBody {
        bytes: current,
        truncated: false,
    })
}

/// Decodes a body and returns its bytes only when the whole decoded stream fit
/// within `limit`.
pub fn decode_payload(data: &[u8], encoding: &str, limit: usize) -> Option<Vec<u8>> {
    let decoded = decode_body(data, encoding, limit)?;
    (!decoded.truncated).then_some(decoded.bytes)
}

fn read_limited(mut reader: impl Read, limit: usize) -> std::io::Result<DecodedBody> {
    let mut out = Vec::with_capacity(limit.min(64 * 1024));
    let mut buffer = [0u8; 16 * 1024];
    let mut truncated = false;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if out.len() + read > limit {
            out.extend_from_slice(&buffer[..limit - out.len()]);
            truncated = true;
            break;
        }
        out.extend_from_slice(&buffer[..read]);
    }
    Ok(DecodedBody {
        bytes: out,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn decodes_gzip_with_limit() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"hello warden").expect("compress");
        let compressed = encoder.finish().expect("finish gzip");
        let decoded = decode_body(&compressed, "gzip", 1024).expect("decode gzip");
        assert_eq!(decoded.bytes, b"hello warden");
        assert!(!decoded.truncated);

        let truncated = decode_body(&compressed, "gzip", 5).expect("decode gzip limited");
        assert_eq!(truncated.bytes, b"hello");
        assert!(truncated.truncated);
    }

    #[test]
    fn unknown_encoding_is_not_decoded() {
        assert!(decode_body(b"data", "zstd", 1024).is_none());
    }
}
