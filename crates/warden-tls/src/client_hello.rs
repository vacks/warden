use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Hard cap for the buffered ClientHello. TLS records are at most 16 KiB,
/// and a ClientHello normally fits in one or two records.
pub const MAX_CLIENT_HELLO_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub tls_version: Option<String>,
    pub cipher_suites: Vec<u16>,
    pub extension_types: Vec<u16>,
    pub supported_versions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub ech: bool,
    pub bytes: usize,
}

impl ClientHelloInfo {
    /// Empty ALPN is treated as HTTP/1.1-capable. A ClientHello that only
    /// offers non-HTTP ALPNs is relayed instead of intercepted.
    pub fn accepts_http(&self) -> bool {
        self.alpn.is_empty()
            || self
                .alpn
                .iter()
                .any(|value| value == "h2" || value == "http/1.1")
    }

    pub fn wants_h2(&self) -> bool {
        self.alpn.iter().any(|value| value == "h2")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    NeedMore,
    NotTls,
    Malformed(&'static str),
    TooLarge,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedMore => f.write_str("incomplete ClientHello"),
            Self::NotTls => f.write_str("first bytes are not a TLS handshake"),
            Self::Malformed(reason) => write!(f, "malformed ClientHello: {reason}"),
            Self::TooLarge => f.write_str("ClientHello exceeds the configured limit"),
        }
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, thiserror::Error)]
pub enum ReadClientHelloError {
    #[error("not a TLS ClientHello: {0}")]
    Parse(#[from] ParseError),
    #[error("client closed before sending a complete ClientHello")]
    Closed,
    #[error("read failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Reads exactly enough bytes to parse one ClientHello. The returned buffer
/// includes every byte that was consumed so the caller can replay it to rustls
/// (MITM) or to the origin (relay).
pub async fn read_client_hello<R>(
    stream: &mut R,
    max_bytes: usize,
) -> Result<(Vec<u8>, ClientHelloInfo), ReadClientHelloError>
where
    R: AsyncRead + Unpin,
{
    let limit = max_bytes.min(MAX_CLIENT_HELLO_BYTES);
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    loop {
        match parse_client_hello(&buffer) {
            Ok(info) => return Ok((buffer, info)),
            Err(ParseError::NeedMore) => {}
            Err(error) => return Err(error.into()),
        }

        if buffer.len() >= limit {
            return Err(ParseError::TooLarge.into());
        }

        let want = (limit - buffer.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..want]).await?;
        if read == 0 {
            return Err(ReadClientHelloError::Closed);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Parses the first handshake message in a TLS record stream. The stream may
/// contain a fragmented ClientHello across multiple records.
pub fn parse_client_hello(input: &[u8]) -> Result<ClientHelloInfo, ParseError> {
    if input.is_empty() {
        return Err(ParseError::NeedMore);
    }
    if input[0] != 0x16 {
        return Err(ParseError::NotTls);
    }

    let mut position = 0usize;
    let mut handshake = Vec::new();

    loop {
        if input.len() < position + 5 {
            return Err(ParseError::NeedMore);
        }
        if input[position] != 0x16 {
            return Err(ParseError::Malformed("non-handshake record in ClientHello"));
        }
        let record_len = u16::from_be_bytes([input[position + 3], input[position + 4]]) as usize;
        if record_len == 0 {
            return Err(ParseError::Malformed("empty TLS record"));
        }
        if input.len() < position + 5 + record_len {
            return Err(ParseError::NeedMore);
        }
        handshake.extend_from_slice(&input[position + 5..position + 5 + record_len]);
        position += 5 + record_len;

        if handshake.len() < 4 {
            continue;
        }
        if handshake[0] != 0x01 {
            return Err(ParseError::Malformed("first handshake is not ClientHello"));
        }
        let hello_len = u24(&handshake[1..4]) as usize;
        let total = 4 + hello_len;
        if handshake.len() < total {
            continue;
        }

        return parse_client_hello_body(&handshake[4..total], position);
    }
}

fn parse_client_hello_body(body: &[u8], consumed: usize) -> Result<ClientHelloInfo, ParseError> {
    let mut reader = Reader::new(body);

    reader.take(2)?; // legacy_version
    reader.take(32)?; // random

    let session_len = reader.u8()? as usize;
    reader.take(session_len)?;

    let suites_len = reader.u16()? as usize;
    let suite_bytes = reader.take(suites_len)?;
    if suites_len % 2 != 0 {
        return Err(ParseError::Malformed("odd cipher suite length"));
    }
    let mut cipher_suites = Vec::with_capacity(suites_len / 2);
    for pair in suite_bytes.chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }

    let compression_len = reader.u8()? as usize;
    reader.take(compression_len)?;

    let mut info = ClientHelloInfo {
        cipher_suites,
        bytes: consumed,
        ..ClientHelloInfo::default()
    };

    if reader.remaining() == 0 {
        info.tls_version = Some(fallback_tls_version(0x0303));
        return Ok(info);
    }

    let extensions_len = reader.u16()? as usize;
    let extensions = reader.take(extensions_len)?;
    let mut ext_reader = Reader::new(extensions);

    while ext_reader.remaining() >= 4 {
        let ext_type = ext_reader.u16()?;
        let ext_len = ext_reader.u16()? as usize;
        let data = ext_reader.take(ext_len)?;
        info.extension_types.push(ext_type);

        match ext_type {
            0 => parse_sni(data, &mut info)?,
            16 => parse_alpn(data, &mut info)?,
            13 => parse_u16_list(data, &mut info.signature_algorithms)?,
            43 => parse_supported_versions(data, &mut info)?,
            // A valid ECHClientHello extension is at least 8 bytes. Reject
            // tiny placeholders so a dummy extension cannot force relay mode.
            0xfe0d => info.ech = data.len() >= 8,
            _ => {}
        }
    }

    let version = info
        .supported_versions
        .iter()
        .copied()
        .filter(|version| !is_grease(*version))
        .max()
        .unwrap_or(0x0303);
    info.tls_version = Some(fallback_tls_version(version));

    Ok(info)
}

fn parse_sni(data: &[u8], info: &mut ClientHelloInfo) -> Result<(), ParseError> {
    let mut reader = Reader::new(data);
    let list_len = reader.u16()? as usize;
    let list = reader.take(list_len)?;
    let mut list_reader = Reader::new(list);

    while list_reader.remaining() >= 3 {
        let name_type = list_reader.u8()?;
        let name_len = list_reader.u16()? as usize;
        let name = list_reader.take(name_len)?;
        if name_type == 0 && info.server_name.is_none() {
            info.server_name = std::str::from_utf8(name).ok().map(str::to_owned);
        }
    }
    Ok(())
}

fn parse_alpn(data: &[u8], info: &mut ClientHelloInfo) -> Result<(), ParseError> {
    let mut reader = Reader::new(data);
    let list_len = reader.u16()? as usize;
    let list = reader.take(list_len)?;
    let mut list_reader = Reader::new(list);

    while list_reader.remaining() > 0 {
        let len = list_reader.u8()? as usize;
        let protocol = list_reader.take(len)?;
        if let Ok(value) = std::str::from_utf8(protocol) {
            info.alpn.push(value.to_owned());
        }
    }
    Ok(())
}

fn parse_supported_versions(data: &[u8], info: &mut ClientHelloInfo) -> Result<(), ParseError> {
    let mut reader = Reader::new(data);
    let len = reader.u8()? as usize;
    let values = reader.take(len)?;
    if len % 2 != 0 {
        return Err(ParseError::Malformed("odd supported_versions length"));
    }
    for pair in values.chunks_exact(2) {
        info.supported_versions
            .push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    Ok(())
}

fn parse_u16_list(data: &[u8], target: &mut Vec<u16>) -> Result<(), ParseError> {
    let mut reader = Reader::new(data);
    let len = reader.u16()? as usize;
    let values = reader.take(len)?;
    if len % 2 != 0 {
        return Err(ParseError::Malformed("odd u16 list length"));
    }
    for pair in values.chunks_exact(2) {
        target.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    Ok(())
}

/// RFC 8701 GREASE values look like 0x?a?a where both bytes are identical.
fn is_grease(version: u16) -> bool {
    let high = (version >> 8) as u8;
    let low = (version & 0xff) as u8;
    high == low && (low & 0x0f) == 0x0a
}

fn fallback_tls_version(version: u16) -> String {
    match version {
        0x0304 => "TLSv1.3".to_string(),
        0x0303 => "TLSv1.2".to_string(),
        0x0302 => "TLSv1.1".to_string(),
        0x0301 => "TLSv1.0".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn u24(bytes: &[u8]) -> u32 {
    (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2])
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(ParseError::Malformed("length overflow"))?;
        if end > self.data.len() {
            return Err(ParseError::Malformed("truncated ClientHello field"));
        }
        let slice = &self.data[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ParseError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
}

/// Normalizes an SNI/Host value: trims a trailing dot, lowercases ASCII and
/// converts IDNs to their ASCII (punycode) form.
pub fn normalize_sni(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() || value.len() > 253 {
        return None;
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return Some(value.to_string());
    }
    let ascii = idna::domain_to_ascii(value).ok()?;
    if ascii.is_empty() || ascii.len() > 253 {
        return None;
    }
    Some(ascii.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);

        let mut handshake = vec![0x01];
        let len = body.len() as u32;
        handshake.extend_from_slice(&len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn parses_sni_alpn_and_versions() {
        let name = b"example.com";
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);

        let mut alpn = Vec::new();
        let alpn_len = 1 + 2 + 1 + 8;
        alpn.extend_from_slice(&(alpn_len as u16).to_be_bytes());
        alpn.push(2);
        alpn.extend_from_slice(b"h2");
        alpn.push(8);
        alpn.extend_from_slice(b"http/1.1");

        let mut versions = vec![4];
        versions.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);

        let mut extensions = Vec::new();
        let sni_ext = ext(0, &sni);
        let alpn_ext = ext(16, &alpn);
        let versions_ext = ext(43, &versions);
        extensions.extend_from_slice(&sni_ext);
        extensions.extend_from_slice(&alpn_ext);
        extensions.extend_from_slice(&versions_ext);

        let record = hello_with_extensions(&extensions);
        let parsed = parse_client_hello(&record).expect("parse");
        assert_eq!(parsed.server_name.as_deref(), Some("example.com"));
        assert_eq!(parsed.alpn, vec!["h2", "http/1.1"]);
        assert_eq!(parsed.tls_version.as_deref(), Some("TLSv1.3"));
        assert!(parsed.accepts_http());
    }

    #[test]
    fn grease_versions_are_ignored() {
        let mut versions = vec![8];
        versions.extend_from_slice(&[0xba, 0xba, 0x1a, 0x1a, 0x03, 0x04, 0x03, 0x03]);
        let extensions = ext(43, &versions);
        let record = hello_with_extensions(&extensions);
        let parsed = parse_client_hello(&record).expect("parse");
        assert_eq!(parsed.tls_version.as_deref(), Some("TLSv1.3"));
    }

    #[test]
    fn fragmented_handshake_across_records() {
        let extensions = ext(0, &[0, 4, 0, 0, 1, b'a']);
        let record = hello_with_extensions(&extensions);
        let payload = &record[5..];
        let mut fragmented = Vec::new();
        for chunk in payload.chunks(3) {
            fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
            fragmented.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            fragmented.extend_from_slice(chunk);
        }
        let parsed = parse_client_hello(&fragmented).expect("parse fragmented");
        assert_eq!(parsed.server_name.as_deref(), Some("a"));
    }

    #[test]
    fn dummy_ech_extension_does_not_force_relay() {
        let extensions = ext(0xfe0d, &[0, 0, 0, 0]);
        let parsed = parse_client_hello(&hello_with_extensions(&extensions)).expect("parse");
        assert!(!parsed.ech);
    }

    #[test]
    fn plausible_ech_extension_is_detected() {
        let extensions = ext(0xfe0d, &[0, 0, 1, 0, 0, 0, 0, 1, 0]);
        let parsed = parse_client_hello(&hello_with_extensions(&extensions)).expect("parse");
        assert!(parsed.ech);
    }

    #[test]
    fn rejects_non_tls() {
        assert_eq!(
            parse_client_hello(b"GET / HTTP/1.1\r\n"),
            Err(ParseError::NotTls)
        );
    }

    #[test]
    fn normalizes_idn_and_case() {
        assert_eq!(
            normalize_sni("Example.COM.").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_sni("例子.测试").as_deref(),
            Some("xn--fsqu00a.xn--0zwm56d")
        );
        assert_eq!(normalize_sni("127.0.0.1").as_deref(), Some("127.0.0.1"));
    }
}
