//! Extracts the destination name from the first bytes of a connection, without decrypting it.

/// Largest prefix read before giving up; a ClientHello or request head never needs more.
pub const MAX_SNIFF: usize = 32 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Sniffed {
    NeedMore,
    Name(String),
    Invalid,
}

/// Server name of the TLS ClientHello at the start of `buf`, which may span several records.
pub fn sniff_tls(buf: &[u8]) -> Sniffed {
    const HANDSHAKE: u8 = 22;
    const CLIENT_HELLO: u8 = 1;
    let mut handshake = Vec::new();
    let mut pos = 0;
    loop {
        let Some(header) = buf.get(pos..pos + 5) else {
            return Sniffed::NeedMore;
        };
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] != HANDSHAKE || len == 0 {
            return Sniffed::Invalid;
        }
        let Some(fragment) = buf.get(pos + 5..pos + 5 + len) else {
            return Sniffed::NeedMore;
        };
        handshake.extend_from_slice(fragment);
        pos += 5 + len;

        if handshake.len() < 4 {
            continue;
        }
        if handshake[0] != CLIENT_HELLO {
            return Sniffed::Invalid;
        }
        let body_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        if let Some(body) = handshake.get(4..4 + body_len) {
            return client_hello_sni(body).map_or(Sniffed::Invalid, Sniffed::Name);
        }
    }
}

fn client_hello_sni(body: &[u8]) -> Option<String> {
    const SERVER_NAME: u16 = 0;
    const HOST_NAME: u8 = 0;
    let mut r = Reader(body);
    r.skip(2 + 32)?; // legacy_version, random
    let session_id = r.u8()?;
    r.skip(session_id as usize)?;
    let ciphers = r.u16()?;
    r.skip(ciphers as usize)?;
    let compression = r.u8()?;
    r.skip(compression as usize)?;
    let ext_len = r.u16()?;
    let mut exts = Reader(r.take(ext_len as usize)?);
    while let (Some(kind), Some(len)) = (exts.u16(), exts.u16()) {
        let data = exts.take(len as usize)?;
        if kind != SERVER_NAME {
            continue;
        }
        let mut list = Reader(data);
        let list_len = list.u16()?;
        let mut names = Reader(list.take(list_len as usize)?);
        while let Some(name_type) = names.u8() {
            let len = names.u16()?;
            let name = names.take(len as usize)?;
            if name_type == HOST_NAME {
                return hostname(name);
            }
        }
    }
    None
}

/// `Host` header of the HTTP/1 request head at the start of `buf`, without the port.
pub fn sniff_http(buf: &[u8]) -> Sniffed {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Sniffed::NeedMore;
    };
    let Ok(head) = std::str::from_utf8(&buf[..end]) else {
        return Sniffed::Invalid;
    };
    let host = head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case("host")
            .then(|| value.trim())
    });
    let host = host.map(|h| h.rsplit_once(':').map_or(h, |(name, _port)| name));
    host.and_then(|h| hostname(h.as_bytes()))
        .map_or(Sniffed::Invalid, Sniffed::Name)
}

fn hostname(name: &[u8]) -> Option<String> {
    let valid = !name.is_empty()
        && name.len() <= 253
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    valid.then(|| {
        String::from_utf8_lossy(name)
            .trim_end_matches('.')
            .to_ascii_lowercase()
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    fn len16(data: &[u8]) -> [u8; 2] {
        (data.len() as u16).to_be_bytes()
    }

    /// ClientHello handshake message (no record layer) with the given server name.
    pub fn client_hello_message(sni: &str) -> Vec<u8> {
        let mut names = vec![0];
        names.extend_from_slice(&len16(sni.as_bytes()));
        names.extend_from_slice(sni.as_bytes());
        let mut sni_ext = len16(&names).to_vec();
        sni_ext.extend_from_slice(&names);

        let mut exts = vec![0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]; // ec_point_formats first
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&len16(&sni_ext));
        exts.extend_from_slice(&sni_ext);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[32]);
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        body.extend_from_slice(&len16(&exts));
        body.extend_from_slice(&exts);

        let mut msg = vec![0x01];
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg
    }

    /// Wraps a handshake message in TLS records, cutting it at the given offsets.
    pub fn records(message: &[u8], cuts: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bounds = vec![0];
        bounds.extend_from_slice(cuts);
        bounds.push(message.len());
        for w in bounds.windows(2) {
            let fragment = &message[w[0]..w[1]];
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&len16(fragment));
            out.extend_from_slice(fragment);
        }
        out
    }

    pub fn client_hello(sni: &str) -> Vec<u8> {
        records(&client_hello_message(sni), &[])
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    fn name(s: &str) -> Sniffed {
        Sniffed::Name(s.into())
    }

    #[test]
    fn reads_sni_from_a_single_record() {
        assert_eq!(
            sniff_tls(&client_hello("WWW.Example.com")),
            name("www.example.com")
        );
    }

    #[test]
    fn needs_more_until_the_hello_is_complete() {
        let hello = client_hello("example.com");
        for cut in [0, 3, 5, 40, hello.len() - 1] {
            assert_eq!(sniff_tls(&hello[..cut]), Sniffed::NeedMore, "cut at {cut}");
        }
    }

    #[test]
    fn reassembles_a_hello_split_across_records() {
        let message = client_hello_message("example.com");
        let split = records(&message, &[2, 60]);
        assert_eq!(sniff_tls(&split), name("example.com"));
        assert_eq!(sniff_tls(&split[..split.len() - 1]), Sniffed::NeedMore);
    }

    #[test]
    fn rejects_non_tls_and_hellos_without_sni() {
        assert_eq!(sniff_tls(b"GET / HTTP/1.1\r\n"), Sniffed::Invalid);
        let mut message = client_hello_message("example.com");
        let at = message.len() - 20; // type of the trailing 20-byte server_name extension
        message[at] = 0x7F;
        assert_eq!(sniff_tls(&records(&message, &[])), Sniffed::Invalid);
    }

    #[test]
    fn rejects_bogus_names() {
        assert_eq!(sniff_tls(&client_hello("bad name")), Sniffed::Invalid);
        assert_eq!(sniff_tls(&client_hello("")), Sniffed::Invalid);
    }

    #[test]
    fn reads_http_host() {
        let req = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nhost: Example.COM:8080\r\n\r\n";
        assert_eq!(sniff_http(req), name("example.com"));
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: a.b\r\n"),
            Sniffed::NeedMore
        );
        assert_eq!(sniff_http(b"GET / HTTP/1.1\r\n\r\n"), Sniffed::Invalid);
        assert_eq!(
            sniff_http(b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"),
            Sniffed::Invalid
        );
    }
}
