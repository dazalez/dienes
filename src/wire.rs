//! Minimal handling of the DNS wire format (RFC 1035) for the hot path.
//!
//! Only what is strictly needed is parsed (header, question, record boundaries) so that
//! cached answers can be served by copying bytes, without decoding the whole message.

use std::net::Ipv4Addr;
use std::ops::Range;

pub const HEADER_LEN: usize = 12;
/// Maximum cache key length: name (≤255) + type (2) + class (2).
pub const MAX_KEY_LEN: usize = 259;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

/// UDP payload size advertised in EDNS (DNS Flag Day 2020 recommendation).
pub const EDNS_PAYLOAD: u16 = 1232;
const MIN_UDP_PAYLOAD: usize = 512;

/// Clean OPT record (no options, no DO bit) that replaces the upstream one.
const OPT_RR: [u8; 11] = [
    0x00, // root name
    0x00,
    0x29, // type OPT
    (EDNS_PAYLOAD >> 8) as u8,
    EDNS_PAYLOAD as u8, // class = UDP payload
    0x00,
    0x00,
    0x00,
    0x00, // extended rcode, version, flags
    0x00,
    0x00, // rdlength
];

/// Canary name Firefox uses to decide whether to disable its built-in DoH.
const CANARY_NAME: &[u8] = b"\x13use-application-dns\x03net\x00";

#[inline]
fn be16(msg: &[u8], pos: usize) -> u16 {
    u16::from_be_bytes([msg[pos], msg[pos + 1]])
}

#[inline]
fn be32(msg: &[u8], pos: usize) -> u32 {
    u32::from_be_bytes([msg[pos], msg[pos + 1], msg[pos + 2], msg[pos + 3]])
}

#[inline]
pub fn rcode(msg: &[u8]) -> u8 {
    msg[3] & 0x0F
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Short,
    NotQuery,
    Opcode,
    /// Also covers queries with zero or several questions.
    Malformed,
}

#[derive(Debug)]
pub struct Query<'a> {
    pub msg: &'a [u8],
    pub question_end: usize,
    pub udp_limit: usize,
}

impl<'a> Query<'a> {
    pub fn question(&self) -> &'a [u8] {
        &self.msg[HEADER_LEN..self.question_end]
    }

    /// The question with its name lowercased; type and class are left as they are.
    pub fn key<'b>(&self, buf: &'b mut [u8; MAX_KEY_LEN]) -> &'b [u8] {
        let q = self.question();
        let name_len = q.len() - 4;
        for (dst, src) in buf.iter_mut().zip(&q[..name_len]) {
            // Label length bytes are < 64 and are left untouched.
            *dst = src.to_ascii_lowercase();
        }
        buf[name_len..q.len()].copy_from_slice(&q[name_len..]);
        &buf[..q.len()]
    }
}

pub fn is_canary(key: &[u8]) -> bool {
    key.len() == CANARY_NAME.len() + 4 && &key[..CANARY_NAME.len()] == CANARY_NAME
}

pub fn parse_query(msg: &[u8]) -> Result<Query<'_>, ParseError> {
    if msg.len() < HEADER_LEN {
        return Err(ParseError::Short);
    }
    if msg[2] & 0x80 != 0 {
        return Err(ParseError::NotQuery);
    }
    if (msg[2] >> 3) & 0x0F != 0 {
        return Err(ParseError::Opcode);
    }
    if be16(msg, 4) != 1 {
        return Err(ParseError::Malformed);
    }

    let mut pos = HEADER_LEN;
    let mut name_len = 0usize;
    loop {
        let len = *msg.get(pos).ok_or(ParseError::Malformed)? as usize;
        if len & 0xC0 != 0 {
            return Err(ParseError::Malformed);
        }
        name_len += len + 1;
        if name_len > 255 {
            return Err(ParseError::Malformed);
        }
        pos += 1 + len;
        if len == 0 {
            break;
        }
    }
    let question_end = pos + 4;
    if question_end > msg.len() {
        return Err(ParseError::Malformed);
    }

    let mut udp_limit = MIN_UDP_PAYLOAD;
    let records = be16(msg, 6) as usize + be16(msg, 8) as usize + be16(msg, 10) as usize;
    let mut pos = question_end;
    for _ in 0..records {
        let Some(rec) = read_record(msg, pos) else {
            break;
        };
        if rec.rtype == TYPE_OPT {
            // In an OPT record the class field carries the UDP payload size (RFC 6891).
            udp_limit = (be16(msg, rec.ttl_offset - 2) as usize).max(MIN_UDP_PAYLOAD);
        }
        pos = rec.end;
    }

    Ok(Query {
        msg,
        question_end,
        udp_limit,
    })
}

fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xC0 {
            0x00 if len == 0 => return Some(pos + 1),
            0x00 => pos += 1 + len,
            0xC0 => {
                msg.get(pos + 1)?;
                return Some(pos + 2);
            }
            _ => return None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

#[derive(Debug, Clone)]
pub struct RecordInfo {
    pub section: Section,
    pub rtype: u16,
    pub ttl: u32,
    pub ttl_offset: usize,
    pub start: usize,
    pub rdata: Range<usize>,
    pub end: usize,
}

fn read_record(msg: &[u8], start: usize) -> Option<RecordInfo> {
    let pos = skip_name(msg, start)?;
    if pos + 10 > msg.len() {
        return None;
    }
    let rdlen = be16(msg, pos + 8) as usize;
    let rdata = pos + 10..pos + 10 + rdlen;
    if rdata.end > msg.len() {
        return None;
    }
    Some(RecordInfo {
        section: Section::Answer,
        rtype: be16(msg, pos),
        ttl: be32(msg, pos + 4),
        ttl_offset: pos + 4,
        start,
        end: rdata.end,
        rdata,
    })
}

#[derive(Debug)]
pub struct ResponseInfo {
    pub rcode: u8,
    pub question_end: usize,
    pub records: Vec<RecordInfo>,
    pub end: usize,
}

pub fn parse_response(msg: &[u8]) -> Option<ResponseInfo> {
    if msg.len() < HEADER_LEN || msg[2] & 0x80 == 0 {
        return None;
    }
    let mut pos = HEADER_LEN;
    for _ in 0..be16(msg, 4) {
        pos = skip_name(msg, pos)? + 4;
        if pos > msg.len() {
            return None;
        }
    }
    let question_end = pos;

    let sections = [
        (Section::Answer, be16(msg, 6)),
        (Section::Authority, be16(msg, 8)),
        (Section::Additional, be16(msg, 10)),
    ];
    let total = sections.iter().map(|(_, n)| *n as usize).sum();
    let mut records = Vec::with_capacity(total);
    for (section, count) in sections {
        for _ in 0..count {
            let mut rec = read_record(msg, pos)?;
            rec.section = section;
            pos = rec.end;
            records.push(rec);
        }
    }
    Some(ResponseInfo {
        rcode: rcode(msg),
        question_end,
        records,
        end: pos,
    })
}

pub fn question_matches(msg: &[u8], info: &ResponseInfo, key: &[u8]) -> bool {
    if be16(msg, 4) != 1 || info.question_end - HEADER_LEN != key.len() {
        return false;
    }
    let q = &msg[HEADER_LEN..info.question_end];
    let name_len = key.len() - 4;
    q[..name_len].eq_ignore_ascii_case(&key[..name_len]) && q[name_len..] == key[name_len..]
}

/// Replaces the upstream OPT record, which over DoH often carries padding, with a clean one.
/// Gives up unless the OPT is the last record: cutting it out of the middle would shift the
/// targets of later compression pointers.
pub fn normalize_edns(msg: &[u8]) -> Option<Vec<u8>> {
    let info = parse_response(msg)?;
    let mut opts = info.records.iter().filter(|r| r.rtype == TYPE_OPT);
    let (cut, arcount_delta) = match (opts.next(), opts.next()) {
        (None, _) => (info.end, 1u16),
        (Some(opt), None) if opt.end == info.end => (opt.start, 0),
        _ => return None,
    };
    let mut out = Vec::with_capacity(cut + OPT_RR.len());
    out.extend_from_slice(&msg[..cut]);
    out.extend_from_slice(&OPT_RR);
    let arcount = be16(&out, 10).checked_add(arcount_delta)?;
    out[10..12].copy_from_slice(&arcount.to_be_bytes());
    Some(out)
}

/// ID 0, as RFC 8484 recommends for cache friendliness.
pub fn upstream_query(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + key.len() + OPT_RR.len());
    out.extend_from_slice(&[0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    out.extend_from_slice(key);
    out.extend_from_slice(&OPT_RR);
    out
}

pub fn error_response(req: &[u8], question: Option<&[u8]>, rcode: u8) -> Vec<u8> {
    let question = question.unwrap_or_default();
    let mut out = Vec::with_capacity(HEADER_LEN + question.len());
    out.extend_from_slice(&req[0..2]);
    out.push(0x80 | (req[2] & 0x79)); // QR + client's opcode and RD
    out.push(0x80 | (rcode & 0x0F)); // RA + rcode
    out.extend_from_slice(&[0, u8::from(!question.is_empty()), 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(question);
    out
}

pub fn truncated(resp: &[u8], question: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + question.len());
    out.extend_from_slice(&resp[0..4]);
    out[2] |= 0x02;
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(question);
    out
}

pub fn key_qtype(key: &[u8]) -> u16 {
    be16(key, key.len() - 4)
}

pub fn key_with_qtype(key: &[u8], qtype: u16) -> Box<[u8]> {
    let mut out = key.to_vec();
    let at = out.len() - 4;
    out[at..at + 2].copy_from_slice(&qtype.to_be_bytes());
    out.into()
}

/// Dotted name of a key, without the trailing dot, as it appears in SNI and `Host`.
pub fn key_name(key: &[u8]) -> String {
    let mut name = String::with_capacity(key.len());
    let mut pos = 0;
    while let Some(&len) = key.get(pos).filter(|&&len| len != 0) {
        if !name.is_empty() {
            name.push('.');
        }
        let len = len as usize;
        name.extend(key[pos + 1..pos + 1 + len].iter().map(|&b| char::from(b)));
        pos += 1 + len;
    }
    name
}

pub fn a_addresses(msg: &[u8], info: &ResponseInfo) -> Vec<Ipv4Addr> {
    answers(info).filter_map(|r| a_address(msg, r)).collect()
}

pub fn a_address(msg: &[u8], rec: &RecordInfo) -> Option<Ipv4Addr> {
    let rdata: [u8; 4] = msg[rec.rdata.clone()].try_into().ok()?;
    (rec.rtype == TYPE_A).then(|| Ipv4Addr::from(rdata))
}

/// Targets of the CNAME records in the answer, lowercase and without the trailing dot.
pub fn cname_targets(msg: &[u8], info: &ResponseInfo) -> Vec<String> {
    let mut buf = Vec::new();
    answers(info)
        .filter(|r| r.rtype == TYPE_CNAME)
        .filter_map(|r| {
            buf.clear();
            expand_name(msg, r.rdata.start, &mut buf)?;
            let mut name = key_name(&buf);
            name.make_ascii_lowercase();
            Some(name)
        })
        .collect()
}

fn answers(info: &ResponseInfo) -> impl Iterator<Item = &RecordInfo> {
    info.records.iter().filter(|r| r.section == Section::Answer)
}

/// Appends the fully expanded name at `pos`, following compression pointers.
fn expand_name(msg: &[u8], mut pos: usize, out: &mut Vec<u8>) -> Option<()> {
    let start = out.len();
    for _ in 0..128 {
        let len = *msg.get(pos)? as usize;
        match len & 0xC0 {
            0x00 if len == 0 => {
                out.push(0);
                return (out.len() - start <= 255).then_some(());
            }
            0x00 => {
                out.extend_from_slice(msg.get(pos..pos + 1 + len)?);
                pos += 1 + len;
            }
            0xC0 => pos = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize,
            _ => return None,
        }
    }
    None
}

/// Keeps only the answers accepted by `keep` and drops the other sections. Names are written
/// uncompressed, because a dropped record may hold the target of a later compression pointer.
/// Gives up on record types whose data could contain other compressed names.
pub fn filter_answers(
    msg: &[u8],
    info: &ResponseInfo,
    keep: impl Fn(&RecordInfo) -> bool,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(msg.len() * 2);
    out.extend_from_slice(&msg[..info.question_end]);
    let mut kept = 0u16;
    for rec in answers(info).filter(|r| keep(r)) {
        expand_name(msg, rec.start, &mut out)?;
        let fixed = rec.ttl_offset - 4;
        out.extend_from_slice(&msg[fixed..fixed + 8]);
        match rec.rtype {
            TYPE_A | TYPE_AAAA => {
                out.extend_from_slice(&(rec.rdata.len() as u16).to_be_bytes());
                out.extend_from_slice(&msg[rec.rdata.clone()]);
            }
            TYPE_CNAME => {
                let len_at = out.len();
                out.extend_from_slice(&[0, 0]);
                expand_name(msg, rec.rdata.start, &mut out)?;
                let len = (out.len() - len_at - 2) as u16;
                out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
            }
            _ => return None,
        }
        kept += 1;
    }
    out.extend_from_slice(&OPT_RR);
    set_counts(&mut out, kept, 0, 1);
    out[3] &= !0x20; // the data was altered, so it can no longer be flagged as authenticated (AD)
    Some(out)
}

/// One A record per address in `ips`, owned by the question name.
pub fn a_records_response(msg: &[u8], info: &ResponseInfo, ips: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    let mut out = rewritten_header(msg, info, ips.len() as u16);
    for ip in ips {
        out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&[0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out.extend_from_slice(&OPT_RR);
    out
}

pub fn nodata_response(msg: &[u8], info: &ResponseInfo) -> Vec<u8> {
    let mut out = rewritten_header(msg, info, 0);
    out.extend_from_slice(&OPT_RR);
    out
}

fn rewritten_header(msg: &[u8], info: &ResponseInfo, answers: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(info.question_end + 32);
    out.extend_from_slice(&msg[..info.question_end]);
    out[3] &= !0x2F; // NOERROR, and no AD bit on synthesized data
    set_counts(&mut out, answers, 0, 1);
    out
}

fn set_counts(msg: &mut [u8], answers: u16, authorities: u16, additionals: u16) {
    msg[6..8].copy_from_slice(&answers.to_be_bytes());
    msg[8..10].copy_from_slice(&authorities.to_be_bytes());
    msg[10..12].copy_from_slice(&additionals.to_be_bytes());
}

#[cfg(test)]
pub(crate) mod testutil {
    pub fn query(id: u16, name: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns.is_some())]);
        out.extend_from_slice(&encode_name(name));
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        if let Some(size) = edns {
            out.extend_from_slice(&[0, 0, 41]);
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        out
    }

    pub fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    pub fn a_response(name: &str, ips: &[[u8; 4]], ttl: u32) -> Vec<u8> {
        let mut out = vec![0, 0, 0x81, 0x80, 0, 1];
        out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&encode_name(name));
        out.extend_from_slice(&[0, 1, 0, 1]);
        for ip in ips {
            out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&[0, 4]);
            out.extend_from_slice(ip);
        }
        // OPT with an 8-byte padding option (code 12).
        out.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 12, 0, 12, 0, 8]);
        out.extend_from_slice(&[0; 8]);
        out
    }

    /// `name` CNAME `target`, then A records owned by `target` (compressed against the CNAME data).
    pub fn cname_response(name: &str, target: &str, ips: &[[u8; 4]]) -> Vec<u8> {
        let mut out = vec![0, 0, 0x81, 0xA0, 0, 1];
        out.extend_from_slice(&(1 + ips.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&encode_name(name));
        out.extend_from_slice(&[0, 1, 0, 1]);
        out.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 1, 0x2C]);
        let target = encode_name(target);
        out.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let target_at = out.len() as u16;
        out.extend_from_slice(&target);
        for ip in ips {
            out.extend_from_slice(&(0xC000 | target_at).to_be_bytes());
            out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4]);
            out.extend_from_slice(ip);
        }
        out.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
        out
    }

    pub fn nxdomain_response(name: &str, soa_ttl: u32, minimum: u32) -> Vec<u8> {
        let mut out = vec![0, 0, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0];
        out.extend_from_slice(&encode_name(name));
        out.extend_from_slice(&[0, 1, 0, 1]);
        out.extend_from_slice(&[0, 0, 6, 0, 1]); // root SOA
        out.extend_from_slice(&soa_ttl.to_be_bytes());
        let mut rdata = vec![0, 0]; // root mname and rname
        for v in [1u32, 2, 3, 4, minimum] {
            rdata.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn parses_simple_query() {
        let msg = query(0xBEEF, "Example.COM", 1, None);
        let q = parse_query(&msg).unwrap();
        assert_eq!(q.question_end, msg.len());
        assert_eq!(q.udp_limit, 512);
        let mut buf = [0u8; MAX_KEY_LEN];
        assert_eq!(
            q.key(&mut buf),
            &[encode_name("example.com"), vec![0, 1, 0, 1]].concat()[..]
        );
    }

    #[test]
    fn key_does_not_lowercase_qtype() {
        // Type 65 (HTTPS) = 0x0041 = ASCII 'A': must not become 'a'.
        let msg = query(1, "a.b", 65, None);
        let q = parse_query(&msg).unwrap();
        let mut buf = [0u8; MAX_KEY_LEN];
        let key = q.key(&mut buf);
        assert_eq!(&key[key.len() - 4..], &[0, 65, 0, 1]);
    }

    #[test]
    fn reads_client_edns_payload() {
        let msg = query(1, "example.com", 1, Some(4096));
        assert_eq!(parse_query(&msg).unwrap().udp_limit, 4096);
        let msg = query(1, "example.com", 1, Some(100));
        assert_eq!(parse_query(&msg).unwrap().udp_limit, 512);
    }

    #[test]
    fn rejects_bad_queries() {
        assert_eq!(parse_query(&[0; 5]).unwrap_err(), ParseError::Short);
        let mut msg = query(1, "a.b", 1, None);
        msg[2] |= 0x80;
        assert_eq!(parse_query(&msg).unwrap_err(), ParseError::NotQuery);
        let mut msg = query(1, "a.b", 1, None);
        msg[2] |= 0x10; // opcode 2
        assert_eq!(parse_query(&msg).unwrap_err(), ParseError::Opcode);
        let mut msg = query(1, "a.b", 1, None);
        msg[5] = 2;
        assert_eq!(parse_query(&msg).unwrap_err(), ParseError::Malformed);
        let msg = query(1, "a.b", 1, None);
        assert_eq!(
            parse_query(&msg[..msg.len() - 2]).unwrap_err(),
            ParseError::Malformed
        );
        let mut msg = query(1, "a.b", 1, None);
        msg[12] = 0xC0; // compression pointer in the question
        assert_eq!(parse_query(&msg).unwrap_err(), ParseError::Malformed);
    }

    #[test]
    fn detects_canary() {
        let msg = query(1, "USE-application-dns.net", 28, None);
        let q = parse_query(&msg).unwrap();
        let mut buf = [0u8; MAX_KEY_LEN];
        assert!(is_canary(q.key(&mut buf)));
        let msg = query(1, "application-dns.net", 1, None);
        let q = parse_query(&msg).unwrap();
        assert!(!is_canary(q.key(&mut buf)));
    }

    #[test]
    fn parses_response_records() {
        let msg = a_response("example.com", &[[1, 2, 3, 4], [5, 6, 7, 8]], 300);
        let info = parse_response(&msg).unwrap();
        assert_eq!(info.rcode, RCODE_NOERROR);
        assert_eq!(info.records.len(), 3);
        assert_eq!(info.records[0].ttl, 300);
        assert_eq!(&msg[info.records[1].rdata.clone()], &[5, 6, 7, 8]);
        assert_eq!(info.records[2].rtype, TYPE_OPT);
        assert_eq!(info.records[2].section, Section::Additional);
        assert_eq!(info.end, msg.len());
    }

    #[test]
    fn normalize_replaces_padded_opt() {
        let msg = a_response("example.com", &[[1, 2, 3, 4]], 300);
        let out = normalize_edns(&msg).unwrap();
        assert_eq!(out.len(), msg.len() - 12); // the padding option (4 + 8 bytes) is removed
        assert!(out.ends_with(&OPT_RR));
        let info = parse_response(&out).unwrap();
        assert_eq!(info.records.len(), 2);
    }

    #[test]
    fn normalize_adds_opt_when_missing() {
        let msg = nxdomain_response("nope.example", 900, 60);
        let out = normalize_edns(&msg).unwrap();
        assert_eq!(be16(&out, 10), 1);
        assert_eq!(parse_response(&out).unwrap().records.len(), 2);
    }

    #[test]
    fn question_match_is_case_insensitive() {
        let msg = a_response("ExAmple.com", &[[1, 2, 3, 4]], 300);
        let info = parse_response(&msg).unwrap();
        let key = [encode_name("example.com"), vec![0, 1, 0, 1]].concat();
        assert!(question_matches(&msg, &info, &key));
        let other = [encode_name("example.org"), vec![0, 1, 0, 1]].concat();
        assert!(!question_matches(&msg, &info, &other));
    }

    #[test]
    fn builds_error_and_truncated_responses() {
        let req = query(0x1234, "a.b", 1, None);
        let q = parse_query(&req).unwrap();
        let resp = error_response(&req, Some(q.question()), RCODE_NXDOMAIN);
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2], 0x81); // QR + RD
        assert_eq!(rcode(&resp), RCODE_NXDOMAIN);
        assert!(resp.ends_with(q.question()));

        let big = a_response("a.b", &[[1, 1, 1, 1]], 60);
        let tc = truncated(&big, q.question());
        assert_eq!(tc[2] & 0x02, 0x02);
        assert_eq!(&tc[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn key_helpers() {
        let key = [encode_name("www.Example.com"), vec![0, 65, 0, 1]].concat();
        assert_eq!(key_qtype(&key), TYPE_HTTPS);
        assert_eq!(key_qtype(&key_with_qtype(&key, TYPE_A)), TYPE_A);
        assert_eq!(key_name(&key), "www.Example.com");
        assert_eq!(key_name(&[0, 0, 1, 0, 1]), "");
    }

    #[test]
    fn extracts_a_addresses() {
        let msg = cname_response(
            "www.example.com",
            "cdn.example.net",
            &[[1, 2, 3, 4], [5, 6, 7, 8]],
        );
        let info = parse_response(&msg).unwrap();
        assert_eq!(
            a_addresses(&msg, &info),
            [Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)]
        );
    }

    #[test]
    fn filtering_keeps_names_valid() {
        let msg = cname_response(
            "www.example.com",
            "cdn.example.net",
            &[[1, 2, 3, 4], [5, 6, 7, 8]],
        );
        let info = parse_response(&msg).unwrap();
        let out = filter_answers(&msg, &info, |r| {
            a_address(&msg, r) != Some(Ipv4Addr::new(1, 2, 3, 4))
        })
        .unwrap();

        let out_info = parse_response(&out).unwrap();
        assert_eq!(a_addresses(&out, &out_info), [Ipv4Addr::new(5, 6, 7, 8)]);
        assert_eq!(out[3] & 0x20, 0);
        let cname = &out_info.records[0];
        let a = &out_info.records[1];
        let mut target = Vec::new();
        expand_name(&out, cname.rdata.start, &mut target).unwrap();
        assert_eq!(target, encode_name("cdn.example.net"));
        let mut owner = Vec::new();
        expand_name(&out, a.start, &mut owner).unwrap();
        assert_eq!(owner, encode_name("cdn.example.net"));
        assert_eq!(out_info.records[2].rtype, TYPE_OPT);
    }

    #[test]
    fn filtering_gives_up_on_unknown_types() {
        let mut msg = a_response("example.com", &[[1, 2, 3, 4]], 60);
        let info = parse_response(&msg).unwrap();
        let at = info.records[0].ttl_offset - 4;
        msg[at..at + 2].copy_from_slice(&15u16.to_be_bytes()); // MX
        let info = parse_response(&msg).unwrap();
        assert!(filter_answers(&msg, &info, |_| true).is_none());
    }

    #[test]
    fn expand_name_rejects_pointer_loops() {
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(&[0xC0, 12]);
        assert!(expand_name(&msg, 12, &mut Vec::new()).is_none());
    }

    #[test]
    fn builds_redirect_and_nodata() {
        let msg = cname_response("www.example.com", "cdn.example.net", &[[1, 2, 3, 4]]);
        let info = parse_response(&msg).unwrap();

        let ips = [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)];
        let redirect = a_records_response(&msg, &info, &ips, 60);
        let r = parse_response(&redirect).unwrap();
        assert_eq!(a_addresses(&redirect, &r), ips);
        assert!(
            r.records
                .iter()
                .filter(|r| r.rtype == TYPE_A)
                .all(|r| r.ttl == 60)
        );
        assert_eq!(redirect[3] & 0x20, 0);

        let nodata = nodata_response(&msg, &info);
        let n = parse_response(&nodata).unwrap();
        assert_eq!(n.rcode, RCODE_NOERROR);
        assert_eq!(n.records.len(), 1);
        assert_eq!(n.records[0].rtype, TYPE_OPT);
    }

    #[test]
    fn reads_cname_targets() {
        let msg = cname_response("www.example.com", "CDN.Example.NET", &[[1, 2, 3, 4]]);
        let info = parse_response(&msg).unwrap();
        assert_eq!(cname_targets(&msg, &info), ["cdn.example.net"]);
        let msg = a_response("example.com", &[[1, 2, 3, 4]], 60);
        assert!(cname_targets(&msg, &parse_response(&msg).unwrap()).is_empty());
    }

    #[test]
    fn upstream_query_is_valid() {
        let key = [encode_name("example.com"), vec![0, 1, 0, 1]].concat();
        let msg = upstream_query(&key);
        let q = parse_query(&msg).unwrap();
        assert_eq!(q.udp_limit, EDNS_PAYLOAD as usize);
        assert_eq!(q.question(), &key[..]);
    }
}
