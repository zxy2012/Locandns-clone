use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;

pub fn qtype_name(q: u16) -> String {
    match q {
        1 => "A".into(),
        28 => "AAAA".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        5 => "CNAME".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        33 => "SRV".into(),
        _ => q.to_string(),
    }
}

/// Returns (qname_lowercase, qtype, qclass, question_end_offset).
pub fn parse_question(data: &[u8]) -> Option<(String, u16, u16, usize)> {
    if data.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]);
    if qd < 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        if pos >= data.len() {
            return None;
        }
        let ln = data[pos] as usize;
        if ln == 0 {
            pos += 1;
            break;
        }
        if ln & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if pos + ln > data.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&data[pos..pos + ln]).into_owned());
        pos += ln;
    }
    if pos + 4 > data.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
    let qclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
    Some((labels.join(".").to_lowercase(), qtype, qclass, pos + 4))
}

pub fn build_empty_response(query: &[u8], qend: usize, rcode: u16) -> Vec<u8> {
    let tid = u16::from_be_bytes([query[0], query[1]]);
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let rflags = 0x8000 | (flags & 0x0100) | 0x0080 | rcode;
    let mut out = Vec::with_capacity(qend);
    for v in [tid, rflags, 1, 0, 0, 0] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&query[12..qend]);
    out
}

pub fn build_answer_ip(query: &[u8], qend: usize, qtype: u16, ip: &str, ttl: u32) -> Option<Vec<u8>> {
    let tid = u16::from_be_bytes([query[0], query[1]]);
    let rdata: Vec<u8> = if qtype == QTYPE_AAAA {
        ip.parse::<Ipv6Addr>().ok()?.octets().to_vec()
    } else {
        ip.parse::<Ipv4Addr>().ok()?.octets().to_vec()
    };
    let mut out = Vec::new();
    for v in [tid, 0x8180u16, 1, 1, 0, 0] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&query[12..qend]);
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    Some(out)
}

fn skip_name(resp: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let ln = *resp.get(pos)? as usize;
        if ln & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        if ln == 0 {
            return Some(pos + 1);
        }
        pos += ln + 1;
    }
}

pub struct ResponseInfo {
    pub rcode: Option<u16>,
    pub ancount: u16,
    pub ips: Vec<IpAddr>,
    pub soa_ttl: Option<u32>,
}

pub fn parse_response(resp: &[u8]) -> ResponseInfo {
    let mut out = ResponseInfo { rcode: None, ancount: 0, ips: Vec::new(), soa_ttl: None };
    let parse = |resp: &[u8], out: &mut ResponseInfo| -> Option<()> {
        if resp.len() < 12 {
            return None;
        }
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        out.rcode = Some(flags & 0xF);
        let an = u16::from_be_bytes([resp[6], resp[7]]);
        let ns = u16::from_be_bytes([resp[8], resp[9]]);
        let ar = u16::from_be_bytes([resp[10], resp[11]]);
        out.ancount = an;
        let mut pos = parse_question(resp)?.3;
        for (section, count) in [("an", an), ("ns", ns), ("ar", ar)] {
            for _ in 0..count {
                pos = skip_name(resp, pos)?;
                if pos + 10 > resp.len() {
                    return None;
                }
                let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
                let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
                let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
                let rdata = resp.get(pos + 10..pos + 10 + rdlen)?;
                if section == "an" && rtype == QTYPE_A && rdlen == 4 {
                    out.ips.push(IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]]));
                } else if section == "an" && rtype == QTYPE_AAAA && rdlen == 16 {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(rdata);
                    out.ips.push(IpAddr::from(b));
                } else if section == "ns" && rtype == 6 && rdlen >= 4 {
                    let minimum = u32::from_be_bytes([
                        rdata[rdlen - 4],
                        rdata[rdlen - 3],
                        rdata[rdlen - 2],
                        rdata[rdlen - 1],
                    ]);
                    out.soa_ttl = Some(ttl.min(minimum));
                }
                pos += 10 + rdlen;
            }
        }
        Some(())
    };
    let _ = parse(resp, &mut out);
    out
}

pub fn negative_ttl(resp: &[u8]) -> Option<u32> {
    let info = parse_response(resp);
    if info.rcode == Some(3) || (info.rcode == Some(0) && info.ancount == 0) {
        let ttl = info.soa_ttl.unwrap_or(60);
        return Some(ttl.clamp(1, 3600));
    }
    None
}

pub fn min_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < 12 {
        return None;
    }
    let an = u16::from_be_bytes([resp[6], resp[7]]);
    let mut pos = parse_question(resp)?.3;
    let mut ttl_min: Option<u32> = None;
    for _ in 0..an {
        pos = skip_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        ttl_min = Some(ttl_min.map_or(ttl, |m| m.min(ttl)));
        pos += 10 + rdlen;
    }
    ttl_min
}

pub fn ancount(resp: &[u8]) -> u16 {
    if resp.len() < 8 {
        return 0;
    }
    u16::from_be_bytes([resp[6], resp[7]])
}
