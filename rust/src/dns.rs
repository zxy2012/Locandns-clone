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

/// Build an EDNS Client Subnet option (RFC 7871) for a subnet string like
/// "2409:8a30::/32" or "203.0.113.0/24". Returns None for empty/invalid input.
pub fn ecs_option(subnet: &str) -> Option<Vec<u8>> {
    let subnet = subnet.trim();
    if subnet.is_empty() {
        return None;
    }
    let (ip_s, prefix) = match subnet.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().ok()?),
        None => (subnet, u32::MAX),
    };
    let ip: IpAddr = ip_s.parse().ok()?;
    let (family, max_prefix, bytes): (u16, u32, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, 32, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, 128, v6.octets().to_vec()),
    };
    let prefix = if prefix == u32::MAX { max_prefix } else { prefix.min(max_prefix) };
    let nbytes = ((prefix + 7) / 8) as usize;
    let mut addr = bytes[..nbytes].to_vec();
    if prefix % 8 != 0 && nbytes > 0 {
        let keep = (prefix % 8) as u8;
        addr[nbytes - 1] &= 0xFFu8 << (8 - keep);
    }
    let mut opt = Vec::with_capacity(4 + 4 + addr.len());
    opt.extend_from_slice(&8u16.to_be_bytes()); // ECS option code
    opt.extend_from_slice(&((4 + addr.len()) as u16).to_be_bytes());
    opt.extend_from_slice(&family.to_be_bytes());
    opt.push(prefix as u8);
    opt.push(0); // scope prefix
    opt.extend_from_slice(&addr);
    Some(opt)
}

/// Append an ECS option to a DNS query: merges into an existing OPT record
/// when present, otherwise adds one and bumps ARCOUNT.
pub fn append_ecs(packet: &[u8], subnet: &str) -> Vec<u8> {
    let Some(opt) = ecs_option(subnet) else { return packet.to_vec() };
    let Some((_, _, _, qend)) = parse_question(packet) else { return packet.to_vec() };
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let _ = qd;
    // Walk records to find an existing OPT (type 41) in the additional section.
    let mut pos = qend;
    let total = an + ns + ar;
    for i in 0..total {
        let Some(name_end) = skip_name(packet, pos) else { break };
        if name_end + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[name_end], packet[name_end + 1]]);
        let rdlen = u16::from_be_bytes([packet[name_end + 8], packet[name_end + 9]]) as usize;
        let rdata_start = name_end + 10;
        if i >= an + ns && rtype == 41 {
            // Append the option to this OPT record's RDATA.
            let mut out = packet[..name_end + 8].to_vec();
            out.extend_from_slice(&((rdlen + opt.len()) as u16).to_be_bytes());
            out.extend_from_slice(&packet[rdata_start..rdata_start + rdlen]);
            out.extend_from_slice(&opt);
            out.extend_from_slice(&packet[rdata_start + rdlen..]);
            return out;
        }
        pos = rdata_start + rdlen;
    }
    // No OPT: append one.
    let mut out = packet.to_vec();
    out.extend_from_slice(&[0]); // root name
    out.extend_from_slice(&41u16.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&0u32.to_be_bytes()); // extended rcode/version/flags
    out.extend_from_slice(&(opt.len() as u16).to_be_bytes());
    out.extend_from_slice(&opt);
    let new_ar = (ar as u16).saturating_add(1);
    out[10..12].copy_from_slice(&new_ar.to_be_bytes());
    out
}

/// Cache TTL after applying the configured minimum-TTL floor and caps.
pub fn effective_cache_ttl(raw_ttl: u32, min_ttl: u32, max_ttl: u32) -> u32 {
    raw_ttl.max(min_ttl.min(300)).min(max_ttl.max(1))
}

/// Negative-cache TTL with the same floor, capped at 3600s.
pub fn effective_negative_ttl(raw_ttl: u32, min_ttl: u32) -> u32 {
    raw_ttl.max(min_ttl.min(300)).clamp(1, 3600)
}

pub fn ancount(resp: &[u8]) -> u16 {
    if resp.len() < 8 {
        return 0;
    }
    u16::from_be_bytes([resp[6], resp[7]])
}

/// Find the EDNS OPT record, returning (UDP payload size, DNSSEC OK bit).
pub fn edns_opt(packet: &[u8]) -> Option<(u16, bool)> {
    let (_, _, _, qend) = parse_question(packet)?;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let mut pos = qend;
    for _ in 0..(an + ns + ar) {
        pos = skip_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let class = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let ttl = u32::from_be_bytes([packet[pos + 4], packet[pos + 5], packet[pos + 6], packet[pos + 7]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        if rtype == 41 {
            return Some((class, ttl & 0x8000 != 0));
        }
        pos += 10 + rdlen;
    }
    None
}

/// UDP response size the requester can accept: EDNS size when present,
/// otherwise the classic 512 bytes. Clamped to [512, 4096] to avoid both
/// tiny fragments and oversized datagrams.
pub fn request_udp_limit(packet: &[u8]) -> usize {
    edns_opt(packet).map(|(size, _)| size).unwrap_or(512).clamp(512, 4096) as usize
}

pub fn dnssec_ok(packet: &[u8]) -> bool {
    edns_opt(packet).map(|(_, do_bit)| do_bit).unwrap_or(false)
}

pub fn checking_disabled(packet: &[u8]) -> bool {
    packet.len() >= 4 && u16::from_be_bytes([packet[2], packet[3]]) & 0x0010 != 0
}

/// Truncate a UDP response to the requester's payload limit, setting TC so
/// the client retries over TCP. The truncated form keeps header + question.
pub fn truncate_udp_response(query: &[u8], resp: &[u8]) -> Vec<u8> {
    let limit = request_udp_limit(query);
    if resp.len() <= limit {
        return resp.to_vec();
    }
    let Some((_, _, _, qend)) = parse_question(query) else {
        return resp[..limit.min(resp.len())].to_vec();
    };
    let tid = u16::from_be_bytes([query[0], query[1]]);
    let flags = if resp.len() >= 4 {
        u16::from_be_bytes([resp[2], resp[3]])
    } else {
        u16::from_be_bytes([query[2], query[3]])
    } | 0x0200; // TC
    let mut out = Vec::with_capacity(12 + (qend - 12));
    for v in [tid, flags, 1, 0, 0, 0] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&query[12..qend]);
    out
}

/// Age a cached response: decrement every record TTL by the elapsed seconds
/// (OPT records excluded — their TTL field carries EDNS flags, not a TTL).
pub fn age_response_ttls(resp: &[u8], elapsed_secs: f64) -> Vec<u8> {
    let elapsed = elapsed_secs.max(0.0) as u32;
    if elapsed == 0 || resp.len() < 12 {
        return resp.to_vec();
    }
    let Some((_, _, _, qend)) = parse_question(resp) else { return resp.to_vec() };
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let ns = u16::from_be_bytes([resp[8], resp[9]]) as usize;
    let ar = u16::from_be_bytes([resp[10], resp[11]]) as usize;
    let mut out = resp.to_vec();
    let mut pos = qend;
    for _ in 0..(an + ns + ar) {
        let Some(name_end) = skip_name(resp, pos) else { return resp.to_vec() };
        if name_end + 10 > resp.len() {
            return resp.to_vec();
        }
        let rtype = u16::from_be_bytes([resp[name_end], resp[name_end + 1]]);
        let rdlen = u16::from_be_bytes([resp[name_end + 8], resp[name_end + 9]]) as usize;
        if rtype != 41 {
            let ttl = u32::from_be_bytes([
                resp[name_end + 4],
                resp[name_end + 5],
                resp[name_end + 6],
                resp[name_end + 7],
            ]);
            let aged = ttl.saturating_sub(elapsed);
            out[name_end + 4..name_end + 8].copy_from_slice(&aged.to_be_bytes());
        }
        pos = name_end + 10 + rdlen;
    }
    out
}
