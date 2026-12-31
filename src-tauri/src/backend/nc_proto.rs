#![allow(dead_code)]

//! Pure-Rust Juniper Network Connect (`--protocol=nc`, oNCP) SSL VPN protocol helpers:
//! - Reuses DSID web form + 2FA challenge authentication (`pulse_proto`)
//! - oNCP KMP client hello builder & binary/ASCII configuration TLV parser
//!   (assigned IPv4, netmask, MTU, DNS servers, split-include/exclude routes)
//! - oNCP length-prefixed TLS data record framing & keepalive codec

use std::net::Ipv4Addr;

pub const ONCP_KMP_GROUP_IPV4: u8 = 0x01;
pub const ONCP_KMP_GROUP_ROUTES: u8 = 0x03;

pub const ONCP_ATTR_IP_ADDR: u8 = 0x01;
pub const ONCP_ATTR_NETMASK: u8 = 0x02;
pub const ONCP_ATTR_DNS: u8 = 0x03;
pub const ONCP_ATTR_INCLUDE_ROUTE: u8 = 0x05;
pub const ONCP_ATTR_EXCLUDE_ROUTE: u8 = 0x07;
pub const ONCP_ATTR_MTU: u8 = 0x08;

#[derive(Debug, Clone, Default)]
pub struct NcTunnelConfig {
    pub ip_address: String,
    pub netmask: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
}

/// Builds the HTTP request used to start a Juniper Network Connect (oNCP) TLS session.
pub fn build_oncp_tunnel_request(host_port: &str, dsid: &str) -> String {
    use zeroize::Zeroize;
    let clean_host = crate::backend::gp_auth::sanitize_http_header_token(host_port);
    let mut clean_dsid = crate::backend::gp_auth::sanitize_http_header_token(dsid);
    let req = format!(
        "GET /dana/na?prot=1&svc=4 HTTP/1.1\r\n\
Host: {clean_host}\r\n\
User-Agent: Mozilla/5.0 (compatible; GPClient-Open)\r\n\
Cookie: DSID={clean_dsid}\r\n\
Connection: Keep-Alive\r\n\r\n"
    );
    clean_dsid.zeroize();
    req
}

/// Builds the initial oNCP KMP client capability / hostname negotiation packet.
/// Framed with a 2-byte little-endian total length prefix followed by KMP TLV records.
pub fn build_oncp_kmp_hello(hostname: &str) -> Vec<u8> {
    let clean_host = if hostname.trim().is_empty() {
        "GPClientOpen"
    } else {
        hostname.trim()
    };
    let host_bytes = &clean_host.as_bytes()[..clean_host.len().min(255)];
    let mut body = Vec::with_capacity(16 + host_bytes.len());
    // KMP v1 client-hello header: version=1, flags=0, msg_type=0x0001
    body.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    // TLV: group=0x02 (client info), attr=0x01 (hostname), len_be16, value
    body.push(0x02);
    body.push(0x01);
    body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(host_bytes);

    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Encodes a single IPv4 packet inside an oNCP TLS data record:
/// `[rec_len: u16 LE][pkt_len: u16 LE][ipv4_packet...]`
pub fn encode_oncp_data_record(ip_packet: &[u8]) -> Vec<u8> {
    if ip_packet.len() > (u16::MAX as usize) - 2 {
        return Vec::new();
    }
    let pkt_len = ip_packet.len() as u16;
    let rec_len = pkt_len.saturating_add(2);
    let mut out = Vec::with_capacity(4 + ip_packet.len());
    out.extend_from_slice(&rec_len.to_le_bytes());
    out.extend_from_slice(&pkt_len.to_le_bytes());
    out.extend_from_slice(ip_packet);
    out
}

/// Encodes a 2-byte oNCP keepalive frame (`rec_len = 0`).
pub fn encode_oncp_keepalive() -> [u8; 2] {
    [0x00, 0x00]
}

/// Decodes an oNCP data record payload (the bytes following the outer 2-byte LE `rec_len`).
/// Supports both standard multi-packet `[pkt_len: u16 LE][ipv4_pkt]...` framing and
/// single raw IPv4 packets sent directly inside a record.
pub fn decode_oncp_record(record: &[u8]) -> Vec<&[u8]> {
    if record.is_empty() {
        return Vec::new();
    }

    // Standard oNCP sub-packet framing: [pkt_len: u16 LE][pkt...]
    if record.len() >= 22 {
        let first_len = u16::from_le_bytes([record[0], record[1]]) as usize;
        if first_len >= 20
            && 2 + first_len <= record.len()
            && (record[2] >> 4) == 4
        {
            let mut pkts = Vec::new();
            let mut pos = 0usize;
            while pos + 2 <= record.len() {
                let plen = u16::from_le_bytes([record[pos], record[pos + 1]]) as usize;
                pos += 2;
                if plen == 0 || pos + plen > record.len() {
                    break;
                }
                let slice = &record[pos..pos + plen];
                if plen >= 20 && (slice[0] >> 4) == 4 {
                    pkts.push(slice);
                }
                pos += plen;
            }
            if !pkts.is_empty() {
                return pkts;
            }
        }
    }

    // Direct single IPv4 packet inside the record
    if record.len() >= 20 && (record[0] >> 4) == 4 {
        return vec![record];
    }

    Vec::new()
}

/// Parses an oNCP KMP configuration payload into IPv4 address, netmask, MTU, DNS, and split routes.
/// Supports both binary Juniper KMP TLV streams (`[group: u8][attr: u8][len: u16 BE][val]`)
/// and text `key=value` fallback responses.
pub fn parse_oncp_kmp_config(payload: &[u8]) -> NcTunnelConfig {
    let mut cfg = NcTunnelConfig {
        mtu: 1380,
        ..Default::default()
    };

    // 1. Binary KMP TLV parser (optional 4-byte KMP header prefix)
    let start_offsets: &[usize] = if payload.len() >= 8 && payload[0] == 0x00 && payload[1] <= 0x02 {
        &[4, 0]
    } else {
        &[0]
    };

    for &start in start_offsets {
        let mut candidate = NcTunnelConfig {
            mtu: 1380,
            ..Default::default()
        };
        let mut pos = start;
        while pos + 4 <= payload.len() {
            let group = payload[pos];
            let attr = payload[pos + 1];
            let len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
            pos += 4;
            if len == 0 {
                continue;
            }
            if pos + len > payload.len() {
                break;
            }
            let val = &payload[pos..pos + len];
            pos += len;

            match (group, attr) {
                (ONCP_KMP_GROUP_IPV4, ONCP_ATTR_IP_ADDR) if len == 4 => {
                    let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                    if crate::backend::gp_auth::is_usable_tunnel_ipv4(ip) {
                        candidate.ip_address = ip.to_string();
                    }
                }
                (ONCP_KMP_GROUP_IPV4, ONCP_ATTR_NETMASK) if len == 4 => {
                    let mask = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                    let m = u32::from(mask);
                    if m == 0 || m.leading_ones() + m.trailing_zeros() == 32 {
                        candidate.netmask = mask.to_string();
                    }
                }
                (ONCP_KMP_GROUP_IPV4, ONCP_ATTR_DNS) if len == 4 => {
                    let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                    if crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                        && candidate.dns_servers.len() < 8
                    {
                        let s = ip.to_string();
                        if !candidate.dns_servers.contains(&s) {
                            candidate.dns_servers.push(s);
                        }
                    }
                }
                (ONCP_KMP_GROUP_IPV4 | ONCP_KMP_GROUP_ROUTES, ONCP_ATTR_INCLUDE_ROUTE) if len == 8 => {
                    if candidate.include_routes.len() < 512
                        && let Some(cidr) = bytes_to_cidr(val)
                        && !candidate.include_routes.contains(&cidr)
                    {
                        candidate.include_routes.push(cidr);
                    }
                }
                (ONCP_KMP_GROUP_IPV4 | ONCP_KMP_GROUP_ROUTES, ONCP_ATTR_EXCLUDE_ROUTE) if len == 8 => {
                    if candidate.exclude_routes.len() < 512
                        && let Some(cidr) = bytes_to_cidr(val)
                        && !candidate.exclude_routes.contains(&cidr)
                    {
                        candidate.exclude_routes.push(cidr);
                    }
                }
                (ONCP_KMP_GROUP_IPV4, ONCP_ATTR_MTU) if len == 2 || len == 4 => {
                    let m = if len == 2 {
                        u16::from_be_bytes([val[0], val[1]]) as u32
                    } else {
                        u32::from_be_bytes([val[0], val[1], val[2], val[3]])
                    };
                    if (576..=1500).contains(&m) {
                        candidate.mtu = m;
                    }
                }
                _ => {}
            }
        }
        if !candidate.ip_address.is_empty() {
            cfg = candidate;
            break;
        }
    }

    // 2. Text key=value fallback
    if cfg.ip_address.is_empty() {
        let text = String::from_utf8_lossy(payload);
        for line in text.lines() {
            let trimmed = line.trim().trim_matches('\0');
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "ip" | "ipaddr" | "client_ip" => {
                    if let Ok(ip) = val.parse::<Ipv4Addr>()
                        && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                    {
                        cfg.ip_address = ip.to_string();
                    }
                }
                "netmask" => {
                    if let Ok(mask) = val.parse::<Ipv4Addr>() {
                        let m = u32::from(mask);
                        if m == 0 || m.leading_ones() + m.trailing_zeros() == 32 {
                            cfg.netmask = mask.to_string();
                        }
                    }
                }
                "mtu" => {
                    if let Ok(m) = val.parse::<u32>()
                        && (576..=1500).contains(&m) {
                            cfg.mtu = m;
                        }
                }
                "dns" | "dns1" | "dns2" => {
                    for tok in val.split([',', ' ', ';']) {
                        if cfg.dns_servers.len() >= 8 {
                            break;
                        }
                        let t = tok.trim();
                        if let Ok(ip) = t.parse::<Ipv4Addr>()
                            && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                        {
                            let s = ip.to_string();
                            if !cfg.dns_servers.contains(&s) {
                                cfg.dns_servers.push(s);
                            }
                        }
                    }
                }
                "include" | "split_include" | "route" => {
                    for tok in val.split([',', ' ', ';']) {
                        if cfg.include_routes.len() >= 512 {
                            break;
                        }
                        if let Some(cidr) = normalize_cidr(tok)
                            && !cfg.include_routes.contains(&cidr) {
                                cfg.include_routes.push(cidr);
                            }
                    }
                }
                "exclude" | "split_exclude" => {
                    for tok in val.split([',', ' ', ';']) {
                        if cfg.exclude_routes.len() >= 512 {
                            break;
                        }
                        if let Some(cidr) = normalize_cidr(tok)
                            && !cfg.exclude_routes.contains(&cidr) {
                                cfg.exclude_routes.push(cidr);
                            }
                    }
                }
                _ => {}
            }
        }
    }

    if cfg.include_routes.is_empty() {
        cfg.include_routes.push("0.0.0.0/0".to_string());
    }
    cfg
}

fn bytes_to_cidr(val: &[u8]) -> Option<String> {
    if val.len() != 8 {
        return None;
    }
    let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
    let mask = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
    let m = u32::from(mask);
    if m != 0 && m.leading_ones() + m.trailing_zeros() != 32 {
        return None;
    }
    let prefix = m.leading_ones() as u8;
    let net = Ipv4Addr::from(u32::from(ip) & m);
    Some(format!("{net}/{prefix}"))
}

fn normalize_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_str, mask_part) = match trimmed.split_once('/') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (trimmed, "32"),
    };
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix = if let Ok(p) = mask_part.parse::<u8>() {
        if p > 32 {
            return None;
        }
        p
    } else if let Ok(mask_ip) = mask_part.parse::<Ipv4Addr>() {
        let m = u32::from(mask_ip);
        if m != 0 && m.leading_ones() + m.trailing_zeros() != 32 {
            return None;
        }
        m.leading_ones() as u8
    } else {
        return None;
    };
    let mask_bits = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
    let net = Ipv4Addr::from(u32::from(ip) & mask_bits);
    Some(format!("{net}/{prefix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_oncp_records_and_keepalive() {
        let mut fake_ipv4 = vec![0x45, 0x00, 0x00, 0x1c];
        fake_ipv4.resize(28, 0xaa);

        let wire = encode_oncp_data_record(&fake_ipv4);
        let rec_len = u16::from_le_bytes([wire[0], wire[1]]) as usize;
        assert_eq!(rec_len, wire.len() - 2);

        let decoded = decode_oncp_record(&wire[2..]);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], fake_ipv4.as_slice());

        // Concatenated two-packet oNCP record
        let mut combined = Vec::new();
        combined.extend_from_slice(&wire[2..]);
        combined.extend_from_slice(&wire[2..]);
        let decoded_multi = decode_oncp_record(&combined);
        assert_eq!(decoded_multi.len(), 2);

        assert_eq!(encode_oncp_keepalive(), [0x00, 0x00]);
    }

    #[test]
    fn parses_oncp_binary_kmp_config_tlvs() {
        let mut buf = vec![0x00, 0x01, 0x00, 0x02]; // KMP header
        // IPv4: 10.60.5.12
        buf.extend_from_slice(&[ONCP_KMP_GROUP_IPV4, ONCP_ATTR_IP_ADDR, 0x00, 0x04, 10, 60, 5, 12]);
        // Netmask: 255.255.255.0
        buf.extend_from_slice(&[ONCP_KMP_GROUP_IPV4, ONCP_ATTR_NETMASK, 0x00, 0x04, 255, 255, 255, 0]);
        // DNS: 10.60.0.53
        buf.extend_from_slice(&[ONCP_KMP_GROUP_IPV4, ONCP_ATTR_DNS, 0x00, 0x04, 10, 60, 0, 53]);
        // Include route: 10.60.5.9/16 -> normalized to 10.60.0.0/16
        buf.extend_from_slice(&[
            ONCP_KMP_GROUP_ROUTES,
            ONCP_ATTR_INCLUDE_ROUTE,
            0x00,
            0x08,
            10,
            60,
            5,
            9,
            255,
            255,
            0,
            0,
        ]);
        // Exclude route: 192.168.10.42/24 -> normalized to 192.168.10.0/24
        buf.extend_from_slice(&[
            ONCP_KMP_GROUP_ROUTES,
            ONCP_ATTR_EXCLUDE_ROUTE,
            0x00,
            0x08,
            192,
            168,
            10,
            42,
            255,
            255,
            255,
            0,
        ]);
        // MTU: 1350
        buf.extend_from_slice(&[ONCP_KMP_GROUP_IPV4, ONCP_ATTR_MTU, 0x00, 0x02, 0x05, 0x46]);

        let cfg = parse_oncp_kmp_config(&buf);
        assert_eq!(cfg.ip_address, "10.60.5.12");
        assert_eq!(cfg.netmask, "255.255.255.0");
        assert_eq!(cfg.mtu, 1350);
        assert_eq!(cfg.dns_servers, vec!["10.60.0.53"]);
        assert_eq!(cfg.include_routes, vec!["10.60.0.0/16"]);
        assert_eq!(cfg.exclude_routes, vec!["192.168.10.0/24"]);

        // Text fallback rejects non-contiguous netmask and caps exclude routes at 512
        let mut many_exc = String::from("ip=10.60.5.12\nnetmask=255.0.255.0\nexclude=");
        for i in 0..600u32 {
            if i > 0 {
                many_exc.push(',');
            }
            many_exc.push_str(&format!("10.{}.{}.0/24", (i / 256) + 1, i % 256));
        }
        let cfg2 = parse_oncp_kmp_config(many_exc.as_bytes());
        assert!(cfg2.netmask.is_empty());
        assert_eq!(cfg2.exclude_routes.len(), 512);
    }
}
