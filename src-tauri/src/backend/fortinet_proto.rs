//! Pure-Rust Fortinet FortiGate SSL VPN protocol implementation for rootless mobile tunnels.
//! Supports `/remote/logincheck` (including 2FA / FortiToken / SMS challenge),
//! `/remote/fortisslvpn_xml` config parsing, Fortinet `0x5050` PPP-over-TLS framing,
//! and minimal RFC 1661 LCP + RFC 1332 IPCP negotiation.
#![allow(dead_code)]

use std::net::Ipv4Addr;

pub const FORTI_PPP_MAGIC_0: u8 = 0x50;
pub const FORTI_PPP_MAGIC_1: u8 = 0x50;

pub const PPP_PROTO_IPV4: u16 = 0x0021;
pub const PPP_PROTO_IPCP: u16 = 0x8021;
pub const PPP_PROTO_LCP: u16 = 0xC021;

pub const LCP_CONF_REQ: u8 = 1;
pub const LCP_CONF_ACK: u8 = 2;
pub const LCP_CONF_NAK: u8 = 3;
pub const LCP_CONF_REJ: u8 = 4;
pub const LCP_TERM_REQ: u8 = 5;
pub const LCP_TERM_ACK: u8 = 6;
pub const LCP_ECHO_REQ: u8 = 9;
pub const LCP_ECHO_REPLY: u8 = 10;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FortiAuthStep {
    Authenticated {
        svpn_cookie: String,
    },
    NeedsOtp {
        prompt: String,
        reqid: String,
        polid: String,
        grp: String,
        magic: String,
        tokeninfo: String,
    },
    Failed(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct FortiTunnelConfig {
    pub ip_address: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
}

/// Parses FortiGate `/remote/logincheck` response body (`ret=1`, `ret=2`, `ret=0`) + `SVPNCOOKIE` header.
/// Supports FortiGate's standard comma-separated (`ret=1,redir=...`), `&`-separated, and newline-separated formats.
#[allow(dead_code)]
pub fn parse_logincheck_response(body: &str, svpn_cookie_hdr: Option<&str>) -> FortiAuthStep {
    let mut fields = std::collections::HashMap::<String, String>::new();
    for part in body.split(['&', ',']) {
        for line in part.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = urlencoding::decode(v.trim())
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| v.trim().to_string());
                fields.insert(key, val);
            }
        }
    }

    let ret = fields.get("ret").map(|s| s.as_str()).unwrap_or("");
    if ret == "1" {
        if let Some(cookie) = svpn_cookie_hdr
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "0")
        {
            return FortiAuthStep::Authenticated {
                svpn_cookie: cookie.to_string(),
            };
        }
        return FortiAuthStep::Failed(
            "FortiGate login succeeded but no SVPNCOOKIE session cookie was returned.".to_string(),
        );
    }

    if ret == "2" || fields.contains_key("tokeninfo") || fields.contains_key("reqid") {
        let prompt = fields
            .get("chal_msg")
            .or_else(|| fields.get("msg"))
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "Enter FortiToken / SMS verification code".to_string());
        return FortiAuthStep::NeedsOtp {
            prompt,
            reqid: fields.remove("reqid").unwrap_or_default(),
            polid: fields.remove("polid").unwrap_or_default(),
            grp: fields.remove("grp").unwrap_or_default(),
            magic: fields.remove("magic").unwrap_or_default(),
            tokeninfo: fields.remove("tokeninfo").unwrap_or_default(),
        };
    }

    let msg = fields
        .get("msg")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "FortiGate authentication failed (invalid credentials or realm).".to_string());
    FortiAuthStep::Failed(msg)
}

/// Extracts `SVPNCOOKIE=<value>` from one or more HTTP `Set-Cookie` headers.
#[allow(dead_code)]
pub fn extract_svpn_cookie<'a, I>(set_cookies: I) -> Option<String>
where
    I: IntoIterator<Item = &'a str>,
{
    for raw in set_cookies {
        let first_pair = raw.split(';').next().unwrap_or("").trim();
        if let Some((k, v)) = first_pair.split_once('=')
            && k.trim().eq_ignore_ascii_case("SVPNCOOKIE")
        {
            let val = v.trim();
            if !val.is_empty() && val != "0" && !val.eq_ignore_ascii_case("deleted") {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Parses `/remote/fortisslvpn_xml` into IP, DNS, and split-include/exclude CIDR routes.
#[allow(dead_code)]
pub fn parse_fortisslvpn_xml(xml: &str) -> Result<FortiTunnelConfig, String> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| format!("FortiGate XML config parse failed: {e}"))?;

    let mut ip_address = String::new();
    let mut dns_servers = Vec::new();
    let mut include_routes = Vec::new();
    let mut exclude_routes = Vec::new();

    for node in doc.descendants().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "assigned-ip" => {
                if let Some(ip) = node
                    .attribute("ip")
                    .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
                    .filter(|&ip| crate::backend::gp_auth::is_usable_tunnel_ipv4(ip))
                {
                    ip_address = ip.to_string();
                }
            }
            "dns" => {
                if dns_servers.len() < 8
                    && let Some(ip) = node
                        .attribute("ip")
                        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
                        .filter(|&ip| crate::backend::gp_auth::is_usable_tunnel_ipv4(ip))
                {
                    let s = ip.to_string();
                    if !dns_servers.contains(&s) {
                        dns_servers.push(s);
                    }
                }
            }
            "split-tunnel-info" => {
                for child in node.descendants().filter(|n| n.is_element() && n.tag_name().name() == "addr") {
                    if include_routes.len() >= 512 {
                        break;
                    }
                    if let Some(cidr) = parse_forti_addr_attr(&child)
                        && !include_routes.contains(&cidr) {
                            include_routes.push(cidr);
                        }
                }
            }
            "neg-split-tunnel-info" => {
                for child in node.descendants().filter(|n| n.is_element() && n.tag_name().name() == "addr") {
                    if exclude_routes.len() >= 512 {
                        break;
                    }
                    if let Some(cidr) = parse_forti_addr_attr(&child)
                        && !exclude_routes.contains(&cidr) {
                            exclude_routes.push(cidr);
                        }
                }
            }
            _ => {}
        }
    }

    if include_routes.is_empty() {
        include_routes.push("0.0.0.0/0".to_string());
    }

    Ok(FortiTunnelConfig {
        ip_address,
        mtu: 1354,
        dns_servers,
        include_routes,
        exclude_routes,
    })
}

fn parse_forti_addr_attr(node: &roxmltree::Node<'_, '_>) -> Option<String> {
    let ip_str = node.attribute("ip")?.trim();
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix = if let Some(mask_str) = node.attribute("mask") {
        let mask: Ipv4Addr = mask_str.trim().parse().ok()?;
        let m = u32::from(mask);
        if m != 0 && m.leading_ones() + m.trailing_zeros() != 32 {
            return None;
        }
        m.leading_ones() as u8
    } else if let Some(pfx_str) = node.attribute("prefix") {
        let p = pfx_str.trim().parse::<u8>().ok()?;
        if p > 32 {
            return None;
        }
        p
    } else {
        32
    };
    let mask_bits = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
    let net = Ipv4Addr::from(u32::from(ip) & mask_bits);
    Some(format!("{net}/{prefix}"))
}

/// Encodes a PPP payload inside Fortinet's 6-byte SSL-VPN PPP framing header:
/// `[total_len_be16, 0x50, 0x50, ppp_len_be16, proto_be16, payload...]`.
#[allow(dead_code)]
pub fn encode_forti_ppp_frame(ppp_protocol: u16, payload: &[u8]) -> Vec<u8> {
    if payload.len() > 65527 {
        return Vec::new();
    }
    let ppp_len = (2 + payload.len()) as u16;
    let total_len = 6 + ppp_len;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(FORTI_PPP_MAGIC_0);
    out.push(FORTI_PPP_MAGIC_1);
    out.extend_from_slice(&ppp_len.to_be_bytes());
    out.extend_from_slice(&ppp_protocol.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Validates a 6-byte Fortinet PPP framing header and returns the inner PPP frame length.
#[allow(dead_code)]
pub fn decode_forti_ppp_header(hdr: &[u8; 6]) -> Option<usize> {
    if hdr[2] != FORTI_PPP_MAGIC_0 || hdr[3] != FORTI_PPP_MAGIC_1 {
        return None;
    }
    let total_len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let ppp_len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    if total_len < 6 || ppp_len < 2 || total_len != ppp_len + 6 {
        return None;
    }
    Some(ppp_len)
}

#[allow(dead_code)]
pub fn build_lcp_conf_req(id: u8, mru: u16) -> Vec<u8> {
    // LCP Configure-Request (code=1), id, len=8, Option 1 (MRU, len=4, value=mru)
    let mut pkt = Vec::with_capacity(8);
    pkt.push(LCP_CONF_REQ);
    pkt.push(id);
    pkt.extend_from_slice(&8u16.to_be_bytes());
    pkt.push(1); // Option: MRU
    pkt.push(4);
    pkt.extend_from_slice(&mru.to_be_bytes());
    pkt
}

#[allow(dead_code)]
pub fn build_ppp_ctrl_packet(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    if body.len() > (u16::MAX as usize) - 4 {
        return Vec::new();
    }
    let len = (4 + body.len()) as u16;
    let mut pkt = Vec::with_capacity(len as usize);
    pkt.push(code);
    pkt.push(id);
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(body);
    pkt
}

#[allow(dead_code)]
pub fn build_ipcp_conf_req(id: u8, ip: Ipv4Addr) -> Vec<u8> {
    // IPCP Configure-Request with Option 3 (IP-Address, len=6)
    let mut body = Vec::with_capacity(6);
    body.push(3);
    body.push(6);
    body.extend_from_slice(&ip.octets());
    build_ppp_ctrl_packet(LCP_CONF_REQ, id, &body)
}

#[allow(dead_code)]
pub fn parse_ipcp_ip_option(body: &[u8]) -> Option<Ipv4Addr> {
    let mut idx = 0;
    while idx + 2 <= body.len() {
        let opt_type = body[idx];
        let opt_len = body[idx + 1] as usize;
        if opt_len < 2 || idx + opt_len > body.len() {
            break;
        }
        if opt_type == 3 && opt_len == 6 {
            let ip = Ipv4Addr::new(
                body[idx + 2],
                body[idx + 3],
                body[idx + 4],
                body[idx + 5],
            );
            if crate::backend::gp_auth::is_usable_tunnel_ipv4(ip) {
                return Some(ip);
            }
            return None;
        }
        idx += opt_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fortigate_logincheck_success_and_2fa_challenge() {
        let ok = parse_logincheck_response("ret=1&redir=%2Fremote%2Findex", Some("COOKIE_ABC"));
        assert_eq!(
            ok,
            FortiAuthStep::Authenticated {
                svpn_cookie: "COOKIE_ABC".to_string()
            }
        );

        let mfa = parse_logincheck_response(
            "ret=2&reqid=12345&polid=1&grp=Staff&magic=m99&tokeninfo=FTK&chal_msg=Enter%20SMS%20code",
            None,
        );
        assert_eq!(
            mfa,
            FortiAuthStep::NeedsOtp {
                prompt: "Enter SMS code".to_string(),
                reqid: "12345".to_string(),
                polid: "1".to_string(),
                grp: "Staff".to_string(),
                magic: "m99".to_string(),
                tokeninfo: "FTK".to_string(),
            }
        );

        let extracted = extract_svpn_cookie(["SVPNCOOKIE=xyz987; path=/; secure; httponly"]);
        assert_eq!(extracted.as_deref(), Some("xyz987"));
    }

    #[test]
    fn parses_fortisslvpn_xml_routes_and_dns() {
        let xml = r#"<?xml version='1.0' encoding='utf-8'?>
<sslvpn-tunnel ver='2'>
  <ipv4>
    <assigned-ip ip='10.212.134.5'/>
    <dns ip='10.0.0.53'/>
    <dns ip='1.1.1.1'/>
    <split-tunnel-info>
      <addr ip='10.1.2.3' mask='255.0.0.0'/>
      <addr ip='172.16.5.9' mask='255.240.0.0'/>
    </split-tunnel-info>
    <neg-split-tunnel-info>
      <addr ip='192.168.1.42' mask='255.255.255.0'/>
    </neg-split-tunnel-info>
  </ipv4>
</sslvpn-tunnel>"#;

        let cfg = parse_fortisslvpn_xml(xml).unwrap();
        assert_eq!(cfg.ip_address, "10.212.134.5");
        assert_eq!(cfg.dns_servers, vec!["10.0.0.53", "1.1.1.1"]);
        assert_eq!(cfg.include_routes, vec!["10.0.0.0/8", "172.16.0.0/12"]);
        assert_eq!(cfg.exclude_routes, vec!["192.168.1.0/24"]);
    }

    #[test]
    fn round_trips_fortinet_ppp_framing_and_ipcp_option() {
        let ipcp = build_ipcp_conf_req(7, Ipv4Addr::new(10, 212, 134, 5));
        assert_eq!(parse_ipcp_ip_option(&ipcp[4..]), Some(Ipv4Addr::new(10, 212, 134, 5)));

        let frame = encode_forti_ppp_frame(PPP_PROTO_IPCP, &ipcp);
        let hdr: [u8; 6] = frame[..6].try_into().unwrap();
        let inner_len = decode_forti_ppp_header(&hdr).unwrap();
        assert_eq!(inner_len, 2 + ipcp.len());
        assert_eq!(u16::from_be_bytes([frame[6], frame[7]]), PPP_PROTO_IPCP);
        assert_eq!(&frame[8..], ipcp.as_slice());

        // Oversized PPP control packet body must not silently truncate u16 length
        assert!(build_ppp_ctrl_packet(LCP_CONF_REQ, 1, &vec![0u8; 65532]).is_empty());

        // Cookie matching must be case-insensitive, reject 'deleted', and ignore non-first pairs
        assert_eq!(
            extract_svpn_cookie(["svpncookie=abc123; path=/; secure"]).as_deref(),
            Some("abc123")
        );
        assert_eq!(
            extract_svpn_cookie(["SVPNCOOKIE=deleted; path=/"]),
            None
        );
        assert_eq!(
            extract_svpn_cookie(["OTHER=1; SVPNCOOKIE=spoofed"]),
            None
        );

        // XML parser must ignore invalid IP/DNS attributes rather than storing arbitrary strings
        let bad_xml = "<sslvpn-tunnel><ipv4><assigned-ip ip='not-ip'/><dns ip='bad'/></ipv4></sslvpn-tunnel>";
        let bad_cfg = parse_fortisslvpn_xml(bad_xml).unwrap();
        assert!(bad_cfg.ip_address.is_empty());
        assert!(bad_cfg.dns_servers.is_empty());
    }
}
