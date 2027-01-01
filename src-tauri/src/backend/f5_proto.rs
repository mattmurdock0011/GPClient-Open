#![allow(dead_code)]

//! Pure-Rust F5 BIG-IP APM (`--protocol=f5`) SSL VPN protocol helpers:
//! - `/my.policy` form login + secondary 2FA/OTP challenge parser (`MRHSession` cookie)
//! - `/vdesk/vpn/index.php3?outform=xml&client_version=2.0` XML profile/route/DNS parser
//! - HDLC-free PPP-over-TLS (`/myvpn?sess=...&hdlc_framing=no&ipv4=1`) frame codec
//!   (reuses RFC 1661 LCP / RFC 1332 IPCP helpers from `fortinet_proto`)

use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;

static FORM_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<form\b[^>]*>.*?</form>"#).unwrap()
});
static FORM_ACTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<form[^>]+action\s*=\s*["']([^"']+)["']"#).unwrap()
});
static INPUT_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<input\b[^>]*>"#).unwrap());
static ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap()
});
static ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)id\s*=\s*["'](?:credentials_table_postheader|error|auth_error)["'][^>]*>\s*([^<]{4,180})"#).unwrap()
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum F5LoginOutcome {
    Authenticated {
        mrh_session: String,
    },
    Challenge {
        prompt: String,
        form_action: String,
        code_field: String,
        hidden_fields: Vec<(String, String)>,
    },
    Error(String),
}

#[derive(Debug, Clone, Default)]
pub struct F5TunnelProfile {
    pub session_id: String,
    pub resource_z: String,
    pub ip_address: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
}

impl Drop for F5TunnelProfile {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.session_id.zeroize();
    }
}

/// Extracts `MRHSession=<token>` from HTTP `Set-Cookie` headers (exact cookie name match).
pub fn extract_mrh_session(set_cookies: &[String]) -> Option<String> {
    for raw in set_cookies {
        let first_pair = raw.split(';').next().unwrap_or("");
        let Some((name, val)) = first_pair.split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("MRHSession") {
            let s = val.trim();
            if !s.is_empty() && !s.eq_ignore_ascii_case("deleted") && s != "0" {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn decode_html_entities(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn location_path_lower(loc: &str) -> String {
    let trimmed = loc.trim();
    let without_scheme = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        rest.find('/').map(|i| &rest[i..]).unwrap_or("/")
    } else {
        trimmed
    };
    without_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_preferred_f5_otp_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "_f5_challenge"
        || n.contains("challenge")
        || n.contains("passcode")
        || n.contains("otp")
        || n.contains("token")
        || n.contains("sms")
        || n.contains("code")
}

fn is_cancel_submit(name: &str, value: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let v = value.to_ascii_lowercase();
    n.contains("cancel")
        || n.contains("reset")
        || n.contains("back")
        || v.contains("cancel")
        || v.contains("reset")
}

fn parse_tag_attrs(tag: &str) -> Vec<(String, String)> {
    ATTR_RE
        .captures_iter(tag)
        .filter_map(|c| {
            let k = c.get(1)?.as_str().to_ascii_lowercase();
            let v = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map(|m| decode_html_entities(m.as_str()))
                .unwrap_or_default();
            Some((k, v))
        })
        .collect()
}

/// Evaluates an F5 BIG-IP APM `/my.policy` response:
/// - Redirect (`302`) to `/vdesk/...` or presence of `F5_ST` / webtop indicates login succeeded.
/// - HTML containing OTP/passcode/`_F5_challenge` form triggers `F5LoginOutcome::Challenge`.
pub fn parse_f5_login_response(
    status: u16,
    location: Option<&str>,
    set_cookies: &[String],
    body: &str,
    existing_session: Option<&str>,
) -> F5LoginOutcome {
    if status >= 400 {
        if let Some(cap) = ERR_RE.captures(body)
            && let Some(msg) = cap.get(1)
        {
            let clean = msg.as_str().trim();
            if !clean.is_empty() {
                return F5LoginOutcome::Error(format!("F5 BIG-IP login failed: {clean}"));
            }
        }
        return F5LoginOutcome::Error(format!("F5 BIG-IP authentication failed (HTTP {status})."));
    }

    let session = extract_mrh_session(set_cookies)
        .or_else(|| existing_session.map(|s| s.to_string()).filter(|s| !s.is_empty()));

    let loc_lower = location.unwrap_or("").to_ascii_lowercase();
    let loc_path = location.map(location_path_lower).unwrap_or_default();
    let lower = body.to_ascii_lowercase();

    if loc_lower.contains("hangup.php3")
        || loc_lower.contains("my.logout.php3")
        || loc_lower.contains("errorcode=")
    {
        return F5LoginOutcome::Error(
            "F5 BIG-IP rejected authentication or ended the session.".to_string(),
        );
    }

    let is_webtop_redirect = (300..400).contains(&status)
        && (loc_path.starts_with("/vdesk/webtop") || loc_path.starts_with("/vdesk/vpn/"));
    let is_webtop_200 = (200..300).contains(&status)
        && !FORM_BLOCK_RE.is_match(body)
        && (lower.contains("/vdesk/webtop") || lower.contains("/vdesk/vpn/"));

    if is_webtop_redirect || is_webtop_200 {
        if let Some(mrh_session) = session {
            return F5LoginOutcome::Authenticated { mrh_session };
        }
        return F5LoginOutcome::Error(
            "F5 BIG-IP login redirected to webtop without an MRHSession cookie.".to_string(),
        );
    }

    // Evaluate explicit 2FA challenge forms BEFORE generic HTTP-200 banner regexes so APM
    // challenge pages that render a prompt/retry banner inside `credentials_table_postheader`
    // are not misclassified as fatal login errors.
    let err_banner = ERR_RE
        .captures(body)
        .and_then(|c| c.get(1))
        .map(|m| decode_html_entities(m.as_str().trim()))
        .filter(|s| !s.is_empty());

    let form_scope = FORM_BLOCK_RE
        .find_iter(body)
        .map(|m| m.as_str())
        .find(|f| {
            let fl = f.to_ascii_lowercase();
            fl.contains("_f5_challenge")
                || fl.contains("passcode")
                || fl.contains("otp")
                || fl.contains("token")
                || fl.contains("sms")
        })
        .or_else(|| FORM_BLOCK_RE.find(body).map(|m| m.as_str()));

    let looks_like_2fa = lower.contains("_f5_challenge")
        || lower.contains("passcode")
        || lower.contains("otp")
        || lower.contains("verification code")
        || lower.contains("token code")
        || lower.contains("sms")
        || lower.contains("two-factor")
        || lower.contains("mfa");

    if looks_like_2fa && let Some(scope) = form_scope {
        let form_action = FORM_ACTION_RE
            .captures(scope)
            .and_then(|c| c.get(1))
            .map(|m| decode_html_entities(m.as_str().trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/my.policy".to_string());

        let mut hidden_fields = Vec::new();
        let mut preferred_code_field = String::new();
        let mut fallback_code_field = String::new();

        for m in INPUT_TAG_RE.find_iter(scope) {
            let tag_str = m.as_str();
            let tag_lower = tag_str.to_ascii_lowercase();
            let attrs = parse_tag_attrs(tag_str);
            let itype = attrs
                .iter()
                .find(|(k, _)| k == "type")
                .map(|(_, v)| v.to_ascii_lowercase())
                .unwrap_or_else(|| "text".to_string());
            let name = attrs
                .iter()
                .find(|(k, _)| k == "name")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let value = attrs
                .iter()
                .find(|(k, _)| k == "value")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let is_readonly = attrs.iter().any(|(k, _)| k == "readonly" || k == "disabled")
                || tag_lower.contains(" readonly")
                || tag_lower.contains(" disabled");
            if name.is_empty() || itype == "reset" || itype == "button" {
                continue;
            }
            if itype == "hidden" || (itype == "submit" && !is_cancel_submit(&name, &value)) {
                hidden_fields.push((name, value));
            } else if !is_readonly
                && (itype == "password" || itype == "text" || itype == "tel" || itype == "number")
            {
                if preferred_code_field.is_empty() && is_preferred_f5_otp_field(&name) {
                    preferred_code_field = name;
                } else if fallback_code_field.is_empty() {
                    fallback_code_field = name;
                }
            }
        }

        let mut code_field = if !preferred_code_field.is_empty() {
            preferred_code_field
        } else {
            fallback_code_field
        };

        if !code_field.is_empty() || scope.to_ascii_lowercase().contains("_f5_challenge") {
            if code_field.is_empty() {
                code_field = "_F5_challenge".to_string();
            }
            let prompt = err_banner.unwrap_or_else(|| {
                "Enter your F5 BIG-IP APM verification code".to_string()
            });
            return F5LoginOutcome::Challenge {
                prompt,
                form_action,
                code_field,
                hidden_fields,
            };
        }
    }

    if let Some(clean) = err_banner {
        return F5LoginOutcome::Error(format!("F5 BIG-IP login failed: {clean}"));
    }

    F5LoginOutcome::Error(
        "F5 BIG-IP login did not reach webtop (verify username, password, or APM policy)."
            .to_string(),
    )
}

/// Parses F5 BIG-IP `/vdesk/vpn/index.php3?outform=xml&client_version=2.0` XML profile.
pub fn parse_f5_vpn_profile_xml(xml: &str, fallback_session: &str) -> Result<F5TunnelProfile, String> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| format!("F5 VPN profile XML parse failed: {e}"))?;

    let mut prof = F5TunnelProfile {
        session_id: fallback_session.to_string(),
        resource_z: String::new(),
        ip_address: String::new(),
        mtu: 1380,
        dns_servers: Vec::new(),
        include_routes: Vec::new(),
        exclude_routes: Vec::new(),
    };

    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        let text = node.text().map(str::trim).unwrap_or("");

        match tag {
            "Session_ID" | "session_id" if !text.is_empty() => {
                prof.session_id = text.to_string();
            }
            "ur_Z" | "Z" if !text.is_empty() => {
                prof.resource_z = text.to_string();
            }
            "object" | "favorite" => {
                if prof.resource_z.is_empty()
                    && let Some(id) = node.attribute("ID").or_else(|| node.attribute("id"))
                        && !id.trim().is_empty() {
                            prof.resource_z = id.trim().to_string();
                        }
            }
            "client_ip" | "assigned_ip" | "ipv4" => {
                if let Ok(ip) = text.parse::<Ipv4Addr>()
                    && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                {
                    prof.ip_address = ip.to_string();
                }
            }
            "MTU" | "mtu" => {
                if let Ok(m) = text.parse::<u32>()
                    && (576..=1500).contains(&m) {
                        prof.mtu = m;
                    }
            }
            t if (t.starts_with("DNS") || t.eq_ignore_ascii_case("dns"))
                && !t.to_ascii_lowercase().contains("exclude") =>
            {
                for tok in text.split([',', ' ', ';']) {
                    if prof.dns_servers.len() >= 8 {
                        break;
                    }
                    let clean = tok.trim();
                    if let Ok(ip) = clean.parse::<Ipv4Addr>()
                        && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                    {
                        let s = ip.to_string();
                        if !prof.dns_servers.contains(&s) {
                            prof.dns_servers.push(s);
                        }
                    }
                }
            }
            t if t.starts_with("LAN") && !t.to_ascii_lowercase().contains("exclude") => {
                parse_f5_route_list(text, &mut prof.include_routes, 512);
            }
            t if (t.starts_with("LAN") || t.to_ascii_lowercase().contains("route") || t.to_ascii_lowercase().contains("ip"))
                && t.to_ascii_lowercase().contains("exclude") =>
            {
                parse_f5_route_list(text, &mut prof.exclude_routes, 512);
            }
            _ => {}
        }
    }

    if prof.include_routes.is_empty() {
        prof.include_routes.push("0.0.0.0/0".to_string());
    }
    Ok(prof)
}

fn parse_f5_route_list(raw: &str, dest: &mut Vec<String>, max_routes: usize) {
    if dest.len() >= max_routes {
        return;
    }
    let mut seen: std::collections::HashSet<String> = dest.iter().cloned().collect();
    // Supports mixed "10.0.0.0/255.0.0.0", "10.0.0.0/8", and space-separated pairs "10.0.0.0 255.0.0.0"
    for entry in raw.split([',', ';', '\n', '\r']) {
        if dest.len() >= max_routes {
            break;
        }
        let parts: Vec<&str> = entry.split_whitespace().collect();
        let mut i = 0;
        while i < parts.len() && dest.len() < max_routes {
            if let Some((ip_str, mask_str)) = parts[i].split_once('/') {
                if let Some(cidr) = pair_to_cidr(ip_str.trim(), mask_str.trim())
                    && seen.insert(cidr.clone())
                {
                    dest.push(cidr);
                }
                i += 1;
            } else if i + 1 < parts.len() && is_contiguous_ipv4_mask(parts[i + 1]) {
                if let Some(cidr) = pair_to_cidr(parts[i], parts[i + 1])
                    && seen.insert(cidr.clone())
                {
                    dest.push(cidr);
                }
                i += 2;
            } else {
                if let Some(cidr) = pair_to_cidr(parts[i], "32")
                    && seen.insert(cidr.clone())
                {
                    dest.push(cidr);
                }
                i += 1;
            }
        }
    }
}

fn is_contiguous_ipv4_mask(raw: &str) -> bool {
    let Ok(mask_ip) = raw.parse::<Ipv4Addr>() else {
        return false;
    };
    let m = u32::from(mask_ip);
    m == 0 || m.leading_ones() + m.trailing_zeros() == 32
}

fn pair_to_cidr(ip_str: &str, mask_part: &str) -> Option<String> {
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

/// Builds the F5 BIG-IP `/myvpn` HDLC-free PPP-over-TLS upgrade request.
pub fn build_f5_myvpn_request(host_port: &str, session_id: &str, resource_z: &str) -> String {
    use zeroize::Zeroize;
    let clean_host = crate::backend::gp_auth::sanitize_http_header_token(host_port);
    let mut clean_sess = crate::backend::gp_auth::sanitize_http_header_token(session_id);
    let z_param = if resource_z.trim().is_empty() {
        String::new()
    } else {
        format!("&Z={}", urlencoding::encode(resource_z.trim()))
    };
    let req = format!(
        "GET /myvpn?sess={}&hdlc_framing=no&ipv4=1&ipv6=0{z_param} HTTP/1.1\r\n\
Host: {clean_host}\r\n\
Cookie: MRHSession={clean_sess}\r\n\
User-Agent: Mozilla/5.0 (compatible; GPClient-Open)\r\n\
Connection: Keep-Alive\r\n\r\n",
        urlencoding::encode(&clean_sess)
    );
    clean_sess.zeroize();
    req
}

/// Encodes a raw PPP frame for F5 BIG-IP `hdlc_framing=no` TLS transport:
/// `[frame_len: u16 BE][ppp_proto: u16 BE][payload...]`
pub fn encode_f5_ppp_frame(ppp_protocol: u16, payload: &[u8]) -> Vec<u8> {
    if payload.len() > (u16::MAX as usize) - 2 {
        return Vec::new();
    }
    let frame_len = (2 + payload.len()) as u16;
    let mut out = Vec::with_capacity(2 + frame_len as usize);
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.extend_from_slice(&ppp_protocol.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes an F5 `hdlc_framing=no` PPP frame body (stripping optional `0xFF 0x03` HDLC address/control bytes)
/// into `(ppp_protocol, payload)`.
pub fn decode_f5_ppp_body(body: &[u8]) -> Option<(u16, &[u8])> {
    let slice = if body.len() >= 4 && body[0] == 0xFF && body[1] == 0x03 {
        &body[2..]
    } else {
        body
    };
    if slice.len() < 2 {
        return None;
    }
    // Single-byte compressed PPP protocol (odd byte, e.g. 0x21 for IPv4)
    if (slice[0] & 0x01) != 0 {
        return Some((slice[0] as u16, &slice[1..]));
    }
    let proto = u16::from_be_bytes([slice[0], slice[1]]);
    Some((proto, &slice[2..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::fortinet_proto::PPP_PROTO_IPV4;

    #[test]
    fn parses_f5_login_mrhsession_and_2fa_form() {
        let cookies = vec!["MRHSession=0123456789abcdef0123456789abcdef; path=/; secure".to_string()];
        assert_eq!(
            parse_f5_login_response(302, Some("/vdesk/webtop.eui?webtop=/Common/corp"), &cookies, "", None),
            F5LoginOutcome::Authenticated {
                mrh_session: "0123456789abcdef0123456789abcdef".to_string()
            }
        );
        // Must reject HTTP 401/403 even if a session cookie was present
        assert!(matches!(
            parse_f5_login_response(401, None, &cookies, "Access denied", None),
            F5LoginOutcome::Error(_)
        ));

        let html = r#"
<form id="auth_form" action="/my.policy" method="post">
  <input type="hidden" name="vhost" value="standard" />
  <input type="password" name="_F5_challenge" />
</form>"#;
        match parse_f5_login_response(200, None, &[], html, Some("sess1")) {
            F5LoginOutcome::Challenge {
                form_action,
                code_field,
                hidden_fields,
                ..
            } => {
                assert_eq!(form_action, "/my.policy");
                assert_eq!(code_field, "_F5_challenge");
                assert!(hidden_fields.contains(&("vhost".to_string(), "standard".to_string())));
            }
            other => panic!("Expected Challenge, got {other:?}"),
        }
    }

    #[test]
    fn parses_f5_vpn_profile_xml_routes_and_dns() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<favorite>
  <object ID="/Common/corp_na">
    <Session_ID>abcdef123456</Session_ID>
    <ur_Z>res-z-99</ur_Z>
    <DNS0>10.50.0.53</DNS0>
    <DNS1>10.50.0.54</DNS1>
    <MTU>1360</MTU>
    <LAN0>10.50.3.4/255.255.0.0 172.18.9.1 255.255.0.0</LAN0>
    <LAN_exclude>192.168.1.77/24</LAN_exclude>
  </object>
</favorite>"#;
        let prof = parse_f5_vpn_profile_xml(xml, "fallback").unwrap();
        assert_eq!(prof.session_id, "abcdef123456");
        assert_eq!(prof.resource_z, "res-z-99");
        assert_eq!(prof.mtu, 1360);
        assert_eq!(prof.dns_servers, vec!["10.50.0.53", "10.50.0.54"]);
        assert_eq!(prof.include_routes, vec!["10.50.0.0/16", "172.18.0.0/16"]);
        assert_eq!(prof.exclude_routes, vec!["192.168.1.0/24"]);
    }

    #[test]
    fn round_trips_f5_ppp_frames_with_optional_addr_ctrl() {
        let payload = [0x45u8, 0x00, 0x00, 0x14, 0x11, 0x22];
        let wire = encode_f5_ppp_frame(PPP_PROTO_IPV4, &payload);
        let len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        assert_eq!(len, wire.len() - 2);
        let (proto, body) = decode_f5_ppp_body(&wire[2..]).unwrap();
        assert_eq!(proto, PPP_PROTO_IPV4);
        assert_eq!(body, &payload);

        // Also handle optional 0xFF 0x03 HDLC prefix
        let mut with_ac = vec![0xFF, 0x03];
        with_ac.extend_from_slice(&wire[2..]);
        let (proto2, body2) = decode_f5_ppp_body(&with_ac).unwrap();
        assert_eq!(proto2, PPP_PROTO_IPV4);
        assert_eq!(body2, &payload);

        // HTTP >= 400 error bodies mentioning OTP must fail closed and cookie matching must be exact
        assert!(matches!(
            parse_f5_login_response(403, None, &[], "Access denied: mfa otp failed", None),
            F5LoginOutcome::Error(_)
        ));
        assert_eq!(
            extract_mrh_session(&["X_MRHSession=forged; Path=/".to_string()]),
            None
        );
    }

    #[test]
    fn f5_handles_2fa_banner_webtop_query_and_entity_order() {
        let cookies = vec!["MRHSession=abcdef0123456789; Path=/; Secure".to_string()];
        // Redirect to /my.policy?return=/vdesk/webtop must NOT be treated as Authenticated
        assert!(matches!(
            parse_f5_login_response(302, Some("/my.policy?return=/vdesk/webtop"), &cookies, "", None),
            F5LoginOutcome::Error(_)
        ));
        // HTTP 200 2FA challenge with credentials_table_postheader banner + readonly username must return Challenge
        let html = r#"
<td id="credentials_table_postheader">Enter your SMS passcode</td>
<form action="/my.policy" method="post">
  <input type="text" name="username" value="jdoe" readonly />
  <input type="password" name="_F5_challenge" />
</form>"#;
        match parse_f5_login_response(200, None, &cookies, html, None) {
            F5LoginOutcome::Challenge { code_field, prompt, .. } => {
                assert_eq!(code_field, "_F5_challenge");
                assert_eq!(prompt, "Enter your SMS passcode");
            }
            other => panic!("Expected Challenge, got {other:?}"),
        }
        // &amp; must be decoded last so &amp;quot; stays &quot;
        assert_eq!(decode_html_entities("a&amp;quot;b&amp;c"), "a&quot;b&c");
    }
}
