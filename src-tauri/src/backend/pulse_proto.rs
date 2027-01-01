#![allow(dead_code)]

//! Pure-Rust Ivanti / Pulse Connect Secure SSL VPN protocol helpers:
//! - Web form & secondary 2FA/TOTP challenge parser (`/dana-na/auth/.../login.cgi` -> `DSID` cookie)
//! - IF-T/TLS 1.0 packet framing (Juniper vendor ID `0x00005597` + 16-byte header)
//! - IF-T configuration AVP parser (assigned IPv4, MTU, DNS servers, split include/exclude routes)

use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;

pub const IFT_VENDOR_TCG: u32 = 0x0000_5597;
pub const IFT_VENDOR_JUNIPER: u32 = 0x0000_0A4C;

pub const IFT_TYPE_VERSION_REQ: u32 = 0x0000_0001;
pub const IFT_TYPE_VERSION_RESP: u32 = 0x0000_0002;
pub const IFT_TYPE_CLIENT_AUTH_REQ: u32 = 0x0000_0003;
pub const IFT_TYPE_CLIENT_AUTH_SEL: u32 = 0x0000_0004;
pub const IFT_TYPE_CLIENT_AUTH_CHAL: u32 = 0x0000_0005;
pub const IFT_TYPE_CLIENT_AUTH_RESP: u32 = 0x0000_0006;
pub const IFT_TYPE_AUTH_RESULT: u32 = 0x0000_0007;
pub const IFT_TYPE_IP_PACKET: u32 = 0x0000_0004;
pub const IFT_TYPE_KEEPALIVE: u32 = 0x0000_0007;
pub const IFT_TYPE_CONFIG: u32 = 0x0000_0006;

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
static ERR_MSG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)(?:class\s*=\s*["'][^"']*(?:err|alert)[^"']*["'][^>]*>|id\s*=\s*["']errorMsg["'][^>]*>)\s*([^<]{4,180})"#).unwrap()
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PulseLoginOutcome {
    Authenticated {
        dsid: String,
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
pub struct PulseTunnelConfig {
    pub ip_address: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
}

/// Extracts `DSID=<token>` from HTTP `Set-Cookie` headers (exact cookie name match).
pub fn extract_dsid_from_cookies(set_cookies: &[String]) -> Option<String> {
    for raw in set_cookies {
        let first_pair = raw.split(';').next().unwrap_or("");
        let Some((name, val)) = first_pair.split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("DSID") {
            let s = val.trim();
            if !s.is_empty() && !s.eq_ignore_ascii_case("deleted") {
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

fn is_preferred_pulse_otp_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "password#2"
        || n.contains("passcode")
        || n.contains("otp")
        || n.contains("token")
        || n.contains("code")
        || n.contains("sms")
        || n.contains("response")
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

/// Parses an Ivanti / Pulse Connect Secure login HTTP response to detect:
/// - `DSID` authentication success cookie
/// - Secondary 2FA / Defender / TOTP / Next-Token HTML challenge form
/// - Authentication error message
pub fn parse_pulse_login_response(
    status: u16,
    set_cookies: &[String],
    body: &str,
) -> PulseLoginOutcome {
    if status >= 400 {
        if let Some(cap) = ERR_MSG_RE.captures(body)
            && let Some(msg) = cap.get(1)
        {
            let clean = msg.as_str().trim();
            if !clean.is_empty() {
                return PulseLoginOutcome::Error(format!("Pulse login failed: {clean}"));
            }
        }
        return PulseLoginOutcome::Error(format!("Pulse authentication failed (HTTP {status})."));
    }

    if let Some(dsid) = extract_dsid_from_cookies(set_cookies) {
        return PulseLoginOutcome::Authenticated { dsid };
    }

    // Check explicit 2FA challenge forms BEFORE generic HTTP-200 error/alert banner regexes
    // so Pulse/Ivanti challenge pages showing `<div class="alert">Enter SMS code</div>` succeed.
    let err_banner = ERR_MSG_RE
        .captures(body)
        .and_then(|c| c.get(1))
        .map(|m| decode_html_entities(m.as_str().trim()))
        .filter(|s| !s.is_empty());

    let form_scope = FORM_BLOCK_RE
        .find_iter(body)
        .map(|m| m.as_str())
        .find(|f| {
            let fl = f.to_ascii_lowercase();
            fl.contains("frmdefender")
                || fl.contains("frmnexttoken")
                || fl.contains("frmtotp")
                || fl.contains("password#2")
                || fl.contains("passcode")
                || fl.contains("otp")
                || fl.contains("sms")
        })
        .or_else(|| FORM_BLOCK_RE.find(body).map(|m| m.as_str()));

    let lower = body.to_ascii_lowercase();
    let looks_like_2fa = lower.contains("frmdefender")
        || lower.contains("frmnexttoken")
        || lower.contains("frmtotp")
        || lower.contains("password#2")
        || lower.contains("passcode")
        || lower.contains("otp")
        || lower.contains("verification code")
        || lower.contains("enter your token")
        || lower.contains("two-factor")
        || lower.contains("sms");

    if looks_like_2fa && let Some(scope) = form_scope {
        let form_action = FORM_ACTION_RE
            .captures(scope)
            .and_then(|c| c.get(1))
            .map(|m| decode_html_entities(m.as_str().trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/dana-na/auth/url_default/login.cgi".to_string());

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
                if preferred_code_field.is_empty() && is_preferred_pulse_otp_field(&name) {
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

        if !code_field.is_empty()
            || scope.to_ascii_lowercase().contains("frmdefender")
            || scope.to_ascii_lowercase().contains("frmnexttoken")
            || scope.to_ascii_lowercase().contains("frmtotp")
        {
            if code_field.is_empty() {
                code_field = "password#2".to_string();
            }
            let prompt = err_banner
                .unwrap_or_else(|| "Enter your Ivanti / Pulse verification code".to_string());
            return PulseLoginOutcome::Challenge {
                prompt,
                form_action,
                code_field,
                hidden_fields,
            };
        }
    }

    if let Some(clean) = err_banner {
        return PulseLoginOutcome::Error(format!("Pulse login failed: {clean}"));
    }

    PulseLoginOutcome::Error("Pulse login did not return a DSID session cookie (check credentials or realm).".to_string())
}

/// Encodes a 16-byte IF-T/TLS framing header followed by `payload`.
/// Header format (big-endian): `[vendor_id: u32][msg_type: u32][total_len: u32][seq_id: u32]`
pub fn encode_ift_frame(vendor_id: u32, msg_type: u32, seq_id: u32, payload: &[u8]) -> Vec<u8> {
    if payload.len() > 65520 {
        return Vec::new();
    }
    let total_len = (16 + payload.len()) as u32;
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&vendor_id.to_be_bytes());
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&seq_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes a 16-byte IF-T/TLS header -> `(vendor_id, msg_type, payload_len, seq_id)`.
pub fn decode_ift_header(hdr: &[u8; 16]) -> Option<(u32, u32, usize, u32)> {
    let vendor_id = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let msg_type = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let total_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let seq_id = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    if !(16..=65536).contains(&total_len) {
        return None;
    }
    Some((vendor_id, msg_type, total_len - 16, seq_id))
}

/// Builds the initial IF-T/TLS `DSID` authentication packet sent after HTTP `Upgrade: IF-T/TLS 1.0`.
pub fn build_pulse_dsid_auth_frame(dsid: &str, seq_id: u32) -> Vec<u8> {
    use zeroize::Zeroize;
    let mut clean_dsid = crate::backend::gp_auth::sanitize_http_header_token(dsid);
    let mut body = format!("clientHostname=GPClientOpen\ncookie=DSID={clean_dsid}\n");
    clean_dsid.zeroize();
    let frame = encode_ift_frame(IFT_VENDOR_JUNIPER, IFT_TYPE_CLIENT_AUTH_RESP, seq_id, body.as_bytes());
    body.zeroize();
    frame
}

/// Parses Pulse IF-T configuration payload (supports both ASCII `key=value` AVPs and Juniper binary IPv4 TLVs).
pub fn parse_pulse_config_payload(payload: &[u8]) -> PulseTunnelConfig {
    let mut cfg = PulseTunnelConfig {
        mtu: 1380,
        ..Default::default()
    };

    // 1. ASCII / UTF-8 AVP attributes (sent by Pulse IF-T/TLS text config messages)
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
            "ip" | "ipaddr" | "internal_ip4_address" | "client_ip" => {
                if let Ok(ip) = val.parse::<Ipv4Addr>()
                    && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                {
                    cfg.ip_address = ip.to_string();
                }
            }
            "mtu" | "internal_ip4_mtu" => {
                if let Ok(m) = val.parse::<u32>()
                    && (576..=1500).contains(&m) {
                        cfg.mtu = m;
                    }
            }
            "dns" | "dns_server" | "internal_ip4_dns" => {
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
            "split_include" | "include" | "route" => {
                for tok in val.split([',', ' ', ';']) {
                    if cfg.include_routes.len() >= 512 {
                        break;
                    }
                    if let Some(cidr) = normalize_route_token(tok)
                        && !cfg.include_routes.contains(&cidr) {
                            cfg.include_routes.push(cidr);
                        }
                }
            }
            "split_exclude" | "exclude" => {
                for tok in val.split([',', ' ', ';']) {
                    if cfg.exclude_routes.len() >= 512 {
                        break;
                    }
                    if let Some(cidr) = normalize_route_token(tok)
                        && !cfg.exclude_routes.contains(&cidr) {
                            cfg.exclude_routes.push(cidr);
                        }
                }
            }
            _ => {}
        }
    }

    // 2. Binary Juniper TLV fallback: [attr_type: u16][flags_and_len: u32 (low 24 bits = len)][value]
    if cfg.ip_address.is_empty() {
        let mut pos = 0usize;
        while pos + 6 <= payload.len() {
            let attr_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
            let raw_len = u32::from_be_bytes([0, payload[pos + 3], payload[pos + 4], payload[pos + 5]]) as usize;
            pos += 6;
            if raw_len == 0 {
                continue;
            }
            if pos + raw_len > payload.len() {
                break;
            }
            let val = &payload[pos..pos + raw_len];
            pos += raw_len;

            match attr_type {
                0x0001 | 0x4001 if raw_len == 4 => {
                    let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                    if crate::backend::gp_auth::is_usable_tunnel_ipv4(ip) {
                        cfg.ip_address = ip.to_string();
                    }
                }
                0x0002 | 0x4002 if raw_len == 4 => {
                    let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                    if crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                        && cfg.dns_servers.len() < 8
                    {
                        let s = ip.to_string();
                        if !cfg.dns_servers.contains(&s) {
                            cfg.dns_servers.push(s);
                        }
                    }
                }
                0x0004 | 0x4005 if raw_len == 2 => {
                    let m = u16::from_be_bytes([val[0], val[1]]) as u32;
                    if (576..=1500).contains(&m) {
                        cfg.mtu = m;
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

fn normalize_route_token(raw: &str) -> Option<String> {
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
    fn parses_pulse_dsid_and_2fa_challenge_form() {
        let cookies = vec!["DSID=9f8e7d6c5b4a3210; path=/; secure; HttpOnly".to_string()];
        assert_eq!(
            parse_pulse_login_response(302, &cookies, ""),
            PulseLoginOutcome::Authenticated {
                dsid: "9f8e7d6c5b4a3210".to_string()
            }
        );

        let html = r#"
<form name="frmDefender" action="/dana-na/auth/url_default/login.cgi" method="POST">
  <input type="hidden" name="key" value="tok-key-99" />
  <input type="hidden" name="btnContinue" value="Sign In" />
  <input type="password" name="password#2" />
</form>"#;
        match parse_pulse_login_response(200, &[], html) {
            PulseLoginOutcome::Challenge {
                form_action,
                code_field,
                hidden_fields,
                ..
            } => {
                assert_eq!(form_action, "/dana-na/auth/url_default/login.cgi");
                assert_eq!(code_field, "password#2");
                assert!(hidden_fields.contains(&("key".to_string(), "tok-key-99".to_string())));
            }
            other => panic!("Expected Challenge, got {other:?}"),
        }
    }

    #[test]
    fn round_trips_pulse_ift_tls_frame_and_parses_config_avps() {
        let payload = b"ip=10.77.12.45\nmtu=1360\ndns=10.77.0.53, 1.1.1.1\nsplit_include=10.77.5.9/16,172.20.4.2/255.255.0.0\nsplit_exclude=192.168.1.88/24\n";
        let frame = encode_ift_frame(IFT_VENDOR_JUNIPER, IFT_TYPE_CONFIG, 7, payload);
        let hdr: [u8; 16] = frame[..16].try_into().unwrap();
        let (vendor, mtype, plen, seq) = decode_ift_header(&hdr).unwrap();
        assert_eq!(vendor, IFT_VENDOR_JUNIPER);
        assert_eq!(mtype, IFT_TYPE_CONFIG);
        assert_eq!(plen, payload.len());
        assert_eq!(seq, 7);

        let cfg = parse_pulse_config_payload(&frame[16..]);
        assert_eq!(cfg.ip_address, "10.77.12.45");
        assert_eq!(cfg.mtu, 1360);
        assert_eq!(cfg.dns_servers, vec!["10.77.0.53", "1.1.1.1"]);
        assert_eq!(cfg.include_routes, vec!["10.77.0.0/16", "172.20.0.0/16"]);
        assert_eq!(cfg.exclude_routes, vec!["192.168.1.0/24"]);

        // DSID auth frame must sanitize CR/LF injection characters
        let auth_frame = build_pulse_dsid_auth_frame("tok\r\nevil=1", 1);
        let auth_body = std::str::from_utf8(&auth_frame[16..]).unwrap();
        assert!(auth_body.contains("cookie=DSID=tokevil=1\n"));
        assert!(!auth_body.contains('\r'));

        // Oversized IF-T/TLS payload must return empty instead of emitting unparseable frame
        assert!(encode_ift_frame(IFT_VENDOR_JUNIPER, IFT_TYPE_IP_PACKET, 1, &vec![0u8; 65521]).is_empty());

        // HTTP >= 400 error bodies mentioning OTP must fail closed (not prompt for 2FA), and
        // non-DSID cookies containing DSID= as a substring must not be accepted.
        assert!(matches!(
            parse_pulse_login_response(401, &[], "Unauthorized: invalid otp or passcode"),
            PulseLoginOutcome::Error(_)
        ));
        assert_eq!(
            extract_dsid_from_cookies(&["NotDSID=spoofed; Path=/".to_string()]),
            None
        );

        // HTTP 200 2FA challenge with alert banner + readonly username must still return Challenge
        let banner_2fa = r#"
<div class="alert">Enter your SMS passcode</div>
<form name="frmDefender" action="login.cgi" method="POST">
  <input type="text" name="username" value="jdoe" readonly />
  <input type="password" name="password#2" />
</form>"#;
        match parse_pulse_login_response(200, &[], banner_2fa) {
            PulseLoginOutcome::Challenge { code_field, prompt, .. } => {
                assert_eq!(code_field, "password#2");
                assert_eq!(prompt, "Enter your SMS passcode");
            }
            other => panic!("Expected Challenge, got {other:?}"),
        }
        assert_eq!(decode_html_entities("x&amp;lt;y"), "x&lt;y");
    }
}
