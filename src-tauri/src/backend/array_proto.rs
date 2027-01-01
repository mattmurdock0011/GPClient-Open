#![allow(dead_code)]

//! Pure-Rust Array Networks SSL VPN (`--protocol=array`) protocol helpers:
//! - `/prx/000/http/localhost/login` form + 2FA challenge parser (`AN_global_var_cookie`)
//! - `/prx/000/http/localhost/addrcfg` tunnel config parser (IPv4, netmask, MTU, DNS, split routes)
//! - Framed Array TLS tunnel (`/vpntunnel`) 4-byte `[flags: u16 BE][len: u16 BE]` packet codec

use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;

pub const ARRAY_FLAG_DATA: u16 = 0x0000;
pub const ARRAY_FLAG_DATA_ALT: u16 = 0x0001;
pub const ARRAY_FLAG_KEEPALIVE: u16 = 0x0002;
pub const ARRAY_FLAG_DISCONNECT: u16 = 0x0003;

static ARRAY_COOKIE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:AN_global_var_cookie|an_session|AN_SESSION)=([^;\s]+)"#).unwrap()
});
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
    Regex::new(r#"(?is)(?:class\s*=\s*["'][^"']*(?:err|alert|warn)[^"']*["'][^>]*>|error_msg\s*=\s*["'])([^<"']{4,180})"#).unwrap()
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrayLoginOutcome {
    Authenticated {
        session_cookie: String,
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
pub struct ArrayTunnelConfig {
    pub ip_address: String,
    pub netmask: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
    pub tunnel_path: String,
}

/// Extracts `AN_global_var_cookie` / `an_session` from HTTP `Set-Cookie` headers or response body.
pub fn extract_array_session_cookie(set_cookies: &[String], body: &str) -> Option<String> {
    for raw in set_cookies {
        let first_pair = raw.split(';').next().unwrap_or("");
        let Some((name, val)) = first_pair.split_once('=') else {
            continue;
        };
        let cname = name.trim();
        if cname.eq_ignore_ascii_case("AN_global_var_cookie")
            || cname.eq_ignore_ascii_case("an_session")
        {
            let s = val.trim();
            if !s.is_empty() && !s.eq_ignore_ascii_case("deleted") && s != "0" {
                return Some(s.to_string());
            }
        }
    }
    if let Some(cap) = ARRAY_COOKIE_RE.captures(body)
        && let Some(val) = cap.get(1)
    {
        let raw_token = val.as_str().trim();
        let s = raw_token.trim_matches('"').trim_matches('\'');
        // Reject JavaScript identifier expressions such as `AN_global_var_cookie=document.cookie;`.
        let looks_like_js_expr = s.eq_ignore_ascii_case("document.cookie")
            || s.starts_with("document.")
            || s.starts_with("window.")
            || s.starts_with("location.");
        if s.len() >= 12
            && !looks_like_js_expr
            && !s.eq_ignore_ascii_case("deleted")
            && !s.eq_ignore_ascii_case("null")
            && s.bytes().any(|b| b.is_ascii_digit())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Some(s.to_string());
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

fn is_preferred_array_otp_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "pwd2"
        || n.contains("passcode")
        || n.contains("otp")
        || n.contains("token")
        || n.contains("code")
        || n.contains("sms")
        || n.contains("challenge")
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

/// Parses an Array Networks SSL VPN `/prx/000/http/localhost/login` response.
pub fn parse_array_login_response(
    status: u16,
    set_cookies: &[String],
    body: &str,
) -> ArrayLoginOutcome {
    if status >= 400 {
        if let Some(cap) = ERR_RE.captures(body)
            && let Some(msg) = cap.get(1)
        {
            let clean = msg.as_str().trim();
            if !clean.is_empty() {
                return ArrayLoginOutcome::Error(format!("Array VPN login failed: {clean}"));
            }
        }
        return ArrayLoginOutcome::Error(format!("Array VPN authentication failed (HTTP {status})."));
    }

    if let Some(session_cookie) = extract_array_session_cookie(set_cookies, body) {
        return ArrayLoginOutcome::Authenticated { session_cookie };
    }

    // Evaluate explicit 2FA challenge forms BEFORE generic HTTP-200 warning/alert banner regexes
    // so Array challenge pages with info/retry banners are not aborted as login errors.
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
            fl.contains("pwd2")
                || fl.contains("passcode")
                || fl.contains("otp")
                || fl.contains("challenge")
                || fl.contains("sms")
        })
        .or_else(|| FORM_BLOCK_RE.find(body).map(|m| m.as_str()));

    let lower = body.to_ascii_lowercase();
    let looks_like_2fa = lower.contains("passcode")
        || lower.contains("otp")
        || lower.contains("token code")
        || lower.contains("sms")
        || lower.contains("challenge")
        || lower.contains("pwd2")
        || lower.contains("verification code");

    if looks_like_2fa && let Some(scope) = form_scope {
        let form_action = FORM_ACTION_RE
            .captures(scope)
            .and_then(|c| c.get(1))
            .map(|m| decode_html_entities(m.as_str().trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/prx/000/http/localhost/login".to_string());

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
                if preferred_code_field.is_empty() && is_preferred_array_otp_field(&name) {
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

        if !code_field.is_empty() || scope.to_ascii_lowercase().contains("pwd2") {
            if code_field.is_empty() {
                code_field = "pwd2".to_string();
            }
            let prompt = err_banner
                .unwrap_or_else(|| "Enter your Array Networks verification code".to_string());
            return ArrayLoginOutcome::Challenge {
                prompt,
                form_action,
                code_field,
                hidden_fields,
            };
        }
    }

    if let Some(clean) = err_banner {
        return ArrayLoginOutcome::Error(format!("Array VPN login failed: {clean}"));
    }

    ArrayLoginOutcome::Error(
        "Array VPN login did not return a session cookie (verify username, password, or method)."
            .to_string(),
    )
}

/// Parses Array Networks `/prx/000/http/localhost/addrcfg` configuration body
/// (handles `key=value`, colon-separated headers, and XML-like elements).
pub fn parse_array_addrcfg(body: &str) -> Result<ArrayTunnelConfig, String> {
    let mut cfg = ArrayTunnelConfig {
        mtu: 1380,
        tunnel_path: "/vpntunnel".to_string(),
        ..Default::default()
    };

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let pair = match (line.find('='), line.find(':')) {
            (Some(eq), Some(col)) if col < eq => line.split_once(':'),
            (Some(_), _) => line.split_once('='),
            (None, Some(_)) => line.split_once(':'),
            (None, None) => None,
        };
        let Some((k, v)) = pair else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "ip" | "assign_ip" | "client_ip" | "ipaddr" | "x-an-ip" => {
                if let Ok(ip) = val.parse::<Ipv4Addr>()
                    && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                {
                    cfg.ip_address = ip.to_string();
                }
            }
            "netmask" | "mask" | "x-an-netmask" => {
                if let Ok(mask) = val.parse::<Ipv4Addr>() {
                    let m = u32::from(mask);
                    if m == 0 || m.leading_ones() + m.trailing_zeros() == 32 {
                        cfg.netmask = mask.to_string();
                    }
                }
            }
            "mtu" | "x-an-mtu" => {
                if let Ok(m) = val.parse::<u32>()
                    && (576..=1500).contains(&m) {
                        cfg.mtu = m;
                    }
            }
            "tunnel" | "tunnel_path" | "x-an-tunnel" => {
                if val.starts_with('/') && !val.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    cfg.tunnel_path = val.to_string();
                }
            }
            "dns" | "dns1" | "dns2" | "dns_server" | "x-an-dns" => {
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
            "route" | "include" | "split_include" | "x-an-include" => {
                for tok in val.split([',', ';']) {
                    if cfg.include_routes.len() >= 512 {
                        break;
                    }
                    if let Some(cidr) = normalize_route(tok)
                        && !cfg.include_routes.contains(&cidr) {
                            cfg.include_routes.push(cidr);
                        }
                }
            }
            "exclude" | "split_exclude" | "x-an-exclude" => {
                for tok in val.split([',', ';']) {
                    if cfg.exclude_routes.len() >= 512 {
                        break;
                    }
                    if let Some(cidr) = normalize_route(tok)
                        && !cfg.exclude_routes.contains(&cidr) {
                            cfg.exclude_routes.push(cidr);
                        }
                }
            }
            _ => {}
        }
    }

    if cfg.ip_address.is_empty() {
        return Err("Array VPN addrcfg response did not include an assigned IPv4 address.".to_string());
    }
    if cfg.include_routes.is_empty() {
        cfg.include_routes.push("0.0.0.0/0".to_string());
    }
    Ok(cfg)
}

fn normalize_route(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_str, mask_part) = if let Some((a, b)) = trimmed.split_once('/') {
        (a.trim(), b.trim())
    } else {
        let mut parts = trimmed.split_whitespace();
        let ip = parts.next()?;
        let mask = parts.next().unwrap_or("32");
        (ip, mask)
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

/// Builds the Array Networks TLS tunnel HTTP handshake request (`GET /vpntunnel`).
pub fn build_array_tunnel_request(host_port: &str, tunnel_path: &str, session_cookie: &str) -> String {
    use zeroize::Zeroize;
    let clean_host = crate::backend::gp_auth::sanitize_http_header_token(host_port);
    let mut clean_cookie = crate::backend::gp_auth::sanitize_http_header_token(session_cookie);
    let path = if tunnel_path.starts_with('/')
        && !tunnel_path.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        tunnel_path
    } else {
        "/vpntunnel"
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
Host: {clean_host}\r\n\
Cookie: AN_global_var_cookie={clean_cookie}\r\n\
X-AN-Session: {clean_cookie}\r\n\
User-Agent: Mozilla/5.0 (compatible; GPClient-Open)\r\n\
Connection: Keep-Alive\r\n\r\n"
    );
    clean_cookie.zeroize();
    req
}

/// Encodes an Array Networks framed TLS tunnel packet:
/// `[flags: u16 BE][payload_len: u16 BE][payload...]`
pub fn encode_array_frame(flags: u16, payload: &[u8]) -> Vec<u8> {
    if payload.len() > u16::MAX as usize {
        return Vec::new();
    }
    let len = payload.len() as u16;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes a 4-byte Array Networks TLS tunnel header -> `(flags, payload_len)`.
pub fn decode_array_header(hdr: &[u8; 4]) -> Option<(u16, usize)> {
    let flags = u16::from_be_bytes([hdr[0], hdr[1]]);
    let plen = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    Some((flags, plen))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_array_login_cookie_2fa_and_addrcfg() {
        let cookies = vec!["AN_global_var_cookie=arr_tok_987654; Path=/; Secure".to_string()];
        assert_eq!(
            parse_array_login_response(200, &cookies, ""),
            ArrayLoginOutcome::Authenticated {
                session_cookie: "arr_tok_987654".to_string()
            }
        );

        // Must reject JS snippets like `AN_global_var_cookie = document.cookie` or HTTP 401 failures
        let js_false_pos = "<script>var AN_global_var_cookie = document.cookie;</script>";
        assert!(matches!(
            parse_array_login_response(200, &[], js_false_pos),
            ArrayLoginOutcome::Error(_)
        ));
        assert!(matches!(
            parse_array_login_response(401, &cookies, ""),
            ArrayLoginOutcome::Error(_)
        ));

        let html = r#"
<form action="/prx/000/http/localhost/login" method="post">
  <input type="hidden" name="state" value="step2" />
  <input type="password" name="pwd2" placeholder="OTP passcode" />
</form>"#;
        match parse_array_login_response(200, &[], html) {
            ArrayLoginOutcome::Challenge {
                form_action,
                code_field,
                hidden_fields,
                ..
            } => {
                assert_eq!(form_action, "/prx/000/http/localhost/login");
                assert_eq!(code_field, "pwd2");
                assert!(hidden_fields.contains(&("state".to_string(), "step2".to_string())));
            }
            other => panic!("Expected Challenge, got {other:?}"),
        }

        let cfg_text = "\
assign_ip=10.88.14.22\n\
netmask=255.255.255.0\n\
mtu=1364\n\
dns=10.88.0.53, 8.8.8.8\n\
split_include=10.88.5.7/16, 172.22.9.3 255.255.0.0\n\
split_exclude=192.168.0.99/24\n\
tunnel_path=/vpntunnel\n";
        let cfg = parse_array_addrcfg(cfg_text).unwrap();
        assert_eq!(cfg.ip_address, "10.88.14.22");
        assert_eq!(cfg.netmask, "255.255.255.0");
        assert_eq!(cfg.mtu, 1364);
        assert_eq!(cfg.dns_servers, vec!["10.88.0.53", "8.8.8.8"]);
        assert_eq!(cfg.include_routes, vec!["10.88.0.0/16", "172.22.0.0/16"]);
        assert_eq!(cfg.exclude_routes, vec!["192.168.0.0/24"]);
        assert_eq!(cfg.tunnel_path, "/vpntunnel");

        // Non-contiguous netmask must be ignored and spoofed cookie header names rejected
        let bad_mask_cfg = parse_array_addrcfg("assign_ip=10.88.14.22\nnetmask=255.0.255.0\nX-AN-Tunnel: /vpntunnel?a=1\n").unwrap();
        assert!(bad_mask_cfg.netmask.is_empty());
        assert_eq!(bad_mask_cfg.tunnel_path, "/vpntunnel?a=1");
        assert_eq!(
            extract_array_session_cookie(&["X_an_session=forged123456; Path=/".to_string()], ""),
            None
        );

        // HTTP 200 2FA challenge with warn banner + readonly username must return Challenge
        let warn_2fa = r#"
<div class="warn">Enter OTP token</div>
<form action="login" method="post">
  <input type="text" name="uname" value="jdoe" readonly />
  <input type="password" name="pwd2" />
</form>"#;
        match parse_array_login_response(200, &[], warn_2fa) {
            ArrayLoginOutcome::Challenge { code_field, prompt, .. } => {
                assert_eq!(code_field, "pwd2");
                assert_eq!(prompt, "Enter OTP token");
            }
            other => panic!("Expected Challenge, got {other:?}"),
        }
        assert_eq!(decode_html_entities("a&amp;gt;b"), "a&gt;b");
    }

    #[test]
    fn round_trips_array_tunnel_frames() {
        let mut fake_ip = vec![0x45, 0x00, 0x00, 0x18];
        fake_ip.resize(24, 0x55);
        let wire = encode_array_frame(ARRAY_FLAG_DATA, &fake_ip);
        let hdr: [u8; 4] = wire[..4].try_into().unwrap();
        let (flags, plen) = decode_array_header(&hdr).unwrap();
        assert_eq!(flags, ARRAY_FLAG_DATA);
        assert_eq!(plen, fake_ip.len());
        assert_eq!(&wire[4..], fake_ip.as_slice());

        let ka = encode_array_frame(ARRAY_FLAG_KEEPALIVE, &[]);
        let ka_hdr: [u8; 4] = ka[..4].try_into().unwrap();
        assert_eq!(decode_array_header(&ka_hdr), Some((ARRAY_FLAG_KEEPALIVE, 0)));
    }
}
