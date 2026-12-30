//! Pure-Rust Cisco AnyConnect (CSTP) XML POST authenticator and STF tunnel frame codec.

use roxmltree::Document;

pub const CSTP_MAGIC: [u8; 4] = [b'S', b'T', b'F', 0x01];
#[allow(dead_code)]
pub const CSTP_PKT_DATA: u8 = 0x00;
#[allow(dead_code)]
pub const CSTP_PKT_DPD_REQ: u8 = 0x03;
#[allow(dead_code)]
pub const CSTP_PKT_DPD_RESP: u8 = 0x04;
#[allow(dead_code)]
pub const CSTP_PKT_DISCONNECT: u8 = 0x05;
#[allow(dead_code)]
pub const CSTP_PKT_KEEPALIVE: u8 = 0x07;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CstpAuthStep {
    Authenticated { session_token: String },
    NeedsCredentials {
        opaque_xml: String,
        action_path: String,
        prompt: String,
        group_name: Option<String>,
        is_challenge: bool,
        secondary_field: Option<String>,
    },
    Failed(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CstpTunnelConfig {
    pub ip_address: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[allow(dead_code)]
pub fn build_init_xml(group: &str) -> String {
    let group_tag = if group.trim().is_empty() {
        String::new()
    } else {
        format!("<group-access>{}</group-access>", xml_escape(group.trim()))
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\">\n\
  <version who=\"vpn\">4.10.07061</version>\n\
  <device-id>android</device-id>\n\
  <group-select>{}</group-select>\n\
  {}\n\
</config-auth>",
        xml_escape(group.trim()),
        group_tag
    )
}

#[allow(dead_code)]
pub fn build_auth_reply_xml(
    opaque_xml: &str,
    group: &str,
    username: &str,
    password: &str,
    otp: Option<&str>,
) -> String {
    let secondary = match otp {
        Some(code) if !code.trim().is_empty() => format!(
            "\n    <secondary_password>{}</secondary_password>\n    <answer>{}</answer>",
            xml_escape(code.trim()),
            xml_escape(code.trim())
        ),
        _ => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">\n\
  <version who=\"vpn\">4.10.07061</version>\n\
  <device-id>android</device-id>\n\
  {}\n\
  <auth>\n\
    <group-select>{}</group-select>\n\
    <username>{}</username>\n\
    <password>{}</password>{}\n\
  </auth>\n\
</config-auth>",
        opaque_xml,
        xml_escape(group.trim()),
        xml_escape(username.trim()),
        xml_escape(password),
        secondary
    )
}

#[allow(dead_code)]
pub fn parse_cstp_auth_xml(xml: &str) -> CstpAuthStep {
    let Ok(doc) = Document::parse(xml) else {
        return CstpAuthStep::Failed("Failed to parse AnyConnect server response.".to_string());
    };

    if let Some(tok) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("session-token"))
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return CstpAuthStep::Authenticated {
            session_token: tok.to_string(),
        };
    }

    let err_msg = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("error"))
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let auth_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("auth"));

    let Some(auth) = auth_node else {
        return CstpAuthStep::Failed(
            err_msg.unwrap_or_else(|| "AnyConnect authentication failed.".to_string()),
        );
    };

    let auth_id = auth.attribute("id").unwrap_or("");
    if auth_id.eq_ignore_ascii_case("failure") {
        return CstpAuthStep::Failed(
            err_msg.unwrap_or_else(|| "AnyConnect credentials were rejected.".to_string()),
        );
    }

    let prompt = auth
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("message"))
        .and_then(|n| n.text())
        .map(str::trim)
        .unwrap_or("Enter credentials")
        .to_string();

    let action_path = auth
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("form"))
        .and_then(|f| f.attribute("action"))
        .unwrap_or("/")
        .to_string();

    let opaque_xml = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("opaque"))
        .map(|n| xml[n.range()].to_string())
        .unwrap_or_default();

    let mut has_username = false;
    let mut secondary_field = None;
    for inp in auth
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("input"))
    {
        let name = inp.attribute("name").unwrap_or("");
        if name.eq_ignore_ascii_case("username") {
            has_username = true;
        } else if name.eq_ignore_ascii_case("secondary_password")
            || name.eq_ignore_ascii_case("answer")
        {
            secondary_field = Some(name.to_string());
        }
    }

    let is_challenge = auth_id.eq_ignore_ascii_case("challenge")
        || (!has_username && secondary_field.is_some());

    let group_name = auth
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("option"))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    CstpAuthStep::NeedsCredentials {
        opaque_xml,
        action_path,
        prompt,
        group_name,
        is_challenge,
        secondary_field,
    }
}

fn netmask_to_prefix(mask: &str) -> Option<u32> {
    if let Ok(p) = mask.trim().parse::<u32>() {
        return (p <= 32).then_some(p);
    }
    let mask_ip: std::net::Ipv4Addr = mask.trim().parse().ok()?;
    let m = u32::from(mask_ip);
    if m != 0 && m.leading_ones() + m.trailing_zeros() != 32 {
        return None;
    }
    Some(m.leading_ones())
}

/// Parses `CONNECT /CSCOSSLC/tunnel` HTTP response headers into `CstpTunnelConfig`.
#[allow(dead_code)]
pub fn parse_cstp_connect_headers(raw_headers: &str) -> Result<CstpTunnelConfig, String> {
    let mut lines = raw_headers.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if status_code != "200" {
        return Err(format!("AnyConnect CSTP connection rejected: {status_line}"));
    }

    let mut ip_address = String::new();
    let mut mtu: u32 = 1326;
    let mut dns_servers = Vec::new();
    let mut include_routes = Vec::new();
    let mut exclude_routes = Vec::new();

    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "x-cstp-address" => {
                if let Ok(ip) = val.parse::<std::net::Ipv4Addr>()
                    && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                {
                    ip_address = ip.to_string();
                }
            }
            "x-cstp-mtu" => {
                if let Ok(m) = val.parse::<u32>()
                    && (576..=1500).contains(&m) {
                        mtu = m;
                    }
            }
            "x-cstp-dns" => {
                if dns_servers.len() < 8
                    && let Ok(ip) = val.parse::<std::net::Ipv4Addr>()
                    && crate::backend::gp_auth::is_usable_tunnel_ipv4(ip)
                {
                    let s = ip.to_string();
                    if !dns_servers.iter().any(|d| d == &s) {
                        dns_servers.push(s);
                    }
                }
            }
            "x-cstp-split-include" => {
                if include_routes.len() < 512
                    && let Some((net, mask)) = val.split_once('/')
                    && let Ok(net_ip) = net.trim().parse::<std::net::Ipv4Addr>()
                    && let Some(prefix) = netmask_to_prefix(mask)
                {
                    let mask_bits = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
                    let masked_ip = std::net::Ipv4Addr::from(u32::from(net_ip) & mask_bits);
                    let cidr = format!("{masked_ip}/{prefix}");
                    if !include_routes.iter().any(|r| r == &cidr) {
                        include_routes.push(cidr);
                    }
                }
            }
            "x-cstp-split-exclude" => {
                if exclude_routes.len() < 512
                    && let Some((net, mask)) = val.split_once('/')
                    && let Ok(net_ip) = net.trim().parse::<std::net::Ipv4Addr>()
                    && let Some(prefix) = netmask_to_prefix(mask)
                {
                    let mask_bits = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
                    let masked_ip = std::net::Ipv4Addr::from(u32::from(net_ip) & mask_bits);
                    let cidr = format!("{masked_ip}/{prefix}");
                    if !exclude_routes.iter().any(|r| r == &cidr) {
                        exclude_routes.push(cidr);
                    }
                }
            }
            _ => {}
        }
    }

    if ip_address.is_empty() {
        return Err("AnyConnect server did not return a VPN IP address (X-CSTP-Address).".to_string());
    }
    if include_routes.is_empty() {
        include_routes.push("0.0.0.0/0".to_string());
    }

    Ok(CstpTunnelConfig {
        ip_address,
        mtu,
        dns_servers,
        include_routes,
        exclude_routes,
    })
}

/// Encodes a CSTP 8-byte `STF\x01` frame.
#[allow(dead_code)]
pub fn encode_cstp_frame(pkt_type: u8, payload: &[u8]) -> Vec<u8> {
    if payload.len() > u16::MAX as usize {
        return Vec::new();
    }
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&CSTP_MAGIC);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.push(pkt_type);
    frame.push(0x00);
    frame.extend_from_slice(payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cstp_auth_and_connect_headers() {
        let init_resp = r#"<config-auth client="vpn" type="auth-request">
          <opaque isfor="sg"><tunnel-group>Employees</tunnel-group></opaque>
          <auth id="main">
            <message>Please enter your username and password.</message>
            <form action="/+webvpn+/index.html">
              <input type="text" name="username"/>
              <input type="password" name="password"/>
            </form>
          </auth>
        </config-auth>"#;
        match parse_cstp_auth_xml(init_resp) {
            CstpAuthStep::NeedsCredentials { action_path, is_challenge, .. } => {
                assert_eq!(action_path, "/+webvpn+/index.html");
                assert!(!is_challenge);
            }
            other => panic!("unexpected step: {other:?}"),
        }

        let complete_resp = r#"<config-auth client="vpn" type="complete">
          <session-token>WEBVPN_SESSION_XYZ</session-token>
        </config-auth>"#;
        assert_eq!(
            parse_cstp_auth_xml(complete_resp),
            CstpAuthStep::Authenticated {
                session_token: "WEBVPN_SESSION_XYZ".to_string()
            }
        );

        let headers = "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Address: 10.90.1.55\r\nX-CSTP-MTU: 1380\r\nX-CSTP-DNS: 10.90.0.53\r\nX-CSTP-Split-Include: 10.90.5.7/255.255.0.0\r\nX-CSTP-Split-Exclude: 192.168.1.99/255.255.255.0\r\n";
        let cfg = parse_cstp_connect_headers(headers).unwrap();
        assert_eq!(cfg.ip_address, "10.90.1.55");
        assert_eq!(cfg.mtu, 1380);
        assert_eq!(cfg.dns_servers, vec!["10.90.0.53"]);
        assert_eq!(cfg.include_routes, vec!["10.90.0.0/16"]);
        assert_eq!(cfg.exclude_routes, vec!["192.168.1.0/24"]);

        let frame = encode_cstp_frame(CSTP_PKT_DATA, &[0x45, 0x00, 0x00, 0x14]);
        assert_eq!(&frame[..4], b"STF\x01");
        assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), 4);
        assert_eq!(frame[6], CSTP_PKT_DATA);
        assert!(encode_cstp_frame(CSTP_PKT_DATA, &vec![0u8; 70_000]).is_empty());
    }
}
