use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use reqwest::blocking::Client;
use roxmltree::Document;
use urlencoding::{decode, encode};

use crate::models::{AppSettings, GatewayOption};

const DEFAULT_GP_CLIENT_VERSION: &str = "6.3.3-1121";
const CAS_EMBEDDED_DATA_B64: &str = "eyJjYXNfZW1iZWRkZWRfYnJvd3NlciI6InllcyJ9";

#[derive(Debug, Clone)]
pub struct GpClientIdentity {
    pub client_os: &'static str,
    pub os_version: String,
    pub client_version: String,
    pub user_agent: String,
    pub computer: String,
    pub host_id: String,
}

impl GpClientIdentity {
    pub fn from_settings(settings: &AppSettings) -> Self {
        let (client_os, os_version) = match settings.reported_os.as_str() {
            "mac" => ("Mac", "Apple Mac OS X 14.0.0".to_string()),
            "linux" => ("Linux", "Linux Ubuntu 24.04.3 LTS".to_string()),
            "android" => ("Android", "Android 14".to_string()),
            _ => ("Windows", "Microsoft Windows 11 Pro , 64-bit".to_string()),
        };

        let client_version = if settings.client_version.trim().is_empty() {
            DEFAULT_GP_CLIENT_VERSION.to_string()
        } else {
            settings.client_version.trim().to_string()
        };

        let computer = if !settings.custom_hostname.trim().is_empty() {
            settings.custom_hostname.trim().to_string()
        } else {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "workstation".to_string())
        };

        let host_id = if settings.host_id.trim().is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            settings.host_id.trim().to_string()
        };

        let user_agent = format!("PAN GlobalProtect/{client_version} ({os_version})");

        Self {
            client_os,
            os_version,
            client_version,
            user_agent,
            computer,
            host_id,
        }
    }

    pub fn with_version(&self, version: &str) -> Self {
        let trimmed = version.trim();
        if trimmed.is_empty() {
            return self.clone();
        }
        let mut next = self.clone();
        next.client_version = trimmed.to_string();
        next.user_agent = format!("PAN GlobalProtect/{} ({})", next.client_version, next.os_version);
        next
    }
}

#[derive(Debug, Clone)]
pub struct PortalPolicyResult {
    pub gateways: Vec<GatewayOption>,
    pub portal_version: Option<String>,
    pub user_auth_cookie: Option<String>,
    pub prelogon_user_auth_cookie: Option<String>,
    pub connect_method: Option<String>,
}

#[derive(Debug)]
pub enum GpHttpOutcome<T> {
    Ready(T),
    MfaChallenge { message: String, input_str: String },
    FallbackToOpenConnect(String),
}

#[cfg(target_os = "android")]
#[derive(Debug)]
struct AcceptAllCertsVerifier;

#[cfg(target_os = "android")]
impl rustls::client::danger::ServerCertVerifier for AcceptAllCertsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)] // ring avoids CMake/NASM cross-compile deps on Android NDK
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(target_os = "android")]
#[allow(deprecated)] // ring avoids CMake/NASM cross-compile deps on Android NDK
pub fn build_android_rustls_config(ignore_cert_errors: bool) -> Result<rustls::ClientConfig, String> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protokol sürümü ayarlanamadı: {e}"))?;

    let mut cfg = if ignore_cert_errors {
        builder
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAllCertsVerifier))
            .with_no_client_auth()
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(not(target_os = "android"))]
pub fn build_http_client(identity: &GpClientIdentity, ignore_cert_errors: bool) -> Result<Client, String> {
    Client::builder()
        .user_agent(&identity.user_agent)
        .timeout(Duration::from_secs(20))
        .danger_accept_invalid_certs(ignore_cert_errors)
        .build()
        .map_err(|e| format!("HTTP istemcisi başlatılamadı: {e}"))
}

#[cfg(target_os = "android")]
pub fn build_http_client(identity: &GpClientIdentity, ignore_cert_errors: bool) -> Result<Client, String> {
    let tls_cfg = build_android_rustls_config(ignore_cert_errors)?;
    Client::builder()
        .user_agent(&identity.user_agent)
        .timeout(Duration::from_secs(20))
        .tls_backend_preconfigured(tls_cfg)
        .build()
        .map_err(|e| format!("Android HTTP istemcisi başlatılamadı: {e}"))
}

fn normalize_origin(host: &str) -> (String, String) {
    let clean = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string();
    (format!("https://{clean}"), clean)
}

fn is_tls_or_cert_error(err: &reqwest::Error) -> bool {
    let msg = format!("{err:?}").to_ascii_lowercase();
    msg.contains("certificate")
        || msg.contains("tls")
        || msg.contains("ssl")
        || msg.contains("schannel")
        || msg.contains("unknown issuer")
        || msg.contains("hostname")
        || msg.contains("sec_e_")
        || msg.contains("cert")
}

/// Calls `POST /{global-protect|ssl-vpn}/prelogin.esp` matching official GlobalProtect parameters.
/// Returns `Ok(GpHttpOutcome::Ready(region))` on standard auth, or `FallbackToOpenConnect` on SAML / TLS cert prompt.
pub fn prelogin(
    client: &Client,
    host: &str,
    is_gateway: bool,
    identity: &GpClientIdentity,
) -> Result<GpHttpOutcome<String>, String> {
    let (origin, _) = normalize_origin(host);
    let path = if is_gateway {
        "ssl-vpn/prelogin.esp"
    } else {
        "global-protect/prelogin.esp"
    };
    let url = format!("{origin}/{path}");

    let default_browser = if is_gateway { "0" } else { "-10" };
    let params: Vec<(&str, String)> = vec![
        ("tmp", "tmp".to_string()),
        ("clientVer", "4100".to_string()),
        ("clientos", identity.client_os.to_string()),
        ("os-version", identity.os_version.clone()),
        ("host-id", identity.host_id.clone()),
        ("ipv6-support", "yes".to_string()),
        ("default-browser", default_browser.to_string()),
        ("cas-support", "yes".to_string()),
        ("data", CAS_EMBEDDED_DATA_B64.to_string()),
    ];

    let req = if identity.client_os == "Windows" {
        let mut query = params;
        query.push(("kerberos-support", "yes".to_string()));
        client.post(&url).query(&query)
    } else if identity.client_os == "Mac" {
        client
            .post(&url)
            .query(&[("kerberos-support", "yes")])
            .form(&params)
    } else {
        client.post(&url).form(&params)
    };

    let resp = match req.send() {
        Ok(r) => r,
        Err(e) => {
            if is_tls_or_cert_error(&e) {
                return Ok(GpHttpOutcome::FallbackToOpenConnect(format!(
                    "Sertifika doğrulaması OpenConnect onay akışına devrediliyor: {e}"
                )));
            }
            return Err(format!("Prelogin isteği başarısız ({host}): {e}"));
        }
    };

    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Prelogin HTTP hatası ({}): {}", status.as_u16(), body.trim()));
    }

    let doc = Document::parse(&body).map_err(|e| format!("Prelogin XML çözümlenemedi: {e}"))?;
    let prelogin_status = find_descendant_text(&doc, "status").unwrap_or_default();
    if !prelogin_status.is_empty() && !prelogin_status.eq_ignore_ascii_case("success") {
        let msg = find_descendant_text(&doc, "msg").unwrap_or_else(|| prelogin_status.clone());
        return Err(msg);
    }

    if let Some(saml_method) = find_descendant_text(&doc, "saml-auth-method") {
        if !saml_method.trim().is_empty() {
            return Ok(GpHttpOutcome::FallbackToOpenConnect(format!(
                "SAML kimlik doğrulaması tespit edildi ({saml_method}); OpenConnect akışına geçiliyor."
            )));
        }
    }

    let region = find_descendant_text(&doc, "region").unwrap_or_else(|| "Any".to_string());
    Ok(GpHttpOutcome::Ready(region))
}

/// Calls `POST /global-protect/getconfig.esp` with official GlobalProtect parameters
/// (including `host-id`, `serialno`, `clientgpversion`, `host`, and `portal-userauthcookie=empty`)
/// so PAN-OS returns `<portal-userauthcookie>` for single-SMS gateway handoff.
pub fn portal_getconfig(
    client: &Client,
    portal_host: &str,
    username: &str,
    secret: &str,
    input_str: &str,
    region: &str,
    identity: &GpClientIdentity,
) -> Result<GpHttpOutcome<PortalPolicyResult>, String> {
    let (origin, clean_host) = normalize_origin(portal_host);
    let url = format!("{origin}/global-protect/getconfig.esp");

    let form: Vec<(&str, String)> = vec![
        ("user", username.to_string()),
        ("passwd", secret.to_string()),
        ("prelogin-cookie", String::new()),
        ("portal-userauthcookie", "empty".to_string()),
        ("portal-prelogonuserauthcookie", "empty".to_string()),
        ("token", String::new()),
        ("inputStr", input_str.to_string()),
        ("ok", "Login".to_string()),
        ("clientVer", "4100".to_string()),
        ("clientos", identity.client_os.to_string()),
        ("clientgpversion", identity.client_version.clone()),
        ("computer", identity.computer.clone()),
        ("os-version", identity.os_version.clone()),
        ("host-id", identity.host_id.clone()),
        ("ipv6-support", "yes".to_string()),
        ("serialno", identity.host_id.clone()),
        ("csc-digest", String::new()),
        ("config-digest", String::new()),
        ("csc-support", "no".to_string()),
        ("host", clean_host),
        ("swg-auth-token", "0".to_string()),
        ("swg-nonce", "0".to_string()),
    ];

    let resp = client
        .post(&url)
        .form(&form)
        .send()
        .map_err(|e| format!("Portal getconfig isteği başarısız: {e}"))?;

    let status = resp.status();
    let body = resp.text().unwrap_or_default();

    if status.as_u16() == 512 || status.as_u16() == 401 || status.as_u16() == 403 {
        let msg = if input_str.is_empty() {
            "Kullanıcı adı veya şifre reddedildi (HTTP 512)."
        } else {
            "SMS / OTP doğrulama kodu reddedildi veya süresi doldu (HTTP 512)."
        };
        return Err(msg.to_string());
    }
    if !status.is_success() {
        return Err(format!("Portal yapılandırması alınamadı (HTTP {}).", status.as_u16()));
    }

    if let Some((message, next_input_str)) = parse_mfa_challenge(&body) {
        return Ok(GpHttpOutcome::MfaChallenge {
            message,
            input_str: next_input_str,
        });
    }
    if let Some(err_msg) = parse_gp_error(&body) {
        return Err(err_msg);
    }

    let policy = parse_portal_policy_xml(&body, region)?;
    Ok(GpHttpOutcome::Ready(policy))
}

#[derive(Debug, Clone)]
pub enum GatewayLoginAuth<'a> {
    PortalCookie {
        user_auth_cookie: &'a str,
        prelogon_cookie: Option<&'a str>,
    },
    Password {
        secret: &'a str,
        input_str: &'a str,
    },
}

/// Calls `POST /ssl-vpn/login.esp` with official GlobalProtect parameters.
/// When `PortalCookie` is supplied, sends `portal-userauthcookie` with empty `passwd` and `inputStr`
/// so the gateway issues a JNLP tunnel cookie without requesting a second SMS/OTP.
pub fn gateway_login(
    client: &Client,
    gateway: &GatewayOption,
    username: &str,
    auth: GatewayLoginAuth<'_>,
    selection_type: &str,
    connect_method: Option<&str>,
    identity: &GpClientIdentity,
) -> Result<GpHttpOutcome<String>, String> {
    let (origin, clean_host) = normalize_origin(&gateway.host);
    let url = format!("{origin}/ssl-vpn/login.esp");

    let (passwd, portal_cookie, prelogon_cookie, input_str) = match auth {
        GatewayLoginAuth::PortalCookie {
            user_auth_cookie,
            prelogon_cookie,
        } => (
            String::new(),
            if user_auth_cookie.is_empty() {
                "empty".to_string()
            } else {
                user_auth_cookie.to_string()
            },
            prelogon_cookie
                .filter(|v| !v.is_empty())
                .unwrap_or("empty")
                .to_string(),
            String::new(),
        ),
        GatewayLoginAuth::Password { secret, input_str } => (
            secret.to_string(),
            "empty".to_string(),
            "empty".to_string(),
            input_str.to_string(),
        ),
    };

    let resolved_server = resolve_ipv4(&clean_host).unwrap_or_else(|| clean_host.clone());

    let mut form: Vec<(&str, String)> = vec![
        ("user", username.to_string()),
        ("passwd", passwd),
        ("prelogin-cookie", String::new()),
        ("portal-userauthcookie", portal_cookie),
        ("portal-prelogonuserauthcookie", prelogon_cookie),
        ("token", String::new()),
        ("prot", "https:".to_string()),
        ("jnlpReady", "jnlpReady".to_string()),
        ("ok", "Login".to_string()),
        ("direct", "yes".to_string()),
        ("ipv6-support", "yes".to_string()),
        ("clientVer", "4100".to_string()),
        ("clientos", identity.client_os.to_string()),
        ("computer", identity.computer.clone()),
        ("inputStr", input_str.clone()),
        ("os-version", identity.os_version.clone()),
        ("server", resolved_server),
        ("host-id", identity.host_id.clone()),
        ("serialno", identity.host_id.clone()),
        ("preferred-ip", String::new()),
        ("preferred-ipv6", String::new()),
        ("clientgpversion", identity.client_version.clone()),
        ("host", clean_host.clone()),
        ("gw", clean_host.clone()),
        ("gateway-name", clean_host),
        ("internal", "no".to_string()),
        ("selection-type", selection_type.to_string()),
        ("client-ipv6", String::new()),
    ];

    if let Some(cm) = connect_method.filter(|s| !s.trim().is_empty()) {
        form.push(("connect-method", cm.trim().to_string()));
    }

    let resp = client
        .post(&url)
        .form(&form)
        .send()
        .map_err(|e| format!("Gateway login isteği başarısız ({}): {e}", gateway.host))?;

    let status = resp.status();
    let body = resp.text().unwrap_or_default();

    if status.as_u16() == 512 || status.as_u16() == 401 || status.as_u16() == 403 {
        let msg = match auth {
            GatewayLoginAuth::PortalCookie { .. } => "Portal override çerezi gateway tarafından kabul edilmedi (HTTP 512).",
            GatewayLoginAuth::Password { input_str, .. } if !input_str.is_empty() => {
                "SMS / OTP doğrulama kodu reddedildi veya süresi doldu (HTTP 512)."
            }
            GatewayLoginAuth::Password { .. } => "Kullanıcı adı veya şifre reddedildi (HTTP 512).",
        };
        return Err(msg.to_string());
    }
    if !status.is_success() {
        return Err(format!("Gateway oturumu açılamadı (HTTP {}).", status.as_u16()));
    }

    if let Some((message, next_input_str)) = parse_mfa_challenge(&body) {
        return Ok(GpHttpOutcome::MfaChallenge {
            message,
            input_str: next_input_str,
        });
    }
    if let Some(err_msg) = parse_gp_error(&body) {
        return Err(err_msg);
    }

    let cookie = parse_jnlp_gateway_cookie(&body, &identity.computer)?;
    Ok(GpHttpOutcome::Ready(cookie))
}

/// Parses GlobalProtect MFA challenges in all three formats documented by OpenConnect (`gpst.c`):
/// 1) XML: `<challenge><user>...</user><inputstr>...</inputstr><respmsg>...</respmsg></challenge>`
/// 2) Raw JavaScript: `var respStatus = "Challenge"; var respMsg = "..."; thisForm.inputStr.value = "...";`
/// 3) HTML-wrapped JavaScript: `<html><body>var respStatus = "Challenge"; ...</body></html>`
pub fn parse_mfa_challenge(body: &str) -> Option<(String, String)> {
    // 1. XML `<challenge>` format (case-insensitive tag matching)
    if let Ok(doc) = Document::parse(body) {
        let root = doc.root_element();
        if root.tag_name().name().eq_ignore_ascii_case("challenge") {
            let input_str = find_descendant_text_ci(&doc, "inputstr").unwrap_or_default();
            let message = find_descendant_text_ci(&doc, "respmsg")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Enter the OTP Token".to_string());
            if !input_str.is_empty() || !message.is_empty() {
                return Some((message, input_str));
            }
        }
    }

    // 2 & 3. Raw JS or HTML-wrapped JS challenge
    if !body.contains("Challenge") {
        return None;
    }

    let message = extract_js_var(body, "respMsg")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Enter the OTP Token".to_string());

    let input_str = extract_js_var(body, "inputStr")?;

    Some((message, input_str))
}

/// Parses explicit GlobalProtect error responses:
/// - `<response status="error"><error>...</error></response>`
/// - `var respStatus = "Error"; var respMsg = "...";`
pub fn parse_gp_error(body: &str) -> Option<String> {
    if let Ok(doc) = Document::parse(body) {
        let root = doc.root_element();
        if root.tag_name().name().eq_ignore_ascii_case("response")
            && root
                .attribute("status")
                .map(|s| s.eq_ignore_ascii_case("error"))
                .unwrap_or(false)
        {
            if let Some(msg) = find_descendant_text_ci(&doc, "error")
                .or_else(|| find_descendant_text_ci(&doc, "msg"))
                .filter(|s| !s.is_empty())
            {
                return Some(msg);
            }
        }
    }

    if body.contains("respStatus") && body.contains("\"Error\"") {
        if let Some(msg) = extract_js_var(body, "respMsg").filter(|s| !s.is_empty()) {
            return Some(msg);
        }
    }

    None
}

fn extract_js_var(body: &str, key: &str) -> Option<String> {
    let idx = body.find(key)?;
    let tail = &body[idx + key.len()..];
    let eq_idx = tail.find('=')?;
    let after_eq = tail[eq_idx + 1..].trim_start();
    let quote = after_eq.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after_eq[quote.len_utf8()..];
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

pub fn parse_portal_policy_xml(xml: &str, region: &str) -> Result<PortalPolicyResult, String> {
    let doc = Document::parse(xml).map_err(|e| format!("Portal XML çözümlenemedi: {e}"))?;

    let portal_version = find_descendant_text(&doc, "version").filter(|s| !s.trim().is_empty());
    let connect_method = find_descendant_text(&doc, "connect-method").filter(|s| !s.trim().is_empty());

    let user_auth_cookie = find_descendant_text(&doc, "portal-userauthcookie")
        .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("empty"));
    let prelogon_user_auth_cookie = find_descendant_text(&doc, "portal-prelogonuserauthcookie")
        .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("empty"));

    let mut gateways = Vec::new();
    if let Some(gw_node) = doc.descendants().find(|n| n.has_tag_name("gateways")) {
        let external_list = gw_node
            .descendants()
            .find(|n| n.has_tag_name("external"))
            .and_then(|ext| ext.children().find(|c| c.has_tag_name("list")));

        if let Some(list_node) = external_list {
            for entry in list_node.children().filter(|c| c.has_tag_name("entry")) {
                let host = entry.attribute("name").unwrap_or("").trim().to_string();
                if host.is_empty() {
                    continue;
                }
                let name = entry
                    .children()
                    .find(|c| c.has_tag_name("description"))
                    .and_then(|n| n.text())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| host.clone());

                let mut priority: Option<u32> = None;
                if let Some(prio_rule) = entry.children().find(|c| c.has_tag_name("priority-rule")) {
                    for rule in prio_rule.children().filter(|c| c.has_tag_name("entry")) {
                        let rule_region = rule.attribute("name").unwrap_or("").trim();
                        if rule_region.eq_ignore_ascii_case(region)
                            || rule_region.eq_ignore_ascii_case("Any")
                        {
                            if let Some(p) = rule
                                .children()
                                .find(|c| c.has_tag_name("priority"))
                                .and_then(|n| n.text())
                                .and_then(|s| s.trim().parse::<u32>().ok())
                            {
                                priority = Some(priority.map_or(p, |cur| cur.min(p)));
                            }
                        }
                    }
                }
                if priority.is_none() {
                    priority = entry
                        .children()
                        .find(|c| c.has_tag_name("priority"))
                        .and_then(|n| n.text())
                        .and_then(|s| s.trim().parse::<u32>().ok());
                }

                if !gateways.iter().any(|g: &GatewayOption| g.host == host) {
                    gateways.push(GatewayOption { name, host, priority });
                }
            }
        }
    }

    if gateways.is_empty() {
        let root_tag = doc.root_element().tag_name().name();
        return Err(format!(
            "GlobalProtect portal yapılandırmasında dış gateway bulunamadı (kök etiket: <{root_tag}>)."
        ));
    }

    Ok(PortalPolicyResult {
        gateways,
        portal_version,
        user_auth_cookie,
        prelogon_user_auth_cookie,
        connect_method,
    })
}

/// Parses GlobalProtect `<jnlp><application-desc><argument>...</argument>` into the exact
/// query-string cookie consumed by `openconnect --protocol=gp --usergroup=gateway --cookie-on-stdin`.
pub fn parse_jnlp_gateway_cookie(xml: &str, computer: &str) -> Result<String, String> {
    let doc = Document::parse(xml).map_err(|e| format!("Gateway JNLP yanıtı çözümlenemedi: {e}"))?;
    let root = doc.root_element();
    if !root.has_tag_name("jnlp") {
        let err_msg = find_descendant_text(&doc, "msg")
            .or_else(|| find_descendant_text(&doc, "error"))
            .unwrap_or_else(|| "Gateway geçerli bir oturum yanıtı döndürmedi.".to_string());
        return Err(err_msg);
    }
    if let Some(st) = root.attribute("status") {
        if !st.eq_ignore_ascii_case("success") {
            return Err(format!("Gateway kimlik doğrulamayı reddetti (status={st})."));
        }
    }

    let app_desc = root
        .children()
        .find(|n| n.has_tag_name("application-desc"))
        .ok_or_else(|| "Gateway yanıtında application-desc eksik.".to_string())?;

    let args: Vec<&str> = app_desc
        .children()
        .filter(|n| n.has_tag_name("argument"))
        .map(|n| n.text().unwrap_or(""))
        .collect();

    let mut pairs: Vec<(&str, String)> = Vec::new();
    let push_arg = |pairs: &mut Vec<(&str, String)>, idx: usize, key: &'static str, required: bool| -> Result<(), String> {
        let raw = args.get(idx).copied().unwrap_or("");
        let decoded = decode(raw)
            .map_err(|e| format!("Gateway argümanı ({key}) çözümlenemedi: {e}"))?
            .into_owned();
        let cleaned = decoded.trim().to_string();
        if cleaned.is_empty() || cleaned == "(null)" || cleaned == "-1" {
            if required {
                return Err(format!("Gateway yanıtında zorunlu {key} alanı eksik."));
            }
            return Ok(());
        }
        if cleaned.chars().any(char::is_control) {
            return Err(format!("Gateway argümanı ({key}) geçersiz karakter içeriyor."));
        }
        pairs.push((key, cleaned));
        Ok(())
    };

    push_arg(&mut pairs, 1, "authcookie", true)?;
    push_arg(&mut pairs, 2, "persistent-cookie", false)?;
    push_arg(&mut pairs, 3, "portal", false)?;
    push_arg(&mut pairs, 4, "user", true)?;
    push_arg(&mut pairs, 7, "domain", false)?;
    push_arg(&mut pairs, 15, "preferred-ip", false)?;
    push_arg(&mut pairs, 18, "preferred-ipv6", false)?;
    pairs.push(("computer", computer.to_string()));

    let cookie = pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    Ok(cookie)
}

#[allow(dead_code)] // Fields consumed by Android GPST backend and desktop unit tests
#[derive(Debug, Clone)]
pub struct GatewayTunnelConfig {
    pub ip_address: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
    pub ssl_tunnel_url: String,
}

/// Calls `POST /ssl-vpn/getconfig.esp` with the JNLP gateway session cookie to retrieve
/// the tunnel IP address, DNS servers, split routes, MTU, and SSL tunnel endpoint path.
#[allow(dead_code)]
pub fn gateway_getconfig(
    client: &Client,
    gateway_host: &str,
    jnlp_cookie: &str,
    identity: &GpClientIdentity,
) -> Result<GatewayTunnelConfig, String> {
    let (origin, _) = normalize_origin(gateway_host);
    let url = format!("{origin}/ssl-vpn/getconfig.esp");

    let body = format!(
        "client-type=1&protocol-version=p1&internal=no&app-version={}&ipv6-support=no&clientos={}&os-version={}&hmac-algo=sha1,md5,sha256&enc-algo=aes-128-cbc,aes-256-cbc&{}",
        encode(&identity.client_version),
        encode(identity.client_os),
        encode(&identity.os_version),
        jnlp_cookie
    );

    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .map_err(|e| format!("Gateway getconfig isteği başarısız: {e}"))?;

    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Gateway yapılandırması alınamadı (HTTP {}).", status.as_u16()));
    }
    if let Some(err_msg) = parse_gp_error(&text) {
        return Err(err_msg);
    }

    parse_gateway_config_xml(&text)
}

/// Calls `POST /ssl-vpn/logout.esp` to cleanly invalidate the gateway session on disconnect.
#[allow(dead_code)]
pub fn gateway_logout(client: &Client, gateway_host: &str, jnlp_cookie: &str) {
    let (origin, _) = normalize_origin(gateway_host);
    let url = format!("{origin}/ssl-vpn/logout.esp");
    let _ = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(jnlp_cookie.to_string())
        .send();
}

pub fn parse_gateway_config_xml(xml: &str) -> Result<GatewayTunnelConfig, String> {
    let doc = Document::parse(xml).map_err(|e| format!("Gateway yapılandırma XML hatası: {e}"))?;

    let ip_address = find_descendant_text_ci(&doc, "ip-address")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Gateway yapılandırmasında VPN IP adresi (ip-address) bulunamadı.".to_string())?;

    let mtu = find_descendant_text_ci(&doc, "mtu")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&m| (576..=1500).contains(&m))
        .unwrap_or(1326);

    let ssl_tunnel_url = find_descendant_text_ci(&doc, "ssl-tunnel-url")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/ssl-tunnel-connect.sslvpn".to_string());

    let mut dns_servers = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("dns")) {
        for member in node.children().filter(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("member")) {
            if let Some(val) = member.text().map(|s| s.trim()).filter(|s| !s.is_empty() && !s.contains(':')) {
                if !dns_servers.iter().any(|d| d == val) {
                    dns_servers.push(val.to_string());
                }
            }
        }
    }

    let mut include_routes = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("access-routes")) {
        for member in node.children().filter(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("member")) {
            if let Some(val) = member.text().map(|s| s.trim()).filter(|s| !s.is_empty() && !s.contains(':')) {
                if !include_routes.iter().any(|r| r == val) {
                    include_routes.push(val.to_string());
                }
            }
        }
    }
    if include_routes.is_empty() {
        include_routes.push("0.0.0.0/0".to_string());
    }

    let mut exclude_routes = Vec::new();
    for node in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("exclude-access-routes"))
    {
        for member in node.children().filter(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("member")) {
            if let Some(val) = member.text().map(|s| s.trim()).filter(|s| !s.is_empty() && !s.contains(':')) {
                if !exclude_routes.iter().any(|r| r == val) {
                    exclude_routes.push(val.to_string());
                }
            }
        }
    }

    Ok(GatewayTunnelConfig {
        ip_address,
        mtu,
        dns_servers,
        include_routes,
        exclude_routes,
        ssl_tunnel_url,
    })
}

/// Extracts `user` and `authcookie` query parameters from a JNLP cookie string
/// for the `GET /ssl-tunnel-connect.sslvpn?user=...&authcookie=...` GPST tunnel handshake.
#[allow(dead_code)] // Consumed by Android GPST backend and desktop unit tests
pub fn extract_tunnel_query_params(jnlp_cookie: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    for pair in jnlp_cookie.split('&') {
        if let Some((k, _)) = pair.split_once('=') {
            if k == "user" || k == "authcookie" {
                parts.push(pair);
            }
        }
    }
    if parts.len() < 2 {
        return Err("Oturum çerezinde user veya authcookie alanı eksik.".to_string());
    }
    Ok(parts.join("&"))
}

fn find_descendant_text(doc: &Document<'_>, tag: &str) -> Option<String> {
    doc.descendants()
        .find(|n| n.has_tag_name(tag))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
}

fn find_descendant_text_ci(doc: &Document<'_>, tag: &str) -> Option<String> {
    doc.descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case(tag))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
}

fn resolve_ipv4(host: &str) -> Option<String> {
    let bare = host.split(':').next().unwrap_or(host);
    (bare, 443)
        .to_socket_addrs()
        .ok()?
        .find_map(|addr| match addr.ip() {
            IpAddr::V4(v4) => Some(v4.to_string()),
            IpAddr::V6(_) => None,
        })
}

/// Extracts a 4–8 digit verification / OTP code from an incoming SMS body
/// (supporting Turkish and English corporate VPN / RADIUS / GlobalProtect SMS formats)
/// while filtering out dates, timestamps, phone numbers, Mersis B-codes, and currency amounts.
#[allow(dead_code)]
pub fn extract_otp_from_sms(sms: &str) -> Option<String> {
    use regex::Regex;
    use std::sync::LazyLock;

    if sms.trim().is_empty() {
        return None;
    }

    static STRIP_DATE_DMY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b\d{1,2}[./-]\d{1,2}[./-]\d{2,4}\b").unwrap());
    static STRIP_DATE_YMD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b\d{4}[./-]\d{1,2}[./-]\d{1,2}\b").unwrap());
    static STRIP_TIME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b\d{1,2}:\d{2}(?::\d{2})?\b").unwrap());
    static STRIP_PHONE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:\+?\d{1,3}[\s-]?)?(?:\(?0?\d{3}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}|444[\s-]?\d{4})").unwrap()
    });
    static STRIP_MERSIS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b[Bb]\d{3}\b").unwrap());
    static STRIP_CURRENCY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b\d{1,6}(?:[.,]\d{3})*(?:[.,]\d{1,2})?\s*(?:TL|TRY|USD|EUR)\b").unwrap()
    });

    // Clean false-positive numeric tokens
    let mut cleaned = sms.to_string();
    for re in [
        &*STRIP_DATE_DMY,
        &*STRIP_DATE_YMD,
        &*STRIP_TIME,
        &*STRIP_PHONE,
        &*STRIP_MERSIS,
        &*STRIP_CURRENCY,
    ] {
        cleaned = re.replace_all(&cleaned, " ").into_owned();
    }

    // Pass 1a: Keyword followed by 4-8 digit OTP (also accepts 3-3 dash/space split like "123-456")
    static KW_BEFORE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?iu)(?:do[gğ]rulama|onay|giri[sş]|[sş]ifre\w*|parola\w*|kod\w*|otp|token|passcode|code|pin)\s*(?:numaran[ıi]z|kodunuz|kodu|[sş]ifreniz|is|for|i[çc]in)?\s*[:=\-]?\s*(\d{3}[- ]\d{3}|\d{4,8})\b",
        )
        .unwrap()
    });
    if let Some(cap) = KW_BEFORE.captures(&cleaned) {
        let digits: String = cap[1].chars().filter(|c| c.is_ascii_digit()).collect();
        if (4..=8).contains(&digits.len()) {
            return Some(digits);
        }
    }

    // Pass 1b: 4-8 digit OTP followed closely by verification keyword
    static KW_AFTER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?iu)\b(\d{3}[- ]\d{3}|\d{4,8})\s+(?:is\s+your\s+|sizin\s+|tek\s+kullan[ıi]ml[ıi]k\s+)?(?:verification|security|login|vpn|otp|do[gğ]rulama|onay|giri[sş]|[sş]ifre\w*|kod\w*|token|passcode|code|pin)",
        )
        .unwrap()
    });
    if let Some(cap) = KW_AFTER.captures(&cleaned) {
        let digits: String = cap[1].chars().filter(|c| c.is_ascii_digit()).collect();
        if (4..=8).contains(&digits.len()) {
            return Some(digits);
        }
    }

    // Pass 2: Standalone 6-digit code (most common RADIUS / GlobalProtect length)
    static SIX_DIGITS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(\d{6}|\d{3}-\d{3})\b").unwrap());
    if let Some(cap) = SIX_DIGITS.captures(&cleaned) {
        let digits: String = cap[1].chars().filter(|c| c.is_ascii_digit()).collect();
        return Some(digits);
    }

    // Pass 3: Standalone 4-8 digit code, preferring 5-8 digits over bare 4-digit years
    static ANY_OTP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(\d{4,8})\b").unwrap());
    let mut four_digit_fallback: Option<String> = None;
    for cap in ANY_OTP.captures_iter(&cleaned) {
        let val = &cap[1];
        if val.len() >= 5 {
            return Some(val.to_string());
        }
        let is_likely_year = val
            .parse::<u32>()
            .map(|n| (1990..=2040).contains(&n))
            .unwrap_or(false);
        if !is_likely_year && four_digit_fallback.is_none() {
            four_digit_fallback = Some(val.to_string());
        }
    }
    four_digit_fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_otp_from_turkish_and_english_corporate_sms() {
        assert_eq!(
            extract_otp_from_sms(
                "VPN giris dogrulama kodunuz: 482917. Bu kodu kimseyle paylasmayiniz. B002"
            )
            .as_deref(),
            Some("482917")
        );
        assert_eq!(
            extract_otp_from_sms(
                "GlobalProtect tek kullanımlık şifreniz 839201 (27.12.2026 03:40 tarihine kadar geçerlidir)."
            )
            .as_deref(),
            Some("839201")
        );
        assert_eq!(
            extract_otp_from_sms(
                "519284 is your verification code for VPN. Support: 0850 532 00 00"
            )
            .as_deref(),
            Some("519284")
        );
        assert_eq!(
            extract_otp_from_sms("Dogrulama kodu: 123-456").as_deref(),
            Some("123456")
        );
        assert_eq!(
            extract_otp_from_sms("Tek kullanımlık kod: 18492038").as_deref(),
            Some("18492038")
        );
        assert_eq!(
            extract_otp_from_sms("27.12.2026 03:40 tarihli faturaniz 1250 TL. B016"),
            None
        );
    }

    #[test]
    fn parses_mfa_challenge_javascript() {
        let js = r#"var respStatus = "Challenge";
var respMsg = "Enter the OTP Token";
thisForm.inputStr.value = "5ef64e83000119ed";"#;
        let (msg, input_str) = parse_mfa_challenge(js).unwrap();
        assert_eq!(msg, "Enter the OTP Token");
        assert_eq!(input_str, "5ef64e83000119ed");
    }

    #[test]
    fn parses_mfa_challenge_xml_and_html_wrapped_js() {
        let xml = r#"<challenge><user>alice</user><inputstr>abc123token</inputstr><respmsg>Enter the OTP Token</respmsg></challenge>"#;
        let (msg, input_str) = parse_mfa_challenge(xml).unwrap();
        assert_eq!(msg, "Enter the OTP Token");
        assert_eq!(input_str, "abc123token");

        let html = r#"<html><head></head><body>var respStatus = "Challenge"; var respMsg = "SMS Code"; thisForm.inputStr.value = "tok999";</body></html>"#;
        let (msg2, input_str2) = parse_mfa_challenge(html).unwrap();
        assert_eq!(msg2, "SMS Code");
        assert_eq!(input_str2, "tok999");

        let err_xml = r#"<response status="error"><error>Invalid username or password</error></response>"#;
        assert_eq!(
            parse_gp_error(err_xml).as_deref(),
            Some("Invalid username or password")
        );
    }

    #[test]
    fn parses_portal_policy_xml_with_override_cookie_and_gateways() {
        let xml = r#"
<policy>
  <version>6.3.3-1121</version>
  <portal-userauthcookie>SECRET_OVERRIDE_COOKIE_123</portal-userauthcookie>
  <portal-prelogonuserauthcookie>empty</portal-prelogonuserauthcookie>
  <gateways>
    <external>
      <list>
        <entry name="gw-a.example.com">
          <description>GW-A</description>
          <priority-rule>
            <entry name="TR"><priority>1</priority></entry>
            <entry name="Any"><priority>5</priority></entry>
          </priority-rule>
        </entry>
        <entry name="gw-b.example.com">
          <description>GW-B</description>
          <priority-rule>
            <entry name="Any"><priority>2</priority></entry>
          </priority-rule>
        </entry>
      </list>
    </external>
  </gateways>
</policy>
"#;
        let policy = parse_portal_policy_xml(xml, "TR").unwrap();
        assert_eq!(policy.portal_version.as_deref(), Some("6.3.3-1121"));
        assert_eq!(policy.user_auth_cookie.as_deref(), Some("SECRET_OVERRIDE_COOKIE_123"));
        assert!(policy.prelogon_user_auth_cookie.is_none());
        assert_eq!(policy.gateways.len(), 2);
        assert_eq!(policy.gateways[0].name, "GW-A");
        assert_eq!(policy.gateways[0].host, "gw-a.example.com");
        assert_eq!(policy.gateways[0].priority, Some(1));
        assert_eq!(policy.gateways[1].priority, Some(2));
    }

    #[test]
    fn parses_jnlp_gateway_response_to_openconnect_cookie() {
        let jnlp = r#"
<jnlp>
  <application-desc>
    <argument></argument>
    <argument>AUTHCOOKIE123</argument>
    <argument>PERSIST456</argument>
    <argument>gw-a.example.com</argument>
    <argument>alice</argument>
    <argument>Auth-SEQ</argument>
    <argument>vsys1</argument>
    <argument>%28empty_domain%29</argument>
    <argument></argument>
    <argument></argument>
    <argument></argument>
    <argument></argument>
    <argument>tunnel</argument>
    <argument>-1</argument>
    <argument>4100</argument>
    <argument>10.44.25.211</argument>
    <argument>empty</argument>
    <argument>empty</argument>
    <argument>(null)</argument>
  </application-desc>
</jnlp>
"#;
        let cookie = parse_jnlp_gateway_cookie(jnlp, "WORKSTATION").unwrap();
        assert_eq!(
            cookie,
            "authcookie=AUTHCOOKIE123&persistent-cookie=PERSIST456&portal=gw-a.example.com&user=alice&domain=%28empty_domain%29&preferred-ip=10.44.25.211&computer=WORKSTATION"
        );
        let q = extract_tunnel_query_params(&cookie).unwrap();
        assert_eq!(q, "authcookie=AUTHCOOKIE123&user=alice");
    }

    #[test]
    fn parses_gateway_getconfig_xml() {
        let xml = r#"
<response status="success">
  <ip-address>10.44.25.211</ip-address>
  <mtu>0</mtu>
  <ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>
  <dns>
    <member>10.218.128.140</member>
    <member>10.207.128.119</member>
  </dns>
  <access-routes>
    <member>0.0.0.0/0</member>
  </access-routes>
  <exclude-access-routes>
    <member>10.16.1.101/32</member>
  </exclude-access-routes>
</response>
"#;
        let cfg = parse_gateway_config_xml(xml).unwrap();
        assert_eq!(cfg.ip_address, "10.44.25.211");
        assert_eq!(cfg.mtu, 1326);
        assert_eq!(cfg.ssl_tunnel_url, "/ssl-tunnel-connect.sslvpn");
        assert_eq!(cfg.dns_servers, vec!["10.218.128.140", "10.207.128.119"]);
        assert_eq!(cfg.include_routes, vec!["0.0.0.0/0"]);
        assert_eq!(cfg.exclude_routes, vec!["10.16.1.101/32"]);
    }
}
