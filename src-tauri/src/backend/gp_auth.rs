use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use reqwest::blocking::Client;
use roxmltree::Document;
use urlencoding::{decode, encode};
use zeroize::Zeroize;

use crate::backend::esp_proto::{decode_hex, parse_hex_u32, EspEncAlgo, EspHmacAlgo, EspParams};
use crate::models::{AppSettings, GatewayOption, ServerCertInspection};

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

        let raw_client_ver: String = settings
            .client_version
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let client_version = if raw_client_ver.trim().is_empty() {
            DEFAULT_GP_CLIENT_VERSION.to_string()
        } else {
            raw_client_ver.trim().to_string()
        };

        let raw_custom_host: String = settings
            .custom_hostname
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let computer = if !raw_custom_host.trim().is_empty() {
            raw_custom_host.trim().to_string()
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
        let cleaned: String = version
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(64)
            .collect();
        let trimmed = cleaned.trim();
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

impl Drop for PortalPolicyResult {
    fn drop(&mut self) {
        if let Some(ref mut c) = self.user_auth_cookie {
            c.zeroize();
        }
        if let Some(ref mut c) = self.prelogon_user_auth_cookie {
            c.zeroize();
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct SamlChallenge {
    pub auth_method: String,
    pub saml_request_decoded: String,
    pub login_url: Option<String>,
    pub region: String,
}

#[derive(Debug)]
pub enum GpHttpOutcome<T> {
    Ready(T),
    MfaChallenge { message: String, input_str: String },
    SamlRequired(SamlChallenge),
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    FallbackToOpenConnect(String),
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[derive(Debug)]
struct AcceptAllCertsVerifier;

#[cfg(any(target_os = "android", target_os = "ios"))]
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

    #[allow(deprecated)] // ring avoids CMake/NASM cross-compile deps on Android NDK
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)]
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)] // ring avoids CMake/NASM cross-compile deps on Android NDK
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_pin: String,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if verify_cert_pin_sha256(end_entity.as_ref(), &self.expected_pin) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    #[allow(deprecated)]
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)]
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

type DerElement<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Parses one ASN.1 DER element -> `(tag, full_encoded_slice, value_slice, remainder)`.
#[allow(dead_code)]
fn parse_der_element(input: &[u8]) -> Option<DerElement<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (val_len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_octets] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_octets)
    };
    let end = header_len.checked_add(val_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[header_len..end], &input[end..]))
}

/// Extracts the raw DER-encoded `SubjectPublicKeyInfo` (SPKI) bytes from an X.509 DER certificate.
#[allow(dead_code)]
pub fn extract_x509_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, _, cert_val, _) = parse_der_element(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
    let (tbs_tag, _, mut cursor, _) = parse_der_element(cert_val)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Skip optional [0] EXPLICIT version (tag 0xA0)
    if let Some((t, _, _, rest)) = parse_der_element(cursor)
        && t == 0xA0 {
            cursor = rest;
        }
    // Skip 5 mandatory fields: serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, _, rest) = parse_der_element(cursor)?;
        cursor = rest;
    }
    // 6th mandatory field is SubjectPublicKeyInfo (SEQUENCE, tag 0x30)
    let (spki_tag, spki_full, _, _) = parse_der_element(cursor)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(spki_full)
}

#[allow(dead_code)]
fn base64_encode_std(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[allow(dead_code)]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parses Subject CN, Issuer CN, NotBefore, and NotAfter from an X.509 DER certificate.
pub fn parse_x509_metadata(cert_der: &[u8]) -> (String, String, String, String) {
    let parse_inner = || -> Option<(String, String, String, String)> {
        let (cert_tag, _, cert_val, _) = parse_der_element(cert_der)?;
        if cert_tag != 0x30 {
            return None;
        }
        let (tbs_tag, _, mut cursor, _) = parse_der_element(cert_val)?;
        if tbs_tag != 0x30 {
            return None;
        }
        // Optional [0] EXPLICIT version
        if let Some((t, _, _, rest)) = parse_der_element(cursor)
            && t == 0xA0 {
                cursor = rest;
            }
        // 1. serialNumber, 2. signature
        let (_, _, _, c1) = parse_der_element(cursor)?;
        let (_, _, _, c2) = parse_der_element(c1)?;
        // 3. issuer
        let (_, _, issuer_val, c3) = parse_der_element(c2)?;
        // 4. validity
        let (_, _, validity_val, c4) = parse_der_element(c3)?;
        // 5. subject
        let (_, _, subject_val, _) = parse_der_element(c4)?;

        let issuer_cn = extract_dn_common_name(issuer_val).unwrap_or_default();
        let subject_cn = extract_dn_common_name(subject_val).unwrap_or_default();

        let (nb_tag, _, nb_val, val_rest) = parse_der_element(validity_val)?;
        let (na_tag, _, na_val, _) = parse_der_element(val_rest)?;
        let not_before = format_asn1_time(nb_tag, nb_val);
        let not_after = format_asn1_time(na_tag, na_val);

        Some((subject_cn, issuer_cn, not_before, not_after))
    };
    parse_inner().unwrap_or_default()
}

fn extract_dn_common_name(mut dn_bytes: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (id-at-commonName) = 55 04 03
    const CN_OID: [u8; 3] = [0x55, 0x04, 0x03];
    let mut fallback = None;
    while !dn_bytes.is_empty() {
        let (_, _, set_val, rest) = parse_der_element(dn_bytes)?;
        dn_bytes = rest;
        let mut set_cur = set_val;
        while !set_cur.is_empty() {
            let (_, _, seq_val, set_rest) = parse_der_element(set_cur)?;
            set_cur = set_rest;
            if let Some((oid_tag, _, oid_val, attr_rest)) = parse_der_element(seq_val)
                && let Some((_, _, str_val, _)) = parse_der_element(attr_rest) {
                    let text = String::from_utf8_lossy(str_val).trim().to_string();
                    if oid_tag == 0x06 && oid_val == CN_OID && !text.is_empty() {
                        return Some(text);
                    }
                    if fallback.is_none() && !text.is_empty() {
                        fallback = Some(text);
                    }
                }
        }
    }
    fallback
}

fn format_asn1_time(tag: u8, bytes: &[u8]) -> String {
    if !bytes.is_ascii() {
        return String::from_utf8_lossy(bytes).trim().to_string();
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return String::new();
    };
    if tag == 0x17 && s.len() >= 6 && s.as_bytes()[0..6].iter().all(|b| b.is_ascii_digit()) {
        // UTCTime: YYMMDDHHMMSSZ
        let yy: u32 = s[0..2].parse().unwrap_or(0);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        return format!("{year}-{}-{}", &s[2..4], &s[4..6]);
    }
    if tag == 0x18 && s.len() >= 8 && s.as_bytes()[0..8].iter().all(|b| b.is_ascii_digit()) {
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        return format!("{}-{}-{}", &s[0..4], &s[4..6], &s[6..8]);
    }
    s.trim().to_string()
}

#[derive(Debug)]
struct CaptureLeafCertVerifier {
    captured: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl rustls::client::danger::ServerCertVerifier for CaptureLeafCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.captured.lock().unwrap_or_else(|e| e.into_inner()) = Some(end_entity.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    #[allow(deprecated)] // ring avoids CMake/NASM cross-compile deps on Android NDK
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)]
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Connects read-only to a VPN server's TLS endpoint (direct or via configured corporate proxy),
/// captures its leaf X.509 certificate, and returns its OpenConnect-exact `pin-sha256:` SPKI pin
/// alongside Subject CN, Issuer CN, and validity dates.
#[allow(deprecated)]
pub fn inspect_server_certificate(
    server: &str,
    proxy_url: Option<&str>,
) -> Result<ServerCertInspection, String> {
    use sha2::{Digest, Sha256};

    let (host, port) = crate::models::parse_host_port(server, 443)
        .ok_or_else(|| "Please enter a valid server hostname or IP address.".to_string())?;
    let host = host.as_str();

    let mut tcp = connect_tcp_stream(host, port, proxy_url, Duration::from_secs(10))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(8)));

    let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS config error: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(CaptureLeafCertVerifier {
                captured: std::sync::Arc::clone(&captured),
            }))
            .with_no_client_auth(),
    );

    let sni = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "Invalid server hostname for TLS SNI.".to_string())?;
    let mut conn = rustls::ClientConnection::new(tls_cfg, sni)
        .map_err(|e| format!("TLS handshake init failed: {e}"))?;

    let handshake_deadline = std::time::Instant::now() + Duration::from_secs(12);
    while conn.is_handshaking() {
        let now = std::time::Instant::now();
        if now >= handshake_deadline {
            return Err("TLS handshake timed out while inspecting server certificate.".to_string());
        }
        let rem = handshake_deadline.saturating_duration_since(now).min(Duration::from_secs(8));
        let _ = tcp.set_read_timeout(Some(rem));
        let _ = tcp.set_write_timeout(Some(rem));
        conn.complete_io(&mut tcp)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }

    let cert_der = captured
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| "Server did not present a TLS certificate.".to_string())?;

    let pin_sha256 = compute_spki_pin_sha256(&cert_der).unwrap_or_else(|| {
        let digest = Sha256::digest(&cert_der);
        format!("pin-sha256:{}", base64_encode_std(&digest))
    });
    let cert_sha256_hex = Sha256::digest(&cert_der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let (subject_cn, issuer_cn, not_before, not_after) = parse_x509_metadata(&cert_der);

    Ok(ServerCertInspection {
        host: host.to_string(),
        port,
        pin_sha256,
        cert_sha256_hex,
        subject_cn,
        issuer_cn,
        not_before,
        not_after,
    })
}

/// Computes OpenConnect-compatible `pin-sha256:<base64(SHA-256(SPKI))>` from an X.509 DER certificate.
#[allow(dead_code)]
pub fn compute_spki_pin_sha256(cert_der: &[u8]) -> Option<String> {
    use sha2::{Digest, Sha256};
    let spki = extract_x509_spki_der(cert_der)?;
    let digest = Sha256::digest(spki);
    Some(format!("pin-sha256:{}", base64_encode_std(&digest)))
}

/// Verifies an X.509 DER certificate against a configured `server_cert_pin`
/// (supports OpenConnect `pin-sha256:<base64(SHA-256(SPKI))>`, full-cert `pin-sha256:<base64>`, or 64-hex SHA-256).
#[allow(dead_code)]
pub fn verify_cert_pin_sha256(cert_der: &[u8], expected_pin: &str) -> bool {
    use sha2::{Digest, Sha256};
    let trimmed = expected_pin.trim();
    if trimmed.is_empty() {
        return false;
    }
    let expected_val = trimmed
        .strip_prefix("pin-sha256:")
        .or_else(|| trimmed.strip_prefix("sha256:"))
        .unwrap_or(trimmed)
        .trim();
    if expected_val.is_empty() {
        return false;
    }

    if let Some(spki) = extract_x509_spki_der(cert_der) {
        let spki_hash = Sha256::digest(spki);
        let spki_b64 = base64_encode_std(&spki_hash);
        if ct_eq_bytes(spki_b64.as_bytes(), expected_val.as_bytes()) {
            return true;
        }
        let spki_hex: String = spki_hash.iter().map(|b| format!("{b:02x}")).collect();
        if ct_eq_bytes(spki_hex.as_bytes(), expected_val.to_ascii_lowercase().as_bytes()) {
            return true;
        }
    }

    // Fallback: match full DER certificate SHA-256 (base64 or hex)
    let cert_hash = Sha256::digest(cert_der);
    let cert_b64 = base64_encode_std(&cert_hash);
    if ct_eq_bytes(cert_b64.as_bytes(), expected_val.as_bytes()) {
        return true;
    }
    let cert_hex: String = cert_hash.iter().map(|b| format!("{b:02x}")).collect();
    ct_eq_bytes(cert_hex.as_bytes(), expected_val.to_ascii_lowercase().as_bytes())
}

/// Builds a strict `rustls` `ClientConfig` enforcing a constant-time X.509 SPKI `pin-sha256:`
/// certificate pin with real TLS 1.2/1.3 signature verification across all platforms.
#[allow(deprecated)]
pub fn build_pinned_rustls_config(expected_pin: &str) -> Result<rustls::ClientConfig, String> {
    let pin = expected_pin.trim();
    if pin.is_empty() {
        return Err("Certificate pin cannot be empty.".to_string());
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to set minimum TLS version: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(PinnedCertVerifier {
            expected_pin: pin.to_string(),
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[allow(deprecated)] // ring avoids CMake/NASM cross-compile deps on mobile targets
pub fn build_android_rustls_config_pinned(
    ignore_cert_errors: bool,
    cert_pin: Option<&str>,
) -> Result<rustls::ClientConfig, String> {
    let pin_clean = cert_pin.map(str::trim).filter(|s| !s.is_empty());
    if let Some(pin) = pin_clean {
        return build_pinned_rustls_config(pin);
    }

    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to set minimum TLS version: {e}"))?;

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

/// Validates a corporate HTTP/HTTPS/SOCKS5 proxy URL (`--proxy`) using WHATWG URL parsing
/// (eliminating backslash/query/fragment parser differentials between raw sockets and `reqwest`).
pub fn validate_proxy_url(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 512
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '"' | '\'' | '`' | ';' | '|' | '&' | '<' | '>' | '\\' | '?' | '#')
        })
    {
        return Err("Invalid proxy URL: whitespace or forbidden characters detected.".to_string());
    }
    let parsed = tauri::Url::parse(trimmed)
        .map_err(|_| "Invalid proxy URL syntax.".to_string())?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https" | "socks5" | "socks5h") {
        return Err(
            "Unsupported proxy scheme (use http://, https://, socks5://, or socks5h://)."
                .to_string(),
        );
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || (!parsed.path().is_empty() && parsed.path() != "/")
    {
        return Err("Proxy URL must not contain a path, query string, or fragment.".to_string());
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err("Proxy URL must include a valid hostname or IP address.".to_string());
    };
    if host.starts_with('-') {
        return Err("Proxy URL hostname is invalid.".to_string());
    }
    Ok(Some(trimmed.to_string()))
}

#[allow(dead_code)]
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedProxy {
    pub is_socks5: bool,
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub auth: Option<(String, String)>,
}

impl std::fmt::Debug for ParsedProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedProxy")
            .field("is_socks5", &self.is_socks5)
            .field("is_https", &self.is_https)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.auth.is_some())
            .finish()
    }
}

impl Drop for ParsedProxy {
    fn drop(&mut self) {
        if let Some((ref mut u, ref mut p)) = self.auth {
            u.zeroize();
            p.zeroize();
        }
    }
}

#[allow(dead_code)]
pub fn parse_proxy_parts(proxy_url: &str) -> Result<ParsedProxy, String> {
    let clean = validate_proxy_url(proxy_url)?
        .ok_or_else(|| "Empty proxy URL.".to_string())?;
    let parsed = tauri::Url::parse(&clean)
        .map_err(|_| "Invalid proxy URL syntax.".to_string())?;
    let scheme = parsed.scheme();
    let is_socks5 = scheme == "socks5" || scheme == "socks5h";
    let is_https = scheme == "https";
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "Proxy hostname cannot be empty.".to_string())?;
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host)
        .to_string();
    let default_port = if is_socks5 {
        1080
    } else if is_https {
        443
    } else {
        8080
    };
    let port = parsed.port().unwrap_or(default_port);
    let auth = if !parsed.username().is_empty() || parsed.password().is_some() {
        let u = parsed.username();
        let p = parsed.password().unwrap_or("");
        let dec_u = decode(u).map(|s| s.into_owned()).unwrap_or_else(|_| u.to_string());
        let dec_p = decode(p).map(|s| s.into_owned()).unwrap_or_else(|_| p.to_string());
        Some((dec_u, dec_p))
    } else {
        None
    };
    Ok(ParsedProxy {
        is_socks5,
        is_https,
        host,
        port,
        auth,
    })
}

fn connect_any_addr(host: &str, port: u16, timeout: Duration, label: &str) -> Result<TcpStream, String> {
    let addrs: Vec<std::net::SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("DNS resolution failed for {host}."))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS resolution failed for {host}."));
    }
    let mut last_err = String::new();
    for addr in addrs.iter().take(6) {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("{label} ({host}:{port}): {last_err}"))
}

/// Connects a TCP stream to `target_host:target_port`, directly or via an HTTP `CONNECT` / SOCKS5 proxy.
#[allow(dead_code)]
pub fn connect_tcp_stream(
    target_host: &str,
    target_port: u16,
    proxy_url: Option<&str>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    if target_host.is_empty()
        || target_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
    {
        return Err("Invalid target hostname for TCP connection.".to_string());
    }
    let proxy_clean = match proxy_url {
        Some(raw) if !raw.trim().is_empty() => Some(parse_proxy_parts(raw)?),
        _ => None,
    };

    let Some(proxy) = proxy_clean else {
        return connect_any_addr(target_host, target_port, timeout, "TCP connection failed");
    };

    if proxy.is_https {
        return Err(
            "HTTPS proxy tunneling over raw sockets is not supported; refusing cleartext proxy downgrade. Use an http:// or socks5:// proxy.".to_string(),
        );
    }

    let mut stream = connect_any_addr(&proxy.host, proxy.port, timeout, "Proxy connection failed")?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    if proxy.is_socks5 {
        // RFC 1928 SOCKS5 greeting
        if proxy.auth.is_some() {
            stream
                .write_all(&[0x05, 0x02, 0x00, 0x02])
                .map_err(|e| format!("SOCKS5 greeting failed: {e}"))?;
        } else {
            stream
                .write_all(&[0x05, 0x01, 0x00])
                .map_err(|e| format!("SOCKS5 greeting failed: {e}"))?;
        }
        let mut choice = [0u8; 2];
        stream
            .read_exact(&mut choice)
            .map_err(|e| format!("SOCKS5 greeting reply error: {e}"))?;
        if choice[0] != 0x05 {
            return Err("SOCKS5 proxy returned an unsupported protocol version.".to_string());
        }
        if choice[1] == 0x02 {
            let (u, p) = proxy
                .auth
                .as_ref()
                .ok_or_else(|| "SOCKS5 proxy requires username/password credentials.".to_string())?;
            let ub = u.as_bytes();
            let pb = p.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err("SOCKS5 credentials exceed 255 bytes.".to_string());
            }
            let mut req = Vec::with_capacity(3 + ub.len() + pb.len());
            req.push(0x01);
            req.push(ub.len() as u8);
            req.extend_from_slice(ub);
            req.push(pb.len() as u8);
            req.extend_from_slice(pb);
            let write_res = stream.write_all(&req);
            req.zeroize();
            write_res.map_err(|e| format!("SOCKS5 auth send failed: {e}"))?;
            let mut auth_rep = [0u8; 2];
            stream
                .read_exact(&mut auth_rep)
                .map_err(|e| format!("SOCKS5 auth reply failed: {e}"))?;
            if auth_rep[1] != 0x00 {
                return Err("SOCKS5 proxy authentication rejected.".to_string());
            }
        } else if choice[1] != 0x00 {
            return Err(format!("SOCKS5 proxy auth method 0x{:02x} unsupported.", choice[1]));
        }

        // RFC 1928 CONNECT request (ATYP=0x01 IPv4, 0x04 IPv6, 0x03 domain name)
        let mut conn_req = Vec::with_capacity(22 + target_host.len());
        conn_req.extend_from_slice(&[0x05, 0x01, 0x00]);
        if let Ok(v4) = target_host.parse::<std::net::Ipv4Addr>() {
            conn_req.push(0x01);
            conn_req.extend_from_slice(&v4.octets());
        } else if let Ok(v6) = target_host.parse::<std::net::Ipv6Addr>() {
            conn_req.push(0x04);
            conn_req.extend_from_slice(&v6.octets());
        } else {
            let hb = target_host.as_bytes();
            if hb.len() > 255 {
                return Err("Target host too long for SOCKS5 CONNECT.".to_string());
            }
            conn_req.push(0x03);
            conn_req.push(hb.len() as u8);
            conn_req.extend_from_slice(hb);
        }
        conn_req.extend_from_slice(&target_port.to_be_bytes());
        stream
            .write_all(&conn_req)
            .map_err(|e| format!("SOCKS5 CONNECT request failed: {e}"))?;

        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("SOCKS5 CONNECT reply error: {e}"))?;
        if hdr[1] != 0x00 {
            return Err(format!("SOCKS5 CONNECT refused by proxy (code 0x{:02x}).", hdr[1]));
        }
        let skip_len = match hdr[3] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut l = [0u8; 1];
                stream
                    .read_exact(&mut l)
                    .map_err(|e| format!("SOCKS5 reply address error: {e}"))?;
                (l[0] as usize) + 2
            }
            _ => return Err("SOCKS5 proxy returned invalid address type.".to_string()),
        };
        let mut discard = vec![0u8; skip_len];
        stream
            .read_exact(&mut discard)
            .map_err(|e| format!("SOCKS5 reply tail error: {e}"))?;
        Ok(stream)
    } else {
        // HTTP CONNECT tunnel
        let mut auth_hdr = if let Some((ref u, ref p)) = proxy.auth {
            let mut creds = format!("{u}:{p}");
            let mut b64 = base64_encode_std(creds.as_bytes());
            creds.zeroize();
            let hdr = format!("Proxy-Authorization: Basic {b64}\r\n");
            b64.zeroize();
            hdr
        } else {
            String::new()
        };
        let connect_target = if target_host.contains(':') {
            format!("[{target_host}]:{target_port}")
        } else {
            format!("{target_host}:{target_port}")
        };
        let mut req = format!(
            "CONNECT {connect_target} HTTP/1.1\r\n\
Host: {connect_target}\r\n\
{auth_hdr}\
Proxy-Connection: Keep-Alive\r\n\r\n"
        );
        auth_hdr.zeroize();
        let write_res = stream.write_all(req.as_bytes()).and_then(|_| stream.flush());
        req.zeroize();
        write_res.map_err(|e| format!("HTTP proxy CONNECT send failed: {e}"))?;

        let mut resp = Vec::with_capacity(512);
        let mut one = [0u8; 1];
        let mut complete = false;
        let hdr_deadline = std::time::Instant::now() + timeout.max(Duration::from_secs(5));
        while resp.len() < 8192 {
            let Some(rem) = hdr_deadline.checked_duration_since(std::time::Instant::now()) else {
                return Err("HTTP proxy CONNECT response timed out.".to_string());
            };
            let _ = stream.set_read_timeout(Some(rem));
            stream
                .read_exact(&mut one)
                .map_err(|e| format!("HTTP proxy CONNECT reply error: {e}"))?;
            resp.push(one[0]);
            if resp.ends_with(b"\r\n\r\n") {
                complete = true;
                break;
            }
        }
        let _ = stream.set_read_timeout(Some(timeout));
        if !complete {
            return Err("HTTP proxy CONNECT response header exceeded 8 KB limit.".to_string());
        }
        let resp_str = String::from_utf8_lossy(&resp);
        let first_line = resp_str.lines().next().unwrap_or("");
        let status_code = first_line.split_whitespace().nth(1).unwrap_or("");
        if status_code != "200" {
            return Err(format!("HTTP proxy rejected CONNECT tunnel: {first_line}"));
        }
        Ok(stream)
    }
}

fn strict_same_origin_https_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many HTTP redirects.");
        }
        let target = attempt.url();
        let Some(origin) = attempt.previous().first() else {
            return attempt.stop();
        };
        let same_host = target
            .host_str()
            .zip(origin.host_str())
            .map(|(a, b)| a.eq_ignore_ascii_case(b))
            .unwrap_or(false);
        let same_port = target.port_or_known_default() == origin.port_or_known_default();
        if target.scheme() == "https" && same_host && same_port {
            attempt.follow()
        } else {
            attempt.error("Blocked cross-origin or non-HTTPS redirect to protect credentials.")
        }
    })
}

fn github_release_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many redirects during GitHub release check.");
        }
        let url = attempt.url();
        let host = url.host_str().unwrap_or("");
        let allowed_host = url.scheme() == "https"
            && (host == "github.com"
                || host == "api.github.com"
                || host == "objects.githubusercontent.com"
                || host == "release-assets.githubusercontent.com"
                || host == "github-releases.githubusercontent.com");
        if allowed_host {
            attempt.follow()
        } else {
            attempt.error("Blocked redirect to untrusted update host.")
        }
    })
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[allow(dead_code)]
pub fn build_http_client_with_proxy(
    identity: &GpClientIdentity,
    ignore_cert_errors: bool,
    proxy_url: Option<&str>,
) -> Result<Client, String> {
    build_http_client_pinned_with_proxy(identity, ignore_cert_errors, None, proxy_url)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn build_http_client_pinned_with_proxy(
    identity: &GpClientIdentity,
    ignore_cert_errors: bool,
    cert_pin: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<Client, String> {
    let mut builder = Client::builder()
        .user_agent(&identity.user_agent)
        .timeout(Duration::from_secs(20))
        .redirect(strict_same_origin_https_redirect_policy());

    let pin_clean = cert_pin.map(str::trim).filter(|s| !s.is_empty());
    if let Some(pin) = pin_clean {
        // Enforce strict constant-time X.509 SPKI pin-sha256 verification via rustls on Desktop
        let tls_cfg = build_pinned_rustls_config(pin)?;
        builder = builder.tls_backend_preconfigured(tls_cfg);
    } else {
        builder = builder.danger_accept_invalid_certs(ignore_cert_errors);
    }

    if let Some(raw) = proxy_url
        && let Some(valid) = validate_proxy_url(raw)? {
            let proxy = reqwest::Proxy::all(&valid)
                .map_err(|e| format!("Invalid proxy configuration: {e}"))?;
            builder = builder.proxy(proxy);
        }
    builder
        .build()
        .map_err(|e| format!("Failed to initialize HTTP client: {e}"))
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn build_http_client_pinned_with_proxy(
    identity: &GpClientIdentity,
    ignore_cert_errors: bool,
    cert_pin: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<Client, String> {
    let tls_cfg = build_android_rustls_config_pinned(ignore_cert_errors, cert_pin)?;
    let mut builder = Client::builder()
        .user_agent(&identity.user_agent)
        .timeout(Duration::from_secs(20))
        .redirect(strict_same_origin_https_redirect_policy())
        .tls_backend_preconfigured(tls_cfg);
    if let Some(raw) = proxy_url
        && let Some(valid) = validate_proxy_url(raw)? {
            let proxy = reqwest::Proxy::all(&valid)
                .map_err(|e| format!("Invalid proxy configuration: {e}"))?;
            builder = builder.proxy(proxy);
        }
    builder
        .build()
        .map_err(|e| format!("Failed to initialize mobile HTTP client: {e}"))
}

/// Resolves an HTML/XML login form `action` against the VPN server's `origin` (`https://host[:port]`)
/// while strictly enforcing same-origin HTTPS (blocking `http://` cleartext downgrade, protocol-relative
/// `//evil.com` redirects, control characters, and cross-origin credential/OTP exfiltration).
#[allow(dead_code)]
pub fn resolve_same_origin_https_action(origin: &str, raw_action: &str) -> Result<String, String> {
    let act = raw_action.trim();
    if act.is_empty() || act.chars().any(|c| c.is_control()) {
        return Err("Invalid login form action URL.".to_string());
    }
    let origin_url = tauri::Url::parse(origin)
        .map_err(|_| "Invalid VPN server origin URL.".to_string())?;
    if origin_url.scheme() != "https" {
        return Err("VPN origin must use HTTPS.".to_string());
    }

    let resolved = if act.starts_with("//") {
        return Err("Rejected protocol-relative form action URL.".to_string());
    } else if act.to_ascii_lowercase().starts_with("http://") {
        return Err("Rejected insecure http:// login form action (cleartext downgrade blocked).".to_string());
    } else if act.to_ascii_lowercase().starts_with("https://") {
        tauri::Url::parse(act).map_err(|_| "Malformed HTTPS form action URL.".to_string())?
    } else {
        // Resolve both root-relative (`/path`) and document-relative (`login.cgi`) actions
        // directly against the base URL using standard RFC 3986 resolution.
        origin_url
            .join(act)
            .map_err(|_| "Invalid relative form action path.".to_string())?
    };

    if resolved.scheme() != "https"
        || !resolved.username().is_empty()
        || resolved.password().is_some()
        || !resolved
            .host_str()
            .zip(origin_url.host_str())
            .map(|(a, b)| a.eq_ignore_ascii_case(b))
            .unwrap_or(false)
        || resolved.port_or_known_default() != origin_url.port_or_known_default()
    {
        return Err(
            "Rejected cross-origin or non-HTTPS login form action to prevent credential leakage."
                .to_string(),
        );
    }

    Ok(resolved.to_string())
}

/// Strips CR/LF/NUL characters from tokens interpolated into raw HTTP/1.1 tunnel upgrade headers.
#[allow(dead_code)]
pub fn sanitize_http_header_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

pub(crate) fn read_response_text_limited(resp: reqwest::blocking::Response, max_bytes: usize) -> String {
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    if resp.take(max_bytes as u64).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

pub(crate) fn is_usable_tunnel_ipv4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
}

/// Strictly normalizes a VPN portal/gateway host into `("https://authority", "authority")`,
/// failing closed on `@`, `?`, `#`, `\`, leading `-`, whitespace, or control chars.
fn normalize_origin(host: &str) -> Result<(String, String), String> {
    if !crate::models::is_safe_server_endpoint(host) {
        return Err("Invalid VPN server host address.".to_string());
    }
    let (bare_host, port) = crate::models::parse_host_port(host, 443)
        .ok_or_else(|| "Invalid VPN server host or port.".to_string())?;
    let host_fmt = if bare_host.contains(':') {
        format!("[{bare_host}]")
    } else {
        bare_host
    };
    let authority = if port == 443 {
        host_fmt
    } else {
        format!("{host_fmt}:{port}")
    };
    Ok((format!("https://{authority}"), authority))
}

fn collect_error_source_chain(
    err: &(dyn std::error::Error + 'static),
) -> (Vec<String>, String, Vec<i32>) {
    let mut messages = Vec::new();
    let mut debug_parts = Vec::new();
    let mut os_codes = Vec::new();
    let mut current = err.source();
    while let Some(src) = current {
        let text = src.to_string().trim().to_string();
        if !text.is_empty() && !messages.iter().any(|m| m == &text) {
            messages.push(text);
        }
        debug_parts.push(format!("{src:?}").to_ascii_lowercase());
        if let Some(io_err) = src.downcast_ref::<std::io::Error>()
            && let Some(code) = io_err.raw_os_error()
                && !os_codes.contains(&code) {
                    os_codes.push(code);
                }
        current = src.source();
    }
    (messages, debug_parts.join(" | "), os_codes)
}

fn is_dns_cause(messages_lower: &str, debug_lower: &str, os_codes: &[i32]) -> bool {
    // WinSock DNS codes: WSAHOST_NOT_FOUND(11001), WSATRY_AGAIN(11002), WSANO_RECOVERY(11003), WSANO_DATA(11004)
    if os_codes
        .iter()
        .any(|c| matches!(*c, 11001..=11004))
    {
        return true;
    }
    let combined = format!("{messages_lower} | {debug_lower}");
    [
        "dns error",
        "failed to lookup address",
        "lookup address information",
        "no such host",
        "name or service not known",
        "nodename nor servname",
        "temporary failure in name resolution",
        "no address associated with hostname",
        "failed to resolve",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
}

fn is_proxy_cause(messages_lower: &str, debug_lower: &str) -> bool {
    let combined = format!("{messages_lower} | {debug_lower}");
    combined.contains("proxy") || combined.contains("tunnel error") || combined.contains("socks")
}

fn is_timeout_cause(is_reqwest_timeout: bool, messages_lower: &str, os_codes: &[i32]) -> bool {
    is_reqwest_timeout
        || os_codes.contains(&10060)
        || messages_lower.contains("timed out")
        || messages_lower.contains("timeout")
}

fn is_tls_cause(messages_lower: &str, debug_lower: &str, os_codes: &[i32]) -> bool {
    if is_dns_cause(messages_lower, debug_lower, os_codes) {
        return false;
    }
    // Windows CryptoAPI / Schannel HRESULT ranges: TRUST_E_*/CERT_E_* and SEC_E_*
    const CERT_E_MIN: i32 = 0x800B_0100u32 as i32;
    const CERT_E_MAX: i32 = 0x800B_0114u32 as i32;
    const SEC_E_MIN: i32 = 0x8009_0300u32 as i32;
    const SEC_E_MAX: i32 = 0x8009_036Fu32 as i32;
    if os_codes
        .iter()
        .any(|c| (CERT_E_MIN..=CERT_E_MAX).contains(c) || (SEC_E_MIN..=SEC_E_MAX).contains(c))
    {
        return true;
    }
    let combined = format!("{messages_lower} | {debug_lower}");
    [
        "certificate",
        "sertifika",
        "zertifikat",
        "certificat",
        "certificado",
        "unknown issuer",
        "untrusted",
        "self-signed",
        "self signed",
        "invalid peer",
        "schannel",
        "native_tls",
        "openssl",
        "rustls",
        "webpki",
        "x509",
        "sec_e_",
        "cert_e_",
        "trust_e_",
        "tls",
        "ssl",
        "handshake",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
}

fn extract_best_error_detail(messages: &[String]) -> Option<String> {
    let picked = messages
        .iter()
        .rev()
        .find(|m| {
            let low = m.to_ascii_lowercase();
            !matches!(
                low.as_str(),
                "client error (connect)" | "dns error" | "tcp connect error" | "connect error"
            )
        })
        .or_else(|| messages.last())?;

    let trimmed = picked.trim();
    if let Some(rest) = trimmed.strip_prefix("failed to lookup address information:") {
        let cleaned = rest.trim();
        if !cleaned.is_empty() {
            return Some(cleaned.to_string());
        }
    }
    Some(trimmed.to_string())
}

/// Inspects only the underlying `source()` error chain of a `reqwest::Error` (never the request URL)
/// so `/ssl-vpn/prelogin.esp` or hostnames containing `ssl`/`tls`/`cert` never trigger false positives.
pub fn is_tls_or_cert_error(err: &reqwest::Error) -> bool {
    let (messages, debug_lower, os_codes) = collect_error_source_chain(err);
    let messages_lower = messages.join(" | ").to_ascii_lowercase();
    is_tls_cause(&messages_lower, &debug_lower, &os_codes)
}

/// Returns a concise, URL-free description of the underlying network/TLS error cause.
pub fn describe_reqwest_error(err: &reqwest::Error) -> String {
    let (messages, _, _) = collect_error_source_chain(err);
    if let Some(detail) = extract_best_error_detail(&messages) {
        return detail;
    }
    if err.is_timeout() {
        return "request timed out".to_string();
    }
    if err.is_connect() {
        return "connection failed".to_string();
    }
    "network request failed".to_string()
}

/// Formats a `reqwest::Error` with its real underlying cause (DNS, timeout, proxy, TLS, TCP connect)
/// without leaking long query-string URLs into logs or the UI.
pub fn format_reqwest_error(action: &str, host: &str, err: &reqwest::Error) -> String {
    let clean_host = normalize_origin(host)
        .map(|(_, h)| h)
        .unwrap_or_default();
    let display_host = if !clean_host.is_empty() {
        clean_host
    } else {
        err.url()
            .and_then(|u| u.host_str())
            .unwrap_or("server")
            .to_string()
    };

    let (messages, debug_lower, os_codes) = collect_error_source_chain(err);
    let messages_lower = messages.join(" | ").to_ascii_lowercase();
    let detail = extract_best_error_detail(&messages);

    if is_dns_cause(&messages_lower, &debug_lower, &os_codes) {
        return match detail {
            Some(d) => format!(
                "DNS lookup failed for {display_host} ({d}). Check the server address and network/DNS connection."
            ),
            None => format!(
                "DNS lookup failed for {display_host}. Check the server address and network/DNS connection."
            ),
        };
    }

    if is_timeout_cause(err.is_timeout(), &messages_lower, &os_codes) {
        return format!(
            "{action} ({display_host}) timed out. Check your internet connection, firewall, or proxy settings."
        );
    }

    if is_proxy_cause(&messages_lower, &debug_lower) {
        let d = detail.unwrap_or_else(|| "proxy unreachable".to_string());
        return format!(
            "Proxy connection failed for {display_host}: {d}. Check your proxy settings."
        );
    }

    if is_tls_cause(&messages_lower, &debug_lower, &os_codes) {
        let d = detail.unwrap_or_else(|| "TLS handshake failed".to_string());
        return format!("TLS certificate/handshake error for {display_host}: {d}");
    }

    if err.is_connect() {
        let d = detail.unwrap_or_else(|| "connection failed".to_string());
        return format!(
            "Could not connect to {display_host}: {d}. Check the server address, firewall, or proxy settings."
        );
    }

    let d = detail.unwrap_or_else(|| describe_reqwest_error(err));
    format!("{action} ({display_host}): {d}")
}

/// Calls `POST /{global-protect|ssl-vpn}/prelogin.esp` matching official GlobalProtect parameters.
/// Returns `Ok(GpHttpOutcome::Ready(region))` on standard auth, or `FallbackToOpenConnect` on SAML / TLS cert prompt.
pub fn prelogin(
    client: &Client,
    host: &str,
    is_gateway: bool,
    identity: &GpClientIdentity,
) -> Result<GpHttpOutcome<String>, String> {
    let (origin, _) = normalize_origin(host)?;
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
                let detail = describe_reqwest_error(&e);
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                {
                    return Ok(GpHttpOutcome::FallbackToOpenConnect(format!(
                        "Delegating certificate verification to OpenConnect prompt ({detail})"
                    )));
                }
                #[cfg(any(target_os = "android", target_os = "ios"))]
                {
                    let display_host = normalize_origin(host)
                        .map(|(_, h)| h)
                        .unwrap_or_else(|_| "server".to_string());
                    return Err(format!(
                        "TLS certificate verification failed for {display_host}: {detail}. Pin the server certificate or enable Ignore Certificate Errors in SSL/TLS settings."
                    ));
                }
            }
            return Err(format_reqwest_error("Prelogin request failed", host, &e));
        }
    };

    let status = resp.status();
    let body = read_response_text_limited(resp, 2 * 1024 * 1024);
    if !status.is_success() {
        return Err(format_prelogin_http_error(status.as_u16(), &body));
    }

    let doc = Document::parse(&body).map_err(|e| format!("Failed to parse prelogin XML: {e}"))?;
    let prelogin_status = find_descendant_text(&doc, "status").unwrap_or_default();
    if !prelogin_status.is_empty() && !prelogin_status.eq_ignore_ascii_case("success") {
        let msg = find_descendant_text(&doc, "msg").unwrap_or_else(|| prelogin_status.clone());
        return Err(msg);
    }

    let region = find_descendant_text(&doc, "region").unwrap_or_else(|| "Any".to_string());

    if let Some(saml_method) = find_descendant_text(&doc, "saml-auth-method")
        && !saml_method.trim().is_empty() {
            let raw_req = find_descendant_text(&doc, "saml-request").unwrap_or_default();
            let decoded = decode_base64_str(&raw_req).unwrap_or(raw_req);
            let login_url = extract_saml_login_url(&saml_method, &decoded);
            return Ok(GpHttpOutcome::SamlRequired(SamlChallenge {
                auth_method: saml_method,
                saml_request_decoded: decoded,
                login_url,
                region,
            }));
        }

    Ok(GpHttpOutcome::Ready(region))
}

#[allow(dead_code)]
pub fn portal_getconfig_with_prelogin_cookie(
    client: &Client,
    portal_host: &str,
    username: &str,
    prelogin_cookie: &str,
    region: &str,
    identity: &GpClientIdentity,
) -> Result<GpHttpOutcome<PortalPolicyResult>, String> {
    let (origin, clean_host) = normalize_origin(portal_host)?;
    let url = format!("{origin}/global-protect/getconfig.esp");

    let mut form: Vec<(&str, String)> = vec![
        ("user", username.to_string()),
        ("passwd", String::new()),
        ("prelogin-cookie", prelogin_cookie.to_string()),
        ("portal-userauthcookie", "empty".to_string()),
        ("portal-prelogonuserauthcookie", "empty".to_string()),
        ("token", String::new()),
        ("inputStr", String::new()),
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
    ];

    let send_res = client.post(&url).form(&form).send();
    for (_, v) in &mut form {
        v.zeroize();
    }
    let resp = send_res
        .map_err(|e| format_reqwest_error("Portal SAML session request failed", portal_host, &e))?;
    let status = resp.status();
    let body = zeroize::Zeroizing::new(read_response_text_limited(resp, 2 * 1024 * 1024));
    if status.as_u16() == 512 || status.as_u16() == 401 {
        return Err("SAML session cookie was rejected or expired.".to_string());
    }
    if !status.is_success() {
        return Err(format!("Portal SAML error (HTTP {}).", status.as_u16()));
    }
    if let Some(err_msg) = parse_gp_error(&body) {
        return Err(err_msg);
    }
    if let Some((message, input_str)) = parse_mfa_challenge(&body) {
        return Ok(GpHttpOutcome::MfaChallenge { message, input_str });
    }
    let policy = parse_portal_policy_xml(&body, region)?;
    Ok(GpHttpOutcome::Ready(policy))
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
    let (origin, clean_host) = normalize_origin(portal_host)?;
    let url = format!("{origin}/global-protect/getconfig.esp");

    let mut form: Vec<(&str, String)> = vec![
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

    let send_res = client.post(&url).form(&form).send();
    for (_, v) in &mut form {
        v.zeroize();
    }
    let resp = send_res
        .map_err(|e| format_reqwest_error("Portal getconfig request failed", portal_host, &e))?;

    let status = resp.status();
    let body = zeroize::Zeroizing::new(read_response_text_limited(resp, 2 * 1024 * 1024));

    if status.as_u16() == 512 || status.as_u16() == 401 || status.as_u16() == 403 {
        let msg = if input_str.is_empty() {
            "Username or password rejected (HTTP 512)."
        } else {
            "SMS / OTP verification code rejected or expired (HTTP 512)."
        };
        return Err(msg.to_string());
    }
    if !status.is_success() {
        return Err(format!("Failed to fetch portal configuration (HTTP {}).", status.as_u16()));
    }

    if let Some(err_msg) = parse_gp_error(&body) {
        return Err(err_msg);
    }
    if let Some((message, next_input_str)) = parse_mfa_challenge(&body) {
        return Ok(GpHttpOutcome::MfaChallenge {
            message,
            input_str: next_input_str,
        });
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
    #[allow(dead_code)]
    PreloginCookie {
        cookie: &'a str,
    },
}

/// Calls `POST /ssl-vpn/login.esp` with official GlobalProtect parameters.
/// When `PortalCookie` is supplied, sends `portal-userauthcookie` with empty `passwd` and `inputStr`
/// so the gateway issues a JNLP tunnel cookie without requesting a second SMS/OTP.
#[allow(clippy::too_many_arguments)]
pub fn gateway_login(
    client: &Client,
    gateway: &GatewayOption,
    username: &str,
    auth: GatewayLoginAuth<'_>,
    selection_type: &str,
    connect_method: Option<&str>,
    identity: &GpClientIdentity,
    skip_local_dns: bool,
) -> Result<GpHttpOutcome<String>, String> {
    let (origin, clean_host) = normalize_origin(&gateway.host)?;
    let url = format!("{origin}/ssl-vpn/login.esp");

    let (passwd, prelogin_cookie_val, portal_cookie, prelogon_cookie, input_str) = match auth {
        GatewayLoginAuth::PortalCookie {
            user_auth_cookie,
            prelogon_cookie,
        } => (
            String::new(),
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
            String::new(),
            "empty".to_string(),
            "empty".to_string(),
            input_str.to_string(),
        ),
        GatewayLoginAuth::PreloginCookie { cookie } => (
            String::new(),
            cookie.to_string(),
            "empty".to_string(),
            "empty".to_string(),
            String::new(),
        ),
    };

    // Never issue direct local OS DNS lookups when a corporate HTTP/SOCKS5 proxy is configured.
    let resolved_server = if skip_local_dns {
        clean_host.clone()
    } else {
        resolve_ipv4(&clean_host).unwrap_or_else(|| clean_host.clone())
    };

    let mut form: Vec<(&str, String)> = vec![
        ("user", username.to_string()),
        ("passwd", passwd),
        ("prelogin-cookie", prelogin_cookie_val),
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

    let send_res = client.post(&url).form(&form).send();
    for (_, v) in &mut form {
        v.zeroize();
    }
    let resp = send_res
        .map_err(|e| format_reqwest_error("Gateway login request failed", &gateway.host, &e))?;

    let status = resp.status();
    let body = zeroize::Zeroizing::new(read_response_text_limited(resp, 2 * 1024 * 1024));

    if status.as_u16() == 512 || status.as_u16() == 401 || status.as_u16() == 403 {
        let msg = match auth {
            GatewayLoginAuth::PortalCookie { .. } => "Portal override cookie not accepted by gateway (HTTP 512).",
            GatewayLoginAuth::Password { input_str, .. } if !input_str.is_empty() => {
                "SMS / OTP verification code rejected or expired (HTTP 512)."
            }
            GatewayLoginAuth::Password { .. } => "Username or password rejected (HTTP 512).",
            GatewayLoginAuth::PreloginCookie { .. } => {
                "SAML session cookie rejected by gateway (HTTP 512)."
            }
        };
        return Err(msg.to_string());
    }
    if !status.is_success() {
        return Err(format!("Gateway authentication failed (HTTP {}).", status.as_u16()));
    }

    if let Some(err_msg) = parse_gp_error(&body) {
        return Err(err_msg);
    }
    if let Some((message, next_input_str)) = parse_mfa_challenge(&body) {
        return Ok(GpHttpOutcome::MfaChallenge {
            message,
            input_str: next_input_str,
        });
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

    // 2 & 3. Raw JS or HTML-wrapped JS challenge — require explicit `respStatus = "Challenge"`.
    let resp_status = extract_js_var(body, "respStatus")?;
    if !resp_status.eq_ignore_ascii_case("Challenge") {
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
            && let Some(msg) = find_descendant_text_ci(&doc, "error")
                .or_else(|| find_descendant_text_ci(&doc, "msg"))
                .filter(|s| !s.is_empty())
            {
                return Some(msg);
            }
    }

    if extract_js_var(body, "respStatus")
        .is_some_and(|st| st.eq_ignore_ascii_case("Error"))
        && let Some(msg) = extract_js_var(body, "respMsg").filter(|s| !s.is_empty())
    {
        return Some(msg);
    }

    None
}

fn extract_js_var(body: &str, key: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = body[search_from..].find(key) {
        let start = search_from + rel;
        search_from = start + key.len();
        // Ensure identifier boundary before `key` (allow start of string, whitespace, `.`, `;`, etc., not alnum/_)
        if start > 0 {
            let prev = body[..start].chars().next_back().unwrap_or(' ');
            if prev.is_ascii_alphanumeric() || prev == '_' {
                continue;
            }
        }
        let mut tail = &body[start + key.len()..];
        if let Some(after_val) = tail.strip_prefix(".value") {
            tail = after_val;
        }
        let after_ws = tail.trim_start();
        let Some(after_eq) = after_ws.strip_prefix('=') else {
            continue;
        };
        let after_eq = after_eq.trim_start();
        let Some(quote) = after_eq.chars().next() else {
            continue;
        };
        if quote != '"' && quote != '\'' {
            continue;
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
    }
    None
}

pub fn parse_portal_policy_xml(xml: &str, region: &str) -> Result<PortalPolicyResult, String> {
    let doc = Document::parse(xml).map_err(|e| format!("Failed to parse portal XML: {e}"))?;

    let portal_version = find_descendant_text(&doc, "version").filter(|s| !s.trim().is_empty());
    let connect_method = find_descendant_text(&doc, "connect-method").filter(|s| !s.trim().is_empty());

    let user_auth_cookie = find_descendant_text(&doc, "portal-userauthcookie")
        .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("empty"));
    let prelogon_user_auth_cookie = find_descendant_text(&doc, "portal-prelogonuserauthcookie")
        .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("empty"));

    const MAX_GATEWAYS: usize = 64;
    let mut gateways = Vec::new();
    let mut seen_hosts = std::collections::HashSet::<String>::new();
    if let Some(gw_node) = doc.descendants().find(|n| n.has_tag_name("gateways")) {
        let external_list = gw_node
            .descendants()
            .find(|n| n.has_tag_name("external"))
            .and_then(|ext| ext.children().find(|c| c.has_tag_name("list")));

        if let Some(list_node) = external_list {
            for entry in list_node.children().filter(|c| c.has_tag_name("entry")) {
                if gateways.len() >= MAX_GATEWAYS {
                    break;
                }
                let host = entry.attribute("name").unwrap_or("").trim().to_string();
                if host.is_empty() || !seen_hosts.insert(host.to_ascii_lowercase()) {
                    continue;
                }
                let name = entry
                    .children()
                    .find(|c| c.has_tag_name("description"))
                    .and_then(|n| n.text())
                    .map(|s| {
                        s.chars()
                            .filter(|c| !c.is_control())
                            .take(128)
                            .collect::<String>()
                            .trim()
                            .to_string()
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| host.clone());

                let mut priority: Option<u32> = None;
                if let Some(prio_rule) = entry.children().find(|c| c.has_tag_name("priority-rule")) {
                    for rule in prio_rule.children().filter(|c| c.has_tag_name("entry")) {
                        let rule_region = rule.attribute("name").unwrap_or("").trim();
                        if (rule_region.eq_ignore_ascii_case(region)
                            || rule_region.eq_ignore_ascii_case("Any"))
                            && let Some(p) = rule
                                .children()
                                .find(|c| c.has_tag_name("priority"))
                                .and_then(|n| n.text())
                                .and_then(|s| s.trim().parse::<u32>().ok())
                            {
                                priority = Some(priority.map_or(p, |cur| cur.min(p)));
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

                gateways.push(GatewayOption { name, host, priority });
            }
        }
    }

    if gateways.is_empty() {
        let root_tag = doc.root_element().tag_name().name();
        return Err(format!(
            "No external gateway found in GlobalProtect portal config (root tag: <{root_tag}>)."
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
    let doc = Document::parse(xml).map_err(|e| format!("Failed to parse gateway JNLP response: {e}"))?;
    let root = doc.root_element();
    if !root.has_tag_name("jnlp") {
        let err_msg = find_descendant_text(&doc, "msg")
            .or_else(|| find_descendant_text(&doc, "error"))
            .unwrap_or_else(|| "Gateway did not return a valid session response.".to_string());
        return Err(err_msg);
    }
    if let Some(st) = root.attribute("status")
        && !st.eq_ignore_ascii_case("success") {
            return Err(format!("Gateway rejected authentication (status={st})."));
        }

    let app_desc = root
        .children()
        .find(|n| n.has_tag_name("application-desc"))
        .ok_or_else(|| "Gateway response missing application-desc.".to_string())?;

    let args: Vec<&str> = app_desc
        .children()
        .filter(|n| n.has_tag_name("argument"))
        .map(|n| n.text().unwrap_or(""))
        .collect();

    let mut pairs: Vec<(&str, String)> = Vec::new();
    let push_arg = |pairs: &mut Vec<(&str, String)>, idx: usize, key: &'static str, required: bool| -> Result<(), String> {
        let raw = args.get(idx).copied().unwrap_or("");
        let decoded = zeroize::Zeroizing::new(
            decode(raw)
                .map_err(|e| format!("Failed to decode gateway argument ({key}): {e}"))?
                .into_owned(),
        );
        let cleaned = zeroize::Zeroizing::new(decoded.trim().to_string());
        if cleaned.is_empty() || cleaned.as_str() == "(null)" || cleaned.as_str() == "-1" {
            if required {
                return Err(format!("Gateway response missing required field {key}."));
            }
            return Ok(());
        }
        if cleaned.chars().any(char::is_control) {
            return Err(format!("Gateway argument ({key}) contains invalid characters."));
        }
        pairs.push((key, (*cleaned).clone()));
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
    for (_, v) in &mut pairs {
        v.zeroize();
    }

    Ok(cookie)
}

#[allow(dead_code)] // Fields consumed by Android GPST/ESP backend and desktop unit tests
#[derive(Debug, Clone)]
pub struct GatewayTunnelConfig {
    pub ip_address: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
    pub ssl_tunnel_url: String,
    pub ipsec: Option<EspParams>,
    pub session_lifetime_secs: Option<u64>,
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
    let (origin, _) = normalize_origin(gateway_host)?;
    let url = format!("{origin}/ssl-vpn/getconfig.esp");

    let body = zeroize::Zeroizing::new(format!(
        "client-type=1&protocol-version=p1&internal=no&app-version={}&ipv6-support=no&clientos={}&os-version={}&hmac-algo=sha256,sha1&enc-algo=aes-256-cbc,aes-128-cbc&{}",
        encode(&identity.client_version),
        encode(identity.client_os),
        encode(&identity.os_version),
        jnlp_cookie
    ));

    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body((*body).clone())
        .send()
        .map_err(|e| format_reqwest_error("Gateway getconfig request failed", gateway_host, &e))?;
    drop(body);

    let status = resp.status();
    let text = zeroize::Zeroizing::new(read_response_text_limited(resp, 2 * 1024 * 1024));
    if !status.is_success() {
        return Err(format!("Failed to fetch gateway configuration (HTTP {}).", status.as_u16()));
    }
    if let Some(err_msg) = parse_gp_error(&text) {
        return Err(err_msg);
    }

    parse_gateway_config_xml(&text)
}

/// Calls `POST /ssl-vpn/logout.esp` to cleanly invalidate the gateway session on disconnect.
#[allow(dead_code)]
pub fn gateway_logout(client: &Client, gateway_host: &str, jnlp_cookie: &str) {
    let Ok((origin, _)) = normalize_origin(gateway_host) else {
        return;
    };
    let url = format!("{origin}/ssl-vpn/logout.esp");
    let body = zeroize::Zeroizing::new(jnlp_cookie.to_string());
    let _ = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body((*body).clone())
        .send();
}

fn normalize_gp_ipv4_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(':') {
        return None;
    }
    let (ip_str, prefix) = match trimmed.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u8>().ok()?),
        None => (trimmed, 32u8),
    };
    if prefix > 32 {
        return None;
    }
    let ip: std::net::Ipv4Addr = ip_str.parse().ok()?;
    let mask_bits = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
    let net = std::net::Ipv4Addr::from(u32::from(ip) & mask_bits);
    Some(format!("{net}/{prefix}"))
}

pub fn parse_gateway_config_xml(xml: &str) -> Result<GatewayTunnelConfig, String> {
    const MAX_DNS_SERVERS: usize = 8;
    const MAX_ROUTES: usize = 512;
    let doc = Document::parse(xml).map_err(|e| format!("Gateway configuration XML error: {e}"))?;

    let ip_address = find_descendant_text_ci(&doc, "ip-address")
        .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
        .filter(|&ip| is_usable_tunnel_ipv4(ip))
        .map(|ip| ip.to_string())
        .ok_or_else(|| "Gateway configuration did not include a valid IPv4 VPN address (ip-address).".to_string())?;

    let mtu = find_descendant_text_ci(&doc, "mtu")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&m| (576..=1500).contains(&m))
        .unwrap_or(1326);

    let ssl_tunnel_url = find_descendant_text_ci(&doc, "ssl-tunnel-url")
        .filter(|s| {
            s.starts_with('/')
                && !s
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
        })
        .unwrap_or_else(|| "/ssl-tunnel-connect.sslvpn".to_string());

    let mut dns_servers = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("dns")) {
        for member in node.children().filter(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("member")) {
            if dns_servers.len() >= MAX_DNS_SERVERS {
                break;
            }
            if let Some(ip) = member
                .text()
                .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
                .filter(|&ip| is_usable_tunnel_ipv4(ip))
            {
                let s = ip.to_string();
                if !dns_servers.iter().any(|d| d == &s) {
                    dns_servers.push(s);
                }
            }
        }
    }

    let mut include_routes = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("access-routes")) {
        for member in node.children().filter(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("member")) {
            if include_routes.len() >= MAX_ROUTES {
                break;
            }
            if let Some(cidr) = member.text().and_then(normalize_gp_ipv4_cidr)
                && !include_routes.iter().any(|r| r == &cidr)
            {
                include_routes.push(cidr);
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
            if exclude_routes.len() >= MAX_ROUTES {
                break;
            }
            if let Some(cidr) = member.text().and_then(normalize_gp_ipv4_cidr)
                && !exclude_routes.iter().any(|r| r == &cidr)
            {
                exclude_routes.push(cidr);
            }
        }
    }

    let ipsec = parse_ipsec_block(&doc);
    let session_lifetime_secs = find_descendant_text_ci(&doc, "lifetime")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&secs| secs >= 60)
        .or_else(|| {
            find_descendant_text_ci(&doc, "timeout")
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&mins| mins > 0 && mins <= 10080)
                .map(|mins| mins * 60)
        });

    Ok(GatewayTunnelConfig {
        ip_address,
        mtu,
        dns_servers,
        include_routes,
        exclude_routes,
        ssl_tunnel_url,
        ipsec,
        session_lifetime_secs,
    })
}

fn parse_ipsec_block(doc: &Document<'_>) -> Option<EspParams> {
    let ipsec_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("ipsec"))?;

    let child_text = |tag: &str| -> Option<String> {
        ipsec_node
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case(tag))
            .and_then(|n| n.text())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let udp_port = child_text("udp-port")
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| matches!(p, 500 | 4500 | 4501) || p >= 1024)
        .unwrap_or(4501);
    let c2s_spi = parse_hex_u32(&child_text("c2s-spi")?).filter(|&s| s != 0)?;
    let s2c_spi = parse_hex_u32(&child_text("s2c-spi")?).filter(|&s| s != 0)?;
    let enc_algo = match child_text("enc-algo")?.to_ascii_lowercase().as_str() {
        "aes-128-cbc" | "aes128" => EspEncAlgo::Aes128Cbc,
        "aes-256-cbc" | "aes256" => EspEncAlgo::Aes256Cbc,
        _ => return None,
    };
    let hmac_algo = match child_text("hmac-algo")?.to_ascii_lowercase().as_str() {
        "sha1" | "hmac-sha1" => EspHmacAlgo::Sha1,
        "sha256" | "hmac-sha256" | "sha-256" => EspHmacAlgo::Sha256,
        _ => return None,
    };
    let enc_key_hex = zeroize::Zeroizing::new(child_text("ekey")?);
    let hmac_key_hex = zeroize::Zeroizing::new(child_text("akey")?);
    let enc_key_guard = zeroize::Zeroizing::new(decode_hex(&enc_key_hex)?);
    let hmac_key_guard = zeroize::Zeroizing::new(decode_hex(&hmac_key_hex)?);
    let enc_key = (*enc_key_guard).clone();
    let hmac_key = (*hmac_key_guard).clone();
    // Accept `<gw-address>` strictly as a routable numeric IP literal (no hostnames, loopback,
    // link-local, multicast, broadcast, unspecified, or IPv4-mapped IPv6 bypass addresses).
    let gw_address = find_descendant_text_ci(doc, "gw-address").and_then(|raw| {
        let ip = raw.trim().parse::<IpAddr>().ok()?;
        let usable = match ip {
            IpAddr::V4(v4) => is_usable_tunnel_ipv4(v4) && !v4.is_link_local(),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                    is_usable_tunnel_ipv4(v4) && !v4.is_link_local()
                } else {
                    !v6.is_unspecified()
                        && !v6.is_loopback()
                        && !v6.is_multicast()
                        && (v6.segments()[0] & 0xffc0) != 0xfe80
                }
            }
        };
        usable.then(|| ip.to_string())
    });

    Some(EspParams {
        udp_port,
        c2s_spi,
        s2c_spi,
        enc_algo,
        hmac_algo,
        enc_key,
        hmac_key,
        gw_address,
    })
}

pub fn decode_base64_str(input: &str) -> Option<String> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0;
    while i < clean.len() {
        let a = val(clean[i])?;
        let b = if i + 1 < clean.len() { val(clean[i + 1])? } else { break };
        out.push((a << 2) | (b >> 4));
        if i + 2 < clean.len() && clean[i + 2] != b'=' {
            let c = val(clean[i + 2])?;
            out.push((b << 4) | (c >> 2));
            if i + 3 < clean.len() && clean[i + 3] != b'=' {
                let d = val(clean[i + 3])?;
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    String::from_utf8(out).ok()
}

fn extract_saml_login_url(method: &str, decoded: &str) -> Option<String> {
    let trimmed = decoded.trim();
    if trimmed.chars().any(char::is_control) {
        return None;
    }
    if method.eq_ignore_ascii_case("REDIRECT") && trimmed.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    if trimmed.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    None
}

/// Parses a `globalprotectcallback:...` URI or same-origin HTTPS SAML completion URL
/// to extract `(username, prelogin_cookie)`.
#[allow(dead_code)]
pub fn parse_saml_callback_url(raw_url: &str) -> Option<(Option<String>, String)> {
    parse_saml_callback_url_for_host(raw_url, None)
}

/// Strictly parses a SAML callback URI: `globalprotectcallback:` is always accepted;
/// query-string callbacks require `https://` AND (when `expected_host` is provided)
/// a matching host to prevent open-redirect / cross-origin session fixation.
#[allow(dead_code)]
pub fn parse_saml_callback_url_for_host(
    raw_url: &str,
    expected_host: Option<&str>,
) -> Option<(Option<String>, String)> {
    let trimmed = raw_url.trim();
    if trimmed
        .get(..22)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("globalprotectcallback:"))
    {
        let rest = &trimmed[22..];
        let payload = zeroize::Zeroizing::new(
            decode(rest)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| rest.to_string()),
        );
        let decoded_text = zeroize::Zeroizing::new(
            decode_base64_str(&payload).unwrap_or_else(|| (*payload).clone()),
        );
        if let Ok(doc) = Document::parse(&decoded_text) {
            let cookie = find_descendant_text_ci(&doc, "prelogin-cookie")
                .or_else(|| find_descendant_text_ci(&doc, "portal-userauthcookie"))
                .filter(|c| !c.is_empty() && !c.chars().any(char::is_control))?;
            let user = find_descendant_text_ci(&doc, "saml-username")
                .or_else(|| find_descendant_text_ci(&doc, "username"))
                .filter(|u| !u.is_empty() && !u.chars().any(char::is_control));
            return Some((user, cookie));
        }
        if let Some((u, c)) = parse_cookie_from_query(&decoded_text) {
            return Some((u, c));
        }
        return None;
    }
    if !trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        return None;
    }
    // Fail closed: HTTPS query-string callbacks require a known expected host & port (portal/gateway)
    // so an attacker-controlled third-party redirect or alternate port cannot inject a forged cookie.
    let exp = expected_host.map(str::trim).filter(|s| !s.is_empty())?;
    let (nav_host, nav_port) = crate::models::parse_host_port(trimmed, 443)?;
    let (exp_bare, exp_port) = crate::models::parse_host_port(exp, 443)?;
    if !nav_host.eq_ignore_ascii_case(&exp_bare) || nav_port != exp_port {
        return None;
    }
    if let Some((_, query_with_frag)) = trimmed.split_once('?') {
        let query = query_with_frag.split('#').next().unwrap_or("");
        return parse_cookie_from_query(query);
    }
    None
}

fn parse_cookie_from_query(query: &str) -> Option<(Option<String>, String)> {
    let mut cookie = None;
    let mut user = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = zeroize::Zeroizing::new(
                decode(v).map(|c| c.into_owned()).unwrap_or_else(|_| v.to_string()),
            );
            if val.chars().any(char::is_control) {
                continue;
            }
            let trimmed_val = val.trim();
            if trimmed_val.is_empty() {
                continue;
            }
            if key == "prelogin-cookie" || key == "portal-userauthcookie" {
                cookie = Some(trimmed_val.to_string());
            } else if key == "saml-username" || key == "username" || key == "user" {
                user = Some(trimmed_val.to_string());
            }
        }
    }
    cookie.map(|c| (user, c))
}

fn format_prelogin_http_error(status_code: u16, body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return format!("Prelogin HTTP error ({status_code}).");
    }
    let lower_prefix: String = trimmed
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_prefix.starts_with("<!doctype") || lower_prefix.starts_with("<html") {
        return format!("Prelogin HTTP error ({status_code}).");
    }
    let single_line: String = trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(240)
        .collect();
    if single_line.is_empty() {
        format!("Prelogin HTTP error ({status_code}).")
    } else {
        format!("Prelogin HTTP error ({status_code}): {single_line}")
    }
}

/// Extracts `user` and `authcookie` query parameters from a JNLP cookie string
/// for the `GET /ssl-tunnel-connect.sslvpn?user=...&authcookie=...` GPST tunnel handshake.
#[allow(dead_code)] // Consumed by Android GPST backend and desktop unit tests
pub fn extract_tunnel_query_params(jnlp_cookie: &str) -> Result<String, String> {
    let mut user_pair: Option<&str> = None;
    let mut cookie_pair: Option<&str> = None;
    for pair in jnlp_cookie.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && !v.is_empty()
        {
            if k == "user" && user_pair.is_none() {
                user_pair = Some(pair);
            } else if k == "authcookie" && cookie_pair.is_none() {
                cookie_pair = Some(pair);
            }
        }
    }
    match (cookie_pair, user_pair) {
        (Some(c), Some(u)) => Ok(format!("{c}&{u}")),
        _ => Err("Session cookie missing user or authcookie field.".to_string()),
    }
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
    let (bare, port) = crate::models::parse_host_port(host, 443)?;
    (bare.as_str(), port)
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
        Regex::new(
            r"(?i)(?:\+?\d{1,3}[\s.-]?)?(?:\(?0?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}|\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|444[\s.-]?\d{4})",
        )
        .unwrap()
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

/// Pure-Rust RFC 1321 MD5 hex digest (used for GlobalProtect HIP report identity hashes
/// with zero extra crate dependencies across Desktop and Android NDK targets).
pub fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
    }
    out
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_cookie_param(jnlp_cookie: &str, key: &str) -> String {
    for pair in jnlp_cookie.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key {
                return decode(v).map(|c| c.into_owned()).unwrap_or_else(|_| v.to_string());
            }
    }
    String::new()
}

/// Builds a Palo Alto GlobalProtect `<hip-report name="hip-report">` XML payload
/// and returns `(md5_hex, generate_time, xml_string)`.
pub fn build_hip_report_xml(
    identity: &GpClientIdentity,
    user: &str,
    domain: &str,
    client_ip: &str,
    md5_override: Option<&str>,
) -> (String, String, String) {
    let generate_time = chrono::Local::now().format("%m/%d/%Y %H:%M:%S").to_string();
    let md5 = match md5_override.map(str::trim).filter(|s| s.len() == 32) {
        Some(existing) => existing.to_ascii_lowercase(),
        None => md5_hex(
            format!(
                "{}|{}|{}|{}|{}",
                client_ip, identity.host_id, identity.computer, identity.client_os, identity.os_version
            )
            .as_bytes(),
        ),
    };

    let os_vendor = match identity.client_os {
        "Windows" => "Microsoft",
        "Mac" => "Apple",
        "Android" => "Google",
        _ => "Linux",
    };

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<hip-report name=\"hip-report\">\n\
  <md5-sum>{}</md5-sum>\n\
  <user-name>{}</user-name>\n\
  <domain>{}</domain>\n\
  <host-name>{}</host-name>\n\
  <host-id>{}</host-id>\n\
  <ip-address>{}</ip-address>\n\
  <ipv6-address></ipv6-address>\n\
  <generate-time>{}</generate-time>\n\
  <hip-report-version>4</hip-report-version>\n\
  <categories>\n\
    <entry name=\"host-info\">\n\
      <client-version>{}</client-version>\n\
      <os>{}</os>\n\
      <os-vendor>{}</os-vendor>\n\
      <domain>{}</domain>\n\
      <host-name>{}</host-name>\n\
      <host-id>{}</host-id>\n\
      <network-interface>\n\
        <entry name=\"gp0\">\n\
          <description>GPClient Open Virtual Adapter</description>\n\
          <mac-address>00:00:00:00:00:00</mac-address>\n\
          <ip-address><entry name=\"{}\"/></ip-address>\n\
        </entry>\n\
      </network-interface>\n\
    </entry>\n\
    <entry name=\"antivirus\"><list/></entry>\n\
    <entry name=\"anti-spyware\"><list/></entry>\n\
    <entry name=\"disk-backup\"><list/></entry>\n\
    <entry name=\"disk-encryption\"><list/></entry>\n\
    <entry name=\"firewall\"><list/></entry>\n\
    <entry name=\"patch-management\"><list/></entry>\n\
    <entry name=\"data-loss-prevention\"><list/></entry>\n\
  </categories>\n\
</hip-report>",
        xml_escape(&md5),
        xml_escape(user),
        xml_escape(domain),
        xml_escape(&identity.computer),
        xml_escape(&identity.host_id),
        xml_escape(client_ip),
        xml_escape(&generate_time),
        xml_escape(&identity.client_version),
        xml_escape(&identity.os_version),
        xml_escape(os_vendor),
        xml_escape(domain),
        xml_escape(&identity.computer),
        xml_escape(&identity.host_id),
        xml_escape(client_ip),
    );
    (md5, generate_time, xml)
}

/// Checks `POST /ssl-vpn/hipreportcheck.esp` and submits `POST /ssl-vpn/hipreport.esp`
/// whenever required by the GlobalProtect gateway (or explicitly requested via `force_submit`).
/// Returns `Ok(Some(timestamp))` when submitted, `Ok(None)` when the gateway reported HIP is not needed.
pub fn submit_hip_report_if_needed(
    client: &Client,
    gateway_host: &str,
    jnlp_cookie: &str,
    client_ip: &str,
    identity: &GpClientIdentity,
    force_submit: bool,
    known_md5: Option<&str>,
) -> Result<Option<String>, String> {
    let (origin, _) = normalize_origin(gateway_host)?;
    let user = extract_cookie_param(jnlp_cookie, "user");
    let domain = extract_cookie_param(jnlp_cookie, "domain");
    let (md5, generate_time, xml) =
        build_hip_report_xml(identity, &user, &domain, client_ip, known_md5);

    let mut need_submit = force_submit || known_md5.is_some();

    if known_md5.is_none() {
        let check_url = format!("{origin}/ssl-vpn/hipreportcheck.esp");
        let check_body = zeroize::Zeroizing::new(format!(
            "client-ip={}&client-ipv6=&md5={}&computer={}&{}",
            encode(client_ip),
            encode(&md5),
            encode(&identity.computer),
            jnlp_cookie
        ));
        let check_res = client
            .post(&check_url)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body((*check_body).clone())
            .send();
        drop(check_body);
        if let Ok(resp) = check_res
        {
            let text = read_response_text_limited(resp, 2 * 1024 * 1024);
            if let Ok(doc) = Document::parse(&text)
                && let Some(flag) = find_descendant_text_ci(&doc, "hip-report-needed") {
                    if flag.eq_ignore_ascii_case("yes") {
                        need_submit = true;
                    } else if flag.eq_ignore_ascii_case("no") && !force_submit {
                        return Ok(None);
                    }
                }
        }
    }

    if !need_submit {
        return Ok(None);
    }

    let submit_url = format!("{origin}/ssl-vpn/hipreport.esp");
    let submit_body = zeroize::Zeroizing::new(format!(
        "client-ip={}&client-ipv6=&md5={}&computer={}&report={}&{}",
        encode(client_ip),
        encode(&md5),
        encode(&identity.computer),
        encode(&xml),
        jnlp_cookie
    ));

    let resp = client
        .post(&submit_url)
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body((*submit_body).clone())
        .send()
        .map_err(|e| format_reqwest_error("Failed to submit HIP report", gateway_host, &e))?;
    drop(submit_body);

    let status = resp.status();
    let body_text = read_response_text_limited(resp, 2 * 1024 * 1024);
    if !status.is_success() {
        return Err(format!("HIP report was not accepted (HTTP {}).", status.as_u16()));
    }
    if let Some(err_msg) = parse_gp_error(&body_text) {
        return Err(format!("HIP report rejected: {err_msg}"));
    }

    Ok(Some(generate_time))
}

pub fn compare_semver(current: &str, latest: &str) -> bool {
    let parse = |v: &str| -> (u64, u64, u64) {
        let clean = v.trim().trim_start_matches(['v', 'V']);
        let core = clean.split('-').next().unwrap_or(clean);
        let mut it = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        (
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
        )
    };
    parse(latest) > parse(current)
}

fn is_valid_official_github_url(raw: &str, require_download_asset: bool) -> bool {
    let Ok(parsed) = tauri::Url::parse(raw.trim()) else {
        return false;
    };
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("github.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let segs: Vec<&str> = parsed
        .path_segments()
        .map(|s| s.collect())
        .unwrap_or_default();
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return false;
    }
    if require_download_asset {
        segs.len() == 6
            && segs[0] == "mattmurdock0011"
            && segs[1] == "GPClient-Open"
            && segs[2] == "releases"
            && segs[3] == "download"
    } else {
        segs.len() >= 3
            && segs[0] == "mattmurdock0011"
            && segs[1] == "GPClient-Open"
            && segs[2] == "releases"
    }
}

/// Checks GitHub Releases API for a newer version of GPClient Open.
pub fn check_github_latest_release(
    current_version: &str,
    proxy_url: Option<&str>,
) -> Result<crate::models::UpdateCheckResult, String> {
    let ua = format!("GPClient-Open/{current_version}");
    let mut builder = Client::builder()
        .user_agent(&ua)
        .timeout(Duration::from_secs(20))
        .redirect(github_release_redirect_policy());
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let tls_cfg = build_android_rustls_config_pinned(false, None)?;
        builder = builder.tls_backend_preconfigured(tls_cfg);
    }
    if let Some(raw) = proxy_url
        && let Some(valid) = validate_proxy_url(raw)?
    {
        let proxy = reqwest::Proxy::all(&valid)
            .map_err(|e| format!("Invalid proxy configuration: {e}"))?;
        builder = builder.proxy(proxy);
    }
    let client = builder
        .build()
        .map_err(|e| format!("Failed to initialize update HTTP client: {e}"))?;
    let resp = client
        .get("https://api.github.com/repos/mattmurdock0011/GPClient-Open/releases/latest")
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .map_err(|e| format_reqwest_error("Could not reach update server", "api.github.com", &e))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub update check failed (HTTP {}).", resp.status().as_u16()));
    }

    let raw_body = read_response_text_limited(resp, 2 * 1024 * 1024);
    let json: serde_json::Value = serde_json::from_str(&raw_body)
        .map_err(|e| format!("Failed to parse release response: {e}"))?;

    let raw_tag = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or(current_version);
    let latest_version = raw_tag.trim().trim_start_matches(['v', 'V']).to_string();
    let release_url = json
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| is_valid_official_github_url(u, false))
        .unwrap_or("https://github.com/mattmurdock0011/GPClient-Open/releases/latest")
        .to_string();
    let published_at = json
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let release_notes = json
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .lines()
        .take(10)
        .collect::<Vec<_>>()
        .join("\n");

    let mut asset_name = None;
    let mut asset_download_url = None;
    let mut asset_size_bytes = None;
    let mut asset_sha256 = None;

    if let Some(assets) = json.get("assets").and_then(|v| v.as_array()) {
        let pick = |predicate: &dyn Fn(&str) -> bool| {
            assets.iter().find(|a| {
                a.get("name")
                    .and_then(|v| v.as_str())
                    .map(predicate)
                    .unwrap_or(false)
            })
        };

        let chosen = if cfg!(target_os = "windows") {
            pick(&|n| n.ends_with("-setup.exe"))
                .or_else(|| pick(&|n| n.ends_with(".msi")))
        } else if cfg!(target_os = "macos") {
            if cfg!(target_arch = "aarch64") {
                pick(&|n| n.contains("aarch64") && n.ends_with(".dmg"))
                    .or_else(|| pick(&|n| n.ends_with(".dmg")))
            } else {
                pick(&|n| n.contains("x64") && n.ends_with(".dmg"))
                    .or_else(|| pick(&|n| n.ends_with(".dmg")))
            }
        } else if cfg!(target_os = "android") {
            pick(&|n| n.ends_with("_android-arm.apk"))
                .or_else(|| pick(&|n| n.ends_with(".apk")))
        } else if cfg!(target_os = "ios") {
            None
        } else {
            pick(&|n| n.ends_with(".AppImage"))
                .or_else(|| pick(&|n| n.ends_with(".deb")))
        };

        if let Some(a) = chosen {
            asset_name = a.get("name").and_then(|v| v.as_str()).map(|s| s.to_string());
            asset_download_url = a
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .filter(|u| is_valid_official_github_url(u, true))
                .map(|s| s.to_string());
            asset_size_bytes = a.get("size").and_then(|v| v.as_u64());
            asset_sha256 = a
                .get("digest")
                .and_then(|v| v.as_str())
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(str::trim)
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|s| s.to_ascii_lowercase());
        }

        // Fall back to official SHA256SUMS.txt manifest published alongside release assets
        if asset_sha256.is_none()
            && let (Some(target_name), Some(sums_url)) = (
                asset_name.as_deref(),
                pick(&|n| n.eq_ignore_ascii_case("SHA256SUMS.txt"))
                    .and_then(|a| a.get("browser_download_url"))
                    .and_then(|v| v.as_str())
                    .filter(|u| is_valid_official_github_url(u, true)),
            )
                && let Ok(sums_resp) = client.get(sums_url).send()
                    && sums_resp.status().is_success() {
                        let sums_text = read_response_text_limited(sums_resp, 256 * 1024);
                        if !sums_text.is_empty() {
                            asset_sha256 = parse_sha256sums_for_asset(&sums_text, target_name);
                        }
                    }
    }

    Ok(crate::models::UpdateCheckResult {
        update_available: compare_semver(current_version, &latest_version),
        current_version: current_version.to_string(),
        latest_version,
        release_url,
        published_at,
        release_notes,
        asset_name,
        asset_download_url,
        asset_size_bytes,
        asset_sha256,
    })
}

/// Parses a standard `sha256sum` manifest (`<64-hex>  <filename>`) and extracts the digest for `asset_name`.
pub fn parse_sha256sums_for_asset(manifest_text: &str, asset_name: &str) -> Option<String> {
    for line in manifest_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hash), Some(rest)) = (parts.next(), parts.next()) else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let fname = rest.trim_start_matches('*').trim_start_matches("./");
        let base = fname.rsplit(['/', '\\']).next().unwrap_or(fname);
        if base.eq_ignore_ascii_case(asset_name) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_saml_callback_and_ipsec_gateway_config() {
        let cb_xml = "<prelogin-response><saml-username>alice@corp.com</saml-username><prelogin-cookie>SAML_COOKIE_999</prelogin-cookie></prelogin-response>";
        let url = format!("globalprotectcallback:{}", urlencoding::encode(cb_xml));
        let (u, c) = parse_saml_callback_url(&url).unwrap();
        assert_eq!(u.as_deref(), Some("alice@corp.com"));
        assert_eq!(c, "SAML_COOKIE_999");

        let xml = r#"
<response status="success">
  <ip-address>10.44.25.211</ip-address>
  <mtu>1380</mtu>
  <gw-address>203.0.113.10</gw-address>
  <ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>
  <ipsec>
    <udp-port>4501</udp-port>
    <c2s-spi>0x1a2b3c4d</c2s-spi>
    <s2c-spi>0x5e6f7a8b</s2c-spi>
    <enc-algo>aes-256-cbc</enc-algo>
    <hmac-algo>sha256</hmac-algo>
    <ekey>00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff</ekey>
    <akey>ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100</akey>
  </ipsec>
</response>
"#;
        let cfg = parse_gateway_config_xml(xml).unwrap();
        let ipsec = cfg.ipsec.unwrap();
        assert_eq!(ipsec.udp_port, 4501);
        assert_eq!(ipsec.c2s_spi, 0x1a2b3c4d);
        assert_eq!(ipsec.s2c_spi, 0x5e6f7a8b);
        assert_eq!(ipsec.enc_algo, EspEncAlgo::Aes256Cbc);
        assert_eq!(ipsec.hmac_algo, EspHmacAlgo::Sha256);
        assert_eq!(ipsec.enc_key.len(), 32);
        assert_eq!(ipsec.gw_address.as_deref(), Some("203.0.113.10"));
    }

    #[test]
    fn computes_rfc1321_md5_and_builds_hip_xml() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );

        let settings = AppSettings::default();
        let id = GpClientIdentity::from_settings(&settings);
        let (md5, ts, xml) = build_hip_report_xml(&id, "alice", "corp", "10.44.25.210", None);
        assert_eq!(md5.len(), 32);
        assert!(!ts.is_empty());
        assert!(xml.contains("<hip-report name=\"hip-report\">"));
        assert!(xml.contains("<ip-address>10.44.25.210</ip-address>"));
        assert!(xml.contains(&format!("<md5-sum>{md5}</md5-sum>")));
    }

    #[test]
    fn parses_mfa_challenge_tuple_order_and_truncates_prelogin_errors() {
        let body = "var respStatus = \"Challenge\";\nvar respMsg = \"Enter the OTP Token\";\nvar inputStr = \"deadbeef0123\";";
        let (msg, input_str) = parse_mfa_challenge(body).expect("MFA challenge expected");
        assert_eq!(msg, "Enter the OTP Token");
        assert_eq!(input_str, "deadbeef0123");

        let html_err = format_prelogin_http_error(502, "<!DOCTYPE html><html><body>Bad Gateway</body></html>");
        assert_eq!(html_err, "Prelogin HTTP error (502).");

        let huge_err = format_prelogin_http_error(403, &"X".repeat(1000));
        assert!(huge_err.len() < 300);
        assert!(huge_err.starts_with("Prelogin HTTP error (403): "));
    }

    #[test]
    fn compares_semver_versions_correctly() {
        assert!(compare_semver("1.0.3", "1.0.4"));
        assert!(compare_semver("1.0.3", "v1.1.0"));
        assert!(compare_semver("1.0.3", "2.0.0"));
        assert!(!compare_semver("1.0.4", "1.0.4"));
        assert!(!compare_semver("1.0.4", "1.0.3"));
    }

    #[test]
    fn parses_sha256sums_manifest_and_matches_asset() {
        let manifest = "\
# GPClient Open v1.4.0 Checksums
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  GPClient-Open_1.4.0_x64-setup.exe
BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB *./GPClient-Open_1.4.0_android-arm.apk
not-a-valid-hash  broken.bin
";
        assert_eq!(
            parse_sha256sums_for_asset(manifest, "GPClient-Open_1.4.0_x64-setup.exe").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            parse_sha256sums_for_asset(manifest, "GPClient-Open_1.4.0_android-arm.apk").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(parse_sha256sums_for_asset(manifest, "missing.dmg"), None);
    }

    #[test]
    fn extracts_x509_spki_and_verifies_pin_sha256() {
        // Construct minimal valid DER X.509 certificate structure:
        // Certificate = SEQ { TBSCertificate = SEQ { [0] v3, serial, sigAlg, issuer, validity, subject, SPKI }, sigAlg, sigVal }
        fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, body.len() as u8];
            out.extend_from_slice(body);
            out
        }
        let version = der_wrap(0xA0, &[0x02, 0x01, 0x02]);
        let serial = der_wrap(0x02, &[0x01]);
        let sig_alg = der_wrap(0x30, &[0x06, 0x01, 0x00]);
        let issuer = der_wrap(0x30, &[]);
        let validity = der_wrap(0x30, &[]);
        let subject = der_wrap(0x30, &[]);
        let spki = der_wrap(0x30, b"TEST-PUBLIC-KEY-INFO-BYTES-123456");

        let mut tbs_body = Vec::new();
        for part in [&version, &serial, &sig_alg, &issuer, &validity, &subject, &spki] {
            tbs_body.extend_from_slice(part);
        }
        let tbs = der_wrap(0x30, &tbs_body);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_wrap(0x03, &[0x00, 0xAA]));
        let cert_der = der_wrap(0x30, &cert_body);

        assert_eq!(extract_x509_spki_der(&cert_der), Some(spki.as_slice()));
        let pin = compute_spki_pin_sha256(&cert_der).unwrap();
        assert!(pin.starts_with("pin-sha256:"));
        assert!(verify_cert_pin_sha256(&cert_der, &pin));
        assert!(!verify_cert_pin_sha256(&cert_der, "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    }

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
    <member>10.0.0.53</member>
    <member>10.0.0.54</member>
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
        assert_eq!(cfg.dns_servers, vec!["10.0.0.53", "10.0.0.54"]);
        assert_eq!(cfg.include_routes, vec!["0.0.0.0/0"]);
        assert_eq!(cfg.exclude_routes, vec!["10.16.1.101/32"]);
    }

    #[test]
    fn validates_proxy_urls_and_rejects_injection() {
        assert_eq!(validate_proxy_url("").unwrap(), None);
        assert_eq!(
            validate_proxy_url("http://proxy.corp.local:8080").unwrap().as_deref(),
            Some("http://proxy.corp.local:8080")
        );
        let parsed = parse_proxy_parts("socks5://alice:p%40ss@127.0.0.1:1080").unwrap();
        assert!(parsed.is_socks5);
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 1080);
        assert_eq!(parsed.auth, Some(("alice".to_string(), "p@ss".to_string())));

        assert!(validate_proxy_url("ftp://evil.com:21").is_err());
        assert!(validate_proxy_url("http://proxy:8080; calc.exe").is_err());
        assert!(validate_proxy_url("http://").is_err());
    }

    #[test]
    fn parses_x509_subject_issuer_and_validity_dates() {
        fn der(tag: u8, val: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, val.len() as u8];
            out.extend_from_slice(val);
            out
        }
        fn dn_cn(cn: &str) -> Vec<u8> {
            let oid = der(0x06, &[0x55, 0x04, 0x03]);
            let val = der(0x0C, cn.as_bytes());
            let mut atv = Vec::new();
            atv.extend_from_slice(&oid);
            atv.extend_from_slice(&val);
            der(0x30, &der(0x31, &der(0x30, &atv)))
        }
        let mut validity = Vec::new();
        validity.extend_from_slice(&der(0x17, b"260101000000Z"));
        validity.extend_from_slice(&der(0x17, b"281231235959Z"));
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der(0x02, &[0x01])); // serial
        tbs.extend_from_slice(&der(0x30, &[])); // sig alg
        tbs.extend_from_slice(&dn_cn("Corp Root CA")); // issuer
        tbs.extend_from_slice(&der(0x30, &validity)); // validity
        tbs.extend_from_slice(&dn_cn("vpn.corp.local")); // subject
        tbs.extend_from_slice(&der(0x30, &[0x03, 0x02, 0x00, 0xAA])); // spki
        let cert = der(0x30, &der(0x30, &tbs));

        let (sub, iss, nb, na) = parse_x509_metadata(&cert);
        assert_eq!(sub, "vpn.corp.local");
        assert_eq!(iss, "Corp Root CA");
        assert_eq!(nb, "2026-01-01");
        assert_eq!(na, "2028-12-31");
        assert!(compute_spki_pin_sha256(&cert).unwrap().starts_with("pin-sha256:"));
    }

    #[test]
    fn classifies_dns_vs_tls_causes_without_url_false_positives() {
        // Real reqwest DNS failure against a URL containing `/ssl-vpn/prelogin.esp` MUST NOT
        // be misclassified as a TLS/cert error (regression test for URL `"ssl"` substring bug)
        // and MUST produce a clean DNS error without leaking query parameters.
        let settings = AppSettings::default();
        let identity = GpClientIdentity::from_settings(&settings);
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("no_proxy client build");
        let err = client
            .post("https://nonexistent.gpclient-test.invalid/ssl-vpn/prelogin.esp?tmp=tmp&host-id=secret-host-id")
            .send()
            .expect_err("RFC 2606 .invalid host must fail DNS");

        assert!(
            !is_tls_or_cert_error(&err),
            "DNS failure on /ssl-vpn/prelogin.esp must not trigger TLS fallback"
        );
        let formatted = format_reqwest_error(
            "Prelogin request failed",
            "nonexistent.gpclient-test.invalid",
            &err,
        );
        assert!(
            formatted.starts_with("DNS lookup failed for nonexistent.gpclient-test.invalid"),
            "unexpected formatted DNS error: {formatted}"
        );
        assert!(
            !formatted.contains("host-id="),
            "formatted error must not leak raw query params: {formatted}"
        );
        assert!(
            !formatted.contains("error sending request for url"),
            "formatted error must replace opaque reqwest wrapper: {formatted}"
        );

        // End-to-end prelogin() in Gateway mode (`is_gateway = true`) must return Err (DNS),
        // NOT Ok(FallbackToOpenConnect) despite `/ssl-vpn/prelogin.esp` in the request URL.
        let prelogin_err = prelogin(&client, "nonexistent.gpclient-test.invalid", true, &identity)
            .expect_err("gateway prelogin on .invalid host must return Err, not TLS fallback");
        assert!(
            prelogin_err.starts_with("DNS lookup failed for nonexistent.gpclient-test.invalid"),
            "unexpected prelogin DNS error: {prelogin_err}"
        );
        assert!(!prelogin_err.contains("host-id="));

        // Localized Turkish Windows Schannel HRESULTs (CERT_E_UNTRUSTEDROOT / SEC_E_WRONG_PRINCIPAL)
        assert!(is_tls_cause(
            "sertifika zinciri güvenilmeyen bir yetkili tarafından verildi",
            "schannel",
            &[0x800B_0109u32 as i32]
        ));
        assert!(is_tls_cause("hedef asıl adı yanlış", "", &[0x8009_0322u32 as i32]));
        // WinSock WSAHOST_NOT_FOUND (11001) is always DNS, never TLS
        assert!(is_dns_cause("", "", &[11001]));
        assert!(!is_tls_cause("ssl", "tls", &[11001]));
    }

    #[test]
    fn rejects_https_proxy_cleartext_downgrade_and_crlf_host_in_tcp_connect() {
        let https_err = connect_tcp_stream(
            "vpn.example.com",
            443,
            Some("https://alice:secret@proxy.corp.example:443"),
            Duration::from_secs(1),
        )
        .expect_err("https:// proxy over raw TCP must fail closed");
        assert!(https_err.contains("cleartext proxy downgrade"));

        let crlf_err = connect_tcp_stream(
            "vpn.example.com\r\nX-Injected: yes",
            443,
            Some("http://proxy.corp.example:8080"),
            Duration::from_secs(1),
        )
        .expect_err("CRLF in target host must be rejected");
        assert!(crlf_err.contains("Invalid target hostname"));

        assert!(build_pinned_rustls_config("pin-sha256:AAAA").is_ok());
        assert!(build_pinned_rustls_config("").is_err());

        // Same-origin HTTPS form action resolution (prevents http:// downgrade & cross-origin OTP theft)
        assert_eq!(
            resolve_same_origin_https_action("https://vpn.example.com", "/my.policy").unwrap(),
            "https://vpn.example.com/my.policy"
        );
        assert_eq!(
            resolve_same_origin_https_action(
                "https://vpn.example.com:443",
                "https://vpn.example.com/dana-na/auth/login.cgi"
            )
            .unwrap(),
            "https://vpn.example.com/dana-na/auth/login.cgi"
        );
        assert!(resolve_same_origin_https_action("https://vpn.example.com", "http://vpn.example.com/login").is_err());
        assert!(resolve_same_origin_https_action("https://vpn.example.com", "https://evil.example.net/steal").is_err());
        assert!(resolve_same_origin_https_action("https://vpn.example.com", "//evil.example.net/steal").is_err());
        assert!(resolve_same_origin_https_action("https://vpn.example.com", "/ok\r\nEvil: 1").is_err());

        // SAML URL extraction must strictly reject cleartext http:// and control characters
        assert_eq!(
            extract_saml_login_url("REDIRECT", "https://idp.corp.example/sso"),
            Some("https://idp.corp.example/sso".to_string())
        );
        assert_eq!(extract_saml_login_url("REDIRECT", "http://idp.corp.example/sso"), None);
        assert_eq!(extract_saml_login_url("REDIRECT", "https://idp.corp.example/sso\r\n"), Some("https://idp.corp.example/sso".to_string()));
        assert_eq!(extract_saml_login_url("REDIRECT", "https://idp.corp.example/\r\nEvil"), None);

        // GlobalProtect gateway XML must reject CRLF / whitespace in <ssl-tunnel-url>
        let evil_gw_xml = r#"<response><ip-address>10.10.0.5</ip-address><ssl-tunnel-url>/ok HTTP/1.1&#13;&#10;X-Evil: 1</ssl-tunnel-url></response>"#;
        let parsed_gw = parse_gateway_config_xml(evil_gw_xml).unwrap();
        assert_eq!(parsed_gw.ssl_tunnel_url, "/ssl-tunnel-connect.sslvpn");

        // SOCKS4 proxy scheme must be rejected (no protocol confusion with HTTP CONNECT)
        assert!(validate_proxy_url("socks4://proxy.corp.example:1080").is_err());

        // Malformed / non-ASCII ASN.1 certificate timestamps must never panic
        assert_eq!(format_asn1_time(0x17, b"261231235959Z"), "2026-12-31");
        assert_eq!(format_asn1_time(0x18, b"20280115000000Z"), "2028-01-15");
        let _ = format_asn1_time(0x17, &[0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA]);
        let _ = format_asn1_time(0x18, &[0xFF, b'2', b'0', b'2', b'6', 0x80, 0x81, 0x82]);

        // IPv6 bracketed proxy URLs must parse cleanly without stripping brackets improperly
        let p6 = parse_proxy_parts("http://[::1]:8080").unwrap();
        assert_eq!(p6.host, "::1");
        assert_eq!(p6.port, 8080);
        let p6_auth = parse_proxy_parts("socks5://alice:pw@[2001:db8::1]:1080").unwrap();
        assert!(p6_auth.is_socks5);
        assert_eq!(p6_auth.host, "2001:db8::1");
        assert_eq!(p6_auth.port, 1080);
        assert_eq!(p6_auth.auth, Some(("alice".to_string(), "pw".to_string())));

        // Case-insensitive GlobalProtectCallback scheme must parse SAML cookies
        let cb = parse_saml_callback_url_for_host(
            "GlobalProtectCallback:prelogin-cookie=tok123&saml-username=alice",
            Some("vpn.example.com"),
        );
        assert_eq!(cb, Some((Some("alice".to_string()), "tok123".to_string())));

        // Fail-closed HTTPS query SAML callback: must reject when expected_host is None or mismatched
        assert_eq!(
            parse_saml_callback_url_for_host("https://evil.example/?prelogin-cookie=tok123", None),
            None
        );
        assert_eq!(
            parse_saml_callback_url_for_host(
                "https://evil.example/?prelogin-cookie=tok123",
                Some("vpn.example.com")
            ),
            None
        );
        assert_eq!(
            parse_saml_callback_url_for_host(
                "https://vpn.example.com/global-protect/login.esp?prelogin-cookie=tok456&saml-username=bob",
                Some("vpn.example.com")
            ),
            Some((Some("bob".to_string()), "tok456".to_string()))
        );

        // normalize_origin must handle uppercase schemes, bracketed IPv6 hosts, and reject userinfo injection
        assert_eq!(
            normalize_origin("HTTPS://vpn.example.com:8443/").unwrap(),
            ("https://vpn.example.com:8443".to_string(), "vpn.example.com:8443".to_string())
        );
        assert_eq!(
            normalize_origin("https://[2001:db8::1]:4443/").unwrap(),
            ("https://[2001:db8::1]:4443".to_string(), "[2001:db8::1]:4443".to_string())
        );
        assert!(normalize_origin("vpn.corp.com@attacker.example").is_err());
        assert!(validate_proxy_url(r"http://evil.example\@corp-proxy.local:8080").is_err());
        assert!(validate_proxy_url("http://corp-proxy.local:8080?x=@evil.example:8080").is_err());
        assert_eq!(
            extract_otp_from_sms("Call 800-555-1234 for help. 987654"),
            Some("987654".to_string())
        );

        // parse_gateway_config_xml must reject non-IPv4 <ip-address> and sanitize/mask DNS & routes
        assert!(parse_gateway_config_xml("<response><ip-address>not-an-ip</ip-address></response>").is_err());
        let route_xml = r#"<response>
            <ip-address>10.50.0.2</ip-address>
            <dns><member>10.50.0.53</member><member>bad;dns</member></dns>
            <access-routes><member>10.50.1.99/16</member><member>bad/24</member></access-routes>
            <exclude-access-routes><member>192.168.1.77/24</member></exclude-access-routes>
        </response>"#;
        let parsed_routes = parse_gateway_config_xml(route_xml).unwrap();
        assert_eq!(parsed_routes.dns_servers, vec!["10.50.0.53"]);
        assert_eq!(parsed_routes.include_routes, vec!["10.50.0.0/16"]);
        assert_eq!(parsed_routes.exclude_routes, vec!["192.168.1.0/24"]);

        // GpClientIdentity must strip control chars from client_version & custom_hostname
        let s = AppSettings {
            client_version: "6.2.8\r\nX-Inject: 1".to_string(),
            custom_hostname: "workstation\n01".to_string(),
            ..AppSettings::default()
        };
        let ident = GpClientIdentity::from_settings(&s);
        assert!(!ident.client_version.contains('\r') && !ident.client_version.contains('\n'));
        assert!(!ident.computer.contains('\n'));

        // Multi-byte UTF-8 input crossing byte offset 22 must never panic in parse_saml_callback_url_for_host
        assert_eq!(
            parse_saml_callback_url_for_host("aüüüüüüüüüüüüüüüüüüüü", Some("vpn.example.com")),
            None
        );

        // v1.9.13 regressions: distinct user+authcookie, strict MFA respStatus, routable IPsec gw-address,
        // ssl-tunnel-url query/fragment rejection, and control-char rejection in SAML callback
        assert!(extract_tunnel_query_params("user=alice&user=bob").is_err());
        assert!(extract_tunnel_query_params("authcookie=c1&authcookie=c2").is_err());
        assert_eq!(
            extract_tunnel_query_params("user=alice&authcookie=c1").unwrap(),
            "authcookie=c1&user=alice"
        );
        assert!(parse_mfa_challenge(r#"var respStatus = "Error"; var respMsg = "Enter OTP"; var challenge = "1";"#).is_none());
        assert_eq!(
            parse_gateway_config_xml(
                r#"<response><ip-address>10.1.2.3</ip-address><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn?evil=1</ssl-tunnel-url></response>"#
            )
            .unwrap()
            .ssl_tunnel_url,
            "/ssl-tunnel-connect.sslvpn"
        );
        assert!(parse_gateway_config_xml(
            r#"<response><ip-address>10.1.2.3</ip-address><gw-address>127.0.0.1</gw-address><ipsec><udp-port>4501</udp-port><ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>aes-256-cbc</enc-algo><hmac-algo>sha256</hmac-algo><c2s-spi>0x11223344</c2s-spi><s2c-spi>0x55667788</s2c-spi><ekey>00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff</ekey><akey>00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff</akey></ipsec></response>"#
        ).unwrap().ipsec.unwrap().gw_address.is_none());
        // v1.9.14 regression: IPv4-mapped IPv6 loopback / link-local must also be rejected
        for mapped in ["::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0"] {
            let xml = format!(
                r#"<response><ip-address>10.1.2.3</ip-address><gw-address>{mapped}</gw-address><ipsec><udp-port>4501</udp-port><ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>aes-256-cbc</enc-algo><hmac-algo>sha256</hmac-algo><c2s-spi>0x11223344</c2s-spi><s2c-spi>0x55667788</s2c-spi><ekey>00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff</ekey><akey>00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff</akey></ipsec></response>"#
            );
            assert!(
                parse_gateway_config_xml(&xml).unwrap().ipsec.unwrap().gw_address.is_none(),
                "Expected {mapped} to be rejected"
            );
        }
        assert_eq!(
            parse_saml_callback_url_for_host(
                "globalprotectcallback:prelogin-cookie=tok\r\n&saml-username=alice",
                Some("vpn.example.com")
            ),
            None
        );
    }
}
