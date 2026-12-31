use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use chrono::Utc;
use regex::Regex;
use std::sync::LazyLock;

use crate::backend::gp_auth::{self, GpClientIdentity};
use crate::models::{
    EnvironmentInfo, LogEntry, NetworkDiagnosticsResult, PersistedStore, VpnStatusSnapshot,
};

static SCRUB_AUTH_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Authorization|Proxy-Authorization)\s*:\s*[^\r\n]+").unwrap()
});
static SCRUB_BEARER_TOKEN_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}").unwrap()
});
static SCRUB_COOKIE_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Set-Cookie|Cookie)\s*:\s*[^\r\n]+").unwrap()
});
static SCRUB_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([\"']?(?:authcookie|portal-userauthcookie|portal-prelogonuserauthcookie|prelogin-cookie|persistent-cookie|userauthcookie|client-cookie|cookie|SVPNCOOKIE|DSID|MRHSession|AN_global_var_cookie|an_session|X-AN-Session|X-CSTP-Session-ID|X-CSTP-Session|X-CSTP-Master-Key|sess|webvpn|SAMLResponse|SAMLRequest|SAMLart|session-token|session_token|sessionToken|totp_secret|totpSecret|inputStr|key-password|passphrase|password|passwd|passcode|credential|secret|token|ekey|akey)[\"']?)(\s*[=:]\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s&;\"'\r\n]+))"#,
    )
    .unwrap()
});
static SCRUB_CLI_FLAG_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(--(?:cookie|key-password|token-secret|passwd))\s+([^\s\r\n]+)").unwrap()
});
static SCRUB_XML_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)<(portal-userauthcookie|portal-prelogonuserauthcookie|prelogin-cookie|persistent-cookie|authcookie|session-token|Session_ID|SAMLResponse|ekey|akey|passwd|password|inputStr|argument)(?:\s[^>]*)?>(?:<!\[CDATA\[(.*?)\]\]>|([^<]+))</(portal-userauthcookie|portal-prelogonuserauthcookie|prelogin-cookie|persistent-cookie|authcookie|session-token|Session_ID|SAMLResponse|ekey|akey|passwd|password|inputStr|argument)>",
    )
    .unwrap()
});
static SCRUB_URL_CREDS_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)((?:https?|socks[45]h?)://)([^/\s]+)@").unwrap()
});

pub fn run_network_diagnostics(
    active_server: &str,
    vpn_connected: bool,
    assigned_vpn_ip: &str,
    proxy_url: Option<&str>,
) -> NetworkDiagnosticsResult {
    let checked_at = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let (gateway_host, gateway_port) = crate::models::parse_host_port(active_server, 443)
        .unwrap_or_else(|| (String::new(), 443));

    let (dns_resolve_ok, gateway_tcp_ms) = if !gateway_host.is_empty() {
        let start = Instant::now();
        match gp_auth::connect_tcp_stream(
            &gateway_host,
            gateway_port,
            proxy_url,
            Duration::from_millis(2000),
        ) {
            Ok(_) => (true, Some(start.elapsed().as_millis().max(1) as u32)),
            Err(_) => (false, None),
        }
    } else {
        (false, None)
    };

    let identity = GpClientIdentity {
        client_os: "Generic",
        os_version: std::env::consts::OS.to_string(),
        client_version: env!("CARGO_PKG_VERSION").to_string(),
        user_agent: format!("GPClient-Open/{}", env!("CARGO_PKG_VERSION")),
        computer: String::new(),
        host_id: String::new(),
    };

    let public_ipv4 = probe_public_ip(&identity, "https://api4.ipify.org?format=text", proxy_url)
        .filter(|s| s.parse::<Ipv4Addr>().is_ok());
    let public_ipv6 = probe_public_ip(&identity, "https://api6.ipify.org?format=text", proxy_url)
        .filter(|s| s.parse::<Ipv6Addr>().is_ok());

    let dns_servers = detect_system_dns_servers();

    NetworkDiagnosticsResult {
        checked_at,
        vpn_connected,
        assigned_vpn_ip: assigned_vpn_ip.to_string(),
        ipv6_exposed: public_ipv6.is_some(),
        public_ipv4,
        public_ipv6,
        dns_servers,
        gateway_host,
        gateway_tcp_ms,
        dns_resolve_ok,
    }
}

fn probe_public_ip(identity: &GpClientIdentity, url: &str, proxy_url: Option<&str>) -> Option<String> {
    use std::io::Read;
    let client = gp_auth::build_http_client_pinned_with_proxy(identity, false, None, proxy_url).ok()?;
    let resp = client
        .get(url)
        .timeout(Duration::from_secs(4))
        .send()
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut text = String::new();
    resp.take(1024).read_to_string(&mut text).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    Some(trimmed.to_string())
}

fn detect_system_dns_servers() -> Vec<String> {
    let mut out = Vec::new();

    #[cfg(target_os = "android")]
    {
        for s in crate::backend::gpst_android::jni_get_active_dns_servers() {
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        for family in ["ip", "ipv6"] {
            if let Ok(res) = Command::new(crate::models::windows_system32_exe("netsh.exe"))
                .args(["interface", family, "show", "dnsservers"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                let text = String::from_utf8_lossy(&res.stdout);
                for line in text.lines() {
                    for token in line.split_whitespace() {
                        let clean = token.trim_matches(|c| c == ',' || c == ';');
                        let bare = clean.split('%').next().unwrap_or(clean);
                        if (bare.parse::<Ipv4Addr>().is_ok() || bare.parse::<Ipv6Addr>().is_ok())
                            && !out.contains(&bare.to_string())
                        {
                            out.push(bare.to_string());
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(res) = std::process::Command::new("/usr/sbin/scutil").arg("--dns").output() {
            let text = String::from_utf8_lossy(&res.stdout);
            for line in text.lines() {
                if let Some((_, val)) = line.split_once("nameserver[")
                    && let Some((_, ip)) = val.split_once(':')
                {
                    let clean = ip.trim();
                    if (clean.parse::<Ipv4Addr>().is_ok() || clean.parse::<Ipv6Addr>().is_ok())
                        && !out.contains(&clean.to_string())
                    {
                        out.push(clean.to_string());
                    }
                }
            }
        }
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        if let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in raw.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver") {
                    let ip = rest.split_whitespace().next().unwrap_or("");
                    if (ip.parse::<Ipv4Addr>().is_ok() || ip.parse::<Ipv6Addr>().is_ok())
                        && !out.contains(&ip.to_string())
                    {
                        out.push(ip.to_string());
                    }
                }
            }
        }
    }

    out.truncate(8);
    out
}

pub fn scrub_sensitive_line(line: &str) -> String {
    let pass0 = SCRUB_AUTH_HEADER_REGEX.replace_all(line, "$1: [REDACTED]");
    let pass1 = SCRUB_BEARER_TOKEN_REGEX.replace_all(&pass0, "$1 [REDACTED]");
    let pass2 = SCRUB_COOKIE_HEADER_REGEX.replace_all(&pass1, "$1: [REDACTED]");
    let pass3 = SCRUB_SECRET_REGEX.replace_all(&pass2, |caps: &regex::Captures| {
        let key = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let sep = caps.get(2).map(|m| m.as_str()).unwrap_or("=");
        if caps.get(3).is_some() {
            format!("{key}{sep}\"[REDACTED]\"")
        } else if caps.get(4).is_some() {
            format!("{key}{sep}'[REDACTED]'")
        } else {
            format!("{key}{sep}[REDACTED]")
        }
    });
    let pass4 = SCRUB_CLI_FLAG_SECRET_REGEX.replace_all(&pass3, "$1 [REDACTED]");
    let pass5 = SCRUB_XML_SECRET_REGEX.replace_all(&pass4, "<$1>[REDACTED]</$4>");
    SCRUB_URL_CREDS_REGEX
        .replace_all(&pass5, "$1[REDACTED]@")
        .into_owned()
}

pub fn build_sanitized_diagnostics_report(
    store: &PersistedStore,
    status: &VpnStatusSnapshot,
    env_info: &EnvironmentInfo,
    logs: &[LogEntry],
    latest_diag: Option<&NetworkDiagnosticsResult>,
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("=== GPClient Open Sanitized Diagnostics Report ===\n");
    out.push_str(&format!(
        "Generated At : {}\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!("App Version  : {}\n", env_info.app_version));
    out.push_str(&format!("Platform     : {}/{}\n", env_info.os, env_info.arch));
    out.push_str(&format!("Backend      : {}\n", env_info.backend_kind));
    out.push_str(&format!(
        "Engine       : {} (available={})\n",
        env_info.openconnect_version, env_info.openconnect_available
    ));
    out.push_str(&format!(
        "VPN State    : {:?} (protocol={}, latency_ms={:?})\n\n",
        status.state, status.tunnel_protocol, status.latency_ms
    ));

    out.push_str("--- Settings Summary ---\n");
    out.push_str(&format!(
        "Language={}, Theme={}, ReportedOS={}, GatewaySelection={}, ForceTCP={}, HIP={}, IgnoreCertErrors={}, LogLevel={}, AutoReconnectOnWake={}, AndroidKillSwitch={}, SplitMode={}\n\n",
        store.settings.language,
        store.settings.theme,
        store.settings.reported_os,
        store.settings.gateway_selection,
        store.settings.force_tcp_transport,
        store.settings.hip_enabled,
        store.settings.ignore_cert_errors,
        store.settings.log_level,
        store.settings.auto_reconnect_on_wake,
        store.settings.android_kill_switch,
        store.settings.split_tunnel_mode,
    ));

    out.push_str(&format!("--- Profiles ({}) ---\n", store.profiles.len()));
    for (idx, p) in store.profiles.iter().enumerate() {
        out.push_str(&format!(
            "#{}: protocol={:?}, directGateway={}, hasSavedPassword={}, cachedGateways={}, customInc={}, customExc={}, customDns={}\n",
            idx + 1,
            p.protocol,
            p.use_direct_gateway,
            p.has_saved_password,
            p.cached_gateways.len(),
            p.custom_include_routes.len(),
            p.custom_exclude_routes.len(),
            p.custom_dns.len(),
        ));
    }
    out.push('\n');

    if let Some(d) = latest_diag {
        out.push_str("--- Latest Network & Leak Test ---\n");
        out.push_str(&format!(
            "CheckedAt={}, VpnConnected={}, PublicIPv4={}, PublicIPv6={}, IPv6Exposed={}, GatewayTcpMs={:?}, DnsResolveOk={}, ActiveDNS=[{}]\n\n",
            d.checked_at,
            d.vpn_connected,
            d.public_ipv4.as_deref().unwrap_or("none"),
            d.public_ipv6.as_deref().unwrap_or("none"),
            d.ipv6_exposed,
            d.gateway_tcp_ms,
            d.dns_resolve_ok,
            d.dns_servers.join(", "),
        ));
    }

    out.push_str(&format!(
        "--- Recent Session History ({}) ---\n",
        store.session_history.len()
    ));
    for s in store.session_history.iter().take(15) {
        out.push_str(&format!(
            "{} -> {} | proto={} | dur={}s | rx={}B | tx={}B | rtt={:?}ms | outcome={}\n",
            s.started_at,
            s.ended_at,
            s.protocol,
            s.duration_secs,
            s.rx_bytes,
            s.tx_bytes,
            s.latency_ms,
            scrub_sensitive_line(&s.outcome)
        ));
    }
    out.push('\n');

    let start = logs.len().saturating_sub(200);
    out.push_str(&format!("--- Scrubbed Logs (last {}) ---\n", logs.len() - start));
    for entry in &logs[start..] {
        out.push_str(&format!(
            "[{}] [{}] {}\n",
            entry.timestamp,
            entry.level,
            scrub_sensitive_line(&entry.message)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_cookies_passwords_and_bearer_tokens_from_logs() {
        let raw = "POST /ssl-vpn/login.esp authcookie=SECRET123&portal-userauthcookie=XYZ999 SVPNCOOKIE=forti_tok DSID=pulse_sid_88 MRHSession=f5_mrh_77 AN_global_var_cookie=arr_tok_55 --proxy=http://alice:SuperSecret@proxy.corp:8080 otpauth://totp/Corp?secret=JBSWY3DPEHPK3PXP\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\nProxy-Authorization: Basic dXNlcjpwYXNz";
        let scrubbed = scrub_sensitive_line(raw);
        assert!(!scrubbed.contains("SECRET123"));
        assert!(!scrubbed.contains("XYZ999"));
        assert!(!scrubbed.contains("forti_tok"));
        assert!(!scrubbed.contains("pulse_sid_88"));
        assert!(!scrubbed.contains("f5_mrh_77"));
        assert!(!scrubbed.contains("arr_tok_55"));
        assert!(!scrubbed.contains("SuperSecret"));
        assert!(!scrubbed.contains("JBSWY3DPEHPK3PXP"));
        assert!(!scrubbed.contains("eyJhbGciOi"));
        assert!(!scrubbed.contains("dXNlcjpwYXNz"));
        assert!(scrubbed.contains("authcookie=[REDACTED]"));
        assert!(scrubbed.contains("SVPNCOOKIE=[REDACTED]"));
        assert!(scrubbed.contains("DSID=[REDACTED]"));
        assert!(scrubbed.contains("MRHSession=[REDACTED]"));
        assert!(scrubbed.contains("AN_global_var_cookie=[REDACTED]"));
        assert!(scrubbed.contains("--proxy=http://[REDACTED]@proxy.corp:8080"));
        assert!(scrubbed.contains("Authorization: [REDACTED]"));
        assert!(scrubbed.contains("Proxy-Authorization: [REDACTED]"));

        let multi_cookie = "Cookie: a=1; session=TopSecretCookie999; other=val";
        let scrubbed_cookie = scrub_sensitive_line(multi_cookie);
        assert!(!scrubbed_cookie.contains("TopSecretCookie999"));
        assert_eq!(scrubbed_cookie, "Cookie: [REDACTED]");

        let digest_line = r#"Authorization: Digest username="alice", realm="vpn", response="deadbeef9876543210""#;
        let scrubbed_digest = scrub_sensitive_line(digest_line);
        assert!(!scrubbed_digest.contains("deadbeef9876543210"));
        assert_eq!(scrubbed_digest, "Authorization: [REDACTED]");

        let extra_raw = "sess=SESS_VAL_1&SAMLResponse=BASE64_SAML_ASSERTION X-AN-Session: ARR_HDR_99 X-CSTP-Master-Key: MASTERHEX99 password=\"my spaced secret\" --cookie CLI_COOKIE_77 <session-token type=\"gp\">TOK_XML_2</session-token> <Session_ID>SID_XML_3</Session_ID> <argument><![CDATA[CDATA_SECRET_88]]></argument>";
        let extra_scrubbed = scrub_sensitive_line(extra_raw);
        assert!(!extra_scrubbed.contains("SESS_VAL_1"));
        assert!(!extra_scrubbed.contains("BASE64_SAML_ASSERTION"));
        assert!(!extra_scrubbed.contains("ARR_HDR_99"));
        assert!(!extra_scrubbed.contains("MASTERHEX99"));
        assert!(!extra_scrubbed.contains("my spaced secret"));
        assert!(!extra_scrubbed.contains("CLI_COOKIE_77"));
        assert!(!extra_scrubbed.contains("TOK_XML_2"));
        assert!(!extra_scrubbed.contains("SID_XML_3"));
        assert!(!extra_scrubbed.contains("CDATA_SECRET_88"));
        assert!(extra_scrubbed.contains("sess=[REDACTED]"));
        assert!(extra_scrubbed.contains("X-AN-Session: [REDACTED]"));
        assert!(extra_scrubbed.contains("X-CSTP-Master-Key: [REDACTED]"));
        assert!(extra_scrubbed.contains("--cookie [REDACTED]"));
        assert!(extra_scrubbed.contains("<session-token>[REDACTED]</session-token>"));
        assert!(extra_scrubbed.contains("<Session_ID>[REDACTED]</Session_ID>"));
        assert!(extra_scrubbed.contains("<argument>[REDACTED]</argument>"));

        let at_pw = "Using proxy socks5h://alice:p@ss@word@proxy.corp:1080 for tunnel";
        let scrubbed_at = scrub_sensitive_line(at_pw);
        assert!(!scrubbed_at.contains("p@ss"));
        assert!(!scrubbed_at.contains("word"));
        assert_eq!(
            scrubbed_at,
            "Using proxy socks5h://[REDACTED]@proxy.corp:1080 for tunnel"
        );
    }
}
