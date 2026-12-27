// SPDX-License-Identifier: GPL-2.0-only
//! Bounded-timeout (`3s`) status telemetry using `nft -t` (terse, zero 11k CIDR dump),
//! direct debugfs read for ZX279133 BTTL SEC stats, and quote-stripping public IP redaction.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;

use crate::config::load_config;
use crate::dataplane::{GEOIP_V4_NFT_FILE, GEOIP_V6_NFT_FILE};
use crate::dns::CN_DOMAINS_CONF;
use crate::swanctl::list_custom_swanctl_files;
use crate::sys::{resolve_root, CmdRunner};

pub const STATUS_PROBE_TIMEOUT_MS: u64 = 3_000;
pub const TUNNEL_ALERT_FILE: &str = "/var/run/ferro/tunnel-alert.json";
pub const RESOLVED_ALERT_TTL_SECS: u64 = 45;
const DEBUGFS_IPSEC_STATS: &str = "/sys/kernel/debug/zx279133-ipsec/stats";

pub fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Hardware AES-GCM statistics parsed directly from `/sys/kernel/debug/zx279133-ipsec/stats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwIpsecStats {
    pub hw_enabled: bool,
    pub hw_packets: u64,
    pub hw_bytes: u64,
    pub hw_errors: u64,
    pub hw_fallbacks: u64,
}

/// Parse `/sys/kernel/debug/zx279133-ipsec/stats` for `aes_gcm_hw` and `rfc4106(gcm(aes))`.
pub fn parse_zx279133_ipsec_stats(text: &str) -> HwIpsecStats {
    let mut st = HwIpsecStats::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("aes_gcm_hw") && line.contains("ENABLED") {
            st.hw_enabled = true;
            continue;
        }
        if line.starts_with("rfc4106(gcm(aes))") {
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            if parts.len() >= 6 {
                st.hw_packets = parts[2].parse::<u64>().unwrap_or(0);
                st.hw_bytes = parts[3].parse::<u64>().unwrap_or(0);
                st.hw_errors = parts[4].parse::<u64>().unwrap_or(0);
                st.hw_fallbacks = parts[5].parse::<u64>().unwrap_or(0);
            }
        }
    }
    st
}

/// Parse `nft -t list table inet ipsec_gw` (terse) split-routing mark counters.
pub fn parse_nft_ipsec_gw_counters(text: &str) -> (u64, u64) {
    let mut total_pkts = 0u64;
    let mut total_bytes = 0u64;
    for raw in text.lines() {
        let line = raw.trim();
        if !line.contains("meta mark set") || !line.contains("counter packets") {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        let mut i = 0usize;
        while i + 3 < toks.len() {
            if toks[i] == "packets" && toks[i + 2] == "bytes" {
                let p = toks[i + 1].parse::<u64>().unwrap_or(0);
                let b = toks[i + 3].parse::<u64>().unwrap_or(0);
                total_pkts = total_pkts.saturating_add(p);
                total_bytes = total_bytes.saturating_add(b);
                break;
            }
            i += 1;
        }
    }
    (total_pkts, total_bytes)
}

/// Parse `ip -o addr show dev xfrm0` into `(xfrm0_v4, xfrm0_v6)` skipping `fe80:` link-local.
pub fn parse_xfrm0_addrs(text: &str) -> (String, String) {
    let mut v4 = String::new();
    let mut v6 = String::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] == "inet" && v4.is_empty() {
                v4 = w[1].to_string();
            } else if w[0] == "inet6" && v6.is_empty() {
                let lower = w[1].to_ascii_lowercase();
                if !lower.starts_with("fe80:") {
                    v6 = w[1].to_string();
                }
            }
        }
    }
    (v4, v6)
}

fn is_private_or_zero_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

fn is_private_or_zero_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
}

/// Redact public/CGNAT IPv4 and global unicast IPv6 tokens while preserving quotes, `[port]`,
/// trailing punctuation, and non-sensitive private tunnel CIDRs (`10.x`, `fd25::`, `0.0.0.0/0`, `::/0`).
///
/// Properly strips surrounding single/double quotes and parens (e.g. `remote '203.0.113.88'` ->
/// `remote '203.0.*.*'`, `remote '240e:390:1234::1'` -> `remote '240e:****'`).
pub fn redact_public_ips_in_line(line: &str) -> String {
    let mut out = Vec::new();
    for tok in line.split_ascii_whitespace() {
        // 1. Peel trailing comma/semicolon
        let (no_punct, trail_punct) = if let Some(s) = tok.strip_suffix(',') {
            (s, ",")
        } else if let Some(s) = tok.strip_suffix(';') {
            (s, ";")
        } else {
            (tok, "")
        };

        // 2. Peel optional trailing `[port]` suffix (outside quotes or after address)
        let (before_port, port_suffix) = if let Some(bpos) = no_punct.find('[') {
            (&no_punct[..bpos], &no_punct[bpos..])
        } else {
            (no_punct, "")
        };

        // 3. Peel leading/trailing quote or paren wrappers (e.g. `'203.0.113.88'`, `"240e::1"`)
        let lead_len = before_port
            .bytes()
            .take_while(|b| matches!(b, b'\'' | b'"' | b'('))
            .count();
        let lead = &before_port[..lead_len];
        let rest_after_lead = &before_port[lead_len..];
        let trail_q_len = rest_after_lead
            .bytes()
            .rev()
            .take_while(|b| matches!(b, b'\'' | b'"' | b')'))
            .count();
        let core_end = rest_after_lead.len().saturating_sub(trail_q_len);
        let core = &rest_after_lead[..core_end];
        let end_q = &rest_after_lead[core_end..];

        let (addr_part, cidr_part) = match core.split_once('/') {
            Some((a, c)) => (a, Some(c)),
            None => (core, None),
        };

        if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
            if is_private_or_zero_v4(v4) {
                out.push(tok.to_string());
            } else {
                let o = v4.octets();
                let mut masked = format!("{lead}{}.{}.*.*", o[0], o[1]);
                if let Some(c) = cidr_part {
                    masked.push('/');
                    masked.push_str(c);
                }
                masked.push_str(end_q);
                masked.push_str(port_suffix);
                masked.push_str(trail_punct);
                out.push(masked);
            }
            continue;
        }

        if addr_part.contains(':') {
            if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
                if is_private_or_zero_v6(v6) {
                    out.push(tok.to_string());
                } else {
                    let segs = v6.segments();
                    let mut masked = format!("{lead}{:x}:****", segs[0]);
                    if let Some(c) = cidr_part {
                        masked.push('/');
                        masked.push_str(c);
                    }
                    masked.push_str(end_q);
                    masked.push_str(port_suffix);
                    masked.push_str(trail_punct);
                    out.push(masked);
                }
                continue;
            }
        }

        out.push(tok.to_string());
    }
    out.join(" ")
}

/// Detailed live telemetry parsed from `swanctl --list-sas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwanctlSaTelemetry {
    pub tunnel_up: bool,
    pub sa_summary: String,
    /// `"udp"` (`TUNNEL-in-UDP`), `"esp"` (`TUNNEL`), or `"unknown"`.
    pub encap_mode: &'static str,
    pub in_packets: u64,
    pub out_packets: u64,
}

impl Default for SwanctlSaTelemetry {
    fn default() -> Self {
        Self {
            tunnel_up: false,
            sa_summary: String::new(),
            encap_mode: "unknown",
            in_packets: 0,
            out_packets: 0,
        }
    }
}

fn parse_child_sa_packets(line: &str) -> Option<u64> {
    let toks: Vec<&str> = line.split_ascii_whitespace().collect();
    for i in 1..toks.len() {
        if toks[i].trim_end_matches(',') == "packets" {
            return toks[i - 1].trim_end_matches(',').parse::<u64>().ok();
        }
    }
    None
}

/// Parse `swanctl --list-sas` for tunnel state, redacted summary, encapsulation mode
/// (`TUNNEL-in-UDP` -> `"udp"`, `TUNNEL` -> `"esp"`, else `"unknown"`), and CHILD_SA packet counts.
pub fn parse_swanctl_sas_detail(text: &str) -> SwanctlSaTelemetry {
    let mut ike_established = false;
    let mut child_installed = false;
    let mut encap_mode: &'static str = "unknown";
    let mut in_packets: u64 = 0;
    let mut out_packets: u64 = 0;
    let mut parts: Vec<String> = Vec::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let first_tok = line.split_ascii_whitespace().next().unwrap_or("");
        if line.contains("ESTABLISHED") && line.contains("IKEv2") {
            ike_established = true;
            parts.push(redact_public_ips_in_line(line));
        } else if line.contains("INSTALLED") && (line.contains("ESP:") || line.contains("TUNNEL")) {
            child_installed = true;
            if line.contains("TUNNEL-in-UDP") {
                encap_mode = "udp";
            } else if line.contains("TUNNEL") {
                encap_mode = "esp";
            }
            parts.push(redact_public_ips_in_line(line));
        } else if first_tok == "in" {
            if let Some(pkts) = parse_child_sa_packets(line) {
                in_packets = in_packets.saturating_add(pkts);
            }
            if parts.len() < 6 {
                parts.push(redact_public_ips_in_line(line));
            }
        } else if first_tok == "out" {
            if let Some(pkts) = parse_child_sa_packets(line) {
                out_packets = out_packets.saturating_add(pkts);
            }
            if parts.len() < 6 {
                parts.push(redact_public_ips_in_line(line));
            }
        } else if line.starts_with("established ") || line.starts_with("remote ") {
            if parts.len() < 6 {
                parts.push(redact_public_ips_in_line(line));
            }
        }
    }

    SwanctlSaTelemetry {
        tunnel_up: ike_established && child_installed,
        sa_summary: parts.join(" | "),
        encap_mode,
        in_packets,
        out_packets,
    }
}

/// Parse `swanctl --list-sas` into `(tunnel_up, redacted_sa_summary)`.
pub fn parse_swanctl_sas(text: &str) -> (bool, String) {
    let d = parse_swanctl_sas_detail(text);
    (d.tunnel_up, d.sa_summary)
}

/// Persisted tunnel failover / recovery alert written atomically to `/var/run/ferro/tunnel-alert.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelAlertState {
    pub id: String,
    pub active: bool,
    pub severity: String,
    pub state: String,
    pub reason_code: String,
    pub reason: String,
    pub title: String,
    pub message: String,
    pub since_ts: u64,
    pub resolved_at: Option<u64>,
    pub tunnel_encap: String,
    pub in_packets: u64,
    pub out_packets: u64,
}

impl TunnelAlertState {
    pub fn degraded_blackhole(
        since_ts: u64,
        encap: &str,
        in_packets: u64,
        out_packets: u64,
    ) -> Self {
        let encap_s = match encap {
            "esp" | "udp" => encap,
            _ => "unknown",
        };
        let (reason_code, reason, title, message) = if encap_s == "esp" {
            (
                "esp_blackhole",
                "原生 ESP 协议 50 单向丢包黑洞，已自动直连绕行 WAN".to_string(),
                "IPsec 隧道黑洞，已自动直连绕行".to_string(),
                format!(
                    "已发送 {out_packets} 个加密包但回包为 0（当前为原生 ESP 协议 50，建议开启 UDP 4500 封装）。已临时切回 WAN 直连保障上网，隧道恢复后将自动切回。"
                ),
            )
        } else {
            (
                "dataplane_blackhole",
                "IPsec 隧道单向无回包黑洞，已自动直连绕行 WAN".to_string(),
                "IPsec 隧道无响应，已自动直连绕行".to_string(),
                format!(
                    "隧道已发送 {out_packets} 个数据包但收到 {in_packets} 个回包，VPS 或链路可能异常。已临时切回 WAN 直连，后台持续重连中。"
                ),
            )
        };
        Self {
            id: format!("ipsec-blackhole-{since_ts}"),
            active: true,
            severity: "error".to_string(),
            state: "degraded_bypass".to_string(),
            reason_code: reason_code.to_string(),
            reason,
            title,
            message,
            since_ts,
            resolved_at: None,
            tunnel_encap: encap_s.to_string(),
            in_packets,
            out_packets,
        }
    }

    pub fn degraded_down(
        since_ts: u64,
        detail: &str,
        encap: &str,
        in_packets: u64,
        out_packets: u64,
    ) -> Self {
        let encap_s = match encap {
            "esp" | "udp" => encap,
            _ => "unknown",
        };
        let reason = format!("IPsec 隧道断开或握手超时（{detail}），已自动直连绕行 WAN");
        Self {
            id: format!("ipsec-down-{since_ts}"),
            active: true,
            severity: "error".to_string(),
            state: "degraded_bypass".to_string(),
            reason_code: "sa_down".to_string(),
            reason,
            title: "IPsec 隧道断开，已自动直连绕行".to_string(),
            message: format!(
                "IPsec 隧道无法建立或已中断（{detail}）。已临时切回 WAN 直连保障正常上网，恢复后将自动切回加密加速。"
            ),
            since_ts,
            resolved_at: None,
            tunnel_encap: encap_s.to_string(),
            in_packets,
            out_packets,
        }
    }

    pub fn recovered(
        since_ts: u64,
        resolved_at: u64,
        encap: &str,
        in_packets: u64,
        out_packets: u64,
    ) -> Self {
        let encap_s = match encap {
            "esp" | "udp" => encap,
            _ => "unknown",
        };
        Self {
            id: format!("ipsec-recovered-{resolved_at}"),
            active: false,
            severity: "resolved".to_string(),
            state: "recovered".to_string(),
            reason_code: "recovered".to_string(),
            reason: String::new(),
            title: "IPsec 隧道已恢复".to_string(),
            message: "隧道已恢复双向通信，已自动切回加密加速。".to_string(),
            since_ts,
            resolved_at: Some(resolved_at),
            tunnel_encap: encap_s.to_string(),
            in_packets,
            out_packets,
        }
    }

    pub fn is_blackhole(&self) -> bool {
        self.active && matches!(self.reason_code.as_str(), "esp_blackhole" | "dataplane_blackhole")
    }

    pub fn is_visible_at(&self, now_sec: u64) -> bool {
        if self.active {
            true
        } else if self.state == "recovered" {
            self.resolved_at
                .is_some_and(|ts| now_sec.saturating_sub(ts) <= RESOLVED_ALERT_TTL_SECS)
        } else {
            false
        }
    }

    pub fn to_file_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("id".to_string(), JsonValue::Str(self.id.clone())),
            ("active".to_string(), JsonValue::Bool(self.active)),
            ("severity".to_string(), JsonValue::Str(self.severity.clone())),
            ("state".to_string(), JsonValue::Str(self.state.clone())),
            (
                "reason_code".to_string(),
                JsonValue::Str(self.reason_code.clone()),
            ),
            ("reason".to_string(), JsonValue::Str(self.reason.clone())),
            ("title".to_string(), JsonValue::Str(self.title.clone())),
            ("message".to_string(), JsonValue::Str(self.message.clone())),
            ("since_ts".to_string(), JsonValue::Uint(self.since_ts)),
            (
                "resolved_at".to_string(),
                match self.resolved_at {
                    Some(ts) => JsonValue::Uint(ts),
                    None => JsonValue::Null,
                },
            ),
            (
                "tunnel_encap".to_string(),
                JsonValue::Str(self.tunnel_encap.clone()),
            ),
            ("in_packets".to_string(), JsonValue::Uint(self.in_packets)),
            ("out_packets".to_string(), JsonValue::Uint(self.out_packets)),
        ])
    }

    pub fn from_json(val: &JsonValue) -> Option<Self> {
        if val.as_obj().is_none() {
            return None;
        }
        Some(Self {
            id: val.get_str("id")?.to_string(),
            active: val.get_bool("active")?,
            severity: val.get_str("severity")?.to_string(),
            state: val.get_str("state")?.to_string(),
            reason_code: val.get_str("reason_code").unwrap_or("").to_string(),
            reason: val.get_str("reason").unwrap_or("").to_string(),
            title: val.get_str("title").unwrap_or("").to_string(),
            message: val.get_str("message").unwrap_or("").to_string(),
            since_ts: val.get_u64("since_ts").unwrap_or(0),
            resolved_at: val.get_u64("resolved_at"),
            tunnel_encap: val.get_str("tunnel_encap").unwrap_or("unknown").to_string(),
            in_packets: val.get_u64("in_packets").unwrap_or(0),
            out_packets: val.get_u64("out_packets").unwrap_or(0),
        })
    }

    /// Render the canonical `network_alerts` item shared by `/api/overview`, `/api/security/ipsec-gw`, and SSE.
    pub fn to_network_alert_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("id".to_string(), JsonValue::Str(self.id.clone())),
            ("source".to_string(), JsonValue::Str("ipsec_gw".to_string())),
            ("severity".to_string(), JsonValue::Str(self.severity.clone())),
            ("state".to_string(), JsonValue::Str(self.state.clone())),
            ("title".to_string(), JsonValue::Str(self.title.clone())),
            ("message".to_string(), JsonValue::Str(self.message.clone())),
            (
                "action_label".to_string(),
                JsonValue::Str("检查 IPsec 设置".to_string()),
            ),
            (
                "action_route".to_string(),
                JsonValue::Str("#security/ipsec-gw".to_string()),
            ),
            ("can_retry".to_string(), JsonValue::Bool(self.active)),
            ("since_ts".to_string(), JsonValue::Uint(self.since_ts)),
            (
                "tunnel_encap".to_string(),
                JsonValue::Str(self.tunnel_encap.clone()),
            ),
            ("in_packets".to_string(), JsonValue::Uint(self.in_packets)),
            ("out_packets".to_string(), JsonValue::Uint(self.out_packets)),
        ])
    }
}

pub fn load_tunnel_alert(root: &Path) -> Option<TunnelAlertState> {
    let raw = fs::read_to_string(resolve_root(root, TUNNEL_ALERT_FILE)).ok()?;
    let val = JsonValue::parse(&raw).ok()?;
    TunnelAlertState::from_json(&val)
}

pub fn save_tunnel_alert(root: &Path, alert: &TunnelAlertState) -> Result<(), String> {
    let path = resolve_root(root, TUNNEL_ALERT_FILE);
    let body = format!("{}\n", alert.to_file_json().to_json_string());
    atomic_io::write_atomic_str(&path, &body, 0o644)
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
}

pub fn clear_tunnel_alert(root: &Path) {
    let _ = fs::remove_file(resolve_root(root, TUNNEL_ALERT_FILE));
}

fn rule_file_status(path: &Path) -> (bool, u64) {
    match fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() > 0 => (true, m.len()),
        _ => (false, 0),
    }
}

/// Collect full IPsec gateway telemetry and configuration status as `JsonValue` using bounded `3s`
/// probes (`nft -t` terse, `swanctl --list-sas`, `ip -o addr show dev xfrm0`) and direct debugfs read.
pub fn status_json_with(root: &Path, runner: &dyn CmdRunner) -> Result<JsonValue, String> {
    let installed = resolve_root(root, "/usr/sbin/ferro-ipsec").exists()
        || resolve_root(root, "/usr/sbin/ipsec-gw-ctl").exists();
    let enabled = resolve_root(root, "/etc/ipsec-gw/enabled").exists();

    let stats_text = fs::read_to_string(resolve_root(root, DEBUGFS_IPSEC_STATS)).unwrap_or_default();
    let hw = parse_zx279133_ipsec_stats(&stats_text);

    let sas_text = runner
        .run("swanctl", &["--list-sas"], STATUS_PROBE_TIMEOUT_MS)
        .ok()
        .filter(|o| o.code == 0)
        .map(|o| o.stdout)
        .unwrap_or_default();
    // Always use `-t` (--terse) to avoid dumping ~11,000 GeoIP CIDRs (~200+ KiB) per status poll!
    let nft_text = runner
        .run(
            "nft",
            &["-t", "list", "table", "inet", "ipsec_gw"],
            STATUS_PROBE_TIMEOUT_MS,
        )
        .ok()
        .filter(|o| o.code == 0)
        .map(|o| o.stdout)
        .unwrap_or_default();
    let xfrm_text = runner
        .run(
            "ip",
            &["-o", "addr", "show", "dev", "xfrm0"],
            STATUS_PROBE_TIMEOUT_MS,
        )
        .ok()
        .filter(|o| o.code == 0)
        .map(|o| o.stdout)
        .unwrap_or_default();

    let sa = parse_swanctl_sas_detail(&sas_text);
    let (routed_packets, routed_bytes) = parse_nft_ipsec_gw_counters(&nft_text);
    let (xfrm0_v4, xfrm0_v6) = parse_xfrm0_addrs(&xfrm_text);

    let (geoip_v4_ok, geoip_v4_bytes) = rule_file_status(&resolve_root(root, GEOIP_V4_NFT_FILE));
    let (geoip_v6_ok, geoip_v6_bytes) = rule_file_status(&resolve_root(root, GEOIP_V6_NFT_FILE));
    let (cn_domains_ok, cn_domains_bytes) = rule_file_status(&resolve_root(root, CN_DOMAINS_CONF));

    let custom_files = list_custom_swanctl_files(root);
    let custom_swanctl = !custom_files.is_empty();

    let cfg = load_config(root).unwrap_or_default();
    let server_v4 = cfg.server_v4.clone().unwrap_or_default();
    let server_v6 = cfg.server_v6.clone().unwrap_or_default();

    let alert = if enabled {
        load_tunnel_alert(root)
    } else {
        None
    };
    let failover_active = alert.as_ref().is_some_and(|a| a.active);
    let failover_reason = alert
        .as_ref()
        .filter(|a| a.active)
        .map(|a| a.reason.clone());
    let live_blackhole = enabled && sa.tunnel_up && sa.in_packets == 0 && sa.out_packets >= 30;
    let dataplane_blackhole =
        live_blackhole || alert.as_ref().is_some_and(TunnelAlertState::is_blackhole);

    Ok(JsonValue::Object(vec![
        ("installed".to_string(), JsonValue::Bool(installed)),
        ("enabled".to_string(), JsonValue::Bool(enabled)),
        ("tunnel_up".to_string(), JsonValue::Bool(sa.tunnel_up)),
        ("sa_summary".to_string(), JsonValue::Str(sa.sa_summary)),
        (
            "tunnel_encap_mode".to_string(),
            JsonValue::Str(sa.encap_mode.to_string()),
        ),
        ("sa_in_packets".to_string(), JsonValue::Uint(sa.in_packets)),
        ("sa_out_packets".to_string(), JsonValue::Uint(sa.out_packets)),
        (
            "dataplane_blackhole".to_string(),
            JsonValue::Bool(dataplane_blackhole),
        ),
        (
            "failover_active".to_string(),
            JsonValue::Bool(failover_active),
        ),
        (
            "failover_reason".to_string(),
            match failover_reason {
                Some(r) => JsonValue::Str(r),
                None => JsonValue::Null,
            },
        ),
        ("xfrm0_v4".to_string(), JsonValue::Str(xfrm0_v4)),
        ("xfrm0_v6".to_string(), JsonValue::Str(xfrm0_v6)),
        ("hw_enabled".to_string(), JsonValue::Bool(hw.hw_enabled)),
        ("hw_packets".to_string(), JsonValue::Uint(hw.hw_packets)),
        ("hw_bytes".to_string(), JsonValue::Uint(hw.hw_bytes)),
        ("hw_errors".to_string(), JsonValue::Uint(hw.hw_errors)),
        ("hw_fallbacks".to_string(), JsonValue::Uint(hw.hw_fallbacks)),
        (
            "routed_packets".to_string(),
            JsonValue::Uint(routed_packets),
        ),
        ("routed_bytes".to_string(), JsonValue::Uint(routed_bytes)),
        ("geoip_v4_ok".to_string(), JsonValue::Bool(geoip_v4_ok)),
        (
            "geoip_v4_bytes".to_string(),
            JsonValue::Uint(geoip_v4_bytes),
        ),
        ("geoip_v6_ok".to_string(), JsonValue::Bool(geoip_v6_ok)),
        (
            "geoip_v6_bytes".to_string(),
            JsonValue::Uint(geoip_v6_bytes),
        ),
        ("cn_domains_ok".to_string(), JsonValue::Bool(cn_domains_ok)),
        (
            "cn_domains_bytes".to_string(),
            JsonValue::Uint(cn_domains_bytes),
        ),
        (
            "custom_swanctl".to_string(),
            JsonValue::Bool(custom_swanctl),
        ),
        (
            "custom_swanctl_files".to_string(),
            JsonValue::Array(custom_files.into_iter().map(JsonValue::Str).collect()),
        ),
        ("uci_enabled".to_string(), JsonValue::Bool(cfg.enabled)),
        ("encap".to_string(), JsonValue::Bool(cfg.encap)),
        ("server_v4".to_string(), JsonValue::Str(server_v4.clone())),
        ("server_v6".to_string(), JsonValue::Str(server_v6.clone())),
        ("remote_v4".to_string(), JsonValue::Str(server_v4)),
        ("remote_v6".to_string(), JsonValue::Str(server_v6)),
        ("remote_id".to_string(), JsonValue::Str(cfg.remote_id)),
        ("local_id".to_string(), JsonValue::Str(cfg.local_id)),
        ("auth_mode".to_string(), JsonValue::Str(cfg.auth_mode)),
        ("has_psk".to_string(), JsonValue::Bool(!cfg.psk.is_empty())),
        (
            "tunnel_v4".to_string(),
            JsonValue::Str(cfg.tunnel_v4.clone()),
        ),
        (
            "tunnel_v6".to_string(),
            JsonValue::Str(cfg.tunnel_v6.clone()),
        ),
        ("local_v4".to_string(), JsonValue::Str(cfg.tunnel_v4)),
        ("local_v6".to_string(), JsonValue::Str(cfg.tunnel_v6)),
        ("if_id".to_string(), JsonValue::Str(cfg.if_id.to_string())),
        (
            "fwmark".to_string(),
            JsonValue::Str(format!("0x{:02x}", cfg.fwmark)),
        ),
        (
            "route_table".to_string(),
            JsonValue::Uint(cfg.route_table as u64),
        ),
        ("mtu".to_string(), JsonValue::Uint(cfg.mtu as u64)),
        ("mss".to_string(), JsonValue::Uint(cfg.mss as u64)),
        ("cn_dns".to_string(), JsonValue::Str(cfg.cn_dns)),
        ("dns_mode".to_string(), JsonValue::Str(cfg.dns_mode)),
        (
            "overseas_dns".to_string(),
            JsonValue::Str(cfg.overseas_dns.join(" ")),
        ),
        ("block_dot".to_string(), JsonValue::Bool(cfg.block_dot)),
        (
            "force_overseas_ipv4".to_string(),
            JsonValue::Bool(cfg.force_overseas_ipv4),
        ),
        ("route_mode".to_string(), JsonValue::Str(cfg.route_mode)),
        ("wan_iface".to_string(), JsonValue::Str(cfg.wan_iface)),
    ]))
}

/// Format CLI `ferro-ipsec status` output (human-readable + redacted).
pub fn format_status_text(val: &JsonValue) -> String {
    let enabled = if val.get_bool("enabled").unwrap_or(false) {
        "1"
    } else {
        "0"
    };
    let route_mode = val.get_str("route_mode").unwrap_or("split");
    let xfrm4 = val.get_str("xfrm0_v4").unwrap_or("");
    let xfrm6 = val.get_str("xfrm0_v6").unwrap_or("");
    let sa = val.get_str("sa_summary").unwrap_or("");
    let hw_pkts = val.get_u64("hw_packets").unwrap_or(0);
    let hw_bytes = val.get_u64("hw_bytes").unwrap_or(0);
    let routed_pkts = val.get_u64("routed_packets").unwrap_or(0);
    let routed_bytes = val.get_u64("routed_bytes").unwrap_or(0);

    let mut out = String::new();
    out.push_str(&format!("ENABLED={enabled}\n"));
    out.push_str(&format!("ROUTE_MODE={route_mode}\n"));
    if !xfrm4.is_empty() {
        out.push_str(&format!("XFRM0_V4={xfrm4}\n"));
    }
    if !xfrm6.is_empty() {
        out.push_str(&format!("XFRM0_V6={xfrm6}\n"));
    }
    if !sa.is_empty() {
        out.push_str(&format!("SA={sa}\n"));
    }
    out.push_str(&format!("HW_PACKETS={hw_pkts} HW_BYTES={hw_bytes}\n"));
    out.push_str(&format!(
        "ROUTED_PACKETS={routed_pkts} ROUTED_BYTES={routed_bytes}\n"
    ));
    out
}
