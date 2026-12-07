//! DDNS Firewall Synchronizer v2.5.0
//!
//! Ultra-lightweight, production-grade DDNS-based iptables firewall manager.
//! Designed for 24/7 critical servers - zero SSH access loss guaranteed.
//!
//! Safety guarantees:
//! - Atomic state cache for crash recovery
//! - NEVER deletes a rule without active replacement
//! - IP unchanged = zero operations (no micro-interruptions)
//! - DNS failure = no changes (fail-safe)
//! - iptables failure = no changes (fail-safe)
//! - Loop protection with max iterations
//! - Memory bounded (max 100 rules)
//! - Reboot/crash safe with automatic recovery
//! - Idempotent: safe to run unlimited times
//! - File locking prevents concurrent execution
//! - Strict permissions prevent privilege escalation
//! - Backend: native nftables when usable, iptables otherwise

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// ============================================================================
// Constants
// ============================================================================

const VERSION: &str = env!("CARGO_PKG_VERSION");
const INSTALL_DIR: &str = "/etc/ddnsfw";
const BINARY_PATH: &str = "/etc/ddnsfw/run";
const CONFIG_PATH: &str = "/etc/ddnsfw/conf.conf";
const CACHE_PATH: &str = "/etc/ddnsfw/service.cache";
const STALE_PATH: &str = "/etc/ddnsfw/stale.cache";
const SERVICE_PATH: &str = "/etc/systemd/system/ddnsfw.service";
const TIMER_PATH: &str = "/etc/systemd/system/ddnsfw.timer";
const IPTABLES_COMMENT: &str = "DDNS-ACCESS";
const IPTABLES_DROP_COMMENT: &str = "DDNS-DROP";
const IPTABLES_JUMP_COMMENT: &str = "DDNS-JUMP";
const IPTABLES_LOCAL_COMMENT: &str = "DDNS-LOCAL";
const CHAIN_NAME: &str = "DDNS-FW";
const DNS_TIMEOUT_SECS: u64 = 10;
const DNS_BUDGET_SECS: u64 = 90;     // Total DNS time per sync run; later hosts keep existing rules
const LOCK_WAIT_SECS: u64 = 30;
/// Google public DNS-over-HTTPS endpoints (certificate carries these IPs as SANs).
const DNS_SERVERS: &[&str] = &["8.8.8.8", "8.8.4.4"];

/// True when this iptables supports `-w <seconds>` (xtables lock wait).
static IPT_WAIT: AtomicBool = AtomicBool::new(false);

// Safety limits
const MAX_ENTRIES: usize = 100;      // Max config entries
const MAX_RULES: usize = 100;        // Max iptables rules to process
const MAX_LOOP_ITERATIONS: usize = 200;  // Absolute max iterations in any loop
const MAX_IPS_PER_HOST: usize = 16;  // Max A records honored per hostname
/// A rule whose IP is no longer returned by DNS is removed only after it was missing for
/// this many extra consecutive runs (protects against round-robin answers returning a subset).
const STALE_GRACE_RUNS: u32 = 2;
/// Existing rules are read up to this many (headroom over MAX_RULES so grace-kept stale
/// rules beyond the cap stay visible and can still be removed).
const MAX_TRACKED_RULES: usize = MAX_RULES * 2;
const MAX_DOH_BYTES: u64 = 65536;   // Max DoH response size read
const MAX_CHAIN_LINES: usize = 600;  // Max `iptables -S` lines parsed

const IPTABLES_PATHS: &[&str] = &[
    "/usr/sbin/iptables",
    "/sbin/iptables",
    "/usr/bin/iptables",
];

const NFT_PATHS: &[&str] = &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"];
const NFT_TABLE: &str = "ddnsfw";
const NFT_CHAIN: &str = "input";
const NFT_PROBE_TABLE: &str = "ddnsfw_probe";

const LOCK_PATH: &str = "/etc/ddnsfw/.lock";
/// Optional file: `iptables`, `nftables` or `auto` (default) to force the firewall backend.
const BACKEND_PATH: &str = "/etc/ddnsfw/backend";

// ============================================================================
// Cache Structure (Crash Recovery)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum CacheState {
    Idle,
    Adding,
    Deleting,
}

#[derive(Debug, Clone)]
struct Cache {
    state: CacheState,
    rules: HashSet<(Ipv4Addr, u16)>,
    pending: Option<(Ipv4Addr, u16)>,
}

impl Cache {
    fn new() -> Self {
        Cache {
            state: CacheState::Idle,
            rules: HashSet::new(),
            pending: None,
        }
    }

    fn load() -> Self {
        let Ok(file) = File::open(CACHE_PATH) else {
            return Cache::new();
        };

        let reader = BufReader::new(file);
        let mut cache = Cache::new();
        let mut line_count = 0;

        for line in reader.lines().map_while(Result::ok) {
            line_count += 1;
            if line_count > 10 {
                break; // Corrupt cache protection
            }

            if let Some(state_str) = line.strip_prefix("STATE:") {
                cache.state = match state_str {
                    "ADDING" => CacheState::Adding,
                    "DELETING" => CacheState::Deleting,
                    _ => CacheState::Idle,
                };
            } else if let Some(rules_str) = line.strip_prefix("RULES:") {
                let mut rule_count = 0;
                for rule in rules_str.split(',') {
                    if rule_count >= MAX_RULES {
                        break;
                    }
                    if let Some((ip, port)) = parse_ip_port(rule) {
                        cache.rules.insert((ip, port));
                        rule_count += 1;
                    }
                }
            } else if let Some(pending_str) = line.strip_prefix("PENDING:") {
                cache.pending = parse_ip_port(pending_str);
            }
        }

        cache
    }

    fn save(&self) {
        // Limit rules in cache
        let rules_to_save: Vec<_> = self.rules.iter().take(MAX_RULES).collect();

        let rules_str: String = rules_to_save
            .iter()
            .map(|(ip, port)| format!("{}:{}", ip, port))
            .collect::<Vec<_>>()
            .join(",");

        let state_str = match self.state {
            CacheState::Idle => "IDLE",
            CacheState::Adding => "ADDING",
            CacheState::Deleting => "DELETING",
        };

        let pending_str = self
            .pending
            .map(|(ip, port)| format!("{}:{}", ip, port))
            .unwrap_or_default();

        let content = format!("STATE:{}\nRULES:{}\nPENDING:{}\n", state_str, rules_str, pending_str);

        // Atomic write
        let temp_path = format!("{}.tmp", CACHE_PATH);
        if let Ok(mut file) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp_path)
        {
            let _ = file.write_all(content.as_bytes());
            let _ = file.sync_all();
            let _ = fs::rename(&temp_path, CACHE_PATH);
        }
    }

    fn set_idle(&mut self) {
        self.state = CacheState::Idle;
        self.pending = None;
        self.save();
    }

    fn set_adding(&mut self, ip: Ipv4Addr, port: u16) {
        self.state = CacheState::Adding;
        self.pending = Some((ip, port));
        self.save();
    }

    fn set_deleting(&mut self, ip: Ipv4Addr, port: u16) {
        self.state = CacheState::Deleting;
        self.pending = Some((ip, port));
        self.save();
    }

    fn add_rule(&mut self, ip: Ipv4Addr, port: u16) {
        if self.rules.len() < MAX_RULES {
            self.rules.insert((ip, port));
        }
        self.state = CacheState::Idle;
        self.pending = None;
        self.save();
    }

    fn remove_rule(&mut self, ip: Ipv4Addr, port: u16) {
        self.rules.remove(&(ip, port));
        self.state = CacheState::Idle;
        self.pending = None;
        self.save();
    }
}

fn parse_ip_port(s: &str) -> Option<(Ipv4Addr, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let colon = s.rfind(':')?;
    let ip: Ipv4Addr = s[..colon].parse().ok()?;
    let port: u16 = s[colon + 1..].parse().ok()?;
    Some((ip, port))
}

// ============================================================================
// Minimal Error Handling
// ============================================================================

/// Runs systemctl by absolute path (no PATH lookup); true on success.
fn systemctl(args: &[&str]) -> bool {
    let Some(bin) = ["/usr/bin/systemctl", "/bin/systemctl"].iter().find(|p| Path::new(p).exists()) else {
        return false;
    };
    Command::new(bin).args(args).output().map(|o| o.status.success()).unwrap_or(false)
}

fn exit_err(msg: &str) -> ! {
    eprintln!("[ddnsfw] ERROR: {}", msg);
    std::process::exit(1);
}

// ============================================================================
// File Locking (Prevents Concurrent Execution)
// ============================================================================

/// Acquires an exclusive lock on the lock file.
/// Returns the lock file handle (must be kept alive during operation).
/// If another instance is running, polls up to LOCK_WAIT_SECS then gives up.
fn acquire_lock() -> Option<File> {
    let lock_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(LOCK_PATH)
        .ok()?;

    let fd = lock_file.as_raw_fd();
    let deadline = Instant::now() + Duration::from_secs(LOCK_WAIT_SECS);
    let mut announced = false;

    loop {
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Some(lock_file);
        }
        if Instant::now() >= deadline {
            eprintln!("[ddnsfw] ERROR: Timeout waiting for lock (another instance running too long)");
            return None;
        }
        if !announced {
            println!("[ddnsfw] Another instance is running, waiting...");
            announced = true;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

// ============================================================================
// System Checks
// ============================================================================

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn find_iptables() -> Option<&'static str> {
    IPTABLES_PATHS.iter().find(|p| Path::new(p).exists()).copied()
}

fn find_nft() -> Option<&'static str> {
    NFT_PATHS.iter().find(|p| Path::new(p).exists()).copied()
}

fn is_installed() -> bool {
    Path::new(BINARY_PATH).exists() && Path::new(CONFIG_PATH).exists()
}

fn is_running_installed() -> bool {
    env::current_exe()
        .map(|p| p.to_string_lossy() == BINARY_PATH)
        .unwrap_or(false)
}

// ============================================================================
// DNS Resolution (Google DNS-over-HTTPS - bypasses local DNS cache)
// ============================================================================

#[derive(serde::Deserialize)]
struct DnsResponse {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Answer")]
    #[serde(default)]
    answer: Vec<DnsAnswer>,
}

#[derive(serde::Deserialize)]
struct DnsAnswer {
    #[serde(rename = "type")]
    record_type: u32,
    data: String,
}

/// Strict hostname check (also keeps the DoH query string safe).
fn valid_hostname(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Reads one DER element: returns (tag, content, remaining bytes).
fn der_next(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let l0 = *buf.get(1)?;
    let (len, hdr) = if l0 < 0x80 {
        (l0 as usize, 2usize)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | (*buf.get(2 + i)? as usize);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((tag, &buf[hdr..end], &buf[end..]))
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parses an ASN.1 UTCTime (0x17) / GeneralizedTime (0x18) into a unix timestamp.
fn der_time(tag: u8, content: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(content).ok()?;
    let (year, rest): (i64, &str) = match tag {
        0x17 if s.len() == 13 => {
            let yy: i64 = s.get(0..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() == 15 => (s.get(0..4)?.parse().ok()?, &s[4..]),
        _ => return None,
    };
    if !rest.ends_with('Z') {
        return None;
    }
    let n = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
    let (mo, d, h, mi, se) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(year, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

/// Extracts (notBefore, notAfter) unix timestamps from a DER X.509 certificate.
fn cert_validity(der: &[u8]) -> Option<(i64, i64)> {
    let (_, cert, _) = der_next(der)?;
    let (_, tbs, _) = der_next(cert)?;
    let mut rest = tbs;
    let (tag, _, after) = der_next(rest)?;
    if tag == 0xA0 {
        rest = after; // explicit version field present
    }
    for _ in 0..3 {
        // serialNumber, signature algorithm, issuer
        let (_, _, r) = der_next(rest)?;
        rest = r;
    }
    let (_, validity, _) = der_next(rest)?;
    let (t1, not_before, r) = der_next(validity)?;
    let (t2, not_after, _) = der_next(r)?;
    Some((der_time(t1, not_before)?, der_time(t2, not_after)?))
}

/// Certificate verifier used ONLY as a fallback when the system clock is wrong
/// (typical right after boot: NTP needs DNS, and this tool is what provides DNS access).
/// When the normal check fails ONLY because of the clock, the certificate is verified
/// again as of the middle of its own validity period. That re-run still requires a chain
/// to a trusted root, a matching name/IP and valid signatures, so a forged certificate
/// (unknown issuer, wrong host, self-signed) is rejected even if it is also "expired".
#[derive(Debug)]
struct TimeTolerantVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    /// Set when a certificate was accepted because the clock looked wrong.
    time_error_seen: Arc<AtomicBool>,
}

fn is_time_error(e: &rustls::CertificateError) -> bool {
    use rustls::CertificateError as C;
    matches!(
        e,
        C::Expired | C::NotValidYet | C::ExpiredContext { .. } | C::NotValidYetContext { .. }
    )
}

impl rustls::client::danger::ServerCertVerifier for TimeTolerantVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
            Err(rustls::Error::InvalidCertificate(e)) if is_time_error(&e) => {
                let Some((not_before, not_after)) = cert_validity(end_entity.as_ref()) else {
                    return Err(rustls::Error::InvalidCertificate(e));
                };
                if not_before < 0 || not_after <= not_before {
                    return Err(rustls::Error::InvalidCertificate(e));
                }
                let mid = not_before + (not_after - not_before) / 2;
                let at = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(mid as u64));
                let result = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, at);
                if result.is_ok() {
                    self.time_error_seen.store(true, Ordering::Relaxed);
                }
                result
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Strict agent: certificates fully verified (webpki roots).
fn build_strict_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(DNS_TIMEOUT_SECS))
        .build()
}

fn build_inner_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Option<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
    let roots = Arc::new(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let v = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .ok()?;
    Some(v)
}

/// Lenient agent: same verification, but tolerates a wrong system clock (see TimeTolerantVerifier).
fn build_lenient_agent(time_error_seen: Arc<AtomicBool>) -> Option<ureq::Agent> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = build_inner_verifier(provider.clone())?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TimeTolerantVerifier { inner, time_error_seen }))
        .with_no_client_auth();
    Some(
        ureq::AgentBuilder::new()
            .tls_config(Arc::new(config))
            .timeout(Duration::from_secs(DNS_TIMEOUT_SECS))
            .build(),
    )
}

/// DoH client: strict TLS first; if that fails and the lenient (time-tolerant) agent
/// succeeds, the clock is assumed wrong and lenient is tried first for the rest of the run.
struct DnsClient {
    strict: ureq::Agent,
    lenient: Option<ureq::Agent>,
    lenient_first: AtomicBool,
    time_error_seen: Arc<AtomicBool>,
}

impl DnsClient {
    fn new() -> Self {
        let time_error_seen = Arc::new(AtomicBool::new(false));
        DnsClient {
            strict: build_strict_agent(),
            lenient: build_lenient_agent(time_error_seen.clone()),
            lenient_first: AtomicBool::new(false),
            time_error_seen,
        }
    }
}

/// Extracts usable, deduplicated IPv4 addresses from a DoH answer.
fn extract_ips(resp: &DnsResponse, hostname: &str) -> Vec<Ipv4Addr> {
    // Parse + validate first, then sort: the answer order of round-robin DNS changes on
    // every query, and the per-host cap must always keep the SAME addresses.
    let mut parsed: Vec<Ipv4Addr> = resp
        .answer
        .iter()
        .filter(|a| a.record_type == 1)
        .filter_map(|a| a.data.trim().parse::<Ipv4Addr>().ok())
        .collect();
    parsed.sort();
    parsed.dedup();

    let mut ips: Vec<Ipv4Addr> = Vec::new();
    for ip in parsed {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            eprintln!("[ddnsfw] WARN: {} returned unusable address {}, ignoring", hostname, ip);
            continue;
        }
        if ips.len() >= MAX_IPS_PER_HOST {
            eprintln!("[ddnsfw] WARN: {} has more than {} A records, truncating", hostname, MAX_IPS_PER_HOST);
            break;
        }
        ips.push(ip);
    }
    ips
}

fn query_doh_agent(agent: &ureq::Agent, server: &str, hostname: &str) -> Option<DnsResponse> {
    let url = format!("https://{}/resolve?name={}&type=A", server, hostname);
    let resp = agent
        .get(&url)
        .set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .set("Host", "dns.google")
        .call()
        .ok()?;
    // Bounded read: a hostile or broken endpoint can never make us buffer unbounded data
    serde_json::from_reader(std::io::Read::take(resp.into_reader(), MAX_DOH_BYTES)).ok()
}

fn query_doh(client: &DnsClient, server: &str, hostname: &str) -> Option<DnsResponse> {
    if client.lenient_first.load(Ordering::Relaxed) {
        if let Some(lenient) = &client.lenient {
            if let Some(r) = query_doh_agent(lenient, server, hostname) {
                return Some(r);
            }
        }
        return query_doh_agent(&client.strict, server, hostname);
    }

    if let Some(r) = query_doh_agent(&client.strict, server, hostname) {
        return Some(r);
    }
    // Strict TLS failed (network problem OR wrong system clock). Retry tolerating time errors only.
    let lenient = client.lenient.as_ref()?;
    let r = query_doh_agent(lenient, server, hostname)?;
    // Only a genuine certificate-time problem switches to lenient mode; a transient
    // network error that happened to succeed on retry must not.
    if client.time_error_seen.load(Ordering::Relaxed) && !client.lenient_first.swap(true, Ordering::Relaxed) {
        eprintln!("[ddnsfw] WARN: TLS certificate time check failed (system clock wrong?) - continuing with time-tolerant verification");
    }
    Some(r)
}

/// Resolves ALL A records of a hostname (deduplicated, order preserved).
/// Tries each DoH server in turn. Returns None on failure, NXDOMAIN, no A record,
/// or when the DNS time budget is exhausted - callers then keep existing rules.
fn resolve_dns(client: &DnsClient, hostname: &str, deadline: Instant) -> Option<Vec<Ipv4Addr>> {
    for server in DNS_SERVERS {
        if Instant::now() >= deadline {
            return None;
        }
        let Some(resp) = query_doh(client, server, hostname) else {
            continue; // network/TLS/parse error: try next server
        };
        match resp.status {
            0 => {
                let ips = extract_ips(&resp, hostname);
                return if ips.is_empty() { None } else { Some(ips) };
            }
            2 => continue, // SERVFAIL: try next server
            _ => return None, // NXDOMAIN etc.: authoritative negative answer
        }
    }
    None
}

// ============================================================================
// iptables Operations
// ============================================================================

/// Builds an iptables command, adding `-w 5` (wait for the xtables lock) when supported.
fn ipt_command(bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    if IPT_WAIT.load(Ordering::Relaxed) {
        cmd.args(["-w", "5"]);
    }
    cmd
}

fn detect_wait_support(bin: &str) {
    let ok = Command::new(bin)
        .args(["-w", "5", "-S", "INPUT"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    IPT_WAIT.store(ok, Ordering::Relaxed);
}

fn iptables(bin: &str, args: &[&str]) -> Option<String> {
    let output = ipt_command(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;

    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

fn iptables_run(bin: &str, args: &[&str]) -> bool {
    ipt_command(bin)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn get_chain_rules(bin: &str) -> (HashSet<(Ipv4Addr, u16)>, HashSet<u16>) {
    match iptables(bin, &["-S", CHAIN_NAME]) {
        Some(output) => parse_chain_rules(&output),
        None => (HashSet::new(), HashSet::new()),
    }
}

/// Parses `iptables -S DDNS-FW` output into (ACCEPT ip:port set, DROP port set).
fn parse_chain_rules(output: &str) -> (HashSet<(Ipv4Addr, u16)>, HashSet<u16>) {
    let mut accept_rules = HashSet::new();
    let mut drop_ports = HashSet::new();

    for (n, line) in output.lines().enumerate() {
        if n >= MAX_CHAIN_LINES {
            eprintln!("[ddnsfw] WARN: Too many chain rules, truncating");
            break;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        let mut ip: Option<Ipv4Addr> = None;
        let mut port: Option<u16> = None;
        for i in 0..parts.len() {
            if parts[i] == "-s" && i + 1 < parts.len() {
                ip = parts[i + 1].trim_end_matches("/32").parse().ok();
            }
            if parts[i] == "--dport" && i + 1 < parts.len() {
                port = parts[i + 1].parse().ok();
            }
        }

        if line.contains(IPTABLES_COMMENT) && line.contains("ACCEPT") {
            if let (Some(ip), Some(port)) = (ip, port) {
                if accept_rules.len() < MAX_TRACKED_RULES {
                    accept_rules.insert((ip, port));
                }
            }
        } else if line.contains(IPTABLES_DROP_COMMENT) && line.contains("DROP") {
            if let Some(port) = port {
                drop_ports.insert(port);
            }
        }
    }

    (accept_rules, drop_ports)
}

fn rule_exists(bin: &str, ip: Ipv4Addr, port: u16) -> bool {
    iptables_run(
        bin,
        &[
            "-C", CHAIN_NAME,
            "-s", &format!("{}/32", ip),
            "-p", "tcp",
            "-m", "tcp",
            "--dport", &port.to_string(),
            "-m", "comment",
            "--comment", IPTABLES_COMMENT,
            "-j", "ACCEPT",
        ],
    )
}

fn add_rule(bin: &str, ip: Ipv4Addr, port: u16) -> bool {
    iptables_run(
        bin,
        &[
            "-I", CHAIN_NAME, "1",
            "-s", &format!("{}/32", ip),
            "-p", "tcp",
            "-m", "tcp",
            "--dport", &port.to_string(),
            "-m", "comment",
            "--comment", IPTABLES_COMMENT,
            "-j", "ACCEPT",
        ],
    )
}

fn delete_rule(bin: &str, ip: Ipv4Addr, port: u16) -> bool {
    iptables_run(
        bin,
        &[
            "-D", CHAIN_NAME,
            "-s", &format!("{}/32", ip),
            "-p", "tcp",
            "-m", "tcp",
            "--dport", &port.to_string(),
            "-m", "comment",
            "--comment", IPTABLES_COMMENT,
            "-j", "ACCEPT",
        ],
    )
}

fn ensure_chain(bin: &str) -> bool {
    if iptables(bin, &["-S", CHAIN_NAME]).is_some() {
        return true;
    }
    iptables_run(bin, &["-N", CHAIN_NAME])
}

fn ensure_jump_rule(bin: &str) -> bool {
    if iptables_run(bin, &[
        "-C", "INPUT",
        "-j", CHAIN_NAME,
        "-m", "comment",
        "--comment", IPTABLES_JUMP_COMMENT,
    ]) {
        return true;
    }
    iptables_run(bin, &[
        "-I", "INPUT", "1",
        "-j", CHAIN_NAME,
        "-m", "comment",
        "--comment", IPTABLES_JUMP_COMMENT,
    ])
}

/// Local traffic (127.0.0.1, the server talking to itself) must never be dropped
/// by the per-port DROP rules. Inserted at the top of the chain.
fn ensure_loopback_rule(bin: &str) -> bool {
    let spec = [
        CHAIN_NAME, "-i", "lo",
        "-m", "comment",
        "--comment", IPTABLES_LOCAL_COMMENT,
        "-j", "ACCEPT",
    ];
    let mut check = vec!["-C"];
    check.extend_from_slice(&spec);
    if iptables_run(bin, &check) {
        return true;
    }
    let mut insert = vec!["-I", CHAIN_NAME, "1"];
    insert.extend_from_slice(&spec[1..]);
    iptables_run(bin, &insert)
}

fn add_drop_rule(bin: &str, port: u16) -> bool {
    iptables_run(
        bin,
        &[
            "-A", CHAIN_NAME,
            "-p", "tcp",
            "-m", "tcp",
            "--dport", &port.to_string(),
            "-m", "comment",
            "--comment", IPTABLES_DROP_COMMENT,
            "-j", "DROP",
        ],
    )
}

fn delete_drop_rule(bin: &str, port: u16) -> bool {
    iptables_run(
        bin,
        &[
            "-D", CHAIN_NAME,
            "-p", "tcp",
            "-m", "tcp",
            "--dport", &port.to_string(),
            "-m", "comment",
            "--comment", IPTABLES_DROP_COMMENT,
            "-j", "DROP",
        ],
    )
}

/// Removes the whole DDNS-FW chain (jump rule, rules, chain). Only used when the
/// administrator deliberately emptied the config: all restrictions are lifted.
fn teardown_chain(bin: &str) {
    for _ in 0..10 {
        if !iptables_run(bin, &[
            "-D", "INPUT",
            "-j", CHAIN_NAME,
            "-m", "comment",
            "--comment", IPTABLES_JUMP_COMMENT,
        ]) {
            break;
        }
    }
    let _ = iptables_run(bin, &["-F", CHAIN_NAME]);
    let _ = iptables_run(bin, &["-X", CHAIN_NAME]);
}

fn cleanup_legacy_rules(bin: &str) {
    let Some(output) = iptables(bin, &["-S", "INPUT"]) else {
        return;
    };

    let mut to_delete: Vec<(Ipv4Addr, u16)> = Vec::new();
    let mut iteration = 0;

    for line in output.lines() {
        iteration += 1;
        if iteration > MAX_LOOP_ITERATIONS {
            break;
        }

        if !line.contains(IPTABLES_COMMENT) || !line.contains("ACCEPT") {
            continue;
        }
        // Skip jump rules
        if line.contains(IPTABLES_JUMP_COMMENT) || line.contains(CHAIN_NAME) {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        let mut ip: Option<Ipv4Addr> = None;
        let mut port: Option<u16> = None;

        for i in 0..parts.len().min(50) {
            if parts[i] == "-s" && i + 1 < parts.len() {
                ip = parts[i + 1].trim_end_matches("/32").parse().ok();
            }
            if parts[i] == "--dport" && i + 1 < parts.len() {
                port = parts[i + 1].parse().ok();
            }
        }

        if let (Some(ip), Some(port)) = (ip, port) {
            to_delete.push((ip, port));
        }
    }

    for (ip, port) in to_delete {
        print!("[ddnsfw] Migrating legacy rule {}:{} from INPUT... ", ip, port);
        let _ = io::stdout().flush();
        if iptables_run(bin, &[
            "-D", "INPUT",
            "-s", &format!("{}/32", ip),
            "-p", "tcp",
            "-m", "tcp",
            "--dport", &port.to_string(),
            "-m", "comment",
            "--comment", IPTABLES_COMMENT,
            "-j", "ACCEPT",
        ]) {
            println!("OK");
        } else {
            println!("FAILED");
        }
    }
}

// ============================================================================
// Firewall Backend (nftables preferred, iptables fallback)
// ============================================================================

#[derive(Debug, PartialEq, Clone, Copy)]
enum NftKind {
    Accept(Ipv4Addr, u16),
    Drop(u16),
    Local,
}

#[derive(Debug, PartialEq)]
struct NftRule {
    kind: NftKind,
    handle: u64,
}

/// Parses `nft -a list chain ip ddnsfw input` output. Only rules carrying our comments are returned.
fn parse_nft_rules(output: &str) -> Vec<NftRule> {
    let mut rules = Vec::new();
    for (n, line) in output.lines().enumerate() {
        if n >= MAX_CHAIN_LINES {
            eprintln!("[ddnsfw] WARN: Too many chain rules, truncating");
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let value_after = |key: &str| -> Option<&str> {
            parts.iter().position(|p| *p == key).and_then(|i| parts.get(i + 1)).copied()
        };
        let Some(handle) = value_after("handle").and_then(|h| h.parse::<u64>().ok()) else {
            continue;
        };
        let has = |w: &str| parts.contains(&w);

        let kind = if line.contains(&format!("\"{}\"", IPTABLES_COMMENT)) && has("accept") {
            let ip = value_after("saddr").and_then(|v| v.trim_end_matches("/32").parse::<Ipv4Addr>().ok());
            let port = value_after("dport").and_then(|v| v.parse::<u16>().ok());
            match (ip, port) {
                (Some(ip), Some(port)) => NftKind::Accept(ip, port),
                _ => continue,
            }
        } else if line.contains(&format!("\"{}\"", IPTABLES_DROP_COMMENT)) && has("drop") {
            match value_after("dport").and_then(|v| v.parse::<u16>().ok()) {
                Some(port) => NftKind::Drop(port),
                None => continue,
            }
        } else if line.contains(&format!("\"{}\"", IPTABLES_LOCAL_COMMENT)) && has("accept") {
            NftKind::Local
        } else {
            continue;
        };
        rules.push(NftRule { kind, handle });
    }
    rules
}

fn nft_setup_script() -> String {
    format!(
        "add table ip {t}\nadd chain ip {t} {c} {{ type filter hook input priority -10; policy accept; }}\n",
        t = NFT_TABLE,
        c = NFT_CHAIN
    )
}

fn nft_local_script() -> String {
    format!(
        "insert rule ip {} {} iifname \"lo\" accept comment \"{}\"\n",
        NFT_TABLE, NFT_CHAIN, IPTABLES_LOCAL_COMMENT
    )
}

/// ACCEPT rules are inserted at the TOP of the chain so they always precede the DROP rules.
fn nft_accept_script(ip: Ipv4Addr, port: u16) -> String {
    format!(
        "insert rule ip {} {} ip saddr {} tcp dport {} accept comment \"{}\"\n",
        NFT_TABLE, NFT_CHAIN, ip, port, IPTABLES_COMMENT
    )
}

/// DROP rules are appended at the END of the chain.
fn nft_drop_script(port: u16) -> String {
    format!(
        "add rule ip {} {} tcp dport {} drop comment \"{}\"\n",
        NFT_TABLE, NFT_CHAIN, port, IPTABLES_DROP_COMMENT
    )
}

fn nft_delete_script(handles: &[u64]) -> String {
    handles
        .iter()
        .map(|h| format!("delete rule ip {} {} handle {}\n", NFT_TABLE, NFT_CHAIN, h))
        .collect()
}

/// Applies an nft script (one atomic transaction) read from stdin.
fn nft_apply(bin: &str, script: &str) -> bool {
    let Ok(mut child) = Command::new(bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(script.as_bytes()).is_err() {
            let _ = child.wait();
            return false;
        }
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let msg = String::from_utf8_lossy(&out.stderr);
            let msg = msg.trim();
            if !msg.is_empty() {
                eprintln!("[ddnsfw] nft: {}", msg.chars().take(300).collect::<String>());
            }
            false
        }
        Err(_) => false,
    }
}

fn nft_output(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

fn nft_rules(bin: &str) -> Vec<NftRule> {
    nft_output(bin, &["-a", "-nn", "list", "chain", "ip", NFT_TABLE, NFT_CHAIN])
        .map(|o| parse_nft_rules(&o))
        .unwrap_or_default()
}

fn nft_table_exists(bin: &str) -> bool {
    nft_output(bin, &["list", "table", "ip", NFT_TABLE]).is_some()
}

/// Checks that this nft + kernel can actually create a base chain and a rule with a comment.
fn nft_probe(bin: &str) -> bool {
    let create = format!(
        "add table ip {t}\nadd chain ip {t} c {{ type filter hook input priority -10; policy accept; }}\n\
         add rule ip {t} c ip saddr 192.0.2.1 tcp dport 1 accept comment \"probe\"\n",
        t = NFT_PROBE_TABLE
    );
    let ok = nft_apply(bin, &create);
    let _ = nft_apply(bin, &format!("delete table ip {}\n", NFT_PROBE_TABLE));
    ok
}

/// Does iptables carry DDNS-FW state (chain, jump or legacy v2.2.x rules)?
/// None = iptables unusable / state unknown (a failing command is NOT the same as "no chain").
fn iptables_ddns_state(bin: &str) -> Option<bool> {
    let input = iptables(bin, &["-S", "INPUT"]).or_else(|| {
        thread::sleep(Duration::from_secs(1));
        iptables(bin, &["-S", "INPUT"])
    })?;
    if input.contains(IPTABLES_COMMENT) || input.contains(IPTABLES_JUMP_COMMENT) {
        return Some(true);
    }
    // INPUT is readable, so a failing `-S DDNS-FW` means the chain does not exist
    // (one retry guards against a transient xtables lock problem).
    let chain = iptables(bin, &["-S", CHAIN_NAME]).or_else(|| {
        thread::sleep(Duration::from_secs(1));
        iptables(bin, &["-S", CHAIN_NAME])
    });
    Some(chain.is_some())
}

/// nft: another base chain on the input hook with `policy drop` (ufw/firewalld/nftables.conf).
fn nft_default_deny(ruleset: &str) -> bool {
    ruleset.lines().any(|l| {
        (l.contains("hook input") && l.contains("policy drop"))
            // firewalld keeps `policy accept` but rejects everything not opened in a zone
            || (l.trim_start().starts_with("table ") && l.contains("firewalld"))
    })
}

/// Parses the optional backend override file. None = automatic selection.
fn parse_backend_override(text: &str) -> Option<Choice> {
    match text.trim().to_ascii_lowercase().as_str() {
        "iptables" => Some(Choice::Iptables),
        "nft" | "nftables" => Some(Choice::Nft),
        _ => None,
    }
}

/// iptables: INPUT policy DROP, or a catch-all `-A INPUT -j DROP|REJECT`.
fn iptables_default_deny(input_rules: &str) -> bool {
    input_rules.lines().any(|l| {
        let t: Vec<&str> = l.split_whitespace().collect();
        matches!(t.as_slice(), ["-P", "INPUT", "DROP"])
            || (t.len() >= 4
                && t[0] == "-A"
                && t[1] == "INPUT"
                && t[2] == "-j"
                && (t[3] == "DROP" || t[3] == "REJECT"))
    })
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Choice {
    Nft,
    Iptables,
}

/// Backend decision. Existing installs never switch backend on their own (rules of the
/// old backend would keep enforcing stale IPs, and an nft ACCEPT cannot override other
/// firewalls' drops the way an iptables ACCEPT at INPUT position 1 does).
fn choose_backend(
    have_nft: bool,
    have_ipt: bool,
    nft_table: bool,
    ipt_state: bool,
    nft_probe_ok: impl FnOnce() -> bool,
) -> Option<Choice> {
    match (have_nft, have_ipt) {
        (false, false) => None,
        (false, true) => Some(Choice::Iptables),
        (true, _) => {
            if nft_table {
                Some(Choice::Nft)
            } else if have_ipt && ipt_state {
                Some(Choice::Iptables)
            } else if nft_probe_ok() {
                Some(Choice::Nft)
            } else if have_ipt {
                Some(Choice::Iptables)
            } else {
                None
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Backend {
    Iptables(&'static str),
    Nft(&'static str),
}

/// Removes DDNS-FW restrictions from BOTH backends (best effort, errors ignored).
fn teardown_all() {
    let _ = fs::remove_file(STALE_PATH);
    if let Some(bin) = find_nft() {
        if nft_table_exists(bin) {
            let _ = nft_apply(bin, &format!("delete table ip {}\n", NFT_TABLE));
        }
    }
    if let Some(bin) = find_iptables() {
        detect_wait_support(bin);
        teardown_chain(bin);
    }
}

fn select_backend() -> Option<Backend> {
    let ipt = find_iptables();
    if let Some(bin) = ipt {
        detect_wait_support(bin);
    }
    let nft = find_nft();
    let nft_table = nft.map(nft_table_exists).unwrap_or(false);
    let ipt_state = ipt.and_then(iptables_ddns_state);

    // Administrator override (/etc/ddnsfw/backend). Never switches away from a backend
    // that still holds DDNS-FW rules - stale rules there would keep enforcing old IPs.
    let forced = fs::read_to_string(BACKEND_PATH).ok().and_then(|t| parse_backend_override(&t));
    match forced {
        Some(Choice::Iptables) => {
            if nft_table {
                eprintln!("[ddnsfw] ERROR: {} forces iptables but nft table ip {} still exists. Remove it first (see README).", BACKEND_PATH, NFT_TABLE);
                return None;
            }
            if ipt.is_none() {
                eprintln!("[ddnsfw] ERROR: {} forces iptables but iptables was not found", BACKEND_PATH);
            }
            return ipt.map(Backend::Iptables);
        }
        Some(Choice::Nft) => {
            if ipt_state == Some(true) {
                eprintln!("[ddnsfw] ERROR: {} forces nftables but iptables chain {} still exists. Remove the iptables chain first (see README).", BACKEND_PATH, CHAIN_NAME);
                return None;
            }
            if ipt_state.is_none() && ipt.is_some() {
                eprintln!("[ddnsfw] WARN: iptables state unreadable; {} explicitly selects nftables, continuing", BACKEND_PATH);
            }
            if nft.is_none() {
                eprintln!("[ddnsfw] ERROR: {} forces nftables but nft was not found", BACKEND_PATH);
            }
            return nft.map(Backend::Nft);
        }
        None => {}
    }

    // iptables is present but its state cannot be read and no nft table exists yet:
    // an existing iptables install could be hiding here. Do nothing rather than risk
    // creating a second backend next to stale DROP rules.
    if ipt.is_some() && ipt_state.is_none() && !nft_table {
        eprintln!("[ddnsfw] ERROR: Cannot read iptables state - refusing to choose a backend. Existing rules are untouched; fix iptables or set the backend in {}.", BACKEND_PATH);
        return None;
    }

    if nft_table && ipt_state == Some(true) {
        eprintln!(
            "[ddnsfw] ERROR: Both nftables (table ip {}) and iptables (chain {}) hold DDNS-FW rules.\n\
             Refusing to run so stale rules cannot lock anyone out. Remove one side (see README) and retry.",
            NFT_TABLE, CHAIN_NAME
        );
        return None;
    }

    let choice = choose_backend(nft.is_some(), ipt.is_some(), nft_table, ipt_state == Some(true), || {
        let Some(nft_bin) = nft else { return false };
        if !nft_probe(nft_bin) {
            return false;
        }
        // Fresh host. An nft ACCEPT cannot override another firewall's default-deny,
        // so when one is active keep iptables (ACCEPT at INPUT position 1 does override it).
        let deny = nft_output(nft_bin, &["list", "ruleset"]).map(|r| nft_default_deny(&r)).unwrap_or(false)
            || ipt
                .and_then(|b| iptables(b, &["-S", "INPUT"]))
                .map(|r| iptables_default_deny(&r))
                .unwrap_or(false);
        if deny && ipt.is_some() {
            println!("[ddnsfw] Default-deny firewall detected - using iptables so ACCEPT rules can open ports");
            return false;
        }
        if deny {
            eprintln!("[ddnsfw] WARN: Another firewall drops input by default; nft rules here can only restrict, not open, ports");
        }
        true
    })?;
    match choice {
        Choice::Nft => nft.map(Backend::Nft),
        Choice::Iptables => ipt.map(Backend::Iptables),
    }
}

impl Backend {
    fn name(&self) -> &'static str {
        match self {
            Backend::Iptables(_) => "iptables",
            Backend::Nft(_) => "nftables",
        }
    }

    /// Creates chain/table, hook and loopback rule. None = hard failure,
    /// Some(false) = loopback rule could not be created.
    fn prepare(&self) -> Option<bool> {
        match *self {
            Backend::Iptables(bin) => {
                if !ensure_chain(bin) {
                    eprintln!("[ddnsfw] ERROR: Could not create chain {}", CHAIN_NAME);
                    return None;
                }
                if !ensure_jump_rule(bin) {
                    eprintln!("[ddnsfw] ERROR: Could not create jump rule");
                    return None;
                }
                Some(ensure_loopback_rule(bin))
            }
            Backend::Nft(bin) => {
                if !nft_apply(bin, &nft_setup_script()) {
                    eprintln!("[ddnsfw] ERROR: Could not create nft table ip {}", NFT_TABLE);
                    return None;
                }
                let has_local = nft_rules(bin).iter().any(|r| r.kind == NftKind::Local);
                Some(has_local || nft_apply(bin, &nft_local_script()))
            }
        }
    }

    fn rules(&self) -> (HashSet<(Ipv4Addr, u16)>, HashSet<u16>) {
        match *self {
            Backend::Iptables(bin) => get_chain_rules(bin),
            Backend::Nft(bin) => {
                let mut accept = HashSet::new();
                let mut drops = HashSet::new();
                for r in nft_rules(bin) {
                    match r.kind {
                        NftKind::Accept(ip, port) if accept.len() < MAX_TRACKED_RULES => {
                            accept.insert((ip, port));
                        }
                        NftKind::Drop(port) => {
                            drops.insert(port);
                        }
                        _ => {}
                    }
                }
                (accept, drops)
            }
        }
    }

    fn rule_exists(&self, ip: Ipv4Addr, port: u16) -> bool {
        match *self {
            Backend::Iptables(bin) => rule_exists(bin, ip, port),
            // existing_accept comes from one full listing and is authoritative for nft
            Backend::Nft(_) => false,
        }
    }

    /// Authoritative existence check (one extra listing for nft). Used by crash recovery.
    fn rule_exists_live(&self, ip: Ipv4Addr, port: u16) -> bool {
        match *self {
            Backend::Iptables(bin) => rule_exists(bin, ip, port),
            Backend::Nft(bin) => nft_rules(bin).iter().any(|r| r.kind == NftKind::Accept(ip, port)),
        }
    }

    fn add_accept(&self, ip: Ipv4Addr, port: u16) -> bool {
        match *self {
            Backend::Iptables(bin) => add_rule(bin, ip, port),
            Backend::Nft(bin) => nft_apply(bin, &nft_accept_script(ip, port)),
        }
    }

    fn delete_accept(&self, ip: Ipv4Addr, port: u16) -> bool {
        match *self {
            Backend::Iptables(bin) => delete_rule(bin, ip, port),
            Backend::Nft(bin) => {
                let handles: Vec<u64> = nft_rules(bin)
                    .iter()
                    .filter(|r| r.kind == NftKind::Accept(ip, port))
                    .map(|r| r.handle)
                    .collect();
                handles.is_empty() || nft_apply(bin, &nft_delete_script(&handles))
            }
        }
    }

    fn add_drop(&self, port: u16) -> bool {
        match *self {
            Backend::Iptables(bin) => add_drop_rule(bin, port),
            Backend::Nft(bin) => nft_apply(bin, &nft_drop_script(port)),
        }
    }

    fn delete_drop(&self, port: u16) -> bool {
        match *self {
            Backend::Iptables(bin) => delete_drop_rule(bin, port),
            Backend::Nft(bin) => {
                let handles: Vec<u64> = nft_rules(bin)
                    .iter()
                    .filter(|r| r.kind == NftKind::Drop(port))
                    .map(|r| r.handle)
                    .collect();
                handles.is_empty() || nft_apply(bin, &nft_delete_script(&handles))
            }
        }
    }

    /// v2.2.x leftovers live in the iptables INPUT chain only.
    fn cleanup_legacy(&self) {
        if let Backend::Iptables(bin) = *self {
            cleanup_legacy_rules(bin);
        }
    }
}

// ============================================================================
// Configuration
// ============================================================================

#[derive(Debug, PartialEq)]
struct DdnsEntry {
    hostname: String,
    port: u16,
}

/// True only when the config was deliberately emptied: it contains at least one comment
/// line and no effective lines. A zero-byte / whitespace-only file (truncated write,
/// failed edit) is NOT treated as intent and never lifts the restrictions.
fn config_is_blank(content: &str) -> bool {
    let mut has_comment = false;
    for l in content.lines() {
        let t = l.trim();
        if t.starts_with('#') {
            has_comment = true;
        } else if !t.is_empty() {
            return false;
        }
    }
    has_comment
}

fn parse_config_str(content: &str) -> Vec<DdnsEntry> {
    let mut entries = Vec::new();

    for (n, line) in content.lines().enumerate() {
        if n >= MAX_LOOP_ITERATIONS {
            eprintln!("[ddnsfw] WARN: Config file too large, truncating");
            break;
        }

        if entries.len() >= MAX_ENTRIES {
            eprintln!("[ddnsfw] WARN: Max {} entries allowed", MAX_ENTRIES);
            break;
        }

        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let Some(colon) = line.rfind(':') else {
            eprintln!("[ddnsfw] WARN: Ignoring invalid config line: {}", line);
            continue;
        };
        // A single trailing dot (fully-qualified name) is accepted and normalized away
        let hostname = line[..colon].trim().trim_end_matches('.').to_string();
        match line[colon + 1..].trim().parse::<u16>() {
            Ok(port) if port > 0 && valid_hostname(&hostname) => {
                entries.push(DdnsEntry { hostname, port });
            }
            _ => eprintln!("[ddnsfw] WARN: Ignoring invalid config line: {}", line),
        }
    }

    entries
}

// ============================================================================
// Crash Recovery
// ============================================================================

fn recover_from_crash(fw: &Backend, cache: &mut Cache) {
    match cache.state {
        CacheState::Idle => {}
        CacheState::Adding => {
            if let Some((ip, port)) = cache.pending {
                println!("[ddnsfw] Recovery: Checking pending add {}:{}", ip, port);
                if !fw.rule_exists_live(ip, port) {
                    println!("[ddnsfw] Recovery: Re-adding rule {}:{}", ip, port);
                    if fw.add_accept(ip, port) {
                        cache.add_rule(ip, port);
                    } else {
                        cache.set_idle();
                    }
                } else {
                    cache.add_rule(ip, port);
                }
            } else {
                cache.set_idle();
            }
        }
        CacheState::Deleting => {
            if let Some((ip, port)) = cache.pending {
                println!("[ddnsfw] Recovery: Delete interrupted for {}:{}, ignoring", ip, port);
            }
            cache.set_idle();
        }
    }
}

// ============================================================================
// Core Sync Algorithm (CRITICAL - Zero Bug Tolerance)
// ============================================================================

type Rule = (Ipv4Addr, u16);

/// Stale-rule grace: consecutive-miss counters persisted between runs.
fn load_stale() -> HashMap<Rule, u32> {
    let mut m = HashMap::new();
    if let Ok(text) = fs::read_to_string(STALE_PATH) {
        for line in text.lines().take(MAX_TRACKED_RULES) {
            let mut it = line.split_whitespace();
            if let (Some(ipp), Some(n)) = (it.next(), it.next()) {
                if let (Some(k), Ok(n)) = (parse_ip_port(ipp), n.parse::<u32>()) {
                    m.insert(k, n);
                }
            }
        }
    }
    m
}

fn save_stale(m: &HashMap<Rule, u32>) {
    let mut lines: Vec<String> = m.iter().map(|((ip, p), n)| format!("{}:{} {}", ip, p, n)).collect();
    lines.sort();
    let temp = format!("{}.tmp", STALE_PATH);
    let ok = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut f| {
            f.write_all((lines.join("\n") + "\n").as_bytes())?;
            f.sync_all()
        })
        .and_then(|_| fs::rename(&temp, STALE_PATH))
        .is_ok();
    if !ok {
        eprintln!("[ddnsfw] WARN: Could not write {} - stale IP removal may be delayed", STALE_PATH);
    }
}

/// Splits stale rules into (delete now, keep for now) and returns the updated counters.
/// A rule is deleted once it has been missing for more than `grace` consecutive runs.
fn apply_grace(
    stale: &[Rule],
    prev: &HashMap<Rule, u32>,
    grace: u32,
) -> (Vec<Rule>, HashMap<Rule, u32>) {
    let mut delete = Vec::new();
    let mut next = HashMap::new();
    for &k in stale {
        let n = prev.get(&k).copied().unwrap_or(0).saturating_add(1);
        if n > grace {
            delete.push(k);
        } else {
            next.insert(k, n);
        }
    }
    (delete, next)
}

/// Result of the resolve/plan phase.
struct PlanResult {
    desired_accept: HashSet<(Ipv4Addr, u16)>,
    desired_ports: HashSet<u16>,
    rules_to_add: Vec<(Ipv4Addr, u16)>,
    log: Vec<String>,
}

/// Pure planning step: decides which ip:port pairs must be authorized.
/// - every A record of a hostname is authorized,
/// - a failed lookup keeps all existing rules of that port,
/// - the same ip:port coming from several entries is handled once,
/// - total rules are capped at MAX_RULES.
fn plan_accepts(
    entries: &[DdnsEntry],
    existing_accept: &HashSet<(Ipv4Addr, u16)>,
    mut resolve: impl FnMut(&str) -> Option<Vec<Ipv4Addr>>,
    rule_exists: impl Fn(Ipv4Addr, u16) -> bool,
) -> PlanResult {
    let mut desired_accept: HashSet<(Ipv4Addr, u16)> = HashSet::new();
    let mut desired_ports: HashSet<u16> = HashSet::new();
    let mut rules_to_add: Vec<(Ipv4Addr, u16)> = Vec::new();
    let mut log: Vec<String> = Vec::new();

    for entry in entries.iter().take(MAX_LOOP_ITERATIONS) {
        desired_ports.insert(entry.port);

        let Some(ips) = resolve(&entry.hostname) else {
            log.push(format!("[ddnsfw] {}:{} -> SKIP (DNS failed, keeping existing)", entry.hostname, entry.port));
            for &(ip, port) in existing_accept {
                if port == entry.port {
                    desired_accept.insert((ip, port));
                }
            }
            continue;
        };

        // Already-authorized addresses first, so the rule cap can never evict a working IP
        let mut ips = ips;
        ips.sort_by_key(|ip| !existing_accept.contains(&(*ip, entry.port)));

        let mut statuses: Vec<String> = Vec::new();
        for ip in ips {
            if desired_accept.contains(&(ip, entry.port)) {
                statuses.push(format!("{} (dup)", ip));
                continue;
            }
            if desired_accept.len() >= MAX_RULES {
                statuses.push(format!("{} SKIP(limit)", ip));
                continue;
            }
            desired_accept.insert((ip, entry.port));

            if existing_accept.contains(&(ip, entry.port)) {
                statuses.push(format!("{} OK", ip));
            } else if rule_exists(ip, entry.port) {
                statuses.push(format!("{} OK(exists)", ip));
            } else {
                rules_to_add.push((ip, entry.port));
                statuses.push(format!("{} PENDING", ip));
            }
        }
        log.push(format!("[ddnsfw] {}:{} -> {}", entry.hostname, entry.port, statuses.join(", ")));
    }

    PlanResult { desired_accept, desired_ports, rules_to_add, log }
}

/// Returns false on a hard failure (lock, iptables, chain) so systemd shows the unit as failed.
fn sync_firewall() -> bool {
    // Acquire exclusive lock to prevent concurrent execution
    let _lock = match acquire_lock() {
        Some(lock) => lock,
        None => {
            eprintln!("[ddnsfw] ERROR: Could not acquire lock");
            return false;
        }
    };
    // Lock is held until _lock goes out of scope

    let config_text = fs::read_to_string(CONFIG_PATH).ok();
    let entries = config_text.as_deref().map(parse_config_str).unwrap_or_default();
    if entries.is_empty() {
        if config_text.as_deref().map(config_is_blank).unwrap_or(false) {
            // Deliberately empty config: lift all restrictions (both backends, best effort)
            println!("[ddnsfw] Config is empty - removing all DDNS-FW restrictions");
            teardown_all();
            let mut cache = Cache::load();
            cache.rules.clear();
            cache.set_idle();
        } else {
            // Unreadable config or only invalid lines: fail-safe, leave existing rules untouched
            eprintln!("[ddnsfw] WARN: No valid entries in config - existing rules left untouched");
        }
        if let Some(bin) = find_iptables() {
            detect_wait_support(bin);
            cleanup_legacy_rules(bin);
        }
        return true;
    }

    let Some(fw) = select_backend() else {
        eprintln!("[ddnsfw] ERROR: no usable firewall backend (nftables/iptables)");
        return false;
    };

    // Ensure dedicated chain/table, hook and loopback rule exist
    let Some(local_ok) = fw.prepare() else {
        return false;
    };
    if !local_ok {
        eprintln!("[ddnsfw] WARN: Could not create loopback accept rule - new DROP rules will be skipped");
    }

    // Load cache and recover if needed
    let mut cache = Cache::load();
    if cache.state != CacheState::Idle {
        println!("[ddnsfw] Detected incomplete operation, recovering...");
        recover_from_crash(&fw, &mut cache);
    }

    println!("[ddnsfw] v{} [{}] - Syncing {} entries...", VERSION, fw.name(), entries.len());

    // Get actual chain state (source of truth)
    let (existing_accept, existing_drop) = fw.rules();

    // Update cache with actual state
    cache.rules = existing_accept.clone();
    cache.save();

    // Phase 1: Resolve all DNS first (no firewall changes yet)
    let dns_client = DnsClient::new();
    let dns_deadline = Instant::now() + Duration::from_secs(DNS_BUDGET_SECS);
    let plan = plan_accepts(
        &entries,
        &existing_accept,
        |host| resolve_dns(&dns_client, host, dns_deadline),
        |ip, port| fw.rule_exists(ip, port),
    );
    let PlanResult { desired_accept, desired_ports, rules_to_add, log } = plan;
    let mut desired_accept = desired_accept;
    for line in &log {
        println!("{}", line);
    }

    // Phase 2: Add new ACCEPT rules (safe - only adds, preserves existing)
    let mut iteration = 0;
    for (ip, port) in &rules_to_add {
        iteration += 1;
        if iteration > MAX_LOOP_ITERATIONS {
            eprintln!("[ddnsfw] WARN: Loop protection triggered in phase 2");
            break;
        }

        print!("[ddnsfw] Adding ACCEPT {}:{} ... ", ip, port);
        let _ = io::stdout().flush();

        cache.set_adding(*ip, *port);

        if fw.add_accept(*ip, *port) {
            cache.add_rule(*ip, *port);
            println!("OK");
        } else {
            // Retry once
            if fw.add_accept(*ip, *port) {
                cache.add_rule(*ip, *port);
                println!("OK (retry)");
            } else {
                cache.set_idle();
                println!("FAILED (keeping existing)");
                // The rule does NOT exist: it must not count as an active ACCEPT,
                // otherwise Phase 3 could add DROP with no real ACCEPT (lockout)
                desired_accept.remove(&(*ip, *port));
                // Keep existing rules for this port
                for &(existing_ip, existing_port) in &existing_accept {
                    if existing_port == *port {
                        desired_accept.insert((existing_ip, existing_port));
                    }
                }
            }
        }
    }

    // Phase 3: Manage DROP rules for managed ports
    // SAFETY: Only add DROP if at least one ACCEPT exists for that port.
    // If no ACCEPT exists (DNS failed on first run / corrupted state),
    // adding DROP would lock out ALL access to that port.
    iteration = 0;
    for &port in &desired_ports {
        iteration += 1;
        if iteration > MAX_LOOP_ITERATIONS {
            break;
        }

        let has_accept = desired_accept.iter().any(|&(_, p)| p == port);

        if has_accept && !existing_drop.contains(&port) && !local_ok {
            println!("[ddnsfw] Skipping DROP for port {} (loopback rule missing)", port);
        } else if has_accept && !existing_drop.contains(&port) {
            // Port has authorized IPs, safe to block others
            print!("[ddnsfw] Adding DROP for port {} ... ", port);
            let _ = io::stdout().flush();

            if fw.add_drop(port) {
                println!("OK");
            } else {
                println!("FAILED");
            }
        } else if !has_accept && existing_drop.contains(&port) {
            // No authorized IPs resolved, remove DROP to prevent lockout
            print!("[ddnsfw] Removing DROP for port {} (no ACCEPT, safety) ... ", port);
            let _ = io::stdout().flush();

            if fw.delete_drop(port) {
                println!("OK");
            } else {
                println!("FAILED");
            }
        }
    }

    // Phase 4: Delete stale DROP rules (ports no longer managed).
    // Runs BEFORE ACCEPT removal so a failed DROP delete can never leave a port locked.
    iteration = 0;
    for &port in &existing_drop {
        iteration += 1;
        if iteration > MAX_LOOP_ITERATIONS {
            break;
        }

        if !desired_ports.contains(&port) {
            print!("[ddnsfw] Removing DROP for port {} ... ", port);
            let _ = io::stdout().flush();

            if fw.delete_drop(port) {
                println!("OK");
            } else {
                println!("FAILED");
            }
        }
    }

    // Phase 5: Delete stale ACCEPT rules (safe - new rules already active).
    // Each stale rule must be missing for STALE_GRACE_RUNS extra runs first.
    let mut stale: Vec<(Ipv4Addr, u16)> = existing_accept
        .iter()
        .filter(|k| !desired_accept.contains(k))
        .copied()
        .collect();
    stale.sort();
    let prev_stale = load_stale();
    let (to_delete, mut next_stale) = apply_grace(&stale, &prev_stale, STALE_GRACE_RUNS);
    for (k, n) in &next_stale {
        println!("[ddnsfw] Keeping {}:{} for now (missing in DNS {}/{} runs)", k.0, k.1, n, STALE_GRACE_RUNS + 1);
    }

    for (iteration, &(ip, port)) in to_delete.iter().enumerate() {
        if iteration >= MAX_LOOP_ITERATIONS {
            eprintln!("[ddnsfw] WARN: Loop protection triggered in phase 5");
            break;
        }

        print!("[ddnsfw] Removing old ACCEPT {}:{} ... ", ip, port);
        let _ = io::stdout().flush();

        cache.set_deleting(ip, port);

        if fw.delete_accept(ip, port) {
            cache.remove_rule(ip, port);
            println!("OK");
        } else {
            cache.set_idle();
            println!("FAILED (rule remains)");
            // retry on the next run
            next_stale.insert((ip, port), STALE_GRACE_RUNS + 1);
        }
    }
    save_stale(&next_stale);

    // Phase 6: Clean up legacy rules from INPUT chain (v2.x migration)
    fw.cleanup_legacy();

    cache.set_idle();
    println!("[ddnsfw] Sync complete");
    true
}

// ============================================================================
// Installation
// ============================================================================

fn prompt(msg: &str) -> String {
    print!("{}", msg);
    let _ = io::stdout().flush();
    let mut input = String::new();
    // EOF (no terminal / Ctrl-D) must never turn the wizard into an endless loop
    if io::stdin().lock().read_line(&mut input).unwrap_or(0) == 0 {
        exit_err("No input available (stdin closed)");
    }
    input.trim().to_string()
}

fn prompt_yn(msg: &str, default: bool) -> bool {
    let suffix = if default { " [Y/n]: " } else { " [y/N]: " };
    let input = prompt(&format!("{}{}", msg, suffix)).to_lowercase();
    match input.as_str() {
        "y" | "yes" => true,
        "n" | "no" => false,
        _ => default,
    }
}

fn interactive_setup() -> Vec<DdnsEntry> {
    if find_nft().is_none() && find_iptables().is_none() {
        exit_err(
            "Neither nftables nor iptables found!\n\
             Install one first:\n  \
             Ubuntu/Debian: sudo apt install nftables   (or iptables)\n  \
             CentOS/RHEL:   sudo yum install nftables   (or iptables)",
        );
    }

    println!("\n╔════════════════════════════════════════════════════════════╗");
    println!("║         DDNS Firewall Synchronizer - Setup                 ║");
    println!("╚════════════════════════════════════════════════════════════╝\n");

    let mut entries = Vec::new();
    let mut loop_count = 0;

    loop {
        loop_count += 1;
        if loop_count > MAX_ENTRIES {
            println!("Maximum {} entries reached.", MAX_ENTRIES);
            break;
        }

        let port: u16 = loop {
            let s = prompt("SSH Port (e.g., 22): ");
            if let Ok(p) = s.parse() {
                if p > 0 {
                    break p;
                }
            }
            println!("Invalid port, try again.");
        };

        let hostname = loop {
            let s = prompt("DDNS hostname (e.g., home.dyndns.org): ");
            if valid_hostname(&s) {
                break s;
            }
            println!("Invalid hostname, try again.");
        };

        println!("Added: {}:{}", hostname, port);
        entries.push(DdnsEntry { hostname, port });

        if !prompt_yn("\nAdd another entry?", false) {
            break;
        }
    }

    if entries.is_empty() {
        exit_err("At least one entry required");
    }

    println!("\nEntries to configure:");
    for e in &entries {
        println!("  * {}:{}", e.hostname, e.port);
    }

    if !prompt_yn("\nProceed with installation?", true) {
        exit_err("Cancelled");
    }

    entries
}

fn install(entries: Vec<DdnsEntry>) {
    println!("\nInstalling...\n");

    print!("  [1/8] Creating directory... ");
    if fs::create_dir_all(INSTALL_DIR).is_err() {
        exit_err("Failed to create directory");
    }
    // Set directory permissions to 700 (rwx------) - only root can access
    if fs::set_permissions(INSTALL_DIR, fs::Permissions::from_mode(0o700)).is_err() {
        exit_err("Failed to set directory permissions");
    }
    println!("OK");

    print!("  [2/8] Copying binary... ");
    let exe = env::current_exe().unwrap_or_else(|_| exit_err("Cannot get exe path"));
    if exe.to_string_lossy() != BINARY_PATH && fs::copy(&exe, BINARY_PATH).is_err() {
        exit_err("Failed to copy binary");
    }
    // Set binary permissions to 700 (rwx------) - only root can execute
    if fs::set_permissions(BINARY_PATH, fs::Permissions::from_mode(0o700)).is_err() {
        exit_err("Failed to set binary permissions");
    }
    println!("OK");

    print!("  [3/8] Creating config... ");
    let mut config = String::from(
        "# DDNS Firewall Configuration\n\
         # Format: hostname:port\n\n",
    );
    for e in &entries {
        config.push_str(&format!("{}:{}\n", e.hostname, e.port));
    }
    let config_tmp = format!("{}.tmp", CONFIG_PATH);
    let written = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&config_tmp)
        .and_then(|mut f| {
            f.write_all(config.as_bytes())?;
            f.sync_all()
        })
        .and_then(|_| fs::rename(&config_tmp, CONFIG_PATH));
    if written.is_err() {
        exit_err("Failed to write config");
    }
    println!("OK");

    print!("  [4/8] Initializing cache... ");
    let cache = Cache::new();
    cache.save();
    println!("OK");

    print!("  [5/8] Creating lock file... ");
    // Create lock file with 600 permissions
    if OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(LOCK_PATH)
        .is_err()
    {
        exit_err("Failed to create lock file");
    }
    println!("OK");

    print!("  [6/8] Creating systemd service... ");
    let service = r#"[Unit]
Description=DDNS Firewall Synchronizer
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=300
ExecStart=/etc/ddnsfw/run
User=root
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ddnsfw

[Install]
WantedBy=multi-user.target
"#;
    if fs::write(SERVICE_PATH, service).is_err() {
        exit_err("Failed to write service file");
    }
    println!("OK");

    print!("  [7/8] Creating systemd timer... ");
    let timer = r#"[Unit]
Description=DDNS Firewall Synchronizer Timer

[Timer]
OnBootSec=30sec
OnUnitActiveSec=2min
RandomizedDelaySec=10sec
Persistent=true

[Install]
WantedBy=timers.target
"#;
    if fs::write(TIMER_PATH, timer).is_err() {
        exit_err("Failed to write timer file");
    }
    println!("OK");

    print!("  [8/8] Enabling service... ");
    if systemctl(&["daemon-reload"]) && systemctl(&["enable", "ddnsfw.timer"]) && systemctl(&["start", "ddnsfw.timer"]) {
        println!("OK");
    } else {
        println!("FAILED (run: systemctl daemon-reload && systemctl enable --now ddnsfw.timer)");
    }

    println!("\n╔════════════════════════════════════════════════════════════╗");
    println!("║                 Installation Complete!                     ║");
    println!("╚════════════════════════════════════════════════════════════╝");
    println!("\nFiles:");
    println!("  Binary:  {}", BINARY_PATH);
    println!("  Config:  {}", CONFIG_PATH);
    println!("  Cache:   {}", CACHE_PATH);
    println!("  Service: {}", SERVICE_PATH);
    println!("  Timer:   {}", TIMER_PATH);
    println!("\nCommands:");
    println!("  Status:  systemctl status ddnsfw.timer");
    println!("  Logs:    journalctl -u ddnsfw -f");
    println!("  Rules:   nft list table ip ddnsfw   (nftables)");
    println!("           iptables -L DDNS-FW -n     (iptables)");

    println!("\nRunning initial sync...\n");
    let _ = systemctl(&["start", "ddnsfw.service"]);
}

// ============================================================================
// Main
// ============================================================================

fn main() {
    if !is_root() {
        exit_err("Must run as root");
    }

    if is_running_installed() && !Path::new(CONFIG_PATH).exists() {
        // Started by the timer but the config vanished: never fall into the setup wizard
        exit_err("Config file is missing - existing firewall rules left untouched");
    }

    if is_installed() && is_running_installed() {
        if !sync_firewall() {
            std::process::exit(1);
        }
    } else if is_installed() {
        println!("Already installed at {}", BINARY_PATH);
        println!("To reinstall: sudo rm -rf {} {} {}", INSTALL_DIR, SERVICE_PATH, TIMER_PATH);
    } else {
        let entries = interactive_setup();
        install(entries);
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn answer(t: u32, d: &str) -> DnsAnswer {
        DnsAnswer { record_type: t, data: d.to_string() }
    }

    #[test]
    fn hostname_validation() {
        assert!(valid_hostname("home.dyndns.org"));
        assert!(valid_hostname("a_b.example-1.com"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname("a..b"));
        assert!(!valid_hostname(".a.b"));
        assert!(!valid_hostname("-a.b"));
        assert!(!valid_hostname("a b.com"));
        assert!(!valid_hostname("a.com&type=AAAA"));
        assert!(!valid_hostname("a.com/../x"));
        assert!(!valid_hostname(&"a".repeat(64)));
    }

    #[test]
    fn extract_all_a_records_deduped_and_filtered() {
        let resp = DnsResponse {
            status: 0,
            answer: vec![
                answer(5, "cname.example.com."),
                answer(1, "1.2.3.4"),
                answer(1, "5.6.7.8"),
                answer(1, "1.2.3.4"),
                answer(1, "0.0.0.0"),
                answer(1, "127.0.0.1"),
                answer(1, "garbage"),
            ],
        };
        assert_eq!(extract_ips(&resp, "x"), vec![ip("1.2.3.4"), ip("5.6.7.8")]);
    }

    #[test]
    fn extract_caps_ips_per_host() {
        let answers = (1..=40).map(|i| answer(1, &format!("10.0.0.{}", i))).collect();
        let resp = DnsResponse { status: 0, answer: answers };
        assert_eq!(extract_ips(&resp, "x").len(), MAX_IPS_PER_HOST);
    }

    #[test]
    fn config_accepts_trailing_dot_fqdn() {
        let e = parse_config_str("home.dyndns.org.:22\n");
        assert_eq!(e, vec![DdnsEntry { hostname: "home.dyndns.org".into(), port: 22 }]);
        assert!(parse_config_str("..:22\n").is_empty());
    }

    #[test]
    fn config_parsing() {
        let cfg = "# c\n\nhome.dyndns.org:22\n  office.ddns.net : 3306 \nbad line\nx.com:0\nx.com:99999\nbad host.com:22\n";
        let e = parse_config_str(cfg);
        assert_eq!(
            e,
            vec![
                DdnsEntry { hostname: "home.dyndns.org".into(), port: 22 },
                DdnsEntry { hostname: "office.ddns.net".into(), port: 3306 },
            ]
        );
    }

    #[test]
    fn chain_parsing() {
        let out = "-N DDNS-FW\n\
            -A DDNS-FW -i lo -m comment --comment DDNS-LOCAL -j ACCEPT\n\
            -A DDNS-FW -s 1.2.3.4/32 -p tcp -m tcp --dport 22 -m comment --comment DDNS-ACCESS -j ACCEPT\n\
            -A DDNS-FW -s 5.6.7.8/32 -p tcp -m tcp --dport 22 -m comment --comment DDNS-ACCESS -j ACCEPT\n\
            -A DDNS-FW -p tcp -m tcp --dport 22 -m comment --comment DDNS-DROP -j DROP\n\
            -A DDNS-FW -p tcp -m tcp --dport 3306 -m comment --comment DDNS-DROP -j DROP\n";
        let (acc, drops) = parse_chain_rules(out);
        assert_eq!(acc.len(), 2);
        assert!(acc.contains(&(ip("1.2.3.4"), 22)) && acc.contains(&(ip("5.6.7.8"), 22)));
        assert_eq!(drops, [22u16, 3306].into_iter().collect());
    }

    #[test]
    fn cache_ip_port_parsing() {
        assert_eq!(parse_ip_port("1.2.3.4:22"), Some((ip("1.2.3.4"), 22)));
        assert_eq!(parse_ip_port(""), None);
        assert_eq!(parse_ip_port("1.2.3.4"), None);
        assert_eq!(parse_ip_port("x:22"), None);
    }

    // ---- TLS time-tolerance (offline, uses captured certificates) ----

    const LEAF: &[u8] = include_bytes!("../tests/fixtures/dns_google_leaf.der");
    const INTER: &[u8] = include_bytes!("../tests/fixtures/dns_google_inter.der");
    const SELF_SIGNED: &[u8] = include_bytes!("../tests/fixtures/selfsigned.der");

    fn verify_at(
        cert: &[u8],
        inters: &[&[u8]],
        host: &str,
        at: u64,
    ) -> (Result<(), rustls::Error>, bool) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let flag = Arc::new(AtomicBool::new(false));
        let v = TimeTolerantVerifier {
            inner: build_inner_verifier(provider).unwrap(),
            time_error_seen: flag.clone(),
        };
        let inters: Vec<rustls::pki_types::CertificateDer<'_>> =
            inters.iter().map(|d| rustls::pki_types::CertificateDer::from(*d)).collect();
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        let r = rustls::client::danger::ServerCertVerifier::verify_server_cert(
            &v,
            &rustls::pki_types::CertificateDer::from(cert),
            &inters,
            &name,
            &[],
            rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(at)),
        );
        (r.map(|_| ()), flag.load(Ordering::Relaxed))
    }

    #[test]
    fn der_validity_parsing() {
        assert_eq!(cert_validity(LEAF), Some((1793694573, 1800952172)));
    }

    #[test]
    fn tls_valid_clock_needs_no_tolerance() {
        // inside the leaf's validity window
        let (r, flagged) = verify_at(LEAF, &[INTER], "8.8.8.8", 1_796_000_000);
        assert!(r.is_ok(), "{:?}", r);
        assert!(!flagged);
    }

    #[test]
    fn tls_wrong_clock_is_tolerated_for_genuine_cert() {
        // clock far in the future (expired) and far in the past (not yet valid)
        for at in [1_900_000_000u64, 1_600_000_000u64] {
            let (r, flagged) = verify_at(LEAF, &[INTER], "8.8.8.8", at);
            assert!(r.is_ok(), "at {}: {:?}", at, r);
            assert!(flagged);
        }
    }

    #[test]
    fn tls_wrong_clock_never_accepts_forged_cert() {
        // self-signed, evaluated both as "expired" and "not yet valid"
        for at in [1_900_000_000u64, 1_600_000_000u64] {
            let (r, flagged) = verify_at(SELF_SIGNED, &[], "8.8.8.8", at);
            assert!(r.is_err(), "self-signed accepted at {}", at);
            assert!(!flagged);
        }
        // genuine cert presented for a different IP
        let (r, flagged) = verify_at(LEAF, &[INTER], "1.1.1.1", 1_900_000_000);
        assert!(r.is_err());
        assert!(!flagged);
        // genuine leaf without its intermediate
        let (r, _) = verify_at(LEAF, &[], "8.8.8.8", 1_900_000_000);
        assert!(r.is_err());
    }

    #[test]
    fn blank_config_detection() {
        assert!(config_is_blank("# a\n\n  \n"));
        assert!(!config_is_blank(""));
        assert!(!config_is_blank("  \n\n"));
        assert!(!config_is_blank("# a\nhost.com:22\n"));
        assert!(!config_is_blank("garbage\n"));
    }

    // ---- Multi-IP planning ----

    fn entry(h: &str, p: u16) -> DdnsEntry {
        DdnsEntry { hostname: h.into(), port: p }
    }

    fn set(v: &[(&str, u16)]) -> HashSet<(Ipv4Addr, u16)> {
        v.iter().map(|(a, p)| (ip(a), *p)).collect()
    }

    fn dns(map: &[(&str, &[&str])]) -> impl FnMut(&str) -> Option<Vec<Ipv4Addr>> {
        let m: Vec<(String, Vec<Ipv4Addr>)> = map
            .iter()
            .map(|(h, v)| (h.to_string(), v.iter().map(|a| ip(a)).collect()))
            .collect();
        move |h: &str| m.iter().find(|(k, _)| k == h).map(|(_, v)| v.clone())
    }

    #[test]
    fn plan_multi_ip_host_authorizes_all() {
        let r = plan_accepts(
            &[entry("a.com", 22)],
            &HashSet::new(),
            dns(&[("a.com", &["1.1.1.1", "2.2.2.2", "3.3.3.3"])]),
            |_, _| false,
        );
        assert_eq!(r.desired_accept, set(&[("1.1.1.1", 22), ("2.2.2.2", 22), ("3.3.3.3", 22)]));
        assert_eq!(r.rules_to_add.len(), 3);
    }

    #[test]
    fn plan_only_new_ips_are_added_and_stale_ones_dropped_from_desired() {
        // 1.1.1.1 exists, 9.9.9.9 is stale (no longer returned), 2.2.2.2 is new
        let existing = set(&[("1.1.1.1", 22), ("9.9.9.9", 22)]);
        let r = plan_accepts(
            &[entry("a.com", 22)],
            &existing,
            dns(&[("a.com", &["1.1.1.1", "2.2.2.2"])]),
            |_, _| false,
        );
        assert_eq!(r.rules_to_add, vec![(ip("2.2.2.2"), 22)]);
        assert!(!r.desired_accept.contains(&(ip("9.9.9.9"), 22)));
        assert!(r.desired_accept.contains(&(ip("1.1.1.1"), 22)));
    }

    #[test]
    fn plan_two_hosts_sharing_an_ip_and_port_add_it_once() {
        let r = plan_accepts(
            &[entry("a.com", 22), entry("b.com", 22)],
            &HashSet::new(),
            dns(&[("a.com", &["1.1.1.1", "2.2.2.2"]), ("b.com", &["2.2.2.2", "3.3.3.3"])]),
            |_, _| false,
        );
        assert_eq!(r.rules_to_add.len(), 3);
        assert_eq!(r.desired_accept.len(), 3);
    }

    #[test]
    fn plan_same_ip_on_different_ports_are_separate_rules() {
        let r = plan_accepts(
            &[entry("a.com", 22), entry("a.com", 3306)],
            &HashSet::new(),
            dns(&[("a.com", &["1.1.1.1", "2.2.2.2"])]),
            |_, _| false,
        );
        assert_eq!(r.desired_accept.len(), 4);
        assert_eq!(r.desired_ports, [22u16, 3306].into_iter().collect());
    }

    #[test]
    fn plan_dns_failure_keeps_all_existing_rules_of_that_port_only() {
        let existing = set(&[("1.1.1.1", 22), ("2.2.2.2", 22), ("5.5.5.5", 3306)]);
        let r = plan_accepts(
            &[entry("down.com", 22), entry("up.com", 3306)],
            &existing,
            dns(&[("up.com", &["5.5.5.5"])]),
            |_, _| false,
        );
        assert_eq!(r.desired_accept, existing);
        assert!(r.rules_to_add.is_empty());
    }

    #[test]
    fn plan_partial_failure_does_not_remove_working_hosts_ips() {
        // a.com fails, b.com works on the same port: a.com's old IPs must survive
        let existing = set(&[("1.1.1.1", 22), ("2.2.2.2", 22)]);
        let r = plan_accepts(
            &[entry("a.com", 22), entry("b.com", 22)],
            &existing,
            dns(&[("b.com", &["2.2.2.2", "4.4.4.4"])]),
            |_, _| false,
        );
        assert!(r.desired_accept.contains(&(ip("1.1.1.1"), 22)));
        assert!(r.desired_accept.contains(&(ip("2.2.2.2"), 22)));
        assert_eq!(r.rules_to_add, vec![(ip("4.4.4.4"), 22)]);
    }

    #[test]
    fn plan_rule_cap_is_respected() {
        let ips: Vec<String> = (0..16).map(|i| format!("10.0.0.{}", i + 1)).collect();
        let refs: Vec<&str> = ips.iter().map(|s| s.as_str()).collect();
        let entries: Vec<DdnsEntry> = (0..10).map(|i| entry(&format!("h{}.com", i), 1000 + i as u16)).collect();
        let table: Vec<(String, Vec<&str>)> = entries.iter().map(|e| (e.hostname.clone(), refs.clone())).collect();
        let r = plan_accepts(
            &entries,
            &HashSet::new(),
            |h| table.iter().find(|(k, _)| k == h).map(|(_, v)| v.iter().map(|a| ip(a)).collect()),
            |_, _| false,
        );
        assert_eq!(r.desired_accept.len(), MAX_RULES);
        assert_eq!(r.rules_to_add.len(), MAX_RULES);
    }

    #[test]
    fn plan_existing_check_by_firewall_prevents_duplicate_add() {
        let r = plan_accepts(
            &[entry("a.com", 22)],
            &HashSet::new(),
            dns(&[("a.com", &["1.1.1.1"])]),
            |_, _| true,
        );
        assert!(r.rules_to_add.is_empty());
        assert!(r.desired_accept.contains(&(ip("1.1.1.1"), 22)));
    }

    #[test]
    fn extract_is_deterministic_regardless_of_answer_order() {
        let mk = |order: Vec<u8>| DnsResponse {
            status: 0,
            answer: order.into_iter().map(|i| answer(1, &format!("10.0.0.{}", i))).collect(),
        };
        let fwd = extract_ips(&mk((1..=30).collect()), "x");
        let rev = extract_ips(&mk((1..=30).rev().collect()), "x");
        assert_eq!(fwd, rev);
        assert_eq!(fwd.len(), MAX_IPS_PER_HOST);
    }

    #[test]
    fn plan_cap_never_evicts_existing_ip() {
        // 100 rules exist on other ports; host returns 3 IPs, one of them already authorized
        let mut existing: HashSet<(Ipv4Addr, u16)> = (1..=99).map(|i| (ip(&format!("172.16.0.{}", i)), 80)).collect();
        existing.insert((ip("9.9.9.9"), 22));
        let r = plan_accepts(
            &[entry("hold80.com", 80), entry("a.com", 22)],
            &existing,
            dns(&[("hold80.com", &[]), ("a.com", &["1.1.1.1", "2.2.2.2", "9.9.9.9"])]),
            |_, _| false,
        );
        assert!(r.desired_accept.contains(&(ip("9.9.9.9"), 22)));
        assert!(r.desired_accept.len() <= MAX_RULES);
    }

    #[test]
    fn grace_deletes_only_after_consecutive_misses() {
        let k = (ip("1.1.1.1"), 22);
        let mut prev = HashMap::new();
        for run in 1..=STALE_GRACE_RUNS {
            let (del, next) = apply_grace(&[k], &prev, STALE_GRACE_RUNS);
            assert!(del.is_empty(), "run {}", run);
            assert_eq!(next.get(&k), Some(&run));
            prev = next;
        }
        let (del, next) = apply_grace(&[k], &prev, STALE_GRACE_RUNS);
        assert_eq!(del, vec![k]);
        assert!(next.is_empty());
    }

    #[test]
    fn grace_counter_resets_when_ip_returns() {
        let k = (ip("1.1.1.1"), 22);
        let mut prev = HashMap::new();
        prev.insert(k, 2);
        // IP is back in DNS -> not stale -> counter disappears
        let (del, next) = apply_grace(&[], &prev, STALE_GRACE_RUNS);
        assert!(del.is_empty() && next.is_empty());
        // misses again later: starts from 1
        let (_, next) = apply_grace(&[k], &next, STALE_GRACE_RUNS);
        assert_eq!(next.get(&k), Some(&1));
    }

    // ---- Backend selection / nftables ----

    #[test]
    fn backend_selection() {
        use Choice::*;
        let never = || -> bool { panic!("probe must not run") };
        // nothing available
        assert_eq!(choose_backend(false, false, false, false, never), None);
        // only one available
        assert_eq!(choose_backend(false, true, false, false, never), Some(Iptables));
        assert_eq!(choose_backend(true, false, true, false, never), Some(Nft));
        // fresh host, both available: nft when the probe works, iptables otherwise
        assert_eq!(choose_backend(true, true, false, false, || true), Some(Nft));
        assert_eq!(choose_backend(true, true, false, false, || false), Some(Iptables));
        assert_eq!(choose_backend(true, false, false, false, || false), None);
        // existing iptables install never switches on its own
        assert_eq!(choose_backend(true, true, false, true, never), Some(Iptables));
        // existing nft install stays on nft even if the probe would fail
        assert_eq!(choose_backend(true, true, true, false, never), Some(Nft));
        assert_eq!(choose_backend(true, true, true, true, never), Some(Nft));
    }

    #[test]
    fn default_deny_detection() {
        // nft
        assert!(nft_default_deny("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"));
        assert!(!nft_default_deny("\t\ttype filter hook input priority filter; policy accept;\n\t\ttype filter hook forward priority filter; policy drop;\n"));
        // iptables
        assert!(iptables_default_deny("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n"));
        assert!(iptables_default_deny("-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"));
        assert!(iptables_default_deny("-P INPUT ACCEPT\n-A INPUT -j DROP\n"));
        assert!(!iptables_default_deny("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j DROP\n-A INPUT -i lo -j ACCEPT\n"));
    }

    #[test]
    fn backend_override_parsing() {
        assert_eq!(parse_backend_override("iptables\n"), Some(Choice::Iptables));
        assert_eq!(parse_backend_override(" NFTables "), Some(Choice::Nft));
        assert_eq!(parse_backend_override("nft"), Some(Choice::Nft));
        assert_eq!(parse_backend_override("auto"), None);
        assert_eq!(parse_backend_override(""), None);
    }

    #[test]
    fn firewalld_counts_as_default_deny() {
        assert!(nft_default_deny("table inet firewalld {\n\tchain filter_INPUT {\n"));
        assert!(!nft_default_deny("table ip ddnsfw {\n\tchain input {\n"));
    }

    const NFT_SAMPLE: &str = "table ip ddnsfw {\n\
\tchain input { # handle 1\n\
\t\ttype filter hook input priority -10; policy accept;\n\
\t\tip saddr 5.6.7.8 tcp dport 22 accept comment \"DDNS-ACCESS\" # handle 7\n\
\t\tip saddr 1.2.3.4 tcp dport 22 accept comment \"DDNS-ACCESS\" # handle 5\n\
\t\tiifname \"lo\" accept comment \"DDNS-LOCAL\" # handle 2\n\
\t\ttcp dport 22 drop comment \"DDNS-DROP\" # handle 4\n\
\t\ttcp dport 3306 drop comment \"DDNS-DROP\" # handle 9\n\
\t\tip saddr 9.9.9.9 tcp dport 80 accept comment \"other\" # handle 11\n\
\t\tip saddr 9.9.9.9 tcp dport 80 accept # handle 12\n\
\t}\n}\n";

    #[test]
    fn nft_output_parsing() {
        let rules = parse_nft_rules(NFT_SAMPLE);
        assert_eq!(
            rules,
            vec![
                NftRule { kind: NftKind::Accept(ip("5.6.7.8"), 22), handle: 7 },
                NftRule { kind: NftKind::Accept(ip("1.2.3.4"), 22), handle: 5 },
                NftRule { kind: NftKind::Local, handle: 2 },
                NftRule { kind: NftKind::Drop(22), handle: 4 },
                NftRule { kind: NftKind::Drop(3306), handle: 9 },
            ]
        );
        // /32 notation and missing handle lines are tolerated / ignored
        let odd = "ip saddr 1.2.3.4/32 tcp dport 22 accept comment \"DDNS-ACCESS\" # handle 3\n\
                   ip saddr 1.2.3.4 tcp dport 22 accept comment \"DDNS-ACCESS\"\n";
        assert_eq!(parse_nft_rules(odd).len(), 1);
    }

    #[test]
    fn nft_scripts() {
        assert_eq!(
            nft_accept_script(ip("1.2.3.4"), 22),
            "insert rule ip ddnsfw input ip saddr 1.2.3.4 tcp dport 22 accept comment \"DDNS-ACCESS\"\n"
        );
        assert_eq!(
            nft_drop_script(3306),
            "add rule ip ddnsfw input tcp dport 3306 drop comment \"DDNS-DROP\"\n"
        );
        assert_eq!(
            nft_local_script(),
            "insert rule ip ddnsfw input iifname \"lo\" accept comment \"DDNS-LOCAL\"\n"
        );
        assert_eq!(
            nft_delete_script(&[5, 7]),
            "delete rule ip ddnsfw input handle 5\ndelete rule ip ddnsfw input handle 7\n"
        );
        let setup = nft_setup_script();
        assert!(setup.contains("add table ip ddnsfw"));
        assert!(setup.contains("type filter hook input priority -10; policy accept;"));
    }

    /// Live check: certificates are verified and A records resolve. Run with `--ignored`.
    #[test]
    #[ignore]
    fn live_doh_resolves_with_verified_tls() {
        let agent = DnsClient::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        let ips = resolve_dns(&agent, "google.com", deadline).expect("resolve failed");
        assert!(!agent.lenient_first.load(Ordering::Relaxed), "clock is fine: strict TLS must be used");
        assert!(!ips.is_empty());
        println!("google.com -> {:?}", ips);
        assert!(resolve_dns(&agent, "nonexistent-zzz-12345.invalid", deadline).is_none());
    }

    /// Live check of the wrong-clock fallback using public badssl.com test hosts.
    #[test]
    #[ignore]
    fn live_lenient_tls_only_tolerates_time_errors() {
        let strict = build_strict_agent();
        let lenient = build_lenient_agent(Arc::new(AtomicBool::new(false))).expect("lenient agent");
        let get = |a: &ureq::Agent, u: &str| a.get(u).call().is_ok();

        // expired certificate: strict rejects, lenient accepts (time error only)
        assert!(!get(&strict, "https://expired.badssl.com/"));
        assert!(get(&lenient, "https://expired.badssl.com/"));
        // not a time problem: both must reject
        assert!(!get(&lenient, "https://untrusted-root.badssl.com/"));
        assert!(!get(&lenient, "https://self-signed.badssl.com/"));
        assert!(!get(&lenient, "https://wrong.host.badssl.com/"));
        // valid cert works on both
        assert!(get(&strict, "https://example.com/"));
        assert!(get(&lenient, "https://example.com/"));
    }
}
