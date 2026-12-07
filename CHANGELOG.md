# Changelog

## 2.5.0

### Fixed
- If the config file disappears, the timer-run binary exits with an error instead of falling into the interactive setup (which looped forever without a terminal). Closed stdin now aborts the wizard.
- Config is written atomically (temporary file, fsync, rename) so a partially written file can never be read.
- nftables crash recovery checks the live ruleset before re-adding a rule (no duplicate rules).
- Removal-grace counter can no longer overflow; teardown also deletes `stale.cache`.

### Security
- DNS-over-HTTPS responses are read with a 64 KiB limit.
- `systemctl` is called by absolute path and its result is checked; installation reports failures instead of printing OK.

### Documentation
- Added a *Known Limitations* section (IPv4/TCP only, rules not persistent across flushes, existing connections).


## 2.4.2

### Security
- Updated `serde_json` to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).

### Changed
- Removed the CI and Dependabot workflows; only the automated `Release` workflow remains.

## 2.4.1

### Fixed
- Backend selection refuses to run (rules untouched) when iptables is installed but its state cannot be read, instead of falling through to nftables next to stale iptables DROP rules.
- firewalld is detected as a default-deny firewall, so fresh hosts using it keep the iptables backend.
- Update command downloads to a temporary file with `curl -f` and installs it only on success; a failed download can no longer overwrite the binary.
- Release workflow: distinguishes "tag does not exist" from API errors and only ever replaces a leftover *draft* release, never a published one.

### Added
- Optional `/etc/ddnsfw/backend` file (`iptables`, `nftables` or `auto`) to force the firewall backend.

## 2.4.0

### Added
- **Multiple IPs per hostname:** every A record of a DDNS hostname is authorized (up to 16 per host, 100 rules total). The same addresses are chosen on every run and already-authorized IPs are never evicted by the rule cap.
- **nftables backend:** native nftables (own table `ip ddnsfw`) is used when it works; iptables remains the fallback. Existing iptables installs never switch on their own, a default-deny firewall keeps iptables, and running with both backends populated is refused.
- **Loopback accept rule:** local traffic is never dropped by the per-port DROP rules.
- **Removal grace:** an IP is removed only after it was missing from DNS for 3 consecutive runs, so round-robin answers cannot make rules flap.
- Automated `Release` GitHub Actions workflow and unit tests.

### Changed
- **TLS certificates are now verified** (bundled web PKI roots). If the system clock is wrong (e.g. right after boot, before NTP can work), the certificate is re-verified as of its own validity period, so chain, name and signature checks still apply.
- DNS queries go to 8.8.8.8 with 8.8.4.4 as fallback, with a 90 second budget per run.
- Rule cleanup order: stale DROP rules are removed before stale ACCEPT rules.
- A failed ACCEPT insertion never leads to a DROP rule (lockout protection).
- An emptied config (containing at least one comment line) removes all restrictions; an unreadable or zero-byte config leaves existing rules untouched.
- Hostnames are validated strictly; a trailing dot is accepted.
- iptables is invoked with `-w 5` where supported, and hard failures exit with status 1.

### Security
- Updated `rustls-webpki`, `webpki-roots` and `url` (RUSTSEC-2026-0049, -0104, -0381, -0382, -0592 and others).

## 2.3.1
- Google DNS-over-HTTPS API integration.

## 2.3.0
- Per-port DROP with dedicated `DDNS-FW` chain architecture.

## 2.2.1
- Initial release.
