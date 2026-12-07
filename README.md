# DDNS-FW

Dynamic DNS Firewall Synchronizer - Production-grade iptables manager for Linux servers.

Automatically updates firewall rules based on dynamic DNS hostnames. Designed for critical infrastructure with zero-downtime guarantees.

## Features

- **Per-Port DROP Protection** - Each managed port is locked down: only DDNS-resolved IPs allowed, all others blocked
- **nftables First, iptables Fallback** - Uses native nftables (own table `ip ddnsfw`) when it is usable, otherwise the iptables `DDNS-FW` chain. Never touches other ports or rules
- **Dedicated Chain Architecture** - Own chain/table only, other firewall rules are never modified
- **Local Traffic Safe** - Loopback traffic is always accepted, so local services keep reaching managed ports
- **Zero Access Lockout** - New rules added before old ones removed, DROP never added without ACCEPT
- **Cross-Platform Static Binaries** - x86_64, ARM64, ARMv7, i686 with no runtime dependencies
- **Crash Recovery** - Atomic state cache with automatic recovery on restart
- **DNS Cache Bypass** - Uses Google DNS-over-HTTPS (8.8.8.8, fallback 8.8.4.4) by IP address: no local resolver, no NTP dependency
- **Verified TLS with Wrong-Clock Fallback** - Certificates are fully verified. If the system clock is wrong (e.g. right after boot, before NTP can resolve), the certificate is re-verified as of its own validity period: chain, name and signatures are still enforced, only the time check is relaxed
- **Minimal Resource Usage** - Under 2MB binary, 2-3MB RAM during execution
- **Multi-IP Hostnames** - Every A record of a hostname is authorized (round-robin / multi-homed DDNS), up to 16 per host
- **Multi-Entry Support** - Multiple DDNS hostnames per port, unlimited ports per configuration
- **Idempotent Execution** - Unchanged IPs trigger zero operations
- **Concurrent Execution Protection** - Kernel-level file locking (flock)
- **Strict Permission Model** - All files restricted to root (700/600)
- **Automatic Migration** - Seamless upgrade from v2.2.x (legacy INPUT rules cleaned up automatically)

## Supported Architectures

| Architecture | Binary | Size | Target Systems |
|-------------|--------|------|----------------|
| x86_64 | `ddnsfw-v2.5.0-linux-x86_64` | ~1.9 MB | Most servers, VPS, cloud instances |
| ARM64 | `ddnsfw-v2.5.0-linux-aarch64` | ~1.6 MB | AWS Graviton, Oracle ARM, Apple Silicon VMs |
| ARMv7 | `ddnsfw-v2.5.0-linux-armv7` | ~1.3 MB | Raspberry Pi, embedded systems |
| i686 | `ddnsfw-v2.5.0-linux-i686` | ~1.5 MB | Legacy 32-bit systems |

All binaries are statically linked (musl libc) with zero external dependencies.

## Installation

Every release is built and published automatically by GitHub Actions: see the
[Releases](https://github.com/NDO4ME/DDNS-FW/releases) page. Each release contains the four
binaries plus a `SHA256SUMS` file. `ddnsfw-linux-<arch>` always points to the latest version,
`ddnsfw-v<version>-linux-<arch>` to that exact version.

### Quick Install (x86_64)

```bash
wget -q https://github.com/NDO4ME/DDNS-FW/releases/latest/download/ddnsfw-linux-x86_64 -O ddnsfw
chmod +x ddnsfw
sudo ./ddnsfw
```

### Update (x86_64)

```bash
t=$(mktemp) && curl -fsSL https://github.com/NDO4ME/DDNS-FW/releases/latest/download/ddnsfw-linux-x86_64 -o "$t" && install -m 700 "$t" /etc/ddnsfw/run && rm -f "$t" && systemctl restart ddnsfw.timer && systemctl start ddnsfw.service
```

The interactive installer will prompt for DDNS hostnames and ports, then configure systemd automatically.

## Configuration

Configuration file: `/etc/ddnsfw/conf.conf`

```
# Format: hostname:port
home.dyndns.org:22
office.ddns.net:22
database.ddns.net:3306
redis.ddns.net:6379
```

### Team Access Example

```
# SSH Access - Development Team
alice.ddns.net:22
bob.ddns.net:22
charlie.ddns.net:22

# Database Access - DBA Only
alice.ddns.net:3306
alice.ddns.net:5432
```

Multiple entries resolving to the same IP are automatically deduplicated.

## Operation

### Chain Architecture

Traffic flow: `INPUT → DDNS-FW chain → per-port verdict`

```
Chain DDNS-FW:
  ACCEPT -s 1.2.3.4/32 --dport 22    (authorized IP)
  ACCEPT -s 5.6.7.8/32 --dport 22    (another authorized IP)
  ACCEPT -s 9.10.11.12/32 --dport 3306
  DROP   --dport 22                   (block everyone else on port 22)
  DROP   --dport 3306                 (block everyone else on port 3306)
```

Ports NOT in config are completely unaffected - traffic passes through normally.

### Backend Selection

| Situation | Backend |
|-----------|---------|
| iptables already holds DDNS-FW rules (existing install) | iptables (never switches on its own) |
| nft table `ip ddnsfw` already exists | nftables |
| Both hold DDNS-FW rules | **Refuses to run** (error, exit 1) until one side is removed |
| Fresh host, `nft` works, no default-deny firewall (ufw/firewalld/`policy drop`) | nftables |
| iptables present but its state cannot be read (and no nft table) | **Refuses to run**, existing rules untouched |
| Fresh host, `nft` works but a default-deny firewall is active, iptables available | iptables |
| Otherwise | iptables |

The choice can be forced with `/etc/ddnsfw/backend` containing `iptables` or `nftables` (default `auto`). A forced backend never overrides one that still holds DDNS-FW rules. Forcing `nftables` is also the way out when iptables is installed but unreadable on a pure-nft host.

Existing installs stay on their backend so that old rules can never keep enforcing stale IPs.
To move an existing iptables install to nftables, run the removal commands for the iptables chain
(`iptables -D INPUT -j DDNS-FW ...; iptables -F DDNS-FW; iptables -X DDNS-FW`), then `sudo /etc/ddnsfw/run`.

**nftables note:** an nft `accept` only ends evaluation of the `ddnsfw` chain. It cannot open a port
that another firewall (ufw, firewalld, a default-drop policy) closes, whereas the iptables backend
inserts its ACCEPT at INPUT position 1. On hosts where ddnsfw must *open* ports, keep the iptables backend.

### Sync Algorithm (6-Phase)

1. Resolve all DDNS hostnames to IPv4 addresses (no iptables changes)
2. Add new ACCEPT rules for resolved IPs
3. Add DROP rules for managed ports (only if ACCEPT exists - lockout protection)
4. Remove stale DROP rules (ports removed from config)
5. Remove stale ACCEPT rules
6. Clean up legacy v2.2.x rules from INPUT chain

### Safety Guarantees

| Scenario | Behavior |
|----------|----------|
| DNS resolution failure | Existing rules preserved, DROP stays if ACCEPT exists |
| DNS fails on first run | No DROP added (prevents lockout) |
| All DNS fails, no ACCEPT | DROP removed automatically (safety) |
| iptables command failure | Existing rules preserved |
| Round-robin DNS returns only some of the IPs | An IP is removed only after it was missing for 3 consecutive runs (~6 min) |
| Host has >16 A records | The same 16 (lowest) addresses are used every run, already-authorized IPs are never evicted |
| ACCEPT could not be added | DROP is not added for that port (no lockout) |
| Wrong system clock | DNS keeps working (time-tolerant TLS verification) |
| Config emptied on purpose | `DDNS-FW` chain and all restrictions removed |
| Config unreadable / only invalid lines | Existing rules left untouched |
| Process crash during sync | Automatic recovery via state cache |
| Unchanged IP address | Zero iptables operations |
| Concurrent execution attempt | Second instance waits or exits |
| System reboot | Rules restored on first sync |
| Upgrade from v2.2.x | Legacy INPUT rules migrated automatically |

## Security Model

### File Permissions

| Path | Mode | Access |
|------|------|--------|
| `/etc/ddnsfw/` | 700 | Root only |
| `/etc/ddnsfw/run` | 700 | Root execute |
| `/etc/ddnsfw/conf.conf` | 600 | Root read/write |
| `/etc/ddnsfw/service.cache` | 600 | Root read/write |
| `/etc/ddnsfw/.lock` | 600 | Root only |
| `/etc/ddnsfw/stale.cache` | 600 | Root read/write |

Non-root users have no access to configuration, cache, or binary.

### Resource Limits

| Parameter | Limit | Purpose |
|-----------|-------|---------|
| Config entries | 100 | Memory bounds |
| iptables rules | 100 | Rule explosion prevention |
| Loop iterations | 200 | Infinite loop protection |
| DNS timeout | 10 sec per request, 90 sec per run | Hang prevention |
| IPs per hostname | 16 | Rule explosion prevention |
| Lock timeout | 30 sec | Deadlock prevention |

## Installed Components

| File | Description |
|------|-------------|
| `/etc/ddnsfw/run` | Executable binary |
| `/etc/ddnsfw/conf.conf` | DDNS configuration |
| `/etc/ddnsfw/service.cache` | Crash recovery state |
| `/etc/ddnsfw/.lock` | Execution lock file |
| `/etc/ddnsfw/stale.cache` | Missing-IP counters (removal grace) |
| `/etc/systemd/system/ddnsfw.service` | Oneshot service unit |
| `/etc/systemd/system/ddnsfw.timer` | 2-minute interval timer |

## Management Commands

```bash
# Service status
systemctl status ddnsfw.timer

# Real-time logs
journalctl -u ddnsfw -f

# Current firewall rules
nft list table ip ddnsfw      # nftables backend
iptables -L DDNS-FW -n        # iptables backend

# Manual synchronization
sudo /etc/ddnsfw/run

# Complete removal
sudo systemctl stop ddnsfw.timer
sudo systemctl disable ddnsfw.timer
# Remove firewall chain (restores access to managed ports)
sudo nft delete table ip ddnsfw 2>/dev/null
sudo iptables -D INPUT -j DDNS-FW -m comment --comment DDNS-JUMP 2>/dev/null
sudo iptables -F DDNS-FW 2>/dev/null && sudo iptables -X DDNS-FW 2>/dev/null
sudo rm -rf /etc/ddnsfw /etc/systemd/system/ddnsfw.*
sudo systemctl daemon-reload
```

## Building from Source

```bash
git clone https://github.com/NDO4ME/DDNS-FW.git
cd DDNS-FW

# Install Rust toolchain
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Add cross-compilation targets
rustup target add x86_64-unknown-linux-musl
rustup target add aarch64-unknown-linux-musl
rustup target add armv7-unknown-linux-musleabihf
rustup target add i686-unknown-linux-musl

# Build for current architecture
cargo build --release --target x86_64-unknown-linux-musl

# Build all architectures
./build.sh

# Output binaries in dist/
```

Cross-compilation requires appropriate linkers (gcc-aarch64-linux-gnu, etc.).

## Known Limitations

- **IPv4 and TCP only.** A managed port stays reachable over IPv6 if the server has a public IPv6 address; protect it separately (e.g. `ip6tables`/`nft` rule or disable IPv6 for that service).
- **Rules are not persistent.** They are created by the first sync after boot (30 s after boot plus DNS time) and recreated within 2 minutes if something flushes them (`nft flush ruleset`, firewall reloads). Ports are unfiltered in between.
- Existing connections from a removed IP stay open until closed (the chain has no connection-tracking rule by design).

## System Requirements

- Linux kernel 2.6.32 or later
- nftables (`nft`, 0.9+) **or** iptables with comment module
- systemd (for automatic synchronization)
- Root privileges

## Compatibility

Tested distributions:

- Ubuntu 14.04, 16.04, 18.04, 20.04, 22.04, 24.04
- Debian 8, 9, 10, 11, 12
- CentOS 6, 7, 8, 9
- RHEL 6, 7, 8, 9
- Alpine Linux 3.x
- Fedora 30+
- Arch Linux
- Rocky Linux 8, 9
- AlmaLinux 8, 9

Control panel compatibility: Plesk, cPanel, DirectAdmin, Virtualmin.

## Releasing

Releases are fully automatic:

1. Bump `version` in `Cargo.toml` and add a `## <version>` section to `CHANGELOG.md`
2. Push to `main`

The `Release` workflow runs the tests, builds the static binaries for all four architectures,
creates the tag `v<version>` and publishes the GitHub release with the changelog section as notes.
If the tag already exists nothing is released, so ordinary pushes are safe.

## License

MIT License. See [LICENSE](LICENSE) for details.
