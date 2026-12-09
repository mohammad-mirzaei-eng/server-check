# Server Check (`server-check`)

A lightweight, zero-dependency Bash auditing and snapshot toolkit for Linux servers. It collects hardware specifications, network configurations, firewall rules, active `systemd` services, installed packages/binaries, and key service configurations into a clean, reproducible report.

Designed for rapid diagnostics, cross-node comparisons (e.g., relay/edge pairs), and server migration preparation.

---

## Features

- **System & Hardware Inventory:** OS release details, kernel architecture, CPU model/cores, RAM/Swap utilization, and disk mount points.
- **Network, Routing & Firewall Audit:** Interface IP assignments, default/policy routing tables, listening TCP/UDP sockets (`ss -tulnp`), `ufw` status, `iptables` rules, and critical kernel `sysctl` parameters (BBR, IP forwarding, swappiness).
- **Service & Runtime Visibility:** Running and enabled `systemd` services, manually installed `apt` packages, Docker containers/images, and version checks for common proxy/web/system binaries (`x-ui`, `xray`, `backhaul`, `gost`, `nginx`, `caddy`, `haproxy`, `fail2ban`, etc.).
- **Configuration & Script Snapshots:** Collects relevant configuration files and custom watchdog scripts with automatic secret redaction (`--mask` / `--hide-secrets`) or raw output (`--full`).
- **Flexible Output Modes:** Stream directly to terminal (`--stdout`), save to a timestamped file (`--file`), or do both simultaneously (`--both`).

---

## Requirements

- **OS:** Linux (tested on Ubuntu / Debian-based distributions)
- **Shell:** `bash`
- **Privileges:** `root` or `sudo` (required to inspect full socket process mappings, firewall rules, and protected configuration files)
- **Standard Tools:** `ip`, `ss`, `systemctl`, `sysctl`, `awk`, `sed`, `grep`, `file`, `stat`

---

## Quick Start

```bash
# 1. Clone the repository
git clone [https://github.com/mohammad-mirzaei-eng/server-check.git](https://github.com/mohammad-mirzaei-eng/server-check.git) /opt/server-check
cd /opt/server-check

# 2. Make the script executable
chmod +x *.sh

# 3. Run an audit (prints masked report to terminal)
sudo ./server-audit.sh --role edge --stdout --hide-secrets
