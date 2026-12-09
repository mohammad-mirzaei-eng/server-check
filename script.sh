#!/usr/bin/env bash
# server-audit.sh v2.0
# Read-only snapshot of a server for migration planning.
# It never changes the system and never sends anything over the network.
set -u
umask 077
export LC_ALL=C

SCRIPT_VERSION="2.0"
ROLE="unknown"
OUTPUT_MODE="file"      # file | stdout | both
SECRET_MODE="mask"      # mask | full
OUT_PATH=""
DO_BUNDLE=0
BUNDLE_PATH=""
WITH_CERTS=0
SHOW_LOGS=1
MAX_FILE_BYTES=262144   # text files above this are listed but not printed

usage() {
  cat << 'USAGE'
Usage: server-audit.sh [OPTIONS]

Report options:
  --role <iran|germany|name>   Role label for this server (default: unknown)
  --stdout                     Print the report to the terminal only
  --file [path]                Save the report to a file (default mode)
  --both [path]                Print to terminal AND save to a file
  --mask, --hide-secrets       Mask secrets in the report (default)
  --full                       Do NOT mask secrets (keep the report private!)
  --no-logs                    Skip the recent-journal section for services

Migration bundle (secrets are NOT masked inside it, keep it private):
  --bundle [path]              Also create a tar.gz with the real config files,
                               scripts, systemd units and a safe copy of the
                               x-ui database. Never share this file.
  --with-certs                 Add certificates/private keys to the bundle
                               (/etc/letsencrypt, /root/.acme.sh, /root/cert, ...)

  -h, --help                   Show this help

Examples:
  server-audit.sh --role iran --file                  # masked report, safe to share
  server-audit.sh --role germany --file --bundle      # report + real-config bundle
  server-audit.sh --role iran --stdout --no-logs
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --role)         ROLE="${2:-unknown}"; shift 2 || shift ;;
    --role=*)       ROLE="${1#*=}"; shift ;;
    --stdout)       OUTPUT_MODE="stdout"; shift ;;
    --file)
      OUTPUT_MODE="file"
      if [ -n "${2:-}" ] && [[ "${2:-}" != --* ]]; then OUT_PATH="$2"; shift 2; else shift; fi ;;
    --file=*)       OUTPUT_MODE="file"; OUT_PATH="${1#*=}"; shift ;;
    --both)
      OUTPUT_MODE="both"
      if [ -n "${2:-}" ] && [[ "${2:-}" != --* ]]; then OUT_PATH="$2"; shift 2; else shift; fi ;;
    --both=*)       OUTPUT_MODE="both"; OUT_PATH="${1#*=}"; shift ;;
    --full)         SECRET_MODE="full"; shift ;;
    --mask|--hide-secrets) SECRET_MODE="mask"; shift ;;
    --no-logs)      SHOW_LOGS=0; shift ;;
    --bundle)
      DO_BUNDLE=1
      if [ -n "${2:-}" ] && [[ "${2:-}" != --* ]]; then BUNDLE_PATH="$2"; shift 2; else shift; fi ;;
    --bundle=*)     DO_BUNDLE=1; BUNDLE_PATH="${1#*=}"; shift ;;
    --with-certs)   WITH_CERTS=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

HOST_NAME="$(hostname -s 2>/dev/null || hostname)"
TS="$(date +%F_%H-%M-%S)"
[ -n "$OUT_PATH" ] || OUT_PATH="/root/server-snapshot-${ROLE}-${HOST_NAME}-${TS}.txt"

MANIFEST_TSV="$(mktemp /tmp/audit_manifest.XXXXXX)"
BUNDLE_LIST="$(mktemp /tmp/audit_bundle.XXXXXX)"
SVC_LIST="$(mktemp /tmp/audit_svc.XXXXXX)"
STAGE=""
cleanup() { rm -f "$MANIFEST_TSV" "$BUNDLE_LIST" "$BUNDLE_LIST.keys" "$SVC_LIST"; [ -n "$STAGE" ] && rm -rf "$STAGE"; }
trap cleanup EXIT

declare -A SEEN
SELF="$(readlink -f -- "$0" 2>/dev/null)"

# ---------------------------------------------------------------- helpers
have() { command -v "$1" >/dev/null 2>&1; }

section() {
  echo ""
  echo "======================================================================"
  echo "### $1"
  echo "======================================================================"
}

# run <cmd...>: print the command, run it with a timeout, never abort the report
run() {
  if ! have "$1"; then echo "\$ $*  ->  (not installed)"; return 0; fi
  echo "\$ $*"
  if have timeout; then timeout 20 "$@" </dev/null 2>&1; else "$@" </dev/null 2>&1; fi
  return 0
}

# runsh '<shell snippet>': same, for pipelines
runsh() {
  echo "\$ $1"
  if have timeout; then timeout 20 bash -c "$1" </dev/null 2>&1; else bash -c "$1" </dev/null 2>&1; fi
  return 0
}

# ------------------------------------------------------------- redaction
# Masks secrets in the whole report (not only config files).
redact_stream() {
  if [ "$SECRET_MODE" = "full" ]; then cat; return; fi
  sed -E \
    -e '/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/c\[PRIVATE KEY BLOCK REDACTED]' \
    -e 's/("?[A-Za-z0-9_.-]*(password|passwd|secret|token|private_?key|api_?key|psk|preshared_?key|auth_?key|credentials?)"?[[:space:]]*[:=][[:space:]]*)("[^"]*"|'"'"'[^'"'"']*'"'"')/\1"<REDACTED>"/Ig' \
    -e 's/("?[A-Za-z0-9_.-]*(password|passwd|secret|token|private_?key|api_?key|psk|preshared_?key|auth_?key|credentials?)"?[[:space:]]*[:=][[:space:]]*)[^[:space:],;}"'"'"'<]+/\1<REDACTED>/Ig' \
    -e 's/((^|[^[:alnum:]])"?(pass|pwd)"?[[:space:]]*[:=][[:space:]]*)("[^"]*"|'"'"'[^'"'"']*'"'"')/\1"<REDACTED>"/Ig' \
    -e 's/((^|[^[:alnum:]])"?(pass|pwd)"?[[:space:]]*[:=][[:space:]]*)[^[:space:],;}"'"'"'<]+/\1<REDACTED>/Ig' \
    -e 's#(://[^:/@[:space:]]+:)[^@[:space:]]+@#\1<REDACTED>@#g' \
    -e 's/((^|[[:space:]])--?(token|password|passwd|secret|psk|pass|auth)([[:space:]]+|=))[^[:space:]]+/\1<REDACTED>/Ig' \
    -e 's/((Expected|Received):[[:space:]]*)[^,[:space:]]+/\1<REDACTED>/Ig' \
    -e 's/("?shortIds?"?[[:space:]]*:[[:space:]]*)\[[^]]*\]/\1["<REDACTED>"]/Ig' \
    -e 's/[0-9]{8,10}:[A-Za-z0-9_-]{30,}/<TELEGRAM-BOT-TOKEN>/g' \
    -e 's/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/<UUID>/g'
}

# ------------------------------------------------------- file inspection
is_key_file() {
  case "$1" in
    *.key|*.pem|*.p12|*.pfx|*.keystore|*privkey*|*/id_rsa*|*/id_ed25519*|*/id_ecdsa*|*/id_dsa*) return 0 ;;
  esac
  return 1
}
is_db_or_archive() {
  case "$1" in
    *.db|*.sqlite|*.sqlite3|*.db-wal|*.db-shm|*.log|*.tar|*.tar.*|*.tgz|*.gz|*.zip|*.xz|*.bz2|*.zst|*.deb|*.so|*.dat|*server-bundle-*) return 0 ;;
  esac
  return 1
}
is_sensitive_path() {
  case "$1" in
    */.ssh/*|*/.bash_history|*/.git/*|*/.gnupg/*|*/.config/*|*/.cache/*|*/node_modules/*|/proc/*|/sys/*) return 0 ;;
  esac
  return 1
}

# Only portable, app-level files go into the bundle. Host-specific or distro files
# (netplan, hostname, hosts, resolv.conf, fstab, sshd_config, apt sources, stock
# sysctl/limits/ufw/cron files ...) are printed in the report but never bundled,
# because restoring them on a different server could break networking or lock you out.
bundle_ok() {
  case "$1" in
    /etc/backhaul/*|/etc/gost*|/etc/xray/*|/usr/local/etc/xray/*|/etc/sing-box/*|/etc/hysteria/*) return 0 ;;
    /etc/openvpn/*|/etc/wireguard/*|/etc/nginx/*|/etc/caddy/*|/etc/haproxy/*) return 0 ;;
    /etc/x-ui/*|/usr/local/x-ui/*|/etc/systemd/system/*|/etc/docker/daemon.json) return 0 ;;
    /usr/local/bin/*|/usr/local/sbin/*|/opt/*|/root/*|/home/*|/srv/*) return 0 ;;
  esac
  return 1
}

# dump_file <path> [q]   q = quiet: only record in manifest/bundle, don't print
dump_file() {
  local f="$1" quiet="${2:-}" real size info sha kind
  [ -e "$f" ] || [ -L "$f" ] || return 0
  is_sensitive_path "$f" && return 0
  if [ -L "$f" ]; then
    real="$(readlink -f -- "$f" 2>/dev/null)"
    [ -z "$quiet" ] && { echo ""; echo "----- SYMLINK: $f -> ${real:-?} -----"; }
    printf 'L\t%s\t%s\n' "$f" "${real:-}" >> "$MANIFEST_TSV"
    bundle_ok "$f" && echo "$f" >> "$BUNDLE_LIST"
    [ -n "$real" ] || return 0
  else
    real="$f"
  fi
  [ -f "$real" ] || return 0
  is_sensitive_path "$real" && return 0
  [ "$real" = "$SELF" ] && return 0
  [ -n "${SEEN[$real]:-}" ] && return 0
  SEEN[$real]=1

  size="$(stat -c %s -- "$real" 2>/dev/null || echo 0)"
  info="$(stat -c 'mode=%a owner=%U:%G mtime=%y' -- "$real" 2>/dev/null)"
  sha="$(sha256sum -- "$real" 2>/dev/null | cut -d' ' -f1)"

  if is_key_file "$real"; then
    kind="K"
  elif is_db_or_archive "$real"; then
    kind="D"
  elif [ "$size" -gt "$MAX_FILE_BYTES" ]; then
    kind="B"
  elif [ "$size" -eq 0 ]; then
    kind="F"
  elif grep -Iq . -- "$real" 2>/dev/null; then
    kind="F"
  else
    kind="B"
  fi

  if [ "$kind" = "F" ] && ! bundle_ok "$real"; then kind="R"; fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$kind" "$real" "$size" \
    "$(stat -c %a -- "$real" 2>/dev/null)" "$(stat -c %U:%G -- "$real" 2>/dev/null)" "${sha:-}" >> "$MANIFEST_TSV"
  [ "$kind" = "F" ] && echo "$real" >> "$BUNDLE_LIST"
  [ "$kind" = "R" ] && kind="F"   # R only differs in the manifest; print it like any text file
  [ "$kind" = "K" ] && echo "$real" >> "$BUNDLE_LIST.keys"

  [ -n "$quiet" ] && return 0
  echo ""
  echo "----- FILE: $real (size=$size $info sha256=${sha:-?}) -----"
  case "$kind" in
    K) echo "[key/certificate material: content is never printed; use --bundle --with-certs to carry it]" ;;
    D) echo "[database/archive/log/data file: metadata only]" ;;
    B) echo "[binary or larger than ${MAX_FILE_BYTES} bytes: metadata only]" ;;
    F) if [ "$size" -eq 0 ]; then echo "[empty file]"; else cat -- "$real"; echo ""; fi ;;
  esac
}

# dump_dir <dir> [maxdepth]
dump_dir() {
  local d="$1" depth="${2:-3}" f
  [ -d "$d" ] || return 0
  echo ""
  echo "----- DIR: $d -----"
  ls -la -- "$d" 2>&1 | head -n 80
  while IFS= read -r -d '' f; do
    dump_file "$f"
  done < <(find "$d" -maxdepth "$depth" \( -type f -o -type l \) -print0 2>/dev/null | sort -z)
}

# True for directories where recursive dumping is reasonable
is_config_root() {
  case "$1" in /etc/*|/opt/*|/usr/local/*|/srv/*) return 0 ;; esac
  return 1
}
is_system_bin_path() {
  case "$1" in /usr/bin/*|/bin/*|/usr/sbin/*|/sbin/*|/lib/*|/lib64/*|/usr/lib/*|/proc/*|/sys/*|/dev/*|/run/*|/var/run/*) return 0 ;; esac
  return 1
}

# Take every existing absolute path mentioned on stdin and dump it
dump_paths_from_stdin() {
  local p
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    is_system_bin_path "$p" && continue
    if [ -f "$p" ] || [ -L "$p" ]; then
      dump_file "$p"
    elif [ -d "$p" ]; then
      if is_config_root "$p"; then dump_dir "$p" 2; else echo ""; echo "----- DIR: $p (listing only) -----"; ls -la -- "$p" 2>&1 | head -n 40; fi
    fi
  done
}

# Paths referenced by a systemd unit (ExecStart, EnvironmentFile, WorkingDirectory ...)
unit_paths() {
  systemctl cat "$1" 2>/dev/null \
    | grep -E '^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecReload|EnvironmentFile|WorkingDirectory)[[:space:]]*=' \
    | grep -oE '/[A-Za-z0-9_./+@-]+' | sort -u
}

# Paths mentioned inside a script (one level deep)
script_paths() {
  grep -oE '/(etc|opt|usr/local|root|srv|var/lib)/[A-Za-z0-9_./+@-]+' "$1" 2>/dev/null | sed -E 's#[./]+$##' | sort -u
}

RELEVANT_RE='backhaul|gost|xray|x-ui|3x-ui|nginx|caddy|haproxy|watchdog|tunnel|openvpn|wg-quick|wireguard|sing-box|hysteria|v2ray|trojan|shadowsocks|cloudflared|warp|fail2ban|iran|germany'

relevant_units() {
  {
    systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null | awk '{print $1}' | grep -Ei "$RELEVANT_RE"
    systemctl list-units --type=service --all --no-legend --no-pager 2>/dev/null | sed -E 's/^[^[:alnum:]]+//' | awk '{print $1}' | grep -Ei "$RELEVANT_RE"
    find /etc/systemd/system -maxdepth 1 -type f \( -name '*.service' -o -name '*.timer' \) -printf '%f\n' 2>/dev/null
  } | grep -E '\.(service|timer)$' | sort -u
}

est_by_port() {
  ss -Htn state established 2>/dev/null | awk '{n=split($3,a,":"); c[a[n]]++} END{for(p in c) print "local_port="p, "connections="c[p]}' | sort -t= -k2 -n
}

bin_version() {
  local b="$1" flag
  case "$b" in
    xray|sing-box|caddy|go|ufw|openssl) flag="version" ;;
    backhaul|nginx|haproxy) flag="-v" ;;
    gost) flag="-V" ;;
    *) flag="--version" ;;
  esac
  if have timeout; then timeout 5 "$b" $flag </dev/null 2>&1 | head -n 2; else "$b" $flag </dev/null 2>&1 | head -n 2; fi
}

# ===================================================================== REPORT
generate_report() {
  echo "SERVER AUDIT & MIGRATION SNAPSHOT"
  echo "Script       : server-audit.sh v${SCRIPT_VERSION}"
  echo "Generated At : $(date -R)"
  echo "Role         : $ROLE"
  echo "Hostname     : $(hostname -f 2>/dev/null || hostname)"
  echo "Secret Mode  : $SECRET_MODE   (mask = secrets/UUIDs hidden; full = raw values)"
  echo "Run as       : $(id -un) (uid=$(id -u))"
  [ "$(id -u)" -ne 0 ] && echo "WARNING      : not running as root, many sections will be incomplete"
  echo "Note         : read-only; key/certificate file contents are never printed in this report"

  # ------------------------------------------------------------------ 1
  section "1. SYSTEM, HARDWARE, OS"
  run cat /etc/os-release
  run uname -a
  run hostnamectl
  run timedatectl
  run systemd-detect-virt
  runsh "lscpu | grep -E 'Model name|^CPU\\(s\\)|Architecture|Thread|Core|Socket|Virtualization'"
  run free -h
  run lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT
  run df -hT -x tmpfs -x devtmpfs
  run swapon --show
  run uptime
  dump_file /etc/fstab
  runsh "lsmod | grep -E 'bbr|nf_conntrack|^tun|wireguard|br_netfilter|overlay'"
  runsh "echo nofile-soft=\$(ulimit -n); echo file-max=\$(cat /proc/sys/fs/file-max)"

  # ------------------------------------------------------------------ 2
  section "2. NETWORK, ROUTING, DNS"
  run ip -br addr
  run ip -o link
  run ip route
  run ip -6 route
  run ip rule
  run ip -6 rule
  run ip -s -br link
  runsh "resolvectl status 2>/dev/null | head -n 30"
  dump_file /etc/resolv.conf
  dump_file /etc/hosts
  dump_file /etc/hostname
  dump_dir /etc/netplan 1
  dump_file /etc/network/interfaces
  dump_dir /etc/network/interfaces.d 1
  dump_dir /etc/systemd/network 1
  dump_file /etc/systemd/resolved.conf

  echo ""; echo "--- Listening sockets ---"
  run ss -tulnp
  echo ""; echo "--- Established connections per local port (counts only) ---"
  echo "\$ est_by_port"; est_by_port
  run ss -s

  # ------------------------------------------------------------------ 3
  section "3. FIREWALL, FAIL2BAN, KERNEL TUNING"
  if have ufw; then
    run ufw status verbose
    run ufw status numbered
  else
    echo "ufw not installed"
  fi
  for f in /etc/default/ufw /etc/ufw/ufw.conf /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/before.rules /etc/ufw/after.rules /etc/ufw/sysctl.conf; do dump_file "$f"; done
  echo ""; echo "--- iptables / nftables (first 400 lines each) ---"
  runsh "iptables-save 2>/dev/null | head -n 400"
  runsh "ip6tables-save 2>/dev/null | head -n 400"
  runsh "nft list ruleset 2>/dev/null | head -n 400"
  run fail2ban-client status
  dump_file /etc/fail2ban/jail.local
  dump_dir /etc/fail2ban/jail.d 1

  echo ""; echo "--- Live sysctl values that matter for tunnels/VPN ---"
  runsh "sysctl net.core.default_qdisc net.ipv4.tcp_congestion_control net.ipv4.tcp_available_congestion_control net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.tcp_fastopen net.ipv4.tcp_mtu_probing net.ipv4.ip_local_port_range net.ipv4.conf.all.rp_filter net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.netfilter.nf_conntrack_max fs.file-max vm.swappiness 2>&1"
  dump_file /etc/sysctl.conf
  dump_dir /etc/sysctl.d 1
  dump_file /etc/security/limits.conf
  dump_dir /etc/security/limits.d 1
  dump_dir /etc/modules-load.d 1
  dump_dir /etc/modprobe.d 1
  dump_dir /etc/systemd/system.conf.d 1

  # ------------------------------------------------------------------ 4
  section "4. SSH, USERS"
  runsh "sshd -T 2>/dev/null | grep -E '^(port|listenaddress|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|allowusers|allowgroups|maxauthtries|usepam) '"
  dump_file /etc/ssh/sshd_config
  dump_dir /etc/ssh/sshd_config.d 1
  echo ""; echo "--- Local users (uid 0 or >=1000) ---"
  runsh "getent passwd | awk -F: '\$3==0 || (\$3>=1000 && \$3<60000) {print \$1\":uid=\"\$3\":home=\"\$6\":shell=\"\$7}'"
  run getent group sudo
  echo ""; echo "--- authorized_keys fingerprints (keys themselves not printed) ---"
  for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    if [ -f "$ak" ]; then echo "# $ak"; ssh-keygen -lf "$ak" 2>&1 | head -n 20; fi
  done

  # ------------------------------------------------------------------ 5
  section "5. SERVICES, TIMERS, CUSTOM UNITS"
  run systemctl list-units --type=service --state=running --no-pager --no-legend
  echo ""; echo "--- Enabled services ---"
  run systemctl list-unit-files --type=service --state=enabled --no-pager --no-legend
  echo ""; echo "--- Failed units ---"
  run systemctl --failed --no-pager --no-legend
  echo ""; echo "--- Timers ---"
  run systemctl list-timers --all --no-pager

  UNITS="$(relevant_units)"
  echo ""; echo "--- Tunnel/VPN related and custom units detected ---"
  echo "${UNITS:-(none)}"

  for u in $UNITS; do
    echo ""
    echo "######## UNIT: $u ########"
    runsh "systemctl show -p ActiveState -p SubState -p UnitFileState -p Restart -p NRestarts -p User -p FragmentPath -p DropInPaths -p ExecMainStartTimestamp '$u'"
    st="$(systemctl is-enabled "$u" 2>/dev/null || echo unknown)/$(systemctl is-active "$u" 2>/dev/null || echo unknown)"
    printf 'SVC\t%s\t%s\n' "$u" "$st" >> "$SVC_LIST"
    runsh "systemctl cat '$u'"
    # record unit files (and drop-ins) under /etc in the manifest/bundle without printing again
    for p in $(systemctl show -p FragmentPath -p DropInPaths --value "$u" 2>/dev/null); do
      case "$p" in /etc/*) dump_file "$p" q ;; esac
    done
    if [ "$SHOW_LOGS" = 1 ]; then
      echo "--- last 20 journal lines ---"
      runsh "journalctl -u '$u' -n 20 --no-pager -o short-iso"
    fi
  done

  echo ""; echo "--- Files referenced by those units (ExecStart, EnvironmentFile, WorkingDirectory) ---"
  for u in $UNITS; do
    dump_paths_from_stdin < <(unit_paths "$u")
  done

  # ------------------------------------------------------------------ 6
  section "6. TUNNEL / PROXY CONFIGS AND SCRIPTS"
  echo "(files already printed in section 5 are not repeated here)"
  dump_dir /etc/backhaul 3
  dump_dir /etc/gost 3
  dump_file /etc/gost.yml
  dump_file /etc/gost.json
  dump_dir /etc/xray 2
  dump_dir /usr/local/etc/xray 2
  dump_dir /etc/sing-box 2
  dump_dir /etc/hysteria 2
  dump_dir /etc/openvpn 3
  dump_dir /etc/wireguard 2
  dump_dir /etc/nginx 3
  dump_dir /etc/caddy 2
  dump_dir /etc/haproxy 2
  dump_dir /etc/x-ui 1
  dump_dir /usr/local/x-ui 2
  for d in /usr/local/bin /usr/local/sbin; do
    [ -d "$d" ] || continue
    echo ""; echo "----- DIR: $d (full listing; only tunnel/script-like files are printed) -----"
    ls -la -- "$d" 2>&1 | head -n 120
    while IFS= read -r -d '' f; do
      case "$(basename "$f")" in
        *.sh|*watchdog*|*tunnel*|*backhaul*|*gost*|*xray*|*iran*|*germany*|*bridge*|*relay*|*restart*|*monitor*|*backup*|*health*|*update*) dump_file "$f" ;;
        *) : ;;
      esac
    done < <(find "$d" -maxdepth 1 \( -type f -o -type l \) -print0 2>/dev/null | sort -z)
  done
  dump_dir /etc/cron.d 1
  dump_file /etc/crontab
  dump_file /etc/rc.local
  dump_file /etc/docker/daemon.json

  echo ""; echo "--- Paths referenced inside discovered shell scripts (one level) ---"
  for s in $(awk -F'\t' '$1=="F"{print $2}' "$MANIFEST_TSV" | sort -u); do
    if head -c 2 -- "$s" 2>/dev/null | grep -q '^#!'; then
      dump_paths_from_stdin < <(script_paths "$s")
    fi
  done

  echo ""; echo "--- Other custom files found in /root /opt /home /srv (toml, env, compose, scripts, configs) ---"
  FOUND="$(find /root /opt /home /srv /usr/local -xdev -maxdepth 4 -type f \
      \( -name '*.toml' -o -name '*.env' -o -name '.env' -o -name 'docker-compose*.y*ml' -o -name 'compose.y*ml' -o -name '*.sh' -o -name 'config.json' -o -name 'config.y*ml' \) \
      -not -path '*/node_modules/*' -not -path '*/.cache/*' -not -path '*/.acme.sh/*' -not -path '/usr/local/x-ui/bin/*' -not -path '*/.git/*' 2>/dev/null | sort | head -n 80)"
  if [ -n "$FOUND" ]; then
    while IFS= read -r p; do echo "found: $p"; done <<< "$FOUND"
    while IFS= read -r p; do dump_file "$p"; done <<< "$FOUND"
  else
    echo "(none)"
  fi

  # ------------------------------------------------------------------ 7
  section "7. BINARIES AND VERSIONS"
  for b in xray backhaul gost sing-box hysteria nginx caddy haproxy docker fail2ban-client ufw openvpn wg jq curl wget python3 go sqlite3 openssl; do
    if have "$b"; then
      p="$(command -v "$b")"
      echo "$b -> $p | size=$(stat -c %s "$p" 2>/dev/null) sha256=$(sha256sum "$p" 2>/dev/null | cut -c1-16)... | arch: $(file -b "$p" 2>/dev/null | cut -d, -f1-2)"
      echo "    version: $(bin_version "$b" | head -n 1 | cut -c1-120)"
      case "$p" in /usr/local/*|/opt/*|/root/*) dump_file "$p" q ;; esac
    fi
  done
  echo ""; echo "--- x-ui / Xray bundled binaries ---"
  for p in /usr/local/x-ui/x-ui /usr/local/x-ui/bin/xray-linux-* ; do
    if [ -x "$p" ]; then
      echo "$p | size=$(stat -c %s "$p") sha256=$(sha256sum "$p" | cut -c1-16)..."
      case "$p" in */x-ui) v="-v" ;; *) v="-version" ;; esac
      echo "    version: $(timeout 5 "$p" $v </dev/null 2>&1 | head -n 1)"
      dump_file "$p" q
    fi
  done
  echo ""; echo "--- Running tunnel/proxy processes ---"
  runsh "ps -eo pid,user,etime,args | grep -Ei 'backhaul|gost|xray|x-ui|nginx|sing-box|hysteria|openvpn|wireguard' | grep -v grep"

  echo ""; echo "--- Packages ---"
  runsh "apt-mark showmanual 2>/dev/null | sort | tr '\n' ' '; echo"
  runsh "dpkg -l 2>/dev/null | grep -c '^ii'"
  runsh "snap list 2>/dev/null"
  dump_file /etc/apt/sources.list
  dump_dir /etc/apt/sources.list.d 1
  run docker ps -a
  run docker images
  run docker volume ls
  run docker network ls

  # ------------------------------------------------------------------ 8
  section "8. X-UI PANEL AND XRAY (secrets excluded)"
  echo "--- Xray processes ---"
  for pid in $(pgrep -f 'xray' 2>/dev/null | head -n 5); do
    exe="$(readlink -f /proc/$pid/exe 2>/dev/null)"
    cwd="$(readlink -f /proc/$pid/cwd 2>/dev/null)"
    case "$exe" in *xray*) ;; *) continue ;; esac
    echo "pid=$pid exe=$exe cwd=$cwd"
    echo "cmdline: $(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null)"
    for c in "$cwd/bin/config.json" "$cwd/config.json"; do
      [ -f "$c" ] || continue
      echo "config: $c"
      dump_file "$c" q
      if have jq; then
        echo "\$ jq (structure summary)"
        jq '{log: .log.loglevel,
             inbounds: [.inbounds[]? | {tag, listen, port, protocol, network: .streamSettings.network, security: .streamSettings.security}],
             outbounds: [.outbounds[]? | {tag, protocol, servers: [.settings.servers[]? | {address, port}], vnext: [.settings.vnext[]? | {address, port}]}],
             routing: .routing}' "$c" 2>&1 | head -n 300
      else
        echo "(jq not installed: structure summary skipped, full config is in section 6/7 if readable)"
      fi
      break
    done
  done

  echo ""; echo "--- x-ui database (non-secret columns only) ---"
  for db in /etc/x-ui/x-ui.db /usr/local/x-ui/x-ui.db; do
    [ -f "$db" ] || continue
    echo "db: $db (size=$(stat -c %s "$db"), sha256=$(sha256sum "$db" | cut -c1-16)...)"
    dump_file "$db" q
    if ! have sqlite3; then echo "(sqlite3 not installed: apt install sqlite3 for a content summary)"; continue; fi
    echo "tables: $(sqlite3 -readonly "$db" ".tables" 2>&1)"
    for t in inbounds client_traffics users; do
      echo "rows in $t: $(sqlite3 -readonly "$db" "select count(*) from $t;" 2>&1)"
    done
    allow=" id remark enable port protocol listen tag expiry_time total up down "
    cols=""
    for c in $(sqlite3 -readonly "$db" "select name from pragma_table_info('inbounds');" 2>/dev/null); do
      case "$allow" in *" $c "*) cols="${cols:+$cols,}$c" ;; esac
    done
    if [ -n "$cols" ]; then
      echo "inbounds ($cols):"
      sqlite3 -readonly -header -column "$db" "select $cols from inbounds;" 2>&1
    fi
    echo "panel settings (allow-listed keys):"
    sqlite3 -readonly -header -column "$db" "select key,value from settings where key in ('webListen','webDomain','webPort','webCertFile','webKeyFile','webBasePath','sessionMaxAge','timeLocation','subEnable','subPort','subPath','subDomain','subCertFile','subKeyFile','tgBotEnable','xrayTemplateConfig_present');" 2>&1
  done

  # ------------------------------------------------------------------ 9
  section "9. CERTIFICATES (subject and expiry only)"
  CERTS="$(find /etc/letsencrypt/live /root/cert /root/.acme.sh /etc/x-ui /usr/local/x-ui /etc/nginx /etc/ssl/private /opt -xdev -maxdepth 4 -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' \) 2>/dev/null | sort | head -n 60)"
  if [ -n "$CERTS" ]; then
    echo "$CERTS" | while IFS= read -r c; do
      if grep -q 'BEGIN CERTIFICATE' "$c" 2>/dev/null; then
        echo "# $c"
        openssl x509 -noout -subject -issuer -enddate -in "$c" 2>&1 | head -n 4
      fi
      echo "$c" >> "$BUNDLE_LIST.keys"
    done
  else
    echo "(no certificate files found in the usual places)"
  fi
  echo ""; echo "--- Private key files (paths only) ---"
  find /etc/letsencrypt /root/cert /root/.acme.sh /etc/x-ui /usr/local/x-ui /etc/nginx /etc/ssl/private -xdev -maxdepth 4 -type f \( -name '*.key' -o -name 'privkey*.pem' \) 2>/dev/null | sort | head -n 40 | while IFS= read -r k; do
    echo "$k (mode=$(stat -c %a "$k"), owner=$(stat -c %U:%G "$k"))"; echo "$k" >> "$BUNDLE_LIST.keys"
  done
  dump_dir /etc/letsencrypt/renewal 1
  [ -x /root/.acme.sh/acme.sh ] && run /root/.acme.sh/acme.sh --list

  # ------------------------------------------------------------------ 10
  section "10. SCHEDULED JOBS"
  run crontab -l
  echo ""; echo "--- Files referenced by cron entries ---"
  dump_paths_from_stdin < <( { crontab -l 2>/dev/null; cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null; } | grep -vE '^[[:space:]]*#' | grep -oE '/[A-Za-z0-9_./+@-]+' | sort -u )
  dump_dir /var/spool/cron/crontabs 1
  runsh "ls -la /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly 2>/dev/null"

  # ------------------------------------------------------------------ 11
  section "11. CURRENT HEALTH SNAPSHOT"
  run uptime
  runsh "top -bn1 2>/dev/null | head -n 15"
  runsh "journalctl -p err --since '-24h' -n 30 --no-pager -o short-iso 2>/dev/null"
  run journalctl --disk-usage

  # ------------------------------------------------------------------ 99
  section "99. MIGRATION MANIFEST (machine-readable)"
  echo "# Types: F=text file (in bundle)  R=text file, reference only (recreate from this report, not bundled)
#        L=symlink  K=key/cert material  D=database/archive/log  B=binary/large file"
  echo "# Columns: TYPE<TAB>PATH<TAB>SIZE<TAB>MODE<TAB>OWNER<TAB>SHA256   (L: TYPE<TAB>LINK<TAB>TARGET)"
  sort -u "$MANIFEST_TSV"
  echo ""
  echo "# Services (SVC<TAB>unit<TAB>enabled/active)"
  sort -u "$SVC_LIST"
  echo ""
  echo "# Listening ports (PORT<TAB>proto<TAB>address:port<TAB>process)"
  ss -Htulnp 2>/dev/null | awk '{printf "PORT\t%s\t%s\t%s\n", $1, $5, $NF}' | sort -u
  echo ""
  echo "# END OF REPORT"
}

# ================================================================== BUNDLE
make_bundle() {
  [ "$DO_BUNDLE" = 1 ] || return 0
  local out="${BUNDLE_PATH:-/root/server-bundle-${ROLE}-${HOST_NAME}-${TS}.tar.gz}"
  local tmp_tar list db
  STAGE="$(mktemp -d /tmp/audit_stage.XXXXXX)"
  tmp_tar="$(mktemp /tmp/audit_tar.XXXXXX)"
  list="$(mktemp /tmp/audit_list.XXXXXX)"

  # real files / symlinks recorded during the report
  sort -u "$BUNDLE_LIST" | while IFS= read -r p; do
    { [ -e "$p" ] || [ -L "$p" ]; } && echo "${p#/}"
  done > "$list"

  if [ "$WITH_CERTS" = 1 ]; then
    [ -f "$BUNDLE_LIST.keys" ] && sort -u "$BUNDLE_LIST.keys" | while IFS= read -r p; do
      case "$p" in /etc/letsencrypt/*|/root/.acme.sh/*|/root/cert/*) continue ;; esac
      { [ -e "$p" ] || [ -L "$p" ]; } && echo "${p#/}"
    done >> "$list"
    for d in /etc/letsencrypt /root/.acme.sh /root/cert; do [ -d "$d" ] && echo "${d#/}" >> "$list"; done
    # files already inside those directories must not be listed twice
    grep -vE '^(root/cert|root/\.acme\.sh|etc/letsencrypt)/.+' "$list" > "$list.dedup"
    sort -u "$list.dedup" > "$list"; rm -f "$list.dedup"
  fi

  tar -cpf "$tmp_tar" --numeric-owner -C / -T "$list" 2>/dev/null

  # x-ui database: consistent copy
  for db in /etc/x-ui/x-ui.db /usr/local/x-ui/x-ui.db; do
    [ -f "$db" ] || continue
    mkdir -p "$STAGE$(dirname "$db")"
    if have sqlite3; then sqlite3 "$db" ".backup '$STAGE$db'" 2>/dev/null || cp -p "$db" "$STAGE$db"
    else cp -p "$db" "$STAGE$db"; fi
    tar -rpf "$tmp_tar" --numeric-owner -C "$STAGE" "${db#/}" 2>/dev/null
  done

  gzip -c "$tmp_tar" > "$out"
  chmod 600 "$out"
  rm -f "$tmp_tar" "$list"
  {
    echo ""
    echo "Bundle saved to : $out   ($(stat -c %s "$out") bytes, mode 600)"
    echo "Entries         : $(tar -tzf "$out" 2>/dev/null | wc -l)"
    echo "Contains REAL secrets (tokens, UUIDs, DB). Never share it; move it server-to-server"
    echo "with scp and delete it afterwards.  Restore with:  tar -xzpf <bundle> -C / --numeric-owner"
    [ "$WITH_CERTS" = 1 ] || echo "Certificates/private keys were NOT included (add --with-certs if you need them)."
    echo "Binaries are not bundled: the report lists their path, version and sha256 for reinstalling."
  } >&2
}

# ====================================================================== MAIN
case "$OUTPUT_MODE" in
  stdout)
    generate_report 2>&1 | redact_stream
    ;;
  file)
    generate_report 2>&1 | redact_stream > "$OUT_PATH"
    chmod 600 "$OUT_PATH"
    echo "Report saved to: $OUT_PATH ($(stat -c %s "$OUT_PATH") bytes, secrets: $SECRET_MODE)" >&2
    ;;
  both)
    generate_report 2>&1 | redact_stream | tee "$OUT_PATH"
    chmod 600 "$OUT_PATH"
    echo "Report saved to: $OUT_PATH (secrets: $SECRET_MODE)" >&2
    ;;
esac

make_bundle
