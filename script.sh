cat << 'EOF' > /usr/local/bin/server-audit.sh
#!/bin/bash
set -u

ROLE="unknown"
OUTPUT_MODE="file"   # file | stdout | both
SECRET_MODE="mask"   # mask | full
OUT_PATH=""

usage() {
  cat << 'USAGE'
Usage: server-audit.sh [OPTIONS]

Options:
  --role <iran|germany|name>   Server role label (default: unknown)
  --stdout                     Print report directly to terminal (no file written)
  --file [path]                Save report to file (default: /root/server-snapshot-<role>-<host>-<ts>.txt)
  --both [path]                Print to terminal AND save to file
  --full                       Show sensitive values without redaction
  --mask, --hide-secrets       Mask sensitive values (default)
  -h, --help                   Show this help message

Examples:
  server-audit.sh --role iran --stdout --mask
  server-audit.sh --role germany --file --full
  server-audit.sh --role iran --both /tmp/iran.txt --hide-secrets
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --role)
      ROLE="${2:-unknown}"
      shift 2
      ;;
    --role=*)
      ROLE="${1#*=}"
      shift
      ;;
    --stdout)
      OUTPUT_MODE="stdout"
      shift
      ;;
    --file)
      OUTPUT_MODE="file"
      if [ "${2:-}" != "" ] && [[ "${2:-}" != --* ]]; then
        OUT_PATH="$2"
        shift 2
      else
        shift
      fi
      ;;
    --file=*)
      OUTPUT_MODE="file"
      OUT_PATH="${1#*=}"
      shift
      ;;
    --both)
      OUTPUT_MODE="both"
      if [ "${2:-}" != "" ] && [[ "${2:-}" != --* ]]; then
        OUT_PATH="$2"
        shift 2
      else
        shift
      fi
      ;;
    --both=*)
      OUTPUT_MODE="both"
      OUT_PATH="${1#*=}"
      shift
      ;;
    --full)
      SECRET_MODE="full"
      shift
      ;;
    --mask|--hide-secrets)
      SECRET_MODE="mask"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

HOST_NAME="$(hostname -s 2>/dev/null || hostname)"
TS="$(date +%F_%H-%M-%S)"
if [ -z "$OUT_PATH" ]; then
  OUT_PATH="/root/server-snapshot-${ROLE}-${HOST_NAME}-${TS}.txt"
fi

redact_stream() {
  if [ "$SECRET_MODE" = "full" ]; then
    cat
  else
    sed -E \
      -e 's/(password|passwd|secret|token|private_key|privateKey|auth_token|api_key)[[:space:]]*[:=][[:space:]]*[^[:space:],;"]*/\1=<REDACTED>/gi' \
      -e 's/("?(password|passwd|secret|token|privateKey|private_key|auth)"?[[:space:]]*:[[:space:]]*")[^"]*/\1<REDACTED>/gi'
  fi
}

section() {
  echo ""
  echo "======================================================================"
  echo "### $1"
  echo "======================================================================"
}

generate_report() {
  echo "SERVER AUDIT & REPRODUCIBILITY REPORT"
  echo "Generated At : $(date -R)"
  echo "Role         : $ROLE"
  echo "Output Mode  : $OUTPUT_MODE"
  echo "Secret Mode  : $SECRET_MODE"
  echo "Hostname     : $(hostname -f 2>/dev/null || hostname)"

  section "1. OS, KERNEL & HARDWARE"
  cat /etc/os-release 2>/dev/null || true
  echo "--- uname ---"
  uname -a
  echo "--- CPU & Memory ---"
  lscpu 2>/dev/null | grep -E "Model name|CPU\(s\):|Architecture" || nproc
  free -h
  echo "--- Disk & Swap ---"
  df -hT -x tmpfs -x devtmpfs
  swapon --show 2>/dev/null || true

  section "2. NETWORK, ROUTES, FIREWALL & SYSCTL"
  echo "--- IP Addresses ---"
  ip -br addr 2>/dev/null || ip addr
  echo "--- Default & Policy Routes ---"
  ip route
  ip rule 2>/dev/null || true
  echo "--- Listening Sockets ---"
  ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null || true
  echo "--- UFW Status ---"
  if command -v ufw >/dev/null 2>&1; then
    ufw status verbose 2>/dev/null || true
  else
    echo "ufw not installed"
  fi
  echo "--- IPTables Rules ---"
  iptables -S 2>/dev/null || true
  iptables -t nat -S 2>/dev/null || true
  echo "--- Relevant Sysctl Parameters ---"
  sysctl -a 2>/dev/null | grep -E "^(net\.core\.default_qdisc|net\.ipv4\.tcp_congestion_control|net\.ipv4\.ip_forward|net\.ipv6\.conf\.all\.forwarding|vm\.swappiness)" || true

  section "3. SYSTEMD SERVICES & TIMERS"
  systemctl list-units --type=service --state=running --no-pager 2>/dev/null || true
  echo "--- Enabled Services ---"
  systemctl list-unit-files --type=service --state=enabled --no-pager 2>/dev/null || true

  section "4. INSTALLED PACKAGES & BINARIES"
  echo "--- Manually Installed APT Packages ---"
  if command -v apt-mark >/dev/null 2>&1; then
    apt-mark showmanual 2>/dev/null | sort
  fi
  echo "--- Key Binaries & Versions ---"
  for bin in x-ui xray backhaul gost docker nginx caddy haproxy fail2ban jq curl wget python3 go; do
    if command -v "$bin" >/dev/null 2>&1; then
      p="$(command -v "$bin")"
      v="$("$bin" -v 2>/dev/null || "$bin" version 2>/dev/null || "$bin" --version 2>/dev/null || true)"
      echo "$bin -> $p | $(echo "$v" | head -n 1)"
    fi
  done
  if command -v docker >/dev/null 2>&1; then
    echo "--- Docker Containers & Images ---"
    docker ps -a 2>/dev/null || true
    docker images 2>/dev/null || true
  fi

  section "5. CONFIGURATIONS & SCRIPTS"
  CANDIDATE_FILES=(
    "/root/backhaul.toml"
    "/etc/backhaul/config.toml"
    "/usr/local/bin/iran-tunnel-watchdog.sh"
    "/usr/local/bin/germany-tunnel-watchdog.sh"
    "/etc/systemd/system/tunnel-watchdog.service"
    "/etc/systemd/system/backhaul.service"
    "/usr/local/x-ui/config.json"
    "/etc/sysctl.d/99-custom-tuning.conf"
    "/etc/sysctl.conf"
    "/etc/nginx/nginx.conf"
  )

  while IFS= read -r -d '' cfg; do
    case "$cfg" in
      *.db|*.sqlite*|*.log|*.tar*|*.gz|*.zip) continue ;;
    esac
    CANDIDATE_FILES+=("$cfg")
  done < <(find /etc/nginx/sites-enabled /etc/nginx/conf.d /usr/local/etc/xray /etc/xray /etc/gost -maxdepth 3 -type f -print0 2>/dev/null || true)

  SEEN_FILE="/tmp/audit_seen_$$"
  : > "$SEEN_FILE"
  for f in "${CANDIDATE_FILES[@]}"; do
    if grep -qxF "$f" "$SEEN_FILE"; then
      continue
    fi
    echo "$f" >> "$SEEN_FILE"

    if [ -f "$f" ]; then
      echo ""
      echo "----- FILE: $f (size: $(stat -c%s "$f" 2>/dev/null || echo 0) bytes, perms: $(stat -c%a "$f" 2>/dev/null || echo ?)) -----"
      if file -b --mime-type "$f" 2>/dev/null | grep -qE "^text/|/json|/xml|/x-shellscript|/toml"; then
        redact_stream < "$f"
      else
        echo "[Non-text or binary file; metadata only]"
      fi
    fi
  done
  rm -f "$SEEN_FILE"

  section "6. CRON JOBS"
  crontab -l 2>/dev/null || echo "No root crontab"
  ls -la /etc/cron.d /etc/cron.daily 2>/dev/null || true
}

case "$OUTPUT_MODE" in
  stdout)
    generate_report
    ;;
  file)
    generate_report > "$OUT_PATH"
    chmod 600 "$OUT_PATH"
    echo "Report saved to: $OUT_PATH"
    ;;
  both)
    generate_report | tee "$OUT_PATH"
    chmod 600 "$OUT_PATH"
    echo "Report saved to: $OUT_PATH" >&2
    ;;
esac
EOF
chmod +x /usr/local/bin/server-audit.sh
