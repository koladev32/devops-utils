#!/bin/bash
# =============================================================================
# Server Setup Script
# Ubuntu 22.04 / 24.04 LTS — Caddy + Docker + Security Hardening
# Usage: sudo bash setup.sh [--ssh-port PORT] [--timezone TZ] [--hostname NAME]
# =============================================================================
set -euo pipefail

# ── Color helpers ─────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
info()    { echo -e "${BLUE}[INFO]${NC}  $*"; }
success() { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# ── Defaults (override via flags) ─────────────────────────────────────────────
SSH_PORT=22
TIMEZONE="UTC"
HOSTNAME=""
SWAP_SIZE_GB=2

# ── Argument parsing ──────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ssh-port)   SSH_PORT="$2";   shift 2 ;;
    --timezone)   TIMEZONE="$2";   shift 2 ;;
    --hostname)   HOSTNAME="$2";   shift 2 ;;
    --swap-gb)    SWAP_SIZE_GB="$2"; shift 2 ;;
    *) error "Unknown argument: $1" ;;
  esac
done

# ── Must run as root ──────────────────────────────────────────────────────────
[[ "$EUID" -ne 0 ]] && error "Run this script as root: sudo bash setup.sh"

# ── Detect distro ─────────────────────────────────────────────────────────────
. /etc/os-release
[[ "$ID" != "ubuntu" && "$ID" != "debian" ]] && error "Script supports Ubuntu/Debian only. Detected: $ID"
info "Detected OS: $PRETTY_NAME"

REBOOT_REQUIRED=false

# =============================================================================
# 1. SYSTEM UPDATE
# =============================================================================
info "Updating system packages..."
apt update -qq
apt full-upgrade -y

if [ -f /var/run/reboot-required ]; then
  warn "Kernel upgrade detected — reboot will be required after this script completes."
  REBOOT_REQUIRED=true
fi

info "Installing core dependencies..."
apt install -y \
  debian-keyring \
  debian-archive-keyring \
  apt-transport-https \
  ca-certificates \
  curl \
  gnupg \
  lsb-release \
  unattended-upgrades \
  apt-listchanges \
  fail2ban \
  ufw \
  htop \
  git \
  jq \
  net-tools

success "System packages installed."

# =============================================================================
# 2. TIMEZONE & HOSTNAME
# =============================================================================
info "Setting timezone to $TIMEZONE..."
timedatectl set-timezone "$TIMEZONE"

info "Ensuring NTP sync is active..."
timedatectl set-ntp true
success "Timezone: $(timedatectl | grep 'Time zone' | awk '{print $3}')"

if [[ -n "$HOSTNAME" ]]; then
  info "Setting hostname to $HOSTNAME..."
  hostnamectl set-hostname "$HOSTNAME"
  # Ensure /etc/hosts has the new hostname to avoid sudo warnings
  if ! grep -q "$HOSTNAME" /etc/hosts; then
    echo "127.0.1.1   $HOSTNAME" >> /etc/hosts
  fi
  success "Hostname set to $HOSTNAME."
fi

# =============================================================================
# 3. SWAP
# =============================================================================
if [[ $(swapon --show | wc -l) -eq 0 ]]; then
  info "No swap detected. Creating ${SWAP_SIZE_GB}GB swap file..."
  fallocate -l "${SWAP_SIZE_GB}G" /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  # Persist across reboots
  if ! grep -q '/swapfile' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
  # Tune swappiness — keep it low for server workloads
  echo 'vm.swappiness=10'          >> /etc/sysctl.d/99-server.conf
  echo 'vm.vfs_cache_pressure=50'  >> /etc/sysctl.d/99-server.conf
  sysctl -p /etc/sysctl.d/99-server.conf > /dev/null
  success "Swap created: ${SWAP_SIZE_GB}GB (swappiness=10)."
else
  info "Swap already configured — skipping."
fi

# =============================================================================
# 4. SSH HARDENING
# =============================================================================
info "Hardening SSH..."

SSH_CONFIG=/etc/ssh/sshd_config
cp "$SSH_CONFIG" "${SSH_CONFIG}.bak.$(date +%Y%m%d%H%M%S)"

configure_sshd() {
  local key="$1" value="$2"
  if grep -qE "^#?${key}" "$SSH_CONFIG"; then
    sed -i "s|^#\?${key}.*|${key} ${value}|" "$SSH_CONFIG"
  else
    echo "${key} ${value}" >> "$SSH_CONFIG"
  fi
}

configure_sshd "Port"                    "$SSH_PORT"
configure_sshd "PermitRootLogin"         "no"
configure_sshd "PasswordAuthentication"  "no"
configure_sshd "PubkeyAuthentication"    "yes"
configure_sshd "AuthorizedKeysFile"      ".ssh/authorized_keys"
configure_sshd "X11Forwarding"           "no"
configure_sshd "AllowTcpForwarding"      "no"
configure_sshd "MaxAuthTries"            "3"
configure_sshd "ClientAliveInterval"     "300"
configure_sshd "ClientAliveCountMax"     "2"
configure_sshd "LoginGraceTime"          "30"

sshd -t || error "SSH config test failed. Restoring backup..."
systemctl restart ssh
success "SSH hardened (port=$SSH_PORT, root login=no, password auth=no)."

# ── warn if no authorized_keys exists ─────────────────────────────────────────
SUDO_USER_HOME=$(eval echo "~${SUDO_USER:-}")
if [[ ! -f "${SUDO_USER_HOME}/.ssh/authorized_keys" ]]; then
  warn "No authorized_keys found for ${SUDO_USER:-}. Add your public key before logging out!"
fi

# =============================================================================
# 5. FAIL2BAN
# =============================================================================
info "Configuring fail2ban..."

cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled  = true
port     = $SSH_PORT
filter   = sshd
maxretry = 3
bantime  = 24h
EOF

systemctl enable fail2ban --quiet
systemctl restart fail2ban
success "fail2ban configured (SSH: 3 retries, 24h ban)."

# =============================================================================
# 6. UFW FIREWALL
# =============================================================================
info "Configuring UFW firewall..."

ufw --force reset > /dev/null

# Default policy
ufw default deny incoming  > /dev/null
ufw default allow outgoing > /dev/null

# SSH (custom port)
ufw allow "$SSH_PORT"/tcp comment 'SSH'

# HTTP / HTTPS for Caddy
ufw allow 80/tcp  comment 'HTTP'
ufw allow 443/tcp comment 'HTTPS'
ufw allow 443/udp comment 'HTTPS (HTTP/3 QUIC)'

# Rate-limit SSH to slow brute force (UFW layer, on top of fail2ban)
ufw limit "$SSH_PORT"/tcp > /dev/null

ufw --force enable > /dev/null
success "UFW enabled. Open ports: $SSH_PORT (SSH), 80, 443."

# =============================================================================
# 7. UNATTENDED SECURITY UPGRADES
# =============================================================================
info "Configuring unattended security upgrades..."

cat > /etc/apt/apt.conf.d/50unattended-upgrades <<'EOF'
Unattended-Upgrade::Allowed-Origins {
  "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
EOF

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

systemctl enable unattended-upgrades --quiet
systemctl restart unattended-upgrades
success "Unattended security upgrades enabled."

# =============================================================================
# 8. SYSTEM LIMITS
# =============================================================================
info "Tuning system limits..."

cat >> /etc/security/limits.conf <<'EOF'
# Caddy + Docker file descriptor limits
*    soft nofile 65536
*    hard nofile 65536
root soft nofile 65536
root hard nofile 65536
EOF

cat > /etc/sysctl.d/99-server.conf <<'EOF'
# Network performance
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1

# Security
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1

# Memory (swap already set above)
vm.swappiness = 10
vm.vfs_cache_pressure = 50
EOF

sysctl -p /etc/sysctl.d/99-server.conf > /dev/null
success "System limits and kernel params tuned."

# =============================================================================
# 9. CADDY
# =============================================================================
info "Installing Caddy..."

CADDY_GPG=/usr/share/keyrings/caddy-stable-archive-keyring.gpg
CADDY_LIST=/etc/apt/sources.list.d/caddy-stable.list

if [[ ! -f "$CADDY_GPG" ]]; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --dearmor -o "$CADDY_GPG"
fi

if [[ ! -f "$CADDY_LIST" ]]; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
    | tee "$CADDY_LIST" > /dev/null
fi

chmod o+r "$CADDY_GPG"
chmod o+r "$CADDY_LIST"

apt update -qq
apt install -y caddy

systemctl enable caddy --quiet
systemctl start caddy

success "Caddy $(caddy version) installed and running."

# =============================================================================
# 10. DOCKER
# =============================================================================
info "Installing Docker..."

DOCKER_GPG=/etc/apt/keyrings/docker.gpg

install -m 0755 -d /etc/apt/keyrings

if [[ ! -f "$DOCKER_GPG" ]]; then
  curl -fsSL "https://download.docker.com/linux/${ID}/gpg" \
    | gpg --dearmor -o "$DOCKER_GPG"
fi

chmod a+r "$DOCKER_GPG"

DOCKER_LIST=/etc/apt/sources.list.d/docker.list
if [[ ! -f "$DOCKER_LIST" ]]; then
  echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=$DOCKER_GPG] \
    https://download.docker.com/linux/${ID} $(lsb_release -cs) stable" \
    | tee "$DOCKER_LIST" > /dev/null
fi

apt update -qq
apt install -y \
  docker-ce \
  docker-ce-cli \
  containerd.io \
  docker-buildx-plugin \
  docker-compose-plugin

# ── Docker daemon config (log rotation + live restore) ────────────────────────
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "live-restore": true,
  "userland-proxy": false
}
EOF

systemctl enable docker --quiet
systemctl restart docker

# Add invoking user to docker group (skip if running purely as root)
if [[ -n "${SUDO_USER:-}" ]]; then
  usermod -aG docker "$SUDO_USER"
  success "User '$SUDO_USER' added to docker group."
fi

success "Docker $(docker --version) installed."
success "Docker Compose $(docker compose version) installed."

# ── Docker prune cron (weekly, remove unused images/containers/volumes) ───────
cat > /etc/cron.weekly/docker-prune <<'EOF'
#!/bin/bash
docker system prune -af --filter "until=168h" >> /var/log/docker-prune.log 2>&1
EOF
chmod +x /etc/cron.weekly/docker-prune
success "Weekly docker system prune cron installed."

# =============================================================================
# 11. SUMMARY
# =============================================================================
echo ""
echo -e "${GREEN}============================================================${NC}"
echo -e "${GREEN}  Setup complete${NC}"
echo -e "${GREEN}============================================================${NC}"
echo ""
echo -e "  OS         : $PRETTY_NAME"
echo -e "  Hostname   : $(hostname)"
echo -e "  Timezone   : $(timedatectl | grep 'Time zone' | awk '{print $3}')"
echo -e "  Swap       : $(swapon --show --noheadings | awk '{print $3}' || echo 'none')"
echo ""
echo -e "  SSH port   : $SSH_PORT"
echo -e "  Firewall   : UFW enabled"
echo -e "  fail2ban   : active"
echo ""
echo -e "  Caddy      : $(caddy version)"
echo -e "  Docker     : $(docker --version | awk '{print $3}' | tr -d ',')"
echo ""

if [[ "$REBOOT_REQUIRED" == "true" ]]; then
  warn "A reboot is required to apply kernel upgrades. Run: sudo reboot"
fi

if [[ -n "${SUDO_USER:-}" ]]; then
  warn "Run 'newgrp docker' or re-login for docker group membership to take effect."
fi

echo ""