#!/usr/bin/env bash
set -euo pipefail

# Deploy a second, isolated Xray + admin stack. Existing xray/xray-logview units
# and their paths are intentionally never modified by this script.
APP=/opt/xray-logview-isolated
ARCHIVE=/tmp/xray-admin-isolated-781c144.tgz
ADMIN_USER=${ADMIN_USER:-admin}
ADMIN_PASSWORD=${ADMIN_PASSWORD:?ADMIN_PASSWORD is required}
PROXY_HOST=${PROXY_HOST:?PROXY_HOST is required}
PROXY_PORT=${PROXY_PORT:?PROXY_PORT is required}
PROXY_USER=${PROXY_USER:?PROXY_USER is required}
PROXY_PASS=${PROXY_PASS:?PROXY_PASS is required}
PUBLIC_HOST=${PUBLIC_HOST:?PUBLIC_HOST is required}
XRAY_PORT=10086
XRAY_API_PORT=${XRAY_API_PORT:-10085}
ADMIN_PORT=9443
XRAY_SERVICE=xray-isolated.service
XRAY_UNIT=xray-isolated.service
SOCKET=/run/xray-credential-admin-isolated.sock
REGISTRY=$APP/etc/devices.json
CONFIG=$APP/xray/config.json
STATE=/var/lib/xray-logview-isolated
CACHE=/var/cache/xray-logview-isolated
BACKUPS=/var/lib/xray-credential-admin-isolated/backups

if [ -e "$APP/server.py" ]; then
  echo "deployment target already contains an application; refusing to overwrite"
  exit 20
fi
for port in "$XRAY_PORT" "$ADMIN_PORT"; do
  if ss -lnt | awk 'NR > 1 {print $4}' | grep -Eq "[:.]$port$"; then
    echo "required port is already listening: $port"
    exit 21
  fi
done
command -v /usr/local/bin/xray >/dev/null || { echo "xray binary not found"; exit 22; }

getent group xray-isolated >/dev/null || groupadd --system xray-isolated
getent passwd xray-isolated >/dev/null || useradd --system --gid xray-isolated --home-dir /nonexistent --shell /usr/sbin/nologin xray-isolated
getent group xray-admin-isolated >/dev/null || groupadd --system xray-admin-isolated
getent passwd xray-admin-isolated >/dev/null || useradd --system --gid xray-admin-isolated --home-dir /nonexistent --shell /usr/sbin/nologin xray-admin-isolated
usermod --append --groups xray-admin-isolated xray-isolated

install -d -o root -g xray-admin-isolated -m 0750 "$APP"
tar -xzf "$ARCHIVE" -C "$APP"
install -d -o root -g xray-admin-isolated -m 0750 "$APP/xray" "$APP/etc"
install -d -o xray-admin-isolated -g xray-admin-isolated -m 0750 "$STATE" "$CACHE"
install -d -o root -g root -m 0700 "$BACKUPS"
find "$APP" -type d -exec chmod 0750 {} +
find "$APP" -type f -exec chmod 0640 {} +
chown -R root:xray-admin-isolated "$APP"

install -d -o root -g xray-admin-isolated -m 0750 /etc/xray-logview-isolated
if [ -r /etc/xray-logview/tls.crt ] && [ -r /etc/xray-logview/tls.key ]; then
  install -o root -g xray-admin-isolated -m 0640 /etc/xray-logview/tls.crt /etc/xray-logview-isolated/tls.crt
  install -o root -g xray-admin-isolated -m 0640 /etc/xray-logview/tls.key /etc/xray-logview-isolated/tls.key
else
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -keyout /etc/xray-logview-isolated/tls.key \
    -out /etc/xray-logview-isolated/tls.crt \
    -subj "/CN=$PUBLIC_HOST" \
    -addext "subjectAltName=IP:$PUBLIC_HOST" >/dev/null 2>&1
  chown root:xray-admin-isolated /etc/xray-logview-isolated/tls.crt /etc/xray-logview-isolated/tls.key
  chmod 0640 /etc/xray-logview-isolated/tls.crt /etc/xray-logview-isolated/tls.key
fi

cat > /etc/xray-logview-isolated.env <<EOF
LOGVIEW_USER=$ADMIN_USER
LOGVIEW_PASSWORD=$ADMIN_PASSWORD
MANAGEMENT_DB_PATH=$STATE/management.db
ACCESS_DB_PATH=$STATE/access.db
DEVICE_REGISTRY_PATH=$REGISTRY
GEO_CACHE_PATH=$CACHE/geo.json
CREDENTIAL_SOCKET_PATH=$SOCKET
XRAY_SYSTEMD_UNIT=$XRAY_UNIT
XRAY_PUBLIC_HOST=$PUBLIC_HOST
XRAY_STATS_SERVER=127.0.0.1:$XRAY_API_PORT
EOF
chown root:root /etc/xray-logview-isolated.env
chmod 0600 /etc/xray-logview-isolated.env

export PROXY_HOST PROXY_PORT PROXY_USER PROXY_PASS XRAY_API_PORT
if ! curl --max-time 20 --socks5-hostname "$PROXY_USER:$PROXY_PASS@$PROXY_HOST:$PROXY_PORT" -sSf https://api.ipify.org >/dev/null; then
  echo "SOCKS5 proxy preflight failed; refusing to start isolated Xray"
  exit 23
fi
python3 - <<'PY'
import json
import os
import secrets
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

config_path = Path("/opt/xray-logview-isolated/xray/config.json")
registry_path = Path("/opt/xray-logview-isolated/etc/devices.json")
output = subprocess.check_output(["/usr/local/bin/xray", "x25519"], text=True)
keys = {}
for line in output.splitlines():
    if ":" in line:
        label, value = line.split(":", 1)
        keys[label.strip().lower()] = value.strip()
private_key = keys.get("private key") or keys.get("privatekey")
if not private_key:
    raise SystemExit("xray x25519 did not return a private key")
config = {
    "log": {"loglevel": "warning"},
    "stats": {},
    "api": {"tag": "api", "services": ["StatsService", "HandlerService", "RoutingService"]},
    "policy": {
        "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
        "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
    },
    "inbounds": [
        {
            "tag": "vless-reality-in", "listen": "0.0.0.0", "port": 10086,
            "protocol": "vless",
            "settings": {"clients": [{
                "id": str(uuid.uuid4()), "flow": "xtls-rprx-vision",
                "email": "legacy-shared@internal",
            }], "decryption": "none"},
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": {
                    "show": False, "dest": "www.cloudflare.com:443", "xver": 0,
                    "serverNames": ["www.cloudflare.com"], "privateKey": private_key,
                    "shortIds": [secrets.token_hex(8)],
                },
            },
        },
        {
            "tag": "api-in", "listen": "127.0.0.1", "port": int(os.environ.get("XRAY_API_PORT", "10085")),
            "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"},
        },
    ],
    "outbounds": [
        {"tag": "socks-egress", "protocol": "socks", "settings": {"servers": [{
            "address": os.environ["PROXY_HOST"], "port": int(os.environ["PROXY_PORT"]),
            "users": [{"user": os.environ["PROXY_USER"], "pass": os.environ["PROXY_PASS"]}],
        }]}},
        {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}},
    ],
    "routing": {"domainStrategy": "AsIs", "rules": [
        {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
        {"type": "field", "ruleTag": "block-quic-udp443", "network": "udp", "port": "443", "outboundTag": "block"},
        {"type": "field", "inboundTag": ["vless-reality-in"], "outboundTag": "socks-egress"},
    ]},
}
config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
os.chmod(config_path, 0o640)
registry_path.write_text(json.dumps({"version": 1, "devices": [{
    "id": "legacy-shared@internal", "name": "隔离实例默认凭据", "owner_user_id": "",
    "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
}]}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
os.chmod(registry_path, 0o640)
PY
chown root:xray-isolated "$CONFIG"
chown root:xray-admin-isolated "$REGISTRY"
/usr/local/bin/xray run -test -config "$CONFIG"

cat > /etc/systemd/system/xray-isolated.service <<EOF
[Unit]
Description=Isolated Xray VLESS instance via SOCKS5 egress
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=xray-isolated
Group=xray-isolated
ExecStart=/usr/local/bin/xray run -config $CONFIG
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryMax=384M
TasksMax=32
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/xray-credential-admin-isolated.socket <<EOF
[Unit]
Description=Socket for isolated Xray credential administration
[Socket]
ListenStream=$SOCKET
SocketUser=root
SocketGroup=xray-admin-isolated
SocketMode=0660
Accept=yes
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
EOF

cat > /etc/systemd/system/xray-credential-admin-isolated@.service <<EOF
[Unit]
Description=One-shot isolated Xray credential administration request
[Service]
Type=exec
User=root
Group=root
Environment=XRAY_PUBLIC_HOST=$PUBLIC_HOST
Environment=XRAY_CREDENTIAL_CONFIG_PATH=$CONFIG
Environment=XRAY_CREDENTIAL_REGISTRY_PATH=$REGISTRY
Environment=XRAY_CREDENTIAL_LOCK_PATH=/run/lock/xray-credential-admin-isolated.lock
Environment=XRAY_CREDENTIAL_BACKUP_DIR=$BACKUPS
Environment=XRAY_SERVICE=$XRAY_SERVICE
Environment=XRAY_BIN=/usr/local/bin/xray
ExecStart=/usr/bin/python3 $APP/credential_admin.py
StandardInput=socket
StandardOutput=socket
StandardError=journal
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=$APP/xray $APP/etc /run/lock $BACKUPS
RestrictSUIDSGID=true
LockPersonality=true
MemoryMax=64M
TasksMax=16
TimeoutStartSec=30
EOF

cat > /etc/systemd/system/xray-logview-isolated.service <<EOF
[Unit]
Description=Isolated Xray administrator console
After=network-online.target xray-isolated.service xray-credential-admin-isolated.socket
Wants=network-online.target xray-credential-admin-isolated.socket
[Service]
Type=simple
User=xray-admin-isolated
Group=xray-admin-isolated
SupplementaryGroups=systemd-journal
EnvironmentFile=/etc/xray-logview-isolated.env
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=TZ=Asia/Shanghai
CacheDirectory=xray-logview-isolated
CacheDirectoryMode=0750
StateDirectory=xray-logview-isolated
StateDirectoryMode=0750
UMask=0077
ExecStart=/usr/bin/python3 $APP/server.py --host 0.0.0.0 --port $ADMIN_PORT --cert /etc/xray-logview-isolated/tls.crt --key /etc/xray-logview-isolated/tls.key
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryMax=384M
TasksMax=32
ReadWritePaths=$STATE $CACHE
EOF

systemctl daemon-reload
if modprobe tcp_bbr 2>/dev/null; then
  echo "tcp_bbr" > /etc/modules-load.d/xray-bbr.conf
  cat > /etc/sysctl.d/99-xray-bbr.conf <<'SYSCTL'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 32768
net.ipv4.tcp_mtu_probing = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.netdev_max_backlog = 4096
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5
net.ipv4.tcp_fin_timeout = 15
net.ipv4.ip_local_port_range = 10240 65535
SYSCTL
  sysctl --system >/dev/null 2>&1 || true
  DEFAULT_IFACE=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
  if [ -n "${DEFAULT_IFACE:-}" ]; then
    tc qdisc replace dev "$DEFAULT_IFACE" root fq 2>/dev/null || true
  fi
fi
systemctl enable --now xray-isolated.service
systemctl enable --now xray-credential-admin-isolated.socket
systemctl enable --now xray-logview-isolated.service

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow $XRAY_PORT/tcp comment 'isolated xray vless'
  ufw allow $ADMIN_PORT/tcp comment 'isolated xray admin'
fi

printf '\n=== DEPLOYED SERVICES ===\n'
systemctl is-active xray.service xray-isolated.service xray-logview.service xray-logview-isolated.service xray-credential-admin-isolated.socket
printf '\n=== LISTENING ===\n'
ss -lntup | grep -E ':(443|8443|9443|10086)\\b' || true
printf '\n=== SOCKS5 EGRESS CHECK ===\n'
curl --max-time 20 --socks5-hostname "$PROXY_USER:$PROXY_PASS@$PROXY_HOST:$PROXY_PORT" -sS https://api.ipify.org
printf '\n=== ISOLATED ADMIN HEALTH ===\n'
curl -k -sS -o /dev/null -w 'status=%{http_code}\\n' https://127.0.0.1:$ADMIN_PORT/login
touch "$APP/.deployed"
