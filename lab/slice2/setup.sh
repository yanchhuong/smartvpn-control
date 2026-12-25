#!/bin/sh
# Smart VPN lab, Phase 1 Slice 2: the Go Engine on the two Slice 1 VMs.
# Needs the Slice 1 lab (../slice1/setup.sh) and Go on this Mac.
#
#   ./setup.sh
#
# Builds the engine for Linux, installs it on vm-a and vm-b, has each VM
# generate its own key pair with the engine, writes each engine configuration
# (public keys only) and applies it. The private keys never leave their VM.
#
# The engine's interface svpn0 runs beside Slice 1's wg0 and does not touch it:
#   vm-a 10.201.0.1/32, listens on UDP 51821
#   vm-b 10.201.0.2/32, connects to vm-a, keepalive 25 s
# /32 addresses mean the only routes are the ones the engine adds, so a
# missing route is visible (S2-05).
#
# Safe to run again: existing keys are kept and apply changes only what differs.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
GO_DIR="$HERE/../../vpn client"
BIN=$GO_DIR/bin/smartvpn-engine-linux-arm64
A=vm-a
B=vm-b
PORT=51821
CONF=/etc/smart-vpn/engine.json

as_root() { vm=$1; shift; multipass exec "$vm" -- sudo "$@"; }
# See ../slice1/setup.sh: never send `multipass exec` output to /dev/null.
quiet() { _out=$("$@" 2>&1) || { printf '%s\n' "$_out" >&2; return 1; }; }

for vm in $A $B; do
  quiet multipass exec "$vm" -- true || { echo "$vm is not running; run ../slice1/setup.sh first" >&2; exit 1; }
done

echo "== Building the engine for linux/arm64"
(cd "$GO_DIR" && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/smartvpn-engine)
shasum -a 256 "$BIN"

for vm in $A $B; do
  echo "== Installing the engine on $vm"
  multipass transfer "$BIN" "$vm:/tmp/smartvpn-engine"
  as_root "$vm" sh -c 'install -m 0755 -o root -g root /tmp/smartvpn-engine /usr/local/bin/smartvpn-engine && rm -f /tmp/smartvpn-engine'
  echo "== Key pair on $vm (generated inside the VM; kept if it exists)"
  if pub=$(as_root "$vm" smartvpn-engine pubkey 2>&1); then
    echo "kept the existing key; public key: $pub"
  else
    as_root "$vm" smartvpn-engine keygen
  fi
done

A_PUB=$(as_root $A smartvpn-engine pubkey)
B_PUB=$(as_root $B smartvpn-engine pubkey)
A_LAN=$(multipass info $A | awk '/IPv4/ {print $2; exit}')

write_conf() { as_root "$1" sh -c "install -d -m 0755 /etc/smart-vpn && umask 022 && cat > $CONF"; }

echo "== Writing $CONF on $A"
write_conf $A <<EOF
{
  "interface": {"name": "svpn0", "address": "10.201.0.1/32", "listen_port": $PORT},
  "peers": [
    {"name": "vm-b", "public_key": "$B_PUB", "allowed_ips": ["10.201.0.2/32"]}
  ]
}
EOF

echo "== Writing $CONF on $B (vm-a at $A_LAN:$PORT)"
write_conf $B <<EOF
{
  "interface": {"name": "svpn0", "address": "10.201.0.2/32"},
  "peers": [
    {"name": "vm-a", "public_key": "$A_PUB", "allowed_ips": ["10.201.0.1/32"],
     "endpoint": "$A_LAN:$PORT", "persistent_keepalive_seconds": 25}
  ]
}
EOF

echo "== Opening UDP $PORT on $A only"
quiet as_root $A ufw allow $PORT/udp

for vm in $A $B; do
  echo "== Applying on $vm"
  as_root "$vm" smartvpn-engine apply -config $CONF
done

echo "== Done. Status from $B:"
sleep 2
as_root $B smartvpn-engine status -config $CONF || true
