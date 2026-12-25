#!/bin/sh
# Smart VPN lab, Phase 1 Slice 1: two Ubuntu VMs joined by a WireGuard tunnel.
# Runs on macOS with Multipass. What is tested: docs/acceptance/phase-1.md.
#
# Private keys are generated inside each VM and never leave it. This script
# never reads a private key: wg0.conf loads it from a root-only file with
# PostUp, so the key is not even in the configuration file.
#
# Safe to run again: existing VMs and keys are kept.
#
# IMAGE picks the Ubuntu image (default: current LTS). On a connection that
# breaks long downloads, download and verify the image first, then pass it:
#   IMAGE=file:///full/path/ubuntu-26.04-server-cloudimg-arm64.img ./setup.sh
set -eu

IMAGE=${IMAGE:-lts}

A=vm-a
B=vm-b
A_ADDR=10.200.0.1   # lab-only overlay range 10.200.0.0/24, not the product's addressing plan
B_ADDR=10.200.0.2
PORT=51820

as_root() { vm=$1; shift; multipass exec "$vm" -- sudo "$@"; }

# Runs a command and hides its output unless it fails. Never send
# `multipass exec` output straight to /dev/null: on macOS (Multipass 1.17.2)
# the command then never returns once the VM prints anything.
quiet() { _out=$("$@" 2>&1) || { printf '%s\n' "$_out" >&2; return 1; }; }

for vm in $A $B; do
  if ! quiet multipass info "$vm"; then
    echo "== Creating $vm from $IMAGE (1 CPU, 1 GB RAM, 5 GB disk)"
    multipass launch "$IMAGE" --name "$vm" --cpus 1 --memory 1G --disk 5G
  fi
  # Right after launch the host side of the VM network may not be ready yet
  # ("No route to host"), so wait until the VM accepts commands.
  tries=0
  until quiet multipass exec "$vm" -- true; do
    tries=$((tries + 1))
    [ $tries -ge 30 ] && { echo "$vm does not accept commands after 60 s" >&2; exit 1; }
    sleep 2
  done
  echo "== Installing WireGuard tools on $vm"
  as_root "$vm" sh -c 'export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq wireguard-tools >/dev/null'
  echo "== Generating $vm's key pair inside the VM (kept if it already exists)"
  as_root "$vm" sh -c 'install -d -m 700 /etc/wireguard
    if [ ! -f /etc/wireguard/privatekey ]; then (umask 077; wg genkey > /etc/wireguard/privatekey); fi
    wg pubkey < /etc/wireguard/privatekey > /etc/wireguard/publickey'
done

# Only public keys and the lab network address cross between VMs.
A_PUB=$(as_root $A cat /etc/wireguard/publickey)
B_PUB=$(as_root $B cat /etc/wireguard/publickey)
A_LAN=$(multipass info $A | awk '/IPv4/ {print $2; exit}')

write_conf() { as_root "$1" sh -c 'umask 077; cat > /etc/wireguard/wg0.conf'; }

echo "== Writing wg0.conf on $A (listens on UDP $PORT)"
write_conf $A <<EOF
# Smart VPN lab, Phase 1 Slice 1. The private key is loaded from a root-only file.
[Interface]
Address = $A_ADDR/24
ListenPort = $PORT
PostUp = wg set %i private-key /etc/wireguard/privatekey

[Peer]
# $B: only its own tunnel address is allowed.
PublicKey = $B_PUB
AllowedIPs = $B_ADDR/32
EOF

echo "== Writing wg0.conf on $B (connects to $A at $A_LAN:$PORT)"
write_conf $B <<EOF
# Smart VPN lab, Phase 1 Slice 1. The private key is loaded from a root-only file.
[Interface]
Address = $B_ADDR/24
PostUp = wg set %i private-key /etc/wireguard/privatekey

[Peer]
# $A: only its own tunnel address is allowed.
PublicKey = $A_PUB
AllowedIPs = $A_ADDR/32
Endpoint = $A_LAN:$PORT
# A packet every 25 s keeps firewall state open, so $A can always reach $B.
PersistentKeepalive = 25
EOF

echo "== Turning on the firewall: SSH for Multipass on both, UDP $PORT on $A only"
for vm in $A $B; do quiet as_root $vm ufw allow OpenSSH; done
quiet as_root $A ufw allow $PORT/udp
for vm in $A $B; do quiet as_root $vm ufw --force enable; done

echo "== Starting the tunnel and enabling it at boot"
for vm in $A $B; do
  quiet as_root $vm systemctl enable wg-quick@wg0
  as_root $vm systemctl restart wg-quick@wg0
done

echo "Lab ready. Next: ./checks.sh | tee results/\$(date +%F)-run.md"
