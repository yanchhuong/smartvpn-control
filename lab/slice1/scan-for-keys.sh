#!/bin/sh
# Confirms that the given files contain no WireGuard private key from either
# VM: Slice 1's /etc/wireguard/privatekey and, once Slice 2 has run, the
# engine's /var/lib/smart-vpn/wireguard.key. The files are copied into each
# VM and compared there, so the private keys never leave their VM.
#
#   ./scan-for-keys.sh results/2026-12-23-run.md setup.sh checks.sh
set -eu
[ $# -gt 0 ] || { echo "usage: $0 FILE..." >&2; exit 2; }

bundle=$(mktemp)
trap 'rm -f "$bundle"' EXIT
cat "$@" > "$bundle"

for vm in vm-a vm-b; do
  multipass transfer "$bundle" "$vm:/tmp/scan-target"
  n=$(multipass exec "$vm" -- sudo sh -c 'n=0; k=0
    for key in /etc/wireguard/privatekey /var/lib/smart-vpn/wireguard.key; do
      [ -f "$key" ] || continue
      k=$((k + 1))
      n=$((n + $(grep -c -F -f "$key" /tmp/scan-target || true)))
    done
    rm -f /tmp/scan-target
    echo "$n $k"')
  echo "$vm: its ${n#* } private key(s) appear ${n% *} time(s) in: $*"
  [ "${n% *}" = 0 ] && [ "${n#* }" -gt 0 ] || exit 1
done
