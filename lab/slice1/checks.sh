#!/bin/sh
# Runs the Phase 1 Slice 1 acceptance checks (docs/acceptance/phase-1.md, S1-01
# to S1-10) against the lab made by setup.sh, and prints a Markdown report:
#
#   ./checks.sh | tee results/$(date +%F)-run.md
#
# Never reads or prints a private key. S1-04 to S1-08 change the tunnel
# briefly and put it back. S1-07 reboots vm-a.
set -u

A=vm-a
B=vm-b
A_ADDR=10.200.0.1
B_ADDR=10.200.0.2
FAILS=0

as_root() { vm=$1; shift; multipass exec "$vm" -- sudo "$@"; }
in_vm() { vm=$1; shift; multipass exec "$vm" -- "$@"; }
# Hides a command's output unless it fails (see setup.sh: never send
# multipass exec output straight to /dev/null on macOS).
quiet() { _out=$("$@" 2>&1) || { printf '%s\n' "$_out" >&2; return 1; }; }
lan_ip() { multipass info "$1" | awk '/IPv4/ {print $2; exit}'; }
loss() { grep -o '[0-9.]*% packet loss' || echo "no ping summary"; }

# report ID PASS|FAIL summary evidence
report() {
  [ "$2" = PASS ] || FAILS=$((FAILS + 1))
  printf '\n## %s: %s\n\n%s\n\n```\n%s\n```\n' "$1" "$2" "$3" "$4"
}

# Seconds until VM $1 can ping $2, measured inside the VM; "timeout" after $3 s.
seconds_until_ping() {
  in_vm "$1" sh -c 'start=$(date +%s)
    while ! ping -c 1 -W 1 '"$2"' >/dev/null 2>&1; do
      [ $(( $(date +%s) - start )) -ge '"$3"' ] && { echo timeout; exit 0; }
      sleep 0.5
    done
    echo $(( $(date +%s) - start ))'
}

A_PUB=$(as_root $A cat /etc/wireguard/publickey)
B_PUB=$(as_root $B cat /etc/wireguard/publickey)

printf '# Phase 1 Slice 1 lab run\n\n'
printf -- '- Date: %s\n' "$(date '+%Y-%m-%d %H:%M %Z')"
printf -- '- Host: macOS %s, %s\n' "$(sw_vers -productVersion)" "$(uname -m)"
printf -- '- Multipass: %s\n' "$(multipass version | head -1)"
for vm in $A $B; do
  printf -- '- %s: %s, kernel %s, %s, lab network %s\n' "$vm" \
    "$(in_vm $vm sh -c 'lsb_release -ds 2>/dev/null')" "$(in_vm $vm uname -r)" \
    "$(in_vm $vm wg --version | cut -d' ' -f1-2)" "$(lan_ip $vm)"
done

# S1-01 ---------------------------------------------------------------------
ev=""; st=PASS
for vm in $A $B; do
  key=$(as_root $vm stat -c '%a %U' /etc/wireguard/privatekey)
  dir=$(as_root $vm stat -c '%a %U' /etc/wireguard)
  inconf=$(as_root $vm grep -c '^PrivateKey' /etc/wireguard/wg0.conf || true)
  shown=$(as_root $vm wg show wg0 | grep 'private key' | sed 's/^ *//')
  ev="$ev$vm: privatekey $key | /etc/wireguard $dir | PrivateKey lines in wg0.conf: $inconf | wg show: $shown
"
  [ "$key" = "600 root" ] && [ "$dir" = "700 root" ] && [ "$inconf" = 0 ] || st=FAIL
done
report S1-01 $st "Tests that each private key is root-only (file 600, folder 700), absent from wg0.conf and hidden by \`wg show\`. The scripts only ever read public keys. \`scan-for-keys.sh\` checks this report for key material afterwards." "$ev"

# S1-02 ---------------------------------------------------------------------
ab=$(in_vm $A ping -c 3 -W 2 $B_ADDR 2>&1 | loss)
ba=$(in_vm $B ping -c 3 -W 2 $A_ADDR 2>&1 | loss)
hs=$(as_root $A wg show wg0 latest-handshakes | cut -f2)
age=$(( $(in_vm $A date +%s) - hs ))
st=FAIL
[ "$ab" = "0% packet loss" ] && [ "$ba" = "0% packet loss" ] && [ "$age" -lt 120 ] && st=PASS
report S1-02 $st "Tests that both directions work over the tunnel and the latest handshake is recent." \
"$A -> $B_ADDR: $ab
$B -> $A_ADDR: $ba
latest handshake on $A: ${age}s ago (must be under 120s)"

# S1-03 ---------------------------------------------------------------------
aa=$(as_root $A wg show wg0 allowed-ips | cut -f2)
ba_=$(as_root $B wg show wg0 allowed-ips | cut -f2)
ra=$(in_vm $A ip route get 8.8.8.8 | head -1)
rb=$(in_vm $B ip route get 8.8.8.8 | head -1)
st=FAIL
[ "$aa" = "$B_ADDR/32" ] && [ "$ba_" = "$A_ADDR/32" ] && ! echo "$ra$rb" | grep -q 'dev wg0' && st=PASS
report S1-03 $st "Tests that each peer allows only the other's single tunnel address, and that Internet traffic does not use the tunnel." \
"$A allows from $B: $aa
$B allows from $A: $ba_
$A route to 8.8.8.8: $ra
$B route to 8.8.8.8: $rb"

# S1-04 ---------------------------------------------------------------------
as_root $B ip addr add 10.200.0.99/32 dev wg0
sent0=$(as_root $B wg show wg0 transfer | cut -f3)
spoof=$(in_vm $B ping -c 3 -W 2 -I 10.200.0.99 $A_ADDR 2>&1 | loss)
sent1=$(as_root $B wg show wg0 transfer | cut -f3)
as_root $B ip addr del 10.200.0.99/32 dev wg0
normal=$(in_vm $B ping -c 3 -W 2 $A_ADDR 2>&1 | loss)
st=FAIL
[ "$spoof" = "100% packet loss" ] && [ "$sent1" -gt "$sent0" ] && [ "$normal" = "0% packet loss" ] && st=PASS
report S1-04 $st "Tests that packets from an address $B was not assigned (10.200.0.99) are sent through the tunnel but dropped by $A, while normal traffic still works." \
"ping from 10.200.0.99: $spoof
bytes $B sent through the tunnel: $sent0 -> $sent1
ping from $B_ADDR afterwards: $normal"

# S1-05 ---------------------------------------------------------------------
# Ubuntu's AppArmor profile for wg only lets it read key files under /etc/wireguard.
as_root $B sh -c 'umask 077; wg genkey > /etc/wireguard/s1-05-unknown.key; wg set wg0 private-key /etc/wireguard/s1-05-unknown.key'
unknown=$(in_vm $B ping -c 3 -W 2 $A_ADDR 2>&1 | loss)
as_root $B sh -c 'wg set wg0 private-key /etc/wireguard/privatekey; shred -u /etc/wireguard/s1-05-unknown.key'
rec=$(seconds_until_ping $B $A_ADDR 60)
st=FAIL
[ "$unknown" = "100% packet loss" ] && [ "$rec" != timeout ] && st=PASS
report S1-05 $st "Tests that $B cannot connect with a key $A does not know, and reconnects once its real key is restored. The throwaway key is generated and shredded inside $B." \
"ping with unknown key: $unknown
seconds to reconnect after restoring the real key: $rec"

# S1-06 ---------------------------------------------------------------------
as_root $A wg set wg0 peer "$B_PUB" remove
removed=$(in_vm $B ping -c 3 -W 2 $A_ADDR 2>&1 | loss)
as_root $A wg set wg0 peer "$B_PUB" allowed-ips $B_ADDR/32
rec=$(seconds_until_ping $B $A_ADDR 60)
st=FAIL
[ "$removed" = "100% packet loss" ] && [ "$rec" != timeout ] && st=PASS
report S1-06 $st "Tests that removing $B as a peer on $A cuts $B off at once (the WireGuard basis for revocation), and that re-adding it restores access." \
"ping right after removal: $removed
seconds to reconnect after re-adding: $rec"

# S1-07 ---------------------------------------------------------------------
enabled=$(as_root $A systemctl is-enabled wg-quick@wg0)
ip0=$(lan_ip $A)
t0=$(date +%s)
quiet multipass restart $A
rec=$(seconds_until_ping $B $A_ADDR 180)
total=$(( $(date +%s) - t0 ))
ip1=$(lan_ip $A)
st=FAIL
[ "$enabled" = enabled ] && [ "$rec" != timeout ] && [ "$total" -le 60 ] && st=PASS
report S1-07 $st "Tests that the tunnel comes back after a reboot of $A with no manual step. Target (proposed): working again within 60 s of the restart command." \
"wg-quick@wg0 at boot: $enabled
seconds from restart command to working ping: $total (of which waiting after the VM was up: $rec)
$A lab address before / after: $ip0 / $ip1"

# S1-08 ---------------------------------------------------------------------
as_root $B systemctl stop wg-quick@wg0
down=$(in_vm $B ping -c 2 -W 2 $A_ADDR 2>&1 | loss)
route_down=$(in_vm $B ip route get $A_ADDR | head -1)
as_root $B systemctl start wg-quick@wg0
rec=$(seconds_until_ping $B $A_ADDR 60)
route_up=$(in_vm $B ip route get $A_ADDR | head -1)
st=FAIL
[ "$down" = "100% packet loss" ] && [ "$rec" != timeout ] && st=PASS
report S1-08 $st "Tests that stopping the tunnel on $B stops traffic and starting it restores traffic. The route while down shows where traffic for the tunnel address goes when the tunnel is off." \
"ping while down: $down
route to $A_ADDR while down: $route_down
seconds to recover after start: $rec
route to $A_ADDR after start: $route_up"

# S1-09 ---------------------------------------------------------------------
mtu=$(in_vm $A cat /sys/class/net/wg0/mtu)
lanif=$(in_vm $A ip route show default | awk '{print $5; exit}')
lanmtu=$(in_vm $A cat /sys/class/net/$lanif/mtu)
fits=$(in_vm $A ping -M do -s 1392 -c 3 -W 2 $B_ADDR 2>&1 | loss)
over=$(in_vm $A ping -M do -s 1393 -c 1 -W 2 $B_ADDR 2>&1 | head -2 | tr '\n' ' ')
st=FAIL
[ "$mtu" = 1420 ] && [ "$fits" = "0% packet loss" ] && echo "$over" | grep -qi 'too long' && st=PASS
report S1-09 $st "Tests that the tunnel MTU is 1420 (lab network MTU minus 80 bytes of WireGuard overhead), that full-size packets pass, and that one byte more is refused cleanly instead of being lost." \
"lab network interface $lanif MTU: $lanmtu
wg0 MTU: $mtu
1392-byte ping, do-not-fragment (1420 on the wire): $fits
1393-byte ping, do-not-fragment: $over"

# S1-10 ---------------------------------------------------------------------
fa=$(as_root $A ufw status verbose)
fb=$(as_root $B ufw status verbose)
st=FAIL
# Slice 2's setup adds UDP 51821 on $A for the engine's svpn0 (lab/slice2).
echo "$fa" | grep -q 'Status: active' && echo "$fb" | grep -q 'Status: active' \
  && [ "$(echo "$fa" | grep -v '51821/udp' | grep -c 'ALLOW IN')" = 4 ] && echo "$fa" | grep -q '51820/udp' \
  && [ "$(echo "$fb" | grep -c 'ALLOW IN')" = 2 ] && ! echo "$fb" | grep -q '5182[01]' && st=PASS
report S1-10 $st "Tests that both firewalls are on and that, besides SSH (which Multipass needs to manage the VMs), the only inbound rules are UDP 51820 on $A and, once Slice 2 is set up, UDP 51821 on $A." \
"== $A
$fa

== $B
$fb"

printf '\n## Summary\n\n%s of 10 checks failed. S1-11 (reproducibility) is covered by lab/README.md and this report.\n' "$FAILS"
[ "$FAILS" = 0 ]
