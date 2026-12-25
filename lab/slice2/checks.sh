#!/bin/sh
# Runs the Phase 1 Slice 2 acceptance checks (docs/acceptance/phase-1.md,
# S2-01 to S2-07) plus three extra safety checks against the lab made by
# setup.sh. Writes two files and prints where they are:
#
#   results/<RUN>.md          the report
#   results/<RUN>-engine.log  every engine command run and its full output
#
#   RUN=2026-12-23-run-1 ./checks.sh
#
# Never reads or prints a private key: it uses only `wg show` sub-commands
# that omit it (never `wg show ... dump` or `wg showconf`). Both output files
# are scanned for key material inside the VMs at the end.
#
# The checks take the engine's tunnel down and up several times and wait
# about three minutes for a handshake to go stale. Slice 1's wg0 must stay
# untouched throughout (X2).
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
GO_DIR="$HERE/../../vpn client"
RUN=${RUN:-$(date +%F)-run}
REPORT=$HERE/results/$RUN.md
LOG=$HERE/results/$RUN-engine.log
A=vm-a
B=vm-b
A_ADDR=10.201.0.1
B_ADDR=10.201.0.2
CONF=/etc/smart-vpn/engine.json
DUMMY_KEY=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= # a valid public key nobody has
FAILS=0
TOTAL=0

mkdir -p "$HERE/results"
: > "$REPORT"
: > "$LOG"

in_vm() { vm=$1; shift; multipass exec "$vm" -- "$@"; }
as_root() { vm=$1; shift; multipass exec "$vm" -- sudo "$@"; }
# See ../slice1/setup.sh: never send `multipass exec` output to /dev/null.
quiet() { _out=$("$@" 2>&1) || { printf '%s\n' "$_out" >&2; return 1; }; }
loss() { grep -o '[0-9.]*% packet loss' || echo "no ping summary"; }
progress() { printf '== %s\n' "$*" >&2; }
out() { printf '%s\n' "$*" >> "$REPORT"; }
lan_ip() { multipass info "$1" | awk '/IPv4/ {print $2; exit}'; }

# eng VM ARGS...: runs the engine as root in VM and prints its output followed
# by "exit N". Every call is also written to the engine log.
eng() {
  vm=$1; shift
  _o=$(multipass exec "$vm" -- sh -c 'sudo smartvpn-engine "$@" 2>&1; echo "exit $?"' sh "$@")
  printf '[%s] $ smartvpn-engine %s\n%s\n\n' "$vm" "$*" "$_o" >> "$LOG"
  printf '%s\n' "$_o"
}
code_of() { printf '%s\n' "$1" | tail -1 | sed 's/^exit //'; }
state_of() { printf '%s\n' "$1" | sed -n 's/^  peer [^ ]* ([^)]*): //p' | head -1; }

# report ID PASS|FAIL summary evidence
report() {
  TOTAL=$((TOTAL + 1))
  [ "$2" = PASS ] || FAILS=$((FAILS + 1))
  printf '\n## %s: %s\n\n%s\n\n```\n%s\n```\n' "$1" "$2" "$3" "$4" >> "$REPORT"
}

# Everything about an interface that a refused change must leave as it was,
# from commands that never show a private key.
fingerprint() {
  as_root "$1" sh -c "wg show $2 public-key; wg show $2 listen-port; wg show $2 allowed-ips
    wg show $2 endpoints; wg show $2 persistent-keepalive
    ip -o addr show dev $2; ip route show dev $2; ip -o link show $2" 2>&1 | shasum -a 256 | cut -c1-16
}

# Seconds until the engine on VM $1 reports peer state $2; "timeout" after $3 s.
wait_state() {
  in_vm "$1" sh -c 'start=$(date +%s)
    while ! sudo smartvpn-engine status -json -config '"$CONF"' 2>/dev/null | grep -q "\"state\": \"'"$2"'\""; do
      [ $(( $(date +%s) - start )) -ge '"$3"' ] && { echo timeout; exit 0; }
      sleep 1
    done
    echo $(( $(date +%s) - start ))'
}

# put VM PATH: writes stdin to PATH inside VM, as root.
put() { as_root "$1" sh -c "umask 022; cat > $2"; }

A_PUB=$(as_root $A smartvpn-engine pubkey)
B_PUB=$(as_root $B smartvpn-engine pubkey)
A_LAN=$(lan_ip $A)
WG0_A0=$(fingerprint $A wg0)
WG0_B0=$(fingerprint $B wg0)

out "# Phase 1 Slice 2 lab run"
out ""
out "- Date: $(date '+%Y-%m-%d %H:%M %Z')"
out "- Host: macOS $(sw_vers -productVersion), $(uname -m), $(go version | cut -d' ' -f3-)"
out "- Multipass: $(multipass version | head -1)"
for vm in $A $B; do
  out "- $vm: $(in_vm $vm sh -c 'lsb_release -ds 2>/dev/null'), kernel $(in_vm $vm uname -r), lab network $(lan_ip $vm)"
  out "  engine $(as_root $vm sha256sum /usr/local/bin/smartvpn-engine | cut -c1-16)…, public key $(printf '%s' "$(as_root $vm smartvpn-engine pubkey)" | cut -c1-8)…"
done
out "- Engine commands and their full output: \`$(basename "$LOG")\`"

# S2-06 (unit tests) ------------------------------------------------------
progress "S2-06 unit tests on this Mac"
ut=$(cd "$GO_DIR" && go vet ./... 2>&1 && GOOS=linux GOARCH=arm64 go vet ./... 2>&1 && go test -count=1 ./... 2>&1)
rc=$?; st=FAIL; [ $rc = 0 ] && st=PASS
report S2-06 $st "Tests that \`go vet\` (for macOS and Linux) and every unit test pass: validation, plan/apply/verify against a fake device, status states, key storage and redaction. This script is the integration test against the lab VMs." "$ut"

# S2-01 (storage) ---------------------------------------------------------
progress "S2-01 key storage"
ev=""; st=PASS
for vm in $A $B; do
  modes=$(as_root $vm stat -c '%a %U' /var/lib/smart-vpn /var/lib/smart-vpn/wireguard.key | tr '\n' ' ')
  iface=$(as_root $vm wg show svpn0 public-key)
  engine=$(as_root $vm smartvpn-engine pubkey)
  shown=$(as_root $vm wg show svpn0 | grep 'private key' | sed 's/^ *//')
  inconf=$(as_root $vm grep -ci private $CONF || true)
  ev="${ev}$vm: key folder, key file: $modes| interface key matches the engine's key store: $([ "$iface" = "$engine" ] && echo yes || echo NO) | wg show: $shown | lines mentioning 'private' in $CONF: $inconf
"
  [ "$modes" = "700 root 600 root " ] && [ "$iface" = "$engine" ] && [ "$inconf" = 0 ] || st=FAIL
done
report "S2-01 (storage)" $st "Tests that each VM's engine generated its own key, that the private key file is root-only (file 600 in a 700 folder) and absent from the configuration, and that the interface uses that key. The service user is root for now: the engine needs CAP_NET_ADMIN, and a dedicated service account comes with the installer (Slice 4). The output scan is at the end of this report; unit tests TestPrintingNeverShowsTheKey and TestLoggingNeverShowsTheKey check redaction in code." "$ev"

# S2-02 and S2-05 (waiting-for-handshake) ---------------------------------
progress "S2-02 fresh apply with read-back"
dn_b=$(eng $B down -config $CONF)
dn_a=$(eng $A down -config $CONF)
gone=$(in_vm $B sh -c 'ip link show svpn0 2>&1 | head -1')
ap_a=$(eng $A apply -config $CONF)
st_wait=$(eng $A status -config $CONF)
ap_b=$(eng $B apply -config $CONF)
conn_b=$(wait_state $B connected 30)
conn_a=$(wait_state $A connected 30)
rb_a=$(as_root $A sh -c 'echo "allowed-ips: $(wg show svpn0 allowed-ips)"; echo "listen-port: $(wg show svpn0 listen-port)"
  echo "address: $(ip -o -4 addr show dev svpn0 | awk "{print \$4}")"; echo "routes: $(ip route show dev svpn0 | tr "\n" ";")"
  echo "alias: $(ip -d link show svpn0 | grep -o "alias [^ ]*")"')
rb_b=$(as_root $B sh -c 'echo "allowed-ips: $(wg show svpn0 allowed-ips)"; echo "endpoint: $(wg show svpn0 endpoints)"
  echo "keepalive: $(wg show svpn0 persistent-keepalive)"
  echo "address: $(ip -o -4 addr show dev svpn0 | awk "{print \$4}")"; echo "routes: $(ip route show dev svpn0 | tr "\n" ";")"
  echo "alias: $(ip -d link show svpn0 | grep -o "alias [^ ]*")"')
st=FAIL
printf '%s' "$ap_a" | grep -q '^verified' && printf '%s' "$ap_b" | grep -q '^verified' \
  && printf '%s\n' "$rb_a" | grep -qxF "allowed-ips: $B_PUB	$B_ADDR/32" \
  && printf '%s\n' "$rb_a" | grep -qxF 'listen-port: 51821' \
  && printf '%s\n' "$rb_a" | grep -qxF "address: $A_ADDR/32" \
  && printf '%s\n' "$rb_a" | grep -q "routes: $B_ADDR proto static scope link" \
  && printf '%s\n' "$rb_b" | grep -qxF "allowed-ips: $A_PUB	$A_ADDR/32" \
  && printf '%s\n' "$rb_b" | grep -qxF "endpoint: $A_PUB	$A_LAN:51821" \
  && printf '%s\n' "$rb_b" | grep -qxF "keepalive: $A_PUB	25" \
  && printf '%s\n' "$rb_b" | grep -qxF "address: $B_ADDR/32" \
  && printf '%s\n' "$rb_b" | grep -q "routes: $A_ADDR proto static scope link" \
  && printf '%s\n%s\n' "$rb_a" "$rb_b" | grep -c 'alias smart-vpn-engine' | grep -qx 2 \
  && [ "$conn_a" != timeout ] && [ "$conn_b" != timeout ] && st=PASS
report S2-02 $st "Tests that \`apply\` builds the tunnel from nothing, reads the device back and reports \"verified\" only when it matches, and that an independent read with \`wg\` and \`ip\` agrees with the configuration on both VMs. Also shows \`down\` removing the interface." \
"== down on $B, then $A
$dn_b
$dn_a
ip link show svpn0 on $B afterwards: $gone

== apply on $A
$ap_a

== apply on $B
$ap_b

== read back on $A with wg and ip
$rb_a

== read back on $B with wg and ip
$rb_b

seconds until status was connected: $B $conn_b, $A $conn_a"

# S2-03 ---------------------------------------------------------------------
progress "S2-03 refused configurations leave the tunnel unchanged"
peer() { printf '{"name": "vm-a", "public_key": "%s", "allowed_ips": [%s], "endpoint": "%s:51821", "persistent_keepalive_seconds": 25}' "${2:-$A_PUB}" "$1" "$A_LAN"; }
conf() { printf '{"interface": {"name": "%s", "address": "10.201.0.2/32"}, "peers": [%s]%s}\n' "${3:-svpn0}" "$1" "${2:-}"; }
fp0=$(fingerprint $B svpn0)
ev=""; st=PASS
try_bad() { # NAME CONFIG-JSON EXPECTED-TEXT
  printf '%s\n' "$2" | put $B /tmp/s2-bad.json
  r=$(eng $B apply -config /tmp/s2-bad.json)
  fp=$(fingerprint $B svpn0)
  c=$(code_of "$r")
  ok=yes
  [ "$c" = 3 ] && printf '%s' "$r" | grep -qF "$3" && [ "$fp" = "$fp0" ] || { ok=NO; st=FAIL; }
  ev="${ev}-- $1: exit $c, mentions \"$3\": $(printf '%s' "$r" | grep -qF "$3" && echo yes || echo NO), svpn0 unchanged: $([ "$fp" = "$fp0" ] && echo yes || echo NO)
$(printf '%s\n' "$r" | grep '^  - ' | head -3)
"
}
try_bad "IPv4 default route" "$(conf "$(peer '"0.0.0.0/0"')")" "would send all traffic"
try_bad "IPv6 default route" "$(conf "$(peer '"::/0"')")" "would send all traffic"
try_bad "full_tunnel flag set" "$(conf "$(peer '"0.0.0.0/0"')" ', "full_tunnel": true')" "full_tunnel is not supported yet"
try_bad "malformed public key" "$(conf "$(peer '"10.201.0.1/32"' not-a-key)")" "not a valid WireGuard public key"
# Built in a variable: macOS /bin/sh mangles escaped quotes nested in $(...).
other='{"name": "other", "public_key": "'$DUMMY_KEY'", "allowed_ips": ["10.201.0.1/32"]}'
try_bad "ranges overlapping between peers" "$(conf "$(peer '"10.201.0.0/24"'), $other")" "each address may belong to one peer only"
try_bad "range overlapping wg0's route" "$(conf "$(peer '"10.200.0.0/25"')")" "overlaps the existing route 10.200.0.0/24 on wg0"
try_bad "unknown field" '{"interface": {"name": "svpn0", "address": "10.201.0.2/32", "private_key": "x"}, "peers": []}' 'unknown field "private_key"'
quiet as_root $B rm -f /tmp/s2-bad.json
still=$(in_vm $B ping -c 3 -W 2 $A_ADDR 2>&1 | loss)
[ "$still" = "0% packet loss" ] || st=FAIL
report S2-03 $st "Tests that each invalid configuration is refused with exit code 3 and a reason, and that the running svpn0 is exactly as before (fingerprint of its keys, peers, ranges, endpoints, addresses, routes and link state). Stricter than the criterion: \`0.0.0.0/0\` is refused even with \`full_tunnel\`, which is not supported yet." \
"svpn0 fingerprint before: $fp0
$ev
ping $A_ADDR from $B afterwards: $still"

# S2-04 ---------------------------------------------------------------------
progress "S2-04 repeated apply during traffic"
hs0=$(as_root $B wg show svpn0 latest-handshakes | cut -f2)
rep=$(in_vm $B sh -c 'ping -i 0.2 -c 40 -W 1 '$A_ADDR' > /tmp/s2-04.txt 2>&1 & p=$!
  sleep 1
  for i in 1 2 3; do sudo smartvpn-engine apply -config '$CONF' 2>&1; echo "exit $?"; done
  wait $p; grep -o "[0-9]* packets transmitted.*loss" /tmp/s2-04.txt; rm -f /tmp/s2-04.txt')
printf '[%s] $ (3 x smartvpn-engine apply during a ping)\n%s\n\n' "$B" "$rep" >> "$LOG"
hs1=$(as_root $B wg show svpn0 latest-handshakes | cut -f2)
st=FAIL
[ "$(printf '%s\n' "$rep" | grep -c '^no changes')" = 3 ] && printf '%s' "$rep" | grep -q ' 0% packet loss' && st=PASS
report S2-04 $st "Tests that applying the same configuration three times while pinging through the tunnel changes nothing and loses no packets." \
"$rep
latest handshake (epoch seconds) before / after: $hs0 / $hs1"

# S2-05 ---------------------------------------------------------------------
progress "S2-05 status states"
ev=""; st=PASS
expect() { # LABEL OUTPUT WANT-STATE WANT-EXIT
  s=$(state_of "$2"); c=$(code_of "$2")
  mark=ok; [ "$s" = "$3" ] && [ "$c" = "$4" ] || { mark=WRONG; st=FAIL; }
  ev="${ev}-- $1: state $s, exit $c (want $3, exit $4): $mark
$(printf '%s\n' "$2" | sed -n '3p')
"
}
expect "$A after its apply, before $B's" "$st_wait" waiting-for-handshake 5
expect "$B healthy" "$(eng $B status -config $CONF)" connected 0

quiet as_root $B ip route del $A_ADDR/32 dev svpn0
expect "$B after deleting the route to $A_ADDR" "$(eng $B status -config $CONF)" route-missing 5
leak=$(in_vm $B ip route get $A_ADDR | head -1)
ev="${ev}   while the route is missing, traffic for $A_ADDR goes: $leak
"
fix=$(eng $B apply -config $CONF); ev="${ev}   apply: $(printf '%s\n' "$fix" | grep '^  - ' | tr '\n' ' ')
"
expect "$B after apply" "$(eng $B status -config $CONF)" connected 0

quiet as_root $B ip link set svpn0 down
expect "$B after setting svpn0 down" "$(eng $B status -config $CONF)" interface-down 5
fix=$(eng $B apply -config $CONF); ev="${ev}   apply: $(printf '%s\n' "$fix" | grep '^  - ' | tr '\n' ' ')
"
w=$(wait_state $B connected 30)
expect "$B after apply (connected after ${w}s)" "$(eng $B status -config $CONF)" connected 0

quiet as_root $B wg set svpn0 peer "$A_PUB" remove
expect "$B after removing peer $A" "$(eng $B status -config $CONF)" peer-missing 5
fix=$(eng $B apply -config $CONF); ev="${ev}   apply: $(printf '%s\n' "$fix" | grep '^  - ' | tr '\n' ' ')
"
w=$(wait_state $B connected 30)
expect "$B after apply (connected after ${w}s)" "$(eng $B status -config $CONF)" connected 0

progress "S2-05 waiting up to 200 s for $A's handshake with $B to go stale"
dn=$(eng $B down -config $CONF)
w=$(wait_state $A handshake-stale 200)
expect "$A, ${w}s after $B went down" "$(eng $A status -config $CONF)" handshake-stale 5
expect "$B while down" "$(eng $B status -config $CONF)" interface-missing 5
fix=$(eng $B apply -config $CONF)
wb=$(wait_state $B connected 30); wa=$(wait_state $A connected 30)
expect "$A after $B applied again (${wa}s)" "$(eng $A status -config $CONF)" connected 0
expect "$B after apply (${wb}s)" "$(eng $B status -config $CONF)" connected 0
report S2-05 $st "Tests that status says connected (exit 0) only with the interface up, the peer configured, a handshake under 180 s old and every allowed range routed through svpn0, and otherwise names the first thing missing (exit 5). Each fault is made by hand, then repaired by \`apply\`." "$ev"

# S2-07 ---------------------------------------------------------------------
progress "S2-07 roles"
fpb=$(fingerprint $B svpn0)
ev=""; st=PASS
for role in connector relay; do
  printf '%s\n' "$(conf "$(peer '"10.201.0.1/32"')" ", \"roles\": [\"client\", \"$role\"]")" | put $B /tmp/s2-role.json
  r=$(eng $B apply -config /tmp/s2-role.json)
  c=$(code_of "$r")
  [ "$c" = 3 ] && printf '%s' "$r" | grep -q "\"$role\" cannot be switched on" || st=FAIL
  ev="${ev}-- roles [client, $role]: exit $c
$(printf '%s\n' "$r" | grep '^  - ')
"
done
quiet as_root $B rm -f /tmp/s2-role.json
[ "$(fingerprint $B svpn0)" = "$fpb" ] || st=FAIL
val=$(eng $B validate -config $CONF | grep -v '^note:')
printf '%s' "$val" | grep -q 'roles \[client\]' || st=FAIL
bins=$(in_vm $B sh -c 'ls /usr/local/bin /usr/bin /usr/sbin | grep -i -e smartvpn -e smart-vpn' | tr '\n' ' ')
[ "$bins" = "smartvpn-engine " ] || st=FAIL
report S2-07 $st "Tests that one program, smartvpn-engine, runs with only the Client role by default, that a configuration switching on Connector or Relay is refused (they need signed, authorized configuration, which does not exist yet), and that svpn0 was not changed by the attempts." \
"$ev
validate: $val
Smart VPN programs installed on $B: $bins
svpn0 unchanged: $([ "$(fingerprint $B svpn0)" = "$fpb" ] && echo yes || echo NO)"

# X1 ------------------------------------------------------------------------
progress "X1 interfaces the engine does not own"
printf '%s\n' "$(conf "$(peer '"10.201.0.1/32"')" '' wg0)" | put $B /tmp/s2-wg0.json
r1=$(eng $B apply -config /tmp/s2-wg0.json)
r2=$(eng $B down -config /tmp/s2-wg0.json)
quiet as_root $B rm -f /tmp/s2-wg0.json
wg0b=$(fingerprint $B wg0)
st=FAIL
[ "$(code_of "$r1")" = 3 ] && [ "$(code_of "$r2")" = 3 ] && printf '%s' "$r1$r2" | grep -q 'not created by the Smart VPN engine' && [ "$wg0b" = "$WG0_B0" ] && st=PASS
report X1 $st "Extra check. Tests that the engine refuses to change or remove an interface it did not create: here Slice 1's wg0, made by wg-quick. The engine marks its own interfaces with the link alias smart-vpn-engine." \
"apply with interface.name wg0:
$r1

down with interface.name wg0:
$r2

wg0 fingerprint on $B before / after: $WG0_B0 / $wg0b"

# X2 ------------------------------------------------------------------------
progress "X2 Slice 1 tunnel untouched"
wg0a=$(fingerprint $A wg0)
p1=$(in_vm $B ping -c 3 -W 2 10.200.0.1 2>&1 | loss)
act=$(as_root $B systemctl is-active wg-quick@wg0)
st=FAIL
[ "$wg0a" = "$WG0_A0" ] && [ "$wg0b" = "$WG0_B0" ] && [ "$p1" = "0% packet loss" ] && [ "$act" = active ] && st=PASS
report X2 $st "Extra check. Tests that Slice 1's wg0 tunnel ran unchanged beside the engine's svpn0 for the whole run." \
"wg0 fingerprint at start / end: $A $WG0_A0 / $wg0a, $B $WG0_B0 / $wg0b
ping 10.200.0.1 from $B: $p1
wg-quick@wg0 on $B: $act"

# X3 ------------------------------------------------------------------------
progress "X3 firewall"
fa=$(as_root $A ufw status | grep 5182)
fb=$(as_root $B ufw status | grep -c 5182 || true)
st=FAIL
printf '%s' "$fa" | grep -q '51821/udp' && [ "$fb" = 0 ] && st=PASS
report X3 $st "Extra check. Tests that UDP 51821 (svpn0) is open on $A only; $B makes outgoing connections and needs no inbound rule." \
"$A rules for 5182x:
$fa
$B rules for 5182x: $fb"

# S2-01 (output scan) -------------------------------------------------------
progress "S2-01 scanning the report and engine log for private keys"
scan=$("$HERE/../slice1/scan-for-keys.sh" "$REPORT" "$LOG" 2>&1)
rc=$?; st=FAIL; [ $rc = 0 ] && st=PASS
report "S2-01 (output scan)" $st "Tests that neither this report nor the log of every engine command run (stdout, stderr and the engine's own log lines) contains either VM's Slice 1 or engine private key. The comparison runs inside each VM." "$scan"

out ""
out "## Summary"
out ""
out "$FAILS of $TOTAL checks failed."
progress "done: $FAILS of $TOTAL checks failed; report $REPORT"
[ "$FAILS" = 0 ]
