// Phase 1 Slice 4, part 2 on Linux: a WireGuard tunnel between the two lab VMs, built by the real Go
// Engine from the configuration the real Smart Axus Cloud API signs (D-SVPN-018, D-SVPN-019).
//
// Topology:
//   this Mac: LocalDevServer on 127.0.0.1:8085 (fresh database); this script plays the administrator
//             through the console API.
//   vm-a, vm-b (Multipass): the engine, run as root. Each VM reaches the API at ITS OWN 127.0.0.1:8085
//             through an SSH remote forward that this Mac opens out to the VM, so nothing listens on
//             the Mac's network and the engine's rule "plain HTTP only to loopback" still holds.
//   The tunnel: interface svpn1, beside Slice 1's wg0 and Slice 2's svpn0, which must not change.
//             vm-a reports an endpoint (its Multipass address, UDP 51822); vm-b has none and connects out.
//
// Everything this script adds to the VMs is removed at the end, also when a check fails:
//   /opt/smartvpn-s4lab (the engine), /var/lib/smartvpn-s4lab (its keys), interface svpn1,
//   the transient unit smartvpn-s4lab-run, one line in ~ubuntu/.ssh/authorized_keys (a throwaway key),
//   and one firewall rule on vm-a that lets vm-b's address reach UDP 51822. The SSH key and the
//   firewall rule are both marked smartvpn-s4lab-temp, and the end checks both are gone.
//
// Usage: node tunnel-e2e.mjs <dev-server-log> <engine-linux-arm64> <output-dir>
//   <dev-server-log>     what LocalDevServer printed, with the temporary password of a NEW administrator
//   <engine-linux-arm64> smartvpn-engine for linux/arm64, built with the development root that
//                        LocalDevServer printed (-ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=...")
//   <output-dir>         every command's output, results.json, and the throwaway SSH key (delete it after)
// Needs: Node 22, multipass, ssh, ssh-keygen. See lab/README.md, "Phase 1 Slice 4".

import { spawn, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { adminSession } from './console.mjs'

const [, , serverLog, engine, outDir] = process.argv
if (!serverLog || !engine || !outDir) {
  console.error('usage: node tunnel-e2e.mjs <dev-server-log> <engine-linux-arm64> <output-dir>')
  process.exit(2)
}
fs.mkdirSync(outDir, { recursive: true })

const API = 'http://127.0.0.1:8085'
const VMS = ['vm-a', 'vm-b']
const BIN = '/opt/smartvpn-s4lab/smartvpn-engine'
const KEYS = '/var/lib/smartvpn-s4lab'
const IFACE = 'svpn1'
const PORT = 51822
const UNIT = 'smartvpn-s4lab-run'
const TAG = 'smartvpn-s4lab-temp' // marks the SSH key line and the firewall rule this run adds
const OTHER_IFACES = ['wg0', 'svpn0'] // Slices 1 and 2: must be exactly the same afterwards
const AUTH_KEYS_STATE = `sha256sum ~ubuntu/.ssh/authorized_keys | cut -c1-16; stat -c '%U %a' ~ubuntu/.ssh/authorized_keys`
const FIREWALL_STATE = `ufw status verbose | sha256sum | cut -c1-16`

const results = []
const secrets = new Map() // value -> what it is; none of them may appear in any output
function check(name, ok, detail = '') {
  results.push({ name, ok: !!ok, detail })
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`)
}
const sleep = (ms) => new Promise((res) => setTimeout(res, ms))

// ---- Commands in the VMs ---------------------------------------------------------------------------
const outputs = []
const argvs = []
function save(label, text) {
  outputs.push(text)
  fs.writeFileSync(path.join(outDir, `${String(outputs.length).padStart(2, '0')}-${label}.txt`), text)
}
// The engine, as root in a VM. The code for enroll goes in on standard input.
function eng(vm, label, args, input = '') {
  argvs.push(args)
  const r = spawnSync('multipass', ['exec', vm, '--', 'sudo', BIN, ...args], { input, encoding: 'utf8' })
  save(`${label}-${vm}`, `$ (${vm}) sudo smartvpn-engine ${args.join(' ')}${input ? '   (code on standard input)' : ''}\nexit ${r.status}\n--- stdout\n${r.stdout}--- stderr\n${r.stderr}`)
  return { code: r.status, out: r.stdout, err: r.stderr }
}
// A shell command as root in a VM. Its output is kept only when a label is given.
function sh(vm, script, label = '') {
  const r = spawnSync('multipass', ['exec', vm, '--', 'sudo', 'sh', '-c', script], { encoding: 'utf8' })
  if (label) save(`${label}-${vm}`, `$ (${vm}) ${script}\nexit ${r.status}\n--- stdout\n${r.stdout}--- stderr\n${r.stderr}`)
  return { code: r.status, out: (r.stdout ?? '').trim(), err: (r.stderr ?? '').trim() }
}
const fingerprint = (vm, i) =>
  crypto.createHash('sha256').update(sh(vm, `wg show ${i} public-key; wg show ${i} listen-port; wg show ${i} allowed-ips
    wg show ${i} endpoints; wg show ${i} persistent-keepalive
    ip -o addr show dev ${i}; ip route show dev ${i}; ip -o link show ${i}`).out).digest('hex').slice(0, 16)
const ipOf = (vm) => JSON.parse(spawnSync('multipass', ['info', vm, '--format', 'json'], { encoding: 'utf8' }).stdout).info[vm].ipv4[0]
const routes100 = (vm) => sh(vm, `ip route show | grep '^100\\.' || true`).out
const wg = (vm, what) => sh(vm, `wg show ${IFACE} ${what}`).out
const ping = (vm, addr) => {
  const r = sh(vm, `ping -c 3 -W 2 ${addr}`, `ping-${addr}`)
  return { ok: r.code === 0 && / 0% packet loss/.test(r.out), loss: (r.out.match(/[0-9.]+% packet loss/) ?? ['no summary'])[0] }
}
const linkExists = (vm) => sh(vm, `ip link show ${IFACE} >/dev/null 2>&1 && echo yes || echo no`).out === 'yes'

// ---- The run ------------------------------------------------------------------------------------
const ip = Object.fromEntries(VMS.map((vm) => [vm, ipOf(vm)]))
const before = {}
const tunnels = []
const sshDir = path.join(outDir, 'ssh')
const sshKey = path.join(sshDir, 'id_ed25519')

try {
  // 0. Before: what must not change, and nothing of this run's present.
  for (const vm of VMS) {
    before[vm] = {
      ifaces: Object.fromEntries(OTHER_IFACES.map((i) => [i, fingerprint(vm, i)])),
      authorizedKeys: sh(vm, AUTH_KEYS_STATE).out,
      firewall: sh(vm, FIREWALL_STATE).out,
    }
  }
  const clean = VMS.every((vm) => !linkExists(vm) && routes100(vm) === '' && sh(vm, `test -e ${KEYS} || test -e /opt/smartvpn-s4lab || echo none`).out === 'none' &&
    !sh(vm, `ufw status; cat ~ubuntu/.ssh/authorized_keys`).out.includes(TAG))
  check(`Before: no ${IFACE}, no route in 100.0.0.0/8 and no files of this run on either VM`, clean, VMS.map((vm) => `${vm} ${ip[vm]}`).join(', '))
  if (!clean) throw new Error('the VMs are not clean; remove what an earlier run left, then try again')

  // 1. The administrator.
  const admin = await adminSession(API, serverLog, secrets)
  check('Administrator signed in and finished setup through the console API', admin.ready, `confirm ${admin.status}`)
  const { api } = admin

  // 2. The engine on each VM, and its way to the API.
  fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 })
  spawnSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', TAG, '-f', sshKey])
  const sshPub = fs.readFileSync(sshKey + '.pub', 'utf8').trim()
  const binHash = crypto.createHash('sha256').update(fs.readFileSync(engine)).digest('hex')
  for (const vm of VMS) {
    spawnSync('multipass', ['transfer', engine, `${vm}:/tmp/smartvpn-engine-s4lab`])
    sh(vm, `install -D -m 0755 -o root -g root /tmp/smartvpn-engine-s4lab ${BIN} && rm -f /tmp/smartvpn-engine-s4lab`)
    sh(vm, `printf '%s\\n' '${sshPub}' >> ~ubuntu/.ssh/authorized_keys`)
    const t = spawn('ssh', ['-N', '-i', sshKey, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=accept-new',
      '-o', `UserKnownHostsFile=${path.join(sshDir, 'known_hosts')}`, '-o', 'ExitOnForwardFailure=yes', '-o', 'ServerAliveInterval=15',
      '-R', '127.0.0.1:8085:127.0.0.1:8085', `ubuntu@${ip[vm]}`], { stdio: 'ignore' })
    tunnels.push(t)
  }
  let reach = {}
  for (let i = 0; i < 30; i++) {
    reach = Object.fromEntries(VMS.map((vm) => [vm, sh(vm, `curl -s -o /dev/null -w '%{http_code}' ${API}/api/v1/auth/csrf`).out]))
    if (VMS.every((vm) => /^2\d\d$/.test(reach[vm]))) break
    await sleep(500)
  }
  const sums = VMS.map((vm) => sh(vm, `sha256sum ${BIN} | cut -d' ' -f1`).out)
  check('The engine is installed on both VMs, and each reaches the API at its own loopback address',
    sums.every((s) => s === binHash) && VMS.every((vm) => /^2\d\d$/.test(reach[vm])), VMS.map((vm) => `${vm} HTTP ${reach[vm]}`).join(', '))

  // 3. Enrollment and approval.
  const rec = {}
  for (const vm of VMS) {
    const code = await admin.newCode(vm)
    const e = eng(vm, 'enroll', ['enroll', '-cloud', API, '-name', vm, '-keys', KEYS], code.code + '\n')
    rec[vm] = JSON.parse(sh(vm, `cat ${KEYS}/enrollment.json`).out || '{}')
    check(`${vm} enrolls with a code read from standard input and waits for approval`, e.code === 0 && e.out.includes('state: waiting-for-approval'), `exit ${e.code}`)
  }
  const modes = VMS.map((vm) => sh(vm, `cd ${KEYS} && stat -c '%a %U' . wireguard.key identity.key enrollment.json | tr '\\n' ' '`).out)
  check('On Linux: key folder 0700 and key files 0600, owned by root', modes.every((m) => m === '700 root 600 root 600 root 600 root'), modes.join(' | '))
  for (const vm of VMS) {
    for (const f of ['wireguard.key', 'identity.key']) {
      const v = sh(vm, `cat ${KEYS}/${f}`).out
      if (!v) continue
      secrets.set(v, `${vm} ${f}`)
      const raw = Buffer.from(v, 'base64')
      secrets.set(raw.toString('base64url'), `${vm} ${f} (base64url)`)
      secrets.set(raw.toString('hex'), `${vm} ${f} (hex)`)
    }
  }
  let r = await api('POST', `/api/v1/devices/${rec['vm-a'].deviceId}/approve`)
  const r2 = await api('POST', `/api/v1/devices/${rec['vm-b'].deviceId}/approve`)
  const conn = await api('POST', '/api/v1/connections', { deviceAId: rec['vm-a'].deviceId, deviceBId: rec['vm-b'].deviceId })
  check('The administrator approves both devices and allows a connection between them', r.status === 200 && r2.status === 200 && conn.status === 201, `${r.status}, ${r2.status}, connection ${conn.status}`)

  // 4. vm-a reports where it can be reached; vm-b only connects out.
  let e = eng('vm-a', 'cloud-endpoint', ['cloud-endpoint', '-set', `${ip['vm-a']}:${PORT}`, '-keys', KEYS])
  check(`vm-a reports its endpoint ${ip['vm-a']}:${PORT} with a signed request`, e.code === 0, `exit ${e.code}`)

  // 5. The signed configurations, as each device sees them.
  const cfg = {}
  for (const vm of VMS) {
    const c = eng(vm, 'cloud-config', ['cloud-config', '-json', '-keys', KEYS])
    cfg[vm] = c.code === 0 ? JSON.parse(c.out) : null
  }
  const addr = Object.fromEntries(VMS.map((vm) => [vm, (cfg[vm]?.address ?? '').replace('/32', '')]))
  check('Each VM has a verified configuration with its own /32 and the other VM as its only peer',
    VMS.every((vm, i) => cfg[vm]?.peers?.length === 1 && cfg[vm].peers[0].allowedIps[0] === cfg[VMS[1 - i]].address),
    VMS.map((vm) => `${vm} ${cfg[vm]?.address}`).join(', '))

  // 6. connect builds the tunnel.
  const conA = eng('vm-a', 'connect', ['connect', '-keys', KEYS, '-interface', IFACE])
  const conB = eng('vm-b', 'connect', ['connect', '-keys', KEYS, '-interface', IFACE])
  check('connect builds the tunnel on both VMs (exit 0)', conA.code === 0 && conB.code === 0, `vm-a exit ${conA.code}, vm-b exit ${conB.code}`)

  const pub = Object.fromEntries(VMS.map((vm) => [vm, sh(vm, `${BIN} pubkey -keys ${KEYS}`).out]))
  const shownA = sh('vm-a', `ip -o -4 addr show dev ${IFACE} | awk '{print $4}'; wg show ${IFACE} public-key; wg show ${IFACE} listen-port; wg show ${IFACE} allowed-ips; ip route show dev ${IFACE}`, 'interface').out.split('\n')
  const shownB = sh('vm-b', `ip -o -4 addr show dev ${IFACE} | awk '{print $4}'; wg show ${IFACE} public-key; wg show ${IFACE} allowed-ips; wg show ${IFACE} endpoints; wg show ${IFACE} persistent-keepalive; ip route show dev ${IFACE}`, 'interface').out.split('\n')
  check(`vm-a: ${IFACE} has Cloud's address, its own key, listens on ${PORT}, and allows only vm-b's address`,
    shownA[0] === cfg['vm-a']?.address && shownA[1] === pub['vm-a'] && shownA[2] === String(PORT) && shownA[3] === `${pub['vm-b']}\t${cfg['vm-b']?.address}`,
    shownA.slice(0, 4).join(' | '))
  check("vm-b: it allows only vm-a's address, uses vm-a's endpoint from Cloud, and sends a keepalive every 25 s (it has no endpoint)",
    shownB[0] === cfg['vm-b']?.address && shownB[1] === pub['vm-b'] && shownB[2] === `${pub['vm-a']}\t${cfg['vm-a']?.address}` &&
      shownB[3] === `${pub['vm-a']}\t${ip['vm-a']}:${PORT}` && shownB[4] === `${pub['vm-a']}\t25`,
    shownB.slice(2, 5).join(' | '))
  const viaA = sh('vm-a', `ip route get ${addr['vm-b']}`).out
  const viaB = sh('vm-b', `ip route get ${addr['vm-a']}`).out
  check(`Each VM routes the other's tunnel address into ${IFACE}, and nothing else of 100.64.0.0/10`,
    viaA.includes(`dev ${IFACE}`) && viaB.includes(`dev ${IFACE}`) && routes100('vm-a').split('\n').length === 1 && routes100('vm-b').split('\n').length === 1,
    `${routes100('vm-a')} | ${routes100('vm-b')}`)

  // 7. vm-a's firewall does not yet let anyone reach UDP ${PORT}: status must not claim a connection.
  const early = Object.fromEntries(VMS.map((vm) => {
    const s = eng(vm, 'status-blocked', ['status', '-json', '-keys', KEYS, '-interface', IFACE])
    return [vm, { code: s.code, json: s.out ? JSON.parse(s.out) : null }]
  }))
  check(`While vm-a's firewall blocks UDP ${PORT}: status says waiting-for-handshake, not connected (exit 5)`,
    VMS.every((vm) => early[vm].code === 5 && early[vm].json?.connected === false && early[vm].json.peers?.[0]?.state === 'waiting-for-handshake'),
    VMS.map((vm) => `${vm} exit ${early[vm].code}, ${early[vm].json?.peers?.[0]?.state}`).join(', '))
  // What an operator does after cloud-endpoint, which says to open the port: allow it, for vm-b only.
  const fw = sh('vm-a', `ufw allow proto udp from ${ip['vm-b']} to any port ${PORT} comment '${TAG}'`, 'firewall-allow')
  check(`vm-a's firewall allows UDP ${PORT} from vm-b's address only (removed again at the end)`, fw.code === 0, fw.out)

  // 8. Traffic through the tunnel, once vm-b's handshake has reached vm-a. Until then WireGuard holds
  // vm-b's packets while it retries the handshake (every 5 s), and vm-a cannot send to vm-b at all,
  // because vm-b has no endpoint. Run 5 pinged straight after opening the port and lost the pings sent
  // before the handshake; runs 2 to 4 had started after one by chance.
  const opened = Date.now()
  let hs = '0'
  while (Date.now() - opened < 35_000) {
    hs = wg('vm-a', 'latest-handshakes').split('\t')[1] ?? '0'
    if (+hs > 0) break
    await sleep(1000)
  }
  const waited = Math.round((Date.now() - opened) / 1000)
  const pB = ping('vm-b', addr['vm-a'])
  const pA = ping('vm-a', addr['vm-b'])
  const tx = wg('vm-b', 'transfer')
  check("Ping between the two tunnel addresses, both ways, with no loss, after a WireGuard handshake",
    pA.ok && pB.ok && +hs > 0,
    `handshake ${+hs > 0 ? `${waited} s after the port opened` : 'none within 35 s'}, vm-b to vm-a ${pB.loss}, vm-a to vm-b ${pA.loss}, vm-b transfer ${tx.split('\t').slice(1).join('/')} B`)

  // 9. status shows connected only after checking the system.
  const st = Object.fromEntries(VMS.map((vm) => {
    const s = eng(vm, 'status', ['status', '-json', '-keys', KEYS, '-interface', IFACE])
    return [vm, { code: s.code, json: s.out ? JSON.parse(s.out) : null }]
  }))
  check('status: connected on both VMs (a recent handshake and the routes in place), exit 0',
    VMS.every((vm) => st[vm].code === 0 && st[vm].json?.connected === true && st[vm].json.peers?.[0]?.state === 'connected'),
    VMS.map((vm) => `${vm} exit ${st[vm].code}, ${st[vm].json?.peers?.[0]?.state}`).join(', '))

  // 10. run keeps the tunnel; stopping it removes the tunnel.
  // Each run's journal is read from the moment it started, so one run's lines never count for the other.
  let runStart = ''
  const startRun = () => {
    runStart = sh('vm-b', `date '+%Y-%m-%d %H:%M:%S'`).out
    return sh('vm-b', `systemd-run --unit=${UNIT} --collect ${BIN} run -every 1m -keys ${KEYS} -interface ${IFACE}`)
  }
  const journal = () => sh('vm-b', `journalctl -u ${UNIT} --no-pager -o cat --since '${runStart}'`).out
  const unitActive = () => sh('vm-b', `systemctl is-active ${UNIT} || true`).out
  startRun()
  await sleep(5000)
  const runningOk = unitActive() === 'active' && linkExists('vm-b') && ping('vm-b', addr['vm-a']).ok
  sh('vm-b', `systemctl stop ${UNIT}`)
  await sleep(1000)
  const j1 = journal()
  save('run-stopped-vm-b', j1)
  check('run keeps the tunnel up, and removes it when it is stopped (SIGTERM from systemd)',
    runningOk && !linkExists('vm-b') && j1.includes(`removed interface ${IFACE}`) && j1.includes('the engine is stopping'), `link after stop: ${linkExists('vm-b') ? 'still there' : 'gone'}`)

  // 11. Revocation reaches a running engine within one round.
  e = eng('vm-b', 'connect-again', ['connect', '-keys', KEYS, '-interface', IFACE])
  startRun()
  await sleep(3000)
  const backUp = linkExists('vm-b') && ping('vm-b', addr['vm-a']).ok
  const revokedAt = Date.now()
  r = await api('POST', `/api/v1/devices/${rec['vm-b'].deviceId}/revoke`)
  let gone = false
  for (let i = 0; i < 90 && !gone; i++) {
    await sleep(1000)
    gone = !linkExists('vm-b') && unitActive() !== 'active'
  }
  const secs = ((Date.now() - revokedAt) / 1000).toFixed(0)
  const j2 = journal()
  save('run-revoked-vm-b', j2)
  const stored = sh('vm-b', `test -e ${KEYS}/config.jws && echo kept || echo deleted`).out
  check('Revoked while run is running: within one round (1 min) it removes the tunnel, deletes the stored configuration and stops',
    e.code === 0 && backUp && r.status === 200 && gone && stored === 'deleted' && j2.includes('revoked') && j2.includes('Stopping: only an administrator'), `${secs} s after the revocation, configuration ${stored}`)

  // 12. The peer's tunnel drops the revoked device.
  const conA2 = eng('vm-a', 'connect-after-revoke', ['connect', '-keys', KEYS, '-interface', IFACE])
  const peersA = wg('vm-a', 'peers')
  check("vm-a's next connect removes the revoked vm-b: no peer and no route to its address",
    conA2.code === 0 && peersA === '' && !sh('vm-a', `ip route show dev ${IFACE}`).out.includes(addr['vm-b']), `peers: ${peersA || 'none'}`)

  // 13. disconnect removes the tunnel and its routes.
  e = eng('vm-a', 'disconnect', ['disconnect', '-interface', IFACE])
  check(`disconnect removes ${IFACE} and leaves no route in 100.64.0.0/10`, e.code === 0 && !linkExists('vm-a') && routes100('vm-a') === '', `exit ${e.code}`)

  // 14. No secrets.
  check('No enrollment code or key on any engine command line', !argvs.flat().some((a) => [...secrets.keys()].some((s) => a.includes(s))))
  const leaks = [...secrets].filter(([v]) => outputs.some((o) => o.includes(v))).map(([, what]) => what)
  check('No enrollment code, private key or authenticator key in any engine output or in the journal', leaks.length === 0, leaks.join(', '))
  const apiLog = fs.readFileSync(serverLog, 'utf8')
  const apiLeaks = [...secrets].filter(([v, what]) => !what.startsWith('authenticator') && apiLog.includes(v)).map(([, what]) => what)
  check("No enrollment code or private key in the Cloud API's log", apiLeaks.length === 0, apiLeaks.join(', '))
} catch (err) {
  check('The run finished without an unexpected error', false, err.message)
} finally {
  // Clean up, then check that the VMs are as they were.
  for (const vm of VMS) {
    sh(vm, `systemctl stop ${UNIT} 2>/dev/null; systemctl reset-failed ${UNIT} 2>/dev/null; ip link del ${IFACE} 2>/dev/null
      rm -rf ${KEYS} /opt/smartvpn-s4lab /tmp/smartvpn-engine-s4lab
      sed -i '/ ${TAG}$/d' ~ubuntu/.ssh/authorized_keys
      while n=$(ufw status numbered | grep -F '${TAG}' | head -1 | sed -E 's/^\\[ *([0-9]+)\\].*/\\1/'); [ -n "$n" ]; do ufw --force delete "$n" >/dev/null || break; done; true`)
  }
  for (const t of tunnels) t.kill()
  if (Object.keys(before).length === VMS.length) {
    const after = Object.fromEntries(VMS.map((vm) => [vm, {
      ifaces: Object.fromEntries(OTHER_IFACES.map((i) => [i, fingerprint(vm, i)])),
      authorizedKeys: sh(vm, AUTH_KEYS_STATE).out,
      firewall: sh(vm, FIREWALL_STATE).out,
    }]))
    check(`Afterwards: ${OTHER_IFACES.join(' and ')} unchanged on both VMs`, VMS.every((vm) => OTHER_IFACES.every((i) => after[vm].ifaces[i] === before[vm].ifaces[i])),
      VMS.map((vm) => OTHER_IFACES.map((i) => `${vm} ${i} ${after[vm].ifaces[i]}`).join(', ')).join('; '))
    check(`Afterwards: no ${IFACE}, no route in 100.0.0.0/8, no files of this run; authorized_keys and firewall rules exactly as before`,
      VMS.every((vm) => !linkExists(vm) && routes100(vm) === '' && sh(vm, `test -e ${KEYS} || test -e /opt/smartvpn-s4lab || echo none`).out === 'none' &&
        sh(vm, AUTH_KEYS_STATE).out === before[vm].authorizedKeys && sh(vm, FIREWALL_STATE).out === before[vm].firewall))
  }
  fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(results, null, 2))
  const failed = results.filter((x) => !x.ok).length
  console.log(`\n${results.length - failed} of ${results.length} passed`)
  process.exitCode = failed ? 1 : 0
}
