// Phase 1 Slice 4: the offline root-key tool (smartvpn-root, D-SVPN-019) against the real Smart Axus
// Cloud API and the real Go Engine. The tool makes a root and signs key sets that list online keys
// made by Cloud's own command (create-signing-key). Cloud (LocalDevServer, fresh database) is started
// with them, a device enrolls with an engine built with the tool's root, and the run then rotates and
// withdraws online keys by restarting Cloud with new key sets, as an operator would:
//   v1 [K1]  ->  v2 [K1, K2, K3 starting later]  ->  v3 [K2, K3]  (K1 withdrawn)
// and finally replays the withdrawn key with its old key set, which the device must refuse.
// No tunnel is built: this runs on macOS. No dependencies: Node 22. See lab/README.md, "Phase 1 Slice 4".
//
// The tool refuses to run on a computer with a network connection (D-SVPN-019); this rehearsal runs
// on the development Mac, so it passes -allow-online after checking that the refusal works.
//
// Usage: node keyset-rotation-e2e.mjs <cloud-api-dir> <classpath-file> <engine-dir> <output-dir>
//   <cloud-api-dir>   the Cloud API folder, compiled (target/classes and target/test-classes current)
//   <classpath-file>  a file holding the API's runtime classpath (target/classes, target/test-classes, jars)
//   <engine-dir>      the Go Engine folder (vpn client/); the tool and two engines are built from it
//   <output-dir>      where the root, online keys, key sets, key folder, every output and results.json go
import { spawn, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { adminSession, EMAIL } from './console.mjs'

const [, , cloudDirArg, cpFile, engineDirArg, outDirArg] = process.argv
if (!cloudDirArg || !cpFile || !engineDirArg || !outDirArg) {
  console.error('usage: node keyset-rotation-e2e.mjs <cloud-api-dir> <classpath-file> <engine-dir> <output-dir>')
  process.exit(2)
}
const cloudDir = path.resolve(cloudDirArg)
const engineDir = path.resolve(engineDirArg)
const outDir = path.resolve(outDirArg)
const classpath = fs.readFileSync(cpFile, 'utf8').trim()
const API = 'http://127.0.0.1:8085'
const POSTGRES_PORT = 54329
const PASS = 'lantern orchard copper whistle seven' // the rehearsal root's passphrase: 36 characters
const DAY = 86_400_000

const results = []
const secrets = new Map() // value -> what it is; none of them may appear in any output
secrets.set(PASS, 'root passphrase')
function check(name, ok, detail = '') {
  results.push({ name, ok: !!ok, detail })
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`)
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const read = (p) => fs.readFileSync(p, 'utf8')
const mode = (p) => (fs.statSync(p).mode & 0o777).toString(8)
const iso = (ms) => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z')

// ---- Every command's output is kept, numbered ----------------------------------------------------
let n = 0
function keep(label, text) {
  n++
  fs.writeFileSync(path.join(outDir, `${String(n).padStart(2, '0')}-${label}.txt`), text)
}
function run(label, bin, args, input = '', opts = {}) {
  const r = spawnSync(bin, args, { input, encoding: 'utf8', ...opts })
  const shown = input ? `   (${input === PASS + '\n' ? 'passphrase' : 'input'} on standard input)` : ''
  keep(label, `$ ${path.basename(bin)} ${args.map((a) => (a === classpath ? '<classpath>' : a)).join(' ')}${shown}\nexit ${r.status}\n--- stdout\n${r.stdout}--- stderr\n${r.stderr}`)
  return { code: r.status, out: r.stdout ?? '', err: r.stderr ?? '' }
}

// ---- Preconditions: nothing else is using Cloud's ports or its development data -------------------
function portOpen(port) {
  return new Promise((res) => {
    const s = net.connect({ host: '127.0.0.1', port })
    s.once('connect', () => { s.destroy(); res(true) })
    s.once('error', () => res(false))
  })
}
async function waitPortsFree(seconds) {
  for (let i = 0; i < seconds; i++) {
    if (!(await portOpen(8085)) && !(await portOpen(POSTGRES_PORT))) return true
    await sleep(1000)
  }
  return false
}
const devData = [path.join(cloudDir, 'target', 'dev-postgres'), path.join(cloudDir, 'target', 'dev-mfa.key')]
if ((await portOpen(8085)) || (await portOpen(POSTGRES_PORT))) {
  console.error('Port 8085 or 54329 is in use: another Cloud API or its database is running. Stop it first.')
  process.exit(2)
}
for (const p of devData) {
  if (fs.existsSync(p)) {
    console.error(`${p} exists: another run's data. This run needs a fresh database and deletes both at the end; remove them first.`)
    process.exit(2)
  }
}
if (fs.existsSync(outDir) && fs.readdirSync(outDir).length) {
  console.error(`${outDir} is not empty; give a new output folder.`)
  process.exit(2)
}
fs.mkdirSync(path.join(outDir, 'bin'), { recursive: true })

// ---- Cloud: started and stopped by this run --------------------------------------------------------
let server = null
let rootPub = ''
async function startCloud(label, keyFile, keySetFile) {
  const log = path.join(outDir, `server-${label}.log`)
  const fd = fs.openSync(log, 'w')
  const child = spawn('java', [
    `-Dsmartvpn.signing.root-public-key=${rootPub}`,
    `-Dsmartvpn.signing.key-file=${keyFile}`,
    `-Dsmartvpn.signing.key-set-file=${keySetFile}`,
    // The one INFO line the procedure tells the operator to check. LocalDevServer turns it on by itself
    // since 2026-12-25 (its test classes' logback-test.xml shows warnings only); the flag is kept so the
    // script also works with a LocalDevServer from before that change.
    '-Dlogging.level.com.smartaxus.vpn.cloud.signing=INFO',
    '-cp', classpath, 'com.smartaxus.vpn.cloud.LocalDevServer',
  ], { cwd: cloudDir, env: { ...process.env, SMARTVPN_DEV_ADMIN_EMAIL: EMAIL }, stdio: ['ignore', fd, fd] })
  fs.closeSync(fd)
  let exited = null
  const done = new Promise((res) => child.on('exit', (code, sig) => { exited = code ?? sig; res() }))
  for (let i = 0; i < 180; i++) {
    const failed = exited !== null || /APPLICATION FAILED TO START|Application run failed/.test(read(log))
    if (failed) {
      if (exited === null) {
        child.kill('SIGTERM')
        await done
      }
      if (!(await waitPortsFree(60))) throw new Error('Cloud failed to start and its database still holds port 54329')
      return { up: false, log, text: read(log), exit: exited }
    }
    try {
      const r = await fetch(API + '/api/v1/auth/csrf')
      if (r.status >= 200 && r.status < 300) {
        server = { child, done }
        return { up: true, log, text: read(log) }
      }
    } catch {}
    await sleep(1000)
  }
  child.kill('SIGTERM')
  await done
  throw new Error(`Cloud did not start within 180 s; see ${log}`)
}
async function stopCloud() {
  if (!server) return
  server.child.kill('SIGTERM')
  await server.done
  server = null
  if (!(await waitPortsFree(60))) throw new Error('Cloud or its database still holds port 8085 or 54329 after stopping')
}

// ---- The tool, Cloud's key command, the engine ---------------------------------------------------
const bin = (name) => path.join(outDir, 'bin', name)
const rootDir = path.join(outDir, 'root')
const rootKey = path.join(rootDir, 'root.key')
const tool = (label, args, input = '') => run(label, bin('smartvpn-root'), args, input)
function cloudKey(name) {
  const file = path.join(outDir, `${name}.key`)
  const r = run(`create-signing-key-${name}`, 'java', ['-cp', classpath, 'com.smartaxus.vpn.cloud.CloudApiApplication', 'create-signing-key', '--out', file], '', { cwd: cloudDir })
  const pub = /Public key:\s+(\S+)/.exec(r.out)?.[1]
  const kid = /Key ID:\s+(\S+)/.exec(r.out)?.[1]
  const der = Buffer.from(read(file).replace(/-----[^-]+-----/g, '').replace(/\s/g, ''), 'base64')
  const seed = der.subarray(der.length - 32)
  secrets.set(der.toString('base64'), `${name} private key (PKCS#8)`)
  for (const enc of ['base64', 'base64url', 'hex']) secrets.set(seed.toString(enc).replace(/=+$/, ''), `${name} private key (${enc})`)
  return { name, file, pub, kid, code: r.code }
}
const entry = (k, from, to) => ({ kid: k.kid, purpose: 'device-config', publicKey: k.pub, notBefore: iso(from), notAfter: iso(to) })
function signKeySet(name, input, previous) {
  const inFile = path.join(outDir, `${name}.json`)
  fs.writeFileSync(inFile, JSON.stringify(input, null, 2) + '\n')
  const outFile = path.join(outDir, `${name}.jws`)
  const args = ['sign-keyset', '-root', rootKey, '-in', inFile, '-out', outFile, '-allow-online']
  if (previous) args.push('-previous', previous)
  return { ...tool(`sign-keyset-${name}`, args, PASS + '\n'), file: outFile }
}

const keys = path.join(outDir, 'keys-rot-a')
const engine = (label, args, input = '', which = 'engine-tool-root') => run(label, bin(which), args, input)
const config = (label, which) => {
  const r = engine(`cloud-config-${label}`, ['cloud-config', '-json', '-keys', keys], '', which)
  let json = null
  try { json = r.code === 0 ? JSON.parse(r.out) : null } catch {}
  return { ...r, json }
}
const stored = (f) => (fs.existsSync(path.join(keys, f)) ? read(path.join(keys, f)).trim() : '')
function rememberDeviceKeys() {
  for (const f of ['wireguard.key', 'identity.key']) {
    const v = read(path.join(keys, f)).trim()
    const raw = Buffer.from(v, 'base64')
    secrets.set(v, `device ${f}`)
    secrets.set(raw.toString('base64url'), `device ${f} (base64url)`)
    secrets.set(raw.toString('hex'), `device ${f} (hex)`)
  }
}

// ---- The run ------------------------------------------------------------------------------------
try {
  // 0. Build the tool, then the root, then engines that trust it (and one that trusts another root).
  let b = run('build-smartvpn-root', 'go', ['build', '-o', bin('smartvpn-root'), './cmd/smartvpn-root'], '', { cwd: engineDir })
  if (b.code !== 0) throw new Error('go build smartvpn-root failed')

  let r = tool('new-root-online-refused', ['new-root', '-out', path.join(outDir, 'root-refused')], PASS + '\n')
  check('On this networked Mac, new-root refuses without -allow-online (exit 3) and names the connected interfaces; nothing is written',
    r.code === 3 && r.err.includes('network connection') && !fs.existsSync(path.join(outDir, 'root-refused', 'root.key')), `exit ${r.code}`)

  r = tool('new-root', ['new-root', '-out', rootDir, '-allow-online'], PASS + '\n')
  rootPub = fs.existsSync(path.join(rootDir, 'root.pub')) ? read(path.join(rootDir, 'root.pub')).trim() : ''
  check('new-root -allow-online makes root.key (0600, passphrase-encrypted OpenSSH key) and root.pub (0644), with a warning',
    r.code === 0 && r.err.includes('warning') && mode(rootKey) === '600' && mode(path.join(rootDir, 'root.pub')) === '644' &&
      read(rootKey).includes('BEGIN OPENSSH PRIVATE KEY') && /^[A-Za-z0-9_-]{43}$/.test(rootPub), `exit ${r.code}`)
  const rootKid = /Key ID:\s+(\S+)/.exec(r.out)?.[1]
  r = tool('check-root', ['check-root', '-root', rootKey, '-pub', path.join(rootDir, 'root.pub'), '-allow-online'], PASS + '\n')
  check('check-root opens the root with the passphrase and matches root.pub', r.code === 0 && r.out.includes('matches'), `exit ${r.code}`)

  const ld = (root) => ['build', '-ldflags', `-X smartvpn/engine/internal/core/trust.devRootKey=${root}`]
  b = run('build-engine-tool-root', 'go', [...ld(rootPub), '-o', bin('engine-tool-root'), './cmd/smartvpn-engine'], '', { cwd: engineDir })
  const devRoot = read(path.join(cloudDir, 'target', 'dev-signing', 'root.pub')).trim()
  const b2 = run('build-engine-dev-root', 'go', [...ld(devRoot), '-o', bin('engine-dev-root'), './cmd/smartvpn-engine'], '', { cwd: engineDir })
  if (b.code !== 0 || b2.code !== 0) throw new Error('go build smartvpn-engine failed')

  // 1. Cloud makes its online keys; the tool signs key set v1 listing K1.
  const K1 = cloudKey('K1'), K2 = cloudKey('K2'), K3 = cloudKey('K3')
  check("Cloud's create-signing-key made three online keys, each in a 0600 file, printing only the public key and key ID",
    [K1, K2, K3].every((k) => k.code === 0 && k.pub && k.kid && mode(k.file) === '600'), [K1, K2, K3].map((k) => k.kid?.slice(0, 8)).join(' '))
  const t0 = Date.now()
  const v1 = signKeySet('v1', { version: 1, keys: [entry(K1, t0 - 3600_000, t0 + 60 * DAY)] })
  check('sign-keyset signs v1 [K1], showing what it signs before asking for the passphrase', v1.code === 0 && v1.out.includes('version 1') && v1.out.includes(K1.kid), `exit ${v1.code}`)
  r = tool('show-keyset-v1', ['show-keyset', '-pub', path.join(rootDir, 'root.pub'), v1.file])
  check('show-keyset verifies v1 with root.pub', r.code === 0 && r.out.includes(K1.kid), `exit ${r.code}`)

  // 2. Cloud starts with the tool's root, K1 and v1; a device enrolls and takes its configuration.
  let s = await startCloud('1-K1-v1', K1.file, v1.file)
  check("Cloud starts with the tool's root and key set v1, and signs with K1",
    s.up && s.text.includes(`Signing device configurations with key ${K1.kid}`) && s.text.includes('key set version 1'), s.up ? 'up' : `exit ${s.exit}`)
  const admin = await adminSession(API, s.log, secrets)
  if (!admin.ready) throw new Error(`administrator setup failed: ${admin.status}`)
  const code = await admin.newCode('rot-a')
  r = engine('enroll-rot-a', ['enroll', '-cloud', API, '-name', 'rot-a', '-keys', keys], code.code + '\n')
  if (r.code !== 0) throw new Error(`enroll failed: exit ${r.code}`)
  rememberDeviceKeys()
  const deviceId = JSON.parse(read(path.join(keys, 'enrollment.json'))).deviceId
  const ap = await admin.api('POST', `/api/v1/devices/${deviceId}/approve`)
  let c = config('1-K1-v1')
  check('The device (engine built with the tool\'s root) accepts the configuration: signed by K1, key set version 1',
    ap.status === 200 && c.code === 0 && c.json?.signedBy === K1.kid && c.json?.keySetVersion === 1, `exit ${c.code}, ${c.json?.signedBy?.slice(0, 8)}, v${c.json?.keySetVersion}`)
  check('The key set the device stored is, byte for byte, the one the tool signed', stored('keyset.jws') === read(v1.file).trim())
  const before = { ks: stored('keyset.jws'), cfg: stored('config.jws') }
  c = config('1-other-root', 'engine-dev-root')
  check('An engine built with another root refuses (exit 3: not a root built into this engine) and changes no stored file',
    c.code === 3 && c.err.includes('not a Smart Axus root key built into this engine') && stored('keyset.jws') === before.ks && stored('config.jws') === before.cfg, `exit ${c.code}`)

  // 3. Rotation: v2 adds K2 (valid now) and K3 (starts in 30 days). Made from show-keyset -as-input.
  r = tool('show-keyset-v1-as-input', ['show-keyset', '-pub', path.join(rootDir, 'root.pub'), '-as-input', v1.file])
  const v2in = JSON.parse(r.out)
  v2in.version = 2
  v2in.keys.push(entry(K2, t0 - 3600_000, t0 + 89 * DAY), entry(K3, t0 + 30 * DAY, t0 + 110 * DAY))
  const v2 = signKeySet('v2', v2in, v1.file)
  check('sign-keyset signs v2 [K1, K2, K3] with -previous v1, listing K2 and K3 as added', v2.code === 0 &&
    v2.out.includes(`+ added   ${K2.kid}`) && v2.out.includes(`+ added   ${K3.kid}`) && /starts in (29|30) days/.test(v2.out), `exit ${v2.code}`)

  await stopCloud()
  s = await startCloud('2-K1-v2', K1.file, v2.file)
  c = config('2-K1-v2')
  check('Cloud restarted with v2, still signing with K1: the device accepts and stores v2',
    s.up && c.code === 0 && c.json?.signedBy === K1.kid && c.json?.keySetVersion === 2 && stored('keyset.jws') === read(v2.file).trim(), `exit ${c.code}, v${c.json?.keySetVersion}`)

  await stopCloud()
  s = await startCloud('3-K3-v2-early', K3.file, v2.file)
  check('Cloud refuses to start with K3 before K3\'s start date', !s.up && s.text.includes(`The signing key ${K3.kid} is valid from`), s.up ? 'started' : `exit ${s.exit}`)

  s = await startCloud('4-K2-v2', K2.file, v2.file)
  c = config('4-K2-v2')
  check('Cloud switched to K2 (key set v2): its log names K2 and version 2, and the device accepts a configuration signed by K2',
    s.up && s.text.includes(`Signing device configurations with key ${K2.kid}`) && s.text.includes('key set version 2') && c.code === 0 && c.json?.signedBy === K2.kid && c.json?.keySetVersion === 2, `exit ${c.code}, ${c.json?.signedBy?.slice(0, 8)}`)

  // 4. Withdrawal: K1 is treated as stolen. v3 lists K2 and K3 only.
  const v3 = signKeySet('v3', { version: 3, keys: [entry(K2, t0 - 3600_000, t0 + 89 * DAY), entry(K3, t0 + 30 * DAY, t0 + 110 * DAY)] }, v2.file)
  check('sign-keyset signs v3 [K2, K3] with -previous v2, listing K1 as removed', v3.code === 0 && v3.out.includes(`- removed ${K1.kid}`), `exit ${v3.code}`)
  r = tool('sign-keyset-v2-again', ['sign-keyset', '-root', rootKey, '-in', path.join(outDir, 'v2.json'), '-out', path.join(outDir, 'v2-again.jws'), '-previous', v3.file, '-allow-online'])
  check('sign-keyset refuses a key set whose version is not higher than the one in use (before asking for the passphrase)',
    r.code === 3 && r.err.includes('not higher') && !fs.existsSync(path.join(outDir, 'v2-again.jws')), `exit ${r.code}`)

  await stopCloud()
  s = await startCloud('5-K2-v3', K2.file, v3.file)
  c = config('5-K2-v3')
  check('Cloud restarted with v3: the device accepts and stores v3', s.up && c.code === 0 && c.json?.keySetVersion === 3 && stored('keyset.jws') === read(v3.file).trim(), `exit ${c.code}, v${c.json?.keySetVersion}`)

  await stopCloud()
  s = await startCloud('6-K1-v3', K1.file, v3.file)
  check('Cloud refuses to start with the withdrawn K1 and key set v3 (v3 does not list it)', !s.up && s.text.includes('does not list the key'), s.up ? 'started' : `exit ${s.exit}`)

  // 5. Replay: someone holding the stolen K1 and the old key set v2 serves the device.
  const held = { ks: stored('keyset.jws'), cfg: stored('config.jws') }
  s = await startCloud('7-K1-v2-replay', K1.file, v2.file)
  c = config('7-K1-v2-replay')
  check('A server with the withdrawn K1 and the old key set v2 is refused by the device (exit 3: older key set)',
    s.up && c.code === 3 && c.err.includes('older than version 3'), `exit ${c.code}`)
  check('After the refusal the device still holds key set v3 and its last configuration, unchanged',
    stored('keyset.jws') === held.ks && stored('config.jws') === held.cfg)

  await stopCloud()
  s = await startCloud('8-K2-v3-again', K2.file, v3.file)
  c = config('8-K2-v3-again')
  check('Cloud back on K2 and v3: the device accepts again', s.up && c.code === 0 && c.json?.signedBy === K2.kid && c.json?.keySetVersion === 3, `exit ${c.code}`)

  // 6. No secret in any output.
  const texts = fs.readdirSync(outDir).filter((f) => f.endsWith('.txt') || f.endsWith('.log')).map((f) => [f, read(path.join(outDir, f))])
  const leaks = []
  for (const [value, what] of secrets) for (const [f, t] of texts) if (value.length >= 6 && t.includes(value)) leaks.push(`${what} in ${f}`)
  check(`No secret in any of the ${texts.length} outputs and server logs (root passphrase, the three online private keys, device keys, authenticator key, code)`,
    leaks.length === 0, leaks.slice(0, 3).join('; '))
  results.push({ rootKid, keys: { K1: K1.kid, K2: K2.kid, K3: K3.kid } })
} catch (e) {
  check(`The run finished without an error`, false, e.message)
} finally {
  await stopCloud().catch((e) => console.error(e.message))
  for (const p of devData) fs.rmSync(p, { recursive: true, force: true })
  const left = devData.filter((p) => fs.existsSync(p))
  const free = await waitPortsFree(30)
  check('Cleanup: Cloud and its database stopped, the fresh database and two-step sign-in key deleted', left.length === 0 && free, left.join(' '))
  // The rehearsal root and online keys are throwaway: delete their private halves.
  for (const f of ['root/root.key', 'K1.key', 'K2.key', 'K3.key']) fs.rmSync(path.join(outDir, f), { force: true })
  for (const f of ['wireguard.key', 'identity.key']) fs.rmSync(path.join(keys, f), { force: true })
  fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(results, null, 2) + '\n')
  const checks = results.filter((x) => 'ok' in x)
  const passed = checks.filter((x) => x.ok).length
  console.log(`\n${passed}/${checks.length} checks passed`)
  process.exit(passed === checks.length ? 0 : 1)
}
