// Phase 1 Slice 4, parts 1 and 2: the real Go Engine enrolls with the real Smart Axus Cloud API,
// started by LocalDevServer on a fresh database, and checks the configuration Cloud signs
// (D-SVPN-019), with tunnel addresses and endpoints (D-SVPN-018). The administrator's side goes
// through the console API (the same calls the web console makes); the devices are the engine binary,
// run as separate processes with their own key folders. No tunnel is built: this runs on macOS.
// No dependencies: Node 22's own fetch and crypto. See lab/README.md, "Phase 1 Slice 4".
//
// Usage: node enroll-e2e.mjs <dev-server-log> <engine-binary> <output-dir> <engine-without-root>
//   <dev-server-log>       what LocalDevServer printed, with the temporary password of a NEW administrator
//   <engine-binary>        smartvpn-engine built for this machine with the development root that
//                          LocalDevServer wrote (-ldflags "-X smartvpn/engine/internal/core/trust.devRootKey=...")
//   <output-dir>           where the key folders, every command's output and results.json go
//   <engine-without-root>  smartvpn-engine built without a root key, which must refuse every configuration
import { spawn, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const [, , serverLog, engine, outDir, engineNoRoot] = process.argv
if (!serverLog || !engine || !outDir || !engineNoRoot) {
  console.error('usage: node enroll-e2e.mjs <dev-server-log> <engine-binary> <output-dir> <engine-without-root>')
  process.exit(2)
}
fs.mkdirSync(outDir, { recursive: true })
const API = 'http://127.0.0.1:8085'
const EMAIL = 'dev-admin@example.test'
const NEW_PASSWORD = 'harbor violet seven candle'

const results = []
const secrets = new Map() // value -> what it is; none of them may appear in any output
function check(name, ok, detail = '') {
  results.push({ name, ok: !!ok, detail })
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`)
}

const found = fs.readFileSync(serverLog, 'utf8').match(/Temporary password[^:]*: (\S+)/)
if (!found) {
  console.error(`No temporary password in the log: start LocalDevServer on a fresh database with SMARTVPN_DEV_ADMIN_EMAIL=${EMAIL}`)
  process.exit(2)
}
const tempPassword = found[1]

// ---- The administrator, through the console API --------------------------------------------------
const jar = new Map()
async function api(method, p, body) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const headers = { Accept: 'application/json' }
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
    if (method !== 'GET') {
      if (!jar.has('XSRF-TOKEN')) await api('GET', '/api/v1/auth/csrf')
      headers['X-XSRF-TOKEN'] = jar.get('XSRF-TOKEN')
      headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
      if (body !== undefined) headers['Content-Type'] = 'application/json'
    }
    const r = await fetch(API + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
    for (const c of r.headers.getSetCookie()) {
      const [kv] = c.split(';')
      const i = kv.indexOf('=')
      const v = kv.slice(i + 1)
      if (v) jar.set(kv.slice(0, i), v)
      else jar.delete(kv.slice(0, i))
    }
    const text = await r.text()
    const json = text ? JSON.parse(text) : null
    if (r.status === 403 && json?.error === 'csrf_invalid' && attempt === 0) {
      jar.delete('XSRF-TOKEN')
      continue
    }
    return { status: r.status, body: json }
  }
}
function base32Decode(s) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const c of s.replace(/[\s=]/g, '').toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, '0')
  return Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))
}
function totp(secret, at = Date.now()) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)))
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest()
  const o = h[h.length - 1] & 0xf
  return ((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0')
}
async function newCode(label) {
  const r = await api('POST', '/api/v1/enrollment-codes', { label })
  if (r.status !== 201) throw new Error(`create code: ${r.status} ${JSON.stringify(r.body)}`)
  secrets.set(r.body.code, `enrollment code ${label}`)
  secrets.set(r.body.code.replaceAll('-', ''), `enrollment code ${label}, without dashes`)
  return r.body
}
async function deviceNamed(name) {
  const r = await api('GET', '/api/v1/devices')
  return r.body.find((d) => d.name === name)
}

// ---- The devices: the engine binary ------------------------------------------------------------
const outputs = []
const argvs = []
function runEngine(label, args, input = '', bin = engine) {
  argvs.push(args)
  const r = spawnSync(bin, args, { input, encoding: 'utf8' })
  const text = `$ smartvpn-engine ${args.join(' ')}${input ? '   (code on standard input)' : ''}\nexit ${r.status}\n--- stdout\n${r.stdout}--- stderr\n${r.stderr}`
  outputs.push(text)
  fs.writeFileSync(path.join(outDir, `${String(outputs.length).padStart(2, '0')}-${label}.txt`), text)
  return { code: r.status, out: r.stdout, err: r.stderr }
}
const keysOf = (dev) => path.join(outDir, `keys-${dev}`)
const enroll = (dev, code) => runEngine(`enroll-${dev}`, ['enroll', '-cloud', API, '-name', dev, '-keys', keysOf(dev)], code + '\n')
const status = (dev) => {
  const r = runEngine(`cloud-status-${dev}`, ['cloud-status', '-json', '-keys', keysOf(dev)])
  return { ...r, json: r.out ? JSON.parse(r.out) : null }
}
const config = (dev, json = true) => {
  const r = runEngine(`cloud-config-${dev}`, ['cloud-config', ...(json ? ['-json'] : []), '-keys', keysOf(dev)])
  return { ...r, json: json && r.code === 0 ? JSON.parse(r.out) : null }
}
const pubkey = (dev) => runEngine(`pubkey-${dev}`, ['pubkey', '-keys', keysOf(dev)]).out.trim()
const record = (dev) => JSON.parse(fs.readFileSync(path.join(keysOf(dev), 'enrollment.json'), 'utf8'))
function rememberKeys(dev) {
  for (const f of ['wireguard.key', 'identity.key']) {
    const v = fs.readFileSync(path.join(keysOf(dev), f), 'utf8').trim()
    secrets.set(v, `${dev} ${f}`)
    const raw = Buffer.from(v, 'base64')
    secrets.set(raw.toString('base64url'), `${dev} ${f} (base64url)`)
    secrets.set(raw.toString('hex'), `${dev} ${f} (hex)`)
  }
}
const mode = (p) => (fs.statSync(p).mode & 0o777).toString(8)
// D-SVPN-018: a device address is a /32 in 100.64.0.0/10, outside the first /24 of its tenant's /16.
const deviceAddress = (a) => {
  const m = /^100\.(\d+)\.(\d+)\.(\d+)\/32$/.exec(a ?? '')
  return !!m && +m[1] >= 64 && +m[1] <= 127 && +m[2] >= 1 && +m[2] <= 255 && +m[3] <= 255
}
const block16 = (a) => (a ?? '').split('.').slice(0, 2).join('.')
const endpointOf = (dev, args) => runEngine(`cloud-endpoint-${dev}`, ['cloud-endpoint', ...args, '-keys', keysOf(dev)])

// ---- The run ------------------------------------------------------------------------------------
try {
  // Administrator setup: sign in, new password, two-step sign-in.
  let r = await api('POST', '/api/v1/auth/login', { email: EMAIL, password: tempPassword })
  if (r.status !== 200) throw new Error(`login: ${r.status} ${JSON.stringify(r.body)}`)
  r = await api('POST', '/api/v1/auth/password', { currentPassword: tempPassword, newPassword: NEW_PASSWORD })
  if (r.status !== 204) throw new Error(`password: ${r.status}`)
  r = await api('POST', '/api/v1/auth/mfa/setup')
  const mfaSecret = r.body.secret
  secrets.set(mfaSecret, 'authenticator key')
  r = await api('POST', '/api/v1/auth/mfa/confirm', { code: totp(mfaSecret) })
  check('Administrator signed in and finished setup through the console API', r.status === 200 || r.status === 204, `confirm ${r.status}`)

  const codeA = await newCode('laptop-a')
  const codeB = await newCode('laptop-b')
  const codeC = await newCode('laptop-c')
  const codeD = await newCode('restore')

  // 1. Enrollment of device A.
  let e = enroll('laptop-a', codeA.code.toLowerCase())
  check('Engine enrolls with a code read from standard input; Cloud answers waiting for approval',
    e.code === 0 && e.out.includes('accepted the enrollment') && e.out.includes('state: waiting-for-approval'), `exit ${e.code}`)
  check('The engine warned that plain HTTP is for development only', e.err.includes('plain HTTP'))
  rememberKeys('laptop-a')
  check('Key folder 0700; WireGuard key, identity key and enrollment record 0600',
    mode(keysOf('laptop-a')) === '700' && ['wireguard.key', 'identity.key', 'enrollment.json'].every((f) => mode(path.join(keysOf('laptop-a'), f)) === '600'),
    ['', 'wireguard.key', 'identity.key', 'enrollment.json'].map((f) => mode(path.join(keysOf('laptop-a'), f))).join(' '))

  let s = status('laptop-a')
  check('cloud-status: waiting-for-approval, exit 6', s.code === 6 && s.json?.state === 'waiting-for-approval', `exit ${s.code}, ${s.json?.state}`)
  let c = config('laptop-a')
  check('cloud-config before approval: no configuration, exit 6', c.code === 6 && c.err.includes('waiting-for-approval'), `exit ${c.code}`)

  // 2. Cloud's record matches the device's own keys.
  let devA = await deviceNamed('laptop-a')
  const recA = record('laptop-a')
  check("Cloud lists the device as PENDING, with the device's own WireGuard public key and identity key ID",
    devA?.status === 'PENDING' && devA.id === recA.deviceId && devA.identityKeyId === recA.identityKeyId && devA.wireguardPublicKey === pubkey('laptop-a'),
    `${devA?.status}`)

  // 3. A used code is refused; a second device enrolls with its own code.
  e = enroll('laptop-x', codeA.code)
  check('A used code is refused (code-refused, exit 3), and no record is left', e.code === 3 && e.err.includes('code-refused') && !fs.existsSync(path.join(keysOf('laptop-x'), 'enrollment.json')), `exit ${e.code}`)
  e = enroll('laptop-b', codeB.code)
  check('A second device enrolls with its own code', e.code === 0, `exit ${e.code}`)
  rememberKeys('laptop-b')
  rememberKeys('laptop-x')

  // 4. Waiting for the decision while the administrator approves.
  const waitArgs = ['cloud-status', '-wait', '2m', '-keys', keysOf('laptop-a')]
  argvs.push(waitArgs)
  const waiter = spawn(engine, waitArgs, { stdio: ['ignore', 'pipe', 'pipe'] })
  let waitOut = ''
  waiter.stdout.on('data', (d) => (waitOut += d))
  waiter.stderr.on('data', (d) => (waitOut += d))
  const waited = new Promise((res) => waiter.on('exit', (code) => res(code)))
  await new Promise((res) => setTimeout(res, 2500))
  const approvedAt = Date.now()
  r = await api('POST', `/api/v1/devices/${recA.deviceId}/approve`)
  const waitCode = await waited
  const waitSeconds = ((Date.now() - approvedAt) / 1000).toFixed(1)
  outputs.push(`$ smartvpn-engine ${waitArgs.join(' ')}\nexit ${waitCode}\n${waitOut}`)
  fs.writeFileSync(path.join(outDir, `${String(outputs.length).padStart(2, '0')}-cloud-status-wait-laptop-a.txt`), outputs.at(-1))
  check('cloud-status -wait sees the approval by itself and exits 0', r.status === 200 && waitCode === 0 && waitOut.includes('waiting-for-approval') && waitOut.includes('state: approved'), `exit ${waitCode}, ${waitSeconds} s after approval`)

  r = await api('POST', `/api/v1/devices/${record('laptop-b').deviceId}/approve`)
  c = config('laptop-a')
  check('Approved, no connection yet: configuration with roles [client] and no peers', c.code === 0 && c.json.peers.length === 0 && c.json.roles.join() === 'client' && c.json.applied === false, `exit ${c.code}`)
  const firstVersion = c.json?.version
  check('The configuration is signed by an online key from a key set the engine verified against the built-in root (D-SVPN-019)',
    c.code === 0 && /^[A-Za-z0-9_-]{43}$/.test(c.json.signedBy ?? '') && c.json.keySetVersion >= 1 && c.json.version >= 1 && Date.parse(c.json.expiresAt) > Date.now(),
    `signed by ${c.json?.signedBy}, key set ${c.json?.keySetVersion}, version ${c.json?.version}`)
  check('The approved device has a tunnel address: a /32 in 100.64.0.0/10, outside the reserved first /24 (D-SVPN-018)', deviceAddress(c.json?.address), c.json?.address)
  check('The verified key set and configuration are stored with mode 0600',
    ['keyset.jws', 'config.jws'].every((f) => fs.existsSync(path.join(keysOf('laptop-a'), f)) && mode(path.join(keysOf('laptop-a'), f)) === '600'))
  c = runEngine('cloud-config-no-root-laptop-a', ['cloud-config', '-keys', keysOf('laptop-a')], '', engineNoRoot)
  check('An engine built without a root key refuses the configuration (exit 3)', c.code === 3 && c.err.includes('no Smart Axus root key'), `exit ${c.code}`)

  // 5. A connection gives each device the other as its peer.
  r = await api('POST', '/api/v1/connections', { deviceAId: recA.deviceId, deviceBId: record('laptop-b').deviceId })
  const connected = r.status === 201
  c = config('laptop-a')
  let cB = config('laptop-b')
  check("With a connection, each device's configuration lists the other with its WireGuard public key",
    connected && c.json?.peers.length === 1 && c.json.peers[0].wireguardPublicKey === pubkey('laptop-b') &&
      cB.json?.peers.length === 1 && cB.json.peers[0].wireguardPublicKey === pubkey('laptop-a'), `connection ${r.status}`)
  check("Each peer is allowed exactly the other device's own address, both in the tenant's /16",
    c.json?.peers[0]?.allowedIps?.length === 1 && c.json.peers[0].allowedIps[0] === cB.json?.address &&
      cB.json.peers[0].allowedIps.length === 1 && cB.json.peers[0].allowedIps[0] === c.json.address &&
      c.json.address !== cB.json.address && block16(c.json.address) === block16(cB.json.address),
    `${c.json?.address} and ${cB.json?.address}`)
  check('The configuration version went up', c.json?.version > firstVersion, `${firstVersion} then ${c.json?.version}`)
  const text = config('laptop-a', false)
  check('cloud-config shows the checked configuration, says it is not applied, and that the peer cannot be reached (neither has an endpoint)',
    text.code === 0 && text.out.includes('signature and content checked') && text.out.includes('Shown only') && text.out.includes('laptop-b') && text.out.includes('cannot be reached'))

  // 5b. An endpoint reported by one device reaches its peer (D-SVPN-018 §6).
  e = endpointOf('laptop-a', ['-set', '192.0.2.10:51820'])
  cB = config('laptop-b')
  check("laptop-a reports its endpoint with a signed request, and laptop-b's configuration gives it for laptop-a",
    e.code === 0 && cB.json?.peers[0]?.endpoint === '192.0.2.10:51820' && mode(path.join(keysOf('laptop-a'), 'endpoint.json')) === '600', `exit ${e.code}, endpoint ${cB.json?.peers[0]?.endpoint}`)
  e = endpointOf('laptop-a', ['-set', `${c.json?.address?.split('/')[0]}:51820`])
  check("Cloud refuses an endpoint inside the tenant's tunnel block, and the engine changes nothing (exit 3)",
    e.code === 3 && e.err.includes('refused by Smart Axus Cloud') && JSON.parse(fs.readFileSync(path.join(keysOf('laptop-a'), 'endpoint.json'), 'utf8')).endpoint === '192.0.2.10:51820', `exit ${e.code}`)
  e = endpointOf('laptop-a', ['-clear'])
  cB = config('laptop-b')
  check("Clearing the endpoint removes it from laptop-b's configuration", e.code === 0 && cB.json?.peers[0]?.endpoint === null, `exit ${e.code}, endpoint ${cB.json?.peers[0]?.endpoint}`)

  // 6. Rejection and revocation reach the devices.
  e = enroll('laptop-c', codeC.code)
  rememberKeys('laptop-c')
  r = await api('POST', `/api/v1/devices/${record('laptop-c').deviceId}/reject`)
  s = status('laptop-c')
  check('A rejected device: state rejected, exit 3', e.code === 0 && r.status === 200 && s.code === 3 && s.json?.state === 'rejected', `exit ${s.code}, ${s.json?.state}`)

  r = await api('POST', `/api/v1/devices/${record('laptop-b').deviceId}/revoke`)
  s = status('laptop-b')
  c = config('laptop-b')
  check('A revoked device: state revoked, exit 3, and no configuration', r.status === 200 && s.code === 3 && s.json?.state === 'revoked' && c.code === 3, `status exit ${s.code}, config exit ${c.code}`)
  c = config('laptop-a')
  check("The revoked device disappears from its peer's configuration", c.code === 0 && c.json.peers.length === 0)

  // 7. Local refusal, and restoring a lost record.
  e = enroll('laptop-a', codeD.code)
  check('Enrolling an enrolled machine again is refused locally, before anything is sent', e.code === 3 && e.err.includes('already enrolled'), `exit ${e.code}`)
  fs.rmSync(path.join(keysOf('laptop-a'), 'enrollment.json'))
  e = enroll('laptop-a', codeD.code)
  const codes = (await api('GET', '/api/v1/enrollment-codes')).body
  check('A lost enrollment record is restored from Cloud with a signed request, and the code is not used up',
    e.code === 0 && e.out.includes('restored') && e.out.includes('state: approved') && record('laptop-a').deviceId === recA.deviceId &&
      codes.find((x) => x.id === codeD.id)?.status === 'ACTIVE', `exit ${e.code}, code ${codes.find((x) => x.id === codeD.id)?.status}`)
  e = enroll('laptop-e', codeD.code)
  const enrollE = e
  rememberKeys('laptop-e')
  check('That code still enrolls another device afterwards', e.code === 0, `exit ${e.code}`)

  // 8. Bad addresses and an unreachable Cloud.
  e = runEngine('enroll-http-remote', ['enroll', '-cloud', 'http://cloud.example.com', '-name', 'laptop-f', '-keys', keysOf('laptop-f')], 'ABCD-EFGH-JKMN\n')
  check('Plain HTTP to a remote address is refused (exit 2)', e.code === 2, `exit ${e.code}`)
  e = runEngine('enroll-unreachable', ['enroll', '-cloud', 'http://127.0.0.1:9', '-name', 'laptop-f', '-keys', keysOf('laptop-f')], 'ABCD-EFGH-JKMN\n')
  check('An unreachable Cloud gives cloud-unreachable (exit 1)', e.code === 1 && e.err.includes('cloud-unreachable'), `exit ${e.code}`)

  // 9. Audit.
  const audit = (await api('GET', '/api/v1/audit-events?limit=200')).body
  const enrollments = audit.filter((a) => a.action === 'DEVICE_ENROLLMENT_REQUESTED')
  check('The audit log has each enrollment request, the refused one as a failure',
    enrollments.filter((a) => a.outcome === 'SUCCESS').length === 4 && enrollments.filter((a) => a.outcome === 'FAILURE').length >= 1,
    `${enrollments.filter((a) => a.outcome === 'SUCCESS').length} success, ${enrollments.filter((a) => a.outcome === 'FAILURE').length} failure`)

  // 10. Secrets: never on a command line, in any output, or in the server's log.
  const argvText = argvs.flat().join(' ')
  const inArgv = [...secrets].filter(([v]) => v.length >= 8 && argvText.includes(v)).map(([, what]) => what)
  check('No enrollment code or key on any engine command line', inArgv.length === 0, inArgv.join(', '))
  const all = outputs.join('\n')
  const inOutput = [...secrets].filter(([v]) => v.length >= 8 && all.includes(v)).map(([, what]) => what)
  check('No enrollment code, private key or authenticator key in any engine output', inOutput.length === 0, inOutput.join(', '))
  const log = fs.readFileSync(serverLog, 'utf8')
  const inLog = [...secrets].filter(([v]) => v.length >= 8 && log.includes(v)).map(([, what]) => what)
  check("No enrollment code or private key in the Cloud API's log", inLog.length === 0, inLog.join(', '))

  // 11. The key set at enrollment (D-SVPN-019 point 4). Added after the checks above, so their numbers stay.
  const ksE = path.join(keysOf('laptop-e'), 'keyset.jws')
  const ksA = path.join(keysOf('laptop-a'), 'keyset.jws')
  check("Enrollment verifies the key set in Cloud's answer against the built-in root and stores it (0600), before any configuration: the same key set /config sends",
    enrollE.code === 0 && /key set: +version \d+, verified/.test(enrollE.out) && fs.existsSync(ksE) && mode(ksE) === '600' &&
      !fs.existsSync(path.join(keysOf('laptop-e'), 'config.jws')) && fs.readFileSync(ksE, 'utf8') === fs.readFileSync(ksA, 'utf8'),
    `exit ${enrollE.code}`)
  const codeN = await newCode('no-root')
  e = runEngine('enroll-no-root', ['enroll', '-cloud', API, '-name', 'laptop-n', '-keys', keysOf('laptop-n')], codeN.code + '\n', engineNoRoot)
  rememberKeys('laptop-n')
  check('An engine built without a root is refused at enrollment (exit 3), with the record kept and no key set stored',
    e.code === 3 && e.err.includes('no Smart Axus root key') && fs.existsSync(path.join(keysOf('laptop-n'), 'enrollment.json')) &&
      !fs.existsSync(path.join(keysOf('laptop-n'), 'keyset.jws')), `exit ${e.code}`)
  const late = outputs.slice(-1).join('\n')
  const lateLeak = [...secrets].filter(([v]) => v.length >= 8 && late.includes(v)).map(([, what]) => what)
  check('No enrollment code or private key in that output either', lateLeak.length === 0, lateLeak.join(', '))
} catch (err) {
  check('run completed', false, String(err?.stack || err))
}

fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(results, null, 2))
const failed = results.filter((x) => !x.ok).length
console.log(`\n${results.length - failed} of ${results.length} passed`)
process.exit(failed ? 1 : 0)
