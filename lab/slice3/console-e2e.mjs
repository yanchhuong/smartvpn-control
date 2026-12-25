// Phase 1 Slice 3 (S3-09): the Smart VPN web console in real Chrome (headless), against the real
// Cloud API started by LocalDevServer on a fresh database. Drives the built console over the Chrome
// DevTools Protocol, and plays two devices the way the Go Engine will: own keys, public halves only.
// Since D-SVPN-020 the first user is an owner: the script also adds console users with other roles,
// manages them, and signs in as an auditor and a viewer to see what each may do. Since Phase 2 slice
// 2.1 it also plays one Local Server registering with a server code, which the owner approves on the
// Servers page and the auditor and viewer can only read.
// No dependencies: Node 22's own fetch, WebSocket and crypto. See lab/README.md, "Phase 1 Slice 3".
//
// Usage: node console-e2e.mjs <dev-server-log> <output-dir>
//   <dev-server-log>  what LocalDevServer printed, with the temporary password of a NEW owner
//   <output-dir>      where screenshots, results.json and the browser's console lines go
import { spawn } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const [, , tempPasswordFile, outDir] = process.argv
if (!tempPasswordFile || !outDir) {
  console.error('usage: node console-e2e.mjs <dev-server-log> <output-dir>')
  process.exit(2)
}
fs.mkdirSync(outDir, { recursive: true })
const MFA_KEY_FILE = fileURLToPath(new URL('../../cloud-api/target/dev-mfa.key', import.meta.url))
const CONSOLE = 'http://localhost:4173'
const API = 'http://127.0.0.1:8085'
const EMAIL = 'dev-admin@example.test'
const NEW_PASSWORD = 'river lamp orange forty two'
// Console users the owner adds (D-SVPN-020). The viewer starts as an administrator and is changed.
const AUDITOR = 'auditor@example.test'
const AUDITOR_PASSWORD = 'quiet harbour seven lanterns'
const VIEWER = 'viewer@example.test'
const VIEWER_PASSWORD = 'paper kite under blue rain'
const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'

const results = []
const secrets = new Set()
function check(name, ok, detail = '') {
  results.push({ name, ok: !!ok, detail })
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`)
}

// The temporary password: read from the server's log line, never printed here.
const found = fs.readFileSync(tempPasswordFile, 'utf8').match(/Temporary password[^:]*: (\S+)/)
if (!found) {
  console.error('No temporary password in the log: start LocalDevServer on a fresh database with SMARTVPN_DEV_ADMIN_EMAIL=dev-admin@example.test')
  process.exit(2)
}
const tempPassword = found[1]
secrets.add(tempPassword)
secrets.add(NEW_PASSWORD)
secrets.add(AUDITOR_PASSWORD)
secrets.add(VIEWER_PASSWORD)

// ---- Chrome and the DevTools Protocol ----------------------------------------------------------
const profile = fs.mkdtempSync(path.join(outDir, 'chrome-profile-'))
const chrome = spawn(CHROME, ['--headless=new', '--remote-debugging-port=9333', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--window-size=1280,900', 'about:blank'], { stdio: 'ignore' })
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
let targets
for (let i = 0; i < 50; i++) {
  try {
    targets = await (await fetch('http://127.0.0.1:9333/json')).json()
    if (targets.some((t) => t.type === 'page')) break
  } catch {}
  await sleep(200)
}
const page = targets.find((t) => t.type === 'page')
const ws = new WebSocket(page.webSocketDebuggerUrl)
await new Promise((r) => ws.addEventListener('open', r, { once: true }))
let nextId = 0
const pendingCalls = new Map()
const consoleLines = []
const cspViolations = []
// The last screenshot taken: each browser console line says after which step it came.
let step = 'start'
ws.addEventListener('message', (m) => {
  const msg = JSON.parse(m.data)
  if (msg.id && pendingCalls.has(msg.id)) {
    const { resolve, reject } = pendingCalls.get(msg.id)
    pendingCalls.delete(msg.id)
    msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result)
  } else if (msg.method === 'Runtime.consoleAPICalled') {
    consoleLines.push(`${msg.params.type} [after ${step}]: ${msg.params.args.map((a) => a.value ?? a.description ?? '').join(' ')}`)
  } else if (msg.method === 'Log.entryAdded') {
    consoleLines.push(`${msg.params.entry.level} [after ${step}]: ${msg.params.entry.text}`)
    if (/Content Security Policy/i.test(msg.params.entry.text)) cspViolations.push(msg.params.entry.text)
  } else if (msg.method === 'Runtime.exceptionThrown') {
    consoleLines.push(`exception [after ${step}]: ${msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text}`)
  }
})
const cdp = (method, params = {}) =>
  new Promise((resolve, reject) => {
    const id = ++nextId
    pendingCalls.set(id, { resolve, reject })
    ws.send(JSON.stringify({ id, method, params }))
  })
await cdp('Runtime.enable')
await cdp('Log.enable')
await cdp('Page.enable')
await cdp('Network.enable')

async function js(expression) {
  const r = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
  if (r.exceptionDetails) throw new Error(`page script failed: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`)
  return r.result.value
}
async function waitFor(desc, expression, timeoutMs = 10000) {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    if (await js(expression)) return true
    await sleep(100)
  }
  throw new Error(`timed out waiting for: ${desc}`)
}
const q = (s) => JSON.stringify(s)
const hasText = (text) => `document.body.innerText.includes(${q(text)})`
const heading = (text) => `[...document.querySelectorAll('h1,h2')].some(h => h.textContent.trim() === ${q(text)})`
// The control a <label> names, as a person finds it.
const byLabel = (label) => `(() => { const l = [...document.querySelectorAll('label')].find(l => l.textContent.trim() === ${q(label)}); return l && document.getElementById(l.htmlFor) })()`
const button = (name) =>
  `[...document.querySelectorAll('button')].find(b => (b.getAttribute('aria-label') ?? b.textContent.trim()) === ${q(name)} && !b.disabled)`
// The console's dialogs are native <dialog> elements, opened modal; the last one open is on top.
const DIALOG = `[...document.querySelectorAll('dialog[open]')].at(-1)`
const inDialogButton = (name) => `[...(${DIALOG}?.querySelectorAll('button') ?? [])].find(b => b.textContent.trim() === ${q(name)} && !b.disabled)`
const noDialog = `!document.querySelector('dialog[open]')`
const h1 = (text) => `[...document.querySelectorAll('h1')].some(h => h.textContent.trim() === ${q(text)})`
// The menu at the top, by address (a count may follow a name, as in "Devices 2").
const menuLink = (to) => `document.querySelector('nav[aria-label=Main] a[href=${q(to)}]')`
const menuItem = (name) => `[...document.querySelectorAll('[role=menu] [role=menuitem]')].find(b => b.textContent.trim() === ${q(name)})`
/** Opens a row's action menu and picks an item. */
async function rowAction(deviceName, item) {
  await click(button(`Actions for ${deviceName}`), `actions for ${deviceName}`)
  await click(menuItem(item), item)
}
/** In the approve dialog: Approve is refused until the key ID was compared; then compare and approve. */
async function approveInDialog(dev, shotName, action = 'Approve device') {
  await waitFor('approve dialog', `${DIALOG}?.textContent.includes(${q(dev.kid)})`)
  const locked = await js(`[...${DIALOG}.querySelectorAll('button')].find(b => b.textContent.trim() === ${q(action)}).disabled`)
  if (shotName) await shot(shotName)
  await js(`${DIALOG}.querySelector('input[type=checkbox]').click()`)
  await click(inDialogButton(action), 'confirm approve')
  await waitFor('dialog closed', noDialog)
  return locked
}
/** Opens a row's action menu and returns the names of what it offers; the menu stays open. */
async function rowMenuItems(name) {
  await click(button(`Actions for ${name}`), `actions for ${name}`)
  await waitFor('row menu', `!!document.querySelector('[role=menu]')`)
  return js(`[...document.querySelectorAll('[role=menu] [role=menuitem]')].map(b => b.textContent.trim())`)
}
/** What a Local Server's row menu and its details panel offer the signed-in user. */
async function serverActionsSeen(name) {
  const items = await rowMenuItems(name)
  await click(menuItem('View details'), 'view details')
  await waitFor('server details', `!!${DIALOG}?.innerText.includes('Server ID')`)
  const panel = await js(`[...${DIALOG}.querySelectorAll('button')].map(b => b.textContent.trim())`)
  await click(`${DIALOG}?.querySelector('button[aria-label=Close]')`, 'close details')
  await waitFor('details closed', noDialog)
  return { items, panel }
}
const noDecisions = (seen) => JSON.stringify(seen.items) === JSON.stringify(['View details']) && !seen.panel.some((t) => /^(Approve|Reject|Revoke)/.test(t))

async function type(label, text) {
  await waitFor(`field ${label}`, `!!${byLabel(label)}`)
  await js(`${byLabel(label)}.focus()`)
  await cdp('Input.insertText', { text })
}

// ---- Console users (D-SVPN-020) -----------------------------------------------------------------
const userRow = (email) => `[...(document.querySelector('table[aria-label="Console users"]')?.querySelectorAll('tbody tr') ?? [])].find(r => r.innerText.includes(${q(email)}))`
/** Waits until a user's row in the Users table shows all these words. */
async function rowShows(email, ...words) {
  await waitFor(`row of ${email}: ${words.join(', ')}`, `${noDialog} && ${q(words)}.every(w => ${userRow(email)}?.innerText.includes(w))`)
  return true
}
/** The password panel that opens after adding or resetting a user; returns the password it shows once. */
async function passwordShownOnce(title) {
  await waitFor(`panel ${title}`, `!!${DIALOG}?.innerText.includes(${q(title)}) && !!document.querySelector('[data-testid=temporary-password]')`)
  const shown = await js(`document.querySelector('[data-testid=temporary-password]').textContent.trim()`)
  secrets.add(shown)
  return shown
}
async function closePasswordPanel() {
  await click(inDialogButton('Done'), 'done')
  await waitFor('panel closed', noDialog)
}
/** Adds a console user in the side panel; returns the temporary password. */
async function addUser(email, role) {
  await click(button('Add user'), 'add user')
  await waitFor('add-user panel', `!!${DIALOG}?.querySelector('input[type=radio]')`)
  await type('Email', email)
  await click(`${DIALOG}?.querySelector('input[type=radio][value=${role}]')`, `role ${role}`)
  await click(inDialogButton('Add user'), 'confirm add user')
  return passwordShownOnce('User added')
}
async function userAction(email, item) {
  await click(button(`Actions for ${email}`), `actions for ${email}`)
  await click(menuItem(item), item)
  await waitFor(`dialog for ${item}`, `!!${DIALOG}`)
}
async function signOut(email) {
  await click(button(`Account, ${email}`), 'account menu')
  await click(menuItem('Sign out'), 'sign out')
  await waitFor('signed out', heading('Sign in'))
}
/** A new user's first sign-in: temporary password, their own password, then a real authenticator code. */
async function firstSignIn(email, temporary, chosen) {
  await type('Email', email)
  await type('Password', temporary)
  await click(button('Sign in'), 'sign in button')
  await waitFor('setup step 1', heading('Choose your password'))
  await type('Temporary password', temporary)
  await type('New password', chosen)
  await type('New password again', chosen)
  await click(button('Save and continue'), 'save password')
  await waitFor('setup step 2', heading('Set up two-step sign-in'))
  await click(button('Show the set-up code'), 'show set-up code')
  await waitFor('secret shown', `!!document.querySelector('[data-testid=mfa-secret]')`)
  const key = (await js(`document.querySelector('[data-testid=mfa-secret]').textContent`)).replace(/\s/g, '')
  secrets.add(key)
  const code = totp(key)
  secrets.add(code)
  await type('Code from the authenticator app', code)
  await click(button('Turn on two-step sign-in'), 'turn on two-step')
  await waitFor('console open', `!!document.querySelector('nav[aria-label=Main]')`)
}
/** A request sent from the page with its session cookie and CSRF token, the way the console sends one. */
const apiCall = (method, p, body) =>
  js(`(async () => {
    const xsrf = decodeURIComponent(document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]*)/)?.[1] ?? '')
    const r = await fetch(${q(p)}, { method: ${q(method)}, headers: { 'Content-Type': 'application/json', 'X-XSRF-TOKEN': xsrf }, body: ${body === undefined ? 'undefined' : q(JSON.stringify(body))} })
    return { status: r.status, body: await r.json().catch(() => null) }
  })()`)
async function click(expression, desc) {
  await waitFor(desc, `!!${expression}`)
  await js(`${expression}.click()`)
}
async function select(label, value) {
  await js(`(() => { const s = ${byLabel(label)}; Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${q(value)}); s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
}
async function shot(name) {
  step = name
  const { data } = await cdp('Page.captureScreenshot', { format: 'png' })
  fs.writeFileSync(path.join(outDir, `${name}.png`), Buffer.from(data, 'base64'))
}
async function go(url) {
  await cdp('Page.navigate', { url })
  await waitFor('page load', `document.readyState === 'complete'`)
}

// ---- TOTP (RFC 6238), as an authenticator app computes it --------------------------------------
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
  return (((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).toString()).padStart(6, '0')
}

// ---- A device, as the Go Engine will be: its own keys, public halves only ---------------------
const b64url = (buf) => Buffer.from(buf).toString('base64url')
function newDevice(name) {
  const identity = crypto.generateKeyPairSync('ed25519')
  const wg = crypto.generateKeyPairSync('x25519')
  const raw = (k) => k.export({ format: 'der', type: 'spki' }).subarray(-32)
  const idPub = raw(identity.publicKey)
  return {
    name,
    identity,
    identityPublicKey: idPub.toString('base64'),
    wireguardPublicKey: raw(wg.publicKey).toString('base64'),
    kid: b64url(crypto.createHash('sha256').update(idPub).digest()),
  }
}
async function enroll(dev, code) {
  const timestamp = new Date().toISOString()
  const normalized = code.replaceAll('-', '').toUpperCase()
  const message = ['smartvpn-device-enroll-v1', normalized, dev.identityPublicKey, dev.wireguardPublicKey, dev.name, timestamp].join('\n')
  const proof = b64url(crypto.sign(null, Buffer.from(message), dev.identity.privateKey))
  const r = await fetch(`${API}/api/device/v1/enroll`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code, deviceName: dev.name, identityPublicKey: dev.identityPublicKey, wireguardPublicKey: dev.wireguardPublicKey, timestamp, proof }),
  })
  const body = await r.json()
  dev.id = body.deviceId
  return { status: r.status, body }
}
async function deviceGet(dev, p) {
  const now = Math.floor(Date.now() / 1000)
  const header = b64url(JSON.stringify({ alg: 'EdDSA', typ: 'svpn-device+jwt', kid: dev.kid }))
  const claims = b64url(JSON.stringify({ sub: dev.kid, aud: 'smartvpn-device-api', iat: now, exp: now + 120, jti: crypto.randomUUID(), htm: 'GET', htu: p }))
  const sig = b64url(crypto.sign(null, Buffer.from(`${header}.${claims}`), dev.identity.privateKey))
  const r = await fetch(`${API}${p}`, { headers: { Authorization: `Bearer ${header}.${claims}.${sig}` } })
  return { status: r.status, body: await r.json() }
}
/**
 * A device's configuration. Since D-SVPN-019 Cloud answers {keySet, config}, each a signed JWS; this
 * returns the configuration's payload, only decoded. Checking the signatures is the Go Engine's job
 * and is tested in cloud-api (SigningTest, ConfigSignerTest); this run checks what Cloud put in it.
 */
async function configOf(dev) {
  const r = await deviceGet(dev, '/api/device/v1/config')
  if (r.status !== 200) return r
  return { status: r.status, body: JSON.parse(Buffer.from(r.body.config.split('.')[1], 'base64url').toString('utf8')) }
}

// ---- A Local Server, as slice 2.1 specifies it: its own Ed25519 key, the public half only ------
// (docs/design/local-server-phase-2.md section 4.1)
function newServer(name) {
  const identity = crypto.generateKeyPairSync('ed25519')
  const idPub = identity.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)
  return { name, identity, identityPublicKey: idPub.toString('base64'), kid: b64url(crypto.createHash('sha256').update(idPub).digest()) }
}
async function register(srv, code) {
  const timestamp = new Date().toISOString()
  const normalized = code.replaceAll('-', '').toUpperCase()
  const message = ['smartvpn-server-register-v1', normalized, srv.identityPublicKey, srv.name, timestamp].join('\n')
  const proof = b64url(crypto.sign(null, Buffer.from(message), srv.identity.privateKey))
  const r = await fetch(`${API}/api/server/v1/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code, serverName: srv.name, identityPublicKey: srv.identityPublicKey, timestamp, proof }),
  })
  const body = await r.json()
  srv.id = body.serverId
  return { status: r.status, body }
}
async function serverGet(srv, p) {
  const now = Math.floor(Date.now() / 1000)
  const header = b64url(JSON.stringify({ alg: 'EdDSA', typ: 'svpn-server+jwt', kid: srv.kid }))
  const claims = b64url(JSON.stringify({ sub: srv.kid, aud: 'smartvpn-server-api', iat: now, exp: now + 120, jti: crypto.randomUUID(), htm: 'GET', htu: p }))
  const sig = b64url(crypto.sign(null, Buffer.from(`${header}.${claims}`), srv.identity.privateKey))
  const r = await fetch(`${API}${p}`, { headers: { Authorization: `Bearer ${header}.${claims}.${sig}` } })
  return { status: r.status, body: await r.json().catch(() => null) }
}

// ---- The run ------------------------------------------------------------------------------------
try {
  await go(CONSOLE)
  await waitFor('sign-in page', heading('Sign in'))
  await shot('01-sign-in')
  check('Console opens on the sign-in page, without sign-up', !(await js(hasText('Create an account'))))

  await type('Email', EMAIL)
  await type('Password', tempPassword)
  await click(button('Sign in'), 'sign in button')
  await waitFor('setup step 1', heading('Choose your password'))
  check('First sign-in with the temporary password opens only the password step', !(await js(`!!document.querySelector('nav')`)))

  await type('Temporary password', tempPassword)
  await type('New password', NEW_PASSWORD)
  await type('New password again', NEW_PASSWORD)
  await shot('02-setup-password')
  await click(button('Save and continue'), 'save password')
  await waitFor('setup step 2', heading('Set up two-step sign-in'))
  check('After the new password, the two-step sign-in step follows', true)

  await click(button('Show the set-up code'), 'show set-up code')
  await waitFor('secret shown', `!!document.querySelector('[data-testid=mfa-secret]')`)
  const secret = (await js(`document.querySelector('[data-testid=mfa-secret]').textContent`)).replace(/\s/g, '')
  secrets.add(secret)
  check('The QR code is drawn', await js(`!!document.querySelector('svg[aria-label="QR code for the authenticator app"] path')`))
  await shot('03-setup-mfa')
  const code1 = totp(secret)
  secrets.add(code1)
  await type('Code from the authenticator app', code1)
  await click(button('Turn on two-step sign-in'), 'turn on two-step')
  await waitFor('overview', `${h1('Overview')} && ${hasText('Nothing needs action right now.')}`)
  check('Two-step sign-in turned on with a real TOTP code; the console opens on the overview', true)
  check('The MFA key file was created owner-only', (fs.statSync(MFA_KEY_FILE).mode & 0o077) === 0)
  const geist = await js(`document.fonts.ready.then(() => [...document.fonts].some(f => f.family.includes('Geist') && f.status === 'loaded'))`)
  check('The Geist font loads from the console itself (font-src self)', geist)
  await shot('04-overview-empty')

  // Two enrollment codes, from the console.
  const codes = []
  await click(menuLink('/enrollment-codes'), 'menu: codes')
  await waitFor('codes page', h1('Enrollment codes'))
  for (const label of ['Office PC', 'Home laptop']) {
    await click(button('Create enrollment code'), 'create enrollment code')
    await type('Label (optional)', label)
    await click(inDialogButton('Create code'), 'create code')
    await waitFor('code shown', `!!document.querySelector('[data-testid=enrollment-code]')`)
    const code = await js(`document.querySelector('[data-testid=enrollment-code]').textContent.trim()`)
    codes.push(code)
    secrets.add(code)
    secrets.add(code.replaceAll('-', ''))
    if (label === 'Office PC') await shot('05-code-shown-once')
    await click(inDialogButton('Done'), 'done')
  }
  await waitFor('two records listed', `${hasText('Office PC')} && ${hasText('Home laptop')}`)
  check('Two codes created; shown once as XXXX-XXXX-XXXX', codes.every((c) => /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(c)))
  check('The list shows the codes’ records but never the codes', !(await js(`${q(codes)}.some(c => document.body.innerText.includes(c))`)))
  await shot('06-codes-list')

  // Two devices enroll, as the Go Engine will.
  const office = newDevice('OFFICE-PC')
  const home = newDevice('HOME-LAPTOP')
  const e1 = await enroll(office, codes[0])
  const e2 = await enroll(home, codes[1])
  check('Both devices enroll with the codes and are pending', e1.status === 201 && e2.status === 201 && e1.body.status === 'PENDING' && e2.body.status === 'PENDING', `${e1.status} ${e2.status}`)
  const reuse = await enroll(newDevice('SECOND-TRY'), codes[0])
  check('A used code is refused', reuse.status === 403 && reuse.body.error === 'invalid_enrollment_code', `${reuse.status} ${reuse.body.error}`)
  check('A pending device gets no configuration', (await deviceGet(office, '/api/device/v1/config')).status === 403)

  await go(`${CONSOLE}/devices`)
  await waitFor('pending devices listed', `${hasText('OFFICE-PC')} && ${hasText('HOME-LAPTOP')}`)
  check('The console shows both devices waiting for approval', await js(hasText('2 devices are waiting for approval.')))
  check('The menu counts the waiting devices', await js(`${menuLink('/devices')}?.getAttribute('aria-label') === 'Devices, 2 waiting'`))
  await shot('07-devices-pending')

  // One from the device list's action menu, one from the overview's to-do list.
  await rowAction('OFFICE-PC', 'Approve device')
  const locked1 = await approveInDialog(office, '08-approve-dialog')
  await click(menuLink('/'), 'menu: overview')
  await waitFor('overview to-do', `!!${button('Approve HOME-LAPTOP')}`)
  await shot('08b-overview-to-do')
  await click(button('Approve HOME-LAPTOP'), 'approve from overview')
  const locked2 = await approveInDialog(home)
  check('Approve stays disabled until the administrator confirms the key ID comparison', locked1 && locked2)
  await waitFor('nothing waiting', hasText('Nothing needs action right now.'))
  await click(menuLink('/devices'), 'menu: devices')
  await waitFor('both approved', `!!document.querySelector('button[aria-label="Approved 2"]') && !!document.querySelector('button[aria-label="Waiting 0"]')`)
  check('Both devices approved from the console, each after a confirmation showing its identity key ID', true)
  const s1 = await configOf(office)
  check('An approved device without a connection gets a configuration with no peers', s1.status === 200 && s1.body.peers.length === 0, `peers ${s1.body.peers?.length}`)

  // Connect them.
  await click(menuLink('/connections'), 'menu: connections')
  await waitFor('connections page', h1('Connections'))
  await click(button('New connection'), 'new connection')
  await select('First device', office.id)
  await select('Second device', home.id)
  await shot('09-new-connection')
  await click(inDialogButton('Allow connection'), 'allow connection')
  await waitFor('connection listed', `${noDialog} && !!document.querySelector('table[aria-label=Connections]')?.innerText.includes('Allowed')`)
  await shot('10-connections')
  const c1 = await configOf(office)
  const c2 = await configOf(home)
  check(
    'After the connection, each device’s configuration lists the other’s WireGuard public key',
    c1.body.peers?.length === 1 && c1.body.peers[0].wireguardPublicKey === home.wireguardPublicKey && c2.body.peers?.[0]?.wireguardPublicKey === office.wireguardPublicKey,
  )

  // Revoke one.
  await click(menuLink('/devices'), 'menu: devices')
  await waitFor('devices page', h1('Devices'))
  await rowAction('HOME-LAPTOP', 'Revoke device')
  await waitFor('revoke dialog', `${DIALOG}?.innerText.includes('cannot be undone')`)
  await click(inDialogButton('Revoke device'), 'confirm revoke')
  await waitFor('revoked', `${noDialog} && !!document.querySelector('button[aria-label="Revoked 1"]')`)
  await shot('11-devices-after-revoke')
  const r1 = await deviceGet(home, '/api/device/v1/status')
  check('The revoked device’s requests are refused', r1.status === 401 && r1.body.error === 'device_revoked', `${r1.status} ${r1.body.error}`)
  const r2 = await configOf(office)
  check('The revoked device is gone from the other device’s peers', r2.status === 200 && r2.body.peers.length === 0)
  await go(`${CONSOLE}/connections`)
  await waitFor('connections loaded', hasText('No connections are allowed now'))
  check('The console shows the connection ended by the revocation', true)

  // Audit log.
  await go(`${CONSOLE}/audit-log`)
  await waitFor('audit loaded', hasText('Device revoked'))
  const wanted = ['Device revoked', 'Connection created', 'Device approved', 'Device enrollment requested', 'Enrollment code created', 'Two-step sign-in turned on', 'Password changed', 'Sign-in']
  const missing = []
  for (const w of wanted) if (!(await js(hasText(w)))) missing.push(w)
  check('The audit log page shows every step taken', missing.length === 0, missing.length ? `missing: ${missing.join(', ')}` : '')
  check('The audit log names the revoked device and the connections it ended', await js(`document.body.innerText.includes('HOME-LAPTOP') && document.body.innerText.includes('Connections removed: 1')`))
  check('The audit log shows the refused reuse of a code', await js(hasText('Code used')))
  await shot('12-audit-log')

  // A Local Server (Phase 2 slice 2.1): the owner makes a server code in the console, the script
  // registers a server with it as the Local Server will, and the owner approves it on the Servers
  // page after comparing its identity key ID.
  await go(`${CONSOLE}/enrollment-codes`)
  await waitFor('codes page', `${h1('Enrollment codes')} && ${hasText('Office PC')}`)
  await click(button('Create enrollment code'), 'create enrollment code')
  await click(`${DIALOG}?.querySelector('input[type=radio][value=SERVER]')`, 'code for: Local Server')
  await type('Label (optional)', 'Office server')
  await click(inDialogButton('Create code'), 'create server code')
  await waitFor('server code shown', `!!document.querySelector('[data-testid=enrollment-code]')`)
  const serverCode = await js(`document.querySelector('[data-testid=enrollment-code]').textContent.trim()`)
  secrets.add(serverCode)
  secrets.add(serverCode.replaceAll('-', ''))
  check('The server code is shown once, saying it is for a Local Server and is entered on its setup screen', await js(`${DIALOG}.innerText.includes('For a Local Server') && ${DIALOG}.innerText.includes('setup screen')`))
  await shot('12s1-server-code-shown-once')
  await click(inDialogButton('Done'), 'done')
  await waitFor('server code listed', `${noDialog} && ${hasText('Office server')}`)
  check(
    'The code list marks the server code as one for a Local Server, and never shows the code',
    await js(`[...document.querySelectorAll('table[aria-label="Enrollment codes"] tbody tr')].some(r => r.innerText.includes('Office server') && r.innerText.includes('Local Server')) && !document.body.innerText.includes(${q(serverCode)})`),
  )
  const officeServer = newServer('OFFICE-SERVER')
  const reg = await register(officeServer, serverCode)
  check('The Local Server registers with the server code and is pending', reg.status === 201 && reg.body.status === 'PENDING' && reg.body.identityKeyId === officeServer.kid, `${reg.status} ${reg.body?.status}`)
  await click(menuLink('/servers'), 'menu: servers')
  await waitFor('pending server listed', `${h1('Local Servers')} && ${hasText('OFFICE-SERVER')}`)
  check('The Servers page shows the Local Server waiting for approval', await js(hasText('1 Local Server is waiting for approval.')))
  await shot('12s2-servers-pending')
  const ownerPending = await rowMenuItems('OFFICE-SERVER')
  check('The owner is offered approve and reject for the waiting server', JSON.stringify(ownerPending) === JSON.stringify(['View details', 'Approve server', 'Reject server']), ownerPending.join(', '))
  await click(menuItem('Approve server'), 'Approve server')
  const serverLocked = await approveInDialog(officeServer, '12s3-approve-server', 'Approve server')
  await waitFor('server approved', `${noDialog} && !!document.querySelector('button[aria-label="Approved 1"]')`)
  check('Approve server stays disabled until the key ID comparison is confirmed; then the server is approved', serverLocked)
  const approvedStatus = await serverGet(officeServer, '/api/server/v1/status')
  check('The approved Local Server reads its own status as approved', approvedStatus.status === 200 && approvedStatus.body?.status === 'APPROVED', `${approvedStatus.status} ${approvedStatus.body?.status}`)
  const ownerServer = await serverActionsSeen('OFFICE-SERVER')
  check('For the approved server the owner is offered Revoke, in the row menu and the details', ownerServer.items.includes('Revoke server') && ownerServer.panel.includes('Revoke server'), ownerServer.items.join(', '))

  // Console users (D-SVPN-020): the owner adds an auditor and an administrator, changes the
  // administrator into a viewer, resets, disables and enables them. Their own row has no actions.
  await click(menuLink('/users'), 'menu: users')
  await waitFor('users page', `${h1('Users')} && !!${userRow(EMAIL)}`)
  check(
    'The first user is an owner, marked as the signed-in user, with no actions on their own row',
    await js(`${q(['You', 'Owner', 'Active', 'Your account'])}.every(w => ${userRow(EMAIL)}.innerText.includes(w)) && !${button(`Actions for ${EMAIL}`)}`),
  )
  const auditorTemp = await addUser(AUDITOR, 'AUDITOR')
  await shot('12a-user-added-password-once')
  check('Adding a user shows a 20-character temporary password once', /^[A-HJ-NP-Za-km-z2-9]{20}$/.test(auditorTemp))
  await closePasswordPanel()
  check(
    'After closing the panel the password is gone from the page, and the new user waits for first sign-in',
    (await rowShows(AUDITOR, 'Auditor', 'Waiting for first sign-in', 'Not set up')) && !(await js(hasText(auditorTemp))),
  )
  const firstViewerTemp = await addUser(VIEWER, 'ADMIN')
  await closePasswordPanel()
  await rowShows(VIEWER, 'Administrator')

  await userAction(VIEWER, 'Change role')
  const roleLocked = await js(`[...${DIALOG}.querySelectorAll('button')].find(b => b.textContent.trim() === 'Change role').disabled`)
  const currentOffered = await js(`!!${DIALOG}.querySelector('input[type=radio][value=ADMIN]')`)
  await js(`${DIALOG}.querySelector('input[type=radio][value=VIEWER]').click()`)
  await waitFor('role chosen', `!!${inDialogButton('Change role')}`)
  await shot('12b-change-role')
  await click(inDialogButton('Change role'), 'confirm change role')
  check(
    'Changing a role asks first, offers only the other roles, and the list shows the new one',
    roleLocked && !currentOffered && (await rowShows(VIEWER, 'Viewer')),
  )

  await userAction(VIEWER, 'Reset sign-in')
  const takeoverWarned = await js(`${DIALOG}.innerText.includes('can take over this account')`)
  await click(inDialogButton('Reset sign-in'), 'confirm reset')
  const viewerTemp = await passwordShownOnce('Sign-in reset')
  await shot('12c-sign-in-reset')
  await closePasswordPanel()
  check('Resetting a user’s sign-in warns first and shows a new temporary password once', takeoverWarned && viewerTemp !== firstViewerTemp)

  await userAction(VIEWER, 'Disable')
  await click(inDialogButton('Disable'), 'confirm disable')
  const disabledShown = await rowShows(VIEWER, 'Disabled')
  await userAction(VIEWER, 'Enable')
  await click(inDialogButton('Enable'), 'confirm enable')
  check('Disabling and enabling a user each ask first and show in the list', disabledShown && (await rowShows(VIEWER, 'Waiting for first sign-in')))
  await shot('12d-users')

  await go(`${CONSOLE}/audit-log`)
  await waitFor('audit loaded', hasText('Console user enabled'))
  const userSteps = ['Console user added', 'Console user’s role changed', 'Console user’s sign-in reset', 'Console user disabled', 'Console user enabled', 'From: Administrator · To: Viewer', VIEWER, AUDITOR]
  const missingUserSteps = []
  for (const w of userSteps) if (!(await js(hasText(w)))) missingUserSteps.push(w)
  check(
    'The audit log shows every console-user change, people by email and roles in words',
    missingUserSteps.length === 0 && !(await js(`/Console user [0-9a-f]{8}(?![0-9a-z])/.test(document.body.innerText)`)),
    missingUserSteps.length ? `missing: ${missingUserSteps.join(', ')}` : '',
  )
  await shot('12e-audit-users')

  // Signing out, then a fresh sign-in needs the code.
  await click(button(`Account, ${EMAIL}`), 'account menu')
  await click(menuItem('Sign out'), 'sign out')
  await waitFor('signed out', heading('Sign in'))
  await type('Email', EMAIL)
  await type('Password', NEW_PASSWORD)
  await click(button('Sign in'), 'sign in')
  await waitFor('asks for code', `!!${byLabel('Code from the authenticator app')}`)
  check('A later sign-in asks for the authenticator code after the password', true)
  // The next 30-second step: the API takes each step's code once.
  const waitMs = 30_000 - (Date.now() % 30_000) + 500
  await sleep(waitMs)
  const code2 = totp(secret)
  secrets.add(code2)
  await type('Code from the authenticator app', code2)
  await click(button('Sign in'), 'sign in with code')
  // Back on the page that was open when the user signed out.
  await waitFor('console again', `!!document.querySelector('nav') && ${h1('Audit log')}`)
  check('Sign-in with password and a fresh code works, back on the page that was open', true)
  const before = await js(`localStorage.length + sessionStorage.length`)

  // The dark theme: the one choice the console keeps in localStorage.
  await click(menuLink('/'), 'menu: overview')
  await waitFor('overview', `${h1('Overview')} && !!document.querySelector('section[aria-label="Who may connect to whom"]')`)
  await click(button('Use dark theme'), 'dark theme')
  await waitFor('dark', `document.documentElement.classList.contains('dark')`)
  await shot('13-overview-dark')

  // A phone-sized window: the menu moves behind the menu button.
  await cdp('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true })
  await sleep(300)
  await shot('14-phone-overview')
  await click(button('Open menu'), 'open menu')
  await waitFor('phone menu', `!!${DIALOG}?.querySelector('nav a[href="/devices"]')`)
  await shot('15-phone-menu')
  await click(`${DIALOG}.querySelector('nav a[href="/devices"]')`, 'phone menu: devices')
  await waitFor('devices on a phone', `${noDialog} && ${h1('Devices')}`)
  await shot('16-phone-devices')
  check('On a phone-sized window the menu opens from the menu button and leads to a page', true)
  await cdp('Emulation.clearDeviceMetricsOverride')

  // The auditor's first sign-in: reads everything, including the users and the audit log, and changes nothing.
  await signOut(EMAIL)
  await firstSignIn(AUDITOR, auditorTemp, AUDITOR_PASSWORD)
  check('The auditor signs in with the temporary password and sets up their own password and authenticator', true)
  check('The auditor’s menu has Users and Audit log', await js(`!!${menuLink('/users')} && !!${menuLink('/audit-log')}`))
  await click(menuLink('/users'), 'menu: users')
  await waitFor('users as auditor', `${h1('Users')} && !!${userRow(EMAIL)} && !!${userRow(VIEWER)}`)
  check(
    'The auditor sees the user list with no Add user and no row actions',
    await js(`!${button('Add user')} && ![...document.querySelectorAll('button')].some(b => (b.getAttribute('aria-label') ?? '').startsWith('Actions for'))`),
  )
  await shot('17-auditor-users')
  await go(`${CONSOLE}/audit-log`)
  await waitFor('audit as auditor', hasText('Console user enabled'))
  check('The auditor reads the audit log, with people shown by email', await js(`${hasText(EMAIL)} && ${hasText(VIEWER)}`))
  const serverSteps = await waitFor('server steps in the audit log', `${hasText('Local Server registration requested')} && ${hasText('Local Server approved')} && ${hasText('OFFICE-SERVER')} && ${hasText('Kind: Local Server')}`).catch(() => false)
  check('The audit log shows the Local Server’s registration and approval by name, and the server code’s kind', serverSteps)
  await go(`${CONSOLE}/servers`)
  await waitFor('servers as auditor', `${h1('Local Servers')} && ${hasText('OFFICE-SERVER')}`)
  check('The auditor sees the Local Servers with no approve, reject or revoke, in the row menu or the details', noDecisions(await serverActionsSeen('OFFICE-SERVER')))
  await go(`${CONSOLE}/enrollment-codes`)
  await waitFor('codes as auditor', `${h1('Enrollment codes')} && ${hasText('Office PC')}`)
  check('The auditor is offered no way to create an enrollment code', !(await js(`!!${button('Create enrollment code')}`)))
  const auditorAdds = await apiCall('POST', '/api/v1/console-users', { email: 'not-added@example.test', role: 'OWNER' })
  const auditorCode = await apiCall('POST', '/api/v1/enrollment-codes', {})
  const listAfter = await apiCall('GET', '/api/v1/console-users')
  check(
    'The API itself refuses the auditor adding an owner or creating a code (403), and no user is added',
    auditorAdds.status === 403 && auditorCode.status === 403 && listAfter.status === 200 && !listAfter.body.some((u) => u.email === 'not-added@example.test'),
    `${auditorAdds.status} ${auditorCode.status} ${listAfter.status}`,
  )

  // The viewer: the password from before the reset no longer works; after the first sign-in there is
  // no Users page and no audit log, in the menu or in the API.
  await signOut(AUDITOR)
  await apiCall('GET', '/api/v1/auth/csrf')
  const stale = await apiCall('POST', '/api/v1/auth/login', { email: VIEWER, password: firstViewerTemp })
  check('The temporary password from before the reset is refused', stale.status === 401 && stale.body?.error === 'invalid_credentials', `${stale.status} ${stale.body?.error}`)
  await firstSignIn(VIEWER, viewerTemp, VIEWER_PASSWORD)
  check('The viewer signs in with the temporary password from the reset and sets up', true)
  check('The viewer’s menu has neither Users nor Audit log', await js(`!${menuLink('/users')} && !${menuLink('/audit-log')} && !!${menuLink('/devices')}`))
  check('The viewer’s menu has Servers', await js(`!!${menuLink('/servers')}`))
  await go(`${CONSOLE}/users`)
  await waitFor('sent to the overview', h1('Overview'))
  check('The Users address leads a viewer to the overview', true)
  const viewerList = await apiCall('GET', '/api/v1/console-users')
  const viewerAudit = await apiCall('GET', '/api/v1/audit-events')
  check('The API itself refuses the viewer the user list and the audit log (403)', viewerList.status === 403 && viewerAudit.status === 403, `${viewerList.status} ${viewerAudit.status}`)
  await shot('18-viewer-overview')
  await go(`${CONSOLE}/servers`)
  await waitFor('servers as viewer', `${h1('Local Servers')} && ${hasText('OFFICE-SERVER')}`)
  check('The viewer sees the Local Servers with no approve, reject or revoke, in the row menu or the details', noDecisions(await serverActionsSeen('OFFICE-SERVER')))
  await shot('19-viewer-servers')
  const viewerRevoke = await apiCall('POST', `/api/v1/servers/${officeServer.id}/revoke`)
  const stillApproved = await serverGet(officeServer, '/api/server/v1/status')
  check('The API itself refuses the viewer revoking the Local Server (403), and it stays approved', viewerRevoke.status === 403 && stillApproved.body?.status === 'APPROVED', `${viewerRevoke.status} ${stillApproved.body?.status}`)

  // What the browser kept.
  const { cookies } = await cdp('Network.getAllCookies')
  const session = cookies.find((c) => c.name === 'SMARTVPN_SESSION')
  const xsrf = cookies.find((c) => c.name === 'XSRF-TOKEN')
  check('Session cookie: HttpOnly, SameSite=Strict, unreadable by scripts', session?.httpOnly && session?.sameSite === 'Strict' && !(await js(`document.cookie.includes('SMARTVPN_SESSION')`)))
  check('CSRF cookie: SameSite=Strict, readable by the console as designed', xsrf?.sameSite === 'Strict' && !xsrf?.httpOnly)
  const stored = await js(`JSON.stringify([{...localStorage}, {...sessionStorage}, location.href, history.state])`)
  const kept = [stored, consoleLines.join('\n'), cookies.map((c) => `${c.name}=${c.value}`).join(';')].join('\n')
  const leaked = [...secrets].filter((s) => kept.includes(s))
  check('No password, TOTP code, authenticator key or enrollment code in storage, cookies, the address or the console', leaked.length === 0, leaked.length ? `${leaked.length} found` : '')
  check('Until a theme is chosen, localStorage and sessionStorage are empty', before === 0)
  check('Afterwards localStorage holds only the theme, and sessionStorage nothing', (await js(`JSON.stringify([{...localStorage}, sessionStorage.length])`)) === JSON.stringify([{ theme: 'dark' }, 0]))
  check('No Content Security Policy violation', cspViolations.length === 0, cspViolations.join(' | ').slice(0, 300))
  const errors = consoleLines.filter((l) => /^(error|exception)/.test(l) && !/Failed to load resource: the server responded with a status of (401|403)/.test(l))
  check('No script errors in the browser console (expected 401/403 answers aside)', errors.length === 0, errors.join(' | ').slice(0, 300))
} catch (e) {
  check('run finished', false, e.message)
  await shot('99-failure').catch(() => {})
} finally {
  fs.writeFileSync(path.join(outDir, 'console-lines.txt'), consoleLines.join('\n'))
  fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(results, null, 2))
  ws.close()
  // Chrome writes to its profile until it has exited: wait for that before deleting the folder.
  await new Promise((resolve) => {
    chrome.once('exit', resolve)
    chrome.kill()
  })
  fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
  const passed = results.filter((r) => r.ok).length
  console.log(`\n${passed} of ${results.length} checks passed`)
  process.exitCode = passed === results.length ? 0 : 1
}
