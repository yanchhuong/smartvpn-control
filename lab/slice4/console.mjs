// The administrator's side of the Slice 4 lab runs: the console API (/api/v1), the same calls the
// web console makes, with a real authenticator (TOTP) code. No dependencies: Node 22's fetch and crypto.
//
// adminSession() signs in as the NEW development administrator that LocalDevServer created on a
// fresh database, sets a new password and finishes two-step sign-in. Every secret it sees goes into
// `secrets` (value -> what it is), so a run can check that none of them appears in any output.

import crypto from 'node:crypto'
import fs from 'node:fs'

export const EMAIL = 'dev-admin@example.test'
const NEW_PASSWORD = 'harbor violet seven candle'

function base32Decode(s) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const c of s.replace(/[\s=]/g, '').toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, '0')
  return Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))
}

export function totp(secret, at = Date.now()) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)))
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest()
  const o = h[h.length - 1] & 0xf
  return ((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0')
}

export function temporaryPassword(serverLog) {
  const found = fs.readFileSync(serverLog, 'utf8').match(/Temporary password[^:]*: (\S+)/)
  if (!found) {
    throw new Error(`No temporary password in ${serverLog}: start LocalDevServer on a fresh database with SMARTVPN_DEV_ADMIN_EMAIL=${EMAIL}`)
  }
  return found[1]
}

export async function adminSession(base, serverLog, secrets) {
  const jar = new Map()
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ')

  async function api(method, p, body) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const headers = { Accept: 'application/json' }
      if (method !== 'GET') {
        if (!jar.has('XSRF-TOKEN')) await api('GET', '/api/v1/auth/csrf')
        headers['X-XSRF-TOKEN'] = jar.get('XSRF-TOKEN')
        if (body !== undefined) headers['Content-Type'] = 'application/json'
      }
      if (jar.size) headers.Cookie = cookie()
      const r = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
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

  const temp = temporaryPassword(serverLog)
  let r = await api('POST', '/api/v1/auth/login', { email: EMAIL, password: temp })
  if (r.status !== 200) throw new Error(`login: ${r.status} ${JSON.stringify(r.body)}`)
  r = await api('POST', '/api/v1/auth/password', { currentPassword: temp, newPassword: NEW_PASSWORD })
  if (r.status !== 204) throw new Error(`password: ${r.status}`)
  r = await api('POST', '/api/v1/auth/mfa/setup')
  const mfaSecret = r.body.secret
  secrets.set(mfaSecret, 'authenticator key')
  r = await api('POST', '/api/v1/auth/mfa/confirm', { code: totp(mfaSecret) })
  const ready = r.status === 200 || r.status === 204

  return {
    ready,
    status: r.status,
    api,
    async newCode(label) {
      const c = await api('POST', '/api/v1/enrollment-codes', { label })
      if (c.status !== 201) throw new Error(`create code: ${c.status} ${JSON.stringify(c.body)}`)
      secrets.set(c.body.code, `enrollment code ${label}`)
      secrets.set(c.body.code.replaceAll('-', ''), `enrollment code ${label}, without dashes`)
      return c.body
    },
    async deviceNamed(name) {
      const d = await api('GET', '/api/v1/devices')
      return d.body.find((x) => x.name === name)
    },
  }
}
