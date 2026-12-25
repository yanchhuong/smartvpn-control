import { vi } from 'vitest'

export interface Call {
  method: string
  path: string
  headers: Record<string, string>
  body: unknown
}

type Reply = { status: number; body?: unknown; setCookie?: string; headers?: Record<string, string> }
type Handler = (call: Call) => Reply | undefined

/** Replaces fetch with a fake Cloud API. Handlers answer in order; the first non-undefined reply wins. */
export function fakeApi(...handlers: Handler[]) {
  const calls: Call[] = []
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const call: Call = {
      method: init?.method ?? 'GET',
      path: typeof input === 'string' ? input : input.toString(),
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
    }
    calls.push(call)
    for (const h of handlers) {
      const reply = h(call)
      if (reply) {
        if (reply.setCookie) document.cookie = reply.setCookie
        return new Response(reply.body === undefined || reply.status === 204 ? null : JSON.stringify(reply.body), {
          status: reply.status,
          headers: { 'Content-Type': 'application/json', ...reply.headers },
        })
      }
    }
    return new Response(JSON.stringify({ error: 'not_found', message: `no fake for ${call.method} ${call.path}` }), { status: 404 })
  })
  vi.stubGlobal('fetch', fetchMock)
  return { calls, fetchMock }
}

/** Answers GET /api/v1/auth/csrf by setting the CSRF cookie. */
export const csrf =
  (token = 'csrf-1'): Handler =>
  (c) =>
    c.path === '/api/v1/auth/csrf' ? { status: 204, setCookie: `XSRF-TOKEN=${token}; path=/` } : undefined

export const on =
  (method: string, path: string, reply: Reply | ((c: Call) => Reply)): Handler =>
  (c) =>
    c.method === method && c.path === path ? (typeof reply === 'function' ? reply(c) : reply) : undefined

/** The calls that change something, as "METHOD path". */
export function changes(calls: Call[]): string[] {
  return calls.filter((c) => c.method !== 'GET').map((c) => `${c.method} ${c.path}`)
}

// What the Cloud API answers, in its own shapes (docs/design/cloud-api-slice-3.md §6).

export const TENANT = '7c1a4a8e-0b7e-4d4b-9a59-2f1f2b0d6a11'

export const adminMe = {
  id: '0f5b8d9e-1a2b-4c3d-8e9f-a0b1c2d3e4f5',
  tenantId: TENANT,
  email: 'admin@example.test',
  role: 'ADMIN',
  mfaEnabled: true,
  mustChangePassword: false,
  setupRequired: [],
}

export const viewerMe = { ...adminMe, id: '1f5b8d9e-1a2b-4c3d-8e9f-a0b1c2d3e4f6', email: 'viewer@example.test', role: 'VIEWER' }

/** D-SVPN-020: the role that also manages console users, and the read-only role that reads the audit log. */
export const ownerMe = { ...adminMe, id: '2f5b8d9e-1a2b-4c3d-8e9f-a0b1c2d3e4f7', email: 'owner@example.test', role: 'OWNER' }
export const auditorMe = { ...adminMe, id: '3f5b8d9e-1a2b-4c3d-8e9f-a0b1c2d3e4f8', email: 'auditor@example.test', role: 'AUDITOR' }

/** Signed in with the temporary password: both setup steps still to do. */
export const newAdminMe = { ...adminMe, mfaEnabled: false, mustChangePassword: true, setupRequired: ['password', 'mfa'] }

/** Password changed, two-step sign-in not set up yet. */
export const passwordDoneMe = { ...newAdminMe, mustChangePassword: false, setupRequired: ['mfa'] }

export function device(over: Record<string, unknown> = {}) {
  return {
    id: '3d0c7f1a-5b6e-4f70-8a91-b2c3d4e5f601',
    name: 'FRONT-DESK',
    status: 'PENDING',
    identityKeyId: 'q7lQe0bGx2kY3o9Zr1VtP4uWmN8sJcHdA6fBiE5gT0w',
    wireguardPublicKey: 'HEbtLR0aQ5Yb0r1cXnW4o8m2Vf9sTzK7uJdPgA3hE1Q=',
    enrolledAt: '2026-12-24T09:00:00Z',
    decidedAt: null,
    decidedBy: null,
    revokedAt: null,
    revokedBy: null,
    lastSeenAt: null,
    tunnelAddress: null,
    endpoint: null,
    ...over,
  }
}

/** A Local Server as GET /api/v1/servers lists them (Phase 2 slice 2.1). Its identity key's ID only, never a key. */
export function server(over: Record<string, unknown> = {}) {
  return {
    id: '8e2d4f6a-1b3c-4d5e-8f70-a1b2c3d4e5f6',
    name: 'PP-OFFICE',
    status: 'PENDING',
    identityKeyId: 'Srv7Kq2mPz9xL4wN8vB3cR6tY1uH5jG0dF2sA9eQk3o',
    registeredAt: '2026-12-25T08:00:00Z',
    decidedAt: null,
    decidedBy: null,
    revokedAt: null,
    revokedBy: null,
    lastSeenAt: null,
    ...over,
  }
}

/** The lists every signed-in page may load, empty: for a test about something else. Put it after the test's own handlers. */
export const emptyLists: Handler = (c) =>
  c.method === 'GET' && ['/api/v1/devices', '/api/v1/connections', '/api/v1/enrollment-codes', '/api/v1/console-users', '/api/v1/servers'].includes(c.path)
    ? { status: 200, body: [] }
    : undefined

export const signedOut = on('GET', '/api/v1/auth/me', { status: 401, body: { error: 'unauthorized', message: 'Sign-in required.' } })
export const signedIn = (me: unknown = adminMe) => on('GET', '/api/v1/auth/me', { status: 200, body: me })

/** A console user as GET /api/v1/console-users lists them (D-SVPN-020). */
export function consoleUser(over: Record<string, unknown> = {}) {
  return {
    id: '4a6c8e0f-2b3d-4f5a-9b7c-1d2e3f4a5b6c',
    email: 'sokha@example.test',
    role: 'ADMIN',
    enabled: true,
    mfaEnabled: true,
    mustChangePassword: false,
    createdAt: '2026-12-24T09:00:00Z',
    createdBy: null,
    ...over,
  }
}
