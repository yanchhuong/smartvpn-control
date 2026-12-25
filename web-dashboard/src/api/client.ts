// Calls the Cloud API's console endpoints (/api/v1). The session lives in an HttpOnly cookie the
// script cannot read. Changing requests also send the CSRF token: the API sets it in the XSRF-TOKEN
// cookie and expects it back in the X-XSRF-TOKEN header.
//
// Nothing here stores anything: no token, password or code is written to localStorage,
// sessionStorage or a cookie by this code.

import type { AuditEvent, Connection, ConsoleUser, ConsoleUserWithPassword, CreatedEnrollmentCode, Device, EnrollmentCode, EnrollmentCodeKind, Me, MfaSetup, Role, Server } from './types'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly fields?: Record<string, string>
  /** For 429: how long the API asks the caller to wait. */
  readonly retryAfterSeconds?: number

  constructor(status: number, code: string, message: string, fields?: Record<string, string>, retryAfterSeconds?: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.fields = fields
    this.retryAfterSeconds = retryAfterSeconds
  }
}

/** Dispatched on window when the session has ended, so the app can show the sign-in page. */
export const UNAUTHORIZED_EVENT = 'smartvpn:unauthorized'

const CSRF_COOKIE = 'XSRF-TOKEN'
const CSRF_HEADER = 'X-XSRF-TOKEN'

export function readCookie(name: string): string | undefined {
  for (const part of document.cookie.split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) {
      return decodeURIComponent(rest.join('='))
    }
  }
  return undefined
}

/** What a request says when no answer came: the server or the connection is down, or the browser blocked it. */
export const SERVER_UNREACHABLE = 'Can’t reach Smart Axus Cloud. Check your connection and try again.'

/**
 * fetch, but a request that got no answer (the browser's bare "Failed to fetch") is an ApiError with
 * status 0, code `network_error` and SERVER_UNREACHABLE, so every page shows words people understand.
 */
async function reach(path: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(path, init)
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e
    throw new ApiError(0, 'network_error', SERVER_UNREACHABLE)
  }
}

/** A response's body; a connection that drops while it is read is SERVER_UNREACHABLE too. */
async function bodyOf(response: Response): Promise<string> {
  try {
    return await response.text()
  } catch {
    throw new ApiError(0, 'network_error', SERVER_UNREACHABLE)
  }
}

async function refreshCsrfToken(): Promise<void> {
  await reach('/api/v1/auth/csrf', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
}

type Method = 'GET' | 'POST'

async function request<T>(method: Method, path: string, body?: unknown, retried = false): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') {
    if (!readCookie(CSRF_COOKIE)) {
      await refreshCsrfToken()
    }
    const token = readCookie(CSRF_COOKIE)
    if (token) {
      headers[CSRF_HEADER] = token
    }
  }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
  }

  const response = await reach(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })

  if (response.status === 204) {
    return undefined as T
  }
  const text = await bodyOf(response)
  let data: unknown
  try {
    data = text ? JSON.parse(text) : undefined
  } catch {
    data = undefined
  }

  if (!response.ok) {
    const err = (data ?? {}) as { error?: string; message?: string; fields?: Record<string, string> }
    // The token can be missing or stale, for example after the session expired. Get a new one once.
    if (response.status === 403 && err.error === 'csrf_invalid' && !retried) {
      await refreshCsrfToken()
      return request<T>(method, path, body, true)
    }
    if (response.status === 401 && !path.startsWith('/api/v1/auth/')) {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    }
    const retryAfter = Number.parseInt(response.headers.get('Retry-After') ?? '', 10)
    throw new ApiError(
      response.status,
      err.error ?? `http_${response.status}`,
      err.message ?? (response.status >= 500 ? 'The server had a problem. Try again.' : 'The request failed.'),
      err.fields,
      Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined,
    )
  }
  return data as T
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
}

// The API refuses a request with a field it does not know, so each body below names exactly the
// fields of its endpoint.

export const auth = {
  me: () => api.get<Me>('/api/v1/auth/me'),
  /** Without `code`, a correct password of a user with two-step sign-in answers 401 `mfa_required`. */
  login: (email: string, password: string, code?: string) =>
    api.post<Me>('/api/v1/auth/login', code === undefined ? { email, password } : { email, password, code }),
  logout: () => api.post<void>('/api/v1/auth/logout'),
  /** Ends every other session of this user. */
  changePassword: (currentPassword: string, newPassword: string) => api.post<void>('/api/v1/auth/password', { currentPassword, newPassword }),
  setupMfa: () => api.post<MfaSetup>('/api/v1/auth/mfa/setup'),
  confirmMfa: (code: string) => api.post<Me>('/api/v1/auth/mfa/confirm', { code }),
}

export const devices = {
  list: () => api.get<Device[]>('/api/v1/devices'),
  approve: (id: string) => api.post<Device>(`/api/v1/devices/${encodeURIComponent(id)}/approve`),
  reject: (id: string) => api.post<Device>(`/api/v1/devices/${encodeURIComponent(id)}/reject`),
  revoke: (id: string) => api.post<Device>(`/api/v1/devices/${encodeURIComponent(id)}/revoke`),
}

export const enrollmentCodes = {
  list: () => api.get<EnrollmentCode[]>('/api/v1/enrollment-codes'),
  /**
   * `kind` is sent only for a Local Server's code: the API makes a device code when it is left out, so a device code is
   * asked for exactly as before.
   */
  create: (label: string, kind: EnrollmentCodeKind = 'DEVICE') =>
    api.post<CreatedEnrollmentCode>('/api/v1/enrollment-codes', { ...(label ? { label } : {}), ...(kind === 'DEVICE' ? {} : { kind }) }),
  revoke: (id: string) => api.post<void>(`/api/v1/enrollment-codes/${encodeURIComponent(id)}/revoke`),
}

/** The organization's Local Servers (D-SVPN-022, D-SVPN-024). Every role reads them; owners and administrators decide. */
export const servers = {
  list: () => api.get<Server[]>('/api/v1/servers'),
  get: (id: string) => api.get<Server>(`/api/v1/servers/${encodeURIComponent(id)}`),
  approve: (id: string) => api.post<Server>(`/api/v1/servers/${encodeURIComponent(id)}/approve`),
  reject: (id: string) => api.post<Server>(`/api/v1/servers/${encodeURIComponent(id)}/reject`),
  revoke: (id: string) => api.post<Server>(`/api/v1/servers/${encodeURIComponent(id)}/revoke`),
}

export const connections = {
  list: () => api.get<Connection[]>('/api/v1/connections'),
  create: (deviceAId: string, deviceBId: string) => api.post<Connection>('/api/v1/connections', { deviceAId, deviceBId }),
  remove: (id: string) => api.post<Connection>(`/api/v1/connections/${encodeURIComponent(id)}/remove`),
}

/** The organization's console users (D-SVPN-020). Owners change them; nobody changes their own account here. */
export const consoleUsers = {
  list: () => api.get<ConsoleUser[]>('/api/v1/console-users'),
  create: (email: string, role: Role) => api.post<ConsoleUserWithPassword>('/api/v1/console-users', { email, role }),
  changeRole: (id: string, role: Role) => api.post<ConsoleUser>(`/api/v1/console-users/${encodeURIComponent(id)}/role`, { role }),
  disable: (id: string) => api.post<ConsoleUser>(`/api/v1/console-users/${encodeURIComponent(id)}/disable`),
  enable: (id: string) => api.post<ConsoleUser>(`/api/v1/console-users/${encodeURIComponent(id)}/enable`),
  /** A new temporary password, and two-step sign-in to set up again. Ends the user's sessions. */
  resetSignIn: (id: string) => api.post<ConsoleUserWithPassword>(`/api/v1/console-users/${encodeURIComponent(id)}/reset-sign-in`),
}

export const AUDIT_PAGE_SIZE = 50

export const audit = {
  /** Newest first. `before`: only events older than the one with this `seq`. */
  list: (before?: number) => api.get<AuditEvent[]>(`/api/v1/audit-events?limit=${AUDIT_PAGE_SIZE}${before === undefined ? '' : `&before=${before}`}`),
}

/** What to show for a failed action: the API's sentence, or how long to wait when it said to slow down. */
export function errorMessage(e: unknown, fallback: string): string {
  if (e instanceof ApiError && e.status === 429) {
    const minutes = e.retryAfterSeconds ? Math.ceil(e.retryAfterSeconds / 60) : undefined
    return minutes ? `Too many attempts. Try again in ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}.` : 'Too many attempts. Try again later.'
  }
  return e instanceof Error && e.message ? e.message : fallback
}
