import { describe, expect, it, vi } from 'vitest'
import { csrf, fakeApi, on } from '../test/fakeApi'
import { ApiError, SERVER_UNREACHABLE, UNAUTHORIZED_EVENT, api, connections, enrollmentCodes, errorMessage, readCookie } from './client'

describe('api client', () => {
  it('fetches a CSRF token before the first changing request and sends it back', async () => {
    const { calls } = fakeApi(csrf('tok-1'), on('POST', '/api/v1/connections', { status: 201, body: { id: 'c1' } }))

    const result = await connections.create('a', 'b')

    expect(result.id).toBe('c1')
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(['GET /api/v1/auth/csrf', 'POST /api/v1/connections'])
    expect(calls[1]?.headers['X-XSRF-TOKEN']).toBe('tok-1')
    expect(calls[1]?.headers['Content-Type']).toBe('application/json')
    expect(calls[1]?.body).toEqual({ deviceAId: 'a', deviceBId: 'b' })
  })

  it('does not send the CSRF header on GET', async () => {
    document.cookie = 'XSRF-TOKEN=tok-1; path=/'
    const { calls } = fakeApi(on('GET', '/api/v1/devices', { status: 200, body: [] }))

    await api.get('/api/v1/devices')

    expect(calls).toHaveLength(1)
    expect(calls[0]?.headers['X-XSRF-TOKEN']).toBeUndefined()
  })

  it('gets a new token and retries once when the token is rejected', async () => {
    document.cookie = 'XSRF-TOKEN=stale; path=/'
    let posts = 0
    const { calls } = fakeApi(
      csrf('fresh'),
      on('POST', '/api/v1/devices/d1/revoke', (c) => {
        posts++
        return c.headers['X-XSRF-TOKEN'] === 'fresh' ? { status: 200, body: { status: 'REVOKED' } } : { status: 403, body: { error: 'csrf_invalid', message: 'x' } }
      }),
    )

    await api.post('/api/v1/devices/d1/revoke')

    expect(posts).toBe(2)
    expect(calls.map((c) => c.path)).toEqual(['/api/v1/devices/d1/revoke', '/api/v1/auth/csrf', '/api/v1/devices/d1/revoke'])
  })

  it('does not retry a second time', async () => {
    document.cookie = 'XSRF-TOKEN=stale; path=/'
    const { calls } = fakeApi(csrf('also-bad'), on('POST', '/api/v1/x', { status: 403, body: { error: 'csrf_invalid', message: 'Bad token.' } }))

    await expect(api.post('/api/v1/x')).rejects.toMatchObject({ status: 403, code: 'csrf_invalid' })
    expect(calls.filter((c) => c.path === '/api/v1/x')).toHaveLength(2)
  })

  it('turns error bodies into ApiError with the stable code and the message', async () => {
    document.cookie = 'XSRF-TOKEN=t; path=/'
    fakeApi(on('POST', '/api/v1/devices/d1/approve', { status: 409, body: { error: 'device_not_pending', message: 'Only a pending device can be approved or rejected. This one is approved.' } }))

    const err = await api.post('/api/v1/devices/d1/approve').catch((e: unknown) => e)

    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ status: 409, code: 'device_not_pending', message: 'Only a pending device can be approved or rejected. This one is approved.' })
  })

  it('uses a generic message for server errors without a body', async () => {
    fakeApi(() => ({ status: 502 }))
    await expect(api.get('/api/v1/devices')).rejects.toMatchObject({ code: 'http_502', message: 'The server had a problem. Try again.' })
  })

  it('reads Retry-After of a 429 and says how long to wait', async () => {
    document.cookie = 'XSRF-TOKEN=t; path=/'
    fakeApi(on('POST', '/api/v1/auth/login', { status: 429, body: { error: 'rate_limited', message: 'Too many attempts. Try again later.' }, headers: { 'Retry-After': '601' } }))

    const err = await api.post('/api/v1/auth/login', {}).catch((e: unknown) => e)

    expect(err).toMatchObject({ status: 429, code: 'rate_limited', retryAfterSeconds: 601 })
    expect(errorMessage(err, 'x')).toBe('Too many attempts. Try again in 11 minutes.')
  })

  it('announces an ended session, except for the auth endpoints', async () => {
    fakeApi(() => ({ status: 401, body: { error: 'unauthorized', message: 'Sign-in required.' } }))
    const listener = vi.fn()
    window.addEventListener(UNAUTHORIZED_EVENT, listener)
    try {
      await api.get('/api/v1/devices').catch(() => undefined)
      expect(listener).toHaveBeenCalledTimes(1)
      await api.get('/api/v1/auth/me').catch(() => undefined)
      expect(listener).toHaveBeenCalledTimes(1)
    } finally {
      window.removeEventListener(UNAUTHORIZED_EVENT, listener)
    }
  })

  it('returns undefined for 204', async () => {
    document.cookie = 'XSRF-TOKEN=t; path=/'
    fakeApi(on('POST', '/api/v1/auth/logout', { status: 204 }))
    await expect(api.post('/api/v1/auth/logout')).resolves.toBeUndefined()
  })

  it('sends no field the API does not know: an empty label is left out', async () => {
    document.cookie = 'XSRF-TOKEN=t; path=/'
    const { calls } = fakeApi(on('POST', '/api/v1/enrollment-codes', { status: 201, body: {} }))

    await enrollmentCodes.create('')
    await enrollmentCodes.create('Sales laptop')

    expect(calls.map((c) => c.body)).toEqual([{}, { label: 'Sales laptop' }])
  })

  it('puts IDs into paths encoded, so an ID cannot change the path', async () => {
    document.cookie = 'XSRF-TOKEN=t; path=/'
    const { calls } = fakeApi(() => ({ status: 200, body: {} }))

    await connections.remove('../devices/x')

    expect(calls[0]?.path).toBe('/api/v1/connections/..%2Fdevices%2Fx/remove')
  })

  it('reads cookies by exact name', () => {
    document.cookie = 'XSRF-TOKEN-OLD=a; path=/'
    document.cookie = 'XSRF-TOKEN=b%3Dc; path=/'
    expect(readCookie('XSRF-TOKEN')).toBe('b=c')
    expect(readCookie('MISSING')).toBeUndefined()
  })

  it('says Cloud cannot be reached when no answer comes, instead of the browser’s "Failed to fetch"', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('Failed to fetch'))))
    const error = await api.get('/api/v1/devices').catch((e: unknown) => e)
    expect(error).toBeInstanceOf(ApiError)
    expect(error).toMatchObject({ status: 0, code: 'network_error', message: SERVER_UNREACHABLE })
    // A connection that drops while the answer is read says the same.
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({ status: 200, ok: true, text: () => Promise.reject(new TypeError('network error')) })))
    await expect(api.get('/api/v1/devices')).rejects.toMatchObject({ code: 'network_error', message: SERVER_UNREACHABLE })
  })
})
