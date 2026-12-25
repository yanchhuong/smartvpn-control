import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { adminMe, consoleUser, csrf, emptyLists, fakeApi, on, ownerMe, passwordDoneMe, signedIn, signedOut } from './test/fakeApi'
import { renderApp } from './test/renderApp'

const PASSWORD = 'correct horse battery staple'
const TOTP = '246810'
const MFA_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
const ENROLLMENT_CODE = 'K7QM-3XPA-9RTV'

/**
 * T-19: the console must not leave a password, a one-time code, the authenticator key or an
 * enrollment code anywhere the browser keeps: storage, cookies, the address, or the console log.
 */
describe('secrets stay out of the browser’s storage', () => {
  it('after sign-in, two-step setup and creating an enrollment code', async () => {
    const user = userEvent.setup()
    const logged: unknown[] = []
    for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      vi.spyOn(console, level).mockImplementation((...args: unknown[]) => void logged.push(...args))
    }
    let me: unknown
    fakeApi(
      csrf(),
      (c) => (c.path === '/api/v1/auth/me' && me ? { status: 200, body: me } : undefined),
      signedOut,
      on('POST', '/api/v1/auth/login', () => {
        me = passwordDoneMe
        return { status: 200, body: passwordDoneMe }
      }),
      on('POST', '/api/v1/auth/mfa/setup', { status: 200, body: { secret: MFA_SECRET, otpauthUri: `otpauth://totp/Smart%20VPN:a?secret=${MFA_SECRET}&issuer=Smart%20VPN` } }),
      on('POST', '/api/v1/auth/mfa/confirm', () => {
        me = adminMe
        return { status: 200, body: adminMe }
      }),
      emptyLists,
      on('POST', '/api/v1/enrollment-codes', { status: 201, body: { id: 'x', code: ENROLLMENT_CODE, label: null, createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 900_000).toISOString() } }),
    )
    renderApp()

    await user.type(await screen.findByLabelText('Email'), 'admin@example.test')
    await user.type(screen.getByLabelText('Password'), PASSWORD)
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    await user.click(await screen.findByRole('button', { name: 'Show the set-up code' }))
    await user.type(await screen.findByLabelText('Code from the authenticator app'), TOTP)
    await user.click(screen.getByRole('button', { name: 'Turn on two-step sign-in' }))
    await user.click(await screen.findByRole('link', { name: 'Codes' }))
    await user.click(await screen.findByRole('button', { name: 'Create enrollment code' }))
    await user.click(screen.getByRole('button', { name: 'Create code' }))
    expect(await screen.findByTestId('enrollment-code')).toHaveTextContent(ENROLLMENT_CODE)
    // The one thing the console keeps in localStorage is the theme; choosing one must not take anything else along.
    await user.click(screen.getByRole('button', { name: 'Use dark theme' }))

    const kept = [
      JSON.stringify({ ...window.localStorage }),
      JSON.stringify({ ...window.sessionStorage }),
      document.cookie,
      window.location.href,
      JSON.stringify(window.history.state),
      logged.map((x) => (x instanceof Error ? x.message : String(x))).join('\n'),
    ].join('\n')
    for (const secret of [PASSWORD, TOTP, MFA_SECRET, ENROLLMENT_CODE, ENROLLMENT_CODE.replaceAll('-', '')]) {
      expect(kept).not.toContain(secret)
    }
    expect(Object.keys(window.localStorage)).toEqual(['theme'])
    expect(window.sessionStorage).toHaveLength(0)
    // The only cookie this code can see is the CSRF token, which the API meant scripts to read.
    expect(document.cookie.split(';').map((c) => c.split('=')[0]?.trim())).toEqual(['XSRF-TOKEN'])
  })

  it('after an owner adds a user and resets another user’s sign-in (D-SVPN-020)', async () => {
    const user = userEvent.setup()
    const logged: unknown[] = []
    for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      vi.spyOn(console, level).mockImplementation((...args: unknown[]) => void logged.push(...args))
    }
    const added = 'Np4kRt8WqZ2mXc6VbL9s'
    const reset = 'Hj3dFg7KlM5nBv1CxZ8q'
    const sokha = consoleUser()
    fakeApi(
      csrf(),
      signedIn(ownerMe),
      on('GET', '/api/v1/console-users', { status: 200, body: [consoleUser({ id: ownerMe.id, email: ownerMe.email, role: 'OWNER' }), sokha] }),
      on('POST', '/api/v1/console-users', { status: 201, body: { user: consoleUser({ id: 'n1', email: 'new@example.test' }), temporaryPassword: added } }),
      on('POST', `/api/v1/console-users/${sokha.id}/reset-sign-in`, { status: 200, body: { user: sokha, temporaryPassword: reset } }),
      emptyLists,
    )
    renderApp('/users')

    await user.click(await screen.findByRole('button', { name: 'Add user' }))
    await user.type(screen.getByLabelText('Email'), 'new@example.test')
    await user.click(screen.getByRole('radio', { name: /^Viewer/ }))
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Add user' }))
    expect(await screen.findByTestId('temporary-password')).toHaveTextContent(added)
    await user.click(screen.getByRole('button', { name: 'Done' }))
    await user.click(await screen.findByRole('button', { name: `Actions for ${sokha.email}` }))
    await user.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'Reset sign-in' }))
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Reset sign-in' }))
    expect(await screen.findByTestId('temporary-password')).toHaveTextContent(reset)

    const kept = [
      JSON.stringify({ ...window.localStorage }),
      JSON.stringify({ ...window.sessionStorage }),
      document.cookie,
      window.location.href,
      JSON.stringify(window.history.state),
      logged.map((x) => (x instanceof Error ? x.message : String(x))).join('\n'),
    ].join('\n')
    expect(kept).not.toContain(added)
    expect(kept).not.toContain(reset)
    expect(window.sessionStorage).toHaveLength(0)
  })
})
