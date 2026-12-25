import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { adminMe, csrf, emptyLists, fakeApi, newAdminMe, on, passwordDoneMe, signedIn, signedOut, viewerMe } from './test/fakeApi'
import { renderApp } from './test/renderApp'

const overview = () => screen.findByRole('heading', { level: 1, name: 'Overview' })

describe('sign-in', () => {
  it('asks for the authenticator code after a correct password, then opens the console', async () => {
    const user = userEvent.setup()
    let me: unknown
    const { calls } = fakeApi(
      csrf(),
      (c) => (c.path === '/api/v1/auth/me' && me ? { status: 200, body: me } : undefined),
      signedOut,
      on('POST', '/api/v1/auth/login', (c) => {
        const body = c.body as { code?: string }
        if (!body.code) return { status: 401, body: { error: 'mfa_required', message: 'Enter the code from your authenticator app.' } }
        me = adminMe
        return { status: 200, body: adminMe }
      }),
      emptyLists,
    )
    renderApp()

    await user.type(await screen.findByLabelText('Email'), 'admin@example.test')
    await user.type(screen.getByLabelText('Password'), 'correct horse battery staple')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))

    const code = await screen.findByLabelText('Code from the authenticator app')
    expect(screen.getByRole('heading', { name: 'Enter your code' })).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    // Only digits, at most six.
    await user.type(code, '12a34567')
    expect(code).toHaveValue('123456')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))

    expect(await overview()).toBeInTheDocument()
    const logins = calls.filter((c) => c.path === '/api/v1/auth/login')
    expect(logins.map((c) => c.body)).toEqual([
      { email: 'admin@example.test', password: 'correct horse battery staple' },
      { email: 'admin@example.test', password: 'correct horse battery staple', code: '123456' },
    ])
    expect(logins.every((c) => c.headers['X-XSRF-TOKEN'] === 'csrf-1')).toBe(true)
  })

  it('goes back to the password step, forgetting the password, for another account', async () => {
    const user = userEvent.setup()
    fakeApi(csrf(), signedOut, on('POST', '/api/v1/auth/login', { status: 401, body: { error: 'mfa_required', message: 'Enter the code.' } }))
    renderApp()

    await user.type(await screen.findByLabelText('Email'), 'admin@example.test')
    await user.type(screen.getByLabelText('Password'), 'correct horse battery staple')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    await user.click(await screen.findByRole('button', { name: 'Use another account' }))

    expect(screen.getByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })

  it('shows the API’s answer for a wrong password, and how long to wait when locked', async () => {
    const user = userEvent.setup()
    let attempts = 0
    fakeApi(
      csrf(),
      signedOut,
      on('POST', '/api/v1/auth/login', () =>
        ++attempts === 1
          ? { status: 401, body: { error: 'invalid_credentials', message: 'The email or password is not correct.' } }
          : { status: 429, body: { error: 'rate_limited', message: 'Too many attempts. Try again later.' }, headers: { 'Retry-After': '120' } },
      ),
    )
    renderApp()

    await user.type(await screen.findByLabelText('Email'), 'admin@example.test')
    await user.type(screen.getByLabelText('Password'), 'wrong password!')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The email or password is not correct.')

    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Too many attempts. Try again in 2 minutes.')
  })

  it('offers no sign-up: accounts come from Smart Axus', async () => {
    fakeApi(signedOut)
    renderApp()
    expect(await screen.findByText(/Accounts are created by Smart Axus/)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /create|sign up|register/i })).not.toBeInTheDocument()
  })

  it('goes back to sign-in, saying why, when the API ends the session', async () => {
    let ended = false
    fakeApi(signedIn(), () => (ended ? { status: 401, body: { error: 'unauthorized', message: 'Sign-in required.' } } : undefined), emptyLists)
    renderApp()
    expect(await overview()).toBeInTheDocument()

    // The session ends on the server; the next request finds out (here: opening another page, which loads its list).
    ended = true
    await userEvent.setup().click(screen.getByRole('link', { name: 'Connections' }))

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Your session ended. Sign in again.')
  })

  it('signs out from the account menu', async () => {
    const user = userEvent.setup()
    const { calls } = fakeApi(csrf(), signedIn(), on('POST', '/api/v1/auth/logout', { status: 204 }), emptyLists)
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Account, admin@example.test' }))
    await user.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'Sign out' }))

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(calls.some((c) => c.method === 'POST' && c.path === '/api/v1/auth/logout')).toBe(true)
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })
})

describe('first sign-in setup', () => {
  it('requires a new password, then two-step sign-in, before anything else', async () => {
    const user = userEvent.setup()
    let me: unknown = newAdminMe
    const { calls } = fakeApi(
      csrf(),
      on('GET', '/api/v1/auth/me', () => ({ status: 200, body: me })),
      on('POST', '/api/v1/auth/password', () => {
        me = passwordDoneMe
        return { status: 204 }
      }),
      on('POST', '/api/v1/auth/mfa/setup', {
        status: 200,
        body: { secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', otpauthUri: 'otpauth://totp/Smart%20VPN:admin%40example.test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Smart%20VPN' },
      }),
      on('POST', '/api/v1/auth/mfa/confirm', (c) => {
        if ((c.body as { code: string }).code !== '654321') return { status: 400, body: { error: 'invalid_mfa_code', message: 'The code is not correct.' } }
        me = adminMe
        return { status: 200, body: adminMe }
      }),
      emptyLists,
    )
    renderApp('/devices')

    // Step 1: no menu, no other page.
    expect(await screen.findByRole('heading', { name: 'Choose your password' })).toBeInTheDocument()
    expect(screen.getByText('Step 1 of 2')).toBeInTheDocument()
    expect(screen.queryByRole('navigation')).not.toBeInTheDocument()

    await user.type(screen.getByLabelText('Temporary password'), 'Temp0rary-Pass-123')
    await user.type(screen.getByLabelText('New password'), 'short')
    await user.type(screen.getByLabelText('New password again'), 'short')
    await user.click(screen.getByRole('button', { name: 'Save and continue' }))
    expect(screen.getByRole('alert')).toHaveTextContent('at least 12 characters')
    expect(calls.some((c) => c.path === '/api/v1/auth/password')).toBe(false)

    await user.clear(screen.getByLabelText('New password'))
    await user.clear(screen.getByLabelText('New password again'))
    await user.type(screen.getByLabelText('New password'), 'river lamp orange 42')
    await user.type(screen.getByLabelText('New password again'), 'river lamp orange 24')
    await user.click(screen.getByRole('button', { name: 'Save and continue' }))
    expect(screen.getByRole('alert')).toHaveTextContent('The two new passwords are not the same.')

    await user.clear(screen.getByLabelText('New password again'))
    await user.type(screen.getByLabelText('New password again'), 'river lamp orange 42')
    await user.click(screen.getByRole('button', { name: 'Save and continue' }))

    // Step 2: the key is fetched only when asked for.
    expect(await screen.findByRole('heading', { name: 'Set up two-step sign-in' })).toBeInTheDocument()
    expect(calls.some((c) => c.path === '/api/v1/auth/mfa/setup')).toBe(false)
    await user.click(screen.getByRole('button', { name: 'Show the set-up code' }))
    expect(await screen.findByRole('img', { name: 'QR code for the authenticator app' })).toBeInTheDocument()
    expect(screen.getByTestId('mfa-secret')).toHaveTextContent('JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP')

    await user.type(screen.getByLabelText('Code from the authenticator app'), '111111')
    await user.click(screen.getByRole('button', { name: 'Turn on two-step sign-in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The code is not correct.')
    expect(screen.getByLabelText('Code from the authenticator app')).toHaveValue('')

    await user.type(screen.getByLabelText('Code from the authenticator app'), '654321')
    await user.click(screen.getByRole('button', { name: 'Turn on two-step sign-in' }))

    // It opens the page that was asked for.
    expect(await screen.findByRole('heading', { level: 1, name: 'Devices' })).toBeInTheDocument()
    expect(calls.find((c) => c.path === '/api/v1/auth/password')?.body).toEqual({ currentPassword: 'Temp0rary-Pass-123', newPassword: 'river lamp orange 42' })
    // The authenticator key is gone from the page once set up.
    expect(screen.queryByTestId('mfa-secret')).not.toBeInTheDocument()
  })

  it('goes straight to two-step sign-in when the password was already changed', async () => {
    fakeApi(signedIn(passwordDoneMe))
    renderApp()
    expect(await screen.findByRole('heading', { name: 'Set up two-step sign-in' })).toBeInTheDocument()
    expect(screen.getByText('Step 2 of 2')).toBeInTheDocument()
  })
})

describe('menu', () => {
  it('shows the audit log to an administrator only', async () => {
    fakeApi(signedIn(), emptyLists)
    renderApp()
    expect(await screen.findByRole('link', { name: 'Audit log' })).toBeInTheDocument()
  })

  it('sends a viewer who opens the audit log address back to the overview', async () => {
    fakeApi(signedIn(viewerMe), emptyLists)
    renderApp('/audit-log')
    expect(await overview()).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('link', { name: 'Audit log' })).not.toBeInTheDocument())
  })

  it('switches to the dark theme and keeps only that choice', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), emptyLists)
    renderApp()
    await overview()

    await user.click(screen.getByRole('button', { name: 'Use dark theme' }))

    expect(document.documentElement).toHaveClass('dark')
    expect({ ...window.localStorage }).toEqual({ theme: 'dark' })
    expect(screen.getByRole('button', { name: 'Use light theme' })).toBeInTheDocument()
  })
})
