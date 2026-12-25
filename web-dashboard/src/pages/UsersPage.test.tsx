import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { confirm } from '../test/confirm'
import { adminMe, auditorMe, changes, consoleUser, csrf, emptyLists, fakeApi, on, ownerMe, signedIn, viewerMe } from '../test/fakeApi'
import { renderApp } from '../test/renderApp'

const TEMPORARY = 'Kp7mWx3QzR9tLb2NcV8d'
const SOKHA = consoleUser()
const SELF = consoleUser({ id: ownerMe.id, email: ownerMe.email, role: 'OWNER' })

/** The table row with this text; the signed-in user's email is also in the page header. */
const rowOf = (text: string) => within(screen.getByRole('table')).getByText(text).closest('tr') as HTMLElement

async function menuItems(user: ReturnType<typeof userEvent.setup>, email: string): Promise<string[]> {
  await user.click(await screen.findByRole('button', { name: `Actions for ${email}` }))
  return within(screen.getByRole('menu')).getAllByRole('menuitem').map((m) => m.textContent ?? '')
}

async function choose(user: ReturnType<typeof userEvent.setup>, email: string, item: string) {
  await user.click(await screen.findByRole('button', { name: `Actions for ${email}` }))
  await user.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: item }))
}

describe('users page (D-SVPN-020)', () => {
  it('lets an owner add a user with a role, and shows the temporary password once', async () => {
    const user = userEvent.setup()
    let list: unknown[] = [SELF]
    const { calls } = fakeApi(
      csrf(),
      signedIn(ownerMe),
      on('GET', '/api/v1/console-users', () => ({ status: 200, body: list })),
      on('POST', '/api/v1/console-users', (c) => {
        const body = c.body as { email: string; role: string }
        const added = consoleUser({ email: body.email, role: body.role, mfaEnabled: false, mustChangePassword: true, createdBy: ownerMe.id })
        list = [SELF, added]
        return { status: 201, body: { user: added, temporaryPassword: TEMPORARY } }
      }),
      emptyLists,
    )
    renderApp('/users')

    await user.click(await screen.findByRole('button', { name: 'Add user' }))
    const form = within(screen.getByRole('dialog', { name: 'Add user' }))
    await user.type(form.getByLabelText('Email'), ' new.auditor@example.test ')
    // No role is picked for the owner: they must choose one.
    await user.click(form.getByRole('button', { name: 'Add user' }))
    expect(await form.findByText('Choose a role.')).toBeInTheDocument()
    expect(changes(calls)).toEqual([])
    await user.click(form.getByRole('radio', { name: /^Auditor/ }))
    await user.click(form.getByRole('button', { name: 'Add user' }))

    const shown = within(await screen.findByRole('dialog', { name: 'User added' }))
    expect(shown.getByTestId('temporary-password')).toHaveTextContent(TEMPORARY)
    expect(shown.getByText(/shown only now and cannot be shown again/)).toBeInTheDocument()
    expect(shown.getByRole('button', { name: 'Copy temporary password' })).toBeInTheDocument()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ email: 'new.auditor@example.test', role: 'AUDITOR' })

    await user.click(shown.getByRole('button', { name: 'Done' }))
    expect(await screen.findByText('new.auditor@example.test')).toBeInTheDocument()
    const row = within(rowOf('new.auditor@example.test'))
    expect(row.getByText('Auditor')).toBeInTheDocument()
    expect(row.getByText('Waiting for first sign-in')).toBeInTheDocument()
    expect(row.getByText('by you')).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent(TEMPORARY)
  })

  it('offers an owner no action on their own row, and asks before every change to another user', async () => {
    const user = userEvent.setup()
    const { calls } = fakeApi(
      csrf(),
      signedIn(ownerMe),
      on('GET', '/api/v1/console-users', { status: 200, body: [SELF, SOKHA, consoleUser({ id: '5b7d9f1a-3c4e-4a6b-8c9d-2e3f4a5b6c7d', email: 'gone@example.test', enabled: false })] }),
      on('POST', `/api/v1/console-users/${SOKHA.id}/role`, (c) => ({ status: 200, body: { ...SOKHA, role: (c.body as { role: string }).role } })),
      emptyLists,
    )
    renderApp('/users')

    expect(await screen.findByText(SOKHA.email)).toBeInTheDocument()
    expect(within(rowOf(ownerMe.email)).getByText('Your account')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: `Actions for ${ownerMe.email}` })).not.toBeInTheDocument()
    expect(await menuItems(user, SOKHA.email)).toEqual(['Change role', 'Reset sign-in', 'Disable'])
    await user.keyboard('{Escape}')
    expect(await menuItems(user, 'gone@example.test')).toEqual(['Change role', 'Reset sign-in', 'Enable'])
    await user.keyboard('{Escape}')

    await choose(user, SOKHA.email, 'Change role')
    const dialog = within(await screen.findByRole('dialog'))
    // The current role is not offered, and nothing is sent until a role is picked.
    expect(dialog.queryByRole('radio', { name: /^Administrator/ })).not.toBeInTheDocument()
    expect(dialog.getByRole('button', { name: 'Change role' })).toBeDisabled()
    await user.click(dialog.getByRole('radio', { name: /^Owner/ }))
    expect(dialog.getByText(/including you/)).toBeInTheDocument()
    await user.click(dialog.getByRole('radio', { name: /^Viewer/ }))
    await confirm(user, 'Change role')
    await waitFor(() => expect(changes(calls)).toEqual([`POST /api/v1/console-users/${SOKHA.id}/role`]))
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ role: 'VIEWER' })
  })

  it('resets a sign-in after a warning, and shows the new temporary password once', async () => {
    const user = userEvent.setup()
    const { calls } = fakeApi(
      csrf(),
      signedIn(ownerMe),
      on('GET', '/api/v1/console-users', { status: 200, body: [SELF, SOKHA] }),
      on('POST', `/api/v1/console-users/${SOKHA.id}/reset-sign-in`, {
        status: 200,
        body: { user: { ...SOKHA, mfaEnabled: false, mustChangePassword: true }, temporaryPassword: TEMPORARY },
      }),
      emptyLists,
    )
    renderApp('/users')

    await choose(user, SOKHA.email, 'Reset sign-in')
    expect(within(await screen.findByRole('dialog')).getByText(/can take over this account/)).toBeInTheDocument()
    expect(changes(calls)).toEqual([])
    await confirm(user, 'Reset sign-in')
    const shown = within(await screen.findByRole('dialog', { name: 'Sign-in reset' }))
    expect(shown.getByTestId('temporary-password')).toHaveTextContent(TEMPORARY)
    expect(changes(calls)).toEqual([`POST /api/v1/console-users/${SOKHA.id}/reset-sign-in`])
    await user.click(shown.getByRole('button', { name: 'Done' }))
    expect(document.body).not.toHaveTextContent(TEMPORARY)
  })

  it('shows the API’s refusal in the dialog, such as keeping the last owner', async () => {
    const user = userEvent.setup()
    const other = consoleUser({ role: 'OWNER' })
    fakeApi(
      csrf(),
      signedIn(ownerMe),
      on('GET', '/api/v1/console-users', { status: 200, body: [SELF, other] }),
      on('POST', `/api/v1/console-users/${other.id}/disable`, {
        status: 409,
        body: { error: 'last_owner', message: 'This is the only enabled owner. Make another user an owner first.' },
      }),
      emptyLists,
    )
    renderApp('/users')

    await choose(user, other.email, 'Disable')
    await confirm(user, 'Disable')
    const dialog = within(await screen.findByRole('dialog'))
    expect(await dialog.findByText('This is the only enabled owner. Make another user an owner first.')).toBeInTheDocument()
  })

  it.each([
    ['an administrator', adminMe],
    ['an auditor', auditorMe],
  ])('lets %s read the users but change none of them', async (_, me) => {
    fakeApi(csrf(), signedIn(me), on('GET', '/api/v1/console-users', { status: 200, body: [SOKHA] }), emptyLists)
    renderApp('/users')

    expect(await screen.findByText(SOKHA.email)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Users' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add user' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: `Actions for ${SOKHA.email}` })).not.toBeInTheDocument()
  })

  it('does not show users to a viewer, whose role cannot read them', async () => {
    const { calls } = fakeApi(csrf(), signedIn(viewerMe), emptyLists)
    renderApp('/users')

    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Users' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Audit log' })).not.toBeInTheDocument()
    expect(calls.some((c) => c.path === '/api/v1/console-users')).toBe(false)
  })

  it('shows an auditor the audit log, with people named by email', async () => {
    fakeApi(
      csrf(),
      signedIn(auditorMe),
      on('GET', '/api/v1/console-users', { status: 200, body: [SOKHA] }),
      on('GET', '/api/v1/audit-events?limit=50', {
        status: 200,
        body: [
          {
            seq: 7,
            id: 'e1',
            occurredAt: '2026-12-24T09:00:00Z',
            actorType: 'ADMIN',
            actorId: SOKHA.id,
            action: 'CONSOLE_USER_ROLE_CHANGED',
            targetType: 'ADMIN_USER',
            targetId: auditorMe.id,
            outcome: 'SUCCESS',
            reason: null,
            // In the order PostgreSQL's jsonb gives them: shorter keys first.
            details: { to: 'AUDITOR', from: 'VIEWER' },
          },
        ],
      }),
      emptyLists,
    )
    renderApp('/audit-log')

    expect(await screen.findByText('Console user’s role changed')).toBeInTheDocument()
    expect(await screen.findByText(SOKHA.email)).toBeInTheDocument()
    expect(screen.getByText('Your account')).toBeInTheDocument()
    // Read as a change: from the old role to the new one, whatever order the API sent.
    expect(screen.getByText('From: Viewer').closest('p')).toHaveTextContent(/^From: Viewer · To: Auditor$/)
  })
})
