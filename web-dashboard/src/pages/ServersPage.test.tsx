import { screen, waitFor, within } from '@testing-library/react'
import userEvent, { type UserEvent } from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { confirm } from '../test/confirm'
import { adminMe, auditorMe, changes, csrf, emptyLists, fakeApi, on, ownerMe, server, signedIn, viewerMe } from '../test/fakeApi'
import { renderApp } from '../test/renderApp'

const pending = server()
const approved = server({
  id: '9e2d4f6a-1b3c-4d5e-8f70-a1b2c3d4e5f7',
  name: 'SR-OFFICE',
  status: 'APPROVED',
  identityKeyId: 'Appr0vedKeyBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
  decidedAt: '2026-12-25T08:05:00Z',
  decidedBy: adminMe.id,
  lastSeenAt: '2026-12-25T08:06:00Z',
})
const revoked = server({
  id: 'ae2d4f6a-1b3c-4d5e-8f70-a1b2c3d4e5f8',
  name: 'OLD-SERVER',
  status: 'REVOKED',
  identityKeyId: 'Zz9yXw8vUt7sRq6pOn5mLk4jIh3gFe2dCb1aZy0xWv8',
  decidedAt: '2026-12-20T08:05:00Z',
  decidedBy: 'x',
  revokedAt: '2026-12-24T10:00:00Z',
  revokedBy: 'x',
})

/** The table row of this server (a dialog may show the name too). */
function rowOf(name: string): HTMLElement {
  const row = within(screen.getByRole('table', { name: 'Local Servers' }))
    .getByText(name)
    .closest('tr')
  if (!row) throw new Error(`no row for ${name}`)
  return row
}

/** Opens the row's action menu and returns the names of what it offers. */
async function menuOf(user: UserEvent, name: string): Promise<string[]> {
  await user.click(await screen.findByRole('button', { name: `Actions for ${name}` }))
  return within(screen.getByRole('menu')).getAllByRole('menuitem').map((m) => m.textContent ?? '')
}

async function choose(user: UserEvent, name: string, item: string) {
  await user.click(await screen.findByRole('button', { name: `Actions for ${name}` }))
  await user.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: item }))
}

describe('Local Servers page', () => {
  it('lists the servers with their status in words, and says how many wait for approval', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/servers', { status: 200, body: [pending, approved, revoked] }), emptyLists)
    renderApp('/servers')

    expect(await screen.findByRole('heading', { level: 1, name: 'Local Servers' })).toBeInTheDocument()
    expect(await screen.findByText('PP-OFFICE')).toBeInTheDocument()
    expect(within(rowOf('PP-OFFICE')).getByText('Waiting for approval')).toBeInTheDocument()
    // A short key ID under the name.
    expect(within(rowOf('PP-OFFICE')).getByText(`${pending.identityKeyId.slice(0, 12)}…`)).toBeInTheDocument()
    expect(within(rowOf('SR-OFFICE')).getByText('Approved')).toBeInTheDocument()
    expect(within(rowOf('OLD-SERVER')).getByText('Revoked')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('1 Local Server is waiting for approval.')
    expect(screen.getByText(/keeps the private key on its own machine/)).toBeInTheDocument()
    // The menu leads here.
    expect(screen.getByRole('link', { name: 'Servers' })).toHaveAttribute('href', '/servers')

    // Each state offers only what the API allows: approve or reject a pending server, revoke an approved one.
    expect(await menuOf(user, 'PP-OFFICE')).toEqual(['View details', 'Approve server', 'Reject server'])
    await user.keyboard('{Escape}')
    expect(await menuOf(user, 'SR-OFFICE')).toEqual(['View details', 'Revoke server'])
    await user.keyboard('{Escape}')
    expect(await menuOf(user, 'OLD-SERVER')).toEqual(['View details'])
    await user.keyboard('{Escape}')

    // "Show" leads to the waiting ones, and the notice goes.
    await user.click(screen.getByRole('button', { name: 'Show' }))
    expect(screen.getByRole('button', { name: 'Waiting 1' })).toHaveAttribute('aria-pressed', 'true')
    expect(screen.queryByText('SR-OFFICE')).not.toBeInTheDocument()
    expect(screen.queryByText('1 Local Server is waiting for approval.')).not.toBeInTheDocument()
  })

  it('filters by name or key ID', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/servers', { status: 200, body: [pending, approved, revoked] }), emptyLists)
    renderApp('/servers')
    await screen.findByText('PP-OFFICE')

    const filter = screen.getByRole('searchbox', { name: 'Filter by name or key ID' })
    await user.type(filter, 'zz9y')
    expect(within(screen.getByRole('table', { name: 'Local Servers' })).getByText('OLD-SERVER')).toBeInTheDocument()
    expect(screen.queryByText('PP-OFFICE')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Revoked 1' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Waiting 0' })).toBeInTheDocument()

    await user.clear(filter)
    await user.type(filter, 'sr-off')
    expect(within(screen.getByRole('table', { name: 'Local Servers' })).getByText('SR-OFFICE')).toBeInTheDocument()
    expect(screen.queryByText('OLD-SERVER')).not.toBeInTheDocument()
  })

  it('approves only after the key ID was compared and confirmed', async () => {
    const user = userEvent.setup()
    let list: Record<string, unknown>[] = [pending]
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/servers', () => ({ status: 200, body: list })),
      on('POST', `/api/v1/servers/${pending.id}/approve`, () => {
        list = [{ ...pending, status: 'APPROVED', decidedAt: '2026-12-25T08:10:00Z', decidedBy: adminMe.id }]
        return { status: 200, body: list[0] }
      }),
      emptyLists,
    )
    renderApp('/servers')

    await choose(user, 'PP-OFFICE', 'Approve server')
    const dialog = await screen.findByRole('dialog', { name: 'Approve PP-OFFICE?' })
    expect(dialog).toHaveTextContent(pending.identityKeyId)
    expect(dialog).toHaveTextContent('This cannot be undone')
    const approve = within(dialog).getByRole('button', { name: 'Approve server' })
    expect(approve).toBeDisabled()
    expect(changes(calls)).toEqual([])

    await user.click(within(dialog).getByLabelText('I compared the ID with the Local Server and it is the same'))
    await user.click(approve)

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(changes(calls)).toEqual([`POST /api/v1/servers/${pending.id}/approve`])
    expect(await within(rowOf('PP-OFFICE')).findByText('Approved')).toBeInTheDocument()
    expect(screen.queryByText('1 Local Server is waiting for approval.')).not.toBeInTheDocument()
  })

  it('says what revoking does, and sends nothing when it is cancelled', async () => {
    const user = userEvent.setup()
    const { calls } = fakeApi(signedIn(ownerMe), on('GET', '/api/v1/servers', { status: 200, body: [approved] }), emptyLists)
    renderApp('/servers')

    await choose(user, 'SR-OFFICE', 'Revoke server')
    const dialog = await screen.findByRole('dialog', { name: 'Revoke SR-OFFICE?' })
    expect(dialog).toHaveTextContent('stops getting anything from Cloud at once')
    expect(dialog).toHaveTextContent('registers again with a new server code')
    expect(dialog).toHaveTextContent('This cannot be undone')
    await confirm(user, 'Cancel')

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(changes(calls)).toEqual([])
  })

  it('shows why a decision was refused, for example when another administrator decided first', async () => {
    const user = userEvent.setup()
    let list = [pending]
    fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/servers', () => ({ status: 200, body: list })),
      on('POST', `/api/v1/servers/${pending.id}/reject`, () => {
        list = [{ ...pending, status: 'APPROVED' }]
        return { status: 409, body: { error: 'server_not_pending', message: 'Only a pending Local Server can be approved or rejected. This one is approved.' } }
      }),
      emptyLists,
    )
    renderApp('/servers')

    await choose(user, 'PP-OFFICE', 'Reject server')
    expect(screen.getByRole('dialog', { name: 'Reject PP-OFFICE?' })).toHaveTextContent('This cannot be undone')
    await confirm(user, 'Reject server')

    expect(await within(screen.getByRole('dialog')).findByRole('alert')).toHaveTextContent('This one is approved.')
    expect(await within(rowOf('PP-OFFICE')).findByText('Approved')).toBeInTheDocument()
  })

  it('shows the details: the full key ID to copy, the server ID, who decided, and nothing private', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/servers', { status: 200, body: [approved] }), emptyLists)
    renderApp('/servers')

    await user.click(within(await screen.findByRole('table', { name: 'Local Servers' })).getByRole('button', { name: 'SR-OFFICE' }))
    const dialog = screen.getByRole('dialog', { name: 'SR-OFFICE' })
    expect(dialog).toHaveTextContent(approved.identityKeyId)
    expect(within(dialog).getByRole('button', { name: 'Copy identity key ID' })).toBeInTheDocument()
    expect(dialog).toHaveTextContent(`Server ID${approved.id}`)
    expect(dialog).toHaveTextContent(/Approved.* by You/)
    expect(dialog).toHaveTextContent('The Local Server keeps its private key; Smart Axus Cloud never has it.')
    expect(within(dialog).getByRole('button', { name: 'Revoke server' })).toBeInTheDocument()
  })

  for (const [role, me] of [
    ['viewer', viewerMe],
    ['auditor', auditorMe],
  ] as const) {
    it(`shows ${role === 'viewer' ? 'a viewer' : 'an auditor'} the servers without any action`, async () => {
      const user = userEvent.setup()
      const { calls } = fakeApi(signedIn(me), on('GET', '/api/v1/servers', { status: 200, body: [pending, approved] }), emptyLists)
      renderApp('/servers')

      await screen.findByText('PP-OFFICE')
      expect(screen.getByRole('link', { name: 'Servers' })).toBeInTheDocument()
      expect(await menuOf(user, 'PP-OFFICE')).toEqual(['View details'])
      await user.keyboard('{Escape}')
      expect(await menuOf(user, 'SR-OFFICE')).toEqual(['View details'])
      await user.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'View details' }))
      const dialog = screen.getByRole('dialog', { name: 'SR-OFFICE' })
      expect(within(dialog).queryByRole('button', { name: /^(Approve|Reject|Revoke)/ })).not.toBeInTheDocument()
      // Nowhere on the page either (the status tabs "Approved", "Rejected" and "Revoked" are filters, not actions).
      expect(screen.queryByRole('button', { name: /^(Approve|Reject|Revoke) server/ })).not.toBeInTheDocument()
      expect(changes(calls)).toEqual([])
    })
  }

  it('says how to add the first Local Server, with a way to make a server code for an administrator', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), emptyLists)
    renderApp('/servers')

    expect(await screen.findByText('No Local Servers yet')).toBeInTheDocument()
    expect(screen.getByText(/create a server code on the Enrollment codes page and enter it in the Local Server’s setup/)).toBeInTheDocument()
    await user.click(screen.getByRole('link', { name: 'Create a server code' }))

    // The code panel opens with Local Server chosen.
    const panel = within(await screen.findByRole('dialog', { name: 'Create enrollment code' }))
    expect(panel.getByRole('radio', { name: /^Local Server/ })).toBeChecked()
  })

  it('gives a viewer the same explanation, without the button', async () => {
    fakeApi(signedIn(viewerMe), emptyLists)
    renderApp('/servers')

    expect(await screen.findByText('No Local Servers yet')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Create a server code' })).not.toBeInTheDocument()
  })
})
