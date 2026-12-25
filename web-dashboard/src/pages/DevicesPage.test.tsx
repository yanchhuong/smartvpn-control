import { screen, waitFor, within } from '@testing-library/react'
import userEvent, { type UserEvent } from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { confirm } from '../test/confirm'
import { changes, csrf, device, emptyLists, fakeApi, on, signedIn, viewerMe } from '../test/fakeApi'
import { renderApp } from '../test/renderApp'

const pending = device()
const approved = device({
  id: '4d0c7f1a-5b6e-4f70-8a91-b2c3d4e5f602',
  name: 'SALES-LAPTOP',
  status: 'APPROVED',
  decidedAt: '2026-12-24T09:05:00Z',
  decidedBy: 'x',
  tunnelAddress: '100.97.1.10',
  endpoint: '198.51.100.20:51820',
})
const revoked = device({ id: '5d0c7f1a-5b6e-4f70-8a91-b2c3d4e5f603', name: 'OLD-PC', status: 'REVOKED', identityKeyId: 'Zz9yXw8vUt7sRq6pOn5mLk4jIh3gFe2dCb1aZy0xWv9', tunnelAddress: '100.97.1.2' })
const office = device({ id: '6d0c7f1a-5b6e-4f70-8a91-b2c3d4e5f604', name: 'OFFICE-PC', status: 'APPROVED', identityKeyId: 'Off1ceKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', tunnelAddress: '100.97.1.9' })

const allowed = {
  id: 'eeeeeeee-0000-4000-8000-000000000005',
  deviceAId: approved.id,
  deviceBId: office.id,
  status: 'ACTIVE',
  createdAt: '2026-12-24T09:10:00Z',
  createdBy: 'x',
  removedAt: null,
  removedBy: null,
}

/** The table row of this device (a dialog may show the name too). */
function rowOf(name: string): HTMLElement {
  const row = within(screen.getByRole('table', { name: 'Devices' }))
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

describe('devices page', () => {
  it('lists devices with their status in words and says how many wait for approval', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [pending, approved, revoked] }), emptyLists)
    renderApp('/devices')

    expect(await screen.findByText('FRONT-DESK')).toBeInTheDocument()
    expect(within(rowOf('FRONT-DESK')).getByText('Waiting for approval')).toBeInTheDocument()
    expect(within(rowOf('SALES-LAPTOP')).getByText('Approved')).toBeInTheDocument()
    expect(within(rowOf('OLD-PC')).getByText('Revoked')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('1 device is waiting for approval.')
    // The menu counts it too.
    expect(screen.getByRole('link', { name: 'Devices, 1 waiting' })).toBeInTheDocument()
    // Each state offers only what the API allows: approve or reject a pending device, revoke an approved one.
    expect(await menuOf(user, 'FRONT-DESK')).toEqual(['View details', 'Approve device', 'Reject device'])
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(await menuOf(user, 'SALES-LAPTOP')).toEqual(['View details', 'Revoke device'])
    await user.keyboard('{Escape}')
    expect(await menuOf(user, 'OLD-PC')).toEqual(['View details'])
  })

  it('filters by status and by name, key ID or tunnel address, keeping the filter in the address', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [pending, approved, revoked] }), emptyLists)
    renderApp('/devices')
    await screen.findByText('FRONT-DESK')

    await user.click(screen.getByRole('button', { name: 'Waiting 1' }))
    expect(within(screen.getByRole('table', { name: 'Devices' })).getByText('FRONT-DESK')).toBeInTheDocument()
    expect(screen.queryByText('SALES-LAPTOP')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Waiting 1' })).toHaveAttribute('aria-pressed', 'true')

    await user.click(screen.getByRole('button', { name: 'All 3' }))
    const filter = screen.getByRole('searchbox', { name: 'Filter by name, key ID or address' })
    await user.type(filter, 'zz9y')
    expect(within(screen.getByRole('table', { name: 'Devices' })).getByText('OLD-PC')).toBeInTheDocument()
    expect(screen.queryByText('FRONT-DESK')).not.toBeInTheDocument()
    // The counts follow the filter.
    expect(screen.getByRole('button', { name: 'Revoked 1' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Waiting 0' })).toBeInTheDocument()

    // By tunnel address.
    await user.clear(filter)
    await user.type(filter, '100.97.1.10')
    expect(within(screen.getByRole('table', { name: 'Devices' })).getByText('SALES-LAPTOP')).toBeInTheDocument()
    expect(screen.queryByText('OLD-PC')).not.toBeInTheDocument()
  })

  it('shows each device’s tunnel address and sorts them as addresses, not as text', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [approved, pending, office, revoked] }), emptyLists)
    renderApp('/devices')
    await screen.findByText('FRONT-DESK')

    expect(within(rowOf('SALES-LAPTOP')).getByText('100.97.1.10')).toBeInTheDocument()
    // A revoked device keeps its address on record; a waiting one has none yet.
    expect(within(rowOf('OLD-PC')).getByText('100.97.1.2')).toBeInTheDocument()
    expect(within(rowOf('FRONT-DESK')).getAllByRole('cell')[2]).toHaveTextContent('—')

    await user.click(screen.getByRole('button', { name: /Tunnel address/ }))
    const names = within(screen.getByRole('table', { name: 'Devices' }))
      .getAllByRole('row')
      .slice(1)
      .map((r) => within(r).getAllByRole('cell')[0]?.querySelector('button')?.textContent)
    // 100.97.1.2, 100.97.1.9, 100.97.1.10: in address order, where text order would put .10 before .2.
    expect(names.filter((n) => n !== 'FRONT-DESK')).toEqual(['OLD-PC', 'OFFICE-PC', 'SALES-LAPTOP'])
  })

  it('shows where an approved device can be reached, or that it only connects out', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [approved, office] }), emptyLists)
    renderApp('/devices')

    await user.click(within(await screen.findByRole('table', { name: 'Devices' })).getByRole('button', { name: 'SALES-LAPTOP' }))
    let dialog = screen.getByRole('dialog', { name: 'SALES-LAPTOP' })
    expect(dialog).toHaveTextContent('Tunnel address100.97.1.10')
    expect(dialog).toHaveTextContent('Reachable at198.51.100.20:51820')
    expect(within(dialog).getByRole('button', { name: /tunnel address/i })).toBeInTheDocument()
    await user.keyboard('{Escape}')

    await user.click(within(screen.getByRole('table', { name: 'Devices' })).getByRole('button', { name: 'OFFICE-PC' }))
    dialog = screen.getByRole('dialog', { name: 'OFFICE-PC' })
    expect(dialog).toHaveTextContent('Reachable atNot given: the device only connects out')
  })

  it('approves only after the key ID was compared and confirmed', async () => {
    const user = userEvent.setup()
    let list = [pending]
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/devices', () => ({ status: 200, body: list })),
      on('POST', `/api/v1/devices/${pending.id}/approve`, () => {
        list = [{ ...pending, status: 'APPROVED' }]
        return { status: 200, body: list[0] }
      }),
      emptyLists,
    )
    renderApp('/devices')

    await choose(user, 'FRONT-DESK', 'Approve device')
    const dialog = await screen.findByRole('dialog', { name: 'Approve FRONT-DESK?' })
    expect(dialog).toHaveTextContent(pending.identityKeyId)
    expect(dialog).toHaveTextContent('It still reaches no other device until you create a connection for it.')
    const approve = within(dialog).getByRole('button', { name: 'Approve device' })
    expect(approve).toBeDisabled()
    expect(changes(calls)).toEqual([])

    await user.click(within(dialog).getByLabelText('I compared the ID with the device and it is the same'))
    await user.click(approve)

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(changes(calls)).toEqual([`POST /api/v1/devices/${pending.id}/approve`])
    expect(await within(rowOf('FRONT-DESK')).findByText('Approved')).toBeInTheDocument()
  })

  it('sends nothing when the confirmation is cancelled', async () => {
    const user = userEvent.setup()
    const { calls } = fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [approved, office] }), on('GET', '/api/v1/connections', { status: 200, body: [allowed] }), emptyLists)
    renderApp('/devices')

    await choose(user, 'SALES-LAPTOP', 'Revoke device')
    const dialog = await screen.findByRole('dialog', { name: 'Revoke SALES-LAPTOP?' })
    expect(dialog).toHaveTextContent('This cannot be undone')
    // It says what else it ends.
    expect(dialog).toHaveTextContent('ends its 1 connection')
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
      on('GET', '/api/v1/devices', () => ({ status: 200, body: list })),
      on('POST', `/api/v1/devices/${pending.id}/reject`, () => {
        list = [{ ...pending, status: 'APPROVED' }]
        return { status: 409, body: { error: 'device_not_pending', message: 'Only a pending device can be approved or rejected. This one is approved.' } }
      }),
      emptyLists,
    )
    renderApp('/devices')

    await choose(user, 'FRONT-DESK', 'Reject device')
    await confirm(user, 'Reject device')

    expect(await within(screen.getByRole('dialog')).findByRole('alert')).toHaveTextContent('This one is approved.')
    // The list behind the dialog shows the device as it now is.
    expect(await within(rowOf('FRONT-DESK')).findByText('Approved')).toBeInTheDocument()
  })

  it('shows the public keys and connections in the details, and never anything private', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [approved, office] }), on('GET', '/api/v1/connections', { status: 200, body: [allowed] }), emptyLists)
    renderApp('/devices')

    // The row's connection count, from the connections in effect.
    await waitFor(() => expect(within(rowOf('SALES-LAPTOP')).getAllByRole('cell')[4]).toHaveTextContent('1'))
    await user.click(within(rowOf('SALES-LAPTOP')).getByRole('button', { name: 'SALES-LAPTOP' }))

    const dialog = screen.getByRole('dialog', { name: 'SALES-LAPTOP' })
    expect(dialog).toHaveTextContent(approved.wireguardPublicKey)
    expect(dialog).toHaveTextContent(approved.identityKeyId)
    expect(dialog).toHaveTextContent('Smart Axus Cloud never has them.')
    expect(within(dialog).getByRole('list')).toHaveTextContent('OFFICE-PC')
    expect(within(dialog).getByRole('button', { name: 'Revoke device' })).toBeInTheDocument()
  })

  it('finds a device by its key ID from the search beside the title', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [pending, revoked] }), emptyLists)
    renderApp('/')

    await user.type(await screen.findByRole('combobox', { name: 'Search device or key ID' }), 'ZZ9Y')
    expect(screen.getAllByRole('option')).toHaveLength(1)
    await user.keyboard('{Enter}')

    expect(await screen.findByRole('dialog', { name: 'OLD-PC' })).toHaveTextContent(revoked.identityKeyId)
    expect(screen.getByRole('heading', { level: 1, name: 'Devices' })).toBeInTheDocument()
  })

  it('shows a viewer the devices without any action', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(viewerMe), on('GET', '/api/v1/devices', { status: 200, body: [pending, approved] }), emptyLists)
    renderApp('/devices')

    await screen.findByText('FRONT-DESK')
    expect(await menuOf(user, 'FRONT-DESK')).toEqual(['View details'])
    await user.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'View details' }))
    const dialog = screen.getByRole('dialog', { name: 'FRONT-DESK' })
    expect(within(dialog).queryByRole('button', { name: /^(Approve|Reject|Revoke)/ })).not.toBeInTheDocument()
  })

  it('says how to add the first device', async () => {
    fakeApi(signedIn(), emptyLists)
    renderApp('/devices')
    expect(await screen.findByText('No devices yet')).toBeInTheDocument()
    expect(screen.getByText(/Create an enrollment code and enter it on the device/)).toBeInTheDocument()
  })
})
