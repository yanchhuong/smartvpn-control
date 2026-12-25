import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { confirm } from '../test/confirm'
import { changes, csrf, device, fakeApi, on, signedIn, viewerMe } from '../test/fakeApi'
import { renderApp } from '../test/renderApp'

const a = device({ id: 'aaaaaaaa-0000-4000-8000-000000000001', name: 'OFFICE-PC', status: 'APPROVED' })
const b = device({ id: 'bbbbbbbb-0000-4000-8000-000000000002', name: 'HOME-LAPTOP', status: 'APPROVED' })
const c3 = device({ id: 'ffffffff-0000-4000-8000-000000000006', name: 'FILE-SERVER', status: 'APPROVED' })
const waiting = device({ id: 'cccccccc-0000-4000-8000-000000000003', name: 'NEW-PC', status: 'PENDING' })
const gone = device({ id: 'dddddddd-0000-4000-8000-000000000004', name: 'OLD-PC', status: 'REVOKED' })

const connection = (over: Record<string, unknown> = {}) => ({
  id: 'eeeeeeee-0000-4000-8000-000000000005',
  deviceAId: a.id,
  deviceBId: b.id,
  status: 'ACTIVE',
  createdAt: '2026-12-24T09:00:00Z',
  createdBy: 'x',
  removedAt: null,
  removedBy: null,
  ...over,
})

/** The connections table, once it has loaded. */
const table = async () => within(await screen.findByRole('table', { name: 'Connections' }))

describe('connections page', () => {
  it('offers only approved devices, and never the same device twice', async () => {
    const user = userEvent.setup()
    let list: unknown[] = []
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/devices', { status: 200, body: [a, b, waiting, gone] }),
      on('GET', '/api/v1/connections', () => ({ status: 200, body: list })),
      on('POST', '/api/v1/connections', () => {
        list = [connection()]
        return { status: 201, body: connection() }
      }),
    )
    renderApp('/connections')

    await user.click(await screen.findByRole('button', { name: 'New connection' }))
    const dialog = within(screen.getByRole('dialog', { name: 'New connection' }))
    const first = dialog.getByLabelText('First device')
    const options = within(first)
      .getAllByRole('option')
      .map((o) => o.textContent)
    expect(options).toHaveLength(3)
    expect(options.join()).toContain('OFFICE-PC')
    expect(options.join()).toContain('HOME-LAPTOP')
    expect(options.join()).not.toMatch(/NEW-PC|OLD-PC/)

    await user.selectOptions(first, a.id)
    expect(within(dialog.getByLabelText('Second device')).queryByRole('option', { name: /OFFICE-PC/ })).not.toBeInTheDocument()
    await user.selectOptions(dialog.getByLabelText('Second device'), b.id)
    await user.click(dialog.getByRole('button', { name: 'Allow connection' }))

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ deviceAId: a.id, deviceBId: b.id })
    expect(await (await table()).findByText('Allowed')).toBeInTheDocument()
    expect(screen.getByText(/It does not show whether a VPN tunnel between them is up/)).toBeInTheDocument()
    // The picture says the same.
    expect(screen.getByRole('region', { name: 'Who may connect to whom' })).toHaveTextContent('2 approved devices, 1 allowed connection')
  })

  it('does not offer a pair that is already allowed', async () => {
    const user = userEvent.setup()
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [a, b, c3] }), on('GET', '/api/v1/connections', { status: 200, body: [connection()] }))
    renderApp('/connections')

    await user.click(await screen.findByRole('button', { name: 'New connection' }))
    const dialog = within(screen.getByRole('dialog', { name: 'New connection' }))
    await user.selectOptions(dialog.getByLabelText('First device'), a.id)
    const second = within(dialog.getByLabelText('Second device'))
      .getAllByRole('option')
      .map((o) => o.textContent)
    expect(second).toEqual(['Choose a device', expect.stringContaining('FILE-SERVER')])
  })

  it('cannot start a connection before two devices are approved', async () => {
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [a, waiting] }), on('GET', '/api/v1/connections', { status: 200, body: [] }))
    renderApp('/connections')

    await waitFor(() => expect(screen.getByRole('button', { name: 'New connection' })).toBeDisabled())
    expect(await screen.findByText('Approve at least two devices, then allow them to connect here.')).toBeInTheDocument()
  })

  it('shows the API’s refusal in the dialog', async () => {
    const user = userEvent.setup()
    fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/devices', { status: 200, body: [a, b] }),
      on('GET', '/api/v1/connections', { status: 200, body: [] }),
      on('POST', '/api/v1/connections', { status: 409, body: { error: 'connection_exists', message: 'These two devices are already connected.' } }),
    )
    renderApp('/connections')

    await user.click(await screen.findByRole('button', { name: 'New connection' }))
    const dialog = within(screen.getByRole('dialog', { name: 'New connection' }))
    await user.selectOptions(dialog.getByLabelText('First device'), a.id)
    await user.selectOptions(dialog.getByLabelText('Second device'), b.id)
    await user.click(dialog.getByRole('button', { name: 'Allow connection' }))

    expect(await dialog.findByRole('alert')).toHaveTextContent('These two devices are already connected.')
  })

  it('removes a connection after confirming, and shows removed ones on their own tab', async () => {
    const user = userEvent.setup()
    let list: Record<string, unknown>[] = [connection(), connection({ id: 'old', status: 'REMOVED', removedAt: '2026-12-24T08:00:00Z', removedBy: 'x' })]
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/devices', { status: 200, body: [a, b] }),
      on('GET', '/api/v1/connections', () => ({ status: 200, body: list })),
      on('POST', `/api/v1/connections/${connection().id}/remove`, () => {
        list = list.map((c) => ({ ...c, status: 'REMOVED', removedAt: '2026-12-24T09:30:00Z', removedBy: 'x' }))
        return { status: 200, body: list[0] }
      }),
    )
    renderApp('/connections')

    expect(await (await table()).findByText('Allowed')).toBeInTheDocument()
    expect((await table()).queryByText('Removed')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Remove the connection between OFFICE-PC and HOME-LAPTOP' }))
    expect(await screen.findByRole('dialog', { name: 'Remove this connection?' })).toHaveTextContent('OFFICE-PC')
    await confirm(user, 'Remove connection')

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(changes(calls)).toEqual([`POST /api/v1/connections/${connection().id}/remove`])
    expect(await screen.findByText('No connections are allowed now')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Removed 2' }))
    expect((await table()).getAllByText('Removed')).toHaveLength(2)
    expect((await table()).queryByRole('button', { name: /^Remove/ })).not.toBeInTheDocument()
  })

  it('says when an allowed connection is not in effect because a device is no longer approved', async () => {
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [a, { ...b, status: 'REVOKED' }] }), on('GET', '/api/v1/connections', { status: 200, body: [connection()] }))
    renderApp('/connections')
    expect(await (await table()).findByText('Not in effect')).toBeInTheDocument()
  })

  it('says when neither device of an allowed pair can be reached, and not when one can', async () => {
    fakeApi(signedIn(), on('GET', '/api/v1/devices', { status: 200, body: [a, b, { ...c3, endpoint: '198.51.100.20:51820' }] }), on('GET', '/api/v1/connections', { status: 200, body: [connection(), connection({ id: 'eeeeeeee-0000-4000-8000-000000000007', deviceBId: c3.id })] }))
    renderApp('/connections')
    const rows = (await table()).getAllByRole('row').slice(1)
    await waitFor(() => expect(rows.find((r) => r.textContent?.includes('HOME-LAPTOP'))).toHaveTextContent('No way to reach each other'))
    expect(rows.find((r) => r.textContent?.includes('FILE-SERVER'))).not.toHaveTextContent('No way to reach')
  })

  it('shows a viewer the connections but no way to change them', async () => {
    fakeApi(signedIn(viewerMe), on('GET', '/api/v1/devices', { status: 200, body: [a, b] }), on('GET', '/api/v1/connections', { status: 200, body: [connection()] }))
    renderApp('/connections')

    await (await table()).findByText('Allowed')
    expect(screen.queryByRole('button', { name: 'New connection' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Remove the connection/ })).not.toBeInTheDocument()
  })
})
