import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { confirm } from '../test/confirm'
import { changes, csrf, emptyLists, fakeApi, on, signedIn, viewerMe } from '../test/fakeApi'
import { renderApp } from '../test/renderApp'

const CODE = 'K7QM-3XPA-9RTV'

const record = (over: Record<string, unknown> = {}) => ({
  id: '9a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d',
  label: 'Sales laptop',
  status: 'ACTIVE',
  createdAt: '2026-12-24T09:00:00Z',
  expiresAt: '2026-12-24T09:15:00Z',
  usedAt: null,
  revokedAt: null,
  ...over,
})

const rowOf = (text: string) => screen.getByText(text).closest('tr') as HTMLElement

describe('enrollment codes page', () => {
  it('creates a code and shows it once, with its time left; closing forgets it', async () => {
    // Fake timers for the clock only: the panel counts down from the API's expiry.
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-12-24T09:00:00Z') })
    const user = userEvent.setup()
    let list: unknown[] = []
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/enrollment-codes', () => ({ status: 200, body: list })),
      on('POST', '/api/v1/enrollment-codes', (c) => {
        list = [record()]
        return { status: 201, body: { id: record().id, code: CODE, label: (c.body as { label?: string }).label ?? null, createdAt: '2026-12-24T09:00:00Z', expiresAt: '2026-12-24T09:15:00Z' } }
      }),
      emptyLists,
    )
    renderApp('/enrollment-codes')

    await user.click(await screen.findByRole('button', { name: 'Create enrollment code' }))
    const form = within(screen.getByRole('dialog', { name: 'Create enrollment code' }))
    await user.type(form.getByLabelText('Label (optional)'), '  Sales laptop ')
    await user.click(form.getByRole('button', { name: 'Create code' }))

    const shown = within(await screen.findByRole('dialog', { name: 'Give this code to the person' }))
    expect(shown.getByTestId('enrollment-code')).toHaveTextContent(CODE)
    expect(shown.getByRole('timer')).toHaveTextContent('15:00 left')
    expect(shown.getByText(/shown only now and cannot be shown again/)).toBeInTheDocument()
    expect(shown.getByRole('button', { name: 'Copy code' })).toBeInTheDocument()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ label: 'Sales laptop' })

    await user.click(shown.getByRole('button', { name: 'Done' }))

    // The list shows the record, never the code.
    expect(await screen.findByText('Sales laptop')).toBeInTheDocument()
    expect(within(rowOf('Sales laptop')).getByText('Active')).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent(CODE)
    expect(document.body).not.toHaveTextContent(CODE.replaceAll('-', ''))
  })

  it('says so when the code shown has expired', async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-12-24T09:20:00Z') })
    const user = userEvent.setup()
    fakeApi(
      csrf(),
      signedIn(),
      on('POST', '/api/v1/enrollment-codes', { status: 201, body: { id: 'x', code: CODE, label: null, createdAt: '2026-12-24T09:00:00Z', expiresAt: '2026-12-24T09:15:00Z' } }),
      emptyLists,
    )
    renderApp('/enrollment-codes')

    await user.click(await screen.findByRole('button', { name: 'Create enrollment code' }))
    await user.click(screen.getByRole('button', { name: 'Create code' }))

    expect(await screen.findByText('This code has expired. Create a new one.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Copy code' })).not.toBeInTheDocument()
  })

  it('opens the create panel from a link, for an administrator only', async () => {
    fakeApi(signedIn(), emptyLists)
    renderApp('/enrollment-codes?new=1')
    expect(await screen.findByRole('dialog', { name: 'Create enrollment code' })).toBeInTheDocument()
  })

  it('revokes an active code after confirming; used, expired and revoked codes offer nothing', async () => {
    const user = userEvent.setup()
    let list = [
      record(),
      record({ id: 'b', label: 'Used one', status: 'USED', usedAt: '2026-12-24T09:03:00Z' }),
      record({ id: 'c', label: 'Old one', status: 'EXPIRED' }),
    ]
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/enrollment-codes', () => ({ status: 200, body: list })),
      on(`POST`, `/api/v1/enrollment-codes/${record().id}/revoke`, () => {
        list = [record({ status: 'REVOKED', revokedAt: '2026-12-24T09:05:00Z' }), ...list.slice(1)]
        return { status: 204 }
      }),
      emptyLists,
    )
    renderApp('/enrollment-codes')

    await screen.findByText('Sales laptop')
    expect(within(rowOf('Sales laptop')).getByText(/^Expires at /)).toBeInTheDocument()
    expect(within(rowOf('Used one')).getByText('Used')).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: /^Revoke the code/ })).toHaveLength(1)

    await user.click(screen.getByRole('button', { name: 'Revoke the code Sales laptop' }))
    expect(await screen.findByRole('dialog', { name: 'Revoke this enrollment code?' })).toHaveTextContent('stops working at once')
    await confirm(user, 'Revoke code')

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(changes(calls)).toEqual([`POST /api/v1/enrollment-codes/${record().id}/revoke`])
    expect(await within(rowOf('Sales laptop')).findByText('Revoked')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Revoke the code/ })).not.toBeInTheDocument()
  })

  it('makes a Local Server code when that is chosen, says where to enter it, and lists each code’s kind', async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-12-24T09:00:00Z') })
    const user = userEvent.setup()
    let list: unknown[] = [record({ id: 'd', label: 'Sales laptop', kind: 'DEVICE' })]
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/enrollment-codes', () => ({ status: 200, body: list })),
      on('POST', '/api/v1/enrollment-codes', (c) => {
        const body = c.body as { label?: string; kind?: string }
        list = [...list, record({ id: 's', label: body.label ?? null, kind: body.kind ?? 'DEVICE' })]
        return { status: 201, body: { id: 's', code: CODE, label: body.label ?? null, kind: body.kind ?? 'DEVICE', createdAt: '2026-12-24T09:00:00Z', expiresAt: '2026-12-24T09:15:00Z' } }
      }),
      emptyLists,
    )
    renderApp('/enrollment-codes')

    await user.click(await screen.findByRole('button', { name: 'Create enrollment code' }))
    const form = within(screen.getByRole('dialog', { name: 'Create enrollment code' }))
    // A device code unless chosen otherwise.
    expect(form.getByRole('radio', { name: /^Device/ })).toBeChecked()
    expect(form.getByRole('radio', { name: /^Device/ })).toHaveAccessibleName(/entered in the Client/)
    await user.click(form.getByRole('radio', { name: /^Local Server/ }))
    expect(form.getByText(/waits for your approval on the Servers page/)).toBeInTheDocument()
    await user.type(form.getByLabelText('Label (optional)'), 'Phnom Penh office')
    await user.click(form.getByRole('button', { name: 'Create code' }))

    const shown = within(await screen.findByRole('dialog', { name: 'Give this code to the person' }))
    expect(shown.getByTestId('enrollment-code')).toHaveTextContent(CODE)
    expect(shown.getByText('For a Local Server')).toBeInTheDocument()
    expect(shown.getByText(/enter it on the Local Server’s setup screen/)).toBeInTheDocument()
    expect(shown.queryByText(/Smart VPN Client/)).not.toBeInTheDocument()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ label: 'Phnom Penh office', kind: 'SERVER' })
    await user.click(shown.getByRole('button', { name: 'Done' }))

    // The list says what each code is for.
    expect(await screen.findByText('Phnom Penh office')).toBeInTheDocument()
    expect(within(rowOf('Phnom Penh office')).getByText('Local Server')).toBeInTheDocument()
    expect(within(rowOf('Sales laptop')).getByText('Device')).toBeInTheDocument()
  })

  it('says where a device code is entered: the Client', async () => {
    const user = userEvent.setup()
    fakeApi(
      csrf(),
      signedIn(),
      on('POST', '/api/v1/enrollment-codes', { status: 201, body: { id: 'x', code: CODE, label: null, kind: 'DEVICE', createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 900_000).toISOString() } }),
      emptyLists,
    )
    renderApp('/enrollment-codes')

    await user.click(await screen.findByRole('button', { name: 'Create enrollment code' }))
    await user.click(screen.getByRole('button', { name: 'Create code' }))

    const shown = within(await screen.findByRole('dialog', { name: 'Give this code to the person' }))
    expect(shown.getByText('For a device')).toBeInTheDocument()
    expect(shown.getByText('They enter it in the Smart VPN Client on the device.')).toBeInTheDocument()
    expect(shown.queryByText(/setup screen/)).not.toBeInTheDocument()
  })

  it('shows a viewer the records but no way to create or revoke, even from a link', async () => {
    fakeApi(signedIn(viewerMe), on('GET', '/api/v1/enrollment-codes', { status: 200, body: [record()] }), emptyLists)
    renderApp('/enrollment-codes?new=1')

    await screen.findByText('Sales laptop')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Create enrollment code' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Revoke/ })).not.toBeInTheDocument()
  })
})
