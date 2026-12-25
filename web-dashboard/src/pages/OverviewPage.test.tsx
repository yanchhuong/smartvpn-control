import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { changes, csrf, device, emptyLists, fakeApi, on, signedIn, viewerMe } from '../test/fakeApi'
import { renderApp } from '../test/renderApp'

const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString()

const waiting = device({ name: 'FRONT-DESK', enrolledAt: minutesAgo(5) })
const seen = device({ id: '4d0c7f1a-5b6e-4f70-8a91-b2c3d4e5f602', name: 'SALES-LAPTOP', status: 'APPROVED', enrolledAt: minutesAgo(60 * 24 * 3), lastSeenAt: minutesAgo(5) })
const quiet = device({ id: '6d0c7f1a-5b6e-4f70-8a91-b2c3d4e5f604', name: 'OFFICE-PC', status: 'APPROVED', enrolledAt: minutesAgo(60 * 24 * 20), lastSeenAt: minutesAgo(120) })
const gone = device({ id: '5d0c7f1a-5b6e-4f70-8a91-b2c3d4e5f603', name: 'OLD-PC', status: 'REVOKED', enrolledAt: minutesAgo(60 * 24 * 30) })

const code = (over: Record<string, unknown>) => ({
  id: 'c1',
  label: 'Sokha laptop',
  status: 'ACTIVE',
  createdAt: minutesAgo(2),
  expiresAt: new Date(Date.now() + 13 * 60_000).toISOString(),
  usedAt: null,
  revokedAt: null,
  ...over,
})

/** A panel of the overview, once the devices have loaded. */
const region = async (name: string) => within(await screen.findByRole('region', { name }))

describe('overview', () => {
  it('counts what the API gives: devices by status, enrollments, contact in the last hour, codes in use', async () => {
    fakeApi(
      signedIn(),
      on('GET', '/api/v1/devices', { status: 200, body: [waiting, seen, quiet, gone] }),
      on('GET', '/api/v1/enrollment-codes', { status: 200, body: [code({}), code({ id: 'c2', label: 'Used', status: 'USED' })] }),
      emptyLists,
    )
    renderApp('/')

    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument()
    const devices = await region('Devices')
    expect(devices.getByRole('link', { name: /Waiting for approval\s*1/ })).toHaveAttribute('href', '/devices?status=PENDING')
    expect(devices.getByRole('link', { name: /Approved\s*2/ })).toBeInTheDocument()
    expect(devices.getByRole('link', { name: /Revoked\s*1/ })).toBeInTheDocument()
    // Two enrolled in the last 7 days (FRONT-DESK and SALES-LAPTOP), of any status.
    expect((await region('Approved devices')).getByText('2 enrolled in 7 days')).toBeInTheDocument()
    // One of the two approved devices signed a request in the last hour.
    expect((await region('In contact')).getByText('50%')).toBeInTheDocument()
    expect((await region('Enrollment codes')).getByText('Sokha laptop')).toBeInTheDocument()
    expect((await region('Enrollment codes')).queryByText('Used')).not.toBeInTheDocument()
    // The bell says what waits.
    expect(screen.getByRole('link', { name: 'Needs attention: 1 waiting for approval' })).toHaveAttribute('href', '/?focus=attention')
  })

  it('approves a waiting device from the to-do list, after the key ID comparison', async () => {
    const user = userEvent.setup()
    let list = [waiting, seen]
    const { calls } = fakeApi(
      csrf(),
      signedIn(),
      on('GET', '/api/v1/devices', () => ({ status: 200, body: list })),
      on('POST', `/api/v1/devices/${waiting.id}/approve`, () => {
        list = [{ ...waiting, status: 'APPROVED' }, seen]
        return { status: 200, body: list[0] }
      }),
      emptyLists,
    )
    renderApp('/')

    await user.click(await (await region('Needs attention')).findByRole('button', { name: 'Approve FRONT-DESK' }))
    const dialog = within(screen.getByRole('dialog', { name: 'Approve FRONT-DESK?' }))
    await user.click(dialog.getByRole('checkbox'))
    await user.click(dialog.getByRole('button', { name: 'Approve device' }))

    await waitFor(() => expect(changes(calls)).toEqual([`POST /api/v1/devices/${waiting.id}/approve`]))
    expect(await (await region('Needs attention')).findByText('Nothing needs action right now.')).toBeInTheDocument()
  })

  it('shows a viewer the same numbers without actions', async () => {
    fakeApi(signedIn(viewerMe), on('GET', '/api/v1/devices', { status: 200, body: [waiting] }), emptyLists)
    renderApp('/')

    expect(await (await region('Needs attention')).findByRole('link', { name: 'Open FRONT-DESK' })).toHaveAttribute('href', `/devices?open=${waiting.id}`)
    expect(screen.queryByRole('button', { name: /^Approve/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Create enrollment code' })).not.toBeInTheDocument()
  })
})
