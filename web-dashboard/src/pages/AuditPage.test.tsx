import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { adminMe, device, fakeApi, on, server, signedIn } from '../test/fakeApi'
import { renderApp } from '../test/renderApp'

const laptop = device({ status: 'APPROVED', name: 'SALES-LAPTOP' })

function event(seq: number, over: Record<string, unknown> = {}) {
  return {
    seq,
    id: `00000000-0000-4000-8000-${seq.toString().padStart(12, '0')}`,
    occurredAt: '2026-12-24T09:00:00Z',
    actorType: 'ADMIN',
    actorId: adminMe.id,
    action: 'DEVICE_APPROVED',
    targetType: 'DEVICE',
    targetId: laptop.id,
    outcome: 'SUCCESS',
    reason: null,
    details: {},
    ...over,
  }
}

describe('audit log page', () => {
  it('says who did what to which device, in words', async () => {
    fakeApi(
      signedIn(),
      on('GET', '/api/v1/devices', { status: 200, body: [laptop] }),
      on('GET', '/api/v1/audit-events?limit=50', {
        status: 200,
        body: [
          event(3, { action: 'DEVICE_REVOKED', details: { connectionsRemoved: '1' } }),
          event(2, { actorType: 'ANONYMOUS', actorId: null, action: 'LOGIN', targetType: null, targetId: null, outcome: 'FAILURE', reason: 'bad_password' }),
          event(1, { actorType: 'DEVICE', actorId: laptop.id, action: 'DEVICE_ENROLLMENT_REQUESTED' }),
        ],
      }),
    )
    renderApp('/audit-log')

    const revoked = (await screen.findByText('Device revoked')).closest('li') as HTMLElement
    expect(within(revoked).getByText('You')).toBeInTheDocument()
    expect(within(revoked).getByText('SALES-LAPTOP')).toBeInTheDocument()
    expect(within(revoked).getByText('Connections removed: 1')).toBeInTheDocument()

    const login = screen.getByText('Sign-in').closest('li') as HTMLElement
    expect(within(login).getByText('Unidentified')).toBeInTheDocument()
    expect(within(login).getByText('Refused')).toBeInTheDocument()
    expect(within(login).getByText('Bad password')).toBeInTheDocument()

    const enrolled = screen.getByText('Device enrollment requested').closest('li') as HTMLElement
    expect(within(enrolled).getAllByText('SALES-LAPTOP')).toHaveLength(2)
  })

  it('names Local Servers and what happened to them, and what a new code is for', async () => {
    const office = server({ status: 'APPROVED', name: 'PP-OFFICE' })
    fakeApi(
      signedIn(),
      on('GET', '/api/v1/devices', { status: 200, body: [] }),
      on('GET', '/api/v1/servers', { status: 200, body: [office] }),
      on('GET', '/api/v1/audit-events?limit=50', {
        status: 200,
        body: [
          event(4, { action: 'SERVER_REVOKED', targetType: 'SERVER', targetId: office.id }),
          event(3, { action: 'SERVER_APPROVED', targetType: 'SERVER', targetId: office.id }),
          event(2, { actorType: 'SERVER', actorId: office.id, action: 'SERVER_REGISTRATION_REQUESTED', targetType: 'SERVER', targetId: office.id }),
          event(1, { action: 'ENROLLMENT_CODE_CREATED', targetType: 'ENROLLMENT_CODE', targetId: '9a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d', details: { kind: 'SERVER' } }),
        ],
      }),
    )
    renderApp('/audit-log')

    const revoked = (await screen.findByText('Local Server revoked')).closest('li') as HTMLElement
    expect(await within(revoked).findByText('PP-OFFICE')).toBeInTheDocument()
    expect(within(revoked).getByText('You')).toBeInTheDocument()
    expect(within(screen.getByText('Local Server approved').closest('li') as HTMLElement).getByText('PP-OFFICE')).toBeInTheDocument()
    // The server registered itself: it is both who did it and what it was about.
    const registered = screen.getByText('Local Server registration requested').closest('li') as HTMLElement
    expect(within(registered).getAllByText('PP-OFFICE')).toHaveLength(2)
    const code = screen.getByText('Enrollment code created').closest('li') as HTMLElement
    expect(within(code).getByText('Kind: Local Server')).toBeInTheDocument()
  })

  it('reads further back a page at a time', async () => {
    const user = userEvent.setup()
    const first = Array.from({ length: 50 }, (_, i) => event(100 - i))
    const { calls } = fakeApi(
      signedIn(),
      on('GET', '/api/v1/devices', { status: 200, body: [laptop] }),
      on('GET', '/api/v1/audit-events?limit=50', { status: 200, body: first }),
      on('GET', '/api/v1/audit-events?limit=50&before=51', { status: 200, body: [event(50, { action: 'MFA_ENABLED', targetType: 'ADMIN_USER', targetId: adminMe.id })] }),
    )
    renderApp('/audit-log')

    await user.click(await screen.findByRole('button', { name: 'Show older records' }))

    const row = (await screen.findByText('Two-step sign-in turned on')).closest('li') as HTMLElement
    expect(within(row).getByText('Your account')).toBeInTheDocument()
    expect(calls.some((c) => c.path === '/api/v1/audit-events?limit=50&before=51')).toBe(true)
    // Fewer than a page came back: that was the oldest.
    expect(screen.queryByRole('button', { name: 'Show older records' })).not.toBeInTheDocument()
  })
})
