import { useMemo, useState, type FormEvent } from 'react'
import { Plus } from 'lucide-react'
import { connections as connectionsApi, errorMessage } from '../api/client'
import type { Connection, Device } from '../api/types'
import { useMe } from '../auth/AuthContext'
import { DataTable } from '../components/DataTable'
import { who } from '../components/device'
import { Graph } from '../components/Graph'
import { Badge, Button, Card, Confirm, Empty, ErrorBanner, Loading, Modal, PageHeader, SelectField, Tabs, type Tone } from '../components/ui'
import { useDevices } from '../lib/consoleData'
import { dateTime, shortId } from '../lib/format'
import { useApi } from '../lib/useApi'
import { useParam } from '../lib/useParam'
import { can } from '../permissions/can'

/**
 * "Active" would read as "a tunnel is up". A connection is a permission, so it says so. "Not in effect": allowed, but
 * one of the two devices is no longer approved, so Cloud gives neither the other's key.
 */
type State = 'Allowed' | 'Not in effect' | 'Removed'
const STATE_TONES: Record<State, Tone> = { Allowed: 'ok', 'Not in effect': 'warn', Removed: 'idle' }

type Show = 'current' | 'removed' | 'all'

export function ConnectionsPage() {
  const me = useMe()
  const manage = can(me, 'connections:manage')
  const list = useApi(connectionsApi.list)
  const devices = useDevices()
  const [show, setShow] = useParam('show', 'current')
  const [creating, setCreating] = useState(false)
  const [removing, setRemoving] = useState<Connection>()
  const [busy, setBusy] = useState(false)
  const [removeError, setRemoveError] = useState<string>()

  const byId = useMemo(() => new Map((devices.data ?? []).map((d) => [d.id, d])), [devices.data])
  const nameOf = (id: string) => byId.get(id)?.name ?? `Device ${shortId(id)}`
  const approved = (devices.data ?? []).filter((d) => d.status === 'APPROVED').sort((a, b) => a.name.localeCompare(b.name))
  const state = (c: Connection): State =>
    c.status === 'REMOVED' ? 'Removed' : byId.get(c.deviceAId)?.status === 'APPROVED' && byId.get(c.deviceBId)?.status === 'APPROVED' ? 'Allowed' : 'Not in effect'
  /** D-SVPN-018: in Phase 1 one device of a pair must have an endpoint, or neither can start the tunnel. */
  const unreachable = (c: Connection) => state(c) === 'Allowed' && !byId.get(c.deviceAId)?.endpoint && !byId.get(c.deviceBId)?.endpoint
  const all = list.data ?? []
  const current = all.filter((c) => c.status === 'ACTIVE')
  const removed = all.filter((c) => c.status === 'REMOVED')
  const rows = show === 'removed' ? removed : show === 'all' ? [...current, ...removed] : current

  async function remove() {
    if (!removing || busy) return
    setBusy(true)
    setRemoveError(undefined)
    try {
      await connectionsApi.remove(removing.id)
      setRemoving(undefined)
    } catch (e) {
      setRemoveError(errorMessage(e, 'Could not remove the connection.'))
    }
    setBusy(false)
    list.reload()
  }

  return (
    <>
      <PageHeader title="Connections" description="Devices reach each other only when you allow the pair. Nothing may connect until you allow it here.">
        {manage && (
          <Button kind="primary" onClick={() => setCreating(true)} disabled={approved.length < 2} title={approved.length < 2 ? 'Approve at least two devices first' : undefined}>
            <Plus size={18} aria-hidden="true" />
            New connection
          </Button>
        )}
      </PageHeader>
      <ErrorBanner error={list.error ?? devices.error} />
      <Graph devices={devices.data ?? []} connections={all} />
      <Card>
        <div className="mb-4">
          <Tabs<Show>
            label="Show"
            value={show as Show}
            onChange={setShow}
            items={[
              { value: 'current', label: 'Allowed', count: current.length },
              { value: 'removed', label: 'Removed', count: removed.length },
              { value: 'all', label: 'All', count: all.length },
            ]}
          />
        </div>
        {!list.data && list.loading ? (
          <Loading />
        ) : (
          <DataTable
            label="Connections"
            noun="connections"
            rows={rows}
            getId={(c) => c.id}
            muted={(c) => c.status === 'REMOVED'}
            empty={
              <Empty title={all.length === 0 ? 'No connections yet' : show === 'removed' ? 'No removed connections' : 'No connections are allowed now'}>
                {show !== 'removed' &&
                  (approved.length < 2
                    ? 'Approve at least two devices, then allow them to connect here.'
                    : manage
                      ? 'Choose two approved devices to let them connect.'
                      : 'Approved devices can reach nothing until an administrator allows a pair.')}
              </Empty>
            }
            columns={[
              {
                key: 'pair',
                label: 'Devices',
                sort: (c) => nameOf(c.deviceAId).toLowerCase(),
                render: (c) => (
                  <span className="font-medium break-words">
                    {nameOf(c.deviceAId)} <span className="font-normal text-ink-2">and</span> {nameOf(c.deviceBId)}
                  </span>
                ),
              },
              {
                key: 'state',
                label: 'Status',
                sort: state,
                render: (c) => (
                  <>
                    <Badge tone={STATE_TONES[state(c)]}>{state(c)}</Badge>
                    {unreachable(c) && <p className="mt-1 text-xs text-warn">No way to reach each other: neither device has an endpoint</p>}
                  </>
                ),
              },
              {
                key: 'since',
                label: 'Allowed on',
                wide: true,
                sort: (c) => c.createdAt,
                render: (c) => (
                  <>
                    {dateTime(c.createdAt)}
                    <p className="text-xs text-ink-2">by {who(c.createdBy, me.id)}</p>
                  </>
                ),
              },
              {
                key: 'end',
                label: 'Removed on',
                wide: true,
                render: (c) =>
                  c.removedAt ? (
                    <>
                      {dateTime(c.removedAt)}
                      <p className="text-xs text-ink-2">by {who(c.removedBy, me.id)}</p>
                    </>
                  ) : (
                    '—'
                  ),
              },
              ...(manage
                ? [
                    {
                      key: 'act',
                      label: '',
                      right: true,
                      render: (c: Connection) =>
                        c.status === 'ACTIVE' && (
                          <Button
                            kind="quiet"
                            small
                            className="text-bad!"
                            aria-label={`Remove the connection between ${nameOf(c.deviceAId)} and ${nameOf(c.deviceBId)}`}
                            onClick={() => {
                              setRemoveError(undefined)
                              setRemoving(c)
                            }}
                          >
                            Remove
                          </Button>
                        ),
                    },
                  ]
                : []),
            ]}
          />
        )}
      </Card>
      <p className="text-xs text-ink-2">
        “Allowed” means Smart Axus Cloud lists each device as a peer in the other’s configuration. It does not show whether a VPN tunnel between them is up. For now, at least one device of a pair needs an endpoint: an address and port where the other device can reach it, set on that device.
      </p>

      {creating && (
        <NewConnection
          approved={approved}
          connections={current}
          onClose={() => setCreating(false)}
          onCreated={() => {
            setCreating(false)
            setShow('current')
            list.reload()
          }}
        />
      )}
      {removing && (
        <Confirm title="Remove this connection?" action="Remove connection" busy={busy} error={removeError} onConfirm={remove} onClose={() => setRemoving(undefined)}>
          <p>
            Smart Axus Cloud stops listing <strong className="text-ink">{nameOf(removing.deviceAId)}</strong> and <strong className="text-ink">{nameOf(removing.deviceBId)}</strong>{' '}
            as each other’s peer, from their next configuration. You can allow the pair again later with a new connection.
          </p>
        </Confirm>
      )}
    </>
  )
}

/** Only approved devices are offered, and never a pair that is already allowed. The API checks both again. */
function NewConnection({ approved, connections, onClose, onCreated }: { approved: Device[]; connections: Connection[]; onClose: () => void; onCreated: () => void }) {
  const [first, setFirst] = useState('')
  const [second, setSecond] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  const taken = new Set(connections.flatMap((c) => (c.deviceAId === first ? [c.deviceBId] : c.deviceBId === first ? [c.deviceAId] : [])))
  const options = approved.filter((d) => d.id !== first && !taken.has(d.id))

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy || !first || !second) return
    setBusy(true)
    setError(undefined)
    try {
      await connectionsApi.create(first, second)
      onCreated()
    } catch (err) {
      setError(errorMessage(err, 'Could not create the connection.'))
      setBusy(false)
    }
  }

  const option = (d: Device) => (
    <option key={d.id} value={d.id}>
      {d.name} ({d.identityKeyId.slice(0, 8)}…)
    </option>
  )
  return (
    <Modal side title="New connection" sticky={busy} onClose={onClose}>
      <form className="flex flex-col gap-5" onSubmit={onSubmit}>
        <p className="text-ink-2">Allow two approved devices to be each other’s VPN peer. Only these two devices are affected.</p>
        <ErrorBanner error={error} />
        <SelectField
          label="First device"
          required
          value={first}
          onChange={(e) => {
            setFirst(e.target.value)
            setSecond('')
          }}
        >
          <option value="">Choose a device</option>
          {approved.map(option)}
        </SelectField>
        <SelectField label="Second device" required value={second} disabled={!first} onChange={(e) => setSecond(e.target.value)}>
          <option value="">{first && !options.length ? 'Already connected to every approved device' : 'Choose a device'}</option>
          {options.map(option)}
        </SelectField>
        <p className="text-ink-2">Each device receives the other’s public key the next time it asks Smart Axus Cloud for its configuration.</p>
        <div className="flex gap-3">
          <Button kind="primary" type="submit" className="flex-1" disabled={busy || !first || !second}>
            {busy ? 'Allowing…' : 'Allow connection'}
          </Button>
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  )
}
