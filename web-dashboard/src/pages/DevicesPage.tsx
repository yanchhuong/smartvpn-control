import { useMemo, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { connections as connectionsApi } from '../api/client'
import type { Connection, Device, DeviceStatus } from '../api/types'
import { useMe } from '../auth/AuthContext'
import { DataTable } from '../components/DataTable'
import { DECISION_LABELS, DeviceBadge, DeviceDecision, decisionsFor, who, type Ask } from '../components/device'
import { Button, Card, CopyButton, Empty, ErrorBanner, Facts, FilterInput, KeyId, Loading, Modal, Notice, PageHeader, RowMenu, Tabs } from '../components/ui'
import { useDevices } from '../lib/consoleData'
import { dateTime, timeAgo } from '../lib/format'
import { useApi } from '../lib/useApi'
import { useParam } from '../lib/useParam'
import { can } from '../permissions/can'

type Filter = 'ALL' | DeviceStatus
const TABS: { value: Filter; label: string }[] = [
  { value: 'ALL', label: 'All' },
  { value: 'PENDING', label: 'Waiting' },
  { value: 'APPROVED', label: 'Approved' },
  { value: 'REJECTED', label: 'Rejected' },
  { value: 'REVOKED', label: 'Revoked' },
]

/** An IPv4 address as text that sorts in address order: 100.97.1.10 after 100.97.1.9. */
export function addressOrder(address: string | null): string {
  return address ? address.split('.').map((n) => n.padStart(3, '0')).join('.') : ''
}

/** The devices each device may connect to, from the connections in effect. */
export function peersOf(connections: Connection[]): Map<string, string[]> {
  const peers = new Map<string, string[]>()
  for (const c of connections) {
    if (c.status !== 'ACTIVE') continue
    peers.set(c.deviceAId, [...(peers.get(c.deviceAId) ?? []), c.deviceBId])
    peers.set(c.deviceBId, [...(peers.get(c.deviceBId) ?? []), c.deviceAId])
  }
  return peers
}

export function DevicesPage() {
  const me = useMe()
  const manage = can(me, 'devices:manage')
  const devices = useDevices()
  const connections = useApi(connectionsApi.list)
  const [status, setStatus] = useParam('status', 'ALL')
  const [q, setQ] = useParam('q')
  const [openId, setOpenId] = useParam('open')
  const [, setParams] = useSearchParams()
  const [ask, setAsk] = useState<Ask>()

  const all = devices.data ?? []
  const peers = useMemo(() => peersOf(connections.data ?? []), [connections.data])
  const names = useMemo(() => new Map(all.map((d) => [d.id, d.name])), [all])
  const t = q.trim().toLowerCase()
  const found = all.filter((d) => !t || `${d.name} ${d.identityKeyId} ${d.tunnelAddress ?? ''}`.toLowerCase().includes(t))
  const rows = found.filter((d) => status === 'ALL' || d.status === status)
  const waiting = all.filter((d) => d.status === 'PENDING').length
  const open = all.find((d) => d.id === openId)
  const linksOf = (d: Device) => peers.get(d.id) ?? []
  const actions = (d: Device) => (manage ? decisionsFor(d) : [])

  function reload() {
    devices.reload()
    connections.reload()
  }

  return (
    <>
      <PageHeader title="Devices" description="Every device that has enrolled in your organization. A new device waits here until an administrator approves it. Approving, rejecting and revoking cannot be undone." />
      {waiting > 0 && status !== 'PENDING' && (
        <Notice tone="warn" className="flex flex-wrap items-center justify-between gap-3">
          <span>{waiting === 1 ? '1 device is waiting for approval.' : `${waiting} devices are waiting for approval.`}</span>
          <Button small onClick={() => setStatus('PENDING')}>
            Show
          </Button>
        </Notice>
      )}
      <ErrorBanner error={devices.error ?? connections.error} />
      <Card>
        <div className="mb-4 flex flex-wrap justify-between gap-3">
          <Tabs
            label="Filter by status"
            value={status as Filter}
            onChange={setStatus}
            items={TABS.map((tab) => ({ ...tab, count: tab.value === 'ALL' ? found.length : found.filter((d) => d.status === tab.value).length }))}
          />
          <FilterInput label="Filter by name, key ID or address" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {!devices.data && devices.loading ? (
          <Loading />
        ) : (
          <DataTable
            label="Devices"
            noun="devices"
            rows={rows}
            getId={(d) => d.id}
            onOpen={(d) => setOpenId(d.id)}
            empty={
              all.length === 0 ? (
                <Empty title="No devices yet">Create an enrollment code and enter it on the device. The device then appears here, waiting for approval.</Empty>
              ) : (
                <Empty title="No devices match" action={<Button onClick={() => setParams({}, { replace: true })}>Clear filters</Button>}>
                  Try another status, name, key ID or address.
                </Empty>
              )
            }
            columns={[
              {
                key: 'name',
                label: 'Device',
                sort: (d) => d.name.toLowerCase(),
                render: (d) => (
                  <>
                    <button type="button" className="text-left font-medium break-words hover:underline">
                      {d.name}
                    </button>
                    <p className="font-mono text-xs text-ink-2" title="Identity key ID">
                      {d.identityKeyId.slice(0, 12)}…
                    </p>
                  </>
                ),
              },
              { key: 'status', label: 'Status', sort: (d) => d.status, render: (d) => <DeviceBadge status={d.status} /> },
              {
                key: 'address',
                label: 'Tunnel address',
                wide: true,
                sort: (d) => addressOrder(d.tunnelAddress),
                render: (d) => (d.tunnelAddress ? <span className="font-mono text-[13px]">{d.tunnelAddress}</span> : '—'),
              },
              { key: 'enrolled', label: 'Enrolled', wide: true, sort: (d) => d.enrolledAt, render: (d) => dateTime(d.enrolledAt) },
              {
                key: 'links',
                label: 'Connections',
                wide: true,
                right: true,
                sort: (d) => linksOf(d).length,
                render: (d) => (d.status === 'APPROVED' && connections.data ? linksOf(d).length : '—'),
              },
              {
                key: 'seen',
                label: 'Last contact with Cloud',
                wide: true,
                sort: (d) => d.lastSeenAt ?? '',
                render: (d) => <span title={dateTime(d.lastSeenAt)}>{timeAgo(d.lastSeenAt)}</span>,
              },
              {
                key: 'menu',
                label: '',
                right: true,
                render: (d) => (
                  <RowMenu
                    label={`Actions for ${d.name}`}
                    items={[
                      { label: 'View details', onSelect: () => setOpenId(d.id) },
                      ...actions(d).map((kind) => ({ label: DECISION_LABELS[kind], danger: kind !== 'approve', onSelect: () => setAsk({ kind, device: d }) })),
                    ]}
                  />
                ),
              },
            ]}
          />
        )}
      </Card>
      <p className="text-xs text-ink-2">
        “Last contact with Cloud” is when the device last asked Smart Axus Cloud for its status or configuration. It does not show whether a VPN tunnel is up.
      </p>

      {open && (
        <Modal side title={open.name} onClose={() => setOpenId('')}>
          <DeviceBadge status={open.status} />
          <div className="my-5 rounded-control bg-subtle p-4">
            <div className="mb-1 flex items-center justify-between">
              <span className="text-ink-2">Identity key ID</span>
              <CopyButton value={open.identityKeyId} label="identity key ID" />
            </div>
            <KeyId value={open.identityKeyId} />
          </div>
          <Facts
            items={[
              ['Enrolled', dateTime(open.enrolledAt)],
              ...(open.decidedAt ? [[open.status === 'REJECTED' ? 'Rejected' : 'Approved', `${dateTime(open.decidedAt)} by ${who(open.decidedBy, me.id)}`] as [string, string]] : []),
              ...(open.revokedAt ? [['Revoked', `${dateTime(open.revokedAt)} by ${who(open.revokedBy, me.id)}`] as [string, string]] : []),
              ...(open.tunnelAddress
                ? [
                    [
                      'Tunnel address',
                      <span className="flex items-center justify-end gap-1">
                        <span className="font-mono text-[13px]">{open.tunnelAddress}</span>
                        <CopyButton value={open.tunnelAddress} label="tunnel address" />
                      </span>,
                    ] as [string, ReactNode],
                  ]
                : []),
              ...(open.status === 'APPROVED'
                ? [
                    [
                      'Reachable at',
                      open.endpoint ? <span className="font-mono text-[13px] break-all">{open.endpoint}</span> : 'Not given: the device only connects out',
                    ] as [string, ReactNode],
                  ]
                : []),
              ['Last contact with Cloud', <span title={dateTime(open.lastSeenAt)}>{timeAgo(open.lastSeenAt)}</span>],
              ['Device ID', <span className="font-mono text-[13px] break-all">{open.id}</span>],
              [
                'WireGuard public key',
                <span className="flex items-center justify-end gap-1">
                  <span className="font-mono text-[13px] break-all">{open.wireguardPublicKey}</span>
                  <CopyButton value={open.wireguardPublicKey} label="WireGuard public key" />
                </span>,
              ],
            ]}
          />
          <p className="mt-2 text-xs text-ink-2">
            Both keys are public keys. The device keeps its private keys; Smart Axus Cloud never has them. Last contact does not show whether a tunnel is up.
            {open.tunnelAddress && ' The tunnel address is the device’s address inside your private network. It stays with the device for good; after a device is revoked, its address is not given to another device for 30 days.'}
          </p>
          {open.status === 'APPROVED' && connections.data && (
            <>
              <h3 className="mt-6 mb-2 font-semibold">May connect to</h3>
              {linksOf(open).length ? (
                <ul className="flex flex-wrap gap-2">
                  {linksOf(open).map((id) => (
                    <li key={id} className="rounded-lg bg-subtle px-2.5 py-1.5">
                      {names.get(id) ?? 'Unknown device'}
                    </li>
                  ))}
                </ul>
              ) : (
                <Notice tone="warn">
                  Nothing yet.{' '}
                  {can(me, 'connections:manage') && (
                    <Link to="/connections" className="font-medium underline">
                      Allow a connection
                    </Link>
                  )}
                </Notice>
              )}
            </>
          )}
          {actions(open).length > 0 && (
            <div className="mt-6 flex gap-3">
              {actions(open).map((kind) => (
                <Button key={kind} kind={kind === 'approve' ? 'primary' : 'secondary'} className={kind === 'approve' ? 'flex-1' : 'flex-1 text-bad!'} onClick={() => setAsk({ kind, device: open })}>
                  {DECISION_LABELS[kind]}
                </Button>
              ))}
            </div>
          )}
        </Modal>
      )}
      {ask && <DeviceDecision ask={ask} connections={linksOf(ask.device).length} onClose={() => setAsk(undefined)} onDone={reload} />}
    </>
  )
}

