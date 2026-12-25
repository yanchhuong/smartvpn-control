import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { servers as serversApi } from '../api/client'
import type { Server, ServerStatus } from '../api/types'
import { useMe } from '../auth/AuthContext'
import { DataTable } from '../components/DataTable'
import { StatusBadge, decisionsFor, who } from '../components/device'
import { SERVER_DECISION_LABELS, ServerDecision, type ServerAsk } from '../components/server'
import { Button, Card, CopyButton, Empty, ErrorBanner, Facts, FilterInput, KeyId, Loading, Modal, Notice, PageHeader, RowMenu, Tabs, buttonClass } from '../components/ui'
import { dateTime, timeAgo } from '../lib/format'
import { useApi } from '../lib/useApi'
import { useParam } from '../lib/useParam'
import { can } from '../permissions/can'

/** A server that has just registered shows up without a reload, as devices do. */
const REFRESH_MS = 15_000

type Filter = 'ALL' | ServerStatus
const TABS: { value: Filter; label: string }[] = [
  { value: 'ALL', label: 'All' },
  { value: 'PENDING', label: 'Waiting' },
  { value: 'APPROVED', label: 'Approved' },
  { value: 'REJECTED', label: 'Rejected' },
  { value: 'REVOKED', label: 'Revoked' },
]

/**
 * The organization's Local Servers (Phase 2 slice 2.1, D-SVPN-022, D-SVPN-024): the management servers it installs in
 * its offices. A new one registers with a server code and waits here until an owner or administrator approves it.
 */
export function ServersPage() {
  const me = useMe()
  const manage = can(me, 'servers:manage')
  const servers = useApi(serversApi.list, REFRESH_MS)
  const [status, setStatus] = useParam('status', 'ALL')
  const [q, setQ] = useParam('q')
  const [openId, setOpenId] = useParam('open')
  const [, setParams] = useSearchParams()
  const [ask, setAsk] = useState<ServerAsk>()

  const all = servers.data ?? []
  const t = q.trim().toLowerCase()
  const found = all.filter((s) => !t || `${s.name} ${s.identityKeyId}`.toLowerCase().includes(t))
  const rows = found.filter((s) => status === 'ALL' || s.status === status)
  const waiting = all.filter((s) => s.status === 'PENDING').length
  const open = all.find((s) => s.id === openId)
  const actions = (s: Server) => (manage ? decisionsFor(s) : [])

  return (
    <>
      <PageHeader
        title="Local Servers"
        description="The Smart VPN Local Servers installed in your organization’s offices. A new Local Server waits here until an administrator approves it. Approving, rejecting and revoking cannot be undone."
      />
      {waiting > 0 && status !== 'PENDING' && (
        <Notice tone="warn" className="flex flex-wrap items-center justify-between gap-3">
          <span>{waiting === 1 ? '1 Local Server is waiting for approval.' : `${waiting} Local Servers are waiting for approval.`}</span>
          <Button small onClick={() => setStatus('PENDING')}>
            Show
          </Button>
        </Notice>
      )}
      <ErrorBanner error={servers.error} />
      <Card>
        <div className="mb-4 flex flex-wrap justify-between gap-3">
          <Tabs
            label="Filter by status"
            value={status as Filter}
            onChange={setStatus}
            items={TABS.map((tab) => ({ ...tab, count: tab.value === 'ALL' ? found.length : found.filter((s) => s.status === tab.value).length }))}
          />
          <FilterInput label="Filter by name or key ID" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {!servers.data && servers.loading ? (
          <Loading />
        ) : (
          <DataTable
            label="Local Servers"
            noun="servers"
            rows={rows}
            getId={(s) => s.id}
            onOpen={(s) => setOpenId(s.id)}
            empty={
              all.length === 0 ? (
                <Empty
                  title="No Local Servers yet"
                  action={
                    manage && (
                      <Link to="/enrollment-codes?new=server" className={buttonClass('primary')}>
                        Create a server code
                      </Link>
                    )
                  }
                >
                  To add one, create a server code on the Enrollment codes page and enter it in the Local Server’s setup. The server then appears here, waiting for
                  approval.
                </Empty>
              ) : (
                <Empty title="No Local Servers match" action={<Button onClick={() => setParams({}, { replace: true })}>Clear filters</Button>}>
                  Try another status, name or key ID.
                </Empty>
              )
            }
            columns={[
              {
                key: 'name',
                label: 'Local Server',
                sort: (s) => s.name.toLowerCase(),
                render: (s) => (
                  <>
                    <button type="button" className="text-left font-medium break-words hover:underline">
                      {s.name}
                    </button>
                    <p className="font-mono text-xs text-ink-2" title="Identity key ID">
                      {s.identityKeyId.slice(0, 12)}…
                    </p>
                  </>
                ),
              },
              { key: 'status', label: 'Status', sort: (s) => s.status, render: (s) => <StatusBadge status={s.status} /> },
              { key: 'registered', label: 'Registered', wide: true, sort: (s) => s.registeredAt, render: (s) => dateTime(s.registeredAt) },
              {
                key: 'seen',
                label: 'Last contact with Cloud',
                wide: true,
                sort: (s) => s.lastSeenAt ?? '',
                render: (s) => <span title={dateTime(s.lastSeenAt)}>{timeAgo(s.lastSeenAt)}</span>,
              },
              {
                key: 'menu',
                label: '',
                right: true,
                render: (s) => (
                  <RowMenu
                    label={`Actions for ${s.name}`}
                    items={[
                      { label: 'View details', onSelect: () => setOpenId(s.id) },
                      ...actions(s).map((kind) => ({ label: SERVER_DECISION_LABELS[kind], danger: kind !== 'approve', onSelect: () => setAsk({ kind, server: s }) })),
                    ]}
                  />
                ),
              },
            ]}
          />
        )}
      </Card>
      <p className="text-xs text-ink-2">
        Each Local Server makes its own identity key and keeps the private key on its own machine. Smart Axus Cloud has only the public key, and this page shows
        that key’s ID. “Last contact with Cloud” is when the Local Server last sent Smart Axus Cloud a signed request. It does not show whether a VPN tunnel is up.
      </p>

      {open && (
        <Modal side title={open.name} onClose={() => setOpenId('')}>
          <StatusBadge status={open.status} />
          <div className="my-5 rounded-control bg-subtle p-4">
            <div className="mb-1 flex items-center justify-between">
              <span className="text-ink-2">Identity key ID</span>
              <CopyButton value={open.identityKeyId} label="identity key ID" />
            </div>
            <KeyId value={open.identityKeyId} />
          </div>
          <Facts
            items={[
              ['Registered', dateTime(open.registeredAt)],
              ...(open.decidedAt ? [[open.status === 'REJECTED' ? 'Rejected' : 'Approved', `${dateTime(open.decidedAt)} by ${who(open.decidedBy, me.id)}`] as [string, string]] : []),
              ...(open.revokedAt ? [['Revoked', `${dateTime(open.revokedAt)} by ${who(open.revokedBy, me.id)}`] as [string, string]] : []),
              ['Last contact with Cloud', <span title={dateTime(open.lastSeenAt)}>{timeAgo(open.lastSeenAt)}</span>],
              ['Server ID', <span className="font-mono text-[13px] break-all">{open.id}</span>],
            ]}
          />
          <p className="mt-2 text-xs text-ink-2">
            The identity key ID belongs to a public key. The Local Server keeps its private key; Smart Axus Cloud never has it. Last contact does not show whether a
            tunnel is up.
            {open.status === 'REVOKED' && ' To replace this server, register the new one with a new server code.'}
          </p>
          {actions(open).length > 0 && (
            <div className="mt-6 flex gap-3">
              {actions(open).map((kind) => (
                <Button key={kind} kind={kind === 'approve' ? 'primary' : 'secondary'} className={kind === 'approve' ? 'flex-1' : 'flex-1 text-bad!'} onClick={() => setAsk({ kind, server: open })}>
                  {SERVER_DECISION_LABELS[kind]}
                </Button>
              ))}
            </div>
          )}
        </Modal>
      )}
      {ask && <ServerDecision ask={ask} onClose={() => setAsk(undefined)} onDone={servers.reload} />}
    </>
  )
}
