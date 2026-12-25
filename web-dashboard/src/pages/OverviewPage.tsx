import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import { BellRing, Gauge as GaugeIcon, KeyRound, MonitorSmartphone, Users } from 'lucide-react'
import { connections as connectionsApi, enrollmentCodes as codesApi } from '../api/client'
import type { Device } from '../api/types'
import { useMe } from '../auth/AuthContext'
import { DeviceBadge, DeviceDecision, type Ask } from '../components/device'
import { Graph } from '../components/Graph'
import { Breakdown, Gauge, MiniBars, Panel, Steps } from '../components/parts'
import { Button, ErrorBanner, Loading, PageHeader, buttonClass, linkClass } from '../components/ui'
import { useDevices } from '../lib/consoleData'
import { timeAgo, timeOfDay } from '../lib/format'
import { useApi } from '../lib/useApi'
import { can } from '../permissions/can'
import { peersOf } from './DevicesPage'

const DAY = 86_400_000
/** "In contact": the device signed a request to Cloud within this time. Cloud updates lastSeenAt at most once a minute. */
const CONTACT_WINDOW = 3_600_000
const REFRESH_MS = 15_000

/**
 * What needs an administrator and how the organization's devices stand, from the sample's Overview
 * ("smart-vpn-ui 2/src/cloud/Overview.tsx"). Only what the Cloud API gives is drawn: the sample's globe, refused-request
 * heatmap, contact-over-time chart and Local Servers have no API yet and are left out.
 */
export function OverviewPage() {
  const me = useMe()
  const manage = can(me, 'devices:manage')
  const devices = useDevices()
  const connections = useApi(connectionsApi.list, REFRESH_MS)
  const codes = useApi(codesApi.list, REFRESH_MS)
  const [ask, setAsk] = useState<Ask>()
  const [view, setView] = useState<'todo' | 'new'>('todo')
  const [params] = useSearchParams()
  const { key } = useLocation()
  const box = useRef<HTMLDivElement>(null)

  // The bell links here with ?focus=attention: show the to-do list and bring it into view.
  useEffect(() => {
    if (params.get('focus')) {
      setView('todo')
      box.current?.scrollIntoView?.({ block: 'center' })
    }
  }, [params, key])

  const all = useMemo(() => devices.data ?? [], [devices.data])
  const peers = useMemo(() => peersOf(connections.data ?? []), [connections.data])
  if (!devices.data && devices.loading) {
    return (
      <>
        <PageHeader title="Overview" />
        <Loading rows={6} />
      </>
    )
  }

  const now = Date.now()
  const count = (status: Device['status']) => all.filter((d) => d.status === status).length
  const approved = all.filter((d) => d.status === 'APPROVED')
  const recent = approved.filter((d) => d.lastSeenAt && now - new Date(d.lastSeenAt).getTime() < CONTACT_WINDOW).length
  const share = approved.length ? Math.round((recent / approved.length) * 100) : 0
  const midnight = new Date(now).setHours(0, 0, 0, 0)
  const days = Array.from({ length: 14 }, (_, i) => midnight - (13 - i) * DAY)
  const bars = days.map((d) => all.filter((x) => new Date(x.enrolledAt).getTime() >= d && new Date(x.enrolledAt).getTime() < d + DAY).length)
  const week = bars.slice(7).reduce((a, b) => a + b, 0)
  const waiting = all.filter((d) => d.status === 'PENDING')
  const rows = view === 'new' ? [...all].sort((a, b) => b.enrolledAt.localeCompare(a.enrolledAt)).slice(0, 5) : waiting.slice(0, 5)
  const activeCodes = (codes.data ?? []).filter((c) => c.status === 'ACTIVE')

  function progress(d: Device): [number, string] {
    if (d.status === 'PENDING') return [1, 'Needs approval']
    if (d.status !== 'APPROVED') return [1, 'Stopped']
    return (peers.get(d.id)?.length ?? 0) > 0 ? [3, 'Allowed to connect'] : [2, 'No connections yet']
  }

  return (
    <>
      <PageHeader title="Overview">
        {can(me, 'enrollment-codes:manage') && (
          <Link to="/enrollment-codes?new=1" className={buttonClass('primary')}>
            <KeyRound size={18} aria-hidden="true" />
            Create enrollment code
          </Link>
        )}
      </PageHeader>
      <ErrorBanner error={devices.error ?? connections.error ?? codes.error} />
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-12">
        <Panel icon={Users} title="Devices" className="xl:col-span-4">
          <Breakdown
            value={all.length}
            note={all.length === 1 ? 'device has enrolled in your organization' : 'devices have enrolled in your organization'}
            parts={[
              { label: 'Waiting for approval', n: count('PENDING'), color: 'bg-warn-bar', to: '/devices?status=PENDING' },
              { label: 'Approved', n: count('APPROVED'), color: 'bg-data-1', to: '/devices?status=APPROVED' },
              { label: 'Rejected', n: count('REJECTED'), color: 'bg-idle', to: '/devices?status=REJECTED' },
              { label: 'Revoked', n: count('REVOKED'), color: 'bg-bad', to: '/devices?status=REVOKED' },
            ]}
          />
        </Panel>
        <div className="grid gap-4 xl:col-span-3">
          <Panel icon={MonitorSmartphone} title="Approved devices">
            <div className="mt-auto flex items-end justify-between gap-3">
              <div>
                <Link to="/devices?status=APPROVED" className="text-[34px] leading-10 font-medium tracking-tight hover:underline">
                  {approved.length}
                </Link>
                <p className="mt-1 text-[13px] text-ink-2">{week} enrolled in 7 days</p>
              </div>
              <MiniBars values={bars} label={`Devices enrolled per day, last 14 days: ${bars.join(', ')}`} />
            </div>
          </Panel>
          <Panel icon={GaugeIcon} title="In contact">
            <div className="mt-auto flex items-end justify-between gap-3">
              <div className="shrink-0">
                <p className="text-[34px] leading-10 font-medium tracking-tight">{approved.length ? `${share}%` : '—'}</p>
                <p className="mt-1 text-[13px] text-ink-2">
                  {recent} of {approved.length} approved,
                  <br />
                  last 60 minutes
                </p>
              </div>
              <Gauge value={share} label={`${share}% of approved devices contacted Smart Axus Cloud in the last 60 minutes`} />
            </div>
            <p className="mt-3 text-xs text-ink-2">Contact with Cloud does not show whether a tunnel is up.</p>
          </Panel>
        </div>
        <Graph devices={all} connections={connections.data ?? []} className="md:col-span-2 xl:col-span-5" />
        <div ref={box} className="min-w-0 md:col-span-2 xl:col-span-8">
          <Panel
            icon={BellRing}
            title={view === 'todo' ? 'Needs attention' : 'Newest devices'}
            className="h-full"
            action={
              <div role="group" aria-label="Show" className="flex rounded-control bg-idle-soft p-1">
                {(
                  [
                    ['todo', `To do ${waiting.length}`],
                    ['new', 'Newest'],
                  ] as const
                ).map(([k, l]) => (
                  <button
                    key={k}
                    type="button"
                    aria-pressed={k === view}
                    onClick={() => setView(k)}
                    className={`h-9 rounded-lg px-3 text-[13px] font-medium md:h-8 ${k === view ? 'bg-surface text-ink shadow-card' : 'text-ink-2'}`}
                  >
                    {l}
                  </button>
                ))}
              </div>
            }
          >
            {rows.length ? (
              <div className="overflow-x-auto">
                <table aria-label={view === 'todo' ? 'Devices waiting for approval' : 'Newest devices'} className="w-full">
                  <thead>
                    <tr className="bg-subtle text-left text-xs text-ink-2 [&>th]:h-10 [&>th]:px-3 [&>th]:font-medium">
                      <th className="rounded-l-control">Device</th>
                      <th className="max-md:hidden">Setup</th>
                      <th>Status</th>
                      <th className="rounded-r-control">
                        <span className="sr-only">Action</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((d) => {
                      const [done, step] = progress(d)
                      return (
                        <tr key={d.id} className="[&>td]:h-16 [&>td]:border-b [&>td]:border-line [&>td]:px-3 last:[&>td]:border-0">
                          <td>
                            <div className="flex items-center gap-3">
                              <span aria-hidden="true" className="grid size-10 shrink-0 place-items-center rounded-control bg-gradient-to-br from-[#a5f0dc] to-[#a9e2f6] text-[#0f1b2d] max-sm:hidden">
                                <MonitorSmartphone size={18} strokeWidth={1.75} />
                              </span>
                              <div className="min-w-0">
                                <Link to={`/devices?open=${d.id}`} className="font-medium break-words hover:underline">
                                  {d.name}
                                </Link>
                                <p className="text-xs text-ink-2">Enrolled {timeAgo(d.enrolledAt)}</p>
                              </div>
                            </div>
                          </td>
                          <td className="max-md:hidden">
                            <Steps done={done} text={step} />
                          </td>
                          <td>
                            <DeviceBadge status={d.status} />
                          </td>
                          <td className="text-right">
                            {manage && d.status === 'PENDING' ? (
                              <Button small aria-label={`Approve ${d.name}`} onClick={() => setAsk({ kind: 'approve', device: d })}>
                                Approve
                              </Button>
                            ) : (
                              <Link to={`/devices?open=${d.id}`} aria-label={`Open ${d.name}`} className={linkClass}>
                                Open
                              </Link>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="py-10 text-center text-ink-2">{view === 'todo' ? 'Nothing needs action right now.' : 'No devices yet. Create an enrollment code to add the first one.'}</p>
            )}
            {view === 'todo' && waiting.length > rows.length && (
              <p className="pt-3 text-right">
                <Link to="/devices?status=PENDING" className={linkClass}>
                  All {waiting.length} waiting devices
                </Link>
              </p>
            )}
          </Panel>
        </div>
        <Panel
          icon={KeyRound}
          title="Enrollment codes"
          className="md:col-span-2 xl:col-span-4"
          action={
            <Link to="/enrollment-codes" className={`${linkClass} text-[13px]`}>
              All codes
            </Link>
          }
        >
          <p className="text-[34px] leading-10 font-medium tracking-tight">{codes.data ? activeCodes.length : '—'}</p>
          <p className="mt-1 mb-4 text-[13px] text-ink-2">{activeCodes.length === 1 ? 'code can still be used' : 'codes can still be used'}</p>
          {activeCodes.length > 0 && (
            <ul className="-my-2 divide-y divide-line">
              {activeCodes.slice(0, 4).map((c) => (
                <li key={c.id} className="flex items-center justify-between gap-3 py-2">
                  <span className={c.label ? 'min-w-0 truncate font-medium' : 'text-ink-2'}>{c.label ?? 'No label'}</span>
                  <span className="shrink-0 text-xs text-ink-2">Expires at {timeOfDay(c.expiresAt)}</span>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-auto pt-4 text-xs text-ink-2">The codes themselves are shown only once, when created.</p>
        </Panel>
      </div>
      {ask && (
        <DeviceDecision
          ask={ask}
          connections={peers.get(ask.device.id)?.length ?? 0}
          onClose={() => setAsk(undefined)}
          onDone={() => {
            devices.reload()
            connections.reload()
          }}
        />
      )}
    </>
  )
}
