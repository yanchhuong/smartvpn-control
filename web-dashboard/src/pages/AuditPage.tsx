import { useCallback, useEffect, useMemo, useState } from 'react'
import { AUDIT_PAGE_SIZE, audit as auditApi, consoleUsers, errorMessage, servers as serversApi } from '../api/client'
import type { AuditEvent, ConsoleUser, Role } from '../api/types'
import { useMe } from '../auth/AuthContext'
import { Badge, Button, Card, Empty, ErrorBanner, Loading, PageHeader } from '../components/ui'
import { useDevices } from '../lib/consoleData'
import { dateTime, humanize, shortId } from '../lib/format'
import { useApi } from '../lib/useApi'
import { ROLES, can, roleLabel } from '../permissions/can'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone

/** Actions whose plain words would read badly; the rest are their names in words. */
const ACTION_LABELS: Record<string, string> = {
  MFA_ENABLED: 'Two-step sign-in turned on',
  LOGIN: 'Sign-in',
  LOGOUT: 'Sign-out',
  ADMIN_CREATED: 'Console user added',
  CONSOLE_USER_CREATED: 'Console user added',
  CONSOLE_USER_ROLE_CHANGED: 'Console user’s role changed',
  CONSOLE_USER_DISABLED: 'Console user disabled',
  CONSOLE_USER_ENABLED: 'Console user enabled',
  CONSOLE_USER_SIGN_IN_RESET: 'Console user’s sign-in reset',
  DEVICE_ENDPOINT_SET: 'Device reported where it can be reached',
  DEVICE_ENDPOINT_CLEARED: 'Device cleared where it can be reached',
  SERVER_REGISTRATION_REQUESTED: 'Local Server registration requested',
  SERVER_APPROVED: 'Local Server approved',
  SERVER_REJECTED: 'Local Server rejected',
  SERVER_REVOKED: 'Local Server revoked',
}

/** The `kind` detail of a new enrollment code, in words. */
const KIND_DETAILS: Record<string, string> = { DEVICE: 'Device', SERVER: 'Local Server' }

/** Detail keys whose value is a role (D-SVPN-020). */
const ROLE_DETAILS = new Set(['role', 'from', 'to'])
/** Where a detail goes when shown: "from" before "to". The database keeps no key order (jsonb puts shorter keys first). */
const detailRank = (key: string) => (key === 'from' ? 1 : key === 'to' ? 2 : 0)

/** The console users, for their emails, when this role may read them; otherwise none. */
const noUsers = (): Promise<ConsoleUser[]> => Promise.resolve([])

export function actionLabel(action: string): string {
  return ACTION_LABELS[action] ?? humanize(action)
}

/**
 * The organization's audit log, newest first. Read-only: the API cannot change or delete a record either. It pages with
 * `before`, so the page loads older records instead of numbering pages.
 */
export function AuditPage() {
  const me = useMe()
  const devices = useDevices()
  const [events, setEvents] = useState<AuditEvent[]>()
  const [more, setMore] = useState(false)
  const [error, setError] = useState<string>()
  const [loading, setLoading] = useState(true)

  const names = useMemo(() => new Map((devices.data ?? []).map((d) => [d.id, d.name])), [devices.data])
  const users = useApi(can(me, 'console-users:read') ? consoleUsers.list : noUsers)
  const emails = useMemo(() => new Map((users.data ?? []).map((u) => [u.id, u.email])), [users.data])
  // Every role reads Local Servers, so their names can be shown.
  const servers = useApi(serversApi.list)
  const serverNames = useMemo(() => new Map((servers.data ?? []).map((s) => [s.id, s.name])), [servers.data])

  /** A console user by email when known; the API gives only an ID. */
  function person(id: string): string {
    return emails.get(id) ?? `Console user ${shortId(id)}`
  }

  useEffect(() => {
    let cancelled = false
    auditApi
      .list()
      .then((page) => {
        if (cancelled) return
        setEvents(page)
        setMore(page.length === AUDIT_PAGE_SIZE)
      })
      .catch((e: unknown) => !cancelled && setError(errorMessage(e, 'Could not load the audit log.')))
      .finally(() => !cancelled && setLoading(false))
    return () => {
      cancelled = true
    }
  }, [])

  const loadOlder = useCallback(async () => {
    const oldest = events?.[events.length - 1]
    if (!oldest) return
    setError(undefined)
    try {
      const page = await auditApi.list(oldest.seq)
      setEvents((shown) => [...(shown ?? []), ...page])
      setMore(page.length === AUDIT_PAGE_SIZE)
    } catch (e) {
      setError(errorMessage(e, 'Could not load older records.'))
    }
  }, [events])

  function device(id: string): string {
    return names.get(id) ?? `Device ${shortId(id)}`
  }

  function server(id: string): string {
    return serverNames.get(id) ?? `Local Server ${shortId(id)}`
  }

  function actor(e: AuditEvent): string {
    switch (e.actorType) {
      case 'ADMIN':
        return e.actorId === me.id ? 'You' : e.actorId ? person(e.actorId) : 'A console user'
      case 'DEVICE':
        return e.actorId ? device(e.actorId) : 'A device'
      case 'SERVER':
        return e.actorId ? server(e.actorId) : 'A Local Server'
      case 'OPERATOR':
        return 'Smart Axus operator'
      case 'ANONYMOUS':
        // A sign-in with an unknown email, or an enrollment with a code that did not work.
        return 'Unidentified'
      default:
        return 'System'
    }
  }

  function target(e: AuditEvent): string | undefined {
    if (!e.targetType) return undefined
    if (!e.targetId) return humanize(e.targetType)
    switch (e.targetType) {
      case 'DEVICE':
        return device(e.targetId)
      case 'SERVER':
        return server(e.targetId)
      case 'ADMIN_USER':
        return e.targetId === me.id ? 'Your account' : person(e.targetId)
      case 'TENANT':
        return 'This organization'
      default:
        return `${humanize(e.targetType)} ${shortId(e.targetId)}`
    }
  }

  /** The reason of a refusal and the extra facts, in words; a device's ID as its name. */
  function notes(e: AuditEvent): string[] {
    const parts = e.reason ? [humanize(e.reason)] : []
    for (const [key, value] of Object.entries(e.details ?? {}).sort(([a], [b]) => detailRank(a) - detailRank(b))) {
      const shown = UUID.test(value)
        ? (names.get(value) ?? emails.get(value) ?? serverNames.get(value) ?? shortId(value))
        : ROLE_DETAILS.has(key) && ROLES.includes(value as Role)
          ? roleLabel(value as Role)
          : key === 'kind' && KIND_DETAILS[value]
            ? KIND_DETAILS[value]
            : value
      parts.push(`${humanize(key.replace(/([a-z])([A-Z])/g, '$1_$2'))}: ${shown}`)
    }
    return parts
  }

  return (
    <>
      <PageHeader title="Audit log" description={`Who did what in your organization, newest first. Nobody can change or delete these records. Times in ${ZONE}.`} />
      <ErrorBanner error={error} />
      <Card>
        {!events && loading ? (
          <Loading rows={6} />
        ) : !events || events.length === 0 ? (
          <Empty title="No records yet" />
        ) : (
          <ol aria-label="Audit records" className="-my-3.5 divide-y divide-line">
            {events.map((e) => {
              const on = target(e)
              const extra = notes(e)
              return (
                <li key={e.id} className="grid gap-x-4 gap-y-1 py-3.5 sm:grid-cols-[150px_1fr_80px] lg:grid-cols-[160px_1.4fr_1fr_80px] lg:items-center">
                  <time dateTime={e.occurredAt} className="text-ink-2">
                    {dateTime(e.occurredAt)}
                  </time>
                  <div className="min-w-0 break-words">
                    <p>
                      <b className="font-medium">{actionLabel(e.action)}</b>
                      {on && (
                        <>
                          {' '}
                          <span className="text-ink-2">{on}</span>
                        </>
                      )}
                    </p>
                    {extra.length > 0 && (
                      <p className="text-xs text-ink-2">
                        {extra.map((n, i) => (
                          <span key={n}>
                            {i > 0 && ' · '}
                            <span>{n}</span>
                          </span>
                        ))}
                      </p>
                    )}
                  </div>
                  <p className="text-ink-2 sm:max-lg:col-start-2">{actor(e)}</p>
                  <div className="sm:justify-self-end sm:max-lg:col-start-3 sm:max-lg:row-start-1">{e.outcome === 'FAILURE' ? <Badge tone="bad">Refused</Badge> : <Badge tone="idle">Done</Badge>}</div>
                </li>
              )
            })}
          </ol>
        )}
        {events && more && (
          <div className="mt-3.5 border-t border-line pt-4 text-center">
            <Button onClick={loadOlder}>Show older records</Button>
          </div>
        )}
      </Card>
    </>
  )
}
