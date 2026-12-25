import { useEffect, useState, type FormEvent } from 'react'
import { Plus } from 'lucide-react'
import { enrollmentCodes as codesApi, errorMessage } from '../api/client'
import type { CreatedEnrollmentCode, EnrollmentCode, EnrollmentCodeKind, EnrollmentCodeStatus } from '../api/types'
import { useMe } from '../auth/AuthContext'
import { DataTable } from '../components/DataTable'
import { Badge, Button, Card, Confirm, CopyButton, Empty, ErrorBanner, Field, Loading, Modal, Notice, PageHeader, cx, type Tone } from '../components/ui'
import { countdown, dateTime, timeOfDay } from '../lib/format'
import { useApi } from '../lib/useApi'
import { useParam } from '../lib/useParam'
import { can } from '../permissions/can'

/** A code that was just used or has run out shows so without a reload. */
const REFRESH_MS = 15_000
const MAX_LABEL_LENGTH = 100

const CODE_LOOK: Record<EnrollmentCodeStatus, [string, Tone]> = { ACTIVE: ['Active', 'ok'], USED: ['Used', 'idle'], EXPIRED: ['Expired', 'idle'], REVOKED: ['Revoked', 'bad'] }

function codeName(c: { label: string | null; createdAt: string }): string {
  return c.label ?? `created ${dateTime(c.createdAt)}`
}

/** A record from an API without kinds is a device code: that was the only kind. */
const isServerCode = (c: { kind?: EnrollmentCodeKind }) => c.kind === 'SERVER'

const KINDS: { value: EnrollmentCodeKind; label: string; help: string }[] = [
  { value: 'DEVICE', label: 'Device', help: 'A computer with the Smart VPN Client. The code is entered in the Client.' },
  { value: 'SERVER', label: 'Local Server', help: 'A Smart VPN Local Server in one of your offices. The code is entered in the Local Server’s setup screen.' },
]

export function EnrollmentCodesPage() {
  const me = useMe()
  const manage = can(me, 'enrollment-codes:manage')
  const { data, error, loading, reload } = useApi(codesApi.list, REFRESH_MS)
  // "?new=1" opens the panel, so the Overview can link to it; "?new=server" opens it with Local Server chosen, for the
  // Servers page. Only that flag is in the address, never a code.
  const [creating, setCreating] = useParam('new')
  const [revoking, setRevoking] = useState<EnrollmentCode>()
  const [busy, setBusy] = useState(false)
  const [revokeError, setRevokeError] = useState<string>()

  async function revoke() {
    if (!revoking || busy) return
    setBusy(true)
    setRevokeError(undefined)
    try {
      await codesApi.revoke(revoking.id)
      setRevoking(undefined)
    } catch (e) {
      setRevokeError(errorMessage(e, 'Could not revoke the code.'))
    }
    setBusy(false)
    reload()
  }

  return (
    <>
      <PageHeader
        title="Enrollment codes"
        description="A code lets one device, or one Local Server, ask to join your organization. It works once, for a short time, and what used it still needs your approval."
      >
        {manage && (
          <Button kind="primary" onClick={() => setCreating('1')}>
            <Plus size={18} aria-hidden="true" />
            Create enrollment code
          </Button>
        )}
      </PageHeader>
      <ErrorBanner error={error} />
      <Card>
        {!data && loading ? (
          <Loading />
        ) : (
          <DataTable
            label="Enrollment codes"
            noun="codes"
            rows={data ?? []}
            getId={(c) => c.id}
            empty={
              <Empty title="No enrollment codes yet">
                {manage ? 'Create one when you are ready to add a device or a Local Server.' : 'An administrator creates them to add devices and Local Servers.'}
              </Empty>
            }
            columns={[
              {
                key: 'label',
                label: 'Label',
                sort: (c) => (c.label ?? '').toLowerCase(),
                render: (c) => (c.label ? <span className="font-medium break-words">{c.label}</span> : <span className="text-ink-2">No label</span>),
              },
              { key: 'kind', label: 'For', sort: (c) => (isServerCode(c) ? 1 : 0), render: (c) => (isServerCode(c) ? 'Local Server' : 'Device') },
              { key: 'status', label: 'Status', sort: (c) => c.status, render: (c) => <Badge tone={CODE_LOOK[c.status]?.[1] ?? 'idle'}>{CODE_LOOK[c.status]?.[0] ?? c.status}</Badge> },
              { key: 'created', label: 'Created', wide: true, sort: (c) => c.createdAt, render: (c) => dateTime(c.createdAt) },
              {
                key: 'end',
                label: 'Ended',
                wide: true,
                render: (c) => (c.status === 'ACTIVE' ? `Expires at ${timeOfDay(c.expiresAt)}` : dateTime(c.revokedAt ?? c.usedAt ?? c.expiresAt)),
              },
              ...(manage
                ? [
                    {
                      key: 'act',
                      label: '',
                      right: true,
                      render: (c: EnrollmentCode) =>
                        c.status === 'ACTIVE' && (
                          <Button
                            kind="quiet"
                            small
                            className="text-bad!"
                            aria-label={`Revoke the code ${codeName(c)}`}
                            onClick={() => {
                              setRevokeError(undefined)
                              setRevoking(c)
                            }}
                          >
                            Revoke
                          </Button>
                        ),
                    },
                  ]
                : []),
            ]}
          />
        )}
      </Card>
      <p className="text-xs text-ink-2">The codes themselves are not listed: a code is shown once, when it is created, and Smart Axus Cloud keeps only a fingerprint of it.</p>

      {creating && manage && (
        <CreateCode
          kind={creating === 'server' ? 'SERVER' : 'DEVICE'}
          used={(id) => data?.find((c) => c.id === id)?.status === 'USED'}
          onCreated={reload}
          onClose={() => {
            setCreating('')
            reload()
          }}
        />
      )}
      {revoking && (
        <Confirm title="Revoke this enrollment code?" action="Revoke code" busy={busy} error={revokeError} onConfirm={revoke} onClose={() => setRevoking(undefined)}>
          <p>
            The code {revoking.label ? `“${revoking.label}”` : codeName(revoking)} stops working at once.{' '}
            {isServerCode(revoking)
              ? 'A Local Server that already registered with it is not affected; one that has not will need a new server code.'
              : 'A device that already used it is not affected; one that has not will need a new code.'}
          </p>
        </Confirm>
      )}
    </>
  )
}

/**
 * Makes a code and shows it, once. The code is kept only in this panel's memory: closing the panel forgets it, and it is
 * never written to storage, the address bar or the console.
 */
function CreateCode({ kind: firstKind, used, onCreated, onClose }: { kind: EnrollmentCodeKind; used: (id: string) => boolean; onCreated: () => void; onClose: () => void }) {
  const [kind, setKind] = useState<EnrollmentCodeKind>(firstKind)
  const [label, setLabel] = useState('')
  const [created, setCreated] = useState<CreatedEnrollmentCode>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    setBusy(true)
    setError(undefined)
    try {
      setCreated(await codesApi.create(label.trim(), kind))
      onCreated()
    } catch (err) {
      setError(errorMessage(err, 'Could not create the code.'))
    }
    setBusy(false)
  }

  if (created) return <ShowCodeOnce created={created} used={used(created.id)} onClose={onClose} />
  return (
    <Modal side title="Create enrollment code" sticky={busy} onClose={onClose}>
      <form className="flex flex-col gap-5" onSubmit={onSubmit}>
        <fieldset>
          <legend className="mb-1.5 font-medium">What is the code for?</legend>
          <div className="flex flex-col gap-2">
            {KINDS.map((k) => (
              <label key={k.value} className={cx('flex cursor-pointer gap-3 rounded-control border p-3', kind === k.value ? 'border-primary bg-primary-soft' : 'border-line')}>
                <input type="radio" name="kind" value={k.value} checked={kind === k.value} onChange={() => setKind(k.value)} className="mt-1 shrink-0 self-start" />
                <span>
                  <span className="block font-medium">{k.label}</span>
                  <span className="block text-ink-2">{k.help}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
        <p className="text-ink-2">
          {kind === 'SERVER'
            ? 'The code works once, for one Local Server, for a short time. The Local Server then waits for your approval on the Servers page.'
            : 'The code works once, for one device, for a short time. The device then waits for your approval on the Devices page.'}
        </p>
        <ErrorBanner error={error} />
        <Field
          label="Label (optional)"
          help="Who or what the code is for. Only your organization’s administrators and viewers see it. Do not put anything secret here."
          placeholder={kind === 'SERVER' ? 'Phnom Penh office' : 'Sokha, new laptop'}
          maxLength={MAX_LABEL_LENGTH}
          autoComplete="off"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
        />
        <div className="flex gap-3">
          <Button kind="primary" type="submit" className="flex-1" disabled={busy}>
            {busy ? 'Creating…' : 'Create code'}
          </Button>
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  )
}

function ShowCodeOnce({ created, used, onClose }: { created: CreatedEnrollmentCode; used: boolean; onClose: () => void }) {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  const expired = new Date(created.expiresAt).getTime() <= now.getTime()
  const server = isServerCode(created)
  return (
    // A click beside the panel must not lose a code that cannot be shown again: only Done, Close or Escape close it.
    <Modal side sticky title="Give this code to the person" onClose={onClose}>
      <div className="flex flex-col gap-5">
        <div className="rounded-card bg-focal p-5 text-focal-text">
          <p className="mb-1 text-focal-muted">{server ? 'For a Local Server' : 'For a device'}</p>
          <p data-testid="enrollment-code" className={`font-mono text-[26px] leading-9 font-medium tracking-wide break-words select-all sm:text-[28px] ${expired ? 'line-through opacity-50' : ''}`}>
            {created.code}
          </p>
          {used ? (
            <p role="status" className="mt-2 text-focal-muted">
              {server ? 'Used: a Local Server has registered with it.' : 'Used: a device has enrolled with it.'}
            </p>
          ) : expired ? (
            <p role="status" className="mt-2 font-medium text-[#ff9aa2]">
              This code has expired. Create a new one.
            </p>
          ) : (
            <p role="timer" aria-live="off" className="mt-2 text-focal-muted">
              Works once, until {timeOfDay(created.expiresAt)}: <span className="font-mono">{countdown(created.expiresAt, now)}</span> left
            </p>
          )}
        </div>
        {!expired && !used && (
          <div>
            <CopyButton value={created.code} label="code" />
          </div>
        )}
        <Notice tone="warn">Copy it now. The code is shown only now and cannot be shown again after you close this panel.</Notice>
        {server ? (
          <ol className="list-decimal space-y-1.5 pl-5 text-ink-2">
            <li>Send it over a channel you trust, to the one person who sets up the Local Server.</li>
            <li>They enter it on the Local Server’s setup screen, with a name for the server.</li>
            <li>The Local Server appears under Servers, waiting for approval.</li>
            <li>You compare its identity key ID with the one the Local Server shows and approve it.</li>
          </ol>
        ) : (
          <ol className="list-decimal space-y-1.5 pl-5 text-ink-2">
            <li>Send it over a channel you trust, to one person.</li>
            <li>They enter it in the Smart VPN Client on the device.</li>
            <li>The device appears under Devices, waiting for approval.</li>
            <li>You compare its identity key ID with the device and approve it.</li>
          </ol>
        )}
        <Button kind="primary" onClick={onClose}>
          Done
        </Button>
      </div>
    </Modal>
  )
}
