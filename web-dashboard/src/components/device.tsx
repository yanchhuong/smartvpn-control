import { useState, type ReactNode } from 'react'
import { devices as devicesApi, errorMessage } from '../api/client'
import type { Device, DeviceStatus, ServerStatus } from '../api/types'
import { shortId } from '../lib/format'
import { Badge, Button, Confirm, ErrorBanner, KeyId, Modal, Notice, type Tone } from './ui'

export const DEVICE_STATUS_LABELS: Record<DeviceStatus, string> = {
  PENDING: 'Waiting for approval',
  APPROVED: 'Approved',
  REJECTED: 'Rejected',
  REVOKED: 'Revoked',
}

const DEVICE_TONES: Record<DeviceStatus, Tone> = { PENDING: 'warn', APPROVED: 'ok', REJECTED: 'idle', REVOKED: 'bad' }

/** A device's or a Local Server's status in words. Both go the same way: waiting, approved or rejected, revoked. */
export function StatusBadge({ status }: { status: DeviceStatus | ServerStatus }) {
  return <Badge tone={DEVICE_TONES[status] ?? 'idle'}>{DEVICE_STATUS_LABELS[status] ?? status}</Badge>
}

export const DeviceBadge = StatusBadge

/** The API names an administrator by ID; the signed-in one is "You". */
export function who(id: string | null, myId: string): string {
  return id === null ? '—' : id === myId ? 'You' : `Administrator ${shortId(id)}`
}

export type DecisionKind = 'approve' | 'reject' | 'revoke'
export type Ask = { kind: DecisionKind; device: Device }

/** Which decisions the API allows for a device, or a Local Server, in this state. */
export function decisionsFor(item: { status: DeviceStatus | ServerStatus }): DecisionKind[] {
  return item.status === 'PENDING' ? ['approve', 'reject'] : item.status === 'APPROVED' ? ['revoke'] : []
}

export const DECISION_LABELS: Record<DecisionKind, string> = { approve: 'Approve device', reject: 'Reject device', revoke: 'Revoke device' }

/**
 * Nothing is approved, rejected or revoked by one click: each asks first, and none can be undone. Approving also asks
 * the administrator to compare the identity key ID with the one the device shows, so the device approved is the one
 * in front of them. When the API refuses (another administrator decided first), the dialog says why and onDone
 * reloads the list behind it.
 */
export function DeviceDecision({ ask, connections, onClose, onDone }: { ask: Ask; connections: number; onClose: () => void; onDone: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const d = ask.device

  async function run() {
    if (busy) return
    setBusy(true)
    setError(undefined)
    try {
      await { approve: devicesApi.approve, reject: devicesApi.reject, revoke: devicesApi.revoke }[ask.kind](d.id)
      onDone()
      onClose()
    } catch (e) {
      setError(errorMessage(e, 'The action failed.'))
      setBusy(false)
      onDone()
    }
  }

  if (ask.kind === 'reject') {
    return (
      <Confirm title={`Reject ${d.name}?`} action="Reject device" busy={busy} error={error} onConfirm={run} onClose={onClose}>
        <p>The device is refused and gets no access. This cannot be undone: to join later it must enroll again with a new enrollment code.</p>
      </Confirm>
    )
  }
  if (ask.kind === 'revoke') {
    return (
      <Confirm title={`Revoke ${d.name}?`} action="Revoke device" busy={busy} error={error} onConfirm={run} onClose={onClose}>
        <p>
          Smart Axus Cloud refuses this device’s requests from now on and ends its {connections === 1 ? '1 connection' : `${connections} connections`}, so it leaves
          the configuration of the devices it was allowed to reach.
        </p>
        <p>This cannot be undone: to join again the device must enroll with a new enrollment code and be approved.</p>
      </Confirm>
    )
  }
  return (
    <CompareAndApprove
      title={`Approve ${d.name}?`}
      ask="Ask the person at the device to read you the identity key ID it shows. It must be exactly this:"
      keyId={d.identityKeyId}
      compared="I compared the ID with the device and it is the same"
      action="Approve device"
      busy={busy}
      error={error}
      onApprove={run}
      onClose={onClose}
    >
      An approved device can ask Smart Axus Cloud for its configuration. It still reaches no other device until you create a connection for it. This cannot be
      undone, but you can revoke the device later.
    </CompareAndApprove>
  )
}

/**
 * The approval dialog of a device or a Local Server: it shows the identity key ID to compare with the one the device or
 * server shows, and the approve button stays off until the administrator ticks that they compared it. `children` says
 * what approving allows.
 */
export function CompareAndApprove({
  title,
  ask,
  keyId,
  compared,
  action,
  busy,
  error,
  onApprove,
  onClose,
  children,
}: {
  title: string
  ask: string
  keyId: string
  compared: string
  action: string
  busy: boolean
  error: string | undefined
  onApprove: () => void
  onClose: () => void
  children: ReactNode
}) {
  const [same, setSame] = useState(false)
  return (
    <Modal title={title} sticky={busy} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (same && !busy) onApprove()
        }}
      >
        <p className="text-ink-2">{ask}</p>
        <div className="my-4 rounded-control bg-subtle p-4">
          <KeyId value={keyId} />
        </div>
        <label className="flex cursor-pointer items-start gap-3">
          <input type="checkbox" checked={same} onChange={(e) => setSame(e.target.checked)} className="mt-0.5 size-5 shrink-0 accent-primary" />
          <span>{compared}</span>
        </label>
        <Notice tone="idle" className="mt-4">
          {children}
        </Notice>
        <ErrorBanner error={error} className="mt-4" />
        <div className="mt-6 flex justify-end gap-3">
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button kind="primary" type="submit" disabled={!same || busy}>
            {busy ? 'Working…' : action}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
