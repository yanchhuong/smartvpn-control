import { useState } from 'react'
import { errorMessage, servers as serversApi } from '../api/client'
import type { Server } from '../api/types'
import { CompareAndApprove, type DecisionKind } from './device'
import { Confirm } from './ui'

export type ServerAsk = { kind: DecisionKind; server: Server }

export const SERVER_DECISION_LABELS: Record<DecisionKind, string> = { approve: 'Approve server', reject: 'Reject server', revoke: 'Revoke server' }

/**
 * A decision about a Local Server (D-SVPN-022), asked first like a device's, and none can be undone. Approving also asks
 * the administrator to compare the identity key ID with the one the Local Server shows. When the API refuses (another
 * administrator decided first), the dialog says why and onDone reloads the list behind it.
 */
export function ServerDecision({ ask, onClose, onDone }: { ask: ServerAsk; onClose: () => void; onDone: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const s = ask.server

  async function run() {
    if (busy) return
    setBusy(true)
    setError(undefined)
    try {
      await { approve: serversApi.approve, reject: serversApi.reject, revoke: serversApi.revoke }[ask.kind](s.id)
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
      <Confirm title={`Reject ${s.name}?`} action="Reject server" busy={busy} error={error} onConfirm={run} onClose={onClose}>
        <p>The Local Server is refused and gets nothing from Smart Axus Cloud.</p>
        <p>This cannot be undone: to try again, the Local Server’s registration must be reset in its setup, and it must register again with a new server code.</p>
      </Confirm>
    )
  }
  if (ask.kind === 'revoke') {
    return (
      <Confirm title={`Revoke ${s.name}?`} action="Revoke server" busy={busy} error={error} onConfirm={run} onClose={onClose}>
        <p>Smart Axus Cloud refuses this Local Server’s requests from now on, so it stops getting anything from Cloud at once. Your devices and their connections are not changed.</p>
        <p>This cannot be undone. A replacement server, or this one after its registration is reset, registers again with a new server code and waits for your approval.</p>
      </Confirm>
    )
  }
  return (
    <CompareAndApprove
      title={`Approve ${s.name}?`}
      ask="Ask the person who set up the Local Server to read you the identity key ID it shows. It must be exactly this:"
      keyId={s.identityKeyId}
      compared="I compared the ID with the Local Server and it is the same"
      action="Approve server"
      busy={busy}
      error={error}
      onApprove={run}
      onClose={onClose}
    >
      Approve it only if you know who installed this Local Server and where. Once approved it may read your organization’s device list from Smart Axus Cloud. It
      cannot approve devices or change anything in Cloud. This cannot be undone, but you can revoke the server later.
    </CompareAndApprove>
  )
}
