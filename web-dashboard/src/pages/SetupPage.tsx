import { useState, type FormEvent } from 'react'
import { auth, errorMessage } from '../api/client'
import type { MfaSetup } from '../api/types'
import { useAuth, useMe } from '../auth/AuthContext'
import { CodeField } from '../components/CodeField'
import { AuthShell } from '../components/Frame'
import { NewPasswordFields, UsernameField, passwordProblem } from '../components/NewPasswordFields'
import { QrCode } from '../components/QrCode'
import { Button, CopyButton, ErrorBanner, Field, Notice } from '../components/ui'
import { groupSecret } from '../lib/format'

/**
 * First sign-in. The temporary password only opens this: the user sets a password of their own, then adds Smart VPN
 * to an authenticator app. Until both are done the API answers everything else with `setup_required`, so nothing else
 * is shown.
 */
export function SetupPage() {
  const me = useMe()
  const { logout } = useAuth()
  const password = me.setupRequired.includes('password')
  return (
    <AuthShell
      step={password ? 'Step 1 of 2' : 'Step 2 of 2'}
      title={password ? 'Choose your password' : 'Set up two-step sign-in'}
      description={password ? 'Your temporary password only opens this page. Replace it with one only you know.' : 'Sign-in will also ask for a code from an app on your phone.'}
    >
      {password ? <PasswordStep /> : <TwoStepSetup />}
      <div className="mt-4 text-center">
        <Button kind="quiet" onClick={() => logout()}>
          Sign out
        </Button>
      </div>
    </AuthShell>
  )
}

function PasswordStep() {
  const me = useMe()
  const { refreshMe } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    const problem = passwordProblem(current, next, repeat)
    if (problem) {
      setError(problem)
      return
    }
    setBusy(true)
    setError(undefined)
    try {
      await auth.changePassword(current, next)
      await refreshMe()
    } catch (err) {
      setError(errorMessage(err, 'Could not change the password.'))
      setBusy(false)
    }
  }

  return (
    <form onSubmit={onSubmit} className="flex flex-col gap-4">
      <ErrorBanner error={error} />
      <UsernameField email={me.email} />
      <Field label="Temporary password" type="password" autoComplete="current-password" required autoFocus value={current} onChange={(e) => setCurrent(e.target.value)} />
      <NewPasswordFields next={next} repeat={repeat} onNext={setNext} onRepeat={setRepeat} />
      <Button kind="primary" type="submit" disabled={busy}>
        {busy ? 'Saving…' : 'Save and continue'}
      </Button>
    </form>
  )
}

function TwoStepSetup() {
  const { updateMe } = useAuth()
  const [setup, setSetup] = useState<MfaSetup>()
  const [code, setCode] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  // Started by a press, not by showing the page: each start replaces the key, so the key on screen must come from the
  // one request the user made.
  async function start() {
    setError(undefined)
    try {
      setSetup(await auth.setupMfa())
    } catch (err) {
      setError(errorMessage(err, 'Could not start the set-up.'))
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    setBusy(true)
    setError(undefined)
    try {
      updateMe(await auth.confirmMfa(code))
    } catch (err) {
      setError(errorMessage(err, 'Could not turn on two-step sign-in.'))
      setCode('')
      setBusy(false)
    }
  }

  if (!setup) {
    return (
      <div className="flex flex-col gap-4">
        <p className="text-ink-2">
          Administrators sign in with their password and a 6-digit code from an authenticator app on their phone, such as Google Authenticator or Microsoft
          Authenticator. Have the phone ready, then continue.
        </p>
        <ErrorBanner error={error} />
        <Button kind="primary" onClick={start}>
          Show the set-up code
        </Button>
      </div>
    )
  }
  return (
    <form onSubmit={confirm} className="flex flex-col gap-4">
      <p className="text-ink-2">Scan this with the authenticator app on your phone:</p>
      <QrCode value={setup.otpauthUri} label="QR code for the authenticator app" />
      <p className="text-ink-2">Or add Smart VPN to the app with this key:</p>
      <div className="flex items-center justify-between gap-2 rounded-control bg-subtle py-1 pr-1 pl-3">
        <code data-testid="mfa-secret" className="min-w-0 font-mono text-[13px] break-all select-all">
          {groupSecret(setup.secret)}
        </code>
        <CopyButton value={setup.secret} label="key" />
      </div>
      <Notice tone="warn">The QR code and the key are shown only now. Anyone who has them can make your codes: do not keep them with your password.</Notice>
      <ErrorBanner error={error} />
      <CodeField value={code} onChange={setCode} autoFocus />
      <Button kind="primary" type="submit" disabled={busy || code.length !== 6}>
        {busy ? 'Checking…' : 'Turn on two-step sign-in'}
      </Button>
    </form>
  )
}
