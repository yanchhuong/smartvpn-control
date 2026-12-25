import { useState, type FormEvent } from 'react'
import { auth, errorMessage } from '../api/client'
import { useAuth, useMe } from '../auth/AuthContext'
import { NewPasswordFields, UsernameField, passwordProblem } from '../components/NewPasswordFields'
import { Badge, Button, Card, ErrorBanner, Facts, Field, Notice, PageHeader } from '../components/ui'
import { roleDescription, roleLabel } from '../permissions/can'

export function AccountPage() {
  const me = useMe()
  const { logout } = useAuth()
  return (
    <>
      <PageHeader title="My account">
        <Button onClick={() => logout()}>Sign out</Button>
      </PageHeader>
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Card title="Profile">
          <Facts
            items={[
              ['Email', <span className="break-all">{me.email}</span>],
              ['Role', roleLabel(me.role)],
              ['Organization ID', <span className="font-mono text-[13px] break-all">{me.tenantId}</span>],
              ['Two-step sign-in', <Badge tone={me.mfaEnabled ? 'ok' : 'warn'}>{me.mfaEnabled ? 'On' : 'Not set up'}</Badge>],
              // The Cloud API's limits (cloud-api application.yml: the session timeout and smartvpn.security.session-max-age).
              ['Session ends', 'After 30 minutes idle, or 12 hours'],
            ]}
          />
          <p className="mt-3 text-ink-2">{roleDescription(me.role)}</p>
          <p className="mt-3 text-ink-2">
            Lost your phone or your authenticator app? Ask an owner of your organization to reset your sign-in on the Users page. If no other owner can,
            contact Smart Axus. Nobody can reset their own sign-in or change their own role.
          </p>
        </Card>
        <ChangePassword />
      </div>
    </>
  )
}

function ChangePassword() {
  const me = useMe()
  const { refreshMe } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState<string>()
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    setDone(false)
    const problem = passwordProblem(current, next, repeat)
    if (problem) {
      setError(problem)
      return
    }
    setBusy(true)
    setError(undefined)
    try {
      await auth.changePassword(current, next)
      setCurrent('')
      setNext('')
      setRepeat('')
      setDone(true)
      await refreshMe()
    } catch (err) {
      setError(errorMessage(err, 'Could not change the password.'))
    }
    setBusy(false)
  }

  return (
    <Card title="Change password">
      <form onSubmit={onSubmit} className="flex flex-col gap-4">
        <ErrorBanner error={error} />
        {done && <Notice tone="ok">Password changed. Anywhere else you were signed in has been signed out.</Notice>}
        <UsernameField email={me.email} />
        <Field label="Current password" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        <NewPasswordFields next={next} repeat={repeat} onNext={setNext} onRepeat={setRepeat} />
        <Button kind="primary" type="submit" className="w-fit" disabled={busy}>
          {busy ? 'Saving…' : 'Change password'}
        </Button>
      </form>
    </Card>
  )
}
