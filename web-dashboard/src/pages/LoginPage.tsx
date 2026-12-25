import { useState, type FormEvent } from 'react'
import { ApiError, errorMessage } from '../api/client'
import { useAuth } from '../auth/AuthContext'
import { CodeField } from '../components/CodeField'
import { AuthShell } from '../components/Frame'
import { UsernameField } from '../components/NewPasswordFields'
import { Button, ErrorBanner, Field, Notice } from '../components/ui'

/**
 * Sign-in (D-SVPN-015): email and password, then, when the API asks for it, the authenticator code on a second step.
 * The password stays in this component's memory for that second request only. There is no sign-up.
 */
export function LoginPage({ sessionEnded = false }: { sessionEnded?: boolean }) {
  const { login } = useAuth()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  // After a correct password, a user with two-step sign-in is asked for the code.
  const [askCode, setAskCode] = useState(false)
  const [code, setCode] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    setBusy(true)
    setError(undefined)
    try {
      await login(email, password, askCode ? code : undefined)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'mfa_required') {
        setAskCode(true)
      } else {
        setError(errorMessage(err, 'Sign-in failed.'))
        setCode('')
      }
      setBusy(false)
    }
  }

  function startOver() {
    setAskCode(false)
    setPassword('')
    setCode('')
    setError(undefined)
  }

  return (
    <AuthShell
      title={askCode ? 'Enter your code' : 'Sign in'}
      description={askCode ? 'Open your authenticator app and find Smart VPN.' : 'Use the account Smart Axus created for you.'}
    >
      <div className="flex flex-col gap-4">
        {sessionEnded && !error && !askCode && <Notice tone="warn">Your session ended. Sign in again.</Notice>}
        <ErrorBanner error={error} />
        <form onSubmit={onSubmit} className="flex flex-col gap-4">
          {askCode ? (
            <>
              {/* For a password manager: which account this code is for. */}
              <UsernameField email={email} />
              <CodeField value={code} onChange={setCode} autoFocus />
            </>
          ) : (
            <>
              <Field label="Email" type="email" autoComplete="username" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} />
              <Field label="Password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </>
          )}
          <Button kind="primary" type="submit" disabled={busy || (askCode && code.length !== 6)}>
            {busy ? 'Signing in…' : 'Sign in'}
          </Button>
          {askCode && (
            <Button kind="quiet" onClick={startOver} disabled={busy}>
              Use another account
            </Button>
          )}
        </form>
      </div>
      <p className="mt-6 text-center text-xs text-ink-2">Accounts are created by Smart Axus. Ask your administrator if you need one.</p>
    </AuthShell>
  )
}
