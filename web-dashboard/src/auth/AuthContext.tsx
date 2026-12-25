import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { ApiError, UNAUTHORIZED_EVENT, auth } from '../api/client'
import type { Me } from '../api/types'

type AuthState =
  | { status: 'loading' }
  /** `ended`: the user was signed in and the API ended the session (idle, too old, or signed out elsewhere). */
  | { status: 'signedOut'; ended: boolean }
  | { status: 'signedIn'; me: Me }

interface AuthContextValue {
  state: AuthState
  /**
   * Signs in. A user with two-step sign-in also sends the code: without one the API answers
   * `mfa_required` (an ApiError), and no session starts.
   */
  login: (email: string, password: string, code?: string) => Promise<void>
  logout: () => Promise<void>
  /** Replaces the signed-in user, after the API answered it anew (two-step sign-in set up). */
  updateMe: (me: Me) => void
  /** Asks the API again who is signed in (after the password was changed). */
  refreshMe: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: 'loading' })

  useEffect(() => {
    let cancelled = false
    auth
      .me()
      .then((me) => !cancelled && setState({ status: 'signedIn', me }))
      .catch(() => !cancelled && setState({ status: 'signedOut', ended: false }))
    const onUnauthorized = () => setState((s) => (s.status === 'signedIn' ? { status: 'signedOut', ended: true } : s))
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    return () => {
      cancelled = true
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    }
  }, [])

  const login = useCallback(async (email: string, password: string, code?: string) => {
    const me = await auth.login(email, password, code)
    setState({ status: 'signedIn', me })
  }, [])

  const updateMe = useCallback((me: Me) => setState({ status: 'signedIn', me }), [])

  const refreshMe = useCallback(async () => {
    try {
      const me = await auth.me()
      setState({ status: 'signedIn', me })
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setState({ status: 'signedOut', ended: true })
      else throw e
    }
  }, [])

  const logout = useCallback(async () => {
    try {
      await auth.logout()
    } catch (e) {
      // Signed out here either way; a session the API could not end runs out by itself.
      if (!(e instanceof ApiError)) throw e
    }
    setState({ status: 'signedOut', ended: false })
  }, [])

  const value = useMemo(() => ({ state, login, logout, updateMe, refreshMe }), [state, login, logout, updateMe, refreshMe])
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}

/** The signed-in user. Only for pages shown to a signed-in user. */
export function useMe(): Me {
  const { state } = useAuth()
  if (state.status !== 'signedIn') throw new Error('useMe needs a signed-in user')
  return state.me
}
