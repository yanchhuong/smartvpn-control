import { Link, Navigate, Route, Routes } from 'react-router'
import { useAuth } from './auth/AuthContext'
import { AuthShell, Frame } from './components/Frame'
import { Empty, Loading, linkClass } from './components/ui'
import { DevicesProvider } from './lib/consoleData'
import { AccountPage } from './pages/AccountPage'
import { AuditPage } from './pages/AuditPage'
import { ConnectionsPage } from './pages/ConnectionsPage'
import { DevicesPage } from './pages/DevicesPage'
import { EnrollmentCodesPage } from './pages/EnrollmentCodesPage'
import { LoginPage } from './pages/LoginPage'
import { OverviewPage } from './pages/OverviewPage'
import { ServersPage } from './pages/ServersPage'
import { SetupPage } from './pages/SetupPage'
import { UsersPage } from './pages/UsersPage'
import { can } from './permissions/can'

/**
 * Signed out: the sign-in page. Signed in but not set up (temporary password, no two-step sign-in): the setup, and
 * nothing else, as the API allows nothing else. Otherwise the console.
 */
export function App() {
  const { state } = useAuth()
  if (state.status === 'loading') {
    return (
      <AuthShell title="Smart Axus Cloud console">
        <Loading rows={3} />
      </AuthShell>
    )
  }
  if (state.status === 'signedOut') return <LoginPage sessionEnded={state.ended} />
  const me = state.me
  if (me.setupRequired.length > 0) return <SetupPage />
  return (
    <Routes>
      <Route
        element={
          <DevicesProvider>
            <Frame />
          </DevicesProvider>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="devices" element={<DevicesPage />} />
        <Route path="servers" element={<ServersPage />} />
        <Route path="enrollment-codes" element={<EnrollmentCodesPage />} />
        <Route path="connections" element={<ConnectionsPage />} />
        <Route path="users" element={can(me, 'console-users:read') ? <UsersPage /> : <Navigate to="/" replace />} />
        <Route path="audit-log" element={can(me, 'audit:read') ? <AuditPage /> : <Navigate to="/" replace />} />
        <Route path="account" element={<AccountPage />} />
        <Route
          path="*"
          element={
            <Empty
              title="Page not available"
              action={
                <Link to="/" className={linkClass}>
                  Go to the overview
                </Link>
              }
            >
              It does not exist, or your role cannot open it.
            </Empty>
          }
        />
      </Route>
    </Routes>
  )
}
