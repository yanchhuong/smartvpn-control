import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router'
import { Bell, FileText, KeyRound, LayoutDashboard, Link2, LogOut, Menu, MonitorSmartphone, Moon, Server, Sun, UserRound, UsersRound, type LucideIcon } from 'lucide-react'
import { useAuth, useMe } from '../auth/AuthContext'
import { useDevices } from '../lib/consoleData'
import { can, roleLabel, type Permission } from '../permissions/can'
import { Search, type Hit } from './Search'
import { HeaderSearch, Modal, RowMenu, cx } from './ui'

/** The Smart VPN mark, from the UI sample. */
export function Logo({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 30 30" aria-hidden="true" className="shrink-0">
      <rect width="30" height="30" rx="9" fill="#1F6FEB" />
      <path d="M7 21v-4a8 8 0 0 1 16 0v4M12 21v-4a3 3 0 0 1 6 0v4" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  )
}

const THEME_KEY = 'theme'

/**
 * Light or dark: the choice made with the theme button, kept in localStorage (the only thing this console keeps
 * there; it is not a secret), else the system's.
 */
export function preferDark(): boolean {
  try {
    const stored = window.localStorage.getItem(THEME_KEY)
    if (stored === 'dark' || stored === 'light') return stored === 'dark'
  } catch {
    // Storage may be blocked: use the system's choice.
  }
  return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches
}

export function applyTheme(dark: boolean) {
  document.documentElement.classList.toggle('dark', dark)
}

export function ThemeButton({ className }: { className?: string }) {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'))
  function flip() {
    const next = !dark
    applyTheme(next)
    setDark(next)
    try {
      window.localStorage.setItem(THEME_KEY, next ? 'dark' : 'light')
    } catch {
      // Storage may be blocked: the theme then lasts until the page is reloaded.
    }
  }
  return (
    <button
      type="button"
      aria-label={dark ? 'Use light theme' : 'Use dark theme'}
      onClick={flip}
      className={cx('grid size-11 shrink-0 place-items-center rounded-control bg-surface text-ink-2 hover:text-ink dark:shadow-card', className)}
    >
      {dark ? <Sun size={18} aria-hidden="true" /> : <Moon size={18} aria-hidden="true" />}
    </button>
  )
}

interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  /** Shown only to a role with this permission. Hiding is for clarity; the API is what refuses. */
  needs?: Permission
  count?: number
}

function Count({ n }: { n?: number }) {
  if (!n) return null
  return (
    <span aria-hidden="true" className="h-5 min-w-5 rounded-full bg-warn-soft px-1.5 text-center text-xs leading-5 font-semibold text-warn">
      {n}
    </span>
  )
}

const ACTIVE = 'bg-gradient-to-r from-[#7ce9c9] to-[#86dcf4] text-[#0f1b2d]'

/**
 * The signed-in Cloud console ("smart-vpn-ui 2/src/cloud/Frame.tsx"): the product and role on the left, the menu in a
 * pill at the top, the waiting devices, theme and account on the right, and a search beside each page title.
 */
export function Frame() {
  const me = useMe()
  const { logout } = useAuth()
  const devices = useDevices()
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [menu, setMenu] = useState(false)
  const main = useRef<HTMLElement>(null)

  useEffect(() => {
    window.scrollTo(0, 0)
  }, [pathname])

  const all = devices.data ?? []
  const waiting = all.filter((d) => d.status === 'PENDING').length
  const items: NavItem[] = [
    { to: '/', label: 'Overview', icon: LayoutDashboard },
    { to: '/devices', label: 'Devices', icon: MonitorSmartphone, count: waiting },
    { to: '/servers', label: 'Servers', icon: Server },
    { to: '/enrollment-codes', label: 'Codes', icon: KeyRound },
    { to: '/connections', label: 'Connections', icon: Link2 },
    { to: '/users', label: 'Users', icon: UsersRound, needs: 'console-users:read' },
    { to: '/audit-log', label: 'Audit log', icon: FileText, needs: 'audit:read' },
  ]
  const nav = items.filter((item) => !item.needs || can(me, item.needs))
  const role = roleLabel(me.role)
  const hits = (t: string): Hit[] =>
    all
      .filter((d) => `${d.name} ${d.identityKeyId}`.toLowerCase().includes(t))
      .map((d) => ({ key: d.id, kind: 'Device', text: d.name, note: d.identityKeyId.slice(0, 12) + '…', to: `/devices?open=${d.id}` }))
  const initials = me.email.replace(/[^a-z0-9]/gi, '').slice(0, 2).toUpperCase()

  return (
    <div className="min-h-dvh">
      <div className="mx-auto flex max-w-[1440px] flex-col gap-5 px-4 pt-4 pb-24 md:px-6 md:pt-5">
        <button
          type="button"
          onClick={() => main.current?.focus()}
          className="fixed top-2 left-2 z-50 -translate-y-20 rounded-control bg-primary px-4 py-3 text-white focus:translate-y-0"
        >
          Skip to content
        </button>
        <header className="flex items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              aria-label="Open menu"
              onClick={() => setMenu(true)}
              className="grid size-11 shrink-0 place-items-center rounded-control bg-surface text-ink-2 shadow-card lg:hidden"
            >
              <Menu size={20} aria-hidden="true" />
            </button>
            <Logo size={34} />
            <div className="min-w-0 lg:max-xl:sr-only">
              <p className="truncate text-base leading-5 font-semibold tracking-tight">Smart Axus Cloud</p>
              <p className="truncate text-xs text-ink-2">{role}</p>
            </div>
          </div>
          <nav aria-label="Main" className="flex rounded-[14px] bg-surface p-1 shadow-card max-lg:hidden">
            {nav.map((n) => (
              <NavLink
                key={n.to}
                to={n.to}
                end={n.to === '/'}
                aria-label={n.count ? `${n.label}, ${n.count} waiting` : undefined}
                className={({ isActive }) => cx('flex h-10 items-center gap-1.5 rounded-control px-3 font-medium whitespace-nowrap xl:px-3.5', isActive ? ACTIVE : 'text-ink-2 hover:text-ink')}
              >
                {n.label}
                <Count n={n.count} />
              </NavLink>
            ))}
          </nav>
          <div className="flex shrink-0 items-center gap-2">
            <ThemeButton className="shadow-card max-sm:hidden" />
            <Link
              to="/?focus=attention"
              aria-label={waiting ? `Needs attention: ${waiting} waiting for approval` : 'Needs attention: nothing waiting'}
              className="relative grid size-11 place-items-center rounded-control bg-surface text-ink-2 shadow-card hover:text-ink"
            >
              <Bell size={18} aria-hidden="true" />
              {waiting > 0 && (
                <span aria-hidden="true" className="absolute top-1 right-1 h-4 min-w-4 rounded-full bg-[#B4232F] px-1 text-center text-[11px] leading-4 font-semibold text-white">
                  {waiting}
                </span>
              )}
            </Link>
            <RowMenu
              label={`Account, ${me.email}`}
              triggerClass="flex h-11 items-center gap-2.5 rounded-control bg-surface px-1.5 shadow-card xl:pr-3.5"
              trigger={
                <>
                  <span aria-hidden="true" className="grid size-8 place-items-center rounded-lg bg-primary-soft text-xs font-semibold text-primary-text">
                    {initials}
                  </span>
                  <span className="max-w-48 truncate font-medium text-ink max-xl:sr-only">{me.email}</span>
                </>
              }
              items={[
                { label: 'My account', onSelect: () => navigate('/account') },
                { label: 'Sign out', onSelect: () => void logout() },
              ]}
            />
          </div>
        </header>
        <HeaderSearch value={<Search label="Search device or key ID" find={hits} />}>
          <main ref={main} tabIndex={-1} className="flex flex-col gap-5 outline-none">
            <Outlet />
          </main>
        </HeaderSearch>
      </div>
      {menu && (
        <Modal side title="Smart Axus Cloud" onClose={() => setMenu(false)}>
          <p className="mb-4 text-ink-2">
            {me.email}, {role.toLowerCase()}
          </p>
          <nav aria-label="Main" className="flex flex-col gap-1">
            {[...nav, { to: '/account', label: 'My account', icon: UserRound }].map((n: NavItem) => (
              <NavLink
                key={n.to}
                to={n.to}
                end={n.to === '/'}
                aria-label={n.count ? `${n.label}, ${n.count} waiting` : undefined}
                onClick={() => setMenu(false)}
                className={({ isActive }) => cx('flex h-11 items-center gap-3 rounded-control px-3 font-medium', isActive ? ACTIVE : 'text-ink-2 hover:bg-subtle')}
              >
                <n.icon size={18} strokeWidth={1.75} aria-hidden="true" />
                {n.label}
                <span className="ml-auto">
                  <Count n={n.count} />
                </span>
              </NavLink>
            ))}
          </nav>
          <button type="button" onClick={() => void logout()} className="mt-4 flex h-11 w-full items-center gap-3 rounded-control px-3 font-medium text-ink-2 hover:bg-subtle">
            <LogOut size={18} strokeWidth={1.75} aria-hidden="true" />
            Sign out
          </button>
        </Modal>
      )}
    </div>
  )
}

/** The page around sign-in and first-sign-in setup: the product name, the theme, and one card. No menu. */
export function AuthShell({ title, step, description, children }: { title: string; step?: string; description?: ReactNode; children: ReactNode }) {
  return (
    <div className="grid min-h-dvh place-items-center px-4 py-10">
      <div className="w-full max-w-105">
        <div className="mb-5 flex items-center gap-3 text-base font-semibold">
          <Logo size={36} />
          <span className="flex-1">Smart Axus Cloud</span>
          <ThemeButton className="shadow-card" />
        </div>
        <main className="rounded-card bg-surface p-6 shadow-card sm:p-8">
          {step && <p className="mb-1 text-xs font-medium text-ink-2">{step}</p>}
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {description && <p className="mt-1 text-ink-2">{description}</p>}
          <div className="mt-6">{children}</div>
        </main>
      </div>
    </div>
  )
}
