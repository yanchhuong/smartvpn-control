import { useState, type FormEvent } from 'react'
import { UserPlus } from 'lucide-react'
import { consoleUsers as usersApi, errorMessage } from '../api/client'
import type { ConsoleUser, ConsoleUserWithPassword, Role } from '../api/types'
import { useMe } from '../auth/AuthContext'
import { DataTable } from '../components/DataTable'
import { Badge, Button, Card, Confirm, CopyButton, Empty, ErrorBanner, Field, Loading, Modal, Notice, PageHeader, RowMenu, cx, type Tone } from '../components/ui'
import { dateTime } from '../lib/format'
import { useApi } from '../lib/useApi'
import { useParam } from '../lib/useParam'
import { ROLES, can, roleDescription, roleLabel } from '../permissions/can'

type Ask = { kind: 'role' | 'disable' | 'enable' | 'reset'; user: ConsoleUser }

/** Where a user stands: signed-in use, first sign-in still to do, or no access. */
function standing(u: ConsoleUser): [string, Tone] {
  if (!u.enabled) return ['Disabled', 'bad']
  if (u.mustChangePassword || !u.mfaEnabled) return ['Waiting for first sign-in', 'warn']
  return ['Active', 'ok']
}

/**
 * The organization's console users and their roles (D-SVPN-020). Owners add users, change roles, disable and enable
 * them and reset their sign-in; administrators and auditors only read the list. Nobody acts on their own row: the API
 * refuses it too.
 */
export function UsersPage() {
  const me = useMe()
  const manage = can(me, 'console-users:manage')
  const { data, error, loading, reload } = useApi(usersApi.list)
  // "?new=1" opens the panel. Only that flag is in the address, never a password.
  const [adding, setAdding] = useParam('new')
  const [ask, setAsk] = useState<Ask>()
  const [shown, setShown] = useState<{ title: string; result: ConsoleUserWithPassword }>()

  const emails = new Map((data ?? []).map((u) => [u.id, u.email]))
  const addedBy = (u: ConsoleUser) => (!u.createdBy ? 'Smart Axus' : u.createdBy === me.id ? 'you' : (emails.get(u.createdBy) ?? 'another user'))

  return (
    <>
      <PageHeader title="Users" description="The people who can sign in to this console. A person’s role decides what they can see and change.">
        {manage && (
          <Button kind="primary" onClick={() => setAdding('1')}>
            <UserPlus size={18} aria-hidden="true" />
            Add user
          </Button>
        )}
      </PageHeader>
      <ErrorBanner error={error} />
      <Card>
        {!data && loading ? (
          <Loading />
        ) : (
          <DataTable
            label="Console users"
            noun="users"
            rows={data ?? []}
            getId={(u) => u.id}
            empty={<Empty title="No console users">Nobody can sign in to this organization yet.</Empty>}
            columns={[
              {
                key: 'email',
                label: 'User',
                sort: (u) => u.email,
                render: (u) => (
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="font-medium break-all">{u.email}</span>
                    {u.id === me.id && <Badge tone="info">You</Badge>}
                  </span>
                ),
              },
              { key: 'role', label: 'Role', sort: (u) => ROLES.indexOf(u.role), render: (u) => roleLabel(u.role) },
              { key: 'status', label: 'Status', sort: (u) => standing(u)[0], render: (u) => <Badge tone={standing(u)[1]}>{standing(u)[0]}</Badge> },
              { key: 'mfa', label: 'Two-step sign-in', wide: true, render: (u) => (u.mfaEnabled ? 'On' : 'Not set up') },
              {
                key: 'added',
                label: 'Added',
                wide: true,
                sort: (u) => u.createdAt,
                render: (u) => (
                  <span>
                    {dateTime(u.createdAt)}
                    <span className="block text-xs text-ink-2">by {addedBy(u)}</span>
                  </span>
                ),
              },
              ...(manage
                ? [
                    {
                      key: 'act',
                      label: '',
                      right: true,
                      render: (u: ConsoleUser) =>
                        u.id === me.id ? (
                          <span className="text-xs text-ink-2">Your account</span>
                        ) : (
                          <RowMenu
                            label={`Actions for ${u.email}`}
                            items={[
                              { label: 'Change role', onSelect: () => setAsk({ kind: 'role', user: u }) },
                              { label: 'Reset sign-in', danger: true, onSelect: () => setAsk({ kind: 'reset', user: u }) },
                              u.enabled
                                ? { label: 'Disable', danger: true, onSelect: () => setAsk({ kind: 'disable', user: u }) }
                                : { label: 'Enable', onSelect: () => setAsk({ kind: 'enable', user: u }) },
                            ]}
                          />
                        ),
                    },
                  ]
                : []),
            ]}
          />
        )}
      </Card>

      <Card title="Roles">
        <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
          {ROLES.map((role) => (
            <div key={role}>
              <dt className="font-medium">{roleLabel(role)}</dt>
              <dd className="text-ink-2">{roleDescription(role)}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-4 text-xs text-ink-2">
          Every role sees only this organization. An organization always keeps at least one owner, and nobody can change their own role, disable themselves or
          reset their own sign-in here.
        </p>
      </Card>

      {adding && manage && (
        <AddUser
          onAdded={(result) => {
            setAdding('')
            setShown({ title: 'User added', result })
            reload()
          }}
          onClose={() => setAdding('')}
        />
      )}
      {ask && (
        <AskFirst
          ask={ask}
          onDone={(result) => {
            setAsk(undefined)
            if (result) setShown({ title: 'Sign-in reset', result })
            reload()
          }}
          onClose={() => setAsk(undefined)}
        />
      )}
      {shown && <ShowPasswordOnce title={shown.title} result={shown.result} onClose={() => setShown(undefined)} />}
    </>
  )
}

/** Picks one role, with what each may do next to it. */
function RolePicker({ value, onChange, exclude }: { value: Role | undefined; onChange: (role: Role) => void; exclude?: Role }) {
  return (
    <fieldset>
      <legend className="mb-1.5 font-medium">Role</legend>
      <div className="flex flex-col gap-2">
        {ROLES.filter((r) => r !== exclude).map((role) => (
          <label key={role} className={cx('flex cursor-pointer gap-3 rounded-control border p-3', value === role ? 'border-primary bg-primary-soft' : 'border-line')}>
            <input type="radio" name="role" value={role} checked={value === role} onChange={() => onChange(role)} className="mt-1 shrink-0 self-start" />
            <span>
              <span className="block font-medium">{roleLabel(role)}</span>
              <span className="block text-ink-2">{roleDescription(role)}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}

function AddUser({ onAdded, onClose }: { onAdded: (result: ConsoleUserWithPassword) => void; onClose: () => void }) {
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<Role>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    if (!role) {
      setError('Choose a role.')
      return
    }
    setBusy(true)
    setError(undefined)
    try {
      onAdded(await usersApi.create(email.trim(), role))
    } catch (err) {
      setError(errorMessage(err, 'Could not add the user.'))
      setBusy(false)
    }
  }

  return (
    <Modal side title="Add user" sticky={busy} onClose={onClose}>
      <form className="flex flex-col gap-5" onSubmit={onSubmit}>
        <p className="text-ink-2">
          You get a temporary password to give to the person. At their first sign-in they choose their own password and set up an authenticator app.
        </p>
        <ErrorBanner error={error} />
        <Field label="Email" type="email" required maxLength={254} autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
        <RolePicker value={role} onChange={setRole} />
        {role === 'OWNER' && <Notice tone="warn">An owner can add, change, disable and reset every other user, including you.</Notice>}
        <div className="flex gap-3">
          <Button kind="primary" type="submit" className="flex-1" disabled={busy}>
            {busy ? 'Adding…' : 'Add user'}
          </Button>
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  )
}

/** The confirmation for a change to someone else's account. A reset answers with the new temporary password. */
function AskFirst({ ask, onDone, onClose }: { ask: Ask; onDone: (result?: ConsoleUserWithPassword) => void; onClose: () => void }) {
  const { kind, user } = ask
  const [role, setRole] = useState<Role>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function run() {
    setBusy(true)
    setError(undefined)
    try {
      if (kind === 'role' && role) await usersApi.changeRole(user.id, role)
      if (kind === 'disable') await usersApi.disable(user.id)
      if (kind === 'enable') await usersApi.enable(user.id)
      onDone(kind === 'reset' ? await usersApi.resetSignIn(user.id) : undefined)
    } catch (e) {
      setError(errorMessage(e, 'The change was not made.'))
      setBusy(false)
    }
  }

  const common = { busy, error, onConfirm: () => void run(), onClose }
  switch (kind) {
    case 'role':
      return (
        <Confirm title={`Change the role of ${user.email}?`} action="Change role" safe disabled={!role} {...common}>
          <p>
            Now: <span className="font-medium text-ink">{roleLabel(user.role)}</span>. They are signed out at once and sign in again with the new role.
          </p>
          <RolePicker value={role} onChange={setRole} exclude={user.role} />
          {role === 'OWNER' && <Notice tone="warn">An owner can add, change, disable and reset every other user, including you.</Notice>}
        </Confirm>
      )
    case 'disable':
      return (
        <Confirm title={`Disable ${user.email}?`} action="Disable" {...common}>
          <p>They are signed out at once and cannot sign in until an owner enables them again. Nothing they did is removed from the audit log.</p>
        </Confirm>
      )
    case 'enable':
      return (
        <Confirm title={`Enable ${user.email}?`} action="Enable" safe {...common}>
          <p>They can sign in again with their password and authenticator app, as a {roleLabel(user.role).toLowerCase()}.</p>
        </Confirm>
      )
    case 'reset':
      return (
        <Confirm title={`Reset the sign-in of ${user.email}?`} action="Reset sign-in" {...common}>
          <p>
            They are signed out everywhere and get a new temporary password. Their password and authenticator app stop working, and they set both up again
            at their next sign-in.
          </p>
          <Notice tone="warn">Whoever holds the temporary password can take over this account. Check that the request really comes from this person.</Notice>
        </Confirm>
      )
  }
}

/**
 * The temporary password, shown once. It lives only in this panel's memory: closing the panel forgets it, and it is never
 * written to storage, the address bar or the console.
 */
function ShowPasswordOnce({ title, result, onClose }: { title: string; result: ConsoleUserWithPassword; onClose: () => void }) {
  return (
    // A click beside the panel must not lose a password that cannot be shown again: only Done, Close or Escape close it.
    <Modal side sticky title={title} onClose={onClose}>
      <div className="flex flex-col gap-5">
        <p className="text-ink-2">
          Temporary password for <span className="font-medium break-all text-ink">{result.user.email}</span>, {roleLabel(result.user.role).toLowerCase()}:
        </p>
        <div className="rounded-card bg-focal p-5 text-focal-text">
          <p data-testid="temporary-password" className="font-mono text-[22px] leading-8 font-medium tracking-wide break-all select-all">
            {result.temporaryPassword}
          </p>
        </div>
        <div>
          <CopyButton value={result.temporaryPassword} label="temporary password" />
        </div>
        <Notice tone="warn">Copy it now. It is shown only now and cannot be shown again after you close this panel.</Notice>
        <ol className="list-decimal space-y-1.5 pl-5 text-ink-2">
          <li>Give it to the person over a channel you trust, not in the same message as the console’s address if you can avoid it.</li>
          <li>They sign in with their email and this password.</li>
          <li>They choose their own password, then set up an authenticator app.</li>
        </ol>
        <Button kind="primary" onClick={onClose}>
          Done
        </Button>
      </div>
    </Modal>
  )
}
