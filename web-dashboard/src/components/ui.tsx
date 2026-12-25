import {
  createContext,
  use,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent,
  type ReactNode,
  type SelectHTMLAttributes,
} from 'react'
import { Check, Copy, MoreHorizontal, X } from 'lucide-react'

// The shared parts of the Smart VPN UI sample ("smart-vpn-ui 2/src/shared/ui.tsx"), on this console's behaviour: a
// button that waits for its action, dialogs that show the API's refusal, and nothing that keeps a secret.

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ')

/** A link styled as the sample's quiet text link. */
export const linkClass = 'font-medium text-primary-text hover:underline'

const BUTTON = {
  primary: 'bg-primary text-white hover:bg-primary-hover',
  secondary: 'border border-control bg-surface text-ink hover:bg-subtle',
  quiet: 'text-primary-text hover:bg-primary-soft',
  danger: 'bg-[#B4232F] text-white hover:bg-[#961c27]',
}
export type ButtonKind = keyof typeof BUTTON

/** Button styles, also for links that look like buttons. */
export function buttonClass(kind: ButtonKind = 'secondary', small = false, className?: string): string {
  return cx(
    'inline-flex shrink-0 items-center justify-center gap-2 rounded-control font-medium whitespace-nowrap transition-colors',
    small ? 'h-9 px-3' : 'h-11 px-4 md:h-10',
    BUTTON[kind],
    'disabled:cursor-not-allowed disabled:border-line disabled:bg-idle-soft disabled:text-muted',
    className,
  )
}

/**
 * A button. When onClick returns a promise, the button is disabled until it settles, so an action cannot be sent
 * twice: return the promise, never `void` it.
 */
export function Button({
  kind = 'secondary',
  small = false,
  className,
  type = 'button',
  onClick,
  disabled,
  ...props
}: Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'onClick'> & {
  kind?: ButtonKind
  small?: boolean
  onClick?: (event: MouseEvent<HTMLButtonElement>) => unknown
}) {
  const [busy, setBusy] = useState(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const handle = onClick
    ? (event: MouseEvent<HTMLButtonElement>) => {
        const result = onClick(event)
        if (result instanceof Promise) {
          setBusy(true)
          result
            .catch(() => undefined)
            .finally(() => {
              if (mounted.current) setBusy(false)
            })
        }
      }
    : undefined
  return (
    <button
      type={type}
      {...props}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      onClick={handle}
      className={buttonClass(kind, small, className)}
    />
  )
}

export function Card({ title, action, className, children }: { title?: string; action?: ReactNode; className?: string; children: ReactNode }) {
  const id = useId()
  return (
    <section aria-labelledby={title ? id : undefined} className={cx('min-w-0 rounded-card bg-surface p-5 shadow-card', className)}>
      {title && (
        <header className="mb-4 flex min-h-6 flex-wrap items-center justify-between gap-3">
          <h2 id={id} className="text-[15px] font-semibold">
            {title}
          </h2>
          {action}
        </header>
      )}
      {children}
    </section>
  )
}

/** The frame places its search box beside every page title. */
export const HeaderSearch = createContext<ReactNode>(null)

export function PageHeader({ title, description, children }: { title: string; description?: ReactNode; children?: ReactNode }) {
  const search = use(HeaderSearch)
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-3">
      <div className={search ? 'flex min-w-0 flex-1 flex-wrap items-center gap-x-5 gap-y-3 max-sm:basis-full' : 'min-w-0'}>
        <h1 className={search ? 'text-[32px] leading-10 font-medium tracking-tight' : 'text-2xl font-semibold tracking-tight'}>{title}</h1>
        {search ? <div className="flex min-w-60 flex-1">{search}</div> : description && <p className="mt-0.5 text-ink-2">{description}</p>}
      </div>
      {children && <div className="flex flex-wrap gap-3">{children}</div>}
      {search && description && <p className="-mt-1 w-full text-ink-2">{description}</p>}
    </div>
  )
}

export type Tone = 'ok' | 'info' | 'warn' | 'bad' | 'idle'
export const TONES: Record<Tone, string> = {
  ok: 'bg-ok-soft text-ok',
  info: 'bg-primary-soft text-primary-text',
  warn: 'bg-warn-soft text-warn',
  bad: 'bg-bad-soft text-bad',
  idle: 'bg-idle-soft text-idle',
}

export function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className={cx('inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium whitespace-nowrap', TONES[tone])}>
      <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
      {children}
    </span>
  )
}

/** A message in the page that a screen reader announces. */
export function Notice({ tone, className, children }: { tone: Tone; className?: string; children: ReactNode }) {
  return (
    <div role="status" className={cx('rounded-control p-3', TONES[tone], className)}>
      {children}
    </div>
  )
}

/** Why something failed, as the API said it. Announced at once. */
export function ErrorBanner({ error, className }: { error: Error | string | undefined; className?: string }) {
  if (!error) return null
  return (
    <div role="alert" className={cx('rounded-control p-3', TONES.bad, className)}>
      {typeof error === 'string' ? error : error.message}
    </div>
  )
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="divide-y divide-line">
      {items.map(([k, v]) => (
        <div key={k} className="flex min-h-11 flex-wrap items-center justify-between gap-x-4 py-1.5">
          <dt className="text-ink-2">{k}</dt>
          <dd className="min-w-0 text-right break-words">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

/** A key ID in groups of four, so two people can compare it aloud. The text stays one piece when copied. */
export function KeyId({ value }: { value: string }) {
  return (
    <span className="flex flex-wrap gap-x-2.5 gap-y-1 font-mono text-[15px] leading-6">
      {value.match(/.{1,4}/g)?.map((g, i) => (
        <span key={i}>{g}</span>
      ))}
    </span>
  )
}

const CONTROL =
  'h-11 w-full min-w-0 rounded-control border border-control bg-surface px-3 text-ink placeholder:text-muted aria-invalid:border-bad disabled:border-line disabled:bg-subtle disabled:text-ink-2 md:h-10'

export function Field({ label, help, error, className, ...props }: InputHTMLAttributes<HTMLInputElement> & { label: string; help?: string; error?: string }) {
  const id = useId()
  const note = error || help
  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1.5 block font-medium">
        {label}
      </label>
      <input id={id} {...props} aria-invalid={error ? true : undefined} aria-describedby={note ? `${id}-note` : undefined} className={CONTROL} />
      {note && (
        <p id={`${id}-note`} className={cx('mt-1.5 text-xs', error ? 'text-bad' : 'text-ink-2')}>
          {note}
        </p>
      )}
    </div>
  )
}

export function SelectField({
  label,
  hideLabel,
  children,
  className,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement> & { label: string; hideLabel?: boolean }) {
  const id = useId()
  return (
    <div className={className}>
      <label htmlFor={id} className={hideLabel ? 'sr-only' : 'mb-1.5 block font-medium'}>
        {label}
      </label>
      <select id={id} {...props} className={CONTROL}>
        {children}
      </select>
    </div>
  )
}

export function FilterInput({ label, ...props }: InputHTMLAttributes<HTMLInputElement> & { label: string }) {
  return <input type="search" aria-label={label} placeholder={label} autoComplete="off" {...props} className={cx(CONTROL, 'sm:w-60!')} />
}

export function Tabs<T extends string>({
  label,
  items,
  value,
  onChange,
}: {
  label: string
  items: { value: T; label: string; count?: number }[]
  value: T
  onChange: (v: T) => void
}) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1">
      {items.map((t) => (
        <button
          key={t.value}
          type="button"
          aria-pressed={t.value === value}
          // The name in words with its count, as a screen reader should say it: "Waiting 1".
          aria-label={t.count !== undefined ? `${t.label} ${t.count}` : undefined}
          onClick={() => onChange(t.value)}
          className={cx('h-11 rounded-control px-3.5 font-medium transition-colors md:h-10', t.value === value ? 'bg-primary-soft text-primary-text' : 'text-ink-2 hover:bg-subtle')}
        >
          {t.label}
          {t.count !== undefined && <span className="ml-1.5 font-normal">{t.count}</span>}
        </button>
      ))}
    </div>
  )
}

/**
 * Grey placeholder rows where content is coming, so the page keeps its shape instead of jumping when it arrives.
 * Screen readers hear "Loading…".
 */
export function Loading({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-4 py-4">
      <span className="sr-only">Loading…</span>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} aria-hidden="true" className="flex items-center gap-4">
          <div className="h-3 w-1/5 animate-pulse rounded-full bg-line" />
          <div className="h-3 flex-1 animate-pulse rounded-full bg-subtle" style={{ maxWidth: `${70 - (i % 3) * 12}%` }} />
          <div className="ml-auto h-3 w-14 animate-pulse rounded-full bg-subtle" />
        </div>
      ))}
    </div>
  )
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="px-4 py-14 text-center">
      <p className="text-[15px] font-semibold">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-sm text-ink-2">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

/**
 * A native <dialog>: the browser keeps the focus inside, closes it on Escape and makes the page behind it inert. As it
 * opens, the first control in its body takes the focus (the close button only when there is none); closing returns
 * the focus to where it was. `side`: a panel along the right edge. `sticky`: a click outside does not close it, for a
 * dialog whose content cannot be shown again or while an action runs.
 */
export function Modal({ title, side, sticky, onClose, children }: { title: string; side?: boolean; sticky?: boolean; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const body = useRef<HTMLDivElement>(null)
  const id = useId()
  // The latest onClose, so a dialog that renders often (a countdown) never re-opens or moves the focus.
  const close = useRef(onClose)
  useEffect(() => {
    close.current = onClose
  })
  useLayoutEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null
    if (!dialog.hasAttribute('open')) dialog.showModal()
    const first =
      body.current?.querySelector<HTMLElement>('[data-autofocus]') ??
      body.current?.querySelector<HTMLElement>('input:not([type=hidden]):not([hidden]), select, textarea, button, a[href]')
    first?.focus()
    return () => {
      dialog.close()
      opener?.focus({ preventScroll: true })
    }
  }, [])
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onCancel={(e) => {
        if (e.target !== e.currentTarget) return
        e.preventDefault()
        close.current()
      }}
      onMouseDown={(e) => {
        // A press on the dimmed page around the dialog: the dialog element itself, outside its box.
        if (sticky || e.target !== e.currentTarget) return
        const r = e.currentTarget.getBoundingClientRect()
        if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) close.current()
      }}
      className={cx(
        'bg-surface text-ink shadow-pop backdrop:bg-[#0f1b2d]/40 dark:backdrop:bg-black/60',
        side ? 'mr-0 ml-auto h-dvh max-h-none w-[460px] max-w-full overflow-y-auto' : 'm-auto w-[460px] max-w-[calc(100%-32px)] rounded-card',
      )}
    >
      <div className="flex items-center justify-between gap-3 pt-4 pr-3 pl-6">
        <h2 id={id} className="min-w-0 text-xl font-semibold break-words">
          {title}
        </h2>
        <button type="button" aria-label="Close" onClick={() => close.current()} className="grid size-11 shrink-0 place-items-center rounded-control text-ink-2 hover:bg-subtle">
          <X size={20} aria-hidden="true" />
        </button>
      </div>
      <div ref={body} className="px-6 pt-3 pb-6">
        {children}
      </div>
    </dialog>
  )
}

/**
 * Asks before an action that cannot be undone. The caller runs the action in onConfirm and closes the dialog when the
 * API agreed; when it refused, `error` says why and the dialog stays.
 */
export function Confirm({
  title,
  action,
  safe = false,
  busy = false,
  error,
  disabled = false,
  onConfirm,
  onClose,
  children,
}: {
  title: string
  action: string
  /** The confirm button in blue: for an action that gives access rather than takes it away. */
  safe?: boolean
  busy?: boolean
  error?: string
  disabled?: boolean
  onConfirm: () => void
  onClose: () => void
  children: ReactNode
}) {
  return (
    <Modal title={title} sticky={busy} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (!busy && !disabled) onConfirm()
        }}
      >
        <div className="space-y-3 text-ink-2">{children}</div>
        <ErrorBanner error={error} className="mt-4" />
        <div className="mt-6 flex justify-end gap-3">
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button kind={safe ? 'primary' : 'danger'} type="submit" disabled={busy || disabled}>
            {busy ? 'Working…' : action}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

export type MenuItem = { label: string; onSelect: () => void; danger?: boolean }

/**
 * A button that opens a short list of actions. The list is fixed to the window, so a scrolling table never cuts it
 * off; Escape, a click elsewhere or scrolling closes it, and the arrow keys move through it.
 */
export function RowMenu({ label, items, trigger, triggerClass }: { label: string; items: MenuItem[]; trigger?: ReactNode; triggerClass?: string }) {
  const [open, setOpen] = useState(false)
  const [at, setAt] = useState({ top: 0, left: 0 })
  const btn = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)
  const id = useId()

  function show() {
    const r = btn.current?.getBoundingClientRect()
    if (r) {
      const height = items.length * 44 + 12
      setAt({ left: Math.max(8, r.right - 224), top: r.bottom + height > window.innerHeight ? Math.max(8, r.top - height) : r.bottom + 4 })
    }
    setOpen(true)
  }

  useEffect(() => {
    if (!open) return
    menu.current?.querySelector<HTMLElement>('[role=menuitem]')?.focus()
    const outside = (e: Event) => {
      const target = e.target as Node
      if (!menu.current?.contains(target) && !btn.current?.contains(target)) setOpen(false)
    }
    const shut = () => setOpen(false)
    document.addEventListener('mousedown', outside)
    window.addEventListener('resize', shut)
    window.addEventListener('scroll', shut, true)
    return () => {
      document.removeEventListener('mousedown', outside)
      window.removeEventListener('resize', shut)
      window.removeEventListener('scroll', shut, true)
    }
  }, [open])

  function onKeyDown(e: ReactKeyboardEvent<HTMLDivElement>) {
    const all = [...(menu.current?.querySelectorAll<HTMLElement>('[role=menuitem]') ?? [])]
    const at = all.indexOf(document.activeElement as HTMLElement)
    if (e.key === 'Escape' || e.key === 'Tab') {
      e.preventDefault()
      e.stopPropagation()
      setOpen(false)
      btn.current?.focus()
    } else if (e.key === 'ArrowDown') {
      e.preventDefault()
      all[(at + 1) % all.length]?.focus()
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      all[(at - 1 + all.length) % all.length]?.focus()
    }
  }

  return (
    // A click in the menu is not a click on the table row around it.
    <div onClick={(e) => e.stopPropagation()} className="inline-block text-left">
      <button
        ref={btn}
        type="button"
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => (open ? setOpen(false) : show())}
        className={triggerClass ?? 'grid size-11 place-items-center rounded-control text-ink-2 hover:bg-idle-soft md:size-9'}
      >
        {trigger ?? <MoreHorizontal size={18} aria-hidden="true" />}
      </button>
      {open && (
        <div ref={menu} id={id} role="menu" aria-label={label} onKeyDown={onKeyDown} style={at} className="fixed z-50 w-56 rounded-card bg-surface p-1.5 text-ink shadow-pop">
          {items.map((m) => (
            <button
              key={m.label}
              type="button"
              role="menuitem"
              tabIndex={-1}
              onClick={() => {
                setOpen(false)
                // A dialog the item opens returns the focus here when it closes.
                btn.current?.focus()
                m.onSelect()
              }}
              className={cx('flex min-h-11 w-full items-center rounded-control px-3 text-left hover:bg-subtle focus:bg-subtle focus:outline-none', m.danger && 'text-bad')}
            >
              {m.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** Copies a value to the clipboard. `label` says what, in lower case: "Copy code". */
export function CopyButton({ value, label }: { value: string; label: string }) {
  const [state, setState] = useState<'' | 'ok' | 'no'>('')
  const timer = useRef<number>(undefined)
  useEffect(() => () => window.clearTimeout(timer.current), [])
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setState('ok')
    } catch {
      setState('no')
    }
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setState(''), 2000)
  }
  return (
    <button
      type="button"
      onClick={copy}
      aria-label={`Copy ${label}`}
      className="inline-flex h-9 shrink-0 items-center gap-1.5 rounded-control px-2 text-xs font-medium text-primary-text hover:bg-primary-soft"
    >
      {state === 'ok' ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
      <span aria-live="polite">{state === 'ok' ? 'Copied' : state === 'no' ? 'Copy failed: select the text' : 'Copy'}</span>
    </button>
  )
}
