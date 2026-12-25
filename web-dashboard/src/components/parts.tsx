import { useId, type ReactNode } from 'react'
import { Link } from 'react-router'
import type { LucideIcon } from 'lucide-react'
import { cx } from './ui'

// The Overview's parts, from the UI sample ("smart-vpn-ui 2/src/cloud/parts.tsx" and shared/ui.tsx). Each draws only
// numbers the Cloud API gives.

/** Card title with a small dark icon tile. */
export function ChipTitle({ icon: Icon, children }: { icon: LucideIcon; children: ReactNode }) {
  return (
    <h2 className="flex items-center gap-2.5 text-[17px] font-medium tracking-tight">
      <span className="grid size-7 shrink-0 place-items-center rounded-lg bg-[#10151d] text-white dark:bg-white/90 dark:text-[#10151d]">
        <Icon size={15} aria-hidden="true" />
      </span>
      {children}
    </h2>
  )
}

export function Panel({ icon, title, action, className, children }: { icon: LucideIcon; title: string; action?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <section aria-label={title} className={cx('flex min-w-0 flex-col rounded-card bg-surface p-5 shadow-card', className)}>
      <header className="mb-4 flex min-h-9 flex-wrap items-center justify-between gap-3">
        <ChipTitle icon={icon}>{title}</ChipTitle>
        {action}
      </header>
      {children}
    </section>
  )
}

/** A count per day, oldest first. */
export function MiniBars({ values, label }: { values: number[]; label: string }) {
  const top = Math.max(1, ...values)
  return (
    <div role="img" aria-label={label} className="flex h-16 items-end gap-[3px]">
      {values.map((v, i) => (
        <i key={i} className="w-1.5 rounded-full bg-gradient-to-t from-data-1 to-[#5fd9d0]" style={{ height: `${Math.max(6, (v / top) * 100)}%`, opacity: v ? 1 : 0.25 }} />
      ))}
    </div>
  )
}

/** Half-circle gauge, for a share of something: a value with a real maximum. */
export function Gauge({ value, label }: { value: number; label: string }) {
  const id = useId()
  const at = (p: number, r: number) => {
    const a = Math.PI * (1 - p / 100)
    return [100 + r * Math.cos(a), 96 - r * Math.sin(a)] as const
  }
  const [x, y] = at(value, 82)
  const [nx, ny] = at(value, 46)
  return (
    <svg viewBox="0 0 200 104" role="img" aria-label={label} className="w-full max-w-44">
      <defs>
        <linearGradient id={id}>
          <stop stopColor="#5fd9d0" />
          <stop offset="1" stopColor="var(--data-1)" />
        </linearGradient>
      </defs>
      <path d="M18 96A82 82 0 0 1 182 96" fill="none" stroke="var(--line)" strokeWidth="13" strokeLinecap="round" />
      {value > 0 && <path d={`M18 96A82 82 0 0 1 ${x} ${y}`} fill="none" stroke={`url(#${id})`} strokeWidth="13" strokeLinecap="round" />}
      {Array.from({ length: 21 }, (_, i) => {
        const [a, b] = at(i * 5, 64)
        const [c, d] = at(i * 5, i % 5 ? 60 : 56)
        return <path key={i} d={`M${a} ${b}L${c} ${d}`} stroke="var(--control)" strokeWidth="1" />
      })}
      <path d={`M100 96L${nx} ${ny}`} stroke="var(--text)" strokeWidth="4" strokeLinecap="round" />
      <circle cx="100" cy="96" r="6" fill="var(--text)" />
      <circle cx={x} cy={y} r="8" fill="var(--surface)" stroke="var(--data-1)" strokeWidth="4" />
    </svg>
  )
}

/** Steps finished out of three: enrolled, approved, allowed to connect. */
export function Steps({ done, text }: { done: number; text: string }) {
  return (
    <div>
      <div aria-hidden="true" className="mb-1 flex gap-1">
        {[1, 2, 3].map((i) => (
          <i key={i} className={cx('h-2 w-6 rounded-full', i <= done ? 'bg-data-1' : 'bg-line')} />
        ))}
      </div>
      <span className="text-xs text-ink-2">{text}</span>
    </div>
  )
}

/** One large number, with the parts it is made of; each part links to the list it counts. */
export function Breakdown({ value, note, parts }: { value: number; note: string; parts: { label: string; n: number; color: string; to: string }[] }) {
  return (
    <>
      <p className="text-5xl font-semibold tracking-tighter">{value}</p>
      <p className="mt-1 mb-6 text-ink-2">{note}</p>
      <div aria-hidden="true" className="mt-auto mb-4 flex h-3 gap-[3px]">
        {value === 0 ? <i className="flex-1 rounded bg-line" /> : parts.map((p) => p.n > 0 && <i key={p.label} className={cx('min-w-1 rounded', p.color)} style={{ flex: p.n }} />)}
      </div>
      <div className="-mx-2">
        {parts.map((p) => (
          <Link key={p.label} to={p.to} className="flex h-9 items-center gap-2 rounded-control px-2 hover:bg-subtle">
            <i aria-hidden="true" className={cx('size-2.5 rounded-[3px]', p.color)} />
            <span className="flex-1 text-ink-2">{p.label}</span>
            <b className="font-medium">{p.n}</b>
          </Link>
        ))}
      </div>
    </>
  )
}
