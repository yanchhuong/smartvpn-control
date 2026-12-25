import { useEffect, useId, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { Search as SearchIcon } from 'lucide-react'

export type Hit = { key: string; kind: string; text: string; note: string; to: string }

/**
 * The search beside each page title ("smart-vpn-ui 2/src/shared/Search.tsx"). Ctrl+K or ⌘K jumps to it; the arrow keys
 * and Enter pick a result. It searches what the console has already loaded and sends nothing anywhere.
 */
export function Search({ label, find }: { label: string; find: (q: string) => Hit[] }) {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(false)
  const [pick, setPick] = useState(0)
  const input = useRef<HTMLInputElement>(null)
  const id = useId()
  const go = useNavigate()

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        input.current?.focus()
      }
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [])

  const t = q.trim().toLowerCase()
  const hits = t ? find(t).slice(0, 8) : []
  function choose(i: number) {
    const hit = hits[i]
    if (!hit) return
    go(hit.to)
    setQ('')
    setOpen(false)
    input.current?.blur()
  }

  return (
    <div className="relative min-w-0 flex-1 md:max-w-105" onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setOpen(false)}>
      <SearchIcon size={18} aria-hidden="true" className="pointer-events-none absolute top-3 left-3.5 text-ink-2" />
      <input
        ref={input}
        type="search"
        role="combobox"
        aria-label={label}
        aria-autocomplete="list"
        aria-expanded={open && !!t}
        aria-controls={`${id}-hits`}
        aria-activedescendant={open && hits[pick] ? `${id}-hit${pick}` : undefined}
        placeholder={label}
        autoComplete="off"
        value={q}
        onFocus={() => setOpen(true)}
        onChange={(e) => {
          setQ(e.target.value)
          setPick(0)
          setOpen(true)
        }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault()
            setPick(Math.min(pick + 1, hits.length - 1))
          } else if (e.key === 'ArrowUp') {
            e.preventDefault()
            setPick(Math.max(0, pick - 1))
          } else if (e.key === 'Enter') {
            choose(pick)
          } else if (e.key === 'Escape') {
            setQ('')
            setOpen(false)
          }
        }}
        className="h-11 w-full truncate rounded-control bg-surface pr-3 pl-10 placeholder:text-ink-2 dark:shadow-card"
      />
      {open && t && (
        <div id={`${id}-hits`} role="listbox" aria-label="Results" className="absolute inset-x-0 top-13 z-30 rounded-card bg-surface p-1.5 shadow-pop">
          {hits.map((h, i) => (
            <button
              key={h.key}
              id={`${id}-hit${i}`}
              type="button"
              role="option"
              aria-selected={i === pick}
              tabIndex={-1}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => choose(i)}
              onMouseEnter={() => setPick(i)}
              className={`flex min-h-11 w-full items-center gap-3 rounded-control px-3 text-left ${i === pick ? 'bg-subtle' : ''}`}
            >
              <span className="w-12 shrink-0 text-xs text-ink-2">{h.kind}</span>
              <span className="truncate font-medium">{h.text}</span>
              <span className="ml-auto truncate text-xs text-ink-2">{h.note}</span>
            </button>
          ))}
          {!hits.length && <p className="p-3 text-ink-2">Nothing matches “{q.trim()}”.</p>}
        </div>
      )}
    </div>
  )
}
