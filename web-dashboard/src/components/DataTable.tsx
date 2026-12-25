import { useState, type ReactNode } from 'react'
import { ArrowDown, ArrowUp } from 'lucide-react'
import { useParam } from '../lib/useParam'
import { Button, cx } from './ui'

export interface Column<T> {
  key: string
  label: string
  render: (row: T) => ReactNode
  /** Value to sort by. Leave out to make the column unsortable. */
  sort?: (row: T) => string | number
  right?: boolean
  /** Hidden below 1024px, where rows show only the columns that matter most. */
  wide?: boolean
}

/**
 * The UI sample's table ("smart-vpn-ui 2/src/shared/DataTable.tsx"): sortable headers, ten rows a page, the page number
 * in the address. One per page, as they would share that number.
 */
export function DataTable<T>({
  label,
  columns,
  rows,
  getId,
  onOpen,
  empty,
  pageSize = 10,
  noun = 'rows',
  muted,
}: {
  label: string
  columns: Column<T>[]
  rows: T[]
  getId: (row: T) => string
  /** A click on the row: for the row's details. Its first column must also have a button, for the keyboard. */
  onOpen?: (row: T) => void
  empty: ReactNode
  pageSize?: number
  noun?: string
  /** Rows drawn in grey, such as removed connections. */
  muted?: (row: T) => boolean
}) {
  const [pageText, setPage] = useParam('page', '1')
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 } | null>(null)
  if (!rows.length) return <>{empty}</>
  const by = sort && columns.find((c) => c.key === sort.key)?.sort
  const sorted = by
    ? [...rows].sort((a, b) => {
        const x = by(a)
        const y = by(b)
        return (x < y ? -1 : x > y ? 1 : 0) * sort.dir
      })
    : rows
  const pages = Math.max(1, Math.ceil(rows.length / pageSize))
  const page = Math.min(Math.max(1, Number(pageText) || 1), pages)
  const start = (page - 1) * pageSize
  const shown = sorted.slice(start, start + pageSize)
  const cell = (c: Column<T>) => cx(c.right ? 'text-right' : 'text-left', c.wide && 'hidden lg:table-cell')
  return (
    <>
      <div className="relative overflow-x-auto">
        <table aria-label={label} className="w-full border-separate border-spacing-0">
          <thead>
            <tr>
              {columns.map((c, i) => {
                const active = sort?.key === c.key
                return (
                  <th
                    key={c.key}
                    scope="col"
                    aria-sort={active ? (sort.dir === 1 ? 'ascending' : 'descending') : undefined}
                    className={cx(
                      'h-10 bg-subtle px-3 text-xs font-medium whitespace-nowrap text-ink-2',
                      cell(c),
                      i === 0 && 'rounded-l-control',
                      i === columns.length - 1 && 'rounded-r-control',
                    )}
                  >
                    {c.sort ? (
                      <button type="button" onClick={() => setSort({ key: c.key, dir: active && sort.dir === 1 ? -1 : 1 })} className="inline-flex h-10 items-center gap-1 hover:text-ink">
                        {c.label}
                        {active && (sort.dir === 1 ? <ArrowUp size={13} aria-hidden="true" /> : <ArrowDown size={13} aria-hidden="true" />)}
                      </button>
                    ) : (
                      c.label || <span className="sr-only">Actions</span>
                    )}
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {shown.map((row) => (
              <tr key={getId(row)} onClick={onOpen ? () => onOpen(row) : undefined} className={cx(onOpen && 'cursor-pointer hover:bg-subtle', muted?.(row) && 'text-ink-2')}>
                {columns.map((c) => (
                  <td key={c.key} className={cx('h-15 border-b border-line px-3', cell(c))}>
                    {c.render(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 pt-4 text-ink-2">
        <span>
          {start + 1} to {start + shown.length} of {rows.length} {noun}
        </span>
        {pages > 1 && (
          <div className="flex gap-2">
            <Button disabled={page === 1} onClick={() => setPage(String(page - 1))}>
              Previous
            </Button>
            <Button disabled={page === pages} onClick={() => setPage(String(page + 1))}>
              Next
            </Button>
          </div>
        )}
      </div>
    </>
  )
}
