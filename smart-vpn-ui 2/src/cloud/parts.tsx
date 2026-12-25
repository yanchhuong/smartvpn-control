import { useId, type ReactNode } from "react";
import type { LucideIcon } from "lucide-react";

/** Card title with a small dark icon tile. */
export const ChipTitle = ({ icon: Icon, dark, children }: { icon: LucideIcon; dark?: boolean; children: ReactNode }) =>
  <h2 className="flex items-center gap-2.5 text-[17px] font-medium tracking-tight"><span className={`grid size-7 shrink-0 place-items-center rounded-lg ${dark ? "bg-white/90 text-[#10151d]" : "bg-[#10151d] text-white dark:bg-white/90 dark:text-[#10151d]"}`}><Icon size={15} /></span>{children}</h2>;

export function Panel({ icon, title, action, className = "", children }: { icon: LucideIcon; title: string; action?: ReactNode; className?: string; children: ReactNode }) {
  return <section aria-label={title} className={`flex min-w-0 flex-col rounded-card bg-surface p-5 shadow-card ${className}`}><header className="mb-4 flex min-h-9 flex-wrap items-center justify-between gap-3"><ChipTitle icon={icon}>{title}</ChipTitle>{action}</header>{children}</section>;
}

/** New devices per day, oldest first. */
export function MiniBars({ values, label }: { values: number[]; label: string }) {
  const top = Math.max(1, ...values);
  return <div role="img" aria-label={label} className="flex h-16 items-end gap-[3px]">{values.map((v, i) => <i key={i} className="w-1.5 rounded-full bg-gradient-to-t from-data-1 to-[#5fd9d0]" style={{ height: `${Math.max(6, (v / top) * 100)}%`, opacity: v ? 1 : 0.25 }} />)}</div>;
}

/** Half-circle gauge. Only for a value with a real maximum. */
export function Gauge({ value, label }: { value: number; label: string }) {
  const id = useId(), at = (p: number, r: number) => { const a = Math.PI * (1 - p / 100); return [100 + r * Math.cos(a), 96 - r * Math.sin(a)]; }, [x, y] = at(value, 82), [nx, ny] = at(value, 46);
  return <svg viewBox="0 0 200 104" role="img" aria-label={label} className="w-full max-w-44">
    <defs><linearGradient id={id}><stop stopColor="#5fd9d0" /><stop offset="1" stopColor="var(--data-1)" /></linearGradient></defs>
    <path d="M18 96A82 82 0 0 1 182 96" fill="none" stroke="var(--line)" strokeWidth="13" strokeLinecap="round" /><path d={`M18 96A82 82 0 0 1 ${x} ${y}`} fill="none" stroke={`url(#${id})`} strokeWidth="13" strokeLinecap="round" />
    {Array.from({ length: 21 }, (_, i) => { const [a, b] = at(i * 5, 64), [c, d] = at(i * 5, i % 5 ? 60 : 56); return <path key={i} d={`M${a} ${b}L${c} ${d}`} stroke="var(--control)" strokeWidth="1" />; })}
    <path d={`M100 96L${nx} ${ny}`} stroke="var(--text)" strokeWidth="4" strokeLinecap="round" /><circle cx="100" cy="96" r="6" fill="var(--text)" /><circle cx={x} cy={y} r="8" fill="var(--surface)" stroke="var(--data-1)" strokeWidth="4" /></svg>;
}

const HEAT = ["bg-idle-soft text-muted", "bg-[#c9f4ea] text-[#0f1b2d]", "bg-[#86e5d3] text-[#0f1b2d]", "bg-[#45cdb8] text-[#0f1b2d]", "bg-[#1fb3a0] text-[#0f1b2d]"];
const level = (n: number) => (n === 0 ? 0 : n === 1 ? 1 : n === 2 ? 2 : n < 4 ? 3 : 4);
export function Heatmap({ rows, days }: { rows: [string, number[]][]; days: string[] }) {
  return <><div className="mb-3 flex items-center gap-1.5 text-xs text-ink-2"><span className="mr-1">Fewer</span>{HEAT.map((c) => <i key={c} className={`size-4 rounded ${c}`} />)}<span className="ml-1">More</span></div>
    <table className="w-full flex-1 table-fixed border-separate border-spacing-1"><caption className="sr-only">Refused requests by reason and day</caption><colgroup><col style={{ width: 118 }} />{days.map((d) => <col key={d} />)}</colgroup><tbody>{rows.map(([name, v]) => <tr key={name}><th scope="row" className="pr-1 text-left text-[13px] leading-4 font-normal whitespace-nowrap text-ink-2">{name}</th>{v.map((n, i) => <td key={i} className={`h-8 rounded-md text-center text-[11px] font-medium ${HEAT[level(n)]}`}>{n || <span className="sr-only">0</span>}</td>)}</tr>)}
      <tr><td />{days.map((d, i) => <th key={i} scope="col" className="pt-1 text-xs font-normal text-ink-2">{d}</th>)}</tr></tbody></table></>;
}

/** Steps finished out of three, such as enrolled, approved, allowed to connect. */
export const Steps = ({ done, text }: { done: number; text: string }) => <div><div aria-hidden className="mb-1 flex gap-1">{[1, 2, 3].map((i) => <i key={i} className={`h-2 w-6 rounded-full ${i <= done ? "bg-data-1" : "bg-line"}`} />)}</div><span className="text-xs text-ink-2">{text}</span></div>;
