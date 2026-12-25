import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Search as Icon } from "lucide-react";

export type Hit = { key: string; kind: string; text: string; note: string; to: string };
export function Search({ label, find }: { label: string; find: (q: string) => Hit[] }) {
  const [q, setQ] = useState(""), [open, setOpen] = useState(false), [pick, setPick] = useState(0), input = useRef<HTMLInputElement>(null), go = useNavigate();
  useEffect(() => { const key = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); input.current?.focus(); } }; addEventListener("keydown", key); return () => removeEventListener("keydown", key); }, []);
  const t = q.trim().toLowerCase(), hits = t ? find(t).slice(0, 8) : [];
  const choose = (i: number) => { if (!hits[i]) return; go(hits[i].to); setQ(""); setOpen(false); input.current?.blur(); };
  return (
    <div className="relative min-w-0 flex-1 md:max-w-105" onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setOpen(false)}>
      <Icon size={18} className="pointer-events-none absolute top-3 left-3.5 text-ink-2" />
      <input ref={input} type="search" role="combobox" aria-label={label} aria-expanded={open && !!t} aria-controls="hits" aria-activedescendant={open && hits[pick] ? "hit" + pick : undefined} placeholder={label} value={q} onFocus={() => setOpen(true)} onChange={(e) => { setQ(e.target.value); setPick(0); setOpen(true); }}
        onKeyDown={(e) => { if (e.key === "ArrowDown") { e.preventDefault(); setPick(Math.min(pick + 1, hits.length - 1)); } if (e.key === "ArrowUp") { e.preventDefault(); setPick(Math.max(0, pick - 1)); } if (e.key === "Enter") choose(pick); if (e.key === "Escape") { setQ(""); setOpen(false); } }}
        className="h-11 w-full truncate rounded-control bg-surface pr-3 pl-10 placeholder:text-ink-2 dark:shadow-card" />
      {open && t && <div id="hits" role="listbox" aria-label="Results" className="absolute inset-x-0 top-13 z-30 rounded-card bg-surface p-1.5 shadow-pop">{hits.map((h, i) => <button key={h.key} id={"hit" + i} type="button" role="option" aria-selected={i === pick} tabIndex={-1} onMouseDown={(e) => e.preventDefault()} onClick={() => choose(i)} onMouseEnter={() => setPick(i)} className={`flex min-h-11 w-full items-center gap-3 rounded-control px-3 text-left ${i === pick ? "bg-subtle" : ""}`}><span className="w-12 shrink-0 text-xs text-ink-2">{h.kind}</span><span className="truncate font-medium">{h.text}</span><span className="ml-auto truncate text-xs text-ink-2">{h.note}</span></button>)}{!hits.length && <p className="p-3 text-ink-2">Nothing matches "{q.trim()}".</p>}</div>}
    </div>
  );
}
