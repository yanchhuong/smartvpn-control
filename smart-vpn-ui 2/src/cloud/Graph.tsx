import { useNavigate } from "react-router-dom";
import { useWorld } from "../sample/world";

/** Approved devices and which pairs are allowed. It shows permission, never tunnel state: Cloud does not know that. */
export function Graph({ className }: { className?: string }) {
  const w = useWorld(), go = useNavigate(), all = w.devices.filter((d) => d.status === "APPROVED"), shown = [...all].sort((a, b) => w.peersOf(b.id).length - w.peersOf(a.id).length).slice(0, 9);
  // The device with the most connections sits in the middle, the rest around it.
  const at = new Map(shown.map((d, i) => { const a = ((i - 1) / Math.max(1, shown.length - 1)) * 2 * Math.PI - Math.PI / 2; return [d.id, i === 0 ? { x: 50, y: 50 } : { x: 50 + 36 * Math.cos(a), y: 50 + 38 * Math.sin(a) }] as const; }));
  const links = w.connections.filter((c) => !c.removedAt && at.has(c.deviceAId) && at.has(c.deviceBId));
  return (
    <section aria-label="Allowed connections" className={`flex min-w-0 flex-col rounded-card bg-focal p-5 text-focal-text dark:shadow-card ${className}`}>
      <div className="flex flex-wrap justify-between gap-x-4 gap-y-1"><h2 className="text-[15px] font-semibold">Who may connect to whom</h2><p className="text-xs leading-6 text-focal-muted">{all.length} approved devices, {w.connections.filter((c) => !c.removedAt).length} allowed connections{all.length > shown.length && `. The ${shown.length} most connected are shown`}</p></div>
      <div className="relative my-2 h-80">
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden className="absolute inset-0 size-full">{links.map((c) => { const a = at.get(c.deviceAId)!, b = at.get(c.deviceBId)!; return <line key={c.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#3f7f9b" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />; })}</svg>
        {shown.map((d) => { const p = at.get(d.id)!; return <button key={d.id} type="button" onClick={() => go(`/devices?open=${d.id}`)} style={{ left: `${p.x}%`, top: `${p.y}%` }} className="absolute max-w-34 -translate-x-1/2 -translate-y-1/2 truncate rounded-control border border-[#33465e] bg-focal-raised px-2.5 py-2 text-xs font-medium hover:border-[#7DB2FF] sm:max-w-44 sm:px-3 sm:text-[13px]">{d.name}</button>; })}
        {!shown.length && <p className="grid h-full place-items-center text-focal-muted">No approved devices yet</p>}
      </div>
      <p className="text-xs text-focal-muted">Lines show permission only. Cloud cannot see whether a tunnel is up.</p>
    </section>
  );
}
