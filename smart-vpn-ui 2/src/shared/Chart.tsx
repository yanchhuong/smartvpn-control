import { useState } from "react";
import type { LucideIcon } from "lucide-react";
import { Panel } from "../cloud/parts";
import { Card } from "./ui";
import { zone } from "./format";

type Range = "24h" | "7d";
type Props = { title: string; unit: string; labels: [string, string]; data: Record<Range, [number[], number[]]>; className?: string; note?: string; compact?: boolean; icon?: LucideIcon; /** Mark the highest point with a band and a label. */ peak?: boolean };
const COLORS = ["--data-1", "--data-2"], scale = (a: number[], k: number, d = 0) => a.map((v) => +(v * k).toFixed(d));
const DAY = [210, 180, 150, 120, 95, 80, 70, 68, 74, 90, 140, 235, 340, 410, 455, 470, 430, 445, 490, 520, 505, 460, 430, 418, 412], WEEK = [430, 412, 165, 150, 420, 441, 436, 412];
const UP = [70, 62, 55, 48, 40, 36, 34, 33, 35, 42, 60, 95, 130, 155, 170, 176, 160, 168, 182, 190, 185, 170, 158, 150, 146], WEEK_UP = [152, 148, 60, 54, 149, 158, 155, 146];
/** Sample series. Replace each with an API response of the same shape. */
export const gatewayTraffic = { unit: "Mbps", labels: ["To office", "From office"] as [string, string], data: { "24h": [scale(DAY, 0.2), scale(UP, 0.2)], "7d": [scale(WEEK, 0.2), scale(WEEK_UP, 0.2)] } as Props["data"] };
export const clientTraffic = { unit: "Mbps", labels: ["Down", "Up"] as [string, string], data: { "24h": [scale(DAY, 0.02, 1), scale(UP, 0.02, 1)], "7d": [scale(WEEK, 0.02, 1), scale(WEEK_UP, 0.02, 1)] } as Props["data"] };
export const cloudContact = { unit: "", labels: ["Contacted Cloud", "Got configuration"] as [string, string], data: { "24h": [[14, 12, 11, 9, 8, 8, 7, 7, 8, 9, 13, 21, 27, 30, 31, 31, 28, 30, 32, 33, 32, 30, 29, 28, 28], [6, 5, 5, 4, 4, 3, 3, 3, 4, 4, 7, 12, 16, 15, 13, 14, 12, 15, 16, 17, 14, 13, 12, 12, 11]], "7d": [[33, 32, 15, 13, 32, 34, 33, 33], [24, 23, 9, 8, 22, 26, 24, 23]] } as Props["data"] };

const time = (r: Range, i: number, n: number) => { const d = new Date(Date.now() - (n - 1 - i) * (r === "24h" ? 3600e3 : 86400e3)); return r === "24h" ? `${String(d.getHours()).padStart(2, "0")}:00` : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }); };
/** Three even gridline steps with round labels. */
const ceiling = (m: number) => { const step = 10 ** Math.floor(Math.log10(m / 3)), k = [1, 1.5, 2, 2.5, 4, 5, 10].find((x) => x * step * 3 >= m)!; return k * step * 3; };

export function Chart({ title, unit, labels, data, className, note, compact, icon, peak }: Props) {
  const [range, setRange] = useState<Range>("24h"), [hover, setHover] = useState<number | null>(null);
  const lines = data[range], n = lines[0].length, i = hover ?? n - 1, top = ceiling(Math.max(...lines[0], ...lines[1])), u = unit && ` ${unit}`;
  const path = (a: number[]) => a.map((v, j) => `${j ? "L" : "M"}${(j / (n - 1)) * 1000} ${200 - (v / top) * 200}`).join(""), move = (d: number) => setHover(Math.max(0, Math.min(n - 1, i + d)));
  const best = lines[0].indexOf(Math.max(...lines[0])), mark = hover ?? (peak ? best : null), step = 100 / (n - 1);
  const body = <>
      <div className="mb-4 flex flex-wrap gap-x-5 gap-y-1 text-ink-2">{labels.map((l, k) => <span key={l} className="flex items-center gap-2"><i className="h-[3px] w-3.5 rounded" style={{ background: `var(${COLORS[k]})` }} />{l} <b className="font-semibold text-ink">{lines[k][i]}{u}</b></span>)}<span>{hover === null ? (range === "24h" ? "now" : "today") : time(range, i, n)}</span></div>
      <div className="flex gap-3">
        {!compact && <div aria-hidden className="-my-2 flex h-54 w-15 shrink-0 flex-col justify-between text-right text-xs whitespace-nowrap text-muted">{[3, 2, 1, 0].map((k) => <span key={k}>{+((top * k) / 3).toFixed(1)}{k === 3 && u}</span>)}</div>}
        <div className="min-w-0 flex-1">
          <div tabIndex={0} role="img" aria-label={`${title}. ${time(range, i, n)}: ${labels.map((l, k) => `${l} ${lines[k][i]}${u}`).join(", ")}. Use left and right arrow keys to read values.`} onKeyDown={(e) => { if (e.key === "ArrowLeft") move(-1); if (e.key === "ArrowRight") move(1); }} onBlur={() => setHover(null)}
            onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); setHover(Math.max(0, Math.min(n - 1, Math.round(((e.clientX - r.left) / r.width) * (n - 1))))); }} onPointerLeave={() => setHover(null)} className={`relative ${compact ? "h-20" : "h-50"}`}>
            <svg viewBox="0 0 1000 200" preserveAspectRatio="none" aria-hidden className="absolute inset-0 size-full overflow-visible">
              <path d={compact ? "M0 200H1000" : "M0 0H1000M0 66.7H1000M0 133.3H1000M0 200H1000"} stroke="var(--line)" vectorEffect="non-scaling-stroke" />{peak && <path d="M250 0V200M500 0V200M750 0V200" stroke="var(--control)" strokeOpacity=".5" strokeDasharray="3 4" vectorEffect="non-scaling-stroke" />}<path d={`${path(lines[0])}L1000 200L0 200Z`} fill="var(--data-1)" fillOpacity=".09" />
              {lines.map((a, k) => <path key={k} d={path(a)} fill="none" stroke={`var(${COLORS[k]})`} strokeWidth="2" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />)}</svg>
            {mark !== null && <>
              {peak && <i className="pointer-events-none absolute inset-y-0 rounded-t-md bg-gradient-to-t from-data-1/25 to-data-1/5" style={{ left: `calc(${mark * step}% - 22px)`, width: 44 }} />}
              <div className="pointer-events-none absolute inset-y-0 w-px bg-ink-2/60" style={{ left: `${mark * step}%` }}>{lines.map((a, k) => <i key={k} className="absolute -ml-[5px] size-[11px] rounded-full border-2 border-surface" style={{ background: `var(${COLORS[k]})`, bottom: `calc(${(a[mark] / top) * 100}% - 5px)` }} />)}</div>
              {peak && <div className="pointer-events-none absolute bottom-3 z-10 w-44 rounded-control bg-[#10151d] p-3 text-xs text-[#e6edf7] shadow-pop" style={mark > n / 2 ? { right: `calc(${100 - mark * step}% + 30px)` } : { left: `calc(${mark * step}% + 30px)` }}><p className="mb-1.5 text-[#9aa8bd]">{time(range, mark, n)}{hover === null && ", highest"}</p>{labels.map((l, k) => <p key={l} className="flex items-center gap-1.5"><i className="size-2 rounded-sm" style={{ background: k ? "#2fc4b0" : "#5b9dff" }} /><span className="flex-1">{l}</span><b className="font-medium">{lines[k][mark]}{u}</b></p>)}</div>}</>}
          </div>
          <div aria-hidden className="mt-2.5 flex justify-between text-xs text-muted">{(range === "24h" ? (compact ? [0, 12, 24] : [0, 6, 12, 18, 24]) : [0, 7]).map((k) => <span key={k}>{time(range, k, n)}</span>)}</div>
        </div>
      </div>
      {!compact && <p className="mt-3 text-xs text-muted">{note && `${note} `}Times in {zone}.</p>}
</>;
  const action = (!compact && <div role="group" aria-label="Time range" className="flex rounded-control bg-idle-soft p-1">{(["24h", "7d"] as const).map((r) => <button key={r} type="button" aria-pressed={r === range} onClick={() => { setRange(r); setHover(null); }} className={`h-9 rounded-lg px-3 text-[13px] font-medium md:h-8 ${r === range ? "bg-surface text-ink shadow-card" : "text-ink-2"}`}>{r === "24h" ? "24 hours" : "7 days"}</button>)}</div>);
  return icon ? <Panel icon={icon} title={title} className={className} action={action}>{body}</Panel> : <Card title={title} className={className} action={action}>{body}</Card>;
}
