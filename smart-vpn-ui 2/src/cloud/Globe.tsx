import { useEffect, useRef, useState, type PointerEvent } from "react";
import { Cloud, Globe2, Minus, Plus, RotateCcw } from "lucide-react";
import { Link } from "react-router-dom";
import land from "../assets/land.json"; // longitude, latitude pairs of land points
import { siteState, useWorld } from "../sample/world";
import { ago } from "../shared/format";
import { ChipTitle } from "./parts";

export const SITE = { contact: ["In contact", "#5FE3B0"], waiting: ["Waiting", "#FFC56B"], silent: ["No contact", "#FF9AA2"] } as const;
const R = Math.PI / 180, HOME = { lon: 106, lat: -10, zoom: 1 };
export function Shape({ state, size = 22 }: { state: keyof typeof SITE; size?: number }) {
  const c = SITE[state][1];
  return <svg width={size} height={size} viewBox="0 0 22 22" aria-hidden className="shrink-0">{state === "contact" ? <circle cx="11" cy="11" r="6" fill={c} /> : state === "waiting" ? <path d="M11 5l6 11H5z" fill={c} stroke={c} strokeWidth="2" strokeLinejoin="round" /> : <path d="M6 6l10 10M16 6L6 16" stroke={c} strokeWidth="3" strokeLinecap="round" />}</svg>;
}
/** Which side a label goes, for places that sit close together. */
const SIDE: Record<string, string> = { "s-sel": "flex-row-reverse -translate-x-[calc(100%-11px)]", "s-sg": "-translate-x-[11px]" };

/**
 * Local Servers on a globe, each linked to the Cloud mark. A solid line means recent contact with Cloud, a dashed line means none.
 * It says nothing about VPN tunnels. Drag to turn it, or use the arrow keys.
 */
export function Globe({ className = "" }: { className?: string }) {
  const w = useWorld(), box = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null), drag = useRef<{ x: number; y: number } | null>(null);
  const [view, setView] = useState(HOME), [size, setSize] = useState({ w: 0, h: 0 });
  useEffect(() => { const el = box.current!, o = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight })); o.observe(el); return () => o.disconnect(); }, []);
  const r = Math.min(size.w * 0.52, size.h * 0.86) * view.zoom, cx = size.w * 0.5, cy = size.h * 0.24 + Math.min(size.w * 0.52, size.h * 0.86) * 0.86;
  const project = (lon: number, lat: number) => {
    const a = (lon - view.lon) * R, b = lat * R, c = view.lat * R, cb = Math.cos(b);
    return { x: cx + r * cb * Math.sin(a), y: cy - r * (Math.cos(c) * Math.sin(b) - Math.sin(c) * cb * Math.cos(a)), z: Math.sin(c) * Math.sin(b) + Math.cos(c) * cb * Math.cos(a) };
  };
  useEffect(() => {
    const el = canvas.current!, g = el.getContext("2d"), k = Math.min(2, devicePixelRatio || 1);
    if (!g || !size.w) return;
    el.width = size.w * k; el.height = size.h * k; g.scale(k, k);
    const shade = g.createRadialGradient(cx, cy - r * 0.5, r * 0.1, cx, cy, r);
    shade.addColorStop(0, "#1b2a38"); shade.addColorStop(1, "#10161e");
    g.fillStyle = shade; g.beginPath(); g.arc(cx, cy, r, 0, 7); g.fill();
    g.strokeStyle = "#2b4456"; g.lineWidth = 1; g.stroke();
    const dot = Math.max(1, r * 0.0085);
    for (let i = 0; i < land.length; i += 2) {
      const p = project(land[i], land[i + 1]);
      if (p.z < 0.02 || p.x < 0 || p.x > size.w || p.y > size.h) continue;
      g.globalAlpha = 0.3 + 0.7 * p.z; g.fillStyle = "#4bb3d4";
      g.beginPath(); g.arc(p.x, p.y, dot * (0.55 + 0.45 * p.z), 0, 7); g.fill();
    }
    g.globalAlpha = 1;
  }, [size, view]); // eslint-disable-line react-hooks/exhaustive-deps
  const turn = (dx: number, dy: number) => setView((v) => ({ ...v, lon: ((v.lon - dx + 540) % 360) - 180, lat: Math.max(-60, Math.min(75, v.lat + dy)) }));
  const move = (e: PointerEvent) => { if (!drag.current) return; const s = 70 / (r || 1); turn((e.clientX - drag.current.x) * s, (e.clientY - drag.current.y) * s); drag.current = { x: e.clientX, y: e.clientY }; };
  const zoom = (k: number) => setView((v) => ({ ...v, zoom: Math.max(0.8, Math.min(2.4, v.zoom * k)) }));
  const sites = w.sites.map((s) => ({ s, st: siteState(s), p: project(s.lon, s.lat) })).filter(({ p }) => p.z > 0.05 && p.x > 10 && p.x < size.w - 10 && p.y > 40 && p.y < size.h - 14);
  const hub = { x: size.w - 48, y: 82 }, issue = w.sites.find((s) => siteState(s) === "silent") ?? w.sites.find((s) => siteState(s) === "waiting");
  const round = "grid size-9 place-items-center rounded-full bg-white/10 text-focal-text hover:bg-white/20";
  return (
    <section aria-label="Local Servers" className={`relative min-w-0 overflow-hidden rounded-card bg-focal text-focal-text dark:shadow-card ${className}`}>
      <div ref={box} className="absolute inset-0"><canvas ref={canvas} tabIndex={0} role="img" aria-label={`Globe with ${w.sites.length} Local Servers. ${w.sites.map((s) => `${s.city}: ${SITE[siteState(s)][0]}`).join(". ")}. Arrow keys turn it.`}
        className="size-full cursor-grab touch-pan-y active:cursor-grabbing" onPointerDown={(e) => { drag.current = { x: e.clientX, y: e.clientY }; e.currentTarget.setPointerCapture(e.pointerId); }} onPointerMove={move} onPointerUp={() => (drag.current = null)} onPointerCancel={() => (drag.current = null)}
        onKeyDown={(e) => { const d = { ArrowLeft: [12, 0], ArrowRight: [-12, 0], ArrowUp: [0, 8], ArrowDown: [0, -8] }[e.key]; if (d) { e.preventDefault(); turn(d[0], d[1]); } }} />
        <svg aria-hidden className="pointer-events-none absolute inset-0 size-full">{sites.map(({ s, st, p }) => <path key={s.id} d={`M${p.x} ${p.y}Q${(p.x + hub.x) / 2} ${Math.min(p.y, hub.y) - 34} ${hub.x} ${hub.y}`} fill="none" stroke={SITE[st][1]} strokeOpacity=".75" strokeWidth="1.5" strokeDasharray={st === "contact" ? undefined : "3 5"} />)}</svg>
        {sites.map(({ s, st, p }) => <Link key={s.id} to="/servers" style={{ left: p.x, top: p.y }} className={`absolute -mt-[11px] flex items-center gap-1 text-xs whitespace-nowrap ${SIDE[s.id] ?? "-translate-x-[11px]"}`}><Shape state={st} /><span className="rounded-lg bg-focal-raised/90 px-2 py-1 font-medium hover:bg-[#2a374a]">{s.city}</span></Link>)}
        <span className="pointer-events-none absolute grid size-11 place-items-center rounded-full border border-[#5FE3B0]/60 bg-[#12352b] text-[#5FE3B0]" style={{ left: hub.x - 22, top: hub.y - 22 }}><Cloud size={20} /></span>
      </div>
      <div className="pointer-events-none relative p-5"><ChipTitle icon={Globe2} dark>Local Servers</ChipTitle><p className="mt-1.5 text-xs text-focal-muted">Solid line: recent contact with Cloud</p></div>
      {issue && <Link to="/servers" className="absolute bottom-4 left-4 flex max-w-[calc(100%-84px)] items-center gap-2 rounded-control bg-black/70 px-3 py-2 text-[13px] hover:bg-black"><Shape state={siteState(issue)} size={16} /><span className="truncate"><b className="font-medium">{issue.name}</b> <span className="text-focal-muted">{siteState(issue) === "silent" ? `last contact ${ago(issue.lastSeenAt)}` : "waits for approval"}</span></span></Link>}
      <div className="absolute right-4 bottom-4 flex flex-col gap-2"><button type="button" aria-label="Zoom in" className={round} onClick={() => zoom(1.25)}><Plus size={16} /></button><button type="button" aria-label="Zoom out" className={round} onClick={() => zoom(0.8)}><Minus size={16} /></button><button type="button" aria-label="Reset the globe" className={round} onClick={() => setView(HOME)}><RotateCcw size={14} /></button></div>
    </section>
  );
}
