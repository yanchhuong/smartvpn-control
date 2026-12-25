import { useEffect, useRef, useState } from "react";
import { RotateCcw, SlidersHorizontal } from "lucide-react";
import { useWorld, type PeerState } from "./world";

export type Surface = "cloud" | "server" | "client";
const NAMES: Record<Surface, string> = { cloud: "Cloud admin", server: "Local Server", client: "Client" };

/** Prototype controls. They set up situations that would normally come from another person, server or network. Remove with the sample data. */
export function SampleBar({ surface, onPick }: { surface: Surface; onPick?: (s: Surface) => void }) {
  const w = useWorld(), [open, setOpen] = useState(false), act = "h-9 rounded-lg bg-focal-raised px-3 font-medium hover:bg-white/15";
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => { // close on a click elsewhere, so the panel never stays in front of the page
    if (!open) return;
    const away = (e: Event) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    addEventListener("pointerdown", away); addEventListener("focusin", away);
    return () => { removeEventListener("pointerdown", away); removeEventListener("focusin", away); };
  }, [open]);
  const run = (f: () => void) => () => { f(); setOpen(false); };
  const pick = (label: string, value: string, options: [string, string][], onChange: (v: string) => void) =>
    <label className="flex items-center gap-2"><span className="text-focal-muted">{label}</span><select value={value} onChange={(e) => onChange(e.target.value)} className="h-9 rounded-lg bg-focal-raised px-2 text-focal-text">{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>;
  const me = w.devices.find((d) => d.id === w.client.deviceId), sv = w.server;
  return (
    <div ref={root} className="pointer-events-none fixed inset-x-0 bottom-3 z-40 flex flex-col items-center gap-2 px-3 text-[13px]">
      {open && <div role="region" aria-label="Prototype controls" className="pointer-events-auto flex max-w-full flex-wrap items-center gap-x-4 gap-y-2 rounded-card bg-focal p-3 text-focal-text shadow-pop">
        <span className="text-focal-muted">Sample data. Set up a situation:</span>
        {surface === "cloud" && <>{pick("Show", w.session, [["in", "Signed in"], ["out", "Sign-in"], ["setup", "First sign-in"]], (v) => w.setSession(v as "in"))}{pick("View as", w.role, [["ADMIN", "Administrator"], ["VIEWER", "Viewer"]], (v) => w.setRole(v as "ADMIN"))}</>}
        {surface === "server" && <>
          {pick("Registration", sv.registration, [["new", "Not registered"], ["pending", "Waiting for approval"], ["registered", "Approved"]], (v) => w.setServer({ registration: v as "new" }, `Registration: ${v}`))}
          {pick("Internet", sv.online ? "1" : "", [["1", "Working"], ["", "Outage"]], (v) => w.setOnline(!!v))}
          {sv.connector !== "awaiting" && pick("LAN gateway", sv.connector, [["active", "On"], ["off", "Off"]], (v) => w.gatewaySample(v === "active"))}
          {sv.connector === "awaiting" && sv.online && <button type="button" onClick={run(() => w.setServer({ connector: "active" }, `Gateway authorized for ${sv.range}`))} className={act}>Authorize gateway</button>}</>}
        {surface === "client" && (me ? <>{me.status === "APPROVED" && pick("Tunnel", w.client.peerState, [["connected", "Connected"], ["waiting-for-handshake", "Waiting for handshake"], ["handshake-stale", "Handshake stale"], ["route-missing", "Route missing"]], (v) => w.setClient({ peerState: v as PeerState }))}<button type="button" onClick={run(() => w.setClient({ deviceId: null }))} className={act}>Start again</button></>
          : <button type="button" onClick={run(w.quickEnroll)} className={act}>Skip to a connected device</button>)}
        <button type="button" onClick={run(w.reset)} className="flex h-9 items-center gap-2 rounded-lg px-2 text-focal-muted hover:text-focal-text"><RotateCcw size={14} />Reset</button>
      </div>}
      <div className="pointer-events-auto flex items-center rounded-full bg-focal p-1 text-focal-text shadow-pop">
        {onPick && <div role="group" aria-label="Interface" className="flex">{(Object.keys(NAMES) as Surface[]).map((s) => <button key={s} type="button" aria-pressed={s === surface} onClick={() => onPick(s)} className={`h-9 rounded-full px-3.5 font-medium whitespace-nowrap ${s === surface ? "bg-white text-[#0f1b2d]" : "hover:bg-white/10"}`}>{NAMES[s]}</button>)}</div>}
        <button type="button" aria-expanded={open} aria-label="Prototype options" onClick={() => setOpen(!open)} className="flex h-9 items-center gap-2 rounded-full px-3 font-medium text-focal-muted hover:text-focal-text"><SlidersHorizontal size={15} /><span className={onPick ? "max-sm:hidden" : ""}>Options</span></button>
      </div>
    </div>
  );
}
