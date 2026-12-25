import { useEffect, useRef, useState } from "react";
import { Activity, BellRing, Gauge as GaugeIcon, KeyRound, MonitorSmartphone, Server, ShieldX } from "lucide-react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { siteState, useWorld, type Device } from "../sample/world";
import { REFUSED } from "../sample/refused";
import { Chart, cloudContact } from "../shared/Chart";
import { ago } from "../shared/format";
import { Badge, Button, PageHeader } from "../shared/ui";
import { linkClass as link, useAttention } from "./attention";
import { DeviceBadge, DeviceDecision, type Ask } from "./device";
import { Globe } from "./Globe";
import { Gauge, Heatmap, MiniBars, Panel, Steps } from "./parts";

const DAY = 86400e3;
type Row = { key: string; icon: typeof Server; name: string; note: string; to: string; done: number; step: string; badge: React.ReactNode; device?: Device };
export function Overview() {
  const w = useWorld(), admin = w.role === "ADMIN", [ask, setAsk] = useState<Ask | null>(null), [view, setView] = useState<"todo" | "new">("todo"), [params] = useSearchParams(), { key } = useLocation(), box = useRef<HTMLDivElement>(null), todo = useAttention(setAsk).length;
  useEffect(() => { if (params.get("focus")) { setView("todo"); box.current?.scrollIntoView({ block: "center" }); } }, [params, key]);
  const approved = w.devices.filter((d) => d.status === "APPROVED"), recent = approved.filter((d) => d.lastSeenAt && Date.now() - d.lastSeenAt.getTime() < 3600e3).length, share = approved.length ? Math.round((recent / approved.length) * 100) : 0;
  const midnight = new Date().setHours(0, 0, 0, 0), days = (n: number) => Array.from({ length: n }, (_, i) => midnight - (n - 1 - i) * DAY), bars = days(14).map((d) => w.devices.filter((x) => x.enrolledAt.getTime() >= d && x.enrolledAt.getTime() < d + DAY).length), week = bars.slice(7).reduce((a, b) => a + b, 0);
  const device = (d: Device): Row => { const linked = w.peersOf(d.id).length > 0; return { key: d.id, icon: MonitorSmartphone, name: d.name, note: `Enrolled ${ago(d.enrolledAt).toLowerCase()}`, to: `/devices?open=${d.id}`, device: d, badge: <DeviceBadge status={d.status} />, done: d.status === "APPROVED" ? (linked ? 3 : 2) : 1, step: d.status === "APPROVED" ? (linked ? "Allowed to connect" : "No connections yet") : d.status === "PENDING" ? "Needs approval" : "Stopped" }; };
  const rows: Row[] = view === "new" ? [...w.devices].sort((a, b) => b.enrolledAt.getTime() - a.enrolledAt.getTime()).slice(0, 5).map(device) : [
    ...w.devices.filter((d) => d.status === "PENDING").map(device),
    ...w.sites.filter((s) => siteState(s) !== "contact").map((s): Row => ({ key: s.id, icon: Server, name: s.name, note: siteState(s) === "waiting" ? "Local Server registered" : `Last contact ${ago(s.lastSeenAt)}`, to: "/servers", badge: siteState(s) === "waiting" ? <Badge tone="warn">Waiting</Badge> : <Badge tone="bad">No contact</Badge>, done: siteState(s) === "waiting" ? 1 : 2, step: siteState(s) === "waiting" ? "Needs approval" : "Check the server" })),
  ].slice(0, 5);
  const total = REFUSED.reduce((n, [, v]) => n + v.reduce((a, b) => a + b, 0), 0);
  return (
    <>
      <PageHeader title="Overview">{admin && <Link to="/codes?new=1" className="inline-flex h-11 items-center gap-2 rounded-control bg-primary px-4 font-medium text-white hover:bg-primary-hover"><KeyRound size={18} />Create enrollment code</Link>}</PageHeader>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-12">
        <Globe className="h-96 md:col-span-2 xl:col-span-5" />
        <div className="grid gap-4 md:max-xl:grid-cols-1 xl:col-span-3">
          <Panel icon={MonitorSmartphone} title="Approved devices"><div className="mt-auto flex items-end justify-between gap-3"><div><p className="flex items-center gap-2.5"><Link to="/devices?status=APPROVED" className="text-[34px] leading-10 font-medium tracking-tight hover:underline">{approved.length}</Link>{week > 0 && <span className="rounded-md bg-ok-soft px-2 py-1 text-xs font-medium text-ok">+{week}</span>}</p><p className="mt-1 text-[13px] text-ink-2">{week} enrolled in 7 days</p></div><MiniBars values={bars} label={`Devices enrolled per day, last 14 days: ${bars.join(", ")}`} /></div></Panel>
          <Panel icon={GaugeIcon} title="In contact"><div className="mt-auto flex items-end justify-between gap-3"><div className="shrink-0"><p className="text-[34px] leading-10 font-medium tracking-tight">{share}%</p><p className="mt-1 text-[13px] text-ink-2">{recent} of {approved.length} devices,<br />last 60 minutes</p></div><Gauge value={share} label={`${share}% of approved devices contacted Cloud in the last 60 minutes`} /></div></Panel>
        </div>
        <Panel icon={ShieldX} title="Refused requests" className="xl:col-span-4" action={<span className="text-[13px] text-ink-2">{total} in 7 days{admin && <> · <Link to="/audit" className={link}>Audit log</Link></>}</span>}><Heatmap rows={REFUSED} days={days(7).map((d, i) => (i === 6 ? "Today" : new Date(d).toLocaleDateString("en-GB", { weekday: "short" })))} /></Panel>
        <div ref={box} className="min-w-0 md:col-span-2 xl:col-span-6"><Panel icon={BellRing} title={view === "todo" ? "Needs attention" : "Newest devices"} className="h-full" action={<div role="group" aria-label="Show" className="flex rounded-control bg-idle-soft p-1">{([["todo", `To do ${todo}`], ["new", "Newest"]] as const).map(([k, l]) => <button key={k} type="button" aria-pressed={k === view} onClick={() => setView(k)} className={`h-9 rounded-lg px-3 text-[13px] font-medium md:h-8 ${k === view ? "bg-surface text-ink shadow-card" : "text-ink-2"}`}>{l}</button>)}</div>}>
          {rows.length ? <table className="w-full"><thead><tr className="bg-subtle text-left text-xs text-ink-2 [&>th]:h-10 [&>th]:px-3 [&>th]:font-medium"><th className="rounded-l-control">Name</th><th className="max-md:hidden">Setup</th><th>Status</th><th className="rounded-r-control"><span className="sr-only">Action</span></th></tr></thead>
            <tbody>{rows.map((r) => <tr key={r.key} className="[&>td]:h-16 [&>td]:border-b [&>td]:border-line [&>td]:px-3 last:[&>td]:border-0"><td><div className="flex items-center gap-3"><span className="grid size-10 shrink-0 place-items-center rounded-control bg-gradient-to-br from-[#a5f0dc] to-[#a9e2f6] text-[#0f1b2d] max-sm:hidden"><r.icon size={18} strokeWidth={1.75} /></span><div className="min-w-0"><Link to={r.to} className="font-medium break-words hover:underline">{r.name}</Link><p className="text-xs text-ink-2">{r.note}</p></div></div></td><td className="max-md:hidden"><Steps done={r.done} text={r.step} /></td><td>{r.badge}</td><td className="text-right">{admin && r.device?.status === "PENDING" ? <Button className="h-9! px-3!" aria-label={`Approve ${r.name}`} onClick={() => setAsk({ kind: "approve", device: r.device! })}>Approve</Button> : <Link to={r.to} aria-label={`Open ${r.name}`} className={link}>Open</Link>}</td></tr>)}</tbody></table>
            : <p className="py-10 text-center text-ink-2">Nothing needs action right now.</p>}</Panel></div>
        <Chart title="Contact with Cloud" icon={Activity} peak {...cloudContact} note="VPN traffic does not pass through Cloud, so it is not shown here." className="md:col-span-2 xl:col-span-6" />
      </div>
      {ask && <DeviceDecision ask={ask} onClose={() => setAsk(null)} />}
    </>
  );
}
