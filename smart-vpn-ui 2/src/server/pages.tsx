import { useState } from "react";
import { Plus } from "lucide-react";
import { Link } from "react-router-dom";
import { rangeProblem } from "../shared/cidr";
import { useWorld, type Rule } from "../sample/world";
import { DeviceBadge } from "../cloud/device";
import { DataTable } from "../shared/DataTable";
import { ago, dateTime, timeOnly, zone } from "../shared/format";
import { Badge, Button, Card, Confirm, Empty, Field, FilterInput, Modal, Notice, PageHeader, SelectField } from "../shared/ui";
import { useParam } from "../shared/useParam";

export function LocalDevices() {
  const w = useWorld(), [q, setQ] = useParam("q"), rows = w.devices.filter((d) => d.name.toLowerCase().includes(q.trim().toLowerCase()));
  return <><PageHeader title="Devices" description={w.server.online ? "Received from Smart Axus Cloud" : `Saved copy from ${timeOnly(w.server.lastSync)}. It may be out of date.`} /><Card><div className="mb-4"><FilterInput label="Filter by name" value={q} onChange={(e) => setQ(e.target.value)} /></div>
    <DataTable label="Devices" noun="devices" rows={rows} getId={(d) => d.id} empty={<Empty title="No devices match">Try another name.</Empty>} columns={[
      { key: "name", label: "Device", sort: (d) => d.name, render: (d) => <span className="font-medium break-words">{d.name}</span> }, { key: "status", label: "Status", sort: (d) => d.status, render: (d) => <DeviceBadge status={d.status} /> },
      { key: "lan", label: "Office network access", wide: true, render: (d) => (w.server.rules.some((r) => r.deviceId === d.id) && d.status === "APPROVED" ? "Allowed" : "None") }, { key: "seen", label: "Last contact with Cloud", wide: true, sort: (d) => d.lastSeenAt?.getTime() ?? 0, render: (d) => ago(d.lastSeenAt) }]} />
    <p className="mt-4 text-ink-2">Approve and revoke devices in Smart Axus Cloud.</p></Card></>;
}

export function Rules() {
  const w = useWorld(), s = w.server, [adding, setAdding] = useState(false), [ask, setAsk] = useState<Rule | null>(null);
  return <><PageHeader title="Access" description="Which devices may use which part of the office network. Everything else is blocked.">{s.connector === "active" && <Button kind="primary" onClick={() => setAdding(true)}><Plus size={18} />Allow access</Button>}</PageHeader>
    <Card>{s.connector !== "active" ? <Empty title="The LAN gateway is not on" action={<Link to="/gateway" className="font-medium text-primary-text">Open LAN gateway</Link>}>Access rules apply to traffic through the gateway, so set that up first.</Empty>
      : <DataTable label="Access rules" noun="rules" rows={s.rules} getId={(r) => r.id} empty={<Empty title="No access allowed" action={<Button onClick={() => setAdding(true)}>Allow access</Button>}>No remote device can reach the office network yet.</Empty>} columns={[
        { key: "d", label: "Device", render: (r) => <span className="font-medium break-words">{w.name(r.deviceId)}</span> }, { key: "r", label: "May reach", render: (r) => <span className="font-mono text-[13px]">{r.range}</span> },
        { key: "x", label: "", right: true, render: (r) => <Button kind="quiet" className="px-3! text-bad!" aria-label={`Remove access for ${w.name(r.deviceId)}`} onClick={() => setAsk(r)}>Remove</Button> }]} />}</Card>
    {adding && <AddRule onClose={() => setAdding(false)} />}{ask && <Confirm title="Remove this access?" action="Remove access" onClose={() => setAsk(null)} onConfirm={() => w.removeRule(ask)}>{w.name(ask.deviceId)} can no longer reach {ask.range}.</Confirm>}</>;
}
function AddRule({ onClose }: { onClose: () => void }) {
  const w = useWorld(), lan = w.server.range, [d, setD] = useState(""), [range, setRange] = useState(lan), [tried, setTried] = useState(false);
  const inside = () => { const n = (c: string) => c.split("/")[0].split(".").reduce((a, o) => a * 256 + +o, 0), [, lb] = lan.split("/"), [, b] = range.split("/"), size = 2 ** (32 - +lb); return +b >= +lb && Math.floor(n(range) / size) === Math.floor(n(lan) / size); };
  const err = { d: d ? "" : "Choose a device.", range: rangeProblem(range) || (inside() ? "" : `Stay inside ${lan}.`) || (w.server.rules.some((r) => r.deviceId === d && r.range === range.trim()) ? "This access is already allowed." : "") };
  return <Modal side title="Allow access" onClose={onClose}><form noValidate className="flex flex-col gap-5" onSubmit={(e) => { e.preventDefault(); setTried(true); if (!err.d && !err.range) { w.addRule(d, range.trim()); onClose(); } }}>
    <div><SelectField label="Device" value={d} onChange={(e) => setD(e.target.value)}><option value="">Choose a device</option>{w.devices.filter((x) => x.status === "APPROVED").map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</SelectField>{tried && err.d && <p role="alert" className="mt-1.5 text-xs text-bad">{err.d}</p>}</div>
    <Field label="May reach" value={range} onChange={(e) => setRange(e.target.value)} error={tried ? err.range : ""} help="For one machine use /32, such as 192.168.10.20/32." style={{ fontFamily: "var(--font-mono)" }} />
    <div className="flex gap-3"><Button kind="primary" type="submit" className="flex-1">Allow access</Button><Button onClick={onClose}>Cancel</Button></div></form></Modal>;
}

export function Sync() {
  const w = useWorld(), s = w.server, waiting = s.sync.filter((x) => !x.sent).length;
  return <><PageHeader title="Cloud sync" description={s.online ? `Last sync ${ago(s.lastSync).toLowerCase()}` : `Offline. Trying again automatically.`}><Button onClick={w.syncNow}>Sync now</Button></PageHeader>
    <div className="grid items-start gap-4 lg:grid-cols-[1fr_2fr]"><Card title="Waiting to send"><p className="text-5xl font-semibold tracking-tighter">{waiting}</p><p className="mt-1 text-ink-2">{waiting ? "Sent in order when Cloud is back" : "Everything is sent"}</p><div className="mt-5"><Notice tone="idle">A removal always wins. A late change can never give access back to a revoked device.</Notice></div></Card>
      <Card title="Changes"><DataTable label="Changes" noun="changes" rows={s.sync} getId={(x) => x.id} empty={null} columns={[{ key: "w", label: "Change", render: (x) => <span className="font-medium">{x.what}</span> }, { key: "id", label: "Event ID", wide: true, render: (x) => <span className="font-mono text-[13px] whitespace-nowrap">{x.id}</span> }, { key: "v", label: "Version", wide: true, right: true, render: (x) => x.version }, { key: "t", label: "Time", wide: true, render: (x) => <span className="whitespace-nowrap">{dateTime(x.at)}</span> }, { key: "s", label: "Status", render: (x) => <Badge tone={x.sent ? "ok" : "warn"}>{x.sent ? "Sent" : "Waiting"}</Badge> }]} /></Card></div></>;
}
export function LocalAudit() {
  const a = useWorld().server.audit;
  return <><PageHeader title="Local audit" description={`What happened on this server. Times in ${zone}.`} /><Card><DataTable label="Local audit" noun="records" rows={a} getId={(x) => x.id} empty={null} columns={[{ key: "t", label: "Time", render: (x) => <span className="whitespace-nowrap">{dateTime(x.at)}</span> }, { key: "w", label: "Event", render: (x) => <span className="font-medium">{x.what}</span> }, { key: "p", label: "By", wide: true, render: (x) => x.who }]} /></Card></>;
}
