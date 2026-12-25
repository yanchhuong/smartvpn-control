import { useState } from "react";
import { Plus } from "lucide-react";
import { useWorld, type Connection } from "../sample/world";
import { DataTable } from "../shared/DataTable";
import { dateTime } from "../shared/format";
import { Graph } from "./Graph";
import { Badge, Button, Card, Confirm, Empty, Modal, PageHeader, SelectField } from "../shared/ui";

export function Connections() {
  const w = useWorld(), admin = w.role === "ADMIN", [adding, setAdding] = useState(false), [ask, setAsk] = useState<Connection | null>(null);
  const approved = (id: string) => w.devices.find((d) => d.id === id)?.status === "APPROVED";
  const state = (c: Connection) => (c.removedAt ? "Removed" : approved(c.deviceAId) && approved(c.deviceBId) ? "Allowed" : "Not in effect");
  const rows = [...w.connections].sort((a, b) => +!!a.removedAt - +!!b.removedAt);
  return (
    <>
      <PageHeader title="Connections" description="Devices reach each other only when you allow the pair. Allowed does not mean a tunnel is up.">{admin && <Button kind="primary" onClick={() => setAdding(true)}><Plus size={18} />Allow connection</Button>}</PageHeader>
      <Graph /><Card><DataTable label="Connections" noun="connections" rows={rows} getId={(c) => c.id} empty={<Empty title="No connections yet">Approved devices can reach nothing until you allow a pair.</Empty>} columns={[
        { key: "pair", label: "Devices", sort: (c) => w.name(c.deviceAId), render: (c) => <span className="font-medium break-words">{w.name(c.deviceAId)} <span className="font-normal text-ink-2">and</span> {w.name(c.deviceBId)}</span> },
        { key: "state", label: "Status", sort: state, render: (c) => <Badge tone={state(c) === "Allowed" ? "ok" : state(c) === "Removed" ? "idle" : "warn"}>{state(c)}</Badge> },
        { key: "since", label: "Allowed on", wide: true, sort: (c) => c.createdAt.getTime(), render: (c) => dateTime(c.createdAt) },
        { key: "end", label: "Removed on", wide: true, render: (c) => (c.removedAt ? dateTime(c.removedAt) : "-") },
        ...(admin ? [{ key: "act", label: "", right: true, render: (c: Connection) => !c.removedAt && <Button kind="quiet" className="px-3! text-bad!" aria-label={`Remove ${w.name(c.deviceAId)} and ${w.name(c.deviceBId)}`} onClick={() => setAsk(c)}>Remove</Button> }] : []),
      ]} /></Card>
      {adding && <Allow onClose={() => setAdding(false)} />}
      {ask && <Confirm title="Remove this connection?" action="Remove connection" onClose={() => setAsk(null)} onConfirm={() => w.removeConnection(ask)}>{w.name(ask.deviceAId)} and {w.name(ask.deviceBId)} lose each other from their next configuration. You can allow the pair again later.</Confirm>}
    </>
  );
}
function Allow({ onClose }: { onClose: () => void }) {
  const w = useWorld(), devices = w.devices.filter((d) => d.status === "APPROVED").sort((a, b) => a.name.localeCompare(b.name)), [a, setA] = useState(""), [b, setB] = useState("");
  const taken = new Set(a ? w.peersOf(a).map((d) => d.id) : []), options = devices.filter((d) => d.id !== a && !taken.has(d.id));
  return <Modal side title="Allow connection" onClose={onClose}><form className="flex flex-col gap-5" onSubmit={(e) => { e.preventDefault(); w.connect(a, b); onClose(); }}>
    <SelectField label="First device" value={a} onChange={(e) => { setA(e.target.value); setB(""); }}><option value="">Choose a device</option>{devices.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}</SelectField>
    <SelectField label="Second device" value={b} disabled={!a} onChange={(e) => setB(e.target.value)}><option value="">{a && !options.length ? "Already connected to every device" : "Choose a device"}</option>{options.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}</SelectField>
    <p className="text-ink-2">Only approved devices are listed. Each device receives the other's public key the next time it asks Cloud for its configuration.</p>
    <div className="flex gap-3"><Button kind="primary" type="submit" className="flex-1" disabled={!a || !b}>Allow connection</Button><Button onClick={onClose}>Cancel</Button></div></form></Modal>;
}
