import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ME, useWorld, type Device } from "../sample/world";
import { DataTable } from "../shared/DataTable";
import { ago, dateTime } from "../shared/format";
import { Button, Card, CopyButton, Empty, Facts, FilterInput, KeyId, Modal, Notice, PageHeader, RowMenu, Tabs } from "../shared/ui";
import { useParam } from "../shared/useParam";
import { DeviceBadge, DeviceDecision, type Ask } from "./device";

const TABS = { ALL: "All", PENDING: "Waiting", APPROVED: "Approved", REJECTED: "Rejected", REVOKED: "Revoked" };
/** The API returns an administrator's ID, not an email, unless it is the signed-in user. */
const who = (id: string | null) => (id === ME ? "You" : (id ?? "-"));
export function Devices() {
  const w = useWorld(), admin = w.role === "ADMIN", [status, setStatus] = useParam("status", "ALL"), [q, setQ] = useParam("q"), [openId, setOpen] = useParam("open"), [, setParams] = useSearchParams(), [ask, setAsk] = useState<Ask | null>(null);
  const t = q.trim().toLowerCase(), found = w.devices.filter((d) => !t || `${d.name} ${d.identityKeyId}`.toLowerCase().includes(t)), rows = found.filter((d) => status === "ALL" || d.status === status), open = w.devices.find((d) => d.id === openId);
  const actions = (d: Device) => admin ? (d.status === "PENDING" ? (["approve", "reject"] as const) : d.status === "APPROVED" ? (["revoke"] as const) : []) : [];
  const label = { approve: "Approve", reject: "Reject", revoke: "Revoke" };
  return (
    <>
      <PageHeader title="Devices" description="Approving, rejecting and revoking cannot be undone." />
      <Card><div className="mb-4 flex flex-wrap justify-between gap-3"><Tabs label="Filter by status" value={status} onChange={setStatus} items={Object.entries(TABS).map(([value, l]) => ({ value, label: l, count: value === "ALL" ? found.length : found.filter((d) => d.status === value).length }))} /><FilterInput label="Filter by name or key ID" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <DataTable label="Devices" noun="devices" rows={rows} getId={(d) => d.id} onOpen={(d) => setOpen(d.id)} empty={<Empty title="No devices match" action={<Button onClick={() => setParams({})}>Clear filters</Button>}>Try another status or name.</Empty>} columns={[
          { key: "name", label: "Device", sort: (d) => d.name, render: (d) => <><button type="button" className="text-left font-medium break-words hover:underline">{d.name}</button><p className="font-mono text-xs text-ink-2">{d.identityKeyId.slice(0, 12)}…</p></> },
          { key: "status", label: "Status", sort: (d) => d.status, render: (d) => <DeviceBadge status={d.status} /> },
          { key: "enrolled", label: "Enrolled", wide: true, sort: (d) => d.enrolledAt.getTime(), render: (d) => dateTime(d.enrolledAt) },
          { key: "links", label: "Connections", wide: true, right: true, sort: (d) => w.peersOf(d.id).length, render: (d) => (d.status === "APPROVED" ? w.peersOf(d.id).length : "-") },
          { key: "seen", label: "Last contact with Cloud", wide: true, sort: (d) => d.lastSeenAt?.getTime() ?? 0, render: (d) => ago(d.lastSeenAt) },
          { key: "menu", label: "", right: true, render: (d) => <RowMenu label={`Actions for ${d.name}`} items={[{ label: "View details", onSelect: () => setOpen(d.id) }, ...actions(d).map((kind) => ({ label: `${label[kind]} device`, danger: kind !== "approve", onSelect: () => setAsk({ kind, device: d }) }))]} /> },
        ]} /></Card>
      {open && <Modal side title={open.name} onClose={() => setOpen("")}>
        <DeviceBadge status={open.status} />
        <div className="my-5 rounded-control bg-subtle p-4"><div className="mb-1 flex items-center justify-between"><span className="text-ink-2">Identity key ID</span><CopyButton value={open.identityKeyId} label="identity key ID" /></div><KeyId value={open.identityKeyId} /></div>
        <Facts items={[["Enrolled", dateTime(open.enrolledAt)], ...(open.decidedAt ? [[open.status === "REJECTED" ? "Rejected" : "Approved", `${dateTime(open.decidedAt)} by ${who(open.decidedBy)}`] as [string, string]] : []), ...(open.revokedAt ? [["Revoked", `${dateTime(open.revokedAt)} by ${who(open.revokedBy)}`] as [string, string]] : []), ["Last contact with Cloud", ago(open.lastSeenAt)], ["Device ID", <span className="font-mono text-[13px]">{open.id}</span>], ["WireGuard public key", <span className="font-mono text-[13px] break-all">{open.wireguardPublicKey}</span>]]} />
        <p className="mt-2 text-xs text-ink-2">Last contact does not show whether a tunnel is up.</p>
        {open.status === "APPROVED" && <><h3 className="mt-6 mb-2 font-semibold">May connect to</h3>{w.peersOf(open.id).length ? <ul className="flex flex-wrap gap-2">{w.peersOf(open.id).map((p) => <li key={p.id} className="rounded-lg bg-subtle px-2.5 py-1.5">{p.name}</li>)}</ul> : <Notice tone="warn">Nothing yet. <Link to="/connections" className="font-medium underline">Allow a connection</Link></Notice>}</>}
        {actions(open).length > 0 && <div className="mt-6 flex gap-3">{actions(open).map((kind) => <Button key={kind} kind={kind === "approve" ? "primary" : "secondary"} className={`flex-1 ${kind === "approve" ? "" : "text-bad!"}`} onClick={() => setAsk({ kind, device: open })}>{label[kind]} device</Button>)}</div>}
      </Modal>}
      {ask && <DeviceDecision ask={ask} onClose={() => setAsk(null)} />}
    </>
  );
}
