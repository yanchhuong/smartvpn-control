import { useEffect, useState } from "react";
import { Plus } from "lucide-react";
import { codeStatus, useWorld, type EnrollmentCode } from "../sample/world";
import { DataTable } from "../shared/DataTable";
import { dateTime, timeOnly } from "../shared/format";
import { Badge, Button, Card, Confirm, CopyButton, Empty, Field, Modal, Notice, PageHeader } from "../shared/ui";
import { useParam } from "../shared/useParam";

const TONE = { Active: "ok", Used: "idle", Expired: "idle", Revoked: "bad" } as const;
// Sample codes last 15 minutes. The real expiry comes from the API.
export function Codes() {
  const w = useWorld(), admin = w.role === "ADMIN", [creating, setCreating] = useParam("new"), [ask, setAsk] = useState<EnrollmentCode | null>(null);
  return (
    <>
      <PageHeader title="Enrollment codes" description="A code lets one device ask to join. It works once and expires quickly.">{admin && <Button kind="primary" onClick={() => setCreating("1")}><Plus size={18} />Create code</Button>}</PageHeader>
      <Card><DataTable label="Enrollment codes" noun="codes" rows={w.codes} getId={(c) => c.id} empty={<Empty title="No codes yet">Create a code to enroll the first device.</Empty>} columns={[
        { key: "label", label: "Label", sort: (c) => c.label, render: (c) => <span className="font-medium">{c.label || "No label"}</span> },
        { key: "status", label: "Status", sort: codeStatus, render: (c) => <Badge tone={TONE[codeStatus(c)]}>{codeStatus(c)}</Badge> },
        { key: "created", label: "Created", wide: true, sort: (c) => c.createdAt.getTime(), render: (c) => dateTime(c.createdAt) },
        { key: "end", label: "Ended", wide: true, render: (c) => codeStatus(c) === "Active" ? `Expires at ${timeOnly(c.expiresAt)}` : dateTime(c.revokedAt ?? c.usedAt ?? c.expiresAt) },
        ...(admin ? [{ key: "act", label: "", right: true, render: (c: EnrollmentCode) => codeStatus(c) === "Active" && <Button kind="quiet" className="px-3! text-bad!" onClick={() => setAsk(c)} aria-label={`Revoke code ${c.label}`}>Revoke</Button> }] : []),
      ]} /></Card>
      {creating && admin && <CreateCode onClose={() => setCreating("")} />}
      {ask && <Confirm title="Revoke this code?" action="Revoke code" onClose={() => setAsk(null)} onConfirm={() => w.revokeCode(ask.id)}>"{ask.label || "No label"}" stops working now. A device that already used it is not affected.</Confirm>}
    </>
  );
}

function CreateCode({ onClose }: { onClose: () => void }) {
  const w = useWorld(), [label, setLabel] = useState(""), [now, setNow] = useState(Date.now());
  // The API returns the code once. It lives only in this panel: not in storage, not in the URL.
  const [made, setMade] = useState<{ id: string; code: string; expiresAt: Date } | null>(null);
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, []);
  if (!made) return <Modal side title="Create enrollment code" onClose={onClose}><form className="flex flex-col gap-5" onSubmit={(e) => { e.preventDefault(); setMade(w.createCode(label.trim())); setNow(Date.now()); }}><Field label="Label" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={60} help="Who or what it is for. Only administrators see it." placeholder="Sokha, new laptop" autoFocus autoComplete="off" /><div className="flex gap-3"><Button kind="primary" type="submit" className="flex-1">Create code</Button><Button onClick={onClose}>Cancel</Button></div></form></Modal>;
  const left = Math.max(0, Math.floor((made.expiresAt.getTime() - now) / 1000)), used = !!w.codes.find((c) => c.id === made.id)?.usedAt;
  return (
    <Modal side title="Give this code to the person" onClose={onClose}><div className="flex flex-col gap-5">
      <div className="rounded-card bg-focal p-5 text-focal-text"><p className="font-mono text-[26px] leading-9 font-medium tracking-wide break-words select-all sm:text-[28px]">{made.code}</p><p className="mt-2 text-focal-muted">{used ? "Used" : left ? `Expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` : "Expired. Create a new one."}</p></div>
      <CopyButton value={made.code} label="code" />
      <Notice tone="warn">Copy it now. It cannot be shown again after you close this panel.</Notice>
      <ol className="list-decimal space-y-1.5 pl-5 text-ink-2"><li>They open Smart VPN Client and enter the code.</li><li>The device appears under Devices as Waiting.</li><li>You compare its key ID and approve it.</li></ol>
      <Button kind="primary" onClick={onClose}>Done</Button></div></Modal>
  );
}
