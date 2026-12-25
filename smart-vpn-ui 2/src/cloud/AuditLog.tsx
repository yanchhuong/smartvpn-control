import { useState } from "react";
import { ME, useWorld } from "../sample/world";
import { dateTime, zone } from "../shared/format";
import { Badge, Button, Card, PageHeader } from "../shared/ui";

const PAGE = 8;
/** GET /audit-events pages with limit and before, newest first, so this page loads more instead of numbering pages. */
export function AuditLog() {
  const w = useWorld(), [n, setN] = useState(PAGE), who = (a: (typeof w.audit)[number]) => (a.actor === "system" ? "System" : a.actor === "device" ? `Device ${w.name(a.actorId)}` : a.actorId === ME ? "You" : `Administrator ${a.actorId}`);
  return (
    <><PageHeader title="Audit log" description={`Nobody can change or delete these records. Times in ${zone}.`} />
      <Card><ol className="divide-y divide-line">{w.audit.slice(0, n).map((a) => <li key={a.id} className="grid gap-x-4 gap-y-1 py-3.5 sm:grid-cols-[120px_1fr_auto] lg:grid-cols-[130px_1.4fr_1fr_auto] lg:items-center">
        <time className="text-ink-2">{dateTime(a.at)}</time><p className="min-w-0 break-words"><b className="font-medium">{a.action}</b> <span className="text-ink-2">{a.target}</span></p><p className="text-ink-2 sm:max-lg:col-start-2">{who(a)}</p><div className="sm:max-lg:col-start-3 sm:max-lg:row-start-1">{a.outcome === "DENIED" ? <Badge tone="bad">Refused</Badge> : <Badge tone="idle">Done</Badge>}</div></li>)}</ol>
        {n < w.audit.length && <div className="pt-4 text-center"><Button onClick={() => setN(n + PAGE)}>Show older</Button></div>}</Card></>
  );
}
