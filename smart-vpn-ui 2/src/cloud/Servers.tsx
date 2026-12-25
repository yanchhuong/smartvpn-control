import { useState } from "react";
import { siteState, useWorld, type Site } from "../sample/world";
import { DataTable } from "../shared/DataTable";
import { ago } from "../shared/format";
import { Badge, Button, Card, Confirm, PageHeader } from "../shared/ui";
import { Globe, SITE } from "./Globe";

const TONE = { contact: "ok", waiting: "warn", silent: "bad" } as const;
export function Servers() {
  const w = useWorld(), [ask, setAsk] = useState<Site | null>(null);
  return <><PageHeader title="Local Servers" description="Management servers in your offices. Contact with Cloud does not show whether a tunnel is up." />
    <div className="grid items-start gap-4 xl:grid-cols-[1fr_1.35fr]"><Globe className="h-96" /><Card><DataTable label="Local Servers" noun="servers" rows={w.sites} getId={(s) => s.id} empty={null} columns={[
      { key: "n", label: "Server", sort: (s) => s.name, render: (s) => <><p className="font-medium xl:whitespace-nowrap">{s.name}</p><p className="text-xs text-ink-2">{s.city}</p></> }, { key: "s", label: "Status", sort: siteState, render: (s) => <Badge tone={TONE[siteState(s)]}>{SITE[siteState(s)][0]}</Badge> },
      { key: "l", label: "Last contact", wide: true, sort: (s) => s.lastSeenAt.getTime(), render: (s) => <span className="whitespace-nowrap">{ago(s.lastSeenAt)}</span> }, { key: "r", label: "Shared network", wide: true, render: (s) => (s.range ? <span className="font-mono text-[13px]">{s.range}</span> : <span className="text-ink-2">None</span>) },
      { key: "a", label: "", right: true, render: (s) => s.status === "PENDING" && w.role === "ADMIN" && <Button className="px-3!" onClick={() => setAsk(s)} aria-label={`Approve ${s.name}`}>Approve</Button> }]} /></Card></div>
    {ask && <Confirm title={`Approve ${ask.name}?`} action="Approve server" safe onClose={() => setAsk(null)} onConfirm={() => w.approveSite(ask.id)}>Approve it only if you know who registered this server in {ask.city}. It can then receive your organization's configuration. Its LAN gateway stays off.</Confirm>}</>;
}
