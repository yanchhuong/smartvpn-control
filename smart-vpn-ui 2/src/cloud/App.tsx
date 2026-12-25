import { Link2, FileText, Server, KeyRound, LayoutDashboard, MonitorSmartphone } from "lucide-react";
import { Link, Route, Routes } from "react-router-dom";
import { Toast } from "../shared/Shell";
import { Empty } from "../shared/ui";
import { EMAIL, TENANT, useWorld } from "../sample/world";
import { useAttention } from "./attention";
import { Servers } from "./Servers";
import { Frame } from "./Frame";
import { SignIn } from "./SignIn";
import { Overview } from "./Overview";
import { Devices } from "./Devices";
import { Codes } from "./Codes";
import { Connections } from "./Connections";
import { AuditLog } from "./AuditLog";
import { Account } from "./Account";

export function CloudApp() {
  const w = useWorld(), admin = w.role === "ADMIN", alerts = useAttention(() => {}).length;
  if (w.session !== "in") return <><SignIn key={w.session} setup={w.session === "setup"} /><Toast toast={w.toast} /></>;
  const nav = [
    { to: "/", label: "Overview", icon: LayoutDashboard }, { to: "/devices", label: "Devices", icon: MonitorSmartphone, count: w.devices.filter((d) => d.status === "PENDING").length },
    { to: "/servers", label: "Local Servers", icon: Server, count: w.sites.filter((s) => s.status === "PENDING").length }, { to: "/codes", label: "Codes", icon: KeyRound }, { to: "/connections", label: "Connections", icon: Link2 },
    ...(admin ? [{ to: "/audit", label: "Audit log", icon: FileText }] : []),
  ];
  return (
    <><Routes><Route element={<Frame nav={nav} tenant={TENANT} role={admin ? "administrator" : "viewer"} alerts={alerts} hits={(t) => [...w.sites.filter((s) => `${s.name} ${s.city}`.toLowerCase().includes(t)).map((s) => ({ key: s.id, kind: "Server", text: s.name, note: s.city, to: "/servers" })), ...w.devices.filter((d) => `${d.name} ${d.identityKeyId}`.toLowerCase().includes(t)).map((d) => ({ key: d.id, kind: "Device", text: d.name, note: d.status.toLowerCase(), to: `/devices?open=${d.id}` }))]}
      account={<Link to="/account" aria-label={`My account, ${EMAIL}`} className="flex h-11 items-center gap-2.5 rounded-control bg-surface px-1.5 shadow-card xl:pr-3.5"><span className="grid size-8 place-items-center rounded-lg bg-primary-soft text-xs font-semibold text-primary-text">DS</span><span className="font-medium text-ink max-xl:sr-only">Dara Sok</span></Link>} />}>
      <Route index element={<Overview />} /><Route path="devices" element={<Devices />} /><Route path="servers" element={<Servers />} /><Route path="codes" element={<Codes />} /><Route path="connections" element={<Connections />} />
      {admin && <Route path="audit" element={<AuditLog />} />}<Route path="account" element={<Account />} />
      <Route path="*" element={<Empty title="Page not available" action={<Link to="/" className="font-medium text-primary-text">Go to overview</Link>}>It does not exist, or your role cannot open it.</Empty>} />
    </Route></Routes><Toast toast={w.toast} /></>
  );
}
