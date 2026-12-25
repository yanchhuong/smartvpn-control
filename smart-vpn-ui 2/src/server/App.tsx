import { FileText, LayoutDashboard, MonitorSmartphone, Network, RefreshCw, SlidersHorizontal, WifiOff } from "lucide-react";
import { Link, Route, Routes } from "react-router-dom";
import { Logo, Shell, ThemeButton, Toast } from "../shared/Shell";
import { timeOnly } from "../shared/format";
import { Empty, Notice } from "../shared/ui";
import { TENANT, useWorld } from "../sample/world";
import { useServerAttention } from "./attention";
import { Setup } from "./Setup";
import { Overview } from "./Overview";
import { Gateway } from "./Gateway";
import { LocalAudit, LocalDevices, Rules, Sync } from "./pages";

export function ServerApp() {
  const w = useWorld(), s = w.server, alerts = useServerAttention().length, waiting = s.sync.filter((x) => !x.sent).length;
  if (s.registration !== "registered") return <><div className="grid min-h-dvh place-items-center px-4 py-10"><div className="w-full max-w-120"><div className="mb-5 flex items-center gap-3 text-base font-semibold"><Logo size={36} /><span className="flex-1">Smart VPN Local Server</span><ThemeButton /></div><Setup /></div></div><Toast toast={w.toast} /></>;
  const nav = [{ to: "/", label: "Overview", icon: LayoutDashboard }, { to: "/devices", label: "Devices", icon: MonitorSmartphone }, { to: "/gateway", label: "LAN gateway", icon: Network }, { to: "/access", label: "Access", icon: SlidersHorizontal }, { to: "/sync", label: "Cloud sync", icon: RefreshCw, count: s.sync.filter((x) => !x.sent).length }, { to: "/audit", label: "Local audit", icon: FileText }];
  return <><Routes><Route element={<Shell product="Local Server" nav={nav} alerts={alerts} searchLabel="Search device" hits={(t) => w.devices.filter((d) => d.name.toLowerCase().includes(t)).map((d) => ({ key: d.id, kind: "Device", text: d.name, note: d.status.toLowerCase(), to: `/devices?q=${encodeURIComponent(d.name)}` }))}
    side={<div className="flex flex-col gap-1 rounded-card bg-subtle p-4"><span className="font-semibold">Cloud sync</span><span className="text-xs text-ink-2">{s.online ? "Up to date" : `Offline, ${waiting} waiting`}</span><span className="text-xs text-ink-2">Last sync {timeOnly(s.lastSync)}</span></div>} context={<><p className="truncate font-semibold">HQ server</p><p className="text-xs text-ink-2">{TENANT}</p></>} account={<span className="grid size-11 shrink-0 place-items-center rounded-control bg-surface text-xs font-semibold text-primary-text dark:shadow-card" aria-label="Local administrator" role="img">LA</span>}
    banner={!s.online && <Notice tone="warn"><p className="flex items-start gap-2.5"><WifiOff size={18} className="mt-px shrink-0" /><span><b className="font-semibold">No connection to Cloud since {timeOnly(s.lastSync)}.</b> You can keep working here. Changes wait and are sent when the connection returns. New devices cannot join until then.</span></p></Notice>} />}>
    <Route index element={<Overview />} /><Route path="devices" element={<LocalDevices />} /><Route path="gateway" element={<Gateway />} /><Route path="access" element={<Rules />} /><Route path="sync" element={<Sync />} /><Route path="audit" element={<LocalAudit />} />
    <Route path="*" element={<Empty title="Page not found" action={<Link to="/" className="font-medium text-primary-text">Go to overview</Link>}>This address does not match any page.</Empty>} />
  </Route></Routes><Toast toast={w.toast} /></>;
}
