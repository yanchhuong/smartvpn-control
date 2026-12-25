import { useEffect, useRef } from "react";
import { Building2, Cloud, Server } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { useWorld, type PeerState } from "../sample/world";
import { Chart, gatewayTraffic } from "../shared/Chart";
import { plural, timeOnly } from "../shared/format";
import { AttentionList, Badge, Bar, Breakdown, Card, PageHeader, type Tone } from "../shared/ui";
import { LOAD, useServerAttention } from "./attention";

const link = "font-medium text-primary-text hover:underline";
const SAY: Record<PeerState, [string, Tone]> = { connected: ["Connected", "ok"], "handshake-stale": ["No recent answer", "idle"], "waiting-for-handshake": ["Never connected", "info"], "route-missing": ["Route missing", "bad"] };
const hs = (s: number | null) => (s === null ? "Never" : s < 60 ? `${s} s ago` : s < 3600 ? `${Math.floor(s / 60)} min ago` : `${Math.floor(s / 3600)} h ago`);

function PathPanel({ className }: { className: string }) {
  const w = useWorld(), s = w.server, on = s.connector === "active", n = w.gateway.filter((g) => g.state === "connected").length;
  const node = (Icon: typeof Cloud, name: string, note: string, good: boolean) => <div className="flex items-center gap-4"><span className={`grid size-13 shrink-0 place-items-center rounded-full border-2 ${good ? "border-[#5FE3B0] text-[#5FE3B0]" : "border-dashed border-[#5a6b83] text-focal-muted"}`}><Icon size={22} strokeWidth={1.75} /></span><div className="min-w-0"><p className="text-[15px] font-semibold">{name}</p><p className="text-focal-muted">{note}</p></div></div>;
  const line = (good: boolean, text: string) => <div className="flex min-h-9 flex-1 items-stretch gap-4"><span className="flex w-13 shrink-0 justify-center"><i className={`border-l-2 ${good ? "border-[#5FE3B0]" : "border-dashed border-[#5a6b83]"}`} /></span><span className="self-center text-xs text-focal-muted">{text}</span></div>;
  return <section aria-label="How this server is connected" className={`flex min-w-0 flex-col rounded-card bg-focal p-5 text-focal-text dark:shadow-card ${className}`}><h2 className="mb-4 text-[15px] font-semibold">Connections of this server</h2>
    {node(Cloud, "Smart Axus Cloud", s.online ? "Reachable" : "Cannot be reached", s.online)}{line(s.online, s.online ? `Last sync ${timeOnly(s.lastSync)}` : `No sync since ${timeOnly(s.lastSync)}`)}{node(Server, "HQ server", "Dashboard, API and database are running", true)}{line(on, on ? `Gateway on, ${plural(n, "remote device")} connected` : s.connector === "awaiting" ? "Gateway waiting for authorization" : "Gateway off")}{node(Building2, "Office network", on ? s.range : "Not shared with the VPN", on)}</section>;
}

export function Overview() {
  const w = useWorld(), s = w.server, on = s.connector === "active", items = useServerAttention(), [params] = useSearchParams(), box = useRef<HTMLDivElement>(null), n = (x: PeerState) => w.gateway.filter((g) => g.state === x).length;
  useEffect(() => { if (params.get("focus")) box.current?.scrollIntoView({ block: "center" }); }, [params]);
  const top = [...w.gateway].filter((g) => g.state === "connected").sort((a, b) => b.down - a.down).slice(0, 5);
  return (
    <><PageHeader title="Overview" description={s.online ? "This server is working normally" : "This server is working without Cloud"} />
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-12">
        <PathPanel className="sm:col-span-2 lg:col-span-6" />
        <Card title="Connected through the gateway" className="flex flex-col lg:col-span-3">{on ? <Breakdown value={n("connected")} note={`of ${w.gateway.length} allowed devices`} parts={[{ label: "Connected", n: n("connected"), color: "bg-data-1", to: "/access" }, { label: "No recent answer", n: n("handshake-stale"), color: "bg-control", to: "/access" }, { label: "Never connected", n: n("waiting-for-handshake"), color: "bg-data-2", to: "/access" }]} /> : <><p className="text-ink-2">The gateway is {s.connector === "off" ? "off" : "waiting for authorization"}, so remote devices cannot reach printers, file shares or other machines in this office through this server.</p><Link to="/gateway" className={`mt-4 ${link}`}>{s.connector === "off" ? "Set up the gateway" : "View the request"}</Link></>}</Card>
        <Card title="Server load" className="flex flex-col lg:col-span-3" action={<span className="text-xs text-ink-2">Now</span>}><div className="flex flex-1 flex-col justify-between gap-4">{LOAD.map(([name, v]) => <div key={name} className="flex flex-col gap-2"><span className="flex justify-between"><span>{name}</span><b className={`font-medium ${v >= 85 ? "text-warn" : ""}`}>{v}%</b></span><Bar value={v} tone={v >= 85 ? "warn" : "primary"} /></div>)}</div></Card>
        {on ? <Chart title="Gateway traffic" {...gatewayTraffic} className="sm:col-span-2 lg:col-span-8" /> : <Card title="Gateway traffic" className="sm:col-span-2 lg:col-span-8"><p className="text-ink-2">Traffic appears here when the gateway is on.</p></Card>}
        <div ref={box} className="min-w-0 sm:col-span-2 lg:col-span-4"><Card title="Needs attention" className="h-full"><AttentionList items={items} /></Card></div>
        {!s.online && <Card title="During an outage" className="sm:col-span-2 lg:col-span-12"><div className="grid gap-6 sm:grid-cols-2"><div><p className="mb-2 font-medium text-ok">Keeps working</p><ul className="list-disc space-y-1 pl-5 text-ink-2"><li>This dashboard and the saved device list</li><li>Changes to local access, within saved authority</li><li>Tunnels that were already authorized, where the network allows</li></ul></div><div><p className="mb-2 font-medium text-warn">May stop until Cloud is back</p><ul className="list-disc space-y-1 pl-5 text-ink-2"><li>Enrolling new devices</li><li>Setting up new remote connections</li><li>Remote access, if the office Internet itself is down</li></ul></div></div></Card>}
        {on && <Card title="Busiest devices now" className="sm:col-span-2 lg:col-span-8" action={<Link to="/access" className={link}>All access</Link>}><table className="w-full"><thead><tr className="bg-subtle text-left text-xs text-ink-2 [&>th]:h-10 [&>th]:px-3 [&>th]:font-medium"><th className="rounded-l-control">Device</th><th className="max-sm:hidden">Status</th><th className="max-md:hidden">Last handshake</th><th className="text-right">Down</th><th className="rounded-r-control text-right">Up</th></tr></thead><tbody className="divide-y divide-line">{top.map((g) => <tr key={g.device.id} className="[&>td]:h-13 [&>td]:px-3"><td className="font-medium">{g.device.name}</td><td className="max-sm:hidden"><Badge tone={SAY[g.state][1]}>{SAY[g.state][0]}</Badge></td><td className="max-md:hidden">{hs(g.handshake)}</td><td className="text-right whitespace-nowrap">{g.down.toFixed(1)} Mbps</td><td className="text-right whitespace-nowrap">{g.up.toFixed(1)} Mbps</td></tr>)}</tbody></table></Card>}
        <Card title="Recent local activity" className={`sm:col-span-2 ${on ? "lg:col-span-4" : "lg:col-span-12"}`} action={<Link to="/audit" className={link}>Local audit</Link>}><ul className="flex flex-col gap-3.5">{s.audit.slice(0, 6).map((a) => <li key={a.id} className="flex gap-3"><time className="w-10 shrink-0 text-ink-2">{timeOnly(a.at)}</time><span className="min-w-0 break-words">{a.what}</span></li>)}</ul></Card>
      </div></>
  );
}
