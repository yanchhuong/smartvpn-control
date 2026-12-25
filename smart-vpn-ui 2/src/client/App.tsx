import { useEffect, useState } from "react";
import { Activity, CircleAlert, CircleCheck, CircleX, Laptop, Power, ShieldCheck } from "lucide-react";
import { Logo, ThemeButton, Toast } from "../shared/Shell";
import { Chart, clientTraffic } from "../shared/Chart";
import { Button, Card, CopyButton, Facts, Field, KeyId, Notice, Tabs } from "../shared/ui";
import { TENANT, useWorld, type Device, type PeerState } from "../sample/world";

/** Everyday words for the Go Engine's peer states (go-engine-slice-2.md, section 6). The engine decides the state. This only explains it. */
const SAY: Record<PeerState | "off", { title: string; help: string; short: string; color: string }> = {
  connected: { title: "Connected", short: "Connected", help: "Traffic to your allowed devices is encrypted.", color: "#5FE3B0" },
  "waiting-for-handshake": { title: "Trying to connect", short: "No answer yet", help: "The other device has never answered. Check that it is on and has Internet.", color: "#7DB2FF" },
  "handshake-stale": { title: "No recent answer", short: "No recent answer", help: "The last answer was over 3 minutes ago. The other device may be off, or the connection may just be idle.", color: "#FFC56B" },
  "route-missing": { title: "Not protected", short: "Route missing", help: "Windows would send this traffic outside the tunnel. Do not open company systems. Disconnect, then connect again.", color: "#FF9AA2" },
  off: { title: "Disconnected", short: "Off", help: "Company devices are out of reach. Your other Internet use works as normal.", color: "#9AA8BD" },
};
const HELP = "Contact your administrator";

export function ClientApp() {
  const w = useWorld(), me = w.devices.find((d) => d.id === w.client.deviceId);
  return <div className="grid min-h-dvh pb-16 place-items-center px-0 sm:px-4 sm:py-8">
    <div className="flex w-full flex-col bg-canvas max-sm:min-h-[calc(100dvh-64px)] sm:min-h-[760px] sm:max-w-110 sm:rounded-card sm:shadow-pop">
      <header className="flex items-center gap-3 px-5 pt-5 pb-3"><Logo /><div className="min-w-0 flex-1"><p className="font-semibold">Smart VPN</p>{me && <p className="truncate text-xs text-ink-2">{TENANT}</p>}</div><ThemeButton /></header>
      <main className="flex flex-1 flex-col px-5 pb-6">{!me ? <Enroll /> : me.status === "APPROVED" ? <Home me={me} /> : <Waiting me={me} />}</main>
    </div><Toast toast={w.toast} /></div>;
}

function Enroll() {
  const w = useWorld(), [code, setCode] = useState(""), [name, setName] = useState("SOKHA-PC"), [error, setError] = useState(""), [tried, setTried] = useState(false), [busy, setBusy] = useState(false);
  const clean = code.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12), shown = clean.match(/.{1,4}/g)?.join("-") ?? "";
  const codeErr = clean.length < 12 ? "Enter all 12 characters of the code." : "", nameErr = name.trim() ? "" : "Enter a name for this device.";
  return <form noValidate className="flex flex-1 flex-col" onSubmit={async (e) => { e.preventDefault(); setTried(true); if (codeErr || nameErr) return; setBusy(true); try { setError((await w.enroll(code, name.trim())) ?? ""); } catch { setError("This device could not create its keys. Try again."); } setBusy(false); }}>
    <h1 className="mt-5 text-2xl font-semibold tracking-tight">Join your company network</h1><p className="mt-1 mb-6 text-ink-2">Your administrator gives you a code. It works once and expires quickly.</p>
    <div className="flex flex-col gap-4"><Field label="Enrollment code" value={shown} onChange={(e) => { setCode(e.target.value); setError(""); }} error={error || (tried ? codeErr : "")} placeholder="XXXX-XXXX-XXXX" autoComplete="off" spellCheck={false} style={{ fontFamily: "var(--font-mono)", letterSpacing: ".04em" }} /><Field label="Name of this device" value={name} maxLength={60} onChange={(e) => setName(e.target.value)} error={tried ? nameErr : ""} help="Your administrator sees this name." /></div>
    <p className="mt-5 flex gap-3 rounded-control bg-surface p-4 text-ink-2 shadow-card"><ShieldCheck size={20} className="shrink-0 text-ok" />Smart VPN creates this device's keys here. The private keys never leave it.</p>
    <Button kind="primary" type="submit" disabled={busy} className="mt-auto h-12!">{busy ? "Creating keys" : "Ask to join"}</Button></form>;
}

function Waiting({ me }: { me: Device }) {
  const w = useWorld();
  if (me.status !== "PENDING") return <div className="flex flex-1 flex-col"><CircleX size={40} strokeWidth={1.5} className="mt-10 text-bad" /><h1 className="mt-4 text-2xl font-semibold tracking-tight">{me.status === "REVOKED" ? "Access was removed" : "Request was rejected"}</h1><p className="mt-2 text-ink-2">{me.status === "REVOKED" ? "An administrator removed this device from the company network. Smart VPN has disconnected." : "An administrator did not approve this device."} {HELP} if you think this is a mistake. To join again you need a new code.</p><Button kind="primary" className="mt-auto h-12!" onClick={() => w.setClient({ deviceId: null })}>Enter a new code</Button></div>;
  return <div className="flex flex-1 flex-col"><h1 className="mt-5 text-2xl font-semibold tracking-tight">Waiting for approval</h1><p className="mt-1 text-ink-2">Your administrator will ask you to read this ID. It proves the request came from this device.</p>
    <div className="my-6 rounded-card bg-focal p-5 text-focal-text"><p className="mb-3 text-xs text-focal-muted">Identity key ID of {me.name}</p><KeyId value={me.identityKeyId} /></div><CopyButton value={me.identityKeyId} label="identity key ID" />
    <p className="mt-auto rounded-control bg-surface p-4 text-ink-2 shadow-card">You can close this window. Smart VPN keeps checking and continues after approval.</p></div>;
}

function Home({ me }: { me: Device }) {
  const w = useWorld(), [tab, setTab] = useState<"home" | "checks" | "device">("home"), peers = w.peersOf(me.id), on = w.client.tunnel;
  // One sample setting applies to the first peer. The others stay connected.
  const state = (i: number): PeerState | "off" => (!on ? "off" : i === 0 ? w.client.peerState : "connected"), all = peers.map((_, i) => state(i));
  const worst = (["route-missing", "waiting-for-handshake", "handshake-stale"] as const).find((s) => all.includes(s)) ?? (on ? "connected" : "off"), some = all.includes("connected") && worst !== "connected" && worst !== "route-missing";
  const say = SAY[worst], title = some ? "Partly connected" : say.title;
  const [checked, setChecked] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setChecked(new Date()), 5000); return () => clearInterval(t); }, []);
  const report = () => `Smart VPN report, ${checked.toISOString()}\nDevice: ${me.name} (${me.id})\nIdentity key ID: ${me.identityKeyId}\n${peers.map((p, i) => `${p.name}: ${on ? state(i) : "interface-down"}`).join("\n") || "No peers in configuration"}`;
  const CHECKS: [string, PeerState | "off"][] = [["Tunnel is on", "off"], ["The other device has answered", "waiting-for-handshake"], ["It answered in the last 3 minutes", "handshake-stale"], ["Traffic goes into the tunnel", "route-missing"]];
  return <div className="flex flex-1 flex-col gap-4">
    <Tabs label="Sections" value={tab} onChange={setTab} items={[{ value: "home", label: "Connection" }, { value: "checks", label: "Diagnostics" }, { value: "device", label: "This device" }]} />
    {tab === "home" && <>
      {peers.length ? <section aria-live="polite" className="rounded-card bg-focal p-6 text-focal-text"><span className="grid size-14 place-items-center rounded-full border-2" style={{ borderColor: say.color, color: say.color }}>{worst === "connected" ? <ShieldCheck size={26} /> : worst === "off" ? <Power size={24} /> : worst === "route-missing" ? <CircleX size={26} /> : <CircleAlert size={26} />}</span><h1 className="mt-4 text-[28px] leading-9 font-semibold tracking-tight">{title}</h1><p className="mt-1 text-focal-muted">{say.help}</p></section>
        : <section className="rounded-card bg-focal p-6 text-focal-text"><h1 className="text-2xl font-semibold tracking-tight">Approved, nothing to reach yet</h1><p className="mt-1 text-focal-muted">Your administrator has not allowed this device to connect to anything. Ask them which devices you need.</p></section>}
      {peers.length > 0 && <Card title="Allowed devices"><ul className="-my-2 divide-y divide-line">{peers.map((p, i) => <li key={p.id} className="flex min-h-13 items-center gap-3"><Laptop size={18} className="shrink-0 text-ink-2" /><span className="min-w-0 flex-1 truncate font-medium">{p.name}</span><span className={`text-[13px] ${state(i) === "connected" ? "text-ok" : state(i) === "route-missing" ? "text-bad" : state(i) === "handshake-stale" ? "text-warn" : "text-ink-2"}`}>{SAY[state(i)].short}</span></li>)}</ul></Card>}
      {on && worst !== "waiting-for-handshake" && peers.length > 0 && <Chart title="Traffic" compact {...clientTraffic} />}
      {peers.length > 0 && <Button kind={on ? "secondary" : "primary"} className="mt-auto h-12!" onClick={() => w.setClient({ tunnel: !on })}><Power size={18} />{on ? "Disconnect" : "Connect"}</Button>}</>}
    {tab === "checks" && <>{peers.length ? peers.map((p, i) => { const fail = CHECKS.findIndex(([, s]) => s === state(i)); return <Card key={p.id} title={p.name}><ul className="flex flex-col gap-3">{CHECKS.map(([text], k) => <li key={text} className="flex items-center gap-3">{fail === -1 || k < fail ? <CircleCheck size={20} className="shrink-0 text-ok" /> : k === fail ? <CircleX size={20} className="shrink-0 text-bad" /> : <span aria-hidden className="ml-[9px] mr-[9px] h-0.5 w-0.5 rounded bg-ink-2" />}<span className={fail !== -1 && k > fail ? "text-ink-2" : ""}>{text}<span className="sr-only">: {fail === -1 || k < fail ? "passed" : k === fail ? "failed" : "not checked"}</span></span></li>)}</ul>{fail !== -1 && <p className="mt-4 rounded-control bg-subtle p-3 text-ink-2">{SAY[state(i)].help}</p>}</Card>; }) : <Notice tone="idle">There is nothing to check. Your configuration lists no devices.</Notice>}
      <div className="mt-auto flex items-center justify-between gap-3 text-ink-2"><span className="flex items-center gap-2"><Activity size={16} />Checked {checked.toLocaleTimeString("en-GB")}</span><CopyButton value={report()} label="report" /></div><p className="text-xs text-ink-2">The report has no private keys. Send it to your administrator if you need help.</p></>}
    {tab === "device" && <><Card title={me.name}><Facts items={[["Organization", TENANT], ["Status", "Approved"], ["Device ID", <span className="font-mono text-[13px] break-all">{me.id}</span>], ["Role", "Client"]]} /></Card><Card title="Identity key ID" action={<CopyButton value={me.identityKeyId} label="identity key ID" />}><KeyId value={me.identityKeyId} /></Card><Card title="WireGuard public key" action={<CopyButton value={me.wireguardPublicKey} label="public key" />}><p className="font-mono text-[13px] break-all">{me.wireguardPublicKey}</p></Card></>}
  </div>;
}
