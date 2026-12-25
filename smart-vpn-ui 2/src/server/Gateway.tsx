import { useState } from "react";
import { CircleCheck, CircleDashed } from "lucide-react";
import { Link } from "react-router-dom";
import { rangeProblem } from "../shared/cidr";
import { TUNNEL_RANGE, useWorld } from "../sample/world";
import { Badge, Button, Card, Confirm, Facts, Field, Notice, PageHeader } from "../shared/ui";

const PREP: [string, string][] = [["fw", "The office firewall allows this server to forward traffic"], ["back", "The office router has a return route to the VPN, or this server uses address translation"], ["same", "No branch or remote site uses the same address range"]];
export function Gateway() {
  const w = useWorld(), s = w.server, [range, setRange] = useState("192.168.10.0/24"), [tried, setTried] = useState(false), [done, setDone] = useState<string[]>([]), [off, setOff] = useState(false);
  const problem = rangeProblem(range, [{ range: TUNNEL_RANGE, name: "the VPN's own range" }]), ready = done.length === PREP.length;
  return (
    <><PageHeader title={<span className="flex flex-wrap items-center gap-3">LAN gateway<Badge tone={s.connector === "active" ? "ok" : s.connector === "awaiting" ? "info" : "idle"}>{{ off: "Off", awaiting: "Waiting for authorization", active: "On" }[s.connector]}</Badge></span>} description="Lets authorized VPN devices reach the office network through this server." />
      {s.connector === "off" && <form noValidate className="grid items-start gap-4 lg:grid-cols-[1.4fr_1fr]" onSubmit={(e) => { e.preventDefault(); setTried(true); if (!problem && ready) w.requestRoute(range.trim()); }}>
        <Card title="Request the gateway"><Field label="Office network range" value={range} onChange={(e) => setRange(e.target.value)} error={tried || range !== "192.168.10.0/24" ? problem : ""} help="The addresses used in this office." style={{ fontFamily: "var(--font-mono)" }} autoComplete="off" />
          <fieldset className="mt-6 flex flex-col gap-3"><legend className="mb-3 font-medium">Confirm before you ask</legend>{PREP.map(([id, text]) => <label key={id} className="flex cursor-pointer items-start gap-3"><input type="checkbox" checked={done.includes(id)} onChange={(e) => setDone(e.target.checked ? [...done, id] : done.filter((x) => x !== id))} className="mt-0.5 size-5 shrink-0 accent-primary" />{text}</label>)}</fieldset>
          <Button kind="primary" type="submit" className="mt-6" disabled={!ready}>Request authorization</Button></Card>
        <Card title="What happens next"><ol className="list-decimal space-y-3 pl-5 text-ink-2"><li>The request waits for authorization. This server cannot turn the gateway on by itself.</li><li>After authorization the Go Engine checks forwarding and routes, then starts.</li><li>Nobody reaches the office network until you also allow it under Access.</li></ol></Card></form>}
      {s.connector === "awaiting" && <Card title={`Request for ${s.range}`}><ol className="mb-6 flex flex-col gap-4">{([["Range checked", true], ["Authorization for this server and range", false], ["Forwarding, firewall and return route checked", false], ["Gateway starts", false]] as [string, boolean][]).map(([t, ok]) => <li key={t} className={`flex items-center gap-3 ${ok ? "" : "text-ink-2"}`}>{ok ? <CircleCheck size={22} className="text-ok" /> : <CircleDashed size={22} />}{t}</li>)}</ol><Button onClick={w.withdrawRoute}>Cancel request</Button></Card>}
      {s.connector === "active" && <><div className="grid items-start gap-4 lg:grid-cols-2"><Card title="Shared network"><Facts items={[["Range", <span className="font-mono text-[13px]">{s.range}</span>], ["Devices with access", `${new Set(s.rules.map((r) => r.deviceId)).size}`]]} />{!s.rules.length && <div className="mt-3"><Notice tone="warn">The gateway is on, but no device is allowed to use it. <Link to="/access" className="font-medium underline">Allow access</Link></Notice></div>}</Card>
        <Card title="Checks"><ul className="flex flex-col gap-3.5">{["The gateway's tunnel interface is up", "Forwarding is on", "The office network answers", "Replies find their way back to the VPN"].map((t) => <li key={t} className="flex items-center gap-3"><CircleCheck size={20} className="shrink-0 text-ok" />{t}</li>)}</ul></Card></div>
        <Button className="w-fit text-bad!" onClick={() => setOff(true)}>Turn off gateway</Button></>}
      {off && <Confirm title="Turn off the gateway?" action="Turn off gateway" onClose={() => setOff(false)} onConfirm={w.withdrawRoute}>Remote devices lose access to {s.range} now, and its {s.rules.length} access rules are removed. To turn it on again you need a new authorization.</Confirm>}</>
  );
}
