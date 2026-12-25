import { Link } from "react-router-dom";
import { siteState, useWorld } from "../sample/world";
import { ago } from "../shared/format";
import { Button, type Attention } from "../shared/ui";
import type { Ask } from "./device";

export const linkClass = "font-medium text-primary-text hover:underline";
/** What needs an administrator, worked out from data Cloud really has. */
export function useAttention(onAsk: (a: Ask) => void): Attention[] {
  const w = useWorld(), admin = w.role === "ADMIN", waiting = w.devices.filter((d) => d.status === "PENDING");
  return [
    ...waiting.map((d): Attention => ({ id: d.id, tag: "Waiting", tone: "warn", title: d.name, detail: `Device enrolled ${ago(d.enrolledAt).toLowerCase()}`, action: admin ? <Button className="h-9! px-3!" aria-label={`Approve ${d.name}`} onClick={() => onAsk({ kind: "approve", device: d })}>Approve</Button> : <Link to={`/devices?open=${d.id}`} className={linkClass}>Open</Link> })),
    ...w.sites.filter((s) => s.status === "PENDING").map((s): Attention => ({ id: s.id, tag: "Waiting", tone: "warn", title: s.name, detail: "Local Server registered", action: <Link to="/servers" className={linkClass}>Open</Link> })),
    ...w.sites.filter((s) => siteState(s) === "silent").map((s): Attention => ({ id: s.id, tag: "Silent", tone: "bad", title: s.name, detail: `Last contact ${ago(s.lastSeenAt)}`, action: <Link to="/servers" className={linkClass}>Open</Link> })),
  ];
}
