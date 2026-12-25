import { Link } from "react-router-dom";
import { useWorld } from "../sample/world";
import { plural, timeOnly } from "../shared/format";
import type { Attention } from "../shared/ui";

/** Sample readings of this machine. The Local Server can measure itself, unlike Cloud. */
export const LOAD: [string, number][] = [["CPU", 41], ["Memory", 62], ["Disk", 88], ["Database space", 23]];
const to = (path: string, text: string) => <Link to={path} className="font-medium text-primary-text hover:underline">{text}</Link>;
export function useServerAttention(): Attention[] {
  const w = useWorld(), s = w.server, waiting = s.sync.filter((x) => !x.sent).length, quiet = w.gateway.filter((g) => g.state !== "connected").length, full = LOAD.filter(([, v]) => v >= 85);
  return [
    ...(!s.online ? [{ id: "net", tag: "Offline", tone: "bad", title: "Cloud cannot be reached", detail: `Since ${timeOnly(s.lastSync)}. ${plural(waiting, "change")} waiting.`, action: to("/sync", "Open") } as Attention] : []),
    ...full.map(([n, v]): Attention => ({ id: n, tag: "High", tone: "warn", title: `${n} is ${v}% full`, detail: "The alert limit is 85%." })),
    ...(s.connector === "awaiting" ? [{ id: "gw", tag: "Waiting", tone: "info", title: "LAN gateway request", detail: "Waiting for authorization", action: to("/gateway", "Open") } as Attention] : []),
    ...(quiet ? [{ id: "quiet", tag: "Quiet", tone: "idle", title: `${plural(quiet, "device")} not connected`, detail: "They are allowed, but not connected now. This is normal if they are off.", action: to("/access", "Open") } as Attention] : []),
  ];
}
