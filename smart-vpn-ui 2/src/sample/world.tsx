import { createContext, use, useMemo, useRef, useState, type ReactNode } from "react";
import nacl from "tweetnacl";
import { newId } from "../shared/format";

/**
 * Sample data shared by the three interfaces. Nothing here talks to a real server.
 * Cloud types follow the console API in cloud-api-slice-3.md, section 6. Where that document gives no field list
 * (connections, audit events, code status values) the shape below is an assumption.
 */
export type DeviceStatus = "PENDING" | "APPROVED" | "REJECTED" | "REVOKED";
export interface Device { id: string; name: string; status: DeviceStatus; identityKeyId: string; wireguardPublicKey: string; enrolledAt: Date; decidedAt: Date | null; decidedBy: string | null; revokedAt: Date | null; revokedBy: string | null; lastSeenAt: Date | null }
export interface EnrollmentCode { id: string; label: string; createdAt: Date; expiresAt: Date; usedAt: Date | null; revokedAt: Date | null }
export interface Connection { id: string; deviceAId: string; deviceBId: string; createdAt: Date; removedAt: Date | null }
export interface AuditEvent { id: string; at: Date; actor: "admin" | "device" | "system"; actorId: string; action: string; target: string; outcome: "SUCCESS" | "DENIED" }
export type Role = "ADMIN" | "VIEWER";
export type PeerState = "connected" | "waiting-for-handshake" | "handshake-stale" | "route-missing";
export type SyncItem = { id: string; what: string; version: number; at: Date; sent: boolean };
export interface Site { id: string; name: string; city: string; lat: number; lon: number; status: "PENDING" | "APPROVED"; lastSeenAt: Date; range: string }
export type Rule = { id: string; deviceId: string; range: string };

export const TENANT = "Angkor Supplies", EMAIL = "dara.sok@example.com", ME = "5d0c7f3e-dara", TUNNEL_RANGE = "10.201.0.0/24", CODE_MINUTES = 15;
const OTHER_ADMIN = "b81e42aa-rithy";
const min = (n: number) => new Date(Date.now() - n * 60000);
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const url = (s: string) => s.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const randomKey = () => b64(nacl.randomBytes(32));

const device = (id: string, name: string, status: DeviceStatus, enrolled: number, seen: number | null): Device => ({
  id, name, status, identityKeyId: url(randomKey()), wireguardPublicKey: randomKey(), enrolledAt: min(enrolled),
  decidedAt: status === "PENDING" ? null : min(enrolled - 9), decidedBy: status === "PENDING" ? null : ME,
  revokedAt: status === "REVOKED" ? min(300) : null, revokedBy: status === "REVOKED" ? OTHER_ADMIN : null, lastSeenAt: seen === null ? null : min(seen),
});
const PEOPLE = ["dara", "rithy", "kosal", "priya", "haruto", "jiwoo", "minjun", "chenda", "wei", "yuna", "pisey", "nita", "kenji", "mealea", "tola", "anita", "samnang", "hana", "virak", "arjun"];
const start = () => {
  const more = PEOPLE.flatMap((p, i) => [device(`d-${p}-l`, `${p}-laptop`, "APPROVED", 1100 + ((i * 7) % 20) * 930, i % 6 === 5 ? 1000 : i % 9), ...(i % 2 ? [] : [device(`d-${p}-p`, `${p}-pc`, "APPROVED", 1600 + ((i * 3) % 20) * 700, i % 8 === 4 ? 1500 : i % 7)])]);
  const devices = [
    device("d-hq", "hq-file-server", "APPROVED", 9000, 1), device("d-acc", "accounting-pc", "APPROVED", 8200, 4), device("d-bopha", "bopha-laptop", "APPROVED", 6100, 2),
    device("d-sr", "siemreap-branch-pc", "APPROVED", 4300, 12), device("d-vannak", "vannak-laptop", "APPROVED", 2900, 2890),
    device("d-sreymom", "sreymom-laptop", "PENDING", 18, 3), device("d-unknown", "DESKTOP-7QK2", "PENDING", 52, 40),
    device("d-old", "old-reception-pc", "REVOKED", 20000, 301), device("d-test", "test-machine", "REJECTED", 15000, 14980), ...more,
  ];
  const link = (a: string, b: string, m: number): Connection => ({ id: newId(), deviceAId: a, deviceBId: b, createdAt: min(m), removedAt: null });
  const code = (label: string, created: number, used: number | null, revoked: number | null): EnrollmentCode => ({ id: newId(), label, createdAt: min(created), expiresAt: min(created - CODE_MINUTES), usedAt: used === null ? null : min(used), revokedAt: revoked === null ? null : min(revoked) });
  const ev = (m: number, actor: AuditEvent["actor"], actorId: string, action: string, target: string, outcome: AuditEvent["outcome"] = "SUCCESS"): AuditEvent => ({ id: newId(), at: min(m), actor, actorId, action, target, outcome });
  return {
    devices,
    connections: [link("d-hq", "d-acc", 7900), link("d-hq", "d-bopha", 6000), link("d-hq", "d-sr", 4200), link("d-acc", "d-bopha", 5900), link("d-hq", "d-vannak", 2800), ...more.map((d, i) => link(i % 4 === 3 ? "d-acc" : "d-hq", d.id, (Date.now() - d.enrolledAt.getTime()) / 60000 - 30))],
    codes: [code("Warehouse, second PC", 4, null, null), code("Sreymom laptop", 24, 18, null), code("New PC at reception", 60, 52, null), code("Sent to wrong person", 130, null, 121), code("Warehouse tablet", 1500, null, null)],
    audit: [
      ev(6, "admin", ME, "Signed in", EMAIL), ev(18, "device", "d-sreymom", "Device enrolled", "sreymom-laptop"), ev(24, "admin", ME, "Enrollment code created", "Sreymom laptop"),
      ev(52, "device", "d-unknown", "Device enrolled", "DESKTOP-7QK2"), ev(121, "admin", ME, "Enrollment code revoked", "Sent to wrong person"), ev(300, "admin", OTHER_ADMIN, "Device revoked", "old-reception-pc"),
      ev(301, "device", "d-old", "Configuration requested", "old-reception-pc", "DENIED"), ev(610, "system", "-", "Sign-in refused", "root@example.com", "DENIED"), ev(2800, "admin", ME, "Connection allowed", "hq-file-server and vannak-laptop"),
    ],
    secrets: {} as Record<string, string>, // plain codes, only so the sample client can redeem them. The real Cloud stores a hash.
    sites: [
      { id: "s-hq", name: "HQ server", city: "Phnom Penh", lat: 11.56, lon: 104.92, status: "APPROVED", lastSeenAt: min(1), range: "192.168.10.0/24" }, { id: "s-sg", name: "Singapore office", city: "Singapore", lat: 1.35, lon: 103.82, status: "APPROVED", lastSeenAt: min(2), range: "192.168.20.0/24" },
      { id: "s-sel", name: "Seoul office", city: "Seoul", lat: 37.57, lon: 126.98, status: "PENDING", lastSeenAt: min(7), range: "" }, { id: "s-bom", name: "Mumbai office", city: "Mumbai", lat: 19.08, lon: 72.88, status: "APPROVED", lastSeenAt: min(1), range: "" },
      { id: "s-tyo", name: "Tokyo office", city: "Tokyo", lat: 35.68, lon: 139.69, status: "APPROVED", lastSeenAt: min(52), range: "192.168.40.0/24" },
    ] as Site[],
    session: "in" as "in" | "out" | "setup", role: "ADMIN" as Role,
    server: {
      registration: "registered" as "new" | "pending" | "registered", online: true, lastSync: min(1), connector: "active" as "off" | "awaiting" | "active", range: "192.168.10.0/24",
      rules: [...["d-bopha", "d-vannak", "d-sr"], ...more.slice(0, 15).map((d) => d.id)].map((deviceId, i) => ({ id: newId(), deviceId, range: i % 4 === 2 ? "192.168.10.20/32" : "192.168.10.0/24" })) as Rule[], sync: [{ id: "evt-1042", what: "Device list", version: 31, at: min(1), sent: true }, { id: "evt-1041", what: "Server status", version: 118, at: min(6), sent: true }, { id: "evt-1040", what: "Audit records", version: 57, at: min(6), sent: true }] as SyncItem[],
      audit: [{ id: newId(), at: min(1), who: "System", what: "Synchronized with Cloud" }, { id: newId(), at: min(95), who: "Local administrator", what: "Signed in to the dashboard" }],
    },
    client: { deviceId: null as string | null, tunnel: true, peerState: "connected" as PeerState },
  };
};
type State = ReturnType<typeof start>;
export type CodeStatus = "Active" | "Used" | "Expired" | "Revoked";
export const siteState = (s: Site): "waiting" | "contact" | "silent" => (s.status === "PENDING" ? "waiting" : Date.now() - s.lastSeenAt.getTime() < 15 * 60000 ? "contact" : "silent");
export const codeStatus = (c: EnrollmentCode): CodeStatus => (c.revokedAt ? "Revoked" : c.usedAt ? "Used" : c.expiresAt < new Date() ? "Expired" : "Active");

function useWorldValue() {
  const [s, setS] = useState(start), [toast, setToast] = useState<{ id: string; text: string } | null>(null), timer = useRef<number>(undefined), seq = useRef(1042);
  return useMemo(() => {
    const notify = (text: string) => { clearTimeout(timer.current); setToast({ id: newId(), text }); timer.current = window.setTimeout(() => setToast(null), 4000); };
    const log = (action: string, target: string, actor: AuditEvent["actor"] = "admin", actorId = ME, outcome: AuditEvent["outcome"] = "SUCCESS"): AuditEvent => ({ id: newId(), at: new Date(), actor, actorId, action, target, outcome });
    const name = (id: string) => s.devices.find((d) => d.id === id)?.name ?? "Unknown device";
    // The API re-checks permission and state on every call. These repeat its rules so the sample behaves the same way.
    const admin = () => { if (s.role !== "ADMIN") throw new Error("forbidden"); };
    const decide = (id: string, from: DeviceStatus, to: DeviceStatus) => {
      admin();
      const d = s.devices.find((x) => x.id === id);
      if (d?.status !== from) return notify("This device was already changed. The list is now up to date.");
      const now = new Date(), change: Partial<Device> = to === "REVOKED" ? { status: to, revokedAt: now, revokedBy: ME } : { status: to, decidedAt: now, decidedBy: ME };
      setS((o) => ({ ...o, devices: o.devices.map((x) => (x.id === id ? { ...x, ...change } : x)), audit: [log(`Device ${to.toLowerCase()}`, d.name), ...o.audit] }));
      notify(`${d.name} ${to.toLowerCase()}`);
    };
    const serverChange = (patch: Partial<State["server"]>, what: string, who = "Local administrator", syncs = true) => setS((o) => ({ ...o, server: {
      ...o.server, ...patch, audit: [{ id: newId(), at: new Date(), who, what }, ...o.server.audit],
      sync: syncs ? [{ id: `evt-${++seq.current}`, what, version: 1, at: new Date(), sent: o.server.online }, ...o.server.sync] : o.server.sync, lastSync: o.server.online && syncs ? new Date() : o.server.lastSync } }));
    /** A peer is only in effect while both devices are approved. */
    const peersOf = (id: string) => s.connections.filter((c) => !c.removedAt && (c.deviceAId === id || c.deviceBId === id)).map((c) => s.devices.find((d) => d.id === (c.deviceAId === id ? c.deviceBId : c.deviceAId))!).filter((d) => d.status === "APPROVED");
    // What the Go Engine on the gateway would report for each allowed device. Invented, but the same on every load.
    const gateway = s.server.connector !== "active" ? [] : [...new Set(s.server.rules.map((r) => r.deviceId))].flatMap((id, i) => {
      const d = s.devices.find((x) => x.id === id && x.status === "APPROVED"); if (!d) return [];
      const state: PeerState = i % 7 === 5 ? "handshake-stale" : i % 9 === 7 ? "waiting-for-handshake" : "connected", k = ((i * 37) % 19) + 1;
      return [{ device: d, state, handshake: state === "connected" ? 4 + ((i * 29) % 160) : state === "handshake-stale" ? 900 + i * 400 : null, down: state === "waiting-for-handshake" ? 0 : k * 0.42, up: state === "waiting-for-handshake" ? 0 : k * 0.13 }];
    });
    return {
      ...s, toast, gateway, notify, name, peersOf,
      reset: () => { setS(start()); notify("Sample data reset"); },
      setSession: (session: State["session"]) => setS((o) => ({ ...o, session })), setRole: (role: Role) => setS((o) => ({ ...o, role })),
      approve: (id: string) => decide(id, "PENDING", "APPROVED"), reject: (id: string) => decide(id, "PENDING", "REJECTED"), revoke: (id: string) => decide(id, "APPROVED", "REVOKED"),
      approveSite(id: string) {
        admin(); const site = s.sites.find((x) => x.id === id)!;
        setS((o) => ({ ...o, sites: o.sites.map((x) => (x.id === id ? { ...x, status: "APPROVED", lastSeenAt: new Date() } : x)), server: id === "s-hq" ? { ...o.server, registration: "registered" } : o.server, audit: [log("Local Server approved", site.name), ...o.audit] }));
        notify(`${site.name} approved`);
      },
      createCode(label: string) {
        admin();
        const abc = "ABCDEFGHJKMNPQRSTUVWXYZ23456789", bytes = nacl.randomBytes(12), code = Array.from(bytes, (b, i) => (i && i % 4 === 0 ? "-" : "") + abc[b % abc.length]).join("");
        const c: EnrollmentCode = { id: newId(), label, createdAt: new Date(), expiresAt: new Date(Date.now() + CODE_MINUTES * 60000), usedAt: null, revokedAt: null };
        setS((o) => ({ ...o, codes: [c, ...o.codes], secrets: { ...o.secrets, [code.replaceAll("-", "")]: c.id }, audit: [log("Enrollment code created", label || "No label"), ...o.audit] }));
        return { ...c, code };
      },
      revokeCode(id: string) { admin(); const c = s.codes.find((x) => x.id === id)!; setS((o) => ({ ...o, codes: o.codes.map((x) => (x.id === id ? { ...x, revokedAt: new Date() } : x)), audit: [log("Enrollment code revoked", c.label || "No label"), ...o.audit] })); notify("Code revoked"); },
      connect(a: string, b: string) { admin(); setS((o) => ({ ...o, connections: [{ id: newId(), deviceAId: a, deviceBId: b, createdAt: new Date(), removedAt: null }, ...o.connections], audit: [log("Connection allowed", `${name(a)} and ${name(b)}`), ...o.audit] })); notify("Connection allowed"); },
      removeConnection(c: Connection) { admin(); setS((o) => ({ ...o, connections: o.connections.map((x) => (x.id === c.id ? { ...x, removedAt: new Date() } : x)), audit: [log("Connection removed", `${name(c.deviceAId)} and ${name(c.deviceBId)}`), ...o.audit] })); notify("Connection removed"); },

      /** Client: makes both key pairs, then enrolls. Returns an error message, or nothing. One message for every bad code, as the API does. */
      async enroll(code: string, deviceName: string): Promise<string | undefined> {
        const c = s.codes.find((x) => x.id === s.secrets[code.toUpperCase().replace(/[\s-]/g, "")]);
        if (!c || codeStatus(c) !== "Active") return "This code cannot be used. Ask your administrator for a new one.";
        const identity = nacl.sign.keyPair().publicKey, hash = await crypto.subtle.digest("SHA-256", new Uint8Array(identity));
        const d: Device = { ...device(newId(), deviceName, "PENDING", 0, 0), identityKeyId: url(b64(new Uint8Array(hash))), wireguardPublicKey: b64(nacl.box.keyPair().publicKey) };
        setS((o) => ({ ...o, devices: [d, ...o.devices], codes: o.codes.map((x) => (x.id === c.id ? { ...x, usedAt: new Date() } : x)), client: { deviceId: d.id, tunnel: true, peerState: "connected" }, audit: [log("Device enrolled", d.name, "device", d.id), ...o.audit] }));
      },
      setClient: (p: Partial<State["client"]>) => setS((o) => ({ ...o, client: { ...o.client, ...p } })),
      quickEnroll() { // sample control: a client that is already approved and connected
        const d = device(newId(), "sokha-laptop", "APPROVED", 60, 0);
        setS((o) => ({ ...o, devices: [d, ...o.devices], connections: [{ id: newId(), deviceAId: d.id, deviceBId: "d-hq", createdAt: min(40), removedAt: null }, ...o.connections], client: { deviceId: d.id, tunnel: true, peerState: "connected" } }));
      },

      registerServer: () => { serverChange({ registration: "pending" }, "Registration sent to Cloud", undefined, false); setS((o) => ({ ...o, sites: o.sites.map((x) => (x.id === "s-hq" ? { ...x, status: "PENDING", lastSeenAt: new Date() } : x)) })); },
      setServer(p: Partial<State["server"]>, what: string) { serverChange(p, what, "System", false); },
      setOnline(online: boolean) { setS((o) => ({ ...o, server: { ...o.server, online, lastSync: online ? new Date() : o.server.lastSync, sync: online ? o.server.sync.map((x) => ({ ...x, sent: true })) : o.server.sync, audit: [{ id: newId(), at: new Date(), who: "System", what: online ? "Cloud connection restored" : "Cloud connection lost" }, ...o.server.audit] } })); },
      syncNow() { if (!s.server.online) return notify("Cloud still cannot be reached"); setS((o) => ({ ...o, server: { ...o.server, lastSync: new Date() } })); notify("Synchronized with Cloud"); },
      gatewaySample: (on: boolean) => setS((o) => ({ ...o, server: on ? { ...o.server, connector: "active", range: "192.168.10.0/24" } : { ...o.server, connector: "off", range: "", rules: [] } })),
      requestRoute: (range: string) => serverChange({ connector: "awaiting", range }, `Gateway requested for ${range}`),
      withdrawRoute: () => { serverChange({ connector: "off", range: "", rules: [] }, `Gateway withdrawn for ${s.server.range}`); notify("Gateway is off"); },
      addRule: (deviceId: string, range: string) => { serverChange({ rules: [{ id: newId(), deviceId, range }, ...s.server.rules] }, `Access allowed: ${name(deviceId)} to ${range}`); notify("Access allowed"); },
      removeRule: (r: Rule) => { serverChange({ rules: s.server.rules.filter((x) => x.id !== r.id) }, `Access removed: ${name(r.deviceId)} to ${r.range}`); notify("Access removed"); },
    };
  }, [s, toast]);
}
type World = ReturnType<typeof useWorldValue>;
const Ctx = createContext<World | null>(null);
export const WorldProvider = ({ children }: { children: ReactNode }) => <Ctx value={useWorldValue()}>{children}</Ctx>;
export const useWorld = () => { const w = use(Ctx); if (!w) throw new Error("useWorld must be used inside WorldProvider"); return w; };
