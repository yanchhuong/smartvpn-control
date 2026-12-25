import { useState } from "react";
import type { Device, DeviceStatus } from "../sample/world";
import { useWorld } from "../sample/world";
import { Badge, Button, Confirm, KeyId, Modal, Notice, type Tone } from "../shared/ui";

const LOOK: Record<DeviceStatus, [string, Tone]> = { PENDING: ["Waiting", "warn"], APPROVED: ["Approved", "ok"], REJECTED: ["Rejected", "idle"], REVOKED: ["Revoked", "bad"] };
export const DeviceBadge = ({ status }: { status: DeviceStatus }) => <Badge tone={LOOK[status][1]}>{LOOK[status][0]}</Badge>;
export type Ask = { kind: "approve" | "reject" | "revoke"; device: Device };

/** Nothing is approved, rejected or revoked by one click. */
export function DeviceDecision({ ask, onClose }: { ask: Ask; onClose: () => void }) {
  const w = useWorld(), [same, setSame] = useState(false), d = ask.device;
  if (ask.kind === "reject") return <Confirm title={`Reject ${d.name}?`} action="Reject device" onClose={onClose} onConfirm={() => w.reject(d.id)}>It gets no access. This cannot be undone. To try again, the device needs a new enrollment code.</Confirm>;
  if (ask.kind === "revoke") return <Confirm title={`Revoke ${d.name}?`} action="Revoke device" onClose={onClose} onConfirm={() => w.revoke(d.id)}>Cloud refuses this device from now on and removes it from the configuration of its {w.peersOf(d.id).length} connected devices. This cannot be undone. To return, it must enroll again.</Confirm>;
  return (
    <Modal title={`Approve ${d.name}?`} onClose={onClose}>
      <p className="text-ink-2">Ask the person at the device to read you the identity key ID on their screen. It must be exactly this:</p>
      <div className="my-4 rounded-control bg-subtle p-4"><KeyId value={d.identityKeyId} /></div>
      <label className="flex cursor-pointer items-start gap-3"><input type="checkbox" checked={same} onChange={(e) => setSame(e.target.checked)} className="mt-0.5 size-5 shrink-0 accent-primary" /><span>I compared the ID with the device and it is the same</span></label>
      <div className="mt-4"><Notice tone="idle">Approval alone connects it to nothing. You choose its connections next.</Notice></div>
      <div className="mt-6 flex justify-end gap-3"><Button onClick={onClose}>Cancel</Button><Button kind="primary" disabled={!same} onClick={() => { w.approve(d.id); onClose(); }}>Approve device</Button></div>
    </Modal>
  );
}
