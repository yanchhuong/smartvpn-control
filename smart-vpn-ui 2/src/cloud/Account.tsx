import { useState } from "react";
import { EMAIL, TENANT, useWorld } from "../sample/world";
import { Badge, Button, Card, Facts, Field, PageHeader } from "../shared/ui";
import { passwordProblem } from "./SignIn";

export function Account() {
  const w = useWorld(), [f, setF] = useState({ old: "", next: "", again: "" }), [tried, setTried] = useState(false);
  const err = { old: f.old ? "" : "Enter your current password.", next: passwordProblem(f.next), again: f.again === f.next ? "" : "The two passwords are different." };
  const bind = (k: keyof typeof f) => ({ type: "password", value: f[k], onChange: (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value }), error: tried ? err[k] : "" });
  return (
    <><PageHeader title="My account"><Button onClick={() => w.setSession("out")}>Sign out</Button></PageHeader>
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <Card title="Profile"><Facts items={[["Email", EMAIL], ["Organization", TENANT], ["Role", w.role === "ADMIN" ? "Administrator" : "Viewer"], ["Two-step sign-in", <Badge tone="ok">On</Badge>], ["Session ends", "After 30 minutes idle, or 12 hours"]]} /><p className="mt-3 text-ink-2">If you lose your authenticator app, contact your Smart Axus operator. It cannot be reset here.</p></Card>
        <Card title="Change password"><form noValidate className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); setTried(true); if (!Object.values(err).some(Boolean)) { setF({ old: "", next: "", again: "" }); setTried(false); w.notify("Password changed. Your other sessions have ended."); } }}><Field label="Current password" autoComplete="current-password" {...bind("old")} /><Field label="New password" autoComplete="new-password" help="At least 12 characters." {...bind("next")} /><Field label="New password again" autoComplete="new-password" {...bind("again")} /><Button kind="primary" type="submit" className="w-fit">Change password</Button></form></Card>
      </div></>
  );
}
