import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { Logo, ThemeButton } from "../shared/Shell";
import { Button, CopyButton, Field } from "../shared/ui";
import { EMAIL, useWorld } from "../sample/world";

/** The API's limits: 12 characters at least, 72 bytes at most (bcrypt ignores the rest). */
export const passwordProblem = (p: string) => (p.length < 12 ? "Use at least 12 characters." : new TextEncoder().encode(p).length > 72 ? "This password is too long." : "");
const sixDigits = (c: string) => (/^\d{6}$/.test(c) ? "" : "Enter the 6 digits from your authenticator app.");
const SAMPLE_KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

export function SignIn({ setup }: { setup: boolean }) {
  const w = useWorld(), [step, setStep] = useState<"password" | "code" | "new" | "app">(setup ? "new" : "password");
  const [f, setF] = useState({ email: EMAIL, password: "", code: "", next: "", again: "" }), [tried, setTried] = useState(false), [qr, setQr] = useState("");
  useEffect(() => { void QRCode.toDataURL(`otpauth://totp/Smart%20VPN:${encodeURIComponent(EMAIL)}?secret=${SAMPLE_KEY}&issuer=Smart%20VPN`, { margin: 1, width: 360 }).then(setQr); }, []);
  const bind = (k: keyof typeof f, error = "") => ({ value: f[k], onChange: (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value }), error: tried ? error : "" });
  const go = (problem: string | boolean, next: () => void) => (e: { preventDefault(): void }) => { e.preventDefault(); if (problem) return setTried(true); setTried(false); next(); };
  const code = { label: "6-digit code", inputMode: "numeric" as const, autoComplete: "one-time-code", maxLength: 6, autoFocus: true };
  const text = { password: ["Sign in", "Use the account your operator created for you."], code: ["Enter your code", "Open your authenticator app and find Smart VPN."], new: ["Choose a new password", "Step 1 of 2. Your temporary password only opens this page."], app: ["Set up two-step sign-in", "Step 2 of 2. Scan this with an authenticator app."] }[step];
  return (
    <div className="grid min-h-dvh place-items-center px-4 py-10"><div className="w-full max-w-105">
      <div className="mb-5 flex items-center gap-3 text-base font-semibold"><Logo size={36} /><span className="flex-1">Smart Axus Cloud</span><ThemeButton /></div>
      <main className="rounded-card bg-surface p-6 shadow-card sm:p-8"><h1 className="text-2xl font-semibold tracking-tight">{text[0]}</h1><p className="mt-1 mb-6 text-ink-2">{text[1]}</p>
        {step === "password" && <form noValidate className="flex flex-col gap-4" onSubmit={go(!f.email || !f.password, () => setStep("code"))}><Field label="Email" type="email" autoComplete="username" {...bind("email", f.email ? "" : "Enter your email.")} /><Field label="Password" type="password" autoComplete="current-password" autoFocus {...bind("password", f.password ? "" : "Enter your password.")} /><Button kind="primary" type="submit">Continue</Button></form>}
        {step === "code" && <form noValidate className="flex flex-col gap-4" onSubmit={go(sixDigits(f.code), () => w.setSession("in"))}><Field {...code} {...bind("code", sixDigits(f.code))} /><Button kind="primary" type="submit">Sign in</Button><Button kind="quiet" onClick={() => setStep("password")}>Use another account</Button></form>}
        {step === "new" && <form noValidate className="flex flex-col gap-4" onSubmit={go(passwordProblem(f.next) || f.next !== f.again, () => setStep("app"))}><Field label="New password" type="password" autoComplete="new-password" autoFocus help="At least 12 characters." {...bind("next", passwordProblem(f.next))} /><Field label="New password again" type="password" autoComplete="new-password" {...bind("again", f.next === f.again ? "" : "The two passwords are different.")} /><Button kind="primary" type="submit">Save password</Button></form>}
        {step === "app" && <form noValidate className="flex flex-col gap-4" onSubmit={go(sixDigits(f.code), () => w.setSession("in"))}>{qr && <img src={qr} alt="QR code for your authenticator app" className="mx-auto w-44 rounded-control bg-white p-2" />}<div className="flex items-center justify-between gap-2 rounded-control bg-subtle py-1 pr-1 pl-3"><span className="min-w-0 font-mono text-[13px] break-all">{SAMPLE_KEY.match(/.{4}/g)!.join(" ")}</span><CopyButton value={SAMPLE_KEY} label="setup key" /></div><Field {...code} {...bind("code", sixDigits(f.code))} /><Button kind="primary" type="submit">Turn on and continue</Button></form>}
      </main><p className="mt-4 text-center text-xs text-ink-2">Sample: any password and any 6 digits work here.</p></div></div>
  );
}
