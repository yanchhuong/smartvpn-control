import { createContext, use, useEffect, useId, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from "react";
import { Link } from "react-router-dom";
import { Check, Copy, MoreHorizontal, X } from "lucide-react";

const cx = (...c: (string | false | undefined)[]) => c.filter(Boolean).join(" ");

const BUTTON = {
  primary: "bg-primary text-white hover:bg-primary-hover",
  secondary: "border border-control bg-surface text-ink hover:bg-subtle",
  quiet: "text-primary-text hover:bg-primary-soft",
  danger: "bg-[#B4232F] text-white hover:bg-[#961c27]",
};
export function Button({ kind = "secondary", className, type = "button", ...p }: ButtonHTMLAttributes<HTMLButtonElement> & { kind?: keyof typeof BUTTON }) {
  return <button type={type} {...p} className={cx("inline-flex h-11 shrink-0 items-center justify-center gap-2 rounded-control px-4 font-medium whitespace-nowrap transition-colors md:h-10", BUTTON[kind], "disabled:cursor-not-allowed disabled:border-line disabled:bg-idle-soft disabled:text-muted", className)} />;
}

export function Card({ title, action, className, children }: { title?: string; action?: ReactNode; className?: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={title ? id : undefined} className={cx("min-w-0 rounded-card bg-surface p-5 shadow-card", className)}>
      {title && <header className="mb-4 flex min-h-6 flex-wrap items-center justify-between gap-3"><h2 id={id} className="text-[15px] font-semibold">{title}</h2>{action}</header>}
      {children}
    </section>
  );
}

/** A frame can place its search box beside every page title. */
export const HeaderSearch = createContext<ReactNode>(null);
export function PageHeader({ title, description, children }: { title: ReactNode; description?: ReactNode; children?: ReactNode }) {
  const search = use(HeaderSearch);
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-3">
      <div className={`min-w-0 ${search ? "flex flex-1 flex-wrap items-center gap-x-5 gap-y-3 max-sm:basis-full" : ""}`}><h1 className={search ? "text-[32px] leading-10 font-medium tracking-tight" : "text-2xl font-semibold tracking-tight"}>{title}</h1>{search ? <div className="flex min-w-60 flex-1">{search}</div> : description && <p className="mt-0.5 text-ink-2">{description}</p>}</div>
      {children && <div className="flex flex-wrap gap-3">{children}</div>}
      {search && description && <p className="-mt-1 w-full text-ink-2">{description}</p>}
    </div>
  );
}

export type Tone = "ok" | "info" | "warn" | "bad" | "idle";
const TONES: Record<Tone, string> = { ok: "bg-ok-soft text-ok", info: "bg-primary-soft text-primary-text", warn: "bg-warn-soft text-warn", bad: "bg-bad-soft text-bad", idle: "bg-idle-soft text-idle" };
export const Badge = ({ tone, children }: { tone: Tone; children: ReactNode }) =>
  <span className={cx("inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium whitespace-nowrap", TONES[tone])}><span aria-hidden className="size-1.5 rounded-full bg-current" />{children}</span>;
export const Notice = ({ tone, children }: { tone: Tone; children: ReactNode }) => <div role="status" className={cx("rounded-control p-3", TONES[tone])}>{children}</div>;
export const Facts = ({ items }: { items: [string, ReactNode][] }) =>
  <dl className="divide-y divide-line">{items.map(([k, v]) => <div key={k} className="flex min-h-11 flex-wrap items-center justify-between gap-x-4 py-1.5"><dt className="text-ink-2">{k}</dt><dd className="min-w-0 text-right break-words">{v}</dd></div>)}</dl>;
/** A key ID in groups of four, so two people can compare it aloud. */
export const KeyId = ({ value }: { value: string }) => <span className="flex flex-wrap gap-x-2.5 gap-y-1 font-mono text-[15px] leading-6">{value.match(/.{1,4}/g)?.map((g, i) => <span key={i}>{g}</span>)}</span>;

const CONTROL = "h-11 w-full min-w-0 rounded-control border border-control bg-surface px-3 text-ink placeholder:text-muted aria-invalid:border-bad disabled:border-line disabled:bg-subtle disabled:text-ink-2 md:h-10";
export function Field({ label, help, error, className, ...p }: InputHTMLAttributes<HTMLInputElement> & { label: string; help?: string; error?: string }) {
  const id = useId();
  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1.5 block font-medium">{label}</label>
      <input id={id} {...p} aria-invalid={!!error} aria-describedby={id + "h"} className={CONTROL} />
      <p id={id + "h"} role={error ? "alert" : undefined} className={cx("mt-1.5 text-xs", error ? "text-bad" : "text-ink-2")}>{error || help}</p>
    </div>
  );
}
export function SelectField({ label, hideLabel, children, className, ...p }: SelectHTMLAttributes<HTMLSelectElement> & { label: string; hideLabel?: boolean }) {
  const id = useId();
  return <div className={className}><label htmlFor={id} className={hideLabel ? "sr-only" : "mb-1.5 block font-medium"}>{label}</label><select id={id} {...p} className={CONTROL}>{children}</select></div>;
}
export const FilterInput = ({ label, ...p }: InputHTMLAttributes<HTMLInputElement> & { label: string }) => <input type="search" aria-label={label} placeholder={label} {...p} className={cx(CONTROL, "sm:w-60!")} />;

export function Tabs<T extends string>({ label, items, value, onChange }: { label: string; items: { value: T; label: string; count?: number }[]; value: T; onChange: (v: T) => void }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1">
      {items.map((t) => <button key={t.value} type="button" aria-pressed={t.value === value} onClick={() => onChange(t.value)}
        className={cx("h-11 rounded-control px-3.5 font-medium transition-colors md:h-10", t.value === value ? "bg-primary-soft text-primary-text" : "text-ink-2 hover:bg-subtle")}>
        {t.label}{t.count !== undefined && <span className="ml-1.5 font-normal">{t.count}</span>}</button>)}
    </div>
  );
}

export const Bar = ({ value, tone = "primary" }: { value: number; tone?: "primary" | "warn" }) =>
  <div className="h-1.5 rounded-full bg-line"><div className={cx("h-full rounded-full", tone === "warn" ? "bg-warn-bar" : "bg-data-1")} style={{ width: `${Math.min(100, value)}%` }} /></div>;

/** One large number, with the parts it is made of. */
export function Breakdown({ value, note, parts }: { value: number; note: string; parts: { label: string; n: number; color: string; to: string }[] }) {
  return <><p className="text-5xl font-semibold tracking-tighter">{value}</p><p className="mt-1 mb-6 text-ink-2">{note}</p>
    <div aria-hidden className="mt-auto mb-4 flex h-3 gap-[3px]">{parts.map((p) => p.n > 0 && <i key={p.label} className={`min-w-1 rounded ${p.color}`} style={{ flex: p.n }} />)}</div>
    <div className="-mx-2">{parts.map((p) => <Link key={p.label} to={p.to} className="flex h-9 items-center gap-2 rounded-control px-2 hover:bg-subtle"><i className={`size-2.5 rounded-[3px] ${p.color}`} /><span className="flex-1 text-ink-2">{p.label}</span><b className="font-medium">{p.n}</b></Link>)}</div></>;
}

export type Attention = { id: string; tag: string; tone: Tone; title: string; detail: string; action?: ReactNode };
export const AttentionList = ({ items }: { items: Attention[] }) => items.length
  ? <ul className="-my-3 divide-y divide-line">{items.map((a) => <li key={a.id} className="flex gap-3 py-3"><span className={cx("h-6 w-15 shrink-0 rounded-full text-center text-xs leading-6 font-medium", TONES[a.tone])}>{a.tag}</span><div className="min-w-0 flex-1"><p className="font-medium break-words">{a.title}</p><p className="text-ink-2">{a.detail}</p></div>{a.action}</li>)}</ul>
  : <p className="text-ink-2">Nothing needs action right now.</p>;

/** Native <dialog>: the browser keeps focus inside, closes on Escape and returns focus afterwards. */
export function Modal({ title, side, onClose, children }: { title: string; side?: boolean; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null), id = useId();
  useEffect(() => {
    const d = ref.current!, opener = document.activeElement as HTMLElement | null;
    if (!d.open) d.showModal();
    return () => { d.close(); opener?.focus?.({ preventScroll: true }); };
  }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} onCancel={(e) => { if (e.target !== e.currentTarget) return; e.preventDefault(); onClose(); }} onClose={(e) => e.target === e.currentTarget && !e.currentTarget.open && onClose()} onMouseDown={(e) => e.target === ref.current && onClose()}
      className={cx("bg-surface text-ink shadow-pop backdrop:bg-[#0f1b2d]/40 dark:backdrop:bg-black/60", side ? "mr-0 ml-auto h-dvh max-h-none w-[460px] max-w-full overflow-y-auto" : "m-auto w-[440px] max-w-[calc(100%-32px)] rounded-card")}>
      <div className="flex items-center justify-between gap-3 pt-4 pr-3 pl-6">
        <h2 id={id} className="min-w-0 text-xl font-semibold break-words">{title}</h2>
        <button type="button" aria-label="Close" onClick={onClose} className="grid size-11 shrink-0 place-items-center rounded-control text-ink-2 hover:bg-subtle"><X size={20} /></button>
      </div>
      <div className="px-6 pt-3 pb-6">{children}</div>
    </dialog>
  );
}

export function Confirm({ title, action, children, typeToConfirm, safe, onConfirm, onClose }: { safe?: boolean; title: string; action: string; children: ReactNode; typeToConfirm?: string; onConfirm: () => void; onClose: () => void }) {
  const [typed, setTyped] = useState("");
  return (
    <Modal title={title} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); onConfirm(); onClose(); }}>
        <div className="text-ink-2">{children}</div>
        {typeToConfirm && <Field className="mt-4" label={`Type ${typeToConfirm} to confirm`} value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />}
        <div className="mt-6 flex justify-end gap-3"><Button onClick={onClose}>Cancel</Button><Button kind={safe ? "primary" : "danger"} type="submit" disabled={!!typeToConfirm && typed !== typeToConfirm}>{action}</Button></div>
      </form>
    </Modal>
  );
}

export type MenuItem = { label: string; onSelect: () => void; danger?: boolean; disabled?: string };
/** Uses the popover top layer, so a scrolling table never cuts the menu off. */
export function RowMenu({ label, items }: { label: string; items: MenuItem[] }) {
  const id = useId(), btn = useRef<HTMLButtonElement>(null), pop = useRef<HTMLDivElement>(null);
  const [at, setAt] = useState({ top: 0, left: 0 });
  return (
    <div onClick={(e) => e.stopPropagation()} className="inline-block text-left">
      <button ref={btn} type="button" popoverTarget={id} aria-label={label} className="grid size-11 place-items-center rounded-control text-ink-2 hover:bg-idle-soft md:size-9"><MoreHorizontal size={18} /></button>
      <div ref={pop} id={id} popover="auto" style={at} className="fixed m-0 w-56 rounded-card bg-surface p-1.5 text-ink shadow-pop"
        onBeforeToggle={() => { const r = btn.current!.getBoundingClientRect(), h = items.length * 44 + 12; setAt({ left: Math.max(8, r.right - 224), top: r.bottom + h > innerHeight ? Math.max(8, r.top - h) : r.bottom + 4 }); }}>
        {items.map((m) => <button key={m.label} type="button" disabled={!!m.disabled} title={m.disabled} onClick={() => { pop.current?.hidePopover(); m.onSelect(); }}
          className={cx("flex min-h-11 w-full items-center rounded-control px-3 text-left hover:bg-subtle disabled:cursor-not-allowed disabled:text-muted", m.danger && "text-bad")}>{m.label}</button>)}
      </div>
    </div>
  );
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [state, setState] = useState<"" | "ok" | "no">("");
  const copy = async () => { try { await navigator.clipboard.writeText(value); setState("ok"); } catch { setState("no"); } setTimeout(() => setState(""), 2000); };
  return <button type="button" onClick={copy} aria-label={`Copy ${label}`} className="inline-flex h-9 shrink-0 items-center gap-1.5 rounded-control px-2 text-xs font-medium text-primary-text hover:bg-primary-soft">
    {state === "ok" ? <Check size={14} /> : <Copy size={14} />}<span aria-live="polite">{state === "ok" ? "Copied" : state === "no" ? "Copy failed" : "Copy"}</span></button>;
}

export const Empty = ({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) =>
  <div className="px-4 py-14 text-center"><p className="text-[15px] font-semibold">{title}</p><p className="mx-auto mt-1 mb-4 max-w-sm text-ink-2">{children}</p>{action}</div>;

