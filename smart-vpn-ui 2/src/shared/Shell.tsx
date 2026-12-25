import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { Bell, Menu, Moon, Sun, type LucideIcon } from "lucide-react";
import { Search, type Hit } from "./Search";
import { Modal } from "./ui";

export type NavItem = { to: string; label: string; icon: LucideIcon; count?: number };
export const Logo = ({ size = 30 }: { size?: number }) => <svg width={size} height={size} viewBox="0 0 30 30" aria-hidden className="shrink-0"><rect width="30" height="30" rx="9" fill="#1F6FEB" /><path d="M7 21v-4a8 8 0 0 1 16 0v4M12 21v-4a3 3 0 0 1 6 0v4" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" /></svg>;

export function useTheme() {
  const [dark, setDark] = useState(() => { const c = document.documentElement; if (c.classList.contains("dark")) return true; try { const s = localStorage.getItem("theme"); if (s) return s === "dark"; } catch { /* storage may be blocked */ } return c.dataset.theme === "dark"; });
  useEffect(() => { document.documentElement.classList.toggle("dark", dark); try { localStorage.setItem("theme", dark ? "dark" : "light"); } catch { /* storage may be blocked */ } }, [dark]);
  return [dark, () => setDark(!dark)] as const;
}
export const ThemeButton = ({ className = "" }: { className?: string }) => { const [dark, flip] = useTheme(); return <button type="button" aria-label={dark ? "Use light theme" : "Use dark theme"} onClick={flip} className={`grid size-11 shrink-0 place-items-center rounded-control bg-surface text-ink-2 hover:text-ink dark:shadow-card ${className}`}>{dark ? <Sun size={18} /> : <Moon size={18} />}</button>; };
export const Toast = ({ toast }: { toast: { id: string; text: string } | null }) => <div aria-live="polite" className="pointer-events-none fixed inset-x-0 bottom-20 z-50 flex justify-center px-4">{toast && <div key={toast.id} className="rounded-control bg-focal px-4 py-3 font-medium text-focal-text shadow-pop">{toast.text}</div>}</div>;

function Nav({ items, rail, onPick }: { items: NavItem[]; rail?: boolean; onPick?: () => void }) {
  return <nav aria-label="Main" className="flex flex-col gap-1">{items.map(({ to, label, icon: Icon, count }) =>
    <NavLink key={to} to={to} end={to === "/"} onClick={onPick} title={rail ? label : undefined} className={({ isActive }) => `relative flex h-11 items-center gap-3 rounded-control px-3 font-medium transition-colors ${isActive ? "bg-primary-soft text-primary-text" : "text-ink-2 hover:bg-subtle hover:text-ink"}`}>
      <Icon size={18} strokeWidth={1.75} className="shrink-0" /><span className={rail ? "md:max-xl:sr-only" : ""}>{label}</span>
      {!!count && <span aria-label={`${count} waiting`} className={`ml-auto h-5 min-w-5 rounded-full bg-warn-soft px-1.5 text-center text-xs leading-5 font-semibold text-warn ${rail ? "md:max-xl:absolute md:max-xl:top-0 md:max-xl:right-0" : ""}`}>{count}</span>}</NavLink>)}</nav>;
}

/** Page frame shared by the Cloud console and the Local Server dashboard. */
export function Shell({ product, context, nav, side, account, banner, hits, searchLabel, alerts }: { product: string; context: ReactNode; hits: (q: string) => Hit[]; searchLabel: string; alerts: number; nav: NavItem[]; side?: ReactNode; account: ReactNode; banner?: ReactNode }) {
  const [menu, setMenu] = useState(false), { pathname } = useLocation(), main = useRef<HTMLElement>(null);
  useEffect(() => { scrollTo(0, 0); }, [pathname]);
  return (
    <div className="flex min-h-dvh">
      <button type="button" onClick={() => main.current?.focus()} className="fixed top-2 left-2 z-50 -translate-y-20 rounded-control bg-primary px-4 py-3 text-white focus:translate-y-0">Skip to content</button>
      <aside className="sticky top-0 hidden h-dvh w-18 shrink-0 flex-col gap-6 overflow-y-auto bg-surface px-3 py-5 md:flex xl:w-60 xl:px-4 dark:shadow-card">
        <div className="flex items-center gap-2.5 px-2 py-1 font-semibold"><Logo /><span className="leading-5 md:max-xl:sr-only">{product}</span></div>
        <div className="-mt-2 rounded-control bg-subtle px-3 py-2 max-xl:hidden">{context}</div><Nav items={nav} rail />{side && <div className="mt-auto max-xl:hidden">{side}</div>}
      </aside>
      <div className="min-w-0 flex-1"><div className="mx-auto flex max-w-[1440px] flex-col gap-5 px-4 pt-4 pb-24 md:px-6 md:pt-5">
        <header className="flex min-h-11 items-center gap-2 md:gap-3"><button type="button" aria-label="Open menu" onClick={() => setMenu(true)} className="grid size-11 shrink-0 place-items-center rounded-control bg-surface text-ink-2 md:hidden dark:shadow-card"><Menu size={20} /></button><Search label={searchLabel} find={hits} /><div className="flex shrink-0 items-center gap-2 md:ml-auto md:gap-3"><ThemeButton className="max-sm:hidden" /><Link to="/?focus=alerts" aria-label={`Needs attention, ${alerts} open`} className="relative grid size-11 shrink-0 place-items-center rounded-control bg-surface text-ink-2 hover:text-ink dark:shadow-card"><Bell size={18} />{alerts > 0 && <span className="absolute top-1 right-1 h-4 min-w-4 rounded-full bg-[#B4232F] px-1 text-center text-[11px] leading-4 font-semibold text-white">{alerts}</span>}</Link>{account}</div></header>
        {banner}<main ref={main} tabIndex={-1} className="flex flex-col gap-5 outline-none"><Outlet /></main></div></div>
      {menu && <Modal side title={product} onClose={() => setMenu(false)}><div className="flex flex-col gap-6"><div className="-mb-2">{context}</div><Nav items={nav} onPick={() => setMenu(false)} />{side}</div></Modal>}
    </div>
  );
}
