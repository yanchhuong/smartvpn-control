import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { Bell, Menu } from "lucide-react";
import { Logo, ThemeButton, type NavItem } from "../shared/Shell";
import { Search, type Hit } from "../shared/Search";
import { HeaderSearch, Modal } from "../shared/ui";

/** Cloud console frame: navigation in a pill at the top, search beside the page title. */
export function Frame({ nav, tenant, role, alerts, account, hits }: { nav: NavItem[]; tenant: string; role: string; alerts: number; account: ReactNode; hits: (q: string) => Hit[] }) {
  const [menu, setMenu] = useState(false), { pathname } = useLocation(), main = useRef<HTMLElement>(null);
  useEffect(() => { scrollTo(0, 0); }, [pathname]);
  const count = (n?: number) => !!n && <span aria-label={`${n} waiting`} className="h-5 min-w-5 rounded-full bg-warn-soft px-1.5 text-center text-xs leading-5 font-semibold text-warn">{n}</span>;
  return (
    <div className="cloud min-h-dvh bg-canvas"><div className="mx-auto flex max-w-[1440px] flex-col gap-5 px-4 pt-4 pb-24 md:px-6 md:pt-5">
      <button type="button" onClick={() => main.current?.focus()} className="fixed top-2 left-2 z-50 -translate-y-20 rounded-control bg-primary px-4 py-3 text-white focus:translate-y-0">Skip to content</button>
      <header className="flex items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5"><button type="button" aria-label="Open menu" onClick={() => setMenu(true)} className="grid size-11 shrink-0 place-items-center rounded-control bg-surface text-ink-2 shadow-card lg:hidden"><Menu size={20} /></button><Logo size={34} /><div className="min-w-0 lg:max-xl:sr-only"><p className="truncate text-base leading-5 font-semibold tracking-tight">Smart Axus Cloud</p><p className="truncate text-xs text-ink-2">{tenant}, {role}</p></div></div>
        <nav aria-label="Main" className="flex rounded-[14px] bg-surface p-1 shadow-card max-lg:hidden">{nav.map((n) => <NavLink key={n.to} to={n.to} end={n.to === "/"} className={({ isActive }) => `flex h-10 items-center gap-1.5 rounded-control px-3 font-medium whitespace-nowrap xl:px-3.5 ${isActive ? "bg-gradient-to-r from-[#7ce9c9] to-[#86dcf4] text-[#0f1b2d]" : "text-ink-2 hover:text-ink"}`}>{n.label}{count(n.count)}</NavLink>)}</nav>
        <div className="flex shrink-0 items-center gap-2"><ThemeButton className="shadow-card max-sm:hidden" /><Link to="/?focus=alerts" aria-label={`Needs attention, ${alerts} open`} className="relative grid size-11 place-items-center rounded-control bg-surface text-ink-2 shadow-card hover:text-ink"><Bell size={18} />{alerts > 0 && <span className="absolute top-1 right-1 h-4 min-w-4 rounded-full bg-[#B4232F] px-1 text-center text-[11px] leading-4 font-semibold text-white">{alerts}</span>}</Link>{account}</div>
      </header>
      <HeaderSearch value={<Search label="Search device, key ID or server" find={hits} />}><main ref={main} tabIndex={-1} className="flex flex-col gap-5 outline-none"><Outlet /></main></HeaderSearch>
    </div>
      {menu && <Modal side title="Smart Axus Cloud" onClose={() => setMenu(false)}><p className="mb-4 text-ink-2">{tenant}, {role}</p><nav aria-label="Main" className="flex flex-col gap-1">{nav.map((n) => <NavLink key={n.to} to={n.to} end={n.to === "/"} onClick={() => setMenu(false)} className={({ isActive }) => `flex h-11 items-center gap-3 rounded-control px-3 font-medium ${isActive ? "bg-gradient-to-r from-[#7ce9c9] to-[#86dcf4] text-[#0f1b2d]" : "text-ink-2 hover:bg-subtle"}`}><n.icon size={18} strokeWidth={1.75} />{n.label}<span className="ml-auto">{count(n.count)}</span></NavLink>)}</nav></Modal>}
    </div>
  );
}
