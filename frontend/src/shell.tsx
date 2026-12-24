/** Navigation around every page. */
import {
  Activity,
  ChartNoAxesColumn,
  Droplets,
  FileText,
  FlaskConical,
  Layers,
  LayoutDashboard,
  LogOut,
  type LucideIcon,
  Menu,
  ScanText,
  ScrollText,
  Settings,
  Wrench,
} from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { useSession } from "./session";
import type { Stats } from "./types";
import { Button, useData } from "./ui";

/** Grey lines reach the gateway, one of them leaves it in colour. */
export const Mark = ({ className }: { className?: string }) => (
  <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
    <path d="M4 10.5h9.5M4 21.5h9.5" stroke="var(--color-ink-3)" strokeWidth="3" strokeLinecap="round" />
    <path d="M18.5 10.5H28" stroke="var(--color-accent)" strokeWidth="3" strokeLinecap="round" />
    <path d="M16 3.5v25" stroke="var(--color-ink)" strokeWidth="2.5" strokeLinecap="round" />
  </svg>
);

type Item = [path: string, name: string, icon: LucideIcon, waiting?: "pending_approvals" | "quarantined_documents"];
const GROUPS: [string, Item[]][] = [
  [
    "Monitor",
    [
      ["/", "Overview", LayoutDashboard],
      ["/events", "Live security events", Activity],
      ["/leakage", "Data leakage", Droplets],
      ["/reports", "Reports", ChartNoAxesColumn],
    ],
  ],
  [
    "Inspect",
    [
      ["/inspect", "Prompt inspection", ScanText],
      ["/trust", "Trust boundaries", Layers],
      ["/documents", "Document security", FileText, "quarantined_documents"],
      ["/lab", "Testing lab", FlaskConical],
    ],
  ],
  [
    "Control",
    [
      ["/tools", "Tool permissions", Wrench, "pending_approvals"],
      ["/policies", "Policy management", ScrollText],
      ["/settings", "Settings", Settings],
    ],
  ],
];

function Navigation() {
  const { me, signOut } = useSession();
  const stats = useData<Stats>("/stats?window=1h&source=LIVE", { every: 15_000 }).data;
  return (
    <div className="flex h-full flex-col overflow-y-auto px-3 py-4">
      <div className="flex items-center gap-2.5 px-2 pb-5">
        <Mark className="size-6" />
        <span className="text-lg font-semibold tracking-[-0.01em]">Sentinel AI</span>
      </div>
      <nav aria-label="Main" className="space-y-5">
        {GROUPS.map(([group, items]) => (
          <div key={group}>
            <p className="mb-1 px-2 text-xs text-ink-3">{group}</p>
            <ul className="space-y-0.5">
              {items.map(([path, name, Icon, waiting]) => (
                <li key={path}>
                  <NavLink
                    to={path}
                    end={path === "/"}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 rounded-md px-2 py-1.5 transition-colors ${
                        isActive ? "bg-raised font-medium text-ink [&_svg]:text-accent" : "text-ink-2 hover:bg-raised/60 hover:text-ink"
                      }`
                    }
                  >
                    <Icon className="size-4 shrink-0" />
                    <span className="flex-1">{name}</span>
                    {waiting && stats && stats[waiting] > 0 && (
                      <span className="rounded-full bg-review/30 px-1.5 text-xs text-ink tabular-nums">
                        {stats[waiting]}
                        <span className="sr-only"> waiting</span>
                      </span>
                    )}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>
      <div className="mt-auto flex items-center justify-between gap-2 border-t border-line px-2 pt-3">
        <div className="min-w-0">
          <p className="truncate font-medium">{me.username}</p>
          <p className="text-xs text-ink-3">{{ viewer: "Viewer", analyst: "Analyst", admin: "Administrator" }[me.role]}</p>
        </div>
        <Button variant="bare" className="px-2" onClick={signOut} aria-label="Sign out" title="Sign out">
          <LogOut />
        </Button>
      </div>
    </div>
  );
}

export function Shell() {
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  useEffect(() => {
    setOpen(false);
    window.scrollTo(0, 0);
  }, [pathname]);
  return (
    <div className="lg:grid lg:grid-cols-[232px_minmax(0,1fr)]">
      <a href="#content" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:bg-panel focus:p-2">
        Skip to content
      </a>
      <div className="sticky top-0 z-30 flex items-center gap-3 border-b border-line bg-panel px-3 py-2 lg:hidden">
        <Button variant="bare" className="px-2" aria-expanded={open} aria-label="Menu" onClick={() => setOpen(!open)}>
          <Menu />
        </Button>
        <Mark className="size-5" />
        <span className="font-semibold">Sentinel AI</span>
      </div>
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[232px] border-r border-line bg-panel lg:sticky lg:top-0 lg:block lg:h-dvh ${open ? "" : "hidden"}`}
      >
        <Navigation />
      </aside>
      {open && <button type="button" aria-label="Close menu" className="fixed inset-0 z-30 bg-plane/70 lg:hidden" onClick={() => setOpen(false)} />}
      <main id="content" className="min-w-0">
        <Outlet />
      </main>
    </div>
  );
}
