import type { ComponentType } from "react";
import { Link, useSearchParams } from "react-router";
import { useSession } from "../session";
import type { Role } from "../types";
import { Empty, Page } from "../ui";
import Access from "./settings/Access";
import Account from "./settings/Account";
import Audit from "./settings/Audit";
import General from "./settings/General";
import People from "./settings/People";

const TABS: [key: string, name: string, needs: Role, content: ComponentType][] = [
  ["general", "Gateway", "viewer", General],
  ["access", "Applications and keys", "admin", Access],
  ["people", "People", "admin", People],
  ["audit", "Audit trail", "analyst", Audit],
  ["account", "Your account", "viewer", Account],
];

export default function Settings() {
  const { can } = useSession();
  const [search] = useSearchParams();
  const tabs = TABS.filter(([, , needs]) => can(needs));
  const active = search.get("tab") ?? "general";
  const Content = tabs.find(([key]) => key === active)?.[3];
  return (
    <Page title="Settings" lead="How the gateway scores and stores, who may use it, and what was changed.">
      <nav aria-label="Settings" className="mb-5 flex gap-5 overflow-x-auto border-b border-line">
        {tabs.map(([key, name]) => (
          <Link
            key={key}
            to={`?tab=${key}`}
            aria-current={key === active ? "page" : undefined}
            className={`-mb-px border-b-2 pb-2 whitespace-nowrap transition-colors ${key === active ? "border-accent font-medium" : "border-transparent text-ink-2 hover:text-ink"}`}
          >
            {name}
          </Link>
        ))}
      </nav>
      {Content ? <Content /> : <Empty title="Your role can't open this section" />}
    </Page>
  );
}
