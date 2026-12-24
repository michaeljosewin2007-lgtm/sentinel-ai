/** How a decision and its reasons are shown. Used for live events, inspections and output checks. */
import type { ReactNode } from "react";
import { visible } from "./format";
import { categoryName, DECISION, LABEL, LAYER, LEVEL, LEVELS } from "./labels";
import type { Decision, Evidence, Label, Level, PolicyRef, Reason } from "./types";
import { Tag } from "./ui";

export function DecisionBadge({ decision, large }: { decision: Decision; large?: boolean }) {
  const { name, color, icon: Icon } = DECISION[decision];
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap ${large ? "text-xl font-semibold" : ""}`}>
      <Icon className={large ? "size-6 shrink-0" : "size-4 shrink-0"} style={{ color }} aria-hidden="true" />
      {name}
    </span>
  );
}

export const RiskMeter = ({ level, score }: { level: Level; score: number }) => (
  <span className="inline-flex items-center gap-2 whitespace-nowrap" title={`${LEVEL[level].name} risk, ${score} of 100`}>
    <span aria-hidden="true" className="flex gap-0.5">
      {LEVELS.map((l, i) => (
        <span key={l} className="h-3 w-1 rounded-[1px]" style={{ background: i < LEVEL[level].steps ? LEVEL[level].color : "var(--color-line)" }} />
      ))}
    </span>
    {LEVEL[level].name} <span className="text-ink-3 tabular-nums">{score}</span>
  </span>
);

/** The label the gateway used. Shows the claimed one as well when it was lowered. */
export const LabelTag = ({ label, declared }: { label: Label; declared?: Label }) => (
  <span className="whitespace-nowrap">
    {declared && declared !== label && <span className="mr-1 text-ink-3 line-through">{LABEL[declared]}</span>}
    <Tag>{LABEL[label] ?? label}</Tag>
  </span>
);

const Heading = ({ children }: { children: ReactNode }) => <h3 className="mb-2 text-base">{children}</h3>;

export function Reasons({ reasons }: { reasons: Reason[] }) {
  if (!reasons.length) return null;
  return (
    <section>
      <Heading>Why</Heading>
      <ul className="space-y-2.5">
        {reasons.map((r, i) => (
          <li key={`${r.code}-${i}`} className="border-t border-line pt-2.5 first:border-0 first:pt-0">
            <p>{visible(r.message)}</p>
            <p className="mt-0.5 text-sm text-ink-3">
              {categoryName(r.category)}, {r.strength} sign, found by: {LAYER[r.layer] ?? r.layer} <span className="font-mono text-xs">{r.code}</span>
            </p>
            {!!r.notes?.length && <p className="text-sm text-ink-3">Counted less because it {r.notes.join(" and ")}.</p>}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function EvidenceList({ evidence }: { evidence: Evidence[] }) {
  if (!evidence.length) return null;
  return (
    <section>
      <Heading>Evidence</Heading>
      <p className="mb-2 text-sm text-ink-3">Short excerpts. Secrets and personal data are masked.</p>
      <ul className="space-y-2">
        {evidence.map((e, i) => (
          <li key={`${e.code}-${i}`} className="rounded-md bg-plane px-3 py-2">
            <p className="evidence" dir="auto">
              {visible(e.excerpt)}
            </p>
            {e.found_in !== "text" && <p className="mt-1 text-xs text-ink-3">Found in: {e.found_in}</p>}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function PolicyList({ policies }: { policies: PolicyRef[] }) {
  if (!policies.length) return null;
  return (
    <section>
      <Heading>Policies applied</Heading>
      <ul className="divide-y divide-line">
        {policies.map((p) => (
          <li key={p.id} className="flex flex-wrap items-baseline justify-between gap-x-4 py-1.5 first:pt-0">
            <span>
              <span className="mr-2 font-mono text-xs text-ink-3">{p.id}</span>
              {p.name}
              {p.exception && <span className="text-ink-3"> (exception)</span>}
            </span>
            <span className="text-sm">
              <DecisionBadge decision={p.effect} />
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
