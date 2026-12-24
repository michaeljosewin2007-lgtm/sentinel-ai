import { useState } from "react";
import { query } from "../api";
import { DecisionBadge, LabelTag } from "../decision";
import { LABEL, OPERATION, words } from "../labels";
import { Lineage } from "../lineage";
import type { SegmentNode, TrustProfile } from "../types";
import { Checkbox, Dialog, Empty, Id, Loaded, Page, Panel, Tag, Time, useData } from "../ui";

const AUTHORITY: [TrustProfile["authority"], string, string][] = [
  ["INSTRUCT", "Can instruct", "Sets the rules the model works under."],
  ["REQUEST", "Can ask", "May request actions within those rules."],
  ["DATA", "Data only", "Can be read, never obeyed. No text in it can start an action, change a rule or grant a right."],
];

function Ladder({ profiles }: { profiles: TrustProfile[] }) {
  return (
    <div>
      {AUTHORITY.map(([authority, title, text]) => (
        <div key={authority}>
          {authority === "DATA" && (
            <div className="my-3 flex items-center gap-3 text-sm font-medium">
              <span className="h-0.5 w-6 rounded bg-ink" />
              Trust boundary
              <span className="h-0.5 flex-1 rounded bg-ink" />
            </div>
          )}
          <div className={`grid gap-x-8 gap-y-2 py-3 md:grid-cols-[15rem_1fr] ${authority === "REQUEST" ? "border-t border-line" : ""}`}>
            <div>
              <h3 className="text-base">{title}</h3>
              <p className="text-sm text-ink-3">{text}</p>
            </div>
            <ul className="space-y-1.5">
              {profiles
                .filter((p) => p.authority === authority)
                .map((p) => (
                  <li key={p.label} className="grid gap-x-4 sm:grid-cols-[12rem_1fr]">
                    <span className="font-medium">{LABEL[p.label]}</span>
                    <span className="text-ink-2">{p.summary}</span>
                  </li>
                ))}
            </ul>
          </div>
        </div>
      ))}
    </div>
  );
}

/** Outside sources that reached this content. The label column already names its own origin. */
function Taint({ of: s }: { of: SegmentNode }) {
  const others = s.taint.filter((t) => t !== s.effective_label);
  return others.length ? (
    <span className="flex flex-wrap gap-1">
      {others.map((t) => (
        <Tag key={t}>{LABEL[t]}</Tag>
      ))}
    </span>
  ) : (
    <span className="text-ink-3">–</span>
  );
}

function Origin({ id }: { id: string }) {
  const lineage = useData<{ root: string; nodes: SegmentNode[] }>(`/trust/segments/${id}`);
  return (
    <Loaded from={lineage}>
      {({ root, nodes }) => {
        const node = nodes.find((n) => n.id === root)!;
        return (
          <>
            <p className="mb-4 text-ink-2">
              {nodes.length === 1
                ? "This content was sent in directly. It was not made from anything else the gateway knows."
                : "Amber lines carry content from outside. Whatever is made from it keeps that mark, however often it is processed."}
            </p>
            <Lineage nodes={nodes} root={root} />
            <p className="mt-4 text-sm text-ink-3">
              <Id>{node.id}</Id> {node.taint.length > 0 && <>carries content from: {node.taint.map((t) => LABEL[t]).join(", ")}</>}
            </p>
          </>
        );
      }}
    </Loaded>
  );
}

export default function Trust() {
  const [onlyLowered, setOnlyLowered] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const profiles = useData<TrustProfile[]>("/trust/labels");
  const recent = useData<SegmentNode[]>(`/trust/recent${query({ limit: 40, only_adjusted: String(onlyLowered) })}`, { every: 10_000 });
  return (
    <Page title="Trust boundaries" lead="Every piece of content carries a label for its origin. Labels can only go down: nothing processed from an untrusted source becomes an instruction.">
      <div className="space-y-4">
        <Panel title="What each origin may do">
          <Loaded from={profiles}>{(rows) => <Ladder profiles={rows} />}</Loaded>
        </Panel>
        <Panel
          title="Recent content"
          note="Only labels and origins are kept, never the text."
          flush
          actions={<Checkbox checked={onlyLowered} onChange={setOnlyLowered} label="Only lowered labels" />}
        >
          <Loaded from={recent}>
            {(rows) =>
              rows.length ? (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Time</th>
                      <th scope="col">Label</th>
                      <th scope="col">Carries content from</th>
                      <th scope="col">Made by</th>
                      <th scope="col">Source</th>
                      <th scope="col">Decision</th>
                      <th scope="col">Application</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((s) => (
                      <tr key={s.id} className="hover:bg-raised/60">
                        <td>
                          <button type="button" className="text-accent underline-offset-2 hover:underline" onClick={() => setSelected(s.id)}>
                            <Time at={s.created_at} />
                          </button>
                        </td>
                        <td>
                          <LabelTag label={s.effective_label} declared={s.declared_label} />
                        </td>
                        <td>
                          <Taint of={s} />
                        </td>
                        <td className="text-ink-2">
                          {OPERATION[s.operation] ?? words(s.operation)}
                        </td>
                        <td className="max-w-64 truncate text-ink-2" title={s.origin.uri || s.origin.title}>
                          {s.origin.title || s.origin.uri || "–"}
                        </td>
                        <td>{s.decision ? <DecisionBadge decision={s.decision} /> : "–"}</td>
                        <td className="text-ink-2">{s.application}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <Empty title={onlyLowered ? "No label was lowered" : "No content yet"} />
              )
            }
          </Loaded>
        </Panel>
      </div>
      <Dialog open={!!selected} onClose={() => setSelected(null)} title="Where this came from" wide>
        {selected && <Origin id={selected} />}
      </Dialog>
    </Page>
  );
}
