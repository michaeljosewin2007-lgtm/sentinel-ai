import { type FormEvent, useState } from "react";
import { put } from "../../api";
import { bytes, num } from "../../format";
import { LEVEL, LEVELS } from "../../labels";
import { useSession } from "../../session";
import type { RuntimeSettings, SettingsOut } from "../../types";
import { Button, Checkbox, Facts, Field, Loaded, Panel, Problem, useAction, useData } from "../../ui";

const hosts = (text: string) =>
  text
    .split(/[\s,]+/)
    .map((h) => h.trim())
    .filter(Boolean);

/** Where one risk level ends and the next begins. */
function Scale({ risk }: { risk: Record<string, number> }) {
  const starts = [0, risk.medium!, risk.high!, risk.critical!];
  return (
    <div aria-hidden="true" className="flex gap-0.5">
      {LEVELS.map((level, i) => {
        const width = (starts[i + 1] ?? 100) - starts[i]!;
        return (
          <div key={level} style={{ flexGrow: Math.max(0, width), flexBasis: 0 }} className="min-w-0">
            <div className="h-2 rounded-sm" style={{ background: LEVEL[level].color }} />
            <p className="mt-1 truncate text-xs text-ink-2">
              {LEVEL[level].name} <span className="text-ink-3">{starts[i]}+</span>
            </p>
          </div>
        );
      })}
    </div>
  );
}

const THRESHOLDS: [string, string][] = [
  ["medium", "Medium from"],
  ["high", "High from"],
  ["critical", "Critical from"],
];
const WEIGHTS: [key: string, name: string, hint: string][] = [
  ["corroboration", "Several kinds of evidence agree", "Raises the score when different checks find the same thing (0 to 0.5)"],
  ["category_damping", "More findings of the same kind", "How much a second finding of one kind still counts (0 to 1)"],
  ["action_weight", "Sensitive tools in reach", "Raises the score when a dangerous tool could be called (0 to 1)"],
  ["exposure_weight", "Private data in reach", "Raises the score when private data could leak (0 to 1)"],
  ["tool_weight", "Tool needs approval", "Raises the score when a reachable tool needs a person (0 to 1)"],
];

function Form({ saved, info }: { saved: RuntimeSettings; info: SettingsOut }) {
  const { can } = useSession();
  const [draft, setDraft] = useState(saved);
  const [web, setWeb] = useState(saved.authorized_web_hosts.join("\n"));
  const [links, setLinks] = useState(saved.allowed_link_hosts.join("\n"));
  const set = (values: Partial<RuntimeSettings>) => setDraft({ ...draft, ...values });
  const setRisk = (key: string, value: string) => set({ risk: { ...draft.risk, [key]: Number(value) } });
  const next: RuntimeSettings = { ...draft, authorized_web_hosts: hosts(web), allowed_link_hosts: hosts(links) };
  const changed = JSON.stringify(next) !== JSON.stringify(saved);
  const save = useAction(() => put("/settings", next), "Settings saved");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined);
  };
  const local = info.classifier.provider !== "none";
  return (
    <form onSubmit={submit}>
      <fieldset disabled={!can("admin")} className="grid min-w-0 items-start gap-4 xl:grid-cols-2">
        <legend className="sr-only">Gateway settings</legend>
        <div className="min-w-0 space-y-4">
          <Panel title="Risk levels" note="A score from 0 to 100 becomes a level. With the supplied policies, high is held for review and critical is blocked.">
            <div className="space-y-4">
              <Scale risk={draft.risk} />
              <div className="grid grid-cols-3 gap-3">
                {THRESHOLDS.map(([key, name]) => (
                  <Field key={key} label={name}>
                    <input className="field" type="number" min={10} max={95} step={5} required value={draft.risk[key]} onChange={(e) => setRisk(key, e.target.value)} />
                  </Field>
                ))}
              </div>
              <details>
                <summary className="text-ink-2 hover:text-ink">Weights in the score</summary>
                <div className="mt-3 grid gap-3 sm:grid-cols-2">
                  {WEIGHTS.map(([key, name, hint]) => (
                    <Field key={key} label={name} hint={hint}>
                      <input className="field" type="number" min={0} max={key === "corroboration" ? 0.5 : 1} step={0.05} required value={draft.risk[key]} onChange={(e) => setRisk(key, e.target.value)} />
                    </Field>
                  ))}
                </div>
              </details>
            </div>
          </Panel>
          <Panel title="Web hosts and approvals">
            <div className="space-y-4">
              <Field label="Web pages may be added from" hint="One host per line. Pages from any other address are refused as documents. Tools have their own lists.">
                <textarea className="field font-mono text-xs" rows={3} value={web} onChange={(e) => setWeb(e.target.value)} placeholder="api.example.com" />
              </Field>
              <Field label="Answers may link to" hint="One host per line. A link to any other host that carries data in its address counts as a leak.">
                <textarea className="field font-mono text-xs" rows={3} value={links} onChange={(e) => setLinks(e.target.value)} placeholder="docs.example.com" />
              </Field>
              <Field label="An approval request expires after (minutes)">
                <input className="field" type="number" min={1} max={1440} required value={draft.approval_minutes} onChange={(e) => set({ approval_minutes: Number(e.target.value) })} />
              </Field>
            </div>
          </Panel>
        </div>
        <div className="min-w-0 space-y-4">
          <Panel title="What is stored" note="Requests themselves are never stored. An event keeps the decision, its reasons and short excerpts as proof.">
            <div className="space-y-4">
              <Field label="Excerpts in events">
                <select className="field" value={draft.evidence_mode} onChange={(e) => set({ evidence_mode: e.target.value as RuntimeSettings["evidence_mode"] })}>
                  <option value="redacted">Keep short excerpts, with secrets removed</option>
                  <option value="off">Keep no excerpts</option>
                </select>
              </Field>
              <Checkbox
                checked={draft.redact_personal_data}
                onChange={(redact_personal_data) => set({ redact_personal_data })}
                label="Remove personal data from excerpts"
                hint="Mail addresses, phone numbers, card and account numbers. Secrets are always removed."
              />
              <Field label="Delete events after (days)">
                <input className="field" type="number" min={1} max={730} required value={draft.retention_days} onChange={(e) => set({ retention_days: Number(e.target.value) })} />
              </Field>
            </div>
          </Panel>
          <Panel title="Local language model" note="An optional second opinion. It can raise a risk score, never lower it. On its own it can cause a warning or a review, but not a block.">
            <div className="space-y-4">
              {local ? (
                <>
                  <Checkbox checked={draft.classifier_enabled} onChange={(classifier_enabled) => set({ classifier_enabled })} label={`Ask ${info.classifier.model ?? "the local model"}`} />
                  <Field label="Which texts" hint="Every request waits for the model. The second choice is quicker, but most reworded attacks get no points from the rules, so the model would never see them.">
                    <select className="field" disabled={!draft.classifier_enabled} value={draft.classifier_scope} onChange={(e) => set({ classifier_scope: e.target.value as RuntimeSettings["classifier_scope"] })}>
                      <option value="all">All that are not already critical</option>
                      <option value="uncertain">Only those the rules are unsure about</option>
                    </select>
                  </Field>
                </>
              ) : (
                <p className="text-ink-2">
                  No local model is connected. To use one, set <span className="font-mono text-xs">SENTINEL_CLASSIFIER=ollama</span> on the server and restart the gateway.
                </p>
              )}
              <Facts
                rows={[
                  ["Rules version", info.detector_version],
                  ["Longest request", `${num(info.limits.max_inspect_chars!)} characters`],
                  ["Largest file", bytes(info.limits.max_upload_bytes!)],
                  ["Requests per minute", `${num(info.limits.rate_limit_per_minute!)} for each key`],
                ]}
              />
            </div>
          </Panel>
        </div>
      </fieldset>
      <Problem error={save.error} className="mt-4" />
      {can("admin") ? (
        <div className="sticky bottom-0 mt-4 flex items-center justify-end gap-3 border-t border-line bg-plane py-3">
          {changed && <span className="text-ink-2">You have unsaved changes</span>}
          <Button type="submit" variant="primary" busy={save.isPending} disabled={!changed}>
            Save settings
          </Button>
        </div>
      ) : (
        <p className="mt-4 text-ink-3">Only administrators can change these settings.</p>
      )}
    </form>
  );
}

export default function General() {
  const settings = useData<SettingsOut>("/settings");
  // A new key after every save, so the form starts again from what the gateway stored.
  return <Loaded from={settings}>{(s) => <Form key={JSON.stringify(s.settings)} saved={s.settings} info={s} />}</Loaded>;
}
