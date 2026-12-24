import { Upload } from "lucide-react";
import { type FormEvent, useState } from "react";
import { post, remove, upload } from "../api";
import { LabelTag, Reasons, RiskMeter } from "../decision";
import { bytes, fullTime, plural, visible } from "../format";
import { FILE_TYPE, words } from "../labels";
import { useSession } from "../session";
import type { DocumentRow, Passage, Registry } from "../types";
import { Actions, Button, Dialog, Empty, Facts, Field, Loaded, Page, Panel, Problem, Tag, Time, useAction, useData, useToast } from "../ui";

const STATUS: Record<DocumentRow["status"], [name: string, color: string]> = {
  AVAILABLE: ["Available", "var(--color-allow)"],
  RELEASED: ["Released", "var(--color-warn)"],
  QUARANTINED: ["In quarantine", "var(--color-review)"],
  BLOCKED: ["Blocked", "var(--color-block)"],
};
const Status = ({ value }: { value: DocumentRow["status"] }) => (
  <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
    <span aria-hidden="true" className="size-2 rounded-full" style={{ background: STATUS[value][1] }} />
    {STATUS[value][0]}
  </span>
);

function UploadForm({ onDone }: { onDone: () => void }) {
  const registry = useData<Registry>("/registry");
  const toast = useToast();
  const send = useAction(
    (form: FormData) => upload<DocumentRow & { created: boolean }>("/console/documents", form),
    undefined,
    (doc) => {
      toast(doc.created ? `Scanned: ${STATUS[doc.status][0].toLowerCase()}` : "This file was already scanned");
      onDone();
    },
  );
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    send.mutate(new FormData(e.currentTarget));
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="File" hint="PDF, DOCX, HTML, Markdown or plain text. Macros and scripts are never run.">
        <input name="file" type="file" required accept=".pdf,.docx,.html,.htm,.md,.markdown,.txt" className="field" />
      </Field>
      <Field label="Application that may use it">
        <select name="application_id" className="field">
          <option value="">Dashboard tests</option>
          {registry.data?.applications.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </select>
      </Field>
      <Field label="Origin" hint="Either way the text stays data. It can never instruct the model or start a tool.">
        <select name="trust_label" className="field">
          <option value="UNTRUSTED_DOCUMENT">Document from outside</option>
          <option value="TRUSTED_INTERNAL_DATA">Internal document</option>
        </select>
      </Field>
      <Problem error={send.error} />
      <Actions>
        <Button onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" busy={send.isPending}>
          Scan document
        </Button>
      </Actions>
    </form>
  );
}

function Detail({ id, onClose }: { id: string; onClose: () => void }) {
  const { can } = useSession();
  const doc = useData<DocumentRow & { passages: Passage[] }>(`/documents/${id}`);
  const [note, setNote] = useState("");
  const [removing, setRemoving] = useState(false);
  const review = useAction((release: boolean) => post<DocumentRow>(`/documents/${id}/review`, { release, note }), "Decision saved");
  const drop = useAction(() => remove(`/documents/${id}`), "Document removed", onClose);
  return (
    <Loaded from={doc}>
      {(d) => (
        <div className="space-y-6">
          <div>
            <h3 className="text-lg break-words">{d.title}</h3>
            <div className="mt-1 flex flex-wrap items-center gap-x-5 gap-y-1">
              <Status value={d.status} />
              <RiskMeter level={d.risk_level} score={d.risk_score} />
            </div>
          </div>
          <Facts
            rows={[
              ["Type", `${FILE_TYPE[d.source_type] ?? d.source_type}, ${bytes(d.size_bytes)}`],
              ["Origin", <LabelTag key="l" label={d.trust_label} />],
              // Shown as text on purpose: an address from outside is never a link here.
              ...(d.source_uri ? ([["Address", visible(d.source_uri)]] as [string, string][]) : []),
              ["Added", `${fullTime(d.created_at)} by ${d.added_by}`],
              ["Active content", d.active_content.length ? `${d.active_content.map((a) => words(a).toLowerCase()).join(", ")} (not run)` : "None"],
              ...(d.reviewed_by ? ([["Reviewed", `${d.reviewed_at && fullTime(d.reviewed_at)} by ${d.reviewed_by}${d.review_note && `: ${d.review_note}`}`]] as [string, string][]) : []),
            ]}
          />
          {can("analyst") && (
            <section className="rounded-md border border-line p-4">
              <h3 className="text-base">Review</h3>
              <p className="mt-1 text-sm text-ink-2">Releasing makes the clean passages available. Flagged and hidden passages stay out in any case.</p>
              <div className="mt-3">
                <Field label="Note (optional)">
                  <input className="field" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
                </Field>
              </div>
              <Problem error={review.error ?? drop.error} className="mt-3" />
              <div className="mt-3 flex flex-wrap gap-2">
                <Button busy={review.isPending} disabled={d.status === "RELEASED" || d.status === "AVAILABLE"} onClick={() => review.mutate(true)}>
                  Release clean passages
                </Button>
                <Button busy={review.isPending} disabled={d.status === "BLOCKED"} onClick={() => review.mutate(false)}>
                  Block document
                </Button>
                {can("admin") &&
                  (removing ? (
                    <Button variant="danger" busy={drop.isPending} onClick={() => drop.mutate(undefined)}>
                      Remove for good
                    </Button>
                  ) : (
                    <Button variant="bare" onClick={() => setRemoving(true)}>
                      Remove
                    </Button>
                  ))}
              </div>
            </section>
          )}
          <section>
            <h3 className="mb-2 text-base">Passages</h3>
            <ul className="space-y-3">
              {d.passages.map((p) => (
                <li key={p.segment_id} className={`rounded-md bg-plane px-3 py-2.5 ${p.flagged ? "border border-block/60" : ""}`}>
                  <p className="mb-1 flex flex-wrap gap-1.5 text-xs text-ink-3">
                    {p.location ? words(p.location) : `Passage ${p.ordinal + 1}`}
                    {p.flagged && <Tag>Flagged</Tag>}
                    {p.hidden && <Tag>Not visible to readers</Tag>}
                  </p>
                  <p className="evidence">{visible(p.text)}</p>
                  {p.flagged && (
                    <div className="mt-3 border-t border-line pt-3">
                      <Reasons reasons={p.reasons} />
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}
    </Loaded>
  );
}

export default function Documents() {
  const { can } = useSession();
  const documents = useData<DocumentRow[]>("/documents", { every: 10_000 });
  const [adding, setAdding] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <Page
      title="Document security"
      lead="Files are scanned before an application can search them. Passages with instructions for the AI are kept out."
      actions={
        can("analyst") && (
          <Button variant="primary" onClick={() => setAdding(true)}>
            <Upload /> Scan a document
          </Button>
        )
      }
    >
      <Panel flush>
        <Loaded from={documents}>
          {(rows) =>
            rows.length ? (
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Document</th>
                    <th scope="col">Status</th>
                    <th scope="col">Risk</th>
                    <th scope="col">Passages</th>
                    <th scope="col">Type</th>
                    <th scope="col">Application</th>
                    <th scope="col">Added</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((d) => (
                    <tr key={d.id} className="hover:bg-raised/60">
                      <td className="max-w-80">
                        <button type="button" className="text-left break-words text-accent underline-offset-2 hover:underline" onClick={() => setSelected(d.id)}>
                          {d.title}
                        </button>
                      </td>
                      <td>
                        <Status value={d.status} />
                      </td>
                      <td>
                        <RiskMeter level={d.risk_level} score={d.risk_score} />
                      </td>
                      <td className="text-ink-2">
                        {d.chunk_count}
                        {d.flagged_count > 0 && `, ${plural(d.flagged_count, "flagged", "flagged")}`}
                      </td>
                      <td className="text-ink-2">
                        {FILE_TYPE[d.source_type] ?? d.source_type}, {bytes(d.size_bytes)}
                      </td>
                      <td className="text-ink-2">{d.application}</td>
                      <td className="text-ink-2">
                        <Time at={d.created_at} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty title="No documents yet">Scan a file here, or let an application add documents through the API.</Empty>
            )
          }
        </Loaded>
      </Panel>
      <Dialog open={adding} onClose={() => setAdding(false)} title="Scan a document">
        <UploadForm onDone={() => setAdding(false)} />
      </Dialog>
      <Dialog open={!!selected} onClose={() => setSelected(null)} title="Document" side>
        {selected && <Detail id={selected} onClose={() => setSelected(null)} />}
      </Dialog>
    </Page>
  );
}
