import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { CircleCheck, TriangleAlert } from "lucide-react";
import { get, query } from "../../api";
import { plural, visible } from "../../format";
import { ACTION, words } from "../../labels";
import type { AuditEntry } from "../../types";
import { Button, Loaded, Panel, Problem, Time } from "../../ui";

const detailText = (detail: Record<string, unknown>) =>
  Object.entries(detail)
    .map(([key, value]) => `${key.replace(/_/g, " ")}: ${typeof value === "string" ? value : JSON.stringify(value)}`)
    .join("\n");

export default function Audit() {
  const entries = useInfiniteQuery({
    queryKey: ["audit"],
    queryFn: ({ pageParam }) => get<{ items: AuditEntry[]; total: number }>(`/audit${query({ limit: 50, before: pageParam })}`),
    initialPageParam: null as number | null,
    getNextPageParam: (last) => (last.items.length === 50 ? last.items.at(-1)!.seq : null),
  });
  const check = useQuery({
    queryKey: ["audit-check"],
    queryFn: () => get<{ intact: boolean; entries: number; broken_at: number | null }>("/audit/verify"),
    enabled: false,
  });
  return (
    <Panel
      title="Audit trail"
      note="Every sign-in and every change to policies, tools, keys, people and settings. Each entry seals the one before it, so a later edit can be noticed."
      flush
      actions={
        <Button busy={check.isFetching} onClick={() => void check.refetch()}>
          Check the chain
        </Button>
      }
    >
      <Problem error={check.error} className="mx-5 mb-3" />
      {check.data && (
        <p role="status" className="mx-5 mb-3 flex items-center gap-2 rounded-md bg-plane px-3 py-2">
          {check.data.intact ? <CircleCheck className="size-4 text-allow" /> : <TriangleAlert className="size-4 text-block" />}
          {check.data.intact ? `${plural(check.data.entries, "entry", "entries")} checked, none was changed` : `The chain breaks at entry ${check.data.broken_at}. That entry or the one before it was changed.`}
        </p>
      )}
      <Loaded from={entries}>
        {(data) => (
          <>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Who</th>
                  <th scope="col">What</th>
                  <th scope="col">Target</th>
                  <th scope="col">Details</th>
                </tr>
              </thead>
              <tbody>
                {data.pages
                  .flatMap((p) => p.items)
                  .map((e) => (
                    <tr key={e.seq}>
                      <td>
                        <Time at={e.created_at} />
                      </td>
                      <td>{visible(e.actor)}</td>
                      <td className="whitespace-nowrap">{ACTION[e.action] ?? words(e.action)}</td>
                      <td className="max-w-64 break-words text-ink-2">{visible(e.target)}</td>
                      <td className="evidence max-w-xl text-ink-3">{visible(detailText(e.detail))}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
            {entries.hasNextPage && (
              <div className="border-t border-line p-3 text-center">
                <Button busy={entries.isFetchingNextPage} onClick={() => void entries.fetchNextPage()}>
                  Show older entries
                </Button>
              </div>
            )}
          </>
        )}
      </Loaded>
    </Panel>
  );
}
