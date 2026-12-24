import { ChartColumn, Table2 } from "lucide-react";
import { type ReactNode, useMemo, useState } from "react";
import { Link } from "react-router";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fullTime, interval, num } from "./format";
import { DECISION, DECISIONS } from "./labels";
import type { Buckets, Decision, Stats } from "./types";
import { Button, Panel } from "./ui";

type Cell = string | number;
export interface TableData {
  head: string[];
  rows: Cell[][];
}

/** A chart with its numbers one click away as a table. */
export function ChartPanel({
  title,
  note,
  table,
  className,
  children,
}: {
  title: string;
  note?: ReactNode;
  table: TableData;
  className?: string;
  children: ReactNode;
}) {
  const [asTable, setAsTable] = useState(false);
  const label = asTable ? "Show as chart" : "Show as table";
  return (
    <Panel
      title={title}
      note={note}
      oneLine
      className={className}
      actions={
        <Button variant="bare" className="-mt-1 -mr-2 px-2" title={label} aria-label={`${title}: ${label.toLowerCase()}`} onClick={() => setAsTable(!asTable)}>
          {asTable ? <ChartColumn /> : <Table2 />}
        </Button>
      }
    >
      {asTable ? (
        <div className="max-h-80 overflow-auto">
          <table className="data-table">
            <thead>
              <tr>
                {table.head.map((h, i) => (
                  <th key={h} scope="col" className={i ? "right" : undefined}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {table.rows.map((row) => (
                <tr key={String(row[0])}>
                  {row.map((cell, i) => (
                    <td key={table.head[i]} className={i ? "right" : undefined}>
                      {typeof cell === "number" ? num(cell) : cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        children
      )}
    </Panel>
  );
}

export const Legend = () => (
  <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-sm text-ink-2">
    {DECISIONS.map((d) => (
      <li key={d} className="flex items-center gap-1.5">
        <span aria-hidden="true" className="size-2.5 rounded-[2px]" style={{ background: DECISION[d].color }} />
        {DECISION[d].name}
      </li>
    ))}
  </ul>
);

export type Slot = { time: string } & Buckets;
/** The gateway only returns times with requests. Quiet times have to show up as well. */
export function fillSeries(stats: Pick<Stats, "series" | "start" | "end" | "bucket">): Slot[] {
  const step = interval(stats.bucket);
  const known = new Map(stats.series.map((s) => [Date.parse(s.time), s]));
  const origin = Date.UTC(2000, 0, 1);
  const slots: Slot[] = [];
  const last = Date.parse(stats.end);
  for (let t = origin + Math.floor((Date.parse(stats.start) - origin) / step) * step; t <= last; t += step)
    slots.push(known.get(t) ?? { time: new Date(t).toISOString(), ALLOW: 0, ALLOW_WITH_WARNING: 0, REQUIRE_REVIEW: 0, BLOCK: 0 });
  return slots;
}

function Segment({ x = 0, y = 0, width = 0, height = 0, fill, payload, decision }: Partial<{ x: number; y: number; width: number; height: number; fill: string; payload: Slot }> & { decision: Decision }) {
  if (height <= 0 || !payload) return null;
  const top = DECISIONS.slice(DECISIONS.indexOf(decision) + 1).every((d) => !payload[d]);
  // A small gap in the background colour separates the parts. Only the end of the bar is rounded.
  const h = top ? height : Math.max(1, height - 2);
  const r = top ? Math.min(4, width / 2, h) : 0;
  const upper = y + height - h;
  return (
    <path
      fill={fill}
      d={`M${x},${upper + h}V${upper + r}Q${x},${upper} ${x + r},${upper}H${x + width - r}Q${x + width},${upper} ${x + width},${upper + r}V${upper + h}Z`}
    />
  );
}

function SlotTooltip({ active, payload }: { active?: boolean; payload?: readonly { payload?: Slot }[] }) {
  const slot = payload?.[0]?.payload;
  if (!active || !slot) return null;
  return (
    <div className="rounded-md border border-edge bg-raised px-3 py-2 text-sm shadow-lg">
      <p className="mb-1 text-ink-3">{fullTime(slot.time)}</p>
      {[...DECISIONS].reverse().map((d) => (
        <p key={d} className="flex items-center gap-2">
          <span aria-hidden="true" className="h-0.5 w-3" style={{ background: DECISION[d].color }} />
          <strong className="min-w-6 text-right font-semibold tabular-nums">{num(slot[d])}</strong>
          <span className="text-ink-2">{DECISION[d].name}</span>
        </p>
      ))}
    </div>
  );
}

const TICK = { fill: "var(--color-ink-3)", fontSize: 12 };
export function ActivityChart({ stats, className }: { stats: Stats; className?: string }) {
  const slots = useMemo(() => fillSeries(stats), [stats]);
  const long = interval(stats.bucket) >= 6 * 3_600_000;
  const format = new Intl.DateTimeFormat("en-GB", long ? { day: "numeric", month: "short" } : { hour: "2-digit", minute: "2-digit" });
  return (
    <ChartPanel
      title="Requests over time"
      note={`Each bar covers ${stats.bucket}.${stats.bucket.includes("day") && new Date().getTimezoneOffset() ? " Days are counted in UTC." : ""}`}
      className={className}
      table={{ head: ["Time", ...DECISIONS.map((d) => DECISION[d].name)], rows: slots.map((s) => [fullTime(s.time), ...DECISIONS.map((d) => s[d])]) }}
    >
      <Legend />
      <ResponsiveContainer width="100%" height={232}>
        <BarChart data={slots} margin={{ top: 6, right: 4, bottom: 0, left: 0 }} barCategoryGap="18%" accessibilityLayer>
          <CartesianGrid vertical={false} stroke="var(--color-line)" />
          <XAxis dataKey="time" tickFormatter={(t: string) => format.format(new Date(t))} tick={TICK} tickLine={false} axisLine={{ stroke: "var(--color-edge)" }} minTickGap={36} />
          <YAxis allowDecimals={false} tick={TICK} tickLine={false} axisLine={false} width={38} tickFormatter={(v: number) => num(v)} />
          <Tooltip cursor={{ fill: "rgb(255 255 255 / 0.05)" }} content={<SlotTooltip />} isAnimationActive={false} />
          {DECISIONS.map((d) => (
            <Bar key={d} dataKey={d} stackId="requests" fill={DECISION[d].color} maxBarSize={24} isAnimationActive={false} shape={<Segment decision={d} />} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </ChartPanel>
  );
}

export interface BarRow {
  key: string;
  name: string;
  value: number;
  to?: string;
  color?: string;
  parts?: Partial<Buckets>;
}
/** Ranked bars on one baseline. Rows with a target open the matching events. */
export function BarList({ rows, empty }: { rows: BarRow[]; empty: string }) {
  const largest = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.some((r) => r.value > 0)) return <p className="py-6 text-center text-ink-3">{empty}</p>;
  return (
    <ul className="space-y-1">
      {rows.map((row) => {
        const width = `${(row.value / largest) * 100}%`;
        const content = (
          <>
            <span className="flex items-baseline justify-between gap-3">
              <span className="truncate">{row.name}</span>
              <span className="text-ink-2 tabular-nums">{num(row.value)}</span>
            </span>
            <span aria-hidden="true" className="mt-1 flex h-2 gap-0.5 overflow-hidden rounded-r-sm" style={{ width }}>
              {row.parts ? (
                DECISIONS.filter((d) => row.parts?.[d]).map((d) => <span key={d} style={{ background: DECISION[d].color, flexGrow: row.parts?.[d] }} />)
              ) : (
                <span className="grow" style={{ background: row.color ?? "var(--color-bar)" }} />
              )}
            </span>
          </>
        );
        const title = row.parts
          ? DECISIONS.filter((d) => row.parts?.[d])
              .map((d) => `${DECISION[d].name}: ${row.parts?.[d]}`)
              .join(", ")
          : undefined;
        const box = "-mx-2 block rounded-md px-2 py-1.5";
        return (
          <li key={row.key} title={title}>
            {row.to ? (
              <Link to={row.to} className={`${box} hover:bg-raised`}>
                {content}
              </Link>
            ) : (
              <span className={box}>{content}</span>
            )}
          </li>
        );
      })}
    </ul>
  );
}
