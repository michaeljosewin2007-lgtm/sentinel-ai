/** Where content came from, through the gateway, to what was decided. Grey until inspected, coloured afterwards. */
import { type PointerEvent, useEffect, useMemo, useRef, useState } from "react";
import { num, percent } from "./format";
import { DECISION, DECISIONS, LABEL, LABELS } from "./labels";
import type { Buckets, Decision, Label } from "./types";

export interface FlowRow {
  label: Label;
  decision: Decision;
  count: number;
}
interface Node {
  y: number;
  height: number;
  centre: number;
  total: number;
}
interface Ribbon extends FlowRow {
  y0: number;
  y1: number;
  thickness: number;
}
export interface Flow {
  height: number;
  left: Map<Label, Node>;
  right: Map<Decision, Node>;
  ribbons: Ribbon[];
}

const GAP = 12;
const LEFT_SLOT = 28;
const RIGHT_SLOT = 62;
const MIN = 2;

export function layoutFlow(rows: FlowRow[], target = 330): Flow {
  const flows = rows.filter((r) => r.count > 0);
  const labels = LABELS.filter((l) => flows.some((r) => r.label === l));
  const total = flows.reduce((sum, r) => sum + r.count, 0) || 1;
  const cell = (label: Label, decision: Decision) => flows.find((r) => r.label === label && r.decision === decision)?.count ?? 0;

  const measure = (scale: number) => {
    const thick = (n: number) => (n ? Math.max(MIN, n * scale) : 0); // very small flows stay visible
    const l = labels.map((label) => DECISIONS.reduce((sum, d) => sum + thick(cell(label, d)), 0));
    const r = DECISIONS.map((d) => labels.reduce((sum, label) => sum + thick(cell(label, d)), 0));
    const size = (heights: number[], slot: number) => heights.reduce((sum, h) => sum + Math.max(h, slot) + GAP, -GAP);
    return { thick, l, r, height: Math.max(size(l, LEFT_SLOT), size(r, RIGHT_SLOT)), leftSize: size(l, LEFT_SLOT), rightSize: size(r, RIGHT_SLOT) };
  };
  let scale = target / total;
  let m = measure(scale);
  for (let i = 0; i < 80 && m.height > target; i++) m = measure((scale *= 0.93));

  const place = <K,>(keys: K[], heights: number[], slot: number, size: number, totals: number[]) => {
    let y = (m.height - size) / 2;
    return new Map(
      keys.map((key, i) => {
        const h = heights[i]!;
        const room = Math.max(h, slot);
        const node = { y: y + (room - h) / 2, height: h, centre: y + room / 2, total: totals[i]! };
        y += room + GAP;
        return [key, node] as const;
      }),
    );
  };
  const left = place(labels, m.l, LEFT_SLOT, m.leftSize, labels.map((l) => DECISIONS.reduce((s, d) => s + cell(l, d), 0)));
  const right = place(DECISIONS, m.r, RIGHT_SLOT, m.rightSize, DECISIONS.map((d) => labels.reduce((s, l) => s + cell(l, d), 0)));

  const usedRight = new Map<Decision, number>();
  const ribbons: Ribbon[] = [];
  for (const label of labels) {
    let used = 0;
    for (const decision of DECISIONS) {
      const count = cell(label, decision);
      if (!count) continue;
      const thickness = m.thick(count);
      const offset = usedRight.get(decision) ?? 0;
      ribbons.push({ label, decision, count, thickness, y0: left.get(label)!.y + used, y1: right.get(decision)!.y + offset });
      used += thickness;
      usedRight.set(decision, offset + thickness);
    }
  }
  return { height: m.height, left, right, ribbons };
}

function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    if (!ref.current) return;
    setWidth(ref.current.clientWidth);
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => entry && setWidth(entry.contentRect.width));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

interface Hint {
  x: number;
  y: number;
  label?: Label;
  decision?: Decision;
}

export function BoundaryFlow({ rows, decisions }: { rows: FlowRow[]; decisions: Buckets }) {
  const [ref, width] = useWidth();
  const flow = useMemo(() => layoutFlow(rows), [rows]);
  const [hint, setHint] = useState<Hint | null>(null);

  const x0 = 172;
  const x1 = width - 196;
  const middle = (x0 + x1) / 2;
  const top = 26;
  const matches = (r: FlowRow) => !hint || ((!hint.label || hint.label === r.label) && (!hint.decision || hint.decision === r.decision));
  const follow = (part: Pick<Hint, "label" | "decision">) => ({
    onPointerMove: (e: PointerEvent) => {
      const box = ref.current!.getBoundingClientRect();
      setHint({ x: e.clientX - box.left, y: e.clientY - box.top, ...part });
    },
    onPointerLeave: () => setHint(null),
  });
  const shown = flow.ribbons.filter(matches);
  const summary = flow.ribbons.map((r) => `${LABEL[r.label]}, ${DECISION[r.decision].name}: ${r.count}`).join("; ");

  return (
    <div ref={ref} className="relative">
      {width >= 620 ? (
        <svg width={width} height={flow.height + top + 6} role="img" aria-label={`Content by origin and decision. ${summary}`} className="block overflow-visible">
          <defs>
            {DECISIONS.map((d) => (
              <linearGradient key={d} id={`flow-${d}`} gradientUnits="userSpaceOnUse" x1={middle - 1} x2={middle + 26}>
                <stop stopColor="var(--color-edge)" />
                <stop offset="1" stopColor={DECISION[d].color} />
              </linearGradient>
            ))}
          </defs>
          <g transform={`translate(0 ${top})`}>
            <g className="sweep">
              {flow.ribbons.map((r) => (
                <path
                  key={`${r.label}-${r.decision}`}
                  d={`M${x0 + 6},${r.y0}C${middle},${r.y0} ${middle},${r.y1} ${x1 - 6},${r.y1}V${r.y1 + r.thickness}C${middle},${r.y1 + r.thickness} ${middle},${r.y0 + r.thickness} ${x0 + 6},${r.y0 + r.thickness}Z`}
                  fill={`url(#flow-${r.decision})`}
                  opacity={!hint ? 0.62 : matches(r) ? 0.92 : 0.12}
                  className="transition-opacity"
                  {...follow({ label: r.label, decision: r.decision })}
                />
              ))}
            </g>
            {[...flow.left].map(([label, node]) => (
              <g key={label} {...follow({ label })}>
                <rect x={0} y={node.centre - 14} width={x0 + 6} height={28} fill="transparent" />
                <rect x={x0} y={node.y} width={4} height={node.height} rx={1.5} fill="var(--color-ink-3)" />
                <text x={x0 - 10} y={node.centre} dy="0.35em" textAnchor="end" fontSize={13} fill="var(--color-ink-2)">
                  {LABEL[label]}
                </text>
              </g>
            ))}
            {[...flow.right].map(([decision, node]) => (
              <g key={decision} {...follow({ decision })}>
                <rect x={x1 - 4} y={node.centre - 28} width={200} height={56} fill="transparent" />
                <rect x={x1} y={node.y} width={4} height={node.height} rx={1.5} fill={DECISION[decision].color} />
                <text x={x1 + 16} y={node.centre - 5} fontSize={25} fontWeight={600} fill="var(--color-ink)">
                  {num(decisions[decision])}
                </text>
                <text x={x1 + 16} y={node.centre + 15} fontSize={13} fill="var(--color-ink-2)">
                  {DECISION[decision].name}
                </text>
              </g>
            ))}
            <line x1={middle} x2={middle} y1={-4} y2={flow.height + 4} stroke="var(--color-ink)" strokeWidth={2} strokeLinecap="round" />
            <text x={middle} y={-13} textAnchor="middle" fontSize={12} fill="var(--color-ink-2)">
              Gateway
            </text>
          </g>
        </svg>
      ) : (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-3">
          {DECISIONS.map((d) => {
            const Icon = DECISION[d].icon;
            return (
              <div key={d}>
                <dd className="text-2xl font-semibold">{num(decisions[d])}</dd>
                <dt className="flex items-center gap-1.5 text-sm text-ink-2">
                  <Icon className="size-4" style={{ color: DECISION[d].color }} aria-hidden="true" />
                  {DECISION[d].name}
                </dt>
              </div>
            );
          })}
        </dl>
      )}
      {hint && shown.length > 0 && (
        <div
          className="pointer-events-none absolute z-10 w-max max-w-72 rounded-md border border-edge bg-raised px-3 py-2 text-sm shadow-lg"
          style={{ left: Math.min(hint.x + 14, width - 230), top: hint.y + 14 }}
        >
          <p className="mb-1 text-ink-3">
            {hint.label ? LABEL[hint.label] : "All origins"} {hint.decision && `→ ${DECISION[hint.decision].name}`}
          </p>
          {shown.map((r) => (
            <p key={`${r.label}-${r.decision}`} className="flex items-center gap-2">
              <span aria-hidden="true" className="h-0.5 w-3" style={{ background: DECISION[r.decision].color }} />
              <strong className="font-semibold tabular-nums">{num(r.count)}</strong>
              <span className="text-ink-2">
                {hint.label ? DECISION[r.decision].name : LABEL[r.label]}
                {hint.label && `, ${percent(r.count / flow.left.get(r.label)!.total)}`}
              </span>
            </p>
          ))}
        </div>
      )}
    </div>
  );
}
