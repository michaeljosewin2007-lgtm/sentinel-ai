/** Draws where a piece of content came from. The oldest sources are on the left, the selected content on the right. */
import { DecisionBadge } from "./decision";
import { LABEL, OPERATION, words } from "./labels";
import type { SegmentNode } from "./types";

const OUTSIDE = new Set(["UNTRUSTED_DOCUMENT", "UNTRUSTED_WEB_CONTENT", "TOOL_OUTPUT"]);
const W = 210;
const H = 92;
const GAP_X = 72;
const GAP_Y = 18;

export interface Placed {
  node: SegmentNode;
  x: number;
  y: number;
}
export function layoutLineage(nodes: SegmentNode[], root: string) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  // The column is the longest way to the selected content. The path stops loops, which the gateway never creates.
  const depth = new Map<string, number>();
  const visit = (id: string, level: number, path: Set<string>) => {
    const node = byId.get(id);
    if (!node || path.has(id) || level <= (depth.get(id) ?? -1)) return;
    depth.set(id, level);
    for (const parent of node.parent_ids) visit(parent, level + 1, new Set([...path, id]));
  };
  visit(root, 0, new Set());
  const deepest = Math.max(0, ...depth.values());
  const columns: SegmentNode[][] = Array.from({ length: deepest + 1 }, () => []);
  for (const [id, level] of depth) columns[deepest - level]!.push(byId.get(id)!);
  const tallest = Math.max(...columns.map((c) => c.length));
  const placed = new Map<string, Placed>();
  columns.forEach((column, i) => {
    const top = ((tallest - column.length) * (H + GAP_Y)) / 2;
    column.forEach((node, j) => placed.set(node.id, { node, x: i * (W + GAP_X), y: top + j * (H + GAP_Y) }));
  });
  const edges = [...placed.values()].flatMap(({ node }) => node.parent_ids.filter((p) => placed.has(p)).map((p) => ({ from: placed.get(p)!, to: placed.get(node.id)! })));
  // A line that skips a column passes below the boxes in between, so it needs a little more room.
  const skips = edges.some(({ from, to }) => to.x - from.x > W + GAP_X);
  return { placed: [...placed.values()], edges, width: columns.length * (W + GAP_X) - GAP_X, height: tallest * (H + GAP_Y) - GAP_Y + (skips ? GAP_Y + 8 : 0) };
}

export function Lineage({ nodes, root }: { nodes: SegmentNode[]; root: string }) {
  const graph = layoutLineage(nodes, root);
  const outside = (n: SegmentNode) => OUTSIDE.has(n.effective_label) || n.taint.some((t) => OUTSIDE.has(t));
  return (
    <div className="overflow-x-auto pb-2">
      <div className="relative" style={{ width: graph.width, height: graph.height }}>
        <svg aria-hidden="true" className="absolute inset-0" width={graph.width} height={graph.height}>
          {graph.edges.map(({ from, to }) => {
            const [x0, y0, x1, y1] = [from.x + W, from.y + H / 2, to.x, to.y + H / 2];
            const dip = x1 - x0 > GAP_X ? H * 0.88 : 0;
            return (
              <path
                key={`${from.node.id}-${to.node.id}`}
                d={`M${x0},${y0}C${x0 + GAP_X / 2},${y0 + dip} ${x1 - GAP_X / 2},${y1 + dip} ${x1},${y1}`}
                fill="none"
                strokeWidth={2}
                stroke={outside(from.node) ? "var(--color-warn)" : "var(--color-edge)"}
              />
            );
          })}
        </svg>
        {graph.placed.map(({ node, x, y }) => (
          <div
            key={node.id}
            className={`absolute overflow-hidden rounded-md border bg-plane px-3 py-2 text-sm ${node.id === root ? "border-accent" : outside(node) ? "border-warn/70" : "border-edge"}`}
            style={{ left: x, top: y, width: W, height: H }}
          >
            <p className="truncate font-medium">
              {LABEL[node.effective_label]}
              {node.declared_label !== node.effective_label && <span className="font-normal text-ink-3"> (sent as {LABEL[node.declared_label].toLowerCase()})</span>}
            </p>
            <p className="truncate text-ink-3" title={node.origin.title || node.origin.uri}>
              {node.origin.title || node.origin.uri || (OPERATION[node.operation] ?? words(node.operation))}
            </p>
            {node.decision && (
              <p className="mt-1">
                <DecisionBadge decision={node.decision} />
              </p>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
