/** Turns policy conditions into sentences, and simple ones into editable rows and back. */
import { CATEGORY, LABEL, LEVEL, words } from "./labels";
import type { Condition, PolicySchema } from "./types";

export const OPERATOR: Record<string, string> = {
  eq: "is",
  neq: "is not",
  in: "is one of",
  not_in: "is none of",
  gte: "is at least",
  lte: "is at most",
  contains_any: "include any of",
  contains_all: "include all of",
  contains_none: "include none of",
};
export const SCOPE: Record<string, string> = { INSPECT: "Prompts and content", TOOL: "Tool calls", OUTPUT: "Model output", DOCUMENT: "Documents", PLATFORM: "The platform itself" };

export const valueName = (value: string) => (LABEL as Record<string, string>)[value] ?? CATEGORY[value] ?? (LEVEL as Record<string, { name: string }>)[value]?.name ?? (value === value.toUpperCase() ? words(value) : value);

const list = (value: unknown) => (Array.isArray(value) ? value.map((v) => valueName(String(v))).join(", ") : valueName(String(value)));

export function describe(condition: Condition, fields: PolicySchema["fields"]): string {
  if ("all" in condition) return condition.all.map((c) => wrap(c, fields)).join(" and ");
  if ("any" in condition) return condition.any.map((c) => wrap(c, fields)).join(" or ");
  if ("not" in condition) return `not (${describe(condition.not, fields)})`;
  const field = fields[condition.field];
  const subject = field?.summary ?? words(condition.field);
  if (field?.type === "bool") return `${condition.value ? "" : "it is not true that "}${subject.charAt(0).toLowerCase()}${subject.slice(1)}`;
  return `${subject.charAt(0).toLowerCase()}${subject.slice(1)} ${OPERATOR[condition.op] ?? condition.op} ${list(condition.value)}`;
}
const wrap = (c: Condition, fields: PolicySchema["fields"]) => ("any" in c && c.any.length > 1 ? `(${describe(c, fields)})` : describe(c, fields));

export interface Row {
  field: string;
  op: string;
  value: unknown;
}
export interface Rows {
  mode: "all" | "any";
  rows: Row[];
}
/** Null when the condition is nested and has to be edited as text. */
export function toRows(condition: Condition): Rows | null {
  if ("field" in condition) return { mode: "all", rows: [condition] };
  if ("not" in condition) return null;
  const mode = "all" in condition ? "all" : "any";
  const parts = "all" in condition ? condition.all : condition.any;
  return parts.every((p): p is Row => "field" in p) ? { mode, rows: parts } : null;
}
export const fromRows = ({ mode, rows }: Rows): Condition => (rows.length === 1 ? rows[0]! : mode === "all" ? { all: rows } : { any: rows });
