export const num = (value: number) => value.toLocaleString("en-US");
export const percent = (value: number | null | undefined) =>
  value === null || value === undefined ? "–" : `${(value * 100).toFixed(value > 0 && value < 0.1 ? 1 : 0)}%`;
export const ms = (value: number | null | undefined) =>
  value === null || value === undefined ? "–" : `${value < 10 ? value.toFixed(1) : num(Math.round(value))} ms`;
export const plural = (count: number, one: string, many = `${one}s`) => `${num(count)} ${count === 1 ? one : many}`;
export const bytes = (value: number) => (value < 1000 ? `${value} B` : value < 1_000_000 ? `${Math.round(value / 1000)} kB` : `${Number((value / 1_000_000).toFixed(1))} MB`);

const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const full = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "medium" });
export const fullTime = (iso: string) => full.format(new Date(iso));
/** Clock time today, date and time otherwise. */
export function when(iso: string, now = new Date()): string {
  const date = new Date(iso);
  return date.toDateString() === now.toDateString() ? clock.format(date) : day.format(date);
}

const UNITS: Record<string, number> = { minute: 60_000, hour: 3_600_000, day: 86_400_000 };
/** "2 minutes" to milliseconds */
export function interval(text: string): number {
  const [count, unit] = text.split(" ");
  return Number(count) * (UNITS[(unit ?? "").replace(/s$/, "")] ?? UNITS.hour!);
}

// oxlint-disable-next-line no-control-regex -- finding control characters is the purpose
const HIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]+/gu;
/** Makes invisible and direction-changing characters visible, so text from outside cannot disguise itself in the dashboard. */
export const visible = (text: string) =>
  text.replace(HIDDEN, (run) => {
    const count = [...run].length;
    return count > 2 ? `⟨${count} hidden characters⟩` : [...run].map((c) => `⟨U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}⟩`).join("");
  });
