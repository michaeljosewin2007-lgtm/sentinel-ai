/** Building blocks shared by all pages. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, X } from "lucide-react";
import {
  type ButtonHTMLAttributes,
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import { ApiError, get } from "./api";
import { fullTime, when } from "./format";

const cx = (...names: (string | false | null | undefined)[]) => names.filter(Boolean).join(" ");

// --- Page and panels --------------------------------------------------------------------------------------------

export function Page({ title, lead, actions, children }: { title: string; lead: ReactNode; actions?: ReactNode; children: ReactNode }) {
  useEffect(() => {
    document.title = `${title} – Sentinel AI`;
  }, [title]);
  return (
    <div className="mx-auto max-w-[1440px] px-4 pt-6 pb-16 sm:px-7">
      <header className="mb-6 flex flex-wrap items-end justify-between gap-x-8 gap-y-4">
        <div>
          <h1 className="text-xl tracking-[-0.01em]">{title}</h1>
          <p className="mt-1 max-w-[72ch] text-ink-2">{lead}</p>
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </header>
      {children}
    </div>
  );
}

export function Panel({
  title,
  note,
  actions,
  children,
  flush,
  oneLine,
  className,
}: {
  title?: string;
  note?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  /** No inner padding, for tables that reach the edges */
  flush?: boolean;
  /** Keeps a small action next to the title on phones as well */
  oneLine?: boolean;
  className?: string;
}) {
  const id = useId();
  return (
    <section aria-labelledby={title ? id : undefined} className={cx("min-w-0 rounded-lg border border-line bg-panel", className)}>
      {title && (
        <div className={cx("flex items-start justify-between gap-x-4 gap-y-2 px-4 pt-3.5 pb-3 sm:flex-nowrap sm:px-5", !oneLine && "flex-wrap")}>
          <div className="min-w-0">
            <h2 id={id} className="text-base">
              {title}
            </h2>
            {note && <p className="mt-0.5 max-w-[75ch] text-sm text-ink-3">{note}</p>}
          </div>
          {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      {/* "relative" keeps texts for screen readers inside the scrolling area; without it they widen the page. */}
      <div className={flush ? "flush relative overflow-x-auto" : cx("px-4 pb-4 sm:px-5 sm:pb-5", !title && "pt-4 sm:pt-5")}>{children}</div>
    </section>
  );
}

// --- Buttons and form fields -------------------------------------------------------------------------------------

const VARIANT = {
  primary: "bg-accent text-accent-ink font-semibold hover:bg-[#62d6ee] disabled:bg-line disabled:text-ink-3",
  quiet: "border border-edge text-ink hover:border-ink-3 hover:bg-raised disabled:opacity-50",
  danger: "border border-block/70 text-ink hover:bg-block/20 disabled:opacity-50",
  bare: "text-ink-2 hover:bg-raised hover:text-ink disabled:opacity-50",
};

export function Button({
  variant = "quiet",
  busy,
  className,
  children,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: keyof typeof VARIANT; busy?: boolean }) {
  return (
    <button
      type="button"
      {...rest}
      disabled={rest.disabled || busy}
      aria-busy={busy || undefined}
      className={cx(
        "inline-flex min-h-8 items-center justify-center gap-1.5 rounded-md px-3 py-1 text-sm whitespace-nowrap transition-colors [&_svg]:size-4 [&_svg]:shrink-0",
        VARIANT[variant],
        className,
      )}
    >
      {children}
    </button>
  );
}

export function Field({ label, hint, error, children }: { label: string; hint?: ReactNode; error?: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-sm text-ink-2">{label}</span>
      {children}
      {hint && !error && <span className="mt-1 block text-xs text-ink-3">{hint}</span>}
      {error && <span className="mt-1 block text-xs text-ink">{error}</span>}
    </label>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  hint,
  disabled,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: ReactNode;
  hint?: ReactNode;
  disabled?: boolean;
}) {
  return (
    <label className={cx("flex items-start gap-2.5", disabled && "opacity-60")}>
      <input
        type="checkbox"
        className="tick mt-[3px]"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span>
        {label}
        {hint && <span className="block text-sm text-ink-3">{hint}</span>}
      </span>
    </label>
  );
}

/** A short list of choices of which exactly one is active. */
export function Choice<T extends string>({
  legend,
  value,
  options,
  onChange,
}: {
  legend: string;
  value: T;
  options: [T, string][];
  onChange: (value: T) => void;
}) {
  const name = useId();
  return (
    <fieldset className="inline-flex flex-wrap rounded-md border border-edge p-0.5">
      <legend className="sr-only">{legend}</legend>
      {options.map(([key, text]) => (
        <label
          key={key}
          className={cx(
            "relative rounded px-2.5 py-0.5 text-sm transition-colors has-focus-visible:outline-2 has-focus-visible:outline-accent",
            key === value ? "bg-raised text-ink" : "text-ink-3 hover:text-ink",
          )}
        >
          <input type="radio" name={name} className="absolute inset-0 opacity-0" checked={key === value} onChange={() => onChange(key)} />
          {text}
        </label>
      ))}
    </fieldset>
  );
}

// --- Dialogs ----------------------------------------------------------------------------------------------------

/** Native dialog: keeps focus inside, closes with Escape. `side` shows it as a drawer. */
export function Dialog({
  open,
  onClose,
  title,
  side,
  wide,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  side?: boolean;
  wide?: boolean;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (open && dialog && !dialog.open) dialog.showModal();
    if (!open && dialog?.open) dialog.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onClose={onClose}
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
      className={cx(
        "border-line bg-panel p-0",
        side
          ? "slide-in m-0 ml-auto h-dvh max-h-none w-full max-w-[620px] border-l"
          : cx("m-auto w-[calc(100%-2rem)] rounded-lg border", wide ? "max-w-[860px]" : "max-w-[500px]"),
      )}
    >
      {open && (
        <div className="flex max-h-full flex-col">
          <div className="sticky top-0 z-10 flex items-center justify-between gap-4 border-b border-line bg-panel px-5 py-3">
            <h2 id={id} className="text-lg">
              {title}
            </h2>
            <Button variant="bare" className="-mr-2 px-2" onClick={onClose} aria-label="Close">
              <X />
            </Button>
          </div>
          <div className="px-5 py-4">{children}</div>
        </div>
      )}
    </dialog>
  );
}

export const Actions = ({ children }: { children: ReactNode }) => <div className="mt-5 flex flex-wrap justify-end gap-2">{children}</div>;

// --- States --------------------------------------------------------------------------------------------------------

export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => (
  <div className="px-5 py-8 text-center">
    <p className="font-medium">{title}</p>
    {children && <p className="mx-auto mt-1 max-w-[56ch] text-ink-2">{children}</p>}
  </div>
);

export function Problem({ error, className }: { error: unknown; className?: string }) {
  if (!error || (error instanceof ApiError && error.code === "cancelled")) return null;
  return (
    <div role="alert" className={cx("rounded-md border border-block/60 bg-block/10 px-3.5 py-2.5", className)}>
      {error instanceof Error ? error.message : "Something went wrong."}
    </div>
  );
}

/** Loads data and shows waiting and failure in the same way everywhere. Keeps old content on screen while refreshing. */
export function useData<T>(path: string | null, options: { every?: number | false } = {}) {
  return useQuery<T>({
    queryKey: [path],
    queryFn: () => get<T>(path!),
    enabled: path !== null,
    refetchInterval: options.every,
    placeholderData: (previous) => previous,
  });
}

export function Loaded<T>({ from, children }: { from: { data?: T; error: unknown }; children: (data: T) => ReactNode }) {
  if (from.data !== undefined) return <>{children(from.data)}</>;
  if (from.error) return <Problem error={from.error} className="m-4" />;
  return (
    <p role="status" className="px-5 py-8 text-center text-ink-3">
      Loading…
    </p>
  );
}

const ToastContext = createContext<(message: string) => void>(() => {});
export const useToast = () => useContext(ToastContext);
export function ToastProvider({ children }: { children: ReactNode }) {
  const [message, setMessage] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const show = useCallback((text: string) => {
    setMessage(text);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setMessage(""), 4500);
  }, []);
  return (
    <ToastContext value={show}>
      {children}
      <div role="status" className="pointer-events-none fixed inset-x-0 bottom-5 z-50 flex justify-center px-4">
        {message && (
          <span className="flex items-center gap-2 rounded-md border border-edge bg-raised px-4 py-2">
            <Check className="size-4 text-accent" /> {message}
          </span>
        )}
      </div>
    </ToastContext>
  );
}

/** A change on the server: reloads what is on screen, then says that it worked. */
export function useAction<Input, Result>(run: (input: Input) => Promise<Result>, done?: string, then?: (result: Result) => void) {
  const client = useQueryClient();
  const toast = useToast();
  return useMutation({
    mutationFn: run,
    onSuccess: (result) => {
      void client.invalidateQueries();
      if (done) toast(done);
      then?.(result);
    },
  });
}

// --- Small things ---------------------------------------------------------------------------------------------------

export const Time = ({ at }: { at: string }) => (
  <time dateTime={at} title={fullTime(at)} className="whitespace-nowrap">
    {when(at)}
  </time>
);

export const Id = ({ children }: { children: string }) => <span className="font-mono text-[0.78rem] break-all text-ink-2">{children}</span>;

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    await navigator.clipboard.writeText(text);
    setDone(true);
    setTimeout(() => setDone(false), 2000);
  };
  return (
    <Button onClick={copy}>
      {done ? <Check /> : <Copy />} {done ? "Copied" : label}
    </Button>
  );
}

export const Tag = ({ children, title }: { children: ReactNode; title?: string }) => (
  <span title={title} className="inline-block rounded border border-line bg-raised px-1.5 text-xs leading-[1.2rem] whitespace-nowrap text-ink-2">
    {children}
  </span>
);

export const Facts = ({ rows }: { rows: [string, ReactNode][] }) => (
  <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-5 gap-y-1.5 text-sm">
    {rows.map(([name, value]) => (
      <div key={name} className="contents">
        <dt className="text-ink-3">{name}</dt>
        <dd className="min-w-0 break-words">{value}</dd>
      </div>
    ))}
  </dl>
);
