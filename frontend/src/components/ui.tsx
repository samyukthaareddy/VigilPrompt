import {
  AlertTriangle,
  Check,
  CircleHelp,
  Eraser,
  Hand,
  Minus,
  ShieldAlert,
  X,
  type LucideIcon,
} from "lucide-react";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import { ApiError } from "../services/api";

export const words = (value: string) => {
  const text = value.replaceAll("_", " ");
  // Entity types such as CREDIT_CARD read better in lower case. Short ones are acronyms.
  const plain = text === text.toUpperCase() && text.length > 5 ? text.toLowerCase() : text;
  return plain.charAt(0).toUpperCase() + plain.slice(1);
};

export const when = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });

export function PageHeader({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold">{title}</h1>
        {children && <p className="text-muted mt-1 max-w-2xl">{children}</p>}
      </div>
      {action}
    </header>
  );
}

export function Card({
  title,
  aside,
  children,
  className = "",
}: {
  title?: string;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`border-line bg-surface min-w-0 rounded-lg border p-5 ${className}`}>
      {title && (
        <div className="mb-4 flex items-center justify-between gap-3">
          <h2 className="font-semibold">{title}</h2>
          {aside}
        </div>
      )}
      {children}
    </section>
  );
}

export function Button({
  variant = "primary",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "danger" }) {
  const look = {
    primary: "bg-ink text-surface border-ink hover:opacity-85",
    secondary: "bg-surface text-ink border-line hover:bg-sunken",
    danger: "bg-surface text-ink border-critical hover:bg-sunken",
  }[variant];
  return (
    <button
      type="button"
      className={`inline-flex min-h-9 items-center justify-center gap-2 rounded-md border px-4 py-1.5 font-medium whitespace-nowrap disabled:opacity-50 ${look} ${className}`}
      {...props}
    />
  );
}

type Tone = "good" | "warning" | "serious" | "critical" | "neutral";

const STATES: Record<string, [Tone, LucideIcon, string?]> = {
  allow: ["good", Check],
  approved: ["good", Check],
  completed: ["good", Check],
  consumed: ["neutral", Check, "Used"],
  redact: ["warning", Eraser, "Redacted"],
  pending: ["warning", Hand],
  pending_approval: ["serious", Hand],
  require_approval: ["serious", Hand, "Needs approval"],
  require_review: ["serious", Hand, "Needs review"],
  review_required: ["serious", Hand, "Needs review"],
  block: ["critical", X, "Blocked"],
  blocked: ["critical", X],
  deny: ["critical", X, "Denied"],
  rejected: ["critical", X],
  none: ["neutral", Minus, "No risk"],
  low: ["good", Minus, "Low"],
  medium: ["warning", AlertTriangle],
  high: ["serious", ShieldAlert],
  critical: ["critical", ShieldAlert],
};

const TONES: Record<Tone, string> = {
  good: "text-good",
  warning: "text-warning",
  serious: "text-serious",
  critical: "text-critical",
  neutral: "text-muted",
};

/** Colour never carries the meaning alone: every state has an icon and a word. */
export function State({ value }: { value: string }) {
  const [tone, Icon, label] = STATES[value] ?? ["neutral", CircleHelp];
  return (
    <span className="border-line inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap">
      <Icon aria-hidden className={`size-3.5 ${TONES[tone]}`} strokeWidth={3} />
      {label ?? words(value)}
    </span>
  );
}

export function Stat({ label, value, note }: { label: string; value: ReactNode; note?: string }) {
  return (
    <div className="border-line bg-surface rounded-lg border p-5">
      <p className="text-muted">{label}</p>
      <p className="mt-1 text-3xl font-semibold">{value}</p>
      {note && <p className="text-muted mt-1 text-xs">{note}</p>}
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      {children}
      {hint && <span className="hint block">{hint}</span>}
    </label>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  const known = error instanceof ApiError ? error : null;
  return (
    <div role="alert" className="border-critical bg-surface rounded-md border-l-4 p-4">
      <p className="font-medium">{known?.message ?? "Something went wrong."}</p>
      {known?.requestId && (
        <p className="text-muted mt-1 text-xs">Request {known.requestId}</p>
      )}
    </div>
  );
}

export const Empty = ({ children }: { children: ReactNode }) => (
  <p className="text-muted py-6">{children}</p>
);

export const Loading = () => (
  <p role="status" className="text-muted py-6">
    Loading
  </p>
);

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left">
        <thead className="border-line text-muted border-b">
          <tr>
            {head.map((name) => (
              <th key={name} scope="col" className="py-2 pr-4 font-medium whitespace-nowrap">
                {name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-line divide-y [&_td]:py-2.5 [&_td]:pr-4 [&_td]:align-top">
          {children}
        </tbody>
      </table>
    </div>
  );
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="divide-line divide-y">
      {items.map(([name, value]) => (
        <div key={name} className="flex flex-wrap justify-between gap-x-6 gap-y-1 py-2">
          <dt className="text-muted">{name}</dt>
          <dd className="font-medium break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export const Code = ({ children }: { children: ReactNode }) => (
  <pre className="bg-sunken max-h-96 overflow-auto rounded-md p-3 font-mono text-xs break-words whitespace-pre-wrap">
    {children}
  </pre>
);
