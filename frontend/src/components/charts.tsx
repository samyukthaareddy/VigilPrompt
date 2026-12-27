import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Counts, Overview } from "../types/api";
import { Empty, Table, words } from "./ui";

/** Ranked horizontal bars for one series. Every value is written out, so no axis is needed. */
export function BarList({
  data,
  format = String,
  max,
  sort = true,
  empty = "Nothing recorded in this period.",
}: {
  data: Counts;
  format?: (value: number) => string;
  max?: number;
  sort?: boolean;
  empty?: string;
}) {
  const rows = Object.entries(data);
  if (sort) rows.sort((a, b) => b[1] - a[1]);
  if (!rows.length) return <Empty>{empty}</Empty>;
  const top = max ?? Math.max(...rows.map(([, value]) => value));
  return (
    <ul className="space-y-3">
      {rows.map(([name, value]) => (
        <li key={name}>
          <div className="mb-1 flex justify-between gap-4">
            <span>{words(name)}</span>
            <span className="font-medium tabular-nums">{format(value)}</span>
          </div>
          <div className="bg-sunken h-2 rounded-r">
            <div
              className="bg-series h-2 rounded-r"
              style={{ width: `${top ? (value / top) * 100 : 0}%` }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

const GROUPS = [
  { key: "allowed", label: "Allowed", color: "var(--good)", from: ["allow"] },
  { key: "redacted", label: "Redacted", color: "var(--warning)", from: ["redact"] },
  {
    key: "held",
    label: "Held for a person",
    color: "var(--serious)",
    from: ["require_approval", "require_review"],
  },
  { key: "stopped", label: "Blocked or denied", color: "var(--critical)", from: ["block", "deny"] },
] as const;

export function DecisionTimeline({ timeline, hours }: Pick<Overview, "timeline" | "hours">) {
  const [table, setTable] = useState(false);
  const rows = timeline.map((point) => ({
    time: new Date(point.start).toLocaleString(
      undefined,
      hours <= 24
        ? { hour: "2-digit", minute: "2-digit" }
        : { month: "short", day: "numeric", hour: "2-digit" },
    ),
    ...(Object.fromEntries(
      GROUPS.map((group) => [
        group.key,
        group.from.reduce((sum, name) => sum + (point.counts[name] ?? 0), 0),
      ]),
    ) as Record<(typeof GROUPS)[number]["key"], number>),
  }));
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <ul className="text-muted flex flex-wrap gap-4">
          {GROUPS.map((group) => (
            <li key={group.key} className="flex items-center gap-1.5">
              <span className="size-2.5 rounded-sm" style={{ background: group.color }} />
              {group.label}
            </li>
          ))}
        </ul>
        <button type="button" className="text-accent underline" onClick={() => setTable(!table)}>
          {table ? "Show chart" : "Show table"}
        </button>
      </div>
      {table ? (
        <div className="max-h-72 overflow-y-auto">
          <Table head={["Time", ...GROUPS.map((group) => group.label)]}>
            {rows.map((row, index) => (
              <tr key={index} className="tabular-nums">
                <td>{row.time}</td>
                {GROUPS.map((group) => (
                  <td key={group.key}>{row[group.key]}</td>
                ))}
              </tr>
            ))}
          </Table>
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={260}>
          <BarChart data={rows} margin={{ left: -16, right: 0, top: 4 }}>
            <CartesianGrid vertical={false} stroke="var(--line)" />
            <XAxis
              dataKey="time"
              tick={{ fill: "var(--muted)", fontSize: 12 }}
              stroke="var(--axis)"
              tickLine={false}
              minTickGap={32}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: "var(--muted)", fontSize: 12 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              cursor={{ fill: "var(--sunken)" }}
              contentStyle={{
                background: "var(--surface)",
                border: "1px solid var(--line)",
                borderRadius: 6,
              }}
              itemStyle={{ color: "var(--ink)" }}
              labelStyle={{ color: "var(--muted)" }}
            />
            {GROUPS.map((group) => (
              <Bar
                key={group.key}
                dataKey={group.key}
                name={group.label}
                stackId="decisions"
                fill={group.color}
                stroke="var(--surface)"
                strokeWidth={1}
                maxBarSize={24}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      )}
    </>
  );
}
