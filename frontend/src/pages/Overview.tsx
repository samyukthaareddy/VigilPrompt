import { useState } from "react";
import { Link } from "react-router";
import { BarList, DecisionTimeline } from "../components/charts";
import { Card, ErrorNote, Loading, PageHeader, Stat } from "../components/ui";
import { PERIODS, useOverview } from "../hooks/useOverview";

export function PeriodSelect({ value, onChange }: { value: number; onChange: (hours: number) => void }) {
  return (
    <select
      aria-label="Period"
      className="control w-auto"
      value={value}
      onChange={(event) => onChange(Number(event.target.value))}
    >
      {PERIODS.map(([hours, label]) => (
        <option key={hours} value={hours}>
          {label}
        </option>
      ))}
    </select>
  );
}

export function OverviewPage() {
  const [hours, setHours] = useState(24);
  const { data, error, isPlaceholderData } = useOverview(hours);
  const sum = (...names: string[]) =>
    names.reduce((total, name) => total + (data?.by_enforcement[name] ?? 0), 0);

  return (
    <>
      <PageHeader title="Security overview" action={<PeriodSelect value={hours} onChange={setHours} />}>
        Every number is counted from the security events of your organization.
      </PageHeader>
      <ErrorNote error={error} />
      {!data && !error && <Loading />}
      {data && (
        <div className={`space-y-6 ${isPlaceholderData ? "opacity-60" : ""}`}>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Stat
              label="Events"
              value={data.events.toLocaleString()}
              note={data.truncated ? "Only the newest events are counted" : undefined}
            />
            <Stat label="Blocked or denied" value={sum("block", "deny").toLocaleString()} />
            <Stat label="Redacted" value={sum("redact").toLocaleString()} />
            <Link to="/approvals" className="block rounded-lg">
              <Stat label="Waiting for approval" value={data.pending_approvals} />
            </Link>
          </div>
          <Card title="Decisions over time">
            <DecisionTimeline timeline={data.timeline} hours={data.hours} />
          </Card>
          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Events by risk">
              <BarList data={data.by_risk} />
            </Card>
            <Card title="Why actions were stopped">
              <BarList data={data.failed_checks} empty="No action failed a check in this period." />
            </Card>
          </div>
        </div>
      )}
    </>
  );
}
