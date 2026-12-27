import { Card, Empty, ErrorNote, Loading, PageHeader, Stat } from "../components/ui";
import { useEvents, useOverview } from "../hooks/useOverview";
import { EventList } from "./Events";

export function LivePage() {
  const overview = useOverview(24);
  const { data, error } = useEvents({ limit: 100 }, 5_000);
  const threats = data?.items.filter(
    (event) => event.enforcement !== "allow" || ["high", "critical"].includes(event.risk),
  );
  const count = (...names: string[]) =>
    names.reduce((total, name) => total + (overview.data?.by_risk[name] ?? 0), 0);
  return (
    <>
      <PageHeader title="Live threat monitor">
        Shows what was stopped, held or changed among the latest 100 events. Updates every five
        seconds.
      </PageHeader>
      <ErrorNote error={error ?? overview.error} />
      {overview.data && (
        <div className="mb-6 grid gap-4 sm:grid-cols-3">
          <Stat label="High or critical risk, last 24 hours" value={count("high", "critical")} />
          <Stat label="Medium risk, last 24 hours" value={count("medium")} />
          <Stat label="Waiting for approval" value={overview.data.pending_approvals} />
        </div>
      )}
      {!data && !error && <Loading />}
      {threats && (
        <Card title="Latest threats">
          {threats.length ? (
            <EventList events={threats} />
          ) : (
            <Empty>No threats among the latest events. Run an attack simulation to create one.</Empty>
          )}
        </Card>
      )}
    </>
  );
}
