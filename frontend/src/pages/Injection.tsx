import { useState } from "react";
import { BarList } from "../components/charts";
import { Card, ErrorNote, Loading, PageHeader } from "../components/ui";
import { useEvents, useOverview } from "../hooks/useOverview";
import { EventList } from "./Events";
import { PeriodSelect } from "./Overview";

export function InjectionPage() {
  const [hours, setHours] = useState(168);
  const overview = useOverview(hours);
  const events = useEvents({ event_type: "inspection", enforcement: "block", limit: 20 }, 15_000);
  return (
    <>
      <PageHeader
        title="Prompt injection explorer"
        action={<PeriodSelect value={hours} onChange={setHours} />}
      >
        Detection lowers risk but misses some attacks. Tool authorization does not depend on it.
      </PageHeader>
      <ErrorNote error={overview.error ?? events.error} />
      {!overview.data && !overview.error && <Loading />}
      {overview.data && (
        <div className="space-y-6">
          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Techniques found">
              <BarList
                data={overview.data.injection_categories}
                empty="No injection attempt was found in this period."
              />
            </Card>
            <Card title="Reviewed by analysts">
              <BarList
                data={overview.data.reviews}
                empty="No event has been reviewed yet. Open an event to mark it as correct or wrong."
              />
            </Card>
          </div>
          <Card title="Latest blocked content">
            {events.data ? <EventList events={events.data.items} /> : <Loading />}
          </Card>
        </div>
      )}
    </>
  );
}
