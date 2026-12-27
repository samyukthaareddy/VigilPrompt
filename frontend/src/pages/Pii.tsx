import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { BarList } from "../components/charts";
import { SpanList } from "../components/evidence";
import { Button, Card, Code, Empty, ErrorNote, Field, Loading, PageHeader, State } from "../components/ui";
import { useOverview } from "../hooks/useOverview";
import { post } from "../services/api";
import type { Redaction } from "../types/api";
import { PeriodSelect } from "./Overview";

const SAMPLE =
  "Please call Maria Silva on (415) 555-0132 or write to maria.silva@customer.example. " +
  "Her card is 4242 4242 4242 4242.";

export function PiiPage() {
  const [hours, setHours] = useState(168);
  const [text, setText] = useState(SAMPLE);
  const [channel, setChannel] = useState("output");
  const overview = useOverview(hours);
  const redact = useMutation({
    mutationFn: () => post<Redaction>("/api/security/redact", { text, channel }),
  });
  return (
    <>
      <PageHeader title="PII detection center" action={<PeriodSelect value={hours} onChange={setHours} />}>
        Counts come from stored events. Stored text is masked, so original values are not shown here.
      </PageHeader>
      <ErrorNote error={overview.error} />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Sensitive data found">
          {overview.data ? (
            <BarList data={overview.data.entities} empty="No sensitive data was found in this period." />
          ) : (
            !overview.error && <Loading />
          )}
        </Card>
        <Card title="Try the active policy">
          <form
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              redact.mutate();
            }}
          >
            <Field label="Text">
              <textarea
                className="control min-h-28"
                required
                value={text}
                onChange={(event) => setText(event.target.value)}
              />
            </Field>
            <Field label="Where the text is going">
              <select className="control" value={channel} onChange={(event) => setChannel(event.target.value)}>
                <option value="output">Reply to the user</option>
                <option value="input">Message to the model</option>
                <option value="context">Document for the model</option>
                <option value="tool_arguments">Arguments of a tool</option>
                <option value="tool_output">Result of a tool</option>
              </select>
            </Field>
            <Button type="submit" disabled={redact.isPending}>
              Apply policy
            </Button>
          </form>
          <ErrorNote error={redact.error} />
          {redact.data && (
            <div className="border-line mt-5 space-y-3 border-t pt-5">
              <State value={redact.data.enforcement} />
              {redact.data.text ? <Code>{redact.data.text}</Code> : <p>The whole text is withheld.</p>}
              {redact.data.spans.length ? (
                <SpanList spans={redact.data.spans} />
              ) : (
                <Empty>Nothing sensitive was found.</Empty>
              )}
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
