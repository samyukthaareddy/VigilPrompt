import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Findings } from "../components/evidence";
import {
  Button,
  Card,
  Code,
  Empty,
  ErrorNote,
  Facts,
  Loading,
  PageHeader,
  State,
  when,
  words,
} from "../components/ui";
import { useEvents } from "../hooks/useOverview";
import { post } from "../services/api";
import type { SecurityEvent } from "../types/api";

const PAGE = 25;
const OPTIONS = {
  event_type: ["inspection", "authorization", "output", "redaction"],
  source: [
    "user_message",
    "rag_document",
    "web_page",
    "uploaded_file",
    "email",
    "code_repository",
    "database_record",
    "tool_output",
    "api_response",
  ],
  risk: ["low", "medium", "high", "critical"],
  enforcement: ["allow", "redact", "require_approval", "require_review", "block", "deny"],
};
const REVIEWS = ["confirmed", "false_positive", "false_negative"];

function Review({ event }: { event: SecurityEvent }) {
  const client = useQueryClient();
  const review = useMutation({
    mutationFn: (verdict: string) => post(`/api/security/events/${event.id}/review`, { verdict }),
    onSuccess: () => client.invalidateQueries(),
  });
  return (
    <div className="space-y-2">
      <p className="text-muted">
        {event.review ? `Reviewed as ${words(event.review).toLowerCase()}.` : "Was this decision right?"}
      </p>
      <div className="flex flex-wrap gap-2">
        {REVIEWS.map((verdict) => (
          <Button
            key={verdict}
            variant="secondary"
            aria-pressed={event.review === verdict}
            disabled={review.isPending}
            onClick={() => review.mutate(verdict)}
          >
            {words(verdict)}
          </Button>
        ))}
      </div>
      <ErrorNote error={review.error} />
    </div>
  );
}

export function EventList({ events }: { events: SecurityEvent[] }) {
  if (!events.length) return <Empty>No events match.</Empty>;
  return (
    <ul className="divide-line divide-y">
      {events.map((event) => (
        <li key={event.id}>
          <details>
            <summary className="hover:bg-sunken flex flex-wrap items-center gap-x-4 gap-y-1 rounded px-2 py-3">
              <State value={event.enforcement} />
              <span className="font-medium">{words(event.event_type)}</span>
              <span className="text-muted">{words(event.source || event.channel)}</span>
              <span className="min-w-0 flex-1 truncate">
                {event.categories.map((name) => words(name)).join(", ")}
              </span>
              <time className="text-muted" dateTime={event.created_at}>
                {when(event.created_at)}
              </time>
            </summary>
            <div className="space-y-4 px-2 pt-2 pb-6">
              <Facts
                items={[
                  ["Risk", <State key="risk" value={event.risk} />],
                  ["User", event.user_id],
                  ["Request", <span key="id" className="font-mono text-xs">{event.request_id}</span>],
                  ["Policy version", event.policy_version],
                ]}
              />
              {event.masked_text && <Code>{event.masked_text}</Code>}
              {event.findings.length > 0 && <Findings items={event.findings} />}
              <details>
                <summary className="text-accent">All recorded details</summary>
                <div className="mt-2">
                  <Code>{JSON.stringify(event.detail, null, 2)}</Code>
                </div>
              </details>
              <Review event={event} />
            </div>
          </details>
        </li>
      ))}
    </ul>
  );
}

export function EventsPage() {
  const [filters, setFilters] = useState({ event_type: "", source: "", risk: "", enforcement: "", request_id: "" });
  const [offset, setOffset] = useState(0);
  const { data, error } = useEvents({ ...filters, limit: PAGE, offset });
  return (
    <>
      <PageHeader title="Security event explorer">
        Search every stored decision and mark the wrong ones. Personal data and credentials are
        masked before an event is stored.
      </PageHeader>
      <div className="mb-4 flex flex-wrap gap-3">
        {(Object.keys(OPTIONS) as (keyof typeof OPTIONS)[]).map((name) => (
          <select
            key={name}
            aria-label={words(name)}
            className="control w-auto"
            value={filters[name]}
            onChange={(event) => {
              setFilters({ ...filters, [name]: event.target.value });
              setOffset(0);
            }}
          >
            <option value="">{`${words(name)}: all`}</option>
            {OPTIONS[name].map((value) => (
              <option key={value} value={value}>
                {words(value)}
              </option>
            ))}
          </select>
        ))}
        <input
          aria-label="Request ID"
          placeholder="Request ID"
          className="control w-72"
          value={filters.request_id}
          onChange={(event) => {
            setFilters({ ...filters, request_id: event.target.value.trim() });
            setOffset(0);
          }}
        />
      </div>
      <ErrorNote error={error} />
      {!data && !error && <Loading />}
      {data && (
        <Card>
          <EventList events={data.items} />
          {data.total > PAGE && (
            <div className="border-line mt-4 flex items-center justify-between border-t pt-4">
              <span className="text-muted">
                {offset + 1} to {Math.min(offset + PAGE, data.total)} of {data.total}
              </span>
              <div className="flex gap-2">
                <Button variant="secondary" disabled={!offset} onClick={() => setOffset(offset - PAGE)}>
                  Newer
                </Button>
                <Button
                  variant="secondary"
                  disabled={offset + PAGE >= data.total}
                  onClick={() => setOffset(offset + PAGE)}
                >
                  Older
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}
    </>
  );
}
