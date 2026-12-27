import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import {
  Button,
  Card,
  Code,
  Empty,
  ErrorNote,
  Facts,
  Field,
  Loading,
  PageHeader,
  State,
  Table,
  when,
} from "../components/ui";
import { useHasRole, useMe } from "../hooks/useMe";
import { get, post } from "../services/api";
import type { Approval } from "../types/api";

function Decision({ item }: { item: Approval }) {
  const client = useQueryClient();
  const me = useMe();
  const approver = useHasRole("admin", "approver");
  const [note, setNote] = useState("");
  const decide = useMutation({
    mutationFn: (approve: boolean) => post(`/api/approvals/${item.id}/decision`, { approve, note }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["approvals"] }),
  });
  const own = me.data?.user_id === item.requested_by;
  return (
    <Card title={item.tool} aside={<State value={item.risk} />}>
      <Facts
        items={[
          ["Requested by", item.requested_by],
          ["Expires", when(item.expires_at)],
        ]}
      />
      <p className="text-muted mt-3 mb-1">What the person asked for</p>
      <Code>{item.masked_request}</Code>
      <p className="text-muted mt-3 mb-1">What will run, with sensitive values masked</p>
      <Code>{JSON.stringify(item.masked_arguments, null, 2)}</Code>
      <ul className="mt-3 list-disc pl-5">
        {item.reasons.map((reason) => (
          <li key={reason}>{reason}</li>
        ))}
      </ul>
      <div className="border-line mt-4 border-t pt-4">
        {own || !approver ? (
          <p className="text-muted">
            {own
              ? "Someone else has to decide this, because you requested it."
              : "Your role cannot decide approvals."}
          </p>
        ) : (
          <div className="space-y-3">
            <Field label="Note">
              <input
                className="control"
                maxLength={480}
                value={note}
                onChange={(event) => setNote(event.target.value)}
              />
            </Field>
            <div className="flex gap-3">
              <Button disabled={decide.isPending} onClick={() => decide.mutate(true)}>
                Approve once
              </Button>
              <Button variant="danger" disabled={decide.isPending} onClick={() => decide.mutate(false)}>
                Reject
              </Button>
            </div>
            <ErrorNote error={decide.error} />
          </div>
        )}
      </div>
    </Card>
  );
}

export function ApprovalsPage() {
  const { data, error } = useQuery({
    queryKey: ["approvals"],
    queryFn: () => get<Approval[]>("/api/approvals"),
    refetchInterval: 5_000,
  });
  const waiting = data?.filter((item) => item.status === "pending") ?? [];
  const decided = data?.filter((item) => item.status !== "pending") ?? [];
  return (
    <>
      <PageHeader title="Action approval queue">
        An approval covers one exact action, works once and expires. Changing any argument makes it
        invalid.
      </PageHeader>
      <ErrorNote error={error} />
      {!data && !error && <Loading />}
      {data && (
        <div className="space-y-6">
          {waiting.length ? (
            <div className="grid items-start gap-6 lg:grid-cols-2">
              {waiting.map((item) => (
                <Decision key={item.id} item={item} />
              ))}
            </div>
          ) : (
            <Card>
              <Empty>
                Nothing is waiting. An operator who asks to send an email will create a request here.
              </Empty>
            </Card>
          )}
          {decided.length > 0 && (
            <Card title="Decided">
              <Table head={["Action", "Requested by", "Status", "Decided by", "Note", "Created"]}>
                {decided.map((item) => (
                  <tr key={item.id}>
                    <td className="font-medium">{item.tool}</td>
                    <td>{item.requested_by}</td>
                    <td>
                      <State value={item.status} />
                    </td>
                    <td>{item.decided_by ?? "Nobody"}</td>
                    <td>{item.decision_note}</td>
                    <td className="whitespace-nowrap">{when(item.created_at)}</td>
                  </tr>
                ))}
              </Table>
            </Card>
          )}
        </div>
      )}
    </>
  );
}
