import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import {
  Button,
  Card,
  Code,
  Empty,
  ErrorNote,
  Loading,
  PageHeader,
  State,
  Table,
  when,
  words,
} from "../components/ui";
import { get } from "../services/api";
import type { AuditRecord } from "../types/api";

const PAGE = 50;

export function AuditPage() {
  const [before, setBefore] = useState<number[]>([]);
  const cursor = before.at(-1);
  const { data, error } = useQuery({
    queryKey: ["audit", cursor],
    queryFn: () =>
      get<AuditRecord[]>(`/api/audit?limit=${PAGE}${cursor === undefined ? "" : `&before=${cursor}`}`),
    placeholderData: keepPreviousData,
  });
  const verify = useMutation({
    mutationFn: () => get<Record<string, unknown>>("/api/audit/verify"),
  });
  const last = data?.at(-1);
  return (
    <>
      <PageHeader
        title="Audit logs"
        action={
          <Button variant="secondary" disabled={verify.isPending} onClick={() => verify.mutate()}>
            Verify the chain
          </Button>
        }
      >
        Each record is written before the action runs and is linked to the one before it, so a
        changed or missing record can be found.
      </PageHeader>
      <div className="space-y-6">
        <ErrorNote error={error ?? verify.error} />
        {verify.data && (
          <Card title="Verification result">
            <Code>{JSON.stringify(verify.data, null, 2)}</Code>
          </Card>
        )}
        {!data && !error && <Loading />}
        {data && (
          <Card>
            {data.length ? (
              <Table head={["No.", "Event", "Decision", "User", "Policy", "Time", "Details"]}>
                {data.map((item) => (
                  <tr key={item.id}>
                    <td className="tabular-nums">{item.position}</td>
                    <td className="font-medium">{words(item.event)}</td>
                    <td>
                      <State value={item.enforcement} />
                    </td>
                    <td>{item.user_id}</td>
                    <td>{item.policy_version}</td>
                    <td className="whitespace-nowrap">{when(item.created_at)}</td>
                    <td className="min-w-48">
                      <details>
                        <summary className="text-accent">Show</summary>
                        <div className="mt-2">
                          <Code>
                            {JSON.stringify(
                              { ...item.detail, request_id: item.request_id, hash: item.record_hash },
                              null,
                              2,
                            )}
                          </Code>
                        </div>
                      </details>
                    </td>
                  </tr>
                ))}
              </Table>
            ) : (
              <Empty>No records yet.</Empty>
            )}
            <div className="mt-4 flex gap-2">
              <Button
                variant="secondary"
                disabled={!before.length}
                onClick={() => setBefore(before.slice(0, -1))}
              >
                Newer
              </Button>
              <Button
                variant="secondary"
                disabled={data.length < PAGE || !last}
                onClick={() => last && setBefore([...before, last.position])}
              >
                Older
              </Button>
            </div>
          </Card>
        )}
      </div>
    </>
  );
}
