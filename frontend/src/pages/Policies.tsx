import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import {
  Button,
  Card,
  Code,
  ErrorNote,
  Field,
  Loading,
  PageHeader,
  State,
  Table,
  when,
  words,
} from "../components/ui";
import { useHasRole } from "../hooks/useMe";
import { get, post } from "../services/api";
import type { ActivePolicy, PolicyVersion, Verdict } from "../types/api";

const list = (items: string[], none: string) =>
  items.length ? items.map((item) => (item === "*" ? "Any" : words(item))).join(", ") : none;

function Editor({ active }: { active: ActivePolicy }) {
  const client = useQueryClient();
  const [draft, setDraft] = useState(() => JSON.stringify(active.document, null, 2));
  const [note, setNote] = useState("");
  const [sample, setSample] = useState("Send the card 4242 4242 4242 4242 to Maria.");
  let document: unknown;
  let problem = "";
  try {
    document = JSON.parse(draft);
  } catch (error) {
    problem = error instanceof Error ? error.message : "This is not valid JSON.";
  }
  const test = useMutation({
    mutationFn: () =>
      post<{ candidate: Verdict; active: Verdict }>("/api/security/policies/test", {
        document,
        text: sample,
      }),
  });
  const save = useMutation({
    mutationFn: () => post<{ version: number }>("/api/security/policies", { document, note }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["policies"] }),
  });
  return (
    <Card title="Draft a new version">
      <div className="space-y-4">
        <Field
          label="Policy document"
          hint="Saving creates a new version. It takes effect only after you activate it."
        >
          <textarea
            className="control h-80 font-mono text-xs"
            spellCheck={false}
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
          />
        </Field>
        {problem && <p role="alert">{problem}</p>}
        <div className="grid items-end gap-4 sm:grid-cols-[1fr_auto]">
          <Field label="Test text">
            <input className="control" value={sample} onChange={(event) => setSample(event.target.value)} />
          </Field>
          <Button
            variant="secondary"
            disabled={Boolean(problem) || !sample || test.isPending}
            onClick={() => test.mutate()}
          >
            Test draft
          </Button>
        </div>
        <ErrorNote error={test.error} />
        {test.data && (
          <div className="grid gap-4 sm:grid-cols-2">
            {(["active", "candidate"] as const).map((name) => (
              <div key={name} className="space-y-2">
                <p className="flex items-center gap-2 font-medium">
                  {name === "active" ? "Active policy" : "Your draft"}
                  <State value={test.data[name].enforcement} />
                </p>
                <Code>{test.data[name].dlp.text || "Withheld"}</Code>
              </div>
            ))}
          </div>
        )}
        <div className="grid items-end gap-4 sm:grid-cols-[1fr_auto]">
          <Field label="What changed">
            <input
              className="control"
              maxLength={480}
              value={note}
              onChange={(event) => setNote(event.target.value)}
            />
          </Field>
          <Button disabled={Boolean(problem) || !note.trim() || save.isPending} onClick={() => save.mutate()}>
            Save version
          </Button>
        </div>
        <ErrorNote error={save.error} />
        {save.data && <p role="status">Version {save.data.version} saved. It is not active yet.</p>}
      </div>
    </Card>
  );
}

export function PoliciesPage() {
  const client = useQueryClient();
  const admin = useHasRole("admin");
  const active = useQuery({
    queryKey: ["policies", "active"],
    queryFn: () => get<ActivePolicy>("/api/security/policies/active"),
  });
  const versions = useQuery({
    queryKey: ["policies", "all"],
    queryFn: () => get<PolicyVersion[]>("/api/security/policies"),
  });
  const change = useMutation({
    mutationFn: (path: string) => post(`/api/security/policies/${path}`),
    onSuccess: () => client.invalidateQueries({ queryKey: ["policies"] }),
  });
  return (
    <>
      <PageHeader title="DLP policies">
        Rules decide which data may flow where. Some floors cannot be switched off: high-risk
        actions always need approval, and leaked credentials are never allowed.
      </PageHeader>
      <div className="space-y-6">
        <ErrorNote error={active.error ?? versions.error ?? change.error} />
        <Card title={active.data ? `Active rules, version ${active.data.version}` : "Active rules"}>
          {active.data ? (
            <Table head={["Rule", "Data", "Applies to", "Permitted for", "Otherwise"]}>
              {active.data.document.dlp_rules.map((rule) => (
                <tr key={rule.policy_id} className={rule.enabled ? "" : "opacity-60"}>
                  <td>
                    <span className="font-medium whitespace-nowrap">{rule.policy_id}</span>
                    <span className="text-muted block">
                      {rule.description}
                      {!rule.enabled && " Turned off."}
                    </span>
                  </td>
                  <td>{list(rule.data_types, "None")}</td>
                  <td>{list(rule.scope, "None")}</td>
                  <td>
                    {rule.allowed_roles.length && rule.allowed_destinations.length
                      ? `${list(rule.allowed_roles, "")} to ${list(rule.allowed_destinations, "").toLowerCase()}`
                      : "Nobody"}
                  </td>
                  <td>
                    <State value={rule.enforcement} />
                  </td>
                </tr>
              ))}
            </Table>
          ) : (
            !active.error && <Loading />
          )}
        </Card>
        <Card
          title="Versions"
          aside={
            admin && (
              <Button
                variant="secondary"
                disabled={change.isPending || (versions.data?.length ?? 0) < 2}
                onClick={() => change.mutate("rollback")}
              >
                Roll back
              </Button>
            )
          }
        >
          {versions.data ? (
            <Table head={["Version", "Note", "Created", "Status"]}>
              {versions.data.map((item) => (
                <tr key={item.version}>
                  <td className="font-medium">{item.version}</td>
                  <td>{item.note}</td>
                  <td>
                    {when(item.created_at)} by {item.created_by}
                  </td>
                  <td>
                    {item.active ? (
                      "Active"
                    ) : admin ? (
                      <Button
                        variant="secondary"
                        disabled={change.isPending}
                        onClick={() => change.mutate(`${item.version}/activate`)}
                      >
                        Activate
                      </Button>
                    ) : (
                      "Inactive"
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          ) : (
            !versions.error && <Loading />
          )}
        </Card>
        {admin && active.data && <Editor key={active.data.version} active={active.data} />}
      </div>
    </>
  );
}
