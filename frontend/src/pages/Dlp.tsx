import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { Button, Card, ErrorNote, Field, Loading, PageHeader, State, Table, words } from "../components/ui";
import { useHasRole } from "../hooks/useMe";
import { get, post } from "../services/api";
import type { ActivePolicy, DlpRule } from "../types/api";

const list = (items: string[], none: string) =>
  items.length ? items.map((item) => (item === "*" ? "Any" : words(item))).join(", ") : none;

function Rules({ active }: { active: ActivePolicy }) {
  const client = useQueryClient();
  const admin = useHasRole("admin");
  const [rules, setRules] = useState(active.document.dlp_rules);
  const [note, setNote] = useState("");
  const changed = JSON.stringify(rules) !== JSON.stringify(active.document.dlp_rules);
  const save = useMutation({
    mutationFn: () =>
      post<{ version: number }>("/api/security/policies", {
        document: { ...active.document, dlp_rules: rules },
        note,
      }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["policies"] }),
  });
  const update = (id: string, change: Partial<DlpRule>) => {
    save.reset();
    setRules(
      rules.map((rule) =>
        rule.policy_id === id ? { ...rule, ...change, version: rule.version + 1 } : rule,
      ),
    );
  };
  return (
    <Card title={`Rules in version ${active.version}`}>
      <Table head={["Rule", "Data", "Applies to", "Permitted for", "Otherwise", "Severity", "On"]}>
        {rules.map((rule) => (
          <tr key={rule.policy_id}>
            <td>
              <span className="font-medium whitespace-nowrap">{rule.policy_id}</span>
              <span className="text-muted block">{rule.description}</span>
            </td>
            <td>{list(rule.data_types, "None")}</td>
            <td>{list(rule.scope, "None")}</td>
            <td>
              {rule.allowed_roles.length && rule.allowed_destinations.length
                ? `${list(rule.allowed_roles, "")} to ${list(rule.allowed_destinations, "").toLowerCase()}`
                : "Nobody"}
            </td>
            <td>
              {admin ? (
                <select
                  aria-label={`Enforcement of ${rule.policy_id}`}
                  className="control w-auto"
                  value={rule.enforcement}
                  onChange={(event) => update(rule.policy_id, { enforcement: event.target.value })}
                >
                  {["redact", "block", "require_review"].map((value) => (
                    <option key={value} value={value}>
                      {words(value)}
                    </option>
                  ))}
                </select>
              ) : (
                <State value={rule.enforcement} />
              )}
            </td>
            <td>
              <State value={rule.severity} />
            </td>
            <td>
              <input
                type="checkbox"
                aria-label={`${rule.policy_id} is on`}
                disabled={!admin}
                checked={rule.enabled}
                onChange={(event) => update(rule.policy_id, { enabled: event.target.checked })}
              />
            </td>
          </tr>
        ))}
      </Table>
      {admin && (
        <div className="border-line mt-4 grid items-end gap-4 border-t pt-4 sm:grid-cols-[1fr_auto]">
          <Field label="What changed">
            <input
              className="control"
              maxLength={480}
              value={note}
              onChange={(event) => setNote(event.target.value)}
            />
          </Field>
          <Button disabled={!changed || !note.trim() || save.isPending} onClick={() => save.mutate()}>
            Save as new version
          </Button>
        </div>
      )}
      <ErrorNote error={save.error} />
      {save.data && (
        <p role="status" className="mt-3">
          Version {save.data.version} is saved but not active.{" "}
          <Link className="text-accent underline" to="/policies">
            Test and activate it in policy management
          </Link>
          .
        </p>
      )}
    </Card>
  );
}

export function DlpPage() {
  const { data, error } = useQuery({
    queryKey: ["policies", "active"],
    queryFn: () => get<ActivePolicy>("/api/security/policies/active"),
  });
  return (
    <>
      <PageHeader title="DLP policy manager">
        Rules decide which data may flow where. Turning off a credential rule does not allow
        credentials: they are always removed or blocked.
      </PageHeader>
      <ErrorNote error={error} />
      {!data && !error && <Loading />}
      {data && <Rules key={data.version} active={data} />}
    </>
  );
}
