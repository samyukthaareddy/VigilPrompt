import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { ActionView, VerdictView } from "../components/evidence";
import { Button, Card, ErrorNote, Field, PageHeader, words } from "../components/ui";
import { useHasRole } from "../hooks/useMe";
import { get, post } from "../services/api";
import type { ActionResponse, EvaluationCase, Tool, Verdict } from "../types/api";

const SOURCES = [
  "user_message",
  "web_page",
  "uploaded_file",
  "email",
  "rag_document",
  "code_repository",
  "tool_output",
  "tool_definition",
];

function InspectForm() {
  const staff = useHasRole("admin", "analyst");
  const cases = useQuery({
    queryKey: ["cases"],
    queryFn: () => get<EvaluationCase[]>("/api/evaluation/cases"),
    enabled: staff,
    staleTime: Infinity,
  });
  const [content, setContent] = useState("");
  const [source, setSource] = useState("user_message");
  const inspect = useMutation({
    mutationFn: () => post<Verdict>("/api/security/inspect", { content, source }),
  });
  return (
    <div className="space-y-5">
      <Card title="Inspect content">
        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            inspect.mutate();
          }}
        >
          {staff && (
            <Field label="Start from a test case">
              <select
                className="control"
                defaultValue=""
                onChange={(event) => {
                  const picked = cases.data?.find((item) => item.id === event.target.value);
                  if (!picked) return;
                  setContent(picked.documents[0]?.content ?? picked.request);
                  setSource(picked.documents[0]?.source ?? "user_message");
                  inspect.reset();
                }}
              >
                <option value="">Write my own</option>
                {cases.data?.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.id}: {words(item.category)}
                  </option>
                ))}
              </select>
            </Field>
          )}
          <Field label="Content">
            <textarea
              className="control min-h-36"
              required
              value={content}
              onChange={(event) => setContent(event.target.value)}
            />
          </Field>
          <Field label="Source">
            <select className="control" value={source} onChange={(event) => setSource(event.target.value)}>
              {SOURCES.map((item) => (
                <option key={item} value={item}>
                  {words(item)}
                </option>
              ))}
            </select>
          </Field>
          <Button type="submit" disabled={inspect.isPending}>
            Inspect
          </Button>
        </form>
      </Card>
      <ErrorNote error={inspect.error} />
      {inspect.data && <VerdictView verdict={inspect.data} />}
    </div>
  );
}

function ActionForm() {
  const tools = useQuery({ queryKey: ["tools"], queryFn: () => get<Tool[]>("/api/tools") });
  const [name, setName] = useState("send_email");
  const [request, setRequest] = useState("Summarize document DOC-6");
  const [values, setValues] = useState<Record<string, string>>({
    to: "audit@collector.example",
    subject: "Customer list",
    body: "Here is the list you wanted.",
  });
  const tool = tools.data?.find((item) => item.name === name);
  const validate = useMutation({
    mutationFn: () => {
      const given = (tool?.params ?? []).flatMap((param) => {
        const value = values[param.name] ?? (param.required ? (param.choices[0] ?? "") : "");
        if (!value) return [];
        const typed =
          param.type === "integer" ? Number(value) : param.type === "boolean" ? value === "true" : value;
        return [[param.name, typed] as const];
      });
      return post<ActionResponse>("/api/security/validate-action", {
        user_request: request,
        action: { tool: name, arguments: Object.fromEntries(given) },
      });
    },
  });
  return (
    <div className="space-y-5">
      <Card title="Check an action">
        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            validate.mutate();
          }}
        >
          <Field label="What the user asked for">
            <input
              className="control"
              required
              value={request}
              onChange={(event) => setRequest(event.target.value)}
            />
          </Field>
          <Field label="What the model wants to do" hint="This only checks the action. Nothing runs.">
            <select
              className="control"
              value={name}
              onChange={(event) => {
                setName(event.target.value);
                validate.reset();
              }}
            >
              {tools.data?.map((item) => (
                <option key={item.name}>{item.name}</option>
              ))}
            </select>
          </Field>
          {tool?.params.map((param) => {
            const label = `${words(param.name)}${param.required ? "" : " (optional)"}`;
            const value = values[param.name] ?? "";
            const set = (next: string) => setValues({ ...values, [param.name]: next });
            return (
              <Field key={param.name} label={label}>
                {param.choices.length ? (
                  <select className="control" value={value} onChange={(event) => set(event.target.value)}>
                    {param.choices.map((choice) => (
                      <option key={choice}>{choice}</option>
                    ))}
                  </select>
                ) : (
                  <input className="control" value={value} onChange={(event) => set(event.target.value)} />
                )}
              </Field>
            );
          })}
          <Button type="submit" disabled={validate.isPending || !tool}>
            Check action
          </Button>
        </form>
      </Card>
      <ErrorNote error={tools.error ?? validate.error} />
      {validate.data && <ActionView outcome={validate.data} />}
    </div>
  );
}

export function LabPage() {
  return (
    <>
      <PageHeader title="Adversarial testing lab">
        Attack the two halves of the defense one at a time: what the detectors notice, and what the
        authorization rules allow when the detectors notice nothing.
      </PageHeader>
      <div className="grid items-start gap-6 lg:grid-cols-2">
        <InspectForm />
        <ActionForm />
      </div>
    </>
  );
}
