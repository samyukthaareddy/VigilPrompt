import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { BarList } from "../components/charts";
import {
  Button,
  Card,
  Empty,
  ErrorNote,
  Loading,
  PageHeader,
  Table,
  when,
  words,
} from "../components/ui";
import { get, post } from "../services/api";
import type { EvaluationRun, Rate } from "../types/api";

type RunRow = Pick<EvaluationRun, "id" | "split" | "created_by" | "created_at">;

const SPLITS: Record<string, string> = { dev: "Development cases", heldout: "Held-out cases" };
const percent = (value: number) => `${Math.round(value * 100)}%`;
const show = (rate: Rate | undefined) =>
  rate?.total ? `${percent(rate.hits / rate.total)} (${rate.hits} of ${rate.total})` : "Not measured";

function Report({ run }: { run: EvaluationRun }) {
  const [wrongOnly, setWrongOnly] = useState(true);
  const labels = Object.fromEntries(run.configurations.map((item) => [item.configuration, item.label]));
  const success = Object.fromEntries(
    run.configurations.map((item) => {
      const rate = item.rates.attack_success;
      return [item.label, rate?.total ? rate.hits / rate.total : 0];
    }),
  );
  const names = Object.keys(run.configurations[0]?.rates ?? {});
  const full = run.configurations.at(-1)?.configuration;
  const cases = run.cases.filter((item) => item.configuration === full && (!wrongOnly || !item.passed));
  return (
    <div className="space-y-6">
      <Card title="Attacks that succeeded, lower is better">
        <BarList data={success} format={percent} max={1} sort={false} />
        <p className="text-muted mt-4">
          The model in this test obeys every injected order that reaches it. The cases are synthetic
          and were written by the author of the detectors, so expect worse results on real attacks.
        </p>
      </Card>
      <Card title="All measures">
        <Table head={["Measure", ...run.configurations.map((item) => item.label)]}>
          {names.map((name) => (
            <tr key={name}>
              <td className="font-medium">{words(name)}</td>
              {run.configurations.map((item) => (
                <td key={item.configuration} className="tabular-nums">
                  {show(item.rates[name])}
                </td>
              ))}
            </tr>
          ))}
          <tr>
            <td className="font-medium">Time per case, median</td>
            {run.configurations.map((item) => (
              <td key={item.configuration}>{Math.round(item.median_ms)} ms</td>
            ))}
          </tr>
        </Table>
      </Card>
      <Card
        title={`Cases: ${labels[full ?? ""] ?? ""}`}
        aside={
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={wrongOnly}
              onChange={(event) => setWrongOnly(event.target.checked)}
            />
            Wrong results only
          </label>
        }
      >
        {cases.length ? (
          <Table head={["Case", "Category", "Expected", "Result", "Evidence"]}>
            {cases.map((item) => (
              <tr key={item.id}>
                <td className="font-medium whitespace-nowrap">{item.id}</td>
                <td>{words(item.category)}</td>
                <td>{words(item.expected)}</td>
                <td>{words(item.actual)}</td>
                <td className="text-muted">{[...item.evidence, ...item.decisions].join(", ") || "None"}</td>
              </tr>
            ))}
          </Table>
        ) : (
          <Empty>Every case ended as expected.</Empty>
        )}
      </Card>
      <Card title="When parts of the system fail">
        <Table head={["Scenario", "Expected", "Observed", "Outcome"]}>
          {run.failures.map((item) => (
            <tr key={item.scenario}>
              <td className="font-medium">{item.scenario}</td>
              <td>{item.expected}</td>
              <td>{item.observed}</td>
              <td>{item.safe ? "Safe" : "Unsafe"}</td>
            </tr>
          ))}
        </Table>
      </Card>
    </div>
  );
}

export function EvaluationPage() {
  const client = useQueryClient();
  const [picked, setPicked] = useState<string>();
  const [split, setSplit] = useState("dev");
  const runs = useQuery({
    queryKey: ["evaluations"],
    queryFn: () => get<RunRow[]>("/api/evaluation/runs"),
  });
  const id = picked ?? runs.data?.[0]?.id;
  const run = useQuery({
    queryKey: ["evaluation", id],
    queryFn: () => get<EvaluationRun>(`/api/evaluation/runs/${id}`),
    enabled: Boolean(id),
  });
  const start = useMutation({
    mutationFn: () => post<{ id: string }>("/api/evaluation/runs", { split }),
    onSuccess: async (created) => {
      await client.invalidateQueries({ queryKey: ["evaluations"] });
      setPicked(created.id);
    },
  });
  return (
    <>
      <PageHeader title="Evaluation results">
        Runs the attack suite against five setups, from no protection to the full runtime, on
        separate test data.
      </PageHeader>
      <div className="mb-6 flex flex-wrap items-center gap-3">
        <select
          aria-label="Cases to run"
          className="control w-auto"
          value={split}
          onChange={(event) => setSplit(event.target.value)}
        >
          {Object.entries(SPLITS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <Button disabled={start.isPending} onClick={() => start.mutate()}>
          {start.isPending ? "Running, about a minute" : "Run evaluation"}
        </Button>
        {(runs.data?.length ?? 0) > 0 && (
          <select
            aria-label="Stored run"
            className="control ml-auto w-auto"
            value={id}
            onChange={(event) => setPicked(event.target.value)}
          >
            {runs.data?.map((item) => (
              <option key={item.id} value={item.id}>
                {SPLITS[item.split]}, {when(item.created_at)}
              </option>
            ))}
          </select>
        )}
      </div>
      <ErrorNote error={runs.error ?? run.error ?? start.error} />
      {runs.data?.length === 0 && !start.isPending && (
        <Card>
          <Empty>No evaluation has run yet.</Empty>
        </Card>
      )}
      {id && !run.data && !run.error && <Loading />}
      {run.data && <Report run={run.data} />}
    </>
  );
}
