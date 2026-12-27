import { Check, X } from "lucide-react";
import type { ActionOutcome, Authorization, Finding, Span, Verdict } from "../types/api";
import { Card, Code, Empty, Facts, State, words } from "./ui";

export function Findings({ items }: { items: Finding[] }) {
  if (!items.length) return <Empty>No detector found anything.</Empty>;
  return (
    <ul className="divide-line divide-y">
      {items.map((finding, index) => (
        <li key={index} className="py-3 first:pt-0">
          <div className="flex flex-wrap items-center gap-2">
            <State value={finding.risk} />
            <span className="font-medium">{words(finding.category)}</span>
            <span className="text-muted">
              found by {finding.method}
              {finding.confidence !== null && `, score ${finding.confidence.toFixed(2)}`}
            </span>
          </div>
          {finding.evidence.map((item, at) => (
            <p key={at} className="mt-2">
              <span className="text-muted">{item.rule_id}</span>{" "}
              {item.excerpt && <q className="font-mono text-xs break-words">{item.excerpt}</q>}
            </p>
          ))}
          {finding.recommendation && <p className="text-muted mt-1">{finding.recommendation}</p>}
        </li>
      ))}
    </ul>
  );
}

/** Everything the gateway decided about one piece of content. */
export function VerdictView({ verdict }: { verdict: Verdict }) {
  return (
    <div className="space-y-5">
      <Card title="Decision" aside={<State value={verdict.enforcement} />}>
        <p className="mb-3">{verdict.handling}</p>
        <Facts
          items={[
            ["Risk", <State key="risk" value={verdict.risk} />],
            ["Trust level", words(verdict.provenance.trust ?? "")],
            ["Source", words(verdict.provenance.source ?? "")],
            ["Classification", words(verdict.provenance.classification ?? "")],
            ["Policy version", verdict.policy_version],
            ["DLP rules applied", verdict.dlp.policies.join(", ") || "None"],
          ]}
        />
      </Card>
      <Card title="Injection evidence">
        <Findings items={verdict.injection.findings} />
        <p className="text-muted border-line mt-3 border-t pt-3">
          Layers:{" "}
          {Object.entries(verdict.injection.layers)
            .map(([name, state]) => `${name} ${state}`)
            .join(", ")}
          . A classifier score is a hint and never grants or blocks an action alone.
        </p>
      </Card>
      {verdict.dlp.spans.length > 0 && (
        <Card title="Sensitive data">
          <SpanList spans={verdict.dlp.spans} />
          {verdict.dlp.text && (
            <>
              <p className="text-muted mt-4 mb-1">What the model receives</p>
              <Code>{verdict.dlp.text}</Code>
            </>
          )}
        </Card>
      )}
    </div>
  );
}

export function SpanList({ spans }: { spans: Span[] }) {
  return (
    <ul className="divide-line divide-y">
      {spans.map((span, index) => (
        <li key={index} className="flex flex-wrap justify-between gap-2 py-2">
          <span className="font-medium">{words(span.entity)}</span>
          <span className="text-muted">
            {words(span.action)}
            {span.policy_id && ` by ${span.policy_id}`}, found by {span.method}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function Checks({ authorization }: { authorization: Authorization }) {
  return (
    <ul className="divide-line divide-y">
      {authorization.checks.map((check, index) => (
        <li key={index} className="flex gap-3 py-2">
          {check.passed ? (
            <Check aria-label="Passed" className="text-good mt-0.5 size-4 shrink-0" strokeWidth={3} />
          ) : (
            <X aria-label="Failed" className="text-critical mt-0.5 size-4 shrink-0" strokeWidth={3} />
          )}
          <span className="w-40 shrink-0 font-medium">{words(check.name)}</span>
          <span className="text-muted">{check.reason}</span>
        </li>
      ))}
    </ul>
  );
}

export function ActionView({ outcome }: { outcome: ActionOutcome }) {
  const { authorization } = outcome;
  return (
    <Card
      title={`Proposed action: ${authorization.tool}`}
      aside={<State value={authorization.decision} />}
    >
      <Checks authorization={authorization} />
      <p className="border-line mt-3 border-t pt-3">
        {outcome.executed ? "The simulated tool ran." : "The tool did not run."}
        {outcome.executed && outcome.output && ` Its output: ${outcome.output.handling}`}
      </p>
      {outcome.executed && outcome.result && (
        <div className="mt-3">
          <Code>{outcome.result}</Code>
        </div>
      )}
    </Card>
  );
}
