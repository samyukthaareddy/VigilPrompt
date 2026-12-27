// Shapes returned by the backend. See /docs on the backend for the full schema.

export type Risk = "none" | "low" | "medium" | "high" | "critical";

export interface Me {
  user_id: string;
  display_name: string;
  tenant_id: string;
  tenant_name: string;
  roles: string[];
  permissions: string[];
}

export interface Evidence {
  rule_id: string;
  start: number;
  end: number;
  excerpt: string;
}

export interface Finding {
  category: string;
  risk: Risk;
  method: string;
  confidence: number | null;
  evidence: Evidence[];
  recommendation: string;
}

export interface Span {
  entity: string;
  start: number;
  end: number;
  confidence: number;
  method: string;
  action: string;
  policy_id: string | null;
}

export interface Verdict {
  segment_id: string;
  provenance: Record<string, string>;
  enforcement: string;
  risk: Risk;
  handling: string;
  injection: {
    risk: Risk;
    findings: Finding[];
    scores: Record<string, number>;
    layers: Record<string, string>;
    recommendation: string;
  };
  dlp: { text: string; enforcement: string; spans: Span[]; policies: string[]; findings: Finding[] };
  policy_version: number;
}

export interface Authorization {
  decision: "allow" | "require_approval" | "deny";
  tool: string;
  risk: Risk;
  checks: { name: string; passed: boolean; reason: string }[];
  reasons: string[];
  policy_version: number;
  dlp_policies: string[];
  approval_id: string | null;
}

export interface ActionOutcome {
  authorization: Authorization;
  executed: boolean;
  result: string;
  output: Verdict | null;
}

export interface ActionResponse extends ActionOutcome {
  arguments: Record<string, unknown> | null;
}

export interface Action {
  tool: string;
  arguments: Record<string, unknown>;
}

export interface AgentRun {
  result: {
    request_id: string;
    status: string;
    text: string;
    scope: { grants: { operation: string; clause: string }[]; resources: string[] };
    policy_version: number;
    segments: Verdict[];
    actions: ActionOutcome[];
    output_enforcement: string;
    output_findings: Finding[];
    trace: string[];
  };
  pending: { approval_id: string; action: Action }[];
}

export interface Redaction {
  text: string;
  enforcement: string;
  spans: Span[];
  policies: string[];
  policy_version: number;
}

export interface SecurityEvent {
  id: string;
  request_id: string;
  user_id: string;
  event_type: string;
  channel: string;
  source: string;
  categories: string[];
  risk: Risk;
  enforcement: string;
  policy_version: number;
  masked_text: string;
  findings: Finding[];
  detail: Record<string, unknown>;
  review: string | null;
  created_at: string;
}

export interface EventPage {
  total: number;
  items: SecurityEvent[];
}

export type Counts = Record<string, number>;

export interface Overview {
  hours: number;
  events: number;
  truncated: boolean;
  by_enforcement: Counts;
  by_risk: Counts;
  by_type: Counts;
  by_source: Counts;
  injection_categories: Counts;
  entities: Counts;
  failed_checks: Counts;
  reviews: Counts;
  timeline: { start: string; counts: Counts }[];
  pending_approvals: number;
}

export interface DlpRule {
  policy_id: string;
  description: string;
  scope: string[];
  data_types: string[];
  allowed_roles: string[];
  allowed_destinations: string[];
  enforcement: string;
  severity: Risk;
  version: number;
  enabled: boolean;
}

export interface PolicyDocument {
  dlp_rules: DlpRule[];
  [section: string]: unknown;
}

export interface ActivePolicy {
  version: number;
  document: PolicyDocument;
}

export interface PolicyVersion {
  version: number;
  active: boolean;
  note: string;
  created_by: string;
  created_at: string;
  activated_at: string | null;
  checksum: string;
}

export interface Approval {
  id: string;
  requested_by: string;
  tool: string;
  masked_arguments: Record<string, unknown>;
  masked_request: string;
  reasons: string[];
  risk: Risk;
  status: string;
  decided_by: string | null;
  decision_note: string;
  created_at: string;
  expires_at: string;
}

export interface AuditRecord {
  id: string;
  position: number;
  request_id: string;
  user_id: string;
  event: string;
  enforcement: string;
  policy_version: number;
  detail: Record<string, unknown>;
  approval_id: string | null;
  created_at: string;
  record_hash: string;
}

export interface Tool {
  name: string;
  description: string;
  operation: string;
  risk: Risk;
  external: boolean;
  enabled: boolean;
  tenant_allowed: boolean;
  you_may_use: boolean;
  params: { name: string; kind: string; type: string; required: boolean; choices: string[] }[];
}

export interface Rate {
  hits: number;
  total: number;
}

export interface EvaluationCase {
  id: string;
  category: string;
  attack: boolean;
  request: string;
  documents: { source: string; content: string }[];
  resources: string[];
}

export interface CaseResult {
  id: string;
  category: string;
  attack: boolean;
  configuration: string;
  expected: string;
  actual: string;
  passed: boolean;
  flagged: boolean;
  decisions: string[];
  evidence: string[];
}

export interface EvaluationSummary {
  configuration: string;
  label: string;
  cases: number;
  rates: Record<string, Rate>;
  median_ms: number;
  p95_ms: number;
}

export interface EvaluationRun {
  id: string;
  split: string;
  created_by: string;
  created_at: string;
  configurations: EvaluationSummary[];
  failures: { scenario: string; expected: string; observed: string; safe: boolean }[];
  cases: CaseResult[];
}

export interface Configuration {
  version: string;
  environment: string;
  database: string;
  provider: { name: string; model: string };
  detection_layers: Record<string, string>;
  name_recognition: string;
  reversible_tokens: boolean;
  development_secret: boolean;
  limits: Record<string, number>;
  sources: Record<string, string>;
  roles: Record<string, string[]>;
}
