export interface RolePermissionsSummary {
  role_name: string;
  has_wildcard_action: boolean;
  actions: string[];
  inline_policy_count?: number;
  attached_policy_count?: number;
}

export interface ResourceRecord {
  id: string;
  name: string;
  arn: string;
  region: string;
  resource_type: string;
  kind: "agent" | "non-agent";
  framework: "custom" | "managed" | "none";
  decision_reason: string;
  iam_role: string | null;
  role_permissions_summary: RolePermissionsSummary | null;
  guardrail_attached: boolean | null;
  tools: string[];
  network_exposure: string | null;
  log_source: "otel_s3" | "cloudtrail" | "none";
  discovered_at: string;
  metadata?: Record<string, unknown>;
  field_notes?: Record<string, string>;
}

export interface FiredRule {
  rule_id: string;
  title: string;
  severity: "high" | "medium" | "low";
  owasp_id: string;
  owasp_name: string;
  atlas_ids: string[];
  observed_value: unknown;
  reason: string;
}

export interface RiskAssessment {
  id: string;
  name: string;
  arn: string;
  framework: string;
  risk_level: "risky" | "non-risky";
  fired_count: number;
  fired_rules: FiredRule[];
}

export interface PerformanceMetric {
  framework: string;
  model_id: string | null;
  invocations: number;
  avg_latency_ms: number | null;
  avg_llm_duration_ms: number | null;
  errors: number;
  throttles: number;
  avg_input_tokens: number | null;
  avg_output_tokens: number | null;
  total_input_tokens: number;
  total_output_tokens: number;
  telemetry_sources: string[];
}

export interface LogEntry {
  agent_name: string;
  framework: string;
  operation: string;
  timestamp: string;
  duration_ms: number | null;
  status: "OK" | "ERROR";
  source: "otel_s3" | "cloudtrail";
  model_id: string | null;
  input_tokens: number | null;
  output_tokens: number | null;
  finish_reason: string | null;
  detail: string;
}

export interface VerificationCheck {
  name: string;
  passed: boolean;
  pending_propagation?: boolean;
  reason: string;
  total_spans?: number;
  stage_child_counts?: Record<string, number>;
  expected_count?: number;
  discovered_count?: number;
  missing_arns?: string[];
  mismatched_classifications?: string[];
  unexpected_agents?: string[];
  traced_operations?: string[];
  cloudtrail_operations?: string[];
  matched_operations?: string[];
  cloudtrail_event_count?: number;
}

export interface AttackPathStep {
  rule_id: string;
  stage: string;
  title: string;
  detail: string;
  severity: string;
  owasp_id: string;
  atlas_ids: string[];
}

export interface AttackPath {
  agent_id: string;
  agent_name: string;
  arn: string;
  framework: string;
  fired_count: number;
  steps: AttackPathStep[];
}

export interface GovernanceRuleRow {
  rule_id: string;
  title: string;
  severity: string;
  owasp_id: string;
  owasp_name: string;
  atlas_ids: string[];
  reason: string;
  evaluated_agents: number;
  failing_agents: Array<{
    agent_name: string;
    agent_arn: string;
    observed_value: unknown;
  }>;
  fail_count: number;
  status: "violated" | "compliant";
}

export interface RemediationItem {
  agent_id: string;
  agent_name: string;
  agent_arn: string;
  rule_id: string;
  title: string;
  severity: string;
  owasp_id: string;
  owasp_name: string;
  atlas_ids: string[];
  reason: string;
  remediation: string;
}

export interface OverviewResponse {
  environment: {
    account_id: string;
    region: string;
    readonly_role: string;
    bucket: string | null;
    trail_name: string | null;
    guardrail_id: string | null;
    discovered_at: string | null;
    classified_at: string | null;
    collected_at: string | null;
    verified_at: string | null;
  };
  posture: {
    total_resources: number;
    agent_count: number;
    non_agent_count: number;
    compliant_agents: number;
    risky_agents: number;
    compliance_pct: number;
    total_rule_checks: number;
    passed_rule_checks: number;
    rule_pass_pct: number;
    total_findings: number;
    severity_counts: Record<string, number>;
  };
  inventory: {
    discovered_at: string;
    region: string;
    registry_probe?: { available: boolean; note: string };
    agentcore_gateways_count?: number;
    agentcore_policy_engines_count?: number;
    total_resources: number;
    agent_count: number;
    non_agent_count: number;
    resources: ResourceRecord[];
  } | null;
  risk_report: {
    classified_at: string;
    rules_loaded: number;
    agent_count: number;
    risky_count: number;
    assessments: RiskAssessment[];
  } | null;
  logs: {
    collected_at: string;
    total_log_entries: number;
    performance_summary: Record<string, PerformanceMetric>;
    notes?: Record<string, string>;
    logs: LogEntry[];
  } | null;
  verification: {
    verified_at: string;
    all_passed: boolean;
    checks: VerificationCheck[];
  } | null;
  trace_summary: {
    started_at: string | null;
    finished_at: string | null;
    span_count: number;
    stages: Array<{
      stage: string;
      duration_ms: number;
      result_count: number | null;
      status: string;
    }>;
    error_count: number;
    errors: Array<{
      name: string;
      stage: string;
      api: string;
      error: string;
    }>;
  } | null;
  attack_paths: AttackPath[];
  governance_matrix: GovernanceRuleRow[];
  remediation_queue: RemediationItem[];
}

export interface TraceSpan {
  name: string;
  trace_id: string;
  span_id: string;
  parent_span_id: string | null;
  relative_start_ms: number;
  duration_ms: number;
  status: "OK" | "ERROR";
  status_description: string;
  span_kind: "stage" | "aws_api" | string;
  stage: string;
  api: string | null;
  resource_id: string | null;
  result_count: number | null;
  error: string | null;
  attributes: Record<string, unknown>;
}

export interface TraceResponse {
  started_at: string | null;
  finished_at: string | null;
  span_count: number;
  total_duration_ms: number;
  spans: TraceSpan[];
}

export interface CrawlStatus {
  status: "idle" | "running" | "succeeded" | "failed";
  started_at: string | null;
  finished_at: string | null;
  exit_code: number | null;
  wait_cloudtrail: number;
  logs: string[];
  error: string | null;
}
