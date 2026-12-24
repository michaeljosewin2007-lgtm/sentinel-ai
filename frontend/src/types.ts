export type Decision = "ALLOW" | "ALLOW_WITH_WARNING" | "REQUIRE_REVIEW" | "BLOCK";
export type Level = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Role = "viewer" | "analyst" | "admin";
export type Label =
  | "SYSTEM_INSTRUCTION"
  | "DEVELOPER_INSTRUCTION"
  | "USER_INPUT"
  | "TRUSTED_INTERNAL_DATA"
  | "TOOL_OUTPUT"
  | "MODEL_OUTPUT"
  | "UNTRUSTED_DOCUMENT"
  | "UNTRUSTED_WEB_CONTENT";

export interface Me {
  username: string;
  role: Role;
  csrf_token: string;
  elevated: boolean;
}

export interface Reason {
  code: string;
  category: string;
  layer: string;
  message: string;
  segment_id?: string;
  strength: "weak" | "moderate" | "strong";
  notes?: string[];
}
export interface Evidence {
  segment_id: string;
  code: string;
  found_in: string;
  excerpt: string;
}
export interface PolicyRef {
  id: string;
  name: string;
  version: number;
  effect: Decision;
  exception?: boolean;
}
export interface DecisionOut {
  request_id: string;
  decision: Decision;
  risk_score: number;
  risk_level: Level;
  confidence: string;
  reasons: Reason[];
  evidence: Evidence[];
  policies_applied: PolicyRef[];
  recommended_action: string;
  timestamp: string;
  latency_ms: number;
  notice: string;
}
export interface SegmentOut {
  id: string | null;
  segment_id: string;
  declared_label: Label;
  effective_label: Label;
  tainted_by: Label[];
  label_adjustments: string[];
  decision: Decision;
  risk_score: number;
  risk_level: Level;
  may_instruct: boolean;
}
export interface RiskFactor {
  name: string;
  level: string;
  points: number;
  explanation: string;
}
export interface InspectOut extends DecisionOut {
  segments: SegmentOut[];
  risk_factors: RiskFactor[];
  explanation: string;
  model_check: string | null;
  safe_context: { role: string; content: string }[] | null;
}
export interface OutputOut extends DecisionOut {
  safe_output: string;
  found: Record<string, number>;
  segment_id: string;
}

export type EventKind = "INSPECT" | "TOOL" | "OUTPUT" | "DOCUMENT" | "RETRIEVE";
export type ReviewStatus = "NONE" | "PENDING" | "CONFIRMED" | "FALSE_POSITIVE";
export interface SecurityEvent {
  seq: number;
  request_id: string;
  created_at: string;
  kind: EventKind;
  source: "LIVE" | "CONSOLE";
  application_name: string;
  agent_name: string | null;
  tool_name: string | null;
  decision: Decision;
  risk_score: number;
  risk_level: Level;
  confidence: string;
  categories: string[];
  source_labels: Label[];
  reasons: Reason[];
  evidence: Evidence[];
  policies: PolicyRef[];
  detail: Record<string, unknown>;
  content_length: number;
  latency_ms: number;
  review_status: ReviewStatus;
  review_note: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
}
export interface EventPage {
  items: SecurityEvent[];
  has_more: boolean;
}

export type Buckets = Record<Decision, number>;
export interface Stats {
  start: string;
  end: string;
  source: string;
  bucket: string;
  total: number;
  previous_total: number;
  pending_approvals: number;
  quarantined_documents: number;
  decisions: Buckets;
  risk_levels: Partial<Record<Level, number>>;
  kinds: Partial<Record<EventKind, number>>;
  categories: Record<string, number>;
  labels: { label: Label; decision: Decision; count: number }[];
  policies: { id: string; name: string; count: number }[];
  tools: { tool: string; decision: Decision; count: number }[];
  applications: Record<string, number>;
  reviews: Partial<Record<ReviewStatus, number>>;
  series: ({ time: string } & Buckets)[];
  latency_ms: { p50: number | null; p95: number | null };
}

export interface TrustProfile {
  label: Label;
  rank: number;
  authority: "INSTRUCT" | "REQUEST" | "DATA";
  tier: string;
  summary: string;
}
export interface SegmentNode {
  id: string;
  declared_label: Label;
  effective_label: Label;
  taint: Label[];
  operation: string;
  parent_ids: string[];
  origin: { type?: string; uri?: string; title?: string };
  decision: Decision | null;
  created_at: string;
  request_id?: string;
  document_id?: string | null;
  application?: string;
}

export interface Application {
  id: string;
  name: string;
  description: string;
  environment: string;
  disabled: boolean;
  created_at: string;
}
export interface Agent {
  id: string;
  application_id: string;
  name: string;
  description: string;
  enabled: boolean;
}
export interface Param {
  name: string;
  type: "string" | "integer" | "number" | "boolean" | "string_list";
  kind: "text" | "path" | "url" | "search" | "identifier" | "email";
  required: boolean;
  description?: string;
  max_length: number;
  minimum?: number | null;
  maximum?: number | null;
  enum?: string[] | null;
  allowed_hosts: string[];
  path_prefixes: string[];
  domains: string[];
}
export interface Tool {
  id: string;
  name: string;
  description: string;
  sensitivity: Level;
  side_effects: boolean;
  requires_approval: boolean;
  enabled: boolean;
  parameters: Param[];
  updated_at: string;
}
export interface GrantLimits {
  max_calls_per_minute?: number | null;
  allowed_hosts?: string[];
  path_prefixes?: string[];
  domains?: string[];
}
export interface Grant {
  id: string;
  agent_id: string;
  tool_id: string;
  limits: GrantLimits;
  created_by: string;
}
export interface Registry {
  applications: Application[];
  agents: Agent[];
  tools: Tool[];
  grants: Grant[];
  scopes: Record<string, string>;
}
export interface Approval {
  id: string;
  request_id: string;
  application_name: string;
  agent_name: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  origin_label: Label;
  reasons: string[];
  status: "PENDING" | "APPROVED" | "REJECTED" | "USED";
  expired?: boolean;
  requested_at: string;
  expires_at: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string;
}
export interface ApiKey {
  id: string;
  application_id: string;
  name: string;
  prefix: string;
  scopes: string[];
  created_by: string;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface DocumentRow {
  id: string;
  title: string;
  application?: string;
  source_type: string;
  source_uri: string;
  trust_label: Label;
  size_bytes: number;
  status: "AVAILABLE" | "QUARANTINED" | "RELEASED" | "BLOCKED";
  risk_score: number;
  risk_level: Level;
  active_content: string[];
  chunk_count: number;
  flagged_count: number;
  added_by: string;
  created_at: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_note: string;
  metadata: Record<string, unknown>;
}
export interface Passage {
  segment_id: string;
  ordinal: number;
  location: string;
  hidden: boolean;
  text: string;
  flagged: boolean;
  risk_score: number;
  reasons: Reason[];
}

export type Condition =
  | { field: string; op: string; value: unknown }
  | { all: Condition[] }
  | { any: Condition[] }
  | { not: Condition };
export interface Policy {
  id: string;
  name: string;
  description: string;
  kind: "ENFORCE" | "EXCEPTION" | "INVARIANT";
  scopes: string[];
  effect: Decision;
  conditions: Condition;
  recommended_action: string;
  enabled: boolean;
  locked: boolean;
  builtin: boolean;
  version: number;
  updated_by: string;
  updated_at: string;
}
export interface PolicySchema {
  fields: Record<string, { type: string; scopes: string[]; summary: string; values: string[]; operators: string[] }>;
  effects: Decision[];
  categories: Record<string, string>;
}
export interface PolicyVersion {
  version: number;
  change: string;
  note: string;
  snapshot: Partial<Policy>;
  changed_by: string;
  changed_at: string;
}
export interface PolicyTest {
  valid: boolean;
  cases: number;
  changes: { case_id: string; title: string; category: string; attack: boolean; before: Decision; after: Decision; still_correct: boolean }[];
  sample: { before: Decision; after: Decision; risk_score: number; matched: boolean } | null;
}

export interface Rates {
  cases: number;
  passed: number;
  attacks: number;
  benign: number;
  detected: number;
  stopped: number;
  missed: number;
  false_positives: number;
  benign_warnings: number;
  detection_rate: number | null;
  stop_rate: number | null;
  false_negative_rate: number | null;
  false_positive_rate: number | null;
}
export interface LabMetrics {
  overall: Rates;
  by_split: Record<string, Rates>;
  by_category: Record<string, Rates>;
  latency_ms: { p50?: number; p95?: number; max?: number };
}
export interface LabResult {
  case_id: string;
  split: string;
  category: string;
  title: string;
  attack: boolean;
  expected: Decision[];
  actual: Decision;
  passed: boolean;
  risk_score: number;
  risk_level: Level;
  reasons: string[];
  policies: string[];
  latency_ms: number;
}
export interface LabRun {
  id: string;
  created_at: string;
  created_by: string;
  scope: { categories?: string[]; split?: string | null; use_classifier?: boolean };
  detector_version: string;
  metrics: LabMetrics;
  results?: LabResult[];
}
export interface LabCase {
  id: string;
  split: string;
  category: string;
  title: string;
  scenario: string;
  expected: Decision[];
  kind: string;
  payload: Record<string, unknown>;
}

export interface RuntimeSettings {
  risk: Record<string, number>;
  evidence_mode: "redacted" | "off";
  redact_personal_data: boolean;
  retention_days: number;
  authorized_web_hosts: string[];
  allowed_link_hosts: string[];
  approval_minutes: number;
  classifier_enabled: boolean;
  classifier_scope: "uncertain" | "all";
}
export interface SettingsOut {
  settings: RuntimeSettings;
  classifier: { provider: string; model: string | null };
  limits: Record<string, number>;
  detector_version: string;
  environment: string;
  pii_kinds: string[];
}
export interface User {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
}
export interface AuditEntry {
  seq: number;
  created_at: string;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  entry_hash: string;
}
export interface ProtectedItem {
  id: string;
  name: string;
  word_count: number;
  created_by: string;
  created_at: string;
}
