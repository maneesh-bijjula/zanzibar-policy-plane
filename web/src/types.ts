export interface RewriteRule {
  kind: 'direct' | 'computed' | 'arrow' | 'union' | 'exclusion' | string;
  relation?: string;
  tupleset?: string;
  computed_relation?: string;
  children?: RewriteRule[];
  base?: RewriteRule;
  subtract?: RewriteRule;
}

export interface PolicySchema {
  version: number;
  name: string;
  namespaces: Record<string, { name: string; relations: Record<string, RewriteRule> }>;
}

export interface SchemaRecord {
  version: number;
  name: string;
  active: boolean;
  schema: PolicySchema;
  created_by: string;
  created_at: string;
}

export interface TupleItem {
  id: number;
  tenant_id: string;
  object: string;
  relation: string;
  subject: string;
  caveat_name?: string;
  caveat_json?: string;
  created_rev: number;
  deleted_rev: number;
  expires_at?: string;
  created_by: string;
  created_at: string;
}

export interface AuditEntry {
  id: number;
  tenant_id: string;
  event_type: string;
  actor: string;
  revision: number;
  summary: string;
  created_at: string;
}

export interface OverviewData {
  version: string;
  db_dialect: string;
  revision: number;
  zookie: string;
  tenants: string[];
  tuple_count: number;
  active_schema: SchemaRecord;
  schema_count: number;
  cache: {
    entries: number;
    hits: number;
    misses: number;
    checks_allow: number;
    checks_deny: number;
    cycles_caught: number;
  };
  audit: AuditEntry[];
}

export interface ProofNode {
  rule: string;
  target: string;
  matched: boolean;
  note?: string;
  children?: ProofNode[];
}

export interface CheckResponse {
  allowed: boolean;
  tenant_id: string;
  object: string;
  relation: string;
  subject: string;
  zookie: string;
  revision: number;
  schema_version: number;
  cache_hit: boolean;
  cycle_detected: boolean;
  latency_micros: number;
  denial_reason?: string;
  proof?: ProofNode;
}

export interface ExpandNode {
  label: string;
  kind: string;
  children?: ExpandNode[];
}

export interface PolicyDiffReport {
  tenant_id: string;
  current_version: number;
  candidate_name: string;
  total_evaluated: number;
  granted_count: number;
  revoked_count: number;
  unchanged_count: number;
  blast_radius_pct: number;
  changes: Array<{
    object: string;
    relation: string;
    subject: string;
    before: boolean;
    after: boolean;
    delta: 'granted' | 'revoked' | string;
    reason: string;
  }>;
}

export interface AdvisorFinding {
  id: string;
  severity: 'high' | 'medium' | 'low' | string;
  category: string;
  title: string;
  detail: string;
  target: string;
  recommendation: string;
}

export interface AdvisorReport {
  tenant_id: string;
  zookie: string;
  risk_score: number;
  tuple_count: number;
  findings: AdvisorFinding[];
}

export interface ConsistencyProbeResult {
  passed: boolean;
  probe_subject: string;
  stale_allows: number;
  grant_zookie: string;
  revoke_zookie: string;
  pre_revoke_allow: boolean;
  cache_warm_hit: boolean;
  post_revoke_allow: boolean;
  historical_allow: boolean;
  post_latency_us: number;
}
