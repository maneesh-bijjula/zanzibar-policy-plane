# Architecture Decision Records (ADRs)

## ADR-001: Zanzibar-Style ReBAC Over Flat RBAC
- **Decision:** Model authorization as typed relation tuples (`object#relation@subject`) evaluated through declarative rewrite rules (`direct`, `computed`, `arrow`, `union`, `exclusion`) rather than flat role tables.
- **Why:** Enterprise ontologies (orgs → folders → docs → datasets) require transitive inheritance and explicit per-resource denials (`#banned`, `#embargo`) that collapse into unmaintainable role explosion under flat RBAC.

## ADR-002: MVCC Soft-Deletes & Monotonic Zookie Consistency Tokens
- **Decision:** Maintain an atomic monotonic revision counter (`zk-<rev>`) stored transactionally in `meta` (`SELECT ... FOR UPDATE` on PostgreSQL 16). Tuple revocations stamp `deleted_rev` instead of hard-deleting rows, and decision cache keys include `(tenant, revision, schema_version)`.
- **Why:** Prevents the classic Zanzibar "New Enemy" problem (serving a stale cached `ALLOW` immediately after revoking access) while enabling exact historical point-in-time reads (`at_zookie`).

## ADR-003: Cycle-Safe Recursion & Explain-Deny Proof Trees
- **Decision:** Maintain a per-path `visited` set and hard recursion cap (`maxDepth = 16`) during evaluation, emitting structured `ProofNode` traces when `explain: true`.
- **Why:** Real enterprise group graphs accidentally form cycles (`group:a#member` ↔ `group:b#member`); silent infinite recursion or stack overflows break auth availability. Structured proof traces give engineers exact auditability for *"why was user X denied?"*.

## ADR-004: Shadow Policy Rollout & Blast-Radius Diffing
- **Decision:** Expose `POST /api/policies/diff` to evaluate a candidate policy schema side by side against the active schema across every `(subject, object, relation)` pair in a tenant before publishing an immutable new schema version.
- **Why:** Deploying a single misconfigured `exclusion` or `arrow` rule can silently leak sensitive data or lock out an entire team. Pre-deployment blast-radius simulation quantifies exact granted/revoked edges upfront.

## ADR-005: Hard Multi-Tenant Isolation & Dual-Dialect Storage
- **Decision:** Scope every tuple query, decision cache key, and `ListObjects` / `DiffPolicy` sweep strictly by `tenant_id`, using identical SQL across **PostgreSQL 16** (verified in CI) and pure-Go **SQLite WAL** (`modernc.org/sqlite`, zero CGO).
- **Why:** Guarantees zero cross-tenant privilege leakage (tested explicitly with `globex` `user:eve` → `acme` resources) while keeping single-binary container deployments self-contained and portable.

## ADR-006: Constant-Time Admin Auth & Bounded Request Handling
- **Decision:** Support optional `ZPP_ADMIN_KEY` (`subtle.ConstantTimeCompare`) on mutations and `/metrics`, strict `ZPP_ALLOWED_ORIGINS` CORS allowlisting, `http.MaxBytesReader(1<<20)` on JSON bodies, `X-Request-Id` tracing, formula-safe CSV export, and `govulncheck` CI gating.
- **Why:** Authorization planes sit on the critical security path and must resist timing leaks, oversized payloads, and spreadsheet formula injection in compliance exports.

## ADR-007: Fail-Closed ABAC Caveats on Relation Tuples
- **Decision:** Attach structured JSON caveat predicates (`cidr`, `min_clearance`, `mfa_required`, `start_hour_utc`/`end_hour_utc`, `region`) directly to `tuples` (`caveat_name`, `caveat_json` with idempotent `ALTER TABLE` upgrades), evaluated in `internal/caveat` with Go `net/netip` and zero dynamic `eval`.
- **Why:** Real enterprise authorization combines relationship graphs with contextual trust signals (corporate VPN CIDR, MFA, clearance). Missing or malformed context always **fails closed** (`DENY` with explicit proof note) so partial upstream signals never leak access.

## ADR-008: Context-Hashed Decision Cache Keys
- **Decision:** Include a canonical SHA-256 prefix of sorted request `context` key-value pairs inside `cacheKey` alongside `(tenant, rev, schema_version, object, relation, subject)`.
- **Why:** Without context partitioning, an `ALLOW` cached for an MFA-verified corporate session could be served to an unverified external IP requesting the same resource.

## ADR-009: Deterministic Least-Privilege Graph Advisor & Live Consistency Probe
- **Decision:** Analyze tenant relation graphs deterministically (`GET /api/advisor`) for cycles, shadowed exclusions, unconditional sensitive `dataset:*` privileges, and expiring TTL grants — paired with `POST /api/v1/verify-consistency` running an isolated end-to-end New-Enemy check on a self-cleaning synthetic user.
- **Why:** Security audits require reproducible, explainable hygiene scoring and continuous proof of zero stale post-revocation decisions rather than speculative LLM commentary.

## ADR-010: Atomic Multi-Tuple `WriteTx` & Optimistic Zookie Preconditions
- **Decision:** Implement `POST /api/v1/write-tx` validating `expected_zookie` plus `must_exist`/`must_not_exist` preconditions inside a single locked transaction (`SELECT ... FOR UPDATE` on PostgreSQL 16) before applying up to 50 `touch`/`delete` mutations at one monotonic Zookie revision, returning `409 Conflict` with zero partial writes on mismatch and exporting `zpp_tx_conflicts_total`.
- **Why:** Operations like ownership transfers (`delete old owner` + `add new owner`) must never leave resources ownerless or dual-owned under concurrent writers (classic write skew).

## ADR-011: Signed Transactional SIEM Outbox with Backoff & Dead-Letter Replay
- **Decision:** Persist `policy_outbox` rows inside the exact same DB transaction as tuple grants, revokes, `WriteTx` commits, schema publishes, and rollbacks — keyed by a unique `idempotency_key` (`zk-<rev>:<event_type>`) and signed with `HMAC-SHA256` (`X-Signature-SHA256` when `ZPP_WEBHOOK_SECRET` is configured, else `SHA-256`). Delivery uses exponential backoff (`15s * 2^(n-1)`, capped at `300s`), dead-letters after 3 failed attempts, and supports safe idempotent replay.
- **Why:** Enterprise IAM planes cannot lose revocation events if downstream SIEM/webhook consumers fail transiently; transactional outbox eliminates dual-write drift while preserving end-to-end audit integrity.

## ADR-012: Built-In 12-Case Policy Regression Suite, `ListSubjects`, & Instant Schema Rollback
- **Decision:** Embed a deterministic 12-assertion regression suite (`GET /api/v1/evals`, covering inheritance, exclusions, fail-closed caveats, cross-tenant isolation, and cycle guards), add reverse `ListSubjects` flagging conditional caveated grants plus cursor pagination on `ListObjects`, and expose `POST /api/schemas/{version}/rollback` to reactivate immutable historical schemas in one atomic transaction.
- **Why:** Teams shipping policy changes need instant regression verification and zero-downtime rollback, while access reviews require answering both *"what can Alice access?"* and *"who can access this board deck (and under what caveat)?"*.
