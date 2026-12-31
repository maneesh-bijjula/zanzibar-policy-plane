# Zanzibar Policy Plane

A multi-tenant **Google Zanzibar-inspired ReBAC authorization and ontology access-control engine** built with **Go 1.27**, **PostgreSQL 16** (with pure-Go SQLite WAL fallback), and **React 19 / TypeScript / Tailwind CSS**.

Models enterprise resources as typed relation tuples (`object#relation@subject`), executes **atomic multi-tuple `WriteTx` preconditions** (`expected_zookie`, `must_exist`, `must_not_exist`), evaluates transitive arrow inheritance, **fail-closed ABAC caveats**, and explicit `#banned`/`#embargo` exclusions with **cycle safety**, prevents stale pre-revocation allows ("New Enemy" bugs) using **monotonic MVCC Zookie tokens**, ships a **12-case Policy Regression Suite**, delivers **HMAC-SHA256 signed transactional SIEM outbox events** with exponential backoff and dead-letter replay, generates **recursive explain-deny proof traces**, and simulates **shadow policy rollout blast radius** with **one-click schema rollback**.

**[Open Live Demo →](https://zanzibar-policy-plane.onrender.com)**

![Zanzibar Policy Plane v3.0.0 access debugger showing Carol denied on doc:board-deck via explicit exclusion, ABAC context controls, latency in microseconds, Zookie token, and recursive proof trace tree](docs/screenshots/console.png)

## Architecture

```mermaid
flowchart TD
    Caller["Service / API Client"] --> API["Go HTTP Plane · Auth · CORS · Request IDs"]
    API --> Cache["Context-Hashed Decision Cache (tenant, rev, schema_v, ctx)"]
    Cache -- Hit --> Caller
    Cache -- Miss --> Eval["Cycle-Safe ReBAC + ABAC Evaluator · Union · Arrow · Exclusion"]
    Eval --> Proof["Explain-Deny Proofs · ListObjects · ListSubjects · Expand"]
    Eval --> Store["MVCC Tuple Store · PostgreSQL 16 / SQLite WAL"]
    API --> WriteTx["Atomic WriteTx (expected_zookie + must_exist/must_not_exist)"]
    WriteTx --> Store
    Store --> Zookie["Monotonic Zookie Tokens (created_rev / deleted_rev)"]
    Store --> Outbox["Transactional SIEM Outbox (HMAC-SHA256 · Backoff · Dead-Letter)"]
    API --> Evals["12-Case Policy Regression Suite & Least-Privilege Advisor"]
    API --> Diff["Shadow Policy Diff & One-Click Immutable Schema Rollback"]
    API --> Metrics["Prometheus /metrics · Audit Ledger & CSV Export"]
    API --> UI["React 19 Console · 9 Operational Views"]
```

## Console Walkthrough

| Interactive Ontology Relation Graph | Least-Privilege Advisor & Live New-Enemy Probe |
| :---: | :---: |
| ![Layered SVG tenant ontology graph showing users, groups, orgs, folders, docs, and datasets with arrow inheritance, dashed amber ABAC caveats, and dashed rose banned/embargo edges](docs/screenshots/graph.png) | ![Least-privilege security advisor scoring 74/100 across 5 deterministic graph findings alongside a live New-Enemy consistency probe passing with zero stale allows](docs/screenshots/advisor.png) |

| Policy Regression Suite (`12/12 PASS`) | Transactional HMAC-Signed SIEM Outbox |
| :---: | :---: |
| ![12-case adversarial and enterprise Policy Regression Suite passing 100% across inheritance, exclusions, fail-closed caveats, cross-tenant isolation, and cycle guards](docs/screenshots/evals.png) | ![Transactional SIEM outbox showing pending and idempotently delivered events with zk revisions, idempotency keys, HMAC-SHA256 signatures, and Deliver controls](docs/screenshots/outbox.png) |

| Shadow Policy Diff & Schema History | Tuples, Zookies & Atomic `WriteTx` |
| :---: | :---: |
| ![Shadow policy rollout diff comparing active schema vs removing banned exclusion alongside immutable schema version history](docs/screenshots/diff.png) | ![Multi-tenant relation tuple table with Atomic WriteTx ownership transfer bar, caveat badges, banned/embargo tags, created Zookie revision, and revoke controls](docs/screenshots/tuples.png) |

| ListObjects, ListSubjects & Userset Expand |
| :---: |
| ![Reverse ListObjects lookup with pagination, ListSubjects flagging conditional caveated grants, and recursive userset Expand tree](docs/screenshots/explorer.png) |

## Key Engineering Highlights

- **Zanzibar Rewrite DSL (`internal/schema/schema.go`):** Validates immutable versioned schemas supporting `direct`, `computed`, `arrow` (tuple-to-userset traversal), `union`, and `exclusion` (*"but not"*) rules with strict cross-relation validation.
- **Cycle-Safe Evaluator & Explain-Deny Proofs (`internal/engine/engine.go`):** Evaluates recursive relation graphs with per-path `visited` sets and hard depth bounds (`maxDepth = 16`). Returns structured `ProofNode` traces answering exactly *why* a request was allowed or denied (including circular group cycle halts on `group:loop-a` ↔ `group:loop-b`).
- **MVCC Soft-Deletes & New-Enemy Defense (`internal/store/store.go`):** Stamps `created_rev` and `deleted_rev` on tuple rows backed by a monotonic `zk-<rev>` counter (`SELECT ... FOR UPDATE` on PostgreSQL 16). Cache keys include `(tenant, revision, schema_version)` so immediate post-revoke checks never serve stale `ALLOW` decisions, while historical `at_zookie` reads remain exact.
- **Fail-Closed ABAC Caveats (`internal/caveat/caveat.go`):** Attaches zero-`eval` contextual predicates (`client_ip` CIDR via `net/netip`, `mfa_verified`, `clearance`, `region`, and UTC hour windows including overnight wrap) directly to relation tuples. Missing context always fails closed, and decision cache keys hash canonical request context so `mfa=true` and `mfa=false` never collide.
- **Interactive Relation Graph & Least-Privilege Advisor (`internal/engine/advisor.go`, `GET /api/advisor`):** Visualizes tenant ontologies in a layered SVG graph (arrow, caveated, banned/embargo edges) and scores graph hygiene (`0–100`) by detecting circular groups, shadowed exclusions, uncaveated sensitive `dataset:*` grants, and expiring TTL grants.
- **Live New-Enemy Consistency Probe (`POST /api/v1/verify-consistency`):** Grants a temporary synthetic subject, warms `ALLOW` in the decision cache, revokes it, verifies immediate `DENY` at the new Zookie (`0` stale allows), and verifies historical `at_zookie` reads remain `ALLOW`.
- **Shadow Policy Rollout & Blast-Radius Diffing (`POST /api/policies/diff`):** Evaluates any candidate schema side by side against the active schema across every tenant `(subject, object, relation)` pair before activation, reporting exact `granted`, `revoked`, `unchanged`, and `blast_radius_pct`.
- **Hard Multi-Tenant Isolation:** Scopes every query, cache key, `ListObjects`, and policy diff strictly by `tenant_id` (verified with `globex` `user:eve` denied access to `acme` resources).
- **Atomic Multi-Tuple `WriteTx` & Preconditions (`internal/store/outbox.go`, `POST /api/v1/write-tx`):** Validates optimistic `expected_zookie` plus `must_exist` / `must_not_exist` preconditions under a transactional lock (`SELECT ... FOR UPDATE` on PostgreSQL 16) before committing up to 50 `touch`/`delete` mutations at a single Zookie revision. Returns `409 Conflict` with zero partial writes on mismatch and increments `zpp_tx_conflicts_total`.
- **Signed Transactional SIEM Outbox (`internal/store/outbox.go`, `/api/outbox*`):** Enqueues `policy_outbox` rows inside the exact same DB transaction as grants, revokes, `WriteTx` commits, schema publishes, and rollbacks — keyed by unique `idempotency_key` (`zk-<rev>:<event_type>`) and signed with **`HMAC-SHA256`** (`X-Signature-SHA256` when `ZPP_WEBHOOK_SECRET` is set, else `SHA-256`). Failed webhook deliveries schedule exponential backoff (`15s × 2^(n-1)`, capped at `300s`), dead-letter after 3 attempts, and support safe idempotent retry (`POST /api/outbox/{id}/retry`).
- **12-Case Policy Regression Suite (`internal/engine/evals.go`, `GET /api/v1/evals`):** Deterministic assertion matrix (`A01–A12`) verifying direct ownership, 3-hop arrow inheritance, `#banned`/`#embargo` exclusions, fail-closed caveats (missing context, bad CIDR, `mfa=false`, valid corp session), cross-tenant isolation (`globex` `user:eve`), and circular group loop termination (`cycle_detected=true`).
- **`ListSubjects` & Cursor Pagination (`POST /api/v1/list-subjects`, `POST /api/v1/list-objects`):** Answers both *"what can Bob access?"* and *"who can view `doc:board-deck`?"* (flagging caveated matches like `user:dave` with `conditional: true` and `caveat_name: board_window_mfa`), complete with `limit` / `cursor` / `next_cursor` pagination.
- **Immutable Schema Rollback (`POST /api/schemas/{version}/rollback`):** Reactivates any historical policy schema version atomically in one transaction, bumps Zookie, invalidates decision caches, audits, and emits `authz.schema_rolled_back` to the outbox.
- **Security & Observability (`internal/server/server.go`):** Optional constant-time `ZPP_ADMIN_KEY` guard, strict `ZPP_ALLOWED_ORIGINS` CORS allowlist, `http.MaxBytesReader(1<<20)`, `X-Request-Id` tracing, low-cardinality Prometheus route labels (`/api/outbox/:id/deliver`, `/api/schemas/:version/rollback`), structured JSON access logs, formula-injection-safe CSV export, and Prometheus metrics (`zpp_checks_total`, `zpp_cache_hits_total`, `zpp_cycles_caught_total`, `zpp_outbox_pending`, `zpp_outbox_delivered`, `zpp_outbox_dead_letter`, `zpp_tx_conflicts_total`, `zpp_http_duration_seconds`).

## Live TCP Load & Consistency Test (`cmd/loadtest`)

Measured locally on Apple M3 (`darwin/arm64`, Go 1.27.5) over real loopback TCP sockets backed by SQLite WAL (`0` errors across all requests):

| Scenario (Live TCP SQLite WAL) | Concurrency | Requests | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Check` (decision cache hit) | `c=16` | `n=400` | **`15,968`** | `0.82` | `2.28` | `3.02` | `0` |
| `Check` (`explain=true` exclusion proof) | `c=16` | `n=400` | **`7,280`** | `1.97` | `4.45` | `5.52` | `0` |
| `ListObjects` (reverse lookup) | `c=16` | `n=400` | **`8,749`** | `1.59` | `3.73` | `4.50` | `0` |
| `ListSubjects` (who-has-access) | `c=16` | `n=400` | **`8,725`** | `1.67` | `3.40` | `4.19` | `0` |
| `GET /api/v1/evals` (12 assertions) | `c=8` | `n=160` | **`881`** | `8.87` | `11.04` | `12.09` | `0` |
| `GET /api/outbox` (SIEM ledger) | `c=16` | `n=400` | **`7,381`** | `1.88` | `4.72` | `5.97` | `0` |
| Shadow policy blast-radius diff | `c=8` | `n=120` | **`3,472`** | `2.19` | `3.20` | `3.69` | `0` |
| `GET /healthz` | `c=16` | `n=400` | **`40,429`** | `0.34` | `0.82` | `1.07` | `0` |

**New-Enemy Consistency Check:** `pre_revoke=true (zk-26)` → `post_revoke=false (zk-27)` · **`0` stale allows**.

## Production Artifacts & Engineering Decisions

- **Architecture Decision Records:** [docs/ARCHITECTURE_DECISIONS.md](docs/ARCHITECTURE_DECISIONS.md) (12 ADRs covering Zanzibar ReBAC vs RBAC, MVCC Zookies, cycle-safe proof traces, shadow blast-radius diffing, multi-tenant dual storage, security hardening, fail-closed ABAC caveats, context-hashed cache keys, the least-privilege advisor, atomic `WriteTx` preconditions, HMAC-signed transactional SIEM outbox, and the 12-case regression suite + schema rollback).
- **OpenAPI 3.1 Spec:** [api/openapi.yaml](api/openapi.yaml) documenting all policy, `write-tx`, `rollback`, check, expand, paginated `list-objects` / `list-subjects`, `evals`, `outbox`, diff, audit, and metrics endpoints.
- **Observability:** Importable [Grafana dashboard](deploy/observability/grafana-dashboard.json) and [Prometheus alert rules](deploy/observability/prometheus-alerts.yml) (`p95 > 50ms`, cycle storms, >50% deny spike).
- **CI Security & Container Delivery:** GitHub Actions runs `go vet ./...`, `go test -race ./...`, **`govulncheck ./...`**, real `postgres:16-alpine` integration tests, frontend typecheck/build, and **GHCR** multi-tag publishing on `main` and `v*` releases.

## Run with Docker Compose (PostgreSQL 16)

```bash
git clone https://github.com/maneesh-bijjula/zanzibar-policy-plane.git
cd zanzibar-policy-plane
docker compose up --build
```

Open http://localhost:8090 for the policy console.

## Verification

```bash
go vet ./... && go test -race ./...
go run ./cmd/loadtest
cd web && npm ci && npm run typecheck && npm run build
```

## License

MIT — see [LICENSE](LICENSE).
