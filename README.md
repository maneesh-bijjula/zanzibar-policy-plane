# Zanzibar Policy Plane

A multi-tenant **Google Zanzibar-inspired ReBAC authorization and ontology access-control engine** built with **Go 1.27**, **PostgreSQL 16** (with pure-Go SQLite WAL fallback), and **React 19 / TypeScript / Tailwind CSS**.

Models enterprise resources as typed relation tuples (`object#relation@subject`), evaluates transitive arrow inheritance and explicit `#banned`/`#embargo` exclusions with **cycle safety**, prevents stale pre-revocation allows ("New Enemy" bugs) using **monotonic MVCC Zookie tokens**, generates **recursive explain-deny proof traces**, and simulates **shadow policy rollout blast radius** before publishing schema changes.

**[Open Live Demo →](https://zanzibar-policy-plane.onrender.com)**

![Zanzibar Policy Plane access debugger showing Carol denied on doc:board-deck via explicit exclusion, latency in microseconds, Zookie token, and recursive proof trace tree](docs/screenshots/console.png)

## Architecture

```mermaid
flowchart TD
    Caller["Service / API Client"] --> API["Go HTTP Plane · Auth · CORS · Request IDs"]
    API --> Cache["Revision-Keyed Decision Cache (tenant, rev, schema_v)"]
    Cache -- Hit --> Caller
    Cache -- Miss --> Eval["Cycle-Safe ReBAC Evaluator · Union · Arrow · Exclusion"]
    Eval --> Proof["Explain-Deny Proof Tree & ListObjects / Expand"]
    Eval --> Store["MVCC Tuple Store · PostgreSQL 16 / SQLite WAL"]
    Store --> Zookie["Monotonic Zookie Tokens (created_rev / deleted_rev)"]
    API --> Diff["Shadow Policy Rollout · Blast-Radius Diff Engine"]
    API --> Metrics["Prometheus /metrics · Audit Ledger & CSV Export"]
    API --> UI["React 19 Console · Debugger · Tuples · Diff · Explorer"]
```

## Console Walkthrough

| Interactive Ontology Relation Graph | Least-Privilege Advisor & Live New-Enemy Probe |
| :---: | :---: |
| ![Layered SVG tenant ontology graph showing users, groups, orgs, folders, docs, and datasets with arrow inheritance, dashed amber ABAC caveats, and dashed rose banned/embargo edges](docs/screenshots/graph.png) | ![Least-privilege security advisor scoring 74/100 across 5 deterministic graph findings alongside a live New-Enemy consistency probe passing with zero stale allows](docs/screenshots/advisor.png) |

| Shadow Policy Blast-Radius Diff | Tuples & MVCC Zookies | ListObjects & Userset Expand |
| :---: | :---: | :---: |
| ![Shadow policy rollout diff comparing active schema vs removing banned exclusion, showing exact newly granted permissions and blast radius percentage](docs/screenshots/diff.png) | ![Multi-tenant relation tuple table with grant form, caveat badges, banned/embargo tags, created Zookie revision, and revoke controls](docs/screenshots/tuples.png) | ![Reverse ListObjects lookup and recursive userset Expand tree showing inherited folder and exclusion branches](docs/screenshots/explorer.png) |

## Key Engineering Highlights

- **Zanzibar Rewrite DSL (`internal/schema/schema.go`):** Validates immutable versioned schemas supporting `direct`, `computed`, `arrow` (tuple-to-userset traversal), `union`, and `exclusion` (*"but not"*) rules with strict cross-relation validation.
- **Cycle-Safe Evaluator & Explain-Deny Proofs (`internal/engine/engine.go`):** Evaluates recursive relation graphs with per-path `visited` sets and hard depth bounds (`maxDepth = 16`). Returns structured `ProofNode` traces answering exactly *why* a request was allowed or denied (including circular group cycle halts on `group:loop-a` ↔ `group:loop-b`).
- **MVCC Soft-Deletes & New-Enemy Defense (`internal/store/store.go`):** Stamps `created_rev` and `deleted_rev` on tuple rows backed by a monotonic `zk-<rev>` counter (`SELECT ... FOR UPDATE` on PostgreSQL 16). Cache keys include `(tenant, revision, schema_version)` so immediate post-revoke checks never serve stale `ALLOW` decisions, while historical `at_zookie` reads remain exact.
- **Fail-Closed ABAC Caveats (`internal/caveat/caveat.go`):** Attaches zero-`eval` contextual predicates (`client_ip` CIDR via `net/netip`, `mfa_verified`, `clearance`, `region`, and UTC hour windows including overnight wrap) directly to relation tuples. Missing context always fails closed, and decision cache keys hash canonical request context so `mfa=true` and `mfa=false` never collide.
- **Interactive Relation Graph & Least-Privilege Advisor (`internal/engine/advisor.go`, `GET /api/advisor`):** Visualizes tenant ontologies in a layered SVG graph (arrow, caveated, banned/embargo edges) and scores graph hygiene (`0–100`) by detecting circular groups, shadowed exclusions, uncaveated sensitive `dataset:*` grants, and expiring TTL grants.
- **Live New-Enemy Consistency Probe (`POST /api/v1/verify-consistency`):** Grants a temporary synthetic subject, warms `ALLOW` in the decision cache, revokes it, verifies immediate `DENY` at the new Zookie (`0` stale allows), and verifies historical `at_zookie` reads remain `ALLOW`.
- **Shadow Policy Rollout & Blast-Radius Diffing (`POST /api/policies/diff`):** Evaluates any candidate schema side by side against the active schema across every tenant `(subject, object, relation)` pair before activation, reporting exact `granted`, `revoked`, `unchanged`, and `blast_radius_pct`.
- **Hard Multi-Tenant Isolation:** Scopes every query, cache key, `ListObjects`, and policy diff strictly by `tenant_id` (verified with `globex` `user:eve` denied access to `acme` resources).
- **Security & Observability (`internal/server/server.go`):** Optional constant-time `ZPP_ADMIN_KEY` guard, strict `ZPP_ALLOWED_ORIGINS` CORS allowlist, `http.MaxBytesReader(1<<20)`, `X-Request-Id` tracing, structured JSON access logs, formula-injection-safe CSV export, and Prometheus metrics (`zpp_checks_total`, `zpp_cache_hits_total`, `zpp_cycles_caught_total`, `zpp_http_duration_seconds`).

## Live TCP Load & Consistency Test (`cmd/loadtest`)

Measured locally on Apple M3 (`darwin/arm64`, Go 1.27.5) over real loopback TCP sockets backed by SQLite WAL (`0` errors across all requests):

| Scenario (Live TCP SQLite WAL) | Concurrency | Requests | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Check` (decision cache hit) | `c=16` | `n=400` | **`16,474`** | `0.79` | `2.38` | `3.34` | `0` |
| `Check` (`explain=true` exclusion proof) | `c=16` | `n=400` | **`8,504`** | `1.67` | `3.56` | `4.57` | `0` |
| `ListObjects` (reverse lookup) | `c=16` | `n=400` | **`9,294`** | `1.54` | `3.35` | `4.07` | `0` |
| Shadow policy blast-radius diff | `c=8` | `n=120` | **`3,452`** | `2.23` | `3.14` | `3.57` | `0` |
| `GET /healthz` | `c=16` | `n=400` | **`36,381`** | `0.37` | `0.95` | `1.19` | `0` |

**New-Enemy Consistency Check:** `pre_revoke=true (zk-26)` → `post_revoke=false (zk-27)` · **`0` stale allows**.

## Production Artifacts & Engineering Decisions

- **Architecture Decision Records:** [docs/ARCHITECTURE_DECISIONS.md](docs/ARCHITECTURE_DECISIONS.md) (9 ADRs covering Zanzibar ReBAC vs RBAC, MVCC Zookies, cycle-safe proof traces, shadow blast-radius diffing, multi-tenant dual storage, security hardening, fail-closed ABAC caveats, context-hashed cache keys, and the least-privilege advisor).
- **OpenAPI 3.1 Spec:** [api/openapi.yaml](api/openapi.yaml) documenting all policy, check, expand, list-objects, diff, audit, and metrics endpoints.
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
