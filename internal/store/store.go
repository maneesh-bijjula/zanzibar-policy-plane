package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/caveat"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/schema"
)

// Tuple represents one Zanzibar relationship edge: object#relation@subject.
// Soft-deleted rows stamp DeletedRev so historical Zookie reads remain exact.
type Tuple struct {
	ID         int64  `json:"id"`
	TenantID   string `json:"tenant_id"`
	Object     string `json:"object"`
	Relation   string `json:"relation"`
	Subject    string `json:"subject"`
	CaveatName string `json:"caveat_name,omitempty"`
	CaveatJSON string `json:"caveat_json,omitempty"`
	CreatedRev int64  `json:"created_rev"`
	DeletedRev int64  `json:"deleted_rev"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  string `json:"created_at"`
}

// AuditEntry records every tuple write, revoke, schema publish, or policy deny.
type AuditEntry struct {
	ID        int64  `json:"id"`
	TenantID  string `json:"tenant_id"`
	EventType string `json:"event_type"`
	Actor     string `json:"actor"`
	Revision  int64  `json:"revision"`
	Summary   string `json:"summary"`
	CreatedAt string `json:"created_at"`
}

// SchemaRecord wraps a persisted immutable policy schema version.
type SchemaRecord struct {
	Version   int                 `json:"version"`
	Name      string              `json:"name"`
	Active    bool                `json:"active"`
	Schema    schema.PolicySchema `json:"schema"`
	CreatedBy string              `json:"created_by"`
	CreatedAt string              `json:"created_at"`
}

// Store abstracts dual-dialect persistence across PostgreSQL 16 and SQLite WAL.
type Store struct {
	db            *sql.DB
	dialect       string // "postgres" | "sqlite"
	webhookSecret string
	mu            sync.Mutex
}

// FormatZookie encodes a revision number as an opaque consistency token.
func FormatZookie(rev int64) string {
	return fmt.Sprintf("zk-%d", rev)
}

// ParseZookie decodes a zk-<rev> token into an integer revision.
func ParseZookie(tok string) (int64, error) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return 0, nil
	}
	if !strings.HasPrefix(t, "zk-") {
		return 0, fmt.Errorf("invalid zookie token %q (expected zk-<rev>)", tok)
	}
	rev, err := strconv.ParseInt(strings.TrimPrefix(t, "zk-"), 10, 64)
	if err != nil || rev < 0 {
		return 0, fmt.Errorf("invalid zookie revision %q", tok)
	}
	return rev, nil
}

// Open initializes SQLite WAL or PostgreSQL 16 and runs idempotent migrations.
func Open(ctx context.Context, rawURL string) (*Store, error) {
	driver := "sqlite"
	dialect := "sqlite"
	dsn := strings.TrimSpace(rawURL)

	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		driver = "pgx"
		dialect = "postgres"
	} else {
		dsn = strings.TrimPrefix(dsn, "sqlite://")
		if dsn != ":memory:" && !strings.HasPrefix(dsn, "file:") {
			if err := os.MkdirAll(filepath.Dir(dsn), 0o755); err != nil {
				return nil, fmt.Errorf("create sqlite dir: %w", err)
			}
		}
	}

	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	if dialect == "sqlite" {
		db.SetMaxOpenConns(1)
		pragmas := []string{
			"PRAGMA journal_mode=WAL",
			"PRAGMA busy_timeout=5000",
			"PRAGMA foreign_keys=ON",
		}
		for _, p := range pragmas {
			if _, err := db.ExecContext(ctx, p); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("sqlite pragma %s: %w", p, err)
			}
		}
	} else {
		db.SetMaxOpenConns(16)
		db.SetMaxIdleConns(8)
	}

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}

	s := &Store{db: db, dialect: dialect}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error    { return s.db.Close() }
func (s *Store) Dialect() string { return s.dialect }

func (s *Store) q(idx int) string {
	if s.dialect == "postgres" {
		return fmt.Sprintf("$%d", idx)
	}
	return "?"
}

func (s *Store) migrate(ctx context.Context) error {
	idCol := "INTEGER PRIMARY KEY AUTOINCREMENT"
	if s.dialect == "postgres" {
		idCol = "BIGSERIAL PRIMARY KEY"
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS meta (
			key VARCHAR(64) PRIMARY KEY,
			val TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS tenants (
			id VARCHAR(64) PRIMARY KEY,
			name VARCHAR(120) NOT NULL,
			created_at VARCHAR(40) NOT NULL
		)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS tuples (
			id %s,
			tenant_id VARCHAR(64) NOT NULL,
			object VARCHAR(160) NOT NULL,
			relation VARCHAR(64) NOT NULL,
			subject VARCHAR(192) NOT NULL,
			caveat_name VARCHAR(64) NOT NULL DEFAULT '',
			caveat_json TEXT NOT NULL DEFAULT '',
			created_rev BIGINT NOT NULL,
			deleted_rev BIGINT NOT NULL DEFAULT 0,
			expires_at VARCHAR(40) NOT NULL DEFAULT '',
			created_by VARCHAR(64) NOT NULL DEFAULT 'system',
			created_at VARCHAR(40) NOT NULL
		)`, idCol),
		`CREATE INDEX IF NOT EXISTS idx_tuples_lookup ON tuples (tenant_id, object, relation, deleted_rev)`,
		`CREATE INDEX IF NOT EXISTS idx_tuples_subject ON tuples (tenant_id, subject, deleted_rev)`,
		`CREATE TABLE IF NOT EXISTS policy_schemas (
			version INTEGER PRIMARY KEY,
			name VARCHAR(120) NOT NULL,
			schema_json TEXT NOT NULL,
			active INTEGER NOT NULL DEFAULT 0,
			created_by VARCHAR(64) NOT NULL,
			created_at VARCHAR(40) NOT NULL
		)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS audit_logs (
			id %s,
			tenant_id VARCHAR(64) NOT NULL,
			event_type VARCHAR(64) NOT NULL,
			actor VARCHAR(64) NOT NULL,
			revision BIGINT NOT NULL,
			summary TEXT NOT NULL,
			created_at VARCHAR(40) NOT NULL
		)`, idCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS policy_outbox (
			id %s,
			tenant_id VARCHAR(64) NOT NULL,
			event_type VARCHAR(64) NOT NULL,
			idempotency_key VARCHAR(120) NOT NULL UNIQUE,
			revision BIGINT NOT NULL,
			payload_json TEXT NOT NULL,
			signature_sha256 VARCHAR(96) NOT NULL,
			status VARCHAR(24) NOT NULL DEFAULT 'pending',
			attempts INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			next_retry_at VARCHAR(40) NOT NULL DEFAULT '',
			created_at VARCHAR(40) NOT NULL,
			delivered_at VARCHAR(40) NOT NULL DEFAULT ''
		)`, idCol),
		`CREATE INDEX IF NOT EXISTS idx_outbox_status ON policy_outbox (status, id)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// Idempotent v1 -> v2 column upgrades on existing SQLite / PostgreSQL databases.
	for _, col := range []string{
		"ALTER TABLE tuples ADD COLUMN caveat_name VARCHAR(64) NOT NULL DEFAULT ''",
		"ALTER TABLE tuples ADD COLUMN caveat_json TEXT NOT NULL DEFAULT ''",
	} {
		_, _ = s.db.ExecContext(ctx, col)
	}
	// Ensure monotonic revision starts at 1.
	var exists string
	err := s.db.QueryRowContext(ctx, "SELECT val FROM meta WHERE key = 'revision'").Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = s.db.ExecContext(ctx, "INSERT INTO meta (key, val) VALUES ('revision', '1')")
	}
	return err
}

func nowISO() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}

func (s *Store) nextRevTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var raw string
	query := "SELECT val FROM meta WHERE key = 'revision'"
	if s.dialect == "postgres" {
		query += " FOR UPDATE"
	}
	if err := tx.QueryRowContext(ctx, query).Scan(&raw); err != nil {
		return 0, err
	}
	cur, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, err
	}
	next := cur + 1
	update := fmt.Sprintf("UPDATE meta SET val = %s WHERE key = 'revision'", s.q(1))
	if _, err := tx.ExecContext(ctx, update, strconv.FormatInt(next, 10)); err != nil {
		return 0, err
	}
	return next, nil
}

// CurrentRevision returns the latest committed revision token.
func (s *Store) CurrentRevision(ctx context.Context) (int64, error) {
	var raw string
	if err := s.db.QueryRowContext(ctx, "SELECT val FROM meta WHERE key = 'revision'").Scan(&raw); err != nil {
		return 0, err
	}
	return strconv.ParseInt(raw, 10, 64)
}

// ActiveSchema returns the active immutable policy schema version.
func (s *Store) ActiveSchema(ctx context.Context) (SchemaRecord, error) {
	var rec SchemaRecord
	var activeInt int
	var raw string
	err := s.db.QueryRowContext(ctx,
		"SELECT version, name, schema_json, active, created_by, created_at FROM policy_schemas WHERE active = 1 ORDER BY version DESC LIMIT 1",
	).Scan(&rec.Version, &rec.Name, &raw, &activeInt, &rec.CreatedBy, &rec.CreatedAt)
	if err != nil {
		return SchemaRecord{}, err
	}
	rec.Active = activeInt == 1
	if err := json.Unmarshal([]byte(raw), &rec.Schema); err != nil {
		return SchemaRecord{}, err
	}
	rec.Schema.Version = rec.Version
	return rec, nil
}

// ListSchemas returns all saved schema versions newest first.
func (s *Store) ListSchemas(ctx context.Context) ([]SchemaRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT version, name, schema_json, active, created_by, created_at FROM policy_schemas ORDER BY version DESC",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SchemaRecord
	for rows.Next() {
		var rec SchemaRecord
		var activeInt int
		var raw string
		if err := rows.Scan(&rec.Version, &rec.Name, &raw, &activeInt, &rec.CreatedBy, &rec.CreatedAt); err != nil {
			return nil, err
		}
		rec.Active = activeInt == 1
		if err := json.Unmarshal([]byte(raw), &rec.Schema); err == nil {
			rec.Schema.Version = rec.Version
			out = append(out, rec)
		}
	}
	return out, rows.Err()
}

// PublishSchema validates and activates a new immutable policy schema version atomically.
func (s *Store) PublishSchema(ctx context.Context, ps schema.PolicySchema, actor string) (SchemaRecord, int64, error) {
	if err := ps.Validate(); err != nil {
		return SchemaRecord{}, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SchemaRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var maxVer int
	_ = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM policy_schemas").Scan(&maxVer)
	newVer := maxVer + 1
	ps.Version = newVer
	if strings.TrimSpace(ps.Name) == "" {
		ps.Name = fmt.Sprintf("schema-v%d", newVer)
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return SchemaRecord{}, 0, err
	}
	rev, err := s.nextRevTx(ctx, tx)
	if err != nil {
		return SchemaRecord{}, 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE policy_schemas SET active = 0 WHERE active = 1"); err != nil {
		return SchemaRecord{}, 0, err
	}
	ts := nowISO()
	ins := fmt.Sprintf("INSERT INTO policy_schemas (version, name, schema_json, active, created_by, created_at) VALUES (%s,%s,%s,1,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5))
	if _, err := tx.ExecContext(ctx, ins, newVer, ps.Name, string(raw), actor, ts); err != nil {
		return SchemaRecord{}, 0, err
	}
	aud := fmt.Sprintf("INSERT INTO audit_logs (tenant_id, event_type, actor, revision, summary, created_at) VALUES (%s,%s,%s,%s,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6))
	if _, err := tx.ExecContext(ctx, aud, "global", "schema_published", actor, rev,
		fmt.Sprintf("Activated schema v%d (%s).", newVer, ps.Name), ts); err != nil {
		return SchemaRecord{}, 0, err
	}
	if err := s.enqueueOutboxTx(ctx, tx, "global", "authz.schema_published", rev, map[string]any{
		"schema_version": newVer,
		"schema_name":    ps.Name,
		"actor":          actor,
		"zookie":         FormatZookie(rev),
	}); err != nil {
		return SchemaRecord{}, 0, err
	}
	if err := tx.Commit(); err != nil {
		return SchemaRecord{}, 0, err
	}
	return SchemaRecord{Version: newVer, Name: ps.Name, Active: true, Schema: ps, CreatedBy: actor, CreatedAt: ts}, rev, nil
}

// WriteTuple adds an unconditional live relation edge at the next monotonic revision.
func (s *Store) WriteTuple(ctx context.Context, tenant, object, relation, subject, expiresAt, actor string) (Tuple, int64, error) {
	return s.WriteTupleWithCaveat(ctx, tenant, object, relation, subject, expiresAt, "", "", actor)
}

// WriteTupleWithCaveat adds a relation edge optionally guarded by a fail-closed ABAC caveat.
func (s *Store) WriteTupleWithCaveat(ctx context.Context, tenant, object, relation, subject, expiresAt, caveatName, caveatJSON, actor string) (Tuple, int64, error) {
	tenant = strings.TrimSpace(tenant)
	object = strings.TrimSpace(object)
	relation = strings.TrimSpace(relation)
	subject = strings.TrimSpace(subject)
	caveatName = strings.TrimSpace(caveatName)
	caveatJSON = strings.TrimSpace(caveatJSON)
	if tenant == "" || object == "" || relation == "" || subject == "" {
		return Tuple{}, 0, errors.New("tenant_id, object, relation, and subject are required")
	}
	if !strings.Contains(object, ":") || !strings.Contains(subject, ":") {
		return Tuple{}, 0, errors.New("object and subject must follow namespace:id format")
	}
	if caveatJSON != "" {
		if _, err := caveat.Parse(caveatJSON); err != nil {
			return Tuple{}, 0, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Tuple{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// Idempotent check for active identical tuple.
	var existing Tuple
	checkQ := fmt.Sprintf("SELECT id, caveat_name, caveat_json, created_rev, expires_at, created_by, created_at FROM tuples WHERE tenant_id=%s AND object=%s AND relation=%s AND subject=%s AND deleted_rev=0 LIMIT 1",
		s.q(1), s.q(2), s.q(3), s.q(4))
	err = tx.QueryRowContext(ctx, checkQ, tenant, object, relation, subject).Scan(
		&existing.ID, &existing.CaveatName, &existing.CaveatJSON, &existing.CreatedRev, &existing.ExpiresAt, &existing.CreatedBy, &existing.CreatedAt)
	if err == nil {
		rev, _ := s.readRevTx(ctx, tx)
		existing.TenantID, existing.Object, existing.Relation, existing.Subject = tenant, object, relation, subject
		return existing, rev, nil
	}

	rev, err := s.nextRevTx(ctx, tx)
	if err != nil {
		return Tuple{}, 0, err
	}
	ts := nowISO()
	tenQ := fmt.Sprintf("INSERT INTO tenants (id, name, created_at) VALUES (%s,%s,%s) ON CONFLICT(id) DO NOTHING", s.q(1), s.q(2), s.q(3))
	_, _ = tx.ExecContext(ctx, tenQ, tenant, tenant, ts)

	insQ := fmt.Sprintf("INSERT INTO tuples (tenant_id, object, relation, subject, caveat_name, caveat_json, created_rev, deleted_rev, expires_at, created_by, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,0,%s,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6), s.q(7), s.q(8), s.q(9), s.q(10))
	if _, err := tx.ExecContext(ctx, insQ, tenant, object, relation, subject, caveatName, caveatJSON, rev, expiresAt, actor, ts); err != nil {
		return Tuple{}, 0, err
	}
	summary := fmt.Sprintf("GRANT %s#%s@%s", object, relation, subject)
	if caveatName != "" {
		summary += fmt.Sprintf(" [caveat:%s]", caveatName)
	}
	audQ := fmt.Sprintf("INSERT INTO audit_logs (tenant_id, event_type, actor, revision, summary, created_at) VALUES (%s,%s,%s,%s,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6))
	if _, err := tx.ExecContext(ctx, audQ, tenant, "tuple_written", actor, rev, summary, ts); err != nil {
		return Tuple{}, 0, err
	}
	if err := s.enqueueOutboxTx(ctx, tx, tenant, "authz.tuple_written", rev, map[string]any{
		"tenant_id":   tenant,
		"object":      object,
		"relation":    relation,
		"subject":     subject,
		"caveat_name": caveatName,
		"actor":       actor,
		"zookie":      FormatZookie(rev),
	}); err != nil {
		return Tuple{}, 0, err
	}
	if err := tx.Commit(); err != nil {
		return Tuple{}, 0, err
	}
	return Tuple{
		TenantID: tenant, Object: object, Relation: relation, Subject: subject,
		CaveatName: caveatName, CaveatJSON: caveatJSON,
		CreatedRev: rev, ExpiresAt: expiresAt, CreatedBy: actor, CreatedAt: ts,
	}, rev, nil
}

func (s *Store) readRevTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var raw string
	if err := tx.QueryRowContext(ctx, "SELECT val FROM meta WHERE key = 'revision'").Scan(&raw); err != nil {
		return 0, err
	}
	return strconv.ParseInt(raw, 10, 64)
}

// DeleteTuple soft-deletes an active relation edge by stamping DeletedRev (enables MVCC Zookie reads).
func (s *Store) DeleteTuple(ctx context.Context, tenant, object, relation, subject, actor string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	rev, err := s.nextRevTx(ctx, tx)
	if err != nil {
		return 0, false, err
	}
	upd := fmt.Sprintf("UPDATE tuples SET deleted_rev=%s WHERE tenant_id=%s AND object=%s AND relation=%s AND subject=%s AND deleted_rev=0",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5))
	res, err := tx.ExecContext(ctx, upd, rev, tenant, object, relation, subject)
	if err != nil {
		return 0, false, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return rev - 1, false, nil
	}
	ts := nowISO()
	audQ := fmt.Sprintf("INSERT INTO audit_logs (tenant_id, event_type, actor, revision, summary, created_at) VALUES (%s,%s,%s,%s,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6))
	if _, err := tx.ExecContext(ctx, audQ, tenant, "tuple_revoked", actor, rev,
		fmt.Sprintf("REVOKE %s#%s@%s", object, relation, subject), ts); err != nil {
		return 0, false, err
	}
	if err := s.enqueueOutboxTx(ctx, tx, tenant, "authz.tuple_revoked", rev, map[string]any{
		"tenant_id": tenant,
		"object":    object,
		"relation":  relation,
		"subject":   subject,
		"actor":     actor,
		"zookie":    FormatZookie(rev),
	}); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return rev, true, nil
}

// ListTuplesAt returns all tuples visible in a tenant at revision atRev (0 = latest).
func (s *Store) ListTuplesAt(ctx context.Context, tenant string, atRev int64) ([]Tuple, error) {
	var query string
	var args []any
	if atRev > 0 {
		query = fmt.Sprintf(
			"SELECT id, tenant_id, object, relation, subject, caveat_name, caveat_json, created_rev, deleted_rev, expires_at, created_by, created_at FROM tuples WHERE tenant_id=%s AND created_rev <= %s AND (deleted_rev = 0 OR deleted_rev > %s) ORDER BY object, relation, subject",
			s.q(1), s.q(2), s.q(3))
		args = []any{tenant, atRev, atRev}
	} else {
		query = fmt.Sprintf(
			"SELECT id, tenant_id, object, relation, subject, caveat_name, caveat_json, created_rev, deleted_rev, expires_at, created_by, created_at FROM tuples WHERE tenant_id=%s AND deleted_rev = 0 ORDER BY object, relation, subject",
			s.q(1))
		args = []any{tenant}
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	var out []Tuple
	for rows.Next() {
		var t Tuple
		if err := rows.Scan(&t.ID, &t.TenantID, &t.Object, &t.Relation, &t.Subject, &t.CaveatName, &t.CaveatJSON, &t.CreatedRev, &t.DeletedRev, &t.ExpiresAt, &t.CreatedBy, &t.CreatedAt); err != nil {
			return nil, err
		}
		if t.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, t.ExpiresAt); err == nil && exp.Before(now) {
				continue
			}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListAllActiveTuples returns live tuples across all tenants for counts and admin tables.
func (s *Store) ListAllActiveTuples(ctx context.Context, tenantFilter string) ([]Tuple, error) {
	if tenantFilter != "" {
		return s.ListTuplesAt(ctx, tenantFilter, 0)
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, tenant_id, object, relation, subject, caveat_name, caveat_json, created_rev, deleted_rev, expires_at, created_by, created_at FROM tuples WHERE deleted_rev = 0 ORDER BY tenant_id, object, relation, subject")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tuple
	for rows.Next() {
		var t Tuple
		if err := rows.Scan(&t.ID, &t.TenantID, &t.Object, &t.Relation, &t.Subject, &t.CaveatName, &t.CaveatJSON, &t.CreatedRev, &t.DeletedRev, &t.ExpiresAt, &t.CreatedBy, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CountActiveTuples counts currently active (non-deleted) tuples.
func (s *Store) CountActiveTuples(ctx context.Context) (int64, error) {
	var c int64
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM tuples WHERE deleted_rev = 0").Scan(&c)
	return c, err
}

// ListTenants lists registered tenant IDs.
func (s *Store) ListTenants(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM tenants ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListAudit returns newest audit entries.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := fmt.Sprintf("SELECT id, tenant_id, event_type, actor, revision, summary, created_at FROM audit_logs ORDER BY id DESC LIMIT %s", s.q(1))
	rows, err := s.db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TenantID, &e.EventType, &e.Actor, &e.Revision, &e.Summary, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordAudit inserts a read/security audit event without bumping the tuple revision.
func (s *Store) RecordAudit(ctx context.Context, tenant, eventType, actor string, rev int64, summary string) {
	audQ := fmt.Sprintf("INSERT INTO audit_logs (tenant_id, event_type, actor, revision, summary, created_at) VALUES (%s,%s,%s,%s,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6))
	_, _ = s.db.ExecContext(ctx, audQ, tenant, eventType, actor, rev, summary, nowISO())
}

// SeedIfEmpty populates the realistic multi-tenant enterprise ontology on first boot.
func (s *Store) SeedIfEmpty(ctx context.Context) error {
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM policy_schemas").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, _, err := s.PublishSchema(ctx, schema.DefaultEnterpriseSchema(), "seed"); err != nil {
			return err
		}
	}
	tcount, err := s.CountActiveTuples(ctx)
	if err != nil || tcount > 0 {
		return err
	}

	ts := nowISO()
	_, _ = s.db.ExecContext(ctx, fmt.Sprintf("INSERT INTO tenants (id, name, created_at) VALUES (%s,%s,%s) ON CONFLICT(id) DO NOTHING", s.q(1), s.q(2), s.q(3)), "acme", "Acme Health", ts)
	_, _ = s.db.ExecContext(ctx, fmt.Sprintf("INSERT INTO tenants (id, name, created_at) VALUES (%s,%s,%s) ON CONFLICT(id) DO NOTHING", s.q(1), s.q(2), s.q(3)), "globex", "Globex Retail", ts)

	exp := time.Now().UTC().Add(72 * time.Hour).Format(time.RFC3339)
	seedTuples := []struct{ tenant, obj, rel, sub, exp string }{
		// Acme Health org & groups
		{"acme", "org:acme", "admin", "user:alice", ""},
		{"acme", "org:acme", "member", "group:data-eng#member", ""},
		{"acme", "group:sre", "admin", "user:alice", ""},
		{"acme", "group:data-eng", "member", "user:bob", ""},
		{"acme", "group:auditors", "member", "user:carol", ""},
		// Intentional circular group membership to demonstrate cycle protection.
		{"acme", "group:loop-a", "member", "group:loop-b#member", ""},
		{"acme", "group:loop-b", "member", "group:loop-a#member", ""},
		// Folders & arrow inheritance
		{"acme", "folder:clinical-trials", "org", "org:acme", ""},
		{"acme", "folder:clinical-trials", "editor", "group:data-eng#member", ""},
		{"acme", "folder:finance-q4", "owner", "user:alice", ""},
		{"acme", "folder:finance-q4", "viewer", "group:auditors#member", ""},
		// Documents (including explicit exclusion deny on board-deck for carol!)
		{"acme", "doc:patient-cohort-a", "parent", "folder:clinical-trials", ""},
		{"acme", "doc:patient-cohort-a", "viewer", "user:dave", exp},
		{"acme", "doc:board-deck", "parent", "folder:finance-q4", ""},
		{"acme", "doc:board-deck", "owner", "user:alice", ""},
		{"acme", "doc:board-deck", "banned", "user:carol", ""},
		// Dataset with embargo exclusion
		{"acme", "dataset:ehr-prod", "parent", "folder:clinical-trials", ""},
		{"acme", "dataset:ehr-prod", "steward", "user:alice", ""},
		{"acme", "dataset:ehr-prod", "exporter", "group:data-eng#member", ""},
		{"acme", "dataset:ehr-prod", "embargo", "user:dave", ""},
		// Globex Retail (isolated second tenant)
		{"globex", "org:globex", "admin", "user:eve", ""},
		{"globex", "doc:pricing-model", "owner", "user:eve", ""},
	}
	for _, st := range seedTuples {
		if _, _, err := s.WriteTuple(ctx, st.tenant, st.obj, st.rel, st.sub, st.exp, "seed"); err != nil {
			return err
		}
	}
	// Seed one caveated ABAC tuple: dave can view doc:board-deck ONLY from corp CIDR with MFA + clearance >= 4.
	if _, _, err := s.WriteTupleWithCaveat(
		ctx,
		"acme",
		"doc:board-deck",
		"viewer",
		"user:dave",
		"",
		"board_window_mfa",
		`{"name":"board_window_mfa","cidr":"10.0.0.0/8","min_clearance":4,"mfa_required":true}`,
		"seed",
	); err != nil {
		return err
	}
	return nil
}
