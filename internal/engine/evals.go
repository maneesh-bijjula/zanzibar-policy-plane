package engine

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

// SubjectMatch describes one subject returned by reverse ListSubjects evaluation.
type SubjectMatch struct {
	Subject     string `json:"subject"`
	Conditional bool   `json:"conditional"`
	CaveatName  string `json:"caveat_name,omitempty"`
}

// PolicyAssertion defines one built-in regression test assertion executed against the active schema.
type PolicyAssertion struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	TenantID string         `json:"tenant_id"`
	Object   string         `json:"object"`
	Relation string         `json:"relation"`
	Subject  string         `json:"subject"`
	Context  map[string]any `json:"context,omitempty"`
	Expected bool           `json:"expected"`
	Actual   bool           `json:"actual"`
	Passed   bool           `json:"passed"`
	Cycle    bool           `json:"cycle_detected,omitempty"`
	Reason   string         `json:"reason,omitempty"`
}

// PolicyEvalReport aggregates pass/fail stats across the 12-case AuthZ assertion suite.
type PolicyEvalReport struct {
	TotalCases  int               `json:"total_cases"`
	PassedCases int               `json:"passed_cases"`
	FailedCases int               `json:"failed_cases"`
	PassRatePct float64           `json:"pass_rate_pct"`
	Zookie      string            `json:"zookie"`
	SchemaV     int               `json:"schema_version"`
	Cases       []PolicyAssertion `json:"cases"`
}

// ListSubjects returns subjects holding relation on object (including conditional caveated grants).
func (e *Engine) ListSubjects(ctx context.Context, tenant, object, relation, subjectType string, limit int, cursor string) ([]SubjectMatch, string, string, error) {
	if tenant == "" {
		tenant = "acme"
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rev, err := e.store.CurrentRevision(ctx)
	if err != nil {
		return nil, "", "", err
	}
	schemaRec, err := e.store.ActiveSchema(ctx)
	if err != nil {
		return nil, "", "", err
	}
	tuples, err := e.store.ListTuplesAt(ctx, tenant, rev)
	if err != nil {
		return nil, "", "", err
	}
	idx := buildIndex(tuples)
	ev := &evaluator{idx: idx, schema: schemaRec.Schema, maxDepth: e.maxDepth}

	candidates := make(map[string]struct{})
	caveatMap := make(map[string]string)
	for _, t := range tuples {
		if !strings.Contains(t.Subject, "#") {
			if subjectType == "" || splitNamespace(t.Subject) == subjectType {
				candidates[t.Subject] = struct{}{}
			}
		}
		if t.Object == object && t.CaveatName != "" {
			caveatMap[t.Subject] = t.CaveatName
		}
	}

	sortedCands := sortedKeys(candidates)
	matches := make([]SubjectMatch, 0)
	for _, sub := range sortedCands {
		ok, _, rsn := ev.checkObjectRel(object, relation, sub, map[string]bool{}, 0)
		if ok {
			matches = append(matches, SubjectMatch{Subject: sub, Conditional: false})
		} else if strings.Contains(rsn, "caveat ") {
			matches = append(matches, SubjectMatch{Subject: sub, Conditional: true, CaveatName: caveatMap[sub]})
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Subject < matches[j].Subject })

	start := 0
	if cursor != "" {
		if n, err := strconv.Atoi(cursor); err == nil && n >= 0 {
			start = n
		}
	}
	if start > len(matches) {
		start = len(matches)
	}
	end := start + limit
	nextCursor := ""
	if end < len(matches) {
		nextCursor = strconv.Itoa(end)
	} else {
		end = len(matches)
	}
	return matches[start:end], nextCursor, store.FormatZookie(rev), nil
}

// RunPolicyRegressionSuite runs 12 adversarial & enterprise AuthZ assertions against live state.
func (e *Engine) RunPolicyRegressionSuite(ctx context.Context) (PolicyEvalReport, error) {
	specs := []PolicyAssertion{
		{ID: "A01", Name: "Direct owner grants viewer", TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:alice", Expected: true},
		{ID: "A02", Name: "Group→Folder→Doc arrow inheritance", TenantID: "acme", Object: "doc:patient-cohort-a", Relation: "viewer", Subject: "user:bob", Expected: true},
		{ID: "A03", Name: "Group→Folder editor inheritance", TenantID: "acme", Object: "doc:patient-cohort-a", Relation: "editor", Subject: "user:bob", Expected: true},
		{ID: "A04", Name: "Exclusion #banned overrides group grant", TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:carol", Expected: false},
		{ID: "A05", Name: "Exclusion #embargo overrides dataset reader", TenantID: "acme", Object: "dataset:ehr-prod", Relation: "reader", Subject: "user:dave", Expected: false},
		{ID: "A06", Name: "Caveat fails closed when context missing", TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Expected: false},
		{ID: "A07", Name: "Caveat denies external IP outside 10.0.0.0/8", TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Context: map[string]any{"mfa_verified": true, "client_ip": "203.0.113.5", "clearance": 5}, Expected: false},
		{ID: "A08", Name: "Caveat denies when MFA is false", TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Context: map[string]any{"mfa_verified": false, "client_ip": "10.24.1.9", "clearance": 5}, Expected: false},
		{ID: "A09", Name: "Caveat allows corporate IP + MFA + clearance>=4", TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Context: map[string]any{"mfa_verified": true, "client_ip": "10.24.1.9", "clearance": 4}, Expected: true},
		{ID: "A10", Name: "Cross-tenant isolation blocks Globex admin", TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:eve", Expected: false},
		{ID: "A11", Name: "Globex admin accesses own tenant doc", TenantID: "globex", Object: "doc:pricing-model", Relation: "owner", Subject: "user:eve", Expected: true},
		{ID: "A12", Name: "Circular group loop halts safely", TenantID: "acme", Object: "group:loop-a", Relation: "member", Subject: "user:nobody", Expected: false},
	}

	rev, _ := e.store.CurrentRevision(ctx)
	schemaRec, _ := e.store.ActiveSchema(ctx)
	passed := 0
	for i := range specs {
		res, err := e.Check(ctx, CheckRequest{
			TenantID: specs[i].TenantID,
			Object:   specs[i].Object,
			Relation: specs[i].Relation,
			Subject:  specs[i].Subject,
			Context:  specs[i].Context,
			Explain:  true,
		})
		if err != nil {
			specs[i].Actual = false
			specs[i].Passed = false
			specs[i].Reason = err.Error()
			continue
		}
		specs[i].Actual = res.Allowed
		specs[i].Cycle = res.CycleDetected
		specs[i].Reason = res.DenialReason
		specs[i].Passed = res.Allowed == specs[i].Expected
		if specs[i].ID == "A12" {
			specs[i].Passed = specs[i].Passed && res.CycleDetected
		}
		if specs[i].Passed {
			passed++
		}
	}
	failed := len(specs) - passed
	return PolicyEvalReport{
		TotalCases:  len(specs),
		PassedCases: passed,
		FailedCases: failed,
		PassRatePct: float64(passed) * 100.0 / float64(len(specs)),
		Zookie:      store.FormatZookie(rev),
		SchemaV:     schemaRec.Version,
		Cases:       specs,
	}, nil
}
