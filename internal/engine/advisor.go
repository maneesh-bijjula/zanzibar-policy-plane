package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

// AdvisorFinding represents one concrete security or hygiene issue detected in the relation graph.
type AdvisorFinding struct {
	ID             string `json:"id"`
	Severity       string `json:"severity"` // "high" | "medium" | "low"
	Category       string `json:"category"` // "cycle" | "shadowed_exclusion" | "uncaveated_sensitive" | "expiring_grant"
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Target         string `json:"target"`
	Recommendation string `json:"recommendation"`
}

// AdvisorReport summarizes graph hygiene and least-privilege posture for a tenant.
type AdvisorReport struct {
	TenantID   string           `json:"tenant_id"`
	Zookie     string           `json:"zookie"`
	RiskScore  int              `json:"risk_score"` // 0 (clean) .. 100 (critical)
	TupleCount int              `json:"tuple_count"`
	Findings   []AdvisorFinding `json:"findings"`
}

// AnalyzeLeastPrivilege runs deterministic graph security checks against active tenant tuples.
func (e *Engine) AnalyzeLeastPrivilege(ctx context.Context, tenant string) (AdvisorReport, error) {
	if tenant == "" {
		tenant = "acme"
	}
	rev, err := e.store.CurrentRevision(ctx)
	if err != nil {
		return AdvisorReport{}, err
	}
	tuples, err := e.store.ListTuplesAt(ctx, tenant, rev)
	if err != nil {
		return AdvisorReport{}, err
	}
	schemaRec, err := e.store.ActiveSchema(ctx)
	if err != nil {
		return AdvisorReport{}, err
	}

	idx := buildIndex(tuples)
	ev := &evaluator{idx: idx, schema: schemaRec.Schema, maxDepth: e.maxDepth}
	findings := make([]AdvisorFinding, 0)
	score := 0

	// 1. Detect circular userset/group references.
	seenCycles := make(map[string]bool)
	for _, t := range tuples {
		if uObj, uRel, isSet := splitUserset(t.Subject); isSet && uObj != "" && uRel != "" {
			localEv := &evaluator{idx: idx, schema: schemaRec.Schema, maxDepth: e.maxDepth}
			_, _, _ = localEv.checkObjectRel(t.Object, t.Relation, "user:__cycle_probe__", map[string]bool{}, 0)
			if localEv.cycleDetected {
				pair := []string{t.Object + "#" + t.Relation, uObj + "#" + uRel}
				sort.Strings(pair)
				key := strings.Join(pair, "<->")
				if !seenCycles[key] {
					seenCycles[key] = true
					score += 22
					findings = append(findings, AdvisorFinding{
						ID:             fmt.Sprintf("cyc-%d", len(findings)+1),
						Severity:       "high",
						Category:       "cycle",
						Title:          "Circular group membership detected",
						Detail:         fmt.Sprintf("Graph cycle between %s and %s forces runtime cycle-guard termination.", pair[0], pair[1]),
						Target:         pair[0],
						Recommendation: "Break one edge so group hierarchies remain a strict DAG.",
					})
				}
			}
		}
	}

	// 2. Detect users simultaneously holding an exclusion (#banned / #embargo) and an underlying grant.
	for _, t := range tuples {
		if t.Relation == "banned" || t.Relation == "embargo" {
			targetRel := "viewer"
			if strings.HasPrefix(t.Object, "dataset:") {
				targetRel = "reader"
			}
			// Check whether the base union still grants access behind the exclusion.
			nsDef, ok := schemaRec.Schema.Namespaces[splitNamespace(t.Object)]
			if !ok {
				continue
			}
			rule, ok := nsDef.Relations[targetRel]
			if ok && rule.Kind == "exclusion" && rule.Base != nil {
				baseOK, _, _ := ev.evalRule(t.Object, targetRel, t.Subject, *rule.Base, map[string]bool{}, 0)
				if baseOK {
					score += 18
					findings = append(findings, AdvisorFinding{
						ID:             fmt.Sprintf("shd-%d", len(findings)+1),
						Severity:       "medium",
						Category:       "shadowed_exclusion",
						Title:          fmt.Sprintf("Exclusion #%s masks active base grant", t.Relation),
						Detail:         fmt.Sprintf("%s is explicitly excluded on %s#%s, but still inherits access through a group or parent edge.", t.Subject, t.Object, targetRel),
						Target:         fmt.Sprintf("%s#%s@%s", t.Object, t.Relation, t.Subject),
						Recommendation: "Remove the underlying group/parent grant too so revoking the exclusion never accidentally re-enables access.",
					})
				}
			}
		}
	}

	// 3. Detect un-caveated sensitive dataset exporter/steward access.
	for _, t := range tuples {
		if strings.HasPrefix(t.Object, "dataset:") && (t.Relation == "exporter" || t.Relation == "steward") && strings.TrimSpace(t.CaveatName) == "" {
			score += 14
			findings = append(findings, AdvisorFinding{
				ID:             fmt.Sprintf("cav-%d", len(findings)+1),
				Severity:       "high",
				Category:       "uncaveated_sensitive",
				Title:          "Unconditional sensitive dataset privilege",
				Detail:         fmt.Sprintf("%s holds unconditional %s access on %s with no MFA, CIDR, or clearance caveat.", t.Subject, t.Relation, t.Object),
				Target:         fmt.Sprintf("%s#%s@%s", t.Object, t.Relation, t.Subject),
				Recommendation: "Attach a fail-closed caveat requiring mfa_verified=true and corporate CIDR.",
			})
		}
	}

	// 4. Detect temporary grants expiring within 7 days.
	now := time.Now().UTC()
	for _, t := range tuples {
		if t.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, t.ExpiresAt); err == nil {
				rem := exp.Sub(now)
				if rem > 0 && rem <= 7*24*time.Hour {
					score += 6
					findings = append(findings, AdvisorFinding{
						ID:             fmt.Sprintf("exp-%d", len(findings)+1),
						Severity:       "low",
						Category:       "expiring_grant",
						Title:          "Temporary access expires soon",
						Detail:         fmt.Sprintf("%s#%s@%s expires in %.0f hours.", t.Object, t.Relation, t.Subject, rem.Hours()),
						Target:         fmt.Sprintf("%s#%s@%s", t.Object, t.Relation, t.Subject),
						Recommendation: "Review whether to renew with a fresh TTL or let access lapse cleanly.",
					})
				}
			}
		}
	}

	if score > 100 {
		score = 100
	}
	return AdvisorReport{
		TenantID:   tenant,
		Zookie:     store.FormatZookie(rev),
		RiskScore:  score,
		TupleCount: len(tuples),
		Findings:   findings,
	}, nil
}
