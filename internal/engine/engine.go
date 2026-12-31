package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/caveat"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/schema"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

// ProofNode captures one step in the recursive Zanzibar evaluation trace.
type ProofNode struct {
	Rule     string      `json:"rule"`
	Target   string      `json:"target"`
	Matched  bool        `json:"matched"`
	Note     string      `json:"note,omitempty"`
	Children []ProofNode `json:"children,omitempty"`
}

// CheckRequest configures a single ReBAC permission check.
type CheckRequest struct {
	TenantID          string         `json:"tenant_id"`
	Object            string         `json:"object"`
	Relation          string         `json:"relation"`
	Subject           string         `json:"subject"`
	Context           map[string]any `json:"context,omitempty"`
	ConsistencyZookie string         `json:"consistency_zookie,omitempty"`
	AtZookie          string         `json:"at_zookie,omitempty"`
	Explain           bool           `json:"explain,omitempty"`
}

// CheckResponse reports the allow/deny decision, proof trace, and consistency token.
type CheckResponse struct {
	Allowed         bool       `json:"allowed"`
	TenantID        string     `json:"tenant_id"`
	Object          string     `json:"object"`
	Relation        string     `json:"relation"`
	Subject         string     `json:"subject"`
	Zookie          string     `json:"zookie"`
	Revision        int64      `json:"revision"`
	SchemaVersion   int        `json:"schema_version"`
	CacheHit        bool       `json:"cache_hit"`
	CycleDetected   bool       `json:"cycle_detected"`
	LatencyMicros   int64      `json:"latency_micros"`
	DenialReason    string     `json:"denial_reason,omitempty"`
	Proof           *ProofNode `json:"proof,omitempty"`
}

// ExpandNode represents an expanded effective userset tree.
type ExpandNode struct {
	Label    string       `json:"label"`
	Kind     string       `json:"kind"`
	Children []ExpandNode `json:"children,omitempty"`
}

// FlippedPermission records a single permission that changed in a shadow policy diff.
type FlippedPermission struct {
	Object   string `json:"object"`
	Relation string `json:"relation"`
	Subject  string `json:"subject"`
	Before   bool   `json:"before"`
	After    bool   `json:"after"`
	Delta    string `json:"delta"` // "granted" | "revoked"
	Reason   string `json:"reason"`
}

// PolicyDiffReport summarizes blast radius when comparing active vs candidate schema.
type PolicyDiffReport struct {
	TenantID        string              `json:"tenant_id"`
	CurrentVersion  int                 `json:"current_version"`
	CandidateName   string              `json:"candidate_name"`
	TotalEvaluated  int                 `json:"total_evaluated"`
	GrantedCount    int                 `json:"granted_count"`
	RevokedCount    int                 `json:"revoked_count"`
	UnchangedCount  int                 `json:"unchanged_count"`
	BlastRadiusPct  float64             `json:"blast_radius_pct"`
	Changes         []FlippedPermission `json:"changes"`
}

type cacheKey struct {
	tenant   string
	rev      int64
	schemaV  int
	object   string
	relation string
	subject  string
	ctxHash  string
}

type cacheEntry struct {
	allowed   bool
	expiresAt time.Time
}

// Engine evaluates Zanzibar-style ReBAC checks, expansions, reverse lookups, and shadow diffs.
type Engine struct {
	store     *store.Store
	maxDepth  int
	cacheSize int
	cacheTTL  time.Duration

	mu           sync.RWMutex
	cache        map[cacheKey]cacheEntry
	cacheHits    atomic.Int64
	cacheMisses  atomic.Int64
	checksAllow  atomic.Int64
	checksDeny   atomic.Int64
	cyclesCaught atomic.Int64
}

func New(st *store.Store, maxDepth, cacheSize, cacheTTLSec int) *Engine {
	if maxDepth <= 0 {
		maxDepth = 16
	}
	if cacheSize <= 0 {
		cacheSize = 4096
	}
	if cacheTTLSec <= 0 {
		cacheTTLSec = 60
	}
	return &Engine{
		store:     st,
		maxDepth:  maxDepth,
		cacheSize: cacheSize,
		cacheTTL:  time.Duration(cacheTTLSec) * time.Second,
		cache:     make(map[cacheKey]cacheEntry, 256),
	}
}

// CacheStats returns live decision-cache and evaluator counters.
func (e *Engine) CacheStats() map[string]int64 {
	e.mu.RLock()
	entries := int64(len(e.cache))
	e.mu.RUnlock()
	return map[string]int64{
		"entries":       entries,
		"hits":          e.cacheHits.Load(),
		"misses":        e.cacheMisses.Load(),
		"checks_allow":  e.checksAllow.Load(),
		"checks_deny":   e.checksDeny.Load(),
		"cycles_caught": e.cyclesCaught.Load(),
	}
}

// InvalidateCache clears all cached decisions (called on tuple or schema mutations).
func (e *Engine) InvalidateCache() {
	e.mu.Lock()
	clear(e.cache)
	e.mu.Unlock()
}

func (e *Engine) getCached(k cacheKey) (bool, bool) {
	e.mu.RLock()
	entry, ok := e.cache[k]
	e.mu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return false, false
	}
	return entry.allowed, true
}

func (e *Engine) putCached(k cacheKey, allowed bool) {
	e.mu.Lock()
	if len(e.cache) >= e.cacheSize {
		clear(e.cache)
	}
	e.cache[k] = cacheEntry{allowed: allowed, expiresAt: time.Now().Add(e.cacheTTL)}
	e.mu.Unlock()
}

type tupleIndex struct {
	byObjRel map[string][]store.Tuple
}

func buildIndex(tuples []store.Tuple) *tupleIndex {
	idx := &tupleIndex{byObjRel: make(map[string][]store.Tuple, len(tuples))}
	for _, t := range tuples {
		key := t.Object + "#" + t.Relation
		idx.byObjRel[key] = append(idx.byObjRel[key], t)
	}
	return idx
}

func (idx *tupleIndex) edges(object, relation string) []store.Tuple {
	return idx.byObjRel[object+"#"+relation]
}

func (idx *tupleIndex) subjects(object, relation string) []string {
	es := idx.byObjRel[object+"#"+relation]
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Subject)
	}
	return out
}

func splitNamespace(obj string) string {
	ns, _, ok := strings.Cut(obj, ":")
	if !ok {
		return ""
	}
	return ns
}

func splitUserset(subject string) (obj, rel string, ok bool) {
	return strings.Cut(subject, "#")
}

// Check evaluates a ReBAC permission check with optional Zookie snapshot consistency and proof trace.
func (e *Engine) Check(ctx context.Context, req CheckRequest) (CheckResponse, error) {
	start := time.Now()
	tenant := strings.TrimSpace(req.TenantID)
	if tenant == "" {
		tenant = "acme"
	}
	object := strings.TrimSpace(req.Object)
	relation := strings.TrimSpace(req.Relation)
	subject := strings.TrimSpace(req.Subject)
	if object == "" || relation == "" || subject == "" {
		return CheckResponse{}, fmt.Errorf("object, relation, and subject are required")
	}

	curRev, err := e.store.CurrentRevision(ctx)
	if err != nil {
		return CheckResponse{}, err
	}
	evalRev := curRev
	if req.AtZookie != "" {
		at, err := store.ParseZookie(req.AtZookie)
		if err != nil {
			return CheckResponse{}, err
		}
		if at > 0 && at <= curRev {
			evalRev = at
		}
	} else if req.ConsistencyZookie != "" {
		minRev, err := store.ParseZookie(req.ConsistencyZookie)
		if err != nil {
			return CheckResponse{}, err
		}
		if minRev > curRev {
			return CheckResponse{}, fmt.Errorf("requested consistency_zookie %s exceeds current revision %s", req.ConsistencyZookie, store.FormatZookie(curRev))
		}
	}

	schemaRec, err := e.store.ActiveSchema(ctx)
	if err != nil {
		return CheckResponse{}, err
	}

	// Fast decision-cache lookup when proof trace is not requested.
	ck := cacheKey{
		tenant: tenant, rev: evalRev, schemaV: schemaRec.Version,
		object: object, relation: relation, subject: subject,
		ctxHash: caveat.ContextHash(req.Context),
	}
	if !req.Explain {
		if allowed, ok := e.getCached(ck); ok {
			e.cacheHits.Add(1)
			if allowed {
				e.checksAllow.Add(1)
			} else {
				e.checksDeny.Add(1)
			}
			return CheckResponse{
				Allowed:       allowed,
				TenantID:      tenant,
				Object:        object,
				Relation:      relation,
				Subject:       subject,
				Zookie:        store.FormatZookie(evalRev),
				Revision:      evalRev,
				SchemaVersion: schemaRec.Version,
				CacheHit:      true,
				LatencyMicros: time.Since(start).Microseconds(),
			}, nil
		}
	}
	e.cacheMisses.Add(1)

	tuples, err := e.store.ListTuplesAt(ctx, tenant, evalRev)
	if err != nil {
		return CheckResponse{}, err
	}
	idx := buildIndex(tuples)
	ev := &evaluator{idx: idx, schema: schemaRec.Schema, maxDepth: e.maxDepth, reqCtx: req.Context}
	visited := make(map[string]bool)
	allowed, proof, reason := ev.checkObjectRel(object, relation, subject, visited, 0)

	if ev.cycleDetected {
		e.cyclesCaught.Add(1)
	}
	if allowed {
		e.checksAllow.Add(1)
	} else {
		e.checksDeny.Add(1)
	}
	e.putCached(ck, allowed)

	resp := CheckResponse{
		Allowed:       allowed,
		TenantID:      tenant,
		Object:        object,
		Relation:      relation,
		Subject:       subject,
		Zookie:        store.FormatZookie(evalRev),
		Revision:      evalRev,
		SchemaVersion: schemaRec.Version,
		CacheHit:      false,
		CycleDetected: ev.cycleDetected,
		LatencyMicros: time.Since(start).Microseconds(),
		DenialReason:  reason,
	}
	if req.Explain {
		resp.Proof = &proof
	}
	return resp, nil
}

type evaluator struct {
	idx           *tupleIndex
	schema        schema.PolicySchema
	maxDepth      int
	reqCtx        map[string]any
	cycleDetected bool
}

func (ev *evaluator) checkObjectRel(object, relation, subject string, visited map[string]bool, depth int) (bool, ProofNode, string) {
	target := fmt.Sprintf("%s#%s@%s", object, relation, subject)
	if depth > ev.maxDepth {
		return false, ProofNode{Rule: "max_depth", Target: target, Matched: false, Note: "max recursion depth reached"}, "max recursion depth reached"
	}
	if visited[target] {
		ev.cycleDetected = true
		return false, ProofNode{Rule: "cycle_guard", Target: target, Matched: false, Note: "cycle detected and halted"}, "cycle halted"
	}
	visited[target] = true
	defer delete(visited, target)

	ns := splitNamespace(object)
	rule, ok := ev.schema.Lookup(ns, relation)
	if !ok {
		return false, ProofNode{Rule: "missing_rule", Target: target, Matched: false, Note: fmt.Sprintf("unknown relation %s#%s", ns, relation)}, fmt.Sprintf("relation %s#%s not defined in policy", ns, relation)
	}
	return ev.evalRule(object, relation, subject, rule, visited, depth)
}

func (ev *evaluator) evalRule(object, relation, subject string, rule schema.RewriteRule, visited map[string]bool, depth int) (bool, ProofNode, string) {
	target := fmt.Sprintf("%s#%s", object, relation)
	switch rule.Kind {
	case "direct":
		edges := ev.idx.edges(object, relation)
		var children []ProofNode
		caveatFailure := ""
		for _, ed := range edges {
			s := ed.Subject
			if s == subject {
				if ed.CaveatJSON != "" {
					spec, err := caveat.Parse(ed.CaveatJSON)
					if err != nil {
						children = append(children, ProofNode{Rule: "caveat:" + ed.CaveatName, Target: target, Matched: false, Note: err.Error()})
						caveatFailure = err.Error()
						continue
					}
					ok, note := spec.Evaluate(ed.CaveatName, ev.reqCtx)
					if !ok {
						children = append(children, ProofNode{Rule: "caveat:" + ed.CaveatName, Target: target, Matched: false, Note: note})
						caveatFailure = note
						continue
					}
					return true, ProofNode{
						Rule:    "caveat:" + ed.CaveatName,
						Target:  target,
						Matched: true,
						Note:    fmt.Sprintf("matched %s#%s@%s (%s)", object, relation, s, note),
					}, ""
				}
				return true, ProofNode{
					Rule:    "direct",
					Target:  target,
					Matched: true,
					Note:    fmt.Sprintf("matched tuple %s#%s@%s", object, relation, s),
				}, ""
			}
			// Follow userset indirection (e.g., group:data-eng#member).
			if uObj, uRel, isSet := splitUserset(s); isSet {
				ok, subProof, _ := ev.checkObjectRel(uObj, uRel, subject, visited, depth+1)
				children = append(children, subProof)
				if ok {
					if ed.CaveatJSON != "" {
						spec, err := caveat.Parse(ed.CaveatJSON)
						if err == nil {
							cok, cnote := spec.Evaluate(ed.CaveatName, ev.reqCtx)
							if !cok {
								caveatFailure = cnote
								children = append(children, ProofNode{Rule: "caveat:" + ed.CaveatName, Target: target, Matched: false, Note: cnote})
								continue
							}
						}
					}
					return true, ProofNode{
						Rule:     "userset_ref",
						Target:   target,
						Matched:  true,
						Note:     fmt.Sprintf("resolved via userset %s", s),
						Children: children,
					}, ""
				}
			}
		}
		note := fmt.Sprintf("no direct tuple or userset match among %d edge(s)", len(edges))
		if caveatFailure != "" {
			note = caveatFailure
		}
		return false, ProofNode{Rule: "direct", Target: target, Matched: false, Note: note, Children: children}, note

	case "computed":
		ok, child, reason := ev.checkObjectRel(object, rule.Relation, subject, visited, depth+1)
		return ok, ProofNode{
			Rule:     "computed:" + rule.Relation,
			Target:   target,
			Matched:  ok,
			Children: []ProofNode{child},
		}, reason

	case "arrow":
		parents := ev.idx.subjects(object, rule.Tupleset)
		if len(parents) == 0 {
			note := fmt.Sprintf("no %s edge on %s", rule.Tupleset, object)
			return false, ProofNode{Rule: fmt.Sprintf("arrow:%s->%s", rule.Tupleset, rule.ComputedRelation), Target: target, Matched: false, Note: note}, note
		}
		var children []ProofNode
		for _, pObj := range parents {
			if _, _, isSet := splitUserset(pObj); isSet {
				continue
			}
			ok, child, _ := ev.checkObjectRel(pObj, rule.ComputedRelation, subject, visited, depth+1)
			children = append(children, child)
			if ok {
				return true, ProofNode{
					Rule:     fmt.Sprintf("arrow:%s->%s", rule.Tupleset, rule.ComputedRelation),
					Target:   target,
					Matched:  true,
					Note:     fmt.Sprintf("inherited from %s#%s", pObj, rule.ComputedRelation),
					Children: children,
				}, ""
			}
		}
		note := fmt.Sprintf("no parent in %s granted %s", rule.Tupleset, rule.ComputedRelation)
		return false, ProofNode{Rule: fmt.Sprintf("arrow:%s->%s", rule.Tupleset, rule.ComputedRelation), Target: target, Matched: false, Note: note, Children: children}, note

	case "union":
		var children []ProofNode
		caveatReason := ""
		for _, ch := range rule.Children {
			ok, node, rsn := ev.evalRule(object, relation, subject, ch, visited, depth+1)
			children = append(children, node)
			if ok {
				return true, ProofNode{Rule: "union", Target: target, Matched: true, Children: children}, ""
			}
			if caveatReason == "" && strings.Contains(rsn, "caveat ") {
				caveatReason = rsn
			}
		}
		finalReason := fmt.Sprintf("no grant path found for %s#%s", object, relation)
		note := "all union branches denied"
		if caveatReason != "" {
			finalReason = caveatReason
			note = caveatReason
		}
		return false, ProofNode{Rule: "union", Target: target, Matched: false, Note: note, Children: children}, finalReason

	case "exclusion":
		baseOK, baseNode, baseReason := ev.evalRule(object, relation, subject, *rule.Base, visited, depth+1)
		if !baseOK {
			return false, ProofNode{
				Rule:     "exclusion",
				Target:   target,
				Matched:  false,
				Note:     "base relation denied",
				Children: []ProofNode{baseNode},
			}, baseReason
		}
		subOK, subNode, _ := ev.evalRule(object, relation, subject, *rule.Subtract, visited, depth+1)
		if subOK {
			reason := fmt.Sprintf("explicitly excluded by %s on %s", rule.Subtract.Relation, object)
			return false, ProofNode{
				Rule:     "exclusion",
				Target:   target,
				Matched:  false,
				Note:     reason,
				Children: []ProofNode{baseNode, subNode},
			}, reason
		}
		return true, ProofNode{
			Rule:     "exclusion",
			Target:   target,
			Matched:  true,
			Note:     "allowed (base matched and exclusion did not trigger)",
			Children: []ProofNode{baseNode, subNode},
		}, ""
	default:
		return false, ProofNode{Rule: rule.Kind, Target: target, Matched: false, Note: "unknown rule kind"}, "unknown rule kind"
	}
}

// Expand builds the userset tree for an object#relation.
func (e *Engine) Expand(ctx context.Context, tenant, object, relation string) (ExpandNode, string, error) {
	rev, err := e.store.CurrentRevision(ctx)
	if err != nil {
		return ExpandNode{}, "", err
	}
	schemaRec, err := e.store.ActiveSchema(ctx)
	if err != nil {
		return ExpandNode{}, "", err
	}
	tuples, err := e.store.ListTuplesAt(ctx, tenant, rev)
	if err != nil {
		return ExpandNode{}, "", err
	}
	idx := buildIndex(tuples)
	ev := &evaluator{idx: idx, schema: schemaRec.Schema, maxDepth: e.maxDepth}
	root := ev.expandObj(object, relation, map[string]bool{}, 0)
	return root, store.FormatZookie(rev), nil
}

func (ev *evaluator) expandObj(object, relation string, visited map[string]bool, depth int) ExpandNode {
	key := object + "#" + relation
	if depth > ev.maxDepth || visited[key] {
		return ExpandNode{Label: key + " (cycle/limit)", Kind: "cycle"}
	}
	visited[key] = true
	defer delete(visited, key)

	rule, ok := ev.schema.Lookup(splitNamespace(object), relation)
	if !ok {
		return ExpandNode{Label: key, Kind: "undefined"}
	}
	return ev.expandRule(object, relation, rule, visited, depth)
}

func (ev *evaluator) expandRule(object, relation string, rule schema.RewriteRule, visited map[string]bool, depth int) ExpandNode {
	label := object + "#" + relation
	switch rule.Kind {
	case "direct":
		subs := ev.idx.subjects(object, relation)
		var ch []ExpandNode
		for _, s := range subs {
			if uObj, uRel, isSet := splitUserset(s); isSet {
				ch = append(ch, ev.expandObj(uObj, uRel, visited, depth+1))
			} else {
				ch = append(ch, ExpandNode{Label: s, Kind: "subject"})
			}
		}
		return ExpandNode{Label: label, Kind: "direct", Children: ch}
	case "computed":
		return ExpandNode{Label: label + " ⊇ " + rule.Relation, Kind: "computed", Children: []ExpandNode{ev.expandObj(object, rule.Relation, visited, depth+1)}}
	case "arrow":
		var ch []ExpandNode
		for _, pObj := range ev.idx.subjects(object, rule.Tupleset) {
			if _, _, isSet := splitUserset(pObj); !isSet {
				ch = append(ch, ev.expandObj(pObj, rule.ComputedRelation, visited, depth+1))
			}
		}
		return ExpandNode{Label: fmt.Sprintf("%s (%s->%s)", label, rule.Tupleset, rule.ComputedRelation), Kind: "arrow", Children: ch}
	case "union":
		var ch []ExpandNode
		for _, r := range rule.Children {
			ch = append(ch, ev.expandRule(object, relation, r, visited, depth+1))
		}
		return ExpandNode{Label: label + " (union)", Kind: "union", Children: ch}
	case "exclusion":
		return ExpandNode{
			Label: label + " (exclude)",
			Kind:  "exclusion",
			Children: []ExpandNode{
				ev.expandRule(object, relation, *rule.Base, visited, depth+1),
				{Label: "EXCEPT " + rule.Subtract.Relation, Kind: "subtract", Children: []ExpandNode{ev.expandRule(object, relation, *rule.Subtract, visited, depth+1)}},
			},
		}
	default:
		return ExpandNode{Label: label, Kind: rule.Kind}
	}
}

// ListObjects returns all objects of a namespace accessible to subject via relation.
func (e *Engine) ListObjects(ctx context.Context, tenant, subject, relation, namespace string) ([]string, string, error) {
	rev, err := e.store.CurrentRevision(ctx)
	if err != nil {
		return nil, "", err
	}
	schemaRec, err := e.store.ActiveSchema(ctx)
	if err != nil {
		return nil, "", err
	}
	tuples, err := e.store.ListTuplesAt(ctx, tenant, rev)
	if err != nil {
		return nil, "", err
	}
	objSet := make(map[string]struct{})
	for _, t := range tuples {
		if namespace == "" || splitNamespace(t.Object) == namespace {
			objSet[t.Object] = struct{}{}
		}
	}
	idx := buildIndex(tuples)
	ev := &evaluator{idx: idx, schema: schemaRec.Schema, maxDepth: e.maxDepth}
	var allowed []string
	for obj := range objSet {
		if ok, _, _ := ev.checkObjectRel(obj, relation, subject, map[string]bool{}, 0); ok {
			allowed = append(allowed, obj)
		}
	}
	sort.Strings(allowed)
	return allowed, store.FormatZookie(rev), nil
}

// DiffPolicy simulates a candidate schema against all active subject/object/relation combinations in a tenant.
func (e *Engine) DiffPolicy(ctx context.Context, tenant string, candidate schema.PolicySchema) (PolicyDiffReport, error) {
	if err := candidate.Validate(); err != nil {
		return PolicyDiffReport{}, err
	}
	if tenant == "" {
		tenant = "acme"
	}
	curRev, err := e.store.CurrentRevision(ctx)
	if err != nil {
		return PolicyDiffReport{}, err
	}
	curSchema, err := e.store.ActiveSchema(ctx)
	if err != nil {
		return PolicyDiffReport{}, err
	}
	tuples, err := e.store.ListTuplesAt(ctx, tenant, curRev)
	if err != nil {
		return PolicyDiffReport{}, err
	}
	idx := buildIndex(tuples)
	curEv := &evaluator{idx: idx, schema: curSchema.Schema, maxDepth: e.maxDepth}
	candEv := &evaluator{idx: idx, schema: candidate, maxDepth: e.maxDepth}

	users := make(map[string]struct{})
	objs := make(map[string]struct{})
	for _, t := range tuples {
		if strings.HasPrefix(t.Subject, "user:") {
			users[t.Subject] = struct{}{}
		}
		objs[t.Object] = struct{}{}
	}
	sortedUsers := sortedKeys(users)
	sortedObjs := sortedKeys(objs)

	report := PolicyDiffReport{
		TenantID:       tenant,
		CurrentVersion: curSchema.Version,
		CandidateName:  candidate.Name,
		Changes:        make([]FlippedPermission, 0),
	}
	for _, obj := range sortedObjs {
		ns := splitNamespace(obj)
		nsDef, ok := curSchema.Schema.Namespaces[ns]
		if !ok {
			continue
		}
		relNames := make([]string, 0, len(nsDef.Relations))
		for rn := range nsDef.Relations {
			relNames = append(relNames, rn)
		}
		sort.Strings(relNames)
		for _, rel := range relNames {
			if rel == "parent" || rel == "org" || rel == "banned" || rel == "embargo" {
				continue
			}
			for _, u := range sortedUsers {
				before, _, beforeReason := curEv.checkObjectRel(obj, rel, u, map[string]bool{}, 0)
				after, _, afterReason := candEv.checkObjectRel(obj, rel, u, map[string]bool{}, 0)
				report.TotalEvaluated++
				if before == after {
					report.UnchangedCount++
					continue
				}
				delta := "granted"
				reason := beforeReason
				if before && !after {
					delta = "revoked"
					reason = afterReason
					report.RevokedCount++
				} else {
					report.GrantedCount++
				}
				report.Changes = append(report.Changes, FlippedPermission{
					Object: obj, Relation: rel, Subject: u,
					Before: before, After: after, Delta: delta, Reason: reason,
				})
			}
		}
	}
	if report.TotalEvaluated > 0 {
		report.BlastRadiusPct = float64(report.GrantedCount+report.RevokedCount) * 100.0 / float64(report.TotalEvaluated)
	}
	return report, nil
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
