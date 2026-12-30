package schema

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// RewriteRule defines how a relation is computed in Zanzibar-style ReBAC.
// Supported Kinds:
//   - "direct": direct tuple match on (object, relation)
//   - "computed": inherits another relation on the same object (Relation)
//   - "arrow": tuple-to-userset traversal via Tupleset -> ComputedRelation
//   - "union": any child branch allows
//   - "exclusion": Base must allow AND Subtract must NOT allow ("but not")
type RewriteRule struct {
	Kind             string        `json:"kind"`
	Relation         string        `json:"relation,omitempty"`
	Tupleset         string        `json:"tupleset,omitempty"`
	ComputedRelation string        `json:"computed_relation,omitempty"`
	Children         []RewriteRule `json:"children,omitempty"`
	Base             *RewriteRule  `json:"base,omitempty"`
	Subtract         *RewriteRule  `json:"subtract,omitempty"`
}

// NamespaceDef defines all relations inside one object namespace (e.g., "doc", "folder").
type NamespaceDef struct {
	Name      string                 `json:"name"`
	Relations map[string]RewriteRule `json:"relations"`
}

// PolicySchema is a versioned immutable collection of namespace definitions.
type PolicySchema struct {
	Version    int                     `json:"version"`
	Name       string                  `json:"name"`
	Namespaces map[string]NamespaceDef `json:"namespaces"`
}

// Validate checks structural soundness of every rule and cross-relation reference.
func (s PolicySchema) Validate() error {
	if len(s.Namespaces) == 0 {
		return errors.New("policy schema must define at least one namespace")
	}
	nsNames := make([]string, 0, len(s.Namespaces))
	for name := range s.Namespaces {
		nsNames = append(nsNames, name)
	}
	sort.Strings(nsNames)

	for _, nsName := range nsNames {
		ns := s.Namespaces[nsName]
		if strings.TrimSpace(nsName) == "" {
			return errors.New("namespace name cannot be empty")
		}
		if len(ns.Relations) == 0 {
			return fmt.Errorf("namespace %q must define at least one relation", nsName)
		}
		relNames := make([]string, 0, len(ns.Relations))
		for rn := range ns.Relations {
			relNames = append(relNames, rn)
		}
		sort.Strings(relNames)
		for _, rn := range relNames {
			rule := ns.Relations[rn]
			if err := validateRule(nsName, rn, rule, ns.Relations, 0); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRule(nsName, relName string, r RewriteRule, localRels map[string]RewriteRule, depth int) error {
	if depth > 12 {
		return fmt.Errorf("%s#%s: rewrite rule nesting exceeds max depth", nsName, relName)
	}
	switch r.Kind {
	case "direct":
		return nil
	case "computed":
		if r.Relation == "" {
			return fmt.Errorf("%s#%s: computed rule requires relation", nsName, relName)
		}
		if _, ok := localRels[r.Relation]; !ok {
			return fmt.Errorf("%s#%s: computed rule references unknown relation %q", nsName, relName, r.Relation)
		}
		return nil
	case "arrow":
		if r.Tupleset == "" || r.ComputedRelation == "" {
			return fmt.Errorf("%s#%s: arrow rule requires tupleset and computed_relation", nsName, relName)
		}
		if _, ok := localRels[r.Tupleset]; !ok {
			return fmt.Errorf("%s#%s: arrow rule references unknown tupleset relation %q", nsName, relName, r.Tupleset)
		}
		return nil
	case "union":
		if len(r.Children) == 0 {
			return fmt.Errorf("%s#%s: union rule requires at least one child", nsName, relName)
		}
		for _, ch := range r.Children {
			if err := validateRule(nsName, relName, ch, localRels, depth+1); err != nil {
				return err
			}
		}
		return nil
	case "exclusion":
		if r.Base == nil || r.Subtract == nil {
			return fmt.Errorf("%s#%s: exclusion rule requires both base and subtract", nsName, relName)
		}
		if err := validateRule(nsName, relName, *r.Base, localRels, depth+1); err != nil {
			return err
		}
		return validateRule(nsName, relName, *r.Subtract, localRels, depth+1)
	default:
		return fmt.Errorf("%s#%s: unsupported rewrite kind %q", nsName, relName, r.Kind)
	}
}

// Lookup returns the RewriteRule for a namespace#relation pair.
func (s PolicySchema) Lookup(namespace, relation string) (RewriteRule, bool) {
	ns, ok := s.Namespaces[namespace]
	if !ok {
		return RewriteRule{}, false
	}
	rule, ok := ns.Relations[relation]
	return rule, ok
}

// DefaultEnterpriseSchema returns the seeded Zanzibar ontology schema for multi-tenant docs/datasets/orgs.
func DefaultEnterpriseSchema() PolicySchema {
	return PolicySchema{
		Version: 1,
		Name:    "enterprise-ontology-v1",
		Namespaces: map[string]NamespaceDef{
			"user": {
				Name: "user",
				Relations: map[string]RewriteRule{
					"self": {Kind: "direct"},
				},
			},
			"group": {
				Name: "group",
				Relations: map[string]RewriteRule{
					"admin":  {Kind: "direct"},
					"member": {Kind: "union", Children: []RewriteRule{{Kind: "direct"}, {Kind: "computed", Relation: "admin"}}},
				},
			},
			"org": {
				Name: "org",
				Relations: map[string]RewriteRule{
					"admin":  {Kind: "direct"},
					"member": {Kind: "union", Children: []RewriteRule{{Kind: "direct"}, {Kind: "computed", Relation: "admin"}}},
					"viewer": {Kind: "computed", Relation: "member"},
				},
			},
			"folder": {
				Name: "folder",
				Relations: map[string]RewriteRule{
					"org":    {Kind: "direct"},
					"owner":  {Kind: "direct"},
					"editor": {Kind: "union", Children: []RewriteRule{{Kind: "direct"}, {Kind: "computed", Relation: "owner"}, {Kind: "arrow", Tupleset: "org", ComputedRelation: "admin"}}},
					"viewer": {Kind: "union", Children: []RewriteRule{{Kind: "direct"}, {Kind: "computed", Relation: "editor"}, {Kind: "arrow", Tupleset: "org", ComputedRelation: "viewer"}}},
				},
			},
			"doc": {
				Name: "doc",
				Relations: map[string]RewriteRule{
					"parent": {Kind: "direct"},
					"owner":  {Kind: "direct"},
					"banned": {Kind: "direct"},
					"editor": {
						Kind: "exclusion",
						Base: &RewriteRule{
							Kind: "union",
							Children: []RewriteRule{
								{Kind: "direct"},
								{Kind: "computed", Relation: "owner"},
								{Kind: "arrow", Tupleset: "parent", ComputedRelation: "editor"},
							},
						},
						Subtract: &RewriteRule{Kind: "computed", Relation: "banned"},
					},
					"viewer": {
						Kind: "exclusion",
						Base: &RewriteRule{
							Kind: "union",
							Children: []RewriteRule{
								{Kind: "direct"},
								{Kind: "computed", Relation: "editor"},
								{Kind: "arrow", Tupleset: "parent", ComputedRelation: "viewer"},
							},
						},
						Subtract: &RewriteRule{Kind: "computed", Relation: "banned"},
					},
				},
			},
			"dataset": {
				Name: "dataset",
				Relations: map[string]RewriteRule{
					"parent":   {Kind: "direct"},
					"steward":  {Kind: "direct"},
					"embargo":  {Kind: "direct"},
					"exporter": {Kind: "exclusion", Base: &RewriteRule{Kind: "union", Children: []RewriteRule{{Kind: "direct"}, {Kind: "computed", Relation: "steward"}}}, Subtract: &RewriteRule{Kind: "computed", Relation: "embargo"}},
					"reader": {
						Kind: "exclusion",
						Base: &RewriteRule{
							Kind: "union",
							Children: []RewriteRule{
								{Kind: "direct"},
								{Kind: "computed", Relation: "exporter"},
								{Kind: "arrow", Tupleset: "parent", ComputedRelation: "viewer"},
							},
						},
						Subtract: &RewriteRule{Kind: "computed", Relation: "embargo"},
					},
				},
			},
		},
	}
}
