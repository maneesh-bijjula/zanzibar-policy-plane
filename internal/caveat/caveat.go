package caveat

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Spec defines a fail-closed ABAC predicate attached to a relation tuple.
// Inspired by SpiceDB Caveats & AWS Cedar conditions — zero dynamic eval.
type Spec struct {
	Name         string `json:"name"`
	CIDR         string `json:"cidr,omitempty"`          // client_ip must belong to prefix
	MinClearance int    `json:"min_clearance,omitempty"` // clearance >= min_clearance
	MFARequired  bool   `json:"mfa_required,omitempty"`  // mfa_verified == true
	StartHourUTC int    `json:"start_hour_utc,omitempty"`
	EndHourUTC   int    `json:"end_hour_utc,omitempty"`
	Region       string `json:"region,omitempty"`
}

// Parse decodes a JSON caveat spec. Empty string returns empty Spec (unconditional tuple).
func Parse(raw string) (Spec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" {
		return Spec{}, nil
	}
	var s Spec
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return Spec{}, fmt.Errorf("invalid caveat JSON: %w", err)
	}
	if s.CIDR != "" {
		if _, err := netip.ParsePrefix(s.CIDR); err != nil {
			return Spec{}, fmt.Errorf("invalid caveat cidr %q: %w", s.CIDR, err)
		}
	}
	if s.StartHourUTC < 0 || s.StartHourUTC > 23 || s.EndHourUTC < 0 || s.EndHourUTC > 23 {
		return Spec{}, fmt.Errorf("caveat hours must be in 0..23")
	}
	return s, nil
}

// Evaluate checks all defined predicates against caller-supplied request context.
// Missing required context always FAILS CLOSED (returns false + explicit reason).
func (s Spec) Evaluate(name string, ctx map[string]any) (bool, string) {
	if s.CIDR == "" && s.MinClearance == 0 && !s.MFARequired && s.Region == "" && s.EndHourUTC == 0 {
		return true, ""
	}
	label := name
	if label == "" {
		label = "caveat"
	}

	if s.MFARequired {
		v, ok := ctx["mfa_verified"]
		b, isBool := v.(bool)
		if !ok || !isBool || !b {
			return false, fmt.Sprintf("caveat %s failed: mfa_verified=true required", label)
		}
	}

	if s.CIDR != "" {
		prefix, err := netip.ParsePrefix(s.CIDR)
		if err != nil {
			return false, fmt.Sprintf("caveat %s invalid cidr", label)
		}
		rawIP, ok := ctx["client_ip"].(string)
		if !ok || strings.TrimSpace(rawIP) == "" {
			return false, fmt.Sprintf("caveat %s failed: client_ip required in %s", label, s.CIDR)
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil || !prefix.Contains(addr) {
			return false, fmt.Sprintf("caveat %s failed: client_ip %q outside %s", label, rawIP, s.CIDR)
		}
	}

	if s.MinClearance > 0 {
		num, ok := toFloat(ctx["clearance"])
		if !ok || num < float64(s.MinClearance) {
			return false, fmt.Sprintf("caveat %s failed: clearance >= %d required", label, s.MinClearance)
		}
	}

	if s.Region != "" {
		reg, ok := ctx["region"].(string)
		if !ok || !strings.EqualFold(strings.TrimSpace(reg), s.Region) {
			return false, fmt.Sprintf("caveat %s failed: region=%s required", label, s.Region)
		}
	}

	if s.EndHourUTC > 0 {
		h, ok := toFloat(ctx["hour_utc"])
		if !ok {
			return false, fmt.Sprintf("caveat %s failed: hour_utc required (%02d:00–%02d:00 UTC)", label, s.StartHourUTC, s.EndHourUTC)
		}
		hour := int(h)
		if s.StartHourUTC <= s.EndHourUTC {
			if hour < s.StartHourUTC || hour >= s.EndHourUTC {
				return false, fmt.Sprintf("caveat %s failed: hour_utc=%d outside %02d–%02d UTC", label, hour, s.StartHourUTC, s.EndHourUTC)
			}
		} else {
			// Overnight window wrapping past midnight UTC.
			if hour < s.StartHourUTC && hour >= s.EndHourUTC {
				return false, fmt.Sprintf("caveat %s failed: hour_utc=%d outside %02d–%02d UTC", label, hour, s.StartHourUTC, s.EndHourUTC)
			}
		}
	}
	return true, fmt.Sprintf("caveat %s satisfied", label)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

// ContextHash produces a canonical short hash for decision-cache partitioning.
func ContextHash(ctx map[string]any) string {
	if len(ctx) == 0 {
		return ""
	}
	keys := make([]string, 0, len(ctx))
	for k := range ctx {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make([]string, 0, len(keys))
	for _, k := range keys {
		b, _ := json.Marshal(ctx[k])
		ordered = append(ordered, fmt.Sprintf("%s=%s", k, string(b)))
	}
	sum := sha256.Sum256([]byte(strings.Join(ordered, "&")))
	return hex.EncodeToString(sum[:6])
}
