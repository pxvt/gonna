package policy_test

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"gonna/internal/policy"
	bundle "gonna/policy"
)

func TestConformance(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		PolicyVersion int                       `json:"policyVersion"`
		DefaultEnv    map[string]any            `json:"defaultEnv"`
		Subjects      map[string]policy.Subject `json:"subjects"`
		Cases         []struct {
			ID, Subject, Action string
			Resource            policy.Resource
			Env                 map[string]any
			DisabledRules       []string
			PolicyVersion       int
			Expect              struct {
				Effect        string
				RbacGranted   bool
				DenyRules     []string
				ReasonCodes   []string
				MaskFields    []string
				PolicyVersion int
			}
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) != 47 {
		t.Fatalf("want 47 cases, got %d", len(doc.Cases))
	}
	e, err := policy.Load(bundle.V7)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Cases {
		t.Run(c.ID, func(t *testing.T) {
			merged := map[string]any{}
			for _, m := range []map[string]any{doc.DefaultEnv, c.Env} {
				for k, v := range m {
					merged[k] = v
				}
			}
			var env policy.Env
			b, _ := json.Marshal(merged)
			if err := json.Unmarshal(b, &env); err != nil {
				t.Fatal(err)
			}
			version := c.PolicyVersion
			if version == 0 {
				version = doc.PolicyVersion
			}
			d := e.Evaluate(doc.Subjects[c.Subject], c.Action, c.Resource, env, c.DisabledRules, version)
			codes := []string{}
			for _, r := range d.Reasons {
				codes = append(codes, r.Code)
				if r.Text.VI == "" || r.Text.EN == "" {
					t.Error("reason without both languages")
				}
			}
			masks := slices.Clone(d.MaskFields)
			slices.Sort(masks)
			want := slices.Clone(c.Expect.MaskFields)
			slices.Sort(want)
			if d.Effect != c.Expect.Effect || d.RBAC.Granted != c.Expect.RbacGranted || d.PolicyVersion != c.Expect.PolicyVersion ||
				!slices.Equal(d.DenyRules, c.Expect.DenyRules) || !slices.Equal(codes, c.Expect.ReasonCodes) || !slices.Equal(masks, want) {
				t.Errorf("got %s rbac=%v deny=%v reasons=%v mask=%v; want %+v", d.Effect, d.RBAC.Granted, d.DenyRules, codes, masks, c.Expect)
			}
		})
	}
}

// Appendix §C.2: a nil slice must not disable the hazmat rule.
func TestNilCertificationsStillDenied(t *testing.T) {
	e, err := policy.Load(bundle.V7)
	if err != nil {
		t.Fatal(err)
	}
	sub := policy.Subject{ID: "u-hcm", Role: "WAREHOUSE_STAFF", Clearance: 2}
	d := e.Evaluate(sub, "update", policy.Resource{"type": "shipment", "hazmat": true}, policy.Env{Hour: 10}, nil, 7)
	if d.Allowed() || !slices.Contains(d.DenyRules, "abac.hazmat-certification") {
		t.Fatalf("hazmat rule not applied: %+v", d)
	}
}
