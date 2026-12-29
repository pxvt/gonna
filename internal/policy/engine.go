// Package policy implements the deny-overrides RBAC+ABAC engine (spec §4).
package policy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

type Subject struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Role             string   `json:"role"`
	Department       string   `json:"department"`
	Org              string   `json:"org"`
	OrgType          string   `json:"orgType"`
	Scope            string   `json:"scope"`
	WarehouseIDs     []string `json:"warehouseIds"`
	Clearance        int      `json:"clearance"`
	Certifications   []string `json:"certifications"`
	ApprovalLimitUSD float64  `json:"approvalLimitUSD"`
	OnCall           bool     `json:"onCall"`
}

// Normalize turns nil slices into empty ones: a null would silently disable rules.
func (s Subject) Normalize() Subject {
	if s.WarehouseIDs == nil {
		s.WarehouseIDs = []string{}
	}
	if s.Certifications == nil {
		s.Certifications = []string{}
	}
	return s
}

type Env struct {
	Hour          int    `json:"hour"`
	Network       string `json:"network"`
	DeviceTrusted bool   `json:"deviceTrusted"`
	MFA           bool   `json:"mfa"`
	RiskScore     int    `json:"riskScore"`
}

// Resource holds the attributes of a resource; absent attributes are simply not set.
type Resource map[string]any

var attrKeys = []string{"id", "partnerOrg", "warehouseId", "sensitivity", "hazmat", "valueUSD", "createdBy"}

var sensitivityLevels = map[string]float64{"public": 1, "internal": 2, "confidential": 3}

// AttrsFromRow maps a Back-end row to resource attributes.
func AttrsFromRow(typ string, row map[string]any) Resource {
	r := Resource{"type": typ}
	for _, k := range attrKeys {
		if v, ok := row[k]; ok && v != nil {
			r[k] = v
		}
	}
	return r
}

type operand struct {
	Ref   *string         `json:"ref,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
	lit   any
}

type Condition struct {
	All   []Condition `json:"all,omitempty"`
	Any   []Condition `json:"any,omitempty"`
	Not   *Condition  `json:"not,omitempty"`
	Left  *operand    `json:"left,omitempty"`
	Op    string      `json:"op,omitempty"`
	Right *operand    `json:"right,omitempty"`
}

type Text struct {
	VI string `json:"vi"`
	EN string `json:"en"`
}

type Rule struct {
	ID          string    `json:"id"`
	Effect      string    `json:"effect"`
	Description Text      `json:"description"`
	Resources   []string  `json:"resources,omitempty"`
	Actions     []string  `json:"actions,omitempty"`
	When        Condition `json:"when"`
	MaskFields  []string  `json:"maskFields,omitempty"`
}

type Bundle struct {
	PolicyVersion int `json:"policyVersion"`
	RBAC          struct {
		Base        []string            `json:"basePermissions"`
		Inherits    map[string][]string `json:"inherits"`
		Permissions map[string][]string `json:"permissions"`
	} `json:"rbac"`
	Rules []Rule `json:"rules"`
}

type RBAC struct {
	Granted    bool   `json:"granted"`
	Permission string `json:"permission,omitempty"`
}

type Trace struct {
	RuleID     string `json:"ruleId"`
	Effect     string `json:"effect"`
	Applicable bool   `json:"applicable"`
	Matched    bool   `json:"matched"`
}

type Reason struct {
	Code string `json:"code"`
	Text Text   `json:"text"`
}

type Decision struct {
	Effect        string   `json:"effect"`
	PolicyVersion int      `json:"policyVersion"`
	RBAC          RBAC     `json:"rbac"`
	DenyRules     []string `json:"denyRules"`
	MaskFields    []string `json:"maskFields"`
	Trace         []Trace  `json:"trace"`
	Reasons       []Reason `json:"reasons"`
}

func (d Decision) Allowed() bool { return d.Effect == "ALLOW" }

type Engine struct{ Bundle Bundle }

var knownOps = []string{"eq", "neq", "gt", "gte", "lt", "lte", "in", "notIn", "contains", "notContains", "exists"}

// Load parses and validates a bundle; an unknown operator or effect is a startup error.
func Load(data []byte) (*Engine, error) {
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	if len(b.Rules) == 0 {
		return nil, fmt.Errorf("policy bundle has no rules")
	}
	for i := range b.Rules {
		r := &b.Rules[i]
		if r.Effect != "deny" && r.Effect != "mask" {
			return nil, fmt.Errorf("rule %s: unknown effect %q", r.ID, r.Effect)
		}
		if err := r.When.prepare(); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	return &Engine{Bundle: b}, nil
}

func (c *Condition) prepare() error {
	for _, list := range [][]Condition{c.All, c.Any} {
		for i := range list {
			if err := list[i].prepare(); err != nil {
				return err
			}
		}
	}
	if c.Not != nil {
		return c.Not.prepare()
	}
	if c.All != nil || c.Any != nil {
		return nil
	}
	if !slices.Contains(knownOps, c.Op) || c.Left == nil || (c.Op != "exists" && c.Right == nil) {
		return fmt.Errorf("malformed condition (op %q)", c.Op)
	}
	for _, o := range []*operand{c.Left, c.Right} {
		if o != nil && o.Ref == nil {
			if err := json.Unmarshal(o.Value, &o.lit); err != nil {
				return err
			}
		}
	}
	return nil
}

func resolve(o *operand, ctx map[string]any) any {
	if o == nil {
		return nil
	}
	if o.Ref == nil {
		return o.lit
	}
	var cur any = ctx
	for _, k := range strings.Split(*o.Ref, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

func (c *Condition) eval(ctx map[string]any) bool {
	switch {
	case c.All != nil:
		for i := range c.All {
			if !c.All[i].eval(ctx) {
				return false
			}
		}
		return true
	case c.Any != nil:
		for i := range c.Any {
			if c.Any[i].eval(ctx) {
				return true
			}
		}
		return false
	case c.Not != nil:
		return !c.Not.eval(ctx)
	}
	l := resolve(c.Left, ctx)
	if c.Op == "exists" {
		return l != nil
	}
	r := resolve(c.Right, ctx)
	if l == nil || r == nil {
		return false // missing attribute => false
	}
	has := func(arr []any, v any) bool {
		return slices.ContainsFunc(arr, func(x any) bool { return reflect.DeepEqual(x, v) })
	}
	switch c.Op {
	case "eq":
		return reflect.DeepEqual(l, r)
	case "neq":
		return !reflect.DeepEqual(l, r)
	case "gt", "gte", "lt", "lte":
		a, ok1 := l.(float64)
		b, ok2 := r.(float64)
		if !ok1 || !ok2 {
			return false
		}
		switch c.Op {
		case "gt":
			return a > b
		case "gte":
			return a >= b
		case "lt":
			return a < b
		}
		return a <= b
	case "in", "notIn":
		arr, ok := r.([]any)
		return ok && has(arr, l) == (c.Op == "in")
	case "contains", "notContains":
		arr, ok := l.([]any)
		return ok && has(arr, r) == (c.Op == "contains")
	}
	return false
}

func anys(s []string) []any {
	out := make([]any, len(s)) // never nil
	for i, v := range s {
		out[i] = v
	}
	return out
}

func (e *Engine) permission(role, typ, action string) (string, bool) {
	perms := slices.Clone(e.Bundle.RBAC.Base)
	perms = append(perms, e.Bundle.RBAC.Permissions[role]...)
	for _, parent := range e.Bundle.RBAC.Inherits[role] {
		perms = append(perms, e.Bundle.RBAC.Permissions[parent]...)
	}
	for _, p := range []string{typ + ":" + action, typ + ":*", "*:*"} {
		if slices.Contains(perms, p) {
			return p, true
		}
	}
	return "", false
}

// Evaluate is pure: same inputs give the same decision.
func (e *Engine) Evaluate(sub Subject, action string, res Resource, env Env, disabled []string, version int) Decision {
	typ, _ := res["type"].(string)
	resource := map[string]any{}
	for k, v := range res {
		switch n := v.(type) {
		case int:
			resource[k] = float64(n)
		default:
			resource[k] = v
		}
	}
	if _, ok := resource["sensitivityLevel"]; !ok {
		if s, ok := resource["sensitivity"].(string); ok {
			if lvl, ok := sensitivityLevels[s]; ok {
				resource["sensitivityLevel"] = lvl
			}
		}
	}
	ctx := map[string]any{
		"subject": map[string]any{
			"id": sub.ID, "name": sub.Name, "role": sub.Role, "department": sub.Department,
			"org": sub.Org, "orgType": sub.OrgType, "scope": sub.Scope,
			"warehouseIds": anys(sub.WarehouseIDs), "certifications": anys(sub.Certifications),
			"clearance": float64(sub.Clearance), "approvalLimitUSD": sub.ApprovalLimitUSD, "onCall": sub.OnCall,
		},
		"resource": resource,
		"env": map[string]any{
			"hour": float64(env.Hour), "network": env.Network, "deviceTrusted": env.DeviceTrusted,
			"mfa": env.MFA, "riskScore": float64(env.RiskScore),
		},
		"action": action,
	}
	d := Decision{PolicyVersion: version, DenyRules: []string{}, MaskFields: []string{}, Trace: []Trace{}, Reasons: []Reason{}}
	d.RBAC.Permission, d.RBAC.Granted = e.permission(sub.Role, typ, action)
	if !d.RBAC.Granted {
		d.Reasons = append(d.Reasons, Reason{Code: "rbac.no-permission", Text: Text{
			VI: fmt.Sprintf("Vai trò %s không có quyền %s:%s.", sub.Role, typ, action),
			EN: fmt.Sprintf("Role %s lacks permission %s:%s.", sub.Role, typ, action),
		}})
	}
	var masks []string
	for i := range e.Bundle.Rules {
		r := &e.Bundle.Rules[i]
		if slices.Contains(disabled, r.ID) {
			continue
		}
		applicable := (len(r.Resources) == 0 || slices.Contains(r.Resources, typ)) &&
			(len(r.Actions) == 0 || slices.Contains(r.Actions, action))
		matched := applicable && r.When.eval(ctx)
		d.Trace = append(d.Trace, Trace{r.ID, r.Effect, applicable, matched})
		if !matched {
			continue
		}
		if r.Effect == "deny" {
			d.DenyRules = append(d.DenyRules, r.ID)
			d.Reasons = append(d.Reasons, Reason{Code: r.ID, Text: r.Description})
			continue
		}
		for _, f := range r.MaskFields {
			if !slices.Contains(masks, f) {
				masks = append(masks, f)
			}
		}
	}
	d.Effect = "DENY"
	if d.RBAC.Granted && len(d.DenyRules) == 0 {
		d.Effect = "ALLOW"
		d.MaskFields = append(d.MaskFields, masks...)
	}
	return d
}
