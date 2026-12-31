package gateway

import (
	"context"
	"net/http"
	"slices"
	"time"

	"encoding/json"

	"gonna/internal/chainclient"
	"gonna/internal/policy"
)

type ruleView struct {
	policy.Rule
	Enabled bool `json:"enabled"`
}

type policyView struct {
	Version int        `json:"version"`
	Rules   []ruleView `json:"rules"`
}

func (s *Server) view(st policyState) policyView {
	v := policyView{Version: st.Version, Rules: []ruleView{}}
	for _, r := range s.engine.Bundle.Rules {
		v.Rules = append(v.Rules, ruleView{r, !slices.Contains(st.Disabled, r.ID)})
	}
	return v
}

func (s *Server) policyList(w http.ResponseWriter, req *request) {
	if d, id, ok := s.authorize(w, req, "list", policy.Resource{"type": "policy"}); ok {
		writeJSON(w, 200, envelope{Data: s.view(req.state), Decision: &d, EvidenceID: id})
	}
}

// check evaluates an admin write without recording the ALLOW: the change itself records it synchronously.
func (s *Server) check(w http.ResponseWriter, req *request, typ string) (policy.Decision, bool) {
	d := s.engine.Evaluate(req.sub, "update", policy.Resource{"type": typ}, req.env, req.state.Disabled, req.state.Version)
	if d.Allowed() {
		return d, true
	}
	s.authorize(w, req, "update", policy.Resource{"type": typ}) // records the DENY and answers 403
	return d, false
}

// lock serialises admin writes across both Hosts.
func (s *Server) lock(ctx context.Context, name string) (func(), bool) {
	for range 50 {
		ok, err := s.store.SetNX(ctx, "lock:"+name, "1", 15*time.Second)
		if err != nil {
			return nil, false
		}
		if ok {
			return func() { _ = s.store.Del(context.WithoutCancel(ctx), "lock:"+name) }, true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, false
}

func (s *Server) policyToggle(w http.ResponseWriter, req *request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if !readBody(w, req.Request, &body) {
		return
	}
	if body.Enabled == nil {
		fail(w, 400, "BAD_REQUEST", "enabled (boolean) is required")
		return
	}
	d, ok := s.check(w, req, "policy")
	if !ok {
		return
	}
	rule := req.PathValue("id")
	if !slices.ContainsFunc(s.engine.Bundle.Rules, func(r policy.Rule) bool { return r.ID == rule }) {
		fail(w, 404, "NOT_FOUND", "Unknown rule")
		return
	}
	ctx := req.Context()
	unlock, ok := s.lock(ctx, "policy")
	if !ok {
		failClosed(w)
		return
	}
	defer unlock()
	st, err := s.policyState(ctx)
	if err != nil {
		failClosed(w)
		return
	}
	disabled := slices.DeleteFunc(slices.Clone(st.Disabled), func(x string) bool { return x == rule })
	if !*body.Enabled {
		disabled = append(disabled, rule)
	}
	next := policyState{st.Version + 1, disabled}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.chain.PublishPolicy(cctx, chainclient.Policy{Version: next.Version, BundleHash: s.bundleHash(disabled), Disabled: disabled}); err != nil {
		failClosed(w)
		return
	}
	raw, _ := json.Marshal(next)
	if err := s.store.Set(ctx, "policy:state", string(raw), 0); err != nil {
		failClosed(w)
		return
	}
	req.state = next
	id, err := s.record(req, "UPDATE", "ALLOW", true)
	if err != nil {
		s.log.Error("policy changed but evidence write failed", "err", err)
		fail(w, 503, "FAIL_CLOSED", "Policy changed but evidence could not be written")
		return
	}
	d.PolicyVersion = next.Version
	s.metrics.Allowed.Add(1)
	writeJSON(w, 200, envelope{Data: s.view(next), Decision: &d, EvidenceID: id})
}

type userView struct {
	policy.Subject
	Revoked bool `json:"revoked"`
}

func (s *Server) userViews(ctx context.Context) ([]userView, error) {
	out := make([]userView, 0, len(s.users))
	for _, u := range s.users {
		revoked, _, err := s.revocation(ctx, u.ID, false)
		if err != nil {
			return nil, err
		}
		out = append(out, userView{u, revoked})
	}
	return out, nil
}

func (s *Server) userList(w http.ResponseWriter, req *request) {
	d, id, ok := s.authorize(w, req, "list", policy.Resource{"type": "user"})
	if !ok {
		return
	}
	users, err := s.userViews(req.Context())
	if err != nil {
		failClosed(w)
		return
	}
	writeJSON(w, 200, envelope{Data: users, Decision: &d, EvidenceID: id})
}

func (s *Server) userPatch(w http.ResponseWriter, req *request) {
	var body struct {
		Revoked *bool `json:"revoked"`
	}
	if !readBody(w, req.Request, &body) {
		return
	}
	if body.Revoked == nil {
		fail(w, 400, "BAD_REQUEST", "revoked (boolean) is required")
		return
	}
	d, ok := s.check(w, req, "user")
	if !ok {
		return
	}
	target := req.PathValue("id")
	if _, ok := s.user(target); !ok {
		fail(w, 404, "NOT_FOUND", "Unknown user")
		return
	}
	ctx := req.Context()
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.chain.SetRevoked(cctx, target, *body.Revoked); err != nil {
		failClosed(w)
		return
	}
	var err error
	if *body.Revoked {
		if err = s.store.Set(ctx, "revoked:"+target, "1", 0); err == nil {
			_, err = s.store.Incr(ctx, "revgen:"+target) // kills every existing session of the target
		}
	} else {
		if err = s.store.Del(ctx, "revoked:"+target); err == nil {
			_, err = s.store.Incr(ctx, "revgen:"+target) // drops cached "revoked" on both Hosts
		}
	}
	if err != nil {
		failClosed(w)
		return
	}
	s.mu.Lock()
	delete(s.revCache, target)
	s.mu.Unlock()
	id, err := s.record(req, "UPDATE", "ALLOW", true)
	if err != nil {
		fail(w, 503, "FAIL_CLOSED", "Identity changed but evidence could not be written")
		return
	}
	s.metrics.Allowed.Add(1)
	users, err := s.userViews(ctx)
	if err != nil {
		failClosed(w)
		return
	}
	writeJSON(w, 200, envelope{Data: users, Decision: &d, EvidenceID: id})
}

func (s *Server) evidenceList(w http.ResponseWriter, req *request) {
	d, id, ok := s.authorize(w, req, "list", policy.Resource{"type": "evidence"})
	if !ok {
		return
	}
	writeJSON(w, 200, envelope{Data: map[string]any{"records": s.ledger.Recent(maxRows), "batches": []any{}, "blocks": []any{}},
		Decision: &d, EvidenceID: id})
}

func (s *Server) evidenceVerify(w http.ResponseWriter, req *request) {
	d, id, ok := s.authorize(w, req, "read", policy.Resource{"type": "evidence"})
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	defer cancel()
	checked, issues, err := s.ledger.Verify(ctx)
	if err != nil {
		failClosed(w)
		return
	}
	writeJSON(w, 200, envelope{Data: map[string]any{"ok": len(issues) == 0, "checked": checked, "issues": issues},
		Decision: &d, EvidenceID: id})
}

// monitor only reads in-memory counters (never the chain or Back-end).
func (s *Server) monitor(w http.ResponseWriter, req *request) {
	d, id, ok := s.authorize(w, req, "read", policy.Resource{"type": "monitor"})
	if !ok {
		return
	}
	depth, lag := s.ledger.Queue()
	m := s.metrics
	writeJSON(w, 200, envelope{Data: map[string]any{
		"requests": m.Requests.Load(), "allowed": m.Allowed.Load(), "denied": m.Denied.Load(),
		"sessions": m.Sessions(), "queueDepth": depth, "chainLagMs": lag.Milliseconds(),
		"breaker": s.backend.State(), "chainUp": m.ChainUp.Load(), "p95": int(m.P95()),
		"rateLimited": m.RateLimited.Load(), "shed": m.Shed.Load(), "chainMode": s.opt.ChainMode,
	}, Decision: &d, EvidenceID: id})
}
