package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"gonna/internal/authn"
	"gonna/internal/evidence"
	"gonna/internal/policy"
	"gonna/internal/token"
)

type loginRequest struct {
	UserID    string         `json:"userId"`
	Nonce     string         `json:"nonce"`
	TS        json.Number    `json:"ts"`
	FP        string         `json:"fp"`
	Signature string         `json:"signature"`
	Posture   *authn.Posture `json:"posture"`
}

type step struct {
	ID     string `json:"id"`
	OK     *bool  `json:"ok"`
	Detail string `json:"detail"`
}

type steps []step

func newSteps() steps {
	return steps{{ID: "precheck"}, {ID: "chain"}, {ID: "policy"}, {ID: "evidence"}, {ID: "token"}}
}

func (st steps) set(id string, ok bool, detail string) {
	for i := range st {
		if st[i].ID == id {
			st[i].OK, st[i].Detail = &ok, detail
		}
	}
}

type loginError struct {
	envelope
	Steps steps `json:"steps"`
}

type sessionView struct {
	Token     string         `json:"token"`
	ExpiresAt int64          `json:"expiresAt"`
	Subject   policy.Subject `json:"subject"`
	RiskScore int            `json:"riskScore"`
}

type loginResponse struct {
	Session    sessionView     `json:"session"`
	Decision   policy.Decision `json:"decision"`
	Steps      steps           `json:"steps"`
	EvidenceID string          `json:"evidenceId"`
	ServerTime int64           `json:"serverTime"`
}

func random128() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := newSteps()
	var in loginRequest
	if !readBody(w, r, &in) {
		return
	}
	if in.UserID == "" || len(in.UserID) > 64 || !nonceRe.MatchString(in.Nonce) || in.FP == "" || len(in.FP) > 128 || in.Posture == nil {
		fail(w, 400, "BAD_REQUEST", "Missing or malformed login fields")
		return
	}
	deny := func(status int, code, msg string, d *policy.Decision, evidenceID string) {
		s.metrics.Denied.Add(1)
		writeJSON(w, status, loginError{envelope{Code: code, Error: msg, Decision: d, EvidenceID: evidenceID}, st})
	}
	closed := func() {
		st.set("chain", false, "unreachable")
		deny(503, "FAIL_CLOSED", "A required trust service is unreachable, access denied (fail-closed)", nil, "")
	}

	ok, err := s.store.Take(ctx, "rl:login:"+in.UserID, s.opt.LoginBurst, s.opt.LoginRate)
	if err != nil {
		closed()
		return
	}
	if !ok {
		s.metrics.RateLimited.Add(1)
		st.set("precheck", false, "rate limited")
		deny(429, "RATE_LIMITED", "Too many requests", nil, "")
		return
	}
	state, err := s.policyState(ctx)
	if err != nil {
		closed()
		return
	}
	record := func(decision string) (string, error) {
		return s.ledger.Record(ctx, evidence.Event{UserID: in.UserID, Fingerprint: in.FP, Resource: "/api/session",
			Action: "CREATE", Decision: decision, Nonce: in.Nonce, PolicyVersion: state.Version}, true)
	}
	// denied records synchronously, then answers.
	denied := func(status int, code, msg string, d *policy.Decision) {
		id, err := record("DENY")
		if err != nil {
			s.log.Error("evidence write failed", "err", err)
			st.set("evidence", false, "write failed")
		} else {
			st.set("evidence", true, id[:8])
		}
		deny(status, code, msg, d, id)
	}

	code, err := s.checkFreshness(ctx, in.Nonce, in.TS.String())
	if err != nil {
		closed()
		return
	}
	if code != "" {
		st.set("precheck", false, code)
		denied(401, code, freshnessText[code], nil)
		return
	}
	st.set("precheck", true, "rate limit, nonce and timestamp ok")

	// Login always asks the chain: no cache for new access.
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	identity, err := s.chain.Identity(cctx, in.UserID)
	s.metrics.ChainUp.Store(err == nil)
	if err != nil {
		closed()
		return
	}
	sub, known := s.user(in.UserID)
	rejectIdentity := func(code, msg string) {
		st.set("chain", false, code)
		denied(401, code, msg, nil)
	}
	if !identity.Exists || !known {
		rejectIdentity("UNKNOWN_IDENTITY", "Identity rejected")
		return
	}
	pub, err := authn.ParsePublicKey(identity.PubKey)
	msg := strings.Join([]string{in.UserID, in.Nonce, in.TS.String(), in.FP}, "|")
	if err != nil || identity.Alg != 1 || !authn.VerifyRaw(pub, []byte(msg), in.Signature) {
		rejectIdentity("BAD_SIGNATURE", "Signature verification failed")
		return
	}
	revoked, gen, err := s.revocation(ctx, sub.ID, true)
	if err != nil {
		closed()
		return
	}
	if revoked {
		rejectIdentity("IDENTITY_REVOKED", "Identity revoked")
		return
	}
	detail := "identity verified, not revoked"
	if s.opt.ChainMode == "off" {
		detail = "registry file, not revoked (no blockchain)"
	}
	st.set("chain", true, detail)

	env := in.Posture.Env(s.now().In(s.opt.Location).Hour(), s.opt.AllowHourOverride)
	d := s.engine.Evaluate(sub, "create", policy.Resource{"type": "session"}, env, state.Disabled, state.Version)
	st.set("policy", d.Allowed(), "policy_version "+jsonInt(state.Version))
	if !d.Allowed() {
		denied(403, "POLICY_DENY", "Denied by policy", &d)
		return
	}
	evidenceID, err := record("ALLOW")
	if err != nil {
		s.log.Error("evidence write failed", "err", err)
		st.set("evidence", false, "write failed")
		deny(503, "FAIL_CLOSED", "Evidence cannot be written", nil, "")
		return
	}
	st.set("evidence", true, evidenceID[:8])

	now := s.now()
	sid := random128()
	sess := session{UserID: sub.ID, FPH: hashHex(in.FP), ExpiresAt: now.Add(s.opt.TokenTTL).UnixMilli(), Issued: now.Unix(), Gen: gen}
	tok, err := s.signer.Issue(token.Claims{Sub: sub.ID, Sid: sid, Jti: random128(), Iat: now.Unix(),
		Exp: now.Add(s.opt.SessionMax).Unix(), Cnf: token.Confirmation{FPH: sess.FPH},
		Role: sub.Role, Org: sub.Org, Risk: env.RiskScore})
	if err == nil {
		err = s.saveSession(ctx, sid, sess)
	}
	if err != nil {
		st.set("token", false, "issue failed")
		deny(503, "FAIL_CLOSED", "Session cannot be created", nil, evidenceID)
		return
	}
	st.set("token", true, "TTL "+s.opt.TokenTTL.String())
	s.metrics.Allowed.Add(1)
	writeJSON(w, 200, loginResponse{Session: sessionView{tok, sess.ExpiresAt, sub, env.RiskScore},
		Decision: d, Steps: st, EvidenceID: evidenceID, ServerTime: now.UnixMilli()})
}

func jsonInt(n int) string { b, _ := json.Marshal(n); return string(b) }

// saveSession keeps the entry until the absolute cap so expiry can be reported as TOKEN_EXPIRED.
func (s *Server) saveSession(ctx context.Context, sid string, sess session) error {
	ttl := time.Unix(sess.Issued, 0).Add(s.opt.SessionMax).Sub(s.now()) + time.Minute
	b, _ := json.Marshal(sess)
	if err := s.store.Set(ctx, "session:"+sid, string(b), ttl); err != nil {
		return err
	}
	s.metrics.Session(sid, time.UnixMilli(sess.ExpiresAt))
	return nil
}

func (s *Server) renew(w http.ResponseWriter, req *request) {
	ctx := req.Context()
	revoked, _, err := s.revocation(ctx, req.sub.ID, true)
	if err != nil {
		failClosed(w)
		return
	}
	if revoked {
		s.endSession(ctx, req.sid)
		s.reject(w, req, 403, "IDENTITY_REVOKED", "Identity revoked")
		return
	}
	d, id, ok := s.authorize(w, req, "create", policy.Resource{"type": "session"})
	if !ok {
		return
	}
	limit := time.Unix(req.sess.Issued, 0).Add(s.opt.SessionMax)
	exp := s.now().Add(s.opt.TokenTTL)
	if exp.After(limit) {
		exp = limit
	}
	req.sess.ExpiresAt = exp.UnixMilli()
	if err := s.saveSession(ctx, req.sid, req.sess); err != nil {
		failClosed(w)
		return
	}
	writeJSON(w, 200, envelope{Data: map[string]int64{"expiresAt": req.sess.ExpiresAt}, Decision: &d, EvidenceID: id})
}

func (s *Server) logout(w http.ResponseWriter, req *request) {
	s.endSession(req.Context(), req.sid)
	id, err := s.record(req, "LOGOUT", "ALLOW", true)
	if err != nil {
		s.log.Error("evidence write failed", "err", err)
	}
	writeJSON(w, 200, envelope{EvidenceID: id})
}
