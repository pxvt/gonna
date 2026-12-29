package gateway

import (
	"net/http"
	"slices"

	"gonna/internal/backendclient"
	"gonna/internal/policy"
)

const maxRows = 500

var businessTypes = []string{"shipment", "order", "inventory", "vehicle", "supplier"}

var updatable = []string{"status", "qty", "eta", "driver"}

// authorize evaluates one action. A DENY is recorded synchronously and answered with 403.
// An ALLOW is recorded in the batch queue; if evidence cannot be stored, access is refused.
func (s *Server) authorize(w http.ResponseWriter, req *request, action string, res policy.Resource) (policy.Decision, string, bool) {
	d := s.engine.Evaluate(req.sub, action, res, req.env, req.state.Disabled, req.state.Version)
	if !d.Allowed() {
		s.metrics.Denied.Add(1)
		id, err := s.record(req, action, "DENY", true)
		if err != nil {
			s.log.Error("evidence write failed", "err", err)
		}
		writeJSON(w, 403, envelope{Code: "POLICY_DENY", Error: "Denied by policy", Decision: &d, EvidenceID: id})
		return d, id, false
	}
	id, err := s.record(req, action, "ALLOW", false)
	if err != nil {
		s.log.Error("evidence write failed", "err", err)
		fail(w, 503, "FAIL_CLOSED", "Evidence cannot be written")
		return d, "", false
	}
	s.metrics.Allowed.Add(1)
	return d, id, true
}

func mask(row backendclient.Row, fields []string) backendclient.Row {
	delete(row, "_masked")
	var hit []string
	for _, f := range fields {
		if _, ok := row[f]; ok {
			row[f] = nil
			hit = append(hit, f)
		}
	}
	if hit != nil {
		row["_masked"] = hit
	}
	return row
}

func (s *Server) call(req *request) backendclient.Call {
	return backendclient.Call{Token: req.token, RequestID: req.nonce, Actor: req.sub.ID, ActorName: req.sub.Name}
}

func businessType(w http.ResponseWriter, req *request) (string, bool) {
	typ := req.PathValue("type")
	if !slices.Contains(businessTypes, typ) {
		fail(w, 404, "NOT_FOUND", "Not found")
		return "", false
	}
	return typ, true
}

// listRows applies the type-level check, then row-level ABAC and masking (spec §5.2).
func (s *Server) listRows(w http.ResponseWriter, req *request, typ, action string) {
	d, id, ok := s.authorize(w, req, action, policy.Resource{"type": typ})
	if !ok {
		return
	}
	rows, err := s.backend.List(req.Context(), s.call(req), typ)
	if err != nil {
		s.backendError(w, err)
		return
	}
	visible, hidden := []backendclient.Row{}, 0
	for _, row := range rows {
		rd := s.engine.Evaluate(req.sub, "read", policy.AttrsFromRow(typ, row), req.env, req.state.Disabled, req.state.Version)
		if !rd.Allowed() {
			hidden++
			continue
		}
		if len(visible) < maxRows {
			visible = append(visible, mask(row, rd.MaskFields))
		}
	}
	// data must be [] (not omitted) when everything is hidden
	writeJSON(w, 200, envelope{Data: visible, Hidden: hidden, Decision: &d, EvidenceID: id})
}

func (s *Server) list(w http.ResponseWriter, req *request) {
	if typ, ok := businessType(w, req); ok {
		s.listRows(w, req, typ, "list")
	}
}

func (s *Server) export(w http.ResponseWriter, req *request) {
	s.listRows(w, req, "shipment", "export")
}

// withRow loads the row and authorizes the action against its attributes.
func (s *Server) withRow(w http.ResponseWriter, req *request, typ, action string) (policy.Decision, string, bool) {
	row, err := s.backend.Get(req.Context(), s.call(req), typ, req.PathValue("id"))
	if err != nil {
		s.backendError(w, err)
		return policy.Decision{}, "", false
	}
	return s.authorize(w, req, action, policy.AttrsFromRow(typ, row))
}

func (s *Server) respondRow(w http.ResponseWriter, status int, d policy.Decision, id string, row backendclient.Row, err error) {
	if err != nil {
		s.backendError(w, err)
		return
	}
	writeJSON(w, status, envelope{Data: mask(row, d.MaskFields), Decision: &d, EvidenceID: id})
}

func (s *Server) read(w http.ResponseWriter, req *request) {
	typ, ok := businessType(w, req)
	if !ok {
		return
	}
	row, err := s.backend.Get(req.Context(), s.call(req), typ, req.PathValue("id"))
	if err != nil {
		s.backendError(w, err)
		return
	}
	if d, id, ok := s.authorize(w, req, "read", policy.AttrsFromRow(typ, row)); ok {
		s.respondRow(w, 200, d, id, row, nil)
	}
}

// validate rejects values that would slip past rules: a string "valueUSD" never compares as a number.
func validate(data backendclient.Row) string {
	for k, v := range data {
		if v == nil {
			continue
		}
		ok := true
		switch k {
		case "valueUSD", "costUSD", "contractValueUSD", "qty", "reorderPoint":
			n, isNum := v.(float64)
			ok = isNum && n >= 0
		case "hazmat":
			_, ok = v.(bool)
		case "sensitivity":
			ok = v == "public" || v == "internal" || v == "confidential"
		case "warehouseId", "partnerOrg", "status", "eta", "driver":
			x, isStr := v.(string)
			ok = isStr && x != ""
		}
		if !ok {
			return "Invalid value for " + k
		}
	}
	return ""
}

// approvalBypass: an order may only become APPROVED through /approve, where the limit and
// separation-of-duties rules run. Without this, create/PATCH would skip both.
func approvalBypass(typ string, data backendclient.Row) bool {
	return typ == "order" && data["status"] == "APPROVED"
}

func (s *Server) create(w http.ResponseWriter, req *request) {
	typ, ok := businessType(w, req)
	if !ok {
		return
	}
	var data backendclient.Row
	if !readBody(w, req.Request, &data) {
		return
	}
	if data == nil {
		data = backendclient.Row{}
	}
	for _, k := range []string{"id", "_masked", "approvedBy", "sensitivityLevel"} {
		delete(data, k)
	}
	for _, k := range []string{"sensitivity", "partnerOrg"} {
		if data[k] == nil || data[k] == "" {
			delete(data, k)
		}
	}
	data["createdBy"] = req.sub.ID
	if req.sub.OrgType == "external" {
		data["partnerOrg"] = req.sub.Org
	} else if data["partnerOrg"] == nil {
		data["partnerOrg"] = "FTES"
	}
	if data["sensitivity"] == nil {
		data["sensitivity"] = "internal"
	}
	if msg := validate(data); msg != "" {
		fail(w, 400, "BAD_REQUEST", msg)
		return
	}
	if approvalBypass(typ, data) {
		fail(w, 400, "BAD_REQUEST", "Orders are approved only through the approve action")
		return
	}
	res := policy.AttrsFromRow(typ, data)
	d, id, ok := s.authorize(w, req, "create", res)
	if !ok {
		return
	}
	row, err := s.backend.Create(req.Context(), s.call(req), typ, data)
	s.respondRow(w, 201, d, id, row, err)
}

func (s *Server) update(w http.ResponseWriter, req *request) {
	typ, ok := businessType(w, req)
	if !ok {
		return
	}
	var body backendclient.Row
	if !readBody(w, req.Request, &body) {
		return
	}
	data := backendclient.Row{}
	for _, k := range updatable {
		if v, ok := body[k]; ok {
			data[k] = v
		}
	}
	if msg := validate(data); msg != "" {
		fail(w, 400, "BAD_REQUEST", msg)
		return
	}
	if approvalBypass(typ, data) {
		fail(w, 400, "BAD_REQUEST", "Orders are approved only through the approve action")
		return
	}
	d, id, ok := s.withRow(w, req, typ, "update")
	if !ok {
		return
	}
	row, err := s.backend.Update(req.Context(), s.call(req), typ, req.PathValue("id"), data)
	s.respondRow(w, 200, d, id, row, err)
}

func (s *Server) remove(w http.ResponseWriter, req *request) {
	typ, ok := businessType(w, req)
	if !ok {
		return
	}
	d, id, ok := s.withRow(w, req, typ, "delete")
	if !ok {
		return
	}
	row, err := s.backend.Delete(req.Context(), s.call(req), typ, req.PathValue("id"))
	s.respondRow(w, 200, d, id, row, err)
}

var transitions = map[string]string{"approve": "order", "dispatch": "shipment"}

func (s *Server) transition(w http.ResponseWriter, req *request) {
	typ, ok := businessType(w, req)
	if !ok {
		return
	}
	action := req.PathValue("action")
	if transitions[action] != typ {
		fail(w, 404, "NOT_FOUND", "Not found")
		return
	}
	d, id, ok := s.withRow(w, req, typ, action)
	if !ok {
		return
	}
	row, err := s.backend.Transition(req.Context(), s.call(req), typ, req.PathValue("id"), action)
	s.respondRow(w, 200, d, id, row, err)
}
