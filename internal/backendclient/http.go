package backendclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// HTTP talks to the Back-end over the REST contract in docs/BACKEND-API.md.
type HTTP struct {
	base, key string
	client    *http.Client
}

func NewHTTP(base, apiKey string, allowPlain bool) (*HTTP, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(allowPlain && u.Scheme == "http")) {
		return nil, fmt.Errorf("BACKEND_URL must be an https URL, got %q", base)
	}
	if apiKey == "" {
		return nil, errors.New("BACKEND_API_KEY is required")
	}
	return &HTTP{base: strings.TrimRight(base, "/"), key: apiKey, client: &http.Client{
		// never follow redirects: they would carry the credentials elsewhere
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (h *HTTP) do(ctx context.Context, c Call, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Host-Key", h.key)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
		req.Header.Set("X-Request-Id", c.RequestID)
		req.Header.Set("X-Actor-Name", url.PathEscape(c.ActorName))
	}
	res, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound && c.Token != "" {
		return ErrNotFound
	}
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("back-end %s %s: status %d", method, path, res.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(out)
}

func item(typ, id string) string { return "/v1/" + url.PathEscape(typ) + "/" + url.PathEscape(id) }

func (h *HTTP) row(ctx context.Context, c Call, method, path string, in any) (Row, error) {
	var r Row
	if err := h.do(ctx, c, method, path, in, &r); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("back-end returned no row")
	}
	return r, nil
}

func (h *HTTP) List(ctx context.Context, c Call, typ string) ([]Row, error) {
	var out struct{ Rows []Row }
	if err := h.do(ctx, c, "GET", "/v1/"+url.PathEscape(typ), nil, &out); err != nil {
		// a missing collection is a misconfigured BACKEND_URL, not an absent row
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("back-end has no collection %q", typ)
		}
		return nil, err
	}
	return out.Rows, nil
}
func (h *HTTP) Get(ctx context.Context, c Call, typ, id string) (Row, error) {
	return h.row(ctx, c, "GET", item(typ, id), nil)
}
func (h *HTTP) Create(ctx context.Context, c Call, typ string, d Row) (Row, error) {
	return h.row(ctx, c, "POST", "/v1/"+url.PathEscape(typ), d)
}
func (h *HTTP) Update(ctx context.Context, c Call, typ, id string, d Row) (Row, error) {
	return h.row(ctx, c, "PATCH", item(typ, id), d)
}
func (h *HTTP) Delete(ctx context.Context, c Call, typ, id string) (Row, error) {
	return h.row(ctx, c, "DELETE", item(typ, id), nil)
}
func (h *HTTP) Transition(ctx context.Context, c Call, typ, id, action string) (Row, error) {
	return h.row(ctx, c, "POST", item(typ, id)+"/"+url.PathEscape(action), nil)
}
func (h *HTTP) Health(ctx context.Context) error {
	return h.do(ctx, Call{}, "GET", "/healthz", nil, nil)
}
