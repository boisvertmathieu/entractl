// Package graph is a minimal, fast Microsoft Graph REST client.
package graph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TokenSource provides bearer tokens.
type TokenSource interface {
	AccessToken(ctx context.Context, force bool) (string, error)
}

// Client talks to Microsoft Graph.
type Client struct {
	HTTP      *http.Client
	BaseURL   string // e.g. https://graph.microsoft.com/v1.0
	Tokens    TokenSource
	UserAgent string
	Debug     func(format string, a ...any)
}

// Object is a decoded Graph entity.
type Object = map[string]any

// Error is a Graph API error.
type Error struct {
	Status    int
	Code      string
	Message   string
	RequestID string
}

func (e *Error) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	if e.Code != "" {
		return fmt.Sprintf("%s: %s", e.Code, msg)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, msg)
}

// IsNotFound reports whether err is a Graph 404.
func IsNotFound(err error) bool {
	var ge *Error
	return errors.As(err, &ge) && ge.Status == http.StatusNotFound
}

// IsBadRequest reports whether err is a Graph 400.
func IsBadRequest(err error) bool {
	var ge *Error
	return errors.As(err, &ge) && ge.Status == http.StatusBadRequest
}

func (c *Client) debugf(format string, a ...any) {
	if c.Debug != nil {
		c.Debug(format, a...)
	}
}

// URL builds an absolute URL for a Graph path (e.g. "/users") and query.
func (c *Client) URL(path string, q url.Values) string {
	if strings.HasPrefix(path, "https://") || strings.HasPrefix(path, "http://") {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := c.BaseURL + path
	if len(q) > 0 {
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		u += sep + encodeQuery(q)
	}
	return u
}

// encodeQuery encodes OData query parameters, keeping '$' readable.
func encodeQuery(q url.Values) string {
	return strings.ReplaceAll(q.Encode(), "%24", "$")
}

// Do performs a request with authentication, retries on throttling and a
// single token refresh on 401. It returns the response body.
func (c *Client) Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) ([]byte, error) {
	forceToken := false
	for attempt := 0; ; attempt++ {
		tok, err := c.Tokens.AccessToken(ctx, forceToken)
		if err != nil {
			return nil, err
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		start := time.Now()
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		c.debugf("%s %s -> %d (%s, %d bytes, %s)", method, rawURL, resp.StatusCode,
			time.Since(start).Round(time.Millisecond), len(data), resp.Proto)

		switch {
		case resp.StatusCode < 300:
			return data, nil
		case resp.StatusCode == http.StatusUnauthorized && !forceToken:
			forceToken = true
			continue
		case (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout) && attempt < 4:
			wait := retryAfter(resp.Header.Get("Retry-After"), attempt)
			c.debugf("throttled, retrying in %s", wait)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		return nil, parseError(resp, data)
	}
}

func retryAfter(h string, attempt int) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && s > 0 {
		if s > 30 {
			s = 30
		}
		return time.Duration(s) * time.Second
	}
	return time.Duration(1<<attempt) * time.Second
}

func parseError(resp *http.Response, data []byte) error {
	e := &Error{Status: resp.StatusCode, RequestID: resp.Header.Get("request-id")}
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &env) == nil {
		e.Code, e.Message = env.Error.Code, env.Error.Message
	}
	if e.Message == "" && e.Code == "" {
		e.Message = strings.TrimSpace(string(data))
		if len(e.Message) > 300 {
			e.Message = e.Message[:300] + "..."
		}
	}
	return e
}

func decode(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return d.Decode(v)
}

func hdr(eventual bool) map[string]string {
	if eventual {
		return map[string]string{"ConsistencyLevel": "eventual"}
	}
	return nil
}

// Get fetches a single entity.
func (c *Client) Get(ctx context.Context, path string, q url.Values, eventual bool) (Object, error) {
	data, err := c.Do(ctx, http.MethodGet, c.URL(path, q), nil, hdr(eventual))
	if err != nil {
		return nil, err
	}
	var o Object
	if err := decode(data, &o); err != nil {
		return nil, fmt.Errorf("invalid JSON from Graph: %w", err)
	}
	return o, nil
}

// GetRaw fetches a URL and returns the decoded JSON value (object or other).
func (c *Client) GetRaw(ctx context.Context, path string, q url.Values, eventual bool) (any, error) {
	data, err := c.Do(ctx, http.MethodGet, c.URL(path, q), nil, hdr(eventual))
	if err != nil {
		return nil, err
	}
	var v any
	if err := decode(data, &v); err != nil {
		return strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff")), nil
	}
	return v, nil
}

// List fetches a collection, following @odata.nextLink until limit items
// were collected (limit <= 0 means all). It reports whether more remain.
func (c *Client) List(ctx context.Context, path string, q url.Values, eventual bool, limit int) ([]Object, bool, error) {
	next := c.URL(path, q)
	var out []Object
	for next != "" {
		data, err := c.Do(ctx, http.MethodGet, next, nil, hdr(eventual))
		if err != nil {
			return nil, false, err
		}
		var page struct {
			Value []Object `json:"value"`
			Next  string   `json:"@odata.nextLink"`
		}
		if err := decode(data, &page); err != nil {
			return nil, false, fmt.Errorf("invalid JSON from Graph: %w", err)
		}
		out = append(out, page.Value...)
		next = page.Next
		if limit > 0 && len(out) >= limit {
			more := len(out) > limit || next != ""
			if len(out) > limit {
				out = out[:limit]
			}
			return out, more, nil
		}
	}
	return out, false, nil
}

// Count returns the result of a /$count request.
func (c *Client) Count(ctx context.Context, path string, q url.Values) (int64, error) {
	data, err := c.Do(ctx, http.MethodGet, c.URL(strings.TrimRight(path, "/")+"/$count", q), nil,
		map[string]string{"ConsistencyLevel": "eventual", "Accept": "text/plain"})
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unexpected $count response %q", s)
	}
	return n, nil
}

// BatchRequest is one GET inside a JSON $batch.
type BatchRequest struct {
	ID       string
	Path     string // relative to the version root, e.g. "/users?$top=5"
	Eventual bool
}

// BatchResponse is one reply of a $batch.
type BatchResponse struct {
	ID     string
	Status int
	Items  []Object
	Err    error
}

// Batch sends up to 20 GET requests in a single round trip.
func (c *Client) Batch(ctx context.Context, reqs []BatchRequest) ([]BatchResponse, error) {
	type breq struct {
		ID      string            `json:"id"`
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers,omitempty"`
	}
	payload := struct {
		Requests []breq `json:"requests"`
	}{}
	for _, r := range reqs {
		payload.Requests = append(payload.Requests, breq{ID: r.ID, Method: "GET", URL: r.Path, Headers: hdr(r.Eventual)})
	}
	body, _ := json.Marshal(payload)
	data, err := c.Do(ctx, http.MethodPost, c.URL("/$batch", nil), body, nil)
	if err != nil {
		return nil, err
	}
	var env struct {
		Responses []struct {
			ID     string          `json:"id"`
			Status int             `json:"status"`
			Body   json.RawMessage `json:"body"`
		} `json:"responses"`
	}
	if err := decode(data, &env); err != nil {
		return nil, fmt.Errorf("invalid $batch response: %w", err)
	}
	byID := map[string]BatchResponse{}
	for _, r := range env.Responses {
		br := BatchResponse{ID: r.ID, Status: r.Status}
		if r.Status >= 300 {
			fake := &http.Response{StatusCode: r.Status, Header: http.Header{}}
			br.Err = parseError(fake, r.Body)
		} else {
			var page struct {
				Value []Object `json:"value"`
			}
			if err := decode(r.Body, &page); err != nil {
				br.Err = err
			}
			br.Items = page.Value
		}
		byID[r.ID] = br
	}
	out := make([]BatchResponse, 0, len(reqs))
	for _, r := range reqs {
		br, ok := byID[r.ID]
		if !ok {
			br = BatchResponse{ID: r.ID, Err: errors.New("missing response in $batch")}
		}
		out = append(out, br)
	}
	return out, nil
}
