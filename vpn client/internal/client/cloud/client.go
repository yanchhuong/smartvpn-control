// Package cloud is the Go Engine's client for Smart Axus Cloud's device API
// (/api/device/v1): enrollment with a one-time code and a signed proof, then
// requests signed per call with the device's identity key, to learn whether
// the device is approved and to fetch its configuration.
//
// The contract is in docs/design/cloud-api-slice-3.md (sections 5 and 6) and
// D-SVPN-016. The client never sends a private key: the request types have no
// field for one, and signing goes through the Signer interface, so the
// identity key could later live in OS key storage that never exports it.
package cloud

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Signer holds the device's identity private key and signs with it.
// secret.IdentityKey implements it.
type Signer interface {
	PublicKey() ed25519.PublicKey
	Sign(message []byte) ([]byte, error)
}

// Client calls one Smart Axus Cloud.
type Client struct {
	BaseURL *url.URL // from ParseBaseURL
	Signer  Signer
	HTTP    *http.Client     // nil: NewHTTPClient()
	Now     func() time.Time // nil: time.Now
}

const (
	apiPrefix    = "/api/device/v1/"
	maxBodyBytes = 1 << 20
	userAgent    = "smartvpn-engine"
)

// NewHTTPClient returns the HTTP client the engine uses for Cloud: TLS 1.2 or
// later with the system's trusted certificates, a time limit, and no
// redirects (a redirected enrollment would resend the code elsewhere).
func NewHTTPClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: t, Timeout: 30 * time.Second}
}

var basePath = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*/?$`)

// ParseBaseURL checks the address of Smart Axus Cloud. It must use HTTPS.
// Plain HTTP is accepted only to this machine's own loopback address, for
// development against a local Cloud; it reports that case with insecure.
func ParseBaseURL(raw string) (u *url.URL, insecure bool, err error) {
	u, err = url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, false, fmt.Errorf("the Cloud address %q is not a valid URL such as https://cloud.example.com", raw)
	}
	switch {
	case u.User != nil:
		return nil, false, errors.New("the Cloud address must not contain a user name or password")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, false, errors.New("the Cloud address must not have a query (?) or fragment (#)")
	case !basePath.MatchString(u.EscapedPath()) || slices.Contains(strings.Split(u.Path, "/"), "..") || slices.Contains(strings.Split(u.Path, "/"), "."):
		return nil, false, errors.New("the Cloud address has an unusual path; give only the address, such as https://cloud.example.com")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, false, errors.New("the Cloud address must use https://; plain http is allowed only to this machine (127.0.0.1, ::1 or localhost) for development")
		}
		insecure = true
	default:
		return nil, false, fmt.Errorf("the Cloud address must start with https:// (got %q)", u.Scheme)
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	return u, insecure, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// APIError is an answer from Cloud other than success: {error, message}.
type APIError struct {
	HTTPStatus int
	Code       string        // stable error code, such as "device_revoked"; empty if the body had none
	Message    string        // for people; already cleaned of control characters
	RetryAfter time.Duration // from a 429 answer's Retry-After header
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Smart Axus Cloud answered %d", e.HTTPStatus)
	if e.Code != "" {
		fmt.Fprintf(&b, " %s", e.Code)
	}
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	return b.String()
}

// UnreachableError means no answer came from Cloud: no network, a name that
// does not resolve, a refused connection, a time-out, or a TLS certificate
// that is not trusted.
type UnreachableError struct{ Err error }

func (e *UnreachableError) Error() string { return "cannot reach Smart Axus Cloud: " + e.Err.Error() }
func (e *UnreachableError) Unwrap() error { return e.Err }

// ProtocolError means Cloud answered, but not with what the contract says.
type ProtocolError struct{ Problem string }

func (e *ProtocolError) Error() string {
	return "unexpected answer from Smart Axus Cloud: " + e.Problem
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// endpoint returns the URL of a device API call and its path, which signed
// requests include in their token (htu).
func (c *Client) endpoint(name string) (*url.URL, string) {
	u := *c.BaseURL
	u.Path = c.BaseURL.Path + apiPrefix + name
	u.RawPath = ""
	return &u, u.Path
}

// call sends one request. A non-nil body is sent as JSON. With signed, the
// request carries a token made for this method and path only. On success
// (want) the answer is decoded into out.
func (c *Client) call(ctx context.Context, method, name string, body any, signed bool, want int, out any) error {
	if c.BaseURL == nil {
		return errors.New("cloud: no Cloud address")
	}
	u, path := c.endpoint(name)
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("cloud: encode request: %w", err)
		}
		defer clear(data)
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return fmt.Errorf("cloud: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if signed {
		token, err := c.deviceToken(method, path)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}

	hc := NewHTTPClient()
	if c.HTTP != nil {
		copied := *c.HTTP
		hc = &copied
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &UnreachableError{Err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return &UnreachableError{Err: err}
	}
	if len(data) > maxBodyBytes {
		return &ProtocolError{Problem: fmt.Sprintf("the answer is larger than %d bytes", maxBodyBytes)}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &ProtocolError{Problem: fmt.Sprintf("a redirect (%d) to %q; the engine does not follow redirects, check the Cloud address", resp.StatusCode, clean(resp.Header.Get("Location")))}
	}
	if resp.StatusCode != want {
		return apiError(resp, data)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(out); err != nil {
		return &ProtocolError{Problem: "the answer is not the expected JSON"}
	}
	return nil
}

func apiError(resp *http.Response, data []byte) *APIError {
	e := &APIError{HTTPStatus: resp.StatusCode}
	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &body) == nil {
		e.Code = clean(body.Error)
		e.Message = clean(body.Message)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
			e.RetryAfter = time.Duration(min(s, 24*3600)) * time.Second
		}
	}
	return e
}

// clean makes text from the network safe to print: no control characters
// (which could move the cursor or fake output lines), at most 200 characters.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}
