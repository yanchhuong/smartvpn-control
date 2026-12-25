package cloud

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"smartvpn/engine/internal/core/trust/trusttest"
)

// fakeCloud checks requests the way docs/design/cloud-api-slice-3.md §5–6
// describes, with its own code: it does not call the client's helpers, so a
// mistake in the client is not repeated here.
type fakeCloud struct {
	t   *testing.T
	srv *httptest.Server

	auth *trusttest.Authority // signs key sets and configurations

	mu       sync.Mutex
	now      time.Time
	version  int64           // last configuration version issued (a sequence, as in Cloud)
	codes    map[string]bool // normalized code -> still usable
	devices  map[string]*fakeDevice
	jtis     map[string]bool
	bodies   [][]byte // raw enrollment bodies
	requests []string // "METHOD path"
	answer   func(w http.ResponseWriter, r *http.Request) bool
}

type fakeDevice struct {
	id, tenant, status string
	identity           ed25519.PublicKey
	wireguard          string
	address            string // tunnel address, given on approval
	endpoint           *string
	peers              []Peer
	roles              []string
}

func newFakeCloud(t *testing.T) *fakeCloud {
	now := time.Now()
	f := &fakeCloud{t: t, now: now, auth: trusttest.New(now), codes: map[string]bool{}, devices: map[string]*fakeDevice{}, jtis: map[string]bool{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCloud) client(signer Signer) *Client {
	u, _, err := ParseBaseURL(f.srv.URL)
	if err != nil {
		f.t.Fatal(err)
	}
	return &Client{BaseURL: u, Signer: signer, HTTP: f.srv.Client()}
}

func (f *fakeCloud) device(kid string) *fakeDevice {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.devices[kid]
}

func writeErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":%q,"message":"refused: %s"}`, code, code)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeCloud) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	answer := f.answer
	f.mu.Unlock()
	if answer != nil && answer(w, r) {
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/device/v1/enroll":
		f.enroll(w, r)
	case r.Method == http.MethodGet && (r.URL.Path == "/api/device/v1/status" || r.URL.Path == "/api/device/v1/config"):
		d, code := f.authenticate(r)
		if d == nil {
			writeErr(w, 401, code)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/status") {
			writeJSON(w, 200, map[string]string{"deviceId": d.id, "tenantId": d.tenant, "status": d.status})
			return
		}
		if d.status != "APPROVED" {
			writeErr(w, 403, "device_not_approved")
			return
		}
		roles := d.roles
		if roles == nil {
			roles = []string{"client"}
		}
		peers := d.peers
		if peers == nil {
			peers = []Peer{}
		}
		f.mu.Lock()
		f.version++
		version := f.version
		f.mu.Unlock()
		issued := f.now.UTC().Truncate(time.Second)
		cfg := map[string]any{"configId": fmt.Sprintf("aaaaaaaa-0000-4000-8000-%012d", version), "version": version,
			"deviceId": d.id, "tenantId": d.tenant, "name": "laptop-1", "roles": roles,
			"issuedAt": issued, "expiresAt": issued.Add(24 * time.Hour), "address": d.address, "peers": peers}
		writeJSON(w, 200, map[string]string{"keySet": f.auth.KeySet(), "config": f.auth.SignConfig(cfg)})
	case r.Method == http.MethodPut && r.URL.Path == "/api/device/v1/endpoint":
		d, code := f.authenticate(r)
		if d == nil {
			writeErr(w, 401, code)
			return
		}
		if d.status != "APPROVED" {
			writeErr(w, 403, "device_not_approved")
			return
		}
		var body struct {
			Endpoint *string `json:"endpoint"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeErr(w, 400, "bad_request")
			return
		}
		if body.Endpoint != nil {
			if ap, err := netip.ParseAddrPort(*body.Endpoint); err != nil || ap.Addr().IsLoopback() || ap.Addr().IsUnspecified() {
				writeErr(w, 400, "invalid_endpoint")
				return
			}
		}
		d.endpoint = body.Endpoint
		writeJSON(w, 200, map[string]*string{"endpoint": body.Endpoint})
	default:
		writeErr(w, 404, "not_found")
	}
}

func (f *fakeCloud) enroll(w http.ResponseWriter, r *http.Request) {
	var raw bytes.Buffer
	_, _ = raw.ReadFrom(r.Body)
	f.mu.Lock()
	f.bodies = append(f.bodies, raw.Bytes())
	f.mu.Unlock()

	var body struct {
		Code, DeviceName, IdentityPublicKey, WireguardPublicKey, Timestamp, Proof string
	}
	dec := json.NewDecoder(bytes.NewReader(raw.Bytes()))
	dec.DisallowUnknownFields() // as Cloud does
	if err := dec.Decode(&body); err != nil {
		writeErr(w, 400, "bad_request")
		return
	}
	id, err := base64.StdEncoding.DecodeString(body.IdentityPublicKey)
	if err != nil || len(id) != 32 {
		writeErr(w, 400, "bad_request")
		return
	}
	sentAt, err := time.Parse(time.RFC3339, body.Timestamp)
	if err != nil {
		writeErr(w, 400, "bad_request")
		return
	}
	if d := f.now.Sub(sentAt); d > 10*time.Minute || d < -10*time.Minute {
		writeErr(w, 400, "timestamp_out_of_range")
		return
	}
	sig, err := base64.URLEncoding.WithPadding(base64.NoPadding).DecodeString(body.Proof)
	msg := "smartvpn-device-enroll-v1\n" + body.Code + "\n" + body.IdentityPublicKey + "\n" + body.WireguardPublicKey + "\n" + body.DeviceName + "\n" + body.Timestamp
	if err != nil || !ed25519.Verify(id, []byte(msg), sig) {
		writeErr(w, 400, "invalid_proof")
		return
	}
	sum := sha256.Sum256(id)
	kid := base64.RawURLEncoding.EncodeToString(sum[:])
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.codes[body.Code] {
		writeErr(w, 403, "invalid_enrollment_code")
		return
	}
	if f.devices[kid] != nil {
		writeErr(w, 409, "device_already_enrolled")
		return
	}
	f.codes[body.Code] = false
	n := len(f.devices) + 1
	d := &fakeDevice{id: fmt.Sprintf("00000000-0000-4000-8000-%012d", n), tenant: "11111111-2222-4333-8444-555555555555",
		status: "PENDING", identity: id, wireguard: body.WireguardPublicKey, address: fmt.Sprintf("100.77.1.%d/32", n)}
	f.devices[kid] = d
	writeJSON(w, 201, map[string]string{"deviceId": d.id, "tenantId": d.tenant, "status": "PENDING", "identityKeyId": kid})
}

// authenticate checks a device token as DeviceTokenVerifier does.
func (f *fakeCloud) authenticate(r *http.Request) (*fakeDevice, string) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil, "unauthorized"
	}
	parts := strings.Split(strings.TrimPrefix(h, "Bearer "), ".")
	if len(parts) != 3 {
		return nil, "invalid_token"
	}
	dec := base64.RawURLEncoding
	hb, err1 := dec.DecodeString(parts[0])
	cb, err2 := dec.DecodeString(parts[1])
	sig, err3 := dec.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, "invalid_token"
	}
	var header map[string]any
	var claims map[string]any
	if json.Unmarshal(hb, &header) != nil || json.Unmarshal(cb, &claims) != nil {
		return nil, "invalid_token"
	}
	kid, _ := header["kid"].(string)
	if header["alg"] != "EdDSA" || header["typ"] != "svpn-device+jwt" || len(kid) != 43 || len(header) != 3 {
		return nil, "invalid_token"
	}
	d := f.device(kid)
	if d == nil || !ed25519.Verify(d.identity, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, "invalid_token"
	}
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	jti, _ := claims["jti"].(string)
	now := float64(f.now.Unix())
	if claims["sub"] != kid || claims["aud"] != "smartvpn-device-api" || claims["htm"] != r.Method || claims["htu"] != r.URL.Path ||
		jti == "" || len(jti) > 64 || exp <= iat || exp-iat > 300 || iat > now+120 {
		return nil, "invalid_token"
	}
	if exp <= now-120 {
		return nil, "token_expired"
	}
	switch d.status {
	case "REVOKED":
		return nil, "device_revoked"
	case "REJECTED":
		return nil, "device_rejected"
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.jtis[kid+jti] {
		return nil, "token_replayed"
	}
	f.jtis[kid+jti] = true
	return d, ""
}
