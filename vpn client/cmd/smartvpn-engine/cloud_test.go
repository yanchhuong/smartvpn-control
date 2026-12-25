package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/trust"
	"smartvpn/engine/internal/core/trust/trusttest"
)

// miniCloud answers the device API with fixed, adjustable answers. The
// formats of the proof and tokens are checked in internal/client/cloud's tests and
// against the real Cloud API in the lab; here the commands are under test.
type miniCloud struct {
	srv *httptest.Server

	mu         sync.Mutex
	status     string // PENDING, APPROVED, or a 401 error code such as device_revoked
	statusHits int
	afterHits  map[int]string // switch status after this many status requests
	enrolls    int
	enrollErr  string // answer enrollment with this error code
	// The key set in the enrollment answer: nil sends auth's, as Cloud does
	// since D-SVPN-019 point 4 was built; "" sends none, as an older Cloud.
	enrollKeySet *string
	roles        []string
	peers        []map[string]any
	requests     []string

	auth      *trusttest.Authority // signs the key set and configurations
	version   int64                // last configuration version issued
	address   string               // this device's tunnel address
	endpoint  *string              // as reported by the device
	configErr string               // answer GET /config with this error code (503)
	change    func(cfg map[string]any)
}

const (
	deviceID = "00000000-0000-4000-8000-000000000001"
	tenantID = "11111111-2222-4333-8444-555555555555"
)

func newMiniCloud(t *testing.T) *miniCloud {
	m := &miniCloud{status: "PENDING", roles: []string{"client"}, peers: []map[string]any{}, afterHits: map[int]string{},
		auth: trusttest.New(time.Now()), address: "100.77.1.1/32"}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serve))
	t.Cleanup(m.srv.Close)
	saved := rootKeys
	rootKeys = func() ([]ed25519.PublicKey, error) { return []ed25519.PublicKey{m.auth.RootPublic()}, nil }
	t.Cleanup(func() { rootKeys = saved })
	return m
}

func (m *miniCloud) set(f func(*miniCloud)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(m)
}

func (m *miniCloud) serve(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, r.Method+" "+r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	answer := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.URL.Path == "/api/device/v1/enroll" {
		m.enrolls++
		if m.enrollErr != "" {
			answer(map[string]int{"invalid_enrollment_code": 403, "device_already_enrolled": 409}[m.enrollErr], map[string]string{"error": m.enrollErr, "message": "no"})
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		ans := map[string]string{"deviceId": deviceID, "tenantId": tenantID, "status": "PENDING", "identityKeyId": kidOf(body["identityPublicKey"])}
		switch {
		case m.enrollKeySet == nil:
			ans["keySet"] = m.auth.KeySet()
		case *m.enrollKeySet != "":
			ans["keySet"] = *m.enrollKeySet
		}
		answer(201, ans)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		answer(401, map[string]string{"error": "unauthorized"})
		return
	}
	if r.URL.Path == "/api/device/v1/status" {
		m.statusHits++
		if s, ok := m.afterHits[m.statusHits]; ok {
			m.status = s
		}
	}
	if m.status != "PENDING" && m.status != "APPROVED" {
		answer(401, map[string]string{"error": m.status, "message": "no"})
		return
	}
	switch r.URL.Path {
	case "/api/device/v1/status":
		answer(200, map[string]string{"deviceId": deviceID, "tenantId": tenantID, "status": m.status})
	case "/api/device/v1/config":
		if m.status != "APPROVED" {
			answer(403, map[string]string{"error": "device_not_approved"})
			return
		}
		if m.configErr != "" {
			answer(503, map[string]string{"error": m.configErr, "message": "no"})
			return
		}
		m.version++
		issued := time.Now().UTC().Truncate(time.Second)
		cfg := map[string]any{"configId": fmt.Sprintf("aaaaaaaa-0000-4000-8000-%012d", m.version), "version": m.version,
			"deviceId": deviceID, "tenantId": tenantID, "name": "laptop-1", "roles": m.roles,
			"issuedAt": issued, "expiresAt": issued.Add(24 * time.Hour), "address": m.address, "peers": m.peers}
		if m.change != nil {
			m.change(cfg)
		}
		answer(200, map[string]string{"keySet": m.auth.KeySet(), "config": m.auth.SignConfig(cfg)})
	case "/api/device/v1/endpoint":
		if r.Method != http.MethodPut {
			answer(405, map[string]string{"error": "method_not_allowed"})
			return
		}
		if m.status != "APPROVED" {
			answer(403, map[string]string{"error": "device_not_approved"})
			return
		}
		var body struct {
			Endpoint *string `json:"endpoint"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			answer(400, map[string]string{"error": "bad_request"})
			return
		}
		if body.Endpoint != nil && strings.HasPrefix(*body.Endpoint, "100.77.") {
			answer(400, map[string]string{"error": "invalid_endpoint", "message": "the endpoint is inside the tenant's tunnel block"})
			return
		}
		m.endpoint = body.Endpoint
		answer(200, map[string]*string{"endpoint": body.Endpoint})
	default:
		answer(404, map[string]string{"error": "not_found"})
	}
}

func runWithInput(stdin string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runIO(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// secretsIn returns the stored private keys as text, to check they appear nowhere.
func secretsIn(t *testing.T, keys string) []string {
	t.Helper()
	var s []string
	for _, f := range []string{"wireguard.key", "identity.key"} {
		raw, err := os.ReadFile(filepath.Join(keys, f))
		if err != nil {
			t.Fatal(err)
		}
		s = append(s, strings.TrimSpace(string(raw)))
	}
	return s
}

func assertAbsent(t *testing.T, where, text string, values ...string) {
	t.Helper()
	for _, v := range values {
		if v != "" && strings.Contains(text, v) {
			t.Fatalf("%s contains a value that must never be shown (%d characters)", where, len(v))
		}
	}
}

func TestEnrollStatusAndConfig(t *testing.T) {
	m := newMiniCloud(t)
	keys := filepath.Join(t.TempDir(), "keys")
	const code = "abcd-efgh-jkmn"
	var everything strings.Builder
	runC := func(stdin string, args ...string) (int, string, string) {
		c, o, e := runWithInput(stdin, args...)
		everything.WriteString(o + e)
		return c, o, e
	}

	// The code on the command line is refused, and not repeated.
	c, o, e := runC("", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys, "ABCD-EFGH-JKMN")
	if c != exitUsage || !strings.Contains(e, "standard input") {
		t.Fatalf("code as an argument: exit %d, %q", c, e)
	}
	assertAbsent(t, "output", o+e, "ABCD-EFGH-JKMN")
	if m.enrolls != 0 {
		t.Fatal("an enrollment was sent with the code on the command line")
	}

	// A malformed code is refused before anything is sent or created.
	if c, _, e := runC("ABCD-EFGH-JKM0\n", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys); c != exitRefused || strings.Contains(e, "JKM0") {
		t.Fatalf("malformed code: exit %d, %q", c, e)
	}
	if _, err := os.Stat(keys); !os.IsNotExist(err) || m.enrolls != 0 {
		t.Fatal("a malformed code created keys or reached Cloud")
	}

	// Plain HTTP to a non-loopback address is refused.
	if c, _, _ := runC(code+"\n", "enroll", "-cloud", "http://cloud.example.com", "-name", "laptop-1", "-keys", keys); c != exitUsage {
		t.Fatalf("http to a remote address: exit %d", c)
	}

	c, o, e = runC(code+"\n", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys)
	if c != exitOK || !strings.Contains(o, "accepted the enrollment") || !strings.Contains(o, "state: waiting-for-approval") || !strings.Contains(e, "plain HTTP") {
		t.Fatalf("enroll: exit %d\nstdout %s\nstderr %s", c, o, e)
	}
	secrets := secretsIn(t, keys)
	record, err := os.ReadFile(filepath.Join(keys, "enrollment.json"))
	if err != nil || !strings.Contains(string(record), deviceID) {
		t.Fatalf("enrollment record: %s, %v", record, err)
	}
	assertMode(t, filepath.Join(keys, "enrollment.json"), 0o600)
	assertAbsent(t, "enrollment record", string(record), append(secrets, "ABCDEFGHJKMN", code)...)

	// Enrolling again is refused locally.
	if c, _, e := runC("ZZZZ-2222-YYYY\n", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys); c != exitRefused || !strings.Contains(e, "already enrolled") || m.enrolls != 1 {
		t.Fatalf("second enroll: exit %d, %q, %d requests", c, e, m.enrolls)
	}

	// Waiting for approval.
	if c, o, _ := runC("", "cloud-status", "-keys", keys); c != exitPending || !strings.Contains(o, "waiting-for-approval") {
		t.Fatalf("cloud-status while pending: exit %d, %q", c, o)
	}
	if c, _, e := runC("", "cloud-config", "-keys", keys); c != exitPending || !strings.Contains(e, "waiting-for-approval") {
		t.Fatalf("cloud-config while pending: exit %d, %q", c, e)
	}

	// Approval arrives while waiting.
	pollInterval = 5 * time.Millisecond
	t.Cleanup(func() { pollInterval = 10 * time.Second })
	m.set(func(m *miniCloud) { m.afterHits[m.statusHits+3] = "APPROVED" })
	c, o, _ = runC("", "cloud-status", "-keys", keys, "-wait", "10s")
	if c != exitOK || !strings.Contains(o, "waiting-for-approval") || !strings.Contains(o, "state: approved") {
		t.Fatalf("cloud-status -wait: exit %d, %q", c, o)
	}

	// The configuration is checked and shown, never applied.
	peer, _ := wgtypes.GeneratePrivateKey()
	m.set(func(m *miniCloud) {
		m.peers = []map[string]any{{"deviceId": "00000000-0000-4000-8000-000000000002", "name": "laptop-2", "wireguardPublicKey": peer.PublicKey().String(),
			"allowedIps": []string{"100.77.1.2/32"}, "endpoint": "192.0.2.10:51820"}}
	})
	c, o, _ = runC("", "cloud-config", "-keys", keys)
	if c != exitOK || !strings.Contains(o, "laptop-2") || !strings.Contains(o, peer.PublicKey().String()) || !strings.Contains(o, "Shown only") ||
		!strings.Contains(o, "tunnel address: 100.77.1.1/32") || !strings.Contains(o, "endpoint 192.0.2.10:51820") || !strings.Contains(o, m.auth.OnlineKID()) {
		t.Fatalf("cloud-config: exit %d, %q", c, o)
	}
	c, o, _ = runC("", "cloud-config", "-keys", keys, "-json")
	var cfg map[string]any
	if c != exitOK || json.Unmarshal([]byte(o), &cfg) != nil || cfg["applied"] != false || cfg["address"] != "100.77.1.1/32" {
		t.Fatalf("cloud-config -json: exit %d, %q", c, o)
	}

	// A role this build cannot run refuses the whole configuration.
	m.set(func(m *miniCloud) { m.roles = []string{"client", "connector"} })
	if c, _, e := runC("", "cloud-config", "-keys", keys); c != exitRefused || !strings.Contains(e, `"connector" cannot be switched on`) {
		t.Fatalf("connector role: exit %d, %q", c, e)
	}
	m.set(func(m *miniCloud) { m.roles = []string{"client"} })

	// A configuration that is not signed by a key this engine trusts is refused.
	saved := rootKeys
	rootKeys = func() ([]ed25519.PublicKey, error) {
		return []ed25519.PublicKey{trusttest.New(time.Now()).RootPublic()}, nil
	}
	if c, _, e := runC("", "cloud-config", "-keys", keys); c != exitRefused || !strings.Contains(e, "not a Smart Axus root key") {
		t.Fatalf("unknown root: exit %d, %q", c, e)
	}
	rootKeys = saved

	// Decisions that need a person.
	for code, want := range map[string]string{"device_revoked": "revoked", "device_rejected": "rejected", "tenant_suspended": "tenant-suspended", "invalid_token": "not-recognized"} {
		m.set(func(m *miniCloud) { m.status = code })
		c, o, _ := runC("", "cloud-status", "-keys", keys, "-json")
		var rep stateReport
		if c != exitRefused || json.Unmarshal([]byte(o), &rep) != nil || string(rep.State) != want || rep.DeviceID != deviceID {
			t.Errorf("%s: exit %d, %q", code, c, o)
		}
	}

	// Lost record: enrolling again restores it from Cloud without using the code.
	m.set(func(m *miniCloud) { m.status = "APPROVED"; m.enrollErr = "device_already_enrolled" })
	if err := os.Remove(filepath.Join(keys, "enrollment.json")); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := runC("", "cloud-status", "-keys", keys); c != exitError {
		t.Fatalf("cloud-status without a record: exit %d", c)
	}
	c, o, _ = runC("ZZZZ-2222-YYYY\n", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys)
	if c != exitOK || !strings.Contains(o, "restored") || !strings.Contains(o, "state: approved") {
		t.Fatalf("restoring enroll: exit %d, %q", c, o)
	}
	if after := secretsIn(t, keys); after[0] != secrets[0] || after[1] != secrets[1] {
		t.Fatal("enroll replaced an existing key")
	}

	assertAbsent(t, "command output", everything.String(), append(secrets, "ABCDEFGHJKMN", "ABCD-EFGH-JKMN", code, "ZZZZ2222YYYY", "ZZZZ-2222-YYYY")...)
}

func TestEnrollReportsCloudProblems(t *testing.T) {
	m := newMiniCloud(t)
	m.enrollErr = "invalid_enrollment_code"
	keys := filepath.Join(t.TempDir(), "keys")
	c, o, e := runWithInput("ABCD-EFGH-JKMN\n", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys)
	if c != exitRefused || !strings.Contains(e, "code-refused") {
		t.Fatalf("refused code: exit %d, %q %q", c, o, e)
	}
	if _, err := os.Stat(filepath.Join(keys, "enrollment.json")); !os.IsNotExist(err) {
		t.Fatal("a refused enrollment left a record")
	}

	url := m.srv.URL
	m.srv.Close()
	c, _, e = runWithInput("ABCD-EFGH-JKMN\n", "enroll", "-cloud", url, "-name", "laptop-1", "-keys", keys)
	if c != exitError || !strings.Contains(e, "cloud-unreachable") {
		t.Fatalf("unreachable Cloud: exit %d, %q", c, e)
	}

	if c, _, e := runWithInput("", "enroll", "-cloud", url, "-name", "laptop-1", "-keys", keys); c == exitOK || !strings.Contains(e, "no enrollment code") {
		t.Fatalf("empty input: exit %d, %q", c, e)
	}
	if c, _, _ := runWithInput("ABCD-EFGH-JKMN\n", "enroll", "-cloud", url, "-name", "bad\nname", "-keys", keys); c != exitUsage {
		t.Fatalf("bad name: exit %d", c)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %04o, want %04o", path, got, want)
	}
}

// kidOf recomputes the identity key ID from the request, as Cloud does.
func kidOf(identityB64 string) string {
	raw, _ := base64.StdEncoding.DecodeString(identityB64)
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// D-SVPN-019 point 4: the key set that comes with the enrollment answer is
// checked against the built-in root and becomes the device's first key set.
func TestEnrollChecksAndStoresTheKeySet(t *testing.T) {
	enroll := func(t *testing.T, m *miniCloud, keys string) (int, string, string) {
		return runWithInput("ABCD-EFGH-JKMN\n", "enroll", "-cloud", m.srv.URL, "-name", "laptop-1", "-keys", keys)
	}
	stored := func(keys string) string {
		b, err := os.ReadFile(filepath.Join(keys, "keyset.jws"))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	recorded := func(keys string) bool {
		_, err := os.Stat(filepath.Join(keys, "enrollment.json"))
		return err == nil
	}
	text := func(s string) *string { return &s }

	t.Run("verified and stored", func(t *testing.T) {
		m := newMiniCloud(t)
		keys := filepath.Join(t.TempDir(), "keys")
		c, o, e := enroll(t, m, keys)
		if c != exitOK || !strings.Contains(o, "key set:") || !strings.Contains(o, "version 1, verified") {
			t.Fatalf("exit %d\n%s%s", c, o, e)
		}
		if stored(keys) != m.auth.KeySet() {
			t.Fatal("the key set from the enrollment answer was not stored as sent")
		}
		assertMode(t, filepath.Join(keys, "keyset.jws"), 0o600)
		// The first configuration is checked against it as the held key set.
		m.set(func(m *miniCloud) { m.status = "APPROVED" })
		if c, o, e := runWithInput("", "cloud-config", "-keys", keys); c != exitOK {
			t.Fatalf("cloud-config after enrollment: exit %d\n%s%s", c, o, e)
		}
	})

	t.Run("an older Cloud sends none", func(t *testing.T) {
		m := newMiniCloud(t)
		m.enrollKeySet = text("")
		keys := filepath.Join(t.TempDir(), "keys")
		c, o, e := enroll(t, m, keys)
		if c != exitOK || !strings.Contains(o, "none in Cloud's answer") || stored(keys) != "" || !recorded(keys) {
			t.Fatalf("exit %d, key set stored %v\n%s%s", c, stored(keys) != "", o, e)
		}
	})

	t.Run("signed by another root", func(t *testing.T) {
		m := newMiniCloud(t)
		m.enrollKeySet = text(trusttest.New(time.Now()).KeySet())
		keys := filepath.Join(t.TempDir(), "keys")
		c, o, e := enroll(t, m, keys)
		if c != exitRefused || !strings.Contains(e, "not a Smart Axus root key built into this engine") || !strings.Contains(e, "enrollment itself is recorded") {
			t.Fatalf("exit %d\n%s%s", c, o, e)
		}
		if stored(keys) != "" || !recorded(keys) {
			t.Fatalf("key set stored %v, enrollment recorded %v", stored(keys) != "", recorded(keys))
		}
	})

	t.Run("not a key set", func(t *testing.T) {
		m := newMiniCloud(t)
		m.enrollKeySet = text("not.a.jws")
		keys := filepath.Join(t.TempDir(), "keys")
		if c, o, e := enroll(t, m, keys); c != exitRefused || stored(keys) != "" || !recorded(keys) {
			t.Fatalf("exit %d\n%s%s", c, o, e)
		}
	})

	t.Run("this build has no root", func(t *testing.T) {
		m := newMiniCloud(t)
		rootKeys = trust.Roots // a test build has no root built in
		keys := filepath.Join(t.TempDir(), "keys")
		c, o, e := enroll(t, m, keys)
		if c != exitRefused || !strings.Contains(e, "no Smart Axus root key") || stored(keys) != "" || !recorded(keys) {
			t.Fatalf("exit %d\n%s%s", c, o, e)
		}
	})

	t.Run("older than the key set already held", func(t *testing.T) {
		m := newMiniCloud(t)
		keys := filepath.Join(t.TempDir(), "keys")
		if err := os.MkdirAll(keys, 0o700); err != nil {
			t.Fatal(err)
		}
		newer := m.auth.SignKeySet(trusttest.KeySetPayload{Version: 2, IssuedAt: m.auth.NotBefore, Keys: []trusttest.Key{m.auth.Entry()}})
		if err := os.WriteFile(filepath.Join(keys, "keyset.jws"), []byte(newer+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, o, e := enroll(t, m, keys)
		if c != exitRefused || !strings.Contains(e, "older than version 2") || stored(keys) != newer {
			t.Fatalf("exit %d, held key set changed %v\n%s%s", c, stored(keys) != newer, o, e)
		}
	})
}
