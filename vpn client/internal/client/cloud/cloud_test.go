package cloud

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"smartvpn/engine/internal/core/secret"
)

const testCode = "ABCD-EFGH-JKMN"

func newIdentity(t *testing.T) secret.IdentityKey {
	t.Helper()
	k, _ := newIdentityWithSeed(t)
	return k
}

// newIdentityWithSeed also returns the stored seed (base64), so tests can
// check that it appears nowhere.
func newIdentityWithSeed(t *testing.T) (secret.IdentityKey, string) {
	t.Helper()
	store := secret.FileStore{Dir: filepath.Join(t.TempDir(), "keys")}
	k, err := store.CreateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Wipe)
	raw, err := os.ReadFile(filepath.Join(store.Dir, "identity.key"))
	if err != nil {
		t.Fatal(err)
	}
	return k, strings.TrimSpace(string(raw))
}

func newWireGuard(t *testing.T) secret.PrivateKey {
	t.Helper()
	k, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Wipe)
	return k
}

// enrolled sets up a fake Cloud with one enrolled device.
func enrolled(t *testing.T) (*fakeCloud, *Client, Enrollment, secret.PrivateKey) {
	t.Helper()
	f := newFakeCloud(t)
	f.codes["ABCDEFGHJKMN"] = true
	id, wg := newIdentity(t), newWireGuard(t)
	c := f.client(id)
	got, err := c.Enroll(context.Background(), testCode, "laptop-1", wg.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	e := Enrollment{CloudURL: c.BaseURL.String(), DeviceID: got.DeviceID, TenantID: got.TenantID, DeviceName: "laptop-1", IdentityKeyID: got.IdentityKeyID}
	return f, c, e, wg
}

func TestEnrollSendsOnlyPublicKeysAndAProofCloudAccepts(t *testing.T) {
	f := newFakeCloud(t)
	f.codes["ABCDEFGHJKMN"] = true
	id, seed := newIdentityWithSeed(t)
	wg := newWireGuard(t)
	c := f.client(id)

	got, err := c.Enroll(context.Background(), "abcd-efgh-jkmn", "laptop-1", wg.PublicKey())
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if got.Status != StatusPending || got.IdentityKeyID != KeyID(id.PublicKey()) {
		t.Fatalf("Enroll = %+v", got)
	}
	if len(f.bodies) != 1 {
		t.Fatalf("%d enrollment requests sent", len(f.bodies))
	}
	var fields map[string]string
	if err := json.Unmarshal(f.bodies[0], &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"code", "deviceName", "identityPublicKey", "wireguardPublicKey", "timestamp", "proof"}
	if len(fields) != len(want) {
		t.Fatalf("request fields = %v, want exactly %v", fields, want)
	}
	if fields["code"] != "ABCDEFGHJKMN" || fields["wireguardPublicKey"] != wg.PublicKey().String() ||
		fields["identityPublicKey"] != base64.StdEncoding.EncodeToString(id.PublicKey()) {
		t.Fatalf("request fields = %v", fields)
	}
	// No form of either private key is in the request.
	assertNoPrivateKeys(t, "enrollment request", string(f.bodies[0]), seed, wg)

	// The code works once.
	id2, wg2 := newIdentity(t), newWireGuard(t)
	_, err = f.client(id2).Enroll(context.Background(), testCode, "laptop-2", wg2.PublicKey())
	if st, _ := Classify(DeviceStatus{}, err); st != StateCodeRefused {
		t.Fatalf("second use of the code: %v (state %s)", err, st)
	}
	// The same identity cannot enroll twice.
	f.codes["ZZZZ2222YYYY"] = true
	_, err = c.Enroll(context.Background(), "ZZZZ2222YYYY", "laptop-1", wg.PublicKey())
	if st, _ := Classify(DeviceStatus{}, err); st != StateAlreadyEnrolled {
		t.Fatalf("second enrollment of one identity: %v (state %s)", err, st)
	}
}

func assertNoPrivateKeys(t *testing.T, where, s, identitySeed string, wg secret.PrivateKey) {
	t.Helper()
	raw := wg.ForDevice()
	defer clear(raw[:])
	seed, err := base64.StdEncoding.DecodeString(identitySeed)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{raw[:], seed} {
		for _, form := range []string{base64.StdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b), hex.EncodeToString(b), string(b)} {
			if strings.Contains(s, form) {
				t.Fatalf("%s contains a private key", where)
			}
		}
	}
}

func TestEnrollRefusesBadInputBeforeSending(t *testing.T) {
	f := newFakeCloud(t)
	id, wg := newIdentity(t), newWireGuard(t)
	c := f.client(id)
	for _, tc := range []struct{ code, name string }{
		{"ABCD-EFGH-JKM", "laptop"},   // too short
		{"ABCD-EFGH-JKMNP", "laptop"}, // too long
		{"ABCD-EFGH-JKM0", "laptop"},  // 0 is not in the alphabet
		{"ABCD-EFGH-JKMO", "laptop"},  // nor O
		{"ABCD_EFGH_JKMN", "laptop"},  // only dashes and spaces are ignored
		{testCode, ""},                // no name
		{testCode, "-laptop"},         // must start with a letter or digit
		{testCode, "laptop\nfake"},    // no line feeds: they would change the proof
		{testCode, strings.Repeat("a", 64)},
	} {
		_, err := c.Enroll(context.Background(), tc.code, tc.name, wg.PublicKey())
		if err == nil {
			t.Errorf("Enroll(%q, %q) was sent", tc.code, tc.name)
			continue
		}
		if strings.Contains(err.Error(), tc.code) {
			t.Errorf("the error repeats the code: %v", err)
		}
	}
	if len(f.requests) != 0 {
		t.Fatalf("requests were sent: %v", f.requests)
	}
}

func TestNormalizeCode(t *testing.T) {
	for in, want := range map[string]string{
		"ABCD-EFGH-JKMN":   "ABCDEFGHJKMN",
		"abcd-efgh-jkmn":   "ABCDEFGHJKMN",
		" ABCD EFGH JKMN ": "ABCDEFGHJKMN",
		"ABCDEFGHJKMN":     "ABCDEFGHJKMN",
		"2345-6789-WXYZ":   "23456789WXYZ",
	} {
		if got, err := NormalizeCode(in); err != nil || got != want {
			t.Errorf("NormalizeCode(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "ABCD-EFGH-JKMI", "ABCD-EFGH-JKML", "ABCD-EFGH-JKM1", "ÄBCD-EFGH-JKMN", "ABCD-EFGH-JKMN-A", "ABCD\tEFGH\tJKMN"} {
		if _, err := NormalizeCode(in); !errors.Is(err, ErrCodeFormat) {
			t.Errorf("NormalizeCode(%q) accepted", in)
		}
	}
}

func TestParseBaseURL(t *testing.T) {
	for in, want := range map[string]struct {
		url      string
		insecure bool
	}{
		"https://cloud.example.com":          {"https://cloud.example.com", false},
		"https://cloud.example.com/":         {"https://cloud.example.com", false},
		"https://cloud.example.com:8443/vpn": {"https://cloud.example.com:8443/vpn", false},
		"http://127.0.0.1:8085":              {"http://127.0.0.1:8085", true},
		"http://localhost:8085/":             {"http://localhost:8085", true},
		"http://[::1]:8085":                  {"http://[::1]:8085", true},
	} {
		u, insecure, err := ParseBaseURL(in)
		if err != nil || u.String() != want.url || insecure != want.insecure {
			t.Errorf("ParseBaseURL(%q) = %v, %v, %v; want %s", in, u, insecure, err, want.url)
		}
	}
	for _, in := range []string{
		"http://cloud.example.com",     // plain HTTP over the network
		"http://192.168.1.10:8085",     // a LAN address is not loopback
		"http://127.0.0.1.example.com", // a name that only looks like loopback
		"ftp://cloud.example.com",
		"cloud.example.com",
		"https://user:pass@cloud.example.com",
		"https://cloud.example.com/?x=1",
		"https://cloud.example.com/#x",
		"https://cloud.example.com/a%2Fb",
		"https://cloud.example.com/a/../b",
		"",
	} {
		if _, _, err := ParseBaseURL(in); err == nil {
			t.Errorf("ParseBaseURL(%q) accepted", in)
		}
	}
}

func TestSignedRequestsAreAcceptedAndBoundToOneRequest(t *testing.T) {
	f, c, e, _ := enrolled(t)

	st, err := c.Status(context.Background())
	if err != nil || st.Status != StatusPending || CheckSameDevice(st, e) != nil {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	if state, _ := Classify(st, err); state != StateWaiting {
		t.Fatalf("state = %s", state)
	}
	_, err = c.Config(context.Background())
	if state, _ := Classify(DeviceStatus{}, err); state != StateWaiting {
		t.Fatalf("config of a pending device: %v (%s)", err, state)
	}

	// A token works for its own method and path, once.
	token, err := c.deviceToken(http.MethodGet, "/api/device/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	send := func(path string) int {
		req, _ := http.NewRequest(http.MethodGet, f.srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := f.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := send("/api/device/v1/config"); got != 401 {
		t.Errorf("a status token used for config: %d, want 401", got)
	}
	if got := send("/api/device/v1/status"); got != 200 {
		t.Errorf("token on its own path: %d", got)
	}
	if got := send("/api/device/v1/status"); got != 401 {
		t.Errorf("the same token again: %d, want 401 (replay)", got)
	}

	// Lifetime and format.
	parts := strings.Split(token, ".")
	var claims tokenClaims
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(cb, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Exp-claims.Iat != 60 || claims.Sub != e.IdentityKeyID || len(claims.Jti) < 20 {
		t.Errorf("claims = %+v", claims)
	}
}

func TestDecisionsReachTheDevice(t *testing.T) {
	f, c, e, wg := enrolled(t)
	d := f.device(e.IdentityKeyID)
	peerKey := newWireGuard(t).PublicKey().String()

	d.status = "APPROVED"
	ep := "192.0.2.7:51820"
	d.peers = []Peer{{DeviceID: "00000000-0000-4000-8000-000000000099", Name: "laptop-2", WireguardPublicKey: peerKey, AllowedIPs: []string{"100.77.1.99/32"}, Endpoint: &ep}}
	ans, err := c.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	v := Verifier{Roots: []ed25519.PublicKey{f.auth.RootPublic()}, Enrollment: e, WireGuard: wg.PublicKey()}
	got, err := v.Verify(ans, time.Now())
	if err != nil {
		t.Fatalf("a correct configuration was refused: %v", err)
	}
	cfg := got.Config
	if len(cfg.Peers) != 1 || cfg.Peers[0].WireguardPublicKey != peerKey || *cfg.Peers[0].Endpoint != ep || cfg.Address != "100.77.1.1/32" {
		t.Fatalf("configuration = %+v", cfg)
	}
	if got.SignedBy != f.auth.OnlineKID() || got.KeySet.Version != 1 || got.Raw != ans.Config {
		t.Fatalf("verified = %+v", got)
	}

	// The device reports where it can be reached.
	if err := c.ReportEndpoint(context.Background(), "198.51.100.4:51820"); err != nil || d.endpoint == nil || *d.endpoint != "198.51.100.4:51820" {
		t.Fatalf("ReportEndpoint: %v, Cloud has %v", err, d.endpoint)
	}
	if err := c.ReportEndpoint(context.Background(), ""); err != nil || d.endpoint != nil {
		t.Fatalf("clearing the endpoint: %v, Cloud has %v", err, d.endpoint)
	}
	if err := c.ReportEndpoint(context.Background(), "127.0.0.1:51820"); err == nil || d.endpoint != nil {
		t.Fatalf("a loopback endpoint was sent or recorded: %v", err)
	}

	for status, want := range map[string]State{"REVOKED": StateRevoked, "REJECTED": StateRejected, "APPROVED": StateApproved} {
		d.status = status
		st, err := c.Status(context.Background())
		if got, why := Classify(st, err); got != want || why == "" {
			t.Errorf("%s: state %s (%v)", status, got, err)
		}
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want State
	}{
		{&APIError{HTTPStatus: 401, Code: "device_revoked"}, StateRevoked},
		{&APIError{HTTPStatus: 401, Code: "device_rejected"}, StateRejected},
		{&APIError{HTTPStatus: 401, Code: "tenant_suspended"}, StateTenantSuspended},
		{&APIError{HTTPStatus: 401, Code: "token_expired"}, StateClockWrong},
		{&APIError{HTTPStatus: 400, Code: "timestamp_out_of_range"}, StateClockWrong},
		{&APIError{HTTPStatus: 401, Code: "invalid_token"}, StateNotRecognized},
		{&APIError{HTTPStatus: 401, Code: "token_replayed"}, StateCloudBusy},
		{&APIError{HTTPStatus: 403, Code: "device_not_approved"}, StateWaiting},
		{&APIError{HTTPStatus: 403, Code: "invalid_enrollment_code"}, StateCodeRefused},
		{&APIError{HTTPStatus: 409, Code: "device_already_enrolled"}, StateAlreadyEnrolled},
		{&APIError{HTTPStatus: 429, Code: "too_many_requests", RetryAfter: 5 * time.Minute}, StateCloudBusy},
		{&APIError{HTTPStatus: 503}, StateCloudBusy},
		{&APIError{HTTPStatus: 404, Code: "not_found"}, StateUnexpected},
		{&UnreachableError{Err: errors.New("connection refused")}, StateCloudUnreachable},
		{&ProtocolError{Problem: "x"}, StateUnexpected},
		{ErrCodeFormat, StateCodeRefused},
	} {
		got, why := Classify(DeviceStatus{}, tc.err)
		if got != tc.want || why == "" {
			t.Errorf("Classify(%v) = %s %q, want %s", tc.err, got, why, tc.want)
		}
	}
	if _, why := Classify(DeviceStatus{}, &APIError{HTTPStatus: 429, RetryAfter: 5 * time.Minute}); !strings.Contains(why, "5 minutes") {
		t.Errorf("429 explanation: %q", why)
	}
	for _, s := range []State{StateWaiting, StateCloudUnreachable, StateCloudBusy} {
		if s.Final() {
			t.Errorf("%s must not end a wait", s)
		}
	}
	for _, s := range []State{StateApproved, StateRejected, StateRevoked, StateTenantSuspended, StateNotRecognized, StateClockWrong} {
		if !s.Final() {
			t.Errorf("%s must end a wait", s)
		}
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits atomic.Int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer elsewhere.Close()
	f := newFakeCloud(t)
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
		return true
	}
	c := f.client(newIdentity(t))
	c.HTTP = elsewhere.Client() // trusts both test servers' certificate
	_, err := c.Enroll(context.Background(), testCode, "laptop-1", newWireGuard(t).PublicKey())
	var pe *ProtocolError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("Enroll through a redirect: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the enrollment was sent on to the redirect's target")
	}
}

func TestUntrustedCertificateAndClosedPortAreUnreachable(t *testing.T) {
	f := newFakeCloud(t)
	c := f.client(newIdentity(t))
	c.HTTP = nil // the default client does not trust the test certificate
	_, err := c.Enroll(context.Background(), testCode, "laptop-1", newWireGuard(t).PublicKey())
	if st, why := Classify(DeviceStatus{}, err); st != StateCloudUnreachable || !strings.Contains(why, "certificate") {
		t.Fatalf("untrusted certificate: %s %q", st, why)
	}
	if len(f.bodies) != 0 {
		t.Fatal("the enrollment was sent over a connection with an untrusted certificate")
	}

	u, _, _ := ParseBaseURL(f.srv.URL)
	f.srv.Close()
	c = &Client{BaseURL: u, Signer: newIdentity(t)}
	_, err = c.Status(context.Background())
	if st, _ := Classify(DeviceStatus{}, err); st != StateCloudUnreachable {
		t.Fatalf("closed port: %v (%s)", err, st)
	}
}

func TestAnswersAreCheckedAndCleaned(t *testing.T) {
	f := newFakeCloud(t)
	id := newIdentity(t)
	c := f.client(id)

	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		writeJSON(w, 201, map[string]string{"deviceId": "00000000-0000-4000-8000-000000000001", "tenantId": "11111111-2222-4333-8444-555555555555", "status": "PENDING", "identityKeyId": "someone-else"})
		return true
	}
	if _, err := c.Enroll(context.Background(), testCode, "laptop-1", newWireGuard(t).PublicKey()); err == nil || !strings.Contains(err.Error(), "different identity key") {
		t.Errorf("wrong identity key ID accepted: %v", err)
	}

	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"error":"invalid_enrollment_code","message":"bad\u001b[31m code\r\nok: fake line"}`))
		return true
	}
	_, err := c.Enroll(context.Background(), testCode, "laptop-1", newWireGuard(t).PublicKey())
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\r\n") {
		t.Errorf("control characters from Cloud were kept: %q", err)
	}

	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"peers":[` + strings.Repeat(`{"deviceId":"x"},`, maxBodyBytes/16) + `{}]}`))
		return true
	}
	if _, err := c.Config(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized answer: %v", err)
	}

	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Retry-After", "600")
		writeErr(w, 429, "too_many_requests")
		return true
	}
	_, err = c.Enroll(context.Background(), testCode, "laptop-1", newWireGuard(t).PublicKey())
	var ae *APIError
	if !errors.As(err, &ae) || ae.RetryAfter != 10*time.Minute {
		t.Errorf("429: %v", err)
	}

	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		writeJSON(w, 200, map[string]string{"deviceId": "00000000-0000-4000-8000-000000000001", "tenantId": "11111111-2222-4333-8444-555555555555", "status": "SOMETHING"})
		return true
	}
	if _, err := c.Status(context.Background()); err == nil {
		t.Error("an unknown status was accepted")
	}
}

func TestWaitForDecision(t *testing.T) {
	f, c, e, _ := enrolled(t)
	d := f.device(e.IdentityKeyID)
	var calls atomic.Int32
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if calls.Add(1) == 3 {
			d.status = "APPROVED"
		}
		return false
	}
	var seen []State
	state, _ := c.WaitForDecision(context.Background(), e, WaitOptions{Interval: time.Millisecond,
		OnChange: func(s State, _ string, _ time.Time) { seen = append(seen, s) }})
	if state != StateApproved || len(seen) != 2 || seen[0] != StateWaiting || seen[1] != StateApproved {
		t.Fatalf("WaitForDecision = %s, changes %v", state, seen)
	}

	d.status = "PENDING"
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	f.answer = nil
	if state, _ := c.WaitForDecision(ctx, e, WaitOptions{Interval: 5 * time.Millisecond}); state != StateWaiting {
		t.Fatalf("wait that timed out = %s", state)
	}

	other := e
	other.DeviceID = "00000000-0000-4000-8000-000000000777"
	if state, why := c.WaitForDecision(context.Background(), other, WaitOptions{Interval: time.Millisecond}); state != StateUnexpected || !strings.Contains(why, "answered for device") {
		t.Fatalf("an answer about another device: %s %q", state, why)
	}
}

func TestEnrollmentRecord(t *testing.T) {
	store := secret.FileStore{Dir: t.TempDir() + "/keys"}
	id := newIdentity(t)
	if _, err := LoadEnrollment(store, secret.ErrNotFound, id.PublicKey()); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("no record: %v", err)
	}
	e := Enrollment{CloudURL: "https://cloud.example.com", DeviceID: "00000000-0000-4000-8000-000000000001",
		TenantID: "11111111-2222-4333-8444-555555555555", DeviceName: "laptop-1", IdentityKeyID: KeyID(id.PublicKey()), EnrolledAt: time.Now().UTC().Truncate(time.Second)}
	if err := SaveEnrollment(store, e); err != nil {
		t.Fatal(err)
	}
	got, err := LoadEnrollment(store, secret.ErrNotFound, id.PublicKey())
	if err != nil || got != e {
		t.Fatalf("LoadEnrollment = %+v, %v", got, err)
	}
	if _, err := LoadEnrollment(store, secret.ErrNotFound, newIdentity(t).PublicKey()); err == nil || !strings.Contains(err.Error(), "another identity key") {
		t.Fatalf("record for another identity key: %v", err)
	}
	for _, body := range []string{
		`{"cloudUrl":"http://cloud.example.com","deviceId":"00000000-0000-4000-8000-000000000001","tenantId":"11111111-2222-4333-8444-555555555555"}`,
		`{"cloudUrl":"https://cloud.example.com","deviceId":"x","tenantId":"11111111-2222-4333-8444-555555555555"}`,
		`{"cloudUrl":"https://cloud.example.com","deviceId":"00000000-0000-4000-8000-000000000001","tenantId":"11111111-2222-4333-8444-555555555555","privateKey":"x"}`,
	} {
		if err := store.WriteFile(EnrollmentFile, []byte(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadEnrollment(store, secret.ErrNotFound, nil); err == nil {
			t.Errorf("record accepted: %s", body)
		}
	}
}
