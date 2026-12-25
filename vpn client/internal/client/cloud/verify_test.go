package cloud

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"smartvpn/engine/internal/core/config"
	"smartvpn/engine/internal/core/secret"
	"smartvpn/engine/internal/core/trust/trusttest"
)

// fixture is one device, its Cloud's signing authority and a good
// configuration for it.
type fixture struct {
	auth  *trusttest.Authority
	e     Enrollment
	own   wgtypes.Key
	peerA string
	peerB string
	now   time.Time
}

func newFixture(t *testing.T) *fixture {
	now := time.Now().UTC().Truncate(time.Second)
	return &fixture{
		auth:  trusttest.New(now),
		e:     Enrollment{DeviceID: "00000000-0000-4000-8000-000000000001", TenantID: "11111111-2222-4333-8444-555555555555"},
		own:   newWireGuard(t).PublicKey(),
		peerA: newWireGuard(t).PublicKey().String(),
		peerB: newWireGuard(t).PublicKey().String(),
		now:   now,
	}
}

func str(s string) *string { return &s }

func (fx *fixture) good() Config {
	return Config{
		ConfigID: "aaaaaaaa-0000-4000-8000-000000000007", Version: 7,
		DeviceID: fx.e.DeviceID, TenantID: fx.e.TenantID, Name: "laptop-1", Roles: []string{"client"},
		IssuedAt: fx.now, ExpiresAt: fx.now.Add(24 * time.Hour), Address: "100.77.1.1/32",
		Peers: []Peer{
			{DeviceID: "00000000-0000-4000-8000-000000000002", Name: "laptop-2", WireguardPublicKey: fx.peerA, AllowedIPs: []string{"100.77.1.2/32"}, Endpoint: str("192.0.2.10:51820")},
			{DeviceID: "00000000-0000-4000-8000-000000000003", Name: "laptop 3", WireguardPublicKey: fx.peerB, AllowedIPs: []string{"100.77.3.1/32"}},
		},
	}
}

func (fx *fixture) sign(c Config) ConfigAnswer {
	return ConfigAnswer{KeySet: fx.auth.KeySet(), Config: fx.auth.SignConfig(c)}
}

func (fx *fixture) verifier(held Held) Verifier {
	return Verifier{Roots: []ed25519.PublicKey{fx.auth.RootPublic()}, Enrollment: fx.e, WireGuard: fx.own, Held: held}
}

func (fx *fixture) verified(t *testing.T, c Config) Verified {
	t.Helper()
	v, err := fx.verifier(Held{}).Verify(fx.sign(c), fx.now)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantRefused(t *testing.T, name string, err error, want string) {
	t.Helper()
	var re *RefusedConfigError
	if !errors.As(err, &re) || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, want a refusal mentioning %q", name, err, want)
	}
	if err != nil && strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("%s: the error contains a control character", name)
	}
}

func TestVerifyAcceptsAGoodConfiguration(t *testing.T) {
	fx := newFixture(t)
	v, err := fx.verifier(Held{}).Verify(fx.sign(fx.good()), fx.now)
	if err != nil {
		t.Fatalf("good configuration refused: %v", err)
	}
	if v.Config.Version != 7 || len(v.Config.Peers) != 2 || v.SignedBy != fx.auth.OnlineKID() || !v.Valid(fx.now) || v.Valid(fx.now.Add(24*time.Hour)) {
		t.Fatalf("verified = %+v", v)
	}
	c := fx.good()
	c.Peers = []Peer{}
	if _, err := fx.verifier(Held{}).Verify(fx.sign(c), fx.now); err != nil {
		t.Fatalf("a configuration with no peers yet must be accepted: %v", err)
	}
	c = fx.good()
	c.Peers[0].Endpoint = str("[2001:db8::7]:51820")
	if _, err := fx.verifier(Held{}).Verify(fx.sign(c), fx.now); err != nil {
		t.Fatalf("an IPv6 endpoint was refused: %v", err)
	}
}

func TestVerifyContentFailsClosed(t *testing.T) {
	fx := newFixture(t)
	for name, tc := range map[string]struct {
		change func(*Config)
		want   string
	}{
		// Who it is for, and what it may switch on.
		"other device":   {func(c *Config) { c.DeviceID = "00000000-0000-4000-8000-000000000009" }, "is for device"},
		"other tenant":   {func(c *Config) { c.TenantID = "99999999-2222-4333-8444-555555555555" }, "is for tenant"},
		"connector role": {func(c *Config) { c.Roles = []string{"client", "connector"} }, `"connector" cannot be switched on`},
		"relay role":     {func(c *Config) { c.Roles = []string{"relay"} }, `"relay" cannot be switched on`},
		"no roles":       {func(c *Config) { c.Roles = nil }, "no roles"},
		"bad config ID":  {func(c *Config) { c.ConfigID = "7" }, "configuration ID"},
		"version 0":      {func(c *Config) { c.Version = 0 }, "no version"},
		"bad own name":   {func(c *Config) { c.Name = "" }, "device name"},
		// Times (T-04).
		"no expiry": {func(c *Config) { c.ExpiresAt = time.Time{} }, "expiry time"},
		"expired":   {func(c *Config) { c.IssuedAt, c.ExpiresAt = c.IssuedAt.Add(-25*time.Hour), c.IssuedAt.Add(-time.Hour) }, "expired at"},
		"backwards": {func(c *Config) { c.ExpiresAt = c.IssuedAt.Add(-time.Second) }, "before it was issued"},
		"too long":  {func(c *Config) { c.ExpiresAt = c.IssuedAt.Add(8 * 24 * time.Hour) }, "at most"},
		"outlives key": {func(c *Config) {
			c.IssuedAt = fx.auth.NotAfter.Add(-time.Hour)
			c.ExpiresAt = fx.auth.NotAfter.Add(time.Hour)
		}, "after its signing key expires"},
		"issued in 1 h": {func(c *Config) { c.IssuedAt = c.IssuedAt.Add(time.Hour); c.ExpiresAt = c.IssuedAt.Add(time.Hour) }, "issued in the future"},
		// This device's address (D-SVPN-018).
		"no address":        {func(c *Config) { c.Address = "" }, "not an IPv4 address with /32"},
		"address /24":       {func(c *Config) { c.Address = "100.77.1.0/24" }, "not an IPv4 address with /32"},
		"address IPv6":      {func(c *Config) { c.Address = "fd00::1/128" }, "not an IPv4 address with /32"},
		"address 10/8":      {func(c *Config) { c.Address = "10.1.2.3/32" }, "outside the Smart VPN range"},
		"address reserved":  {func(c *Config) { c.Address = "100.77.0.53/32" }, "kept for Smart VPN's own services"},
		"address above /10": {func(c *Config) { c.Address = "100.128.1.1/32" }, "outside the Smart VPN range"},
		// Peers (T-05: one /32 each in Phase 1).
		"no peer list":       {func(c *Config) { c.Peers = nil }, "no peer list"},
		"self as peer":       {func(c *Config) { c.Peers[0].DeviceID = fx.e.DeviceID }, "this device itself"},
		"own key":            {func(c *Config) { c.Peers[0].WireguardPublicKey = fx.own.String() }, "own WireGuard key"},
		"bad key":            {func(c *Config) { c.Peers[0].WireguardPublicKey = "not-a-key" }, "not valid"},
		"zero key":           {func(c *Config) { c.Peers[0].WireguardPublicKey = wgtypes.Key{}.String() }, "not valid"},
		"bad id":             {func(c *Config) { c.Peers[0].DeviceID = "x" }, "device ID"},
		"bad name":           {func(c *Config) { c.Peers[0].Name = "\x1b[2Jfake" }, "name"},
		"listed twice":       {func(c *Config) { c.Peers = append(c.Peers, c.Peers[0]) }, "listed twice"},
		"key twice":          {func(c *Config) { c.Peers[1].WireguardPublicKey = fx.peerA }, "WireGuard key is listed twice"},
		"no allowed address": {func(c *Config) { c.Peers[0].AllowedIPs = nil }, "exactly one allowed address, not 0"},
		"two addresses":      {func(c *Config) { c.Peers[0].AllowedIPs = []string{"100.77.1.2/32", "100.77.1.3/32"} }, "not 2"},
		"wide range":         {func(c *Config) { c.Peers[0].AllowedIPs = []string{"100.77.0.0/16"} }, "not an IPv4 address with /32"},
		"default route":      {func(c *Config) { c.Peers[0].AllowedIPs = []string{"0.0.0.0/0"} }, "not an IPv4 address with /32"},
		"LAN address":        {func(c *Config) { c.Peers[0].AllowedIPs = []string{"192.168.1.10/32"} }, "outside the Smart VPN range"},
		"other tenant block": {func(c *Config) { c.Peers[0].AllowedIPs = []string{"100.78.1.2/32"} }, "outside this tenant's block"},
		"peer reserved":      {func(c *Config) { c.Peers[0].AllowedIPs = []string{"100.77.0.9/32"} }, "kept for Smart VPN's own services"},
		"peer has my address": {func(c *Config) { c.Peers[0].AllowedIPs = []string{"100.77.1.1/32"} },
			"this device's own address"},
		"shared address": {func(c *Config) { c.Peers[1].AllowedIPs = c.Peers[0].AllowedIPs }, "given to another peer too"},
		"too many": {func(c *Config) {
			for i := range MaxPeers {
				c.Peers = append(c.Peers, Peer{DeviceID: fmt.Sprintf("00000000-0000-4000-8000-%012d", 100+i), Name: "n", WireguardPublicKey: fx.peerB, AllowedIPs: []string{"100.77.9.9/32"}})
			}
		}, "at most"},
		// Endpoints.
		"endpoint host name":  {func(c *Config) { c.Peers[0].Endpoint = str("vpn.example.com:51820") }, "not an IP address and port"},
		"endpoint no port":    {func(c *Config) { c.Peers[0].Endpoint = str("192.0.2.10") }, "not an IP address and port"},
		"endpoint port 0":     {func(c *Config) { c.Peers[0].Endpoint = str("192.0.2.10:0") }, "port 0"},
		"endpoint loopback":   {func(c *Config) { c.Peers[0].Endpoint = str("127.0.0.1:51820") }, "another device can reach"},
		"endpoint 0.0.0.0":    {func(c *Config) { c.Peers[0].Endpoint = str("0.0.0.0:51820") }, "another device can reach"},
		"endpoint broadcast":  {func(c *Config) { c.Peers[0].Endpoint = str("255.255.255.255:51820") }, "another device can reach"},
		"endpoint link-local": {func(c *Config) { c.Peers[0].Endpoint = str("[fe80::1]:51820") }, "another device can reach"},
		"endpoint in tunnel":  {func(c *Config) { c.Peers[0].Endpoint = str("100.77.5.5:51820") }, "tunnel into itself"},
	} {
		c := fx.good()
		tc.change(&c)
		_, err := fx.verifier(Held{}).Verify(fx.sign(c), fx.now)
		wantRefused(t, name, err, tc.want)
	}
}

func TestVerifyChecksTheSignatureChain(t *testing.T) {
	fx := newFixture(t)
	good := fx.sign(fx.good())
	stranger := trusttest.New(fx.now)

	// The configuration signed by a key whose entry says another purpose.
	otherPurpose := trusttest.New(fx.now)
	otherPurpose.Root = fx.auth.Root
	otherPurpose.Purpose = "local-server-credential"
	// An online key that has expired, with a configuration that would still
	// be within its own dates.
	expiredKey := trusttest.New(fx.now)
	expiredKey.Root = fx.auth.Root
	expiredKey.NotBefore, expiredKey.NotAfter = fx.now.Add(-48*time.Hour), fx.now.Add(-time.Hour)
	expiredCfg := fx.good()
	expiredCfg.IssuedAt, expiredCfg.ExpiresAt = fx.now.Add(-3*time.Hour), fx.now.Add(-2*time.Hour)

	// A valid signature over another payload, with this payload swapped in.
	parts := strings.Split(good.Config, ".")
	other := fx.good()
	other.Peers[0].AllowedIPs = []string{"100.77.200.200/32"}
	otherParts := strings.Split(fx.auth.SignConfig(other), ".")
	swapped := parts[0] + "." + otherParts[1] + "." + parts[2]

	for name, tc := range map[string]struct {
		ans  ConfigAnswer
		want string
	}{
		"key set from an unknown root": {ConfigAnswer{KeySet: stranger.KeySet(), Config: stranger.SignConfig(fx.good())}, "not a Smart Axus root key"},
		"configuration by an unlisted key": {ConfigAnswer{KeySet: good.KeySet, Config: stranger.SignConfig(fx.good())},
			"not in the key set"},
		"configuration signed by the root": {ConfigAnswer{KeySet: good.KeySet, Config: trusttest.Sign(fx.auth.Root, "svpn-config+jws", trusttest.KID(fx.auth.RootPublic()), []byte(`{}`))},
			"not in the key set"},
		"key for another purpose": {ConfigAnswer{KeySet: otherPurpose.KeySet(), Config: otherPurpose.SignConfig(fx.good())}, `not for "device-config"`},
		"expired key":             {ConfigAnswer{KeySet: expiredKey.KeySet(), Config: expiredKey.SignConfig(expiredCfg)}, "expired at"},
		"payload swapped":         {ConfigAnswer{KeySet: good.KeySet, Config: swapped}, "signature does not match"},
		"key set as configuration": {ConfigAnswer{KeySet: good.KeySet, Config: good.KeySet},
			`type "svpn-keyset+jws"`},
		"configuration as key set": {ConfigAnswer{KeySet: good.Config, Config: good.Config},
			`type "svpn-config+jws"`},
		"unknown field": {ConfigAnswer{KeySet: good.KeySet, Config: fx.auth.SignConfig(map[string]any{"configId": "x", "fullTunnel": true})},
			"unknown field"},
		"field twice": {ConfigAnswer{KeySet: good.KeySet, Config: trusttest.Sign(fx.auth.Online, "svpn-config+jws", fx.auth.OnlineKID(), []byte(`{"version":1,"version":9}`))},
			"twice"},
	} {
		_, err := fx.verifier(Held{}).Verify(tc.ans, fx.now)
		wantRefused(t, name, err, tc.want)
	}
	if _, err := (Verifier{Enrollment: fx.e, WireGuard: fx.own}).Verify(good, fx.now); err == nil {
		t.Error("a configuration was accepted with no root key")
	}
}

func TestVerifyRefusesOlderConfigurationsAndKeySets(t *testing.T) {
	fx := newFixture(t)
	fx.auth.Version = 4
	held := fx.verified(t, fx.good()) // version 7, key set 4
	h := Held{KeySet: &held.KeySet, Config: &held}

	older := fx.good()
	older.Version, older.ConfigID = 6, "aaaaaaaa-0000-4000-8000-000000000006"
	_, err := fx.verifier(h).Verify(fx.sign(older), fx.now)
	wantRefused(t, "older version", err, "older than version 7")

	sameOther := fx.good()
	sameOther.ConfigID = "aaaaaaaa-0000-4000-8000-000000000099"
	_, err = fx.verifier(h).Verify(fx.sign(sameOther), fx.now)
	wantRefused(t, "same version, other ID", err, "different configuration ID")

	if _, err := fx.verifier(h).Verify(fx.sign(fx.good()), fx.now); err != nil {
		t.Errorf("the same configuration again was refused: %v", err)
	}
	newer := fx.good()
	newer.Version, newer.ConfigID = 8, "aaaaaaaa-0000-4000-8000-000000000008"
	if _, err := fx.verifier(h).Verify(fx.sign(newer), fx.now); err != nil {
		t.Errorf("a newer configuration was refused: %v", err)
	}

	fx.auth.Version = 3
	_, err = fx.verifier(h).Verify(fx.sign(newer), fx.now)
	wantRefused(t, "older key set", err, "older than version 4")
}

func newStore(t *testing.T) secret.FileStore {
	t.Helper()
	return secret.FileStore{Dir: filepath.Join(t.TempDir(), "keys")}
}

func TestStoredConfigurationIsCheckedAgain(t *testing.T) {
	fx := newFixture(t)
	store := newStore(t)
	v := fx.verified(t, fx.good())
	if err := SaveVerified(store, v); err != nil {
		t.Fatal(err)
	}
	held, notes, err := LoadHeld(store, secret.ErrNotFound, fx.verifier(Held{}), fx.now)
	if err != nil || len(notes) != 0 || held.KeySet == nil || held.Config == nil || held.Config.Config.Version != 7 {
		t.Fatalf("LoadHeld = %+v, %v, %v", held, notes, err)
	}

	// After it expires it still sets the version floor, but Verify refuses it.
	later := fx.now.Add(25 * time.Hour)
	held, _, err = LoadHeld(store, secret.ErrNotFound, fx.verifier(Held{}), later)
	if err != nil || held.Config == nil {
		t.Fatalf("an expired stored configuration was not read back: %v", err)
	}
	_, err = fx.verifier(Held{}).Verify(ConfigAnswer{KeySet: held.KeySet.Raw, Config: held.Config.Raw}, later)
	wantRefused(t, "expired stored configuration", err, "expired at")

	// A stored configuration changed on disk is not trusted.
	parts := strings.Split(v.Raw, ".")
	forged := fx.good()
	forged.Peers[0].AllowedIPs = []string{"100.77.250.1/32"}
	forgedParts := strings.Split(fx.auth.SignConfig(forged), ".")
	if err := store.WriteFile(ConfigFile, []byte(parts[0]+"."+forgedParts[1]+"."+parts[2])); err != nil {
		t.Fatal(err)
	}
	held, notes, err = LoadHeld(store, secret.ErrNotFound, fx.verifier(Held{}), fx.now)
	if err != nil || held.Config != nil || len(notes) != 1 || !strings.Contains(notes[0], "ignored") {
		t.Fatalf("a changed stored configuration: %+v, %v, %v", held, notes, err)
	}

	// A stored key set from a root this engine no longer has is not trusted.
	other := trusttest.New(fx.now)
	if err := store.WriteFile(KeySetFile, []byte(other.KeySet())); err != nil {
		t.Fatal(err)
	}
	held, notes, err = LoadHeld(store, secret.ErrNotFound, fx.verifier(Held{}), fx.now)
	if err != nil || held.KeySet != nil || held.Config != nil || len(notes) != 2 {
		t.Fatalf("a stored key set from another root: %+v, %v, %v", held, notes, err)
	}

	// Forgetting removes the configuration; doing it twice is fine.
	if err := ForgetConfig(store); err != nil {
		t.Fatal(err)
	}
	if err := ForgetConfig(store); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(store.Dir, ConfigFile)); !os.IsNotExist(err) {
		t.Fatalf("the configuration is still stored: %v", err)
	}
	if err := ForgetConfig(secret.FileStore{Dir: filepath.Join(t.TempDir(), "none")}); err != nil {
		t.Fatalf("forgetting with no key folder: %v", err)
	}
}

func TestTunnelFileFollowsTheSlice2Rules(t *testing.T) {
	fx := newFixture(t)
	v := fx.verified(t, fx.good())

	// Without an endpoint: keepalive toward the peer that can be reached;
	// the peer with no endpoint cannot be reached at all.
	f := TunnelFile(v, "svpn0", LocalEndpoint{})
	d, err := config.Validate(f, fx.own)
	if err != nil {
		t.Fatalf("Slice 2 checks refused a verified configuration: %v", err)
	}
	if d.Interface.Address.String() != "100.77.1.1/32" || d.Interface.ListenPort != 0 || len(d.Peers) != 2 {
		t.Fatalf("desired = %+v", d)
	}
	if p := d.Peers[0]; p.Name != v.Config.Peers[0].DeviceID || p.PersistentKeepalive != Keepalive || p.Endpoint.String() != "192.0.2.10:51820" {
		t.Fatalf("reachable peer = %+v", p)
	}
	if p := d.Peers[1]; p.PersistentKeepalive != 0 || p.Endpoint.IsValid() {
		t.Fatalf("unreachable peer = %+v", p)
	}
	if un := Unreachable(v, LocalEndpoint{}); len(un) != 1 || un[0].Name != "laptop 3" {
		t.Fatalf("Unreachable = %+v", un)
	}

	// With an endpoint: listen on the port, no keepalive, nobody unreachable.
	local := LocalEndpoint{Endpoint: "198.51.100.4:51820", ListenPort: 51820}
	d, err = config.Validate(TunnelFile(v, "svpn1", local), fx.own)
	if err != nil {
		t.Fatal(err)
	}
	if d.Interface.Name != "svpn1" || d.Interface.ListenPort != 51820 || d.Peers[0].PersistentKeepalive != 0 {
		t.Fatalf("desired = %+v", d)
	}
	if un := Unreachable(v, local); len(un) != 0 {
		t.Fatalf("Unreachable = %+v", un)
	}
}

func TestLocalEndpoint(t *testing.T) {
	store := newStore(t)
	le, err := LoadLocalEndpoint(store, secret.ErrNotFound)
	if err != nil || le != (LocalEndpoint{}) {
		t.Fatalf("nothing stored: %+v, %v", le, err)
	}
	want := LocalEndpoint{Endpoint: "198.51.100.4:51820", ListenPort: 51821}
	if err := SaveLocalEndpoint(store, want); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadLocalEndpoint(store, secret.ErrNotFound); err != nil || got != want {
		t.Fatalf("read back %+v, %v", got, err)
	}
	for _, bad := range []LocalEndpoint{{Endpoint: "localhost:1"}, {Endpoint: "127.0.0.1:51820"}, {ListenPort: 70000}, {Endpoint: "198.51.100.4:51820"}} {
		if err := SaveLocalEndpoint(store, bad); err == nil {
			t.Errorf("saved %+v", bad)
		}
	}
	for _, body := range []string{`{"endpoint":"198.51.100.4:51820","listenPort":1,"extra":1}`, `{"endpoint":"0.0.0.0:1"}`, `[]`} {
		if err := store.WriteFile(EndpointFile, []byte(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLocalEndpoint(store, secret.ErrNotFound); err == nil {
			t.Errorf("read %s", body)
		}
	}
	if ap, err := ParseEndpoint("[::ffff:192.0.2.1]:51820"); err != nil || ap.String() != "192.0.2.1:51820" {
		t.Errorf("mapped address: %v %v", ap, err)
	}
}
