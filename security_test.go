package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLog redirects the standard logger into a buffer for the duration of the test.
func captureLog(t *testing.T) *lockedBuf {
	t.Helper()
	lb := &lockedBuf{}
	old := log.Writer()
	log.SetOutput(lb)
	t.Cleanup(func() { log.SetOutput(old) })
	return lb
}

// openTestTCPPort starts a TCP listener on 127.0.0.1 that accepts and closes connections.
func openTestTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func selfSignedCertDER(t *testing.T, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "driftless-test-gateway"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func validCertDER(t *testing.T) []byte {
	t.Helper()
	return selfSignedCertDER(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

func fingerprintHex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// withPinState isolates the package-level TOFU pin state for one test.
func withPinState(t *testing.T, file string) {
	t.Helper()
	agentTOFUMu.Lock()
	oldPins, oldSeen, oldLoaded, oldFile := agentTOFUPins, agentPinFirstSeen, agentPinsLoaded, agentPinFile
	agentTOFUPins, agentPinFirstSeen, agentPinsLoaded, agentPinFile = map[string][]byte{}, map[string]string{}, false, file
	agentTOFUMu.Unlock()
	t.Cleanup(func() {
		agentTOFUMu.Lock()
		agentTOFUPins, agentPinFirstSeen, agentPinsLoaded, agentPinFile = oldPins, oldSeen, oldLoaded, oldFile
		agentTOFUMu.Unlock()
	})
}

// simulateAgentRestart drops the in-memory pins so the next handshake has to reload them from disk.
func simulateAgentRestart() {
	agentTOFUMu.Lock()
	agentTOFUPins, agentPinFirstSeen, agentPinsLoaded = map[string][]byte{}, map[string]string{}, false
	agentTOFUMu.Unlock()
}

// ---------------------------------------------------------------------------
// /probe credentials
// ---------------------------------------------------------------------------

func TestDeriveProbeKey(t *testing.T) {
	const tok = "correct-horse-battery-staple"
	k := deriveProbeKey(tok)
	if len(k) != 64 {
		t.Fatalf("expected 64 hex chars (HMAC-SHA256), got %d: %q", len(k), k)
	}
	if _, err := hex.DecodeString(k); err != nil {
		t.Fatalf("derived key is not hex: %v", err)
	}
	if strings.Contains(k, tok) || k == tok {
		t.Fatalf("derived key must not expose the token")
	}
	if k != deriveProbeKey(tok) {
		t.Fatalf("derivation must be deterministic")
	}
	if k == deriveProbeKey(tok+"x") {
		t.Fatalf("different tokens must give different keys")
	}
}

func TestExtractProbeRequestTokenReadsHeadersOnly(t *testing.T) {
	mk := func(rawURL string, hdr map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, rawURL, nil)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return r
	}
	if got := extractProbeRequestToken(mk("/probe", map[string]string{"Authorization": "Bearer abc123"})); got != "abc123" {
		t.Fatalf("bearer: got %q", got)
	}
	if got := extractProbeRequestToken(mk("/probe", map[string]string{"Authorization": "bEaReR  spaced "})); got != "spaced" {
		t.Fatalf("case-insensitive bearer: got %q", got)
	}
	if got := extractProbeRequestToken(mk("/probe", map[string]string{"X-Driftless-Token": " xyz "})); got != "xyz" {
		t.Fatalf("x-header: got %q", got)
	}
	if got := extractProbeRequestToken(mk("/probe?token=leaky", nil)); got != "" {
		t.Fatalf("query-string token must be ignored (it ends up in logs), got %q", got)
	}
	r := mk("/probe", nil)
	r.URL.User = nil
	r.URL.RawQuery = "password=leaky"
	if got := extractProbeRequestToken(r); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestProbeAcceptsOnlyDerivedKey(t *testing.T) {
	const tok = "correct-horse-battery-staple"
	const rotated = "second-rotation-token-1234"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveExternalProbeHTTP(w, r, []string{tok, rotated}, nil, true)
	}))
	defer srv.Close()
	port := openTestTCPPort(t)
	base := fmt.Sprintf("%s/?proto=tcp&host=127.0.0.1&port=%d", srv.URL, port)

	cases := []struct {
		name string
		url  string
		hdr  map[string]string
		want int
	}{
		{"no credential", base, nil, http.StatusUnauthorized},
		{"raw token as bearer", base, map[string]string{"Authorization": "Bearer " + tok}, http.StatusUnauthorized},
		{"raw token in x-header", base, map[string]string{"X-Driftless-Token": tok}, http.StatusUnauthorized},
		{"raw token in query", base + "&token=" + tok, nil, http.StatusUnauthorized},
		{"derived key in query is ignored", base + "&token=" + deriveProbeKey(tok), nil, http.StatusUnauthorized},
		{"derived key of an unknown token", base, map[string]string{"Authorization": "Bearer " + deriveProbeKey("other")}, http.StatusUnauthorized},
		{"derived key as bearer", base, map[string]string{"Authorization": "Bearer " + deriveProbeKey(tok)}, http.StatusOK},
		{"derived key in x-header", base, map[string]string{"X-Driftless-Token": deriveProbeKey(tok)}, http.StatusOK},
		{"derived key of a rotated token", base, map[string]string{"Authorization": "Bearer " + deriveProbeKey(rotated)}, http.StatusOK},
	}
	client := &http.Client{Timeout: 3 * time.Second}
	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodGet, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range tc.hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var pr ExternalProbeResponse
		_ = json.NewDecoder(resp.Body).Decode(&pr)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: want HTTP %d, got %d (%+v)", tc.name, tc.want, resp.StatusCode, pr)
		}
		if tc.want == http.StatusOK && !pr.Reachable {
			t.Errorf("%s: expected the open port to be reported reachable, got %+v", tc.name, pr)
		}
	}
}

func TestProbeClientNeverSendsRawToken(t *testing.T) {
	const tok = "correct-horse-battery-staple"
	var mu sync.Mutex
	var gotAuth, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth, gotQuery = r.Header.Get("Authorization"), r.URL.RawQuery
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ExternalProbeResponse{Proto: "tcp", Reachable: true, Confirmed: true, Status: "confirmed"})
	}))
	defer srv.Close()

	old := defaultProbeAuthToken
	defaultProbeAuthToken = tok
	t.Cleanup(func() { defaultProbeAuthToken = old })

	if _, err := queryExternalProbeEndpointDetailed(srv.URL+"/probe", "tcp", "", 1234, time.Second); err != nil {
		t.Fatalf("probe query failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer "+deriveProbeKey(tok) {
		t.Fatalf("expected the derived probe key, got Authorization=%q", gotAuth)
	}
	if strings.Contains(gotAuth, tok) || strings.Contains(gotQuery, tok) {
		t.Fatalf("the raw tunnel token leaked onto the wire: auth=%q query=%q", gotAuth, gotQuery)
	}
}

// ---------------------------------------------------------------------------
// /probe SSRF guard
// ---------------------------------------------------------------------------

func TestIsForbiddenProbeTargetIP(t *testing.T) {
	loop := net.ParseIP("127.0.0.1")
	remote := net.ParseIP("198.51.100.7")
	cases := []struct {
		name      string
		target    net.IP
		caller    net.IP
		forbidden bool
	}{
		{"nil target", nil, remote, true},
		{"unspecified v4", net.ParseIP("0.0.0.0"), remote, true},
		{"unspecified v6", net.ParseIP("::"), remote, true},
		{"multicast", net.ParseIP("224.0.0.1"), remote, true},
		{"link-local v4 (cloud metadata)", net.ParseIP("169.254.169.254"), remote, true},
		{"link-local v6", net.ParseIP("fe80::1"), remote, true},
		{"rfc1918 10/8", net.ParseIP("10.1.2.3"), remote, true},
		{"rfc1918 172.16/12", net.ParseIP("172.16.0.1"), remote, true},
		{"rfc1918 192.168/16", net.ParseIP("192.168.1.1"), remote, true},
		{"v4-mapped private", net.ParseIP("::ffff:10.0.0.1"), remote, true},
		{"ula fc00::/7", net.ParseIP("fd12:3456::1"), remote, true},
		{"cgnat low edge", net.ParseIP("100.64.0.1"), remote, true},
		{"cgnat high edge", net.ParseIP("100.127.255.254"), remote, true},
		{"just below cgnat is public", net.ParseIP("100.63.255.255"), remote, false},
		{"just above cgnat is public", net.ParseIP("100.128.0.1"), remote, false},
		{"loopback from remote caller", net.ParseIP("127.0.0.1"), remote, true},
		{"loopback v6 from remote caller", net.ParseIP("::1"), remote, true},
		{"loopback with unknown caller", net.ParseIP("127.0.0.1"), nil, true},
		{"loopback from loopback caller", net.ParseIP("127.0.0.1"), loop, false},
		{"public v4", net.ParseIP("8.8.8.8"), remote, false},
		{"public v6", net.ParseIP("2001:4860:4860::8888"), remote, false},
	}
	for _, tc := range cases {
		got, reason := isForbiddenProbeTargetIP(tc.target, tc.caller)
		if got != tc.forbidden {
			t.Errorf("%s: forbidden=%v (reason %q), want %v", tc.name, got, reason, tc.forbidden)
		}
		if got && reason == "" {
			t.Errorf("%s: a forbidden target must come with a reason", tc.name)
		}
	}
}

// ---------------------------------------------------------------------------
// gateway authentication
// ---------------------------------------------------------------------------

func TestGatewayAcceptsOnlyChannelBoundMAC(t *testing.T) {
	cert := sha256.Sum256([]byte("real gateway certificate"))
	mitm := sha256.Sum256([]byte("attacker certificate"))
	nonce := bytes.Repeat([]byte{7}, 32)
	const tok1, tok2 = "first-token-0123456789", "second-token-0123456789"
	const payload = `{"node_id":"pc1","lan_ip":"192.168.1.5"}`
	gw := &Gateway{tokens: []string{tok1, tok2}, certSHA256: cert[:]}

	ok, slot, matched := gw.verifyAgentMAC(nonce, computeClientAuthMAC(tok2, nonce, cert[:], payload), payload)
	if !ok || slot != 2 || matched != tok2 {
		t.Fatalf("valid bound MAC for the 2nd rotation slot rejected: ok=%v slot=%d tok=%q", ok, slot, matched)
	}

	bad := map[string][]byte{
		"MAC bound to another certificate (relay through a MITM)": computeClientAuthMAC(tok1, nonce, mitm[:], payload),
		"wrong token":   computeClientAuthMAC("not-a-token-0123456789", nonce, cert[:], payload),
		"wrong nonce":   computeClientAuthMAC(tok1, bytes.Repeat([]byte{9}, 32), cert[:], payload),
		"other payload": computeClientAuthMAC(tok1, nonce, cert[:], `{"node_id":"evil"}`),
		"empty MAC":     {},
	}
	for name, mac := range bad {
		if ok, _, _ := gw.verifyAgentMAC(nonce, mac, payload); ok {
			t.Errorf("%s was accepted", name)
		}
	}

	// The pre-1.5 proof HMAC(token, nonce) is not bound to the certificate or payload and must not authenticate.
	legacy := hmac.New(sha256.New, []byte(tok1))
	legacy.Write(nonce)
	if ok, _, _ := gw.verifyAgentMAC(nonce, legacy.Sum(nil), payload); ok {
		t.Fatalf("legacy unbound MAC was accepted")
	}

	solo := &Gateway{token: "solo-token-0123456789", certSHA256: cert[:]}
	if ok, slot, _ := solo.verifyAgentMAC(nonce, computeClientAuthMAC("solo-token-0123456789", nonce, cert[:], payload), payload); !ok || slot != 1 {
		t.Fatalf("single -token fallback rejected a valid MAC (ok=%v slot=%d)", ok, slot)
	}
	if ok, _, _ := (&Gateway{certSHA256: cert[:]}).verifyAgentMAC(nonce, computeClientAuthMAC("", nonce, cert[:], payload), payload); ok {
		t.Fatalf("a gateway without any token must reject everything")
	}
}

func TestDecodeAgentAuthPayload(t *testing.T) {
	reg := decodeAgentAuthPayload(`{"node_id":"  PC-1 ","lan_ip":"192.168.1.5","mappings":[{"public_port":80,"target_port":8080,"proto":"tcp"}]}`)
	if reg.NodeID != "pc-1" || reg.LanIP != "192.168.1.5" {
		t.Fatalf("unexpected registration: %+v", reg)
	}
	if reg := decodeAgentAuthPayload(`{"lan_ip":"10.0.0.2"}`); reg.NodeID != "default" {
		t.Fatalf("missing node_id must fall back to \"default\", got %q", reg.NodeID)
	}
	if reg := decodeAgentAuthPayload("  192.168.1.9\n"); reg.NodeID != "default" || reg.LanIP != "192.168.1.9" {
		t.Fatalf("plain LAN IP payload: %+v", reg)
	}
}

func FuzzDecodeAgentAuthPayload(f *testing.F) {
	for _, seed := range []string{
		"", "192.168.1.5", "{}", `{"node_id":""}`, `{"node_id":"A","mappings":null}`,
		`{"node_id":"x","vhosts":[{}]}`, "{", `{"node_id":1}`, "\x00\xff", strings.Repeat("{", 100),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		reg := decodeAgentAuthPayload(raw) // must never panic on attacker-controlled input
		if reg.NodeID == "" {
			t.Fatalf("NodeID must never be empty (input %q)", raw)
		}
		if reg.NodeID != strings.ToLower(strings.TrimSpace(reg.NodeID)) {
			t.Fatalf("NodeID %q is not normalised", reg.NodeID)
		}
	})
}

func TestSanitizeNodeID(t *testing.T) {
	cases := map[string]string{
		"PC-1":                   "pc-1",
		"my home pc":             "my-home-pc",
		"  --a_b.c--  ":          "a_b.c",
		"../../etc/passwd":       "etcpasswd",
		"ünï":                    "n",
		"line\nbreak":            "linebreak",
		"":                       "",
		strings.Repeat("a", 100): strings.Repeat("a", 64),
	}
	for in, want := range cases {
		if got := sanitizeNodeID(in); got != want {
			t.Errorf("sanitizeNodeID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeAuthIPKey(t *testing.T) {
	if got := normalizeAuthIPKey("203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("v4: %q", got)
	}
	if got := normalizeAuthIPKey("::ffff:203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("v4-mapped must collapse to v4, got %q", got)
	}
	a, b := normalizeAuthIPKey("2001:db8:1:2::1"), normalizeAuthIPKey("2001:db8:1:2:ffff::9")
	if a != b {
		t.Fatalf("addresses in one /64 must share a rate-limit key: %q vs %q", a, b)
	}
	if c := normalizeAuthIPKey("2001:db8:1:3::1"); c == a {
		t.Fatalf("different /64 networks must not share a key")
	}
	if got := normalizeAuthIPKey("not-an-ip"); got != "not-an-ip" {
		t.Fatalf("garbage must pass through unchanged, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// agent-side certificate pinning
// ---------------------------------------------------------------------------

func TestAgentFingerprintPinning(t *testing.T) {
	withPinState(t, "")
	der := validCertDER(t)
	full := fingerprintHex(der)
	flip := func(s string) string {
		last := s[len(s)-1]
		repl := byte('0')
		if last == '0' {
			repl = '1'
		}
		return s[:len(s)-1] + string(repl)
	}
	verify := func(fp string, certs ...[]byte) error {
		cfg, err := makeAgentTLSForGateway(fp, "pin-test.invalid:4242")
		if err != nil {
			t.Fatalf("makeAgentTLSForGateway(%q): %v", fp, err)
		}
		return cfg.VerifyPeerCertificate(certs, nil)
	}

	if err := verify(full, der); err != nil {
		t.Errorf("full fingerprint should match: %v", err)
	}
	if err := verify(strings.ToUpper(full[:32]), der); err != nil {
		t.Errorf("128-bit upper-case prefix should match: %v", err)
	}
	if err := verify(full[:16], der); err != nil {
		t.Errorf("legacy 64-bit prefix must still be accepted (with a warning): %v", err)
	}
	if err := verify(flip(full), der); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("a different fingerprint must be rejected as a mismatch, got %v", err)
	}
	if err := verify(flip(full)+", "+full, der); err != nil {
		t.Errorf("any of several comma-separated pins may match: %v", err)
	}
	if err := verify(full); err == nil {
		t.Errorf("a handshake without a certificate must fail")
	}
	expired := selfSignedCertDER(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	if err := verify(fingerprintHex(expired), expired); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired certificate must be rejected even if the fingerprint matches, got %v", err)
	}

	for _, bad := range []string{"abc", strings.Repeat("zz", 16), full[:14], full + "00"} {
		if _, err := makeAgentTLSForGateway(bad, "pin-test.invalid:4242"); err == nil {
			t.Errorf("malformed -fingerprint %q must be rejected", bad)
		}
	}

	cfg, _ := makeAgentTLSForGateway(full, "pin-test.invalid:4242")
	if cfg.MinVersion < 0x0304 { // tls.VersionTLS13
		t.Errorf("agent must require TLS 1.3, got 0x%x", cfg.MinVersion)
	}
}

func TestAgentTOFUPinsSurviveRestart(t *testing.T) {
	pinFile := filepath.Join(t.TempDir(), "state", "known-gateways.json")
	withPinState(t, pinFile)
	logs := captureLog(t)
	const gw = "tofu.invalid:4242"
	certA, certB := validCertDER(t), validCertDER(t)

	newCfg := func() func([]byte) error {
		cfg, err := makeAgentTLSForGateway("", gw)
		if err != nil {
			t.Fatal(err)
		}
		return func(der []byte) error { return cfg.VerifyPeerCertificate([][]byte{der}, nil) }
	}

	if err := newCfg()(certA); err != nil {
		t.Fatalf("first use must be trusted: %v", err)
	}
	raw, err := os.ReadFile(pinFile)
	if err != nil {
		t.Fatalf("pin file was not written: %v", err)
	}
	var recs map[string]agentPinRecord
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("pin file is not valid JSON: %v", err)
	}
	if recs[gw].SHA256 != fingerprintHex(certA) || recs[gw].FirstSeen == "" {
		t.Fatalf("unexpected pin record: %+v", recs[gw])
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(pinFile); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("pin file must be mode 0600, got %v (err %v)", fi.Mode().Perm(), err)
		}
	}

	if err := newCfg()(certA); err != nil {
		t.Fatalf("the same certificate must stay trusted: %v", err)
	}
	if err := newCfg()(certB); err == nil || !strings.Contains(err.Error(), "MITM alert") || !strings.Contains(err.Error(), pinFile) {
		t.Fatalf("a changed certificate must be rejected with recovery instructions, got %v", err)
	}

	// New process: the pin has to come back from disk, so the changed certificate is still refused.
	simulateAgentRestart()
	if err := newCfg()(certB); err == nil {
		t.Fatalf("the pin was forgotten after a restart (TOFU gap)")
	}
	if err := newCfg()(certA); err != nil {
		t.Fatalf("the originally pinned certificate must still work after a restart: %v", err)
	}

	// A corrupt pin file must not crash the agent; it is reported and TOFU starts over.
	if err := os.WriteFile(pinFile, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	simulateAgentRestart()
	if err := newCfg()(certB); err != nil {
		t.Fatalf("with an unreadable pin file the first certificate seen is pinned again: %v", err)
	}
	if !strings.Contains(logs.String(), "unreadable gateway pin file") {
		t.Fatalf("a corrupt pin file must be reported in the log")
	}
}

func TestAgentTOFUInMemoryOnlyWithoutPinFile(t *testing.T) {
	withPinState(t, "")
	dir := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Skip("cannot chdir:", err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })

	cfg, err := makeAgentTLSForGateway("", "memory-only.invalid:1")
	if err != nil {
		t.Fatal(err)
	}
	a, b := validCertDER(t), validCertDER(t)
	if err := cfg.VerifyPeerCertificate([][]byte{a}, nil); err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyPeerCertificate([][]byte{b}, nil); err == nil {
		t.Fatalf("a changed certificate within the same process must still be rejected")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("no files may be written when persistence is off, found %d", len(entries))
	}
}

// ---------------------------------------------------------------------------
// gateway -direct redirector
// ---------------------------------------------------------------------------

func TestDirectRedirectorDoesNotLeakAgentIPOutsideLAN(t *testing.T) {
	const wan, lan = "203.0.113.10", "192.168.1.50"
	gw := &Gateway{
		agentPubIP: wan,
		agentLanIP: lan,
		agents:     map[string]*connectedAgent{"pc1": {nodeID: "pc1", pubIP: wan, lanIP: lan}},
	}
	oldPublic := defaultDirectPublic
	t.Cleanup(func() { defaultDirectPublic = oldPublic })

	do := func(h http.HandlerFunc, remote, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec
	}
	noLeak := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if strings.Contains(rec.Body.String(), wan) || strings.Contains(rec.Header().Get("Location"), wan) {
			t.Errorf("%s: the agent's public IP leaked: body=%q location=%q", name, rec.Body.String(), rec.Header().Get("Location"))
		}
	}

	defaultDirectPublic = false
	h := gw.directRedirectHandler("http", 8096, true)

	for _, tc := range []struct{ name, target string }{
		{"default agent", "/dash"},
		{"known node via ?node=", "/dash?node=pc1"},
		{"unknown node via ?node=", "/dash?node=nope"},
	} {
		rec := do(h, "198.51.100.7:40000", tc.target)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: a client outside the agent's LAN must get 403, got %d", tc.name, rec.Code)
		}
		noLeak(tc.name, rec)
	}

	// Known and unknown node IDs must be indistinguishable from outside (no enumeration oracle).
	a, b := do(h, "198.51.100.7:1", "/?node=pc1"), do(h, "198.51.100.7:1", "/?node=nope")
	if a.Code != b.Code || a.Body.String() != b.Body.String() {
		t.Errorf("node enumeration oracle: %d %q vs %d %q", a.Code, a.Body.String(), b.Code, b.Body.String())
	}

	for _, tc := range []struct{ name, remote string }{
		{"same /24 as the agent LAN", "192.168.1.77:5000"},
		{"same WAN IP as the agent", wan + ":5000"},
		{"loopback", "127.0.0.1:5000"},
		{"ipv6 loopback", "[::1]:5000"},
	} {
		rec := do(h, tc.remote, "/dash")
		if rec.Code != http.StatusTemporaryRedirect {
			t.Errorf("%s: expected a 307 to the LAN address, got %d", tc.name, rec.Code)
			continue
		}
		if loc := rec.Header().Get("Location"); loc != "http://"+lan+":8096/dash" {
			t.Errorf("%s: unexpected Location %q", tc.name, loc)
		}
	}

	if rec := do(gw.directRedirectHandler("http", 8096, false), wan+":5000", "/dash"); rec.Code != http.StatusForbidden {
		t.Errorf("with -same-lan=false a client sharing only the WAN IP is not LAN, got %d", rec.Code)
	}

	// Opt-in: -direct-public restores redirecting outside clients to the agent's public IP.
	defaultDirectPublic = true
	rec := do(h, "198.51.100.7:40000", "/dash")
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "http://"+wan+":8096/dash" {
		t.Errorf("-direct-public: got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// No agent connected: outsiders learn nothing, local clients see "offline".
	defaultDirectPublic = false
	empty := (&Gateway{agents: map[string]*connectedAgent{}}).directRedirectHandler("http", 8096, true)
	if rec := do(empty, "198.51.100.7:1", "/"); rec.Code != http.StatusForbidden {
		t.Errorf("offline gateway must not reveal agent presence to outsiders, got %d", rec.Code)
	}
	if rec := do(empty, "127.0.0.1:1", "/"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("offline gateway: expected 503 for a local client, got %d", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// listener hardening
// ---------------------------------------------------------------------------

func TestHardenedHTTPServerHasTimeouts(t *testing.T) {
	srv := newHardenedHTTPServer("127.0.0.1:0", http.NewServeMux())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes <= 0 {
		t.Fatalf("every timeout and the header limit must be set: %+v", srv)
	}
}

func TestDirectRedirectorReportsBindFailure(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	logs := captureLog(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Gateway{agents: map[string]*connectedAgent{}}).startDirectRedirector(ctx, busy.Addr().String(), nil, true)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("startDirectRedirector must return when the address is already in use")
	}
	out := logs.String()
	if !strings.Contains(out, "cannot start the direct redirector") {
		t.Fatalf("the bind failure must be logged as an error, got: %q", out)
	}
	if strings.Contains(out, "probe active") {
		t.Fatalf("it must not claim to be active after failing to bind: %q", out)
	}
}

func TestMetricsServerReportsBindFailure(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	logs := captureLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startMetricsServer(ctx, busy.Addr().String())
	out := logs.String()
	if !strings.Contains(out, "cannot listen") || strings.Contains(out, "observability server active") {
		t.Fatalf("expected an honest bind error and no 'active' message, got %q", out)
	}
}

func TestWarnIfWeakToken(t *testing.T) {
	logs := captureLog(t)
	warnIfWeakToken("hunter2, a-long-random-token-0123456789", "-token")
	out := logs.String()
	if !strings.Contains(out, "token #1") || !strings.Contains(out, "only 7 characters") {
		t.Fatalf("the short token must be flagged, got %q", out)
	}
	if strings.Contains(out, "token #2") {
		t.Fatalf("the long token must not be flagged: %q", out)
	}
	if strings.Contains(out, "hunter2") {
		t.Fatalf("the warning must never print the token itself: %q", out)
	}
}
