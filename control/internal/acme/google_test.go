package acme

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// testGoogleKey returns a service account key JSON with a fresh RSA key.
func testGoogleKey(t *testing.T, project string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	key := map[string]string{
		"type": "service_account", "project_id": project, "private_key_id": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "acme-dns@" + project + ".iam.gserviceaccount.com", "client_id": "112233445566778899",
		"token_uri": "https://oauth2.googleapis.com/token",
	}
	if project == "" {
		delete(key, "project_id")
		key["client_email"] = "acme-dns@x.iam.gserviceaccount.com"
	}
	b, _ := json.MarshalIndent(key, "", "  ")
	return string(b)
}

// Errors are redacted with the key JSON and its parts, which can be quoted on their own.
func TestRedactGoogleKey(t *testing.T) {
	sa := testGoogleKey(t, "my-dns-project")
	var key map[string]string
	_ = json.Unmarshal([]byte(sa), &key)
	pemLines := strings.Split(key["private_key"], "\n")
	cred := Credentials{Values: map[string]string{"dns_google_credentials": sa, "dns_google_project": "my-dns-project"}}
	escaped, _ := json.Marshal(key["private_key"])
	msg := "googlecloud: oauth2: cannot fetch token: key " + string(escaped) + " line " + pemLines[3] + " for " + key["client_email"] +
		" id " + key["private_key_id"] + " in project my-dns-project; whole: " + sa
	got := redactError(msg, cred)
	for _, leak := range []string{pemLines[3], key["client_email"], key["private_key_id"], "BEGIN PRIVATE KEY", "MII"} {
		if strings.Contains(got, leak) {
			t.Fatalf("%q leaked in %q", leak, got)
		}
	}
	if !strings.Contains(got, "my-dns-project") {
		t.Fatalf("project redacted: %q", got)
	}
}

// The token endpoint is Google's, whatever the key says: a key's token_uri would
// otherwise make corvus-control POST to any URL (loopback, cloud metadata, internal
// hosts) and keep the answer in the certificate error.
func TestGoogleTokenURI(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, `{"internal":"SECRET-INTERNAL-DATA"}`, http.StatusBadRequest)
	}))
	defer srv.Close()
	withField := func(k, v string) string {
		var key map[string]string
		_ = json.Unmarshal([]byte(testGoogleKey(t, "my-project1")), &key)
		if v == "" {
			delete(key, k)
		} else {
			key[k] = v
		}
		b, _ := json.Marshal(key)
		return string(b)
	}
	for _, sa := range []string{withField("token_uri", srv.URL+"/internal/admin"), withField("token_uri", "http://oauth2.googleapis.com/token"),
		withField("token_uri", "https://oauth2.googleapis.com.evil.example/token"), withField("universe_domain", "evil.example")} {
		if _, err := ParseCredentials("google", sa); err == nil || !strings.Contains(err.Error(), "dns_google_credentials") || strings.Contains(err.Error(), srv.URL) {
			t.Errorf("accepted or quoted: %v", err)
		}
		// a key stored before the check (or edited in the database) is not used either
		if _, err := dnsProvider("google", Credentials{Values: map[string]string{"dns_google_credentials": sa}}, ""); err == nil {
			t.Error("provider built")
		}
	}
	for _, sa := range []string{withField("token_uri", ""), withField("universe_domain", "googleapis.com")} {
		if _, err := ParseCredentials("google", sa); err != nil {
			t.Errorf("refused: %v", err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the key's token_uri", hits.Load())
	}
}

// Only the stored key and project are used: GCE_* variables that the default config
// reads (debug logging of requests, private zones, TTL) are reset.
func TestGoogleIgnoresEnvironment(t *testing.T) {
	t.Setenv("GCE_DEBUG", "true")
	t.Setenv("GCE_ALLOW_PRIVATE_ZONE", "true")
	t.Setenv("GCE_TTL", "5")
	t.Setenv("GCE_PROJECT", "env-project")
	cfg, err := googleConfig(map[string]string{"dns_google_credentials": testGoogleKey(t, "my-dns-project")})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Debug || cfg.AllowPrivateZone || cfg.TTL != 120 || cfg.Project != "my-dns-project" || cfg.PropagationTimeout < MinPropagation {
		t.Fatalf("%+v", cfg)
	}
}
