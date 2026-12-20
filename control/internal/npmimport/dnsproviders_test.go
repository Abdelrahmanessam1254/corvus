package npmimport

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// NPM certificates on Route 53, Google Cloud DNS and RFC2136 come with their credentials
// as NPM stores them: an AWS credentials file, the service account key JSON alone, and
// certbot-dns-rfc2136's keys.
func TestReadNewDNSProviders(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	sa, _ := json.MarshalIndent(map[string]string{"type": "service_account", "project_id": "npm-dns-project",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "acme@npm-dns-project.iam.gserviceaccount.com"}, "", "  ")
	creds := map[string]string{
		"route53": "[default]\naws_access_key_id=AKIAZ3EXAMPLEKEY0001\naws_secret_access_key=q8Vh2Lr9TzX4mWb7Kc1Nf6Ys3Pd0Ge5Ju2Ia8Ho+",
		"google":  string(sa),
		"rfc2136": "# Target DNS server\ndns_rfc2136_server = 192.0.2.1\n# Target DNS port\ndns_rfc2136_port = 53\n# TSIG key name\ndns_rfc2136_name = keyname.\n" +
			"# TSIG key secret\ndns_rfc2136_secret = c2VjcmV0LXRzaWcta2V5LXZhbHVlLTEyMzQ1Ng==\n# TSIG key algorithm\ndns_rfc2136_algorithm = HMAC-SHA512",
	}
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(data, "database.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(npmSchema); err != nil {
		t.Fatal(err)
	}
	id := 10
	for provider, text := range creds {
		meta, _ := json.Marshal(map[string]any{"dns_challenge": true, "dns_provider": provider, "dns_provider_credentials": text})
		if _, err := db.Exec(`INSERT INTO certificate VALUES (?, 1, 'letsencrypt', ?, '["x.example.com"]', ?, 0)`, id, provider, string(meta)); err != nil {
			t.Fatal(err)
		}
		id++
	}
	db.Close()
	snap, err := Read(context.Background(), Source{DataDir: data, LetsEncryptDir: filepath.Join(root, "letsencrypt")})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range snap.Certificates {
		text, ok := creds[c.DNSProvider]
		if !ok {
			continue
		}
		seen++
		if c.DNSCredentials == nil || len(c.DNSCredentials.Values) == 0 {
			t.Fatalf("%s: credentials not imported: %v", c.DNSProvider, c.Warnings)
		}
		for _, w := range c.Warnings {
			if w != "certificate files not found (mount NPM's /etc/letsencrypt and /data read-only)" {
				t.Fatalf("%s: %s", c.DNSProvider, w)
			}
		}
		if c.DNSProvider == "google" && c.DNSCredentials.Values["dns_google_credentials"] != text {
			t.Fatal("google key changed")
		}
	}
	if seen != 3 {
		t.Fatalf("%d of 3 certificates", seen)
	}
}
