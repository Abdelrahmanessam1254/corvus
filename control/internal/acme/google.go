package acme

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"regexp"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/providers/dns/gcloud"
	"golang.org/x/oauth2/google"
)

// Google Cloud DNS (#1030) with a service account key. certbot-dns-google takes the
// key as a file path (dns_google_credentials); NPM keeps the key JSON itself. Both are
// accepted: a path becomes a file reference (read at issuance), pasted JSON is stored
// sealed like any other secret. Errors never quote the key or any part of it.

const googleDNSScope = "https://www.googleapis.com/auth/ndev.clouddns.readwrite"

var googleProject = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

var googleEntry = Provider{ID: "google", Name: "Google Cloud DNS",
	Template: tmpl("# Service account key JSON (paste it, or: dns_google_credentials=file:/run/secrets/gcp-dns.json)",
		"dns_google_credentials={",
		`  "type": "service_account",`,
		`  "project_id": "my-project",`,
		`  "private_key": "TOKEN",`,
		`  "client_email": "acme-dns@my-project.iam.gserviceaccount.com"`,
		"}",
		"# optional: dns_google_project=   (default: project_id from the key)"),
	oneOf:    [][]string{{"dns_google_credentials"}},
	optional: []string{"dns_google_project"},
	pathKeys: []string{"dns_google_credentials"},
	jsonKey:  "dns_google_credentials",
	check: func(v map[string]string) error {
		_, err := googleKey(v)
		return err
	},
	build: func(v map[string]string) (challenge.Provider, error) {
		cfg, err := googleConfig(v)
		if err != nil {
			return nil, err
		}
		return gcloud.NewDNSProviderConfig(cfg)
	},
}

// googleConfig returns the lego configuration for the credentials.
func googleConfig(v map[string]string) (*gcloud.Config, error) {
	project, err := googleKey(v)
	if err != nil {
		return nil, err
	}
	jwt, err := google.JWTConfigFromJSON([]byte(v["dns_google_credentials"]), googleDNSScope)
	if err != nil {
		return nil, errors.New("dns_google_credentials: the service account key can't be read")
	}
	// the token comes from Google, whatever the key says (googleKey refuses another
	// token_uri; this keeps a key stored without that check from redirecting it)
	jwt.TokenURL = google.JWTTokenURL
	cfg := gcloud.NewDefaultConfig()
	// only the credentials count, never GCE_* variables: the project and zone, but also
	// request logging (GCE_DEBUG), private zones and the TTL
	cfg.Project, cfg.ZoneID, cfg.ImpersonateServiceAccount = project, "", ""
	cfg.Debug, cfg.AllowPrivateZone, cfg.TTL = false, false, dns01.DefaultTTL
	cfg.HTTPClient = jwt.Client(context.Background())
	atLeast(&cfg.PropagationTimeout)
	return cfg, nil
}

// googleKey checks the service account key and returns the project to use.
func googleKey(v map[string]string) (string, error) {
	var key struct {
		Type        string `json:"type"`
		ProjectID   string `json:"project_id"`
		PrivateKey  string `json:"private_key"`
		ClientEmail string `json:"client_email"`
		TokenURI    string `json:"token_uri"`
		Universe    string `json:"universe_domain"`
	}
	if err := json.Unmarshal([]byte(v["dns_google_credentials"]), &key); err != nil {
		return "", errors.New("dns_google_credentials is not a service account key in JSON (IAM · Service accounts · Keys · Add key · JSON)")
	}
	if key.Type != "service_account" {
		return "", errors.New(`dns_google_credentials is not a service account key ("type": "service_account")`)
	}
	if key.ClientEmail == "" {
		return "", errors.New("dns_google_credentials has no client_email")
	}
	// the token endpoint is taken from the key: anything but Google's would make
	// corvus-control send the signed request (and keep the answer) elsewhere
	if key.TokenURI != "" && key.TokenURI != google.JWTTokenURL {
		return "", errors.New("dns_google_credentials has a token_uri other than Google's (" + google.JWTTokenURL + ")")
	}
	if key.Universe != "" && key.Universe != "googleapis.com" {
		return "", errors.New(`dns_google_credentials is for another universe_domain than Google Cloud ("googleapis.com")`)
	}
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		return "", errors.New("dns_google_credentials has no private_key in PEM format")
	}
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		return "", errors.New("dns_google_credentials has a private_key that is not a PKCS #8 private key")
	}
	project := key.ProjectID
	if p := v["dns_google_project"]; p != "" {
		project = p
	}
	if project == "" {
		return "", errors.New("dns_google_credentials has no project_id; set dns_google_project")
	}
	if !googleProject.MatchString(project) {
		return "", errors.New("the Google Cloud project ID must be 6-30 lower-case letters, digits and hyphens (dns_google_project)")
	}
	return project, nil
}
