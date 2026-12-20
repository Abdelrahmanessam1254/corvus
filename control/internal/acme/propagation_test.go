package acme

import (
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge"
)

// Every DNS provider waits at least MinPropagation for the record (#200); longer
// provider defaults (Gandi, Namecheap) are kept.
func TestDNSPropagationTimeout(t *testing.T) {
	values := map[string]string{
		"dns_cloudflare_api_token": "t", "dns_digitalocean_token": "t", "dns_duckdns_token": "t",
		"dns_gandi_token": "t", "dns_godaddy_key": "k", "dns_godaddy_secret": "s",
		"dns_hetzner_cloud_token": "t", "dns_namecheap_username": "u", "dns_namecheap_api_key": "k",
		"dns_desec_token": "t", "dns_transip_username": "u", "dns_transip_key": testKeyFile(t, t.TempDir()),
		"dns_rfc2136_server": "192.0.2.1", "dns_rfc2136_name": "acme-key.", "dns_rfc2136_secret": testTSIG,
		"dns_google_credentials": testGoogleKey(t, "my-dns-project"), "dns_google_project": "my-dns-project",
		"aws_access_key_id": testAWSKeyID, "aws_secret_access_key": testAWSSecret, "aws_region": "eu-west-1",
	}
	longer := map[string]time.Duration{"gandi": 20 * time.Minute, "namecheap": time.Hour}
	for _, p := range Providers {
		prov, err := p.build(values)
		if err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
		pt, ok := prov.(challenge.ProviderTimeout)
		if !ok {
			t.Fatalf("%s: no propagation timeout", p.ID)
		}
		timeout, interval := pt.Timeout()
		want := MinPropagation
		if d, ok := longer[p.ID]; ok {
			want = d
		}
		if timeout != want || interval <= 0 || interval > time.Minute {
			t.Errorf("%s: timeout %v interval %v, want timeout %v", p.ID, timeout, interval, want)
		}
		// an order still waiting for the record is not cut off by issueTimeout: the
		// account, challenge and finalisation steps need time around the wait
		if issueTimeout < timeout+10*time.Minute {
			t.Errorf("%s: issueTimeout %v is too short for a propagation wait of %v", p.ID, issueTimeout, timeout)
		}
	}
	d := 30 * time.Minute
	if atLeast(&d); d != 30*time.Minute {
		t.Fatal("a longer timeout was shortened")
	}
}
