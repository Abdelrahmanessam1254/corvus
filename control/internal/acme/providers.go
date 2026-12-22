package acme

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/desec"
	"github.com/go-acme/lego/v4/providers/dns/digitalocean"
	"github.com/go-acme/lego/v4/providers/dns/duckdns"
	"github.com/go-acme/lego/v4/providers/dns/gandiv5"
	"github.com/go-acme/lego/v4/providers/dns/godaddy"
	"github.com/go-acme/lego/v4/providers/dns/hetzner"
	"github.com/go-acme/lego/v4/providers/dns/namecheap"
	"github.com/go-acme/lego/v4/providers/dns/transip"

	"corvus/control/internal/secretfile"
)

// Provider describes a supported DNS-01 provider and the credential template
// shown in the UI. Credentials use certbot's ini keys, so values copied from
// Nginx Proxy Manager work unchanged (NPM uses the same provider ids).
//
// Most providers are lego's. RFC2136 (BIND9 and other servers with TSIG dynamic
// updates) is Corvus's own small client on github.com/miekg/dns (rfc2136.go): lego's
// brings a Kerberos stack and MPL-2.0 modules. Amazon Route 53 and Google Cloud DNS use
// lego's providers and their vendor SDKs (all Apache-2.0, MIT or BSD); each adds about
// 5-6 MB to corvus-control. Azure and IONOS are still left out.
type Provider struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Template string `json:"credentials_template"`

	// oneOf lists alternative required key sets; any complete set is accepted.
	oneOf [][]string
	// optional are keys that are kept when present but never required.
	optional []string
	// pathKeys are keys whose plain absolute path is taken as a file reference
	// (certbot plugins take a file path there, see secretfile).
	pathKeys []string
	// check validates the parsed values at save time, with file references read.
	// Its errors name the key but never quote a value.
	check func(v map[string]string) error
	// jsonKey takes a text that is a JSON object alone (after comments at most) as
	// this key's value: NPM keeps a Google service account key so.
	jsonKey string
	// keyFiles are keys holding a private key that lego reads from a file (see keyfile.go);
	// build gets them as a file path.
	keyFiles []string
	build    func(v map[string]string) (challenge.Provider, error)
}

// PlaceholderToken is the example value in the templates; it is rejected so a
// forgotten edit fails at save time instead of during issuance.
const PlaceholderToken = "0123456789abcdef0123456789abcdef01234567"

func tmpl(lines ...string) string {
	return strings.ReplaceAll(strings.Join(lines, "\n"), "TOKEN", PlaceholderToken)
}

// MinPropagation is the shortest time Corvus waits for the DNS-01 record to appear on the
// domain's authoritative name servers. lego's defaults (1–2 minutes for several providers)
// are too short for some DNS hosts; issuance runs in the background, so waiting longer
// only delays a failure.
const MinPropagation = 10 * time.Minute

func atLeast(d *time.Duration) {
	if *d < MinPropagation {
		*d = MinPropagation
	}
}

var Providers = []Provider{
	{ID: "cloudflare", Name: "Cloudflare",
		Template: tmpl("# Cloudflare API token (Zone · DNS · Edit)", "dns_cloudflare_api_token=TOKEN"),
		oneOf:    [][]string{{"dns_cloudflare_api_token"}, {"dns_cloudflare_email", "dns_cloudflare_api_key"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := cloudflare.NewDefaultConfig()
			cfg.AuthToken = v["dns_cloudflare_api_token"]
			if cfg.AuthToken == "" {
				cfg.AuthEmail, cfg.AuthKey = v["dns_cloudflare_email"], v["dns_cloudflare_api_key"]
			}
			atLeast(&cfg.PropagationTimeout)
			return cloudflare.NewDNSProviderConfig(cfg)
		}},
	{ID: "desec", Name: "deSEC",
		Template: tmpl("# deSEC API token (desec.io · Token management)", "dns_desec_token=TOKEN"),
		oneOf:    [][]string{{"dns_desec_token"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := desec.NewDefaultConfig()
			cfg.Token = v["dns_desec_token"]
			atLeast(&cfg.PropagationTimeout)
			return desec.NewDNSProviderConfig(cfg)
		}},
	{ID: "digitalocean", Name: "DigitalOcean",
		Template: tmpl("# DigitalOcean API token (read & write)", "dns_digitalocean_token=TOKEN"),
		oneOf:    [][]string{{"dns_digitalocean_token"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := digitalocean.NewDefaultConfig()
			cfg.AuthToken = v["dns_digitalocean_token"]
			atLeast(&cfg.PropagationTimeout)
			return digitalocean.NewDNSProviderConfig(cfg)
		}},
	{ID: "duckdns", Name: "DuckDNS",
		Template: tmpl("# DuckDNS token", "dns_duckdns_token=TOKEN"),
		oneOf:    [][]string{{"dns_duckdns_token"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := duckdns.NewDefaultConfig()
			cfg.Token = v["dns_duckdns_token"]
			atLeast(&cfg.PropagationTimeout)
			return duckdns.NewDNSProviderConfig(cfg)
		}},
	{ID: "gandi", Name: "Gandi",
		Template: tmpl("# Gandi personal access token (Domain · Manage technical configurations)", "dns_gandi_token=TOKEN", "# or the legacy API key: dns_gandi_api_key="),
		oneOf:    [][]string{{"dns_gandi_token"}, {"dns_gandi_api_key"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := gandiv5.NewDefaultConfig()
			cfg.PersonalAccessToken, cfg.APIKey = v["dns_gandi_token"], v["dns_gandi_api_key"]
			atLeast(&cfg.PropagationTimeout)
			return gandiv5.NewDNSProviderConfig(cfg)
		}},
	{ID: "godaddy", Name: "GoDaddy",
		Template: tmpl("# GoDaddy production API key and secret", "dns_godaddy_key=TOKEN", "dns_godaddy_secret="),
		oneOf:    [][]string{{"dns_godaddy_key", "dns_godaddy_secret"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := godaddy.NewDefaultConfig()
			cfg.APIKey, cfg.APISecret = v["dns_godaddy_key"], v["dns_godaddy_secret"]
			atLeast(&cfg.PropagationTimeout)
			return godaddy.NewDNSProviderConfig(cfg)
		}},
	googleEntry,
	{ID: "hetzner", Name: "Hetzner",
		Template: tmpl("# Hetzner Cloud API token (read & write)", "dns_hetzner_cloud_token=TOKEN", "# or a legacy DNS Console token: dns_hetzner_api_token="),
		oneOf:    [][]string{{"dns_hetzner_cloud_token"}, {"dns_hetzner_api_token"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := hetzner.NewDefaultConfig()
			// certbot-dns-hetzner (used by NPM) calls the legacy DNS Console token dns_hetzner_api_token.
			cfg.APIToken, cfg.APIKey = v["dns_hetzner_cloud_token"], v["dns_hetzner_api_token"]
			if cfg.APIToken != "" {
				cfg.APIKey = ""
			}
			atLeast(&cfg.PropagationTimeout)
			return hetzner.NewDNSProviderConfig(cfg)
		}},
	{ID: "namecheap", Name: "Namecheap",
		Template: tmpl("# Namecheap API user and key (the server's public IP must be whitelisted)", "dns_namecheap_username=", "dns_namecheap_api_key=TOKEN"),
		oneOf:    [][]string{{"dns_namecheap_username", "dns_namecheap_api_key"}},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := namecheap.NewDefaultConfig()
			cfg.APIUser, cfg.APIKey = v["dns_namecheap_username"], v["dns_namecheap_api_key"]
			atLeast(&cfg.PropagationTimeout)
			return namecheap.NewDNSProviderConfig(cfg)
		}},
	rfc2136Entry,
	route53Entry,
	{ID: "transip", Name: "TransIP",
		Template: "# TransIP account name and API private key (control panel · Account · API)\n" +
			"# or the key from a file: dns_transip_key=file:/run/secrets/transip.key\n" +
			"dns_transip_username=\ndns_transip_key=" + PlaceholderKey,
		// dns_transip_key_file is certbot-dns-transip's key (a path); it is taken as a file reference
		oneOf:    [][]string{{"dns_transip_username", "dns_transip_key"}, {"dns_transip_username", "dns_transip_key_file"}},
		keyFiles: []string{"dns_transip_key", "dns_transip_key_file"},
		build: func(v map[string]string) (challenge.Provider, error) {
			cfg := transip.NewDefaultConfig()
			cfg.AccountName, cfg.PrivateKeyPath = v["dns_transip_username"], v["dns_transip_key"]
			if cfg.PrivateKeyPath == "" {
				cfg.PrivateKeyPath = v["dns_transip_key_file"]
			}
			atLeast(&cfg.PropagationTimeout)
			return transip.NewDNSProviderConfig(cfg)
		}},
}

// ProviderByID returns the provider with the given id.
func ProviderByID(id string) (*Provider, bool) {
	for i := range Providers {
		if Providers[i].ID == id {
			return &Providers[i], true
		}
	}
	return nil, false
}

// ParseCredentials reads certbot-style "key = value" credentials for a provider and
// keeps the keys that provider uses. A value can be a file reference
// ("file:/run/secrets/name", see secretfile): the reference is kept and the file is
// read each time a certificate is issued, here only checked. A PEM private key may
// span several lines, starting after the = or on the next line: the value runs on
// to its END line. The value of a provider's jsonKey starting with { runs on until its
// braces balance, and the key may be left out before it. INI section lines
// ("[default]", as in an AWS credentials file) are skipped.
func ParseCredentials(provider, text string) (Credentials, error) {
	p, ok := ProviderByID(provider)
	if !ok {
		return Credentials{}, errors.New("unsupported DNS provider")
	}
	if p.jsonKey != "" {
		text = bareJSON(text, p.jsonKey)
	}
	kv, err := parseINI(text, p.jsonKey)
	if err != nil {
		return Credentials{}, err
	}
	values := map[string]string{}
	keys := slices.Concat(slices.Concat(p.oneOf...), p.optional)
	for _, k := range keys {
		v := kv[k]
		if v == PlaceholderToken || v == PlaceholderKey || strings.Contains(v, PlaceholderToken) {
			return Credentials{}, fmt.Errorf("replace the example value of %s with your %s credentials", k, p.Name)
		}
		if v != "" && slices.Contains(p.pathKeys, k) && strings.HasPrefix(v, "/") {
			v = secretfile.Prefix + v
		}
		if v != "" && slices.Contains(p.keyFiles, k) {
			pk, err := parseKey(k, v)
			if err != nil {
				return Credentials{}, fmt.Errorf("%s: %w", k, err)
			}
			v = pk
		}
		if err := secretfile.Check(v); err != nil {
			return Credentials{}, fmt.Errorf("%s: %w", k, err)
		}
		if v != "" {
			values[k] = v
		}
	}
	for _, set := range p.oneOf {
		complete := true
		for _, k := range set {
			complete = complete && values[k] != ""
		}
		if !complete {
			continue
		}
		if p.check != nil {
			r, err := Credentials{Values: values}.resolved(p.keyFiles)
			if err != nil {
				return Credentials{}, err
			}
			if err := p.check(r.Values); err != nil {
				return Credentials{}, err
			}
		}
		c := Credentials{Values: values}
		if provider == "cloudflare" { // stored in the original fields for older versions
			c = Credentials{APIToken: values["dns_cloudflare_api_token"], Email: values["dns_cloudflare_email"], APIKey: values["dns_cloudflare_api_key"]}
		}
		return c, nil
	}
	alts := make([]string, len(p.oneOf))
	for i, set := range p.oneOf {
		alts[i] = strings.Join(set, " + ")
	}
	return Credentials{}, fmt.Errorf("%s needs %s", p.Name, strings.Join(alts, " or "))
}

// bareJSON turns a JSON object given without its key into the value of key, and
// returns any other text unchanged. Comments, sections and one-line "k = v" settings may
// come before it, and "key =" alone on the line before it.
func bareJSON(text, key string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") ||
			strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
		case strings.HasPrefix(line, "{"):
			return strings.Join(lines[:i], "\n") + "\n" + key + "=" + strings.Join(lines[i:], "\n")
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return text
			}
			if strings.TrimSpace(k) == key {
				if strings.TrimSpace(v) != "" {
					return text
				}
				lines[i] = "" // the JSON is on the next lines
			}
		}
	}
	return text
}

// parseINI reads "key = value" lines (see ParseCredentials) into a map. Only jsonKey's
// value may be JSON spanning several lines; any other value ends at its line.
func parseINI(text, jsonKey string) (map[string]string, error) {
	kv := map[string]string{}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") ||
			strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("each line must be key = value")
		}
		v = strings.TrimSpace(v)
		if jsonKey != "" && strings.TrimSpace(k) == jsonKey && strings.HasPrefix(v, "{") { // JSON: kept as it is, quotes included
			for depth := jsonDepth(v); depth > 0 && i+1 < len(lines); depth = jsonDepth(v) {
				i++
				v += "\n" + strings.TrimRight(lines[i], "\r")
			}
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
			continue
		}
		v = strings.Trim(v, `"'`)
		if v == "" { // the PEM key may start on the next line
			for j := i + 1; j < len(lines); j++ {
				next := strings.Trim(strings.TrimSpace(lines[j]), `"'`)
				if next == "" {
					continue
				}
				if strings.HasPrefix(next, "-----BEGIN ") {
					i, v = j, next
				}
				break
			}
		}
		if strings.HasPrefix(v, "-----BEGIN ") {
			for !strings.Contains(v, "-----END ") && i+1 < len(lines) {
				i++
				v += "\n" + strings.Trim(strings.TrimSpace(lines[i]), `"'`)
			}
		}
		kv[strings.TrimSpace(k)] = v
	}
	return kv, nil
}

// jsonDepth returns how many braces are still open in the start of a JSON object;
// braces inside strings are not counted.
func jsonDepth(s string) int {
	depth, inString, escaped := 0, false, false
	for _, r := range s {
		switch {
		case escaped:
			escaped = false
		case inString && r == '\\':
			escaped = true
		case r == '"':
			inString = !inString
		case inString:
		case r == '{':
			depth++
		case r == '}':
			depth--
		}
	}
	return depth
}

// values returns the credentials as certbot keys (Cloudflare's are stored in named fields).
func (c Credentials) values() map[string]string {
	if c.Values != nil {
		return c.Values
	}
	return map[string]string{"dns_cloudflare_api_token": c.APIToken, "dns_cloudflare_email": c.Email, "dns_cloudflare_api_key": c.APIKey}
}

// keyFilesOf returns the provider's key file keys (nil for an unknown provider).
func keyFilesOf(provider string) []string {
	if p, ok := ProviderByID(provider); ok {
		return p.keyFiles
	}
	return nil
}

// dnsProvider builds the lego DNS-01 provider for stored credentials. A private key
// entered as text is written to a new file in keyDir for the time it takes to build
// the provider (see keyFile).
func dnsProvider(provider string, c Credentials, keyDir string) (challenge.Provider, error) {
	p, ok := ProviderByID(provider)
	if !ok {
		return nil, fmt.Errorf("DNS provider %q is not supported", provider)
	}
	v := c.values()
	if len(p.keyFiles) > 0 {
		v = maps.Clone(v)
		for _, k := range p.keyFiles {
			if v[k] == "" {
				continue
			}
			path, remove, err := keyFile(v[k], keyDir)
			if err != nil {
				return nil, fmt.Errorf("DNS credential %s: %w", k, err)
			}
			defer remove()
			v[k] = path
		}
	}
	return p.build(v)
}

// SetResolvers makes lego's DNS-01 checks (zone lookup, nameserver lookup, propagation
// polling) ask these recursive servers instead of those in /etc/resolv.conf. Each entry is
// a host:port. lego keeps the list in a package-level variable, so call this once at startup,
// not per order. With no servers it does nothing and lego keeps the system resolvers.
func SetResolvers(servers []string) error {
	if len(servers) == 0 {
		return nil
	}
	return dns01.AddRecursiveNameservers(servers)(nil)
}
