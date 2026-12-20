package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// INI section lines are skipped (NPM's route53 template starts with [default]) and the
// JSON key's value starting with { runs on until its braces balance.
func TestParseINI(t *testing.T) {
	kv, err := parseINI("[default]\nkey_a = one\n\njson = {\n  \"a\": \"}{\\\"\",\n  \"b\": {\"c\": 1}\n}\nkey_b='two'\n", "json")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"key_a": "one", "key_b": "two", "json": "{\n  \"a\": \"}{\\\"\",\n  \"b\": {\"c\": 1}\n}"}
	if len(kv) != len(want) {
		t.Fatalf("got %q", kv)
	}
	for k, v := range want {
		if kv[k] != v {
			t.Fatalf("%s: got %q, want %q", k, kv[k], v)
		}
	}
	// an unbalanced value takes the rest of the text
	if kv, _ := parseINI("json = {\"a\": 1\nb = 2", "json"); kv["json"] != "{\"a\": 1\nb = 2" || kv["b"] != "" {
		t.Fatalf("got %q", kv)
	}
	if _, err := parseINI("[default]\nnot a pair", ""); err == nil {
		t.Fatal("line without = accepted")
	}
	if d := jsonDepth(`{"a": "{"}`); d != 0 {
		t.Fatalf("depth %d", d)
	}
}

// Only the JSON key's value may span lines: any other value starting with { ends at
// its line, as before, so the keys after it are not lost.
func TestParseINIBraceValue(t *testing.T) {
	cred, err := ParseCredentials("cloudflare", "dns_cloudflare_api_token = {abc\ndns_cloudflare_email = x")
	if err != nil || cred.APIToken != "{abc" || cred.Email != "x" {
		t.Fatalf("%+v %v", cred, err)
	}
	kv, _ := parseINI("other = {\"a\": 1\njson = {\n}\nb = 2", "json")
	if kv["other"] != "{\"a\": 1" || kv["json"] != "{\n}" || kv["b"] != "2" {
		t.Fatalf("got %q", kv)
	}
}

// A placeholder anywhere in a value is rejected, not only a value that is the placeholder.
func TestPlaceholderInsideValue(t *testing.T) {
	_, err := ParseCredentials("duckdns", "dns_duckdns_token = x"+PlaceholderToken)
	if err == nil || !strings.Contains(err.Error(), "replace the example value of dns_duckdns_token") {
		t.Fatal(err)
	}
}

// The templates are rejected until edited; filled in, they parse and build a provider
// (without any network access).
func TestNewProviderTemplates(t *testing.T) {
	sa := testGoogleKey(t, "my-dns-project")
	filled := map[string]string{
		"route53": "aws_access_key_id=" + testAWSKeyID + "\naws_secret_access_key=" + testAWSSecret,
		"google":  "dns_google_credentials=" + sa,
		"rfc2136": "dns_rfc2136_server = 192.0.2.1\ndns_rfc2136_port = 53\ndns_rfc2136_name = acme-key.\ndns_rfc2136_secret = " + testTSIG + "\ndns_rfc2136_algorithm = HMAC-SHA512",
	}
	for id, text := range filled {
		p, ok := ProviderByID(id)
		if !ok {
			t.Fatalf("%s missing", id)
		}
		if _, err := ParseCredentials(id, p.Template); err == nil || !strings.Contains(err.Error(), "replace the example value") {
			t.Fatalf("%s: template accepted: %v", id, err)
		}
		// the template with its example replaced is accepted as it is (comments included)
		cred, err := ParseCredentials(id, text)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		prov, err := dnsProvider(id, cred, "")
		if err != nil || prov == nil {
			t.Fatalf("%s: build: %v", id, err)
		}
	}
	if !slices.IsSortedFunc(Providers, func(a, b Provider) int { return strings.Compare(a.ID, b.ID) }) {
		t.Fatal("Providers are not sorted by id")
	}
	// the Route 53 template with its two values filled in
	p, _ := ProviderByID("route53")
	text := strings.Replace(strings.Replace(p.Template, "aws_access_key_id=", "aws_access_key_id="+testAWSKeyID, 1), PlaceholderToken, testAWSSecret, 1)
	if _, err := ParseCredentials("route53", text); err != nil {
		t.Fatal(err)
	}
	// the Google template with the key pasted in place of the example
	p, _ = ProviderByID("google")
	text = p.Template[:strings.Index(p.Template, "{")] + sa + p.Template[strings.LastIndex(p.Template, "}")+1:]
	if _, err := ParseCredentials("google", text); err != nil {
		t.Fatal(err)
	}
}

// Every validation error names the key and never quotes a secret.
func TestNewProviderChecks(t *testing.T) {
	aws := func(extra string) string {
		return "aws_access_key_id=" + testAWSKeyID + "\naws_secret_access_key=" + testAWSSecret + "\n" + extra
	}
	tsig := func(extra string) string {
		return "dns_rfc2136_server=ns1.example.com\ndns_rfc2136_name=acme-key\ndns_rfc2136_secret=" + testTSIG + "\n" + extra
	}
	sa := testGoogleKey(t, "my-dns-project")
	var key map[string]string
	_ = json.Unmarshal([]byte(sa), &key)
	saWith := func(field, value string) string {
		k := maps.Clone(key)
		if value == "" {
			delete(k, field)
		} else {
			k[field] = value
		}
		b, _ := json.Marshal(k)
		return "dns_google_credentials=" + string(b)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ecKey)
	cases := []struct{ provider, text, want string }{
		{"route53", "aws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key=" + testAWSSecret, "replace the example value of aws_access_key_id"},
		{"route53", "aws_access_key_id=" + testAWSKeyID + "\naws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "replace the example value of aws_secret_access_key"},
		{"route53", "aws_access_key_id=ASIAZ3EXAMPLEKEY0001\naws_secret_access_key=" + testAWSSecret, "temporary key"},
		{"route53", "aws_access_key_id=akiaz3examplekey0001\naws_secret_access_key=" + testAWSSecret, "aws_access_key_id is not"},
		{"route53", "aws_access_key_id=" + testAWSKeyID + "\naws_secret_access_key=short-secret-value", "aws_secret_access_key is not"},
		{"route53", "aws_access_key_id=" + testAWSKeyID + "\naws_secret_access_key=" + testAWSSecret[:20] + " " + testAWSSecret[20:], "aws_secret_access_key is not"},
		{"route53", aws("aws_region=US East"), "aws_region is not"},
		{"route53", aws("aws_hosted_zone_id=example.com"), "aws_hosted_zone_id is not"},
		{"route53", aws("aws_role_arn=arn:aws:iam::12:role/x"), "aws_role_arn is not"},
		{"route53", aws("aws_external_id=ext-1234"), "aws_external_id is only used with aws_role_arn"},
		{"route53", "aws_access_key_id=" + testAWSKeyID, "Amazon Route 53 needs aws_access_key_id + aws_secret_access_key"},
		{"google", "dns_google_credentials={\"type\": ", "not a service account key in JSON"},
		{"google", "dns_google_credentials=not json", "not a service account key in JSON"},
		{"google", saWith("type", "authorized_user"), `"type": "service_account"`},
		{"google", saWith("client_email", ""), "no client_email"},
		{"google", saWith("private_key", "garbage"), "no private_key in PEM format"},
		{"google", saWith("private_key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))), "not a PKCS #8 private key"},
		{"google", saWith("project_id", ""), "no project_id; set dns_google_project"},
		{"google", saWith("project_id", "Bad_Project"), "project ID must be"},
		{"google", "dns_google_credentials=" + sa + "\ndns_google_project=x", "project ID must be"},
		{"google", "dns_google_credentials=relative/key.json", "not a service account key in JSON"},
		{"rfc2136", tsig("dns_rfc2136_port=0"), "dns_rfc2136_port must be"},
		{"rfc2136", tsig("dns_rfc2136_port=http"), "dns_rfc2136_port must be"},
		{"rfc2136", "dns_rfc2136_server=https://ns1.example.com/\ndns_rfc2136_name=k\ndns_rfc2136_secret=" + testTSIG, "dns_rfc2136_server must be"},
		{"rfc2136", "dns_rfc2136_server=ns1 example.com\ndns_rfc2136_name=k\ndns_rfc2136_secret=" + testTSIG, "dns_rfc2136_server must be"},
		{"rfc2136", "dns_rfc2136_server=ns1.example.com:99999\ndns_rfc2136_name=k\ndns_rfc2136_secret=" + testTSIG, "dns_rfc2136_server has an invalid port"},
		{"rfc2136", "dns_rfc2136_server=ns1.example.com\ndns_rfc2136_name=bad key\ndns_rfc2136_secret=" + testTSIG, "dns_rfc2136_name must be"},
		{"rfc2136", tsig("dns_rfc2136_algorithm=HMAC-MD5.SIG-ALG.REG.INT"), "tsig-keygen -a hmac-sha256"},
		{"rfc2136", tsig("dns_rfc2136_algorithm=hmac-sha3"), "dns_rfc2136_algorithm must be one of"},
		{"rfc2136", tsig("dns_rfc2136_zone=bad zone"), "dns_rfc2136_zone must be"},
		{"rfc2136", "dns_rfc2136_server=ns1.example.com\ndns_rfc2136_name=k\ndns_rfc2136_secret=not*base64*secret", "dns_rfc2136_secret must be"},
		{"rfc2136", "dns_rfc2136_server=ns1.example.com\ndns_rfc2136_name=k\ndns_rfc2136_secret=c2hvcnQ=", "dns_rfc2136_secret must be"},
	}
	secrets := []string{testAWSSecret, testAWSSecret[:20], key["private_key"][40:80], "not*base64*secret", "c2hvcnQ="}
	for _, c := range cases {
		_, err := ParseCredentials(c.provider, c.text)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %q: %v, want %q", c.provider, c.text, err, c.want)
			continue
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error quotes a secret: %v", c.provider, err)
			}
		}
	}
}

// Optional keys are kept, unknown keys dropped, and the values are what the providers are built with.
func TestNewProviderOptionalKeys(t *testing.T) {
	cred, err := ParseCredentials("route53", "aws_access_key_id="+testAWSKeyID+"\naws_secret_access_key="+testAWSSecret+
		"\naws_region=cn-north-1\naws_hosted_zone_id=/hostedzone/Z0123456789ABC\naws_role_arn=arn:aws-cn:iam::123456789012:role/acme\naws_external_id=ext-1\naws_session_token=x\nfoo=bar")
	if err != nil {
		t.Fatal(err)
	}
	if len(cred.Values) != 6 || cred.Values["aws_region"] != "cn-north-1" || cred.Values["aws_external_id"] != "ext-1" || cred.Values["foo"] != "" {
		t.Fatalf("values: %q", cred.Values)
	}
	if _, err := dnsProvider("route53", cred, ""); err != nil {
		t.Fatal(err)
	}
	cred, err = ParseCredentials("rfc2136", "dns_rfc2136_server=[2001:db8::53]:5353\ndns_rfc2136_name=Acme-Key\ndns_rfc2136_secret="+testTSIG+
		"\ndns_rfc2136_algorithm=hmac-sha256.\ndns_rfc2136_zone=Example.COM\ndns_rfc2136_extra=1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cred.Values) != 5 || cred.Values["dns_rfc2136_extra"] != "" {
		t.Fatalf("values: %q", cred.Values)
	}
	p, err := newRFC2136(cred.Values)
	if err != nil || p.server != "[2001:db8::53]:5353" || p.name != "acme-key." || p.algorithm != dns.HmacSHA256 || p.zone != "example.com." {
		t.Fatalf("%+v %v", p, err)
	}
	for in, want := range map[string]string{"192.0.2.1": "192.0.2.1:53", "2001:db8::1": "[2001:db8::1]:53", "ns1.example.com:54": "ns1.example.com:54"} {
		p, err := newRFC2136(map[string]string{"dns_rfc2136_server": in, "dns_rfc2136_name": "k", "dns_rfc2136_secret": testTSIG})
		if err != nil || p.server != want || p.algorithm != dns.HmacSHA512 {
			t.Fatalf("%s: %+v %v", in, p, err)
		}
	}
	cred, err = ParseCredentials("google", "dns_google_credentials="+testGoogleKey(t, "")+"\ndns_google_project=other-project-1")
	if err != nil || cred.Values["dns_google_project"] != "other-project-1" {
		t.Fatalf("%q %v", cred.Values, err)
	}
	if _, err := dnsProvider("google", cred, ""); err != nil {
		t.Fatal(err)
	}
}

// Credentials as Nginx Proxy Manager stores them.
func TestNewProviderNPMFormats(t *testing.T) {
	// NPM's route53 template is an AWS credentials file
	cred, err := ParseCredentials("route53", "[default]\naws_access_key_id="+testAWSKeyID+"\naws_secret_access_key="+testAWSSecret+"\n")
	if err != nil || cred.Values["aws_access_key_id"] != testAWSKeyID {
		t.Fatalf("%q %v", cred.Values, err)
	}
	// NPM keeps the Google service account key JSON itself
	sa := testGoogleKey(t, "my-dns-project")
	cred, err = ParseCredentials("google", "\n"+sa+"\n")
	if err != nil || cred.Values["dns_google_credentials"] != sa {
		t.Fatalf("%v", err)
	}
	// a key JSON on one line, and one over several lines after the =
	var compact bytes.Buffer
	_ = json.Compact(&compact, []byte(sa))
	for _, text := range []string{"dns_google_credentials = " + compact.String(), "# key\ndns_google_credentials = " + sa + "\n# optional\ndns_google_project = my-dns-project"} {
		cred, err := ParseCredentials("google", text)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dnsProvider("google", cred, ""); err != nil {
			t.Fatal(err)
		}
	}
	// NPM's rfc2136 template, with a real secret
	cred, err = ParseCredentials("rfc2136", "# Target DNS server\ndns_rfc2136_server = 192.0.2.1\n# Target DNS port\ndns_rfc2136_port = 53\n# TSIG key name\ndns_rfc2136_name = keyname.\n# TSIG key secret\ndns_rfc2136_secret = "+testTSIG+"\n# TSIG key algorithm\ndns_rfc2136_algorithm = HMAC-SHA512")
	if err != nil || len(cred.Values) != 5 {
		t.Fatalf("%q %v", cred.Values, err)
	}
}

// Secrets can be file references (Docker secrets): checked at save time and read at issuance.
func TestNewProviderFileReferences(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CORVUS_SECRETS_DIR", dir)
	saFile, tsigFile, awsFile := filepath.Join(dir, "gcp-dns.json"), filepath.Join(dir, "tsig"), filepath.Join(dir, "aws")
	sa := testGoogleKey(t, "my-dns-project")
	for f, content := range map[string]string{saFile: sa, tsigFile: testTSIG + "\n", awsFile: testAWSSecret} {
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// certbot's dns_google_credentials is a path; it becomes a file reference
	for _, text := range []string{"dns_google_credentials=" + saFile, "dns_google_credentials=file:" + saFile} {
		cred, err := ParseCredentials("google", text)
		if err != nil || cred.Values["dns_google_credentials"] != "file:"+saFile {
			t.Fatalf("%q %v", cred.Values, err)
		}
		r, err := cred.resolved(keyFilesOf("google"))
		if err != nil || r.Values["dns_google_credentials"] != sa {
			t.Fatalf("resolved: %v", err)
		}
		if _, err := dnsProvider("google", r, ""); err != nil {
			t.Fatal(err)
		}
	}
	cred, err := ParseCredentials("rfc2136", "dns_rfc2136_server=192.0.2.1\ndns_rfc2136_name=k\ndns_rfc2136_secret=file:"+tsigFile)
	if err != nil || cred.Values["dns_rfc2136_secret"] != "file:"+tsigFile {
		t.Fatalf("%q %v", cred.Values, err)
	}
	if _, err := ParseCredentials("route53", "aws_access_key_id="+testAWSKeyID+"\naws_secret_access_key=file:"+awsFile); err != nil {
		t.Fatal(err)
	}
	// the file's content is checked, and the error does not quote it
	_ = os.WriteFile(tsigFile, []byte("not-base64!"), 0o600)
	if _, err := ParseCredentials("rfc2136", "dns_rfc2136_server=192.0.2.1\ndns_rfc2136_name=k\ndns_rfc2136_secret=file:"+tsigFile); err == nil ||
		!strings.Contains(err.Error(), "dns_rfc2136_secret must be") || strings.Contains(err.Error(), "not-base64") {
		t.Fatal(err)
	}
	for _, text := range []string{"dns_google_credentials=" + filepath.Join(dir, "missing.json"), "dns_google_credentials=/etc/passwd"} {
		if _, err := ParseCredentials("google", text); err == nil {
			t.Fatalf("%s accepted", text)
		}
	}
	_ = os.WriteFile(saFile, []byte("{}"), 0o600)
	if _, err := dnsProvider("google", Credentials{Values: map[string]string{"dns_google_credentials": "{}"}}, ""); err == nil {
		t.Fatal("empty key built")
	}
}

// Errors from AWS are redacted with the key ID and secret; the region is a setting and stays.
func TestRedactRoute53(t *testing.T) {
	aws := Credentials{Values: map[string]string{"aws_access_key_id": testAWSKeyID, "aws_secret_access_key": testAWSSecret, "aws_region": "eu-west-1"}}
	got := redactError("route53: operation error Route 53: ChangeResourceRecordSets, https response error StatusCode: 403, api error SignatureDoesNotMatch: key "+
		testAWSKeyID+" secret "+testAWSSecret+" region eu-west-1", aws)
	if strings.Contains(got, testAWSKeyID) || strings.Contains(got, testAWSSecret) || !strings.Contains(got, "key *** secret ***") || !strings.Contains(got, "eu-west-1") {
		t.Fatalf("got %q", got)
	}
}

func TestBareJSON(t *testing.T) {
	for in, want := range map[string]string{
		"{\"a\": 1}":         "\nk={\"a\": 1}",
		"# c\n\n {\n}":       "# c\n\nk= {\n}",
		"k2 = v\n{\"a\": 1}": "k2 = v\nk={\"a\": 1}",
		"k = {\"a\": 1}":     "k = {\"a\": 1}",
		"k =\n{\"a\": 1}":    "\nk={\"a\": 1}",
		"not a pair\n{}":     "not a pair\n{}",
		"# only comments":    "# only comments",
	} {
		if got := bareJSON(in, "k"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// The bare key JSON is taken wherever it is among the other keys.
func TestBareJSONAfterKeys(t *testing.T) {
	sa := testGoogleKey(t, "my-dns-project")
	for _, text := range []string{"dns_google_project = other-project-1\n" + sa, sa + "\ndns_google_project = other-project-1",
		"# key\n[default]\ndns_google_project = other-project-1\ndns_google_credentials =\n" + sa} {
		cred, err := ParseCredentials("google", text)
		if err != nil || cred.Values["dns_google_project"] != "other-project-1" || cred.Values["dns_google_credentials"] != sa {
			t.Errorf("%q: %q %v", text, cred.Values, err)
		}
	}
}
