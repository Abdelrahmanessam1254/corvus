package acme

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Certificate errors are stored in the certificate (visible to every signed-in user)
// and sent in alerts, so they are cleaned before that: DNS provider errors can quote
// request URLs that carry credentials in the query string, or the credential itself.

var urlInText = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)

// publicKeys are credential keys that are settings, not secrets: they are left in
// errors, which would be hard to read without them ("the server *** answered REFUSED").
var publicKeys = map[string]bool{
	"dns_rfc2136_server": true, "dns_rfc2136_port": true, "dns_rfc2136_algorithm": true, "dns_rfc2136_zone": true,
	"aws_region": true, "aws_hosted_zone_id": true, "dns_google_project": true,
}

// redactError returns err's message with every credential value replaced by *** and
// the query string and fragment of every URL removed.
func redactError(msg string, cred Credentials) string {
	var secrets []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < 4 { // too short to be a secret; replacing it would mangle the message
			return
		}
		secrets = append(secrets, v, url.QueryEscape(v), url.PathEscape(v))
	}
	add(cred.APIToken)
	add(cred.Email)
	add(cred.APIKey)
	for k, v := range cred.Values {
		if publicKeys[k] {
			continue
		}
		add(v)
		// a key JSON (Google service account): its fields can be quoted on their own
		var key map[string]any
		if strings.HasPrefix(strings.TrimSpace(v), "{") && json.Unmarshal([]byte(v), &key) == nil {
			for _, f := range []string{"private_key", "private_key_id", "client_email", "client_id"} {
				if s, ok := key[f].(string); ok {
					add(s)
					if b, err := json.Marshal(s); err == nil {
						add(strings.Trim(string(b), `"`)) // as written in the JSON, \n escaped
					}
					for _, line := range strings.Split(s, "\n") {
						if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
							add(line)
						}
					}
				}
			}
		}
	}
	// longest first, so a value containing another is replaced whole
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, s := range secrets {
		msg = strings.ReplaceAll(msg, s, "***")
	}
	return urlInText.ReplaceAllStringFunc(msg, func(u string) string {
		if i := strings.IndexAny(u, "?#"); i >= 0 {
			return u[:i] + "?…"
		}
		return u
	})
}
