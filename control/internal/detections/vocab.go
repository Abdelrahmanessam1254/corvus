// Package detections is the single list of what the gateway detects and of the checks
// a request can be let through (security exceptions, ADR-010; the "skip" rule action):
// their ids, kinds, categories, which can be skipped, the gateway stage each one
// belongs to and the warning class an exception naming it needs confirmed.
//
// It also holds the attack-pattern table: the nginx map $corvus_exploit
// (nginx.conf.tmpl) is rendered from it, and the gateway gets it in rules.json
// ("exploit_patterns") to look for the next category when the first one the map named
// is skipped or exempt (corvus/rules.lua).
//
// The console reads the same list from web/src/lib/detections.gen.json, written by
// TestVocabularySnapshot (go test ./control/internal/detections -run Snapshot -update).
package detections

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Kinds of ids.
const (
	KindFeature   = "feature"   // a whole check: challenge, body, ratelimit …
	KindExploit   = "exploit"   // an attack-pattern category: exploits:<category>
	KindSignature = "signature" // a header or body signature: body:<signature id>
	KindBody      = "body"      // a body result that may be skipped: body:too_large, body:encoded
	KindEvasion   = "evasion"   // a body result that is never skipped
	KindCategory  = "category"  // cat:<category>: every exploit and signature of a category
	KindScenario  = "scenario"  // scenario:<name>: a behaviour scenario (ADR-007)
)

// Stage bits (rules.json "exf" of a host): which gateway stages the exceptions of a host
// can change, so a host without exceptions for a stage pays nothing there.
const (
	StageDetect    = 1  // attack patterns
	StageBody      = 2  // header and body inspection
	StageChallenge = 4  // challenge rules and the under-attack challenge
	StageRateLimit = 8  // limit_req / limit_conn
	StageWaitroom  = 16 // access queue
	StageAutoban   = 32 // bad-behaviour counting, behaviour scenarios and automatic bans
)

// Warning classes: an exception that has one must be confirmed when it is saved.
const (
	WarnAllHosts         = "all_hosts"         // scope all
	WarnCapacityHole     = "capacity_hole"     // ratelimit, waitroom, under_attack, challenge (covers under_attack)
	WarnClientControlled = "client_controlled" // a request header condition
	WarnBodyOff          = "body_off"          // body, body:too_large, body:encoded
)

// Entry describes one id.
type Entry struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Category string `json:"category,omitempty"` // cat:<category> without the prefix
	// Skippable by security exceptions. Skip rules accept the ids they accepted
	// before (RuleSkippable).
	Skippable bool   `json:"skippable"`
	Rule      bool   `json:"rule"`  // accepted by the "skip" rule action
	Stage     int    `json:"stage"` // Stage* bits
	Warn      string `json:"warn,omitempty"`
}

// Pattern is one entry of the attack-pattern map: a PCRE matched case-insensitively
// against "$request_uri $uri". The first pattern that matches names the category.
type Pattern struct {
	Category string `json:"category"`
	PCRE     string `json:"pcre"`
}

// exploitPatterns: all linear-time (no nested quantifiers), and kept to the syntax RE2
// and PCRE read the same way (exploitmap_test.go matches them with Go's regexp).
var exploitPatterns = []Pattern{
	{"traversal", `(?:\.|%2e|%252e)(?:\.|%2e|%252e)(?:[/\x5c]|%2f|%5c|%252f|%255c)`},
	{"dotfile", `/\.(?:env|git|svn|hg|htpasswd|htaccess|ds_store|aws|ssh)(?:[/?\s]|$)`},
	{"scanner", `/(?:wp-config\.php|phpmyadmin|vendor/phpunit|cgi-bin/|boaform|hnap1|actuator/(?:env|heapdump))`},
	{"scanner", `^/@fs/`},
	{"sqli", `union(?:\s|%20|%09|%0a|%0d|\+)+(?:all(?:\s|%20|%09|%0a|%0d|\+)+)?select`},
	{"xss", `(?:<script|%3cscript|javascript:|onerror(?:=|%3d))`},
	{"lfi", `(?:etc/passwd|proc/self/environ|pearcmd)`},
	{"lfi", `(?:php|phar|expect|data)(?::|%3a)(?:/|%2f)(?:/|%2f)`},
	{"php-cgi", `(?:allow_url_include|auto_prepend_file|auto_append_file)(?:=|%3d)`},
	{"php-cgi", `[?&+]%ad[a-z]`},
	{"php-code", `(?:<|%3c)(?:\?|%3f)(?:php|=|%3d)`},
	{"log4shell", `(?:\$\{jndi:|%24%7bjndi)`},
}

// ExploitPatterns returns the attack-pattern table in map order.
func ExploitPatterns() []Pattern { return slices.Clone(exploitPatterns) }

// exploitCategories: the categories of the map and of the gateway's decoded-target
// check (corvus/exploits.lua), with the category each belongs to.
var exploitCategories = []struct{ id, cat string }{
	{"traversal", "lfi"},
	{"dotfile", "scanner"},
	{"scanner", "scanner"},
	{"sqli", "sqli"},
	{"xss", "xss"},
	{"lfi", "lfi"},
	{"php-cgi", "rce"},
	{"php-code", "rce"},
	{"log4shell", "rce"},
}

// ExploitCategories are the attack-pattern categories (exploits:<category>, the host
// exploit exemptions).
func ExploitCategories() []string {
	out := make([]string, len(exploitCategories))
	for i, c := range exploitCategories {
		out[i] = c.id
	}
	return out
}

// signatureCategories: the category of the built-in signatures, and of bundle
// signatures that do not name one.
var signatureCategories = map[string]string{
	"react2shell":         "rce",
	"craft-class":         "rce",
	"log4shell":           "rce",
	"proto-pollution":     "rce",
	"php-object":          "deser",
	"php-gadget":          "deser",
	"java-deser":          "deser",
	"php-upload-progress": "lfi",
}

// Categories (cat:<category>).
var Categories = []string{"sqli", "xss", "lfi", "rce", "deser", "scanner", "protocol", "other"}

// SignatureCategory is the category of a signature: the one its bundle names when it is
// a known category, else the built-in one, else "other".
func SignatureCategory(id, bundle string) string {
	if slices.Contains(Categories, bundle) {
		return bundle
	}
	if c, ok := signatureCategories[id]; ok {
		return c
	}
	return "other"
}

// BuiltinSignatures are the ids of the signatures the built-in bundle ships, sorted.
func BuiltinSignatures() []string {
	out := make([]string, 0, len(signatureCategories))
	for id := range signatureCategories {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Evasion are the body results that are never skipped: a body the gateway could not
// inspect completely must not pass because an exception or skip rule names the result
// (the gateway keeps the same list, corvus/rules.lua NEVER_SKIP).
var Evasion = []string{"unreadable", "items-overflow", "unsupported-charset", "unparsed-json", "regex-error", "multipart-anomaly"}

// IsEvasion reports whether a skip id ("body:<result>") names an evasion result.
func IsEvasion(id string) bool {
	r, ok := strings.CutPrefix(id, "body:")
	return ok && slices.Contains(Evasion, r)
}

// Reserved id prefixes: refused until the ADR that defines them ships.
var Reserved = []string{"det:", "ratelimit:", "bot:"}

// features: the whole checks.
var features = []Entry{
	// challenge also skips the under-attack challenge (corvus/exceptions.lua has), so it is
	// the same capacity hole as under_attack
	{ID: "challenge", Kind: KindFeature, Skippable: true, Rule: true, Stage: StageChallenge, Warn: WarnCapacityHole},
	{ID: "under_attack", Kind: KindFeature, Skippable: true, Stage: StageChallenge, Warn: WarnCapacityHole},
	// bot: fake-bot handling (ADR-011), for the site's own SEO crawler that sends a
	// search engine's User-Agent from the site owner's address. Exceptions only for now.
	{ID: "bot", Kind: KindFeature, Skippable: true, Stage: StageChallenge},
	{ID: "exploits", Kind: KindFeature, Skippable: true, Rule: true, Stage: StageDetect},
	{ID: "body", Kind: KindFeature, Skippable: true, Rule: true, Stage: StageBody, Warn: WarnBodyOff},
	{ID: "ratelimit", Kind: KindFeature, Skippable: true, Stage: StageRateLimit, Warn: WarnCapacityHole},
	{ID: "waitroom", Kind: KindFeature, Skippable: true, Stage: StageWaitroom, Warn: WarnCapacityHole},
	{ID: "autoban", Kind: KindFeature, Skippable: true, Stage: StageAutoban},
}

// scenarioNames are the built-in behaviour scenarios (ADR-007, corvus/scenario.lua):
// scenario:<name> leaves the requests an exception matches out of that scenario's
// count. The gateway gets it at the start of the rewrite phase ($corvus_scnx).
var scenarioNames = []string{"http-probing", "sensitive-files"}

// ScenarioIDs are the skip ids of the behaviour scenarios (scenario:<name>).
func ScenarioIDs() []string {
	out := make([]string, len(scenarioNames))
	for i, n := range scenarioNames {
		out[i] = "scenario:" + n
	}
	return out
}

// Vocabulary returns every fixed id (signatures: the built-in ones), in a stable order.
func Vocabulary() []Entry {
	out := slices.Clone(features)
	for _, c := range exploitCategories {
		out = append(out, Entry{ID: "exploits:" + c.id, Kind: KindExploit, Category: c.cat, Skippable: true, Rule: true, Stage: StageDetect})
	}
	for _, id := range BuiltinSignatures() {
		out = append(out, Entry{ID: "body:" + id, Kind: KindSignature, Category: signatureCategories[id], Skippable: true, Rule: true, Stage: StageBody})
	}
	out = append(out,
		Entry{ID: "body:too_large", Kind: KindBody, Skippable: true, Rule: true, Stage: StageBody, Warn: WarnBodyOff},
		Entry{ID: "body:encoded", Kind: KindBody, Skippable: true, Rule: true, Stage: StageBody, Warn: WarnBodyOff})
	for _, id := range Evasion {
		out = append(out, Entry{ID: "body:" + id, Kind: KindEvasion, Stage: StageBody})
	}
	for _, c := range Categories {
		out = append(out, Entry{ID: "cat:" + c, Kind: KindCategory, Category: c, Skippable: true, Stage: StageDetect | StageBody})
	}
	for _, id := range ScenarioIDs() {
		out = append(out, Entry{ID: id, Kind: KindScenario, Skippable: true, Stage: StageAutoban})
	}
	return out
}

var signatureIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Lookup describes a skip id: fixed ids from Vocabulary, and "body:<id>" for any
// signature id (bundles add signatures). ok is false for an unknown id.
func Lookup(id string) (Entry, bool) {
	for _, e := range Vocabulary() {
		if e.ID == id {
			return e, true
		}
	}
	if sig, ok := strings.CutPrefix(id, "body:"); ok && signatureIDRe.MatchString(sig) {
		return Entry{ID: id, Kind: KindSignature, Category: SignatureCategory(sig, ""), Skippable: true, Rule: true, Stage: StageBody}, true
	}
	return Entry{}, false
}

// IsReserved reports whether id uses a reserved prefix.
func IsReserved(id string) bool {
	for _, p := range Reserved {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// Expand returns the skip ids a list stands for at the gateway: cat:<category> becomes
// the exploits:<category> and body:<signature> ids of that category (signatures: id →
// category of the active bundle); other ids are kept. The result is de-duplicated and
// keeps the first occurrence's order.
func Expand(ids []string, signatures map[string]string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sigIDs := make([]string, 0, len(signatures))
	for id := range signatures {
		sigIDs = append(sigIDs, id)
	}
	sort.Strings(sigIDs)
	for _, id := range ids {
		cat, ok := strings.CutPrefix(id, "cat:")
		if !ok {
			add(id)
			continue
		}
		for _, c := range exploitCategories {
			if c.cat == cat {
				add("exploits:" + c.id)
			}
		}
		for _, s := range sigIDs {
			if signatures[s] == cat {
				add("body:" + s)
			}
		}
	}
	return out
}

// StageOf returns the stage bits of a list of skip ids (after Expand).
func StageOf(ids []string) int {
	st := 0
	for _, id := range ids {
		if e, ok := Lookup(id); ok {
			st |= e.Stage
		}
	}
	return st
}

// DetectionMap is rules.json "detections": every exploit and signature id with its
// category (signatures: id → category of the active bundle).
func DetectionMap(signatures map[string]string) map[string]string {
	out := map[string]string{}
	for _, c := range exploitCategories {
		out["exploits:"+c.id] = c.cat
	}
	for id, cat := range signatures {
		out["body:"+id] = cat
	}
	return out
}
