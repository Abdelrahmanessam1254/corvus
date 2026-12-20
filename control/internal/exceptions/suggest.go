package exceptions

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"corvus/control/internal/detections"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
)

// Limits of suggestions.
const (
	ReviewAfter    = 90 * 24 * time.Hour // review date of a suggested exception
	maxPatternLen  = 512                 // validate: regular expressions
	maxNameBytes   = 128                 // validate.MaxExceptionNameBytes
	idSegmentMinHx = 8
	idSegmentMinB  = 16
)

// Reasons a request gets no suggestion (NotSuggestable.Reason).
const (
	ReasonPassed   = "passed"   // Corvus let the request through
	ReasonBackend  = "backend"  // the backend refused it, not Corvus
	ReasonBan      = "ban"      // a ban: bans are lifted or excepted on the Bans page
	ReasonRule     = "rule"     // a block or challenge rule: edit the rule
	ReasonLogin    = "login"    // the login page is never skipped
	ReasonBudget   = "budget"   // the client's own budget of challenge pages or bodies
	ReasonFeature  = "feature"  // a whole check (challenge, rate limit, access queue …): never suggested
	ReasonEvasion  = "evasion"  // a body that could not be inspected: never skipped
	ReasonRoot     = "root"     // the site root: an exception there covers too much
	ReasonHost     = "host"     // the host is no proxy host any more
	ReasonPath     = "path"     // a path that is not valid UTF-8, or that may have been cut when it was logged
	ReasonUnknown  = "unknown"  // a check this version does not know
	ReasonExcepted = "excepted" // an exception or skip rule already applied
)

// NotSuggestable is the error of a request no exception is suggested for.
type NotSuggestable struct {
	Reason string
	ID     string // the deciding check, when there is one
	Where  string // where it was found or which rule ("rule:<id>" for a challenge rule)
}

func (e *NotSuggestable) Error() string { return "no exception suggested: " + e.Reason }

// IsNotSuggestable returns the reason when err is a NotSuggestable.
func IsNotSuggestable(err error) (*NotSuggestable, bool) {
	var ns *NotSuggestable
	ok := errors.As(err, &ns)
	return ns, ok
}

// Suggestion is the narrowest exception that would have let a refused request through:
// its detection on its host, exact normalised path and method; and the ways to widen it
// the console offers (a path pattern, the detection's category, the client address or
// its network). It never covers every host, "/", a whole check, or a network wider than
// /24 (IPv4) or /48 (IPv6).
type Suggestion struct {
	Detection string `json:"detection"`          // exploits:<category> or body:<id>
	Where     string `json:"where,omitempty"`    // header, body, decoded
	Category  string `json:"category,omitempty"` // cat:<category>, the wider alternative
	HostID    int64  `json:"host_id"`
	Host      string `json:"host"`
	Method    string `json:"method"`
	Path      string `json:"path"`              // normalised, matched exactly
	Pattern   string `json:"pattern,omitempty"` // the path with id-like segments as [^/]+ (matches)
	Client    string `json:"client,omitempty"`  // the request's address
	Network   string `json:"network,omitempty"` // its /24 or /48
	// Warning classes the default exception must confirm (body_off for body:too_large and
	// body:encoded).
	Warnings []string  `json:"warnings"`
	Name     string    `json:"name"`
	ReviewAt time.Time `json:"review_at"`
	Ref      string    `json:"ref"` // the request id
	Status   int       `json:"status"`
	Time     float64   `json:"ts"`
}

// Choices widen a suggestion.
type Choices struct {
	Pattern  bool   // the path pattern instead of the exact path
	Category bool   // the detection's category instead of the one detection
	AnyVerb  bool   // every method, not only the request's
	Client   string // "", "ip" (the address) or "net" (its /24 or /48)
}

// Suggest returns the suggested exception for a refused request (a request log line;
// hosts are the proxy hosts). sigCats maps the signature ids of the active rule bundle to
// their category, as the compiler expands cat:<category> (nil: the built-in categories);
// a signature it does not list gets no category choice. now sets the review date.
func Suggest(l *traffic.LogLine, hosts []store.ProxyHost, sigCats map[string]string, now time.Time) (*Suggestion, error) {
	v := ViewOfLine(l)
	id, where := v.Deciding()
	if id == "" {
		if traffic.ExcFlags(l.EXC) != "" || strings.Contains(l.EXC, ">") {
			return nil, &NotSuggestable{Reason: ReasonExcepted}
		}
		if l.Status >= 400 {
			return nil, &NotSuggestable{Reason: ReasonBackend}
		}
		return nil, &NotSuggestable{Reason: ReasonPassed}
	}
	if reason := notSuggested(id); reason != "" {
		if strings.HasPrefix(where, "rule:") {
			reason = ReasonRule // a challenge rule
		}
		return nil, &NotSuggestable{Reason: reason, ID: id, Where: where}
	}
	// A logged path is cut at traffic.MaxPath bytes: a path that long may be only the
	// start of the request's path, and an exact (or pattern) condition built from it would
	// never match the request again.
	if !utf8.ValidString(l.Path) || len(l.Path) >= traffic.MaxPath || l.Path == "" {
		return nil, &NotSuggestable{Reason: ReasonPath, ID: id}
	}
	path := NormalizePath(l.Path)
	if path == "/" {
		return nil, &NotSuggestable{Reason: ReasonRoot, ID: id}
	}
	var host *store.ProxyHost
	for i := range hosts {
		if len(hosts[i].Domains) > 0 && strings.EqualFold(hosts[i].Domains[0], l.Host) {
			host = &hosts[i]
			break
		}
	}
	if host == nil {
		return nil, &NotSuggestable{Reason: ReasonHost, ID: id}
	}
	d, _ := detections.Lookup(id)
	s := &Suggestion{
		Detection: id, Where: where, HostID: host.ID, Host: host.Domains[0], Method: l.Method, Path: path,
		Pattern: PathPattern(path), Warnings: []string{}, ReviewAt: now.Add(ReviewAfter).UTC().Truncate(time.Second),
		Ref: l.RID, Status: l.Status, Time: l.TS,
	}
	cat := d.Category
	if sig, ok := strings.CutPrefix(id, "body:"); ok && d.Kind == detections.KindSignature && sigCats != nil {
		cat = sigCats[sig] // the category cat:<category> stands for at the gateway; none when the bundle lacks it
	}
	if cat != "" {
		s.Category = "cat:" + cat
	}
	if d.Warn != "" {
		s.Warnings = append(s.Warnings, d.Warn)
	}
	s.Client, s.Network = clientChoices(l.IP)
	s.Name = name(l.Method, path, id)
	return s, nil
}

// clientChoices returns the address of a logged client and its /24 (IPv4) or /48 (IPv6).
// A masked IPv6 address (traffic.MaskIP: "<network>/48") gives only its network; a
// prefix wider than /24 or /48 gives nothing.
func clientChoices(ip string) (client, network string) {
	if a, err := netip.ParseAddr(ip); err == nil {
		a = a.Unmap()
		bits := 24
		if a.Is6() {
			bits = 48
		}
		return a.String(), netip.PrefixFrom(a, bits).Masked().String()
	}
	p, err := netip.ParsePrefix(ip)
	if err != nil {
		return "", ""
	}
	a := p.Addr().Unmap()
	bits := 24
	if a.Is6() {
		bits = 48
	}
	if p.Bits() < bits || (p.Addr().Is4In6() && p.Bits() < 96+bits) {
		return "", ""
	}
	return "", netip.PrefixFrom(a, bits).Masked().String()
}

// notSuggested returns why no exception is suggested for the deciding check id, "" when
// one is.
func notSuggested(id string) string {
	switch {
	case id == "ban":
		return ReasonBan
	case strings.HasPrefix(id, "rule:"):
		return ReasonRule
	case id == "login":
		return ReasonLogin
	case id == "budget":
		return ReasonBudget
	case detections.IsEvasion(id):
		return ReasonEvasion
	}
	d, ok := detections.Lookup(id)
	switch {
	case !ok:
		return ReasonUnknown
	case d.Kind == detections.KindFeature || d.Kind == detections.KindScenario:
		return ReasonFeature
	case !d.Skippable || (d.Kind != detections.KindExploit && d.Kind != detections.KindSignature && d.Kind != detections.KindBody):
		return ReasonUnknown
	}
	return ""
}

var (
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reDigits  = regexp.MustCompile(`^[0-9]+$`)
	reHex     = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	reToken   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	reHasNum  = regexp.MustCompile(`[0-9]`)
	reHasChar = regexp.MustCompile(`[A-Za-z]`)
)

// IDLike reports whether a path segment looks like an id: digits, a UUID, at least 8 hex
// digits with a digit among them, or a token of at least 16 letters, digits, "-" and "_"
// with both a letter and a digit.
func IDLike(seg string) bool {
	switch {
	case seg == "":
		return false
	case reDigits.MatchString(seg), reUUID.MatchString(seg):
		return true
	case len(seg) >= idSegmentMinHx && reHex.MatchString(seg) && reHasNum.MatchString(seg):
		return true
	case len(seg) >= idSegmentMinB && reToken.MatchString(seg) && reHasNum.MatchString(seg) && reHasChar.MatchString(seg):
		return true
	}
	return false
}

// PathPattern returns a regular expression (matches) for a normalised path with its
// id-like segments as [^/]+, "" when no segment looks like an id or the pattern would be
// too long.
func PathPattern(path string) string {
	segs := strings.Split(path, "/")
	replaced := false
	for i, s := range segs {
		if IDLike(s) {
			segs[i] = "[^/]+"
			replaced = true
		} else {
			segs[i] = regexp.QuoteMeta(s)
		}
	}
	if !replaced {
		return ""
	}
	p := "^" + strings.Join(segs, "/") + "$"
	if len(p) > maxPatternLen {
		return ""
	}
	if _, err := regexp.Compile(p); err != nil {
		return ""
	}
	return p
}

// name is a generated exception name: "<method> <path>: <detection>", at most 128 bytes
// (the path is shortened at a character boundary).
func name(method, path, id string) string {
	tail := ": " + id
	head := method + " "
	room := maxNameBytes - len(head) - len(tail)
	if len(path) > room {
		cut := room - len("…")
		for cut > 0 && !utf8.RuneStart(path[cut]) {
			cut--
		}
		path = path[:cut] + "…"
	}
	return head + path + tail
}

// Exception returns the exception the suggestion stands for with the choices made. The
// reason is left empty: the operator writes it.
func (s *Suggestion) Exception(c Choices) store.SecurityException {
	var g []store.Condition
	if c.Pattern && s.Pattern != "" {
		g = append(g, store.Condition{Field: "http.path_normalized", Operator: "matches", Value: []string{s.Pattern}})
	} else {
		g = append(g, store.Condition{Field: "http.path_normalized", Operator: "eq", Value: []string{s.Path}})
	}
	if !c.AnyVerb && s.Method != "" {
		g = append(g, store.Condition{Field: "http.method", Operator: "in", Value: []string{s.Method}})
	}
	switch {
	case c.Client == "ip" && s.Client != "":
		g = append(g, store.Condition{Field: "ip.src", Operator: "in", Value: []string{s.Client}})
	case c.Client == "net" && s.Network != "":
		g = append(g, store.Condition{Field: "ip.src", Operator: "in", Value: []string{s.Network}})
	}
	skip := s.Detection
	if c.Category && s.Category != "" {
		skip = s.Category
	}
	review := s.ReviewAt
	origin, _ := json.Marshal(map[string]string{"kind": "suggest", "ref": s.Ref})
	return store.SecurityException{
		Name: s.Name, Enabled: true, Scope: "hosts", HostIDs: []int64{s.HostID},
		Match: store.Expression{Groups: [][]store.Condition{g}}, Skips: []string{skip},
		ReviewAt: &review, Origin: origin,
	}
}
