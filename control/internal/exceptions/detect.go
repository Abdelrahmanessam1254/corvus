package exceptions

import (
	"strings"

	"corvus/control/internal/traffic"
)

// View is the part of a logged request that says what Corvus decided: the fields of a
// stored record (traffic.Record) or of a request log line (traffic.LogLine).
type View struct {
	Status int
	X      string // attack-pattern category ("exempt:<category>" when exempt)
	BD     string // body inspection "<signature>:<log|block>", "header:<signature>:<action>", "too-large:block", "skip:<result>"
	R      string // security rule "<id>:<action>", "ua:…", "bot:…", "login:…"
	BN     string // client state ($corvus_ban)
	RL     string // $limit_req_status
	WR     string // access queue decision
	Why    string // the deciding check ($corvus_why, 1.12.0)
}

// ViewOf returns the decision fields of a stored record.
func ViewOf(r *traffic.Record) View {
	return View{Status: r.S, X: r.X, BD: r.BD, R: r.R, BN: r.BN, RL: r.RL, WR: r.WR, Why: r.WHY}
}

// ViewOfLine returns the decision fields of a request log line.
func ViewOfLine(l *traffic.LogLine) View {
	return View{Status: l.Status, X: l.Exploit, BD: l.Body, R: l.SecRule, BN: l.Ban, RL: l.RL, WR: l.WR, Why: l.Why}
}

// bodyResult splits $corvus_body: the signature or result, its action, and whether it was
// found in a request header.
func bodyResult(bd string) (id, action string, header bool) {
	if bd == "" || strings.HasPrefix(bd, "skip:") {
		return "", "", false
	}
	if rest, ok := strings.CutPrefix(bd, "header:"); ok {
		bd, header = rest, true
	}
	i := strings.LastIndexByte(bd, ':')
	if i <= 0 {
		return "", "", false
	}
	id, action = bd[:i], bd[i+1:]
	if id == "too-large" {
		id = "too_large"
	}
	return id, action, header
}

// Detections returns the detection ids (exploits:<category>, body:<id>) the request
// recorded, refused or logged only. Detections a skip rule or exception left out are not
// in the record and so not here.
func (v View) Detections() []string {
	var out []string
	if v.X != "" && !strings.HasPrefix(v.X, traffic.ExploitExemptPrefix) {
		out = append(out, "exploits:"+v.X)
	}
	if id, action, _ := bodyResult(v.BD); id != "" && (action == "block" || action == "log") {
		out = append(out, "body:"+id)
	}
	return out
}

// Banned reports whether the client was banned when it sent the request.
func (v View) Banned() bool { return v.BN != "" && v.BN != traffic.BanUnverified }

// Deciding returns the check that decided the request ("" when Corvus let it through
// or the backend answered) and where it was found ("header", "body", "decoded" or "").
// It reads $corvus_why when the record has it, else works it out from the other fields
// (records before 1.12.0), in the order the gateway checks requests. traffic.WhyNone
// (a 1.12.0 record with an attack pattern logged only) decides nothing.
func (v View) Deciding() (id, where string) {
	if v.Why == traffic.WhyNone {
		return "", ""
	}
	if v.Why != "" {
		id, where, _ = strings.Cut(v.Why, "@")
		return id, where
	}
	if v.Banned() {
		return "ban", ""
	}
	action := ""
	if i := strings.LastIndexByte(v.R, ':'); i > 0 {
		action = v.R[i+1:]
	}
	switch {
	case strings.HasPrefix(v.R, "login:") && action == "required":
		// the login page comes last: a refusal before it wins (below)
	case v.R == "bot:block":
		return "bot", ""
	case v.R == "bot:challenge":
		return "challenge", "bot"
	case v.R == "ua:bot_retry":
		return "under_attack", "retry"
	case v.R == "ua:challenge":
		return "challenge", "under_attack"
	case action == "block" && !strings.HasPrefix(v.R, "login:"):
		return "rule:" + v.R[:len(v.R)-len(":block")], ""
	case action == "challenge":
		return "challenge", "rule:" + v.R[:len(v.R)-len(":challenge")]
	}
	if v.X != "" && !strings.HasPrefix(v.X, traffic.ExploitExemptPrefix) && v.Status == 403 {
		return "exploits:" + v.X, ""
	}
	if id, action, header := bodyResult(v.BD); id != "" && action == "block" {
		switch {
		case header:
			return "body:" + id, "header"
		case id == "too_large":
			return "body:too_large", ""
		}
		return "body:" + id, ""
	}
	if v.R == "login:required" {
		return "login", ""
	}
	switch {
	case v.RL == "REJECTED":
		return "ratelimit", ""
	case v.WR == "queue" || v.WR == "wait" || v.WR == "full" || v.WR == "cookie-check":
		return "waitroom", ""
	case v.Status == 429:
		return "budget", ""
	}
	return "", ""
}
