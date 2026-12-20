// Package exceptions explains refused requests and helps write security exceptions
// (ADR-010 M2): the detection that decided a request, a suggested exception for it, and
// an impact preview that replays the stored request log against an exception's scope.
//
// The preview's scope matcher is a Go port of the gateway's (corvus/cond.lua and
// corvus/args.lua). Both read gateway/test/testdata/exceptions.tsv, so the two cannot
// drift apart. It works on the stored request log, which keeps less than the gateway
// sees: the configured host name instead of the request's Host header, $uri instead of
// the raw request path, and no request headers. Conditions it cannot decide from a
// record are counted as holding (an upper bound) and reported as approximations.
package exceptions

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"corvus/control/internal/ipset"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
)

// Approximation flags: what the preview could not decide from the stored request log.
const (
	ApproxHostName = "host_name" // http.host: the log keeps the host's first domain only
	ApproxHeader   = "header"    // http.header: the log keeps no request headers
	ApproxRawPath  = "raw_path"  // the gateway also compares the raw path, which the log does not keep
	ApproxCountry  = "country"   // ip.country: the record has no country (none of the host's rules asked for it)
	ApproxPathCut  = "path_cut"  // the path was cut to 200 bytes when it was logged
	ApproxFeature  = "feature"   // a skipped feature leaves no trace in the log (autoban, behaviour scenarios)
)

// NormalizePath is the gateway's normalised path (corvus/args.lua path): backslashes
// read as "/", ";" path parameters removed, empty and "." segments dropped and ".."
// resolved, a trailing "/" kept. nginx already resolved most of this in $uri.
func NormalizePath(p string) string {
	if p == "" {
		return p
	}
	if !strings.ContainsAny(p, ";\\") && !strings.Contains(p, "//") && !strings.Contains(p, "/.") {
		return p
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.Contains(p, ";") {
		var b strings.Builder
		for i := 0; i < len(p); i++ {
			if p[i] == ';' {
				for i+1 < len(p) && p[i+1] != '/' {
					i++
				}
				continue
			}
			b.WriteByte(p[i])
		}
		p = b.String()
	}
	var out []string
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, seg)
		}
	}
	if len(out) == 0 {
		return "/"
	}
	r := "/" + strings.Join(out, "/")
	if strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") {
		r += "/"
	}
	return r
}

// Under reports whether path v is p or below it, segment by segment (corvus/cond.lua
// under): "/api" covers "/api" and "/api/x", not "/apix"; "/api/" covers "/api/x".
func Under(v, p string) bool {
	n := len(p)
	if !strings.HasPrefix(v, p) {
		return false
	}
	return len(v) == n || (n > 0 && p[n-1] == '/') || v[n] == '/'
}

// ListSet returns the addresses of an IP list (by id) for ip.src conditions.
type ListSet func(id int64) (*ipset.Set, error)

// Matcher is the compiled scope of an exception: the hosts it applies to and its
// conditions.
type Matcher struct {
	all    bool            // scope all: every proxy host
	hosts  map[string]bool // first domains of the proxy hosts it applies to
	groups [][]cond
}

type cond struct {
	field, op string
	set       map[string]bool
	value     string
	re        *regexp.Regexp
	nets      []netip.Prefix
	lists     []*ipset.Set
	domains   map[string][]string // http.host: first domain → every domain of that host
}

// Compile compiles the scope of a validated exception. hosts are the proxy hosts (their
// first domain is the record's host name); lists returns the IP lists ip.src conditions
// name.
func Compile(e *store.SecurityException, hosts []store.ProxyHost, lists ListSet) (*Matcher, error) {
	m := &Matcher{hosts: map[string]bool{}, all: e.Scope == "all"}
	inScope := map[int64]bool{}
	for _, id := range e.HostIDs {
		inScope[id] = true
	}
	domains := map[string][]string{}
	for _, h := range hosts {
		if len(h.Domains) == 0 {
			continue
		}
		first := strings.ToLower(h.Domains[0])
		ds := make([]string, len(h.Domains))
		for i, d := range h.Domains {
			ds[i] = strings.ToLower(d)
		}
		domains[first] = ds
		if e.Scope == "all" || inScope[h.ID] {
			m.hosts[first] = true
		}
	}
	for _, g := range e.Match.Groups {
		var cs []cond
		for _, c := range g {
			cc := cond{field: c.Field, op: c.Operator}
			switch c.Field {
			case "http.path_normalized":
				if c.Operator == "matches" {
					if len(c.Value) == 0 {
						return nil, fmt.Errorf("matches without a pattern")
					}
					re, err := regexp.Compile(c.Value[0])
					if err != nil {
						return nil, err
					}
					cc.re = re
				} else if len(c.Value) > 0 {
					cc.value = c.Value[0]
				}
			case "ip.src":
				for _, v := range c.Value {
					if id, ok := store.ListRef(v); ok {
						if lists == nil {
							return nil, fmt.Errorf("IP list %d is not available", id)
						}
						s, err := lists(id)
						if err != nil {
							return nil, fmt.Errorf("IP list %d: %w", id, err)
						}
						cc.lists = append(cc.lists, s)
						continue
					}
					p, err := parsePrefix(v)
					if err != nil {
						return nil, err
					}
					cc.nets = append(cc.nets, p)
				}
			case "http.host":
				cc.set = setOf(c.Value, true)
				cc.domains = domains
			default:
				cc.set = setOf(c.Value, c.Field == "ip.country")
			}
			cs = append(cs, cc)
		}
		m.groups = append(m.groups, cs)
	}
	return m, nil
}

func setOf(vs []string, fold bool) map[string]bool {
	out := make(map[string]bool, len(vs))
	for _, v := range vs {
		if fold {
			v = strings.ToLower(v)
		}
		out[v] = true
	}
	return out
}

func parsePrefix(v string) (netip.Prefix, error) {
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return p, err
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// HostIn reports whether the exception applies to the record's host.
func (m *Matcher) HostIn(r *traffic.Record) bool { return m.hosts[strings.ToLower(r.H)] }

// Match reports whether the record is in the exception's scope, and adds to approx the
// approximations the answer rests on.
func (m *Matcher) Match(r *traffic.Record, approx map[string]bool) bool {
	if !m.HostIn(r) {
		return false
	}
	var used []string
	for _, g := range m.groups {
		used = used[:0]
		all := true
		for i := range g {
			ok, a := g[i].test(r)
			if !ok {
				all = false
				break
			}
			if a != "" {
				used = append(used, a)
			}
		}
		if all {
			for _, a := range used {
				approx[a] = true
			}
			return true
		}
	}
	return false
}

// test evaluates one condition; a is the approximation the answer rests on ("" when exact).
func (c *cond) test(r *traffic.Record) (ok bool, a string) {
	switch c.field {
	case "http.path_normalized":
		p := NormalizePath(r.U)
		switch c.op {
		case "eq":
			ok = p == c.value
		case "under":
			ok = Under(p, c.value)
		case "matches":
			ok = c.re != nil && c.re.MatchString(p)
		}
		if ok {
			switch {
			case len(r.U) >= traffic.MaxPath:
				a = ApproxPathCut
			case strings.ContainsAny(r.U, ";\\%"):
				a = ApproxRawPath
			}
		}
		return ok, a
	case "http.method":
		return c.set[r.M], ""
	case "ip.src":
		addr, err := netip.ParseAddr(r.IP)
		hit := false
		if err == nil {
			addr = addr.Unmap()
			hit = slices.ContainsFunc(c.nets, func(p netip.Prefix) bool { return p.Contains(addr) })
			for _, s := range c.lists {
				if hit {
					break
				}
				hit, _ = s.Contains(addr)
			}
		}
		if c.op == "not_in" {
			return err == nil && !hit, ""
		}
		return hit, ""
	case "ip.country":
		if r.CC == "" {
			return true, ApproxCountry
		}
		return c.set[strings.ToLower(r.CC)], ""
	case "http.host":
		h := strings.ToLower(r.H)
		if c.set[h] && len(c.domains[h]) <= 1 {
			return true, ""
		}
		// a request to another domain of the same proxy host is logged under the first
		// one: the condition may hold
		for _, d := range c.domains[h] {
			if c.set[d] {
				return true, ApproxHostName
			}
		}
		return false, ""
	case "http.header":
		return true, ApproxHeader
	}
	return false, ""
}
