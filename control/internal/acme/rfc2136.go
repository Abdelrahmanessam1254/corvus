package acme

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/miekg/dns"

	"corvus/control/internal/netcfg"
)

// RFC2136 dynamic DNS updates signed with a TSIG key, for BIND9, Knot, PowerDNS and
// other servers that accept them (#995). This is Corvus's own small client on
// github.com/miekg/dns (already linked through lego): lego's rfc2136 provider imports a
// Kerberos (GSS-TSIG) stack and MPL-2.0 modules. Keys follow certbot-dns-rfc2136, so
// NPM's credentials work unchanged. Errors name the server and the answer, never the
// secret.

const (
	rfc2136TTL     = 120
	rfc2136Timeout = 10 * time.Second
	// rfc2136Fudge is the allowed clock difference for the TSIG signature, in seconds.
	rfc2136Fudge = 300
)

// rfc2136Algorithms maps certbot's algorithm names (any case, optional trailing dot)
// to the TSIG algorithm names.
var rfc2136Algorithms = map[string]string{
	"hmac-sha1":   dns.HmacSHA1,
	"hmac-sha224": dns.HmacSHA224,
	"hmac-sha256": dns.HmacSHA256,
	"hmac-sha384": dns.HmacSHA384,
	"hmac-sha512": dns.HmacSHA512,
}

var rfc2136Entry = Provider{ID: "rfc2136", Name: "RFC2136 (BIND9, TSIG)",
	Template: tmpl("# DNS server accepting dynamic updates (RFC2136) and its TSIG key, as in certbot-dns-rfc2136",
		"dns_rfc2136_server = 192.0.2.1", "dns_rfc2136_port = 53", "dns_rfc2136_name = acme-key.",
		"dns_rfc2136_secret = TOKEN", "dns_rfc2136_algorithm = HMAC-SHA512",
		"# optional, when the server is a hidden primary: dns_rfc2136_zone = example.com."),
	oneOf:    [][]string{{"dns_rfc2136_server", "dns_rfc2136_name", "dns_rfc2136_secret"}},
	optional: []string{"dns_rfc2136_port", "dns_rfc2136_algorithm", "dns_rfc2136_zone"},
	check: func(v map[string]string) error {
		_, err := newRFC2136(v)
		return err
	},
	build: func(v map[string]string) (challenge.Provider, error) {
		return newRFC2136(v)
	},
}

// rfc2136AllowLoopback lets tests use a DNS server on 127.0.0.1.
var rfc2136AllowLoopback atomic.Bool

type rfc2136Provider struct {
	server    string // host:port
	zone      string // empty: looked up
	name      string // TSIG key name, fully qualified, lower case
	algorithm string
	secret    string // base64
}

func newRFC2136(v map[string]string) (*rfc2136Provider, error) {
	p := &rfc2136Provider{}
	port := "53"
	if s := v["dns_rfc2136_port"]; s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("dns_rfc2136_port must be a port number (1-65535)")
		}
		port = strconv.Itoa(n)
	}
	host := strings.TrimSpace(v["dns_rfc2136_server"])
	errServer := errors.New("dns_rfc2136_server must be an IP address or a host name (optionally with :port)")
	if strings.ContainsAny(host, "/ \t") {
		return nil, errServer
	}
	if h, pt, err := net.SplitHostPort(host); err == nil {
		n, err := strconv.Atoi(pt)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("dns_rfc2136_server has an invalid port")
		}
		host, port = h, strconv.Itoa(n)
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if net.ParseIP(host) == nil {
		if _, ok := dns.IsDomainName(host); !ok || host == "" || strings.Contains(host, ":") {
			return nil, errServer
		}
	}
	// like alert webhooks and identity providers (netcfg.BlockedDest): never loopback,
	// link-local (cloud metadata), unspecified or multicast; a host name is checked
	// when it is resolved, at issuance (see update)
	if a, err := netip.ParseAddr(host); err == nil && netcfg.BlockedDest(a, rfc2136AllowLoopback.Load()) {
		return nil, errors.New("dns_rfc2136_server must not be a loopback, link-local, unspecified or multicast address")
	}
	p.server = net.JoinHostPort(host, port)

	name := strings.TrimSpace(v["dns_rfc2136_name"])
	if _, ok := dns.IsDomainName(name); !ok || name == "" || name == "." || strings.ContainsAny(name, " \t") {
		return nil, errors.New("dns_rfc2136_name must be the TSIG key name, such as acme-key.")
	}
	p.name = strings.ToLower(dns.Fqdn(name))

	alg := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v["dns_rfc2136_algorithm"])), ".")
	switch {
	case alg == "":
		p.algorithm = dns.HmacSHA512
	case strings.HasPrefix(alg, "hmac-md5"):
		return nil, errors.New("dns_rfc2136_algorithm HMAC-MD5 is not supported; create a new key with: tsig-keygen -a hmac-sha256 acme-key")
	default:
		a, ok := rfc2136Algorithms[alg]
		if !ok {
			return nil, errors.New("dns_rfc2136_algorithm must be one of HMAC-SHA1, HMAC-SHA224, HMAC-SHA256, HMAC-SHA384, HMAC-SHA512")
		}
		p.algorithm = a
	}

	secret := strings.TrimSpace(v["dns_rfc2136_secret"])
	if b, err := base64.StdEncoding.DecodeString(secret); err != nil || len(b) < 16 {
		return nil, errors.New("dns_rfc2136_secret must be the key's base64 secret (at least 16 bytes), as tsig-keygen prints it")
	}
	p.secret = secret

	if z := strings.TrimSpace(v["dns_rfc2136_zone"]); z != "" {
		if _, ok := dns.IsDomainName(z); !ok || strings.ContainsAny(z, " \t") {
			return nil, errors.New("dns_rfc2136_zone must be a DNS zone name, such as example.com.")
		}
		p.zone = strings.ToLower(dns.Fqdn(z))
	}
	return p, nil
}

// Timeout returns how long lego waits for the record to appear, and how often it looks.
func (p *rfc2136Provider) Timeout() (timeout, interval time.Duration) {
	return MinPropagation, 10 * time.Second
}

// Present adds the challenge TXT record.
func (p *rfc2136Provider) Present(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return p.update(info.EffectiveFQDN, info.Value, true)
}

// CleanUp removes the challenge TXT record (only the one with this value).
func (p *rfc2136Provider) CleanUp(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return p.update(info.EffectiveFQDN, info.Value, false)
}

func (p *rfc2136Provider) update(fqdn, value string, insert bool) error {
	zone := p.zone
	if zone == "" {
		z, err := dns01.FindZoneByFqdn(fqdn)
		if err != nil {
			return fmt.Errorf("rfc2136: could not find the zone of %s (set dns_rfc2136_zone): %w", fqdn, err)
		}
		zone = z
	}
	zone = dns.Fqdn(zone)
	if !dns.IsSubDomain(zone, fqdn) {
		return fmt.Errorf("rfc2136: %s is not in the zone %s (dns_rfc2136_zone)", fqdn, zone)
	}
	rr := &dns.TXT{Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: rfc2136TTL}, Txt: []string{value}}
	m := new(dns.Msg)
	m.SetUpdate(zone)
	if insert {
		m.Insert([]dns.RR{rr})
	} else {
		m.Remove([]dns.RR{rr})
	}
	m.SetTsig(p.name, p.algorithm, rfc2136Fudge, time.Now().Unix())
	c := &dns.Client{Net: "tcp", Timeout: rfc2136Timeout, TsigSecret: map[string]string{p.name: p.secret},
		Dialer: &net.Dialer{Timeout: rfc2136Timeout, Control: rfc2136DialControl}}
	// a refusal may come unsigned or with an empty signature (BADSIG): its rcode is
	// what tells why, so it is looked at before the signature check's error
	reply, _, err := c.Exchange(m, p.server)
	if reply != nil && reply.Rcode != dns.RcodeSuccess {
		answer := dns.RcodeToString[reply.Rcode]
		if t := reply.IsTsig(); t != nil && t.Error != 0 {
			answer += " (" + tsigError(t.Error) + ")"
		}
		hint := ""
		switch reply.Rcode {
		case dns.RcodeNotAuth:
			hint = ": check the key name, secret and algorithm, and that the server allows this key to update the zone"
		case dns.RcodeRefused:
			hint = ": the server's update-policy (or allow-update) does not let this key change the record"
		}
		return fmt.Errorf("rfc2136: the server %s answered %s to the update of zone %s%s", p.server, answer, zone, hint)
	}
	if err != nil {
		return fmt.Errorf("rfc2136: update of zone %s at %s failed: %w", zone, p.server, err)
	}
	return nil
}

// rfc2136DialControl refuses the addresses newRFC2136 refuses, for a host name that
// resolves to one.
func rfc2136DialControl(_, address string, _ syscall.RawConn) error {
	if netcfg.BlockedDialAddr(address, rfc2136AllowLoopback.Load()) {
		return fmt.Errorf("destination %s is not allowed", address)
	}
	return nil
}

func tsigError(code uint16) string {
	switch code {
	case dns.RcodeBadSig:
		return "BADSIG"
	case dns.RcodeBadKey:
		return "BADKEY"
	case dns.RcodeBadTime:
		return "BADTIME"
	}
	return "TSIG error " + strconv.Itoa(int(code))
}
