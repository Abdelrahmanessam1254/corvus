package acme

import (
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/miekg/dns"
)

const testTSIG = "c2VjcmV0LXRzaWcta2V5LXZhbHVlLTEyMzQ1Ng==" // 28 bytes

// tsigServer is an in-process DNS server that checks the TSIG signature of UPDATE
// messages and records the accepted ones.
type tsigServer struct {
	mu      sync.Mutex
	updates []*dns.Msg
	rcode   int // answer to a correctly signed update
}

func (s *tsigServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	switch {
	case r.IsTsig() == nil:
		m.Rcode = dns.RcodeRefused
	case w.TsigStatus() != nil:
		m.Rcode = dns.RcodeNotAuth
		m.SetTsig(r.IsTsig().Hdr.Name, r.IsTsig().Algorithm, 300, int64(r.IsTsig().TimeSigned))
		m.IsTsig().Error = dns.RcodeBadSig
	default:
		s.mu.Lock()
		s.updates = append(s.updates, r.Copy())
		s.mu.Unlock()
		m.Rcode = s.rcode
		m.SetTsig(r.IsTsig().Hdr.Name, r.IsTsig().Algorithm, 300, int64(r.IsTsig().TimeSigned))
	}
	_ = w.WriteMsg(m)
}

func startTSIGServer(t *testing.T, rcode int) (*tsigServer, string) {
	t.Helper()
	allowRFC2136Loopback(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &tsigServer{rcode: rcode}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, Handler: s, TsigSecret: map[string]string{"acme-key.": testTSIG}, NotifyStartedFunc: func() { close(started) },
		MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return s, l.Addr().String()
}

func TestRFC2136Update(t *testing.T) {
	s, addr := startTSIGServer(t, dns.RcodeSuccess)
	cred, err := ParseCredentials("rfc2136", "dns_rfc2136_server="+addr+"\ndns_rfc2136_name=acme-key\ndns_rfc2136_secret="+testTSIG+
		"\ndns_rfc2136_algorithm=HMAC-SHA256\ndns_rfc2136_zone=example.com")
	if err != nil {
		t.Fatal(err)
	}
	prov, err := dnsProvider("rfc2136", cred, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := prov.Present("www.example.com", "tok", "key-auth"); err != nil {
		t.Fatal(err)
	}
	if err := prov.CleanUp("www.example.com", "tok", "key-auth"); err != nil {
		t.Fatal(err)
	}
	value := dns01.GetChallengeInfo("www.example.com", "key-auth").Value
	if len(s.updates) != 2 {
		t.Fatalf("updates: %v", s.updates)
	}
	for i, u := range s.updates {
		if u.Opcode != dns.OpcodeUpdate || u.Question[0].Name != "example.com." || len(u.Ns) != 1 || u.IsTsig().Algorithm != dns.HmacSHA256 {
			t.Fatalf("update %d: %v", i, u)
		}
		txt, ok := u.Ns[0].(*dns.TXT)
		if !ok || txt.Hdr.Name != "_acme-challenge.www.example.com." || txt.Txt[0] != value {
			t.Fatalf("update %d: %v", i, u.Ns[0])
		}
		// insert: class IN with a TTL; remove of this one record: class NONE, TTL 0
		if want := []uint16{dns.ClassINET, dns.ClassNONE}[i]; txt.Hdr.Class != want || (i == 0) != (txt.Hdr.Ttl == rfc2136TTL) {
			t.Fatalf("update %d: %v", i, txt.Hdr)
		}
	}

	// a record outside the configured zone is not sent
	if err := prov.Present("www.example.org", "tok", "key-auth"); err == nil || !strings.Contains(err.Error(), "is not in the zone example.com.") {
		t.Fatal(err)
	}
}

func TestRFC2136Refusals(t *testing.T) {
	allowRFC2136Loopback(t)
	_, addr := startTSIGServer(t, dns.RcodeSuccess)
	wrong := "d3Jvbmctc2VjcmV0LXdyb25nLXNlY3JldC0xMjM0NQ=="
	prov, err := newRFC2136(map[string]string{"dns_rfc2136_server": addr, "dns_rfc2136_name": "acme-key.", "dns_rfc2136_secret": wrong, "dns_rfc2136_zone": "example.com."})
	if err != nil {
		t.Fatal(err)
	}
	err = prov.Present("example.com", "tok", "key-auth")
	if err == nil || !strings.Contains(err.Error(), "answered NOTAUTH (BADSIG)") || strings.Contains(err.Error(), wrong) {
		t.Fatalf("wrong secret: %v", err)
	}

	_, addr = startTSIGServer(t, dns.RcodeRefused)
	prov, _ = newRFC2136(map[string]string{"dns_rfc2136_server": addr, "dns_rfc2136_name": "acme-key.", "dns_rfc2136_secret": testTSIG, "dns_rfc2136_zone": "example.com."})
	err = prov.CleanUp("example.com", "tok", "key-auth")
	if err == nil || !strings.Contains(err.Error(), "answered REFUSED") || !strings.Contains(err.Error(), "update-policy") || strings.Contains(err.Error(), testTSIG) {
		t.Fatalf("refused: %v", err)
	}

	// no server listening
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	_ = l.Close()
	prov, _ = newRFC2136(map[string]string{"dns_rfc2136_server": closed, "dns_rfc2136_name": "acme-key.", "dns_rfc2136_secret": testTSIG, "dns_rfc2136_zone": "example.com."})
	if err := prov.Present("example.com", "tok", "key-auth"); err == nil || !strings.Contains(err.Error(), "update of zone example.com. at "+closed+" failed") {
		t.Fatalf("closed: %v", err)
	}
	if got := tsigError(dns.RcodeBadKey) + tsigError(dns.RcodeBadTime) + tsigError(99); got != "BADKEYBADTIMETSIG error 99" {
		t.Fatal(got)
	}
}

// The server, port, algorithm and zone are settings, kept in errors; the key name and secret are redacted.
func TestRFC2136Redact(t *testing.T) {
	cred := Credentials{Values: map[string]string{"dns_rfc2136_server": "ns1.example.com", "dns_rfc2136_name": "acme-key.", "dns_rfc2136_secret": testTSIG,
		"dns_rfc2136_algorithm": "HMAC-SHA256", "dns_rfc2136_zone": "example.com."}}
	got := redactError("rfc2136: the server ns1.example.com:53 answered NOTAUTH to the update of zone example.com. with key acme-key. secret "+testTSIG, cred)
	if got != "rfc2136: the server ns1.example.com:53 answered NOTAUTH to the update of zone example.com. with key *** secret ***" {
		t.Fatal(got)
	}
}

// allowRFC2136Loopback lets the test's own DNS server on 127.0.0.1 be used.
func allowRFC2136Loopback(t *testing.T) {
	t.Helper()
	rfc2136AllowLoopback.Store(true)
	t.Cleanup(func() { rfc2136AllowLoopback.Store(false) })
}

// Like alert webhooks and identity providers, the update is never sent to loopback,
// link-local (cloud metadata), unspecified or multicast addresses: an IP address is
// refused when saved, a host name when it resolves to one at issuance.
func TestRFC2136BlockedServers(t *testing.T) {
	for _, server := range []string{"127.0.0.1:6379", "169.254.169.254", "[::1]:53", "0.0.0.0", "fe80::1", "224.0.0.251", "[::ffff:127.0.0.1]:53", "64:ff9b::a9fe:a9fe"} {
		_, err := ParseCredentials("rfc2136", "dns_rfc2136_server="+server+"\ndns_rfc2136_name=k.\ndns_rfc2136_secret="+testTSIG)
		if err == nil || !strings.Contains(err.Error(), "dns_rfc2136_server") {
			t.Errorf("%s: %v", server, err)
		}
	}
	// private networks stay allowed for a self-hosted primary
	for _, server := range []string{"10.0.0.53", "192.168.1.1:5353", "fd00::53", "ns1.example.com"} {
		if _, err := ParseCredentials("rfc2136", "dns_rfc2136_server="+server+"\ndns_rfc2136_name=k.\ndns_rfc2136_secret="+testTSIG); err != nil {
			t.Errorf("%s: %v", server, err)
		}
	}

	s, addr := startTSIGServer(t, dns.RcodeSuccess)
	rfc2136AllowLoopback.Store(false)
	_, port, _ := net.SplitHostPort(addr)
	prov, err := newRFC2136(map[string]string{"dns_rfc2136_server": "localhost", "dns_rfc2136_port": port, "dns_rfc2136_name": "acme-key.",
		"dns_rfc2136_secret": testTSIG, "dns_rfc2136_zone": "example.com."})
	if err != nil {
		t.Fatal(err)
	}
	err = prov.Present("www.example.com", "tok", "key-auth")
	if err == nil || !strings.Contains(err.Error(), "is not allowed") {
		t.Fatalf("localhost: %v", err)
	}
	if len(s.updates) != 0 {
		t.Fatalf("update reached the server: %v", s.updates)
	}
}
