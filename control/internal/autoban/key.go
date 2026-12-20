package autoban

import (
	"fmt"
	"net"
	"strings"
	"time"

	"corvus/control/internal/traffic"
)

// Automatic bans cover an IPv4 address or a whole IPv6 /64: one IPv6 host can use any
// address of its /64 (privacy addresses), so banning single addresses would not stop it.

// BanKey returns what an automatic ban of ip covers: the IPv4 address itself (also for
// an IPv4-mapped IPv6 address), or the IPv6 /64 written as a CIDR ("2001:db8:1:2::/64").
// "" for an invalid address. It is the client key the traffic collector counts by.
func BanKey(ip string) string { return traffic.ClientKey(ip) }

// GatewayKey returns the gateway's ban-table key for a stored ban: the address as is,
// or for an IPv6 /64 its first four groups in full ("2001:0db8:0001:0002"), the form the
// gateway derives from the client address.
func GatewayKey(stored string) string {
	ip, n, err := net.ParseCIDR(stored)
	if err != nil {
		return stored
	}
	if ones, bits := n.Mask.Size(); ones != 64 || bits != 128 {
		return stored
	}
	b := ip.Mask(n.Mask).To16()
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x:%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7])
}

// parseHitKey reads the client of a gateway bad-behaviour record: an address, or an
// IPv6 /64 in the gateway's form. Returns the ban key, "" when it is neither.
func parseHitKey(s string) string {
	if key := BanKey(s); key != "" {
		return key
	}
	if strings.Count(s, ":") == 3 && !strings.Contains(s, "::") {
		return BanKey(s + "::")
	}
	return ""
}

// HitKey is parseHitKey for other packages (the behaviour scenario samples).
func HitKey(s string) string { return parseHitKey(s) }

// keyNet returns the network a ban key covers.
func keyNet(key string) *net.IPNet {
	if _, n, err := net.ParseCIDR(key); err == nil {
		return n
	}
	if ip := net.ParseIP(key); ip != nil {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	}
	return nil
}

// exemptKey: the ban would cover a loopback address or overlap an exempt network.
func exemptKey(key string, nets []*net.IPNet) bool {
	k := keyNet(key)
	if k == nil || k.IP.IsLoopback() {
		return true
	}
	for _, n := range nets {
		if n.Contains(k.IP) || k.Contains(n.IP) {
			return true
		}
	}
	return false
}

// eventsByKey returns the detections per ban key since t (the collector counts them per
// client key, which is the ban key; entries that are not a valid key are left out).
func eventsByKey(c *traffic.Collector, since time.Time, kinds ...string) map[string]*traffic.SourceActivity {
	out := c.EventsByIP(since, kinds...)
	for k := range out {
		if keyNet(k) == nil {
			delete(out, k)
		}
	}
	return out
}

// countsByKey returns the requests and 4xx responses per ban key over the last d.
func countsByKey(c *traffic.Collector, d time.Duration, now time.Time) map[string]traffic.IPActivity {
	out := c.IPCounts(d, now)
	for k := range out {
		if keyNet(k) == nil {
			delete(out, k)
		}
	}
	return out
}
