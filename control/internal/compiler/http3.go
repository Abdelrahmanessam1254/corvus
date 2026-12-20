package compiler

import (
	"slices"

	"corvus/control/internal/store"
)

// Response compression algorithms, in the order the gateway prefers them when a client
// accepts several (the filter order of the OpenResty build, deploy/openresty/build.sh).
var compressionAlgorithms = []string{"zstd", "br", "gzip"}

// compressionDirective is the nginx directive that switches an algorithm on or off.
var compressionDirective = map[string]string{"gzip": "gzip", "br": "brotli", "zstd": "zstd"}

// DefaultCompression is the CORVUS_COMPRESSION default: gzip only, as in the releases
// before Brotli and Zstandard. Those two are opt-in: each response they compress holds
// several times the memory of a gzip one (about 0.5 MB for Brotli and 1 MB for Zstandard
// at the levels rendered, against 0.2 MB for gzip), and zstd-nginx-module ignores
// Accept-Encoding q-values ("zstd;q=0" still gets Zstandard).
func DefaultCompression() []string { return []string{"gzip"} }

// KnownCompression reports whether alg is an algorithm name CORVUS_COMPRESSION accepts.
func KnownCompression(alg string) bool { return slices.Contains(compressionAlgorithms, alg) }

// Compresses reports whether the gateway offers alg (nil Compression: the default).
func (p Paths) Compresses(alg string) bool {
	if p.Compression == nil {
		return slices.Contains(DefaultCompression(), alg)
	}
	return slices.Contains(p.Compression, alg)
}

// AltSvcPort is the UDP port announced to browsers for HTTP/3.
func (p Paths) AltSvcPort() int {
	if p.HTTP3Port > 0 {
		return p.HTTP3Port
	}
	return p.HTTPSPort
}

// compressionOff returns the directives that turn compression off for a host: none while
// the host compresses. Only algorithms the gateway offers are listed, and a directive the
// advanced configuration sets itself at server level is left to it (nginx rejects a
// duplicate). A "gzip off;" in the advanced configuration (common in NPM setups) meant "no
// compression" before Brotli and Zstandard existed, so it turns those off as well: for the
// whole host, also when it sits in a nested block such as a location (the snippet is not
// rewritten; gzip itself stays as the operator set it).
func (p Paths) compressionOff(h *store.ProxyHost) []string {
	algs := []string{"br", "zstd"}
	if !h.Gzip {
		algs = []string{"gzip", "br", "zstd"}
	} else if !gzipOffAnywhere(h.AdvancedConfig) {
		return nil
	}
	return p.offDirectives(algs, h.AdvancedConfig)
}

// locationCompressionOff returns the directives a custom location adds after its advanced
// configuration: "brotli off;" and "zstd off;" when that configuration has a "gzip off;"
// (at any depth), so the location stays uncompressed as it was before those encoders.
func (p Paths) locationCompressionOff(cfg string) []string {
	if !gzipOffAnywhere(cfg) {
		return nil
	}
	return p.offDirectives([]string{"br", "zstd"}, cfg)
}

// offDirectives returns "<directive> off;" for the algorithms in algs the gateway offers
// and cfg does not set itself at its own level.
func (p Paths) offDirectives(algs []string, cfg string) []string {
	var out []string
	for _, alg := range algs {
		d := compressionDirective[alg]
		if !p.Compresses(alg) || topLevelDirective(cfg, d) {
			continue
		}
		out = append(out, d+" off;")
	}
	return out
}

// http3On reports whether a host is served over HTTP/3: the gateway allows it, the host
// has it switched on and its certificate files exist (an ACME order may be pending).
func (p Paths) http3On(h *store.ProxyHost, certDir string) bool {
	return p.HTTP3 && h.HTTP3 && certDir != ""
}
