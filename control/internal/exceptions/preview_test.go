package exceptions

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
)

var pnow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func ts(d time.Duration) float64 { return float64(pnow.Add(-d).UnixMilli()) / 1000 }

// writeDay writes the records of a day file (gz: compressed, as history rotates them).
func writeDay(t *testing.T, dir string, day time.Time, gz bool, recs ...traffic.Record) {
	t.Helper()
	var b bytes.Buffer
	for _, r := range recs {
		j, _ := json.Marshal(r)
		b.Write(append(j, '\n'))
	}
	name := filepath.Join(dir, "access-"+day.UTC().Format("2006-01-02")+".jsonl")
	data := b.Bytes()
	if gz {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		w.Write(data)
		w.Close()
		name += ".gz"
		data = z.Bytes()
	}
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func searchMatcher(t *testing.T) *Matcher {
	t.Helper()
	m, err := Compile(exc("hosts", []int64{1}, c("http.path_normalized", "eq", "/search"), c("http.method", "in", "GET")), testHosts, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sqli(ip string, ago time.Duration) traffic.Record {
	return traffic.Record{T: ts(ago), H: "shop.example", M: "GET", U: "/search", S: 403, IP: ip, X: "sqli", WHY: "exploits:sqli", RID: fmt.Sprintf("%032x", int64(ago))}
}

func TestPreviewCounts(t *testing.T) {
	dir := t.TempDir()
	day := 24 * time.Hour
	// today: two clients refused for sqli on /search; one of them later banned and also
	// refused for xss elsewhere; a log-only sqli from a third; a request on another path,
	// another host, another method
	writeDay(t, dir, pnow, false,
		sqli("192.0.2.1", 3*time.Hour),
		sqli("192.0.2.2", 2*time.Hour),
		traffic.Record{T: ts(time.Hour), H: "shop.example", M: "GET", U: "/x", S: 403, IP: "192.0.2.2", X: "xss", WHY: "exploits:xss"},
		traffic.Record{T: ts(30 * time.Minute), H: "shop.example", M: "GET", U: "/", S: 403, IP: "192.0.2.2", BN: "1", WHY: "ban"},
		traffic.Record{T: ts(20 * time.Minute), H: "shop.example", M: "GET", U: "/search", S: 200, IP: "192.0.2.3", X: "sqli"},
		traffic.Record{T: ts(10 * time.Minute), H: "shop.example", M: "GET", U: "/other", S: 403, IP: "192.0.2.4", X: "sqli", WHY: "exploits:sqli"},
		traffic.Record{T: ts(10 * time.Minute), H: "api.example", M: "GET", U: "/search", S: 403, IP: "192.0.2.4", X: "sqli", WHY: "exploits:sqli"},
		traffic.Record{T: ts(10 * time.Minute), H: "shop.example", M: "POST", U: "/search", S: 403, IP: "192.0.2.4", X: "sqli", WHY: "exploits:sqli"},
		// IPv6 clients of one /64 count once
		sqli("2001:db8:1:2::1", 5*time.Minute),
		sqli("2001:db8:1:2::2", 4*time.Minute),
		// a record from before 1.12.0 (no why) is explained from its fields
		traffic.Record{T: ts(3 * time.Minute), H: "shop.example", M: "GET", U: "/search", S: 403, IP: "198.51.100.9", X: "sqli"},
	)
	// six days ago (gz): one more refusal of client 1; eight days ago: outside the window
	writeDay(t, dir, pnow.Add(-6*day), true, sqli("192.0.2.1", 6*day))
	writeDay(t, dir, pnow.Add(-8*day), false, sqli("192.0.2.99", 8*day))
	writeDay(t, dir, pnow.Add(-7*day-time.Hour), false, sqli("192.0.2.98", 7*day+time.Hour))
	// tomorrow's file (a clock set back): not read
	writeDay(t, dir, pnow.Add(day), false, sqli("192.0.2.97", -day))

	res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"exploits:sqli"}, Mask: traffic.MaskIP}, searchMatcher(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 3 || res.Truncated != "" { // today, six days ago and the day the window starts
		t.Errorf("files %d truncated %q", res.Files, res.Truncated)
	}
	// skipped: 192.0.2.1 ×2, .2, two IPv6, 198.51.100.9, and the log-only one (.3)
	if res.Skipped != 7 || res.Refused != 6 || res.InScope != 7 {
		t.Errorf("skipped %d refused %d in scope %d", res.Skipped, res.Refused, res.InScope)
	}
	if res.Clients != 5 || res.LaterBanned != 1 || res.OtherDetections != 1 || res.AttackClients != 1 {
		t.Errorf("clients %d banned %d other %d attack %d", res.Clients, res.LaterBanned, res.OtherDetections, res.AttackClients)
	}
	if res.AttackWarning || res.AttackShare != 0.2 {
		t.Errorf("share %v warning %v", res.AttackShare, res.AttackWarning)
	}
	if len(res.Samples) != 7 || res.Samples[0].TS < res.Samples[1].TS || res.Samples[0].IP == "198.51.100.9" || res.Samples[0].Detection != "exploits:sqli" {
		t.Errorf("samples %+v", res.Samples)
	}
	if res.Scanned != 12 {
		t.Errorf("scanned %d", res.Scanned)
	}
}

// The window starts seven days before now, part way through the oldest day file: its
// records in the window count, the ones before it do not.
func TestPreviewWindowStart(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 0, 30, 0, 0, time.UTC)
	from := now.Add(-7 * 24 * time.Hour) // 2026-12-13 00:30
	at := func(t time.Time) float64 { return float64(t.UnixMilli()) / 1000 }
	r := func(t time.Time, ip string) traffic.Record {
		return traffic.Record{T: at(t), H: "shop.example", M: "GET", U: "/search", S: 403, IP: ip, X: "sqli", WHY: "exploits:sqli"}
	}
	writeDay(t, dir, from, false, r(from.Add(-10*time.Minute), "192.0.2.1"), r(from.Add(10*time.Minute), "192.0.2.2"), r(from.Add(20*time.Hour), "192.0.2.3"))
	res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: now, Skips: []string{"exploits:sqli"}}, searchMatcher(t))
	if err != nil {
		t.Fatal(err)
	}
	if !res.From.Equal(from) || res.Files != 1 || res.Refused != 2 || res.Clients != 2 {
		t.Errorf("from %v files %d refused %d clients %d", res.From, res.Files, res.Refused, res.Clients)
	}
}

// A record of a 1.12.0 gateway with an attack pattern logged only (traffic.WhyNone) and a
// 403 from the backend is skipped by the exception but was not refused by Corvus.
func TestPreviewWhyNone(t *testing.T) {
	dir := t.TempDir()
	writeDay(t, dir, pnow, false,
		traffic.Record{T: ts(time.Hour), H: "shop.example", M: "GET", U: "/search", S: 403, IP: "192.0.2.1", X: "sqli", WHY: traffic.WhyNone},
		traffic.Record{T: ts(time.Hour), H: "shop.example", M: "GET", U: "/search", S: 403, IP: "192.0.2.2", X: "sqli"}, // before 1.12.0
	)
	res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"exploits:sqli"}}, searchMatcher(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped != 2 || res.Refused != 1 {
		t.Errorf("skipped %d refused %d", res.Skipped, res.Refused)
	}
}

// The attack warning: more than 30% of the clients were banned later or had other
// detections.
func TestPreviewAttackShare(t *testing.T) {
	for _, tc := range []struct {
		clients, attackers int
		warn               bool
	}{{10, 3, false}, {10, 4, true}, {3, 1, true}, {1, 0, false}} {
		dir := t.TempDir()
		var recs []traffic.Record
		for i := 0; i < tc.clients; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i+1)
			recs = append(recs, sqli(ip, time.Hour))
			if i < tc.attackers {
				recs = append(recs, traffic.Record{T: ts(time.Minute), H: "shop.example", M: "GET", U: "/", S: 403, IP: ip, BN: "1"})
			}
		}
		writeDay(t, dir, pnow, false, recs...)
		res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"exploits:sqli"}}, searchMatcher(t))
		if err != nil {
			t.Fatal(err)
		}
		if res.AttackWarning != tc.warn || res.Clients != tc.clients || res.LaterBanned != tc.attackers {
			t.Errorf("%+v: %+v", tc, res)
		}
	}
	// a ban before the first skipped request is not "later"
	dir := t.TempDir()
	writeDay(t, dir, pnow, false,
		traffic.Record{T: ts(2 * time.Hour), H: "shop.example", M: "GET", U: "/", S: 403, IP: "192.0.2.1", BN: "1"},
		sqli("192.0.2.1", time.Hour))
	res, _ := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"exploits:sqli"}}, searchMatcher(t))
	if res.LaterBanned != 0 {
		t.Errorf("ban before: %+v", res)
	}
}

func TestPreviewSamplesCapped(t *testing.T) {
	dir := t.TempDir()
	var recs []traffic.Record
	for i := 0; i < 50; i++ {
		recs = append(recs, sqli("192.0.2.1", time.Duration(i)*time.Minute))
	}
	writeDay(t, dir, pnow, false, recs...)
	res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"cat:sqli", "exploits:sqli"}, Mask: traffic.MaskIP}, searchMatcher(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Samples) != PreviewSamples || res.Samples[0].TS != ts(0) || res.Samples[19].TS != ts(19*time.Minute) {
		t.Errorf("%d samples, %v … %v", len(res.Samples), res.Samples[0].TS, res.Samples[len(res.Samples)-1].TS)
	}
	if res.Samples[0].IP == "192.0.2.1" {
		t.Errorf("address not masked: %s", res.Samples[0].IP)
	}
}

func TestPreviewLimits(t *testing.T) {
	dir := t.TempDir()
	var recs []traffic.Record
	for i := 0; i < 3000; i++ {
		recs = append(recs, sqli(fmt.Sprintf("192.0.2.%d", i%250), time.Duration(i)*time.Second))
	}
	writeDay(t, dir, pnow, false, recs...)
	writeDay(t, dir, pnow.Add(-24*time.Hour), false, sqli("192.0.2.1", 25*time.Hour))
	m := searchMatcher(t)
	res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, MaxRecords: 1000, Skips: []string{"exploits:sqli"}}, m)
	if err != nil || res.Truncated != "records" || res.Scanned != 1000 || res.Files != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	// the clients followed are capped
	res, err = Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, MaxClients: 10, Skips: []string{"exploits:sqli"}}, m)
	if err != nil || !res.ClientsCapped || res.Clients != 10 || res.Skipped != 3001 {
		t.Fatalf("%v %+v", err, res)
	}
	// the time budget: a slow reader runs out of time; the counts so far are returned
	slow := func(p string) (io.ReadCloser, error) {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		return slowReader{f}, nil
	}
	res, err = Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Budget: 20 * time.Millisecond, Skips: []string{"exploits:sqli"}, open: slow}, m)
	if err != nil || res.Truncated != "time" || res.Scanned == 0 || res.Scanned >= 3000 {
		t.Fatalf("%v truncated %q scanned %d", err, res.Truncated, res.Scanned)
	}
	// cancelled (the console's Cancel, a closed connection): an error, no result
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(10 * time.Millisecond); cancel() }()
	res, err = Preview(ctx, PreviewOpts{Dir: dir, Now: pnow, Budget: time.Minute, Skips: []string{"exploits:sqli"}, open: slow}, m)
	if !errors.Is(err, context.Canceled) || res != nil {
		t.Fatalf("cancelled: %v %+v", err, res)
	}
}

type slowReader struct{ f *os.File }

func (s slowReader) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	if len(p) > 512 {
		p = p[:512]
	}
	return s.f.Read(p)
}
func (s slowReader) Close() error { return s.f.Close() }

// One preview at a time: a second one is refused at once (never queued).
func TestPreviewBusy(t *testing.T) {
	dir := t.TempDir()
	writeDay(t, dir, pnow, false, sqli("192.0.2.1", time.Hour))
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	block := func(p string) (io.ReadCloser, error) {
		once.Do(func() { close(started) })
		<-release
		return os.Open(p)
	}
	m := searchMatcher(t)
	done := make(chan error)
	go func() {
		_, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"exploits:sqli"}, open: block}, m)
		done <- err
	}()
	<-started
	if _, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow}, m); !errors.Is(err, ErrBusy) {
		t.Errorf("second preview: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow}, m); err != nil {
		t.Errorf("after the first: %v", err)
	}
}

// Damaged input: an over-long line, a half-written last line, garbage, a truncated .gz
// and a file that is not gzip data are skipped without failing the preview.
func TestPreviewDamagedFiles(t *testing.T) {
	dir := t.TempDir()
	one, _ := json.Marshal(sqli("192.0.2.1", time.Hour))
	long := `{"t":` + fmt.Sprint(ts(time.Hour)) + `,"ua":"` + strings.Repeat("a", 70<<10) + `"}`
	data := string(one) + "\n" + long + "\nnot json\n" + string(one)[:20]
	if err := os.WriteFile(filepath.Join(dir, "access-"+pnow.Format("2006-01-02")+".jsonl"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	// yesterday: a truncated .gz
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	for i := 0; i < 100; i++ {
		w.Write(append(one, '\n'))
	}
	w.Close()
	cut := z.Bytes()[:z.Len()/2]
	os.WriteFile(filepath.Join(dir, "access-"+pnow.Add(-24*time.Hour).Format("2006-01-02")+".jsonl.gz"), cut, 0o600)
	// two days ago: not gzip data
	os.WriteFile(filepath.Join(dir, "access-"+pnow.Add(-48*time.Hour).Format("2006-01-02")+".jsonl.gz"), []byte("plain"), 0o600)
	res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"exploits:sqli"}}, searchMatcher(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped < 1 || res.Scanned < 1 || res.Files != 2 {
		t.Errorf("%+v", res)
	}
}

// Features: what the log shows of them is counted; autoban and behaviour scenarios leave
// no trace and are reported as an approximation. Categories arrive expanded.
func TestPreviewFeatures(t *testing.T) {
	dir := t.TempDir()
	writeDay(t, dir, pnow, false,
		traffic.Record{T: ts(time.Hour), H: "shop.example", M: "GET", U: "/search", S: 403, IP: "192.0.2.1", R: "ua:challenge", BN: "c", WHY: "challenge@under_attack"},
		traffic.Record{T: ts(time.Hour), H: "shop.example", M: "GET", U: "/search", S: 403, IP: "192.0.2.2", R: "5:challenge", WHY: "challenge@rule:5"},
		traffic.Record{T: ts(time.Hour), H: "shop.example", M: "GET", U: "/search", S: 403, IP: "192.0.2.3", BD: "header:php-object:block", WHY: "body:php-object@header"},
		traffic.Record{T: ts(time.Hour), H: "shop.example", M: "GET", U: "/search", S: 429, IP: "192.0.2.4", RL: "REJECTED"},
	)
	m := searchMatcher(t)
	for skips, want := range map[string]int{
		"under_attack":    1,
		"challenge":       2,
		"body":            1,
		"body:php-object": 1,
		"ratelimit":       1,
		"exploits":        0,
		"autoban":         0,
	} {
		res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: strings.Split(skips, ",")}, m)
		if err != nil {
			t.Fatal(err)
		}
		if res.Skipped != want {
			t.Errorf("%s: skipped %d, want %d", skips, res.Skipped, want)
		}
		if (skips == "autoban") != (len(res.Approx) == 1 && res.Approx[0] == ApproxFeature) {
			t.Errorf("%s: approx %v", skips, res.Approx)
		}
	}
}

// An approximation the matched records rest on is reported.
func TestPreviewApprox(t *testing.T) {
	dir := t.TempDir()
	writeDay(t, dir, pnow, false, sqli("192.0.2.1", time.Hour))
	m, err := Compile(exc("hosts", []int64{1}, c("http.path_normalized", "eq", "/search"), store.Condition{Field: "http.header", Name: "X-A", Operator: "exists"}), testHosts, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Skips: []string{"exploits:sqli"}}, m)
	if err != nil || len(res.Approx) != 1 || res.Approx[0] != ApproxHeader {
		t.Fatalf("%v %+v", err, res)
	}
}

// 500,000 records within the 5 s budget (run with -bench; on the 2 vCPU arm64 dev server).
func BenchmarkPreview(b *testing.B) {
	dir := b.TempDir()
	var buf bytes.Buffer
	for i := 0; i < PreviewMaxRecords; i++ {
		r := traffic.Record{T: ts(time.Duration(i) * 100 * time.Millisecond), H: "shop.example", M: "GET", U: fmt.Sprintf("/p/%d", i%500), S: 200 + (i%3)*100,
			IP: fmt.Sprintf("192.0.%d.%d", (i/250)%250, i%250), UA: "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36", RID: fmt.Sprintf("%032x", i)}
		if i%10 == 0 {
			r.X, r.S, r.WHY, r.U = "sqli", 403, "exploits:sqli", "/search"
		}
		j, _ := json.Marshal(r)
		buf.Write(append(j, '\n'))
	}
	os.WriteFile(filepath.Join(dir, "access-"+pnow.Format("2006-01-02")+".jsonl"), buf.Bytes(), 0o600)
	m, err := Compile(exc("hosts", []int64{1}, c("http.path_normalized", "eq", "/search")), testHosts, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := Preview(context.Background(), PreviewOpts{Dir: dir, Now: pnow, Budget: time.Minute, Skips: []string{"exploits:sqli"}}, m)
		if err != nil || res.Scanned != PreviewMaxRecords {
			b.Fatalf("%v %+v", err, res)
		}
		b.ReportMetric(float64(res.ElapsedMS), "ms/preview")
	}
}
