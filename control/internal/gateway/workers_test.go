package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeProc is a procfs stand-in: one directory per process with stat and cmdline.
//
// Like the kernel's, it never shows a process half-way: a process appears and
// disappears as a whole (its directory is renamed into and out of root) and a file is
// replaced by a rename. A poller reading it while a test changes it sees the state
// before or after a change, and a process that is gone is gone for good: nothing of it
// is left behind that a later set of the same PID could collide with.
type fakeProc struct {
	t     *testing.T
	root  string
	stage string // where files and directories are prepared, and removed ones go
	n     int
}

func newFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	// two directories under the test's own temporary directory: the same filesystem,
	// so a rename between them is atomic
	dir := t.TempDir()
	p := &fakeProc{t: t, root: filepath.Join(dir, "proc"), stage: filepath.Join(dir, "stage")}
	for _, d := range []string{p.root, p.stage} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// staged returns an unused name in the staging directory.
func (p *fakeProc) staged() string {
	p.n++
	return filepath.Join(p.stage, strconv.Itoa(p.n))
}

// set writes process pid (state, parent, start time) titled title, the way the kernel
// shows it: the command name in parentheses, the command line NUL-separated.
func (p *fakeProc) set(pid int, comm string, state byte, ppid int, start int, title string) {
	p.t.Helper()
	// fields 3..22 (state, ppid, pgrp, session, tty_nr, tpgid, flags, minflt, cminflt,
	// majflt, cmajflt, utime, stime, cutime, cstime, priority, nice, num_threads,
	// itrealvalue, starttime) and a few more
	stat := strconv.Itoa(pid) + " (" + comm + ") " + string(state) + " " + strconv.Itoa(ppid) +
		" 1 1 0 -1 4194624 10 0 0 0 1 2 0 0 20 0 1 0 " + strconv.Itoa(start) + " 1000 200 18446744073709551615\n"
	cmdline := strings.ReplaceAll(title, " ", "\x00") + "\x00"
	dir := filepath.Join(p.root, strconv.Itoa(pid))
	if _, err := os.Lstat(dir); err == nil {
		// a process that exists changes: each file is replaced as a whole
		p.write(filepath.Join(dir, "stat"), stat)
		p.write(filepath.Join(dir, "cmdline"), cmdline)
		return
	}
	// a new process appears complete, never as a directory still missing a file
	tmp := p.staged()
	if err := os.Mkdir(tmp, 0o755); err != nil {
		p.t.Fatal(err)
	}
	for name, content := range map[string]string{"stat": stat, "cmdline": cmdline} {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(content), 0o644); err != nil {
			p.t.Fatal(err)
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		p.t.Fatal(err)
	}
}

func (p *fakeProc) title(pid int, title string) {
	p.t.Helper()
	p.write(filepath.Join(p.root, strconv.Itoa(pid), "cmdline"), title+"\x00")
}

// remove makes process pid disappear in one step, as an exiting process does. Removing
// the directory file by file would leave a window in which a poller already takes the
// process for gone while its directory is still being emptied, and a set of the same
// PID in that window would lose its files to the removal (or make it fail).
func (p *fakeProc) remove(pid int) {
	p.t.Helper()
	err := os.Rename(filepath.Join(p.root, strconv.Itoa(pid)), p.staged())
	if err != nil && !os.IsNotExist(err) {
		p.t.Fatal(err)
	}
}

// write replaces file name with content in one step: a reader never sees it half-written.
func (p *fakeProc) write(name, content string) {
	p.t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		p.t.Fatal(err)
	}
	tmp := p.staged()
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		p.t.Fatal(err)
	}
	if err := os.Rename(tmp, name); err != nil {
		p.t.Fatal(err)
	}
}

// pollerGrace is how long a test lets a poller run to see that it does not return
// early. It only gives a wrong implementation the chance to show: a poller that waits
// as it should is still waiting after any pause, long or short, so a slow machine
// cannot fail the check.
const pollerGrace = 10 * time.Millisecond

// stillWaiting fails the test when the call that reports on done has returned although
// the state it waits for has not been reached yet.
func stillWaiting(t *testing.T, done <-chan error, why string) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("returned (%v) while %s", err, why)
	case <-time.After(pollerGrace):
	}
}

const master = 40

// a master with workers of two generations, a cache manager and unrelated processes
func masterWithWorkers(t *testing.T) *fakeProc {
	p := newFakeProc(t)
	p.set(1, "corvus-control", 'S', 0, 100, "/usr/local/bin/corvus-control")
	p.set(master, "openresty", 'S', 1, 200, "nginx: master process /usr/local/openresty/bin/openresty -e stderr -c /data/nginx/current/nginx.conf -g daemon off;")
	p.set(41, "openresty", 'S', master, 300, "nginx: worker process")
	p.set(42, "openresty", 'R', master, 300, "nginx: worker process")
	p.set(43, "openresty", 'S', master, 250, "nginx: worker process is shutting down") // previous reload
	p.set(44, "openresty", 'Z', master, 250, "")                                       // exited, not reaped yet
	p.set(45, "openresty", 'S', master, 300, "nginx: cache manager process")
	p.set(46, "valkey-server", 'S', 1, 150, "valkey-server 127.0.0.1:6379")
	p.set(47, "weird) name (x", 'S', 1, 150, "nginx: worker process") // another master's worker
	p.write(filepath.Join(p.root, "self"), "")
	p.write(filepath.Join(p.root, "uptime"), "1.0 1.0\n")
	return p
}

func TestAcceptingWorkers(t *testing.T) {
	p := masterWithWorkers(t)
	ws, err := acceptingWorkers(p.root, master)
	if err != nil {
		t.Fatal(err)
	}
	want := []procWorker{{41, "300"}, {42, "300"}}
	if len(ws) != len(want) || ws[0] != want[0] || ws[1] != want[1] {
		t.Fatalf("accepting workers = %+v, want %+v", ws, want)
	}
	// a child forked a moment ago still shows the master's title: a worker of a reload
	// in progress, not yet titled
	p.set(48, "openresty", 'R', master, 400, "nginx: master process /usr/local/openresty/bin/openresty")
	ws, err = acceptingWorkers(p.root, master)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 3 || ws[2] != (procWorker{48, "400"}) {
		t.Fatalf("accepting workers with a fresh fork = %+v", ws)
	}
	if _, err := acceptingWorkers(filepath.Join(p.root, "missing"), master); err == nil {
		t.Fatal("an unreadable procfs must be reported")
	}
}

func TestReadProcStat(t *testing.T) {
	p := masterWithWorkers(t)
	st, err := readProcStat(p.root, 47)
	if err != nil {
		t.Fatal(err)
	}
	if st.state != 'S' || st.ppid != 1 || st.start != "150" {
		t.Fatalf("stat with parentheses in the name = %+v", st)
	}
	p.write(filepath.Join(p.root, "48", "stat"), "48 (x) S 40 1\n")
	if _, err := readProcStat(p.root, 48); err == nil {
		t.Fatal("truncated stat accepted")
	}
	p.write(filepath.Join(p.root, "48", "stat"), "48 x S 40")
	if _, err := readProcStat(p.root, 48); err == nil {
		t.Fatal("stat without a command name accepted")
	}
}

func TestStillAccepting(t *testing.T) {
	p := masterWithWorkers(t)
	w := procWorker{41, "300"}
	if !stillAccepting(p.root, w) {
		t.Fatal("running worker")
	}
	p.title(41, "nginx: worker process is shutting down")
	if stillAccepting(p.root, w) {
		t.Fatal("a shutting-down worker has closed its listening sockets")
	}
	p.set(41, "openresty", 'Z', master, 300, "")
	if stillAccepting(p.root, w) {
		t.Fatal("zombie")
	}
	p.remove(41)
	if stillAccepting(p.root, w) {
		t.Fatal("exited")
	}
	// the PID reused by a new worker (a later generation): not the one noted
	p.set(41, "openresty", 'S', master, 999, "nginx: worker process")
	if stillAccepting(p.root, w) {
		t.Fatal("reused PID taken for the old worker")
	}
}

func TestWaitWorkersShutDown(t *testing.T) {
	defer func(d time.Duration) { workerPoll = d }(workerPoll)
	workerPoll = time.Millisecond
	p := masterWithWorkers(t)
	ws := []procWorker{{41, "300"}, {42, "300"}}

	// The master signals the old workers a while after the new ones answer. The wait
	// runs beside the test, which plays the master: every change is made here, in
	// order, and the wait has returned (done was received) before the fake procfs is
	// touched again or removed with the test's temporary directory.
	done := make(chan error, 1)
	go func() {
		done <- waitWorkersShutDown(context.Background(), p.root, ws, time.Now().Add(time.Minute))
	}()
	stillWaiting(t, done, "both old workers accepted connections")
	p.title(41, "nginx: worker process is shutting down")
	stillWaiting(t, done, "an old worker still accepted connections")
	p.remove(42)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// bounded: a worker that never shuts down is reported, not waited for forever
	p.set(42, "openresty", 'S', master, 300, "nginx: worker process")
	err := waitWorkersShutDown(context.Background(), p.root, ws, time.Now().Add(20*time.Millisecond))
	if err == nil || !strings.Contains(err.Error(), "pid 42") || strings.Contains(err.Error(), "41") {
		t.Fatalf("timeout error = %v", err)
	}
	// also when the deadline has passed before the first look
	err = waitWorkersShutDown(context.Background(), p.root, ws, time.Now().Add(-time.Second))
	if err == nil || !strings.Contains(err.Error(), "pid 42") {
		t.Fatalf("error after the deadline = %v", err)
	}
	// and workers that all shut down are not an error even then
	p.title(42, "nginx: worker process is shutting down")
	if err := waitWorkersShutDown(context.Background(), p.root, ws, time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("shut-down workers after the deadline = %v", err)
	}
	p.set(42, "openresty", 'S', master, 300, "nginx: worker process")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitWorkersShutDown(ctx, p.root, ws, time.Now().Add(time.Minute)); err != context.Canceled {
		t.Fatalf("cancelled wait = %v", err)
	}
}

// WaitActive returns only once the new version answers and the workers noted at the
// reload stopped accepting connections: the next request cannot reach the previous
// configuration (issue #978).
func TestWaitActiveWaitsForOldWorkers(t *testing.T) {
	defer func(d time.Duration) { workerPoll = d }(workerPoll)
	workerPoll = time.Millisecond
	p := masterWithWorkers(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("v000002")) // a new worker answers at once
	}))
	defer srv.Close()
	o := &OpenResty{StatusURL: srv.URL, running: true, procRoot: p.root}
	ws, err := acceptingWorkers(p.root, master) // what Reload notes before the signal
	if err != nil {
		t.Fatal(err)
	}
	o.oldWorkers = ws

	// The test plays the master, which pauses before it signals the old workers:
	// WaitActive runs beside it and has returned before the fake procfs changes again.
	done := make(chan error, 1)
	go func() { done <- o.WaitActive(context.Background(), "v000002", time.Minute) }()
	stillWaiting(t, done, "workers of the previous configuration still accepted connections")
	p.title(41, "nginx: worker process is shutting down")
	stillWaiting(t, done, "a worker of the previous configuration still accepted connections")
	p.title(42, "nginx: worker process is shutting down")
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// an old worker that does not shut down within the timeout: reported (logged by
	// the deployer), not a NotAcceptedError
	p.set(42, "openresty", 'S', master, 300, "nginx: worker process")
	err = o.WaitActive(context.Background(), "v000002", 50*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "still accept connections") {
		t.Fatalf("stuck old worker = %v", err)
	}
	if _, ok := err.(*NotAcceptedError); ok {
		t.Fatal("the new configuration serves: not a rejected reload")
	}

	// without procfs nothing is noted: only /version is waited for
	o2 := &OpenResty{StatusURL: srv.URL, running: true, procRoot: filepath.Join(p.root, "missing")}
	if ws, err := acceptingWorkers(o2.proc(), master); err == nil || ws != nil {
		t.Fatalf("missing procfs = %v %v", ws, err)
	}
	if err := o2.WaitActive(context.Background(), "v000002", time.Second); err != nil {
		t.Fatal(err)
	}
}
