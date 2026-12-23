//go:build linux

package gateway

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeAdoptProc writes a procfs entry for pid: its parent, state and executable.
func fakeAdoptProc(t *testing.T, root string, pid, ppid int, state, exe string) {
	t.Helper()
	d := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := strconv.Itoa(pid) + " (nginx) " + state + " " + strconv.Itoa(ppid) + strings.Repeat(" 0", 17) + " 4242 0 0\n"
	if err := os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(d, "exe")); err != nil {
		t.Fatal(err)
	}
}

// Only the master named in the pid file that runs the gateway binary and was left to
// the supervisor (its parent) is adopted.
func TestFindAdoptable(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "proc")
	bin := filepath.Join(dir, "openresty")
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "openresty-link")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	fakeAdoptProc(t, root, 100, 1, "S", bin)
	fakeAdoptProc(t, root, 101, 7, "S", bin)                      // another parent
	fakeAdoptProc(t, root, 102, 1, "Z", bin)                      // exited
	fakeAdoptProc(t, root, 103, 1, "S", filepath.Join(dir, "sh")) // another program
	fakeAdoptProc(t, root, 104, 1, "S", bin+" (deleted)")         // binary replaced on disk
	pidFile := filepath.Join(dir, "nginx.pid")
	for _, c := range []struct {
		pid  string
		bin  string
		want int
	}{
		{"100\n", link, 100},
		{"100", bin, 100},
		{"101\n", link, 0},
		{"102\n", link, 0},
		{"103\n", link, 0},
		{"104\n", link, 104},
		{"999\n", link, 0},
		{"1\n", link, 0},
		{"x\n", link, 0},
	} {
		if err := os.WriteFile(pidFile, []byte(c.pid), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := FindAdoptable(root, pidFile, c.bin, 1); got != c.want {
			t.Errorf("pid file %q: got %d, want %d", c.pid, got, c.want)
		}
	}
	if got := FindAdoptable(root, filepath.Join(dir, "missing.pid"), bin, 1); got != 0 {
		t.Errorf("no pid file: %d", got)
	}
}

// An adopted master is reloaded and stopped with signals like a started one; Supervise
// does not start a second gateway while it runs, and starts one when it exits.
func TestAdoptRunningGateway(t *testing.T) {
	old := adoptPoll
	adoptPoll = 20 * time.Millisecond
	t.Cleanup(func() { adoptPoll = old })
	oldStable, oldMin, oldMax := stableAfter, minBackoff, maxBackoff
	stableAfter, minBackoff, maxBackoff = time.Hour, time.Hour, time.Hour
	t.Cleanup(func() { stableAfter, minBackoff, maxBackoff = oldStable, oldMin, oldMax })

	dir := t.TempDir()
	script := writeScript(t, dir, "master", `dir=$(dirname "$0")
trap 'echo hup >> "$dir/hups"' HUP
trap 'exit 0' QUIT
: > "$dir/ready"
while true; do sleep 0.02; done
`)
	cmd := exec.Command(script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }() // stands in for the supervisor reaping it
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })

	o := &OpenResty{Bin: filepath.Join(dir, "no-such-openresty"), CurrentConf: filepath.Join(dir, "nginx.conf")}
	if err := o.Adopt(cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if running, since := o.Status(); !running || time.Since(since) > time.Minute || time.Since(since) < 0 {
		t.Fatalf("status after adopt: %v %v", running, since)
	}
	if err := o.Adopt(cmd.Process.Pid); err == nil {
		t.Fatal("adopted twice")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go o.Supervise(ctx, nil)
	time.Sleep(100 * time.Millisecond)
	if p := o.Problem(); p != "" {
		t.Fatalf("Supervise tried to start a second gateway: %s", p)
	}

	waitForFile(t, filepath.Join(dir, "ready")) // the shell handles SIGHUP now
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		b, _ := os.ReadFile(filepath.Join(dir, "hups"))
		return strings.Count(string(b), "hup") == 1
	})

	// the adopted master exits: noticed and reported like the exit of a started one
	_ = cmd.Process.Kill()
	<-done
	waitFor(t, func() bool { return strings.Contains(o.Problem(), "the gateway exited") })
}

// Stop ends an adopted master (SIGQUIT) and waits for it.
func TestStopAdoptedGateway(t *testing.T) {
	old := adoptPoll
	adoptPoll = 20 * time.Millisecond
	t.Cleanup(func() { adoptPoll = old })
	dir := t.TempDir()
	script := writeScript(t, dir, "master", `trap 'exit 0' QUIT
: > "$(dirname "$0")/ready"
while true; do sleep 0.02; done
`)
	cmd := exec.Command(script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	o := &OpenResty{Bin: script, CurrentConf: filepath.Join(dir, "nginx.conf")}
	if err := o.Adopt(cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	waitForFile(t, filepath.Join(dir, "ready")) // the shell has set its trap
	o.Stop(5 * time.Second)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("adopted gateway not stopped")
	}
	if running, _ := o.Status(); running {
		t.Fatal("still reported running after Stop")
	}
}

// FeedLog keeps the serious lines of the gateway log passed on by the supervisor.
func TestFeedLog(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	o := &OpenResty{}
	o.FeedLog(r)
	at := time.Now().Add(-time.Second)
	_, _ = w.WriteString("2026/11/12 01:55:15 [emerg] 63#63: bind() to 0.0.0.0:8443 failed (98: Address already in use)\n")
	waitFor(t, func() bool { return len(o.errs.since(at)) == 1 })
}
