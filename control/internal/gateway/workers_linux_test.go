//go:build linux

package gateway

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The real procfs: a child titled like an nginx worker is found, and no longer counts
// once it exited.
func TestAcceptingWorkersRealProc(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	cmd := exec.Command(sleep, "30")
	cmd.Args[0] = "nginx: worker process" // the title nginx gives its workers
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	// Right after Start the child's /proc/<pid>/cmdline can still read empty (the exec has
	// not finished), and a process without a worker title is skipped: look until it shows.
	// Real nginx workers are forked from the master and carry a title from the start.
	var w *procWorker
	waitFor(t, func() bool {
		ws, err := acceptingWorkers("/proc", os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		for i := range ws {
			if ws[i].pid == cmd.Process.Pid {
				w = &ws[i]
			}
		}
		return w != nil
	})
	if !stillAccepting("/proc", *w) {
		t.Fatal("running worker")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if stillAccepting("/proc", *w) {
		t.Fatal("exited worker")
	}
}

// Reload notes the master's accepting workers before it signals the master.
func TestReloadNotesOldWorkers(t *testing.T) {
	dir := t.TempDir()
	o := &OpenResty{Bin: writeScript(t, dir, "openresty", fakeOpenResty), CurrentConf: "/etc/corvus/current/nginx.conf"}
	p := newFakeProc(t)
	o.procRoot = p.root
	if err := o.Start(); err != nil {
		t.Fatal(err)
	}
	defer o.Stop(5 * time.Second)
	// the fake master records SIGHUP once it started
	waitFor(t, func() bool { b, _ := os.ReadFile(filepath.Join(dir, "args")); return len(b) > 0 })
	pid := o.cmd.Process.Pid
	p.set(pid, "openresty", 'S', 1, 200, "nginx: master process")
	p.set(pid+1, "openresty", 'S', pid, 300, "nginx: worker process")
	p.set(pid+2, "openresty", 'S', pid, 250, "nginx: worker process is shutting down")
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	o.mu.Lock()
	ws := o.oldWorkers
	o.mu.Unlock()
	if len(ws) != 1 || ws[0] != (procWorker{pid + 1, "300"}) {
		t.Fatalf("noted workers = %+v", ws)
	}
	waitFor(t, func() bool {
		b, _ := os.ReadFile(filepath.Join(dir, "hups"))
		return strings.Count(string(b), "hup") == 1
	})

	// without procfs the reload still goes ahead, noting nothing
	o.procRoot = filepath.Join(p.root, "missing")
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	o.mu.Lock()
	ws = o.oldWorkers
	o.mu.Unlock()
	if len(ws) != 0 {
		t.Fatalf("noted workers without procfs = %+v", ws)
	}
}

// A reload nobody waited for (Refresh) may not have started its workers yet when the
// next one is requested: the next Reload first waits until the workers noted by the
// previous one shut down (the master has started the new ones by then), so those are
// noted too. After WaitActive it does not wait.
func TestReloadAfterUnwaitedReload(t *testing.T) {
	defer func(d time.Duration) { workerPoll = d }(workerPoll)
	workerPoll = time.Millisecond
	dir := t.TempDir()
	o := &OpenResty{Bin: writeScript(t, dir, "openresty", fakeOpenResty), CurrentConf: "/etc/corvus/current/nginx.conf"}
	p := newFakeProc(t)
	o.procRoot = p.root
	if err := o.Start(); err != nil {
		t.Fatal(err)
	}
	defer o.Stop(5 * time.Second)
	waitFor(t, func() bool { b, _ := os.ReadFile(filepath.Join(dir, "args")); return len(b) > 0 })
	pid := o.cmd.Process.Pid
	p.set(pid+1, "openresty", 'S', pid, 300, "nginx: worker process")
	if err := o.Reload(); err != nil { // not waited for
		t.Fatal(err)
	}
	// The test plays the master: the second Reload runs beside it and has returned
	// before the fake procfs is read or changed again.
	done := make(chan error, 1)
	go func() { done <- o.Reload() }()
	stillWaiting(t, done, "the previous reload had not started its workers")
	// the master starts the new generation, then tells the old one to shut down
	p.set(pid+2, "openresty", 'S', pid, 400, "nginx: worker process")
	stillWaiting(t, done, "the workers of the previous reload still accepted connections")
	p.title(pid+1, "nginx: worker process is shutting down")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	o.mu.Lock()
	ws := o.oldWorkers
	o.mu.Unlock()
	if len(ws) != 1 || ws[0] != (procWorker{pid + 2, "400"}) {
		t.Fatalf("noted workers = %+v", ws)
	}

	// once WaitActive ran for it, the next reload goes ahead at once
	_ = o.WaitActive(context.Background(), "v1", time.Millisecond) // no StatusURL: returns at once
	start := time.Now()
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("waited although the previous reload was waited for")
	}
}
