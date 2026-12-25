//go:build linux

package main

import (
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"corvus/control/internal/auth"
	"corvus/control/internal/gateway"
)

// The supervisor keeps the gateway running when corvus-control itself dies.
//
// Without it corvus-control is PID 1 of the container: a panic or the OOM killer ends
// the container, openresty with it, every connection is cut and the gateway's shared
// memory (bans, bad-behaviour counters, login sessions) starts empty. With it, PID 1 is
// this small loop in the same binary. It starts corvus-control as its child, which runs
// the gateway as before. When corvus-control exits unexpectedly while the gateway still
// runs (re-parented to the supervisor), the supervisor ends the other processes left
// behind (the embedded Valkey), starts corvus-control again and the new one adopts the
// running gateway (gateway.Adopt). Its per-start keys (status port, console proxy) come
// from the supervisor, so they do not change, and the gateway's stderr goes through a
// pipe the supervisor holds (see gateway/adopt.go).
//
// When there is nothing to keep (the gateway is not running) or corvus-control keeps
// failing, the supervisor stops everything and exits with corvus-control's status, as
// corvus-control did when it was PID 1: the container's restart policy applies. A stop
// signal is passed on to corvus-control, which shuts the gateway down gracefully.
//
// CORVUS_SUPERVISOR: auto (default: when started as PID 1), on, off.

// Environment of a supervised corvus-control.
const (
	envSupervised       = "CORVUS_SUPERVISED"            // "1"
	envSupervisorStatus = "CORVUS_SUPERVISOR_STATUS_KEY" // gateway status port key
	envSupervisorConsol = "CORVUS_SUPERVISOR_CONSOLE_KEY"
	// fds 3 and 4 of a supervised corvus-control: the write end of the gateway's stderr
	// pipe (for openresty) and the supervisor's copy of what the gateway wrote
	supervisedStderrFD = 3
	supervisedLogFD    = 4
)

// Restart policy (variables for tests).
var (
	superviseStable   = time.Minute // a corvus-control that ran this long failed afresh
	superviseMaxFails = 5           // quick failures in a row before giving up
	superviseBackoff  = time.Second // first restart delay, doubled up to superviseMaxWait
	superviseMaxWait  = 30 * time.Second
	superviseStopWait = 10 * time.Second // how long left-over processes may take to exit
)

// wantSupervisor reports whether this process should become the supervisor.
func wantSupervisor(args []string) bool {
	if len(args) > 1 || os.Getenv(envSupervised) != "" || !envBool("CORVUS_GATEWAY", true) {
		return false
	}
	raw := strings.TrimSpace(os.Getenv("CORVUS_SUPERVISOR"))
	switch strings.ToLower(raw) {
	case "", "auto":
	case "off", "0", "false", "no":
		return false
	case "on", "1", "true", "yes":
		return true
	default:
		warnUnknownWord("CORVUS_SUPERVISOR", raw, "auto", "auto, on or off")
	}
	return os.Getpid() == 1
}

type supervisor struct {
	exe        string   // corvus-control
	args       []string // its arguments (argv[0] first)
	env        []string // its environment (without the supervisor's additions)
	pidFile    string   // nginx pid file of the gateway
	gatewayBin string
	proc       string // procfs mount

	fwd atomic.Int32 // write end of the current child's log pipe, -1 when none
}

func newSupervisor() (*supervisor, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dataDir := env("CORVUS_DATA_DIR", "/data")
	s := &supervisor{exe: exe, args: os.Args, env: os.Environ(),
		pidFile:    filepath.Join(dataDir, "run", "nginx.pid"),
		gatewayBin: env("CORVUS_OPENRESTY_BIN", "/usr/local/openresty/bin/openresty"),
		proc:       "/proc"}
	return s, nil
}

// supervise runs the supervisor until corvus-control has stopped for good and returns
// the exit status for the container.
func (s *supervisor) supervise() int {
	if os.Getpid() != 1 {
		// orphans (the gateway after a crash) are re-parented here, not to PID 1
		if err := setSubreaper(); err != nil {
			slog.Error("supervisor: cannot become a subreaper; running corvus-control unsupervised", "err", err)
			return s.runOnce()
		}
	}
	s.fwd.Store(-1)
	errR, errW, err := os.Pipe()
	if err != nil {
		slog.Error("supervisor: pipe", "err", err)
		return s.runOnce()
	}
	go s.copyGatewayLog(errR)
	statusKey, consoleKey := auth.RandomToken(32), auth.RandomToken(32)

	// SIGHUP, SIGUSR1 and SIGUSR2 are caught and dropped: corvus-control has no use for
	// them, and Go's default action (exit) would end the supervisor or, passed on,
	// corvus-control
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGCHLD,
		syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2)

	fails, wait := 0, superviseBackoff
	for {
		child, started, err := s.start(errW, statusKey, consoleKey)
		if err != nil {
			slog.Error("supervisor: cannot start corvus-control", "err", err)
			s.stopAll(0)
			return 1
		}
		status, stopping := s.waitChild(child, sigs)
		_ = child.Release()
		s.closeForward()
		code := exitCode(status)
		if stopping || code == 0 {
			s.stopAll(0)
			return code
		}
		if time.Since(started) >= superviseStable {
			fails, wait = 0, superviseBackoff
		}
		fails++
		gw := gateway.FindAdoptable(s.proc, s.pidFile, s.gatewayBin, os.Getpid())
		if gw == 0 || fails > superviseMaxFails {
			if gw != 0 {
				slog.Error("supervisor: corvus-control keeps failing soon after starting; stopping the gateway and the container",
					"status", describeStatus(status), "restarts", fails-1)
			}
			s.stopAll(0)
			return code
		}
		slog.Error("supervisor: corvus-control exited unexpectedly; the gateway keeps running and corvus-control restarts",
			"status", describeStatus(status), "gateway_pid", gw, "restart_in", wait)
		s.stopAll(gw)            // the embedded Valkey and anything else it left behind
		if s.sleep(wait, sigs) { // stopped while waiting: a normal stop
			s.stopAll(0)
			return 0
		}
		wait = min(wait*2, superviseMaxWait)
	}
}

// runOnce runs corvus-control without supervision (as it ran before): exec into it.
func (s *supervisor) runOnce() int {
	env := append(append([]string(nil), s.env...), "CORVUS_SUPERVISOR=off")
	err := syscall.Exec(s.exe, s.args, env)
	slog.Error("supervisor: exec corvus-control", "err", err)
	return 1
}

// start starts corvus-control with the gateway stderr pipe (fd 3), a new pipe for its
// copy of the gateway log (fd 4) and the supervisor's keys.
func (s *supervisor) start(errW *os.File, statusKey, consoleKey string) (*os.Process, time.Time, error) {
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
		return nil, time.Time{}, err
	}
	logR := os.NewFile(uintptr(p[0]), "gateway-log")
	// the copy is dropped when corvus-control does not read it (never blocks the gateway)
	if err := syscall.SetNonblock(p[1], true); err != nil {
		logR.Close()
		syscall.Close(p[1])
		return nil, time.Time{}, err
	}
	env := append(append([]string(nil), s.env...), envSupervised+"=1",
		envSupervisorStatus+"="+statusKey, envSupervisorConsol+"="+consoleKey)
	child, err := os.StartProcess(s.exe, s.args, &os.ProcAttr{Env: env,
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, errW, logR}})
	logR.Close()
	if err != nil {
		syscall.Close(p[1])
		return nil, time.Time{}, err
	}
	s.fwd.Store(int32(p[1]))
	return child, time.Now(), nil
}

func (s *supervisor) closeForward() {
	if fd := s.fwd.Swap(-1); fd >= 0 {
		syscall.Close(int(fd))
	}
}

// copyGatewayLog copies the gateway's stderr to the container log and passes it on to
// the running corvus-control. Reads of at most PIPE_BUF bytes keep each copy atomic: it
// is passed on whole or dropped when corvus-control's pipe is full.
func (s *supervisor) copyGatewayLog(r *os.File) {
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			_, _ = os.Stderr.Write(buf[:n])
			if fd := s.fwd.Load(); fd >= 0 {
				_, _ = syscall.Write(int(fd), buf[:n])
			}
		}
		if err != nil {
			return
		}
	}
}

// waitChild reaps children until child exits. A stop signal (SIGTERM, SIGINT, SIGQUIT)
// is passed on to it as SIGTERM or SIGINT, the signals corvus-control shuts down on;
// stopping reports whether one arrived.
func (s *supervisor) waitChild(child *os.Process, sigs chan os.Signal) (status syscall.WaitStatus, stopping bool) {
	for {
		if st, ok := s.reap(child.Pid); ok {
			return st, stopping
		}
		switch sig := <-sigs; sig {
		case syscall.SIGTERM, syscall.SIGQUIT:
			stopping = true
			_ = child.Signal(syscall.SIGTERM)
		case syscall.SIGINT:
			stopping = true
			_ = child.Signal(syscall.SIGINT)
		}
	}
}

// reap collects every exited child; ok when pid was one of them.
func (s *supervisor) reap(pid int) (status syscall.WaitStatus, ok bool) {
	for {
		var ws syscall.WaitStatus
		got, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || got <= 0 {
			return status, ok
		}
		if got == pid {
			status, ok = ws, true
		}
	}
}

// sleep waits d while reaping children; true when a stop signal arrived.
func (s *supervisor) sleep(d time.Duration, sigs chan os.Signal) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			return false
		case sig := <-sigs:
			s.reap(0)
			if sig == syscall.SIGTERM || sig == syscall.SIGINT || sig == syscall.SIGQUIT {
				return true
			}
		}
	}
}

// stopAll ends every child of the supervisor except keep (0: none): SIGTERM, SIGKILL
// after superviseStopWait. Returns when they have exited.
func (s *supervisor) stopAll(keep int) {
	deadline := time.Now().Add(superviseStopWait)
	signalled := map[int]bool{}
	for {
		s.reap(0)
		left := s.children(keep)
		if len(left) == 0 {
			return
		}
		for _, pid := range left {
			sig := syscall.SIGTERM
			if time.Now().After(deadline) {
				sig = syscall.SIGKILL
			} else if signalled[pid] {
				continue
			}
			signalled[pid] = true
			_ = syscall.Kill(pid, sig)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// children lists the running child processes of the supervisor except keep.
func (s *supervisor) children(keep int) []int {
	entries, err := os.ReadDir(s.proc)
	if err != nil {
		return nil
	}
	self := strconv.Itoa(os.Getpid())
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == keep {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.proc, e.Name(), "stat"))
		if err != nil {
			continue
		}
		i := strings.LastIndexByte(string(b), ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(string(b[i+1:]))
		if len(f) < 2 || f[1] != self || f[0] == "Z" || f[0] == "X" {
			continue
		}
		out = append(out, pid)
	}
	return out
}

func exitCode(ws syscall.WaitStatus) int {
	switch {
	case ws.Exited():
		return ws.ExitStatus()
	case ws.Signaled():
		return 128 + int(ws.Signal())
	}
	return 1
}

func describeStatus(ws syscall.WaitStatus) string {
	if ws.Signaled() {
		return "signal " + ws.Signal().String()
	}
	return "exit status " + strconv.Itoa(ws.ExitStatus())
}

// setSubreaper makes this process the reaper of its orphaned descendants
// (prctl PR_SET_CHILD_SUBREAPER).
func setSubreaper() error {
	const prSetChildSubreaper = 36
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0); e != 0 {
		return e
	}
	return nil
}

// superviseIfWanted turns this process into the supervisor when it should be one and
// returns its exit status; ok is false when corvus-control is to run here.
func superviseIfWanted(args []string) (code int, ok bool) {
	if !wantSupervisor(args) {
		return 0, false
	}
	s, err := newSupervisor()
	if err != nil {
		slog.Error("supervisor: corvus-control runs unsupervised", "err", err)
		return 0, false
	}
	return s.supervise(), true
}

// supervisedGateway returns what a supervisor passed to this corvus-control: its keys,
// the gateway stderr pipe and the copy of the gateway log. ok is false when not
// supervised (or what was passed is unusable). The variables are removed from the
// environment, so the processes started here do not inherit them.
func supervisedGateway() (statusKey, consoleKey string, stderr, log *os.File, ok bool) {
	if os.Getenv(envSupervised) != "1" {
		return "", "", nil, nil, false
	}
	statusKey, consoleKey = os.Getenv(envSupervisorStatus), os.Getenv(envSupervisorConsol)
	for _, k := range []string{envSupervised, envSupervisorStatus, envSupervisorConsol} {
		_ = os.Unsetenv(k)
	}
	if len(statusKey) < 32 || len(consoleKey) < 32 {
		return "", "", nil, nil, false
	}
	for _, fd := range []int{supervisedStderrFD, supervisedLogFD} {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
			return "", "", nil, nil, false
		}
		syscall.CloseOnExec(fd) // only openresty gets the pipe, as its stderr
	}
	return statusKey, consoleKey, os.NewFile(supervisedStderrFD, "gateway-stderr"), os.NewFile(supervisedLogFD, "gateway-log"), true
}
