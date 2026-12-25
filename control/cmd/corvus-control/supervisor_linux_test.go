//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"corvus/control/internal/gateway"
)

// The test binary plays every process of the container (CORVUS_SUP_TEST_ROLE): the
// supervisor, corvus-control (two runs: the first starts a gateway and the embedded
// store and then crashes, the second checks what it inherited), the gateway master and
// the store.
const supTestRole = "CORVUS_SUP_TEST_ROLE"

func TestSupervisorHelper(t *testing.T) {
	dir := os.Getenv("CORVUS_SUP_TEST_DIR")
	switch os.Getenv(supTestRole) {
	case "":
		t.Skip("helper process for the supervisor tests")
	case "supervisor":
		superviseStopWait = 3 * time.Second
		if os.Getenv("CORVUS_SUP_TEST_MODE") == "crashloop" {
			superviseMaxFails, superviseBackoff = 2, 10*time.Millisecond
		}
		s := &supervisor{exe: os.Args[0], args: helperArgs(), env: roleEnv("control"),
			pidFile: filepath.Join(dir, "nginx.pid"), gatewayBin: os.Args[0], proc: "/proc"}
		os.Exit(s.supervise())
	case "control":
		os.Exit(fakeControl(dir))
	case "gateway":
		for i := 0; ; i++ { // writes to its stderr: the supervisor's pipe
			fmt.Fprintf(os.Stderr, "gateway-line %d\n", i)
			time.Sleep(50 * time.Millisecond)
		}
	case "store":
		time.Sleep(time.Hour)
	}
}

func helperArgs() []string { return []string{os.Args[0], "-test.run=^TestSupervisorHelper$"} }

// roleEnv is the environment with the helper role set to role.
func roleEnv(role string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, supTestRole+"=") {
			env = append(env, kv)
		}
	}
	return append(env, supTestRole+"="+role)
}

func note(dir, name, text string) { _ = os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644) }

func fakeControl(dir string) int {
	statusKey, consoleKey, stderr, log, ok := supervisedGateway()
	if !ok {
		note(dir, "result", "not supervised")
		return 0
	}
	if os.Getenv(envSupervisorStatus) != "" {
		note(dir, "result", "supervisor variables left in the environment")
		return 0
	}
	if os.Getenv("CORVUS_SUP_TEST_MODE") == "exit" {
		return 7 // nothing to keep running: the supervisor exits with this status
	}
	b, _ := os.ReadFile(filepath.Join(dir, "runs"))
	run, _ := strconv.Atoi(string(b))
	run++
	note(dir, "runs", strconv.Itoa(run))
	if run > 1 && os.Getenv("CORVUS_SUP_TEST_MODE") == "crashloop" {
		panic("simulated crash right after the restart")
	}
	if run == 1 {
		note(dir, "keys", statusKey+" "+consoleKey)
		gw := exec.Command(os.Args[0], helperArgs()[1:]...)
		gw.Env, gw.Stderr = roleEnv("gateway"), stderr
		store := exec.Command(os.Args[0], helperArgs()[1:]...)
		store.Env = roleEnv("store")
		if gw.Start() != nil || store.Start() != nil {
			note(dir, "result", "cannot start children")
			return 0
		}
		note(dir, "nginx.pid", strconv.Itoa(gw.Process.Pid)+"\n")
		note(dir, "store.pid", strconv.Itoa(store.Process.Pid))
		if !readsGatewayLine(log) {
			note(dir, "result", "gateway log not passed on (first run)")
			return 0
		}
		panic("simulated crash of corvus-control")
	}
	var problems []string
	if keys, _ := os.ReadFile(filepath.Join(dir, "keys")); string(keys) != statusKey+" "+consoleKey {
		problems = append(problems, "keys changed")
	}
	pidText, _ := os.ReadFile(filepath.Join(dir, "nginx.pid"))
	gwPid, _ := strconv.Atoi(strings.TrimSpace(string(pidText)))
	if got := gateway.FindAdoptable("/proc", filepath.Join(dir, "nginx.pid"), os.Args[0], os.Getppid()); got == 0 || got != gwPid {
		problems = append(problems, fmt.Sprintf("gateway %d not adoptable (got %d)", gwPid, got))
	}
	storeText, _ := os.ReadFile(filepath.Join(dir, "store.pid"))
	if storePid, _ := strconv.Atoi(string(storeText)); storePid <= 0 || syscall.Kill(storePid, 0) == nil {
		problems = append(problems, "store left running")
	}
	if !readsGatewayLine(log) {
		problems = append(problems, "gateway log not passed on (second run)")
	}
	if len(problems) > 0 {
		note(dir, "result", strings.Join(problems, "; "))
	} else {
		note(dir, "result", "ok")
	}
	// like corvus-control: run until the stop signal, then exit 0 (the gateway is left to
	// the supervisor here)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	<-sig
	return 0
}

func readsGatewayLine(log *os.File) bool {
	got := make(chan bool, 1)
	go func() {
		line, err := bufio.NewReader(log).ReadString('\n')
		got <- err == nil && strings.HasPrefix(line, "gateway-line ")
	}()
	select {
	case ok := <-got:
		return ok
	case <-time.After(30 * time.Second): // generous: CI runs this next to -race packages
		return false
	}
}

func startSupervisor(t *testing.T, dir string, extra ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], helperArgs()[1:]...)
	cmd.Env = append(roleEnv("supervisor"), append([]string{"CORVUS_SUP_TEST_DIR=" + dir}, extra...)...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

// corvus-control crashes: the gateway keeps running, the other process it started is
// ended, corvus-control starts again with the same keys and gateway log pipe and finds
// the gateway to adopt. A stop signal then ends everything.
func TestSupervisorKeepsGatewayWhenControlCrashes(t *testing.T) {
	dir := t.TempDir()
	cmd := startSupervisor(t, dir)
	deadline := time.Now().Add(90 * time.Second)
	var result []byte
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(filepath.Join(dir, "result")); err == nil {
			result = b
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if string(result) != "ok" {
		t.Fatalf("second corvus-control run: %q", result)
	}
	pidText, _ := os.ReadFile(filepath.Join(dir, "nginx.pid"))
	gwPid, _ := strconv.Atoi(strings.TrimSpace(string(pidText)))
	if err := syscall.Kill(gwPid, 0); err != nil {
		t.Fatalf("gateway not running: %v", err)
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	err := cmd.Wait()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	if code := cmd.ProcessState.ExitCode(); code != 0 {
		t.Fatalf("supervisor exit status %d after a stop signal", code)
	}
	if syscall.Kill(gwPid, 0) == nil {
		t.Fatal("gateway left running after the supervisor stopped")
	}
}

// Nothing to keep running: the supervisor exits with corvus-control's status, so the
// container's restart policy applies as before.
func TestSupervisorExitsWithoutGateway(t *testing.T) {
	dir := t.TempDir()
	cmd := startSupervisor(t, dir, "CORVUS_SUP_TEST_MODE=exit")
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("supervisor did not exit")
	}
	if code := cmd.ProcessState.ExitCode(); code != 7 {
		t.Fatalf("exit status %d, want 7", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "result")); err == nil {
		b, _ := os.ReadFile(filepath.Join(dir, "result"))
		t.Fatalf("corvus-control: %s", b)
	}
}

func TestWantSupervisor(t *testing.T) {
	t.Setenv(envSupervised, "")
	t.Setenv("CORVUS_GATEWAY", "")
	isPID1 := os.Getpid() == 1
	for _, c := range []struct {
		set      string
		args     []string
		want     bool
		wantWarn bool
	}{
		{"", []string{"corvus-control"}, isPID1, false},
		{"auto", []string{"corvus-control"}, isPID1, false},
		{"Auto", []string{"corvus-control"}, isPID1, false},
		{"on", []string{"corvus-control"}, true, false},
		{"1", []string{"corvus-control"}, true, false},
		{"true", []string{"corvus-control"}, true, false},
		{"yes", []string{"corvus-control"}, true, false},
		{"off", []string{"corvus-control"}, false, false},
		{"OFF", []string{"corvus-control"}, false, false},
		{"0", []string{"corvus-control"}, false, false},
		{"false", []string{"corvus-control"}, false, false},
		{"no", []string{"corvus-control"}, false, false},
		{"disabled", []string{"corvus-control"}, isPID1, true},
		{" of ", []string{"corvus-control"}, isPID1, true},
		{"on", []string{"corvus-control", "reset-admin"}, false, false},
		{"disabled", []string{"corvus-control", "reset-admin"}, false, false},
	} {
		t.Run(c.set+"_"+strings.Join(c.args, "_"), func(t *testing.T) {
			t.Setenv("CORVUS_SUPERVISOR", c.set)
			out := captureLog(t)
			if got := wantSupervisor(c.args); got != c.want {
				t.Errorf("CORVUS_SUPERVISOR=%q args %v: %v, want %v", c.set, c.args, got, c.want)
			}
			checkWarning(t, out.String(), "CORVUS_SUPERVISOR", strings.TrimSpace(c.set), "auto", "auto, on or off", c.wantWarn)
		})
	}
	t.Setenv("CORVUS_SUPERVISOR", "on")
	t.Setenv(envSupervised, "1")
	if wantSupervisor([]string{"corvus-control"}) {
		t.Error("a supervised corvus-control must not supervise again")
	}
	t.Setenv("CORVUS_SUPERVISOR", "disabled")
	out := captureLog(t)
	if wantSupervisor([]string{"corvus-control"}) {
		t.Error("a supervised corvus-control must not supervise again")
	}
	checkWarning(t, out.String(), "CORVUS_SUPERVISOR", "disabled", "auto", "auto, on or off", false)
	t.Setenv(envSupervised, "")
	t.Setenv("CORVUS_GATEWAY", "false")
	if wantSupervisor([]string{"corvus-control"}) {
		t.Error("nothing to keep without a gateway")
	}
}

// corvus-control keeps crashing right after each restart: after superviseMaxFails
// restarts the supervisor stops the gateway and exits with the crash status, so the
// container's restart policy takes over.
func TestSupervisorGivesUpOnCrashLoop(t *testing.T) {
	dir := t.TempDir()
	cmd := startSupervisor(t, dir, "CORVUS_SUP_TEST_MODE=crashloop")
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("supervisor did not give up")
	}
	if code := cmd.ProcessState.ExitCode(); code != 2 { // Go's status after a panic
		result, _ := os.ReadFile(filepath.Join(dir, "result"))
		t.Fatalf("exit status %d, want 2 (helper result: %q)", code, result)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "runs")); string(b) != "3" {
		t.Fatalf("corvus-control runs: %q, want 3 (the first and two restarts)", b)
	}
	pidText, _ := os.ReadFile(filepath.Join(dir, "nginx.pid"))
	if gwPid, _ := strconv.Atoi(strings.TrimSpace(string(pidText))); gwPid <= 0 || syscall.Kill(gwPid, 0) == nil {
		t.Fatalf("gateway %d left running", gwPid)
	}
}
