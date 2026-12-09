package sandbox

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// TestArmStartLimitEndsAProcessThatNeverYields runs this test binary again as
// a process that arms the limit and then spins without ever reaching the
// scheduler, the way a step that waits on every thread does.
func TestArmStartLimitEndsAProcessThatNeverYields(t *testing.T) {
	if os.Getenv("KESTRELYNX_START_LIMIT_CHILD") == "spin" {
		if _, err := ArmStartLimit(300 * time.Millisecond); err != nil {
			os.Exit(3)
		}
		for {
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestArmStartLimitEndsAProcessThatNeverYields")
	cmd.Env = append(os.Environ(), "KESTRELYNX_START_LIMIT_CHILD=spin")
	start := time.Now()
	err := cmd.Run()
	ee, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("the child ended with %v, want a kill", err)
	}
	ws := ee.Sys().(syscall.WaitStatus)
	if !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("the child ended with %v, want SIGKILL", ws)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the child was ended after %s", d)
	}
}

func TestArmStartLimitDisarmed(t *testing.T) {
	if os.Getenv("KESTRELYNX_START_LIMIT_CHILD") == "disarm" {
		disarm, err := ArmStartLimit(200 * time.Millisecond)
		if err != nil {
			os.Exit(3)
		}
		disarm()
		time.Sleep(600 * time.Millisecond)
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestArmStartLimitDisarmed")
	cmd.Env = append(os.Environ(), "KESTRELYNX_START_LIMIT_CHILD=disarm")
	if err := cmd.Run(); err != nil {
		t.Fatalf("the child ended with %v after the limit was disarmed", err)
	}
}

func TestCheckThreadSignalsAmongOwnThreads(t *testing.T) {
	if err := CheckThreadSignals(); err != nil {
		t.Fatalf("CheckThreadSignals() = %v in a process nothing confines", err)
	}
}
