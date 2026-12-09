//go:build linux

package runner

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// TestDenyNetwork runs this test binary again as a process that gives up the
// network, and checks what that process and a child of it can still do.
func TestDenyNetwork(t *testing.T) {
	if os.Getenv("KESTRELYNX_NONET_CHILD") == "1" {
		if err := denyNetwork(); err != nil {
			os.Stdout.WriteString("deny: " + err.Error() + "\n")
			os.Exit(3)
		}
		// A local socket is still made; one of the internet is not, here or
		// in a process started from here.
		if fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0); err != nil {
			os.Stdout.WriteString("unix socket: " + err.Error() + "\n")
			os.Exit(4)
		} else {
			syscall.Close(fd)
		}
		if _, err := net.Dial("tcp", "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "operation not permitted") {
			os.Stdout.WriteString("dial was not refused by the filter\n")
			os.Exit(5)
		}
		out, err := exec.Command(os.Args[0], "-test.run=TestDenyNetworkGrandchild").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "grandchild refused") {
			os.Stdout.WriteString("grandchild: " + string(out) + "\n")
			os.Exit(6)
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestDenyNetwork$")
	cmd.Env = append(os.Environ(), "KESTRELYNX_NONET_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the process that gave up the network: %v\n%s", err, out)
	}
	// This process itself is untouched.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("the test process lost its network: %v", err)
	}
	l.Close()
}

func TestDenyNetworkGrandchild(t *testing.T) {
	if os.Getenv("KESTRELYNX_NONET_CHILD") != "1" {
		t.Skip("run by TestDenyNetwork")
	}
	if _, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); err != syscall.EPERM {
		t.Fatalf("a process started after the filter made a socket: %v", err)
	}
	os.Stdout.WriteString("grandchild refused\n")
}
