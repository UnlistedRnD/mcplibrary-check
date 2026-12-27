//go:build !windows

package collect

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func TestLocalServerIsEndedWithItsChildren(t *testing.T) {
	r, _ := Run(t.Context(), Input{}, local(t, "stays"), nil)
	if r.Facts.Start.Stopped || !r.Facts.Server.Listed {
		t.Errorf("%+v", r.Facts.Start)
	}
	file := t.TempDir() + "/child"
	if r, _ = Run(t.Context(), Input{}, local(t, "child", "CHILD_FILE="+file), nil); !r.Facts.Server.Listed {
		t.Fatalf("%+v", r.Facts.Server)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(string(b))
	for range 100 {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the child of the server still runs")
}

func init() {
	leave = func() {
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "LOCAL_SERVER=holder")
		c.Stdout, c.SysProcAttr = os.Stdout, &syscall.SysProcAttr{Setsid: true}
		_ = c.Start()
	}
}

// The program that the server starts has left its group and holds the output open.
func TestStopDoesNotWaitForAProgramThatLeft(t *testing.T) {
	began := time.Now()
	r, _ := Run(t.Context(), Input{}, local(t, "leaves"), nil)
	if took := time.Since(began); !r.Facts.Server.Listed || took > 15*time.Second {
		t.Errorf("%s %+v", took, r.Facts.Server)
	}
}
