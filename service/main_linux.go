// The Linux service supervises the local UI and alert worker. Independent
// systemd timers continue to own scans, diagnostics and watchdog sampling.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func run(ctx context.Context, worker string, grace time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !filepath.IsAbs(worker) {
		return errors.New("worker path must be absolute")
	}
	cmd := exec.Command(worker, "desktop", "--tray")
	// The worker prints a private launch URL. Never route stdout to the journal.
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			return errors.New("desktop worker exited unexpectedly")
		}
		return err
	case <-ctx.Done():
		// Give Python a chance to close its HTTP listener and GTK helper.
		_ = cmd.Process.Signal(os.Interrupt)
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
		return nil
	}
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	worker := filepath.Join(filepath.Dir(exe), "venv", "bin", "koios-sentinel")
	if err := run(ctx, worker, 10*time.Second); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "Koios desktop service:", err)
		os.Exit(1)
	}
}
