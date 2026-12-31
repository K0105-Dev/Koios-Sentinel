// Windows scheduled worker runs under the interactive user's existing rights.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"koios-sentinel/service/internal/defender"
	"koios-sentinel/service/internal/runlock"
)

func stopped(path string) bool {
	_, err := os.Stat(path)
	return !os.IsNotExist(err)
}

func execute() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	local := os.Getenv("LOCALAPPDATA")
	if !filepath.IsAbs(local) {
		return errors.New("local profile unavailable")
	}
	state := filepath.Join(local, "Koios Sentinel", "state")
	if err := os.MkdirAll(state, 0700); err != nil {
		return err
	}
	stop := filepath.Join(state, "stopped")
	if len(os.Args) != 2 {
		return errors.New("expected scan, stop or resume")
	}
	switch os.Args[1] {
	case "stop":
		return os.WriteFile(stop, []byte("paused"), 0600)
	case "resume", "scan":
	default:
		return errors.New("unknown operation")
	}
	// Stop must always be able to signal an active scan. Resume may only
	// clear the marker after that scan has finished writing its report.
	lock, err := runlock.Acquire(filepath.Join(state, "worker.lock"))
	if err != nil {
		return fmt.Errorf("cannot acquire worker lock; wait for active scans to exit: %w", err)
	}
	defer lock.Close()
	if os.Args[1] == "resume" {
		err := os.Remove(stop)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if stopped(stop) {
		return nil
	}
	reports := filepath.Join(state, "reports")
	if err := defender.Prune(reports, time.Now()); err != nil {
		return err
	}
	program := os.Getenv("ProgramFiles")
	if !filepath.IsAbs(program) {
		return errors.New("program directory unavailable")
	}
	binary := filepath.Join(program, "Windows Defender", "MpCmdRun.exe")
	for _, scope := range []string{filepath.Join(home, "Downloads"), os.TempDir()} {
		for attempt := 1; attempt <= 2; attempt++ {
			if stopped(stop) {
				return nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			go func() {
				tick := time.NewTicker(time.Second)
				defer tick.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-tick.C:
						if stopped(stop) {
							cancel()
							return
						}
					}
				}
			}()
			stamp := defender.SignatureTimestamp(ctx)
			event := defender.Scan(ctx, binary, scope, attempt, defender.Run)
			defender.RecordSignature(event, stamp)
			cancel()
			if err := defender.Save(reports, event); err != nil {
				return err
			}
			if event["status"] != "failed" {
				break
			}
		}
	}
	return nil
}

func main() {
	if err := execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
