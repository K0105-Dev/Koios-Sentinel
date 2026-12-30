// Package defender records command outcomes separately from file coverage.
package defender

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Runner func(context.Context, string, ...string) (int, error)
type Event map[string]any

func Run(ctx context.Context, path string, args ...string) (int, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	err := cmd.Run()
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return -1, err
}

func Scan(ctx context.Context, binary, folder string, attempt int, run Runner) Event {
	var id [16]byte
	rand.Read(id[:])
	start := time.Now().UTC()
	r := Event{"schema_version": 2, "id": hex.EncodeToString(id[:]), "event_type": "defender",
		"started_at": start.Format(time.RFC3339Nano), "scope": []string{folder}, "attempt": attempt,
		"severity": "warning", "status": "failed", "findings": []Event{}, "errors": []string{},
		"skipped": []Event{}, "signature_age_hours": nil}
	coverage := Event{"unit": "checks", "discovered": 1, "checked": 0}
	r["coverage"] = coverage
	code, err := run(ctx, binary, "-Scan", "-ScanType", "3", "-File", folder, "-DisableRemediation")
	r["exit_code"] = code
	switch {
	case err != nil:
		reason := "Defender command unavailable"
		if errors.Is(err, context.DeadlineExceeded) {
			reason = "Defender scan timed out"
		}
		if errors.Is(err, context.Canceled) {
			reason = "Scan interrupted"
		}
		r["errors"] = []string{reason}
	case code == 0:
		coverage["checked"] = 1
		r["status"] = "incomplete"
		r["skipped"] = []Event{{"path": folder, "reason": "Per-file coverage and signature freshness unavailable"}}
	case code == 2:
		r["severity"] = "urgent"
		r["status"] = "incomplete"
		r["findings"] = []Event{{"kind": "review_required", "summary": "Defender requires review. A detection or scan error is possible."}}
		r["skipped"] = []Event{{"path": folder, "reason": "Defender outcome ambiguous"}}
	default:
		r["errors"] = []string{fmt.Sprintf("Defender exited with code %d", code)}
	}
	if r["status"] == "failed" && attempt == 2 {
		r["severity"] = "urgent"
	}
	r["finished_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	return r
}

func Save(dir string, r Event) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(r)
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	if closed != nil {
		return closed
	}
	return os.Rename(f.Name(), filepath.Join(dir, r["id"].(string)+".json"))
}

func Prune(dir string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != 37 || !strings.HasSuffix(name, ".json") || !entry.Type().IsRegular() {
			continue
		}
		if _, err := hex.DecodeString(name[:32]); err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.ModTime().Before(now.Add(-30 * 24 * time.Hour)) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return err
			}
		}
	}
	return nil
}
