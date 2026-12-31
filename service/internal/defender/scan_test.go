package defender

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestOutcomes(t *testing.T) {
	for _, tc := range []struct {
		code             int
		err              error
		status, severity string
	}{
		{0, nil, "incomplete", "warning"}, {2, nil, "incomplete", "urgent"},
		{5, nil, "failed", "warning"}, {-1, context.DeadlineExceeded, "failed", "warning"},
	} {
		event := Scan(context.Background(), "fixture", "private path", 1, func(ctx context.Context, binary string, args ...string) (int, error) {
			if binary != "fixture" || !reflect.DeepEqual(args, []string{"-Scan", "-ScanType", "3", "-File", "private path", "-DisableRemediation"}) {
				t.Fatal(args)
			}
			return tc.code, tc.err
		})
		if event["status"] != tc.status || event["severity"] != tc.severity {
			t.Fatal(event)
		}
	}
}

func TestRetention(t *testing.T) {
	dir := t.TempDir()
	e := Scan(context.Background(), "fixture", "scope", 2, func(context.Context, string, ...string) (int, error) { return 5, nil })
	if e["severity"] != "urgent" {
		t.Fatal(e)
	}
	if err := Save(dir, e); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, "keep.json")
	if err := os.WriteFile(extra, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Prune(dir, time.Now().Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "keep.json" {
		t.Fatal(files, err)
	}
}

// TestExportFixtures exercises the same encoder used by the Windows worker.
func TestExportFixtures(t *testing.T) {
	dir := os.Getenv("KOIOS_FIXTURE_DIR")
	if dir == "" {
		t.Skip("set by the cross-language acceptance test")
	}
	for _, code := range []int{0, 2, 5} {
		event := Scan(context.Background(), "fixture", "private-client", 1, func(context.Context, string, ...string) (int, error) { return code, nil })
		if code == 0 {
			RecordSignature(event, time.Now().UTC().Add(-49*time.Hour).Format(time.RFC3339Nano))
		}
		if err := Save(dir, event); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSignatureTimestamp(t *testing.T) {
	for _, stamp := range []string{"", "unknown", "2026-01-02T00:00:01Z", "0001-01-01T00:00:00Z"} {
		e := Event{"started_at": "2026-01-02T00:00:00Z"}
		RecordSignature(e, stamp)
		if e["signature_age_hours"] != nil {
			t.Fatal(e)
		}
	}
	e := Event{"started_at": "2026-01-03T00:00:00Z", "exit_code": 2}
	RecordSignature(e, "2026-01-01T00:00:00.0000000Z")
	if e["signature_age_hours"] != float64(48) {
		t.Fatal(e)
	}
}
