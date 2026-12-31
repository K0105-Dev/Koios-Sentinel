package defender

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SignatureTimestamp reads one UTC value without refreshing definitions.
func SignatureTimestamp(ctx context.Context) string {
	root := os.Getenv("SystemRoot")
	if !filepath.IsAbs(root) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	shell := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	const query = "$ErrorActionPreference='Stop'; (Defender\\Get-MpComputerStatus).AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o')"
	out, err := exec.CommandContext(ctx, shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", query).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func RecordSignature(event Event, timestamp string) {
	updated, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil || updated.Year() < 2000 {
		return
	}
	start, err := time.Parse(time.RFC3339Nano, event["started_at"].(string))
	if err != nil || updated.After(start) {
		return
	}
	event["signature_age_hours"] = start.Sub(updated).Hours()
	if event["exit_code"] == 0 {
		event["skipped"].([]Event)[0]["reason"] = "Per-file coverage unavailable"
	}
}
