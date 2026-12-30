package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWorkerFailure(t *testing.T) {
	if run(context.Background(), "/bin/false", time.Second) == nil {
		t.Fatal("worker failure hidden")
	}
	if run(context.Background(), "relative", time.Second) == nil {
		t.Fatal("accepted relative worker")
	}
}

func TestShutdown(t *testing.T) {
	dir := t.TempDir()
	worker := filepath.Join(dir, "worker")
	marker := filepath.Join(dir, "ready")
	t.Setenv("READY", marker)
	script := `#!/bin/sh
[ "$#" = 2 ] && [ "$1" = desktop ] && [ "$2" = --tray ] || exit 9
trap 'echo closed > "$READY"; exit 0' INT
echo ready > "$READY"
while true; do sleep 0.05; done
`
	if err := os.WriteFile(worker, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- run(ctx, worker, time.Second) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		data, _ := os.ReadFile(marker)
		if string(data) == "ready\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(marker)
	if string(data) != "closed\n" {
		t.Fatal("worker did not close cleanly")
	}
}
