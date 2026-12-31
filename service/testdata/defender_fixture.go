// Local stand-in used only by the worker acceptance test.
package main

import (
	"os"
	"path/filepath"
	"reflect"
	"time"
)

func main() {
	if len(os.Args) != 7 {
		os.Exit(80)
	}
	folder := os.Args[5]
	want := []string{"-Scan", "-ScanType", "3", "-File", folder, "-DisableRemediation"}
	if !reflect.DeepEqual(os.Args[1:], want) {
		os.Exit(81)
	}
	if marker := os.Getenv("KOIOS_TEST_STARTED"); marker != "" {
		if err := os.WriteFile(marker, []byte("running"), 0600); err != nil {
			os.Exit(82)
		}
		time.Sleep(30 * time.Second)
		return
	}
	switch filepath.Base(folder) {
	case "Downloads":
		os.Exit(5)
	case "temporary files":
		os.Exit(2)
	default:
		os.Exit(83)
	}
}
