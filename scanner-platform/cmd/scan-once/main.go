// Command scan-once runs exactly one scan and exits.
//
// It is the entrypoint of the ephemeral, per-scan containers created by the
// scan orchestrator (cmd/orchestrator). The job is passed via environment
// variables, the existing worker.RunMain pipeline does the rest (scan →
// webhook to the backend), and the process exits so the orchestrator can
// destroy the container and release the slot.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"scanner-platform/internal/models"
	"scanner-platform/internal/worker"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	scanID := os.Getenv("SCAN_ID")
	target := os.Getenv("SCAN_TARGET")

	if scanID == "" || target == "" {
		log.Fatal("SCAN_ID and SCAN_TARGET environment variables are required")
	}

	job := &models.ScanJob{ScanID: scanID, Target: target}

	log.Printf("[scan-once] Starting isolated scan scan_id=%s target=%s", scanID, target)

	_, err := worker.RunMain(ctx, job)
	if err != nil {
		log.Printf("[scan-once] Scan failed: %v", err)
		fmt.Println("SCAN_ONCE_FAILED")
		os.Exit(1)
	}

	log.Printf("[scan-once] Scan completed: %s", target)
	fmt.Println("SCAN_ONCE_COMPLETE")
}
