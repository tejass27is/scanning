package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"scanner-platform/internal/models"
)

const (
	queueName      = "scan_queue"
	deadLetterKey  = "scan_queue_dead"
	maxSpawnTries  = 3
	containerLabel = "app=scanner-scan"
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// requireEnv reads a URL env var that must be configured. The app refuses to
// start with a clear error instead of silently falling back to a hardcoded
// URL.
func requireEnv(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		log.Fatalf("Missing required environment variable: %s (set it in docker-compose.yml or the environment)", key)
	}
	return v
}

func envIntOr(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())

	// Stop spawning new scans on shutdown; running containers are left for the
	// daemon and cleaned up by the orphan sweep on the next start.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		s := <-sig
		log.Printf("Received %s — stopping orchestrator", s)
		cancel()
	}()

	redisAddr := envOr("REDIS_ADDR", "localhost:6379")
	maxConcurrent := envIntOr("MAX_CONCURRENT", 10)
	scanImage := envOr("SCAN_IMAGE", "scanner-platform-orchestrator")
	scanNetwork := envOr("SCAN_NETWORK", "scanner-network")
	scanTimeout := time.Duration(envIntOr("SCAN_TIMEOUT_SECONDS", 600)) * time.Second
	backendURL := requireEnv("BACKEND_URL")
	crtShURL := requireEnv("CRT_SH_URL")
	certspotterURL := requireEnv("CERTSPOTTER_URL")
	scanCPUs := os.Getenv("SCAN_CPUS")     // e.g. "1"
	scanMemory := os.Getenv("SCAN_MEMORY") // e.g. "1024m"

	client := redis.NewClient(&redis.Options{Addr: redisAddr})
	defer client.Close()

	cleanupOrphanedScanContainers()

	log.Printf("Orchestrator started: max_concurrent=%d image=%s network=%s timeout=%s",
		maxConcurrent, scanImage, scanNetwork, scanTimeout)

	// sem is the concurrency gate: at most `maxConcurrent` tokens in flight.
	sem := make(chan struct{}, maxConcurrent)

	for {
		// Block until a scan slot is free (waits when all 10 are busy).
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			log.Println("Shutdown — no longer accepting queue jobs")
			return
		}

		job, err := popJob(ctx, client)
		if err != nil {
			log.Printf("Queue error: %v", err)
			<-sem
			if ctx.Err() == nil {
				time.Sleep(2 * time.Second)
			}
			continue
		}
		if job == nil {
			// Queue empty — release the slot and poll again.
			<-sem
			if ctx.Err() == nil {
				time.Sleep(1 * time.Second)
			}
			continue
		}

		go func(j *models.ScanJob) {
			defer func() { <-sem }()
			runIsolatedScan(ctx, client, j, scanImage, scanNetwork, scanTimeout,
				backendURL, crtShURL, certspotterURL, redisAddr, scanCPUs, scanMemory)
		}(job)
	}
}

// popJob removes one job from the queue. Returns (nil, nil) when the queue is
// empty; malformed entries are logged and skipped.
func popJob(ctx context.Context, client *redis.Client) (*models.ScanJob, error) {
	raw, err := client.LPop(ctx, queueName).Result()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var job models.ScanJob
	if err := json.Unmarshal([]byte(raw), &job); err != nil {
		log.Printf("Skipping malformed queue entry: %v", err)
		return nil, nil
	}
	if job.ScanID == "" || job.Target == "" {
		log.Printf("Skipping queue entry missing scan_id/target: %s", raw)
		return nil, nil
	}
	return &job, nil
}

// cleanupOrphanedScanContainers removes scan containers left behind by a
// previous orchestrator crash (all of them are labelled app=scanner-scan).
// Uses `docker container prune` — one command, no xargs (busybox-safe).
func cleanupOrphanedScanContainers() {
	out, err := exec.Command("docker", "container", "prune", "-f",
		"--filter", "label="+containerLabel,
	).CombinedOutput()
	if err != nil {
		log.Printf("Orphan scan cleanup (best-effort): %s",
			strings.TrimSpace(string(out)))
		return
	}
	if trimmed := strings.TrimSpace(string(out)); trimmed != "" && !strings.Contains(trimmed, "Total reclaimed space") {
		log.Printf("Removed orphaned scan container(s) from previous run")
	}
}

// runIsolatedScan creates one ephemeral container for the job, waits for it to
// finish (with a timeout), and always destroys it afterwards.
func runIsolatedScan(
	ctx context.Context,
	client *redis.Client,
	job *models.ScanJob,
	image, network string,
	timeout time.Duration,
	backendURL, crtShURL, certspotterURL, redisAddr, cpus, memory string,
) {
	name := "scan-" + sanitizeName(job.ScanID+"-"+job.Target)
	log.Printf("[%s] Starting isolated scan target=%s scan_id=%s", name, job.Target, job.ScanID)

	args := []string{
		"run", "-d",
		"--name", name,
		"--network", network,
		"--label", "app=scanner-scan",
	}
	if cpus != "" {
		args = append(args, "--cpus", cpus)
	}
	if memory != "" {
		args = append(args, "--memory", memory)
	}
	args = append(args,
		"-e", "SCAN_ID="+job.ScanID,
		"-e", "SCAN_TARGET="+job.Target,
		"-e", "REDIS_ADDR="+redisAddr,
		"-e", "BACKEND_URL="+backendURL,
		"-e", "CRT_SH_URL="+crtShURL,
		"-e", "CERTSPOTTER_URL="+certspotterURL,
		image,
		"scan-once",
	)

	runCtx, cancelRun := context.WithTimeout(ctx, timeout)
	defer cancelRun()

	if err := exec.CommandContext(runCtx, "docker", args...).Run(); err != nil {
		log.Printf("[%s] Failed to start scan container: %v", name, err)
		requeueJob(ctx, client, job)
		return
	}
	log.Printf("[%s] Container created — waiting for scan to finish", name)

	waitErr := exec.CommandContext(runCtx, "docker", "wait", name).Run()

	switch {
	case runCtx.Err() == context.DeadlineExceeded:
		// Timeout — kill the container so its resources are released.
		log.Printf("[%s] Scan TIMEOUT after %s — destroying container", name, timeout)
		_ = exec.CommandContext(ctx, "docker", "kill", name).Run()
	case waitErr != nil:
		log.Printf("[%s] Scan container exited with error (scan failed or was killed)", name)
	default:
		log.Printf("[%s] Scan finished — destroying container", name)
	}

	// Always destroy the temporary environment and release its resources.
	// docker rm -f is idempotent — safe whether the container already exited.
	if ctx.Err() == nil {
		_ = exec.CommandContext(ctx, "docker", "rm", "-f", name).Run()
		log.Printf("[%s] Scan environment destroyed — slot released", name)
	} else {
		// Orchestrator is shutting down: leave the container to finish its scan;
		// it will be removed by the orphan sweep on the next orchestrator start.
		log.Printf("[%s] Orchestrator shutting down — scan container left running; will be swept on next start", name)
	}
}

// requeueJob puts the job back at the end of the queue when its container
// could not be created, with an attempt limit before dead-lettering.
func requeueJob(ctx context.Context, client *redis.Client, job *models.ScanJob) {
	if ctx.Err() != nil {
		log.Printf("Not requeueing %s — orchestrator shutting down", job.Target)
		return
	}

	attemptsKey := fmt.Sprintf("scan:spawn_attempts:%s:%s", job.ScanID, job.Target)
	attempts, err := client.Incr(ctx, attemptsKey).Result()
	if err == nil {
		client.Expire(ctx, attemptsKey, 30*time.Minute)
	}

	if attempts > maxSpawnTries {
		log.Printf("Giving up on %s after %d failed spawn attempts — moving to dead-letter queue", job.Target, attempts)
		raw, _ := json.Marshal(job)
		client.RPush(ctx, deadLetterKey, string(raw))
		return
	}

	raw, _ := json.Marshal(job)
	client.RPush(ctx, queueName, string(raw))
	log.Printf("Requeued %s for retry (attempt %d)", job.Target, attempts)
}

// sanitizeName makes an arbitrary string safe for use as a Docker container
// name (only [a-zA-Z0-9_.-], max 63 chars) and non-empty.
func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	name := b.String()
	if name == "" {
		name = "job"
	}
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}
