# Local Setup – Domain Security  Scanner (Go).

This README explains **only what is required to run the scanner locally for testing**.  
No build, no Docker, no configuration files — just install dependencies, clone the repo, and run the scanner.

**Supported platforms:**
.
- macOS
- Windows

---


## Step 1: System Requirements

Ensure the following are installed:

- Go **1.21 or later**
- Git
- Internet connection

---


## Step 2: Install Go

### macOS

```bash
brew install go
```

Verify:

```bash
go version
```

Official installer (optional):
<https://go.dev/dl/>

## Windows

1. Download Go from:
<https://go.dev/dl/>
2. Install and restart terminal

## Verify Go Installation

```bash
go version
```

## Step 3: Install Scanner Dependencies

The scanner relies on the following **ProjectDiscovery** tools:

- **subfinder** – Subdomain enumeration  
- **dnsx** – DNS resolution and validation  
- **naabu** – Fast port scanning  
- **httpx** – HTTP service probing  
- **tlsx** – TLS / SSL configuration analysis  

Install all required dependencies using Go:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest
```

## Step 4: Add Go Binaries to PATH

## macOS

Temporarily add Go binaries to your PATH:

```bash
export PATH=$PATH:$(go env GOPATH)/bin
```

Make this change permanent by adding it to your shell configuration:

```bash
echo 'export PATH=$PATH:$(go env GOPATH)/bin' >> ~/.zshrc
source ~/.zshrc
```

## Windows

1. **Get your GOPATH**:

```powershell
go env GOPATH
```

 1. Add the Go bin directory to your system PATH:

C:\Users\<your-username>\go\bin

 • Open Environment Variables → Path → Edit → Add New
 • Paste the above path and save

## Step 5: Verify Dependencies

Run each command to ensure that the tools are installed and available:

```bash
subfinder -h
dnsx -h
naabu -h
httpx -h
tlsx -h
```

## Step 6: Clone the Scanner Repository

Clone the scanner repository and navigate into the project directory:

```bash
git clone <scanner-repository-url>
cd scanner
```

## Step 7: Run the Scanner (Test Mode)

No build or additional setup is required.

Run the scanner directly using:

```bash
go run cmd/scanner/main.go
```

## Example Test Run

Run the scanner against a sample domain:

```bash
go run cmd/scanner/main.go example.com
```

## Important Notes

- The scanner runs **entirely locally**  
- Missing results (e.g., TLS data) indicate the service is not available on the target  
- No database or external services are used

---

---

# Production Architecture — Isolated, Concurrency-Limited Scanning

The production setup runs the scanner as a **continuously-running orchestrator**
that creates a **temporary, isolated container per scan**, caps concurrent
scans, and destroys each environment when the scan finishes, fails, or times
out.

## How it works

```
Users → Backend (/public/scan) → Redis scan_queue
                                      │
                      ┌───────────────▼───────────────┐
                      │  orchestrator (runs forever)   │
                      │  • max MAX_CONCURRENT scans    │
                      │  • pops a job only when a slot │
                      │    is free (else it stays in   │
                      │    the queue)                  │
                      │  • docker run  … scan-once     │
                      │  • docker wait → docker rm -f  │
                      └───────────────┬───────────────┘
                                      │ creates / destroys
                      ┌───────────────▼───────────────┐
                      │  ephemeral scan container     │
                      │  scan-once: runs one scan,    │
                      │  webhooks results to backend, │
                      │  exits → container destroyed  │
                      └───────────────────────────────┘
```

- **Max 10 concurrent scans** (env `MAX_CONCURRENT`). The 11th request waits in
  the Redis queue and starts automatically when a slot frees up.
- **Full isolation** — every scan runs in its own container (same image, which
  ships `subfinder / dnsx / naabu / httpx / tlsx`).
- **Automatic cleanup** — the container is destroyed on completion, failure, or
  timeout (`SCAN_TIMEOUT_SECONDS`, default 600 s). No zombie containers.
- **Crash-safe** — on startup the orchestrator sweeps leftover `app=scanner-scan`
  containers from a previous crash.
- **Cancellation still works** — the existing `scan_cancel:<scan_id>:<target>`
  Redis mechanism is honoured inside each scan container.

## Components

| Component | Purpose |
|---|---|
| `cmd/orchestrator/main.go` | The continuously-running scheduler. Concurrency gate + Docker lifecycle (create / wait / kill / remove). |
| `cmd/scan-once/main.go` | Entrypoint inside each ephemeral container. Reads `SCAN_ID` / `SCAN_TARGET` from env, runs `worker.RunMain`, posts the webhook, exits. |
| `cmd/worker/main.go` | Legacy in-process worker (fix queue only in production). |

## Deployment

> ⚠️ **Critical step:** the old in-process `worker-main` service also consumes
> `scan_queue`. If it is still running it will scan jobs AGAIN, in parallel with
> the orchestrator (duplicate scans, no 10-cap). Stop it before starting the
> orchestrator.

```bash
# 1. STOP the old in-process main worker (it is replaced by the orchestrator):
docker compose stop worker-main     # or: docker rm -f scanner-worker-main

# 2. Build the image once (contains the scan-once + orchestrator binaries):
docker compose build orchestrator

# 3. Start the orchestrator (runs forever, restart: unless-stopped):
docker compose up -d orchestrator
```

The orchestrator mounts the **Docker socket** (`/var/run/docker.sock`) — it needs
it to create/destroy the per-scan containers. The ephemeral containers join the
`scanner-network` so they can reach Redis and the backend webhook.

> 🪟 **Windows / Docker Desktop:** the unix socket `/var/run/docker.sock` does
> **not** exist on Windows — Docker Desktop exposes the engine over a Windows
> named pipe (`npipe:////./pipe/dockerDesktopLinuxEngine`), which a Linux
> container cannot consume. The orchestrator service therefore **cannot run
> inside a container on Windows** (`docker compose up orchestrator` will fail
> with "Cannot connect to the Docker daemon").
>
> **Workaround for local Windows testing:** run the orchestrator binary on the
> host instead — Docker Desktop's CLI reaches the engine natively, and the
> orchestrator only needs the `docker` command on `PATH`:
>
> ```bash
> go build -o orchestrator.exe ./cmd/orchestrator
> REDIS_ADDR=localhost:6379 MAX_CONCURRENT=10 \
>   SCAN_IMAGE=scanner-platform-orchestrator SCAN_NETWORK=scanner-network \
>   ./orchestrator.exe
> ```
>
> On Linux servers (the intended production target) the unix socket mount works
> out of the box. This has been verified end-to-end on Linux-style socket setups
> and on Windows via the host-binary workaround above.

**Known limitation:** the orchestrator removes a job from the queue *before*
spawning its container. If the orchestrator itself crashes at that exact moment
the job is lost (at-most-once semantics). Spawn failures with a live process are
retried and dead-lettered; container leftovers are swept on restart.

## Environment variables

| Var | Default | Description |
|---|---|---|
| `MAX_CONCURRENT` | `10` | Maximum scans running at the same time; the rest wait in the queue. |
| `SCAN_IMAGE` | `scanner-platform-orchestrator` | Image used for each ephemeral scan container. |
| `SCAN_NETWORK` | `scanner-network` | Docker network the scan containers join. |
| `SCAN_TIMEOUT_SECONDS` | `600` | Kill the scan container after this long. |
| `SCAN_CPUS` | `1` | CPU limit per scan container (set empty to disable). |
| `SCAN_MEMORY` | `1024m` | Memory limit per scan container (set empty to disable). |
| `BACKEND_URL` | `http://localhost:8000` | Backend webhook URL used by scan containers. |
| `REDIS_ADDR` | `localhost:6379` | Redis address for the queue. |

## Monitoring

- Orchestrator logs show every container create/finish/timeout/destroy.
- Jobs that could not spawn after 3 attempts land in the Redis list
  `scan_queue_dead` for manual inspection.
- Backend `/public/scan-status` reports the queue position while a job waits.

---

## Legal Notice

Run this scanner **only on domains you own or have explicit permission to test**.  
Unauthorized scanning may be illegal.

## Liscense
