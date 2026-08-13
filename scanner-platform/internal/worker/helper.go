package worker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"scanner-platform/internal/models"
	"strings"
)

// getBackendURLs returns the single backend URL from the environment. The
// backend URL is never hardcoded — BACKEND_URL must be set. An empty result
// means misconfiguration; the send helpers fail with a clear error.
func getBackendURLs() []string {
	configured := strings.TrimSpace(os.Getenv("BACKEND_URL"))
	if configured == "" {
		return nil
	}
	return []string{configured}
}

func getBackendBaseURL() string {
	urls := getBackendURLs()
	if len(urls) == 0 {
		return ""
	}
	return urls[0]
}

func postJSON(url string, payload any) (string, error) {
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	res, err := http.Post(
		url,
		"application/json",
		bytes.NewBuffer(jsonData),
	)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	body, readErr := io.ReadAll(res.Body)
	if readErr != nil {
		return "", readErr
	}

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if detail == "" {
			detail = http.StatusText(res.StatusCode)
		}
		return "", fmt.Errorf("%s returned %s: %s", url, res.Status, detail)
	}

	return res.Status, nil
}

func send_webhook_notification(payload models.ScanNotification) (string, error) {
	baseURL := getBackendBaseURL()
	if baseURL == "" {
		return "", fmt.Errorf("BACKEND_URL environment variable is not set")
	}
	url := fmt.Sprintf("%s/webhooks/scan/notification", baseURL)
	return postJSON(url, payload)
}

func send_scan_result_webhook(payload models.ScanResult) (string, error) {
	baseURL := getBackendBaseURL()
	if baseURL == "" {
		return "", fmt.Errorf("BACKEND_URL environment variable is not set")
	}
	url := fmt.Sprintf("%s/webhooks/scan/result", baseURL)
	return postJSON(url, payload)
}

