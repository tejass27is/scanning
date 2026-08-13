package worker

import (
	"testing"
)

func TestBackendURLsUsesConfiguredURL(t *testing.T) {
	t.Setenv("BACKEND_URL", "http://example.test:8000")

	urls := getBackendURLs()
	if len(urls) != 1 || urls[0] != "http://example.test:8000" {
		t.Fatalf("expected the configured backend URL only, got %v", urls)
	}
}

func TestBackendURLsStrictWhenNotSet(t *testing.T) {
	// The backend URL must come from the environment — no hardcoded fallbacks.
	t.Setenv("BACKEND_URL", "")

	urls := getBackendURLs()
	if len(urls) != 0 {
		t.Fatalf("expected no backend URLs when BACKEND_URL is unset, got %v", urls)
	}
	if base := getBackendBaseURL(); base != "" {
		t.Fatalf("expected empty base URL when BACKEND_URL is unset, got %q", base)
	}
}
