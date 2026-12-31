package main

import (
	"strings"
	"testing"

	"obsidian-sync-server/internal/api"
)

func TestValidateAuthConfig(t *testing.T) {
	strong := strings.Repeat("a", 32)

	// Rejects empty token in token mode
	if err := validateAuthConfig(Config{AuthMode: api.AuthModeToken, AuthToken: ""}); err == nil {
		t.Fatal("expected error for empty SYNC_AUTH_TOKEN in token mode")
	}

	// Rejects known placeholder in any mode
	for _, mode := range []string{api.AuthModeToken, api.AuthModeCloudflareAccess} {
		if err := validateAuthConfig(Config{AuthMode: mode, AuthToken: "change-me-to-a-strong-random-token"}); err == nil {
			t.Fatalf("expected error for placeholder token in mode=%s", mode)
		}
	}

	// Rejects short token
	if err := validateAuthConfig(Config{AuthMode: api.AuthModeToken, AuthToken: "too-short-token"}); err == nil {
		t.Fatal("expected error for short SYNC_AUTH_TOKEN")
	}

	// Accepts strong token in token mode
	if err := validateAuthConfig(Config{AuthMode: api.AuthModeToken, AuthToken: strong}); err != nil {
		t.Fatalf("expected valid strong token in token mode, got %v", err)
	}

	// Allows empty SYNC_AUTH_TOKEN in cloudflare-access mode
	if err := validateAuthConfig(Config{AuthMode: api.AuthModeCloudflareAccess, AuthToken: ""}); err != nil {
		t.Fatalf("expected empty token allowed in cloudflare-access mode, got %v", err)
	}
}
