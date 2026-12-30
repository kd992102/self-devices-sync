package blobstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestBlobStorePutGetIdempotent(t *testing.T) {
	dir := t.TempDir()
	store, err := New(dir, 1024*1024)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	payload := []byte("# Hello Obsidian\n\n這是一份測試筆記。\n")
	hash := sha256Hex(payload)

	if store.Has(hash) {
		t.Fatalf("expected Has=false before Put")
	}

	size, existed, err := store.Put(hash, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	if existed {
		t.Fatalf("expected existed=false on first Put")
	}
	if size != int64(len(payload)) {
		t.Fatalf("size mismatch: got %d want %d", size, len(payload))
	}
	if !store.Has(hash) {
		t.Fatalf("expected Has=true after Put")
	}

	// Second Put should be idempotent and report existed=true
	_, existed2, err := store.Put(hash, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("second Put failed: %v", err)
	}
	if !existed2 {
		t.Fatalf("expected existed=true on second Put")
	}

	got, err := store.ReadAll(hash)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("content mismatch: got %q want %q", got, payload)
	}
}

func TestBlobStoreValidationErrors(t *testing.T) {
	dir := t.TempDir()
	store, err := New(dir, 16)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Invalid hash
	if _, _, err := store.Put("not-a-hash", strings.NewReader("abc")); !errors.Is(err, ErrInvalidHash) {
		t.Fatalf("expected ErrInvalidHash, got %v", err)
	}

	// Hash mismatch
	wrongHash := sha256Hex([]byte("other"))
	if _, _, err := store.Put(wrongHash, strings.NewReader("abc")); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}
	if store.Has(wrongHash) {
		t.Fatalf("mismatched blob should not be persisted")
	}

	// Exceeds max size (16 bytes)
	big := []byte("01234567890123456789")
	bigHash := sha256Hex(big)
	if _, _, err := store.Put(bigHash, bytes.NewReader(big)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}

	// Missing blob
	if _, err := store.Open(wrongHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestBlobStorePerUserIsolation(t *testing.T) {
	dir := t.TempDir()
	store, err := New(dir, 1024*1024)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	payload := []byte("shared-content-test")
	hash := sha256Hex(payload)

	if _, _, existed, err := store.PutForUser("usr_alice", hash, bytes.NewReader(payload)); err != nil || existed {
		t.Fatalf("PutForUser alice failed: existed=%v err=%v", existed, err)
	}
	if !store.HasForUser("usr_alice", hash) {
		t.Fatalf("expected alice to have blob")
	}
	if store.HasForUser("usr_bob", hash) || store.Has(hash) {
		t.Fatalf("bob and default must not see alice's blob")
	}

	aliceList, err := store.ListForUser("usr_alice")
	if err != nil || len(aliceList) != 1 || aliceList[0].OwnerID != "usr_alice" {
		t.Fatalf("unexpected alice ListForUser: %+v err=%v", aliceList, err)
	}
	allList, err := store.ListAll()
	if err != nil || len(allList) != 1 || allList[0].OwnerID != "usr_alice" {
		t.Fatalf("unexpected ListAll: %+v err=%v", allList, err)
	}
}
