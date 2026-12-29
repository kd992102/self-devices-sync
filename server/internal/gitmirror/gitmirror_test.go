package gitmirror

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/metastore"
	"obsidian-sync-server/internal/syncsvc"
)

func putBlob(t *testing.T, bs *blobstore.Store, content string) string {
	t.Helper()
	b := []byte(content)
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	if _, _, err := bs.Put(h, bytes.NewReader(b)); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	return h
}

func TestGitMirrorPlainTextOnlyAndDelete(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in test environment")
	}

	root := t.TempDir()
	bs, err := blobstore.New(filepath.Join(root, "blobs"), 1024*1024)
	if err != nil {
		t.Fatalf("blobstore.New: %v", err)
	}

	mirrorRoot := filepath.Join(root, "git-mirror")
	m, err := New(Config{RootDir: mirrorRoot}, bs)
	if err != nil {
		t.Fatalf("gitmirror.New: %v", err)
	}

	hNote := putBlob(t, bs, "# Note 1\nHello world\n")
	hBin := putBlob(t, bs, "\x89PNG\r\n\x1a\nfake-png")
	hEnc := putBlob(t, bs, "encrypted-ciphertext")

	m.OnCommit(syncsvc.CommitEvent{
		VaultID:  "default",
		Rev:      1,
		DeviceID: "win-1",
		Message:  "first sync",
		Changes: []metastore.Change{
			{Path: "Notes/hello.md", Op: "upsert", Hash: hNote, Encryption: "none", IsText: true},
			{Path: "Assets/pic.png", Op: "upsert", Hash: hBin, Encryption: "none", IsText: false},
			{Path: "Notes/secret.md", Op: "upsert", Hash: hEnc, Encryption: "aes-256-gcm", IsText: true},
		},
	})

	hNoteV2 := putBlob(t, bs, "# Note 1\nHello updated\n")
	m.OnCommit(syncsvc.CommitEvent{
		VaultID:  "default",
		Rev:      2,
		DeviceID: "android-1",
		Message:  "update note",
		Changes: []metastore.Change{
			{Path: "Notes/hello.md", Op: "upsert", Hash: hNoteV2, Encryption: "none", IsText: true},
		},
	})

	m.Close()

	repo := filepath.Join(mirrorRoot, "default")
	got, err := os.ReadFile(filepath.Join(repo, "Notes", "hello.md"))
	if err != nil {
		t.Fatalf("read mirrored note: %v", err)
	}
	if string(got) != "# Note 1\nHello updated\n" {
		t.Fatalf("unexpected mirrored content: %q", string(got))
	}

	// Binary & encrypted files must NOT be mirrored into git repo
	if _, err := os.Stat(filepath.Join(repo, "Assets", "pic.png")); !os.IsNotExist(err) {
		t.Fatalf("binary file should not be mirrored into git")
	}
	if _, err := os.Stat(filepath.Join(repo, "Notes", "secret.md")); !os.IsNotExist(err) {
		t.Fatalf("encrypted file should not be mirrored into git")
	}

	out, err := exec.Command("git", "-C", repo, "log", "--oneline").CombinedOutput()
	if err != nil {
		t.Fatalf("git log failed: %v (%s)", err, string(out))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 git commits, got %d:\n%s", len(lines), string(out))
	}
}
