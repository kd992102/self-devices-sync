package gitmirror

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"obsidian-sync-server/internal/blobstore"
	"obsidian-sync-server/internal/syncsvc"
)

type Config struct {
	RootDir     string
	RemoteURL   string
	AuthorName  string
	AuthorEmail string
}

// Mirror asynchronously records plain-text sync commits into a standard Git repository per vault.
// Failures are logged and never block or fail the primary sync service.
type Mirror struct {
	cfg   Config
	blobs *blobstore.Store

	queue chan syncsvc.CommitEvent
	wg    sync.WaitGroup
	idle  chan struct{}
	once  sync.Once
}

func New(cfg Config, blobs *blobstore.Store) (*Mirror, error) {
	if cfg.AuthorName == "" {
		cfg.AuthorName = "Obsidian Sync"
	}
	if cfg.AuthorEmail == "" {
		cfg.AuthorEmail = "sync@local"
	}
	if err := os.MkdirAll(cfg.RootDir, 0o750); err != nil {
		return nil, fmt.Errorf("create gitmirror root: %w", err)
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, fmt.Errorf("git binary not found in PATH: %w", err)
	}

	m := &Mirror{
		cfg:   cfg,
		blobs: blobs,
		queue: make(chan syncsvc.CommitEvent, 256),
	}
	m.wg.Add(1)
	go m.worker()
	return m, nil
}

func (m *Mirror) OnCommit(event syncsvc.CommitEvent) {
	select {
	case m.queue <- event:
	default:
		log.Printf("[gitmirror] warning: queue full, dropping mirror event vault=%s rev=%d", event.VaultID, event.Rev)
	}
}

func (m *Mirror) OnDeleteVault(ownerUserID, vaultID string) {
	rel := vaultID
	if ownerUserID != "" && ownerUserID != blobstore.DefaultOwnerID {
		rel = filepath.Join("users", ownerUserID, vaultID)
	}
	target, err := safeJoin(m.cfg.RootDir, rel)
	if err != nil {
		log.Printf("[gitmirror] warning: unsafe vault delete path %q: %v", rel, err)
		return
	}
	if err := os.RemoveAll(target); err != nil {
		log.Printf("[gitmirror] warning: failed to remove mirror dir for vault=%s: %v", rel, err)
	}
}

// Close waits for all queued commit events to be mirrored and stops the worker.
func (m *Mirror) Close() {
	m.once.Do(func() {
		close(m.queue)
		m.wg.Wait()
	})
}

func (m *Mirror) worker() {
	defer m.wg.Done()
	for ev := range m.queue {
		if err := m.processEvent(ev); err != nil {
			log.Printf("[gitmirror] error mirroring vault=%s rev=%d: %v", ev.VaultID, ev.Rev, err)
		}
	}
}

func (m *Mirror) repoDir(ownerUserID, vaultID string) string {
	if ownerUserID == "" || ownerUserID == blobstore.DefaultOwnerID {
		return filepath.Join(m.cfg.RootDir, vaultID)
	}
	return filepath.Join(m.cfg.RootDir, "users", ownerUserID, vaultID)
}

func (m *Mirror) runGit(ctx context.Context, dir string, args ...string) (string, error) {
	// Hardened defaults prevent malicious or corrupted repo configs from executing hooks or fsmonitor helpers.
	safeArgs := make([]string, 0, len(args)+4)
	safeArgs = append(safeArgs, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null")
	safeArgs = append(safeArgs, args...)
	cmd := exec.CommandContext(ctx, "git", safeArgs...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s failed: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func (m *Mirror) ensureRepo(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mkdir repo dir: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); errors.Is(err, os.ErrNotExist) {
		if _, err := m.runGit(ctx, dir, "init", "-b", "main"); err != nil {
			return err
		}
		if _, err := m.runGit(ctx, dir, "config", "user.name", m.cfg.AuthorName); err != nil {
			return err
		}
		if _, err := m.runGit(ctx, dir, "config", "user.email", m.cfg.AuthorEmail); err != nil {
			return err
		}
		if _, err := m.runGit(ctx, dir, "config", "core.quotepath", "false"); err != nil {
			return err
		}
	}
	return nil
}

func containsGitSegment(rel string) bool {
	norm := strings.ReplaceAll(rel, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

func safeJoin(base, rel string) (string, error) {
	if containsGitSegment(rel) {
		return "", fmt.Errorf("forbidden .git path segment: %q", rel)
	}
	cleanBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	target := filepath.Join(cleanBase, filepath.FromSlash(rel))
	cleanTarget, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(cleanTarget, cleanBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes repo root: %q", rel)
	}
	return cleanTarget, nil
}

func cleanupEmptyParents(dir, stopAt string) {
	for dir != stopAt && strings.HasPrefix(dir, stopAt+string(os.PathSeparator)) {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) > 0 {
			return
		}
		_ = os.Remove(dir)
		dir = filepath.Dir(dir)
	}
}

func (m *Mirror) processEvent(ev syncsvc.CommitEvent) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dir := m.repoDir(ev.OwnerUserID, ev.VaultID)
	if err := m.ensureRepo(ctx, dir); err != nil {
		return err
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}

	applied := 0
	for _, ch := range ev.Changes {
		target, err := safeJoin(absDir, ch.Path)
		if err != nil {
			return err
		}

		switch ch.Op {
		case "upsert":
			// Mirror only plain-text, unencrypted files to keep Git history lean & diffable.
			if !ch.IsText || (ch.Encryption != "" && ch.Encryption != "none") {
				continue
			}
			content, err := m.blobs.ReadAllForUser(ev.OwnerUserID, ch.Hash)
			if err != nil {
				return fmt.Errorf("read blob %s for %q: %w", ch.Hash, ch.Path, err)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return fmt.Errorf("mkdir parent for %q: %w", ch.Path, err)
			}
			if err := os.WriteFile(target, content, 0o640); err != nil {
				return fmt.Errorf("write mirrored file %q: %w", ch.Path, err)
			}
			applied++

		case "delete":
			if err := os.Remove(target); err == nil {
				cleanupEmptyParents(filepath.Dir(target), absDir)
				applied++
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove mirrored file %q: %w", ch.Path, err)
			}
		}
	}

	if applied == 0 {
		return nil
	}

	status, err := m.runGit(ctx, dir, "status", "--porcelain")
	if err != nil {
		return err
	}
	if strings.TrimSpace(status) == "" {
		return nil
	}

	if _, err := m.runGit(ctx, dir, "add", "-A"); err != nil {
		return err
	}

	msg := strings.TrimSpace(ev.Message)
	if msg == "" {
		msg = fmt.Sprintf("sync %d text file(s)", applied)
	}
	commitMsg := fmt.Sprintf("[rev %d] %s: %s", ev.Rev, ev.DeviceID, msg)
	if _, err := m.runGit(ctx, dir, "commit", "-m", commitMsg); err != nil {
		return err
	}

	if m.cfg.RemoteURL != "" {
		if _, err := m.runGit(ctx, dir, "remote", "set-url", "origin", m.cfg.RemoteURL); err != nil {
			_, _ = m.runGit(ctx, dir, "remote", "add", "origin", m.cfg.RemoteURL)
		}
		if _, err := m.runGit(ctx, dir, "push", "-u", "origin", "main"); err != nil {
			log.Printf("[gitmirror] warning: push failed for vault=%s: %v", ev.VaultID, err)
		}
	}
	return nil
}
