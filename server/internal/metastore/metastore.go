package metastore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrVaultDisconnected = errors.New("vault sync is disconnected")
)

// ConflictError is returned when a commit's base_rev does not match latest_rev.
type ConflictError struct {
	LatestRev int64
	BaseRev   int64
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("revision conflict: base_rev=%d latest_rev=%d", e.BaseRev, e.LatestRev)
}

type Device struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Platform   string `json:"platform"`
	CreatedAt  string `json:"created_at"`
	LastSeenAt string `json:"last_seen_at"`
	Revoked    bool   `json:"revoked"`
	RevokedAt  string `json:"revoked_at,omitempty"`
}

type VaultSummary struct {
	VaultID        string `json:"vault_id"`
	VaultUID       string `json:"vault_uid"`
	Status         string `json:"status"` // "active" or "disconnected"
	LatestRev      int64  `json:"latest_rev"`
	FileCount      int    `json:"file_count"`
	LastDeviceID   string `json:"last_device_id"`
	UpdatedAt      string `json:"updated_at"`
	DisconnectedAt string `json:"disconnected_at,omitempty"`
	PurgeAfter     string `json:"purge_after,omitempty"`
}

type FileEntry struct {
	Path       string `json:"path"`
	Hash       string `json:"hash"`
	Size       int64  `json:"size"`
	MtimeMs    int64  `json:"mtime_ms"`
	Deleted    bool   `json:"deleted"`
	Encryption string `json:"encryption"`
	IsText     bool   `json:"is_text"`
	UpdatedRev int64  `json:"updated_rev"`
}

type Manifest struct {
	Vault     string      `json:"vault"`
	VaultUID  string      `json:"vault_uid"`
	Rev       int64       `json:"rev"`
	UpdatedAt string      `json:"updated_at"`
	Files     []FileEntry `json:"files"`
}

type Change struct {
	Path       string `json:"path"`
	Op         string `json:"op"` // "upsert" or "delete"
	Hash       string `json:"hash,omitempty"`
	Size       int64  `json:"size,omitempty"`
	MtimeMs    int64  `json:"mtime_ms"`
	Encryption string `json:"encryption,omitempty"`
	IsText     bool   `json:"is_text"`
}

type CommitInput struct {
	VaultID  string
	BaseRev  int64
	DeviceID string
	Message  string
	Changes  []Change
}

type CommitResult struct {
	Vault     string `json:"vault"`
	Rev       int64  `json:"rev"`
	CreatedAt string `json:"created_at"`
	Applied   int    `json:"applied"`
}

type RevisionSummary struct {
	Rev         int64  `json:"rev"`
	DeviceID    string `json:"device_id"`
	Message     string `json:"message"`
	ChangeCount int    `json:"change_count"`
	CreatedAt   string `json:"created_at"`
}

type RevisionList struct {
	Vault     string            `json:"vault"`
	LatestRev int64             `json:"latest_rev"`
	Revisions []RevisionSummary `json:"revisions"`
}

type SnapshotFile struct {
	Path         string `json:"path"`
	Hash         string `json:"hash"`
	Size         int64  `json:"size"`
	MtimeMs      int64  `json:"mtime_ms"`
	Deleted      bool   `json:"deleted"`
	Encryption   string `json:"encryption"`
	IsText       bool   `json:"is_text"`
	ChangedInRev bool   `json:"changed_in_rev"`
}

type RevisionSnapshot struct {
	Vault     string         `json:"vault"`
	Rev       int64          `json:"rev"`
	DeviceID  string         `json:"device_id"`
	Message   string         `json:"message"`
	CreatedAt string         `json:"created_at"`
	Files     []SnapshotFile `json:"files"`
}

type FileHistoryEntry struct {
	Rev        int64  `json:"rev"`
	Op         string `json:"op"`
	Hash       string `json:"hash"`
	Size       int64  `json:"size"`
	MtimeMs    int64  `json:"mtime_ms"`
	Encryption string `json:"encryption"`
	IsText     bool   `json:"is_text"`
	DeviceID   string `json:"device_id"`
	Message    string `json:"message"`
	CreatedAt  string `json:"created_at"`
}

type Store struct {
	db *sql.DB
}

func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, fmt.Errorf("create db parent dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single connection eliminates SQLITE_BUSY contention for single-process SQLite.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS vaults (
	vault_id TEXT PRIMARY KEY,
	vault_uid TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'active',
	latest_rev INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL,
	disconnected_at TEXT NOT NULL DEFAULT '',
	purge_after TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS revisions (
	vault_id TEXT NOT NULL,
	rev INTEGER NOT NULL,
	device_id TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	change_count INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	PRIMARY KEY (vault_id, rev),
	FOREIGN KEY (vault_id) REFERENCES vaults(vault_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS revision_changes (
	vault_id TEXT NOT NULL,
	rev INTEGER NOT NULL,
	path TEXT NOT NULL,
	op TEXT NOT NULL CHECK (op IN ('upsert', 'delete')),
	hash TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	mtime_ms INTEGER NOT NULL DEFAULT 0,
	encryption TEXT NOT NULL DEFAULT 'none',
	is_text INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY (vault_id, rev, path),
	FOREIGN KEY (vault_id, rev) REFERENCES revisions(vault_id, rev) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rev_changes_path
	ON revision_changes(vault_id, path, rev DESC);

CREATE TABLE IF NOT EXISTS current_files (
	vault_id TEXT NOT NULL,
	path TEXT NOT NULL,
	hash TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	mtime_ms INTEGER NOT NULL DEFAULT 0,
	deleted INTEGER NOT NULL DEFAULT 0,
	encryption TEXT NOT NULL DEFAULT 'none',
	is_text INTEGER NOT NULL DEFAULT 1,
	updated_rev INTEGER NOT NULL,
	PRIMARY KEY (vault_id, path),
	FOREIGN KEY (vault_id) REFERENCES vaults(vault_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	platform TEXT NOT NULL DEFAULT '',
	token_hash TEXT NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	revoked INTEGER NOT NULL DEFAULT 0,
	revoked_at TEXT NOT NULL DEFAULT ''
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}
	if err := s.migrateVaultColumns(); err != nil {
		return err
	}
	return s.migrateDeviceColumns()
}

func (s *Store) migrateDeviceColumns() error {
	rows, err := s.db.Query(`PRAGMA table_info(devices)`)
	if err != nil {
		return fmt.Errorf("inspect devices columns: %w", err)
	}
	hasRevokedAt := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "revoked_at" {
			hasRevokedAt = true
		}
	}
	_ = rows.Close()

	if !hasRevokedAt {
		if _, err := s.db.Exec(`ALTER TABLE devices ADD COLUMN revoked_at TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("alter devices add revoked_at: %w", err)
		}
	}
	// Backfill revoked_at for any devices revoked before this migration
	_, err = s.db.Exec(`UPDATE devices SET revoked_at = last_seen_at WHERE revoked = 1 AND revoked_at = ''`)
	return err
}

func (s *Store) migrateVaultColumns() error {
	rows, err := s.db.Query(`PRAGMA table_info(vaults)`)
	if err != nil {
		return fmt.Errorf("inspect vaults columns: %w", err)
	}
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		cols[name] = true
	}
	_ = rows.Close()

	alters := []struct {
		col string
		sql string
	}{
		{"vault_uid", `ALTER TABLE vaults ADD COLUMN vault_uid TEXT NOT NULL DEFAULT ''`},
		{"status", `ALTER TABLE vaults ADD COLUMN status TEXT NOT NULL DEFAULT 'active'`},
		{"disconnected_at", `ALTER TABLE vaults ADD COLUMN disconnected_at TEXT NOT NULL DEFAULT ''`},
		{"purge_after", `ALTER TABLE vaults ADD COLUMN purge_after TEXT NOT NULL DEFAULT ''`},
	}
	for _, a := range alters {
		if !cols[a.col] {
			if _, err := s.db.Exec(a.sql); err != nil {
				return fmt.Errorf("alter vaults add %s: %w", a.col, err)
			}
		}
	}

	// Backfill empty vault_uid for existing active vaults upgraded from v0.1-v0.3
	_, err = s.db.Exec(`UPDATE vaults SET vault_uid = lower(hex(randomblob(16))) WHERE status = 'active' AND vault_uid = ''`)
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) ListVaults(ctx context.Context, includeDisconnected bool) ([]VaultSummary, error) {
	whereClause := `WHERE v.status = 'active'`
	if includeDisconnected {
		whereClause = ``
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT
			v.vault_id,
			v.vault_uid,
			v.status,
			v.latest_rev,
			COALESCE((SELECT COUNT(*) FROM current_files cf WHERE cf.vault_id = v.vault_id AND cf.deleted = 0), 0) AS file_count,
			COALESCE((SELECT r.device_id FROM revisions r WHERE r.vault_id = v.vault_id AND r.rev = v.latest_rev), '') AS last_device_id,
			v.updated_at,
			v.disconnected_at,
			v.purge_after
		FROM vaults v
		%s
		ORDER BY CASE WHEN v.status = 'active' THEN 0 ELSE 1 END, v.updated_at DESC, v.vault_id ASC
	`, whereClause))
	if err != nil {
		return nil, fmt.Errorf("list vaults: %w", err)
	}
	defer rows.Close()

	vaults := []VaultSummary{}
	for rows.Next() {
		var v VaultSummary
		if err := rows.Scan(
			&v.VaultID, &v.VaultUID, &v.Status, &v.LatestRev, &v.FileCount,
			&v.LastDeviceID, &v.UpdatedAt, &v.DisconnectedAt, &v.PurgeAfter,
		); err != nil {
			return nil, fmt.Errorf("scan vault: %w", err)
		}
		vaults = append(vaults, v)
	}
	return vaults, rows.Err()
}

// RegisterVault explicitly creates a new active vault or reactivates a disconnected vault
// (allowing any retained Git mirror archive to continue seamlessly).
func (s *Store) RegisterVault(ctx context.Context, vaultID, newUID string) (summary *VaultSummary, resumed bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339)
	var status, existingUID string
	var latestRev int64
	scanErr := tx.QueryRowContext(ctx,
		`SELECT status, vault_uid, latest_rev FROM vaults WHERE vault_id = ?`, vaultID,
	).Scan(&status, &existingUID, &latestRev)

	if errors.Is(scanErr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO vaults (vault_id, vault_uid, status, latest_rev, updated_at, disconnected_at, purge_after)
			VALUES (?, ?, 'active', 0, ?, '', '')
		`, vaultID, newUID, now); err != nil {
			return nil, false, fmt.Errorf("insert vault: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return &VaultSummary{
			VaultID:   vaultID,
			VaultUID:  newUID,
			Status:    "active",
			LatestRev: 0,
			UpdatedAt: now,
		}, false, nil
	}
	if scanErr != nil {
		return nil, false, fmt.Errorf("query vault: %w", scanErr)
	}

	if status == "active" {
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return &VaultSummary{
			VaultID:   vaultID,
			VaultUID:  existingUID,
			Status:    "active",
			LatestRev: latestRev,
			UpdatedAt: now,
		}, false, nil
	}

	// Reactivate a previously disconnected vault with a fresh vault_uid
	if _, err := tx.ExecContext(ctx, `
		UPDATE vaults
		SET vault_uid = ?, status = 'active', latest_rev = 0, updated_at = ?, disconnected_at = '', purge_after = ''
		WHERE vault_id = ?
	`, newUID, now, vaultID); err != nil {
		return nil, false, fmt.Errorf("reactivate vault: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &VaultSummary{
		VaultID:   vaultID,
		VaultUID:  newUID,
		Status:    "active",
		LatestRev: 0,
		UpdatedAt: now,
	}, true, nil
}

// DisconnectVault removes all active sync state (revisions, changes, current_files) and marks
// the vault as disconnected with a retention deadline (e.g. 30 days) for its Git mirror archive.
func (s *Store) DisconnectVault(ctx context.Context, vaultID string, retention time.Duration) (*VaultSummary, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM vaults WHERE vault_id = ?`, vaultID).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("query vault: %w", err)
	}

	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339)
	purgeAfter := nowTime.Add(retention).Format(time.RFC3339)

	// Clear all sync metadata so old devices cannot sync and orphan blobs can be garbage-collected
	if _, err := tx.ExecContext(ctx, `DELETE FROM current_files WHERE vault_id = ?`, vaultID); err != nil {
		return nil, fmt.Errorf("clear current_files: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM revisions WHERE vault_id = ?`, vaultID); err != nil {
		return nil, fmt.Errorf("clear revisions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE vaults
		SET vault_uid = '', status = 'disconnected', latest_rev = 0, updated_at = ?, disconnected_at = ?, purge_after = ?
		WHERE vault_id = ?
	`, now, now, purgeAfter, vaultID); err != nil {
		return nil, fmt.Errorf("mark vault disconnected: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &VaultSummary{
		VaultID:        vaultID,
		Status:         "disconnected",
		UpdatedAt:      now,
		DisconnectedAt: now,
		PurgeAfter:     purgeAfter,
	}, nil
}

// PurgeVault permanently deletes a vault record and all its sync metadata.
func (s *Store) PurgeVault(ctx context.Context, vaultID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM vaults WHERE vault_id = ?`, vaultID)
	if err != nil {
		return fmt.Errorf("purge vault: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// FindExpiredDisconnectedVaults returns vault IDs whose disconnected retention deadline has passed.
func (s *Store) FindExpiredDisconnectedVaults(ctx context.Context, now time.Time) ([]string, error) {
	cutoff := now.UTC().Format(time.RFC3339)
	rows, err := s.db.QueryContext(ctx, `
		SELECT vault_id FROM vaults
		WHERE status = 'disconnected' AND purge_after != '' AND purge_after <= ?
	`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("query expired disconnected vaults: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) GetManifest(ctx context.Context, vaultID string) (*Manifest, error) {
	m := &Manifest{
		Vault: vaultID,
		Files: []FileEntry{},
	}

	var status string
	err := s.db.QueryRowContext(ctx,
		`SELECT vault_uid, status, latest_rev, updated_at FROM vaults WHERE vault_id = ?`, vaultID,
	).Scan(&m.VaultUID, &status, &m.Rev, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query vault: %w", err)
	}
	if status != "active" {
		return nil, ErrVaultDisconnected
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT path, hash, size, mtime_ms, deleted, encryption, is_text, updated_rev
		FROM current_files
		WHERE vault_id = ?
		ORDER BY path ASC
	`, vaultID)
	if err != nil {
		return nil, fmt.Errorf("query current_files: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var f FileEntry
		var deletedInt, isTextInt int
		if err := rows.Scan(&f.Path, &f.Hash, &f.Size, &f.MtimeMs, &deletedInt, &f.Encryption, &isTextInt, &f.UpdatedRev); err != nil {
			return nil, fmt.Errorf("scan current_files: %w", err)
		}
		f.Deleted = deletedInt != 0
		f.IsText = isTextInt != 0
		m.Files = append(m.Files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *Store) Commit(ctx context.Context, in CommitInput) (*CommitResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	now := time.Now().UTC().Format(time.RFC3339)
	var latestRev int64
	var status string
	if err := tx.QueryRowContext(ctx,
		`SELECT latest_rev, status FROM vaults WHERE vault_id = ?`, in.VaultID,
	).Scan(&latestRev, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read vault status: %w", err)
	}
	if status != "active" {
		return nil, ErrVaultDisconnected
	}

	if in.BaseRev != latestRev {
		return nil, &ConflictError{
			LatestRev: latestRev,
			BaseRev:   in.BaseRev,
		}
	}

	newRev := latestRev + 1
	deviceID := in.DeviceID
	if deviceID == "" {
		deviceID = "unknown"
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO revisions (vault_id, rev, device_id, message, change_count, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		in.VaultID, newRev, deviceID, in.Message, len(in.Changes), now,
	); err != nil {
		return nil, fmt.Errorf("insert revision: %w", err)
	}

	stmtChange, err := tx.PrepareContext(ctx, `
		INSERT INTO revision_changes (vault_id, rev, path, op, hash, size, mtime_ms, encryption, is_text)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return nil, fmt.Errorf("prepare revision_changes: %w", err)
	}
	defer stmtChange.Close()

	stmtCurrent, err := tx.PrepareContext(ctx, `
		INSERT INTO current_files (vault_id, path, hash, size, mtime_ms, deleted, encryption, is_text, updated_rev)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(vault_id, path) DO UPDATE SET
			hash = excluded.hash,
			size = excluded.size,
			mtime_ms = excluded.mtime_ms,
			deleted = excluded.deleted,
			encryption = excluded.encryption,
			is_text = excluded.is_text,
			updated_rev = excluded.updated_rev
	`)
	if err != nil {
		return nil, fmt.Errorf("prepare current_files: %w", err)
	}
	defer stmtCurrent.Close()

	for _, ch := range in.Changes {
		enc := ch.Encryption
		if enc == "" {
			enc = "none"
		}
		isDelete := ch.Op == "delete"
		hash := ch.Hash
		size := ch.Size
		if isDelete {
			hash = ""
			size = 0
		}

		if _, err := stmtChange.ExecContext(ctx,
			in.VaultID, newRev, ch.Path, ch.Op, hash, size, ch.MtimeMs, enc, boolToInt(ch.IsText),
		); err != nil {
			return nil, fmt.Errorf("insert change for %q: %w", ch.Path, err)
		}

		if _, err := stmtCurrent.ExecContext(ctx,
			in.VaultID, ch.Path, hash, size, ch.MtimeMs, boolToInt(isDelete), enc, boolToInt(ch.IsText), newRev,
		); err != nil {
			return nil, fmt.Errorf("upsert current_files for %q: %w", ch.Path, err)
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE vaults SET latest_rev = ?, updated_at = ? WHERE vault_id = ?`,
		newRev, now, in.VaultID,
	); err != nil {
		return nil, fmt.Errorf("update vault latest_rev: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit tx: %w", err)
	}

	return &CommitResult{
		Vault:     in.VaultID,
		Rev:       newRev,
		CreatedAt: now,
		Applied:   len(in.Changes),
	}, nil
}

func (s *Store) ListRevisions(ctx context.Context, vaultID string, limit, offset int) (*RevisionList, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	out := &RevisionList{
		Vault:     vaultID,
		Revisions: []RevisionSummary{},
	}

	err := s.db.QueryRowContext(ctx,
		`SELECT latest_rev FROM vaults WHERE vault_id = ?`, vaultID,
	).Scan(&out.LatestRev)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query vault latest_rev: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT rev, device_id, message, change_count, created_at
		FROM revisions
		WHERE vault_id = ?
		ORDER BY rev DESC
		LIMIT ? OFFSET ?
	`, vaultID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list revisions: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var r RevisionSummary
		if err := rows.Scan(&r.Rev, &r.DeviceID, &r.Message, &r.ChangeCount, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan revision: %w", err)
		}
		out.Revisions = append(out.Revisions, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetRevisionSnapshot(ctx context.Context, vaultID string, targetRev int64) (*RevisionSnapshot, error) {
	snap := &RevisionSnapshot{
		Vault: vaultID,
		Rev:   targetRev,
		Files: []SnapshotFile{},
	}

	err := s.db.QueryRowContext(ctx,
		`SELECT device_id, message, created_at FROM revisions WHERE vault_id = ? AND rev = ?`,
		vaultID, targetRev,
	).Scan(&snap.DeviceID, &snap.Message, &snap.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query revision header: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `
		WITH ranked AS (
			SELECT
				path, op, hash, size, mtime_ms, encryption, is_text, rev,
				ROW_NUMBER() OVER (PARTITION BY path ORDER BY rev DESC) AS rn
			FROM revision_changes
			WHERE vault_id = ? AND rev <= ?
		)
		SELECT path, hash, size, mtime_ms, encryption, is_text, rev
		FROM ranked
		WHERE rn = 1 AND op = 'upsert'
		ORDER BY path ASC
	`, vaultID, targetRev)
	if err != nil {
		return nil, fmt.Errorf("query snapshot at rev %d: %w", targetRev, err)
	}
	defer rows.Close()

	for rows.Next() {
		var f SnapshotFile
		var isTextInt int
		var fileRev int64
		if err := rows.Scan(&f.Path, &f.Hash, &f.Size, &f.MtimeMs, &f.Encryption, &isTextInt, &fileRev); err != nil {
			return nil, fmt.Errorf("scan snapshot file: %w", err)
		}
		f.IsText = isTextInt != 0
		f.ChangedInRev = fileRev == targetRev
		snap.Files = append(snap.Files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return snap, nil
}

func (s *Store) GetFileHistory(ctx context.Context, vaultID, path string, limit int) ([]FileHistoryEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT rc.rev, rc.op, rc.hash, rc.size, rc.mtime_ms, rc.encryption, rc.is_text,
		       r.device_id, r.message, r.created_at
		FROM revision_changes rc
		JOIN revisions r ON r.vault_id = rc.vault_id AND r.rev = rc.rev
		WHERE rc.vault_id = ? AND rc.path = ?
		ORDER BY rc.rev DESC
		LIMIT ?
	`, vaultID, path, limit)
	if err != nil {
		return nil, fmt.Errorf("query file history: %w", err)
	}
	defer rows.Close()

	entries := []FileHistoryEntry{}
	for rows.Next() {
		var e FileHistoryEntry
		var isTextInt int
		if err := rows.Scan(&e.Rev, &e.Op, &e.Hash, &e.Size, &e.MtimeMs, &e.Encryption, &isTextInt,
			&e.DeviceID, &e.Message, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan file history: %w", err)
		}
		e.IsText = isTextInt != 0
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *Store) AllReferencedHashes(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT hash FROM revision_changes WHERE hash != ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]struct{})
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out[h] = struct{}{}
	}
	return out, rows.Err()
}

// VaultStorageMeta returns per-vault current (active files) raw size sum and distinct blob hashes referenced in history.
func (s *Store) VaultStorageMeta(ctx context.Context) (currentBytes map[string]int64, vaultHashes map[string][]string, err error) {
	currentBytes = make(map[string]int64)
	vaultHashes = make(map[string][]string)

	rows1, err := s.db.QueryContext(ctx, `
		SELECT vault_id, COALESCE(SUM(size), 0)
		FROM current_files
		WHERE deleted = 0
		GROUP BY vault_id
	`)
	if err != nil {
		return nil, nil, fmt.Errorf("sum current_files by vault: %w", err)
	}
	defer rows1.Close()
	for rows1.Next() {
		var vid string
		var sum int64
		if err := rows1.Scan(&vid, &sum); err != nil {
			return nil, nil, err
		}
		currentBytes[vid] = sum
	}
	if err := rows1.Err(); err != nil {
		return nil, nil, err
	}

	rows2, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT vault_id, hash
		FROM revision_changes
		WHERE hash != ''
	`)
	if err != nil {
		return nil, nil, fmt.Errorf("query vault hashes: %w", err)
	}
	defer rows2.Close()
	for rows2.Next() {
		var vid, h string
		if err := rows2.Scan(&vid, &h); err != nil {
			return nil, nil, err
		}
		vaultHashes[vid] = append(vaultHashes[vid], h)
	}
	if err := rows2.Err(); err != nil {
		return nil, nil, err
	}
	return currentBytes, vaultHashes, nil
}

func (s *Store) CreateDevice(ctx context.Context, id, name, platform, tokenHash string) (*Device, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	if name == "" {
		name = id
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO devices (id, name, platform, token_hash, created_at, last_seen_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, 0)
	`, id, name, platform, tokenHash, now, now)
	if err != nil {
		return nil, fmt.Errorf("create device: %w", err)
	}
	return &Device{
		ID:         id,
		Name:       name,
		Platform:   platform,
		CreatedAt:  now,
		LastSeenAt: now,
		Revoked:    false,
	}, nil
}

func (s *Store) AuthenticateDevice(ctx context.Context, tokenHash string) (*Device, error) {
	var d Device
	var revokedInt int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, platform, created_at, last_seen_at, revoked
		FROM devices
		WHERE token_hash = ?
	`, tokenHash).Scan(&d.ID, &d.Name, &d.Platform, &d.CreatedAt, &d.LastSeenAt, &revokedInt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("authenticate device: %w", err)
	}
	d.Revoked = revokedInt != 0
	if d.Revoked {
		return nil, ErrNotFound
	}

	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.ExecContext(ctx, `UPDATE devices SET last_seen_at = ? WHERE id = ?`, now, d.ID)
	d.LastSeenAt = now
	return &d, nil
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, platform, created_at, last_seen_at, revoked, revoked_at
		FROM devices
		ORDER BY revoked ASC, last_seen_at DESC, created_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()

	out := []Device{}
	for rows.Next() {
		var d Device
		var revokedInt int
		if err := rows.Scan(&d.ID, &d.Name, &d.Platform, &d.CreatedAt, &d.LastSeenAt, &revokedInt, &d.RevokedAt); err != nil {
			return nil, fmt.Errorf("scan device: %w", err)
		}
		d.Revoked = revokedInt != 0
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) RevokeDevice(ctx context.Context, id string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE devices SET revoked = 1, revoked_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return fmt.Errorf("revoke device: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// PurgeExpiredRevokedDevices permanently removes revoked device records older than cutoff.
func (s *Store) PurgeExpiredRevokedDevices(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM devices
		WHERE revoked = 1 AND revoked_at != '' AND revoked_at <= ?
	`, cutoff.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, fmt.Errorf("purge expired revoked devices: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
