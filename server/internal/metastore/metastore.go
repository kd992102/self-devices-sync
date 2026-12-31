package metastore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	DefaultOwnerID    = "default"
	DefaultAdminEmail = "local@admin"
	DefaultQuotaBytes = int64(3 * 1024 * 1024 * 1024) // 3 GiB default per user
	currentSchemaVer  = 2
)

var (
	ErrNotFound          = errors.New("not found")
	ErrVaultDisconnected = errors.New("vault sync is disconnected")
	ErrEmailExists       = errors.New("user email already exists")
	ErrUserDisabled      = errors.New("user account is disabled")
)

// ConflictError is returned when a commit's base_rev does not match latest_rev.
type ConflictError struct {
	LatestRev int64
	BaseRev   int64
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("revision conflict: base_rev=%d latest_rev=%d", e.BaseRev, e.LatestRev)
}

type User struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"` // "admin" or "member"
	QuotaBytes  int64  `json:"quota_bytes"`
	Status      string `json:"status"` // "active" or "disabled"
	CreatedAt   string `json:"created_at"`
}

type Device struct {
	ID          string `json:"id"`
	OwnerUserID string `json:"owner_user_id"`
	OwnerEmail  string `json:"owner_email,omitempty"`
	Name        string `json:"name"`
	Platform    string `json:"platform"`
	CreatedAt   string `json:"created_at"`
	LastSeenAt  string `json:"last_seen_at"`
	Revoked     bool   `json:"revoked"`
	RevokedAt   string `json:"revoked_at,omitempty"`
}

type VaultRef struct {
	OwnerUserID string
	VaultID     string
}

type OwnerBlobKey struct {
	OwnerUserID string
	Hash        string
}

type RegisterVaultOptions struct {
	EncryptionMode string // "none" or "aes-256-gcm"
	KDFSalt        string // base64 salt for client-side PBKDF2
	KeyCheck       string // hex HMAC verification token
}

type VaultSummary struct {
	OwnerUserID    string `json:"owner_user_id,omitempty"`
	OwnerEmail     string `json:"owner_email,omitempty"`
	VaultID        string `json:"vault_id"`
	VaultUID       string `json:"vault_uid"`
	Status         string `json:"status"` // "active" or "disconnected"
	EncryptionMode string `json:"encryption_mode"`
	KDFSalt        string `json:"kdf_salt,omitempty"`
	KeyCheck       string `json:"key_check,omitempty"`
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
	EncMeta    string `json:"enc_meta,omitempty"`
	IsText     bool   `json:"is_text"`
	UpdatedRev int64  `json:"updated_rev"`
}

type Manifest struct {
	OwnerUserID      string      `json:"owner_user_id,omitempty"`
	Vault            string      `json:"vault"`
	VaultUID         string      `json:"vault_uid"`
	EncryptionMode   string      `json:"encryption_mode"`
	KDFSalt          string      `json:"kdf_salt,omitempty"`
	KeyCheck         string      `json:"key_check,omitempty"`
	Rev              int64       `json:"rev"`
	UpdatedAt        string      `json:"updated_at"`
	BaseRevCreatedAt string      `json:"base_rev_created_at,omitempty"`
	MaxBlobBytes     int64       `json:"max_blob_bytes,omitempty"`
	LongPollSeconds  int         `json:"long_poll_seconds,omitempty"` // Longest wait GET .../changes accepts
	Unchanged        bool        `json:"unchanged,omitempty"`         // Files was left out: Rev equals the caller's known revision
	Files            []FileEntry `json:"files"`
}

type Change struct {
	Path       string `json:"path"`
	Op         string `json:"op"` // "upsert" or "delete"
	Hash       string `json:"hash,omitempty"`
	Size       int64  `json:"size,omitempty"`
	MtimeMs    int64  `json:"mtime_ms"`
	Encryption string `json:"encryption,omitempty"`
	EncMeta    string `json:"enc_meta,omitempty"`
	IsText     bool   `json:"is_text"`
}

type CommitInput struct {
	OwnerUserID string
	VaultID     string
	BaseRev     int64
	DeviceID    string
	Message     string
	Changes     []Change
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
	EncMeta      string `json:"enc_meta,omitempty"`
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
	EncMeta    string `json:"enc_meta,omitempty"`
	IsText     bool   `json:"is_text"`
	DeviceID   string `json:"device_id"`
	Message    string `json:"message"`
	CreatedAt  string `json:"created_at"`
}

type Store struct {
	db     *sql.DB
	dbPath string
}

func normalizeOwnerID(ownerID string) string {
	if strings.TrimSpace(ownerID) == "" {
		return DefaultOwnerID
	}
	return strings.TrimSpace(ownerID)
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db parent dir: %w", err)
		}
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

	s := &Store{db: db, dbPath: dbPath}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func copyFileIfMissing(src, dst string) error {
	if src == "" || src == ":memory:" {
		return nil
	}
	if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func (s *Store) tableExists(name string) (bool, error) {
	var found string
	err := s.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return found == name, nil
}

func (s *Store) tableHasColumn(table, col string) (bool, error) {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (s *Store) migrate() error {
	var userVer int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&userVer); err != nil {
		return fmt.Errorf("read user_version: %w", err)
	}
	if userVer >= currentSchemaVer {
		return s.ensureDefaultUser()
	}

	vaultsExist, err := s.tableExists("vaults")
	if err != nil {
		return fmt.Errorf("check existing vaults table: %w", err)
	}

	if !vaultsExist {
		if err := s.createSchemaV2(); err != nil {
			return err
		}
		return s.ensureDefaultUser()
	}

	hasOwnerCol, err := s.tableHasColumn("vaults", "owner_user_id")
	if err != nil {
		return fmt.Errorf("check vaults.owner_user_id: %w", err)
	}
	if hasOwnerCol {
		if _, err := s.db.Exec(fmt.Sprintf(`PRAGMA user_version = %d;`, currentSchemaVer)); err != nil {
			return err
		}
		return s.ensureDefaultUser()
	}

	// Legacy v1 DB detected: flush WAL and create a pre-migration backup before atomic v1 -> v2 rebuild.
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
	if err := copyFileIfMissing(s.dbPath, s.dbPath+".pre-v2.bak"); err != nil {
		return fmt.Errorf("backup pre-v2 db: %w", err)
	}

	if err := s.migrateV1ToV2(); err != nil {
		return err
	}
	return s.ensureDefaultUser()
}

func (s *Store) createSchemaV2() error {
	const schemaV2 = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	email TEXT NOT NULL UNIQUE,
	display_name TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
	quota_bytes INTEGER NOT NULL DEFAULT 3221225472,
	status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vaults (
	owner_user_id TEXT NOT NULL DEFAULT 'default',
	vault_id TEXT NOT NULL,
	vault_uid TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'active',
	encryption_mode TEXT NOT NULL DEFAULT 'none',
	kdf_salt TEXT NOT NULL DEFAULT '',
	key_check TEXT NOT NULL DEFAULT '',
	latest_rev INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL,
	disconnected_at TEXT NOT NULL DEFAULT '',
	purge_after TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (owner_user_id, vault_id),
	FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS revisions (
	owner_user_id TEXT NOT NULL DEFAULT 'default',
	vault_id TEXT NOT NULL,
	rev INTEGER NOT NULL,
	device_id TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	change_count INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	PRIMARY KEY (owner_user_id, vault_id, rev),
	FOREIGN KEY (owner_user_id, vault_id) REFERENCES vaults(owner_user_id, vault_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS revision_changes (
	owner_user_id TEXT NOT NULL DEFAULT 'default',
	vault_id TEXT NOT NULL,
	rev INTEGER NOT NULL,
	path TEXT NOT NULL,
	op TEXT NOT NULL CHECK (op IN ('upsert', 'delete')),
	hash TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	mtime_ms INTEGER NOT NULL DEFAULT 0,
	encryption TEXT NOT NULL DEFAULT 'none',
	enc_meta TEXT NOT NULL DEFAULT '',
	is_text INTEGER NOT NULL DEFAULT 1,
	PRIMARY KEY (owner_user_id, vault_id, rev, path),
	FOREIGN KEY (owner_user_id, vault_id, rev) REFERENCES revisions(owner_user_id, vault_id, rev) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rev_changes_path
	ON revision_changes(owner_user_id, vault_id, path, rev DESC);

CREATE TABLE IF NOT EXISTS current_files (
	owner_user_id TEXT NOT NULL DEFAULT 'default',
	vault_id TEXT NOT NULL,
	path TEXT NOT NULL,
	hash TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	mtime_ms INTEGER NOT NULL DEFAULT 0,
	deleted INTEGER NOT NULL DEFAULT 0,
	encryption TEXT NOT NULL DEFAULT 'none',
	enc_meta TEXT NOT NULL DEFAULT '',
	is_text INTEGER NOT NULL DEFAULT 1,
	updated_rev INTEGER NOT NULL,
	PRIMARY KEY (owner_user_id, vault_id, path),
	FOREIGN KEY (owner_user_id, vault_id) REFERENCES vaults(owner_user_id, vault_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	owner_user_id TEXT NOT NULL DEFAULT 'default',
	name TEXT NOT NULL,
	platform TEXT NOT NULL DEFAULT '',
	token_hash TEXT NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL,
	revoked INTEGER NOT NULL DEFAULT 0,
	revoked_at TEXT NOT NULL DEFAULT '',
	FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_devices_owner
	ON devices(owner_user_id, revoked, last_seen_at DESC);

PRAGMA user_version = 2;
`
	if _, err := s.db.Exec(schemaV2); err != nil {
		return fmt.Errorf("create sqlite schema v2: %w", err)
	}
	return nil
}

func (s *Store) migrateV1ToV2() error {
	// Ensure legacy columns exist before copying (handles very old v0.1 DBs safely).
	if err := s.ensureLegacyV1Columns(); err != nil {
		return err
	}

	if _, err := s.db.Exec(`PRAGMA foreign_keys=OFF;`); err != nil {
		return err
	}
	defer func() {
		_, _ = s.db.Exec(`PRAGMA foreign_keys=ON;`)
	}()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin v1->v2 migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339)

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			email TEXT NOT NULL UNIQUE,
			display_name TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
			quota_bytes INTEGER NOT NULL DEFAULT 3221225472,
			status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
			created_at TEXT NOT NULL
		);`,
		fmt.Sprintf(`INSERT OR IGNORE INTO users (id, email, display_name, role, quota_bytes, status, created_at)
			VALUES ('%s', '%s', 'Default Admin', 'admin', %d, 'active', '%s');`,
			DefaultOwnerID, DefaultAdminEmail, DefaultQuotaBytes, now),

		`CREATE TABLE vaults_v2 (
			owner_user_id TEXT NOT NULL DEFAULT 'default',
			vault_id TEXT NOT NULL,
			vault_uid TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'active',
			encryption_mode TEXT NOT NULL DEFAULT 'none',
			kdf_salt TEXT NOT NULL DEFAULT '',
			key_check TEXT NOT NULL DEFAULT '',
			latest_rev INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL,
			disconnected_at TEXT NOT NULL DEFAULT '',
			purge_after TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (owner_user_id, vault_id),
			FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`INSERT INTO vaults_v2 (owner_user_id, vault_id, vault_uid, status, encryption_mode, kdf_salt, key_check, latest_rev, updated_at, disconnected_at, purge_after)
		 SELECT 'default', vault_id,
		        CASE WHEN status = 'active' AND vault_uid = '' THEN lower(hex(randomblob(16))) ELSE vault_uid END,
		        status, 'none', '', '', latest_rev, updated_at, disconnected_at, purge_after
		 FROM vaults;`,

		`CREATE TABLE revisions_v2 (
			owner_user_id TEXT NOT NULL DEFAULT 'default',
			vault_id TEXT NOT NULL,
			rev INTEGER NOT NULL,
			device_id TEXT NOT NULL,
			message TEXT NOT NULL DEFAULT '',
			change_count INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			PRIMARY KEY (owner_user_id, vault_id, rev),
			FOREIGN KEY (owner_user_id, vault_id) REFERENCES vaults_v2(owner_user_id, vault_id) ON DELETE CASCADE
		);`,
		`INSERT INTO revisions_v2 (owner_user_id, vault_id, rev, device_id, message, change_count, created_at)
		 SELECT 'default', vault_id, rev, device_id, message, change_count, created_at FROM revisions;`,

		`CREATE TABLE revision_changes_v2 (
			owner_user_id TEXT NOT NULL DEFAULT 'default',
			vault_id TEXT NOT NULL,
			rev INTEGER NOT NULL,
			path TEXT NOT NULL,
			op TEXT NOT NULL CHECK (op IN ('upsert', 'delete')),
			hash TEXT NOT NULL DEFAULT '',
			size INTEGER NOT NULL DEFAULT 0,
			mtime_ms INTEGER NOT NULL DEFAULT 0,
			encryption TEXT NOT NULL DEFAULT 'none',
			enc_meta TEXT NOT NULL DEFAULT '',
			is_text INTEGER NOT NULL DEFAULT 1,
			PRIMARY KEY (owner_user_id, vault_id, rev, path),
			FOREIGN KEY (owner_user_id, vault_id, rev) REFERENCES revisions_v2(owner_user_id, vault_id, rev) ON DELETE CASCADE
		);`,
		`INSERT INTO revision_changes_v2 (owner_user_id, vault_id, rev, path, op, hash, size, mtime_ms, encryption, enc_meta, is_text)
		 SELECT 'default', vault_id, rev, path, op, hash, size, mtime_ms, encryption, '', is_text FROM revision_changes;`,

		`CREATE TABLE current_files_v2 (
			owner_user_id TEXT NOT NULL DEFAULT 'default',
			vault_id TEXT NOT NULL,
			path TEXT NOT NULL,
			hash TEXT NOT NULL DEFAULT '',
			size INTEGER NOT NULL DEFAULT 0,
			mtime_ms INTEGER NOT NULL DEFAULT 0,
			deleted INTEGER NOT NULL DEFAULT 0,
			encryption TEXT NOT NULL DEFAULT 'none',
			enc_meta TEXT NOT NULL DEFAULT '',
			is_text INTEGER NOT NULL DEFAULT 1,
			updated_rev INTEGER NOT NULL,
			PRIMARY KEY (owner_user_id, vault_id, path),
			FOREIGN KEY (owner_user_id, vault_id) REFERENCES vaults_v2(owner_user_id, vault_id) ON DELETE CASCADE
		);`,
		`INSERT INTO current_files_v2 (owner_user_id, vault_id, path, hash, size, mtime_ms, deleted, encryption, enc_meta, is_text, updated_rev)
		 SELECT 'default', vault_id, path, hash, size, mtime_ms, deleted, encryption, '', is_text, updated_rev FROM current_files;`,

		`CREATE TABLE devices_v2 (
			id TEXT PRIMARY KEY,
			owner_user_id TEXT NOT NULL DEFAULT 'default',
			name TEXT NOT NULL,
			platform TEXT NOT NULL DEFAULT '',
			token_hash TEXT NOT NULL UNIQUE,
			created_at TEXT NOT NULL,
			last_seen_at TEXT NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0,
			revoked_at TEXT NOT NULL DEFAULT '',
			FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`INSERT INTO devices_v2 (id, owner_user_id, name, platform, token_hash, created_at, last_seen_at, revoked, revoked_at)
		 SELECT id, 'default', name, platform, token_hash, created_at, last_seen_at, revoked,
		        CASE WHEN revoked = 1 AND revoked_at = '' THEN last_seen_at ELSE revoked_at END
		 FROM devices;`,

		`DROP TABLE current_files;`,
		`DROP TABLE revision_changes;`,
		`DROP TABLE revisions;`,
		`DROP TABLE vaults;`,
		`DROP TABLE devices;`,

		`ALTER TABLE vaults_v2 RENAME TO vaults;`,
		`ALTER TABLE revisions_v2 RENAME TO revisions;`,
		`ALTER TABLE revision_changes_v2 RENAME TO revision_changes;`,
		`ALTER TABLE current_files_v2 RENAME TO current_files;`,
		`ALTER TABLE devices_v2 RENAME TO devices;`,

		`CREATE INDEX IF NOT EXISTS idx_rev_changes_path ON revision_changes(owner_user_id, vault_id, path, rev DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_devices_owner ON devices(owner_user_id, revoked, last_seen_at DESC);`,
	}

	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("v1->v2 migration step failed: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit v1->v2 migration: %w", err)
	}
	if _, err := s.db.Exec(fmt.Sprintf(`PRAGMA user_version = %d;`, currentSchemaVer)); err != nil {
		return fmt.Errorf("set user_version=2: %w", err)
	}
	return nil
}

func (s *Store) ensureLegacyV1Columns() error {
	vaultAlters := []struct {
		col string
		sql string
	}{
		{"vault_uid", `ALTER TABLE vaults ADD COLUMN vault_uid TEXT NOT NULL DEFAULT ''`},
		{"status", `ALTER TABLE vaults ADD COLUMN status TEXT NOT NULL DEFAULT 'active'`},
		{"disconnected_at", `ALTER TABLE vaults ADD COLUMN disconnected_at TEXT NOT NULL DEFAULT ''`},
		{"purge_after", `ALTER TABLE vaults ADD COLUMN purge_after TEXT NOT NULL DEFAULT ''`},
	}
	for _, a := range vaultAlters {
		has, err := s.tableHasColumn("vaults", a.col)
		if err != nil {
			return err
		}
		if !has {
			if _, err := s.db.Exec(a.sql); err != nil {
				return err
			}
		}
	}
	hasRevokedAt, err := s.tableHasColumn("devices", "revoked_at")
	if err != nil {
		return err
	}
	if !hasRevokedAt {
		if _, err := s.db.Exec(`ALTER TABLE devices ADD COLUMN revoked_at TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureDefaultUser() error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO users (id, email, display_name, role, quota_bytes, status, created_at)
		VALUES (?, ?, 'Default Admin', 'admin', ?, 'active', ?)
	`, DefaultOwnerID, DefaultAdminEmail, DefaultQuotaBytes, now)
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// Users (Multi-Tenant Management)
// ---------------------------------------------------------------------------

// MigrateDefaultOwnerEmail rebinds the legacy 'default' admin user's placeholder email
// ('local@admin') to the real admin email so existing single-user vaults & devices
// transfer seamlessly when switching to Cloudflare Access mode.
func (s *Store) MigrateDefaultOwnerEmail(ctx context.Context, email string) error {
	email = normalizeEmail(email)
	if email == "" || email == DefaultAdminEmail {
		return nil
	}
	var currentEmail string
	if err := s.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, DefaultOwnerID).Scan(&currentEmail); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if currentEmail == email {
		return nil
	}
	if currentEmail != DefaultAdminEmail {
		// Already bound to a real email; do not overwrite silently.
		return nil
	}
	// Check if another user row already uses this email.
	var otherID string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, email).Scan(&otherID)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE users SET email = ?, role = 'admin', status = 'active' WHERE id = ?`,
		email, DefaultOwnerID,
	)
	return err
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*User, error) {
	id = normalizeOwnerID(id)
	var u User
	err := s.db.QueryRowContext(ctx, `
		SELECT id, email, display_name, role, quota_bytes, status, created_at
		FROM users WHERE id = ?
	`, id).Scan(&u.ID, &u.Email, &u.DisplayName, &u.Role, &u.QuotaBytes, &u.Status, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user by id: %w", err)
	}
	return &u, nil
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	email = normalizeEmail(email)
	if email == "" {
		return nil, ErrNotFound
	}
	var u User
	err := s.db.QueryRowContext(ctx, `
		SELECT id, email, display_name, role, quota_bytes, status, created_at
		FROM users WHERE email = ?
	`, email).Scan(&u.ID, &u.Email, &u.DisplayName, &u.Role, &u.QuotaBytes, &u.Status, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user by email: %w", err)
	}
	return &u, nil
}

func (s *Store) CreateUser(ctx context.Context, id, email, displayName, role string, quotaBytes int64) (*User, error) {
	email = normalizeEmail(email)
	if email == "" || id == "" {
		return nil, fmt.Errorf("user id and email are required")
	}
	if role != "admin" {
		role = "member"
	}
	if quotaBytes <= 0 {
		quotaBytes = DefaultQuotaBytes
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = email
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users (id, email, display_name, role, quota_bytes, status, created_at)
		VALUES (?, ?, ?, ?, ?, 'active', ?)
	`, id, email, displayName, role, quotaBytes, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrEmailExists
		}
		return nil, fmt.Errorf("create user: %w", err)
	}
	return &User{
		ID:          id,
		Email:       email,
		DisplayName: displayName,
		Role:        role,
		QuotaBytes:  quotaBytes,
		Status:      "active",
		CreatedAt:   now,
	}, nil
}

func (s *Store) EnsureUserByEmail(ctx context.Context, id, email, displayName, role string, quotaBytes int64) (*User, error) {
	u, err := s.GetUserByEmail(ctx, email)
	if err == nil {
		// Promote to admin if explicitly configured as admin in env.
		if role == "admin" && u.Role != "admin" {
			return s.UpdateUser(ctx, u.ID, "admin", u.Status, u.QuotaBytes, nil)
		}
		return u, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	return s.CreateUser(ctx, id, email, displayName, role, quotaBytes)
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, email, display_name, role, quota_bytes, status, created_at
		FROM users
		ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, email ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Role, &u.QuotaBytes, &u.Status, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUser(ctx context.Context, id, role, status string, quotaBytes int64, displayName *string) (*User, error) {
	u, err := s.GetUserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if role == "admin" || role == "member" {
		u.Role = role
	}
	if status == "active" || status == "disabled" {
		u.Status = status
	}
	if quotaBytes > 0 {
		u.QuotaBytes = quotaBytes
	}
	if displayName != nil {
		u.DisplayName = strings.TrimSpace(*displayName)
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE users SET display_name = ?, role = ?, quota_bytes = ?, status = ?
		WHERE id = ?
	`, u.DisplayName, u.Role, u.QuotaBytes, u.Status, u.ID); err != nil {
		return nil, fmt.Errorf("update user: %w", err)
	}
	return u, nil
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	if id == "" || id == DefaultOwnerID {
		return fmt.Errorf("cannot delete default admin user")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// Vaults (Scoped by owner_user_id)
// ---------------------------------------------------------------------------

func (s *Store) ListVaults(ctx context.Context, includeDisconnected bool) ([]VaultSummary, error) {
	return s.ListVaultsForUser(ctx, DefaultOwnerID, includeDisconnected)
}

func (s *Store) ListVaultsForUser(ctx context.Context, ownerUserID string, includeDisconnected bool) ([]VaultSummary, error) {
	owner := normalizeOwnerID(ownerUserID)
	statusFilter := `AND v.status = 'active'`
	if includeDisconnected {
		statusFilter = ``
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT
			v.owner_user_id,
			COALESCE(u.email, ''),
			v.vault_id,
			v.vault_uid,
			v.status,
			v.encryption_mode,
			v.kdf_salt,
			v.key_check,
			v.latest_rev,
			COALESCE((SELECT COUNT(*) FROM current_files cf WHERE cf.owner_user_id = v.owner_user_id AND cf.vault_id = v.vault_id AND cf.deleted = 0), 0) AS file_count,
			COALESCE((SELECT r.device_id FROM revisions r WHERE r.owner_user_id = v.owner_user_id AND r.vault_id = v.vault_id AND r.rev = v.latest_rev), '') AS last_device_id,
			v.updated_at,
			v.disconnected_at,
			v.purge_after
		FROM vaults v
		LEFT JOIN users u ON u.id = v.owner_user_id
		WHERE v.owner_user_id = ? %s
		ORDER BY CASE WHEN v.status = 'active' THEN 0 ELSE 1 END, v.updated_at DESC, v.vault_id ASC
	`, statusFilter), owner)
	if err != nil {
		return nil, fmt.Errorf("list vaults: %w", err)
	}
	defer rows.Close()
	return scanVaultSummaries(rows)
}

func (s *Store) ListAllVaults(ctx context.Context, includeDisconnected bool) ([]VaultSummary, error) {
	whereClause := `WHERE v.status = 'active'`
	if includeDisconnected {
		whereClause = ``
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT
			v.owner_user_id,
			COALESCE(u.email, ''),
			v.vault_id,
			v.vault_uid,
			v.status,
			v.encryption_mode,
			v.kdf_salt,
			v.key_check,
			v.latest_rev,
			COALESCE((SELECT COUNT(*) FROM current_files cf WHERE cf.owner_user_id = v.owner_user_id AND cf.vault_id = v.vault_id AND cf.deleted = 0), 0) AS file_count,
			COALESCE((SELECT r.device_id FROM revisions r WHERE r.owner_user_id = v.owner_user_id AND r.vault_id = v.vault_id AND r.rev = v.latest_rev), '') AS last_device_id,
			v.updated_at,
			v.disconnected_at,
			v.purge_after
		FROM vaults v
		LEFT JOIN users u ON u.id = v.owner_user_id
		%s
		ORDER BY CASE WHEN v.status = 'active' THEN 0 ELSE 1 END, v.updated_at DESC, v.owner_user_id ASC, v.vault_id ASC
	`, whereClause))
	if err != nil {
		return nil, fmt.Errorf("list all vaults: %w", err)
	}
	defer rows.Close()
	return scanVaultSummaries(rows)
}

func scanVaultSummaries(rows *sql.Rows) ([]VaultSummary, error) {
	vaults := []VaultSummary{}
	for rows.Next() {
		var v VaultSummary
		if err := rows.Scan(
			&v.OwnerUserID, &v.OwnerEmail, &v.VaultID, &v.VaultUID, &v.Status,
			&v.EncryptionMode, &v.KDFSalt, &v.KeyCheck,
			&v.LatestRev, &v.FileCount, &v.LastDeviceID, &v.UpdatedAt,
			&v.DisconnectedAt, &v.PurgeAfter,
		); err != nil {
			return nil, fmt.Errorf("scan vault: %w", err)
		}
		vaults = append(vaults, v)
	}
	return vaults, rows.Err()
}

func (s *Store) RegisterVault(ctx context.Context, vaultID, newUID string) (*VaultSummary, bool, error) {
	return s.RegisterVaultForUser(ctx, DefaultOwnerID, vaultID, newUID, RegisterVaultOptions{})
}

func (s *Store) RegisterVaultForUser(ctx context.Context, ownerUserID, vaultID, newUID string, opts RegisterVaultOptions) (summary *VaultSummary, resumed bool, err error) {
	owner := normalizeOwnerID(ownerUserID)
	encMode := opts.EncryptionMode
	if encMode == "" {
		encMode = "none"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339)
	var status, existingUID, existingEnc, existingSalt, existingCheck string
	var latestRev int64
	scanErr := tx.QueryRowContext(ctx,
		`SELECT status, vault_uid, encryption_mode, kdf_salt, key_check, latest_rev FROM vaults WHERE owner_user_id = ? AND vault_id = ?`,
		owner, vaultID,
	).Scan(&status, &existingUID, &existingEnc, &existingSalt, &existingCheck, &latestRev)

	if errors.Is(scanErr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO vaults (owner_user_id, vault_id, vault_uid, status, encryption_mode, kdf_salt, key_check, latest_rev, updated_at, disconnected_at, purge_after)
			VALUES (?, ?, ?, 'active', ?, ?, ?, 0, ?, '', '')
		`, owner, vaultID, newUID, encMode, opts.KDFSalt, opts.KeyCheck, now); err != nil {
			return nil, false, fmt.Errorf("insert vault: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return nil, false, err
		}
		return &VaultSummary{
			OwnerUserID:    owner,
			VaultID:        vaultID,
			VaultUID:       newUID,
			Status:         "active",
			EncryptionMode: encMode,
			KDFSalt:        opts.KDFSalt,
			KeyCheck:       opts.KeyCheck,
			LatestRev:      0,
			UpdatedAt:      now,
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
			OwnerUserID:    owner,
			VaultID:        vaultID,
			VaultUID:       existingUID,
			Status:         "active",
			EncryptionMode: existingEnc,
			KDFSalt:        existingSalt,
			KeyCheck:       existingCheck,
			LatestRev:      latestRev,
			UpdatedAt:      now,
		}, false, nil
	}

	// Reactivate a previously disconnected vault with a fresh vault_uid and new encryption params.
	if _, err := tx.ExecContext(ctx, `
		UPDATE vaults
		SET vault_uid = ?, status = 'active', encryption_mode = ?, kdf_salt = ?, key_check = ?,
		    latest_rev = 0, updated_at = ?, disconnected_at = '', purge_after = ''
		WHERE owner_user_id = ? AND vault_id = ?
	`, newUID, encMode, opts.KDFSalt, opts.KeyCheck, now, owner, vaultID); err != nil {
		return nil, false, fmt.Errorf("reactivate vault: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &VaultSummary{
		OwnerUserID:    owner,
		VaultID:        vaultID,
		VaultUID:       newUID,
		Status:         "active",
		EncryptionMode: encMode,
		KDFSalt:        opts.KDFSalt,
		KeyCheck:       opts.KeyCheck,
		LatestRev:      0,
		UpdatedAt:      now,
	}, true, nil
}

func (s *Store) DisconnectVault(ctx context.Context, vaultID string, retention time.Duration) (*VaultSummary, error) {
	return s.DisconnectVaultForUser(ctx, DefaultOwnerID, vaultID, retention)
}

func (s *Store) DisconnectVaultForUser(ctx context.Context, ownerUserID, vaultID string, retention time.Duration) (*VaultSummary, error) {
	owner := normalizeOwnerID(ownerUserID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var status string
	if err := tx.QueryRowContext(ctx,
		`SELECT status FROM vaults WHERE owner_user_id = ? AND vault_id = ?`, owner, vaultID,
	).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("query vault: %w", err)
	}

	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339)
	purgeAfter := nowTime.Add(retention).Format(time.RFC3339)

	if _, err := tx.ExecContext(ctx, `DELETE FROM current_files WHERE owner_user_id = ? AND vault_id = ?`, owner, vaultID); err != nil {
		return nil, fmt.Errorf("clear current_files: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM revisions WHERE owner_user_id = ? AND vault_id = ?`, owner, vaultID); err != nil {
		return nil, fmt.Errorf("clear revisions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE vaults
		SET vault_uid = '', status = 'disconnected', latest_rev = 0, updated_at = ?, disconnected_at = ?, purge_after = ?
		WHERE owner_user_id = ? AND vault_id = ?
	`, now, now, purgeAfter, owner, vaultID); err != nil {
		return nil, fmt.Errorf("mark vault disconnected: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &VaultSummary{
		OwnerUserID:    owner,
		VaultID:        vaultID,
		Status:         "disconnected",
		UpdatedAt:      now,
		DisconnectedAt: now,
		PurgeAfter:     purgeAfter,
	}, nil
}

func (s *Store) PurgeVault(ctx context.Context, vaultID string) error {
	return s.PurgeVaultForUser(ctx, DefaultOwnerID, vaultID)
}

func (s *Store) PurgeVaultForUser(ctx context.Context, ownerUserID, vaultID string) error {
	owner := normalizeOwnerID(ownerUserID)
	res, err := s.db.ExecContext(ctx, `DELETE FROM vaults WHERE owner_user_id = ? AND vault_id = ?`, owner, vaultID)
	if err != nil {
		return fmt.Errorf("purge vault: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) FindExpiredDisconnectedVaults(ctx context.Context, now time.Time) ([]VaultRef, error) {
	cutoff := now.UTC().Format(time.RFC3339)
	rows, err := s.db.QueryContext(ctx, `
		SELECT owner_user_id, vault_id FROM vaults
		WHERE status = 'disconnected' AND purge_after != '' AND purge_after <= ?
	`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("query expired disconnected vaults: %w", err)
	}
	defer rows.Close()

	var refs []VaultRef
	for rows.Next() {
		var r VaultRef
		if err := rows.Scan(&r.OwnerUserID, &r.VaultID); err != nil {
			return nil, err
		}
		refs = append(refs, r)
	}
	return refs, rows.Err()
}

func (s *Store) GetManifest(ctx context.Context, vaultID string) (*Manifest, error) {
	return s.GetManifestForUser(ctx, DefaultOwnerID, vaultID)
}

func (s *Store) GetManifestForUser(ctx context.Context, ownerUserID, vaultID string) (*Manifest, error) {
	return s.GetManifestIfChangedForUser(ctx, ownerUserID, vaultID, 0)
}

// GetManifestIfChangedForUser returns the vault manifest, leaving out the file list (and marking the
// manifest Unchanged) when the vault is still at knownRev. A knownRev of 0 always returns the list.
func (s *Store) GetManifestIfChangedForUser(ctx context.Context, ownerUserID, vaultID string, knownRev int64) (*Manifest, error) {
	owner := normalizeOwnerID(ownerUserID)
	m := &Manifest{
		OwnerUserID: owner,
		Vault:       vaultID,
		Files:       []FileEntry{},
	}

	var status string
	err := s.db.QueryRowContext(ctx,
		`SELECT vault_uid, status, encryption_mode, kdf_salt, key_check, latest_rev, updated_at
		 FROM vaults WHERE owner_user_id = ? AND vault_id = ?`,
		owner, vaultID,
	).Scan(&m.VaultUID, &status, &m.EncryptionMode, &m.KDFSalt, &m.KeyCheck, &m.Rev, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query vault: %w", err)
	}
	if status != "active" {
		return nil, ErrVaultDisconnected
	}
	if knownRev > 0 && m.Rev == knownRev {
		m.Unchanged = true
		return m, nil
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT path, hash, size, mtime_ms, deleted, encryption, enc_meta, is_text, updated_rev
		FROM current_files
		WHERE owner_user_id = ? AND vault_id = ?
		ORDER BY path ASC
	`, owner, vaultID)
	if err != nil {
		return nil, fmt.Errorf("query current_files: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var f FileEntry
		var deletedInt, isTextInt int
		if err := rows.Scan(&f.Path, &f.Hash, &f.Size, &f.MtimeMs, &deletedInt, &f.Encryption, &f.EncMeta, &isTextInt, &f.UpdatedRev); err != nil {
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

// GetVaultRevForUser returns the current revision of an active vault without loading its files.
func (s *Store) GetVaultRevForUser(ctx context.Context, ownerUserID, vaultID string) (int64, error) {
	var status string
	var rev int64
	err := s.db.QueryRowContext(ctx,
		`SELECT status, latest_rev FROM vaults WHERE owner_user_id = ? AND vault_id = ?`,
		normalizeOwnerID(ownerUserID), vaultID,
	).Scan(&status, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("query vault revision: %w", err)
	}
	if status != "active" {
		return 0, ErrVaultDisconnected
	}
	return rev, nil
}

func (s *Store) GetRevisionCreatedAtForUser(ctx context.Context, ownerUserID, vaultID string, rev int64) (string, error) {
	if rev <= 0 {
		return "", nil
	}
	owner := normalizeOwnerID(ownerUserID)
	var createdAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT created_at FROM revisions WHERE owner_user_id = ? AND vault_id = ? AND rev = ?`,
		owner, vaultID, rev,
	).Scan(&createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("query revision created_at: %w", err)
	}
	return createdAt, nil
}

func (s *Store) Commit(ctx context.Context, in CommitInput) (*CommitResult, error) {
	owner := normalizeOwnerID(in.OwnerUserID)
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
		`SELECT latest_rev, status FROM vaults WHERE owner_user_id = ? AND vault_id = ?`,
		owner, in.VaultID,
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
		`INSERT INTO revisions (owner_user_id, vault_id, rev, device_id, message, change_count, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		owner, in.VaultID, newRev, deviceID, in.Message, len(in.Changes), now,
	); err != nil {
		return nil, fmt.Errorf("insert revision: %w", err)
	}

	stmtChange, err := tx.PrepareContext(ctx, `
		INSERT INTO revision_changes (owner_user_id, vault_id, rev, path, op, hash, size, mtime_ms, encryption, enc_meta, is_text)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return nil, fmt.Errorf("prepare revision_changes: %w", err)
	}
	defer stmtChange.Close()

	stmtCurrent, err := tx.PrepareContext(ctx, `
		INSERT INTO current_files (owner_user_id, vault_id, path, hash, size, mtime_ms, deleted, encryption, enc_meta, is_text, updated_rev)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(owner_user_id, vault_id, path) DO UPDATE SET
			hash = excluded.hash,
			size = excluded.size,
			mtime_ms = excluded.mtime_ms,
			deleted = excluded.deleted,
			encryption = excluded.encryption,
			enc_meta = excluded.enc_meta,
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
			owner, in.VaultID, newRev, ch.Path, ch.Op, hash, size, ch.MtimeMs, enc, ch.EncMeta, boolToInt(ch.IsText),
		); err != nil {
			return nil, fmt.Errorf("insert change for %q: %w", ch.Path, err)
		}

		if _, err := stmtCurrent.ExecContext(ctx,
			owner, in.VaultID, ch.Path, hash, size, ch.MtimeMs, boolToInt(isDelete), enc, ch.EncMeta, boolToInt(ch.IsText), newRev,
		); err != nil {
			return nil, fmt.Errorf("upsert current_files for %q: %w", ch.Path, err)
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE vaults SET latest_rev = ?, updated_at = ? WHERE owner_user_id = ? AND vault_id = ?`,
		newRev, now, owner, in.VaultID,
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
	return s.ListRevisionsForUser(ctx, DefaultOwnerID, vaultID, limit, offset)
}

func (s *Store) ListRevisionsForUser(ctx context.Context, ownerUserID, vaultID string, limit, offset int) (*RevisionList, error) {
	owner := normalizeOwnerID(ownerUserID)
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
		`SELECT latest_rev FROM vaults WHERE owner_user_id = ? AND vault_id = ?`, owner, vaultID,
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
		WHERE owner_user_id = ? AND vault_id = ?
		ORDER BY rev DESC
		LIMIT ? OFFSET ?
	`, owner, vaultID, limit, offset)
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
	return s.GetRevisionSnapshotForUser(ctx, DefaultOwnerID, vaultID, targetRev)
}

func (s *Store) GetRevisionSnapshotForUser(ctx context.Context, ownerUserID, vaultID string, targetRev int64) (*RevisionSnapshot, error) {
	owner := normalizeOwnerID(ownerUserID)
	snap := &RevisionSnapshot{
		Vault: vaultID,
		Rev:   targetRev,
		Files: []SnapshotFile{},
	}

	err := s.db.QueryRowContext(ctx,
		`SELECT device_id, message, created_at FROM revisions WHERE owner_user_id = ? AND vault_id = ? AND rev = ?`,
		owner, vaultID, targetRev,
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
				path, op, hash, size, mtime_ms, encryption, enc_meta, is_text, rev,
				ROW_NUMBER() OVER (PARTITION BY path ORDER BY rev DESC) AS rn
			FROM revision_changes
			WHERE owner_user_id = ? AND vault_id = ? AND rev <= ?
		)
		SELECT path, hash, size, mtime_ms, encryption, enc_meta, is_text, rev
		FROM ranked
		WHERE rn = 1 AND op = 'upsert'
		ORDER BY path ASC
	`, owner, vaultID, targetRev)
	if err != nil {
		return nil, fmt.Errorf("query snapshot at rev %d: %w", targetRev, err)
	}
	defer rows.Close()

	for rows.Next() {
		var f SnapshotFile
		var isTextInt int
		var fileRev int64
		if err := rows.Scan(&f.Path, &f.Hash, &f.Size, &f.MtimeMs, &f.Encryption, &f.EncMeta, &isTextInt, &fileRev); err != nil {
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
	return s.GetFileHistoryForUser(ctx, DefaultOwnerID, vaultID, path, limit)
}

func (s *Store) GetFileHistoryForUser(ctx context.Context, ownerUserID, vaultID, path string, limit int) ([]FileHistoryEntry, error) {
	owner := normalizeOwnerID(ownerUserID)
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT rc.rev, rc.op, rc.hash, rc.size, rc.mtime_ms, rc.encryption, rc.enc_meta, rc.is_text,
		       r.device_id, r.message, r.created_at
		FROM revision_changes rc
		JOIN revisions r ON r.owner_user_id = rc.owner_user_id AND r.vault_id = rc.vault_id AND r.rev = rc.rev
		WHERE rc.owner_user_id = ? AND rc.vault_id = ? AND rc.path = ?
		ORDER BY rc.rev DESC
		LIMIT ?
	`, owner, vaultID, path, limit)
	if err != nil {
		return nil, fmt.Errorf("query file history: %w", err)
	}
	defer rows.Close()

	entries := []FileHistoryEntry{}
	for rows.Next() {
		var e FileHistoryEntry
		var isTextInt int
		if err := rows.Scan(&e.Rev, &e.Op, &e.Hash, &e.Size, &e.MtimeMs, &e.Encryption, &e.EncMeta, &isTextInt,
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

func (s *Store) AllReferencedBlobs(ctx context.Context) (map[OwnerBlobKey]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT owner_user_id, hash FROM revision_changes WHERE hash != ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[OwnerBlobKey]struct{})
	for rows.Next() {
		var k OwnerBlobKey
		if err := rows.Scan(&k.OwnerUserID, &k.Hash); err != nil {
			return nil, err
		}
		out[k] = struct{}{}
	}
	return out, rows.Err()
}

// VaultStorageMeta returns per-(owner, vault) current raw bytes and distinct referenced blob hashes.
func (s *Store) VaultStorageMeta(ctx context.Context, ownerFilter string) (currentBytes map[VaultRef]int64, vaultHashes map[VaultRef][]string, err error) {
	currentBytes = make(map[VaultRef]int64)
	vaultHashes = make(map[VaultRef][]string)

	var rows1 *sql.Rows
	if ownerFilter != "" {
		rows1, err = s.db.QueryContext(ctx, `
			SELECT owner_user_id, vault_id, COALESCE(SUM(size), 0)
			FROM current_files
			WHERE owner_user_id = ? AND deleted = 0
			GROUP BY owner_user_id, vault_id
		`, ownerFilter)
	} else {
		rows1, err = s.db.QueryContext(ctx, `
			SELECT owner_user_id, vault_id, COALESCE(SUM(size), 0)
			FROM current_files
			WHERE deleted = 0
			GROUP BY owner_user_id, vault_id
		`)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("sum current_files by vault: %w", err)
	}
	defer rows1.Close()
	for rows1.Next() {
		var ref VaultRef
		var sum int64
		if err := rows1.Scan(&ref.OwnerUserID, &ref.VaultID, &sum); err != nil {
			return nil, nil, err
		}
		currentBytes[ref] = sum
	}
	if err := rows1.Err(); err != nil {
		return nil, nil, err
	}

	var rows2 *sql.Rows
	if ownerFilter != "" {
		rows2, err = s.db.QueryContext(ctx, `
			SELECT DISTINCT owner_user_id, vault_id, hash
			FROM revision_changes
			WHERE owner_user_id = ? AND hash != ''
		`, ownerFilter)
	} else {
		rows2, err = s.db.QueryContext(ctx, `
			SELECT DISTINCT owner_user_id, vault_id, hash
			FROM revision_changes
			WHERE hash != ''
		`)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("query vault hashes: %w", err)
	}
	defer rows2.Close()
	for rows2.Next() {
		var ref VaultRef
		var h string
		if err := rows2.Scan(&ref.OwnerUserID, &ref.VaultID, &h); err != nil {
			return nil, nil, err
		}
		vaultHashes[ref] = append(vaultHashes[ref], h)
	}
	if err := rows2.Err(); err != nil {
		return nil, nil, err
	}
	return currentBytes, vaultHashes, nil
}

// ---------------------------------------------------------------------------
// Devices (Scoped by owner_user_id)
// ---------------------------------------------------------------------------

func (s *Store) CreateDevice(ctx context.Context, id, name, platform, tokenHash string) (*Device, error) {
	return s.CreateDeviceForUser(ctx, DefaultOwnerID, id, name, platform, tokenHash)
}

func (s *Store) CreateDeviceForUser(ctx context.Context, ownerUserID, id, name, platform, tokenHash string) (*Device, error) {
	owner := normalizeOwnerID(ownerUserID)
	now := time.Now().UTC().Format(time.RFC3339)
	if name == "" {
		name = id
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO devices (id, owner_user_id, name, platform, token_hash, created_at, last_seen_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0)
	`, id, owner, name, platform, tokenHash, now, now)
	if err != nil {
		return nil, fmt.Errorf("create device: %w", err)
	}
	return &Device{
		ID:          id,
		OwnerUserID: owner,
		Name:        name,
		Platform:    platform,
		CreatedAt:   now,
		LastSeenAt:  now,
		Revoked:     false,
	}, nil
}

func (s *Store) AuthenticateDevice(ctx context.Context, tokenHash string) (*Device, error) {
	var d Device
	var revokedInt int
	var userStatus string
	err := s.db.QueryRowContext(ctx, `
		SELECT d.id, d.owner_user_id, COALESCE(u.email, ''), d.name, d.platform, d.created_at, d.last_seen_at, d.revoked, COALESCE(u.status, 'active')
		FROM devices d
		LEFT JOIN users u ON u.id = d.owner_user_id
		WHERE d.token_hash = ?
	`, tokenHash).Scan(&d.ID, &d.OwnerUserID, &d.OwnerEmail, &d.Name, &d.Platform, &d.CreatedAt, &d.LastSeenAt, &revokedInt, &userStatus)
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
	if userStatus != "active" {
		return nil, ErrUserDisabled
	}

	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.ExecContext(ctx, `UPDATE devices SET last_seen_at = ? WHERE id = ?`, now, d.ID)
	d.LastSeenAt = now
	return &d, nil
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	return s.ListAllDevices(ctx)
}

func (s *Store) ListAllDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.owner_user_id, COALESCE(u.email, ''), d.name, d.platform, d.created_at, d.last_seen_at, d.revoked, d.revoked_at
		FROM devices d
		LEFT JOIN users u ON u.id = d.owner_user_id
		ORDER BY d.revoked ASC, d.last_seen_at DESC, d.created_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()
	return scanDevices(rows)
}

func (s *Store) ListDevicesForUser(ctx context.Context, ownerUserID string) ([]Device, error) {
	owner := normalizeOwnerID(ownerUserID)
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.owner_user_id, COALESCE(u.email, ''), d.name, d.platform, d.created_at, d.last_seen_at, d.revoked, d.revoked_at
		FROM devices d
		LEFT JOIN users u ON u.id = d.owner_user_id
		WHERE d.owner_user_id = ?
		ORDER BY d.revoked ASC, d.last_seen_at DESC, d.created_at DESC
	`, owner)
	if err != nil {
		return nil, fmt.Errorf("list user devices: %w", err)
	}
	defer rows.Close()
	return scanDevices(rows)
}

func scanDevices(rows *sql.Rows) ([]Device, error) {
	out := []Device{}
	for rows.Next() {
		var d Device
		var revokedInt int
		if err := rows.Scan(&d.ID, &d.OwnerUserID, &d.OwnerEmail, &d.Name, &d.Platform, &d.CreatedAt, &d.LastSeenAt, &revokedInt, &d.RevokedAt); err != nil {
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

func (s *Store) RevokeDeviceForUser(ctx context.Context, ownerUserID, id string) error {
	owner := normalizeOwnerID(ownerUserID)
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE devices SET revoked = 1, revoked_at = ? WHERE owner_user_id = ? AND id = ?`,
		now, owner, id,
	)
	if err != nil {
		return fmt.Errorf("revoke user device: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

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
