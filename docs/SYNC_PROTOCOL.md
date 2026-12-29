# Obsidian Sync Protocol v1

本文件為 Go Sync Server 與 Obsidian Plugin 之間的唯一契約（Contract）。兩端各自開發與測試皆以此規格為準。

## 1. 通用約定

- **驗證**：除 `GET /healthz` 外，所有 `/api/*` 皆須帶 `Authorization: Bearer <SYNC_AUTH_TOKEN>`。
- **Vault ID**：`{vault}` 支援一般 Vault 資料夾名稱（含中文、英數、空格、`-`、`_`，上限 100 字元；禁止 `/`、`\`、`..`、`.` 開頭與控制字元），預設自動帶入本機資料夾名稱。
- **路徑格式**：POSIX 相對路徑，使用 `/`，禁止以 `/` 開頭、禁止包含 `..` 或 `\0`，採 UTF-8 NFC 正規化。
- **雜湊（Hash）**：64 碼小寫十六進位 `SHA-256`，對應上傳至 Blob Store 的實際 payload 位元組（`encryption: "none"` 時即明文 SHA-256；未來 `encryption: "aes-256-gcm"` 時為密文 SHA-256）。
- **E2EE 預留欄位**：`encryption` 目前支援 `"none"`，預留 `"aes-256-gcm"`；若為加密 blob，Server 端 Git Mirror 自動跳過該檔案（不將密文寫進純文字 Git 歷史）。
- **衝突命名規則（Client 端執行）**：
  - 檔案有副檔名：`<dir>/<name> (conflict-<device>-<YYYYMMDD-HHmmss>).<ext>`
  - 無副檔名：`<dir>/<name> (conflict-<device>-<YYYYMMDD-HHmmss>)`

## 2. REST API 端點

### 2.1 健康檢查與連線測試
- `GET /healthz`（免驗證）
  - `200 OK`：`{ "status": "ok", "version": "0.2.0", "time": "2026-12-29T02:20:00Z" }`
- `GET /api/ping`
  - `200 OK`：`{ "ok": true, "message": "pong", "version": "0.2.0", "server_time": "...", "git_mirror_enabled": true }`
- `GET /api/vaults`
  - `200 OK`：`{ "vaults": [ { "vault_id": "MyNotes", "latest_rev": 3, "updated_at": "2026-12-29T02:20:00Z" } ] }`

### 2.2 取得最新 Manifest
- `GET /api/vaults/{vault}/manifest`
- `200 OK`：
```json
{
  "vault": "default",
  "rev": 3,
  "updated_at": "2026-12-29T02:20:00Z",
  "files": [
    {
      "path": "Notes/hello.md",
      "hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size": 1234,
      "mtime_ms": 1735438800000,
      "deleted": false,
      "encryption": "none",
      "is_text": true,
      "updated_rev": 3
    }
  ]
}
```
> 尚未建立過任何 commit 的 Vault 會回傳 `rev: 0` 與 `files: []`。

### 2.3 批次查詢缺少的 Blobs
- `POST /api/vaults/{vault}/blobs/missing`
- Request：`{ "hashes": ["<sha256>", ...] }`
- `200 OK`：`{ "missing": ["<sha256>", ...] }`

### 2.4 上傳 / 下載單一 Blob
- `PUT /api/vaults/{vault}/blobs/{hash}`
  - Request Body：原始位元組串流（上限預設 50 MB，可由 `MAX_BLOB_BYTES` 調整）
  - Server 重新計算 SHA-256 校驗；不符回 `400 Bad Request`
  - `200 OK`：`{ "hash": "<sha256>", "size": 1234, "existed": false }`
- `GET /api/vaults/{vault}/blobs/{hash}`
  - `200 OK`：原始位元組串流（`Content-Type: application/octet-stream`、`Cache-Control: public, max-age=31536000, immutable`、`ETag: "<hash>"`）
  - 不存在回 `404 Not Found`

### 2.5 提交新版本（樂觀鎖 Commit）
- `POST /api/vaults/{vault}/commit`
- Request：
```json
{
  "base_rev": 3,
  "device_id": "win-laptop-1",
  "message": "sync 2 files",
  "changes": [
    {
      "path": "Notes/hello.md",
      "op": "upsert",
      "hash": "<sha256>",
      "size": 1250,
      "mtime_ms": 1735438900000,
      "encryption": "none",
      "is_text": true
    },
    {
      "path": "Notes/old.md",
      "op": "delete",
      "mtime_ms": 1735438901000
    }
  ]
}
```
- `200 OK`：`{ "vault": "default", "rev": 4, "created_at": "...", "applied": 2 }`
- `409 Conflict`（當 `base_rev != latest_rev`）：
  `{ "error": "revision conflict", "latest_rev": 4, "base_rev": 3 }`
- `400 Bad Request`：路徑無效、引用的 `hash` 尚未上傳、`changes` 為空等。

### 2.6 歷史快照與單檔歷史查詢（差異備份回溯）
- `GET /api/vaults/{vault}/revisions?limit=50&offset=0`
  - `200 OK`：`{ "vault": "default", "latest_rev": 4, "revisions": [ { "rev": 4, "device_id": "...", "message": "...", "change_count": 2, "created_at": "..." } ] }`
- `GET /api/vaults/{vault}/revisions/{rev}`
  - `200 OK`：回傳特定版本 `rev` 當下的完整非刪除檔案快照（含 `changed_in_rev` 標記）。
- `GET /api/vaults/{vault}/history?path=<url-encoded-path>&limit=50`
  - `200 OK`：回傳單一檔案路徑在所有歷史版本中的變更紀錄（`rev`, `op`, `hash`, `size`, `mtime_ms`, `encryption`, `is_text`, `device_id`, `created_at`），供 Obsidian Plugin 一鍵還原舊版。

## 3. 預設檔案過濾規則（Client 端）

- **永遠排除（安全防呆）**：
  - `.git/**`
  - `.trash/**`
  - `.DS_Store`, `Thumbs.db`, `desktop.ini`
  - `.obsidian/workspace.json`, `.obsidian/workspace-mobile.json`
  - `.obsidian/plugins/self-devices-sync/data.json`（外掛自身本機設定與狀態，動態依 `manifest.id` 排除）
- **預設純文字白名單（當「同步非文字檔」關閉時）**：
  - `.md`, `.markdown`, `.txt`, `.canvas`, `.json`, `.yaml`, `.yml`, `.css`, `.csv`, `.tsv`, `.xml`, `.html`, `.svg`, `.ini`, `.toml`, `.js`, `.ts`, `.py`, `.sh`, `.sql`, `.syncignore`
- **可選開關**：
  - `syncNonTextFiles`（預設 `false`）：開啟後允許圖片/PDF 等二進位檔同步（可設單檔大小上限，預設 20 MB）。
  - `syncObsidianConfig`（預設 `false`）：開啟後同步 `.obsidian/`（仍排除 `workspace*.json` 與本外掛自身狀態檔）。
