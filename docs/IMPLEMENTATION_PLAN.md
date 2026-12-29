# Obsidian 跨裝置差異同步系統 — 線性實作計畫（已定案）

> **目前進度基準**：本機容器骨架（Go Server + Tailscale Sidecar + Let's Encrypt HTTPS）已建置完成，且電腦與手機端皆已透過 Tailscale HTTPS 驗證連線成功。

## 已定案設計決策

1. **端對端加密（E2EE）**：v1 採用 **Tailscale WireGuard 傳輸加密 + Bearer Token**，並在 API / Metadata 預留 `encryption` 欄位（`none` / `aes-256-gcm`）與 Plugin 端 `BlobCodec` 介面，日後可無痛切換 E2EE。
2. **檔案過濾與 `.obsidian/`**：預設**忽略 `.obsidian/`** 且**僅同步純文字檔**（如 `.md`, `.canvas`, `.txt`, `.json`, `.yaml`, `.css`, `.csv` 等），底層仍統一使用二進位 `ArrayBuffer` 傳輸，設定頁提供獨立開關讓使用者選擇是否同步「非文字檔（圖片/PDF 等）」與「`.obsidian/`（自動排除 `workspace*.json`）」。
3. **版控與差異備份（混合方案）**：
   - **主同步引擎**：`SQLite (WAL) + CAS 去重壓縮儲存`，負責高速差異同步、樂觀鎖防覆蓋、精準衝突偵測與全檔案（含未來非文字大檔）快照還原。
   - **獨立 Git Mirror 模組（Step 1.5）**：Server 端在每次 `commit` 成功後，由解耦的 `internal/gitmirror` 模組自動將**純文字變動**鏡像寫入 `/data/git-mirror/<vault>` 並執行 `git commit`（並預留可選遠端 `git push`），提供完整行級 `git diff` 與異地備份能力，且不阻塞主同步。

---

## 一、步驟關聯性與獨立性總覽

```mermaid
flowchart TD
    P0["Phase 0: 規格與 API 契約定案"]

    subgraph Server["Phase 1: Go Sync Server (可獨立開發與測試)"]
        direction TB
        S1A["1.1a Blob Store (CAS 壓縮儲存)"]
        S1B["1.1b Meta Store (SQLite WAL 差異快照)"]
        S1C["1.2 Sync Service (交易組裝與樂觀鎖)"]
        S1D["1.3 HTTP API 與防護中介層"]
        S1E["1.5 Git Mirror (獨立純文字版控模組)"]
        S1F["1.6 Docker 容器整合冒煙測試"]
        S1A --> S1C
        S1B --> S1C
        S1C --> S1D
        S1C --> S1E
        S1D --> S1F
        S1E --> S1F
    end

    subgraph Client["Phase 2: Obsidian Plugin (核心演算法獨立於 UI)"]
        direction TB
        C1["2.1 TypeScript + esbuild 骨架"]
        C2["2.2 三方同步引擎 + SyncFilter + BlobCodec (純函式 + 單測)"]
        C3["2.3 HTTP Client (requestUrl + 併發控制)"]
        C4["2.4 Vault 適配層 (狀態快取 + 防迴圈鎖)"]
        C5["2.5 設定頁、狀態列與歷史還原 UI"]
        C1 --> C2
        C1 --> C3
        C2 --> C4
        C3 --> C4
        C4 --> C5
    end

    P3["Phase 3: 跨裝置端到端實測 (Win + 手機)"]
    P4["Phase 4: 上雲部署至 Oracle Cloud Free Tier"]

    P0 --> S1A
    P0 --> S1B
    P0 --> C1
    S1F --> P3
    C5 --> P3
    P3 --> P4
```

---

## 二、線性執行步驟

### Phase 0：規格與契約定案（`docs/SYNC_PROTOCOL.md`）
- 鎖定多 Vault REST API 契約（`manifest`、`blobs/missing`、`PUT/GET blobs`、`commit`、`revisions`、`history`）、錯誤碼（`400`/`401`/`404`/`409`）、`encryption` 預留欄位與衝突命名規則。

### Phase 1：Go Sync Server 實作與獨立驗證
- **Step 1.1a (`server/internal/blobstore`)**：CAS 磁碟儲存（gzip 壓縮、SHA-256 校驗、Atomic Write），附單元測試。
- **Step 1.1b (`server/internal/metastore`)**：純 Go SQLite（`modernc.org/sqlite`、WAL、差異變更表 `revision_changes` + 最新視圖 `current_files` + 任意版本快照重建 + 單檔歷史查詢），附單元測試。
- **Step 1.2 (`server/internal/syncsvc`)**：組裝 `blobstore` + `metastore`，驗證所有引用的 hash 存在才原子 commit；提供可掛載的 post-commit hook 介面。
- **Step 1.3 (`server/internal/api`)**：完整 HTTP 路由、單檔大小上限、Bearer Token 驗證、存取日誌。
- **Step 1.5 (`server/internal/gitmirror`)**：實作獨立純文字 Git Mirror 模組（於容器映像檔內建 `git`，將每次 commit 的純文字檔差異寫入 `/data/git-mirror/<vault>` 並自動 `git commit`，支援選配 `GIT_REMOTE_URL` 自動 push；任何 Git 異常只記警告不影響主同步）。
- **Step 1.6 (Gate 1)**：執行 `go test ./...` + 重建 Docker 容器 + 端到端多裝置模擬冒煙測試（含 `409` 衝突、歷史還原與 `git log` 驗證）。

### Phase 2：Obsidian Plugin 核心與全平台實作
- **Step 2.1 (`plugin/`)**：TypeScript + `esbuild` + `vitest` 專案骨架（`isDesktopOnly: false`）。
- **Step 2.2 (`plugin/src/core/`)**：純邏輯三方同步決策引擎（`planner.ts`）、檔案過濾器（`filter.ts`，預設僅純文字 + 排除 `.obsidian/` + 可切換非文字檔與 `.obsidian/`）、預留 E2EE 的 `BlobCodec`（`codec.ts`），附完整 Vitest 單元測試。
- **Step 2.3 (`plugin/src/core/client.ts`)**：基於 Obsidian `requestUrl()` 的 API Client（支援二進位、併發池限制、自動重試）。
- **Step 2.4 (`plugin/src/obsidian/`)**：Vault 適配層、本地狀態與雜湊快取、防無限迴圈 Sync Lock、Debounce 自動同步與背景輪詢。
- **Step 2.5 (`plugin/src/ui/`)**：設定頁（Server URL、Token、Vault ID、純文字/非文字/點檔開關、自訂忽略清單、測試連線）、狀態列、指令面板與「單檔歷史版本還原」Modal。
- **Gate 2**：`npm test` 全綠 + `npm run build` 產出零 Node 相依的跨平台外掛套件。

### Phase 3：跨裝置本機端到端實測（Windows + 手機）
- 建立隔離測試 Vault，實測桌機與手機透過 Tailscale HTTPS 雙向同步、離線衝突副本保留、歷史版本還原、Git Mirror 行級 `git diff` 檢視與容器重啟持久性。

### Phase 4：上雲部署至 Oracle Cloud Free Tier
- 建置 OCI Ubuntu 24.04 Minimal（ARM64 `A1.Flex`）+ 獨立 Block Volume + `docker-compose.prod.yml` + 備份排程 + 全裝置切換正式上線。
