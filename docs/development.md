# 開發說明

- **後端**：Python 3.13、FastAPI、SQLAlchemy、Celery、PostgreSQL、Redis
- **前端**：Vue 3、Vite、TypeScript、shadcn-vue、Tailwind CSS v4

## 用 Docker 執行

`compose.dev.yml` 從原始碼 build image。密碼使用環境變數，Redis 沒有密碼；`db` 與 `redis` 開放在 `127.0.0.1`。

```bash
cp .env.example .env   # 設定 CERTSILO_ENCRYPTION_KEY 與 POSTGRES_PASSWORD
docker compose -f compose.dev.yml up -d --build
docker compose -f compose.dev.yml exec certsilo certsilo user create admin
```

Web UI：http://localhost:8080 ，API 文件：http://localhost:8080/docs 。要用其他網址開啟（例如 `http://127.0.0.1:8080`）時，在 `.env` 修改 `CERTSILO_PUBLIC_URL`，否則登入與所有變更都會被拒絕（403）。

## 在本機執行

需要 [uv](https://docs.astral.sh/uv/)、pnpm，以及 `PATH` 中的 `lego`（版本見 `Dockerfile`）。後端使用 `fcntl`，不能直接在 Windows 執行，請用 WSL 或 Docker。

```bash
docker compose -f compose.dev.yml up -d db redis
```

後端，API 與 worker 各開一個終端機，環境變數相同：

```bash
cd backend
uv sync --all-extras
export CERTSILO_ENCRYPTION_KEY=<與 .env 相同>
export CERTSILO_DATABASE_PASSWORD=<.env 的 POSTGRES_PASSWORD>
export CERTSILO_LEGO_PATH=/tmp/certsilo-lego
export CERTSILO_PUBLIC_URL=http://localhost:5173   # 瀏覽器開啟的網址，這裡是 Vite
export CERTSILO_ENABLE_DOCS=true                   # 提供 /docs 與 pnpm gen:api 需要的 /openapi.json

uv run uvicorn certsilo.main:app --reload   # 啟動時自動執行 migration
uv run celery -A certsilo.worker.celery_app worker --loglevel=info --queues=celery,deploy
```

前端，`/api` 會轉送到 `localhost:8000`：

```bash
cd frontend
pnpm install
pnpm dev
```

不使用 Vite 時，可由 FastAPI 提供編譯後的前端，與正式環境相同：

```bash
cd frontend && pnpm build
cd ../backend && CERTSILO_PUBLIC_URL=http://localhost:8000 CERTSILO_STATIC_DIR=../frontend/dist uv run uvicorn certsilo.main:app
```

## 測試

```bash
cd backend
uv run pytest
uv run ruff check .
uv run ruff format --check .

cd ../frontend
pnpm build   # 包含型別檢查
```

鎖、並行請求與 migration 的測試需要 PostgreSQL，未設定 `CERTSILO_TEST_POSTGRES_URL` 時略過。測試會建立臨時資料庫，測完刪除，不影響既有資料庫：

```bash
CERTSILO_TEST_POSTGRES_URL=postgresql+psycopg://certsilo:<密碼>@127.0.0.1:5432/postgres uv run pytest
```

每個 PR 會自動執行以上全部檢查（`.github/workflows/tests.yml`）。

## 發布 image

推送 `v` 開頭的 tag，`.github/workflows/image.yml` 就會 build、實際啟動測試，再發布到 GitHub Container Registry：

```bash
git tag v1.2.3
git push origin v1.2.3
```

| Tag | 發布的 image 版本 |
|---|---|
| `v1.2.3` | `1.2.3`、`1.2`、`latest` |
| `v1.2.3-rc.1` | 只有 `1.2.3-rc.1` |

側邊欄的版本號在 build image 時由 `scripts/version.sh` 決定：

| build 的 commit | 版本號 |
|---|---|
| 有 `v` 開頭的 tag | 該 tag，例如 `v1.0.0` |
| `dev` 或 `main` | 下一個預定版本：最新 tag 是 `v1.0.0-rc.1` 時為 `v1.0.0-rc.2`，是 `v1.0.0` 時為 `v1.0.1-rc.1` |
| 其他分支 | 分支名稱與 commit，例如 `feat/x+1a2b3c4` |

不含未 commit 的修改。可用 `--build-arg CERTSILO_VERSION=...` 指定。

package 第一次發布時是私有的，下載前要 `docker login ghcr.io`。要公開的話，在 GitHub 的 package 設定頁修改。

PR 修改 `Dockerfile`、`compose.yml`、相依套件等檔案時，也會 build 並測試，但不發布。測試腳本可在本機執行（8080 埠不能被佔用）：

```bash
docker build -t certsilo:test .
CERTSILO_IMAGE=certsilo:test bash .github/smoke-test.sh
```

也可以用 [act](https://github.com/nektos/act) 模擬整個測試 job。`-j test` 只執行測試，不會發布：

```bash
act pull_request -W .github/workflows/image.yml -j test
```

## 常見修改

- **後端 API 變更後**：啟動後端（要設定 `CERTSILO_ENABLE_DOCS=true`），在 `frontend` 執行 `pnpm gen:api`，重新產生 TypeScript 型別。
- **資料庫 model 變更後**：在 `backend` 執行 `uv run alembic revision --autogenerate -m "<說明>"`，並檢查產生的檔案。PostgreSQL 測試會比對 model 與 migration。
- **新增介面文字**：`frontend/src/locales/` 的兩個語系檔都要加，缺少或打錯的 key 會在型別檢查時報錯。
- **新增 Secret Manager**：在 `backend/src/certsilo/secrets/providers/` 新增模組，繼承 `ExternalSecretBackend` 並加上 `@register`，再於該目錄的 `__init__.py` import。使用 SDK 時設定 `distribution`（PyPI 套件名），系統總覽才會顯示版本。

## 執行架構

- 單一 image：build 時編譯前端，FastAPI 在 `/` 提供網頁、在 `/api` 提供 API。
- `certsilo.serve` 在一個 container 內執行 API、兩個 Celery worker 與 beat。API 先啟動並執行 migration，可回應後才啟動其他程式。以 SSH 送出憑證的工作使用獨立的 `deploy` 佇列與 worker，主機連不上時不會延誤簽發。任一個結束，整個 container 就結束，由 restart policy 重啟。
- migration 與每張憑證的簽發都以 PostgreSQL advisory lock 避免同時執行。
- 時間一律以 UTC 儲存，API 也回傳 UTC，前端顯示時才轉換。
- lego 的認證只經由環境變數傳入，不放在命令列參數。DNS Provider 只接受 `lego dnshelp` 列出的服務商與變數，API 與 worker 都會檢查。
- API、worker 與 lego 在同一個 container 以同一個使用者（UID 10001）執行，彼此沒有隔離：任一個被入侵，就能讀取加密金鑰與 `/data/lego` 的私鑰。`/data/lego` 的權限是 `0700`，只防止其他使用者讀取，每次啟動時都會重新設定。要拆成不同 container，須先把撤銷與刪除檔案移到 worker，因為目前由 API 直接執行。
- Proton Pass 每次讀取都在臨時目錄開新的 session（login → `item view` → `logout --force` → 刪除目錄），不保留 session。

[架構圖](architecture.html)

## 認證與 session

- Cookie 只放隨機 token（`HttpOnly`、`SameSite=Strict`，正式環境 `Secure`），資料庫只存 SHA-256。
- 密碼以 Argon2id 雜湊，同時最多計算 4 個（每個使用 64 MiB）。登入時驗證密碼不佔用資料庫連線，之後才以 advisory lock 依序計算失敗次數。TOTP 金鑰加密儲存，備用碼只存 SHA-256。
- `/api/*` 都需要登入，例外為 `/api/health`、`/api/auth/login`、`/api/auth/logout`、`/api/auth/passkeys/config`、`/api/auth/passkeys/login/options` 與 `/api/auth/passkeys/login`。`/docs`、`/redoc` 與 `/openapi.json` 只有 API 結構，不需登入，預設關閉（`CERTSILO_ENABLE_DOCS`）。
- `security.py` 對所有回應加上安全標頭與 CSP，並拒絕其他網站（包含同網域的其他子網域）送出的變更請求：`Origin` 必須等於 `CERTSILO_PUBLIC_URL`，未設定時必須與 `Host` 相同。不是瀏覽器的用戶端不送 `Origin`，不受影響。
- Audit log 與變更在同一個 transaction 寫入，`detail` 只記名稱與欄位名。被限制次數擋下的嘗試，每個時段只記錄第一筆。

## 加密設計

```
CERTSILO_ENCRYPTION_KEY（任意字串，至少 16 字元）
  └─ Argon2id（安裝 salt，存在 system_settings.kdf）→ root key，只在記憶體
       └─ HKDF-SHA256（每筆隨機 salt，info="table:id:field"）→ 該筆專屬 Fernet key
```

- 密文格式：`v1:<key_id>:<salt>:<fernet_token>`
- 密文綁定所在的資料列與欄位，搬到別筆無法解密。
- 啟動時以 `system_settings.key_check` 驗證金鑰，不符就拒絕啟動。

## 目錄結構

```
backend/
  src/certsilo/
    api/            FastAPI routers
    lego/           呼叫 lego CLI、DNS Provider 清單
    secrets/        Secret Manager 與資料庫加密儲存
    worker/         Celery app、簽發與續期工作、簽發鎖
    serve.py        container 的啟動程式
    cli.py          certsilo user 指令
    config.py       環境變數與 /run/secrets
    crypto.py       加密
    models.py       資料庫 model
  migrations/       Alembic
  tests/
frontend/src/
  views/            頁面
  components/       元件，ui/ 為 shadcn-vue
  locales/          介面文字（zh-TW、en）
  lib/api.ts        API client，型別由 OpenAPI 產生
```
