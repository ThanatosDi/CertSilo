# CertSilo

SSL/TLS 憑證管理平台。底層使用 [go-acme/lego](https://github.com/go-acme/lego) v5 簽發與續期憑證。

- **後端**：Python 3.13 · FastAPI · SQLAlchemy · Celery（+ Beat）· PostgreSQL · Redis
- **前端**：Vue 3 · Vite · TypeScript · shadcn-vue · Tailwind CSS v4
- **架構圖**：[docs/architecture.html](docs/architecture.html)

## 快速啟動（Docker Compose）

| 檔案 | 用途 |
|---|---|
| `compose.yml` | 正式環境範例：直接使用已發布的 image，不含 build（image 尚未 push，`image:` 目前留空，填入後才能啟動） |
| `compose.dev.yml` | 開發用：從原始碼 build 一次 `certsilo:dev`，`api`、`worker`、`beat` 共用；db / redis 開放在 `127.0.0.1` 給本機後端使用 |

```bash
cp .env.example .env
# 編輯 .env，至少設定 CERTSILO_ENCRYPTION_KEY 與 POSTGRES_PASSWORD

# 開發
docker compose -f compose.dev.yml up -d --build

# 正式環境（先在 compose.yml 填入 image）
docker compose up -d
```

開啟 http://localhost:8080 。API 文件在 http://localhost:8080/docs 。

單一 image（根目錄 `Dockerfile`）：build 時編譯 Vue，FastAPI 在 `/` 提供 SPA、在 `/api` 提供 API，不使用 Nginx。需要 HTTPS 時請在前面自行放 TLS 終止的 proxy（uvicorn 需加 `--proxy-headers --forwarded-allow-ips=<proxy ip>`）。

資料庫 migration 由 `api` 在 FastAPI 啟動時執行（`alembic upgrade head`，Postgres advisory lock 防止多個 worker 同時執行），完成後才開始服務；`worker`、`beat` 等 `api` healthy 才啟動。

> **備份**：資料庫 + `CERTSILO_ENCRYPTION_KEY` 必須一起備份，缺一樣加密資料就無法解開。

## 本機開發

```bash
# 後端（需要 PostgreSQL / Redis：docker compose -f compose.dev.yml up -d db redis）
cd backend
uv sync --all-extras
export CERTSILO_ENCRYPTION_KEY=dev-only-key-change-me
uv run uvicorn certsilo.main:app --reload   # 啟動時自動 alembic upgrade head
uv run celery -A certsilo.worker.celery_app worker --loglevel=info

# 前端（/api 會 proxy 到 localhost:8000）
cd frontend
pnpm install
pnpm dev
pnpm gen:api   # 後端 API 變更後重新產生 TS 型別

# 或不開 Vite：編譯前端後由 FastAPI 直接提供（同正式環境）
cd frontend && pnpm build
cd backend && CERTSILO_STATIC_DIR=../frontend/dist uv run uvicorn certsilo.main:app

# 測試 / lint
cd backend && uv run pytest && uv run ruff check .
cd frontend && pnpm build
```

## 加密設計

```
CERTSILO_ENCRYPTION_KEY（任意字串，≥16 字元，未設定則拒絕啟動）
  └─ Argon2id(安裝 salt，存 DB system_settings.kdf) → root key（只在記憶體）
       └─ HKDF-SHA256(每筆隨機 salt, info="table:id:field") → 該筆專屬 Fernet key
```

- 密文格式：`v1:<key_id>:<salt>:<fernet_token>`
- 密文綁定所在資料列與欄位，搬到別筆無法解密。
- 啟動時以 `system_settings.key_check` 驗證 key；key 不符直接拒絕啟動。

## Secret backends

建立 DNS Provider 時選擇 DNS key 存放位置：

| Backend | 存什麼 | 連線認證（Web UI 設定，加密存 DB） |
|---|---|---|
| Fernet（預設） | 密文存 DB | — |
| Proton Pass | `pass://vault/item/field` | Personal access token（需自行 mount `pass-cli`，見下方） |
| Google Cloud Secret Manager | `projects/p/secrets/s/versions/v` | Service account JSON |
| 1Password | `op://vault/item/field` | Service account token |
| Bitwarden Secrets Manager | secret UUID | Machine account access token |

外部 backend 一律 read-only：key 由使用者自行存入 vault，CertSilo 只存 ref。

Proton Pass 長期可用靠的是 PAT（加密存 DB），不是保留 session：每次讀取都在臨時目錄開一個私有 session（login → `item view` → `logout --force` → 刪除目錄），所以不受 session 2 小時期限影響，也不會在磁碟留下 session / key。PAT 本身有強制期限（`pass-cli pat create --expiration`，最長 `1y`）；`pat renew` 會產生新的 token 字串，需更新到 CertSilo（目前只能透過 API `PATCH /api/secret-managers/{id}`）。

啟用 Proton Pass：image 不內建 `pass-cli`，請自行下載並 mount 進 `api` 與 `worker`：

1. 從 [versions.json](https://proton.me/download/pass-cli/versions.json) 下載與容器架構相符的 **Linux** 版（`x86_64` / `aarch64`），核對 sha256，`chmod +x`
2. 在 `compose.yml`（或 `compose.dev.yml`）的 `api`、`worker` 取消註解 volume，例如 `/opt/pass-cli/pass-cli:/usr/local/bin/pass-cli:ro`
3. 若容器內路徑不是 `/usr/local/bin/pass-cli`，在 `.env` 設定 `CERTSILO_PROTON_PASS_BIN`（必須是絕對路徑）

未 mount 時 Web UI 會將 Proton Pass 標示為「未安裝」。

新增 provider：在 `backend/src/certsilo/secrets/providers/` 新增模組，繼承 `ExternalSecretBackend`、加上 `@register`，並在該資料夾的 `__init__.py` import。

## 目錄結構

```
backend/
  src/certsilo/
    api/            FastAPI routers
    secrets/        base.py · registry.py · fernet.py · resolver.py
      providers/    proton_pass · gcp_secret_manager · onepassword · bitwarden
    lego/runner.py  lego v5 CLI 呼叫（secrets 只走 env，不走 argv）
    worker/         Celery app + tasks（簽發 / 續期 / 每日掃描）
    crypto.py       Argon2id + HKDF + Fernet
    bootstrap.py    啟動時導出 root key 並驗證
    spa.py          提供編譯後的 Vue SPA（CERTSILO_STATIC_DIR，未知路徑回 index.html）
    models.py       SQLAlchemy models
  migrations/       Alembic
  tests/
frontend/
  src/views/        憑證 · DNS Providers · Secret Managers
  src/lib/api.ts    openapi-fetch client（型別由後端 OpenAPI 產生）
```

## TODO

見 [TODO.md](TODO.md)。
