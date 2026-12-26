# CertSilo

SSL/TLS 憑證管理平台。底層使用 [go-acme/lego](https://github.com/go-acme/lego) v5 簽發與續期憑證。

- **後端**：Python 3.13 · FastAPI · SQLAlchemy · Celery（+ Beat）· PostgreSQL · Redis
- **前端**：Vue 3 · Vite · TypeScript · shadcn-vue · Tailwind CSS v4
- **架構圖**：[docs/architecture.html](docs/architecture.html)

## 快速啟動（Docker Compose）

| 檔案 | 用途 |
|---|---|
| `compose.yml` | 正式環境範例：直接使用已發布的 image，不含 build（image 尚未 push，`image:` 目前留空，填入後才能啟動） |
| `compose.dev.yml` | 開發用：從原始碼 build `certsilo:dev`；db / redis 開放在 `127.0.0.1` 給本機後端使用 |

```bash
cp .env.example .env
# 編輯 .env，至少設定 CERTSILO_ENCRYPTION_KEY 與 POSTGRES_PASSWORD；正式環境還要 REDIS_PASSWORD

# 開發
docker compose -f compose.dev.yml up -d --build

# 正式環境（先在 compose.yml 填入 image）
docker compose up -d
```

開啟 http://localhost:8080 。API 文件在 http://localhost:8080/docs 。

第一次啟動後建立登入帳號（密碼至少 12 字元，從提示輸入，不會出現在 shell history）：

```bash
docker compose exec certsilo certsilo user create admin
# 其他指令：certsilo user set-password | disable-2fa | delete-passkeys | disable | enable | list
```

單一 image（根目錄 `Dockerfile`）：build 時編譯 Vue，FastAPI 在 `/` 提供 SPA、在 `/api` 提供 API，不使用 Nginx。需要 HTTPS 時請在前面自行放 TLS 終止的 proxy，並在 `certsilo` service 加 `command: ["python", "-m", "certsilo.serve", "--proxy-headers", "--forwarded-allow-ips=<proxy ip>"]`（`certsilo.serve` 會把參數轉給 uvicorn）。`compose.yml` 的 8080 只綁定 `127.0.0.1`，供同一台主機上的 proxy 使用；proxy 若是 container，請加入同一個 network 並連到 `certsilo:8000`；若在其他主機，請改綁內網 IP。

共三個 container：`db`、`redis`、`certsilo`。`certsilo` 由 `certsilo.serve` 同時執行 API、Celery worker 與 beat；任一個 process 結束，整個 container 就會結束並由 restart policy 重啟。同時簽發數量由 `CERTSILO_WORKER_CONCURRENCY` 控制（預設 2）；同一張憑證同時只會有一個簽發工作，重複的會略過。不要 scale `certsilo`，否則每個副本都會執行 beat、重複排入續期。

資料庫 migration 由 API 在 FastAPI 啟動時執行（`alembic upgrade head`，Postgres advisory lock 防止多個 worker 同時執行），完成後才開始服務；worker 與 beat 等 API 可回應後才啟動。

PostgreSQL 資料存在 host 目錄 `./data/postgres`（bind mount，可用 `.env` 的 `CERTSILO_PG_DATA_DIR` 改位置），`docker compose down -v` 不會刪除它。`POSTGRES_PASSWORD` 只在第一次初始化時生效：之後改密碼要在資料庫內 `ALTER USER`，或刪除該目錄重新初始化（資料會全部消失）。

> **備份**：資料庫 + `CERTSILO_ENCRYPTION_KEY` 必須一起備份，缺一樣加密資料就無法解開。建議用 `docker compose exec db pg_dump -U certsilo certsilo > backup.sql`；直接複製 `data/postgres` 需先停止 `db`。

### 正式環境的密碼與加密金鑰

`compose.yml` 把 `.env` 的 `CERTSILO_ENCRYPTION_KEY`、`POSTGRES_PASSWORD`、`REDIS_PASSWORD` 以檔案放進 container 的 `/run/secrets`（需要 Docker Compose 2.21 以上），不會出現在 `docker inspect`。`.env` 仍是明文，請限制讀取權限（`chmod 600 .env`）。能使用 Docker 的人仍可進入 container 讀取這些檔案。

- 值含有 `$`、`#`、空格或引號時，在 `.env` 用單引號包住整個值。值的開頭與結尾不能是空白。
- 更換 `REDIS_PASSWORD`：修改 `.env` 後執行 `docker compose up -d --force-recreate`；只執行 `up -d` 會繼續使用舊值。
- 更換 `POSTGRES_PASSWORD`：先執行 `docker compose exec db psql -U certsilo -c '\password'` 修改資料庫內的密碼，再依上一項修改 `.env` 並重建。只改 `.env` 會連不上資料庫。
- `CERTSILO_ENCRYPTION_KEY` 不能更換，否則已儲存的認證都無法解開。

從使用環境變數的舊版 `compose.yml` 升級：

1. 備份資料庫與 `.env`。
2. 在 `.env` 加上 `REDIS_PASSWORD`，其他值不要改。
3. 換成新的 `compose.yml` 與新版 image，再執行 `docker compose up -d`。舊版 image 不會讀取 `/run/secrets`。

不使用 Compose 時，`certsilo` 也可以讀取 `/run/secrets/certsilo_<設定名稱>`，例如 `certsilo_encryption_key`、`certsilo_database_password`、`certsilo_redis_password`；後兩者會填入 `CERTSILO_DATABASE_URL` 與 `CERTSILO_REDIS_URL`。同名的環境變數優先，即使是空字串。

`compose.dev.yml` 維持使用環境變數，Redis 沒有密碼，只開放在 `127.0.0.1`。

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

# 含 PostgreSQL 的測試（鎖、並行請求、migration）：建立臨時資料庫，測完刪除，不影響既有資料庫
cd backend && CERTSILO_TEST_POSTGRES_URL=postgresql+psycopg://certsilo:<密碼>@127.0.0.1:5432/postgres uv run pytest
```

未設定 `CERTSILO_TEST_POSTGRES_URL` 時略過 PostgreSQL 的測試。每個 PR 會自動執行以上全部檢查（`.github/workflows/tests.yml`）。

## 登入與 Audit log

- **登入**：Session cookie（`HttpOnly`、`SameSite=Strict`，正式環境 `Secure`）。Cookie 只放隨機 token，DB 只存其 SHA-256；登出即刪除伺服器端 session。閒置 `CERTSILO_SESSION_TTL_HOURS`（預設 12）小時後失效，每次請求自動延長；但登入滿一定天數後一律失效，須重新登入。天數在「系統設定 → 一般」設定（1–30，預設 7），修改後也套用到已登入的 session。
- **帳號**：只能用 CLI 建立（`certsilo user ...`），目前所有帳號權限相同。密碼以 Argon2id 雜湊。變更密碼會登出該帳號的其他 session；CLI 重設密碼或停用帳號會登出全部 session。
- **兩步驟驗證**：選用，每個使用者在側邊欄「帳號」頁面（`/account`，也可變更密碼）為自己設定。使用 TOTP（PyOTP；6 位數、30 秒），支援一般驗證器 App。QR code 在瀏覽器內產生。啟用後會登出該帳號的其他 session，並顯示 10 組備用碼，每組只能用一次。
  - 金鑰以 `CERTSILO_ENCRYPTION_KEY` 加密存在 DB；備用碼只存 SHA-256。每個驗證碼只接受一次，容許前後 30 秒的時間誤差，伺服器時間必須正確。
  - 停用或重新產生備用碼，需再次輸入密碼與驗證碼（或備用碼）。
  - 手機與備用碼都遺失時，由管理員執行 `certsilo user disable-2fa <username>`，會同時登出該帳號的全部 session。只設定到一半、尚未啟用的帳號，則只清除未完成的設定，不會登出。
  - 密碼正確但驗證碼錯誤 5 次，該帳號 15 分鐘內不能再用驗證碼或備用碼登入，不分 IP；期間內登入成功不會重置次數。
  - 不是本人輸錯卻達到上限，表示密碼已外洩：由管理員執行 `certsilo user set-password <username>` 更換密碼，不必停用兩步驟驗證。先前的錯誤紀錄滿 15 分鐘後即可登入。
  - 啟用、停用、重新產生備用碼，以及新增、刪除 Passkey 時輸錯密碼或驗證碼，次數合併計算，同一帳號 15 分鐘內限 5 次，不分 IP。
- **登入節流**：15 分鐘內，同一 IP 對同一帳號失敗 5 次，或同一 IP 累計失敗 20 次，即暫時拒絕（HTTP 429）。被拒絕的嘗試不計入次數，每個時段只記錄第一筆。變更密碼時輸錯目前密碼，同一 IP 對同一帳號也限制 5 次。反向 proxy 後方需讓 uvicorn 加 `--proxy-headers --forwarded-allow-ips=<proxy ip>`，否則所有人都會被當成 proxy 的 IP。
- **保護範圍**：`/api/*` 全部需要登入，例外為 `/api/health`、`/api/auth/login`、`/api/auth/logout`，以及 Passkey 登入用的 `/api/auth/passkeys/config`、`/api/auth/passkeys/login/options`、`/api/auth/passkeys/login`。`/docs`、`/openapi.json` 只有 API 結構，不需登入。
- **Passkey**：選用，每個使用者在「帳號」頁面新增。登入頁按「使用 Passkey 登入」，不必輸入帳號與密碼。密碼登入仍可使用。
  - 需設定 `CERTSILO_PUBLIC_URL`（使用者開啟 Web UI 的網址，例如 `https://certsilo.example.com`）。必須是 HTTPS 與網域名稱；只有 `localhost` 可用 HTTP，IP 位址不能使用。未設定時不提供 Passkey。
  - Passkey 綁定該網域名稱：更換網域後，所有使用者都要重新新增。從其他網址開啟時，登入頁不顯示按鈕。
  - 驗證器必須確認使用者（指紋、臉部、PIN），因此用 Passkey 登入不再要求兩步驟驗證碼。新增與刪除都要輸入目前密碼；已啟用兩步驟驗證時還要輸入驗證碼。
  - 變更密碼不會移除 Passkey。懷疑帳號遭他人使用時，除了更換密碼，也要執行 `certsilo user delete-passkeys <username>`，會同時登出該帳號的全部 session。裝置遺失時，由本人在帳號頁面刪除該 Passkey，會同時登出其他裝置上的 session。
- **Audit log**：登入 / 登出 / 變更密碼、兩步驟驗證與 Passkey 的設定、ACME account / DNS Provider / Secret Manager / 憑證的變更、worker 的簽發與續期結果、CLI 的使用者操作。紀錄與變更在同一個 transaction 寫入；`detail` 只記名稱與欄位名，不記任何密鑰或密碼。Web UI：系統設定 → Audit log（`/settings/audit-logs`）。超過 `CERTSILO_AUDIT_RETENTION_DAYS`（預設 180，`0` 為永久保留）天的紀錄每天自動刪除。

## 測試簽發、編輯、撤銷與刪除

- **測試簽發（dry run）**：用 Let's Encrypt staging 跑完整 DNS-01 流程，產生的憑證直接丟棄，不影響現有憑證。不論憑證使用哪個 CA 都用 Let's Encrypt staging，所以驗證的是網域與 DNS 認證，不含該 CA 的帳號 / EAB。以「建立並測試簽發」建立的憑證狀態為「未簽發」，不會被每日掃描簽發，需手動按「正式簽發」。
- **編輯憑證**：可改網域、金鑰類型、ACME 帳號與 DNS Provider，名稱不能改。
  - 改網域、金鑰類型或 ACME 帳號：儲存後立即重新簽發（「未簽發」的憑證除外），會計入 CA 的簽發次數限制。簽發成功前保留現有憑證；失敗時狀態為「失敗」，每日掃描會重試。舊憑證不會向 CA 撤銷。
  - 改 ACME 帳號：檔案位於 `<lego 目錄>/<ACME 帳號 ID>/certificates/`，所以簽發成功後路徑會改變，舊路徑的憑證與私鑰會刪除。在那之前無法刪除原本的 ACME 帳號。
  - 只改 DNS Provider：不重新簽發，下次簽發或續期時才使用。
  - 簽發或測試簽發進行中時拒絕編輯。
- **撤銷憑證**：向 CA 撤銷目前的憑證，並刪除磁碟上的憑證與私鑰，狀態變為「已撤銷」並停止自動續期。按「重新簽發」可取得新憑證與新私鑰。CA 拒絕或無法連線時不做任何變更。
  - 只能撤銷 CertSilo 目前保存的那一張。續期或重新簽發後，先前的憑證檔已被覆蓋，無法再從這裡撤銷。
  - 簽發進行中時拒絕撤銷。
- **刪除 DNS Provider**：使用它的憑證會保留，但無法再續期，每日掃描也會跳過；編輯憑證改選其他 provider 即可恢復。
- **刪除憑證**：同時刪除磁碟上的憑證與私鑰，不會向 CA 撤銷，刪除後也無法再撤銷。簽發進行中時拒絕刪除。

## 一般設定

系統設定 → 一般（`/settings/general`）。套用到整個系統，所有使用者共用，存在 DB。

- **語言**：繁體中文或英文，用於介面與通知。伺服器與 lego 的錯誤訊息維持英文。登入前無法讀取設定，登入頁使用這個瀏覽器上次的語言。
- **時區**：時間一律以 UTC 儲存，API 也回傳 UTC，前端顯示時才轉換。未設定時跟隨瀏覽器，通知中的日期則使用 UTC。每日掃描時間 `CERTSILO_RENEW_SCAN_HOUR` 不受影響，固定為 UTC。
- **時間格式**：介面使用 12 小時制（預設）或 24 小時制。通知只含日期，不受影響。

新增介面文字時，`frontend/src/locales/` 的兩個語系檔都要加；缺少或打錯的 key 會在型別檢查時報錯。

## 通知

系統設定 → 通知（`/settings/notifications`）。使用 [Apprise](https://github.com/caronc/apprise) 發送，每個管道填一個 [Apprise URL](https://github.com/caronc/apprise/wiki)（Discord、Slack、Telegram、Email、ntfy、Webhook 等）。

- **事件**：簽發 / 續期失敗、簽發 / 續期成功（實際取得新憑證時才發送）。測試簽發不會通知。失敗的憑證每日掃描會重試，持續失敗時每天通知一次。
- **內容**：憑證名稱、網域、到期日，失敗時加上錯誤原因，會送到你設定的服務。
- **保存**：URL 含認證，加密後存 DB，不會再顯示，也不寫入 log 或 audit log。
- **發送失敗**：最多重試 3 次，結果顯示在「最近發送」，不影響簽發。簽發完成後、通知排入佇列前 worker 若中斷，該次通知不會補發。服務已收到但回應逾時的話，重試會造成重複通知。一個 URL 有多個收件目標時（例如多個 Email 收件人），部分失敗也會整個重試，已收到的目標會再收到一次；要避免就把目標分成不同管道。
- **限制**：不能引用 server 上的檔案（例如 `?template=/path`），避免內容外流；不支援 `syslog://`。
- **內網位址**：允許使用，自架的 ntfy、Gotify 等服務才能設定。因此登入的使用者可讓 server 對內網發出請求。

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

新增 DNS Provider 時會讀取一次每個 ref，確認可用；編輯時只讀取有變更的 ref。

DNS Provider 只接受 `lego dnshelp` 列出的 provider 與環境變數；不支援 `exec`、`manual` 與 `*_FILE` 變數（API 與 worker 都會檢查）。使用 Fernet 時，變更 endpoint、region 等可能改變連線目標的欄位，需重新輸入其他已儲存的認證。

外部 backend 一律 read-only：key 由使用者自行存入 vault，CertSilo 只存 ref。

Proton Pass 長期可用靠的是 PAT（加密存 DB），不是保留 session：每次讀取都在臨時目錄開一個私有 session（login → `item view` → `logout --force` → 刪除目錄），所以不受 session 2 小時期限影響，也不會在磁碟留下 session / key。PAT 本身有強制期限（`pass-cli pat create --expiration`，最長 `1y`）；`pat renew` 會產生新的 token 字串，需更新到 CertSilo（系統設定 → Secret Managers → 編輯，儲存前可先測試連線）。

啟用 Proton Pass：image 不內建 `pass-cli`，請自行下載並 mount 進 `certsilo` container：

1. 從 [versions.json](https://proton.me/download/pass-cli/versions.json) 下載與容器架構相符的 **Linux** 版（`x86_64` / `aarch64`），核對 sha256，`chmod +x`
2. 在 `compose.yml`（或 `compose.dev.yml`）的 `certsilo` 取消註解 volume，例如 `/opt/pass-cli/pass-cli:/usr/local/bin/pass-cli:ro`
3. 若容器內路徑不是 `/usr/local/bin/pass-cli`，在 `.env` 設定 `CERTSILO_PROTON_PASS_BIN`（必須是絕對路徑）

未 mount 時 Web UI 會將 Proton Pass 標示為「未安裝」。

Proton Pass 登入時連不上 Proton（逾時、DNS 失敗等）會自動重試，最多 2 次；PAT 無效等其他錯誤不重試。

錯誤訊息顯示「see the container log」時（Proton Pass 登入失敗、Google Cloud 拒絕存取等），詳細原因在 `certsilo` container 的 log，連線認證已遮蔽。

新增 provider：在 `backend/src/certsilo/secrets/providers/` 新增模組，繼承 `ExternalSecretBackend`、加上 `@register`，使用 SDK 時設定 `distribution`（PyPI 套件名，系統總覽會顯示版本），並在該資料夾的 `__init__.py` import。

## 目錄結構

```
backend/
  src/certsilo/
    api/            FastAPI routers
    secrets/        base.py · registry.py · fernet.py · resolver.py
      providers/    proton_pass · gcp_secret_manager · onepassword · bitwarden
    lego/runner.py  lego v5 CLI 呼叫（secrets 只走 env，不走 argv）
    lego/providers.py  由 `lego dnshelp` 取得支援的 DNS provider 清單
    serve.py        單一 container 的啟動程式（API + worker + beat）
    worker/         Celery app + tasks（簽發 / 續期 / 每日掃描）
    notifications.py  以 Apprise 發送通知
    general_settings.py  一般設定（語言、時區、時間格式）
    crypto.py       Argon2id + HKDF + Fernet
    bootstrap.py    啟動時導出 root key 並驗證
    spa.py          提供編譯後的 Vue SPA（CERTSILO_STATIC_DIR，未知路徑回 index.html）
    models.py       SQLAlchemy models
  migrations/       Alembic
  tests/
frontend/
  src/views/        憑證 · DNS Providers · ACME 帳號 · 系統設定（一般 · Secret Managers · 通知 · Audit log · 系統總覽）
  src/locales/      介面文字（zh-TW · en）
  src/lib/api.ts    openapi-fetch client（型別由後端 OpenAPI 產生）
```

## TODO

見 [TODO.md](TODO.md)。
