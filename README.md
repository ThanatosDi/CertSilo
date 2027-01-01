# CertSilo

自架的 SSL/TLS 憑證管理平台。在 Web UI 簽發憑證，到期前自動續期。底層使用 [go-acme/lego](https://github.com/go-acme/lego)，以 DNS-01 驗證網域，支援萬用字元憑證。

- 支援 lego 的大部分 DNS 服務商
- DNS 認證可加密存在資料庫，或從 Proton Pass、1Password、Bitwarden、Google Cloud Secret Manager 讀取
- 其他主機可自動下載憑證並重新載入服務，CertSilo 不需要主機的登入權限
- 簽發結果通知（Discord、Slack、Telegram、Email 等）
- 兩步驟驗證、Passkey、Audit log

## 部署

需要 Docker Compose 2.21 以上。

**1. 準備 image**

`compose.yml` 預設使用 `ghcr.io/thanatosdi/certsilo:latest`（amd64 與 arm64）。image 是私有的，要先用有 `read:packages` 權限的 GitHub token 登入：

```bash
docker login ghcr.io
```

也可以自行 build，再於下一步的 `.env` 加上 `CERTSILO_IMAGE=certsilo:local`。第一個版本發布前只能用這個方式：

```bash
docker build -t certsilo:local .
```

**2. 設定 `.env`**

```bash
cp .env.example .env
chmod 600 .env
```

| 變數 | 說明 |
|---|---|
| `CERTSILO_ENCRYPTION_KEY` | 必填，至少 16 字元。**設定後不能更換**，遺失就無法解開已儲存的認證 |
| `POSTGRES_PASSWORD` | 必填，資料庫密碼 |
| `REDIS_PASSWORD` | 必填，Redis 密碼 |
| `CERTSILO_IMAGE` | 正式環境建議固定版本，例如 `ghcr.io/thanatosdi/certsilo:1.0.0`。啟動時會自動升級資料庫，更換版本前請先備份 |
| `CERTSILO_PUBLIC_URL` | 使用者開啟 Web UI 的網址，例如 `https://certsilo.example.com`。使用 Passkey 時必填。設定後只能從這個網址登入與操作 |

值含有 `$`、`#`、空格或引號時，用單引號包住。其他選項見 `.env.example`。

**3. 啟動並建立帳號**

```bash
docker compose up -d
docker compose exec certsilo certsilo user create admin
```

**4. 設定 HTTPS**

服務只開放在 `127.0.0.1:8080`，請在前面放 HTTPS 反向 proxy。登入 cookie 只能經由 HTTPS 傳送。

還要在 `.env` 設定 proxy 的 IP，否則所有使用者都會被當成同一個 IP，登入次數限制會互相影響：

```bash
CERTSILO_FORWARDED_ALLOW_IPS=<proxy IP>
```

- proxy 直接在同一台主機執行：`<proxy IP>` 填該 Docker network 的 gateway IP，不是 `127.0.0.1`。查詢方式見[反向 proxy](docs/guide.md#反向-proxy)。
- proxy 是 container：加入同一個 network，連到 `certsilo:8000`，並填該 container 的 IP。
- proxy 在其他主機：把 `ports` 的 `127.0.0.1` 改成內網 IP。
- proxy 要保留原本的 `Host`（nginx：`proxy_set_header Host $host;`），或設定 `CERTSILO_PUBLIC_URL`，否則無法登入。

## 開始使用

1. **ACME 帳號**：新增一個帳號。
2. **DNS Providers**：新增 DNS 服務商與認證。
3. **憑證**：新增憑證，先按「測試簽發」確認設定，再按「正式簽發」。
4. **系統設定 → 通知**：新增通知管道（選用）。

憑證與私鑰存在 `lego-data` volume（container 內的 `/data/lego`）。其他主機可以用自己的 Token 定時下載憑證並重新載入服務；連不到 CertSilo 的主機則由 CertSilo 以 SSH 送出，見[部署憑證到主機](docs/deploy.md)。

## 備份

以下兩項要一起備份，缺一項就無法解開加密資料：

- 資料庫：`docker compose exec -T db pg_dump -U certsilo certsilo > backup.sql`
- `.env` 中的 `CERTSILO_ENCRYPTION_KEY`

憑證檔案在 `lego-data` volume，也建議備份。

## 更多文件

- [使用與管理說明](docs/guide.md)：帳號安全、更換密碼、憑證操作、通知、Secret Manager（含啟用 Proton Pass）
- [部署憑證到主機](docs/deploy.md)：主機自行下載或以 SSH 送出、主機端腳本、nginx 與 Docker 範例
- [開發說明](docs/development.md)：本機環境、測試、程式結構、加密設計
- [架構圖](docs/architecture.html)
- [TODO](TODO.md)
