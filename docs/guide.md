# 使用與管理說明

部署步驟見 [README](../README.md)。

- [帳號與登入](#帳號與登入)
- [憑證](#憑證)
- [部署憑證到主機](deploy.md)
- [DNS Provider 與 Secret Manager](#dns-provider-與-secret-manager)
- [通知](#通知)
- [內網服務](#內網服務)
- [一般設定](#一般設定)
- [Audit log](#audit-log)
- [密碼與加密金鑰](#密碼與加密金鑰)
- [反向 proxy](#反向-proxy)
- [資料庫與 container](#資料庫與-container)

## 帳號與登入

### 管理帳號

第一個帳號用 CLI 建立，之後管理員可在「系統設定 → 使用者」管理其他帳號。密碼至少 12 字元。

| 角色 | 可以做什麼 |
|---|---|
| 管理員 `admin` | 全部功能，包含使用者、DNS Provider、Secret Manager、部署、通知、一般設定與 Audit log |
| 操作員 `operator` | 簽發、續期、編輯、撤銷與刪除憑證；管理 ACME 帳號（自訂 CA 網址除外）。DNS Provider 與系統總覽只能檢視 |
| 檢視者 `viewer` | 只能檢視憑證、ACME 帳號、DNS Provider 與系統總覽 |

- 所有角色都能在「帳號」頁面管理自己的密碼、兩步驟驗證與 Passkey。
- 變更角色立即生效，不必重新登入。
- 在 Web UI 管理使用者時，每項變更都要輸入管理員自己的密碼；已啟用兩步驟驗證時還要輸入驗證碼。
- 管理員不能在使用者頁面變更自己的帳號，所以至少會留下一個管理員。
- 只有管理員能修改 DNS Provider，因為設定內容可以決定要執行的程式，或把密鑰送到指定的網址。

無法登入 Web UI 時使用 CLI，密碼從提示輸入：

```bash
docker compose exec certsilo certsilo user <指令> <帳號>
```

| 指令 | 用途 |
|---|---|
| `create` | 建立帳號。角色用 `--role` 指定，預設是 `admin` |
| `set-role` | 變更角色，例如 `set-role alice viewer`。CLI 不檢查是否還有其他管理員 |
| `set-password` | 重設密碼，並登出該帳號的全部 session |
| `disable-2fa` | 關閉兩步驟驗證，並登出全部 session。只設定到一半的帳號，只清除未完成的設定，不會登出 |
| `delete-passkeys` | 刪除全部 Passkey，並登出全部 session |
| `disable` / `enable` | 停用（並登出）/ 重新啟用帳號 |
| `list` | 列出帳號，不需要 `<帳號>` |

### 遇到問題時

| 情況 | 處理方式 |
|---|---|
| 忘記密碼 | 由管理員在「使用者」頁面重設，或 `set-password` |
| 手機與備用碼都遺失 | `disable-2fa` |
| 裝有 Passkey 的裝置遺失 | 本人在「帳號」頁面刪除該 Passkey，其他裝置上的登入會一起登出 |
| 懷疑帳號遭他人使用 | `set-password`，再執行 `delete-passkeys`；變更密碼不會移除 Passkey |
| 不是本人輸錯，驗證碼卻達到錯誤上限 | 表示密碼已外洩，執行 `set-password`。不必關閉兩步驟驗證 |

### 登入期限

- 閒置 12 小時後登出（`CERTSILO_SESSION_TTL_HOURS`），使用時自動延長。
- 登入滿 7 天後一律登出。天數在「系統設定 → 一般」設定（1–30），修改後也套用到已登入的 session。
- 變更密碼會登出該帳號的其他 session。

### 兩步驟驗證

選用，每個使用者在「帳號」頁面自行設定，支援一般驗證器 App。

- 啟用後會登出其他 session，並顯示 10 組備用碼，每組只能用一次。
- 每個驗證碼只接受一次，容許前後 30 秒的誤差，所以伺服器時間必須正確。
- 變更密碼、停用或重新產生備用碼，要再次輸入密碼與驗證碼（或備用碼）。
- 輸入正確密碼但還沒輸入驗證碼時，Audit log 會記錄「密碼正確，等待驗證碼」（同一帳號與 IP 每 5 分鐘一筆）。之後沒有登入成功，而且不是本人操作時，表示密碼已外洩。

### Passkey

選用，每個使用者在「帳號」頁面新增。登入時不必輸入帳號、密碼與驗證碼；密碼登入仍可使用。

- 必須設定 `CERTSILO_PUBLIC_URL`，並使用 HTTPS 與網域名稱。只有 `localhost` 可用 HTTP，IP 位址不能使用。
- Passkey 綁定網域名稱：更換網域後，所有使用者都要重新新增。從其他網址開啟時，登入頁不顯示 Passkey 按鈕。
- 新增與刪除都要輸入目前密碼；已啟用兩步驟驗證時還要輸入驗證碼。

### 錯誤次數限制

以下都以 15 分鐘計算，達到上限後暫時拒絕：

| 行為 | 上限 |
|---|---|
| 登入失敗 | 同一 IP 對同一帳號 5 次；同一 IP 累計 20 次 |
| 密碼正確但驗證碼錯誤 | 同一帳號 5 次，不分 IP |
| 變更自己的密碼、兩步驟驗證、Passkey、其他使用者或部署設定時，輸錯密碼或驗證碼 | 同一帳號合計 5 次，不分 IP |

被拒絕的嘗試不計入次數，登入成功也不會重置次數。可用 `CERTSILO_LOGIN_MAX_FAILURES`、`CERTSILO_LOGIN_MAX_FAILURES_PER_IP`、`CERTSILO_LOGIN_FAILURE_WINDOW_MINUTES` 調整。

同時驗證的密碼最多 4 個，其餘排隊；等待超過 10 秒會回應 503，稍後再試即可。

## 憑證

### 簽發與續期

- 每天 03:00（UTC）掃描，到期前 30 天內的憑證自動續期。用 `CERTSILO_RENEW_SCAN_HOUR`、`CERTSILO_RENEW_BEFORE_DAYS` 調整。
- 簽發失敗的憑證，每日掃描時會重試。
- 預設同時處理 2 張（`CERTSILO_WORKER_CONCURRENCY`）。同一張憑證同時只會有一個簽發工作。

### 測試簽發

用 Let's Encrypt 測試環境跑完整流程，產生的憑證直接丟棄，不影響現有憑證。

- 不論憑證使用哪個 CA，都用 Let's Encrypt 測試環境，所以只驗證網域與 DNS 認證，不驗證該 CA 的帳號。
- 以「建立並測試簽發」建立的憑證狀態為「未簽發」，不會自動簽發，要手動按「正式簽發」。

### 編輯

可改網域、金鑰類型、ACME 帳號與 DNS Provider，名稱不能改。簽發或測試簽發進行中不能編輯。

- **網域、金鑰類型、ACME 帳號**：儲存後立即重新簽發（「未簽發」的憑證除外），會計入 CA 的簽發次數限制。成功前保留現有憑證；舊憑證不會撤銷。
- **DNS Provider**：不重新簽發，下次簽發或續期時才使用。
- 檔案位於 `/data/lego/<ACME 帳號 ID>/certificates/`，所以改 ACME 帳號會改變路徑。簽發成功後，舊路徑的檔案會刪除；在那之前無法刪除原本的 ACME 帳號。
- `/data/lego` 只有 CertSilo 的使用者（UID 10001）能讀取，每次啟動時都會重設為 `0700`。其他 container 掛載 `lego-data` 讀取憑證時，要以 root 或 UID 10001 執行。

### 撤銷與刪除

| | 撤銷 | 刪除 |
|---|---|---|
| 向 CA 撤銷 | 是 | 否，已部署的副本在到期前仍有效 |
| 刪除憑證與私鑰檔案 | 是 | 是 |
| 自動續期 | 停止 | 停止 |
| 之後 | 可按「重新簽發」 | 無法復原，也無法再撤銷 |

- 簽發進行中不能撤銷或刪除。
- 還有未撤銷的[部署 Token](deploy.md) 或啟用中的 SSH 部署目標時不能刪除，要先撤銷或停用；此時也只有管理員能修改網域。刪除憑證時，已停用的 SSH 部署目標會一併刪除。
- 只能撤銷目前保存的那一張；續期或重新簽發前的舊憑證無法從這裡撤銷。
- CA 拒絕或無法連線時，撤銷不會做任何變更。

## DNS Provider 與 Secret Manager

新增 DNS Provider 時，選擇認證存放的位置：

| 位置 | DNS Provider 填寫的內容 | Secret Manager 的連線認證 |
|---|---|---|
| CertSilo 資料庫（預設） | 認證本身，加密儲存 | 不需要 |
| Proton Pass | `pass://vault/item/field` | Personal access token（PAT） |
| 1Password | `op://vault/item/field` | Service account token |
| Bitwarden Secrets Manager | Secret UUID | Machine account access token |
| Google Cloud Secret Manager | `projects/p/secrets/s/versions/v` | Service account JSON |

- 外部 Secret Manager 先在「系統設定 → Secret Managers」新增，連線認證加密儲存。CertSilo 只會讀取，請只給讀取權限。
- 儲存 DNS Provider 時會讀取一次新增或變更的項目，確認可用。
- 不支援 `exec`、`manual`，以及讓 lego 讀寫伺服器檔案的變數（`*_FILE`、`*_PATH`、`AKAMAI_EDGERC` 等），避免藉此讀取其他檔案。因此只接受金鑰檔案的 TransIP 無法使用；Oracle Cloud 要改用 instance principal，ACME-DNS 要改用 `ACME_DNS_STORAGE_BASE_URL`。
- **從舊版升級**：已儲存的 DNS Provider 含有這類變數時，簽發與續期會失敗並列出變數名稱，要編輯該 DNS Provider 移除。
- 認證存在資料庫時，變更 endpoint、region 等會影響連線目標的欄位，需重新輸入其他認證。
- 刪除 DNS Provider 後，使用它的憑證會保留但無法續期。編輯憑證改選其他 DNS Provider 即可恢復。

錯誤訊息顯示「see the container log」時，詳細原因在 `docker compose logs certsilo`，其中的認證已遮蔽。

### 啟用 Proton Pass

image 不含 `pass-cli`，要自行下載並 mount：

1. 從 [versions.json](https://proton.me/download/pass-cli/versions.json) 下載符合 container 架構的 **Linux** 版（`x86_64` 或 `aarch64`），核對 sha256，再 `chmod +x`。
2. 在 `compose.yml` 的 `certsilo` 取消註解 volume，例如 `/opt/pass-cli/pass-cli:/usr/local/bin/pass-cli:ro`。
3. container 內的路徑不同時，在 `.env` 設定 `CERTSILO_PROTON_PASS_BIN`（絕對路徑）。

未 mount 時，Web UI 會顯示「未安裝」。

- PAT 最長 1 年到期（`pass-cli pat create --expiration`）。更新後會產生新的 token，要到「系統設定 → Secret Managers → 編輯」換上，並填寫新的到期日。
- CertSilo 以 PAT 登入，無法讀取它的到期日。請在自己的電腦登入 Proton 帳號後執行 `pass-cli pat list` 查詢。
- 連不上 Proton 時，登入會自動重試最多 2 次；PAT 無效等其他錯誤不重試。

## 通知

在「系統設定 → 通知」新增管道，每個管道填一個 [Apprise URL](https://github.com/caronc/apprise/wiki)。

- **憑證事件**：簽發或續期失敗、簽發或續期成功。測試簽發不會通知。持續失敗時每天通知一次。
- **Secret Manager 認證到期**：有填到期日且已啟用的 Secret Manager，在到期前 14、7、1 天與當天各通知一次，於每日掃描後 15 分鐘檢查。更改到期日後重新計算；更換認證時若未填新日期，原本的日期會清除。
- **部署**：主機在新憑證簽發 24 小時後仍未換上、[部署 Token](deploy.md) 即將到期（到期前 14、7、1 天與當天），以及新增或修改 Token 與 SSH 部署目標。
- **內容**：憑證名稱、網域、到期日，失敗時加上錯誤原因。認證到期通知則是 Secret Manager 的名稱、類型、到期日與剩餘天數。
- **發送失敗**：最多重試 3 次，結果顯示在「最近發送」，不影響簽發。
- **重複通知**：服務已收到但回應逾時，或一個 URL 有多個收件目標而部分失敗時，重試會重複發送。把目標分成不同管道可避免後者。
- **漏發**：簽發完成後、通知排入前 worker 若中斷，該次通知不會補發。
- **限制**：不能引用伺服器上的檔案（例如 `?template=/path`），不支援 `syslog://`。
- URL 加密儲存，儲存後不再顯示。
- 自架的通知服務使用內網位址時，要先[允許該主機](#內網服務)。

## 內網服務

自訂 CA、自架 Bitwarden 與自架通知服務的網址由使用者填寫。為避免有人藉此讓 CertSilo 連到內網或雲端 metadata，只要主機的任一個 IP 不是公開位址就會拒絕，無法解析的主機也會拒絕。確定要使用時，在 `.env` 列出該主機：

```bash
CERTSILO_OUTBOUND_ALLOW_HOSTS=step-ca.internal,192.168.1.20
```

- 可填主機名稱、IP 或 CIDR，以逗號分隔，不含 `https://` 與埠號。主機名稱要完全相同，不包含子網域。
- 填主機名稱等於信任它的 DNS：之後解析到哪個 IP 都不再檢查。IP 固定時，建議改填 IP 或 CIDR。
- 自訂 CA 與 Bitwarden 必須使用 HTTPS，只有列在這裡的 Bitwarden 可以使用 HTTP。
- **從舊版升級**：已儲存的內網網址也會檢查。升級前先加入這個設定，否則相關的簽發、認證讀取與通知會失敗。
- DNS Provider 的 endpoint 不檢查，只有管理員能設定。

這是連線前的檢查，仍有以下限制：

- lego 與 Bitwarden SDK 會自行重新解析 DNS，也可能跟隨重新導向。能控制該網域 DNS 或網站的人，仍可能把連線導向內網。
- 自架的通知服務不跟隨 HTTP 重新導向，請填最終的網址。Matrix、Bluesky 等服務會依對方的回應決定要連的伺服器，該位址不檢查。
- 需要完全隔離時，請以防火牆限制 container 的對外連線。

## 一般設定

「系統設定 → 一般」套用到所有使用者。

- **語言**：繁體中文或英文，用於介面與通知。伺服器與 lego 的錯誤訊息維持英文。登入頁使用該瀏覽器上次的語言。
- **時區**：未設定時跟隨瀏覽器，通知中的日期則用 UTC。每日掃描時間固定為 UTC。
- **時間格式**：12 小時制（預設）或 24 小時制。
- **登入天數**：見[登入期限](#登入期限)。

## Audit log

「系統設定 → Audit log」記錄登入、帳號安全設定、各項資料的變更、簽發與續期結果，以及 CLI 的帳號操作。不記錄任何密碼或金鑰。

紀錄保留 180 天，用 `CERTSILO_AUDIT_RETENTION_DAYS` 調整，`0` 為永久保留。

## 密碼與加密金鑰

`compose.yml` 把 `.env` 的 `CERTSILO_ENCRYPTION_KEY`、`POSTGRES_PASSWORD`、`REDIS_PASSWORD` 以檔案放進 container 的 `/run/secrets`，不會出現在 `docker inspect`。`.env` 仍是明文，能使用 Docker 的人也能進入 container 讀取這些檔案。

這三個值的開頭與結尾不能是空白。

- **更換 `REDIS_PASSWORD`**：修改 `.env`，再執行 `docker compose up -d --force-recreate`。只執行 `up -d` 會繼續使用舊值。
- **更換 `POSTGRES_PASSWORD`**：
  1. 執行 `docker compose exec db psql -U certsilo -c '\password'`，修改資料庫內的密碼。
  2. 修改 `.env`，再執行 `docker compose up -d --force-recreate`。只改 `.env` 會連不上資料庫。
- **`CERTSILO_ENCRYPTION_KEY`**：不能更換。與資料庫不符時，CertSilo 會拒絕啟動。

### 從舊版 `compose.yml` 升級

適用於以環境變數傳遞密碼、Redis 沒有密碼的舊版：

1. 備份資料庫與 `.env`。
2. 在 `.env` 加上 `REDIS_PASSWORD`，其他值不要改。
3. 換成新的 `compose.yml` 與新版 image，再執行 `docker compose up -d`。舊版 image 不會讀取 `/run/secrets`。

### 不使用 Compose

`certsilo` 可讀取 `/run/secrets/certsilo_<設定名稱>`，例如 `certsilo_encryption_key`、`certsilo_database_password`、`certsilo_redis_password`。後兩者會填入 `CERTSILO_DATABASE_URL` 與 `CERTSILO_REDIS_URL`。同名的環境變數優先，即使是空字串。

## 反向 proxy

`CERTSILO_FORWARDED_ALLOW_IPS` 填反向 proxy 的 IP。CertSilo 只採用來自這些位址的 `X-Forwarded-For` 與 `X-Forwarded-Proto`，取得使用者的真實 IP。

未設定時，所有使用者都會被當成 proxy 的 IP：任何人登入失敗 20 次就會讓全部使用者暫時無法登入，Audit log 也只會記錄 proxy 的 IP。此時啟動 log 會出現警告。

- 只接受 IP 與 CIDR，多個以逗號分隔，例如 `172.18.0.1` 或 `172.18.0.0/16`。不接受主機名稱，也不接受 `*` 與 `0.0.0.0/0`，否則任何人都能偽造來源 IP。
- 範圍越小越好：範圍內的任何主機或 container 都能偽造來源 IP。
- proxy 直接在 Docker 主機執行時，container 看到的來源是 Docker network 的 gateway，不是 `127.0.0.1`。查詢方式（network 名稱用 `docker network ls` 確認）：

  ```bash
  docker network inspect certsilo_default --format '{{(index .IPAM.Config 0).Gateway}}'
  ```

- 重新建立 network 後 gateway 可能改變。要固定的話，在 `compose.yml` 為 network 指定 subnet。
- proxy 必須保留原本的 `Host`，例如 nginx 的 `proxy_set_header Host $host;`（埠號不是 443 時用 `$http_host`），或設定 `CERTSILO_PUBLIC_URL`。兩者都沒有時，登入與所有變更都會被拒絕（403）。
- 設定了 `CERTSILO_PUBLIC_URL` 時，只能從該網址操作；從其他網址或 IP 開啟時，登入與變更會被拒絕。
- proxy 必須送出 `X-Forwarded-For`，例如 nginx 的 `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`。
- 以前在 `command` 加上 `--proxy-headers --forwarded-allow-ips=…` 的做法仍可使用，並優先於這個設定，但啟動時仍會出現警告。

## 資料庫與 container

- 共三個 container：`db`、`redis`、`certsilo`。不要 scale `certsilo`，否則會重複排入續期。
- 資料庫 migration 在啟動時自動執行。
- PostgreSQL 資料存在主機的 `./data/postgres`，可用 `CERTSILO_PG_DATA_DIR` 改位置。`docker compose down -v` 不會刪除它，但會刪除存放憑證的 `lego-data`。
- 直接複製 `./data/postgres` 備份時，要先停止 `db`。
