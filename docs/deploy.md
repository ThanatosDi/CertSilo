# 部署憑證到主機

使用憑證的主機定時向 CertSilo 下載憑證，確認無誤後換上，再重新載入服務。CertSilo 不會連線到主機，也不保存主機的登入權限；重新載入的命令只寫在主機上。

- [建立 Token](#建立-token)
- [Linux 主機](#linux-主機)
- [Docker 裡的 nginx](#docker-裡的-nginx)
- [只對外開放下載端點](#只對外開放下載端點)
- [狀態與問題處理](#狀態與問題處理)
- [自行撰寫下載程式](#自行撰寫下載程式)

## 建立 Token

管理員在「部署」頁面新增。必須先為自己的帳號啟用兩步驟驗證。

- 一個 Token 只能下載一張憑證。每台主機使用自己的 Token，外洩時只需撤銷那一個。
- Token 只顯示一次。**取得 Token 的人就能下載私鑰**，請直接放到主機上，不要經由聊天軟體或 Email 傳送。
- **允許的來源 IP**：主機 IP 固定時建議填寫。CertSilo 在反向 proxy 後方時，必須先設定 [`CERTSILO_FORWARDED_ALLOW_IPS`](guide.md#反向-proxy)，否則看到的都是 proxy 的 IP。
- **期限**：選填。到期後主機無法再下載，但可以編輯 Token 延長。到期前 14、7、1 天與當天會發送通知。
- **撤銷**：立即生效，不需要驗證碼，也無法復原。已下載的憑證與私鑰仍留在主機上；私鑰可能外洩時，還要撤銷並重新簽發憑證。

主機必須能以 HTTPS 連到 CertSilo。

## Linux 主機

以下以 systemd 與 nginx 為例，需要 `curl`、`openssl`、`flock` 與 `sudo`。`example.com` 是這個設定的名稱，可自行決定；一台主機使用多張憑證時，每張各用一個名稱。

腳本以專用帳號執行，只有重新載入服務時才透過 sudo 取得 root 權限，而且只能執行一個內容固定的檔案。

**1. 安裝腳本**

從 [`deploy/`](../deploy) 取得檔案，檢查內容後以 root 安裝：

```bash
install -m 0755 certsilo-pull.sh /usr/local/bin/certsilo-pull
install -m 0644 certsilo-pull@.service certsilo-pull@.timer /etc/systemd/system/
useradd --system --home-dir /var/lib/certsilo-pull --shell /usr/sbin/nologin certsilo-pull
install -d -m 0755 /etc/certsilo-pull
```

**2. 存放 Token**

執行後貼上 Token，按 Enter，再按 Ctrl+D。這樣 Token 不會留在 shell 的歷史紀錄：

```bash
install -m 0600 -o certsilo-pull /dev/null /etc/certsilo-pull/example.com.token
cat > /etc/certsilo-pull/example.com.token
```

**3. 設定重新載入的命令**

建立 `/etc/certsilo-pull/reload`，先檢查設定再重新載入：

```sh
#!/bin/sh
nginx -t && systemctl reload nginx
```

```bash
chown root:root /etc/certsilo-pull/reload
chmod 0755 /etc/certsilo-pull/reload
echo 'certsilo-pull ALL=(root) NOPASSWD: /etc/certsilo-pull/reload ""' > /etc/sudoers.d/certsilo-pull
chmod 0440 /etc/sudoers.d/certsilo-pull
visudo -c
```

**4. 建立 `/etc/certsilo-pull/example.com.conf`**

```bash
CERTSILO_URL=https://certsilo.example.com
CERTSILO_TOKEN_FILE=/etc/certsilo-pull/example.com.token
CERTSILO_DIR=/var/lib/certsilo-pull/example.com
CERTSILO_DOMAIN=www.example.com
CERTSILO_RELOAD="sudo -n /etc/certsilo-pull/reload"
```

`CERTSILO_DOMAIN` 選填：下載的憑證不適用於這個網域時就不會換上。

**5. 第一次下載，再啟用定時執行**

```bash
systemctl daemon-reload
systemctl start certsilo-pull@example.com.service
journalctl -u certsilo-pull@example.com.service -n 20
systemctl enable --now certsilo-pull@example.com.timer
```

**6. 讓 nginx 使用憑證**

```nginx
ssl_certificate     /var/lib/certsilo-pull/example.com/current/fullchain.pem;
ssl_certificate_key /var/lib/certsilo-pull/example.com/current/privkey.pem;
```

執行 `nginx -t && systemctl reload nginx`。之後每小時檢查一次，有新憑證時自動換上。

### 腳本的處理方式

- 確認憑證與私鑰相符、尚未過期後才換上。下載失敗、內容不完整或 CertSilo 回應錯誤時，保留現有的檔案。
- 換上後執行 `CERTSILO_RELOAD`。失敗時換回前一張並再次重新載入，下一個小時重試。
- 檔案只有 `certsilo-pull` 與 root 能讀取。以 root 啟動的服務（nginx、HAProxy、Apache）可以直接使用。
- 啟用 SELinux 時，要把 `/var/lib/certsilo-pull` 標記為服務能讀取的類型，例如 `cert_t`。

其他服務只要修改 `/etc/certsilo-pull/reload` 的內容，例如：

| 服務 | 內容 |
|---|---|
| Apache | `apachectl configtest && systemctl reload apache2` |
| HAProxy | `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy`。HAProxy 需要合併的 PEM，先在同一個檔案中把 `fullchain.pem` 與 `privkey.pem` 合併到它讀取的位置 |

## Docker 裡的 nginx

`deploy/compose.example.yml` 用一個 container 下載憑證到共用的 volume，nginx 每分鐘檢查一次，發現憑證變更就自行重新載入。**兩者都不需要 Docker socket。**

1. 把 `compose.example.yml`、`certsilo-pull.sh`、`nginx-reload.sh` 放在同一個目錄。
2. 執行 `chmod +x nginx-reload.sh`。沒有執行權限時，nginx image 會略過它。
3. 建立 `token.txt`，內容是 Token，並執行 `chmod 600 token.txt`。
4. 修改 `compose.example.yml` 的 `CERTSILO_URL` 與 `CERTSILO_DOMAIN`。
5. 建立 `default.conf`，憑證路徑為 `/certs/current/fullchain.pem` 與 `/certs/current/privkey.pem`。
6. 執行 `docker compose -f compose.example.yml up -d --build`。

**與主機腳本的差別**：nginx 自行重新載入，下載的 container 不知道結果，所以**失敗時不會自動換回**，CertSilo 也仍會顯示「已更新」。nginx 會繼續使用記憶體中的舊憑證，直到重新啟動；請留意 nginx 的 log。

## 只對外開放下載端點

主機在其他網路時，不必開放整個 CertSilo。在反向 proxy 只轉送下載端點，例如 nginx：

```nginx
server {
    listen 443 ssl;
    server_name certs.example.com;
    # ssl_certificate ...

    location = /api/deploy/certificate {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
    location / {
        return 404;
    }
}
```

`CERTSILO_FORWARDED_ALLOW_IPS` 要包含這個 proxy 的 IP，否則 CertSilo 會認為請求不是 HTTPS 而拒絕。不要讓 proxy 快取這個端點，也不要記錄 `Authorization` header。

## 狀態與問題處理

「部署」頁面的狀態來自主機回報的憑證指紋，所以「下載了但沒有成功換上」也看得出來：

| 狀態 | 意義 |
|---|---|
| 尚未套用 | 主機還沒有回報過憑證。第一次成功套用後，要到下一次檢查才會更新 |
| 已更新 | 主機使用的是目前的憑證 |
| 待更新 | 主機使用的是其他憑證。續期後最多一小時內屬於正常 |
| 已過期 / 已撤銷 | Token 無法再使用 |

腳本顯示 `CertSilo answered …` 時：

| 回應 | 原因 |
|---|---|
| 401 | Token 錯誤、已過期或已撤銷 |
| 403 | 來源 IP 不在允許範圍，或 CertSilo 認為請求不是 HTTPS（檢查 `CERTSILO_FORWARDED_ALLOW_IPS`） |
| 409 | 憑證尚未簽發或已撤銷 |
| 503 | 憑證正在更換，下次會重試 |

新憑證簽發超過 24 小時，主機仍未換上時，會發送「主機未換上新憑證」通知；新增 Token 24 小時後從未成功套用也會通知。同一張憑證每台主機只通知一次。通知在「系統設定 → 通知」設定。

下載與被拒絕的請求記錄在 Audit log，操作者顯示為 `deploy:<主機名稱>`。同一個 Token 因同樣原因被拒絕時，每小時只記錄一次；不存在的 Token 不會記錄。

## 自行撰寫下載程式

Windows、NAS 等環境可直接呼叫 API：

```
GET /api/deploy/certificate
Authorization: Bearer <Token>
If-None-Match: "<使用中憑證的 SHA-256 指紋>"
```

- `200`：PEM 格式，憑證鏈在前，私鑰在後。`ETag` 是憑證的指紋。
- `304`：使用中的已經是目前的憑證。
- `If-None-Match` 必須填**實際生效**的憑證指紋（64 個小寫十六進位字元，不含冒號），不是最後下載的那一張。CertSilo 依此判斷主機是否已經更新。
- 其他回應一律保留現有的憑證。
