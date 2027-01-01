# 部署憑證到主機

主機取得憑證、確認無誤後換上，再重新載入服務。重新載入的命令只寫在主機上，CertSilo 無法指定。有兩種方式：

| | 主機自行下載（建議） | 以 SSH 送到主機 |
|---|---|---|
| 適用 | 主機能以 HTTPS 連到 CertSilo | 主機連不到 CertSilo，但 CertSilo 能以 SSH 連到主機 |
| CertSilo 保存的權限 | 無 | 每台主機一把專用金鑰，只能更換一張憑證 |
| 更新時間 | 一小時內 | 簽發後立即送出，失敗時每小時重試 |

- [建立 Token](#建立-token)
- [Linux 主機](#linux-主機)
- [Docker 裡的 nginx](#docker-裡的-nginx)
- [以 SSH 送到主機](#以-ssh-送到主機)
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

## 以 SSH 送到主機

CertSilo 連線後先詢問主機使用中的憑證，不是目前的那一張才送出。主機以同一支腳本接收，檢查、切換與失敗換回的方式都相同。

這把金鑰在主機上**只能啟動接收腳本**：不能取得 shell、執行其他命令或轉送連線，也無法使用 root 權限。CertSilo 每次連線都會核對 host key，不符就中止。

以下的 `example.com` 是憑證在 CertSilo 的名稱。

**1. 在 CertSilo 允許連線的主機**

在 `.env` 列出主機後執行 `docker compose up -d`。未設定時不能使用這個功能：

```bash
CERTSILO_SSH_ALLOW_HOSTS=10.0.5.0/24
```

可填 IP、CIDR 或完整的主機名稱，以逗號分隔；公開的 IP 也要列出。填主機名稱等於信任它的 DNS；名稱有多個位址時只會連其中一個，不會改試其他位址。建議填 IP。

**2. 在主機安裝腳本與建立帳號**

```bash
install -m 0755 certsilo-pull.sh /usr/local/bin/certsilo-pull
useradd --system --home-dir /var/lib/certsilo-pull --shell /bin/sh certsilo-pull
install -d -m 0711 -o certsilo-pull /var/lib/certsilo-pull
install -d -m 0755 /etc/certsilo-pull
```

SSH 需要帳號有 shell 才能啟動腳本；這個帳號沒有密碼。先前已建立帳號時，改用 `usermod --shell /bin/sh certsilo-pull`。

接著依 [Linux 主機的步驟 3](#linux-主機) 建立 `/etc/certsilo-pull/reload` 與 sudo 設定，再建立 `/etc/certsilo-pull/example.com.conf`：

```bash
CERTSILO_DIR=/var/lib/certsilo-pull/example.com
CERTSILO_DOMAIN=www.example.com
CERTSILO_RELOAD="sudo -n /etc/certsilo-pull/reload"
```

**3. 限制這個帳號的 SSH**

建立 `/etc/ssh/sshd_config.d/certsilo-pull.conf`，讓金鑰清單由 root 管理，帳號本身無法修改：

```
Match User certsilo-pull
    AuthorizedKeysFile /etc/certsilo-pull/authorized_keys
    AuthenticationMethods publickey
    DisableForwarding yes
    PermitTTY no
```

```bash
install -m 0644 /dev/null /etc/certsilo-pull/authorized_keys
sshd -t && systemctl reload ssh   # RHEL、Fedora 是 sshd
```

**4. 在 CertSilo 新增目標**

在「部署」頁面的「以 SSH 送到主機」新增。Host key 在主機上取得，不要用 `ssh-keyscan` 從網路取得，否則無法確認對方的身分：

```bash
cat /etc/ssh/ssh_host_ed25519_key.pub
```

**5. 允許 CertSilo 的金鑰**

新增後會顯示一行 `restrict,command="…" ssh-ed25519 …`，完整加到主機的 `/etc/certsilo-pull/authorized_keys`。**不能只複製金鑰的部分**，否則這把金鑰就能登入 shell。CertSilo 的 IP 固定時，可在最前面加上 `from="<IP>",`。

**6. 按「立即部署」**

成功後狀態會變成「已更新」，失敗時會顯示原因。最後讓服務使用憑證，路徑與 [Linux 主機的步驟 6](#linux-主機) 相同。

- 一台主機使用多張憑證時，每張各新增一個目標與 `.conf`，並在 `authorized_keys` 各加一行。
- 停用或刪除目標不需要驗證碼，之後不會再送出憑證；已經開始的部署不會中斷，最多再執行 2 分鐘，仍可能送出憑證。重新啟用需要密碼與驗證碼。
- 要更換 CertSilo 的金鑰，請刪除目標再重新新增，並更新 `authorized_keys`。
- 主機重新安裝後 host key 會改變，編輯目標填入新的 host key。
- **服務在 Docker 裡**：第一次部署成功後，再把 `CERTSILO_DIR` 掛載到 container（掛載整個目錄，不是 `current`）；目錄還不存在時就掛載，Docker 會建立 root 擁有的目錄，腳本無法寫入。並把 `/etc/certsilo-pull/reload` 改為 `docker exec <container> nginx -t && docker exec <container> nginx -s reload`。這個檔案由 root 擁有且內容固定，帳號不需要 Docker 的權限；失敗時會自動換回。

| 顯示的原因 | 處理 |
|---|---|
| `the host key is not the one that was entered` | 主機的 host key 與填入的不同。確認是否重新安裝過；不確定時不要直接更新 |
| `the host refused the user name or the key` | 檢查帳號、`authorized_keys`，以及主機的 `journalctl -u ssh` |
| `the host is not listed in CERTSILO_SSH_ALLOW_HOSTS` | 主機的 IP 不在允許清單 |
| `unexpected answer … is the forced command set up?` | `authorized_keys` 缺少 `command="…"`，請完整複製那一行 |
| `the host refused 'apply': …` | 主機的腳本拒絕，後面是它的訊息，例如重新載入失敗 |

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
| 尚未套用 | 主機還沒有回報過憑證。自行下載的主機在第一次成功套用後，要到下一次檢查才會更新 |
| 已更新 | 主機使用的是目前的憑證 |
| 待更新 | 主機使用的是其他憑證。續期後最多一小時內屬於正常 |
| 已過期 / 已撤銷 | Token 無法再使用 |
| 已停用 | SSH 部署目標不會送出憑證 |

腳本顯示 `CertSilo answered …` 時：

| 回應 | 原因 |
|---|---|
| 401 | Token 錯誤、已過期或已撤銷 |
| 403 | 來源 IP 不在允許範圍，或 CertSilo 認為請求不是 HTTPS（檢查 `CERTSILO_FORWARDED_ALLOW_IPS`） |
| 409 | 憑證尚未簽發或已撤銷 |
| 503 | 憑證正在更換，下次會重試 |

新憑證簽發超過 24 小時，主機仍未換上時，會發送「主機未換上新憑證」通知；新增 Token 24 小時後從未成功套用也會通知。同一張憑證每台主機只通知一次。通知在「系統設定 → 通知」設定。

以 SSH 送出的憑證記錄在 Audit log；失敗時，同樣的原因只記錄一次。

下載與被拒絕的請求也記錄在 Audit log，操作者顯示為 `deploy:<主機名稱>`。同一個 Token 因同樣原因被拒絕時，每小時只記錄一次；不存在的 Token 不會記錄。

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
