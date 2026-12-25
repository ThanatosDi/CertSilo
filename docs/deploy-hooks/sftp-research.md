# SSH 部署憑證：免腳本方案研究

> 研究紀錄（2026-12-26）。功能尚未實作，待決定事項見 `TODO.md`。原本「固定命令＋腳本」的設計見 [ssh-command-design.html](ssh-command-design.html)。

標記：〔實測〕本次在 container 內執行過；〔文件〕官方文件或原始碼；〔推論〕沒有測試。

## 1. 直接回答

**問題一：可以不建立腳本。** 使用 OpenSSH 內建的 `internal-sftp`，管理端只能把一個 PEM 檔放進固定目錄。主機上的 nginx 由 systemd path unit 監看檔案並 reload。目標主機只多幾個設定檔。**第一次設定仍需要 root**，之後的部署登入不需要 root、sudo 或 shell。

**問題二：可以。** 「手動建立使用者」與「執行 container」能使用同一套 SFTP 協定，管理端只需要一份實作〔實測：同一支 asyncssh 程式對兩者都成功〕。但是：
- container 只負責接收檔案，**reload 要在網頁伺服器那一側另外設定**。
- 我沒有找到可以直接使用的現成 image，建議 CertSilo 自行發布一個小型 image（Alpine、openssh-server、啟動腳本）。

## 2. 建議的機制

**私鑰與憑證鏈放在同一個檔案 `web.pem`**，`ssl_certificate` 與 `ssl_certificate_key` 都指向它。一次 rename 就同時更換兩者，不需要 symlink，因此可以禁止 symlink。nginx、HAProxy、Traefik、Caddy 都能讀這種檔案〔實測〕。

若一定要兩個檔案，「上傳新目錄再用 rename 換掉 symlink」也可行〔實測〕，但必須開放 `mkdir` 與 `symlink`，管理端就能建立指向任意路徑的 symlink。

**管理端步驟**
1. 送出前檢查：私鑰與憑證相符、網域、憑證鏈、有效期限、不比上次舊。
2. 連線並比對固定的 host key，不符就中斷。
3. 寫入 `web.pem.new`，執行 fsync。
4. `posix-rename` 成 `web.pem`。
5. 用 `stat` 確認大小。
6. 對服務做 TLS 連線，比對憑證指紋，約 30 秒內相符才算成功。

`read` 被禁止，所以不能讀回檔案內容。好處是 SSH 金鑰單獨外洩時，無法用它取回目標上的憑證私鑰。TLS 連不到的服務只能標示「已送達，未確認」。

### 方式 A：專用使用者（以 root 執行，5 步）

```sh
# 1 使用者與目錄
useradd --system --home-dir / --shell /usr/sbin/nologin certsilo
install -d -m 0755 /srv/certsilo /etc/ssh/authorized_keys.d
install -d -m 0750 -o certsilo -g certsilo /srv/certsilo/certs

# 2 管理端公鑰（貼上畫面顯示的內容）
echo 'restrict,from="管理端IP" ssh-ed25519 AAAA...' > /etc/ssh/authorized_keys.d/certsilo

# 3 SSH 限制
cat > /etc/ssh/sshd_config.d/certsilo.conf <<'E'
Match User certsilo
    AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u
    AuthenticationMethods publickey
    DisableForwarding yes
    PermitTTY no
    ChrootDirectory /srv/certsilo
    ForceCommand internal-sftp -d /certs -u 0077 -p realpath,open,close,write,stat,lstat,fstat,fsync,posix-rename
E
sshd -t && systemctl reload ssh      # RHEL 系列的服務名稱是 sshd

# 4 自動 reload
cat > /etc/systemd/system/certsilo-reload.path <<'E'
[Path]
PathChanged=/srv/certsilo/certs/web.pem
[Install]
WantedBy=multi-user.target
E
cat > /etc/systemd/system/certsilo-reload.service <<'E'
[Unit]
StartLimitIntervalSec=0
[Service]
Type=oneshot
ExecStartPre=/bin/sleep 2
ExecStartPre=/usr/sbin/nginx -t -q
ExecStart=/usr/bin/systemctl reload nginx.service
E
systemctl daemon-reload && systemctl enable --now certsilo-reload.path

# 5 取得 host key，貼到 CertSilo
cat /etc/ssh/ssh_host_ed25519_key.pub
```
第一次部署後，再把 nginx 的兩個憑證路徑改成 `/srv/certsilo/certs/web.pem`。

`sleep 2` 與 `StartLimitIntervalSec=0` 不能省略。拿掉後連續部署 8 次，path unit 進入 `unit-start-limit-hit`，不再監看〔實測〕。

### 方式 B：container（4 步）

image 名稱是假設，目前不存在。
```yaml
services:
  certsilo-receiver:
    image: <CertSilo 發布的 receiver image>
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    ipc: none
    pids_limit: 50
    mem_limit: 64m
    tmpfs: ["/run:uid=10002,mode=0700,noexec,size=1m"]
    environment: { MANAGER_PUBLIC_KEY: "ssh-ed25519 AAAA..." }
    ports: ["2222:2222"]
    volumes: [certs:/certs, hostkey:/hostkey]
  nginx:
    image: nginx:alpine
    restart: unless-stopped
    volumes: [certs:/certs:ro, ./site.conf:/etc/nginx/conf.d/default.conf:ro]
    configs:
      - { source: watch, target: /docker-entrypoint.d/90-certsilo.sh, mode: 0755 }
configs:
  watch:
    content: |
      #!/bin/sh
      f=/certs/web.pem; l=$$(stat -c %i $$f)
      while sleep 5; do
        n=$$(stat -c %i $$f) && [ "$$n" != "$$l" ] && l=$$n && nginx -t -q && nginx -s reload
      done &
volumes: { certs: , hostkey: }
```
1. 貼上公鑰，執行 `docker compose up -d certsilo-receiver`。
2. 執行 `docker compose logs certsilo-receiver`，把 host key 貼到 CertSilo。
3. 執行第一次部署。
4. 執行 `docker compose up -d`。

順序不能對調，否則 nginx 會因為沒有憑證檔而無法啟動〔推論〕。nginx 內仍有一小段監看指令，但寫在 compose 檔內，不必另外建立檔案。

receiver 以 UID 10002 執行，沒有任何 capability。非 root 無法使用 chroot，隔離改由唯讀檔案系統與 SFTP 允許清單負責。設定檔、公鑰、host key 要設為 0400，所在目錄設為 0500。

測試用的 Dockerfile 與啟動腳本見附錄。

## 3. 與現有設計（固定命令＋腳本）的安全比較

| 項目 | 現有設計 | SFTP 方案 |
|---|---|---|
| 目標上的自訂程式 | 兩支腳本 | A 沒有；B 有啟動腳本與監看指令 |
| 部署登入能否觸發 root 動作 | 經 sudo 執行固定腳本 | 沒有 sudo；A 由 systemd 以 root 執行固定動作 |
| shell、執行命令、轉發 | 無 | 無〔實測〕 |
| 目標端檢查網域、憑證鏈、新舊 | 有 | **沒有**，只剩管理端檢查與 `nginx -t` |
| 失敗時自動切回舊檔 | 有 | **沒有**。執行中的 nginx 繼續用舊憑證，但壞檔留在磁碟，nginx 重新啟動會失敗〔重新啟動部分為推論〕 |
| 輸入大小限制 | 128 KiB | **沒有**，可能寫滿磁碟；建議獨立分割區或 quota |
| 管理端的函式庫 | 不使用 SFTP | 要使用 asyncssh 的 SFTP 用戶端，增加可受攻擊的範圍 |

**管理端被入侵時**，攻擊者可以：
- 換成無效或其他網域的憑證，讓服務中斷。
- 重複觸發 reload、寫滿磁碟、在該目錄建立其他檔案。

攻擊者不能取得 shell、root、Docker 權限，也不能讀取目標的檔案內容。管理端本來就持有的憑證私鑰仍會外洩，兩種設計相同。

## 4. 各服務的 reload

| 服務 | 方法 | 需要 root 嗎 |
|---|---|---|
| 主機上的 nginx | systemd path unit | 安裝時需要；服務由 systemd 以 root 執行 |
| Docker 內的 nginx | 上面的監看指令 | 不需要主機 root 或 Docker socket |
| nginx 憑證路徑使用變數 | 不必 reload；較新版本可設定快取 | 不需要，但 worker 要能讀私鑰，且每次 handshake 都會載入 |
| Traefik | 收到 SIGHUP 會重讀；只換憑證檔不會 | 不需要 |
| HAProxy（master-worker） | SIGHUP；runtime socket 未測試 | 不需要 |
| Caddy | SIGUSR1，或 `caddy reload --force`；SIGHUP 會被忽略 | 不需要 |

- **共用 PID namespace 的 sidecar 不建議當預設。** 使用者 ID 相同時，沒有 capability 也能送訊號；不同時被拒絕。但 nginx container 重新啟動後，sidecar 停止且沒有自動恢復，之後的憑證不會載入〔實測〕。
- **Traefik 收到壞檔會改用預設憑證**，不會保留舊的〔實測〕。
- **不要讓 Traefik 監看接收憑證的目錄**，否則管理端可以放入 Traefik 設定檔〔依原始碼推論〕。
- 主機 nginx 搭配 container receiver：bind mount 加上方式 A 第 4 步〔推論〕。

## 5. 驗證結果

**實測**（Debian 12、OpenSSH 9.2、systemd 252、nginx 1.22；Alpine 3.22 receiver）
- 方式 A、B 都拒絕：exec、PTY、本機與遠端轉發、讀檔、列目錄、symlink、hardlink、chmod、mkdir、刪除、一般 rename、錯誤的金鑰。
- receiver 不能寫入 `/proc/*/mem`、host key、公鑰檔、設定檔。它可以 `stat` container 內的其他路徑，只得到大小與權限。
- host key 不符時，asyncssh 中斷連線。
- 更換後約 2 秒（A）或 5 秒內（B）提供新憑證。
- 放入壞檔或不相符的私鑰時，nginx 繼續提供舊憑證；再送正確檔案即恢復。
- `PathChanged=` 直接指向 symlink 時，**更換 symlink 不會觸發**；指向一般檔案或上層目錄會觸發。
- 官方 nginx image 以 `group_add` 給群組權限時，worker 讀不到私鑰；`nginx-unprivileged` 可以。
- 不改 sshd_config、只在 authorized_keys 寫 `command="internal-sftp ..."` 也可行，但沒有 chroot，可寫入 `/tmp` 與 `/dev/shm`。
- 範例中的 `from=`、`ports:` 本次沒有測試；`from=` 在前一份設計測過。

**現成 image**
- [atmoz/sftp](https://github.com/atmoz/sftp)：加上設定檔後協定相容〔實測〕。但它以 root 啟動，我測試時給了 6 個 capability（未找最小組合），volume 要手動 chown，host key 要另外保存。2026-12 仍有更新。
- [linuxserver/openssh-server](https://github.com/linuxserver/docker-openssh-server)：維護頻繁，但用途是提供 shell，不適合。

**類似工具**〔文件〕

| 工具 | 目標端需求與弱點 |
|---|---|
| [acme.sh](https://github.com/acmesh-official/acme.sh/blob/master/deploy/ssh.sh) | 需要遠端 shell，可執行任意命令；一般 PEM 檔直接覆寫，不是原子更換 |
| [Certimate](https://github.com/certimate-go/certimate/blob/main/internal/tools/ssh/hostkey.go) | SFTP 或 SCP，加上前後自訂命令；沒設定 host key 時**不驗證** |
| [Coolify](https://github.com/coollabsio/coolify-docs) | 非 root 模式仍需要免密碼、不限命令的 sudo |
| [Dokploy](https://github.com/dokploy/website) | root，或免密碼 sudo |
| [certbot](https://github.com/certbot/certbot/blob/main/certbot/docs/using.rst) | 在本機執行 deploy hook，沒有內建遠端傳送 |

step-ca、lego hook 與 Nginx Proxy Manager 同步工具沒有深入查證。

其他來源：[sftp-server](https://man.openbsd.org/sftp-server)、[sshd_config](https://man.openbsd.org/sshd_config)、[systemd.path](https://www.freedesktop.org/software/systemd/man/latest/systemd.path.html)、[nginx SSL](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)、[Traefik file provider](https://github.com/traefik/traefik/blob/master/pkg/provider/file/file.go)、[Caddy 訊號](https://github.com/caddyserver/website/blob/master/src/docs/markdown/command-line.md)

## 6. 需要使用者決定

1. 是否接受目標端不檢查網域與新舊、也不自動切回舊檔？若不接受，保留 `cert-receive` 作為進階選項，但管理端就要維護兩種協定。
2. 是否由 CertSilo 發布並長期更新 receiver image？
3. 是否只支援合併的 PEM？建議第一版只支援這種。
4. 無法做 TLS 確認的目標，是否允許啟用？
5. 一台主機有多張憑證時，共用一個使用者，還是每張一個？共用時，持有該金鑰的人可以更換全部憑證。

## 附錄：測試用的 receiver

只用於驗證可行性，不是可發布的版本。

`Dockerfile`

```dockerfile
FROM alpine:3.22
RUN apk add -q --no-cache openssh-server && adduser -D -H -u 10002 -s /sbin/nologin certsilo && sed -i 's/^certsilo:!/certsilo:*/' /etc/shadow && rm -f /etc/ssh/ssh_host_* && mkdir -p /certs /hostkey && chown 10002:10002 /certs /hostkey
COPY entry.sh /entry.sh
USER 10002:10002
ENTRYPOINT ["/bin/sh","/entry.sh"]
```

`entry.sh`（開頭的 `reload` 分支用於測試 sidecar，正式版本不需要）

```sh
if [ "${1:-}" = reload ]; then
  f=/certs/$2; l=$(stat -c %i "$f" 2>/dev/null || true)
  while sleep 5; do n=$(stat -c %i "$f" 2>/dev/null) || continue
    [ "$n" = "$l" ] || { kill -HUP 1 && l=$n && echo "HUP sent"; }; done
fi
set -eu
umask 077
[ -s /hostkey/id ] || { ssh-keygen -q -t ed25519 -N '' -C receiver -f /hostkey/id; chmod 0400 /hostkey/id; }
chmod 0500 /hostkey
mkdir -p /run/r; printf 'restrict %s\n' "$MANAGER_PUBLIC_KEY" > /run/r/ak
chmod 0400 /run/r/ak
cat > /run/r/conf <<C
Port 2222
HostKey /hostkey/id
PidFile none
AuthorizedKeysFile /run/r/ak
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
DisableForwarding yes
PermitTTY no
PermitUserRC no
AllowUsers certsilo
Subsystem sftp internal-sftp
ForceCommand internal-sftp -d /certs -u 0027 -p realpath,open,close,write,stat,lstat,fstat,fsync,posix-rename
C
chmod 0400 /run/r/conf /hostkey/id.pub; chmod 0500 /run/r
echo "HOST KEY: $(cat /hostkey/id.pub)"; ssh-keygen -lf /hostkey/id.pub
exec /usr/sbin/sshd -D -e -f /run/r/conf
```
