# TODO

## 晚點實作

- [ ] 角色權限：目前所有帳號權限相同（例如唯讀帳號、限制誰能看私鑰）
- [ ] Web UI 使用者管理：目前只能用 `certsilo user` CLI

- [ ] Proton Pass PAT 到期提醒：PAT 有強制期限（最長 1 年），到期前通知更新
- [ ] Deploy hooks（暫緩）：簽發或續期後，以 SSH 把憑證送到目標主機並 reload 服務
  - 底線：CertSilo 不能取得目標主機的 root、shell、任意命令或 Docker socket；固定 host key；新增目標需輸入密碼與兩步驟驗證碼
  - 傾向的做法：OpenSSH 內建的 `internal-sftp`，目標主機不需要自訂腳本。只允許在固定目錄更換一個檔案（憑證與私鑰合併的 PEM），寫入暫存檔後以 `posix-rename` 取代，再以 TLS 連線比對指紋，確認已生效
  - 設定方式：專用使用者（chroot，由 systemd path unit 執行 `nginx -t` 與 reload），或接收憑證的 container（沒有合適的現成 image，需自行發布）。兩者協定相同，都已在測試 container 驗證可行；第一次設定專用使用者需要 root
  - systemd 注意事項：`PathChanged=` 指向 symlink 時，更換 symlink 不會觸發；service 需要 `StartLimitIntervalSec=0` 與短暫的 `sleep`，否則連續部署後 path unit 會停止監看
  - 代價：目標主機不檢查網域、憑證鏈與新舊，不會自動切回舊憑證，也沒有檔案大小限制，須由 CertSilo 送出前檢查。另一種做法是固定命令加腳本（`cert-receive`），檢查較完整但設定較多
  - 研究紀錄：`docs/deploy-hooks/`（`sftp-research.md` 為傾向的做法，`ssh-command-design.html` 為固定命令加腳本的設計與架構圖）
  - 待決定：能否接受上述代價；是否發布並維護 image；一台主機有多張憑證時，共用一個使用者或每張一個；無法以 TLS 確認的目標是否允許啟用
- [ ] Docker secrets（`compose.yml`）：`CERTSILO_ENCRYPTION_KEY`、DB 密碼、Redis 密碼改用 `/run/secrets` 的檔案，不出現在 `docker inspect`
  - `config.py` 設定 `secrets_dir`（目錄存在才設）；檔名為 `CERTSILO_<欄位名>`。環境變數優先於 secret，空字串也算，所以 compose 要整行刪除，不能留 `${X:-}`
  - 非 Swarm 時沿用 host 的檔案權限，`uid` / `gid` / `mode` 無效；`certsilo` 以 UID 10001 執行，必須讀得到
  - `POSTGRES_PASSWORD_FILE` 只在第一次初始化時生效，且不能與 `POSTGRES_PASSWORD` 同時設定
  - 搬移既有部署時，`CERTSILO_ENCRYPTION_KEY` 的值必須完全相同；`secrets/` 需加進 `.gitignore` 與 `.dockerignore`
- [ ] Redis 密碼（`compose.yml`）：目前無驗證，但沒有對外開放 port
  - 不要用 `sh -c "exec redis-server ..."`：會跳過官方 entrypoint 的降權，以 root 執行。先寫入含 `requirepass` 的設定檔，再 `exec docker-entrypoint.sh redis-server <設定檔>`
  - healthcheck 不能只用 `redis-cli ping`：未驗證時 exit code 仍是 0
- [ ] PostgreSQL CI：目前 PR 不會自動跑測試，並行與 migration 測試也不在 repo 內
  - 後端測試用 SQLite，`FOR UPDATE` 無效，只能驗證呼叫順序
  - 並行測試：啟用兩步驟驗證、同一驗證碼、同一備用碼、登入驗證碼的次數上限
  - migration 測試：upgrade / downgrade，以及 model 與 migration 一致
- [ ] `certsilo user disable-2fa` 清除未完成的設定：只做過設定、尚未啟用的帳號，目前會回報未啟用並結束，留下加密過的金鑰（不影響登入，重新設定時會覆蓋）

## 待驗證（需真實帳號）

- [ ] 續期：`scan_renewals` 挑出到期憑證並以 `lego run` 續期
- [ ] Proton Pass：以真實 PAT 驗證 login → `item view` → logout 整個 session cycle
  - `item view pass://vault/item/field` 的輸出依 Dockhand 原始碼實作為「值 + 換行」，尚未用真帳號確認
  - PAT 權限需涵蓋目標 vault / item
- [ ] Google Cloud Secret Manager：以真實 service account 驗證 `access_secret_version`
- [ ] 1Password：以真實 service account token 驗證 `secrets.resolve`
- [ ] Bitwarden Secrets Manager：以真實 machine account token 驗證 `secrets().get`（目前只驗證過認證錯誤處理）

## 已知限制

- Proton Pass 的 session lock 是單一容器內的 file lock：同一個 `certsilo` container 內的 API 與 worker 會互相等待，但不涵蓋其他 container 或主機使用同一個 PAT
