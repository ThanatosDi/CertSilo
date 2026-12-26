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
