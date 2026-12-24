# TODO

## 待實作

- [ ] 編輯憑證的網域 / 金鑰類型 / ACME account（目前只能換 DNS Provider，其餘需刪除重建）
- [ ] 撤銷憑證（刪除憑證不會向 CA 撤銷）

## 晚點實作

- [ ] 角色權限：目前所有帳號權限相同（例如唯讀帳號、限制誰能看私鑰）
- [ ] Web UI 使用者管理：目前只能用 `certsilo user` CLI

- [ ] 通知（Email / Slack / Webhook）：簽發 / 續期失敗時觸發（`backend/src/certsilo/worker/tasks.py` 的 `TODO: notify`）
- [ ] Proton Pass PAT 到期提醒：PAT 有強制期限（最長 1 年），到期前通知更新
- [ ] Deploy hooks：憑證更新成功後執行（reload 服務、推送到目標主機等）
- [ ] Docker secrets（`compose.yml`）：`CERTSILO_ENCRYPTION_KEY`、DB 密碼、Redis 密碼改用 `/run/secrets` 的檔案，不出現在 `docker inspect`
  - `config.py` 設定 `secrets_dir`（目錄存在才設）；檔名為 `CERTSILO_<欄位名>`。環境變數優先於 secret，空字串也算，所以 compose 要整行刪除，不能留 `${X:-}`
  - 非 Swarm 時沿用 host 的檔案權限，`uid` / `gid` / `mode` 無效；`certsilo` 以 UID 10001 執行，必須讀得到
  - `POSTGRES_PASSWORD_FILE` 只在第一次初始化時生效，且不能與 `POSTGRES_PASSWORD` 同時設定
  - 搬移既有部署時，`CERTSILO_ENCRYPTION_KEY` 的值必須完全相同；`secrets/` 需加進 `.gitignore` 與 `.dockerignore`
- [ ] Redis 密碼（`compose.yml`）：目前無驗證，但沒有對外開放 port
  - 不要用 `sh -c "exec redis-server ..."`：會跳過官方 entrypoint 的降權，以 root 執行。先寫入含 `requirepass` 的設定檔，再 `exec docker-entrypoint.sh redis-server <設定檔>`
  - healthcheck 不能只用 `redis-cli ping`：未驗證時 exit code 仍是 0

## 待驗證（需真實帳號）

- [ ] 成功簽發的完整流程：目前只用假 DNS token 驗證過失敗路徑（錯誤寫入 `last_error`），尚未在 LE staging 以真實 DNS 跑出憑證、寫入 `not_after`、狀態變 `valid`
- [ ] 續期：`scan_renewals` 挑出到期憑證並以 `lego run` 續期
- [ ] Proton Pass：以真實 PAT 驗證 login → `item view` → logout 整個 session cycle
  - `item view pass://vault/item/field` 的輸出依 Dockhand 原始碼實作為「值 + 換行」，尚未用真帳號確認
  - PAT 權限需涵蓋目標 vault / item
- [ ] Google Cloud Secret Manager：以真實 service account 驗證 `access_secret_version`
- [ ] 1Password：以真實 service account token 驗證 `secrets.resolve`
- [ ] Bitwarden Secrets Manager：以真實 machine account token 驗證 `secrets().get`（目前只驗證過認證錯誤處理）

## 已知限制

- Proton Pass 的 session lock 是單一容器內的 file lock：同一個 `certsilo` container 內的 API 與 worker 會互相等待，但不涵蓋其他 container 或主機使用同一個 PAT
