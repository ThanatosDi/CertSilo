# TODO

## 待實作

- [ ] 編輯憑證的網域 / 金鑰類型 / ACME account（目前只能換 DNS Provider，其餘需刪除重建）
- [ ] 撤銷憑證（刪除憑證不會向 CA 撤銷）
- [ ] 前端：Secret manager 編輯（更換認證，例如 Proton Pass PAT renew 後的新 token；API `PATCH` 已支援）

## 晚點實作

- [ ] 角色權限：目前所有帳號權限相同（例如唯讀帳號、限制誰能看私鑰）
- [ ] Web UI 使用者管理：目前只能用 `certsilo user` CLI
- [ ] Audit log 保留期限 / 清理：目前永久保留

- [ ] 通知（Email / Slack / Webhook）：簽發 / 續期失敗時觸發（`backend/src/certsilo/worker/tasks.py` 的 `TODO: notify`）
- [ ] Proton Pass PAT 到期提醒：PAT 有強制期限（最長 1 年），到期前通知更新
- [ ] Deploy hooks：憑證更新成功後執行（reload 服務、推送到目標主機等）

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
