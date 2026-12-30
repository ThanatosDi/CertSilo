# TODO

## 晚點實作

- [ ] Deploy hooks 第一階段：主機沒有換上新憑證（`deploy.stale`）、Token 即將到期、Token 異動時發送通知（[#34](https://github.com/ThanatosDi/CertSilo/issues/34)）
- [ ] Deploy hooks 第二階段：以 SSH 送憑證到連不到 CertSilo 的主機。確認確實有這種主機後才開始
  - 底線：CertSilo 不能取得目標主機的 root、shell、任意命令或 Docker socket；必須確認目標主機的身分；新增目標需輸入密碼與兩步驟驗證碼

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
