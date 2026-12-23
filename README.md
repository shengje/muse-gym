# MuseGym（muse-gym）

單人使用的健身紀錄 PWA，部署在 Cloudflare Workers（static assets）+ D1（免費額度內）。
這是我與小哆啦（我的 Muse 助理）共同完成的作品，帶有紀念性質——「MuseGym」這個名字就是這麼來的。
前端 fork 自 [DuarteSantos8/openGym](https://github.com/DuarteSantos8/openGym)（版本 1.4.7），
後端是本 repo 自寫的最小同步 API（單用戶、整份 state 文件同步、前端負責 merge）。

## 授權（AGPL-3.0）

- 本專案以 **GNU AGPL-3.0** 授權，完整條文見 [LICENSE](LICENSE)；上游版權與第三方聲明見 [NOTICE.md](NOTICE.md)
  （openGym © Duarte Santos；身體圖幾何來自 MIT 授權的 MuscleMap）。
- 因為是修改版並架成網路服務，依 AGPL 必須公開對應原始碼——把這個 repo 放到公開 GitHub 即可滿足。
- **動作媒體（圖片/動畫）未打包、未包含在本 repo**：上游 `catalogue/media/` 是 Gym visual 的商業授權素材，
  不在 AGPL 範圍內，第三方無權再利用。本 fork 完全不含這些檔案，動作圖示會缺圖（以文字呈現）。
  動作名稱/說明/步驟文字包則保留 zh-TW 與 en（見下方裁剪說明）。

## 架構

```
瀏覽器 / iOS 主畫面 PWA
  │  同源
  ├─ 靜態檔：Workers static assets（frontend/dist，Vite build，binding ASSETS）
  └─ /api/*：Worker（worker/index.js → functions/api/[[path]].js 共用 handler）
                └─ D1（binding: DB）state / auth / tokens / state_history
```

- 同步模型沿用上游：整份 profile 文件（routines、week、workouts…）存在 localStorage，
  變更後 debounce 推送 `PUT /api/data`（帶 `baseRev/baseWid` 樂觀鎖）；衝突回 409 + 伺服器文件，
  前端用 `mergeStates` 合併後重推。每 30 秒 poll `GET /api/data/rev`。
- 後端 endpoint（10 個合約 + 1 個首次設定）：
  `health`、`config`、`login/password`、`register/password`（僅首次）、`logout`、`me`、
  `data` GET/PUT、`data/rev`、`token/data` GET/PUT。
  Coach、admin、media、OIDC、passkey 等上游功能後端不實作，`/api/config` 不宣告對應旗標，
  前端自動隱藏；未知路徑一律 404。
- 休息結束推播（Web Push，2026-12-23）：`push/public-key|subscribe|unsubscribe|status|test|rest-timer(/cancel)`。
  VAPID（RFC 8292）+ aes128gcm 加密（RFC 8291）在 `functions/api/push.js` 用 WebCrypto 實作；
  訂閱存 D1 `push_subscriptions`；排程用 Durable Object（`RestTimerDO`，一裝置一物件、SQLite-backed、
  免費方案可用）的 alarm 在休息結束時送出，內容含下一組資訊。金鑰存 Worker secrets
  `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`。使用者在 App 設定 → 通知開啟並授權。
- D1 資料表（`schema.sql`）：
  - `state`：一列整份 JSON + `rev`/`wid`；PUT 用 `UPDATE ... WHERE rev = ?` 做原子樂觀鎖。
  - `auth`：一列，密碼以 PBKDF2-HMAC-SHA256（100k iterations）雜湊儲存。
  - `tokens`：API token 只存 SHA-256 雜湊（給 Muse 改課表用）。
  - `state_history`：每次寫入留一份，保留最近 50 版，當回復安全網。
- Session：HMAC 簽章到期時間戳 cookie（HttpOnly、Secure、SameSite=Lax、30 天），
  簽章金鑰來自環境變數 `SESSION_SECRET`，不需 session 表。
- Token 寫入（`PUT /api/token/data`）是 scoped 合併：只覆蓋送來的頂層 key，其餘保留；
  伺服器會自動補 stamp（routine `_ts` 與逐欄位 `_f`、`edited.week/dayPlan`、文件 `_ts`），
  讓手機離線 merge 不會把 token 改的課表蓋回去（第二階段實測結論）。
  注意 routines 是整包取代：改課表時要送完整的 routines 陣列。
  文件不存在（手機還沒首次同步）時 token GET/PUT 回 409 `not-synced`。

## Fork 修改清單（相對上游 1.4.7）

前端（`frontend/`，盡量小改以利日後合併上游）：

1. `src/views/Login.jsx`：`SHOW_PASSKEY = false` 隱藏所有 passkey 入口，密碼登入為主；
   移除「瀏覽器不支援 passkey」提示卡與 Lost access 入口（後端無 recovery 端點）。
2. 改名「MuseGym」：`public/manifest.json`（name/short_name）、`index.html`（title、
   apple-mobile-web-app-title、boot 錯誤訊息）、`src/components/BrandLogo.jsx`（字標文字，圖形保留）。
3. 語系裁剪（只留 zh-TW / en）：語系包走 `import.meta.glob` 懶載入，刪檔即不打包；
   - `src/locales/`：只留 `zh-TW.js`（en 是原始字串，本來就沒有 en 包）
   - `src/exercise-names/`：只留 `zh-TW.js`
   - `src/instr/`：留 `en.js` + `zh-TW.js`
   - `src/exercise-desc/`：只留 `en.js`（上游沒有 zh-TW 說明包，只有簡中 `zh.js`，已裁掉，說明顯示英文）
   - `src/admin-locales/`：留 `zh.ts`（上游無 zh-TW admin 包；admin 介面實際上不會出現，見下）、刪 `it.js`
   - 連動修改：`src/lib/i18n-core.ts` 的 `LANGS`/`DATE_LOCALES`/`DERIVED_LOCALES`/`RTL_LANGS`、
     `src/lib/catalogue-langs.js`、`src/lib/admin-i18n.js`，語言選單只剩 English / 繁體中文。
   - 效果：dist 從 53MB / 257 檔降到 **9.3MB / 181 檔**（本機 build 實測）。
4. 未帶入的東西：上游前端測試檔（`*.test.*`）、Capacitor 的 android/ios/garmin/resources、
   catalogue 媒體素材、node_modules/dist。`api/coach/core/` 有帶入（前端有 import，路徑關係需維持
   `app/api/coach/core`），但 Coach UI 因 config 不宣告而隱藏。
5. `frontend/public/_redirects`（SPA fallback）與 `_routes.json`（只有 `/api/*` 進 Functions）新增。
6. `package.json`：改名、scripts 只留 dev/build/preview/typecheck（相依與 lockfile 未動，
   `npm ci --ignore-scripts` 可直接用）。

後端與部署檔（全新）：`functions/api/[[path]].js`、`schema.sql`、`wrangler.toml`、`tests/`。
使用者物件回 `admin: false`，所以 admin 介面不會出現。

## 本機驗證

```bash
cd frontend && npm ci --ignore-scripts && npm run build   # 產出 dist/（約 9.3MB）
cd .. && node tests/backend.test.mjs                      # 後端邏輯測試（Node >= 22）
```

`tests/backend.test.mjs` 用 `node:sqlite` 假造 D1 的 prepare/bind/first/run/batch 介面
（schema 直接讀 `schema.sql`），跑完整條鏈：首次註冊（邀請碼把關）、錯密碼 401、登入、
未同步 token 409、PUT/GET、過期 baseRev 409、token 改課表（伺服器補 stamp）、
手機離線 merge（用前端真正的 `mergeStates`）不蓋回去、gzip PUT、logout 等，共 36 項。

## 部署步驟（Cloudflare Workers + D1）

1. **建 GitHub repo**：把本目錄推到公開 repo（AGPL 要求公開原始碼）。不要把任何 secret、
   密碼、token、真實資料 commit 進去（`.gitignore` 已擋 node_modules/dist/.wrangler/.dev.vars）。
2. **建 D1**：Cloudflare dashboard → Workers & Pages → D1 → 建立資料庫（名稱如 `muse-gym`），
   記下 database_id，填進 `wrangler.toml` 的 `database_id`（取代 placeholder）。
3. **套用 schema**：`npx wrangler d1 execute muse-gym --remote --file=schema.sql`
   （或在 dashboard 的 D1 console 貼上 `schema.sql` 執行）。
4. **建 Worker 並連接 repo（Workers Builds）**：Workers & Pages → Create → Import a repository，
   選該 repo，專案名 `muse-gym`：
   - Build command：`cd frontend && npm ci --ignore-scripts && npm run build`
   - Deploy command：`npx wrangler deploy`
   - Preview command：`npx wrangler versions upload`
   - Root directory：repo 根目錄（`wrangler.toml` 在根目錄，內含 assets 與 D1 binding 設定）
5. **綁定 D1**：已寫在 `wrangler.toml`（binding `DB`）；首次部署前確認 `database_id` 是步驟 2 的資料庫。
6. **設 secret**：Worker → Settings → Variables and Secrets（加密）：
   - `SESSION_SECRET`：長隨機字串（例如 `openssl rand -hex 32` 的輸出）
   - `INITIAL_PASSWORD`：自己想一組一次性邀請碼，首次註冊要用，註冊完就刪掉這個變數
   - `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY`：Web Push 金鑰對（P-256，base64url）
7. **部署**：push 到 GitHub 觸發 Workers Builds，或本機 `npx wrangler deploy`。
   部署後開 `https://muse-gym.sjh-tw.workers.dev/api/health` 應回 `{"ok":true,...}`（正式站：https://muse-gym.sjh-tw.workers.dev）。
   （2026-12-22 設定完成：Workers static assets 路線、D1 與 secret 已就緒，
   之後每次 push 到 main 都會自動 build + deploy。）
8. **首次登入設密碼**：開站 → 「建立新個人檔案」→ 填名字、自訂密碼（至少 8 字元）、
   邀請碼填步驟 6 的 `INITIAL_PASSWORD`。註冊成功即登入；之後註冊端點自動關閉（403）。
   回到 dashboard **刪除 `INITIAL_PASSWORD` 變數**。
9. **加到 iPhone 主畫面**：Safari 開站 → 分享 → 加入主畫面（manifest 已設定 standalone）。
10. **發 Muse token**（讓助理能改課表）：本機產生隨機 token、算 SHA-256 雜湊後寫進 D1，
    明文 token 只交給助理保管、不要進 repo：
    ```bash
    TOKEN=$(openssl rand -base64 32)
    HASH=$(printf %s "$TOKEN" | shasum -a 256 | cut -d' ' -f1)
    npx wrangler d1 execute muse-gym --remote \
      --command "INSERT INTO tokens (id, name, token_hash, created_at) VALUES ('muse', 'Muse', '$HASH', $(date +%s)000)"
    echo "$TOKEN"   # 把這串交給助理後，終端紀錄自行清除
    ```
    撤銷 token：`DELETE FROM tokens WHERE id = 'muse'`。
11. **匯入歷史備份**：先在手機 PWA 登入並完成一次同步（建立文件、rev=1），
    再用 App 內建的匯入功能匯入舊 OpenGym 備份 JSON，匯入後會自動推送上後端。
    （不要直接寫 D1 塞文件：格式/stamp 需經前端 merge 驗證，走 App 匯入最安全。）
    平行試用一週、確認同步穩定後再正式搬家。

## 資料備份

- D1 本身有 Time Travel（可回復到過去 30 天內的任一時間點，dashboard 操作）。
- `state_history` 保留最近 50 版文件；要回復某一版：
  `SELECT doc FROM state_history WHERE rev = ?` 取出後，經 token API 以目前 rev 為 baseRev 寫回
  （或請助理代勞）。
- 定期把目前文件匯出留底（明文含個人訓練資料，存私人位置、不要進 repo）：
  `npx wrangler d1 execute muse-gym --remote --command "SELECT doc FROM state WHERE id = 1" --json > backup.json`
- App 內也有匯出/匯入備份功能，可在手機上另存一份。

## 已知限制 / 之後可做

- 無 passkey/Face ID 登入（密碼 + 30 天 session 先行）；網域固定後可再加 WebAuthn。
- Web Push 需手機有網路且已在設定開啟通知；推播經 Apple 通道，通常數秒內到、不保證準時。
- 動作圖示缺圖（媒體未打包，見授權說明）。
- 單用戶設計：auth/state 各一列，多人使用需改 schema 與後端。
- PBKDF2 100k iterations 是 Workers 免費額度下的取捨；登入頻率低，風險可接受。
