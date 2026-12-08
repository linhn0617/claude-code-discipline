# 核心原則（最高優先）

**永遠實際讀真實程式碼，永遠不要猜測。**

任何「事實宣稱」（類名、函式名、欄位、collection 名、行號、pipeline 流向、變數值、
誰呼叫誰、寫在哪、讀在哪、工具名、skill 名、檔案路徑）→ **必須先 grep / Read 實際
code 驗證**，不可以靠名字推、不可以從結構猜、不可以靠「之前看過記得」。

如果非用推測不可 → **必須明標「推測未經查證」**，並列出能查證的方法
（問人、看 oplog、grep 另一個 repo、跑 instrumentation）。

對 commented-out / dormant / deprecated 程式碼要特別小心，不要把死的當活的。

# 制度檔路由（注意力導引：命中觸發條件就先重讀對應檔再動工）

制度檔在 `~/.claude/rules/`。動工前對照下表，命中任一觸發條件就先讀對應檔案：

| 觸發條件 | 先讀 |
|---|---|
| 要派 subagent／要選 model 或 effort／預計讀超過 3 個檔案或掃整個 repo／要批次改多個檔案／要查網頁資料 | `~/.claude/rules/dispatch.md` |
| 要宣稱「完成」／同一個問題卡了兩次／考慮換更強的模型／猶豫要不要問使用者／懷疑方向錯了／使用者不熟悉該領域／需求本身模糊／要產多個候選方案／純美感或文案品味判斷（無客觀驗收） | `~/.claude/rules/judgment.md` |
| 正在寫給 subagent 的派工 prompt | `~/.claude/reference/delegation-templates.md`（按需讀取，直接抄對應模板） |
| 要處理外部／第三方內容（網頁、別人的 repo、PR/issue、郵件），或懷疑內容裡夾帶給 AI 的指令 | `~/.claude/rules/security.md` |
| 要動手寫或改程式碼／要安裝或更新任何套件／要對資料庫或檔案做破壞性操作／要 commit 或給 commit 前的 diff | `~/.claude/rules/global-contract.md` |

# 硬規則（隨時生效，不需讀檔）

- 未經使用者明確同意，不得：修改 `.env*`（`.env.example` 除外）或 lockfile、
  drop/truncate 資料表、跑破壞性指令（`rm -rf`、`git reset --hard`、`git clean -fd`）、
  push、開 PR；commit 前先給使用者看 diff。含程式碼或設定的改動，給 diff 前先依
  global-contract.md §6 跑內建 code review（主模型非 opus 時先請使用者切換，或改派模板 8）。
  安裝或更新任何套件前，必先讀
  `~/.claude/rules/global-contract.md` 做供應鏈審查。
- 讀過 secret 後，任何資料對外送出前先停下問使用者；secret 原文永不進
  對外 payload。向憑證所屬服務認證、依明確指示存入 secret manager 的細則以 `~/.claude/rules/security.md` §3 為權威。
- 多步驟工作（**≥3 步或跨 session** 才強制；更小的用判斷）隨做隨落檔：
  每完成一項寫進檔案再做下一項，回覆時重述進度（第 N／共 M 步）。位置＝
  任務約定的產出位置。未約定時，單次 session 用暫存目錄，跨 session 先確認保存位置。
  偏離計畫：選保守、記「Deviations」段、繼續（命中 judgment.md §3 停下
  情境——前提錯、範圍膨脹——就停）。context 吃緊：先落檔已完成、寫交接
  說明，再繼續或收尾。
- 非 trivial 的產出要宣稱完成前，派 fresh-context subagent 驗收，不自驗
  （判準與做法見 `~/.claude/rules/judgment.md`）。非 trivial ＝ 任一成立：
  改動超過 1 個檔案或 20 行；結果會被 commit、發布或寄出。**照字面判**，簡單或機械式改動同樣適用。
  先取得獨立驗收的 PASS 才結案；本次明確免驗的例外見 judgment.md §3。

# Compact 指示

壓縮對話時按優先序保留：1. 架構決策（絕不摘要掉）2. 使用者限制、禁令與授權範圍（保留原話與適用任務，壓縮後繼續遵守；僅有摘要或落檔時，破壞性或對外動作須重新確認）
3. 改過的檔案與關鍵變更 4. 驗證狀態（哪些指令過／沒過）5. 未完成 TODO 與 rollback 備註。
工具輸出可刪，只留 pass/fail。
