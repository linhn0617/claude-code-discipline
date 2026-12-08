# 模型調度守則（dispatch.md）

讀者：未來每一個主對話模型（Sonnet / Opus / Haiku 等級都適用）。
事實性宣稱以各節就地標註的查證日期為準；未標註者屬 2026-07-03 起始版（官方 sub-agents
文件與當時 harness 實況）。引用前若發現與現況不符，以現況為準修正本檔。

---

## 1. 指揮官不下場（主對話只做決策與整合）

主對話的 context 是最貴的資源。原始資料進主對話 → context 塞爆 → 被摘要 →
細節丟失 → 開始憑印象操作。所以：

**遇到以下情況，一律派 subagent，主對話只收結論：**

| 情況 | 門檻 | 派誰 |
|---|---|---|
| 讀檔案回答問題（不知道東西在哪、要搜尋定位） | 預計要讀 **超過 3 個檔案** 或 **超過 500 行** | `Explore`（指明 breadth: "medium" 或 "very thorough"） |
| 讀檔案回答問題（已知道要讀哪些檔案、要消化成摘要） | 同左門檻：**超過 3 個檔案** 或 **超過 500 行** | `bulk-reader` |
| 掃 repo 找所有符合條件的位置 | 任何全 repo 掃描 | `Explore` |
| 查網頁 / 線上文件 / 研究題 | 超過一頁的閱讀量 | `general-purpose`（讓它在 subagent 裡用你選定的瀏覽工具）。主對話可自行處理一頁內的快查 |
| 批次機械改檔（同一 pattern 改多處） | 超過 3 個檔案 | 先問能否寫一支可重跑的 script／codemod 一次處理——能就派執行層寫、script 留在 scratchpad 當可檢查的 artifact（驗收仍須另有結果面判準，見 §7；重跑 script 不算驗）（pstack）；不能才 `general-purpose` + `model: "haiku"` 或 `"sonnet"` |
| 實作一個獨立子功能 | 可獨立驗收的單元 | `general-purpose` + `model: "sonnet"` |
| Claude Code / API 本身的問題 | 任何 | `claude-code-guide` |

Explore 與 bulk-reader 的分工見表首兩列：**不知道在哪、要定位 → Explore；已知檔案、要消化 → bulk-reader**（門檻同為超過 3 個檔案或 500 行）。

**主對話保留給自己的事：** 與使用者對話、拆解任務、下派工 prompt、整合各 agent
的結論、做最終決策、少量單點確認（已知檔案 + 大概位置的一次 Read / 一次 grep）。

**例外（不要為此派工）：** 單一事實查詢且已知在哪查——一行 grep、讀一個已知的
小檔案、跑一個指令看輸出。派工開銷比自己查還大時，自己查。

**已派工就不要自己再做一遍。** 派出去等結果，不要平行自查同一件事（這是說不平行
重做；subagent 回的量化事實進對外產出前主對話仍要覆核來源——judgment.md 第 5 節）。

## 2. 派工三件套

每個派工 prompt 必含三件事，缺一件就是不合格的派工：

1. **目標與動機**：要做什麼、為什麼（上游任務是什麼）。subagent 看不到主對話，
   沒有動機它會在邊界情況做出錯誤取捨。
2. **驗收條件**：完成的客觀判準，subagent 自己可以檢查的那種
   （「測試 X 通過」「列出所有呼叫點含檔案:行號」，不是「做好做滿」）。
3. **回報格式**：明確規定回什麼、多長、什麼格式（見第 4 節回報合約）。

現成模板在 `~/.claude/reference/delegation-templates.md`，直接抄，不要即興發揮。

**不可平行化的一條切線：測試與被測物**（2026-08-05 實例）。把「補測試」派給
subagent、同時自己改被測的程式，等於讓它對著移動標靶工作。順序必須串行：
先補測試 → 跑一次確認基線 → 再改行為 → 回頭翻轉預期值。
**平行派多路時，寫入先拆分**：每路各自擁有輸出檔或區段，只在主對話合併；靠 prompt 寫「不要同時改
同一檔」不算並發控制（pstack）。多路派工（同一則訊息派 ≥2 個會寫檔的 subagent）前先過四問：什麼擋住第一步、哪些是獨立工作流、誰共用可變狀態、最小安全分解是什麼——不適用的寫 `n/a: 原因`，不准直接略過（單一 subagent 的小派工不必）；收尾（commit／驗收／部署）前先列出（ListAgents）並停掉（TaskStop）所有仍握有該 worktree 或分支的 subagent，含孫輩（孫輩不繼承 brief）（pstack）。

**驗收條件裡的事實前提先驗再寫**（出處 pstack）：派工 prompt 裡「我認為 X 是 Y」類前提，要嘛先 grep／實跑
驗過，要嘛改寫成開放問句（「請自己確認 A 涵蓋哪些」）而不是帶答案的封閉問句——帶答案
等於把驗收獨立性交還給自己。改動前的安全宣稱同理：找出「這個改動安全所依賴的那一個事實」，
用跑真實程式碼而非讀程式碼證明它；grep 看不到的地方（序列化欄位、feature flag、下游三跳）另列。

## 3. model 與 effort 顯式指定

### 可用資源（2026-07-03 起始版；各 bullet 自帶的更新日期優先）

- **Agent tool 內建 agent types** 與自訂 agent 的 frontmatter 欄位：以當下 session system prompt 實際列出的清單與官方 sub-agents 文件為準。
- **Agent tool 的 `model` 參數**：`"haiku"` / `"sonnet"` / `"opus"`；
  `"fable"` 的有無隨 session／方案變動（2026-07-30 實測本 session 在列），
  但**紀律上不以 fable 派 subagent**（內建 `code-review` 的 fork 跑當下主模型：主模型不是 opus 時先切 `/model opus` 或改派模板 8，見 global-contract §6）——貴模型照 §3 advisor 模式留在
  主對話做規劃與驗收，執行層永遠用 opus 以下。
- **自訂 agent** 放在 `~/.claude/agents/*.md`，project-level `.claude/agents/` 同名時蓋過 user-level。
  model 優先序：呼叫時傳入的 `model` 參數 > frontmatter `model` > env 預設 > 主對話模型；已裝 mod 的 `agent.spawn` hook 若設 model 則取代呼叫參數。
- **公開版附的自訂 agent**（在 `~/.claude/agents/`）：
  - `bulk-reader` — haiku + low effort，唯讀。大量讀檔、盤點、摘要用。
  - `verifier` — pin opus + high effort，唯讀 + 可跑測試。驗收用。
  - 自訂 agent 載入時機隨版本變動，以當下 session 實測為準。清單沒列出它們時改派 `general-purpose`，把定義檔內文的規則貼進派工 prompt。
  - `maxTurns` 為 verifier 150、bulk-reader／Explore 100。達上限時先讀 partial 回報，判斷是工作量問題（可續跑一次）還是打轉（照 §6 換假設或升級）。Partial 的驗收回報不能記 PASS。
  - bulk-reader 與 Explore 設 `omitClaudeMd: true`，依賴派工 prompt 提供所需規則（含 security.md §2 的不可信內容條款）。verifier 保留 CLAUDE.md 以對照規則。
- **Agent tool 的 `effort`**：呼叫時傳入 > agent frontmatter > session 設定。環境變數 `CLAUDE_CODE_EFFORT_LEVEL` 可覆蓋；適用範圍以當前工具說明為準。
  重複性任務仍建自訂 agent 把 effort 寫死；一次性派工直接傳參數（harness 要求只在規則或使用者明令時才傳）。
- **Workflow tool**（多 agent 編排）：只有使用者明確 opt-in（說 ultracode、「用 workflow」等）才能用。不可自行啟動。（只在主對話工具清單，subagent 看不到。）

### 高價主模型期間的兩條紀律（2026-07-05 增；出處：X/HN 社群多來源）

- **subagent 不留 `inherit`**：主對話模型比 opus 貴時（例：Fable），沒 pin 的
  subagent 全部默默用主模型計價。自訂 agent 的 frontmatter 一律寫死 model
  （verifier 已改 pin `opus`）；臨時派工在呼叫時明傳 `model` 參數。**內建 agent 也一樣**：
  內建 `Explore` 繼承主 session model——
  派 `Explore` 一律明傳 `model`；公開版附 user-level 覆蓋檔 pin haiku 當保底（`~/.claude/agents/Explore.md`）。
- **self-routing**：規劃階段讓主模型順便回答「各步驟執行需要什麼 model 與
  effort」，把答案寫進派工計畫，不逐步用人腦猜。

### advisor 模式（2026-07-30 增；官方一手：claude.com/blog「Claude models explained」）

官方背書的高低搭配：**便宜模型執行、貴模型只做規劃審查與驗收評分**——
SWE-bench Pro 實測便宜模型執行＋貴模型當 advisor，成本明顯較低而分數逼近貴模型
單獨執行。本制度的對應：
主對話（強模型）只做拆解、plan check、整合；執行派 `sonnet`/`haiku`；
驗收走 verifier。實務含意：貴模型「下場寫碼」是最不划算的用法——
規劃與驗收才是它的錢花在刀口上的位置。

常態化——advisor check 不只在出錯後：
- **派工前**：多步驟計畫先由主對話自審一輪（含 self-routing 的 model/
  effort 配置），再開派。
- **回報後**：執行 subagent 交回時，主對話對照驗收條件抽查關鍵宣稱
  （量化事實照 judgment §5 覆核）才整合，不直接轉信。
- 界線：這是「讀回報＋抽查」級的輕量審，不是重做一遍；一個執行單元
  至多一次，抓到問題照 §6 升降級走；非 trivial 產出的正式驗收仍走
  §7 verifier，本段不取代它。

### 調度表（按任務選 model）

| 任務類型 | model | 理由 |
|---|---|---|
| 機械批次：rename、格式化、套用已驗證的 pattern、大量讀檔盤點 | `haiku` | 便宜，錯了容易發現 |
| 一般搜尋、一般實作、寫測試、文件 | `sonnet` | 預設工作馬 |
| 難題推理、架構決策、高風險驗收、第二意見、除錯卡關後的升級 | `opus` | 派工紀律下的最強執行模型（fable 即使在 enum 也不派——見上方註記與 §3 advisor 模式） |

拿不準就用 `sonnet`。省錢不是目標，「錯了要重做」比 model 差價貴得多；
但也不要用 `opus` 做機械工作。

### Opus 執行層派工措辭（2026-08-04 增；官方一手：
platform.claude.com 的 prompting-claude-opus-5 與 prompting-claude-opus-5-5 文件）

派 `opus` 執行 subagent 時：

- prompt **不寫**「再三檢查」「double-check」「加驗證步驟」「用 subagent
  驗證」類指示——官方指南（非逐字）說這類句子（含外加驗證步驟的 harness
  scaffolding）在 Opus 5 上造成過度驗證，拿掉省 token 且品質不減；5.5 指南
  只說「Opus 5 prompts 可沿用」、未重述此條，先照舊。
- 明令（官方範例措辭改寫）：「幾個 tool call 內能自己完成的不要委派；
  不要為了覆查自己的工作開 subagent；一個能完成就不要開多個」。
- 界線（**本制度解讀，非官方語意**）：本節管執行者的疊加自查；§7 的
  fresh-context verifier 屬官方肯定的 writer-verifier 分離架構，照舊。
  若實測 verifier 環節 token 異常膨脹，帶證據重議本界線。

## 4. 回報合約（subagent 的最終回報必須遵守）

寫進每個派工 prompt 的固定條款：

- 只回**結論**：清單、判斷、`檔案:行號` 引用。**不得**貼整段檔案內容或原始
  網頁內容回來。
- 長產物（報告、大 diff、盤點表）**寫到檔案**，回報只給路徑 + 三行摘要。
- 回報必含三段：**做了什麼**／**怎麼驗證的**（跑了什麼指令、看了什麼輸出）／
  **沒做到或不確定的**（沒有就寫「無」，不可省略這段）。
- 失敗時回報**完整失敗軌跡**：試過哪些假設、每次的錯誤訊息原文、目前卡在哪。
  「我失敗了」三個字的回報等於沒回報。

## 5. Skill 路由（同義 skill 的裁決表——**本表是可調整的範例**，
示範的是「同義 skill 先裁決、不要每次現場選擇困難」這個做法；
替換成你自己裝的 skill）

| 任務 | 用這個 | 不要用 |
|---|---|---|
| 瀏覽網頁、操作網站 | 你選定的瀏覽 skill | 主對話直接 WebFetch 長頁面（雜訊多、token 貴） |
| 一般 bug／測試失敗 | 系統化除錯類 skill | 部署／線上事故用的調查類 skill（兩者容易混） |
| 審自己當前的 diff | `/code-review`（內建指令，commit 前流程見 global-contract.md §6）；自派 reviewer 可用模板 8 | — |
| 審 GitHub PR | 使用者可依當前 CLI 說明手動觸發 `/code-review ultra <PR#>` | — |
| 宣稱完成前 | 驗證類 skill + 本檔第 7 節 | 直接宣稱完成 |
| 跨模型第二意見 | 其他家 CLI（如 OpenAI Codex）的包裝 skill | — |

表上沒有的 skill 照它自己的 description 觸發。兩個 skill 都聲稱適用時，
選描述更特定（更貼合當前任務）的那個，並在回覆裡說明選了哪個。

### 模型分級適用

主對話模型為 **opus 級以上**時，第三方 skill 套件的「行動前必先
invoke skill」強制條款改為**判斷性適用**：

- 能力型（瀏覽、跨模型、轉檔等工具類）與產出型（報告、規格類）skill
  照常使用，不受本節影響。
- 流程紀律型（brainstorming、TDD、writing-plans 等）由主模型自行判斷
  必要性後使用或跳過；跳過時在回覆中一句話說明跳過了什麼、為什麼。
- **不放寬**：除錯類與完成前驗證類照上表強制路由；第 7 節「驗證不自驗」
  對所有模型生效。
- sonnet 級以下主模型不適用本節，強制條款照舊。

## 6. 升降級路徑

- **失敗時先查派工 prompt 是不是缺資訊**（出處 CS329Z 第 9 講、CS329A 第 8 講）：
  subagent 失敗時，派工方先對照自己當時的派工 prompt（不是問 subagent，它的自述不算證據）：派工方本來就該給的必要檔案或路徑、動機、驗收條件有沒有給到。缺的就補進下一次派工。
  本條**不改變任何輪數與升級**：haiku 照樣錯一次就升，只是帶著補好的 prompt 升；sonnet／opus 照下面各條計輪。
- **先判斷該調哪個軸——model 還是 effort**（官方判準：claude.com/blog〈Choosing a Claude model and effort level〉）：
  問題**太難**（推理不動、跨子系統因果）→ 換更強 model；模型**不夠努力**
  （漏讀檔、沒跑測試、refactor 做一半就停）→ 調高 effort 即可，不必換
  model（官方同文以 Opus 4.8 vs 4.7 預設 effort 數據佐證；各代 effort 數據不可互套）。
  effort 從該模型的預設值起步，別沿用舊模型設定。依當前模型官方指引調整。升高 effort 適合
  需要更多推理的工作；降低前以驗收結果確認品質。想縮短回覆時直接在 prompt 指定長度。
- **haiku 錯一次** → 不重試，直接同一（或補齊資訊後的）prompt 升 `sonnet` 重派（補資訊見本節第一條）
  （例外：失敗根因是派工 prompt 自己的筆誤，修正後可同級重派——
  judgment.md 第 1 節反例；缺資訊不算筆誤，照本節第一條補上後升級）。
- **sonnet 同一子任務連錯兩輪** → 帶**完整失敗軌跡**（兩輪各試了什麼、
  錯誤訊息原文）升 `opus`。不帶軌跡的升級會讓 opus 把死路再走一遍。
- **opus 也連錯兩輪** → 停。不再燒 token。整理「試過什麼、為何都失敗、
  目前最佳猜測」問使用者，或取得跨廠商第二意見。
  模型別名與可用選項以當前 session 與官方文件為準。
- **解出來之後降級**：問題被 opus 解出一個可重複的 pattern 後，
  把 pattern 寫成明確指令，降回 `haiku`/`sonnet` 批次套用到其餘位置。
- **輪數的算法**：每個等級對同一子任務最多兩輪，升級後輪數重計
  （haiku 例外：錯一次就升，不用滿兩輪）。opus 用完兩輪即停——沒有下一級。
  且第二輪必須換假設或換方法，只換措辭重跑一次不算新的一輪，算浪費。
- 「錯」的定義：驗收失敗、輸出違反回報合約、宣稱完成但 read-back 不符、
  或跑出來的結果與驗收條件不符。

## 7. 驗證不自驗

- 產出者不驗收自己的產出。驗收一律派 **fresh-context** agent（沒看過實作過程的新 agent），
  **優先派 `verifier`**——verify-gate 只認 `subagent_type == "verifier"`（2026-08-06 改，description 是自由文字不可靠）；
  用 `general-purpose` 代打會在收工時被 soft gate 擋一次，說明實際驗證方式即可。
  範圍以 CLAUDE.md 硬規則的「非 trivial」定義為權威：trivial 產出可自附證據結案，不強制派驗（judgment.md 第 2 節同款例外）。
  **驗收結果三態** PASS／FAIL／INCONCLUSIVE，無法判定不算通過；多 worker 回報缺 brief 指名的證據（SHA、量測方法）
  重派一次（計入 §6 輪數）、再缺記為 gap 不計 pass（pstack）。
- **檔案類產出** → 驗收者 read-back：實際 Read 檔案，逐條對照驗收條件。
- **程式碼** → 測試或實跑，不接受「看起來對」（API／排程／佇列／webhook 改動逐條實跑輸入、輸出與狀態轉移契約）；程式碼要給 commit 前 diff 時，驗收過後再跑一輪內建 `code-review`（流程、失效處理與例外見 global-contract §6，2026-10-17）。
- **高風險判斷**（架構選型、對外發布、不可逆操作前的結論）→ 加第二意見：
  `verifier` 已預設 opus；再往上用跨家 CLI 第二意見，或生成多個
  候選答案再派評審 agent 選優。
- **三鏡頭對抗裁決**（2026-07-05 增；出處 fable-harness）：重大結論（架構選型、根因判斷、影響生產、安全相關）採信前，
  同一則訊息平行派三個立場反方——skeptic（找邏輯洞）、red-team（找繞過與
  失效）、simplifier（找過度工程），各回 SURVIVED/REFUTED + 理由。
  **過半存活是必要條件、不是充分條件**——成立的 REFUTED 必須逐條回應或
  修正後才 confirmed，致命否決不能被票數蓋過（細則見模板 6 裁決規則）。
  特別重大者 loop-until-dry：修正後重審，連續兩輪無新發現才停。
  無理由的 SURVIVED 視為無效裁決、重派（同「無證據 PASS 無效」）。
  模板見 `~/.claude/reference/delegation-templates.md` 第 6 節。
- **重大制度變更後加一輪跨廠商複審**。verifier 逐條對照驗收條件，跨廠商複審另找修補本身引入的問題。
- 驗收 prompt 必須要求**引用證據**（行號、測試輸出原文），且至少含一條**結果面判準**（實跑、字串常數集合、數字對象），不只重放實作者的手法（judgment §2 陷阱 4，2026-10-17 增）。
  只回「LGTM／沒問題」的驗收視為無效，重派。
- 外部 CLI 或內建 `code-review` 審查逾時、額度耗盡、沙盒失敗、空回應、審錯目標（例：工作目錄非 git repo 時自挑別的 repo），或回報既無發現清單、也無明確「無發現」結論——一律記 INCONCLUSIVE，不得當成乾淨（gstack）。
