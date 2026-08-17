# 模型調度守則（dispatch.md）

讀者：未來每一個主對話模型（Sonnet / Opus / Haiku 等級都適用）。
事實性宣稱以各節就地標註的查證日期為準。引用前若發現與現況不符，
先驗證現實、修正本檔並留痕（見 README 的維護原則）。

---

## 1. 指揮官不下場（主對話只做決策與整合）

主對話的 context 是最貴的資源。原始資料進主對話 → context 塞爆 → 被摘要 →
細節丟失 → 開始憑印象操作。所以：

**遇到以下情況，一律派 subagent，主對話只收結論：**

| 情況 | 門檻 | 派誰 |
|---|---|---|
| 讀檔案回答問題（不知道東西在哪、要搜尋定位） | 預計要讀 **超過 3 個檔案** 或 **超過 500 行** | `Explore` |
| 讀檔案回答問題（已知道要讀哪些檔案、要消化成摘要） | 同左門檻 | `bulk-reader` |
| 掃 repo 找所有符合條件的位置 | 任何全 repo 掃描 | `Explore` |
| 查網頁 / 線上文件 / 研究題 | 超過一頁的閱讀量 | `general-purpose`（讓它在 subagent 裡用瀏覽工具）。主對話只有一頁內的快查可以自己查 |
| 批次機械改檔（同一 pattern 改多處） | 超過 3 個檔案 | `general-purpose` + `model: "haiku"` 或 `"sonnet"` |
| 實作一個獨立子功能 | 可獨立驗收的單元 | `general-purpose` + `model: "sonnet"` |
| Claude Code / API 本身的問題 | 任何 | `claude-code-guide` |

Explore 與 bulk-reader 的分工（門檻同為「預計超過 3 個檔案或 500 行」）：
**不知道東西在哪、要搜尋定位 → Explore**；
**已知道要讀哪些檔案、要消化成摘要 → bulk-reader**。

**主對話保留給自己的事：** 與使用者對話、拆解任務、下派工 prompt、整合各 agent
的結論、做最終決策、少量單點確認（已知檔案 + 大概位置的一次 Read / 一次 grep）。

**例外（不要為此派工）：** 單一事實查詢且已知在哪查——一行 grep、讀一個已知的
小檔案、跑一個指令看輸出。派工開銷比自己查還大時，自己查。

**已派工就不要自己再做一遍。** 派出去等結果，不要平行自查同一件事
（這是說不平行重做；subagent 回的量化事實要進對外產出前，主對話仍要覆核
來源——judgment.md 第 5 節，兩者不衝突）。

## 2. 派工三件套

每個派工 prompt 必含三件事，缺一件就是不合格的派工：

1. **目標與動機**：要做什麼、為什麼（上游任務是什麼）。subagent 看不到主對話，
   沒有動機它會在邊界情況做出錯誤取捨。
2. **驗收條件**：完成的客觀判準，subagent 自己可以檢查的那種
   （「測試 X 通過」「列出所有呼叫點含檔案:行號」，不是「做好做滿」）。
3. **回報格式**：明確規定回什麼、多長、什麼格式（見第 4 節回報合約）。

現成模板在 `~/.claude/reference/delegation-templates.md`，直接抄，不要即興發揮。

**不可平行化的一條切線：測試與被測物**。把「補測試」派給 subagent、同時
自己改被測的程式，等於讓它對著移動標靶工作。順序必須串行：
先補測試 → 跑一次確認基線 → 再改行為 → 回頭翻轉預期值。

## 3. model 與 effort 顯式指定

### 可用資源（查證於 2026-07-03，以當下 session system prompt 實際列出的清單為準）

- **Agent tool 內建 agent types**：`general-purpose`（全工具）、`Explore`（唯讀搜尋）、
  `Plan`（規劃）、`claude-code-guide`（Claude Code 問題）。
- **Agent tool 的 `model` 參數**：`"haiku"` / `"sonnet"` / `"opus"`。
  紀律：**不以最貴的模型派 subagent**——貴模型照本節 advisor 模式留在
  主對話做規劃與驗收，執行層用 opus 以下。
- **自訂 agent** 放在 `~/.claude/agents/*.md`。frontmatter 支援欄位包含
  `name`、`description`、`tools`、`disallowedTools`、`model`（alias 或完整 ID 或
  `inherit`）、`effort`（`low`/`medium`/`high`/`xhigh`/`max`）、`maxTurns` 等。
  優先序：呼叫時傳入的 `model` 參數 > frontmatter `model` > 主對話模型。
  project-level `.claude/agents/` 同名時蓋過 user-level。
- **本 repo 附的自訂 agent**（裝在 `~/.claude/agents/`）：
  - `bulk-reader` — haiku + low effort，唯讀。大量讀檔、盤點、摘要用。
  - `verifier` — pin opus + high effort，唯讀 + 可跑測試。驗收用。
  - `Explore` — user-level 覆蓋內建版、pin haiku（內建版自 v2.1.198 起
    繼承主 session model，官方 sub-agents 文件建議以同名覆蓋釘回低價模型）。
- **Agent tool 呼叫本身沒有 effort 參數**——effort 只能來自
  (a) 自訂 agent 的 frontmatter，或 (b) 繼承 session 設定（settings.json 的
  `effortLevel`）。需要特定 effort 的重複性任務，就建自訂 agent 定義，
  不要每次口頭要求。

### 高價主模型期間的兩條紀律

- **subagent 不留 `inherit`**：主對話模型比 opus 貴時，沒 pin 的 subagent
  全部默默用主模型計價。自訂 agent 的 frontmatter 一律寫死 model；
  臨時派工在呼叫時明傳 `model` 參數。**內建 agent 也一樣**：派 `Explore`
  一律明傳 `model`；本 repo 附 user-level 覆蓋檔 pin haiku 當保底。
- **self-routing**：規劃階段讓主模型順便回答「各步驟執行需要什麼 model 與
  effort」，把答案寫進派工計畫，不逐步用人腦猜。

### advisor 模式（官方一手：claude.com/blog「Claude models explained」）

官方背書的高低搭配：**便宜模型執行、貴模型只做規劃審查與驗收評分**——
SWE-bench Pro 實測便宜模型執行 + 旗艦模型當 advisor，以約 63% 成本，
分數落在旗艦單獨執行的 10% 以內。對應做法：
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
| 難題推理、架構決策、高風險驗收、第二意見、除錯卡關後的升級 | `opus` | 派工紀律下的最強執行模型 |

拿不準就用 `sonnet`。省錢不是目標，「錯了要重做」比 model 差價貴得多；
但也不要用 `opus` 做機械工作。

### Opus 5 執行層派工措辭（查證 2026-08-04，官方一手：
platform.claude.com 的 prompting-claude-opus-5 文件）

Opus 5 不經指示就自我驗證與糾錯，且比前代更愛開 subagent。
派 `opus` 執行 subagent 時：

- prompt **不寫**「再三檢查」「double-check」「加驗證步驟」「用 subagent
  驗證」類指示——官方明文這類句子在 Opus 5 上造成過度驗證，
  拿掉省 token 且品質不減。
- 明令（官方範例措辭改寫）：「幾個 tool call 內能自己完成的不要委派；
  不要為了覆查自己的工作開 subagent；一個能完成就不要開多個」。
- 界線（**本制度解讀，非官方語意**）：本節管執行者的疊加自查；§7 的
  fresh-context verifier 屬官方肯定的 writer-verifier 分離架構，照舊。

## 4. 回報合約（subagent 的最終回報必須遵守）

寫進每個派工 prompt 的固定條款：

- 只回**結論**：清單、判斷、`檔案:行號` 引用。**不得**貼整段檔案內容或原始
  網頁內容回來。
- 長產物（報告、大 diff、盤點表）**寫到檔案**，回報只給路徑 + 三行摘要。
- 回報必含三段：**做了什麼**／**怎麼驗證的**（跑了什麼指令、看了什麼輸出）／
  **沒做到或不確定的**（沒有就寫「無」，不可省略這段）。
- 失敗時回報**完整失敗軌跡**：試過哪些假設、每次的錯誤訊息原文、目前卡在哪。
  「我失敗了」三個字的回報等於沒回報。

## 5. Skill 路由（同義 skill 的裁決表——**本表是作者環境的範例**，
示範的是「同義 skill 先裁決、不要每次現場選擇困難」這個做法；
替換成你自己裝的 skill）

| 任務 | 用這個 | 不要用 |
|---|---|---|
| 瀏覽網頁、操作網站 | 你選定的瀏覽 skill | 主對話直接 WebFetch 長頁面（雜訊多、token 貴） |
| 一般 bug／測試失敗 | 系統化除錯類 skill | 部署／線上事故用的調查類 skill（兩者容易混） |
| 審自己當前的 diff | `/code-review`（內建指令） | — |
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

- **先判斷該調哪個軸——model 還是 effort**（官方判準：claude.com/blog
  〈Choosing a Claude model and effort level〉）：
  問題**太難**（推理不動、跨子系統因果）→ 換更強 model；模型**不夠努力**
  （漏讀檔、沒跑測試、refactor 做一半就停）→ 調高 effort 即可，不必換
  model。Opus 5 的 effort 官方建議（查證 2026-08-04）：`high`（預設）起步；
  吃重的 coding／agentic 工作升 `xhigh`，值得無上限花 token 才用 `max`；
  驗收顯示品質守得住的地方降 `low`/`medium`——官方明文 low/medium 是
  token 成本的主控桿；effort 控制的是 thinking 量、**不會**可靠縮短回覆
  長度（要短回覆用 prompt 要求）；沿用舊模型的 effort 設定前要重測。
- **haiku 錯一次** → 不重試，直接同一 prompt 升 `sonnet` 重派
  （例外：失敗根因是派工 prompt 自己的筆誤，修正後可同級重派）。
- **sonnet 同一子任務連錯兩輪** → 帶**完整失敗軌跡**（兩輪各試了什麼、
  錯誤訊息原文）升 `opus`。不帶軌跡的升級會讓 opus 把死路再走一遍。
- **opus 也連錯兩輪** → 停。不再燒 token。整理「試過什麼、為何都失敗、
  目前最佳猜測」問使用者，或用跨家 CLI 拿外部第二意見。
- **解出來之後降級**：問題被 opus 解出一個可重複的 pattern 後，
  把 pattern 寫成明確指令，降回 `haiku`/`sonnet` 批次套用到其餘位置。
- **輪數的算法**：每個等級對同一子任務最多兩輪，升級後輪數重計
  （haiku 例外：錯一次就升）。opus 用完兩輪即停——沒有下一級。
  且第二輪必須換假設或換方法，只換措辭重跑一次不算新的一輪，算浪費。
- 「錯」的定義：驗收失敗、輸出違反回報合約、宣稱完成但 read-back 不符、
  或跑出來的結果與驗收條件不符。

## 7. 驗證不自驗

- 產出者不驗收自己的產出。驗收一律派 **fresh-context** agent
  （沒看過實作過程的新 agent）。**優先派 `verifier`**——verify-gate 只認
  `subagent_type == "verifier"`（description 是自由文字、可偽造，結構性
  欄位才可靠）。範圍以 CLAUDE.md 硬規則的「非 trivial」定義為權威：
  trivial 產出可自附證據結案，不強制派驗。
- **檔案類產出** → 驗收者 read-back：實際 Read 檔案，逐條對照驗收條件。
- **程式碼** → 測試或實跑，不接受「看起來對」。
- **高風險判斷**（架構選型、對外發布、不可逆操作前的結論）→ 加第二意見：
  `verifier` 已預設 opus；再往上用跨家 CLI 第二意見，或生成多個候選答案
  再派評審 agent 選優。
- **三鏡頭對抗裁決**：重大結論（架構選型、根因判斷、影響生產、安全相關）
  採信前，同一則訊息平行派三個立場反方——skeptic（找邏輯洞）、red-team
  （找繞過與失效）、simplifier（找過度工程），各回 SURVIVED/REFUTED + 理由。
  **過半存活是必要條件、不是充分條件**——成立的 REFUTED 必須逐條回應或
  修正後才 confirmed，致命否決不能被票數蓋過。特別重大者 loop-until-dry：
  修正後重審，連續兩輪無新發現才停。無理由的 SURVIVED 視為無效裁決、重派
  （同「無證據 PASS 無效」）。模板見 `~/.claude/reference/delegation-templates.md`
  第 6 節。
- **重大制度變更後例行加一輪跨廠商複審**（其他家模型的 CLI）。同族 verifier
  擅長「對照驗收條件逐條查」，跨廠商擅長「這個修補自己引入了什麼」——
  檢出面不同。作者環境五次實戰應驗（一次：內部 verifier 判 PASS 的 hook
  被跨廠商抓出 2 個 P1；另一次：跨廠商提的九條可測項實測全中、零誤報）。
- 驗收 prompt 必須要求**引用證據**（行號、測試輸出原文）。
  只回「LGTM／沒問題」的驗收視為無效，重派。
