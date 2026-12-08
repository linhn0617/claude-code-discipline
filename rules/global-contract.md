---
paths:
  - "**/*.{php,go,js,mjs,cjs,ts,jsx,tsx,py,tf,sh,sql,vue,css,html,yml,yaml,snap}"
  - "**/.github/**/*.{yml,yaml}"
  - "**/*.golden"
  - "**/{__snapshots__,__golden__,testdata}/**"
  - "**/{composer,package}.json"
  - "**/requirements*.txt"
  - "**/go.mod"
---

# 全域工程契約（global-contract.md）

**觸發條件：要動手寫或修改程式碼、要安裝或更新任何套件、要對資料庫或檔案
做破壞性操作。**

（`paths:` 在碰到程式碼、CI 設定或測試快照等路徑時載入本檔。安裝套件、破壞性操作、
commit 或給 commit 前的 diff 等非路徑型觸發，照 CLAUDE.md 路由表先讀本檔。）

---

## 1. Safety Rails

### NEVER（未經使用者明確同意，一律不做）
清單以 CLAUDE.md 硬規則為權威（.env* 但 .env.example 豁免、lockfile、
drop/truncate、破壞性指令、push/開 PR、commit 前先看 diff），此處不複述
以免分岔。lockfile 指 composer.lock、package-lock.json、
go.sum、pnpm-lock.yaml、uv.lock 等（完整清單以 safety-gate.sh 的 LOCK_BASES 為準）。

### ALWAYS
- 改動前先展示會改什麼
- 改完後跑測試／lint（如果專案有）
- 問 env 變數之前先看有沒有 `.env.example`

## 2. 套件與供應鏈安全

安裝任何套件、更新依賴、或建議 `npm install` / `npm update` / `composer require` /
`pip install` / `brew install` / `bun add` / `yarn add` 之前，先審查套件安全性：

- 名稱比對已知投毒清單（Shai-Hulud 家族：`@ctrl/tinycolor`、`@crowdstrike/*`、
  `@nestjs/devtools-integration`、`@ahmedhfarag/*`、`@react-native-aria/*`、
  `json-rules-engine-simplified` 等）
- 檢查發布時間——幾分鐘前才發布的版本要標警示
- 驗證發布者可信度（官方組織 vs 不明帳號）
- 查 GitHub Advisory / Socket / Snyk 弱點報告（`npm view <pkg>` 或 `socket info <pkg>`）
- 更新依賴時 diff lockfile，看哪些 transitive deps 真的變了；主動警告
  floating range（`latest`、`^`、`~`）
- 裝完建議跑 `npm audit`，注意新出現的 postinstall script

## 3. 專案慣例備忘（依專案調整的範例）

- 範例：PHP 專案格式化用 `./vendor/bin/pint`、靜態分析 `./vendor/bin/phpstan analyse`。
- Terraform 範例：`apply` 前一律先確認；**NEVER 未經明確指示跑 `terraform destroy`**。

## 4. Think Before Coding
- 先講假設；技術事實自己查證、不猜（查得到的東西不是「問使用者」的理由）
- 何時停下來問使用者：以 judgment.md 第 3 節為權威——預設不問、繼續做，
  只有該節列舉的情境才停（commit/push 前、不可逆高代價、偏好取捨、
  前提錯了、範圍膨脹）。有多種合理解讀且取捨取決於使用者偏好時，
  攤開選項問，不要默默挑一個（2026-07-29 改，原「不確定就問」與
  judgment §3 矛盾，經 codex 複審指出後統一）
- 有更簡單做法就提出來；卡住時停下、講清楚哪裡不清楚

## 5. 一般慣例
- 優先改既有檔案，不隨便開新檔
- 註解只寫「為什麼」（非顯而易見的取捨與限制），程式做什麼讓程式自己說
- 我方程式碼的意外行為不准用註解解釋，改名或抽函式讓它不意外；`eslint-disable`／`@ts-ignore` 類抑制標記：先查該 rule 抓的是否真 bug——是就修，不加標記；只有證明是誤報或刻意的型別邊界，才加最窄範圍的標記並註明理由（pstack comment-sicko）
- 錯誤處理對照真實會發生的失效模式寫，虛構情境不寫
- 解法保持最小——只做被要求的事
- 跟隨周圍程式碼的既有風格，即使你會寫得不一樣
- 不重構／重排改動點旁邊的程式碼；每一行變更都要能對回需求
- **修補前先盤這個輸入的完整值域**，不要只修被指出的那一個形態
  （數字：非數字／前導零／超長／未來／負數；指令前綴：裸名／絕對路徑／
  env 或 shell 包裹／帶選項）。修完在同檔內 grep 有沒有處理過同類問題的
  既有寫法可抄。
- **改既有檔案前先確認總行數**（`wc -l`），分段讀要讀到對得上那個數字。
  要插在檔尾的內容就 append 到真正的檔尾，避免後面的舊碼蓋掉新行為。
- 難 bug（不能一眼重現的）先建一條**會對這個 bug 變紅**的指令——已實跑過一次、結果確定、秒級、agent 可自己重跑——才進入提假設；假設各自寫出「若成立會看到什麼」；建不出這種指令就停下，把試過什麼、缺什麼（環境、資料、權限）回報使用者，不靠讀碼猜（mattpocock diagnosing-bugs）
- 修 bug 修成因，不在症狀處打補丁：先能重現或指出因果鏈，再下修；
  若成因在別處、當下只能止血，明說「這是症狀補丁」並附成因位置與
  後續修法，不得讓補丁默默變成永久解
- 修 bug 先問「觸發這個狀態合法嗎」：合法就修處理、不合法就修來源，二分後再動手；挖很深才定位到的成因，順手補一個常開訊號（log／assert）讓下次一眼看到（pstack fix-root-causes）
- 每個改狀態的操作（script、migration、hook）寫完問兩題：跑第二次會怎樣、中途崩在任一點會怎樣——讀現況→比目標→只套差異，殘留物要能用不隨崩潰點變的證據判過期（先寫暫存再 rename）（pstack make-operations-idempotent）
- 只移除因你的變更而孤立的 import/變數/函式；既有死碼標記回報、不主動刪
- 單次使用的程式碼不做抽象；沒被要求的彈性／設定不做
- 重構三紀律：動手前先釘行為契約（characterization test／snapshot／等價腳本，型別檢查與 lint 不算）；改名後逐一抽查字串、文件、反向引用；可窮舉呼叫者的內部 API 重塑時同一波遷完再刪舊 API、不留 shim；公開 API（SDK、plugin 介面）走版本化或棄用期，刪除前問使用者（pstack refactoring）

## 6. 成功判準
- 非 trivial 工作先講一個可驗證的成功判準（一個測試、一條指令、一個可觀察結果），
  沒達到就繼續迭代
- 判準是程式行為時，優先用可重跑、會失敗的測試當判準；是否先寫測試由主模型判斷（TDD 屬流程紀律型，見 dispatch.md §5「模型分級適用」）；寫了測試就先跑一次確認它**紅在預期的原因**——引用失敗輸出的內容
  而不是斷言行號，例外、空結果也會紅，只有「預測的那種不符」才證明測試量到了 bug；事後補的測試改用破壞式負控組代替（pstack tdd／prove-it-works）；強制製造紅燈（改碼或 fixture）時，用 `diff` 對原檔證明變異真的落地、restore 後再 `diff` 一次（mattpocock diagnosing-bugs）
- 測試證據要引用 runner 摘要的**實際執行數**（例：phpunit 的 `OK (N tests, …)`／`Tests: N, …`；零執行時 phpunit 印的是 `No tests executed!`）；N＝0 或出現零執行字樣視為 FAIL（`--filter`、selector、`--bootstrap` 多檔被靜默略過都會這樣），摘要讀不出就標「數量未知」、不算 PASS（gstack ship ZERO-RUN）
- 多步驟任務：簡短計畫，每一步附驗證方式
- CI／測試失敗先分類再重試：判為 flake 只重試一次，同樣失敗兩次就不是 flake、重新分類；失敗落在 diff 沒碰的程式碼，先在 base SHA 上重跑同一測試（或引用該 SHA 的 CI 結果）確認 base 本來就壞，再歸因；`git merge-base --is-ancestor <base> HEAD` 只用來確認分支是否落後，不能證明失敗在 base 已存在；不先當 flake 也不先當自己的錯（pstack babysit）
- 改動碰到測試、CI、lint／runner 設定、snapshot 時，每個放寬都要能指出 diff 裡支持它的量測或決策，否則就是把失敗滅音；review 端的對應檢查見 `~/.claude/reference/delegation-templates.md` 模板 8（概念自 gstack review Gate Integrity）
- 推上去就自動部署的分支（或任何對外部署）之前，給 diff 時附一行風險判斷：**可逆或不可逆**＋**影響範圍**（哪些使用者、資料、排程會受影響）。不可逆類以各專案 CLAUDE.md 的清單為準；專案沒列時預設這幾類算不可逆：schema／資料遷移、刪除排程或常駐任務、刪外部儲存的檔案、改金額或結算邏輯、改對外 API 的回應格式（mattpocock pr 的 Merge Danger）
- **commit 前先跑內建 code review**：含程式碼的改動（判法：`git diff HEAD --name-only` 加 `git ls-files --others --exclude-standard`（含 staged 與未追蹤檔）任一檔的副檔名在 `verify-gate.sh` 的 CODE_EXT、或無副檔名檔名在 CODE_BASENAMES——先 grep 那兩個常數；另加 `.snap`、`.golden` 副檔名與 `__snapshots__/`、`__golden__/`、`testdata/` 目錄下的檔（verify-gate 未涵蓋，靠本句）；含 CI yml、設定檔、Dockerfile／Makefile；純 `.md` 不算，混改算）要給 commit 前的 diff 時——不論使用者說要 commit，或模型做到「已可 commit」（驗收已過、工作樹有未 commit 改動、下一步是給使用者看 diff）要回報——先叫 harness 內建的 `code-review` skill（不帶 `--fix`；小改動見下方豁免），等它的完成通知回來才給 diff。**小改動豁免**：候選 diff 單檔且 ≤20 行（`git diff HEAD --stat` 增刪合計，且沒有未追蹤的新檔）時，改派模板 8 的單一 reviewer（`model: "opus"`）代替內建 skill，結果同樣列給使用者挑。
  內建 Skill 可能以當前主模型開背景 reviewer。主模型為 opus 時可直接用；否則先請使用者切換，或依模板 8 派 opus reviewer。依實際 Skill 說明指定審查強度。呼叫前後比對 `git worktree list` 與 `git branch`；有殘留先回報。
  無法審查、逾時、回應空白或審錯目標都記 INCONCLUSIVE。給 diff 時附上缺少審查證據的原因。
  發現**不自動修**：CONFIRMED 與 PLAUSIBLE 分開列、附檔案:行號與修法一句，和 diff 一起交給使用者挑（judgment §3「預設不問」的具名例外）；挑了才修，修完派 verifier 驗修補、再給一次 diff。修補本身不重跑 code-review，除非修補規模 >1 檔或 >20 行（`git diff --stat` 增刪合計；只看規模，不套 CLAUDE.md 非 trivial 定義裡「會被 commit」那項）才再跑一次；同一個 commit 候選最多跑兩次，到上限後照常給 diff 並標「第二輪後的修補未再審」。
  `/code-review ultra` 由使用者手動觸發。

## 7. 寫新程式碼前的順位梯子

由上往下走，**在能停的那一階停下**，不要直接跳到寫碼：

1. 這需求真的現在就需要嗎？不確定 → 不做（第 5 節「只做被要求的事」的前置閘）。
2. repo 裡既有的工具／函式／pattern 能不能做到？先 grep 再說。
3. 語言標準庫能不能做到？
4. 平台／框架的原生功能能不能做到？
5. **已安裝**的依賴能不能做到？（不新裝）
6. 一行或幾行 glue code 能不能解？
7. 都不行，才寫最小可行的新程式碼。

新增套件永遠是最後選項，且必須先過第 2 節供應鏈審查。
底線不變：輸入驗證、資料遺失處理、安全性不因「少寫」而省——少寫的是抽象與
彈性，不是防護。

### 簡化債標記（梯子的配套，2026-07-07 增）

在梯子低階停下、或依第 5 節砍掉彈性／錯誤處理時，若該取捨在可預見情境下
可能要補回，就地留一行可 grep 的註解：

    // debt: 沒做 retry；若上游逾時變常態就要加

- 標記詞固定 `debt:`，全 repo 統一——`grep -rn "debt:"` 一次找回所有簡化債。
- 內容必含兩件事：**沒做什麼** ＋ **什麼條件下要補**；不寫成模糊的 TODO。
- 與第 5 節「註解只寫為什麼」不衝突：debt 標記記的是看不出來的取捨與補債條件，不是解釋程式。
- 條件永遠不發生＝債永遠不用還，這正是梯子的本意；標記只是讓它找得回來。
