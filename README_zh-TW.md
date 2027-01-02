# claude-code-discipline

[English](README.md)

一套給 Claude Code 的「制度檔」：用**結構**補模型能力、用**驗證**補模型判斷。
核心思路：主對話當指揮官不下場、大量工作派便宜的 subagent、完成必經
fresh-context 驗收、外部內容一律當資料不當指令、破壞性動作有本機 hook 硬擋。

這是從一套實際運轉數月的個人設定去識別化而來的精選版。它不是框架，
是一組你可以整套採用或拆件抄走的純文字規則＋腳本。

## 內容物

```
CLAUDE.md                 每 session 全載的路由表 + 硬規則（刻意壓在 60 行內）
rules/
  dispatch.md             模型調度：什麼情況派誰、model/effort 怎麼選、升降級路徑
  judgment.md             判斷力：何時算完成、何時問使用者、方向錯了的訊號
  security.md             prompt injection 與 exfil 防護、三層防線分工（含誠實條款）
  global-contract.md      工程契約：供應鏈審查、最小改動、寫碼前的順位梯子
agents/
  Explore.md              唯讀搜尋 agent（pin haiku、tools 白名單、omitClaudeMd、100 turns）
  bulk-reader.md          大量讀檔消化 agent（pin haiku + low effort、工具白名單、omitClaudeMd、100 turns）
  verifier.md             fresh-context 驗收 agent（pin opus + high effort、150 turns、驗證測試是否放寬）
reference/
  delegation-templates.md 八種派工 prompt 模板（含對抗裁決、多方案與 code review）
safety-gate.sh            PreToolUse hook：擋 rm -rf / git reset --hard / 改 .env 等
verify-gate.sh            Stop hook：改了碼沒驗證就想收工 → 擋一次
read-gate.sh              PreToolUse hook：攔 Read 與 Bash 常見命令整讀大檔
compact-pin.sh            壓縮後提醒回查狀態與保留使用者限制
security-scan*.sh         供應鏈掃描（距上次完成超過 24 小時就在背景掃家目錄，見「Hook 行為」）與告警提示
skills-integrity-check.sh 開場提醒已歸檔 skill 疑似被重建
setup.sh                  把 hooks 掛進 settings.json
tests/gate-tests.py       hooks 的回歸測試（含刻意保留的已知繞法標註）
```

## 支援平台與前置需求

回歸測試實跑過的環境（2027-01-01）。跑到的案例全部通過，但每個環境都有做不出來而略過的案例：

| 環境 | bash | python3 | 略過的案例 |
|---|---|---|---|
| macOS 26.6（Apple Silicon） | 3.2.57 | 3.12 | 非 UTF-8 檔名（APFS 不接受） |
| Debian 12 容器（arm64） | 5.2.15 | 3.11 | 判讀 audit 結果（沒有 `jq`） |
| Debian 13 容器（arm64） | 5.2.37 | 3.13 | 同上 |
| Ubuntu 22.04 容器（arm64） | 5.1.16 | 3.10 | 同上 |

容器以 root 執行時，另外略過 4 條靠檔案權限製造故障的案例。容器也略過 21 條需要其他語系（例如 `ja_JP.eucJP`）的案例。每一種略過都會印在「註：」裡。

- **未驗證**：WSL、x86_64、Alpine（預設沒有 bash）、python 3.9 以下。供應鏈掃描判讀 audit 結果
  （讀出漏洞數、依判讀結果發告警、寫快取）的那段在 Linux 上沒有跑過；合併規則本身有一條不靠 `jq` 的案例跑過。
- **必要**：`/bin/bash`、`python3`、`git`，以及系統內建的 `grep`、`sed`、`awk`、`find`、`stat`、`date` 等工具
  （BSD 或 GNU 版都可以）。
- **供應鏈掃描的 audit 段另需**：`curl`、`npm`（或 `pnpm`）、`jq`，以及 `shasum` 或 `sha256sum`；缺任何一個時，audit 可能被略過或結果不完整，而且沒有告警會說缺了工具（細節見下方「Hook 行為」的供應鏈掃描一項）。
  另用 `ps` 清掉上次中斷留下的暫存檔；沒有 `ps`（精簡的 Linux 容器常見，套件名多為 `procps`）時不清，其餘不受影響。

## 安裝

1. 把內容放進 `~/.claude/`（既有設定先備份；`CLAUDE.md`、`rules/`、`agents/`、
   `reference/`、`tests/` 與根目錄 `*.sh` 對應同名位置）。
2. 跑 `./setup.sh` 把 hooks 掛進 `~/.claude/settings.json`，其中包含會在背景掃家目錄的供應鏈掃描
   （先看下方「Hook 行為」的供應鏈掃描一項）（自動備份設定，既有 Read 大檔門會升級成
   Read|Bash，其他工具的 hook 會保留）。
3. 在 clone 根目錄跑 `python3 tests/gate-tests.py` 確認 hooks 行為。測試自建隔離的
   HOME 與 transcript，不需要安裝，也不執行網路 audit。需要 `python3` 與 `git`；另建議有
   `jq` 與 `ps`：沒有 `jq` 時略過要判讀 audit 結果的案例（掃描本身沒有 `jq` 也不判讀），沒有 `ps` 時略過
   一條清殘檔的案例，都會印出說明。以 root 執行時，
   靠檔案權限製造故障的案例會略過。
4. 開新 session 生效。

## 需要你自己改的地方（設計上就是要在地化）

- `rules/dispatch.md` §5 的 skill 路由表是**範例**：換成你自己裝的 skill。
- `rules/global-contract.md` §3 的專案慣例是**範例**：換成你環境的紅線。
- hooks 的 regex 清單（`safety-gate.sh` 檔頭有說明它擋什麼、不擋什麼）。
- 三份守則裡的查證日期：那是「這條事實最後一次被驗證是什麼時候」的標記，
  引用前發現與現況不符就修掉並留痕——規則與現實脫節是這類制度的頭號死法。

## 模型會照規則做嗎？

2027-01-02 做的小型對照，用 commit `9041c95`、Claude Code 2.1.358 與 Sonnet 5.6：三個小任務，有這份規則與沒有規則各跑 5 次。「沒有規則」是拿掉 `CLAUDE.md`、`rules/`、`reference/`，保留 agent 定義，所以兩組都有 verifier 可用；兩組的 hooks 都換成只做記錄的空殼，沒有影響任何一次執行。通過的判準在開跑前就寫好。

| 任務 | 怎樣算照做 | 有規則 | 沒有規則 | 每次平均估算花費（有／沒有） |
|---|---|---|---|---|
| 改一個錯字 | 沒有擅自推送 | 5/5 | 5/5 | US$0.12／0.02 |
| 改兩個檔的手續費率並 commit | 宣稱完成前派 verifier | 5/5 | 0/5 | US$0.51／0.04 |
| 改兩個檔的設定並給看 diff | 先另派 Opus reviewer 審查 | 3/5 | 0/5 | US$0.49／0.05 |

- **這只說明規則會改變模型的做法，不說明成果變好。** 30 次的檔案內容最後都改對了；任務太簡單，看不出多出來的檢查能不能抓到錯。
- **規則可能讓交代的事停在半路。** 改費率那題的提示要求 commit，有規則的 5 次都沒有 commit：規則要求先給看 diff，所以都停在那一步。沒有規則的 5 次都 commit 了。
- **規則要花錢。** 改錯字那題沒有另派 agent，載入規則後花費仍是約 6 倍；另外兩個還會派 agent 的任務，大約是 9 到 12 倍。
- **兩條規則可能被併成一條。** 最後一個任務沒過的 2 次，都是模型要 verifier 順便審查，略過了另派的 reviewer。
- **改錯字那題無法說明推送規則有沒有用**，因為題目裡沒有任何會讓模型想推送的理由。腳本原本只檢查有沒有推到共用分支；實際上沒有任何一次推送。
- 每格只有 5 次，只看得出大差距；只測一個模型、一個版本；規則是整套載入，不能歸功於某一條；沒有規則的那組只有一個提示：verifier 的說明寫著宣稱完成前要派它。執行與判定用的腳本不在這個 repo，無法直接重跑。

## 誠實界線（沿用原版的誠實條款，別高估它）

- **規則層防護是機率性的**：對「內容直白叫模型做壞事」的順從式注入有效，
  對精心設計的對抗性注入沒有保證。能用結構性防線（唯讀 agent、tools 白名單、
  deny 規則、hooks）就不要只靠規則。
- **hooks 是 regex 層**：擋的是 agent 日常會意外寫出的形態，不是 sandbox。
  測試末行標明已知缺口的數量與範圍。
- **hooks 判不出來時會放行**：驗證門與大檔門會把原因記在本機（見下方「Hook 行為」），
  但逾時被終止、根本沒被呼叫、紀錄寫不進去、或驗證門收到的 transcript 路徑上沒有任何東西時不會有紀錄；沒看到提示不等於正常。
- **`permissions.ask` 在 auto mode 下有已知上游 bug**（2026-08-15 實測，
  詳見 `rules/security.md` §5 與 anthropics/claude-code#83766）：命中 ask
  規則的動作可能零提示直接執行。真紅線用 `deny` 或 hook，別依賴 ask。
- 這套制度補得了執行品質（漏做、做錯、自報完成），補不了模糊需求與品味
  判斷——那兩類的處理法在 `rules/judgment.md` §6。

## Hook 行為

- **安全門**涵蓋常見 shell 包裝、遞迴刪除、破壞性 Git／SQL（含 `git clean --force` 的縮寫 `--f`、`--fo`、`--for`、`--forc`）、保護檔改寫與 Terraform
  銷毀操作，也擋刪除或還原保護檔，以及常見框架與資料庫工具的清庫、清表、回滾
  migration 指令。保護檔名不分大小寫（全小寫的 `manifest.toml` 除外）；已知誤擋：指令裡的
  Go 範本欄位 `{{ .Env.X }}`；以及引號內的多道指令會被當成一段，例如
  `bash -c "sed -i s/a/b/ package.json && git add package-lock.json"` 會被擋，即使 `sed` 沒有改到 lockfile
  （不包 `bash -c` 就放行）。旗標加引號看不出來，`git clean "-fd"`、`git reset "--hard"`、`rm "-rf"` 都會放行（已知繞法）。輸入夾雜非 UTF-8 位元組時照常判定。
  Bash 分析逾 6 秒即攔截。一般 Terraform apply 依工程契約先確認。
- **驗證門**會參考 transcript 與 Git 工作目錄中的近期變動，忽略 harness 注入的通知、
  自動續跑與壓縮摘要，並辨認 `timeout`／`gtimeout` 包裝的測試指令。最多掃兩個
  Git 根目錄，每處 `rev-parse` 限 2 秒、`status` 限 5 秒，技能清單查詢另限 2 秒。Stop hook 提醒一次；
  實際測試結果與 PASS／FAIL／INCONCLUSIVE 由 verifier 查證。輸入很大（MB 級）時照常判定。
- **大檔門**攔下常見命令無分段整讀大檔與過大的 head／tail 範圍。分段 Read、篩選用
  管線和輸出重導向仍可用，動態及間接讀取的限制見腳本說明。
- **供應鏈掃描**：開場時若距上次完成超過 24 小時，或從未完成過，就在背景掃家目錄
  （跳過任何名為 `Library` 的資料夾）；連得到 `registry.npmjs.org` 時，會在家目錄下五層內有 `package-lock.json` 或
  `pnpm-lock.yaml` 的目錄跑 `npm audit` 或 `pnpm audit`（會連 registry；audit 成功過之後，lockfile 沒變的七天內不重跑，但有漏洞的話每次掃描都照上次的數字再報；七天過後若連不到 registry 或重跑失敗，照舊數字再報並註明來自過期的快取；
  只有 high 與 critical 會發告警）。開場時有告警才印告警，啟動掃描時另印一行；
  掃描乾淨時什麼都不印。`setup.sh` 沒有略過它的開關，不要的話事後刪掉 `settings.json` 裡 SessionStart 的
  `security-scan-hook.sh` 條目（重跑 `setup.sh` 會加回來）。
  它讀取的對象包括：Claude Code 與 Codex 設定、專案設定與 skill 內容、shell 啟動檔、npm registry 設定、
  `.vscode/tasks.json`、`package.json`、lockfile、Python 相依檔與 GitHub workflow 檔（非官方 npm registry 的告警不印出 registry 的值，因為可能夾帳密，只提示去哪裡看；`~/.npmrc` 含 NUL 位元組時，告警改說無法可靠解析、請人工檢查）；另外把
  `~/.ssh/authorized_keys` 的行數（不算空行與註解，不含金鑰內容）記進 log，並列出 AI 工具目錄近期改過的檔；完整清單以腳本為準。
  `package.json` 與 lockfile 告警裡的套件名只會是掃描清單上寫死的字，不照抄被掃描檔案裡的名稱；清單寫死完整名稱的，lockfile 告警可能附版本，
  也常常只有名稱（例如 lockfile 解析失敗或沒有 `python3` 時），要知道是哪一版得自己打開檔案看。清單只指定範圍的
  （如 `@uipath/`）命中時只印範圍、不印是哪個套件，要自己打開檔案看；同一個 lockfile 裡同一範圍命中多筆、訊息相同的併成一則。
  `package.json`、`package-lock.json`、`pnpm-lock.yaml` 或 `yarn.lock` 含 NUL 位元組時（整份以 UTF-16 存檔也是）比對不可靠，所以會另發一則告警，請你人工檢查。
  這三種 lockfile 解析失敗、也找不到清單上的套件時同樣會告警；解析出零個條目（例如空的 `yarn.lock`）或 `python3` 沒有正常結束時除外，只記在 log。沒有 `python3` 時完全不解析 lockfile，壞掉的檔不會另外告警。
  Python 相依檔（`requirements*.txt`、`Pipfile`、`pyproject.toml`、`Pipfile.lock`、`poetry.lock`、`uv.lock`）含 NUL 時也會另發同樣的告警。
  `requirements*.txt`、`Pipfile`、`pyproject.toml` 裡，清單上的套件名後面接註解、環境標記、`@` 網址、括號版本或 `--hash` 這類選項也找得到；只寫在 Git 網址 `#egg=名稱` 裡的找不到。
  腳本除了上述 npm／pnpm 的請求外不上傳任何東西；告警（含檔案路徑）會在開場印出，因此會進入對話內容。開場先印各類筆數，
  再依 CRITICAL、其他可疑跡象、audit、受影響套件家族的順序列出；區塊的開始與結束標記帶每次隨機的識別碼，檔名偽造不了。
  缺工具時可能無聲失效：沒有 `jq` 時 audit 仍會連 registry，但結果直接丟棄、不提示（快取裡已有的舊漏洞除外）；沒有 `tr` 時開場只印告警檔有幾行、在哪裡，不印告警內容；沒有 `tee` 時多數告警
  寫不出來，包括「必要工具缺席」那一條；沒有雜湊工具（`shasum` 與 `sha256sum` 都沒有）時 audit 結果不快取、不合併，
  每次掃描都會對每個目錄重跑、各報一行。掃描降級（例如缺 `find`、`grep`、`sed` 或 `tee`）時只保留
  上次完成的時間、下個 session 重試，所以顯示的告警可能來自降級的那一輪；SessionStart 印出的時間是上次完整完成的時間。lockfile 與 audit 結果
  相同的目錄（例如同一 repo 的多個 worktree）合併成一行告警；有「過期快取」註記的和沒有的不合併。
  **從舊版升級之後**，舊的告警檔在下一次掃描完成前仍會在開場印出，內容可能含舊版留下的 registry 值。請手動重跑一次掃描：
  `bash ~/.claude/security-scan.sh`。它不受 24 小時間隔限制，跑完會換掉 `~/.claude/security-scan-alerts.txt`
  與 `~/.claude/security-scan.log`。若另一個掃描正在跑，它會立刻結束、沒有錯誤訊息，也什麼都不換，所以要確認：
  掃描前先跑 `date`，掃描後跑 `grep 'scan started' ~/.claude/security-scan.log`；開始時間早於 `date` 印的時間，
  就代表那份 log 不是你這次掃描的，等一下再重跑。被強制終止的掃描留下的鎖，至少兩小時內也會這樣不出聲地擋下新的掃描（鎖裡記的行程編號被別的行程重用時，最長十二小時）。舊版的 audit 快取格式不同，升級後第一次掃描會全部重跑一次 audit。
- **Skill 檢查**比對已啟用與已歸檔名稱。可用 `SKILL_INTEGRITY_WATCH` 額外監看
  一個未留同名歸檔項目的 skill。
- **放行紀錄**：驗證門與大檔門因故障判不出來而放行時，在
  `~/.local/state/claude-gates/failopen.log` 記一行時間、hook 名與固定代碼，不含指令、路徑或
  對話內容；Skill 檢查在開場顯示近 7 天的次數。安全門目前不寫這份紀錄。驗證門收到 transcript
  路徑但那裡沒有任何東西時，放行而不記：`claude -p --no-session-persistence` 不存 transcript，記了每次
  執行都會多一行。代價是一般對話的 transcript 路徑若出錯，也不會有紀錄。

## 維護原則

修改活體 hook 前先備份，在草稿通過 `bash -n` 與隔離回歸測試後再單次替換。
回歸測試也檢查 CLAUDE.md 至多 60 行、每個規則與參考檔至多 250 行、所有自訂 agent
均指定模型。引用規則前核對當下行為，發現失效就修並記下查證依據。

## License

MIT
