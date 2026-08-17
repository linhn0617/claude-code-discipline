# claude-code-discipline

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
  Explore.md              唯讀搜尋 agent（pin haiku、tools 白名單硬隔離）
  bulk-reader.md          大量讀檔消化 agent（pin haiku + low effort、硬隔離）
  verifier.md             fresh-context 驗收 agent（pin opus + high effort、不能改檔）
reference/
  delegation-templates.md 七種派工 prompt 模板（含三鏡頭對抗裁決、多方案生成）
safety-gate.sh            PreToolUse hook：擋 rm -rf / git reset --hard / 改 .env 等
verify-gate.sh            Stop hook：改了碼沒驗證就想收工 → 擋一次
read-gate.sh / compact-pin.sh / security-scan*.sh / skills-integrity-check.sh
setup.sh                  把 hooks 掛進 settings.json
tests/gate-tests.py       hooks 的回歸測試（含刻意保留的已知繞法標註）
```

## 安裝

1. 把內容放進 `~/.claude/`（既有設定先備份；`CLAUDE.md`、`rules/`、`agents/`、
   `reference/`、`tests/` 與根目錄 `*.sh` 對應同名位置）。
2. 跑 `./setup.sh` 把 hooks 掛進 `~/.claude/settings.json`（它只增不刪，
   既有 hooks 保留）。
3. 跑 `python3 tests/gate-tests.py` 確認 hooks 行為（測試假設腳本裝在
   `~/.claude/`，在 clone 目錄直接跑會有少數治理類案例誤報——先裝再測）。
4. 開新 session 生效。

## 需要你自己改的地方（設計上就是要在地化）

- `rules/dispatch.md` §5 的 skill 路由表是**範例**：換成你自己裝的 skill。
- `rules/global-contract.md` §3 的專案慣例是**範例**：換成你環境的紅線。
- hooks 的 regex 清單（`safety-gate.sh` 檔頭有說明它擋什麼、不擋什麼）。
- 三份守則裡的查證日期：那是「這條事實最後一次被驗證是什麼時候」的標記，
  引用前發現與現況不符就修掉並留痕——規則與現實脫節是這類制度的頭號死法。

## 誠實界線（沿用原版的誠實條款，別高估它）

- **規則層防護是機率性的**：對「內容直白叫模型做壞事」的順從式注入有效，
  對精心設計的對抗性注入沒有保證。能用結構性防線（唯讀 agent、tools 白名單、
  deny 規則、hooks）就不要只靠規則。
- **hooks 是 regex 層**：擋的是 agent 日常會意外寫出的形態，不是 sandbox。
  測試檔裡標了兩個刻意保留的已知繞法——通過不等於安全。
- **`permissions.ask` 在 auto mode 下有已知上游 bug**（2026-08-15 實測，
  詳見 `rules/security.md` §5 與 anthropics/claude-code#83766）：命中 ask
  規則的動作可能零提示直接執行。真紅線用 `deny` 或 hook，別依賴 ask。
- 這套制度補得了執行品質（漏做、做錯、自報完成），補不了模糊需求與品味
  判斷——那兩類的處理法在 `rules/judgment.md` §6。

## 維護原則（精簡版）

原版還有一層維護協議（改制度檔前備份、教訓簿 append-only、行數上限、
歸檔紀律），本分享版不含那些個人歷史檔。最低限度建議保留三條：
規則檔引用前驗證、發現失效就修並留痕、CLAUDE.md 永遠只做路由不塞內容
（想加規則先想「刪掉哪條來換」——膨脹到沒人讀是這類制度的第一號退化方式）。

## License

MIT
