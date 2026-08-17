#!/bin/bash
# Stop hook 收工品質門(2026-07-05,使用者核准;2026-07-31 三路 review 修補:
# edits_code 與 verified 改為時序判定——只有「嚴格發生在最後一次改碼區塊
# 之後」(區塊序號 >)的驗證事件才算數,防止「先測後改」繞過)。
# 概念取自社群 fable-harness 的 verify_gate,依本機 transcript 實際格式重寫,
# 不含任何指向外部 repo 的路徑。
# 規則:本輪(最後一則真實使用者訊息之後)若 Edit/Write 過程式碼檔,
# 且該次改碼之後沒有再跑過測試指令、也沒有再派過 verifier → block 一次,
# 要求先驗證再收工。
# soft gate:stop_hook_active 第二次觸發即放行;任何解析錯誤 fail-open。
# 與 safety-gate.sh(PreToolUse)互補:一個開工擋危險輸入、一個收工擋無證據交付。
# 維護紀律(2026-07-30 safety-gate 事故後,本檔一併適用):本檔是活體 Stop
# hook,語法錯誤不會像 PreToolUse 那樣鎖工具,但會干擾每次收工判定。
# 修改一律先寫草稿檔跑 bash -n 與假 transcript smoke test,
# 通過才 cp 覆蓋本檔,絕不逐步 Edit 活體檔。

INPUT=$(cat)
export VERIFY_GATE_INPUT="$INPUT"
python3 - <<'PY'
import json, os, re, sys

def allow():
    sys.exit(0)

try:
    data = json.loads(os.environ.get("VERIFY_GATE_INPUT", "{}"))
except Exception:
    allow()

if data.get("stop_hook_active"):
    allow()  # 已擋過一次,放行避免迴圈

tp = data.get("transcript_path", "")
if not tp or not os.path.isfile(tp):
    allow()

CODE_EXT = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".php", ".rb",
            ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cpp", ".hpp", ".cs",
            ".sh", ".sql", ".vue", ".scala", ".ex", ".exs", ".ipynb",
            # 2026-08-06 補:設定與基礎設施類。改壞它們的後果不比改壞程式碼小
            # (CI/CD、部署、容器),但舊版完全不觸發驗證要求
            # (2026-08-04 三路 review 實測;本輪修補自己動到的正是這類檔案)。
            ".json", ".yaml", ".yml", ".toml", ".tf", ".tfvars", ".hcl",
            ".gradle", ".css", ".scss",
            # 2026-08-06：與 global-contract.md 的 paths: 分類對齊（codex 第二輪
            # 指出兩邊各有對方沒有的類型）
            ".html", ".cjs", ".mts", ".cts", ".rake", ".bash", ".zsh"}
# 無副檔名但屬設定/建置的檔案,用 basename 比對
CODE_BASENAMES = {"dockerfile", "makefile", "justfile", "procfile", "rakefile",
                  "vagrantfile", "jenkinsfile", "cmakelists.txt"}

# 2026-08-06(codex 第二輪)：治理檔改動也要驗證。CLAUDE.md 硬規則說「非 trivial
# 產出要派 fresh-context 驗收」、maintenance 說「制度檔門檻比程式碼高」，但
# .md 不在 CODE_EXT 內，等於改 rules/*.md 反而不觸發驗證要求——宣示與實作相反。
# 例外：letter.md／lessons.md 是 append-only 流水帳，maintenance §2 明文允許
# 自行追加，每次都擋只會製造噪音。
GOV_ROOT = os.path.realpath(os.path.expanduser("~/.claude"))
# 2026-08-07：改用「相對路徑」而非 basename 全域比對。舊版任何目錄下叫
# letter.md／lessons.md 的檔案都會被豁免（例如未來新增的 agents/letter.md
# 會意外掉出保護圈）——verifier 2026-08-06 指出的邊界問題。
GOV_APPEND_ONLY_RELS = {"rules/letter.md", "rules/lessons.md"}
GOV_APPEND_ONLY_DIRS = ("archive",)   # 歷史封存是 append 操作，逐次驗收沒有意義
# 註：archive 同時列在 GOV_APPEND_ONLY_DIRS，會先在上面 return False——
# 這裡列它是為了讓清單與 maintenance 的權威清單逐字對得上（archive 確實在
# 管轄範圍內，只是免驗收）。實際不可達，勿當成「archive 會觸發驗收」。
GOV_DIRS = ("rules", "agents", "reference", "tests", "archive")
GOV_FILES = ("CLAUDE.md", "README.md", ".gitignore")


def is_governance_edit(path):
    try:
        rp = os.path.realpath(path)
    except Exception:
        return False
    if not rp.startswith(GOV_ROOT + os.sep):
        return False
    rel = rp[len(GOV_ROOT) + 1:]
    base = os.path.basename(rel)
    top = rel.split(os.sep)[0]
    if rel.replace(os.sep, "/") in GOV_APPEND_ONLY_RELS:
        return False
    if top in GOV_APPEND_ONLY_DIRS:
        return False
    if rel in GOV_FILES:
        return True
    if top in GOV_DIRS:
        return True
    # 活體 hook 與安裝腳本（realpath 後仍在 ~/.claude 根目錄的 .sh）
    return os.sep not in rel and base.endswith(".sh")


def is_verifiable_edit(path):
    ext = os.path.splitext(path)[1].lower()
    return (ext in CODE_EXT
            or os.path.basename(path).lower() in CODE_BASENAMES
            or os.path.basename(path).lower().startswith("dockerfile.")
            or is_governance_edit(path))
# 測試指令錨定在「段首指令位置」,避免 echo "npm test" 之類的字串假放行。
# 已知設計取捨(soft gate 可接受):只驗「跑過」不驗「通過」;
# 經 Bash heredoc/sed 寫碼不觸發(只看 Edit/Write/NotebookEdit)。
TEST_RE = re.compile(
    r"^(?:[\w./-]*/)?(?:sudo\s+|command\s+|env\s+\w+=\S*\s+|bundle\s+exec\s+|uv\s+run\s+|poetry\s+run\s+)*"
    r"(?:pytest|python3?\s+-m\s+(?:pytest|unittest)|python3?\s+manage\.py\s+test|"
    r"php\s+artisan\s+test|(?:\./)?vendor/bin/(?:phpunit|pest)|phpunit|"
    r"npm\s+(?:run\s+)?test\w*|pnpm\s+(?:run\s+)?test\w*|yarn\s+test|bun\s+test|"
    r"npx\s+(?:jest|vitest|playwright\s+test|mocha)|jest|vitest|"
    r"go\s+test|cargo\s+test|mvn\s+test|(?:\./)?gradlew?\s+test|dotnet\s+test|"
    r"rspec|mix\s+test|make\s+test|tox|swift\s+test|"
    r"(?:python3?|bash|sh|node|ruby|php)\s+\S*(?:test|spec)s?[\w.-]*\.(?:py|sh|js|ts|rb|php))\b")

def is_real_user_msg(e):
    """真實使用者訊息(排除 tool_result 偽裝的 user entry)。"""
    if e.get("type") != "user":
        return False
    c = e.get("message", {}).get("content")
    if isinstance(c, str):
        return True
    if isinstance(c, list):
        return any(isinstance(b, dict) and b.get("type") == "text" for b in c)
    return False

# 時序判定:對每個 tool_use 區塊配置遞增序號(含同一則 assistant 訊息內
# 的多個區塊——區塊在訊息裡本就依序執行,2026-07-31 codex 複審修正:
# 舊版同訊息共用 entry 索引,「同訊息先測後改」會被 >= 誤判為已驗證)。
# 只有 last_verify_idx > last_edit_idx(驗證嚴格發生在最後一次改碼之後)
# 才算 verified。
seq = 0
last_edit_idx = -1
last_verify_idx = -1
try:
    entries = []
    with open(tp, encoding="utf-8", errors="replace") as f:
        for ln in f:
            try:
                entries.append(json.loads(ln))
            except Exception:
                continue
    last_user = 0
    for i, e in enumerate(entries):
        if is_real_user_msg(e):
            last_user = i
    for e in entries[last_user:]:
        if e.get("type") != "assistant":
            continue
        c = e.get("message", {}).get("content")
        if not isinstance(c, list):
            continue
        for b in c:
            if not isinstance(b, dict) or b.get("type") != "tool_use":
                continue
            seq += 1
            name = b.get("name", "")
            inp = b.get("input", {}) or {}
            if name in ("Edit", "Write", "NotebookEdit"):
                p = inp.get("file_path", "") or inp.get("notebook_path", "")
                if is_verifiable_edit(p):
                    last_edit_idx = seq
            elif name == "Bash":
                for seg in re.split(r"&&|\|\||[;|\n]", inp.get("command", "")):
                    if TEST_RE.search(seg.strip()):
                        last_verify_idx = seq
            elif name in ("Agent", "Task"):
                # 2026-08-05:改讀 subagent_type 精確欄位。舊版對整包 input 做
                # 子字串比對,任何「提到」verifier/驗收字樣的無關派工都被當成
                # 已驗收(2026-08-04 三路 review 實測,連「不要用 verifier」
                # 這種否定句也算過)。dispatch.md 第 7 節允許 general-purpose
                # 代打驗收,故保留一條窄路徑:只看 description 這個短標籤欄位,
                # 不看整包 prompt——降低誤判但不封死合法用法。
                # 2026-08-06(codex 第二輪)：只認 subagent_type == "verifier"。
                # 舊版另開一條「general-purpose + description 含驗收/verif」的窄路，
                # 但 description 是自由文字，"verification skipped" 也含 verif，
                # 等於留了一個字串就能關掉的門。改成只認 agent 型別這個結構性欄位。
                # 代價：用 general-purpose 代打驗收（dispatch §7 允許）會被擋一次，
                # 說明實際驗證方式後即可收工——soft gate 本來就只擋一次。
                if str(inp.get("subagent_type", "")).strip().lower() == "verifier":
                    last_verify_idx = seq
except Exception:
    allow()

edits_code = last_edit_idx >= 0
verified = edits_code and last_verify_idx > last_edit_idx

if edits_code and not verified:
    print(json.dumps({
        "decision": "block",
        "reason": "verify-gate:本輪修改了程式碼,但最後一次改碼之後沒看到測試指令"
                  "執行或 verifier 派工(時序判定:驗證必須發生在最後一次改碼之後)。"
                  "請先驗證(跑測試/實跑/派 verifier)再收工;"
                  "若此專案確實無測試可跑,向使用者說明替代驗證方式後再結束。"
                  "(judgment.md 第 2 節:完成=有證據。本提醒只擋一次。)"
    }, ensure_ascii=False))
    sys.exit(0)

allow()
PY
