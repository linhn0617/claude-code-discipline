#!/bin/bash
# PreToolUse(matcher: Read)派工門(2026-07-12,使用者核准)。
# 把 dispatch.md 第 1 節「大量讀取派 subagent」從規則層升為 code backstop:
# 主對話對大檔做「無 offset/limit 的整檔 Read」時 exit 2 擋下,
# stderr 訊息回給模型(官方 hooks 文件:exit 2 的 stderr fed back to Claude),
# 模型可改分段讀或派 bulk-reader/Explore。
# 設計原則:fail-open(解析不了/檔案不存在/工具異常一律放行);
# 帶 offset 或 limit 的讀取一律放行(分段讀本來就是建議的合規路徑,
# 也避免干擾 Edit 前的必要 Read)。
# 門檻:>1000 行 或 >100KB(比 dispatch.md 的 500 行寬,只攔真正的大檔,
# 降低誤擋;實戰誤擋照 verify-gate 教訓補成回歸案例再調參)。
# debt: 只攔 Read 工具;Bash cat/sed 大檔繞路未攔——若實戰觀察到常用
# Bash 繞過再擴充(需比照 safety-gate 的段首錨定,成本較高)。

INPUT=$(cat)
export READ_GATE_INPUT="$INPUT"
python3 - <<'PY'
import json, os, sys

try:
    data = json.loads(os.environ.get("READ_GATE_INPUT", "{}"))
except json.JSONDecodeError:
    sys.exit(0)  # fail-open

if data.get("tool_name", "") != "Read":
    sys.exit(0)

ti = data.get("tool_input", {}) or {}
path = ti.get("file_path", "")
if not path or ti.get("offset") is not None or ti.get("limit") is not None:
    sys.exit(0)  # 分段讀一律放行

try:
    size = os.path.getsize(path)
except OSError:
    sys.exit(0)  # 檔案不存在/讀不到 → 放行,讓工具自己報錯

MAX_BYTES = 100_000
MAX_LINES = 1000
COUNT_FROM = 25_000  # 小於此值免數行數直接放行(≤25KB 要超過 1000 行需平均
                     # 每行 <25 字元,罕見;此漏放為可接受取捨)

if size <= COUNT_FROM:
    sys.exit(0)

lines = None
if size <= MAX_BYTES:
    # 只在「大小未超標、要靠行數判定」時才數行;超大檔(GB 級)直接走大小判定,
    # 避免數行本身跑到 hook timeout 反而 fail-open 放行(codex 複審 P1 修正)
    try:
        with open(path, "rb") as f:
            lines = sum(1 for _ in f)
    except OSError:
        lines = None

if size > MAX_BYTES or (lines is not None and lines > MAX_LINES):
    desc = f"{size // 1024}KB" + (f"/{lines} 行" if lines is not None else "")
    print(
        f"read-gate:{path} 約 {desc},超過主對話整檔直讀門檻(>1000 行或 >100KB)。"
        f"請二選一:(1) 只需要部分內容 → 用 offset/limit 分段讀;"
        f"(2) 需要消化全檔 → 照 dispatch.md 第 1 節派 bulk-reader(已知檔案要摘要)"
        f"或 Explore(要搜尋定位)處理,主對話只收結論。",
        file=sys.stderr,
    )
    sys.exit(2)

sys.exit(0)
PY
