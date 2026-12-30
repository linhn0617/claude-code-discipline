#!/bin/bash
# setup.sh — 將本 repo 的 gate/hook script 掛進 ~/.claude/settings.json
#
# 冪等：已掛過的 hook 不會重複加；已掛但定義與 WANTED 不符(command/timeout/type
# 跑掉)會就地修復；settings.json 其他內容(含非本清單管理的既有 hook,例如 clio
# 掛的 SessionStart entry)原封不動。
# 掛載前自動備份 settings.json（settings.json.bak-時間戳）。
# 用法：把 repo 內容放到 ~/.claude/ 之後，執行  bash setup.sh
# 測試用途可以用 CLAUDE_DIR 環境變數指到別的目錄。
set -euo pipefail

CLAUDE_DIR="${CLAUDE_DIR:-$HOME/.claude}"
SETTINGS="$CLAUDE_DIR/settings.json"

if ! command -v python3 >/dev/null 2>&1; then
  echo "需要 python3（本腳本與各 gate/hook script 都用它解析 JSON）。" >&2
  echo "macOS：xcode-select --install 或 brew install python3" >&2
  echo "Linux：用發行版的套件管理工具安裝 python3" >&2
  exit 1
fi

for f in safety-gate.sh verify-gate.sh read-gate.sh compact-pin.sh \
         security-scan-hook.sh security-scan.sh skills-integrity-check.sh; do
  if [ ! -f "$CLAUDE_DIR/$f" ]; then
    echo "找不到 $CLAUDE_DIR/$f — 請先把 repo 內容放到 $CLAUDE_DIR 再執行" >&2
    exit 1
  fi
  chmod +x "$CLAUDE_DIR/$f"
done

if [ -f "$SETTINGS" ]; then
  cp "$SETTINGS" "$SETTINGS.bak-$(date +%Y%m%d-%H%M%S)-$$"
  echo "已備份既有 settings.json"
fi

CLAUDE_DIR="$CLAUDE_DIR" python3 - "$SETTINGS" <<'PYEOF'
import json, os, stat, sys

path = sys.argv[1]
claude_dir = os.path.realpath(os.environ["CLAUDE_DIR"])
# hook command 的路徑前綴：預設安裝（~/.claude）用可攜的 $HOME 形式；
# CLAUDE_DIR 指到別處（測試、異位安裝）就寫實際路徑，否則 hook 會指錯位置。
default_dir = os.path.realpath(os.path.expanduser("~/.claude"))
prefix = "$HOME/.claude" if claude_dir == default_dir else claude_dir
settings = {}
orig_mode = None
if os.path.exists(path):
    orig_mode = stat.S_IMODE(os.stat(path).st_mode)
    with open(path) as f:
        settings = json.load(f)

hooks = settings.setdefault("hooks", {})

# (事件, matcher（None＝無 matcher）, script, timeout 秒)
WANTED = [
    ("PreToolUse", "Bash", "safety-gate.sh", 10),
    ("PreToolUse", "Edit|Write|NotebookEdit", "safety-gate.sh", 10),
    ("PreToolUse", "Read|Bash", "read-gate.sh", 10),
    ("Stop", None, "verify-gate.sh", 20),
    ("PostCompact", None, "compact-pin.sh", 10),
    ("UserPromptSubmit", None, "compact-pin.sh", 10),
    ("SessionStart", None, "security-scan-hook.sh", 10),
    ("SessionStart", None, "skills-integrity-check.sh", 10),
]

def matcher_set(value):
    if value is None:
        return frozenset()
    if not isinstance(value, str):
        return None
    return frozenset(part.strip() for part in value.split("|") if part.strip())


added, skipped, fixed = [], [], []
for event, matcher, script, timeout in WANTED:
    lst = hooks.setdefault(event, [])
    want_cmd = f'bash "{prefix}/{script}"'

    def find_entry():
        """回傳 (entry, hook_dict)：command 含該 script 名的既有 hook,或 (None, None)。
        只認 WANTED 清單裡點名的 script;不比對、不動其他既有 hook(例如 clio)。"""
        legacy = (None, None)
        for e in lst:
            existing = matcher_set(e.get("matcher"))
            legacy_read = script == "read-gate.sh" and existing == {"Read"}
            if existing != matcher_set(matcher) and not legacy_read:
                continue
            for h in e.get("hooks", []):
                if script in h.get("command", ""):
                    if not legacy_read:
                        return e, h
                    legacy = (e, h)
        return legacy

    label = f"{event}({matcher or '-'}) -> {script}"
    entry, hook = find_entry()
    if hook is not None and script == "read-gate.sh" and matcher_set(entry.get("matcher")) == {"Read"}:
        # 單一 hook 就地升級；共用條目則只移出大檔門，其他 hook 保留原 matcher。
        if len(entry["hooks"]) == 1:
            entry["matcher"] = matcher
            fixed.append(f"{label}(matcher:Read->{matcher})")
        else:
            entry["hooks"].remove(hook)
            hook = None
    if hook is not None:
        mismatches = []
        if hook.get("command") != want_cmd:
            mismatches.append("command")
        if hook.get("timeout") != timeout:
            mismatches.append("timeout")
        if hook.get("type") != "command":
            mismatches.append("type")
        if mismatches:
            hook["command"] = want_cmd
            hook["timeout"] = timeout
            hook["type"] = "command"
            fixed.append(f"{label}(修復:{','.join(mismatches)})")
        else:
            skipped.append(label)
        continue

    hook_cmd = {"type": "command", "command": want_cmd, "timeout": timeout}
    new_entry = {"matcher": matcher, "hooks": [hook_cmd]} if matcher is not None \
        else {"hooks": [hook_cmd]}
    lst.append(new_entry)
    added.append(label)

# 2026-08-06:暫存檔改用 mkstemp 在目標目錄內產生唯一檔名。舊版固定用
# path + ".setup-tmp",可被預置 symlink 導去覆寫任意檔案(實測重現:受害檔
# 被寫入整份 settings),且兩個 setup 同時跑會互相踩。mkstemp 本身以
# O_CREAT|O_EXCL 開檔,不跟隨 symlink。
import tempfile
_fd, tmp_path = tempfile.mkstemp(prefix=".setup-tmp-", dir=os.path.dirname(path) or ".")
# 2026-08-06(codex 第二輪)：中途失敗（磁碟滿、中斷、chmod 失敗）會留下
# .setup-tmp-XXXX 垃圾檔，舊版固定檔名至少會被下次覆用，mkstemp 每次都是新的。
# 用 try/finally 確保只有成功 replace 之後才放手。
_replaced = False
try:
    with os.fdopen(_fd, "w") as f:
        json.dump(settings, f, indent=2, ensure_ascii=False)
        f.write("\n")
# 先在 tmp 檔上就位權限再原子替換,不留「已替換、還沒 chmod」的世界可讀窗口;
# 保留原檔權限,找不到原檔(全新安裝)才設 0600——settings.json 含 hook/permission
# 設定,不宜世界可讀。
    os.chmod(tmp_path, orig_mode if orig_mode is not None else 0o600)
    os.replace(tmp_path, path)  # 原子替換：中斷不會留半寫的 settings.json
    _replaced = True
finally:
    if not _replaced:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

if added:
    print("已掛載：")
    for a in added:
        print("  +", a)
if fixed:
    print("已修復（定義與 WANTED 不符,已就地更新）：")
    for x in fixed:
        print("  ~", x)
if skipped:
    print("已存在（略過）：")
    for s in skipped:
        print("  =", s)
print(f"完成。設定寫入 {path}；hook 對已開啟的 session 立即生效，不必重啟。")
PYEOF

echo ""
echo "選配建議（本腳本不代加，屬個人裁決）："
echo "  在 settings.json 的 permissions.deny 加 \"mcp__claude-in-chrome__*\"，"
echo "  可把「瀏覽器自動化只走你指定的工具」從 prompt 層禁令升級為結構性封鎖。"
