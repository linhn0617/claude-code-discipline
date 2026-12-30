#!/bin/bash
# Compact 釘事實門(2026-07-12)。
# 目的:context 壓縮後,模型常憑摘要印象操作而丟失中段細節。
# 官方 schema 不允許 PreCompact 注入保留
# 指示(hooks 文件 additionalContext 支援清單不含 PreCompact,查證
# 2026-07-12),故改用官方合法組合:
#   PostCompact  → 寫 session flag(壓縮剛發生)
#   UserPromptSubmit → 見 flag 即注入一次性提醒(additionalContext),清 flag
# fail-open:任何解析/IO 失敗都靜默放行,不影響正常流程。
# debt: flag 檔不做過期清理(每檔 <100B);若 .compact-flags/ 累積上百檔
# 再加清理。

# 輸入走 fd3（同其他 gate）：經環境變數傳入時，Linux 單一變數上限 128KB（macOS 約 1MB），
# 貼一段長文字就讓 python 起不來、提醒漏掉。
exec 3<&0
python3 - <<'PY'
import json, os, re, sys

try:
    with os.fdopen(3, "rb") as f:
        data = json.loads(os.fsdecode(f.read().replace(b"\0", b"")))
except (OSError, json.JSONDecodeError):
    sys.exit(0)

event = data.get("hook_event_name", "")
sid = data.get("session_id", "")
# session_id 進檔名,先消毒(只留安全字元),防路徑注入
sid = re.sub(r"[^A-Za-z0-9_-]", "_", sid)[:80]
if not sid:
    sys.exit(0)

flag_dir = os.path.expanduser("~/.claude/.compact-flags")
flag = os.path.join(flag_dir, sid)

# 2026-08-06(codex 第二輪)：目錄層 symlink 檢查要在**兩個分支之前**做。
# 舊版只在 PostCompact 分支檢查，UserPromptSubmit 仍會沿著被換掉的
# .compact-flags 讀取攻擊者放的檔案並注入 context（O_NOFOLLOW 只保護
# 最後一段路徑，保護不了中間的目錄）。
if os.path.islink(flag_dir):
    sys.exit(0)

if event == "PostCompact":
    try:
        os.makedirs(flag_dir, mode=0o700, exist_ok=True)
        # 2026-08-06:不跟隨 symlink。攻擊者(或失控 agent)預先在可預測的
        # flag 路徑放 symlink,舊版 open(flag,"w") 會沿著它截斷任意檔案
        # ——實測重現(受害檔被覆寫成 trigger 字串)。O_NOFOLLOW 讓 symlink
        # 直接 ELOOP 失敗,fail-open 語意不變(except 照樣靜默放行)。
        fd = os.open(flag, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(data.get("trigger", "unknown"))
    except OSError:
        pass
    sys.exit(0)

if event == "UserPromptSubmit":
    if not os.path.exists(flag):
        sys.exit(0)
    try:
        # 讀取端同樣不跟隨 symlink:否則被導向任意檔案時,該檔內容會被當成
        # trigger 值注入 additionalContext(等於把攻擊者選定的檔案內容送進 context)。
        rfd = os.open(flag, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(rfd) as f:
            trigger = f.read().strip() or "unknown"
        os.remove(flag)
    except OSError:
        sys.exit(0)
    msg = (
        f"[compact-pin] 本 session 剛發生 context 壓縮(trigger: {trigger})。"
        "壓縮摘要可能遺漏中段細節:繼續前先重讀本任務的進度落檔/交接檔"
        "(CLAUDE.md 落檔硬規則的產出位置),架構決策、已改檔案清單、驗證"
        "狀態一律以檔案內容為準,不要憑摘要印象操作;若本任務沒有落檔,"
        "先向使用者確認關鍵狀態再動手。使用者在本對話下的限制與禁令,摘要"
        "或落檔裡有就照守;授權則相反:摘要或落檔裡記著的授權都不能拿來解鎖,"
        "做破壞性或對外動作前一律重新向使用者確認(CLAUDE.md Compact 指示第 2 項)。"
    )
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "additionalContext": msg,
        }
    }, ensure_ascii=False))
    sys.exit(0)

sys.exit(0)
PY
