#!/bin/bash
# Stop hook 收工品質門(2026-07-05;2026-07-31 修補:
# edits_code 與 verified 改為時序判定——只有「嚴格發生在最後一次改碼區塊
# 之後」(區塊序號 >)的驗證事件才算數,防止「先測後改」繞過)。
# 概念取自社群 fable-harness 的 verify_gate,依本機 transcript 實際格式重寫,
# 不含任何指向外部 repo 的路徑。
# 規則:本輪(最後一則真實使用者訊息之後)若 Edit/Write 過程式碼檔(2026-10-20 起另以狀態判定
# 涵蓋經 Bash 寫的檔,見 state_edit_time),
# 且該次改碼之後沒有再跑過測試指令、也沒有再派過 verifier → block 一次,
# 要求先驗證再收工。
# soft gate:stop_hook_active 第二次觸發即放行;任何解析錯誤 fail-open。
# 與 safety-gate.sh(PreToolUse)互補:一個開工擋危險輸入、一個收工擋無證據交付。
# 維護紀律:本檔是活體 Stop hook,語法錯誤會影響收工判定。
# 修改一律先寫草稿檔跑 bash -n 與假 transcript smoke test,
# 通過才 cp 覆蓋本檔,絕不逐步 Edit 活體檔。

# 輸入走 fd3（同 read-gate；2026-12-29）：舊版經環境變數傳入，約 1MB 以上 python 起不來（126）、整支放行。
exec 3<&0
python3 - <<'PY'
import json, os, re, subprocess, sys

FAILOPEN = set()   # 本次「判不出來」的原因代碼；真的放行時才寫進紀錄檔


def log_failopen(gate):
    """2026-12-29：因故障判不出來而放行時，在本機紀錄檔留一行「epoch、hook 名、固定代碼」，
    開場由 skills-integrity-check.sh 顯示。只留紀錄、不改判定；寫入的任何失敗都當沒發生。
    指令、路徑、例外訊息一律不寫（可能含 secret）。新增代碼要同步 skills-integrity-check.sh 的清單。"""
    if not FAILOPEN:
        return
    try:
        import stat as _stat
        import time as _time
        d = os.path.expanduser("~/.local/state/claude-gates")
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = os.path.join(d, "failopen.log")
        # NOFOLLOW：不沿 symlink 寫到別的檔；NONBLOCK：被換成 FIFO 時不卡到 hook 逾時
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(p, flags, 0o600)
        try:
            st = os.fstat(fd)
            if not _stat.S_ISREG(st.st_mode):
                return
            if st.st_size >= 65536:
                os.replace(p, p + ".1")
                os.close(fd)
                fd = -1
                fd = os.open(p, flags, 0o600)
            now = int(_time.time())
            os.write(fd, "".join(f"{now}\t{gate}\t{c}\n" for c in sorted(FAILOPEN)).encode())
        finally:
            if fd >= 0:
                os.close(fd)
    except Exception:
        pass


def allow():
    log_failopen("verify-gate")
    sys.exit(0)

try:
    # 讀位元組再 fsdecode、去 NUL：與舊版 bash $(cat)＋環境變數得到的字串相同（尾端換行除外，JSON 不受影響）；
    # 用文字模式讀，遇到非 UTF-8 位元組會變成 bad_input 而放行
    with os.fdopen(3, "rb") as f:
        data = json.loads(os.fsdecode(f.read().replace(b"\0", b"")))
except Exception:
    FAILOPEN.add("bad_input")
    allow()

if data.get("stop_hook_active"):
    allow()  # 已擋過一次,放行避免迴圈

tp = data.get("transcript_path", "")
if not tp or not os.path.isfile(tp):
    # 有給路徑而檔案不存在 → 放行但不記。`claude -p --no-session-persistence` 不存 transcript，
    # 每次收工都會這樣，記了會蓋掉真的故障。沒給路徑、不是一般檔、沒權限等其餘情況照記。
    absent = False
    if tp:
        try:
            os.lstat(tp)   # 不跟隨 symlink：失效的 symlink 仍算有東西，照記
        except FileNotFoundError:
            absent = True
        except Exception:
            pass
    if not absent:
        FAILOPEN.add("transcript_missing")
    allow()

CODE_EXT = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".php", ".rb",
            ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cpp", ".hpp", ".cs",
            ".sh", ".sql", ".vue", ".scala", ".ex", ".exs", ".ipynb",
            # 2026-08-06 補:設定與基礎設施類。改壞它們的後果不比改壞程式碼小
            # (CI/CD、部署、容器),但舊版完全不觸發驗證要求
            # (2026-08-04 實測;這次修補自己動到的正是這類檔案)。
            ".json", ".yaml", ".yml", ".toml", ".tf", ".tfvars", ".hcl",
            ".gradle", ".css", ".scss",
            # 2026-08-06：與 global-contract.md 的 paths: 分類對齊
            # （兩邊各有對方沒有的類型）
            ".html", ".cjs", ".mts", ".cts", ".rake", ".bash", ".zsh"}
# 無副檔名但屬設定/建置的檔案,用 basename 比對
CODE_BASENAMES = {"dockerfile", "makefile", "justfile", "procfile", "rakefile",
                  "vagrantfile", "jenkinsfile", "cmakelists.txt"}

# 治理文件也要驗證。根目錄固定為安裝位置，避免專案環境變數變更判定範圍。
GOV_ROOT = os.path.realpath(os.path.expanduser("~/.claude"))
GOV_DIRS = ("rules", "agents", "reference", "tests")
GOV_FILES = ("CLAUDE.md", "README.md", ".gitignore")

_SKILL_DIRS_CACHE = None


def _gov_skill_dirs():
    """延後到第一次判到 skills/<名>/ 路徑才算並快取：平常收工不多開 git 子行程、不佔逾時預算。"""
    global _SKILL_DIRS_CACHE
    if _SKILL_DIRS_CACHE is not None:
        return _SKILL_DIRS_CACHE
    dirs = set()
    try:
        r = subprocess.run(["git", "-C", GOV_ROOT, "ls-files", "-z", "--", "skills/"],
                           capture_output=True, timeout=2)
        if r.returncode != 0:   # git 出錯不丟例外，輸出是空的，看起來像「沒有」
            FAILOPEN.add("skill_list")
        # fsdecode：非 UTF-8 的目錄名要與 state_edit_time 的路徑寫法相同（surrogate）。原本的 U+FFFD 寫法保留：
        # 工具輸入經過 JSON 時，壞位元組可能已被換成它
        for out in (os.fsdecode(r.stdout), r.stdout.decode("utf-8", "replace")):
            for path in out.split("\0"):
                parts = path.split("/")
                if len(parts) >= 3 and parts[0] == "skills" and parts[1]:
                    dirs.add(parts[1])
    except Exception:
        FAILOPEN.add("skill_list")
    try:
        with open(os.path.join(GOV_ROOT, ".gitignore"), encoding="utf-8", errors="replace") as f:
            dirs.update(m.group(1) for m in (re.match(r"^!/skills/([A-Za-z0-9._-]+)/?\s*$", l) for l in f) if m)
    except (OSError, ValueError):
        FAILOPEN.add("skill_list")
    _SKILL_DIRS_CACHE = tuple(sorted(dirs))
    return _SKILL_DIRS_CACHE


def is_governance_edit(path):
    try:
        rp = os.path.realpath(path)
    except Exception:
        FAILOPEN.add("path_error")
        return False
    if not rp.startswith(GOV_ROOT + os.sep):
        return False
    rel = rp[len(GOV_ROOT) + 1:]
    base = os.path.basename(rel)
    top = rel.split(os.sep)[0]
    if rel in GOV_FILES or top in GOV_DIRS:
        return True
    parts = rel.split(os.sep)
    if len(parts) >= 3 and top == "skills" and parts[1] in _gov_skill_dirs():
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
# 已知設計取捨(soft gate 可接受):只驗「跑過」不驗「通過」。
# 2026-10-20:經 Bash heredoc/sed/python 寫碼改由下方「狀態判定」接住(見 state_edit_time)。
# 直譯器旗標只收不改變「會執行」的那些(-I/-Ilib -u -B -E -O -x -e);-n(只查語法)、-c、-s(讀 stdin)不算跑測試
# (放寬成任意旗標後 `bash -n tests/x_test.sh` 也被當成跑過測試)。
# 2026-10-21:前綴補 timeout/gtimeout N；
# 只吃 timeout 的旗標與時長,後面仍要接得上測試指令,`timeout 700 echo npm test` 不算。
# 同日:帶值的旗標(-k 5、-s KILL)不得被當成「無值旗標＋時長」,`timeout -k 5 pytest` 不算(timeout 回 125、沒跑)。
# GNU 長選項可縮寫(--kill 5、--k 5、--sig 9 都是帶值),--k*/--s* 一律當帶值旗標;
# 合併短選項(-vk 5)會被誤判成沒跑而擋一次,屬已知取捨。
TEST_RE = re.compile(
    r"^(?:[\w./-]*/)?(?:sudo\s+|command\s+|env\s+\w+=\S*\s+|bundle\s+exec\s+|uv\s+run\s+|poetry\s+run\s+|"
    r"g?timeout\s+(?:(?:-[ks]|--k[\w-]*|--s[\w-]*)\s+\S+\s+|-(?![ks]\s|-k[\w-]*\s|-s[\w-]*\s)\S+\s+)*\d+(?:\.\d+)?[smhd]?\s+)*"
    r"(?:pytest|python3?\s+-m\s+(?:pytest|unittest)|python3?\s+manage\.py\s+test|"
    r"php\s+artisan\s+test|(?:\./)?vendor/bin/(?:phpunit|pest)|phpunit|"
    r"npm\s+(?:run\s+)?test\w*|pnpm\s+(?:run\s+)?test\w*|yarn\s+test|bun\s+test|"
    r"npx\s+(?:jest|vitest|playwright\s+test|mocha)|jest|vitest|"
    r"go\s+test|cargo\s+test|mvn\s+test|(?:\./)?gradlew?\s+test|dotnet\s+test|"
    r"rspec|mix\s+test|make\s+test|tox|swift\s+test|"
    r"(?:python3?|bash|sh|node|ruby|php)(?:\s+(?:-I\S*|-[uBEOxe]+))*\s+\S*(?:test|spec)s?[\w.-]*\.(?:py|sh|js|ts|rb|php))\b")

# Harness 代送的 user entry 來源。coordinator 為 swarm 協調訊息。
_HARNESS_KINDS = frozenset({"task-notification", "peer", "coordinator", "auto-continuation"})


def is_real_user_msg(e):
    """真實使用者訊息(排除 tool_result 偽裝的 user entry，以及 harness 代送的 user entry)。
    2026-11-03 假 transcript 實證：背景 subagent 的 task-notification、subagent 回報
    （agent-message，origin.kind "peer"）、auto-continuation 都是 type user＋content 字串，舊判法把它們
    當成新一輪起點，通知之前的改碼整個看不到而放行。三種結構欄位判非真人：isMeta 為真（Skill 內容注入、
    Stop hook feedback、peer 回報——模型自己叫 skill 就能製造一筆，11-03 實證可繞）、
    isCompactSummary 為真（輪中 auto-compact 的摘要）、origin.kind 在已知 harness 來源表（下表）。
    不認得的 kind 與沒有 origin 的舊格式（/command 輸出、<bash-input>、使用者手打 /compact）都當真人訊息
    ——fail-open 方向：IDE／remote 等來源的真人訊息帶什麼 kind 本機無樣本（11-03），
    若只認 "human"，它們會讓整個 session 不切輪、每次收工誤擋。代價：harness 新增的代送 kind 要補進表
    並同步改 gate-tests 2e（它固化「未知 kind 當真人」）。kind 不是字串時不查表（查表會 TypeError →
    外層 except 整個 gate 放行，11-03）。"""
    if e.get("type") != "user" or e.get("isMeta") or e.get("isCompactSummary"):
        return False
    origin = e.get("origin")
    if isinstance(origin, dict):
        kind = origin.get("kind")
        if isinstance(kind, str) and kind in _HARNESS_KINDS:
            return False
    c = e.get("message", {}).get("content")
    if isinstance(c, str):
        return True
    if isinstance(c, list):
        return any(isinstance(b, dict) and b.get("type") == "text" for b in c)
    return False

# 時序判定:對每個 tool_use 區塊配置遞增序號(含同一則 assistant 訊息內
# 的多個區塊——區塊在訊息裡本就依序執行,2026-07-31 修正:
# 舊版同訊息共用 entry 索引,「同訊息先測後改」會被 >= 誤判為已驗證)。
# 只有 last_verify_idx > last_edit_idx(驗證嚴格發生在最後一次改碼之後)
# 才算 verified。
import datetime as _dt


def _ts(e):
    """transcript entry 的 timestamp → epoch 秒；沒有或解析失敗 → None。"""
    t = e.get("timestamp")
    if not isinstance(t, str):
        return None
    try:
        return _dt.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def _under_git(d):
    """d 或任一上層有 .git：rev-parse 失敗時用來分辨「不是 repo」（正常）與「repo 壞了」。
    git 兩者都回 128，訊息又隨語系變，所以不看訊息；只查檔案、不多開 git。
    呼叫端先排除 cwd 已不存在：session 刪掉自己的 worktree 屬正常。"""
    d = os.path.abspath(d)
    while True:
        if os.path.lexists(os.path.join(d, ".git")):
            return True
        parent = os.path.dirname(d)
        if parent == d:
            return False
        d = parent


def state_edit_time(since, cwd, include_gov):
    """2026-10-20：狀態判定。工具名當代理會漏掉 Bash 寫檔，改看實際
    檔案：cwd 所在 repo 與 GOV_ROOT 裡未提交（含未追蹤）、可驗證、mtime 晚於 since 的檔，
    回傳其中最新的 mtime；沒有或 git 失敗 → None（fail-open）。
    GOV_ROOT 只在 include_gov（本輪工具輸入提到過它）時掃——一律掃的話，
    另一個 session 正在改規則檔，這個沒碰 ~/.claude 的 session 收工也會被擋。"""
    # errors=surrogateescape：Linux 的檔名可以含非 UTF-8 位元組，strict 會丟例外、整個狀態判定放行
    roots = []
    for d in (cwd, GOV_ROOT if include_gov else None):
        if not d:
            continue
        try:
            r = subprocess.run(["git", "-C", d, "rev-parse", "--is-inside-work-tree", "--show-toplevel"],
                               capture_output=True, text=True, errors="surrogateescape", timeout=2)
            # 第一行是 true／false，第二行才是根目錄。沒有工作樹的有效 repo（bare＋worktree 的專案根、cwd 在 .git 裡）
            # 會印 false 再以 128 結束，屬正常；repo 壞掉時連第一行都沒有。併在同一次呼叫，不多佔逾時預算
            inside, _, top = r.stdout.partition("\n")
            top = top.strip()
            if r.returncode != 0 and inside != "false" and (d == GOV_ROOT or (os.path.isdir(d) and _under_git(d))):
                FAILOPEN.add("git_root")
        except Exception:
            FAILOPEN.add("git_root")
            continue
        if top and top not in roots:
            roots.append(top)
    newest = None
    for top in roots:
        try:
            # --no-renames：-z 格式下 R／C 記錄後面會多一段沒有狀態前綴的舊路徑，
            # 不應把舊路徑當成另一筆記錄。最多掃兩個根目錄，每個根目錄的
            # rev-parse 與 status 各限時 2 秒與 5 秒；另最多一次技能清單查詢限時 2 秒。
            r = subprocess.run(["git", "-C", top, "status", "--porcelain", "-z",
                                "--untracked-files=all", "--no-renames"],
                               capture_output=True, text=True, errors="surrogateescape", timeout=5)
            if r.returncode != 0:
                FAILOPEN.add("git_status")
            out = r.stdout
        except Exception:
            FAILOPEN.add("git_status")
            continue
        for rec in out.split("\0"):
            if len(rec) < 4 or rec[:2] == "D " or rec[1] == "D":
                continue
            fp = os.path.join(top, rec[3:])
            if not is_verifiable_edit(fp):
                continue
            try:
                mt = os.path.getmtime(fp)
            except (FileNotFoundError, NotADirectoryError):   # 剛被刪掉，屬正常
                continue
            except OSError:
                FAILOPEN.add("path_error")
                continue
            if mt > since and (newest is None or mt > newest):
                newest = mt
    return newest


seq = 0
last_edit_idx = -1
last_verify_idx = -1
state_verify_ts = None   # 最後一次驗證事件「結果回來」的時間戳
user_ts = None
result_ts = {}           # tool_use_id → tool_result 的時間戳（指令跑完的時間）
touches_gov = False      # 本輪會改東西的工具輸入是否提到 .claude（決定狀態判定要不要掃 GOV_ROOT）
# 刻意寬：任何獨立的 `.claude` 路徑成分都算（含 cwd=HOME 時的相對路徑、"$HOME"/.claude、
# D=.claude；實測只認 ~/$HOME 前綴時漏 8 種）。專案層 .claude/ 也會命中→多掃，方向保守。
# 仍漏：字串拼接（'.cla'+'ude'）、派工 prompt 沒寫路徑——此時退回只看 cwd repo（已知缺口）。
_GOV_MENTION = re.compile(r"(?<![\w.-])\.claude(?![\w.-])|" + re.escape(GOV_ROOT) + r"(?![\w.-])")
_GOV_WRITERS = ("Bash", "Edit", "Write", "NotebookEdit", "Agent", "Task")
try:
    entries = []
    bad_after = -1
    with open(tp, encoding="utf-8", errors="replace") as f:
        for ln in f:
            try:
                entries.append(json.loads(ln))
            except Exception:
                if ln.strip():
                    bad_after = len(entries)   # 壞行前面有幾筆；下面用來判斷它是否落在本輪
                continue
    if not entries:
        FAILOPEN.add("transcript_missing")
    last_user = 0
    for i, e in enumerate(entries):
        if is_real_user_msg(e):
            last_user = i
    if bad_after > last_user:   # 只記本輪的壞行：更早的不影響這次判定，每次收工都記會灌水
        FAILOPEN.add("transcript_bad_line")
    user_ts = _ts(entries[last_user]) if entries else None
    for e in entries[last_user:]:
        if e.get("type") != "user":
            continue
        c = e.get("message", {}).get("content")
        if isinstance(c, list):
            for b in c:
                if isinstance(b, dict) and b.get("type") == "tool_result" and isinstance(b.get("tool_use_id"), str):
                    result_ts[b["tool_use_id"]] = _ts(e)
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
            if not touches_gov and name in _GOV_WRITERS:   # Read/Grep 過 ~/.claude 不算
                try:
                    touches_gov = bool(_GOV_MENTION.search(json.dumps(inp, ensure_ascii=False)))
                except Exception:
                    touches_gov = True
            if name in ("Edit", "Write", "NotebookEdit"):
                p = inp.get("file_path", "") or inp.get("notebook_path", "")
                if is_verifiable_edit(p):
                    last_edit_idx = seq
            elif name == "Bash":
                for seg in re.split(r"&&|\|\||[;|\n]", inp.get("command", "")):
                    if TEST_RE.search(seg.strip()):
                        last_verify_idx = seq
                        state_verify_ts = result_ts.get(b.get("id")) or _ts(e) or state_verify_ts
            elif name in ("Agent", "Task"):
                # 2026-08-05:改讀 subagent_type 精確欄位。舊版對整包 input 做
                # 子字串比對,任何「提到」verifier/驗收字樣的無關派工都被當成
                # 已驗收(2026-08-04 實測,連「不要用 verifier」
                # 這種否定句也算過)。dispatch.md 第 7 節允許 general-purpose
                # 代打驗收,故保留一條窄路徑:只看 description 這個短標籤欄位,
                # 不看整包 prompt——降低誤判但不封死合法用法。
                # 2026-08-06：只認 subagent_type == "verifier"。
                # 舊版另開一條「general-purpose + description 含驗收/verif」的窄路，
                # 但 description 是自由文字，"verification skipped" 也含 verif，
                # 等於留了一個字串就能關掉的門。改成只認 agent 型別這個結構性欄位。
                # 代價：用 general-purpose 代打驗收（dispatch §7 允許）會被擋一次，
                # 說明實際驗證方式後即可收工——soft gate 本來就只擋一次。
                if str(inp.get("subagent_type", "")).strip().lower() == "verifier":
                    last_verify_idx = seq
                    state_verify_ts = result_ts.get(b.get("id")) or _ts(e) or state_verify_ts
except Exception:
    FAILOPEN.add("transcript_error")
    allow()

edits_code = last_edit_idx >= 0
verified = edits_code and last_verify_idx > last_edit_idx

# 狀態判定（只在 transcript 有時間戳時啟用；沒有就維持舊行為）
if user_ts is not None:
    try:
        st = state_edit_time(user_ts, data.get("cwd") or os.getcwd(), touches_gov)
    except Exception:
        FAILOPEN.add("state_error")
        st = None
    if st is not None:
        state_ok = state_verify_ts is not None and state_verify_ts > st
        if not edits_code:
            edits_code, verified = True, state_ok
        else:
            verified = verified and state_ok
elif entries:
    FAILOPEN.add("no_timestamp")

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
rc=$?
# 2026-12-29：python 起不來或崩潰時裡面沒機會留紀錄，在這裡補一行（格式同 log_failopen）。
# 用絕對路徑：python3 找不到多半就是 PATH 壞了。最後一律以原本的 rc 結束。
case $rc in
  0|2) ;;
  *)
    case $rc in 127) why=python_missing ;; 126) why=python_exec ;; *) why=crash ;; esac
    log="$HOME/.local/state/claude-gates/failopen.log"
    (
      umask 077
      /bin/mkdir -p "${log%/*}"
      if [ ! -L "$log" ] && { [ ! -e "$log" ] || [ -f "$log" ]; }; then
        [ "$(/usr/bin/wc -c < "$log")" -ge 65536 ] && /bin/mv -f "$log" "$log.1"
        printf '%s\tverify-gate\t%s\n' "$(/bin/date +%s)" "$why" >> "$log"
      fi
    ) >/dev/null 2>&1
    ;;
esac
exit $rc
