#!/bin/bash
# PreToolUse(matcher: Read|Bash)派工門(2026-07-12 建;2026-09-05 擴到 Bash)。
# 把 dispatch.md 第 1 節「大量讀取派 subagent」從規則層升為 code backstop:
# 主對話對大檔做「無 offset/limit 的整檔 Read」時 exit 2 擋下,
# stderr 訊息回給模型(官方 hooks 文件:exit 2 的 stderr fed back to Claude),
# 模型可改分段讀或派 bulk-reader/Explore。
# 設計原則:fail-open(解析不了/檔案不存在/工具異常一律放行);
# 帶 offset 或 limit 的讀取一律放行(分段讀本來就是建議的合規路徑,
# 也避免干擾 Edit 前的必要 Read)。
# 門檻:>1000 行 或 >100KB(比 dispatch.md 的 500 行寬,只攔真正的大檔,
# 降低誤擋;調整門檻前先補回歸案例)。
# Bash 讀取也受同一門檻限制:cat/less/more/bat 整檔讀大檔 → 擋;head/tail 只在明給的 -n/-c
# 超過門檻、或給的是「整檔」形態(tail -n +N、head -n -N)時擋(預設 10 行本來就是
# 分段讀)。放行不管:含管線 | 的段(cat f | grep 是 targeted read,同 Spotify shunt
# 的判準)、含輸出重導向 > 或 heredoc 的段(那是寫檔或組稿,不進 context)。輸入重導向 < 檔
# 自 2026-10-20 起把來源檔當讀取對象(cat 有檔案參數時忽略 stdin,則以參數為準)。
# 同日 verifier 二輪修補:輸入改走 fd3(同 safety-gate,>1MB 指令不再撞 ARG_MAX 回
# exit 126)、--lines= 誤判成 bytes、env/子 shell 括號包裹。
# 仍是 debt(tests 的 KNOWN_GAP_READ_CASES 機械化記錄):sed/awk/python/xargs 一行流
# 整檔讀未攔——需要時再比照 safety-gate 的段首錨定擴充。路徑解析:~ 與 $VAR 展開後
# 對 cwd 取絕對路徑;展不開或不存在 → 放行。

exec 3<&0
python3 - <<'PY'
import errno, json, os, re, shlex, stat, sys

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
    log_failopen("read-gate")
    sys.exit(0)


try:
    # surrogateescape、去 NUL（2026-12-29）：舊版遇到一個解不開的位元組或原始 NUL 就丟例外而整支放行。
    # 編碼仍照 locale（不用 verify-gate 的 fsdecode）：解得開的輸入，判定才會與舊版完全相同
    with os.fdopen(3, "r", errors="surrogateescape") as f:
        data = json.loads(f.read().replace("\0", ""))
except Exception:
    FAILOPEN.add("bad_input")
    allow()  # fail-open
if not isinstance(data, dict):
    FAILOPEN.add("bad_input")
    allow()

MAX_BYTES = 100_000
MAX_LINES = 1000
# 2026-10-20:拿掉「≤25KB 免數行」的捷徑(codex 全面 review:3000 行短 ID 只有 6KB 就整檔
# 讀入)。改成所有 ≤100KB 的檔都數行,數到第 MAX_LINES+1 行就停,成本可忽略。


def too_big(path):
    """超過門檻回描述字串,否則回 None。檔案不存在/讀不到 → None(fail-open)。"""
    try:
        st = os.stat(path)
    except OSError as e:
        # 檔案不存在（含名稱長到不可能存在）是正常情況：工具自己會報錯
        if e.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG):
            FAILOPEN.add("stat_error")
        return None
    # 2026-10-20:只檢查一般檔。FIFO／字元裝置(/dev/zero)的 size 是 0,第一版拿掉小檔捷徑後
    # 會被打開數行而卡到 hook 逾時(verifier 實測 FIFO 卡 10 秒)。
    if not stat.S_ISREG(st.st_mode):
        return None
    size = st.st_size
    lines = None
    if size <= MAX_BYTES:
        # 只在「大小未超標、要靠行數判定」時才數行;超大檔(GB 級)直接走大小判定,
        # 避免數行本身跑到 hook timeout 反而 fail-open 放行(codex 複審 P1 修正)
        try:
            with open(path, "rb") as f:
                lines = 0
                for _ in f:
                    lines += 1
                    if lines > MAX_LINES:
                        break
        except OSError:
            FAILOPEN.add("open_error")
            lines = None
    if size > MAX_BYTES or (lines is not None and lines > MAX_LINES):
        return f"{size // 1024}KB" + ((f"/>{MAX_LINES} 行" if lines > MAX_LINES else f"/{lines} 行") if lines is not None else "")
    return None


def block(path, desc, how):
    print(
        f"read-gate:{path} 約 {desc},超過主對話整檔直讀門檻(>1000 行或 >100KB)。"
        f"請二選一:(1) 只需要部分內容 → {how};"
        f"(2) 需要消化全檔 → 照 dispatch.md 第 1 節派 bulk-reader(已知檔案要摘要)"
        f"或 Explore(要搜尋定位)處理,主對話只收結論。",
        file=sys.stderr,
    )
    sys.exit(2)


tool = data.get("tool_name", "")
if not tool:   # 欄位缺漏多半是 harness 改了輸入格式，整支會從此失效，所以要記（Read／Bash 的欄位同理）
    FAILOPEN.add("bad_input")
    allow()
ti = data.get("tool_input", {}) or {}
if not isinstance(ti, dict):
    FAILOPEN.add("bad_input")
    allow()

# ---------- Read 工具(原有邏輯,行為不變) ----------
if tool == "Read":
    path = ti.get("file_path", "")
    if not isinstance(ti.get("file_path"), str):
        FAILOPEN.add("bad_input")
    if not path or ti.get("offset") is not None or ti.get("limit") is not None:
        allow()  # 分段讀一律放行
    desc = too_big(path)
    if desc:
        block(path, desc, "用 offset/limit 分段讀")
    allow()

# ---------- Bash 工具(2026-09-05 擴充) ----------
if tool != "Bash":
    sys.exit(0)

cmd = ti.get("command", "") or ""
if not isinstance(cmd, str):
    FAILOPEN.add("bad_input")
    allow()
if not cmd:
    if not isinstance(ti.get("command"), str):
        FAILOPEN.add("bad_input")
    allow()
cwd = data.get("cwd") or os.getcwd()

WHOLE_FILE = {"cat", "less", "more", "bat"}
BOUNDED = {"head", "tail"}
WRAPPERS = {"sudo", "command", "exec", "nice", "time", "env", "nohup", "builtin", "{"}
SIZE_SUFFIX = {"k": 1024, "K": 1024, "m": 1024 ** 2, "M": 1024 ** 2, "g": 1024 ** 3, "G": 1024 ** 3, "b": 512}
UNBOUNDED = float("inf")


def resolve(tok):
    p = os.path.expandvars(os.path.expanduser(tok))
    if "$" in p:
        return None  # 展不開的變數 → 放行
    if not os.path.isabs(p):
        p = os.path.join(cwd, p)
    return p


def parse_count(prog, val):
    """head/tail 的 -n/-c 值 → 上限數;解析不了回 None(視為未給,放行)。
    tail 的 +N(從第 N 行起到檔尾)與 head 的 -N(全檔扣掉尾 N)都是整檔形態 → 無上限。"""
    m = re.fullmatch(r"([+-]?)(\d+)([kKmMgGb]?)", val or "")
    if not m:
        return None
    sign, num, suf = m.groups()
    if (prog == "tail" and sign == "+") or (prog == "head" and sign == "-"):
        return UNBOUNDED
    n = int(num)
    return n * SIZE_SUFFIX[suf] if suf else n


# 便宜的預篩:段裡連 cat/head 這些字都沒有就不必 shlex(shlex 逐字元解析,
# 1.2MB 的指令要 20 秒以上,會撞 hook 10 秒 timeout 變成靜默 fail-open)
PROG_HINT = re.compile(r"(?:^|[\s/(){}\\])(?:cat|less|more|bat|head|tail)(?=[\s<]|$)")  # 含 \cat(跳過 alias 的寫法)
SEG_CAP = 50_000  # 超長段只解析前 50k 字元(檔名在 50k 字元之後的指令不存在於實務)

# 2026-10-20:輸入重導向 `< 檔`/`0<檔` 會把整檔送進指令(codex 全面 review:`cat < 大檔`
# 繞過)。抽出來當成讀取對象;heredoc(<<)、process substitution(<( )、含輸出重導向或
# 管線的段仍照舊放行(不進 context 或屬 targeted read)。

# 只以 && || ; 換行切段;單一 | 不切——含管線的段整段視為 targeted read 放行
for seg in re.split(r"&&|\|\||[;\n]", cmd):
    seg = seg.strip().lstrip("(").rstrip(")").strip()  # 子 shell 括號包裹
    # 2026-10-20:只導 stderr 的重導向(2>/dev/null、2>>log、2>&1)不影響 stdout 進 context,
    # 先剔除再判斷;剩下仍有 > / 1> / &> 才是 stdout 導走 → 放行。
    # 2026-10-20 第四輪:值域補 2>&-、2>& 1、>&2/1>&2(stdout 導到 stderr 仍進 context);
    # 目標不吃 < >,免得 2>/dev/null<大檔 把 <大檔 一起剔掉。
    seg = re.sub(r"(?:^|(?<=\s))(?:2>>?\s*(?:&\s*\d+|&-|[^\s;&|<>]+)|1?>&2(?!\d))", " ", seg).strip()
    if not seg or "|" in seg or ">" in seg:
        continue
    if "<<" in seg or "<(" in seg:
        continue
    if not PROG_HINT.search(seg[:SEG_CAP]):
        continue
    # 2026-10-20 第四輪(換路):fd 輸入重導向在斷詞前、用原始字串判斷——數字必須緊貼 < 且前面是
    # 空白或段首才算 fd(第三輪在 token 上判斷,分不出 `-n 5000 <` 與 `5000<`,把 head -n 5000 < 大檔 放行)。
    # 0< 正規化成 <;非 0 的 N<檔 不是 stdin,連同目標整個剔除。
    seg = re.sub(r"(?:^|(?<=\s))0<", "<", seg)
    seg = re.sub(r"(?:^|(?<=\s))[1-9]\d*<\s*(?:\"[^\"]*\"|'[^']*'|[^\s<>|;&]+)", " ", seg).strip()
    if not seg:
        continue
    redir_ops = []
    try:
        if "<" in seg:
            # 用 punctuation_chars 讓 < 獨立成 token 且尊重引號:cat < "a b"、cat<f、cat 0<f 都對
            lx = shlex.shlex(seg[:SEG_CAP], posix=True, punctuation_chars="<")
            lx.whitespace_split = True
            lx.commenters = ""   # 檔名裡的 # 不是註解(big#1.txt)
            raw = list(lx)
            toks = []
            k = 0
            while k < len(raw):
                if raw[k] == "<":
                    if k + 1 < len(raw):
                        redir_ops = [raw[k + 1]]   # stdin 只認最後一個 <(fd 已在斷詞前處理)
                    k += 2
                    continue
                toks.append(raw[k])   # 引號/跳脫產生的 '<''<' 是一般參數(檔名),照參數檢查
                k += 1
        else:
            toks = shlex.split(seg[:SEG_CAP])
    except ValueError:
        continue  # 引號不平衡等 → 放行
    # 跳過前置的 env 賦值與 sudo/env/exec 這類包裝
    i = 0
    while i < len(toks) and (re.fullmatch(r"[A-Za-z_]\w*=.*", toks[i]) or toks[i] in WRAPPERS):
        i += 1
    if i >= len(toks):
        continue
    prog = toks[i].rsplit("/", 1)[-1]
    args = toks[i + 1:]
    if prog not in WHOLE_FILE and prog not in BOUNDED:
        continue

    limit_lines = None
    limit_bytes = None
    operands = []
    j = 0
    while j < len(args):
        a = args[j]
        if a == "--":
            operands.extend(args[j + 1:])
            break
        if a.startswith("-") and a != "-" and not (prog in BOUNDED and re.fullmatch(r"-\d+", a)):
            if prog in BOUNDED:
                # -n N / -nN / --lines=N / --lines N ; -c N / -cN / --bytes=N / --bytes N
                m = re.fullmatch(r"-(n|c)(.*)", a) or re.fullmatch(r"--(lines|bytes)(?:=(.*))?", a)
                if m:
                    kind = "n" if m.group(1) in ("n", "lines") else "c"
                    val = m.group(2)
                    if val is None or val == "":
                        if j + 1 < len(args):
                            j += 1
                            val = args[j]
                    n = parse_count(prog, val)
                    if kind == "n":
                        limit_lines = n
                    else:
                        limit_bytes = n
            j += 1
            continue
        if prog in BOUNDED and re.fullmatch(r"-\d+", a):
            limit_lines = int(a[1:])  # head -50 / tail -50
        elif prog == "tail" and re.fullmatch(r"\+\d+", a):
            limit_lines = UNBOUNDED  # tail +1(舊式,整檔)
        else:
            operands.append(a)
        j += 1

    if prog in BOUNDED:
        # 未明給上限 → 預設 10 行,本來就是分段讀;明給但沒超標也放行
        if (limit_lines is None or limit_lines <= MAX_LINES) and \
           (limit_bytes is None or limit_bytes <= MAX_BYTES):
            continue

    # cat 有檔案參數時忽略 stdin;沒有參數、或參數含 - / /dev/stdin 時才讀輸入重導向的來源
    STDIN_ALIASES = {"-", "/dev/stdin", "/dev/fd/0"}
    real_ops = [o for o in operands if o not in STDIN_ALIASES]
    stdin_used = not operands or len(real_ops) < len(operands)
    for op in real_ops + (redir_ops if stdin_used else []):
        p = resolve(op)
        if not p:
            continue
        desc = too_big(p)
        if desc:
            block(op, desc, "用 head/tail -n、sed -n 'a,bp' 或 grep 取需要的段")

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
        printf '%s\tread-gate\t%s\n' "$(/bin/date +%s)" "$why" >> "$log"
      fi
    ) >/dev/null 2>&1
    ;;
esac
exit $rc
