#!/bin/bash
# PreToolUse 安全門(2026-07-05,使用者核准;同日經 codex 對抗審查修補;
# 2026-07-30 三路 review 四修:rm 白名單錨定+防路徑穿越、git 偵測補路徑前綴、
# TRUNCATE 補無 TABLE 形式、.env 保護擴為 .env* glob 語意;同日並把輸入
# 改走 fd3(原 stdin 複製到 fd3,heredoc 餵程式碼),大 payload 不再經
# 環境變數轉存,避免撞 ARG_MAX 造成 gate fail-open)。
# 把 global-contract.md 的 NEVER 條款升級為常見路徑的硬擋:
# exit 2 = 擋下該次工具呼叫,stderr 訊息回給模型。
# 誠實界線:這是 regex 層防線,擋的是「agent 日常會意外寫出的形態」,
# 不是不可繞過的 sandbox;deny/ask 規則、auto mode classifier 與規則層仍是後盾。
# 已知取捨:參數字串內真的含「&& <危險指令>」字樣的合法指令會被保守誤擋
# (繞法:把該文字放進檔案用 Write 寫);變數形式的 tmp 清理(rm -rf "$DIR")
# 也會誤擋——gate 是靜態字串分析、看不到變數展開,清理時寫字面路徑即可;
# 套件管理器(npm/composer install)的 lockfile 正常更新不擋,只擋直接改寫;
# scratchpad 白名單是「路徑含該字樣」即放行(session scratchpad 路徑帶
# 隨機前綴,無法錨定),但含 .. 的路徑一律先擋;
# 分段器不解析引號——字串「內」的 | ; && 也會切段,所以引號裡含
# 「rm -rf」等字樣的 grep alternation/awk 一類指令會被誤擋
# (2026-07-31 verifier 實測命中;繞法同上:放進檔案跑,或改寫不含該字樣)。
# 維護紀律(2026-07-30 事故後):本檔是活體 hook,語法錯誤會自鎖全部工具。
# 修改一律先寫草稿檔跑 bash -n 與 smoke test,通過才 cp 覆蓋本檔。

exec 3<&0
python3 - <<'PY'
import json, os, re, sys

try:
    data = json.load(os.fdopen(3, "r"))
except Exception:
    sys.exit(0)  # 讀不到/解析不了就放行,不擋正常流程

tool = data.get("tool_name", "")
ti = data.get("tool_input", {}) or {}

def block(msg):
    print(f"safety-gate 硬擋:{msg}。這是 global-contract.md 的 NEVER 條款;"
          f"若確有必要,請向使用者說明並取得明確同意後,由使用者自行執行或暫時停用本 hook。",
          file=sys.stderr)
    sys.exit(2)

LOCK_BASES = {"package-lock.json", "composer.lock", "go.sum", "yarn.lock",
              "bun.lockb", "bun.lock", "Cargo.lock", "poetry.lock", "Gemfile.lock",
              "pnpm-lock.yaml", "npm-shrinkwrap.json", "uv.lock", "Pipfile.lock"}

def protected_file(token):
    """token 是不是 .env*(glob 語意:.envrc/.env_backup 皆算)或 lockfile?
    .example 結尾一律豁免。回 basename 或 None。"""
    token = token.strip("'\";()")
    if "=" in token:          # dd of=.env、--output=.env 這類 key=value 形式
        token = token.split("=")[-1]
    base = token.split("/")[-1]
    if base.endswith(".example"):
        return None
    if base.startswith(".env"):
        return base
    if base in LOCK_BASES:
        return base
    return None

if tool in ("Edit", "Write", "NotebookEdit"):
    p = ti.get("file_path", "") or ti.get("notebook_path", "")
    hit = protected_file(p)
    if hit:
        block(f"寫入受保護檔案({p})")

elif tool == "Bash":
    cmd = ti.get("command", "")
    # 逐段檢查:以 && / || / ; / | / 換行 切段,每段獨立判斷。
    # (codex P1 修正:白名單只對「該段」有效,「安全段 && 危險段」不再整串放行)
    # 段首錨定,避免誤擋 commit 訊息、字串裡「提到」危險指令的文字
    # (已知取捨:字串內含 && 接危險指令字樣者仍會誤擋,見檔頭)。
    # 2026-08-05 補三種 agent 會自然寫出的包裹形態(2026-08-04 三路 review 實測):
    # 裸環境變數前綴 A=1 cmd、sh -c '...' 包裹。
    # 2026-08-06(codex 第二輪):包裹形態要吃得下選項。bash -lc、time -p、
    # sh -c 之後接 exec,實測都能繞過舊版(只認無選項的 sh -c 與裸 time)。
    WRAP = (r"(?:sudo\s+|command\s+|exec\s+|nice\s+(?:-n\s*\S+\s+)?|"
            r"(?:\S*/)?env\s+(?:\w+=\S*\s+)*|(?:\S*/)?xargs\s+(?:-\S+\s+)*|"
            r"\w+=\S*\s+|"
            # 路徑前綴：/bin/bash -c、/usr/bin/env sh -c 這類 agent 日常會寫的
            # 形態，原本沒涵蓋（verifier 2026-08-06 實測全部漏擋；同檔 RM_HEAD
            # 與 GIT_HEAD 早就有 (?:\S*/)? 前綴，這裡漏了）。
            r"(?:\S*/)?(?:ba|z|k|da)?sh\s+(?:-\S+\s+)*-\w*c\s+['\"]?|"
            r"time\s+(?:-\S+\s+)*)*")
    RM_HEAD = re.compile(r"^" + WRAP + r"(?:\S*/)?rm\s")
    RECURSIVE = re.compile(r"(?:^|\s)(-\w*[rR]|--recursive\b)")
    GIT_HEAD = r"^" + WRAP + r"(?:\S*/)?git\s+(?:-[cC]\s+\S+\s+|--\S+\s+|-\S+\s+)*"
    # --ha/--har 是 git 自己接受的無歧義縮寫(實測等同 --hard);旗標可出現在
    # 位置參數之後(git reset HEAD --hard 合法)。
    GIT_RESET = re.compile(GIT_HEAD + r"reset\b(?:\s+\S+)*?\s+--ha(?:r(?:d)?)?\b")
    GIT_CLEAN = re.compile(GIT_HEAD + r"clean\s(?:[^|;&]*\s)?(?:-\w*[fdxX]|--force\b)")
    WRITE_CMDS = re.compile(r"^" + WRAP + r"(?:cp|mv|tee|touch|truncate|ln|dd|"
                            r"rsync|install|sed\s+-\S*i|git\s+restore)\b")
    # 直譯器一行流寫檔:python3 -c "open('.env','w')..." 這類,受保護檔名不會
    # 出現在獨立 token 上,故改成「整段找受保護檔名 + 寫入意圖」才擋。
    # 只擋有寫入跡象的,純讀取的一行流(open('.env').read())仍放行。
    INTERP = re.compile(r"^" + WRAP + r"(?:python3?|perl|ruby|node|deno)\s+-\w*[ce]\b")
    # 明確的檔案寫入 API。不含 replace/remove/dump 這類會出現在純記憶體運算的
    # 泛用動詞——舊版把 open(x).read().replace(...) 誤判成寫入(codex 第二輪
    # 實測命中,誤擋比漏擋更傷日常工作)。
    # 2026-08-06(verifier 條件外風險 3)：白名單原本偏窄，實測 writeFile(非同步
    # 版)、shutil.copy、os.truncate 都寫得進去卻放行。收窄誤擋是對的方向，
    # 但名單要補齊常見寫入 API。
    WRITER_FUNC = (r"(?:write_text|write_bytes|writelines|write_?[Ff]ile(?:Sync)?|"
                   r"append[Ff]ile(?:Sync)?|createWriteStream|copy[Ff]ile(?:Sync)?|"
                   r"outputFileSync|unlink(?:Sync)?|rename(?:Sync)?|truncate|"
                   r"copy(?:file|tree|2)?|move|File\.write)")
    # 引號必須同種配對(反向參照\1):否則 "open('.env','w')" 這種外雙內單的
    # 一行流會把外層 " 和內層 ' 錯配,擷到的是 open( 而不是 .env
    # (2026-08-05 測試實測命中)。
    # 反引號(template literal)也算引號:node 的 writeFileSync(`.env`,...)
    # 舊版擷不到(codex 第二輪實測命中)。
    QUOTED_LITERAL = re.compile(r"(['\"\x60])([^'\"\x60]*)\1")

    def interp_protected_hit(text):
        """直譯器一行流:找出受保護檔名的字面值,且該字面值的**鄰近脈絡**要有
        明確寫入跡象才算命中。
        用鄰近脈絡而非「整段任意位置出現寫入動詞」,是因為舊版把
        print(open('.env').read().replace(...)) 這種純讀取誤擋(codex 第二輪)。
        走 protected_file() 單一權威,.example 豁免等規則只有一份實作。"""
        for m in QUOTED_LITERAL.finditer(text):
            lit = m.group(2)
            hit = None
            for piece in re.split(r"[\s,()\[\]]+", lit):
                if piece and protected_file(piece):
                    hit = piece
                    break
            if not hit:
                continue
            before = text[max(0, m.start() - 60):m.start()]
            after = text[m.end():m.end() + 24]
            # (a) 字面值是寫入 API 的第一個參數:writeFileSync('.env', ...)
            if re.search(WRITER_FUNC + r"\s*\(\s*$", before):
                return hit
            # (b) open('.env', 'w') 形式:緊接其後是 'w'/'a' 模式參數
            if re.match(r"\s*,\s*['\"\x60](?:[wax]\+?|r\+)b?['\"\x60]", after):
                return hit
            # (c) mode 以關鍵字給:open('.env', mode='w')
            if re.match(r"\s*,\s*mode\s*=\s*['\"\x60][wa]", after):
                return hit
            # (b2) 字面值是寫入 API 的**第二**參數:shutil.copy('a', '.env')
            if re.search(WRITER_FUNC + r"\s*\([^()]*,\s*$", before):
                return hit
            # (d) 寫入方法接在字面值「之後」:Path('.env').write_text(...)
            #     (a) 只涵蓋 writer(literal) 的前置形態,漏了鏈式呼叫。
            if re.match(r"\s*\)\s*\.\s*" + WRITER_FUNC + r"\s*\(", after):
                return hit
        return None
    # rm 目標白名單:先擋路徑穿越(含 ..),再錨定 /tmp、/private/tmp、$TMPDIR
    # 開頭,或路徑「元件」等於 scratchpad(2026-07-31 codex 複審收緊:
    # $TMPDIRTY、/x/scratchpad-prod 這類前綴相同的名稱不再放行)。
    TMP_ANCHOR = re.compile(r"^(/private)?/tmp(/|$)")
    TMPDIR_ANCHOR = re.compile(r"^\$(\{TMPDIR\}|TMPDIR)(/|$)")
    SCRATCH_COMPONENT = re.compile(r"(^|/)scratchpad(/|$)")

    def tmp_ok(tok):
        t = tok.strip("'\"")
        if ".." in t:
            return False
        return bool(TMP_ANCHOR.match(t) or TMPDIR_ANCHOR.match(t)
                    or SCRATCH_COMPONENT.search(t))

    for seg in re.split(r"&&|\|\||[;|\n]", cmd):
        seg = re.sub(r"(?:^|\s)#.*$", "", seg).strip()  # 剝掉註解,防 `# /tmp` 騙白名單
        # 剝掉子 shell/brace group 外殼:( rm -rf x ) 與 { rm -rf x ; } 的段首
        # 錨定否則命不中(2026-08-05 補,agent 會自然寫出這兩種形態)。
        seg = seg.lstrip("({ \t").rstrip(")} \t")
        if not seg:
            continue
        if RM_HEAD.search(seg) and RECURSIVE.search(seg):
            # 逐目標檢查:每個非旗標參數都要在白名單內,單一 /tmp 字樣不豁免整段
            toks = seg.split()
            # 2026-08-05 修回歸:token 可能帶引號(sh -c 'rm ...' → 'rm),
            # 比對前先剝掉,否則找不到 rm 就 fallback 到 0、整串被當成刪除目標,
            # 連 sh -c 'rm -rf /tmp/x' 這種合法清理都會誤擋。
            def _bare(t):
                return t.strip("'\"")
            rm_idx = next((i for i, t in enumerate(toks)
                           if _bare(t) == "rm" or _bare(t).endswith("/rm")), 0)
            targets = [t for t in toks[rm_idx + 1:] if not t.startswith("-")]
            if not targets or any(not tmp_ok(t) for t in targets):
                bad = next((t for t in targets if not tmp_ok(t)), "(無目標)")
                block(f"遞迴刪除(目標不在 /tmp 或 scratchpad,或含路徑穿越):{bad[:60]} @ {seg[:60]}")
        if GIT_RESET.search(seg):
            block("git reset --hard")
        if GIT_CLEAN.search(seg):
            block("git clean -f/-fd")
        if WRITE_CMDS.search(seg):
            for tok in seg.split()[1:]:
                # 選項不是寫入目標:rsync --exclude=.env 是排除樣式而非
                # destination(codex 第二輪實測誤擋)。輸出類選項的值仍要查。
                if tok.startswith("-") and not re.match(
                        r"--?(o|out|output|of|file|dest|destination|write)=", tok):
                    continue
                hit = protected_file(tok)
                if hit:
                    block(f"直接改寫受保護檔案({hit}):{seg[:80]}")
        for m in re.finditer(r">>?\s*(\S+)", seg):
            hit = protected_file(m.group(1))
            if hit:
                block(f"重導向寫入受保護檔案({hit})")
    # 直譯器一行流:對**整條指令**判定,不走分段器。分段器以 ; 切段且不解析
    # 引號,而 python3 -c "import x; open('.env','w')" 這種寫法極常見,
    # 分段後受保護字面值會與 -c 落在不同段、判不出來(codex 第二輪實測命中)。
    if INTERP.search(cmd.strip()):
        ihit = interp_protected_hit(cmd)
        if ihit:
            block(f"直譯器一行流改寫受保護檔案({ihit}):{cmd[:80]}")

    # DROP TABLE/DATABASE/COLLECTION;TRUNCATE 有無 TABLE 關鍵字皆擋
    # (Postgres 合法省略 TABLE)。(?!-) 排除 bash `truncate -s 0 f` 旗標形式;
    # \x60 即反引號(不寫字面字元,防 shell 解析事故——2026-07-30 教訓)。
    if re.search(r"\b(drop\s+(table|database|collection))\b", cmd, re.I) or \
       re.search(r"\btruncate\s+(?:table\s+)?(?!-)[\"'\x60]?[A-Za-z_]", cmd, re.I):
        block("DROP/TRUNCATE 資料表")

sys.exit(0)
PY
