#!/bin/bash
# PreToolUse 安全門(2026-07-05;同日經 codex 對抗審查修補;
# 2026-07-30 三路 review 四修:rm 白名單錨定+防路徑穿越、git 偵測補路徑前綴、
# TRUNCATE 補無 TABLE 形式、.env 保護擴為 .env* glob 語意;同日並把輸入
# 改走 fd3(原 stdin 複製到 fd3,heredoc 餵程式碼),大 payload 不再經
# 環境變數轉存,避免撞 ARG_MAX 造成 gate fail-open)。
# 把 global-contract.md 的 NEVER 條款升級為常見路徑的硬擋:
# exit 2 = 擋下該次工具呼叫,stderr 訊息回給模型。
# 誠實界線:這是 regex 層防線,擋的是「agent 日常會意外寫出的形態」,
# 不是不可繞過的 sandbox;deny 規則、auto mode classifier 與規則層仍是後盾
# (ask 規則的限制見 security.md §5)。
# 已知取捨:參數字串內真的含「&& <危險指令>」字樣的合法指令會被保守誤擋
# (繞法:把該文字放進檔案用 Write 寫);變數形式的 tmp 清理(rm -rf "$DIR")
# 也會誤擋——gate 是靜態字串分析、看不到變數展開,清理時寫字面路徑即可;
# 套件管理器(npm/composer install)的 lockfile 正常更新不擋,只擋直接改寫;
# scratchpad 白名單是「路徑含該字樣」即放行(session scratchpad 路徑帶
# 隨機前綴,無法錨定),但含 .. 的路徑一律先擋;
# 分段器不解析引號——字串「內」的 | ; && 也會切段,所以引號裡含
# 「rm -rf」等字樣的 grep alternation/awk 一類指令會被誤擋
# (2026-07-31 verifier 實測命中;繞法同上:放進檔案跑,或改寫不含該字樣)。
# Bash 判定採疊加方式：
# 既有判定原樣保留,新檢查只做疊加——既有的分段方式照跑一遍,新的分段方式再跑一遍,
# 任一命中就擋。以後改本檔也照這個原則:要放寬既有判定,先證明它不讓任何原本擋得到的
# 破壞性寫法漏掉。
# 分段與判定的三項取捨：
# 遞迴刪除的目標清單不再把單獨一個 & 當目標(rm -rf /tmp/x & 放行,& 之後由新分段檢查);
# 以 - 開頭的路徑前綴不算段首(-x/env 要有名為 -x 的目錄才會執行);
# 「名稱=值/xargs」這類指派形狀的 token 不算段首(bash 把它讀成指派)。
# (1) 包裝寫法:sudo 帶旗標(含 --、合併短旗標、值黏在旗標上、長選項)、nohup、
#     timeout/gtimeout N,以及帶絕對路徑的寫入指令(/bin/cp)。路徑前綴不得以 - 或
#     「名稱=」開頭(那是旗標與指派),旗標分支彼此互斥——改動前的寫法讓同一個 token
#     可被讀成「旗標」或「新段首」,regex 回溯呈指數成長(124 字元就跑超過 6 秒)。
# (2) 分析上限 6 秒:Bash 指令的分析逾時即擋(fail-closed),不靠 hook 逾時的未知行為;
#     每條離開路徑都先取消計時(否則收尾途中響鈴會把放行改成擋,或以 142 結束)。
# (3) find 刪除:起點全在 /tmp 或 scratchpad 放行;-exec/-ok 的 rm 帶遞迴旗標一律比照
#     rm -rf;-delete 與非遞迴 rm 只有在它**之前**已出現篩選條件(-name/-path/-regex/
#     -empty/時間/大小,全匹配樣式如 '*' 不算)且運算式沒有 -o、否定、逗號時放行。
#     所以 find . -name '*.pyc' -delete 放行,find DIR -delete -name x 會擋。
#     find 檢查只在新的分段方式上做(\; 與 ';' 不切段)。起點在 /tmp 時 -exec 的 rm 目標
#     若寫死成 /tmp 以外的路徑仍擋;-exec 包裝與 sh -c 內層沿用 RM_HEAD；-H/-L 不享起點豁免。近似全匹配的條件
#     (-regex '.+' 以外的變形、-size -100G)算篩選條件,列不完。
#     find . -name __pycache__ -exec rm -rf {} + 這類日常清理會擋(與 rm -rf 同一條硬規則)。
# (4) 新的分段方式:引號外的單個 & 也切(原本 & 之後整段沒檢查);>&、&>、<& 是重導向,
#     \;、';'、>| 不切。heredoc 內文的撇號會干擾引號判斷;# 註解裡的「& rm -rf」會誤擋。
# (5) 沿用的已知誤擋:檔名以寫入指令名開頭的腳本(cp-assets.sh .env、install.sh .env)
#     仍會被當成寫入指令——11-17 試過收緊邊界,結果 tee<<<、tee>/dev/null 這類真寫入漏掉。
# 加引號的指令名、反斜線前綴、eval、env -i 屬刻意規避,不補(見 tests 的 KNOWN_GAP)。
# 2026-12-07 疊加(實測 `RM -rf ~` 原本放行):macOS 預設檔案系統不分大小寫,指令名
# (rm、git、find、寫入指令、直譯器、sudo 等包裝詞、sh -c)另跑一遍不分大小寫的比對(*_CI),
# 既有檢查原文不動、先跑;參數(--hard、-f、分支名、檔名)仍分大小寫。git 子命令不折:
# 實測 `git RESET --hard` 被 git 拒絕(不能作為內建指令處理)。檔名大小寫(cp x .ENV)不在本次範圍。
# 維護紀律:本檔是活體 hook,語法錯誤會影響所有掛載的工具。
# 修改一律先寫草稿檔跑 bash -n 與 smoke test,通過才 cp 覆蓋本檔。

exec 3<&0
python3 - <<'PY'
import json, os, re, shlex, signal, sys

try:
    data = json.load(os.fdopen(3, "r"))
except Exception:
    sys.exit(0)  # 讀不到/解析不了就放行,不擋正常流程

tool = data.get("tool_name", "")
ti = data.get("tool_input", {}) or {}

def block(msg):
    signal.alarm(0)
    print(f"safety-gate 硬擋:{msg}。這是 global-contract.md 的 NEVER 條款;"
          f"若確有必要,請向使用者說明並取得明確同意後,由使用者自行執行或暫時停用本 hook。",
          file=sys.stderr)
    sys.exit(2)

LOCK_BASES = {"package-lock.json", "composer.lock", "go.sum", "yarn.lock",
              "bun.lockb", "bun.lock", "Cargo.lock", "poetry.lock", "Gemfile.lock",
              "pnpm-lock.yaml", "npm-shrinkwrap.json", "uv.lock", "Pipfile.lock",
              # 2026-10-20 補（codex 全面 review：硬規則泛稱 lockfile，清單只認 13 個）
              "Package.resolved", "packages.lock.json", "flake.lock", "gradle.lockfile",
              "pubspec.lock", "Podfile.lock", "mix.lock", "deno.lock", "pdm.lock",
              "conda-lock.yml", "Manifest.toml", "Cartfile.resolved", "shard.lock",
              "rebar.lock", "renv.lock", "packages-lock.json", ".terraform.lock.hcl",
              "Gopkg.lock", "paket.lock", "pixi.lock", "MODULE.bazel.lock"}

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

    def _too_slow(*_):
        block("指令分析逾時(超過 6 秒,結構過於複雜無法判定;把指令拆短,或寫進腳本檔再執行)")
    signal.signal(signal.SIGALRM, _too_slow)
    signal.alarm(6)
    # 逐段檢查:以 && / || / ; / | / 換行 切段,每段獨立判斷。
    # (codex P1 修正:白名單只對「該段」有效,「安全段 && 危險段」不再整串放行)
    # 段首錨定,避免誤擋 commit 訊息、字串裡「提到」危險指令的文字
    # (已知取捨:字串內含 && 接危險指令字樣者仍會誤擋,見檔頭)。
    # 2026-08-05 補三種 agent 會自然寫出的包裹形態(2026-08-04 三路 review 實測):
    # 裸環境變數前綴 A=1 cmd、sh -c '...' 包裹。
    # 2026-08-06(codex 第二輪):包裹形態要吃得下選項。bash -lc、time -p、
    # sh -c 之後接 exec,實測都能繞過舊版(只認無選項的 sh -c 與裸 time)。
    # 2026-11-17:PFX 是指令名前的路徑前綴。不得以 - 或「名稱=」開頭,所以旗標(-a/xargs)
    # 與指派(A=/env)不會同時被讀成新的段首——這是防 regex 回溯的關鍵,不要改回 (?:\S*/)?。
    # 其餘照舊(引號開頭的 "/usr/bin"/env、含 = 的 ./a=b/env 都算)。sudo/timeout/git 的
    # 旗標分支用負向前瞻互斥,理由相同。
    PFX = r"(?:(?!-|\w+=)\S*/)?"
    SUDO_LONG_ARG = (r"(?:user|group|host|prompt|chdir|chroot|role|type|close-from|"
                     r"command-timeout|other-user)")
    SUDO_NV = r"[a-fi-oqsv-zABE-QSV-Z]"   # 不帶值的短旗標字母(其餘 ugCDhprRtTU 帶值)
    WRAP = (r"(?:" + PFX + r"sudo\s+(?:--\s+|"
            r"-" + SUDO_NV + r"*[ugCDhprRtTU]\s+\S+\s+|"       # 帶值短旗標,值在下一個 token(-nu root)
            r"-" + SUDO_NV + r"*[ugCDhprRtTU]\S+\s+|"            # 值黏在旗標上(-uroot)
            r"-" + SUDO_NV + r"+\s+|"                             # 不帶值短旗標
            r"--" + SUDO_LONG_ARG + r"\s+\S+\s+|"                # --user root
            r"--(?!" + SUDO_LONG_ARG + r"\s)\w\S*\s+)*|"            # --user=root、--preserve-env=A,B
            r"command\s+|exec\s+|" + PFX + r"nohup\s+|nice\s+(?:-n\s*\S+\s+)?|"
            # timeout [選項] 時長:旗標分支照抄 verify-gate.sh 的 TEST_RE(帶值與不帶值互斥)
            + PFX + r"g?timeout\s+(?:(?:-[ks]|--k[\w-]*|--s[\w-]*)\s+\S+\s+|"
            r"-(?![ks]\s|-k[\w-]*\s|-s[\w-]*\s)\S+\s+)*"
            r"(?:\d+(?:\.\d*)?|\.\d+)[smhd]?\s+|"
            + PFX + r"env\s+|" + PFX + r"xargs\s+(?:-\S+\s+)*|"
            r"\w+=\S*\s+|"
            # 路徑前綴：/bin/bash -c、/usr/bin/env sh -c 這類 agent 日常會寫的
            # 形態，原本沒涵蓋（verifier 2026-08-06 實測全部漏擋；同檔 RM_HEAD
            # 與 GIT_HEAD 早就有 (?:\S*/)? 前綴，這裡漏了）。
            + PFX + r"(?:ba|z|k|da)?sh\s+(?:-\S+\s+)*-\w*c\s+['\"]?|"
            r"time\s+(?:-\S+\s+)*)*")
    # 2026-11-18：舊包裝語言完整保留；新語言在整個迴圈外取聯集，不能把兩套
    # 分支混進同一個 *（否則同一串旗標可能有指數多種切法）。
    WRAP_OLD = WRAP
    SUDO_NV_NEW = r"[bdefi-oqsv-zABE-QSV-Z]"  # -a/-c 也帶值
    SUDO_LONG_NV = (r"(?:background|bell|edit|help|login|non-interactive|preserve-env|"
                    r"remove-timestamp|reset-timestamp|set-home|shell|stdin|"
                    r"validate|version|list)")
    WRAP_MORE = (r"(?:" + PFX + r"sudo\s+(?:--\s+|"
                 r"-" + SUDO_NV_NEW + r"*[acugCDhprRtTU]\s+\S+\s+|"
                 r"-" + SUDO_NV_NEW + r"*[acugCDhprRtTU]\S+\s+|"
                 r"-" + SUDO_NV_NEW + r"+\s+|"
                 # 不帶 = 的未知長選項（含 getopt_long 縮寫）保守吃一個值；
                 # 已知無值、帶 =、其餘帶值三支互斥，也涵蓋 login-class/auth-type。
                 r"--" + SUDO_LONG_NV + r"\s+|--[^\s=]+=\S*\s+|"
                 r"--(?!" + SUDO_LONG_NV + r"\s)[^\s=]+\s+\S+\s+)*|"
                 r"command\s+|exec\s+|" + PFX + r"nohup\s+(?:--\s+)?|"
                 r"nice\s+(?:-n\s*\S+\s+|-\d+\s+)?|"
                 + PFX + r"g?timeout\s+(?:(?:-[ks]|--k[\w-]*|--s[\w-]*)\s+\S+\s+|"
                 r"-(?![ks]\s|-k[\w-]*\s|-s[\w-]*\s)\S+\s+)*"
                 r"(?:(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|(?i:inf(?:inity)?))[smhd]?\s+|"
                 + PFX + r"env\s+|" + PFX + r"xargs\s+(?:-\S+\s+)*|"
                 + PFX + r"stdbuf\s+(?:-\S+\s+)*|" + PFX + r"doas\s+|"
                 r"\w+=\S*\s+|"
                 + PFX + r"(?:ba|z|k|da)?sh\s+(?:-\S+\s+)*-\w*c\s+['\"]?|"
                 r"time\s+(?:-\S+\s+)*)*")
    WRAP = r"(?:" + WRAP_OLD + r"|" + WRAP_MORE + r")"
    RM_HEAD = re.compile(r"^" + WRAP + r"(?:\S*/)?rm\s")
    RECURSIVE = re.compile(r"(?:^|\s)(-\w*[rR]|--recursive\b)")
    # 2026-11-17:旗標迴圈改成每個 token 只有一種讀法(原本 --x 同時符合後兩支、-c 同時
    # 符合第一與第三支,重複旗標時回溯呈指數成長)。語言不變:一串 token,每個要嘛以 - 開頭,
    # 要嘛緊跟在 -c/-C 之後——所以 -c/-C 後面「不是旗標的那一個 token」(含單獨的 -)可有可無。
    # 不要在這裡用「值長得像 reset/clean」之類的判斷(11-17 第三輪驗收:git -C reset-api
    # reset --hard、git -c clean.requireForce=false clean -fd 因此漏掉)。
    GIT_HEAD = (r"^" + WRAP + r"(?:\S*/)?git\s+"
                r"(?:-[cC]\s+(?:(?!-\S)\S+\s+)?|-(?![cC]\s)\S+\s+)*")
    # 舊迴圈另跑，確保 --git-dir reset --hard 這類原本會擋的無效指令也不放寬。
    # 新迴圈只加明列的分離值長選項，並從一般旗標分支排除它們；每個 token 一種讀法。
    # git.c：exec-path 無 = 時直接印路徑離開；list-cmds 只收 =，兩者不吃下一個值。
    GIT_LONG_ARG = r"(?:git-dir|work-tree|namespace|super-prefix|config-env|shallow-file|attr-source)"
    GIT_HEAD_MORE = (r"^" + WRAP + r"(?:\S*/)?git\s+"
                     r"(?:-[cC]\s+(?:(?!-\S)\S+\s+)?|"
                     r"--" + GIT_LONG_ARG + r"\s+\S+\s+|"
                     r"-(?![cC]\s|-" + GIT_LONG_ARG + r"\s)\S+\s+)*")
    GIT_HEAD = r"(?:" + GIT_HEAD + r"|" + GIT_HEAD_MORE + r")"
    # --ha/--har 是 git 自己接受的無歧義縮寫(實測等同 --hard);旗標可出現在
    # 位置參數之後(git reset HEAD --hard 合法)。
    GIT_RESET = re.compile(GIT_HEAD + r"reset\b(?:\s+\S+)*?\s+--ha(?:r(?:d)?)?\b")
    GIT_CLEAN = re.compile(GIT_HEAD + r"clean\s(?:[^|;&]*\s)?(?:-\w*[fdxX]|--force\b)")
    WRITE_CMDS = re.compile(r"^" + WRAP + r"(?:cp|mv|tee|touch|truncate|ln|dd|"
                            r"rsync|install|sed\s+-\S*i|git\s+restore)\b")
    # 2026-11-17 疊加:帶絕對路徑(或 ~、$VAR、引號開頭)的寫入指令,/bin/cp x .env。
    # 相對路徑(./install)不算,那多半是專案自己的腳本。
    WRITE_ABS = re.compile(r"^" + WRAP + r"[/~$'\"]\S*/(?:cp|mv|tee|touch|truncate|ln|dd|"
                           r"rsync|install)\b")
    WRITE_KEY = re.compile(r"cp|mv|tee|touch|truncate|ln|dd|rsync|install|sed|restore")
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

    SEG_KEY = re.compile(r"rm|git|find|>|cp|mv|tee|touch|truncate|ln|dd|rsync|install|sed|"
                         r"-exec|-ok|-delete")

    # 2026-12-07 疊加(實測 `RM -rf ~` 原本放行):macOS 預設檔案系統不分大小寫,
    # /bin/RM、GIT、Sudo 都會執行到真的指令。上面各 regex 原文不動;*_CI 版本**只把指令名**
    # 換成 (?i:名稱),參數(--hard、-f、--force、分支名、sed -i 的 i)仍分大小寫。
    # 只有 WRAP_CI、GIT_HEAD_CI 由 _ci() 從原文衍生:每個替換都斷言名稱有命中,原文**刪掉或改掉**
    # 某個名稱而這裡沒跟上會在載入時就失敗(fail-open 前提下 crash 等於放行,tests 會變紅);
    # 但原文**新增**名稱(例如 WRAP 加新包裝詞)不會失敗,也不會自動有大寫版,要一併加進 _WRAP_NAMES。
    # RM_HEAD_CI、WRITE_CMDS_CI、WRITE_ABS_CI、INTERP_CI、FIND_HEAD_CI、FIND_SHELL_HEAD_CI,
    # 以及 GIT_RESET_CI／GIT_CLEAN_CI 的 reset/clean 後半、find_delete_reason 裡的 ci 分支,
    # 是手抄的對應版本,載入時**不檢查**:改原文(例如 WRITE_CMDS 加 chmod)時要一併改這裡,
    # 並補一條大寫版測試,否則大寫寫法會漏擋且不會有測試變紅。SEG_KEY_CI、WRITE_KEY_CI 由
    # .pattern 加 re.I 產生,自動跟著原文。
    # *_CI 只在「既有檢查沒擋」之後另跑一遍(見逐段迴圈尾端),所以只會多擋、不會少擋。
    # 只換「名稱緊接 \s」的位置(免得動到長選項詞表 preserve-env 等),而且 (?i:…) 只包名稱、
    # 不包 \s——包進去的話後面的 + 會變成重複整個名稱,(nohup\s)+ 套在 * 裡回溯呈指數成長。
    # 先把每個名稱換成佔位字元再一次還原,免得 time 命中已換好的 (?i:g?timeout)。
    def _ci(src, names):
        slots = []
        for n, old in enumerate(names):
            if old + "\\s" not in src:
                raise ValueError("ci-name not found: " + old)
            slot = chr(0xE010 + n)
            src = src.replace(old + "\\s", slot + "\\s")
            slots.append((slot, "(?i:" + old + ")"))
        for slot, new in slots:
            src = src.replace(slot, new)
        return src
    _WRAP_NAMES = ("g?timeout", "sudo", "command", "exec", "nohup", "nice", "env",
                   "xargs", "stdbuf", "doas", "(?:ba|z|k|da)?sh", "time")
    WRAP_CI = _ci(WRAP, _WRAP_NAMES)
    _ci_src = lambda s: s.replace(WRAP, WRAP_CI) if WRAP in s else s
    RM_HEAD_CI = re.compile(r"^" + WRAP_CI + r"(?:\S*/)?(?i:rm)\s")
    GIT_HEAD_CI = _ci(_ci_src(GIT_HEAD), ["git"])
    GIT_RESET_CI = re.compile(GIT_HEAD_CI + r"reset\b(?:\s+\S+)*?\s+--ha(?:r(?:d)?)?\b")
    GIT_CLEAN_CI = re.compile(GIT_HEAD_CI + r"clean\s(?:[^|;&]*\s)?(?:-\w*[fdxX]|--force\b)")
    WRITE_CMDS_CI = re.compile(r"^" + WRAP_CI + r"(?:(?i:cp|mv|tee|touch|truncate|ln|dd|"
                               r"rsync|install)|(?i:sed)\s+-\S*i|(?i:git)\s+restore)\b")
    WRITE_ABS_CI = re.compile(r"^" + WRAP_CI + r"[/~$'\"]\S*/(?i:cp|mv|tee|touch|truncate|ln|dd|"
                              r"rsync|install)\b")
    INTERP_CI = re.compile(r"^" + WRAP_CI + r"(?i:python3?|perl|ruby|node|deno)\s+-\w*[ce]\b")
    FIND_HEAD_CI = re.compile(r"^" + WRAP_CI + PFX + r"(?i:g?find)(?=\s|$)")
    FIND_SHELL_HEAD_CI = re.compile(r"^" + WRAP_CI + PFX + r"(?i:(?:ba|z|k|da)?sh)\s*$")
    SEG_KEY_CI = re.compile(SEG_KEY.pattern, re.I)
    WRITE_KEY_CI = re.compile(WRITE_KEY.pattern, re.I)

    def _ci_needed(s):
        # 純 ASCII 小寫字串上 (?i:名稱) 與原文等價,不必另跑(省時間,6 秒上限);
        # 非 ASCII 一律跑(re.I 會把 ſ、K(Kelvin) 折成 s、k)。
        return s != s.lower() or not s.isascii()
    FIND_HEAD = re.compile(r"^" + WRAP + PFX + r"g?find(?=\s|$)")
    FIND_CONT = re.compile(r"^['\"]?\s*-(?:exec(?:dir)?|ok(?:dir)?|delete)(?=\s|$)")
    FIND_FILTER_ARG = {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename",
                       "-regex", "-iregex", "-mtime", "-atime", "-ctime", "-mmin", "-amin",
                       "-cmin", "-size"}
    FIND_MATCH_ALL = {"", "*", ".*", "?*", "*?", "*.*", "**", "./*", "*/*", ".", ".*/.*", ".+", "^.*$",
                      "/*", "[a-z]*"}  # 保守視作無篩選；不推論任意 bracket pattern 的涵蓋範圍
    FIND_EXEC_WRAP = {"sudo", "nohup", "command", "exec", "env", "nice", "time", "timeout", "gtimeout"}
    FIND_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
    FIND_SHELL_HEAD = re.compile(r"^" + WRAP + PFX + r"(?:ba|z|k|da)?sh\s*$")

    def find_delete_reason(seg, continuation=False, ci=False, _locate=None):
        """find 的刪除動作要不要擋。回原因字串或 None。continuation=True 表示這段是被
        分段器從 find 運算式中間切下來的後半(起點與先前的篩選條件都看不到),從嚴判定。
        ci=True(2026-12-07 疊加)只在 ci=False 那一遍沒擋之後才呼叫:指令名(find、rm、
        包裝詞、shell)改成不分大小寫比對;find 的選項與運算式仍分大小寫。"""
        # 2026-12-08 疊加(實測 FIND ~ -delete -name find 原本放行):ci 時原定位法
        # (先分大小寫找 find token)會鎖到後面的參數(-name 的值),真正的 -delete 被跳過。
        # 原定位法照舊先跑(保留它原本擋得到的),沒擋再用「只看不分大小寫、取第一個」重跑一次。
        if ci and not continuation and _locate is None:
            return (find_delete_reason(seg, continuation, ci, "orig")
                    or find_delete_reason(seg, continuation, ci, "lower"))
        toks = [t.strip("'\"") for t in seg.split()]
        in_tmp = False
        start_reason = "起點不在 /tmp 或 scratchpad"
        if continuation:
            expr = toks
        else:
            if _locate == "lower":
                idx = next((i for i, t in enumerate(toks)
                            if t.split("/")[-1].lower() in ("find", "gfind")), None)
            else:
                idx = next((i for i, t in enumerate(toks)
                            if t.split("/")[-1] in ("find", "gfind")), None)
                if idx is None and ci:
                    idx = next((i for i, t in enumerate(toks)
                                if t.split("/")[-1].lower() in ("find", "gfind")), None)
            if idx is None:
                return None
            rest = toks[idx + 1:]
            starts = []
            follows_links = False
            i = 0
            while i < len(rest):
                t = rest[i]
                if t in ("-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"):
                    follows_links = follows_links or t in ("-H", "-L")
                    i += 1
                    continue
                if t == "-f" and i + 1 < len(rest):
                    starts.append(rest[i + 1])
                    i += 2
                    continue
                if t.startswith("-") or t.lstrip("\\") in ("(", ")", "!"):
                    break
                starts.append(t)
                i += 1
            expr = rest[i:]
            tmp_starts = bool(starts) and all(tmp_ok(s) for s in starts)
            in_tmp = not follows_links and tmp_starts
            if follows_links and tmp_starts:
                start_reason = "find 使用 -L/-H 跟隨符號連結,/tmp 或 scratchpad 起點豁免不適用"
        def reason(message):
            return message + "," + start_reason

        loose = continuation or any(t in ("-o", "-or", "-not") or t.lstrip("\\") in ("!", ",")
                                    for t in expr)
        # 原始詞表的動作序號包含參數內的同名 token，保留舊定位語意，一次建表。
        action_ordinals = {i: n for n, i in enumerate(
            i for i, t in enumerate(expr) if t in ("-exec", "-execdir", "-ok", "-okdir"))}
        words = None
        filtered = False
        j = 0
        while j < len(expr):
            t = expr[j]
            if t in FIND_FILTER_ARG or t.startswith("-newer"):
                arg = expr[j + 1] if j + 1 < len(expr) else ""
                if arg.replace("\\", "") not in FIND_MATCH_ALL:
                    filtered = True
                j += 2
                continue
            if t == "-empty":
                filtered = True
            elif t == "-delete":
                if not in_tmp and (loose or not filtered):
                    return reason("find -delete(之前沒有篩選條件,或運算式含 -o/否定)")
            elif t in ("-exec", "-execdir", "-ok", "-okdir"):
                k = j + 1
                args = []
                while k < len(expr) and expr[k] not in ("+", "\\;", ";", "\\", ""):
                    args.append(expr[k])
                    k += 1
                # 指令名:第一個 token;它若是包裝詞(sudo/timeout…)就往後找 rm 或 shell
                base = [x.split("/")[-1] for x in args]
                if ci:
                    base = [b.lower() for b in base]
                a = 0
                if base and base[0] in FIND_EXEC_WRAP:
                    a = next((i for i, b in enumerate(base) if b == "rm" or b in FIND_SHELLS), len(args))
                name = base[a] if a < len(args) else ""
                text = " ".join(args[a + 1:])
                is_rm = name == "rm"
                if name in FIND_SHELLS:
                    # -c 字串的第一個字是 rm 才算(字串中段的 ; && | 會被分段器切開、另行檢查)
                    m_sh = re.match(r"(?:-\S+\s+)*?-\w*c\s+(?:\S*/)?rm(?:\s+(.*))?$", text)
                    if not m_sh and ci:
                        m_sh = re.match(r"(?:-\S+\s+)*?-\w*c\s+(?:\S*/)?(?i:rm)(?:\s+(.*))?$", text)
                    is_rm = bool(m_sh)
                    text = (m_sh.group(1) or "") if m_sh else ""
                if is_rm:
                    hard = [x for x in text.split() if not x.startswith("-")
                            and x not in ("{}", "$0", "$1", "$@", "_") and not tmp_ok(x)]
                    if RECURSIVE.search(text) and (not in_tmp or hard):
                        return reason("find -exec rm 帶遞迴旗標(等同 rm -rf)")
                    if not in_tmp and (loose or not filtered):
                        return reason("find -exec rm(之前沒有篩選條件,或運算式含 -o/否定)")
                # 舊的詞表判定保留以免放寬；疊加共用 RM_HEAD，之後新增包裝不用
                # 再維護第二份詞表。shlex 只讀字串，絕不執行或展開 shell。
                candidates = [" ".join(args)]
                if words is None:
                    try:
                        words = shlex.split(seg)
                    except ValueError:
                        words = []  # 不成對引號仍走上面的舊判定與字串判定
                    # 每段只分詞一次；反向掃描同時記下各動作與最近結束符，
                    # 避免每個動作重掃整段或複製尚未處理的全部 token。
                    actions = []
                    end = len(words)
                    for n in range(len(words) - 1, -1, -1):
                        if words[n] in (";", "+"):
                            end = n
                        elif words[n] in ("-exec", "-execdir", "-ok", "-okdir"):
                            actions.append((n, end))
                    actions.reverse()
                # 用動作序號定位，避免同一段有多個 -exec 時拿錯內層字串。
                action_no = action_ordinals[j]
                if action_no < len(actions):
                    begin, end = actions[action_no]
                    tail = words[begin + 1:end]
                    candidates.append(" ".join(tail))
                    for n, w in enumerate(tail):
                        if (w.split("/")[-1].lower() if ci else w.split("/")[-1]) not in FIND_SHELLS:
                            continue
                        # shell 必須真的是包裝後的段首，echo sh -c 'rm ...' 只是列印。
                        if not (FIND_SHELL_HEAD_CI if ci else FIND_SHELL_HEAD).fullmatch(
                                " ".join(tail[:n + 1])):
                            continue
                        p = n + 1
                        while p < len(tail) and tail[p].startswith("-"):
                            flag = tail[p]
                            p += 1
                            if flag.startswith("--") or "c" not in flag[1:]:
                                continue
                            if p < len(tail) and tail[p] == "--":
                                p += 1
                            if p < len(tail):
                                candidates.append(tail[p])
                            break
                if continuation and "\\\n" in cmd:
                    # 新包裝辨識留給接行後的完整 find，才能看到 tmp 起點；上面的
                    # 舊判定已照跑，原本會擋的 continuation 不會因此放寬。
                    candidates = []
                for command in candidates:
                    rm = RM_HEAD.match(command)
                    if not rm and ci:
                        rm = RM_HEAD_CI.match(command)
                    if not rm:
                        continue
                    text = command[rm.end():]
                    hard = [x for x in text.split() if not x.startswith("-")
                            and x.strip("'\"") not in ("{}", "$0", "$1", "$@", "_") and not tmp_ok(x)]
                    if RECURSIVE.search(text) and (not in_tmp or hard):
                        return reason("find -exec 包裝 rm 帶遞迴旗標(等同 rm -rf)")
                    if not in_tmp and (loose or not filtered):
                        return reason("find -exec 包裝 rm(之前沒有篩選條件,或運算式含 -o/否定)")
                j = k
            j += 1
        return None

    # 分段做兩遍,任一遍的任一段命中就擋(2026-11-17):
    # 舊分段——&& / || / ; / | / 換行,與改動前逐字相同;既有檢查在這份上的判定因此不變。
    # 新分段——另外:(a) 獨立成 token 的 \;(前面是空白)與引號包住的 ';' ";" 是 find 的
    #   字面分號,不切;>| 是重導向,不切(先換成佔位字元再切、逐段還原;用 str.replace
    #   而不是 lookbehind regex,2MB 輸入才不會多花數秒)。(b) 引號外的單個 & 也切
    #   (不成對的引號不算引號)。
    # 新分段可能把真的分隔符藏掉(echo \>| 危險指令、'a ';'b' 的引號相接),所以它只能
    # 疊加、不能取代舊分段。find 檢查是新功能,只在新分段上做(舊分段會把 \; 切開)。
    SPLIT = r"&&|\|\||[;|\n]"
    segs_old = re.split(SPLIT, cmd)
    SEMI, BAR = "\ue000", "\ue001"
    cmd_n = cmd
    if SEMI not in cmd and BAR not in cmd:
        for _old, _new in ((" \\;", " " + SEMI), ("\t\\;", "\t" + SEMI), (" ';'", " " + SEMI),
                           (' ";"', " " + SEMI), (">|", ">" + BAR)):
            cmd_n = cmd_n.replace(_old, _new)
    AMP_ANY = re.compile(r"&(?<![<>&]&)(?![>&])")
    AMP = re.compile(r"'[^']*'|\"[^\"\\]*(?:\\.[^\"\\]*)*\"|\\.|&(?<![<>&]&)(?![>&])", re.S)
    if AMP_ANY.search(cmd_n):
        cmd_n = AMP.sub(lambda m: "\n" if m.group(0) == "&" else m.group(0), cmd_n)
    if cmd_n == cmd:
        segs_new = segs_old
        new_set = None            # 兩份相同:每一段都算新分段
    else:
        segs_new = [x.replace(SEMI, "\\;").replace(BAR, "|") for x in re.split(SPLIT, cmd_n)]
        new_set = set(segs_new)
        _old_set = set(segs_old)
        segs_new = [x for x in segs_new if x not in _old_set]
    segments = [(raw, new_set is None or raw in new_set)
                for raw in segs_old + (segs_new if new_set is not None else [])]
    # 新增的 quote tracker 把 ANSI-C 單引號內的反斜線跳脫視作一個單位。
    # 各引號分支以開頭字元區分，內文則排除反斜線，避免同一字元有兩種讀法。
    AMP_ANSI = re.compile(r"\$'[^'\\]*(?:\\.[^'\\]*)*'|(?<!\$)'[^']*'|"
                          r'"[^"\\]*(?:\\.[^"\\]*)*"|\\.|&(?<![<>&]&)(?![>&])', re.S)
    if "\\\n" in cmd or "$'" in cmd:
        # 保留上面每一段，另外分析接行後的版本；不會因引號判斷修正而撤掉舊阻擋。
        joined = cmd.replace("\\\n", "")
        for source in dict.fromkeys((cmd, joined)):
            extra = source
            if SEMI not in source and BAR not in source:
                for before, after in ((" \\;", " " + SEMI), ("\t\\;", "\t" + SEMI),
                                      (" ';'", " " + SEMI), (' ";"', " " + SEMI), (">|", ">" + BAR)):
                    extra = extra.replace(before, after)
            extra = AMP_ANSI.sub(lambda m: "\n" if m.group(0) == "&" else m.group(0), extra)
            segments.extend((x.replace(SEMI, "\\;").replace(BAR, "|"), True)
                            for x in re.split(SPLIT, extra))
    for _raw, in_new in segments:
        seg = re.sub(r"(?:^|\s)#.*$", "", _raw).strip()  # 剝掉註解,防 `# /tmp` 騙白名單
        # 剝掉子 shell/brace group 外殼:( rm -rf x ) 與 { rm -rf x ; } 的段首
        # 錨定否則命不中(2026-08-05 補,agent 會自然寫出這兩種形態)。
        seg = seg.lstrip("({ \t").rstrip(")} \t")
        if not seg:
            continue
        # 前置篩選(2026-11-17):下面每一項逐段檢查的 regex 都含這些字面值之一,
        # 不含的段不可能命中,直接略過(大型 heredoc 的每一行都是一段,省掉逐行跑全部 regex)。
        # 新增逐段檢查時,它的必要字面值要補進 SEG_KEY。各項檢查前的 "rm" in seg 這類
        # 子字串判斷是同一個道理的細分。
        _ci_seg = _ci_needed(seg)
        # 2026-12-07:大寫指令名(RM、GIT)不含原 SEG_KEY 的小寫字面值,要讓它進到下面的
        # 疊加檢查;原有各檢查本身都另有小寫字面值把關,多進來的段不會讓它們多命中。
        if not SEG_KEY.search(seg) and not (_ci_seg and SEG_KEY_CI.search(seg)):
            continue
        if "rm" in seg and RM_HEAD.search(seg) and RECURSIVE.search(seg):
            # 逐目標檢查:每個非旗標參數都要在白名單內,單一 /tmp 字樣不豁免整段
            toks = seg.split()
            # 2026-08-05 修回歸:token 可能帶引號(sh -c 'rm ...' → 'rm),
            # 比對前先剝掉,否則找不到 rm 就 fallback 到 0、整串被當成刪除目標,
            # 連 sh -c 'rm -rf /tmp/x' 這種合法清理都會誤擋。
            def _bare(t):
                return t.strip("'\"")
            rm_idx = next((i for i, t in enumerate(toks)
                           if _bare(t) == "rm" or _bare(t).endswith("/rm")), 0)
            # 單獨的 & 是背景符不是目標(檔頭 2026-11-18 放寬條)
            targets = [t for t in toks[rm_idx + 1:] if not t.startswith("-") and t != "&"]
            if not targets or any(not tmp_ok(t) for t in targets):
                bad = next((t for t in targets if not tmp_ok(t)), "(無目標)")
                block(f"遞迴刪除(目標不在 /tmp 或 scratchpad,或含路徑穿越):{bad[:60]} @ {seg[:60]}")
        _is_find = in_new and "find" in seg and bool(FIND_HEAD.search(seg))
        if _is_find or (in_new and FIND_CONT.search(seg)):
            _why = find_delete_reason(seg, continuation=not _is_find)
            if _why:
                block(f"{_why}:{seg[:80]}")
        if "git" in seg and GIT_RESET.search(seg):
            block("git reset --hard")
        if "git" in seg and GIT_CLEAN.search(seg):
            block("git clean -f/-fd")
        if WRITE_KEY.search(seg) and (WRITE_CMDS.search(seg) or WRITE_ABS.search(seg)):
            for tok in seg.split()[1:]:
                # 選項不是寫入目標:rsync --exclude=.env 是排除樣式而非
                # destination(codex 第二輪實測誤擋)。輸出類選項的值仍要查。
                if tok.startswith("-") and not re.match(
                        r"--?(o|out|output|of|file|dest|destination|write)=", tok):
                    continue
                hit = protected_file(tok)
                if hit:
                    block(f"直接改寫受保護檔案({hit}):{seg[:80]}")
        for m in (re.finditer(r">>?[&|]?\s*(\S+)", seg) if ">" in seg else ()):
            hit = protected_file(m.group(1))
            if hit:
                block(f"重導向寫入受保護檔案({hit})")
        # 2026-12-07 疊加:指令名不分大小寫的同一組檢查(上面全部沒擋才走到這裡)。
        # 判定邏輯與訊息逐字照抄上面各項,只把指令名的比對換成 *_CI。
        if _ci_seg:
            if RM_HEAD_CI.search(seg) and RECURSIVE.search(seg):
                toks = seg.split()
                rm_idx = next((i for i, t in enumerate(toks)
                               if t.strip("'\"").lower() == "rm"
                               or t.strip("'\"").lower().endswith("/rm")), 0)
                targets = [t for t in toks[rm_idx + 1:] if not t.startswith("-") and t != "&"]
                if not targets or any(not tmp_ok(t) for t in targets):
                    bad = next((t for t in targets if not tmp_ok(t)), "(無目標)")
                    block(f"遞迴刪除(目標不在 /tmp 或 scratchpad,或含路徑穿越):{bad[:60]} @ {seg[:60]}")
            _is_find_ci = in_new and bool(FIND_HEAD_CI.search(seg))
            if _is_find_ci or (in_new and FIND_CONT.search(seg)):
                _why = find_delete_reason(seg, continuation=not _is_find_ci, ci=True)
                if _why:
                    block(f"{_why}:{seg[:80]}")
            if GIT_RESET_CI.search(seg):
                block("git reset --hard")
            if GIT_CLEAN_CI.search(seg):
                block("git clean -f/-fd")
            if WRITE_KEY_CI.search(seg) and (WRITE_CMDS_CI.search(seg) or WRITE_ABS_CI.search(seg)):
                for tok in seg.split()[1:]:
                    if tok.startswith("-") and not re.match(
                            r"--?(o|out|output|of|file|dest|destination|write)=", tok):
                        continue
                    hit = protected_file(tok)
                    if hit:
                        block(f"直接改寫受保護檔案({hit}):{seg[:80]}")
    # 直譯器一行流:對**整條指令**判定,不走分段器。分段器以 ; 切段且不解析
    # 引號,而 python3 -c "import x; open('.env','w')" 這種寫法極常見,
    # 分段後受保護字面值會與 -c 落在不同段、判不出來(codex 第二輪實測命中)。
    if INTERP.search(cmd.strip()):
        ihit = interp_protected_hit(cmd)
        if ihit:
            block(f"直譯器一行流改寫受保護檔案({ihit}):{cmd[:80]}")
    # 2026-12-07 疊加:直譯器名稱不分大小寫(PYTHON3 -c ...)
    if _ci_needed(cmd) and INTERP_CI.search(cmd.strip()):
        ihit = interp_protected_hit(cmd)
        if ihit:
            block(f"直譯器一行流改寫受保護檔案({ihit}):{cmd[:80]}")

    # DROP TABLE/DATABASE/COLLECTION;TRUNCATE 有無 TABLE 關鍵字皆擋
    # (Postgres 合法省略 TABLE)。(?!-) 排除 bash `truncate -s 0 f` 旗標形式;
    # \x60 即反引號(不寫字面字元,防 shell 解析事故——2026-07-30 教訓)。
    if re.search(r"\b(drop\s+(table|database|collection))\b", cmd, re.I) or \
       re.search(r"\btruncate\s+(?:table\s+)?(?!-)[\"'\x60]?[A-Za-z_]", cmd, re.I):
        block("DROP/TRUNCATE 資料表")

    # 攔截 terraform、tofu 與 terragrunt 的直接銷毀指令，包含 apply -destroy。
    # 一般 apply 的確認仍依 global-contract.md §3。字串裡提及命令可能誤擋，
    # 間接執行或已儲存的銷毀計畫無法由此處辨認。
    if re.search(r"\b(?:terraform|tofu|terragrunt)(?:\s+-\S+)*"
                 r"(?:\s+(?:run-all|run\s+--all)(?:\s+-\S+)*)?\s+"
                 r"(?:destroy\b|apply\b[^\n;&|]*?\s--?destroy\b)", cmd.replace("\\\n", " "), re.I):
        block("Terraform 銷毀操作（需使用者明確指示）")
    # 疊加的 token 檢查(補捉正規表達式未涵蓋的 terragrunt 旗標組合：
    # 帶值旗標、run 不帶 --all、旗標夾在 run 與 --all 之間、stack run、--graph)。不解析 CLI 語法:
    # 同一段(以換行與 ;&| 粗切,不理引號)裡,執行檔名為 terraform/tofu/terragrunt 的 token 之後
    # 出現 destroy／destroy-all,或出現 apply／apply-all 且有 -destroy／--destroy,就擋。線性時間。
    _tf_cmd = cmd.replace("\\\r\n", " ").replace("\\\n", " ")
    if re.search(r"(?i)terraform|tofu|terragrunt", _tf_cmd):
        for _piece in re.split(r"[\n;&|]", _tf_cmd):
            _toks = [t.strip("'\"`$(){}").lower() for t in _piece.split()]
            _at = next((i for i, t in enumerate(_toks)
                        if t.rsplit("/", 1)[-1] in ("terraform", "tofu", "terragrunt")), None)
            if _at is None:
                continue
            _rest = _toks[_at + 1:]
            if any(t in ("destroy", "destroy-all") for t in _rest) or \
               (any(t in ("apply", "apply-all") for t in _rest) and
                any(t in ("-destroy", "--destroy") for t in _rest)):
                block("Terraform 銷毀操作（需使用者明確指示）")

signal.alarm(0)
sys.exit(0)
PY
