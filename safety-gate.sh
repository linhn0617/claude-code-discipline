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
# grm -rf(g 前綴的 coreutils 指令名)與帶路徑或版本號的直譯器一行流(/usr/bin/python3 -c、python3.12 -c 寫 .env)
# 實測放行;記為已知繞法、不補(同見 KNOWN_GAP)。
# 2026-12-07 疊加(實測 `RM -rf ~` 原本放行):macOS 預設檔案系統不分大小寫,指令名
# (rm、git、find、寫入指令、直譯器、sudo 等包裝詞、sh -c)另跑一遍不分大小寫的比對(*_CI),
# 既有檢查原文不動、先跑;參數(--hard、-f、分支名、檔名)仍分大小寫。git 子命令不折:
# 實測 `git RESET --hard` 被 git 拒絕(不能作為內建指令處理)。檔名大小寫(cp x .ENV)當時未含,
# 2026-12-29 起受保護檔名也不分大小寫(見 LOCK_FOLDED)。
# 2026-12-21 疊加(repo review M1/M2):刪除或還原受保護檔(rm/unlink/shred/trash、git checkout/
# restore/rm/mv/stash 帶路徑、find -name .env -delete、直譯器 os.remove 等)與清庫清表
# (Mongo drop/dropDatabase、Laravel migrate:fresh/reset/refresh/rollback 與 db:wipe、Rails/Django/
# Prisma/TypeORM/Sequelize/Knex/Doctrine/Supabase 的對應指令、DROP SCHEMA、dropdb、Redis FLUSH*)。
# 既有判定原文不動,細節與刻意不擋的形態見各段註解。
# 2026-12-21 第三批疊加(code review 第三輪;只修 agent 會自然寫出的 3 條,其餘記為 KNOWN_GAP
# ——regex 路線擋不完,真正邊界在工具層):(A) 段首 shell 關鍵字(then/do/else/elif/if/while/
# until/!/time)剝掉後的段另跑一遍全部逐段檢查;(B) 直譯器從 heredoc/here-string 讀程式
# (python3 - <<'EOF'、node <<'EOF'、python3 <<< "…")時內文跑 -c 版同一組寫入/刪除判定;
# (C) Laravel Schema::table(..) 參數列(Blueprint 閉包)裡的 ->drop()/->dropIfExists()。
# 已知效能界線:病態長輸入(十萬行反斜線續行、同一行數千個 heredoc、
# 大量未閉合的 Schema::table(——每個往後掃 4000 字)分析會變慢;超過 6 秒分析上限時是擋下
# (fail-closed)不是放行。
# 2026-12-21 第四批(第三輪 code review 找到 A 的誤擋;只修這條、其餘記 KNOWN_GAP):
# A 的剝關鍵字額外段改成只從「去掉寫檔 heredoc 內文」的文字產生(cat > x.sh <<'EOF' 內文的
# then rm -rf dist 不再擋;bash <<'EOF' 這類交給 shell 執行的內文照舊)。
# 第四批修正:上一句只在整條指令「去掉寫檔 heredoc 內文後」沒有任何 shell 執行訊號時成立;
# 有訊號(bash/sh/source/eval/exec 字樣、>( <(、指令位置的 . ./ 或非讀檔工具的路徑)就整條回到
# 第三批的行為,寫檔 heredoc 內文照樣產生剝關鍵字的額外段(cat > x.sh <<'EOF' … EOF && bash x.sh 仍擋)。
# 執行訊號是列舉，不保證完整；認不出的執行方式只有部分記為 KNOWN_GAP（見 tests/gate-tests.py），未列者同樣放行。
# 用 Write 工具寫檔再執行時，safety-gate 本來就看不到先前寫入的腳本內容。
# 維護紀律:本檔是活體 hook,語法錯誤會影響所有掛載的工具。
# 修改一律先寫草稿檔跑 bash -n 與 smoke test,通過才 cp 覆蓋本檔。

exec 3<&0
python3 - <<'PY'
import json, os, re, shlex, signal, sys

try:
    # surrogateescape、去 NUL（2026-12-29）：舊版遇到一個解不開的位元組或原始 NUL 就丟例外而整支放行。
    # 編碼仍照 locale（不用 verify-gate 的 fsdecode）：解得開的輸入，判定才會與舊版完全相同
    with os.fdopen(3, "r", errors="surrogateescape") as f:
        data = json.loads(f.read().replace("\0", ""))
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
# 2026-12-29：檔名不分大小寫（macOS 預設檔案系統不分，.ENV 就是 .env）。用 casefold 而非 lower：
# ſ、K、ﬂ 這類字元在 APFS 也指到同一個檔。例外：全小寫 manifest.toml 是常見的普通設定檔，不當成 Julia 的 Manifest.toml。
# 已知誤擋（接受此取捨）：Go 範本欄位 {{ .Env.X }}；試過辨認範本，兩版都開出漏洞，見 tests。
LOCK_FOLDED = {b.casefold() for b in LOCK_BASES}

def protected_file(token):
    """token 是不是 .env*(glob 語意:.envrc/.env_backup 皆算)或 lockfile?
    .example 結尾一律豁免。回 basename 或 None。"""
    token = token.strip("'\";()")
    if "=" in token:          # dd of=.env、--output=.env 這類 key=value 形式
        token = token.split("=")[-1]
    base = token.split("/")[-1]
    if base.endswith(".example"):
        return None
    fold = base.casefold()
    if fold.startswith(".env"):
        return base
    if fold in LOCK_FOLDED and base != "manifest.toml":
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
    # 2026-12-30 疊加:GNU rm 接受 --recursive 的任何無歧義縮寫(--r … --recursiv),
    # 上面只認完整拼法,rm --recurs --force ~/x 放行。原 pattern 不動,只多一支聯集:
    # 原本命中的照樣命中,新增的只有「--r 起頭、是 recursive 的前綴、後面不接字母數字或 -」的 token
    # (rm -- --readme.txt 不算;rm -- --r 這種「-- 之後剛好是縮寫的檔名」會誤擋)。
    # macOS 內建 rm 實測不認長選項(illegal option),這類寫法要 GNU rm 才能執行。
    RECURSIVE = re.compile(RECURSIVE.pattern +
                           r"|(?:^|\s)--r(?:e(?:c(?:u(?:r(?:s(?:i(?:v(?:e)?)?)?)?)?)?)?)?(?![\w-])")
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
    # 2026-12-30 疊加:git 接受 --force 的縮寫 --f、--fo、--for、--forc(git 2.56.1 與
    # Apple git 2.50.1 在暫存 repo 實跑都會刪檔),上面只認完整拼法。原 pattern 不動,只多一支聯集。
    # 後面接字母、數字、_、=、-、.、/ 的不算:--format、--forcee、--forc=x、--forc. git 都拒絕。
    # 誤擋與漏擋都跟上面的完整拼法 --force 同類(下列各例換成 --force 改前就是這個結果),不只這幾種:
    # 會誤擋(實跑不刪檔):git clean -n --forc、git clean -- --forc、git clean -e --forc、git clean --forc --no-force;
    # 引號或 heredoc 裡只是提到、但前面剛好是換行、| 或 ; 的(commit 訊息第二行寫 git clean --forc、grep -E 'a|git clean --forc'、
    # git commit -m 'fix; git clean --forc')。
    # 仍放行(實跑會刪檔):旗標加引號(git clean "--forc")、前面的引號裡有 ; | &(git clean -e 'a;b' --forc)。
    GIT_CLEAN_ABBR = r"clean\s(?:[^|;&]*\s)?--f(?:o(?:r(?:c)?)?)?(?![\w=./-])"
    GIT_CLEAN = re.compile(GIT_CLEAN.pattern + r"|" + GIT_HEAD + GIT_CLEAN_ABBR)
    WRITE_CMDS = re.compile(r"^" + WRAP + r"(?:cp|mv|tee|touch|truncate|ln|dd|"
                            r"rsync|install|sed\s+-\S*i|git\s+restore)\b")
    # 2026-11-17 疊加:帶絕對路徑(或 ~、$VAR、引號開頭)的寫入指令,/bin/cp x .env。
    # 相對路徑(./install)不算,那多半是專案自己的腳本。
    WRITE_ABS = re.compile(r"^" + WRAP + r"[/~$'\"]\S*/(?:cp|mv|tee|touch|truncate|ln|dd|"
                           r"rsync|install)\b")
    WRITE_KEY = re.compile(r"cp|mv|tee|touch|truncate|ln|dd|rsync|install|sed|restore")
    # 2026-12-30 疊加:WRITE_CMDS 的 sed 那支要求「sed 緊接的第一個旗標含 i 且 i 後是詞界」,
    # 而且 sed 前不能有路徑,所以 sed -E -i ''、sed -e … -i ''、sed -ibak、sed -I ''(BSD)、sed --in-place、
    # /usr/bin/sed -i、gsed -i 改受保護檔都放行(前四種在 macOS 內建 sed 上實測會改到檔;
    # macOS 內建 sed 不認長選項,--in-place 只在 GNU sed 上能執行)。
    # WRITE_CMDS 原文不動;這裡另外判:段首是 sed/gsed(可帶路徑與包裝詞),且它後面任一 token 是
    # 開頭字母串含 i 或 I 的短旗標(-i、-Ei、-ibak、-I),或 --in-place 的任何縮寫(可帶 =後綴)。
    # 這個判定跑兩遍:一遍在原本的逐段迴圈裡;一遍在迴圈之後,對「引號內的 ; | & # 與換行先遮掉」的
    # 指令重新切段再判(原切段不看引號,sed -i '' 's|a|b|' .env、's/(a|b)/c/'、's/a/b/;s/c/d/' 的
    # 旗標與檔名會被切到不同段,連改前就會擋的 sed -i '' 也因此放行)。
    # 這是 regex 層的補強,不是「這一類都擋」:擋得到的寫法以 tests 裡 12-30 的案例為準,其餘不保證。
    # 實測仍放行的例子(下列幾種在 tests 的 KNOWN_GAP;不是完整清單):
    # (1) 決定不再補——樣式含 | 而且:整句包在 sh -c／bash -c '…' 裡又有 cd x && 或
    #     if…then、行尾註解或前面的 heredoc 內文有撇號、反斜線續行後檔名頂格、前面有背景工作 &;perl -pi。
    # (2) 已接受、不補——find -exec／xargs 帶的 sed、檔名來自變數、
    #     指令名加反斜線、sed 的 w 指令寫檔。
    # 實測會誤擋的(tests 標「已知誤擋」):只讀受保護檔但樣式裡有空白隔開的 -i(sed -n 's/a/ -i /p' .env)、
    # -f 黏著的檔名含 i(sed -n -fids.sed .env);就地改一般檔但樣式提到受保護檔名
    # (sed -E -i '' 's/copy .env to/x/' README.md);寫檔 heredoc 的內文有一行 sed -E -i '' … .env;
    # 引號內多道指令被當成一段(bash -c "sed -i … package.json && git add package-lock.json")。
    SED_HEAD = re.compile(r"^" + WRAP + r"(?:\S*/)?g?sed\s")
    SED_INPLACE_TOK = re.compile(r"-[A-Za-z]*[iI]|"
                                 r"--i(?:n(?:-(?:p(?:l(?:a(?:c(?:e)?)?)?)?)?)?)?(?:=.*)?$")

    def sed_inplace_hit(seg):
        """seg 的 sed 帶就地改檔旗標、且有參數是受保護檔時,回該檔名;否則 None。"""
        toks = seg.split()
        idx = next((i for i, t in enumerate(toks)
                    if t.strip("'\"").lower().split("/")[-1] in ("sed", "gsed")), None)
        if idx is None:
            return None
        rest = toks[idx + 1:]
        if not any(SED_INPLACE_TOK.match(t.strip("'\"")) for t in rest):
            return None
        for tok in rest:
            if tok.startswith("-"):
                continue
            hit = protected_file(tok)
            if hit:
                return hit
        return None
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
    # RM_HEAD_CI、WRITE_CMDS_CI、WRITE_ABS_CI、INTERP_CI、SED_HEAD_CI、FIND_HEAD_CI、FIND_SHELL_HEAD_CI,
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
    GIT_CLEAN_CI = re.compile(GIT_CLEAN_CI.pattern + r"|" + GIT_HEAD_CI + GIT_CLEAN_ABBR)
    WRITE_CMDS_CI = re.compile(r"^" + WRAP_CI + r"(?:(?i:cp|mv|tee|touch|truncate|ln|dd|"
                               r"rsync|install)|(?i:sed)\s+-\S*i|(?i:git)\s+restore)\b")
    WRITE_ABS_CI = re.compile(r"^" + WRAP_CI + r"[/~$'\"]\S*/(?i:cp|mv|tee|touch|truncate|ln|dd|"
                              r"rsync|install)\b")
    INTERP_CI = re.compile(r"^" + WRAP_CI + r"(?i:python3?|perl|ruby|node|deno)\s+-\w*[ce]\b")
    SED_HEAD_CI = re.compile(r"^" + WRAP_CI + r"(?:\S*/)?(?i:g?sed)\s")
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
    # 2026-12-21 第四批:下面的分段原樣包成函式(內容逐字相同,只多一層縮排),
    # 讓第三批 A 能對「去掉寫檔 heredoc 內文」的文字再分一次段。對 cmd 呼叫的結果與改動前相同。
    def _build_segments(cmd):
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
        return segments
    segments = _build_segments(cmd)
    # 2026-12-21 第四批:以下 _HD2 … _hd_free 整段從第三批 A 之後搬到這裡(內容不變,
    # 只有 _strip_file_heredocs2 多一個 join 參數),讓第三批 A 用得到。
    # 2026-12-21 第二批(code review 第 1–3 條):下方清庫比對用的 _strip_file_heredocs 有三個漏洞。原函式與 _db_cmd
    # 原樣保留,另算一份 _db_cmd2,下面的清庫比對兩份都跑(任一命中就擋),所以舊版擋的新版必擋。
    # (1) heredoc 在 $( )、<( )、>( )、子 shell ( ) 或 { } 群組裡,或同一行有 >( )/<( ),內文會被
    #     執行或轉手(mongosh --eval "$(cat <<'EOF' ... )"、cat <<'EOF' > >(redis-cli)),不略過。
    #     唯一例外:所在的 $( ) 外層指令是 git/gh(commit 訊息、PR 內文,沿用第一批的放行)。
    # (2) 原函式先合併反斜線續行再找終止符,帶引號 heredoc 內文行尾的 \ 會把終止符吃掉、之後整段
    #     不查。這裡改在原始行上找終止符,只對指令行合併續行;不帶引號的 heredoc 內文行尾 \ 確實
    #     會接行(bash 實測:foo\ 下一行的 EOF 不算終止符),照 bash 處理。
    # (3) here-string <<< 不是 heredoc;標記後面要接分隔字元(<<E"OF" 這種部分加引號的不認、不略過,
    #     原寫法會把 E 當終止符、一路略過到結尾)。
    # 誠實界線:群組追蹤不解析引號。引號內的 ( 會讓判斷偏向「不略過」(多查、可能誤擋);
    #     引號內的 ) 則可能提早關閉 $( 群組而漏查(例:"$(echo '//)'; cat <<'EOF' … EOF)")。
    #     另外外層指令判斷把 ( 當切點,同一行前面有 $(git …) 時會誤判為 git 而略過內文
    #     (例:psql "$(git config …)" -c "$(cat <<'EOF' DROP SCHEMA … EOF)")。兩者 2026-12-21 驗收發現,未修。
    _HD2 = re.compile(r"(?<!<)<<(?!<)-?\s*(['\"]?)([A-Za-z_]\w*)\1(?=[\s;&|<>)]|$)")
    _GRP = re.compile(r"[$<>]\(|\(|\)|(?:(?<=[\s;&|])|^)\{(?=\s|$)|(?:(?<=[\s;])|^)\}")

    def _odd_bs(s):
        s = s[:-1] if s.endswith("\r") else s
        return (len(s) - len(s.rstrip("\\"))) % 2 == 1

    def _grp_scan(text, start, end, stack):
        for g in _GRP.finditer(text, start, end):
            t = g.group(0)
            if t == "$(":
                outer = re.split(r"[;&|(\x60{]", text[max(0, g.start() - 400):g.start()])[-1].split()
                outer = [w for w in outer if not re.match(r"\w+=", w)]
                name = outer[0].strip("'\"").split("/")[-1].lower() if outer else ""
                stack.append("S+" if name in ("git", "gh") else "S")
            elif t in ("<(", ">(", "("):
                stack.append("S" if t != "(" else "P")
            elif t == "{":
                stack.append("B")
            else:
                want = ("B",) if t == "}" else ("S", "S+", "P")
                for k in range(len(stack) - 1, -1, -1):
                    if stack[k] in want:
                        del stack[k:]
                        break

    def _strip_file_heredocs2(text, join=True):
        lines = text.split("\n")
        kept, stack, i = [], [], 0
        while i < len(lines):
            a = i
            logical = lines[i]
            i += 1
            while _odd_bs(logical) and i < len(lines):
                logical = logical.rstrip("\r")[:-1] + " " + lines[i]
                i += 1
            kept.extend(lines[a:i])
            pos, bodies = 0, []
            for m in _HD2.finditer(logical):
                _grp_scan(logical, pos, m.start(), stack)
                pos = m.start()
                head = re.split(r"[;&|(]", logical[:m.start()])[-1]
                rest = logical[m.end():]
                strip = (bool(re.match(r"\s*(?:\S*/)?(?:cat|tee)\b", head)) and "|" not in rest
                         and not re.search(r"[<>]\(", rest) and all(e == "S+" for e in stack))
                bodies.append((m.group(2), bool(m.group(1)), strip))
            _grp_scan(logical, pos, len(logical), stack)
            for tag, quoted, strip in bodies:
                b, cont = i, False
                while i < len(lines) and (cont or lines[i].strip() != tag):
                    cont = (not quoted) and _odd_bs(lines[i])
                    i += 1
                if not strip:
                    kept.extend(lines[b:i])
                if i < len(lines):
                    kept.append(lines[i])      # 終止符行
                    i += 1
        out = "\n".join(kept)
        # 第四批:join=False 時不接續行、保留原始行(給第三批 A 重新分段用);預設行為不變
        return out.replace("\\\r\n", " ").replace("\\\n", " ") if join else out
    # _hd_free:略過「寫檔 heredoc 內文」後的指令文字(續行已接起)。清庫比對的第二份(_db_cmd2)、
    # 下面的 xargs 與段首直譯器檢查都用它——寫進檔案的測試腳本、文件內文不算執行(
    # 實測:不用它時,寫 probe 腳本的 cat > x.py <<EOF 因內文提到 xargs rm 被誤擋)。
    # 第四批:先算一次不接續行的版本 _hd_raw(第三批 A 也用,免得 1MB heredoc 掃兩遍),
    # _hd_free 再對它接續行——與原寫法等價(_strip_file_heredocs2(cmd) 就是對同一份文字做同樣兩個 replace;
    # 沒有 << 時 _hd_raw 是 cmd,同原本的 else 分支)。
    _hd_raw = _strip_file_heredocs2(cmd, join=False) if "<<" in cmd else cmd
    _hd_free = _hd_raw.replace("\\\r\n", " ").replace("\\\n", " ")
    # 2026-12-21 第三批 A(code review 第三輪,只修 agent 會自然寫出的 3 條):段首的 shell
    # 關鍵字(if x; then rm .env; fi、for …; do git restore package-lock.json; done、! rm .env、
    # else rm composer.lock)讓下面所有段首錨定的檢查(rm -rf、寫入指令、git reset/clean、刪除受保護檔、
    # git checkout/restore)都命不中。原有各段原樣保留;段首是關鍵字的,另把剝掉關鍵字(可重複,
    # 夾雜 ( { 也剝)的版本**追加**成一段,沿用原段的 in_new——只會多擋、不會少擋。
    # 關鍵字分大小寫(bash 的 THEN 不是關鍵字);time 連同它的旗標一起剝(time -p)。
    # 不涵蓋:$( ) 與反引號內的指令(echo $(rm .env)),見 tests 的 KNOWN_GAP。
    SH_KW = re.compile(r"(?:then|do|else|elif|if|while|until|!|time(?:\s+-\S+)*)\s+")

    def _kw_strip(s):
        while True:
            s = s.lstrip("({ \t")
            m = SH_KW.match(s)
            if not m:
                return s
            s = s[m.end():]
    # 2026-12-21 第四批(第三輪 code review 發現的誤擋):寫檔 heredoc 的內文
    # (cat > clean.sh <<'EOF' … if [ -d dist ]; then rm -rf dist; fi … EOF、commit 訊息)
    # 不是被執行的指令,剝關鍵字的額外段只從「去掉寫檔 heredoc 內文」的文字產生
    # (略過規則同 _hd_free:cat/tee 寫檔、不在非 git 的 $( ) 等群組裡;bash <<'EOF' 這類
    # 交給 shell 執行的內文照舊產生)。原逐段檢查不受影響:內文行的判定回到第二批的樣子。
    # 2026-12-21 第四批修正(刻意粗而不漏):寫進檔案的腳本可能在同一條指令
    # 裡被執行(cat > x.sh <<'EOF' … EOF && bash x.sh、source x.sh、./x.sh),內文也可能經略過規則看不到的
    # 結構交給 shell(if …; then cat <<'EOF' … fi | bash、exec 3> >(bash)、eval "$(git …)" "$(cat <<'EOF' …)")。
    # 所以只有在「去掉寫檔 heredoc 內文後的文字」完全沒有 shell 執行訊號時,才用 _hd_raw;
    # 有任一訊號就回到第三批的行為(用完整 cmd 產生額外段)。訊號(寧可多擋,拿不準就算):
    # (1) 任何位置有 bash/sh/zsh/ksh/dash/source/eval/exec 這個字(可帶路徑,如 /bin/bash;x.sh 這種
    #     檔名不算),涵蓋管線到 shell、xargs sh、sudo bash、bash -c/-s;(2) >( 或 <(;
    # (3) 指令位置(行首、; & | ( ) { } ` ! 之後、關鍵字之後,可隔指派與 sudo/env/nohup/nice/command/
    #     builtin/time/xargs)是 . 、./ 開頭或任何含 / 的路徑,且不是 cat/tee 等讀檔或列印工具。
    _EXEC_WORD = re.compile(r"(?<![^\s;&|(){}<>\"'\x60=])(?:[^\s;&|(){}<>\"'\x60=]*/)?"
                            r"(?:bash|sh|zsh|ksh|dash|source|eval|exec)(?![^\s;&|(){}<>\"'\x60])")
    _EXEC_POS = re.compile(r"(?:^|[;&|(){}\x60!]|\b(?:then|do|else|elif|if|while|until|time)[ \t])[ \t]*"
                           r"(?:\w+=\S*[ \t]+)*(?:(?:sudo|env|nohup|nice|command|builtin|time|xargs)"
                           r"(?:[ \t]+-\S+)*[ \t]+)*(\.(?=[ \t]|$)|[^\s;&|(){}<>]*/[^\s;&|(){}<>]*)", re.M)
    _READ_TOOLS = {"cat", "tee", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "wc",
                   "ls", "echo", "printf", "diff", "cmp", "sort", "uniq", "cut", "tr", "file", "stat"}

    # 執行訊號是列舉，不保證完整；認不出的執行方式只有部分記為 KNOWN_GAP（見 tests/gate-tests.py），未列者同樣放行。
    # 用 Write 工具寫檔再執行時，safety-gate 本來就看不到先前寫入的腳本內容。
    def _exec_signal(text):
        if _EXEC_WORD.search(text) or re.search(r"[<>]\(", text):
            return True
        for _m in _EXEC_POS.finditer(text):
            _w = _m.group(1).strip("'\"")
            if _w == "." or _w.split("/")[-1] not in _READ_TOOLS:
                return True
        return False
    _kw_src = _hd_raw if _hd_raw == cmd or not _exec_signal(_hd_raw) else cmd
    _kw_segs = segments if _kw_src == cmd else _build_segments(_kw_src)
    _kw_extra = []
    for _raw, in_new in _kw_segs:
        if not SH_KW.search(_raw):
            continue
        _s0 = re.sub(r"(?:^|\s)#.*$", "", _raw).strip().lstrip("({ \t")
        _s1 = _kw_strip(_s0)
        if _s1 != _s0 and _s1:
            _kw_extra.append((_s1, in_new))
    segments.extend(_kw_extra)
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
        if "sed" in seg and SED_HEAD.search(seg):
            hit = sed_inplace_hit(seg)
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
            if SED_HEAD_CI.search(seg):
                hit = sed_inplace_hit(seg)
                if hit:
                    block(f"直接改寫受保護檔案({hit}):{seg[:80]}")
    # 2026-12-30 疊加(sed 樣式含 | 或 ; 時漏擋)。上面的逐段迴圈原文不動;這裡把
    # 引號內(與反斜線跳脫)的 ; | & # 與換行換成 _ 之後,用同一個 SPLIT 重新切段,只跑 sed 就地改檔那一項。
    # 只會多擋。這是簡化的引號掃描,不認註解、heredoc、$'…' 與巢狀 $( ):掃到最後引號不成對
    # (含註解或 heredoc 內文裡的撇號造成的)就不跑(回 None),原逐段檢查的結果照舊。
    def _mask_quoted(text):
        out, q, i, n = [], None, 0, len(text)
        hot = ";|&#\n"
        while i < n:
            c = text[i]
            if q != "'" and c == "\\" and i + 1 < n:
                d = text[i + 1]
                out.append(c)
                out.append("_" if d in hot else d)
                i += 2
                continue
            if q is None:
                if c in "'\"":
                    q = c
                out.append(c)
            elif c == q:
                q = None
                out.append(c)
            else:
                out.append("_" if c in hot else c)
            i += 1
        return None if q else "".join(out)

    _mq = _mask_quoted(cmd)
    if _mq is not None and _mq != cmd:
        for _raw in re.split(SPLIT, _mq):
            seg = re.sub(r"(?:^|\s)#.*$", "", _raw).strip()
            seg = _kw_strip(seg.lstrip("({ \t").rstrip(")} \t"))
            if not seg:
                continue
            if ("sed" in seg and SED_HEAD.search(seg)) or (_ci_needed(seg) and SED_HEAD_CI.search(seg)):
                hit = sed_inplace_hit(seg)
                if hit:
                    block(f"直接改寫受保護檔案({hit}):{seg[:80]}")
    # 2026-12-21 疊加(repo review M1:rm/unlink 刪 lockfile 或 .env、git checkout 還原 lockfile
    # 都放行,效果相同的 git restore 卻擋)。上面的逐段迴圈原文不動;這裡對同一份 segments
    # 另跑一遍,只會多擋、不會少擋。指令名不分大小寫(沿用 WRAP_CI/GIT_HEAD_CI),參數照舊。
    # 涵蓋:
    #   (a) 刪除類 rm/unlink/shred/srm/trash/trash-put/rmtrash/gio trash|remove:任一參數是
    #       受保護檔就擋;參數在 /tmp、$TMPDIR 或 scratchpad 底下的不算(同 rm -rf 的 tmp_ok)。
    #   (b) git(含 -C 等全域旗標)checkout/checkout-index/restore/mv 的任一參數、rm 不帶
    #       --cached 的任一參數、stash push(或 stash 直接接旗標/--)的 pathspec 是受保護檔就擋。
    #       git rm --cached 只取消追蹤、不動工作區的檔案,放行。stash 的 -m 值是訊息,不查。
    #   (c) find 的 -delete 或 -exec/-ok 帶 rm/unlink/shred,且運算式裡出現受保護檔名
    #       (find . -name .env -delete);起點全在 tmp 才放行。glob 樣式(-name '*.lock')看不出。
    # 不處理:checkout -f、checkout -- .、restore . 這類整個工作區的還原。
    DEL_HEAD = re.compile(r"^" + WRAP_CI + r"(?:\S*/)?(?i:rm|unlink|shred|srm|trash(?:-put)?|"
                          r"rmtrash|gio\s+(?:trash|remove))\s")
    GIT_PATH_CMD = re.compile(GIT_HEAD_CI + r"(checkout-index|checkout|restore|rm|mv|stash)(?=\s|$)")
    DEL_KEY = re.compile(r"rm|unlink|shred|trash|gio|git|find", re.I)

    def _words(s):
        # shlex 只做分詞、不展開不執行;引號不成對時退回空白切分(protected_file 會剝引號)。
        try:
            return shlex.split(s)
        except ValueError:
            return s.split()

    # 2026-12-21 第二批(code review 第 5、6 條):一段文字裡有沒有刪除指令——不限開頭,
    # 也看 sh -c '...' 字串內層,路徑前綴(/usr/bin/trash)也算。只給 find -exec 與 xargs 判定用。
    DEL_WORD = re.compile(r"(?i)(?:^|[\s;&|('\"/])(?:rm|unlink|shred|srm|trash(?:-put)?|rmtrash|"
                          r"gio\s+(?:trash|remove))(?=[\s;&|)'\"]|$)")

    def _prot_arg(words, skip_tmp):
        for w in words:
            if w.startswith("-"):
                continue
            hit = protected_file(w)
            if hit and not (skip_tmp and tmp_ok(w)):
                return hit
        return None

    for _raw, in_new in segments:
        seg = re.sub(r"(?:^|\s)#.*$", "", _raw).strip()
        seg = seg.lstrip("({ \t").rstrip(")} \t")
        if not seg or not DEL_KEY.search(seg):
            continue
        md = DEL_HEAD.search(seg)
        if md:
            hit = _prot_arg(_words(seg[md.end():]), True)
            if hit:
                block(f"刪除受保護檔案({hit}):{seg[:80]}")
        mg = GIT_PATH_CMD.search(seg)
        if mg:
            sub = mg.group(1)
            words = _words(seg[mg.end():])
            if sub == "rm" and "--cached" in words:
                words = []
            elif sub == "stash":
                if words and words[0] == "push":
                    words = words[1:]
                elif not words or not words[0].startswith("-"):
                    words = []        # stash pop/apply/show/save(save 的位置參數是訊息)
                kept, skip = [], False
                for w in words:
                    if skip:
                        skip = False
                    elif w in ("-m", "--message"):
                        skip = True
                    elif not w.startswith("--message="):
                        kept.append(w)
                words = kept
            hit = _prot_arg(words, False)
            if hit:
                block(f"git {sub} 改寫或還原受保護檔案({hit}):{seg[:80]}")
        if in_new and FIND_HEAD_CI.search(seg):
            words = _words(seg)
            idx = next((i for i, w in enumerate(words)
                        if w.split("/")[-1].lower() in ("find", "gfind")), None)
            if idx is not None:
                rest = words[idx + 1:]
                n = 0
                while n < len(rest) and not rest[n].startswith("-") and rest[n] not in ("(", "!", "\\("):
                    n += 1
                starts, expr = rest[:n], rest[n:]
                deletes = "-delete" in expr
                for k, w in enumerate(expr):
                    if w in ("-exec", "-execdir", "-ok", "-okdir"):
                        for x in expr[k + 1:]:
                            if x in (";", "+", "\\;"):
                                break
                            if x.split("/")[-1].lower() in ("rm", "unlink", "shred"):
                                deletes = True
                        # 2026-12-21 第二批(第 5 條):其餘刪除指令(trash、srm、gio trash|remove)
                        # 與 sh -c 'rm "$1"' 內層。只放寬判定(多擋),上面的判定原樣保留。
                        _span = []
                        for x in expr[k + 1:]:
                            if x in (";", "+", "\\;"):
                                break
                            _span.append(x)
                        if DEL_WORD.search(" ".join(_span)):
                            deletes = True
                in_tmp = bool(starts) and all(tmp_ok(s) for s in starts)
                if deletes and not in_tmp:
                    hit = next((protected_file(w) for w in expr
                                if not w.startswith("-") and protected_file(w)), None)
                    if hit:
                        block(f"find 刪除受保護檔案({hit}):{seg[:80]}")
    # 2026-12-21 第二批(code review 第 6 條):管線把受保護檔名餵給 xargs 刪除
    # (find . -name .env -print0 | xargs -0 rm、ls package-lock.json | xargs rm -f)。
    # 判定:同一條管線裡 xargs 之後有刪除指令(DEL_WORD,含 sh -c 內層),且它**之前任一段**
    # 是 find/ls/echo/printf、參數或 -name 運算式點名受保護檔(中間夾 grep 過濾也算)。
    # find 起點全在 tmp、ls/echo 的路徑在 tmp 照 rm 的豁免放行。檔名來自變數或清單檔
    # (cat list.txt | xargs rm)、萬用字元看不出,見 tests 的 KNOWN_GAP。
    _PIPE_WRAP = {"sudo", "env", "nice", "nohup", "command", "time", "doas", "stdbuf",
                  "timeout", "gtimeout", "exec"}
    if "xargs" in _hd_free.lower():
        for _pl in re.split(r"&&|\|\||;|\n|(?<![<>&])&(?![>&])", _hd_free):
            # 依序走過管線各段,記住「前面已有段落點名受保護檔」;每段只解析一次(線性時間)。
            _fed = None
            for _stage in _pl.split("|"):
                _pw = _words(_stage.strip().lstrip("({ \t"))
                _xi = next((i for i, w in enumerate(_pw) if w.split("/")[-1].lower() == "xargs"), None)
                if _fed and _xi is not None and DEL_WORD.search(" ".join(_pw[_xi + 1:])):
                    block(f"管線餵 xargs 刪除受保護檔案({_fed}):{_pl.strip()[:80]}")
                if _fed:
                    continue
                _pi = 0
                while _pi < len(_pw) and (_pw[_pi].split("/")[-1].lower() in _PIPE_WRAP
                                          or re.match(r"\w+=|-|\d+(?:\.\d+)?[smhd]?$", _pw[_pi])):
                    _pi += 1
                if _pi >= len(_pw):
                    continue
                _name = _pw[_pi].split("/")[-1].lower()
                _args = _pw[_pi + 1:]
                if _name in ("find", "gfind"):
                    _n = 0
                    while _n < len(_args) and not _args[_n].startswith("-") and _args[_n] not in ("(", "!"):
                        _n += 1
                    if not (_n and all(tmp_ok(x) for x in _args[:_n])):
                        _fed = _prot_arg(_args[_n:], False)
                elif _name in ("ls", "echo", "printf"):
                    _fed = _prot_arg(_args, True)
    # 2026-12-21 第二批(code review 第 4 條):直譯器一行流不在整條指令開頭也要查
    # (cd app && python3 -c "import os; os.remove('.env')")。任一段(同一份 segments)以直譯器
    # 開頭,就對整條指令跑下面同一組寫入/刪除判定(寫入沿用 interp_protected_hit、刪除沿用 DELETE_FUNC);
    # 原本「整條指令開頭」的判定原樣保留。段與字面值都取自 _hd_free(寫檔 heredoc 內文不算)。
    _interp_seg = False
    if re.search(r"(?i)python|perl|ruby|node|deno", _hd_free):
        for _raw in re.split(SPLIT, _hd_free):
            _s = re.sub(r"(?:^|\s)#.*$", "", _raw).strip().lstrip("({ \t")
            if _s and (INTERP.search(_s) or INTERP_CI.search(_s)):
                _interp_seg = True
                break
            # 第三批 A:段首關鍵字(then python3 -c …)剝掉後再認一次(只多認,不少認)
            _s2 = _kw_strip(_s) if _s else _s
            if _s2 and _s2 != _s and (INTERP.search(_s2) or INTERP_CI.search(_s2)):
                _interp_seg = True
                break
    if _interp_seg:
        ihit = interp_protected_hit(_hd_free)
        if ihit:
            block(f"直譯器一行流改寫受保護檔案({ihit}):{_hd_free[:80]}")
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
    # 2026-12-21 疊加(M1 同批):直譯器一行流**刪除**受保護檔。WRITER_FUNC 刻意不含 remove
    # (泛用動詞,見上),這裡只認明確的刪檔 API:os.remove/os.unlink、perl 的 unlink "x"
    # (無括號)、node 的 .rm/.rmSync(含 require('fs').rmSync)、Ruby File.delete、FileUtils.rm*、
    # send2trash。
    DELETE_FUNC = (r"(?:\bos\s*\.\s*(?:remove|unlink)|\bunlink|"
                   r"\.\s*rm(?:Sync|_f|_r|_rf)?|\bFile\s*\.\s*delete|\bsend2trash)")
    if INTERP.search(cmd.strip()) or INTERP_CI.search(cmd.strip()):
        for m in QUOTED_LITERAL.finditer(cmd):
            hit = next((p for p in re.split(r"[\s,()\[\]]+", m.group(2))
                        if p and protected_file(p)), None)
            if hit and re.search(DELETE_FUNC + r"\s*\(?\s*$", cmd[max(0, m.start() - 60):m.start()]):
                block(f"直譯器一行流刪除受保護檔案({hit}):{cmd[:80]}")
    if _interp_seg:      # 2026-12-21 第二批(第 4 條):同上,對 _hd_free 判定
        for m in QUOTED_LITERAL.finditer(_hd_free):
            hit = next((p for p in re.split(r"[\s,()\[\]]+", m.group(2))
                        if p and protected_file(p)), None)
            if hit and re.search(DELETE_FUNC + r"\s*\(?\s*$", _hd_free[max(0, m.start() - 60):m.start()]):
                block(f"直譯器一行流刪除受保護檔案({hit}):{_hd_free[:80]}")
    # 2026-12-21 第三批 B(code review 第三輪):直譯器從 heredoc 或 here-string 讀程式
    # (python3 - <<'EOF' … os.remove('.env') … EOF、node <<'EOF' … rmSync('.env') … EOF、
    # python3 <<< "…")。上面只認 -c/-e。這裡找出「段首是直譯器(python*/perl/ruby/node/php),
    # 後面只有旗標(-c/-e/-m 除外,那時 heredoc 是資料)、可選的單獨 - 與其參數,接著 <<TAG 或 <<<」
    # 的 heredoc 內文或 here-string,當成程式碼跑上面同一組判定(寫入 interp_protected_hit、
    # 刪除 DELETE_FUNC),整段與逐行各跑一次(多行程式裡註解的撇號會讓整段的引號配錯)。
    # 帶腳本檔的(python3 x.py <<EOF)heredoc 是資料,不查;管線餵直譯器(cat <<EOF | python3)
    # 不在本次範圍。php 的寫檔 API(file_put_contents)不在寫入名單裡,與 -c 版相同。
    INTERP_STDIN_HEAD = re.compile(r"^" + WRAP_CI + PFX + r"(?i:python[\d.]*|perl|ruby|node|php)"
                                   r"(?:\s+(?!-\w*[ce](?:\s|$)|-m(?:\s|$))-\S+)*"
                                   r"(?:\s+-(?:\s+[^\s<>|;&-][^\s<>|;&]*)*)?\s*$")

    def _interp_stdin_head(before):
        head = re.split(r"[;&|(]", before[-4000:])[-1].strip()   # 只看最後 4000 字(防同行大量 << 變平方級)
        return bool(INTERP_STDIN_HEAD.match(_kw_strip(head)))

    def _interp_stdin_programs(text):
        lines = text.split("\n")
        progs, i = [], 0
        while i < len(lines):
            logical = lines[i]
            i += 1
            while _odd_bs(logical) and i < len(lines):
                logical = logical.rstrip("\r")[:-1] + " " + lines[i]
                i += 1
            if "<<" not in logical:
                continue
            for m in _HD2.finditer(logical):
                # 只切最後 4000 字給 _interp_stdin_head(它本來就只看最後 4000 字;不複製整個行首)
                is_interp = _interp_stdin_head(logical[max(0, m.start() - 4000):m.start()])
                tag, quoted = m.group(2), bool(m.group(1))
                b, cont = i, False
                while i < len(lines) and (cont or lines[i].strip() != tag):
                    cont = (not quoted) and _odd_bs(lines[i])
                    i += 1
                if is_interp:
                    progs.append("\n".join(lines[b:i]))
                if i < len(lines):
                    i += 1             # 終止符行
        return progs

    # 2026-12-21 第三批 B 修正:here-string 原本在上面的逐行迴圈裡取「<<< 到邏輯行尾」,
    # 引號內含換行的多行 here-string(python3 <<< "import os⏎os.remove('.env')")只取到第一行;
    # 而且每個 <<< 都複製行首與行尾整段,同一行數千個 <<< 是平方級。改成對整條指令掃一次:
    # 段首判斷用預先算好的分隔字元位置(二分搜尋)只切最後 4000 字;程式碼取 <<< 後面那一個 shell 字
    # ——'…'、$'…'、"…"(可跨行;沒有收尾引號就取到指令結尾)、反斜線跳脫與一般字元相接,
    # 遇到引號外的空白或 ;&|<>() 為止。
    # 刻意取捨(寧可多擋):掃的是整條指令,寫檔 heredoc 的內文(cat > notes.md、commit 訊息)裡
    # 若有一行以「直譯器 <<< 刪或寫受保護檔」開頭也會擋;-c 與 heredoc 寫法在內文裡則不擋。
    _HS_SEP = re.compile(r"[;&|(]|(?<!\\)\n")
    _HS_WORD = re.compile(r"[ \t]*((?:'[^']*(?:'|\Z)|\$'(?:[^'\\]|\\.)*(?:'|\Z)|"
                          r"\"(?:[^\"\\]|\\.)*(?:\"|\Z)|\\.|\$(?!')|[^\s;&|<>()'\"\\$])*)", re.S)

    def _here_string_programs(text):
        import bisect
        progs = []
        if "<<<" not in text:
            return progs
        seps = [x.start() for x in _HS_SEP.finditer(text)]
        for m in re.finditer(r"<<<", text):
            k = bisect.bisect_left(seps, m.start()) - 1
            lo = max(seps[k] + 1 if k >= 0 else 0, m.start() - 4000)
            head = text[lo:m.start()].replace("\\\r\n", " ").replace("\\\n", " ")
            if _interp_stdin_head(head):
                progs.append(_HS_WORD.match(text, m.end()).group(1))
        return progs

    # 前置篩選:protected_file 命中的字面值一定含 .env 或某個 lockfile 名稱的子字串,
    # 不含的程式(或行)不可能命中,直接略過(1MB heredoc 的效能;判定本身不變)。
    PROT_HINT = re.compile(r"\.env|" + "|".join(re.escape(b.casefold()) for b in sorted(LOCK_BASES)))
    if "<<" in cmd and re.search(r"(?i)python|perl|ruby|node|php", cmd):
        for _prog in _interp_stdin_programs(cmd) + _here_string_programs(cmd):
            if not PROT_HINT.search(_prog.casefold()):
                continue
            # 逐行檢查比整段嚴,是刻意的取捨(寧可多擋):例如三引號字串裡只是印出 os.remove('.env')
            # 這段文字,整段檢查時引號配對會錯開而放行(-c 版同樣放行),逐行檢查則會擋。
            for _piece in [_prog] + ([ln for ln in _prog.split("\n") if PROT_HINT.search(ln.casefold())]
                                     if "\n" in _prog else []):
                ihit = interp_protected_hit(_piece)
                if ihit:
                    block(f"直譯器從 heredoc/stdin 讀程式改寫受保護檔案({ihit}):{cmd[:80]}")
                for m in QUOTED_LITERAL.finditer(_piece):
                    hit = next((p for p in re.split(r"[\s,()\[\]]+", m.group(2))
                                if p and protected_file(p)), None)
                    if hit and re.search(DELETE_FUNC + r"\s*\(?\s*$", _piece[max(0, m.start() - 60):m.start()]):
                        block(f"直譯器從 heredoc/stdin 讀程式刪除受保護檔案({hit}):{cmd[:80]}")

    # DROP TABLE/DATABASE/COLLECTION;TRUNCATE 有無 TABLE 關鍵字皆擋
    # (Postgres 合法省略 TABLE)。(?!-) 排除 bash `truncate -s 0 f` 旗標形式;
    # \x60 即反引號(不寫字面字元,防 shell 解析事故——2026-07-30 教訓)。
    if re.search(r"\b(drop\s+(table|database|collection))\b", cmd, re.I) or \
       re.search(r"\btruncate\s+(?:table\s+)?(?!-)[\"'\x60]?[A-Za-z_]", cmd, re.I):
        block("DROP/TRUNCATE 資料表")
    # 2026-12-21 疊加(repo review M2):上面只認 SQL 字面;其中 drop collection 不是任何真實 Mongo
    # 語法,Mongo 與各框架的清庫/清表指令原本全部放行。以下對整條指令(續行先接起)比對,
    # 引號裡提及也會誤擋(同 DROP 的已知取捨)。只擋「刪表、刪庫、清空整庫、整表清空、
    # 回滾 migration(down 通常 drop 表或欄位)」;deleteMany({})、DELETE FROM 不帶 WHERE、
    # ES 的 curl -XDELETE 不擋(不屬 NEVER 字面,或無法和一般 REST 呼叫區分)。
    def _strip_file_heredocs(text):
        # cat/tee 寫檔的 heredoc 內文是檔案內容、不是要執行的指令(Laravel migration 的 down()
        # 必有 Schema::dropIfExists、Go 測試常見 FlushDB),這裡的疊加檢查不看;接在管線後
        # (cat <<EOF | mongosh)或直接餵 psql/mongosh/redis-cli/tinker 的 heredoc 照樣檢查。
        # 上面既有的 DROP/TRUNCATE 判定不受影響(仍看整條指令)。
        lines = text.split("\n")
        out, i = [], 0
        while i < len(lines):
            ln = lines[i]
            out.append(ln)
            i += 1
            m = re.search(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1", ln)
            if not m:
                continue
            head = re.split(r"[;&|(]", ln[:m.start()])[-1]
            if re.match(r"\s*(?:\S*/)?(?:cat|tee)\b", head) and "|" not in ln[m.end():]:
                while i < len(lines) and lines[i].strip() != m.group(2):
                    i += 1
        return "\n".join(out)
    _db_cmd = _strip_file_heredocs(cmd.replace("\\\r\n", " ").replace("\\\n", " "))
    _db_cmd2 = _hd_free      # 第二批:heredoc 修正版(定義見上方 _strip_file_heredocs2)
    _P = r"[^\n;&|]*?\s"     # 同一段內、指令名之後隔著任意參數
    DB_WIPE_I = (   # 不分大小寫:SQL 關鍵字、Redis 指令、CLI 名稱
        (r"\bdrop\s+(?:schema|owned\s+by)\b", "SQL DROP SCHEMA/OWNED"),
        # Redis 只認 CLI 帶指令、管線餵 CLI、獨立成行(heredoc 餵 CLI);程式 API 見 DB_WIPE_CS;
        # 單純提到 FlushDB 的 grep 字串不擋(例如 grep -n "FlushDB\|FlushAll")。
        (r"\b(?:redis|valkey|keydb)-cli\b[^\n;&|]*?\bflush(?:all|db)\b", "Redis FLUSHALL/FLUSHDB"),
        (r"\bflush(?:all|db)\b[^\n;&]*\|\s*(?:\S*/)?(?:redis|valkey|keydb)-cli\b", "Redis FLUSHALL/FLUSHDB"),
        (r"(?m)^\s*flush(?:all|db)(?:\s+a?sync)?\s*$", "Redis FLUSHALL/FLUSHDB"),
        (r"(?<![\w.-])dropdb(?=\s|$)", "Postgres dropdb"),
        (r"\bmysqladmin\b" + _P + r"drop\s", "mysqladmin drop"),
        (r"\bartisan\b" + _P + r"(?:migrate:(?:fresh|reset|refresh|rollback)|db:wipe)\b",
         "Laravel migrate:fresh/reset/refresh/rollback、db:wipe"),
        (r"\b(?:rails|rake)\b" + _P + r"db:(?:drop|reset|purge|truncate_all|schema:load|setup|"
         r"rollback|migrate:(?:reset|redo|down))\b", "Rails db:drop/reset/purge/rollback 等"),
        (r"\b(?:manage\.py|django-admin)\b" + _P + r"(?:flush|reset_db)\b", "Django flush/reset_db"),
        (r"\b(?:manage\.py|django-admin)\b" + _P + r"migrate\s+\S+\s+zero\b", "Django migrate <app> zero"),
        (r"\bprisma\b" + _P + r"(?:migrate\s+reset\b|db\s+push\b[^\n;&|]*?\s--(?:force-reset|accept-data-loss)\b)",
         "Prisma migrate reset/db push --force-reset"),
        (r"\btypeorm(?:-ts-node-\w+)?\b" + _P + r"(?:schema:drop|migration:revert)\b", "TypeORM schema:drop/migration:revert"),
        (r"\bsequelize(?:-cli)?\b" + _P + r"db:(?:drop|migrate:undo)\b", "Sequelize db:drop/migrate:undo"),
        (r"\bknex\b" + _P + r"migrate:(?:rollback|down)\b", "Knex migrate:rollback/down"),
        (r"\bdoctrine:(?:database|schema):drop\b", "Doctrine database/schema:drop"),
        (r"\bdoctrine:fixtures:load\b(?![^\n;&|]*--append)", "Doctrine fixtures:load(未帶 --append 會清庫)"),
        (r"\bsupabase\b" + _P + r"db\s+reset\b", "Supabase db reset"),
        (r"\bmongorestore\b" + _P + r"--drop\b", "mongorestore --drop"),
    )
    DB_WIPE_CS = (  # 分大小寫:程式 API(JS/Python/PHP 方法名本身分大小寫)
        (r"\bdb\b(?:\s*\.\s*\w+|\s*\[[^\]\n]*\]|\s*\([^)\n]*\))*?\s*\.\s*drop\s*\(", "Mongo db.<collection>.drop()"),
        (r"\b(?:dropDatabase|dropCollection|drop_database|drop_collection|dropAllTables|drop_all)\s*\(",
         "dropDatabase/dropCollection/drop_all 等"),
        (r"\bSchema\s*::\s*drop\w*\s*\(", "Laravel Schema::drop*"),
        (r"\brunCommand\s*\(\s*\{\s*['\"]?drop(?:Database)?['\"]?\s*:", "Mongo runCommand drop"),
        (r"(?:->|::)\s*truncate\s*\(", "Laravel ->truncate()/Model::truncate()"),
        # redis-py/ioredis/predis 的方法名是小寫 flushdb()/flushall();Go 的 FlushDB() 不比
        # (Go 原始碼不會在 shell 指令裡直接執行,比了的話 python heredoc 改 Go 檔時會誤擋)。
        (r"\.\s*flush(?:all|db)\s*\(", "Redis flushall()/flushdb()"),
    )
    for _pat, _label in DB_WIPE_I:
        if re.search(_pat, _db_cmd, re.I):
            block(f"刪除或清空資料庫/資料表({_label})")
    for _pat, _label in DB_WIPE_CS:
        if re.search(_pat, _db_cmd):
            block(f"刪除或清空資料庫/資料表({_label})")
    # 2026-12-21 第二批(code review 第 1–3 條):同一組比對對 _db_cmd2 再跑一遍(兩份相同就省略)。
    if _db_cmd2 != _db_cmd:
        for _pat, _label in DB_WIPE_I:
            if re.search(_pat, _db_cmd2, re.I):
                block(f"刪除或清空資料庫/資料表({_label})")
        for _pat, _label in DB_WIPE_CS:
            if re.search(_pat, _db_cmd2):
                block(f"刪除或清空資料庫/資料表({_label})")
    # 2026-12-21 第二批(Laravel 多連線與 laravel-mongodb):上面的
    # Schema::drop* 只認 Schema:: 直接接 drop,經 connection() 鏈出去的、DB facade 拿到 MongoDB
    # 原生物件再 drop 的、Redis facade 與 Artisan::call 都放行。PHP 的類別與方法名不分大小寫,
    # 這組用 re.I。->drop( 只在 Schema::/DB:: 鏈、getCollection/getMongoDB/getDatabase/
    # getSchemaBuilder(...) 之後或 raw(fn) 閉包裡才算(單看 ->drop( 太廣)。逐項取捨見 tests 的
    # 12-21 第二批註解;deleteMany([])、->delete() 不帶 where、dropColumn/dropIndex 不擋。
    _ARGS = r"\((?:[^()\n]|\([^()\n]*\))*\)"
    _CHAIN = r"(?:\s*->\s*\w+\s*" + _ARGS + r")"
    DB_WIPE_LARAVEL = (
        (r"\bSchema\s*::\s*drop\w*\s*\(", "Laravel Schema::drop*"),
        (r"\bSchema\s*::\s*\w+\s*" + _ARGS + _CHAIN + r"*?\s*->\s*drop\w*\s*\(",
         "Laravel Schema::connection(..)->drop*"),
        (r"\bDB\s*::\s*\w+\s*" + _ARGS + _CHAIN + r"*?\s*->\s*"
         r"drop(?:IfExists|AllTables|AllViews|AllTypes|Collection|Database)?\s*\(",
         "Laravel DB::connection(..)->…->drop()"),
        (r"->\s*(?:getCollection|getMongoDB|getDatabase|getSchemaBuilder)\s*" + _ARGS +
         r"\s*->\s*drop(?:IfExists|AllTables|Collection|Database)?\s*\(",
         "laravel-mongodb getCollection()/getMongoDB()->drop()"),
        (r"(?:->|::)\s*raw\s*\(\s*(?:static\s+)?(?:function|fn)\b[^\n]{0,300}?->\s*drop\s*\(",
         "laravel-mongodb raw(fn($c) => $c->drop())"),
        (r"(?:->|::)\s*flush(?:all|db)\s*\(", "Redis::flushdb()/->flushall()"),
        (r"\bArtisan\s*::\s*(?:call|queue)\s*\(\s*['\"](?:migrate:(?:fresh|reset|refresh|rollback)|db:wipe)\b",
         "Artisan::call('migrate:fresh' 等)"),
    )
    for _src in ((_db_cmd,) if _db_cmd2 == _db_cmd else (_db_cmd, _db_cmd2)):
        for _pat, _label in DB_WIPE_LARAVEL:
            if re.search(_pat, _src, re.I):
                block(f"刪除或清空資料庫/資料表({_label})")
    # 2026-12-21 第三批 C(code review 第三輪):Blueprint 閉包裡的 drop——Schema::table('users',
    # function ($t) { $t->drop(); })、Schema::connection('mongodb')->table('x', fn($c) => $c->drop())、
    # $t->dropIfExists()。上面的 Schema::…->drop* 規則只看 Schema 鏈本身。這裡找 Schema::table( 或
    # Schema::<方法>(..)->table( 的參數列(依括號配對找到對應的 ),最多 4000 字,可跨行),參數列內
    # 出現 ->drop( 或 ->dropIfExists( 就擋。->dropColumn/dropIndex/dropForeign/dropTimestamps 等
    # 不擋(只刪欄位或索引)。比對對象同上(_db_cmd/_db_cmd2,寫檔 heredoc 的 migration 內文不看);
    # PHP 名稱不分大小寫,用 re.I。括號配對不理引號(字串裡的括號會讓範圍偏短或偏長)。
    BLUEPRINT_TABLE = re.compile(r"\bSchema\s*::\s*(?:\w+\s*" + _ARGS + _CHAIN + r"*?\s*->\s*)?"
                                 r"table\s*\(", re.I)
    BLUEPRINT_DROP = re.compile(r"->\s*drop(?:IfExists)?\s*\(", re.I)
    for _src in ((_db_cmd,) if _db_cmd2 == _db_cmd else (_db_cmd, _db_cmd2)):
        if not re.search(r"(?i)schema", _src) or not re.search(r"(?i)drop", _src):
            continue
        for _m in BLUEPRINT_TABLE.finditer(_src):
            _depth, _j, _end = 1, _m.end(), min(len(_src), _m.end() + 4000)
            while _j < _end and _depth:
                _c = _src[_j]
                if _c == "(":
                    _depth += 1
                elif _c == ")":
                    _depth -= 1
                _j += 1
            if BLUEPRINT_DROP.search(_src, _m.end(), _j):
                block("刪除或清空資料庫/資料表(Laravel Schema::table(.., fn($t) => $t->drop()))")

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
