#!/bin/bash
# 放在最前面，bash 才會以位元組為單位讀完後面的內容：EUC、GBK、Big5、SJIS 類語系會把中文字的位元組和
# 旁邊的引號或換行併成一個字，整支腳本解析失敗。也讓下面的 grep 在檔案含非 UTF-8 位元組時照樣比對得到。
export LC_ALL=C
# Daily supply-chain attack scan
# Scans $HOME (not the entire machine) for known Shai-Hulud / npm supply-chain IoCs
# 2026-08-07: 原註解寫 "entire machine" 與 SCAN_ROOT="$HOME" 矛盾，且它是 README
# 那句不實宣稱的源頭——改對 README 而不改這裡，之後重寫文件的人照樣會被帶偏。
# Writes alerts to ~/.claude/security-scan-alerts.txt, full log to ~/.claude/security-scan.log

# 樣式裡的 shai.{0,4}hulud：LC_ALL=C 下 . 只吃一個位元組，中間夾一個多位元組字元（例如 U+2011 連字號）最多要 4 個。
set +e
SCAN_ROOT="$HOME"
LOG_FINAL="$HOME/.claude/security-scan.log"
ALERTS_FINAL="$HOME/.claude/security-scan-alerts.txt"
# 2026-08-07：掃描期間寫 .partial，全部跑完才原子換上。
# 舊版一開始就 truncate 正式檔：長掃描期間開的 session 看不到任何舊告警，
# 中途 crash 更是永久丟失上一輪結果（告警檔是這個防線唯一的輸出）。
LOG="$LOG_FINAL.partial"
ALERTS="$ALERTS_FINAL.partial"
# 7b 的 audit 合併暫存檔。必須在下面的 EXIT trap 之前賦值，否則 trap 會吃到環境帶進來的同名變數
# 而刪掉不相干的檔。檔名帶 PID：鎖失效、兩個掃描並行時各用各的，不互刪。
AUDIT_RESULTS="$HOME/.claude/.security-scan-audit.$$.partial"
TIMESTAMP_FILE="$HOME/.claude/.security-scan-last-run"
START_TIMESTAMP_FILE="$HOME/.claude/.security-scan-last-start"
LOCK_DIR="$HOME/.claude/.security-scan.lock"
STALE_LOCK_SECONDS=$((2 * 3600))
# 硬上限：即使 PID 看起來活著（可能是回捲重用的無關 process），超過這個時間
# 一律回收鎖。正常掃描遠短於此。
HARD_STALE_SECONDS=$((12 * 3600))
SCAN_DEGRADED=0   # 任一必要階段失敗即置 1；為 1 時不寫完成時間戳（下輪會重試）

# 2026-08-07：狀態檔不得是 symlink。被污染的套件或失控 agent
# 只要在這些可預測路徑放 symlink，掃描就會沿著它截斷任意檔案，或讓
# SessionStart 把攻擊者選定的檔案內容當成告警印出來。
# 這些檔案全部由本腳本擁有，發現 symlink 一律移除並記錄（不是使用者的資產）。
# 偵測與移除延到「拿到鎖之後」才做。原本放在搶鎖之前，於是
# 搶不到鎖的那個 process 會把 symlink 移除、然後 exit——攻擊跡證被靜默清掉，
# 告警（在鎖之後才發得出來）一個字都沒有。
_check_state_symlinks() {
  for _st in "$LOG_FINAL" "$ALERTS_FINAL" "$TIMESTAMP_FILE" "$START_TIMESTAMP_FILE" \
             "$LOG" "$ALERTS"; do
    if [ -L "$_st" ]; then
      rm -f "$_st" 2>/dev/null
      _SYMLINK_FOUND="${_SYMLINK_FOUND}${_st} "
    fi
  done
}

# 節流原子化(2026-07-31):mkdir 是跨平台(BSD/GNU 皆同)原子操作，
# 取代舊版「只寫 timestamp、靠 age 判斷」的節流——舊版非原子，同一瞬間開兩個
# session 仍可能雙跑並互相截斷/交錯同一份 log/alerts 檔。搶不到鎖就直接
# exit 0，不動任何檔案(含不 truncate 既有 ALERTS，讓上一輪結果留著)。
# 先試 GNU 的 -c：BSD stat 不認得它，只印 stderr；反過來 GNU 的 -f 是「檔案系統狀態」，會先印一大段
# 文字才失敗，age 的算術因此報錯、整個取鎖判斷被放棄，變成有鎖也照跑。
_lock_mtime() {
  stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null || echo 0
}

_lock_owner_alive() {
  local pid
  [ -f "$LOCK_DIR/pid" ] || return 1   # 是 FIFO 時 cat 會一直等
  pid=$(cat "$LOCK_DIR/pid" 2>/dev/null)
  case "$pid" in
    ''|*[!0-9]*) return 1 ;;   # 沒有 PID 或格式不對 → 當作死的
  esac
  kill -0 "$pid" 2>/dev/null
}

acquire_lock() {
  if mkdir "$LOCK_DIR" 2>/dev/null; then
    echo $$ > "$LOCK_DIR/pid" 2>/dev/null
    return 0
  fi
  # 陳舊鎖回收:鎖目錄 mtime 距今 > 2 小時視為上次非正常結束(如 crash)的殘留，
  # 回收後重試一次。回收失敗(例如被另一個 session 同時搶走)就放棄本輪。
  if [ -d "$LOCK_DIR" ]; then
    local now age
    now=$(date +%s)
    age=$(( now - $(_lock_mtime "$LOCK_DIR") ))
    # 2026-08-07：先看 owner 還活著沒。舊版純靠 mtime，
    # 一個跑超過 2 小時的正常掃描會被誤判成陳舊鎖而遭回收，於是兩份掃描
    # 同時寫同一份 log/alerts。活著就放棄本輪，死了才回收。
    #
    # PID 存活不能是唯一判準。macOS 的 PID 會回捲重用——
    # SIGKILL 留下的鎖一旦撞上被別的 process 重用的 PID，就變成「永遠有人
    # 在跑」，掃描永久靜默停擺（實測：連 log/alerts 檔都不再產生）。
    # 所以保留一個硬上限：超過 HARD_STALE 一律回收，不管 PID 說什麼。
    if _lock_owner_alive && [ "$age" -le "$HARD_STALE_SECONDS" ]; then
      return 1
    fi
    if [ "$age" -gt "$STALE_LOCK_SECONDS" ]; then
      rm -f "$LOCK_DIR/pid" 2>/dev/null
      rmdir "$LOCK_DIR" 2>/dev/null
      if mkdir "$LOCK_DIR" 2>/dev/null; then
        echo $$ > "$LOCK_DIR/pid" 2>/dev/null
        return 0
      fi
    fi
  fi
  return 1
}

# 2026-10-20：鎖路徑若是 symlink，下面的 -d／cat pid／rm pid 都會跟隨它，
# 攻擊者可讓掃描永遠拿不到鎖、或刪掉目標目錄裡的 pid。取鎖前先移除（本腳本擁有這個路徑）。
# 移除後若取鎖失敗（別的 process 剛好搶到），跡證會靜默消失（違反上方
# 「跡證不能靜默清掉」的原則）——留一個標記檔（每次 append 一行），由下一個拿到鎖的掃描報出。
# 收尾只在「行數與取鎖時讀到的相同」才刪：持鎖期間別的 process 才 append 的那行要留給下一輪
# （實測：無條件刪會把併發寫入的那份吃掉）。標記檔不是一般檔（FIFO、目錄…）時
# 不讀不寫——寫 FIFO 會卡死——只告警；是 symlink 則移除並告警。
LOCK_MARK="$HOME/.claude/.security-scan-lock-symlink-seen"
_mark_writable() { [ ! -e "$LOCK_MARK" ] && [ ! -L "$LOCK_MARK" ] || { [ -f "$LOCK_MARK" ] && [ ! -L "$LOCK_MARK" ]; }; }
if [ -L "$LOCK_DIR" ]; then
  rm -f "$LOCK_DIR" 2>/dev/null
  _SYMLINK_FOUND="${LOCK_DIR} "   # 取鎖後的告警段會一併報出
elif [ -f "$LOCK_DIR" ] || [ -p "$LOCK_DIR" ] || [ -S "$LOCK_DIR" ] || [ -b "$LOCK_DIR" ] || [ -c "$LOCK_DIR" ]; then
  # 一般檔、FIFO 等：mkdir 永遠失敗、陳舊鎖回收又只認目錄，不移除就每次都無聲結束。
  # 不寫成「存在而且不是目錄」：別的掃描剛好在兩次檢查之間放掉鎖，就會誤報
  rm -f "$LOCK_DIR" 2>/dev/null
  _SYMLINK_FOUND="${LOCK_DIR} "
fi
if ! acquire_lock; then
  if [ -n "${_SYMLINK_FOUND:-}" ] && _mark_writable; then
    date +%s >> "$LOCK_MARK" 2>/dev/null
  fi
  exit 0
fi
_MARK_LINES=""
_MARK_ODD=""
if [ -L "$LOCK_MARK" ]; then
  rm -f "$LOCK_MARK" 2>/dev/null
  _SYMLINK_FOUND="${_SYMLINK_FOUND}${LOCK_MARK} "
elif [ -f "$LOCK_MARK" ]; then
  _MARK_LINES=$(wc -l < "$LOCK_MARK" 2>/dev/null | tr -d ' ')
  case "$_SYMLINK_FOUND" in *"$LOCK_DIR"*) : ;; *) _SYMLINK_FOUND="${_SYMLINK_FOUND}${LOCK_DIR}(前一輪取鎖失敗時發現) " ;; esac
elif [ -e "$LOCK_MARK" ]; then
  _MARK_ODD="$LOCK_MARK"   # 目錄、FIFO 等：不讀不刪，告警段報出
fi
# 中止時清掉 .partial（沒發布就不算數），並釋放鎖
trap 'rm -f "$LOG" "$ALERTS" "$AUDIT_RESULTS" 2>/dev/null; rm -f "$LOCK_DIR/pid" 2>/dev/null; rmdir "$LOCK_DIR" 2>/dev/null' EXIT

# start 時間寫入新檔(2026-07-31)，只留作紀錄：hook 的節流看完成時間 TIMESTAMP_FILE，
# 「正在跑」看鎖目錄（2026-08-07 起）。
_check_state_symlinks

date +%s > "$START_TIMESTAMP_FILE"

# 開新的 .partial（正式檔在本輪結束前維持上一輪內容）
{
  echo "=== Security scan started: $(date '+%Y-%m-%d %H:%M:%S') ==="
} > "$LOG"
: > "$ALERTS"

# 路徑裡的換行（LF）與 CR 各換成一個 ?，一則訊息固定佔一行。
# 用 tr 而不用 ${1//…}：bash 3.2 對很長又含大量換行的字串替換要好幾秒。
_one_line() {
  case "$1" in
    *[$'\n\r']*) printf '%s' "$1" | tr '\n\r' '??' ;;
    *) printf '%s' "$1" ;;
  esac
}

alert() {
  echo "[ALERT] $(_one_line "$1")" | tee -a "$ALERTS" >> "$LOG"
}

info() {
  echo "[info] $(_one_line "$1")" >> "$LOG"
}

# 判斷「有沒有命中」用這個,不拿它的輸出來顯示(要印命中內容時另用 grep -a)。檔案被當成二進位（例如夾一個 NUL）時，BSD grep 與舊版 GNU grep 把
# 「Binary file … matches」印在 stdout，照樣觸發告警；GNU grep 3.5 起改印 stderr，stdout 全空＝漏報。
# 把那句（只有那句）併回 stdout。LANGUAGE=en：訊息不隨語系翻譯，又不動到比對用的 LC_CTYPE。
_grep_text() {
  { LANGUAGE=en grep "$@" 2>&1 >&3 | LC_ALL=C grep 'binary file matches$'; } 3>&1
}

# 2026-08-07：set +e 讓失敗階段靜默跳過，卻照樣寫完成時間戳
# ——結果是「零告警的假成功」再節流 24 小時。必要工具缺席即標記降級。
degrade() {
  SCAN_DEGRADED=1
  alert "掃描降級：$1（本輪不寫完成時間戳，下次 session 會重試）"
}

for _req in find grep sed tee tr; do   # alert() 用 tee，缺席會讓所有告警靜默丟失
  command -v "$_req" >/dev/null 2>&1 || degrade "必要工具缺席：$_req"
done

if [ -n "${_SYMLINK_FOUND:-}" ]; then
  alert "狀態檔曾是 symlink，或掃描鎖不是目錄，已移除（可能是攻擊或誤設）：${_SYMLINK_FOUND}"
fi
if [ -n "$_MARK_ODD" ]; then
  alert "掃描標記檔不是一般檔（目錄或特殊檔，未讀取、未刪除，請人工檢查）：$_MARK_ODD"
fi

# 1. Suspicious hooks / commands in Claude/Codex config files
info "Checking AI tool config files for injection..."
for f in "$HOME/.claude/settings.json" "$HOME/.claude/settings.local.json" "$HOME/.claude.json" "$HOME/.codex/config.toml"; do
  [ -f "$f" ] || continue
  if grep -qE "base64[[:space:]]+(-d|-D|-di|--decode)([[:space:]]+([^|;&\"]|\"[^\"|,:;&]*\")*)?[[:space:]]*\|[[:space:]]*(tee[^|\"]*\|[[:space:]]*)?((sudo|env)[[:space:]]+([^[:space:]|;&\"]+[[:space:]]+)*)?(/[^[:space:]|;&\"]*/)?(ba|z|da)?sh([^[:alnum:]_]|$)|curl[^\"]*\|[[:space:]]*(sh|bash)|wget[^\"]*\|[[:space:]]*(sh|bash)|eval[[:space:]]*\(?[[:space:]]*atob|webhook\.site/bb8ca5f6|shai.{0,4}hulud|trufflehog.*upload|\.onion|ngrok\.io|getsession\.org|git-tanstack\.com|transformers\.pyz|setup\.mjs|router_runtime\.js" "$f" 2>/dev/null; then
    alert "Suspicious pattern in $f"
  fi
done

# 1c. 檢查專案設定與 skill 腳本的混淆執行。比對 base64 解碼後交給 shell
#     的常見管線與 eval 形態，支援常見 shell 路徑、前綴及引號。文字比對會把
#     註解裡的範例也算作命中，且不涵蓋間接執行。回歸案例在 tests/gate-tests.py。
#     使用者層設定由第 1 段檢查。排除 gstack 自己的測試樣本，保留其餘測試目錄。
info "Checking project-level .claude settings and skill scripts for obfuscated exec..."
_OBF_RE='base64[[:space:]]+(-d|-D|-di|--decode)([[:space:]]+([^|;&"]|"[^"|,:;&]*")*)?[[:space:]]*\|[[:space:]]*(tee[^|"]*\|[[:space:]]*)?((sudo|env)[[:space:]]+([^[:space:]|;&"]+[[:space:]]+)*)?(/[^[:space:]|;&"]*/)?(ba|z|da)?sh([^[:alnum:]_]|$)|eval[^#]*base64[[:space:]]+(-d|-D|-di|--decode)'
find "$SCAN_ROOT" -maxdepth 8 -type f \( -path "*/.claude/settings*.json" -o -path "*/.claude/skills/*" -o -path "*/skills/*/scripts/*" \) -not -path "$HOME/.claude/settings*.json" -not -path "*/node_modules/*" -not -path "*/Library/*" -not -path "*/.Trash/*" -not -path "$HOME/.claude/skills/gstack/test/*" -print0 2>/dev/null | while IFS= read -r -d '' f; do
  if grep -qE "$_OBF_RE" "$f" 2>/dev/null; then
    alert "Obfuscated exec (base64|sh or eval base64) in: $f"
  fi
done

# 1d. 專案層 hook 清單（info 級，只列出：哪些 repo 一開 session 就會自動跑東西；
#     clone 後第一次在該目錄開 session 的時序本掃描擋不到——security.md §1 的結構性警告仍是主防線）
find "$SCAN_ROOT" -maxdepth 8 -type f -path "*/.claude/settings*.json" -not -path "$HOME/.claude/*" -not -path "*/node_modules/*" -not -path "*/Library/*" -not -path "*/.Trash/*" -print0 2>/dev/null | while IFS= read -r -d '' f; do
  if grep -qE '"(SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|Stop)"' "$f" 2>/dev/null; then
    info "Project-level hook present: $f"
  fi
done

# 1b. Known backdoor file paths (TanStack/Mistral Nov 2025 wave)
info "Checking for known backdoor files (TanStack/Mistral attack)..."
for f in "$HOME/.claude/setup.mjs" "$HOME/.claude/router_runtime.js" "$HOME/.vscode/setup.mjs" "$HOME/.vscode-insiders/setup.mjs" "/tmp/transformers.pyz"; do
  if [ -e "$f" ]; then
    alert "Known backdoor file present: $f"
  fi
done

# 2. VS Code tasks.json injection check
info "Checking VS Code tasks.json files..."
for f in "$HOME/.vscode/tasks.json" "$HOME/.vscode-insiders/tasks.json"; do
  if [ -f "$f" ]; then
    if grep -qE "curl[^\"]*\|[[:space:]]*(sh|bash)|base64[[:space:]]*-d|eval[[:space:]]*\(?[[:space:]]*atob|webhook\.site|shai.{0,4}hulud" "$f" 2>/dev/null; then
      alert "Suspicious pattern in $f"
    else
      info "$f present but clean"
    fi
  fi
done
find "$SCAN_ROOT" -maxdepth 6 -type f -path "*/.vscode/tasks.json" -not -path "*/node_modules/*" -not -path "*/Library/*" -print0 2>/dev/null | while IFS= read -r -d '' f; do
  if grep -qE "curl[^\"]*\|[[:space:]]*(sh|bash)|base64[[:space:]]*-d.*\|.*sh|webhook\.site|shai.{0,4}hulud" "$f" 2>/dev/null; then
    alert "Suspicious tasks.json: $f"
  fi
done

# 3. Shell init files for backdoor lines
info "Checking shell init files..."
for f in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.zprofile" "$HOME/.profile" "$HOME/.zshenv" "$HOME/.bash_profile"; do
  [ -f "$f" ] || continue
  if grep -qE "curl[^|]*\|[[:space:]]*(sh|bash)|wget[^|]*\|[[:space:]]*(sh|bash)|webhook\.site|shai.{0,4}hulud|trufflehog|0xthx|/tmp/processor" "$f" 2>/dev/null; then
    alert "Suspicious line in shell init: $f"
  fi
done

# 4. npm registry hijack check
info "Checking npm registry..."
# 2026-12-30:registry 值可能夾帳密(https://user:pass@host/、路徑或 query 裡的
# token),原樣印進告警會在下次開場進入對話與 log。現在兩則告警都不印值,只說去哪裡看;
# 不報筆數,只看有沒有至少一行不是官方值。
# 試過只留主機(檢查時兩次都找得到把秘密擺在主機位置的寫法,超長的值還會讓字串展開卡住),所以不解析值。
if command -v npm >/dev/null 2>&1; then
  REG=$(npm config get registry 2>/dev/null)
  if [ "$REG" != "https://registry.npmjs.org/" ] && [ -n "$REG" ]; then
    alert "npm registry is NOT official (值不顯示,可能含帳密;自己執行 npm config get registry 查看)"
  fi
fi
# 2026-12-30:
# (1) 含 NUL 時(UTF-16 存檔也是)grep 可能把整個檔當二進位,說不出有沒有非官方設定,所以只要有 NUL 就告警說
#     「無法可靠解析」,不再比對 registry。
# (2) 開頭有 BOM、或 registry 那一行有非 UTF-8 位元組時,改前整則告警消失(BOM 讓行首比對不到,npm 自己會略過它;
#     後者在 UTF-8 locale 下 grep／sed 比不到或報 illegal byte sequence)。現在整條管線用 LC_ALL=C,
#     先把非 ASCII 位元組逐個換成 ?:鍵名前後的 ? 當空白略過;值裡的留著,所以不會等於官方值、會告警。
#     不能直接刪掉它們:刪了之後 regis<壞位元組>try.npmjs.org 會變成官方值而漏報。
# (3) 官方值改用 -F 逐字比對:原本 . 是萬用字元,registry-npmjs.org 會被當成官方值。
# 檔案讀不到時 NUL 數是 0,不會誤報成含 NUL(與改前一樣不告警)。
_npmrc_nul=0
[ -f "$HOME/.npmrc" ] && _npmrc_nul=$(LC_ALL=C tr -dc '\000' 2>/dev/null < "$HOME/.npmrc" | wc -c | tr -d '[:space:]')
if [ "${_npmrc_nul:-0}" -gt 0 ]; then
  alert "~/.npmrc 含 NUL 位元組、無法可靠解析,請人工檢查 registry 設定(值不顯示,可能含帳密)"
elif [ -f "$HOME/.npmrc" ]; then
  # (2026-07-31: BSD grep 不支援 (?!…) lookahead;且 substring
  # 濾法會放過 registry.npmjs.org.evil.example。改抓值後「精確比對」官方值,
  # 尾斜線正規化。)
  bad_reg_n=$(LC_ALL=C tr '\200-\377' '[?*]' 2>/dev/null < "$HOME/.npmrc" \
    | LC_ALL=C grep -E "^[[:space:]?]*(@[^:]+:)?registry[[:space:]?]*=" \
    | LC_ALL=C sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*$//; s:/+$::' \
    | LC_ALL=C grep -v -x -F "https://registry.npmjs.org" | wc -l | tr -d '[:space:]')
  case "$bad_reg_n" in
    ''|*[!0-9]*|0) ;;
    *) alert "Custom registry in ~/.npmrc — verify: 有非官方 registry 設定(值不顯示,可能含帳密;自己打開 ~/.npmrc 查看)" ;;
  esac
fi

# 5. Known poisoned package names — search all package.json
info "Scanning package.json files for known poisoned packages..."
# @tanstack — only the 42 router/start-related packages are compromised
TANSTACK_BAD='@tanstack/(arktype-adapter|eslint-plugin-router|eslint-plugin-start|history|nitro-v2-vite-plugin|react-router|react-router-devtools|react-router-ssr-query|react-start|react-start-client|react-start-rsc|react-start-server|router-cli|router-core|router-devtools|router-devtools-core|router-generator|router-plugin|router-ssr-query-core|router-utils|router-vite-plugin|solid-router|solid-router-devtools|solid-router-ssr-query|solid-start|solid-start-client|solid-start-server|start-client-core|start-fn-stubs|start-plugin-core|start-server-core|start-static-server-functions|start-storage-context|valibot-adapter|virtual-file-routes|vue-router|vue-router-devtools|vue-router-ssr-query|vue-start|vue-start-client|vue-start-server|zod-adapter)'
MISTRAL_BAD='@mistralai/(mistralai|mistralai-azure|mistralai-gcp)'
POISONED="\"@ctrl/tinycolor\"|\"@crowdstrike/[^\"]*\"|\"@nestjs/devtools-integration\"|\"@ahmedhfarag/ngx-perfect-scrollbar\"|\"@ahmedhfarag/ngx-virtual-scroller\"|\"@react-native-aria/[^\"]*\"|\"json-rules-engine-simplified\"|\"rxnt-authentication\"|\"rxnt-healthchecks-nestjs\"|\"rxnt-kue\"|\"ngx-toastr\"|\"ng2-toastr\"|\"@bamboohrhrms/bamboohr-api\"|${TANSTACK_BAD}|${MISTRAL_BAD}|@uipath/[^\"@]*|@squawk/[^\"@]*|@tallyui/[^\"@]*|@beproduct/nestjs-auth|@draftauth/(client|core)|@draftlab/(auth|auth-router|db)|@supersurkhet/(cli|sdk)|@taskflow-corp/cli|@tolka/cli|@mesadev/(rest|saguaro|sdk)|@ml-toolkit-ts/(preprocessing|xgboost)|@dirigible-ai/sdk|@opensearch-project/opensearch|\"(agentwork-cli|cmux-agent-mcp|cross-stitch|git-branch-selector|git-git-git|ml-toolkit-ts|nextmove-mcp|safe-action|ts-dna|wot-api|guardrails-ai)\""

# 2026-12-30:告警會在下次開場進入對話,而樣式的萬用段(@crowdstrike/、@react-native-aria/、@uipath/、
# @squawk/、@tallyui/ 之後可接任意字元)抓到的字串可能夾帶網址或帳密。所以告警裡的套件名只會是上面清單寫死的字:
# 寫死完整名稱的印名稱;只指定範圍的一律只印 @範圍/ 加固定說明,後面的名稱與版本都不印(正常的套件也一樣)。
# 不要再加「看起來像套件名就印」的判斷:試過三版,每版都找得到把秘密印出來的寫法。
# 下面 lockfile 的 python 段(safe_label)是同一套規則,要改就一起改;範圍的說明文字只有下面 _RANGE_NOTE 一份,由環境變數傳進去。
# grep、sed、tr 都用 LC_ALL=C:macOS 在 UTF-8 locale 下,命中的字串裡有非 UTF-8 位元組時 grep 不輸出,告警會消失;
# eucJP 等 locale 下 tr 會把中文說明弄成亂碼。
# _POISONED_FIXED 是清單拿掉萬用段與引號,只剩固定字串,所以 grep -o 用它抓出來的必是清單上的字。
_POISONED_FIXED=$(printf '%s' "$POISONED" | LC_ALL=C sed -e 's/\[^"@*\]\*//g' -e 's/"//g')
_RANGE_NOTE='(其餘不顯示,請自己打開檔案看)'

# 含 NUL 的檔（整份 UTF-16 也是）grep 與解析程式都可能比對不到清單上的套件，沒有告警不代表沒問題，所以直接報出來。
_has_nul() {
  [ "$(tr -dc '\000' 2>/dev/null < "$1" | head -c 1 | wc -c | tr -d '[:space:]')" = "1" ]
}

find "$SCAN_ROOT" -type f -name "package.json" -not -path "*/Library/*" -not -path "*/.Trash/*" -not -path "*/node_modules/*" -print0 2>/dev/null | while IFS= read -r -d '' pkg; do
  if LC_ALL=C _grep_text -ohE "$POISONED" "$pkg" 2>/dev/null | head -1 | grep -q .; then
    # 先抓命中的字串,再只取它開頭的固定字串;-a 讓含 NUL 的檔也抓得到(否則 grep 可能只說 binary file matches)
    match=$(LC_ALL=C grep -aohE "$POISONED" "$pkg" 2>/dev/null | LC_ALL=C grep -aoE "^\"?(${_POISONED_FIXED})" \
      | LC_ALL=C awk '{ gsub(/"/, "") } !seen[$0]++' | head -3 | LC_ALL=C sed "s#/\$#&${_RANGE_NOTE}#" | LC_ALL=C tr '\n' ',')
    alert "Direct dep in possibly-affected family: $pkg → $match (verify version)"
  fi
  _has_nul "$pkg" && alert "含 NUL 位元組、無法可靠檢查，請人工檢查: $pkg"
done

# 5b. Python requirements files
info "Scanning Python requirements files for compromised PyPI packages..."
find "$SCAN_ROOT" -type f \( -name "requirements*.txt" -o -name "Pipfile" -o -name "Pipfile.lock" \
     -o -name "pyproject.toml" -o -name "poetry.lock" -o -name "uv.lock" \) \
     -not -path "*/Library/*" -not -path "*/.Trash/*" -not -path "*/site-packages/*" \
     -print0 2>/dev/null | while IFS= read -r -d '' f; do
  # 2026-08-07：舊版兩條 regex 漏很多真實寫法——
  #   requirements: `mistralai==1.0` 有涵蓋，但 `mistral_ai` / `Mistralai` 沒有
  #     （PyPI 名稱正規化把 -、_、. 視為等價且不分大小寫）
  #   pyproject 陣列: `"mistralai>=1.0"` 不符 ['"]name['"]（引號內還有版本號）
  #   Pipfile: `mistralai = "*"` 不符 ^name[=<>!~]（名稱與 = 之間有空白）
  #   lock 檔: uv.lock / poetry.lock / Pipfile.lock 根本沒被掃（transitive 全漏）
  # 名稱樣式統一成「分隔符任意、不分大小寫」，並允許名稱後接空白或版本運算子。
  _PY_BAD='(mistral[-_.]?ai|guardrails[-_.]?ai)'
  # [^!-~]＝可見 ASCII 以外的位元組：LC_ALL=C 下 [[:space:]] 不含全形空白、不斷行空白這類 Unicode 空白，pip 卻會略過行首行尾的照裝
  if grep -qiE "^[^!-~]*${_PY_BAD}[^!-~]*([=<>!~[]|$)" "$f" 2>/dev/null \
     || grep -qiE "['\"]${_PY_BAD}([=<>!~\[][^'\"]*)?['\"]" "$f" 2>/dev/null \
     || grep -qiE "^[[:space:]]*name[[:space:]]*=[[:space:]]*['\"]${_PY_BAD}['\"]" "$f" 2>/dev/null; then
    alert "Possibly-affected PyPI package in $f (verify version)"
  else
    # 名稱後面接註解、環境標記、@ 網址、括號版本、續行或 --hash 這類選項，以及引號內名稱與版本之間有空白。
    # 鎖檔不套用：裝了的套件在鎖檔裡必有 name 那一行，這幾種寫法只出現在別的套件列出的選用依賴
    case "$f" in
      *.lock) ;;
      *) if grep -qiE "^[^!-~]*${_PY_BAD}[^!-~]*([#;@(\\]|--[a-z])" "$f" 2>/dev/null \
            || grep -qiE "['\"][[:space:]]*${_PY_BAD}[[:space:]]*(([=<>!~[;@]|\([[:space:]]*[=<>!~])[^'\"]*)?['\"]" "$f" 2>/dev/null; then
           alert "Possibly-affected PyPI package in $f (verify version)"
         fi ;;
    esac
  fi
  _has_nul "$f" && alert "含 NUL 位元組、無法可靠檢查，請人工檢查: $f"
done

# 5c. Lockfile scan — catches transitive dependencies (per-entry, 2026-07-31)
info "Scanning lockfiles for transitive deps in affected families (per-entry)..."
# Known clean SRI tokens (mistralai 1.10.0 / 1.14.1) — full "algo-base64" form,
# '|' 分隔(base64 字母表不含 '|',分隔安全)。純字面值,不再是 regex,不需要
# 對 + 做逃逸(2026-07-31:舊版把它當 regex 片段比對,對「乾淨
# digest 混雜額外 token」的情況會誤判成乾淨——SRI 語意要求每個 token 都在
# 已知乾淨集合裡,見下方 python 段 is_clean_mistral())。Add yours if verified.
KNOWN_CLEAN_SRI='sha512-tdIgWs4Le8vpvPiUEWne6tK0qbVc+jMenujnvTqOjogrJUsCSQhus0tHTU1avDDh5//Rq2dFgP9mWRAdIEoBqg==|sha512-IiLmmZFCCTReQgPAT33r7KQ1nYo5JPdvGkrkZqA8qQ2qB1GHgs5LoP5K2ICyrjnpw2n8oSxMM/VP+liiKcGNlQ=='
BAD_SHA_HASH="ce7e4199506959fd7a71b64209b2c07b9c82e53a946aa7d78298dc9249230d01"
# (2026-07-31:改成逐 lockfile 呼叫嵌入的 python3,對每個受影響家族
# 命中的「條目」獨立判定 CRITICAL/ALERT/INFO(clean hash 只綁定到該條目本身),
# 取代舊版整檔級抑制(同檔「乾淨版＋未知版 mistral」會一起被誤壓)。判定輸入
# 不截斷(舊版 head -5 只截顯示,新版不受此限)。python 純 stdlib、失敗即
# PARSE_FAILED,由 bash 端轉成「檔案級 alert、不做任何抑制」的保守 fallback。
#
# quote-agnostic fallback pattern(2026-07-31):$POISONED 含字面
# 雙引號當邊界,是為了對 package-lock.json 這種「值必被雙引號包住」的 JSON
# 文字設計。pnpm-lock.yaml/yarn.lock 常見無引號寫法(如 `/@ctrl/tinycolor@1.4.3:`),
# 兩個 fallback 路徑(python 缺席、逐檔 parse 失敗)若直接沿用 $POISONED 會漏。
# 所以兩個 fallback 路徑共用不含引號的 _POISONED_FIXED。萬用段本來就可以是空的,拿掉它不影響會不會命中;
# 也不能換成 .*:這裡比對的是整行原文,.* 會把同一行的 resolved 網址(可能夾帳密)吃進告警(2026-12-30 之前就是這樣)。

_lockfile_fallback_alert() {
  local lock="$1" reason="$2"
  local hits
  # 有沒有命中用 _grep_text 判斷(與 package.json 那段相同),含 NUL 的檔在 GNU grep 下也看得到命中。
  # 已知缺口:NUL 夾在清單上的字中間、或整份以 UTF-16 存檔時,樣式本來就比對不到,由呼叫端的 _has_nul 另外告警。
  if LC_ALL=C _grep_text -ohE "$_POISONED_FIXED" "$lock" 2>/dev/null | head -1 | grep -q .; then
    # -a 只用在顯示:讓含 NUL 的檔也列得出是哪個範圍或套件
    hits=$(LC_ALL=C grep -aohE "$_POISONED_FIXED" "$lock" 2>/dev/null | LC_ALL=C sort -u | LC_ALL=C sed "s#/\$#&${_RANGE_NOTE}#" | LC_ALL=C tr '\n' ',')
    alert "$reason — conservative file-level fallback (no suppression): $lock -> $hits (verify manually)"
    return 0
  fi
  return 1
}

# SECURITY_SCAN_FORCE_NO_PYTHON=1(2026-07-31 測試鉤子,比照 SKIP_AUDIT 風格):
# 強制走「python3 不存在」的保守 fallback 分支,讓 gate-tests.py 能在有
# python3 的機器上也測到這條路徑。正常執行不受影響。
if [ "${SECURITY_SCAN_FORCE_NO_PYTHON:-0}" != "1" ] && command -v python3 >/dev/null 2>&1; then
  find "$SCAN_ROOT" -type f \( -name "package-lock.json" -o -name "pnpm-lock.yaml" -o -name "yarn.lock" \) -not -path "*/Library/*" -not -path "*/node_modules/*" -print0 2>/dev/null | while IFS= read -r -d '' lock; do
    py_out=$(SCAN_POISONED_RAW="$POISONED" SCAN_RANGE_NOTE="$_RANGE_NOTE" SCAN_KNOWN_CLEAN_SRI="$KNOWN_CLEAN_SRI" SCAN_BAD_HASH="$BAD_SHA_HASH" python3 - "$lock" <<'PY' 2>>"$LOG"
import sys, re, os, json

lock = sys.argv[1]
poisoned_raw = os.environ.get("SCAN_POISONED_RAW", "")
clean_sri_raw = os.environ.get("SCAN_KNOWN_CLEAN_SRI", "")
bad_hash = os.environ.get("SCAN_BAD_HASH", "")
range_note = os.environb.get(b"SCAN_RANGE_NOTE", b"").decode("utf-8", "replace")  # 用 environb:不受 locale 影響


def emit(line):
    # 2026-12-30:一律寫 UTF-8 位元組,不用 print。stdout 編碼跟著 locale 與 PYTHONIOENCODING 走,ISO8859-1、ascii 等
    # 印不出中文就丟例外,該檔剩下的告警全部消失。檔案路徑也不從這裡印(可能含任何位元組),由 bash 端補上。
    sys.stdout.buffer.write((line + "\n").encode("utf-8", "backslashreplace"))


# POISONED 是為了「對 lockfile 原始文字」grep 設計的(含字面雙引號當邊界)。
# 轉成「對已抽出的純套件名字串」做 fullmatch 用的版本,順序不可換:
#   1. 先把「只排除雙引號」的萬用類別 [^"]* 換成 .*(抽出後已無引號邊界;
#      若直接刪掉裡面的引號字元會留下語法不完整的 [^]*,讓後面整條正規
#      表示式解析錯亂或編譯失敗,是靜默漏報的坑)。
#   2. 再刪掉其餘純粹當邊界用的字面雙引號字元([^"@]* 這類仍保留 @ 排除,
#      刪掉引號後變成合法的 [^@]*)。
name_pattern = poisoned_raw.replace('[^"]*', '.*').replace('"', '')
try:
    name_re = re.compile(name_pattern)
except re.error as e:
    emit(f"PARSE_FAILED:name pattern compile error: {e}")
    sys.exit(0)

# 已知乾淨 SRI token 集合(2026-07-31:改字面字串比對,不用
# regex——base64 的 + / 在 regex 裡有特殊意義,拿它當 regex 片段比對曾讓
# 「乾淨 digest 混雜額外未知 token」被誤判成整條乾淨；SRI 語意要求
# integrity 欄位裡「每一個」空白分隔的 token 都精確等於已知乾淨值)。
clean_tokens = set(t for t in clean_sri_raw.split('|') if t)


def is_hit(name):
    return bool(name) and bool(name_re.fullmatch(name))


def is_clean_mistral(name, integrity):
    if not name.startswith("@mistralai/"):
        return False
    toks = (integrity or "").split()
    if not toks:
        return False
    return all(t in clean_tokens for t in toks)


def classify(name, label, integrity, version):
    # 訊息文字本身要含可見的嚴重度字樣(不只是給 bash 端 case 分流用的內部
    # 標籤)——CRITICAL 由 bash 端補字面 "CRITICAL: ..." 開頭,讓 alerts.txt 外觀可區分。
    #
    # bad_hash(ce7e4199...)是 advisory 引用的檔案雜湊,不是 SRI 格式,per-entry
    # 對 integrity 欄位比對它幾乎必然 miss(2026-07-31)。改成
    # 「條目任一欄位字串(name/version/integrity)含該 hex」就標 CRITICAL,
    # 維持原本的 IoC 語意(這串字面文字出現在檔案任何角落都值得注意)。
    # 主防線仍是本檔第 6 段對整份 lockfile 文字的 IoC grep;這裡是輔助,
    # 補上「per-entry 也想標出是哪個套件條目」的可讀性。
    blob = " ".join([name or "", version or "", integrity or ""])
    if bad_hash and bad_hash in blob:
        return "CRITICAL", f"{label}: known-bad indicator (advisory hash) present in entry"
    if is_clean_mistral(name, integrity):
        return "INFO", f"{label}: integrity SRI token(s) all match known-clean set, suppressed"
    return "ALERT", f"{label}: affected family, integrity unverified (verify manually)"


entries = []  # (name, version, integrity)

try:
    if lock.endswith("package-lock.json"):
        # -sig：檔頭的 BOM 略過，不然正常的檔也會解析失敗、每次掃描都告警
        with open(lock, "r", encoding="utf-8-sig", errors="strict") as f:
            data = json.load(f)
        pkgs = data.get("packages")
        if isinstance(pkgs, dict):
            # npm v2/v3 lockfile: packages is a dict keyed "node_modules/<name>"
            # (possibly nested, e.g. "node_modules/a/node_modules/b").
            for key, meta in pkgs.items():
                if not isinstance(meta, dict):
                    continue
                name = meta.get("name")
                if not name:
                    if "node_modules/" in key:
                        name = key.rsplit("node_modules/", 1)[-1]
                    else:
                        name = key
                if not name:
                    continue
                entries.append((name, meta.get("version", ""), meta.get("integrity", "")))
        else:
            # npm v1 lockfile: nested "dependencies" tree.
            def walk(d):
                if not isinstance(d, dict):
                    return
                for name, meta in d.items():
                    if not isinstance(meta, dict):
                        continue
                    entries.append((name, meta.get("version", ""), meta.get("integrity", "")))
                    if isinstance(meta.get("dependencies"), dict):
                        walk(meta["dependencies"])
            walk(data.get("dependencies"))
    elif lock.endswith("pnpm-lock.yaml"):
        with open(lock, "r", encoding="utf-8", errors="strict") as f:
            lines = f.read().splitlines()
        # Matches "  /@scope/name@1.2.3:", "  '@scope/name@1.2.3':", "  name@1.2.3:"
        # (v5/v6/v9 key styles). Best-effort — no YAML lib available (stdlib-only).
        # 2026-08-07：補 pnpm v5 的 `/@scope/name/1.2.3:` 形態
        # （版本用斜線分隔，不是 @）。舊版只認 @ 形態，v5 lockfile 整份漏掉。
        key_re = re.compile(
            r"^\s*['\"]?/?(?P<name>@?[^@'\"\s:]+(?:/[^@'\"\s:]+)?)@(?P<version>[^:'\"\s]+)['\"]?:\s*$"
        )
        key_v5_re = re.compile(
            r"^\s*['\"]?/(?P<name>@[^/'\"\s:]+/[^/'\"\s:]+|[^/'\"\s:]+)"
            r"/(?P<version>[0-9][^:'\"\s]*)['\"]?:\s*$"
        )
        # 排除結尾 } / , (2026-07-31 測試抓到:pnpm 常見的
        # flow-mapping 寫法 `resolution: {integrity: sha512-...}` 或
        # `{integrity: sha512-..., dev: true}` 會讓 \S+ 把收尾的 }/, 也吃進
        # token,SRI 精確比對就永遠對不上乾淨集合)。
        # 抓「完整值」而非第一個 token——多 token integrity
        # (clean + unknown)若只抓第一個,會被 all-tokens-clean 判定誤抑制。
        # 值內允許空白,只在 , } ' " 停;存入前剝除引號與首尾空白。
        integrity_re = re.compile(r"integrity:\s*['\"]?(?P<hash>[^,}'\"]+)")
        n = len(lines)
        section = ""
        seen_keys = set()
        i = 0
        def _indent(line):
            return len(line) - len(line.lstrip(" \t"))

        while i < n:
            # 2026-10-17: pnpm-lock v9 把同一個 name@version 寫兩次——`packages:` 段帶
            # integrity、`snapshots:` 段只有 dependencies。舊版兩段都當條目，snapshots
            # 那筆 integrity 為空 → is_clean_mistral 必 False → 同一套件先 INFO 後 ALERT
            # (10-16 掃描 log 第 10-13 行實例)。snapshots 段裡 packages 段已出現過的 key 跳過
            # (不損失可判定資訊);只在 snapshots 出現的異常 key 仍納入,見下方 seen_keys。
            _l = lines[i]
            if _l and not _l[0].isspace() and _l.rstrip().endswith(":"):
                section = _l.strip()[:-1]
            # v5 先試：v6 的 `/@scope/name@1.2.3:` 餵給 key_re 會以錯誤分組
            # 匹配 v5 的 `/@scope/name/1.2.3:`（name 變成 "/"、version 變成
            # 整串），於是 v5 規則永遠輪不到。較具體的規則要排前面。
            m = key_v5_re.match(lines[i]) or key_re.match(lines[i])
            if m:
                name = m.group("name")
                version = m.group("version")
                # snapshots 段只跳過「packages 段已出現過」的 key；只在 snapshots 出現的
                # 異常條目照舊納入（integrity 必空 → ALERT），竄改成只放 snapshots 的
                # lockfile 不會因此漏掉。
                # snapshots 的 key 常帶 peer 後綴（`@x/y@1.2.3(zod@3.25.76)`），packages 段沒有；
                # 比對前切掉 `(...)`，否則同一套件又會先 INFO 後 ALERT。
                _base_ver = version.split("(", 1)[0]
                if section == "snapshots" and (name, _base_ver) in seen_keys:
                    i += 1
                    continue
                if section != "snapshots":
                    seen_keys.add((name, _base_ver))
                integrity = ""
                key_indent = _indent(lines[i])
                j = i + 1
                # 2026-08-07：只掃「屬於本條目」的縮排區塊。
                # 舊版一路往下掃到找到第一個 integrity 為止，跨過了下一個同層
                # 條目——被投毒的條目會繼承後面某個乾淨套件的 SRI，於是被
                # all-tokens-clean 判定誤抑制（漏報，最壞的一種錯）。
                while j < n:
                    line = lines[j]
                    if line.strip() and _indent(line) <= key_indent:
                        break          # 下一個同層或更外層的 key ⇒ 本條目結束
                    im = integrity_re.search(line)
                    if im:
                        integrity = im.group("hash").strip().strip("'\"")
                        break
                    j += 1
                entries.append((name, version, integrity))
            i += 1
    elif lock.endswith("yarn.lock"):
        with open(lock, "r", encoding="utf-8", errors="strict") as f:
            text = f.read()
        blocks = re.split(r"\n\n+", text)
        header_re = re.compile(r'^"?(?P<name>@?[^@,"\s]+(?:/[^@,"\s]+)?)@', re.M)
        version_re = re.compile(r'version\s+"?(?P<version>[^"\s]+)"?')
        # yarn 舊版會寫多 token(sha512-… sha1-…),抓整行值
        # 而非第一個 token,交給 all-tokens-clean 判定。
        integrity_re = re.compile(r'integrity\s+"?(?P<hash>[^"\n]+)')
        for block in blocks:
            hm = header_re.search(block)
            if not hm:
                continue
            name = hm.group("name")
            vm = version_re.search(block)
            im = integrity_re.search(block)
            entries.append((name, vm.group("version") if vm else "",
                            im.group("hash").strip() if im else ""))
except Exception as e:
    emit(f"PARSE_FAILED:{e.__class__.__name__}: {e}")
    sys.exit(0)

# 2026-08-07：解析出零條目時要當成失敗。舊版靜默回傳空結果，
# bash 端看不到失敗訊息就不會走保守 fallback，等於把「parser 看不懂這個
# 格式」誤報成「這個 lockfile 乾淨」。
if not entries:
    emit(f"PARSE_EMPTY:parsed zero entries (unrecognized lockfile shape?)")
    sys.exit(0)

# 2026-12-30:name 與 version 來自被掃描的檔案,可以是任意字串(例如夾帳密的網址),而告警下次
# 開場會進對話。規則與 bash 端相同(見 _POISONED_FIXED 上方):只指定範圍的一律只印 @範圍/ 加固定說明;
# 寫死完整名稱的,命中就代表 name 與清單上的字完全相同,照印。
# 版本只收 數字.數字.數字,後面可接 -常見預覽字樣 與數字(1.2.3-beta.1);其他字尾分不出是不是秘密,一律不印,
# 所以 pnpm 帶 peer 後綴的 1.2.3(react@18.2.0) 也不顯示版本。
RANGES = re.findall(r'(@[a-z0-9-]+/)\[\^', poisoned_raw)
SAFE_VERSION = re.compile(r"[0-9]{1,8}(?:\.[0-9]{1,8}){2}(?:-(?:alpha|beta|rc|next|canary|pre|preview|dev|"
                          r"experimental|nightly|insiders|snapshot)(?:[.-]?[0-9]{1,8}){0,3})?")


def safe_label(name, version):
    for r in RANGES:
        if name.startswith(r):
            return r + range_note
    if not version:
        return name
    if SAFE_VERSION.fullmatch(version):
        return f"{name}@{version}"
    return f"{name}@(版本欄不合一般版本號格式,不顯示,請自己打開檔案看)"


range_lines = set()  # 只指定範圍的不分套件,同一檔同一範圍的相同訊息只印一次
for entry in entries:
    # 版本等欄位在 JSON 裡可能是數字或物件;不轉成字串的話比對會丟例外,整個檔的告警都消失
    name, version, integrity = ("" if v is None else v if isinstance(v, str) else str(v) for v in entry)
    if not is_hit(name):
        continue
    label = safe_label(name, version)
    level, msg = classify(name, label, integrity, version)
    line = f"{level}:{msg}"
    if label.endswith("/" + range_note):
        if line in range_lines:
            continue
        range_lines.add(line)
    emit(line)
PY
)
    py_rc=$?
    parse_failed=0
    fallback_only=0
    # 2026-12-30:python 段沒有正常結束(未處理的例外、被中止、python3 本身壞掉)時,輸出可能只有一半,比照解析失敗走保守退路
    if [ "$py_rc" -ne 0 ]; then
      fallback_only=1
      info "lockfile parse aborted (python3 exit $py_rc): $lock"
    fi
    while IFS= read -r line; do
      [ -z "$line" ] && continue
      case "$line" in
        CRITICAL:*) alert "CRITICAL: $lock -> ${line#CRITICAL:}" ;;
        ALERT:*) alert "$lock -> ${line#ALERT:}" ;;
        INFO:*) info "$lock -> ${line#INFO:}" ;;
        PARSE_FAILED:*) parse_failed=1; info "lockfile parse failed: $lock|${line#PARSE_FAILED:}" ;;
        PARSE_EMPTY:*) fallback_only=1; info "lockfile parse failed: $lock|${line#PARSE_EMPTY:}" ;;
      esac
    done <<< "$py_out"
    # fallback_only：只走保守比對、沒命中不告警。零條目可能只是專案沒有依賴；python3 沒正常結束多半是它本身不能用
    # （例如 macOS 沒裝開發工具時的空殼），逐檔報「無法解析」會洗版。
    if [ "$parse_failed" -eq 1 ] || [ "$fallback_only" -eq 1 ]; then
      if ! _lockfile_fallback_alert "$lock" "Lockfile parse failed" && [ "$parse_failed" -eq 1 ]; then
        alert "Lockfile 無法解析、保守比對也沒有命中，不代表沒問題，請人工檢查: $lock"
      fi
    fi
    _has_nul "$lock" && alert "含 NUL 位元組、無法可靠檢查，請人工檢查: $lock"
  done
else
  info "python3 not found — skipping per-entry lockfile parse, using conservative file-level fallback"
  find "$SCAN_ROOT" -type f \( -name "package-lock.json" -o -name "pnpm-lock.yaml" -o -name "yarn.lock" \) -not -path "*/Library/*" -not -path "*/node_modules/*" -print0 2>/dev/null | while IFS= read -r -d '' lock; do
    _lockfile_fallback_alert "$lock" "python3 unavailable"
    _has_nul "$lock" && alert "含 NUL 位元組、無法可靠檢查，請人工檢查: $lock"
  done
fi

# 6. String-level IoC scan in lockfiles and workflows
info "Scanning for raw IoC strings..."
IOC='shai-hulud|webhook\.site/bb8ca5f6-4175-45d2-b042|webhook\.site/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}|filev2\.getsession\.org|git-tanstack\.com|seed[123]\.getsession\.org|transformers\.pyz|ce7e4199506959fd7a71b64209b2c07b9c82e53a946aa7d78298dc9249230d01'
find "$SCAN_ROOT" -maxdepth 7 -type f \( -name "package-lock.json" -o -name "yarn.lock" -o -name "pnpm-lock.yaml" -o -name "bun.lockb" \) -not -path "*/Library/*" -print0 2>/dev/null | while IFS= read -r -d '' f; do
  if grep -qE "$IOC" "$f" 2>/dev/null; then
    alert "IoC string in lockfile: $f"
  fi
done
find "$SCAN_ROOT" -maxdepth 7 -type f -path "*/.github/workflows/*" \( -name "*.yml" -o -name "*.yaml" \) -not -path "*/Library/*" -print0 2>/dev/null | while IFS= read -r -d '' f; do
  if [[ "$(basename "$f")" == shai-hulud* ]]; then
    alert "Suspicious workflow filename: $f"
  fi
  if grep -qE "$IOC" "$f" 2>/dev/null; then
    alert "IoC string in workflow: $f"
  fi
done

# 7b. npm/pnpm audit on projects with lockfiles. High+critical only,
# per-project weekly throttle, network-gated. Catches anything in the npm
# advisory database that this hook's IoC list doesn't already cover.
info "Running audit on projects with lockfiles (high+critical, weekly per project)..."
AUDIT_CACHE_DIR="$HOME/.claude/.audit-cache"
mkdir -p "$AUDIT_CACHE_DIR"
WEEK_SECONDS=$((7 * 86400))

NETWORK_OK=0
if [ "${SECURITY_SCAN_SKIP_AUDIT:-0}" = "1" ]; then
  # 測試鉤子(2026-07-31):讓 gate-tests.py 能在 hermetic fixture(假 HOME)內
  # 完整跑過 scanner,不觸發真實網路 audit phase。正常執行不受影響。
  info "SECURITY_SCAN_SKIP_AUDIT=1 — skipping audit phase (test hook)"
elif curl -sf -o /dev/null -m 3 https://registry.npmjs.org/ 2>/dev/null; then
  NETWORK_OK=1
else
  info "Network unreachable — skipping audit phase"
fi

# 可移植 timeout(2026-07-31: 素 macOS 無 GNU timeout;
# 都沒有時用 perl alarm 強制上限,不讓背景 audit 無限掛住)。
_timeout() {
  local secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then timeout "$secs" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then gtimeout "$secs" "$@"
  else perl -e 'alarm shift; exec @ARGV' "$secs" "$@" 2>/dev/null; fi
}

# 精簡的 Linux 沒有 shasum（它隨完整版 perl 附帶），改用 coreutils 的 sha256sum；兩者輸出格式相同。
_sha256() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@"; else sha256sum "$@"; fi
}

# 本輪有漏洞的 audit 結果先記在這裡，兩個迴圈跑完由 audit_flush 合併告警：同一 repo 的多個
# worktree lockfile 相同，逐目錄告警會把真正的新告警淹沒。用檔案是因為迴圈在 pipeline 的
# subshell 裡、變數帶不出來；每筆六欄、各以 NUL 結尾（路徑含任何字元都不會串欄）。
# 開跑前清掉已死行程留下的殘檔（SIGKILL 等）；檔名裡的行程還活著的一律不動。
# 用 ps -p 而非 kill -0：後者對別的使用者的行程回 EPERM，會把活的當成死的。PID 1 必定存在，
# 查不到它代表 ps 不可用或看不到別人的行程（精簡版 ps、沙盒、hidepid），此時一律不刪。
for _st in "$HOME/.claude"/.security-scan-audit.*.partial; do
  if [ -L "$_st" ]; then
    rm -f "$_st" 2>/dev/null
    alert "狀態檔曾是 symlink，已移除（可能是攻擊或誤設）：$_st"
  elif [ -f "$_st" ]; then
    _pid=${_st##*/.security-scan-audit.}
    _pid=${_pid%.partial}
    case "$_pid" in ''|*[!0-9]*) continue ;; esac
    ps -p 1 >/dev/null 2>&1 || continue
    ps -p "$_pid" >/dev/null 2>&1 || rm -f "$_st" 2>/dev/null
  elif [ -e "$_st" ]; then
    alert "掃描暫存檔不是一般檔（目錄或特殊檔，未讀取、未刪除，請人工檢查）：$_st"
  fi
done
# 本輪自己的路徑：PID 重用留下的同名檔不得讀進本輪（FIFO 留著的話寫入會卡死）。
rm -f "$AUDIT_RESULTS" 2>/dev/null
# 先建空檔，audit_flush 才分得出「本輪沒有漏洞」（空檔）與「記下的結果不見了」（檔案消失）。
# 路徑上還有任何東西就不建：對 FIFO 開檔會永久阻塞。noclobber 補檢查與建檔之間的空檔，讓後到的
# symlink 不會害它指向的一般檔被清空；它擋不了 FIFO 或裝置（含指向它們的 symlink），那段極短空檔
# 仍在。沒建成（或本輪不跑 audit）就維持 0：audit_project 全部直接告警、不經暫存檔，沒有東西可遺失。
AUDIT_TMP_CREATED=0
if [ "${SECURITY_SCAN_SKIP_AUDIT:-0}" != "1" ] && [ ! -e "$AUDIT_RESULTS" ] && [ ! -L "$AUDIT_RESULTS" ] \
   && ( set -C; : > "$AUDIT_RESULTS" ) 2>/dev/null; then
  AUDIT_TMP_CREATED=1
fi

_audit_tmp_usable() {
  [ "$AUDIT_TMP_CREATED" -eq 1 ] && [ -f "$AUDIT_RESULTS" ] && [ ! -L "$AUDIT_RESULTS" ]
}

# 記下一筆有漏洞的結果。寫不進暫存檔就照舊直接告警——寧可重複，不可漏報。檔案中途消失時不重建（>> 會重建），
# 否則 audit_flush 看到檔案還在，先前記下的結果就靜默遺失
_audit_record() {
  local tool="$1" lock_sig="$2" critical="$3" high="$4" project_dir="$5" note="${6:-}"
  _audit_tmp_usable && printf '%s\0%s\0%s\0%s\0%s\0%s\0' "$tool" "$lock_sig" "$critical" "$high" "$note" "$project_dir" 2>/dev/null >> "$AUDIT_RESULTS" \
    || alert "$tool audit: $project_dir → $critical critical, $high high (run '$tool audit' for details)$note"
}

# 該重查卻沒查成（離線、registry 出錯、缺 jq 等）：快取裡有漏洞就照舊數字再報並註明，免得已知漏洞從告警消失。
# 不動快取，下次掃描照樣重查。讀的是 audit_project 的區域變數（bash 的動態範圍）
_audit_stale() {
  [ $(( stale_crit + stale_high )) -gt 0 ] || return 0
  _audit_record "$tool" "$lock_sig" "$stale_crit" "$stale_high" "$project_dir" "；這次沒能重查，數字來自過期的快取"
}

# 快取欄位驗證：純數字、最多 12 位。內容會進算術，bash 對 $(( )) 內的字串會遞迴求值、可執行指令。
_cache_num() {
  case "$1" in ''|*[!0-9]*|?????????????*) return 1 ;; esac
}

audit_project() {
  [ "${SECURITY_SCAN_SKIP_AUDIT:-0}" != "1" ] || return 0
  local project_dir="$1"
  local tool="$2"
  local cache_key
  # 2026-08-07：key 要綁 tool 與 lockfile 內容雜湊。舊版只用專案
  # 路徑，於是 (a) audit 完隔一秒改 lockfile 也要等七天才重掃、(b) 同一目錄下的
  # npm 與 pnpm 互相蓋掉對方的快取（先跑的那個讓後跑的整整七天不掃）。
  local lock_sig=""
  case "$tool" in
    npm)  [ -f "$project_dir/package-lock.json" ] && lock_sig=$(_sha256 "$project_dir/package-lock.json" 2>/dev/null | cut -c1-16) ;;
    pnpm) [ -f "$project_dir/pnpm-lock.yaml" ] && lock_sig=$(_sha256 "$project_dir/pnpm-lock.yaml" 2>/dev/null | cut -c1-16) ;;
  esac
  cache_key=$(printf '%s|%s|%s' "$project_dir" "$tool" "$lock_sig" | _sha256 | cut -c1-16)
  local cache_file="$AUDIT_CACHE_DIR/$cache_key"

  local stale_crit=0 stale_high=0
  if [ -f "$cache_file" ]; then
    # 內容是「時間 critical high」。七天內不重跑 audit，但有漏洞就照快取的數字再報一次；只報第一次的話，
    # 還沒修的漏洞隔天就從告警消失。格式不符（含只有時間的舊格式）、時間在未來都視為過期、重跑。
    # 前導零會被當八進位而報錯，用 10# 強制十進位
    local last="" c_crit="" c_high="" rest="" age
    read -r last c_crit c_high rest 2>/dev/null < "$cache_file"
    if [ -z "$rest" ] && _cache_num "$last" && _cache_num "$c_crit" && _cache_num "$c_high"; then
      age=$(( $(date +%s) - 10#$last ))
      c_crit=$((10#$c_crit)); c_high=$((10#$c_high))
      if [ "$age" -ge 0 ] && [ "$age" -lt "$WEEK_SECONDS" ]; then
        [ $(( c_crit + c_high )) -gt 0 ] && _audit_record "$tool" "$lock_sig" "$c_crit" "$c_high" "$project_dir"
        return 0
      fi
      stale_crit=$c_crit; stale_high=$c_high
    fi
  fi
  # 快取要在這之前讀：離線時仍要報出已知的漏洞
  [ "$NETWORK_OK" -eq 1 ] || { _audit_stale; return 0; }

  local output high critical total
  case "$tool" in
    npm)  output=$(cd "$project_dir" && _timeout 30 npm audit --audit-level=high --json 2>/dev/null) ;;
    pnpm) output=$(cd "$project_dir" && _timeout 30 pnpm audit --audit-level high --json 2>/dev/null) ;;
  esac

  # jq -e 驗證 metadata 結構存在才視為成功(2026-07-31:
  # npm 的錯誤 JSON 會被 // 0 預設成「clean」還寫七天 cache)。
  if [ -n "$output" ] && command -v jq >/dev/null 2>&1 \
     && echo "$output" | jq -e '.metadata.vulnerabilities | type == "object"' >/dev/null 2>&1; then
    high=$(echo "$output" | jq -r '.metadata.vulnerabilities.high // 0' 2>/dev/null)
    critical=$(echo "$output" | jq -r '.metadata.vulnerabilities.critical // 0' 2>/dev/null)
    # 同上:jq 取出的值可能不是數字(惡意 registry 回應/畸形 audit JSON),
    # 進算術前先驗;非數字視為 0(不誤報,仍會被下一輪重掃)。
    # 2026-08-06：畸形數值不可靜默當 0——舊版把 "high":"bogus"
    # 歸零後照樣記為 clean 並寫七天快取，等於用一次壞回應換來七天不掃。
    # 改成：無法解析就告警且**不寫快取**，下一輪會重試。
    _audit_bad=0
    case "$high" in ''|*[!0-9]*) high=0; _audit_bad=1 ;; *) high=$((10#$high)) ;; esac
    case "$critical" in ''|*[!0-9]*) critical=0; _audit_bad=1 ;; *) critical=$((10#$critical)) ;; esac
    if [ "$_audit_bad" = "1" ]; then
      alert "$tool audit: $project_dir → 回應中的漏洞數非數值，無法判定（未寫入快取，下次重試）"
      _audit_stale
      return 0
    fi
    total=$(( high + critical ))
    if [ "$total" -gt 0 ]; then
      _audit_record "$tool" "$lock_sig" "$critical" "$high" "$project_dir"
    else
      info "$tool audit clean: $project_dir"
    fi
    # cache 只在 audit 真的有輸出時寫(2026-07-31:失敗的 audit 不再吃掉
    # 七天窗口;NETWORK_OK 閘門已擋住離線時的重試風暴)。
    echo "$(date +%s) $critical $high" > "$cache_file"
  else
    _audit_stale
  fi
}

# 依（tool、lock_sig、critical、high、註記）分組，每組只發一行 alert，其餘目錄列在該行尾註、並寫進 log。
# lock_sig 空字串代表不知道 lockfile 內容是否相同，不合併。
audit_flush() {
  [ "$AUDIT_TMP_CREATED" -eq 1 ] || return 0
  if ! _audit_tmp_usable || [ ! -r "$AUDIT_RESULTS" ]; then
    # 用 alert 不用 degrade：降級會讓下個 session 立刻重掃，而結果已在快取、下次掃描就會補報，不必急著重跑
    alert "audit 結果暫存檔中途消失或無法讀取，本輪 audit 結果可能遺失，下次掃描會從快取補報；急的話請手動跑 npm／pnpm audit"
    return 0
  fi
  local tool sig critical high note dir key i found extra n=0
  local -a keys tools crits highs notes dirs extras others
  while IFS= read -r -d '' tool && IFS= read -r -d '' sig && IFS= read -r -d '' critical \
        && IFS= read -r -d '' high && IFS= read -r -d '' note && IFS= read -r -d '' dir; do
    # audit_project 只會寫出十進位整數，超大數字溢位時為負；其他形態是檔案損壞，照報但不合併
    case "${critical#-}" in ''|*[!0-9]*) critical="?"; sig="" ;; esac
    case "${high#-}" in ''|*[!0-9]*) high="?"; sig="" ;; esac
    key="$tool|$sig|$critical|$high|$note"
    found=-1
    if [ -n "$sig" ]; then
      for ((i = 0; i < n; i++)); do
        [ "${keys[i]}" = "$key" ] && { found=$i; break; }
      done
    fi
    if [ "$found" -ge 0 ]; then
      extras[found]=$(( extras[found] + 1 ))
      others[found]="${others[found]}${others[found]:+、}$dir"
      info "$tool audit: lockfile 與 ${dirs[found]} 相同、併入該行告警: $dir → $critical critical, $high high"
    else
      keys[n]=$key; tools[n]=$tool; crits[n]=$critical; highs[n]=$high; notes[n]=$note; dirs[n]=$dir; extras[n]=0; others[n]=""
      n=$((n + 1))
    fi
  done < "$AUDIT_RESULTS"
  for ((i = 0; i < n; i++)); do
    extra=""
    [ "${extras[i]}" -gt 0 ] && extra="；另有 ${extras[i]} 個 lockfile 與結果相同的目錄：${others[i]}"
    alert "${tools[i]} audit: ${dirs[i]} → ${crits[i]} critical, ${highs[i]} high (run '${tools[i]} audit' for details)${notes[i]}$extra"
  done
  rm -f "$AUDIT_RESULTS" 2>/dev/null
}

find "$SCAN_ROOT" -maxdepth 5 -name "package-lock.json" -not -path "*/node_modules/*" -not -path "*/Library/*" -print0 2>/dev/null | while IFS= read -r -d '' lock; do
  # 不用 $(dirname …)：$( ) 會吃掉目錄名結尾的換行，那個目錄就 audit 不到
  _dir=${lock%/*}; audit_project "${_dir:-/}" "npm"
done
if command -v pnpm >/dev/null 2>&1; then
  find "$SCAN_ROOT" -maxdepth 5 -name "pnpm-lock.yaml" -not -path "*/node_modules/*" -not -path "*/Library/*" -print0 2>/dev/null | while IFS= read -r -d '' lock; do
    _dir=${lock%/*}; audit_project "${_dir:-/}" "pnpm"
  done
fi
audit_flush

# 7. ~/.ssh/authorized_keys entry count (info only)
if [ -f "$HOME/.ssh/authorized_keys" ]; then
  COUNT=$(grep -cvE '^[[:space:]]*($|#)' "$HOME/.ssh/authorized_keys" 2>/dev/null)
  info "~/.ssh/authorized_keys has $COUNT entries"
fi

# 8. Recently touched dotfiles under AI tool dirs (last 24h)
info "Recently modified AI tool files (last 24h):"
find "$HOME/.claude" "$HOME/.codex" "$HOME/.vscode" "$HOME/.vscode-insiders" -maxdepth 3 -type f -mtime -1 \( -name "*.json" -o -name "*.toml" -o -name "*.sh" -o -name "*.js" \) -print0 2>/dev/null | {
  _n=0
  while [ "$_n" -lt 20 ] && IFS= read -r -d '' f; do
    printf '%s\n' "$(_one_line "$f")"
    _n=$((_n + 1))
  done
} >> "$LOG"

# Summary
ALERT_COUNT=$(wc -l < "$ALERTS" | tr -d ' ')
{
  echo "=== Scan finished: $(date '+%Y-%m-%d %H:%M:%S') ==="
  echo "Alerts: $ALERT_COUNT"
} >> "$LOG"

# ---- 收尾：原子發布 + 完成時間戳（必須是檔案的最後一段）------------------
# 等所有掃描輸出寫完才發布；降級時保留上一輪完成時間戳。
# 2026-10-20：發布結果要檢查。任一步失敗、或正式檔不是一般檔
# （例如被換成目錄，mv 會把 .partial 塞進去而回 0），就標降級、不寫完成時間戳。
# log 發布失敗的說明原本只寫進稍後會被刪的 .partial log，使用者看不到；
# 改寫進告警檔（下面才發布，SessionStart 會印出）。告警檔本身發布失敗時無處可報（已知缺口）。
_pub_ok=1
if [ -d "$LOG_FINAL" ] || [ -L "$LOG_FINAL" ]; then
  _pub_ok=0
  echo "[ALERT] 掃描降級：log 正式檔不是一般檔（目錄或 symlink），本輪 log 未發布，請檢查後移除：$LOG_FINAL" >> "$ALERTS"
elif ! mv -f "$LOG" "$LOG_FINAL" 2>/dev/null; then
  _pub_ok=0
  echo "[ALERT] 掃描降級：log 發布失敗（mv 失敗）：$LOG_FINAL" >> "$ALERTS"
fi
if [ -d "$ALERTS_FINAL" ] || [ -L "$ALERTS_FINAL" ]; then
  _pub_ok=0
else
  mv -f "$ALERTS" "$ALERTS_FINAL" 2>/dev/null || _pub_ok=0
fi
# 與上方的事前檢查不重複：它擋的是 mv 之後才冒出來的狀態（檢查與 mv 之間被換成 symlink 等競態）。
{ [ -f "$ALERTS_FINAL" ] && [ ! -L "$ALERTS_FINAL" ]; } || _pub_ok=0
[ "$_pub_ok" -eq 1 ] || SCAN_DEGRADED=1

# 只有真的完成才寫完成時間戳。降級（必要工具缺席等）時不寫，讓下一個 session
# 重試——否則一次壞掉的執行就換來 24 小時的「假成功」靜默期。
if [ "$SCAN_DEGRADED" -eq 0 ]; then
  date +%s > "$TIMESTAMP_FILE"
  # 已報出且發布成功；行數變了代表持鎖期間有新寫入，留給下一輪
  if [ -n "$_MARK_LINES" ] && [ -f "$LOCK_MARK" ] && [ ! -L "$LOCK_MARK" ] \
     && [ "$(wc -l < "$LOCK_MARK" 2>/dev/null | tr -d ' ')" = "$_MARK_LINES" ]; then
    rm -f "$LOCK_MARK" 2>/dev/null
  fi
else
  info "本輪降級，未寫完成時間戳（下次 session 會重試）"
fi
# last-start 用完即刪：它的用途只是「本輪正在跑」，留著會讓 hook 把
# 「上次 crash」誤當成「剛跑過」而抑制重試。
rm -f "$START_TIMESTAMP_FILE" 2>/dev/null
exit 0
