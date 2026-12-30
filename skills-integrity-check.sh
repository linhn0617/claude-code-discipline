#!/bin/bash
# SessionStart hook: 警示已歸檔 skill 疑似被重建(常見成因:某些 skill 套件
# 升級時的 setup 會把全部 skill 以目錄+symlink 投影重建回 ~/.claude/skills/,
# 等於撤銷歸檔裁決)。
# 只警告、不刪除、不修改任何檔案;<100ms;永遠 exit 0(不得因本檢查擋 session 開場)。
# 使用前提:你把停用的 skill 移到 ~/.claude/skills-archived/(保留副本)。
# 注意:若某 skill 歸檔時未留副本,comm 交集抓不到它——這類盲點
# 可用 SKILL_INTEGRITY_WATCH 指定一個額外監看的 skill 名稱。
# 若該名稱已在歸檔交集內，只發一則警語；斷鏈 symlink 也算存在。

SKILLS_DIR="$HOME/.claude/skills"
ARCHIVED_DIR="$HOME/.claude/skills-archived"

REVIVED=""
if [ -d "$SKILLS_DIR" ] && [ -d "$ARCHIVED_DIR" ]; then
  REVIVED=$(comm -12 \
    <(ls "$SKILLS_DIR" 2>/dev/null | sort) \
    <(ls "$ARCHIVED_DIR" 2>/dev/null | sort) 2>/dev/null)
  if [ -n "$REVIVED" ]; then
    LIST=${REVIVED//$'\n'/、}   # 不用 tr：GNU tr 逐位元組取代，會把多位元組的頓號切壞
    echo "⚠️ 已歸檔 skill 疑似被重建(通常是 skill 套件升級的 setup 所致):${LIST}"
  fi
fi

WATCH="${SKILL_INTEGRITY_WATCH:-}"
if [[ -n "$WATCH" && "$WATCH" != */* && "$WATCH" != "." && "$WATCH" != ".." ]] \
   && { [ -e "$SKILLS_DIR/$WATCH" ] || [ -L "$SKILLS_DIR/$WATCH" ]; } \
   && ! printf '%s\n' "$REVIVED" | grep -Fqx -- "$WATCH"; then
  echo "⚠️ 已歸檔 skill 疑似被重建(歸檔區沒有同名項):$WATCH"
fi

# 2026-12-29：顯示 verify-gate／read-gate 近 7 天因故障判不出來而放行的次數（寫入端見兩檔的
# log_failopen）。紀錄檔任何行程都寫得到，這裡的輸出又會進 context，所以每行要完全符合「10 位數字、已知 hook、
# 已知代碼」才計數，其餘只報行數、不印內容；檔案內容不進 bash 算術。沒有提示不等於 gate 正常：
# 超時被終止、沒被呼叫、紀錄寫不進去都不會留下紀錄。
GATE_LOG="$HOME/.local/state/claude-gates/failopen.log"
_gate_log_ok() { [ ! -L "$1" ] && [ -f "$1" ] && [ -r "$1" ]; }
if _gate_log_ok "$GATE_LOG" || _gate_log_ok "$GATE_LOG.1"; then
  ROTATED=0; _gate_log_ok "$GATE_LOG.1" && ROTATED=1
  SUMMARY=$(
    for f in "$GATE_LOG.1" "$GATE_LOG"; do
      _gate_log_ok "$f" && { tail -c 70000 "$f" | LC_ALL=C tr '\000' '?'; echo; }
    done | LC_ALL=C awk -F'\t' -v now="$(date +%s)" -v rotated="$ROTATED" '
      BEGIN {
        cut = now - 604800
        k = split("verify-gate read-gate", a, " "); for (i = 1; i <= k; i++) gate[a[i]] = 1
        k = split("python_missing python_exec crash bad_input transcript_missing transcript_bad_line transcript_error no_timestamp git_root git_status skill_list path_error state_error stat_error open_error", a, " ")
        for (i = 1; i <= k; i++) code[a[i]] = 1
      }
      $0 == "" { next }
      NF != 3 || length($1) != 10 || $1 !~ /^[0-9]+$/ || !($2 in gate) || !($3 in code) || $1 + 0 > now + 300 { bad++; next }
      {
        if (!first) first = $1 + 0
        if ($1 + 0 < cut) next
        n++; key = $2 " " $3
        if (!(key in cnt)) order[++m] = key
        cnt[key]++
        if ($1 + 0 > last) last = $1 + 0
      }
      END {
        if (!n && !bad) exit
        printf "%d\t%d\t%d\t%d\t", n, bad, last, (rotated && first >= cut)
        for (i = 1; i <= m; i++) printf "%s%s %d", (i > 1 ? "、" : ""), order[i], cnt[order[i]]
        printf "\n"
      }' 2>/dev/null
  )
  if [ -n "$SUMMARY" ]; then
    IFS=$'\t' read -r N BAD LAST PARTIAL LIST <<< "$SUMMARY"
    if [ "$N" != 0 ]; then
      LEAST=""; [ "$PARTIAL" = 1 ] && LEAST="至少 "   # 更早的可能已被換檔蓋掉
      # date 先試 -d：GNU 的 -r 是讀檔案時間，cwd 剛好有同名檔就印錯；BSD 不認得 -d、直接失敗
      echo "⚠️ 收工門／讀檔門近 7 天有 ${LEAST}${N} 次因故障判不出來而放行：${LIST}（最近 $(date -d "@$LAST" '+%m-%d %H:%M' 2>/dev/null || date -r "$LAST" '+%m-%d %H:%M' 2>/dev/null || echo "$LAST")）。紀錄：~/.local/state/claude-gates/failopen.log"
    fi
    [ "$BAD" != 0 ] && echo "⚠️ gate 放行紀錄另有 ${BAD} 行格式不符（內容不顯示，可能被別的程式寫過）：~/.local/state/claude-gates/failopen.log"
  fi
fi

exit 0
