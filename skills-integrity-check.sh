#!/bin/bash
# SessionStart hook: 警示已歸檔 skill 疑似被重建(常見成因:某些 skill 套件
# 升級時的 setup 會把全部 skill 以目錄+symlink 投影重建回 ~/.claude/skills/,
# 等於撤銷歸檔裁決)。
# 只警告、不刪除、不修改任何檔案;<100ms;永遠 exit 0(不得因本檢查擋 session 開場)。
# 使用前提:你把停用的 skill 移到 ~/.claude/skills-archived/(保留副本)。
# 注意:若某 skill 歸檔時未留副本,comm 交集抓不到它——這類盲點要另加
# 單獨的存在性檢查(範本:if [ -e "$SKILLS_DIR/<名稱>" ]; then echo 警語; fi)。

SKILLS_DIR="$HOME/.claude/skills"
ARCHIVED_DIR="$HOME/.claude/skills-archived"

if [ -d "$SKILLS_DIR" ] && [ -d "$ARCHIVED_DIR" ]; then
  REVIVED=$(comm -12 \
    <(ls "$SKILLS_DIR" 2>/dev/null | sort) \
    <(ls "$ARCHIVED_DIR" 2>/dev/null | sort) 2>/dev/null)
  if [ -n "$REVIVED" ]; then
    LIST=$(echo "$REVIVED" | tr '\n' '、' | sed 's/、$//')
    echo "⚠️ 已歸檔 skill 疑似被重建(通常是 skill 套件升級的 setup 所致):${LIST}"
  fi
fi

exit 0
