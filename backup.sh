#!/bin/bash
# ============================================
# Lin渊Claw 授权服务 - 数据库备份脚本
# 建议加入 crontab 每天自动执行：
# 0 3 * * * /opt/linclaw-auth/backup.sh
# ============================================

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
DB_FILE="$APP_DIR/data/auth.db"
BACKUP_DIR="$APP_DIR/backups"
KEEP_DAYS=30

# 创建备份目录
mkdir -p "$BACKUP_DIR"

# 检查数据库文件
if [ ! -f "$DB_FILE" ]; then
    echo "[备份] 数据库文件不存在: $DB_FILE"
    exit 1
fi

# 使用 SQLite 的 .backup 命令（安全，不会锁表）
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/auth_${TIMESTAMP}.db"

if command -v sqlite3 &> /dev/null; then
    sqlite3 "$DB_FILE" ".backup '$BACKUP_FILE'"
else
    # 没有 sqlite3 命令就直接复制
    cp "$DB_FILE" "$BACKUP_FILE"
fi

# 压缩
gzip "$BACKUP_FILE"
echo "[备份] 完成: ${BACKUP_FILE}.gz ($(du -h "${BACKUP_FILE}.gz" | cut -f1))"

# 清理旧备份
find "$BACKUP_DIR" -name "auth_*.db.gz" -mtime +$KEEP_DAYS -delete
REMAINING=$(ls -1 "$BACKUP_DIR"/auth_*.db.gz 2>/dev/null | wc -l)
echo "[备份] 保留 $REMAINING 个备份（超过 ${KEEP_DAYS} 天的已清理）"
