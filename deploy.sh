#!/bin/bash
# ============================================
# Lin渊Claw 授权服务 - 一键部署脚本
# 用法：chmod +x deploy.sh && sudo ./deploy.sh
# ============================================

set -e

APP_NAME="linclaw-auth"
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_USER="linclaw"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log()  { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[✗]${NC} $1"; exit 1; }

echo ""
echo "============================================"
echo "  Lin渊Claw 授权服务 一键部署"
echo "============================================"
echo ""

# ---------- 检查 root ----------
if [ "$EUID" -ne 0 ]; then
    err "请使用 sudo 运行此脚本"
fi

# ---------- 检查 Python ----------
if ! command -v python3 &> /dev/null; then
    warn "未找到 python3，正在安装..."
    if command -v apt &> /dev/null; then
        apt update && apt install -y python3 python3-venv python3-pip
    elif command -v yum &> /dev/null; then
        yum install -y python3 python3-pip
    else
        err "无法自动安装 Python，请手动安装 Python 3.8+"
    fi
fi
log "Python3: $(python3 --version)"

# ---------- 创建用户 ----------
if ! id "$APP_USER" &>/dev/null; then
    useradd -r -m -s /bin/bash "$APP_USER"
    log "创建用户: $APP_USER"
else
    log "用户 $APP_USER 已存在"
fi

# ---------- 创建目录 ----------
mkdir -p "$APP_DIR"/{data,logs}
log "目录结构已就绪"

# ---------- 复制文件 ----------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ "$SCRIPT_DIR" != "$APP_DIR" ]; then
    cp -r "$SCRIPT_DIR"/*.py "$APP_DIR/"
    cp -r "$SCRIPT_DIR"/requirements.txt "$APP_DIR/"
    [ -d "$SCRIPT_DIR/static" ] && cp -r "$SCRIPT_DIR/static" "$APP_DIR/"
    [ -d "$SCRIPT_DIR/templates" ] && cp -r "$SCRIPT_DIR/templates" "$APP_DIR/"
    [ -d "$SCRIPT_DIR/docs" ] && cp -r "$SCRIPT_DIR/docs" "$APP_DIR/"
    log "文件已复制到 $APP_DIR"
else
    log "已在目标目录中运行，跳过复制"
fi

# ---------- 环境变量 ----------
if [ ! -f "$APP_DIR/.env" ]; then
    if [ -f "$SCRIPT_DIR/.env.example" ]; then
        cp "$SCRIPT_DIR/.env.example" "$APP_DIR/.env"
    elif [ -f "$APP_DIR/.env.example" ]; then
        cp "$APP_DIR/.env.example" "$APP_DIR/.env"
    fi
    # 自动生成 JWT_SECRET
    JWT_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
    sed -i "s|JWT_SECRET=.*|JWT_SECRET=$JWT_KEY|" "$APP_DIR/.env"
    warn ".env 已创建并生成随机 JWT_SECRET，请编辑填入其他配置："
    warn "  vim $APP_DIR/.env"
else
    log ".env 已存在，跳过"
fi

# ---------- 虚拟环境 + 依赖 ----------
if [ ! -d "$APP_DIR/venv" ]; then
    python3 -m venv "$APP_DIR/venv"
    log "虚拟环境已创建"
fi
"$APP_DIR/venv/bin/pip" install --upgrade pip -q
"$APP_DIR/venv/bin/pip" install -r "$APP_DIR/requirements.txt" -q
log "依赖安装完成"

# ---------- 权限 ----------
chown -R "$APP_USER:$APP_USER" "$APP_DIR"
chmod 600 "$APP_DIR/.env"
log "文件权限已设置"

# ---------- systemd 服务 ----------
cp "$SCRIPT_DIR/linclaw-auth.service" /etc/systemd/system/ 2>/dev/null || \
cp "$APP_DIR/linclaw-auth.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable "$APP_NAME"
log "systemd 服务已注册并设为开机启动"

# ---------- 启动 ----------
systemctl restart "$APP_NAME"
sleep 2

if systemctl is-active --quiet "$APP_NAME"; then
    log "服务启动成功！"
else
    err "服务启动失败，请检查日志: journalctl -u $APP_NAME -n 50"
fi

# ---------- Nginx 提示 ----------
echo ""
echo "============================================"
echo "  部署完成！"
echo "============================================"
echo ""
echo "  服务状态: systemctl status $APP_NAME"
echo "  查看日志: journalctl -u $APP_NAME -f"
echo "  重启服务: systemctl restart $APP_NAME"
echo ""
echo "  接下来请："
echo "  1. 编辑 .env 配置: vim $APP_DIR/.env"
echo "  2. 配置 Nginx 反向代理（参考 nginx.conf）"
echo "  3. 申请 SSL 证书（推荐 certbot）"
echo "  4. 配置防火墙放行 80/443 端口"
echo ""
