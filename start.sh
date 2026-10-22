#!/bin/bash
# Lin渊Claw 授权服务 启动脚本

cd "$(dirname "$0")"

echo ""
echo "============================================"
echo "  Lin渊Claw 授权服务 启动中..."
echo "============================================"
echo ""

# 检查 Python
if ! command -v python3 &> /dev/null; then
    echo "[错误] 未找到 python3，请先安装 Python 3.8+"
    exit 1
fi

# 检查依赖
python3 -c "import fastapi" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "[安装依赖] 正在安装所需包..."
    pip3 install -r requirements.txt
    echo ""
fi

echo "[启动] 授权服务运行在 http://0.0.0.0:9528"
echo "[后台] 管理面板: http://localhost:9528/admin"
echo ""

# 后台运行
nohup python3 main.py > logs/startup.log 2>&1 &
echo "[PID] $!"
echo "[日志] tail -f logs/startup.log"
