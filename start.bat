@echo off
chcp 65001 >nul 2>&1
echo.
echo  ============================================
echo    Lin渊Claw 授权服务 启动中...
echo  ============================================
echo.

cd /d "%~dp0"

REM 检查 Python
where python >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [错误] 未找到 Python，请先安装 Python 3.8+
    pause
    exit /b 1
)

REM 检查依赖
python -c "import fastapi" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [安装依赖] 正在安装所需包...
    pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
    echo.
)

REM 启动服务
echo [启动] 授权服务运行在 http://localhost:9528
echo [后台] 管理面板: http://localhost:9528/admin
echo.
python main.py

pause
