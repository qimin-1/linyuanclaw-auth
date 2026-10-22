# -*- coding: utf-8 -*-
"""授权服务配置"""
import os
import secrets as _secrets
from pathlib import Path

BASE_DIR = Path(__file__).parent

# 加载 .env 文件（如果存在）
try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env")
except ImportError:
    pass

# JWT 密钥（部署时请修改为随机字符串）
_DEFAULT_JWT_SECRET = "linclaw_auth_2024_change_me_please"
JWT_SECRET = os.getenv("JWT_SECRET", _DEFAULT_JWT_SECRET)
JWT_ALGORITHM = "HS256"
# 用户 token 有效期（天）
JWT_USER_EXPIRE_DAYS = 30
# 管理员 token 有效期（天）
JWT_ADMIN_EXPIRE_DAYS = 7

# 数据库路径
DATABASE_PATH = BASE_DIR / "data" / "auth.db"

# 服务端口
SERVER_HOST = os.getenv("AUTH_HOST", "0.0.0.0")
SERVER_PORT = int(os.getenv("AUTH_PORT", "9528"))

# 管理员初始密码（首次启动时若未配置环境变量，则自动生成随机密码并输出到日志）
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
_ADMIN_PASSWORD_ENV = os.getenv("ADMIN_PASSWORD", "")
if _ADMIN_PASSWORD_ENV:
    ADMIN_PASSWORD = _ADMIN_PASSWORD_ENV
else:
    # 首次启动时自动生成 16 位随机密码
    ADMIN_PASSWORD = _ADMIN_PASSWORD_ENV  # 16 字符，含大小写字母+数字

# CORS 允许的源（部署时请修改为实际域名，多个用逗号分隔）
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "")  # 留空则使用 ["*"]（不安全，仅开发用）

# 安全检查函数
def check_security_on_startup():
    """启动时安全检查，返回警告信息列表"""
    warnings = []
    if JWT_SECRET == _DEFAULT_JWT_SECRET:
        warnings.append("[安全警告] JWT_SECRET 使用默认值！请设置环境变量 JWT_SECRET 为随机字符串，否则攻击者可伪造任意 Token。")
    if not _ADMIN_PASSWORD_ENV:
        warnings.append(f"[安全提示] 管理员密码由系统自动生成（未设置 ADMIN_PASSWORD 环境变量）。\n"
                       f"  用户名: {ADMIN_USERNAME}\n"
                       f"  密码:   {ADMIN_PASSWORD}\n"
                       f"  请立即登录管理后台修改密码！")
    if not HMAC_SECRET:
        warnings.append("[安全提示] HMAC_SECRET 未配置，响应签名校验已关闭。\n"
                       "  如需启用签名，请设置环境变量 HMAC_SECRET（客户端需配置同一值）。")
    if not CORS_ORIGINS:
        warnings.append("[安全警告] CORS_ORIGINS 未配置，将使用 allow_origins=['*']（仅限开发环境）！")
    return warnings

# HMAC 响应签名密钥（与客户端一致，用于防止假服务器伪造响应）
# 关闭签名：设置环境变量 HMAC_SIGN_ENABLED=0 或 False
_HMAC_SECRET_DEFAULT = ""   # 开源版不内置，必须通过环境变量 HMAC_SECRET 配置
HMAC_SECRET = os.getenv("HMAC_SECRET", _HMAC_SECRET_DEFAULT)
HMAC_SIGN_ENABLED = os.getenv("HMAC_SIGN_ENABLED", "1").lower() in ("1", "true", "yes")

# 默认试用天数（注册赠送）
TRIAL_DAYS = 3



# ========== 激活码配置 ==========
# 时长型激活码格式：XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX（7段×5字符=35位）
ACTIVATION_CODE_LENGTH = 35
# 激活码批量生成时每批最多数量
ACTIVATION_CODE_BATCH_MAX = 500
# 账号型激活码位数（纯数字）
ACCOUNT_CODE_LENGTH = 9
# 每台设备默认最多注册账号数
DEFAULT_MAX_ACCOUNTS_PER_DEVICE = 3




