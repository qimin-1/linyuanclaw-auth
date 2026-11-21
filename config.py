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

def _load_or_create_secret(path: Path, length: int = 48) -> str:
    """读取本地密钥文件；不存在则生成并写入（权限 600）。

    这样既不会有"内置默认密钥"这种任何人都知道的固定值，
    也不会因为进程重启导致已签发的 Token 全部失效。
    """
    try:
        if path.exists():
            value = path.read_text(encoding="utf-8").strip()
            if value:
                return value
    except OSError:
        pass
    value = _secrets.token_urlsafe(length)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value)
    except OSError:
        # 无法落盘时仍返回可用密钥（仅本次进程有效）
        pass
    return value


# JWT 密钥：优先取环境变量，否则使用本机随机密钥文件 data/.jwt_secret
JWT_SECRET = os.getenv("JWT_SECRET") or _load_or_create_secret(BASE_DIR / "data" / ".jwt_secret")
# 是否使用了自动生成/文件中的密钥（用于启动告警）
_JWT_SECRET_FROM_ENV = bool(os.getenv("JWT_SECRET"))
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

# 管理员初始密码
# 优先取环境变量 ADMIN_PASSWORD；未设置时自动生成 16 位随机密码，
# 并写入 data/initial_admin_password.txt（权限 600），重启后从该文件读取，不会变。
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
_ADMIN_PASSWORD_ENV = os.getenv("ADMIN_PASSWORD", "")
_ADMIN_PASSWORD_FILE = BASE_DIR / "data" / "initial_admin_password.txt"


def _generate_admin_password():
    """生成 16 位随机密码（大小写字母 + 数字），并持久化到本地文件。

    返回 (password, just_generated)。
    """
    import string as _string

    try:
        if _ADMIN_PASSWORD_FILE.exists():
            existing = _ADMIN_PASSWORD_FILE.read_text(encoding="utf-8").strip()
            if existing:
                return existing, False
    except OSError:
        pass

    alphabet = _string.ascii_letters + _string.digits
    password = "".join(_secrets.choice(alphabet) for _ in range(16))
    try:
        _ADMIN_PASSWORD_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            str(_ADMIN_PASSWORD_FILE),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(password)
    except OSError:
        pass
    return password, True


if _ADMIN_PASSWORD_ENV:
    ADMIN_PASSWORD = _ADMIN_PASSWORD_ENV
    ADMIN_PASSWORD_IS_GENERATED = False
    ADMIN_PASSWORD_JUST_GENERATED = False
else:
    ADMIN_PASSWORD, ADMIN_PASSWORD_JUST_GENERATED = _generate_admin_password()
    ADMIN_PASSWORD_IS_GENERATED = True

# 兜底：任何情况下都不允许用空密码初始化管理员账号
if not ADMIN_PASSWORD:
    raise RuntimeError(
        "[致命错误] 管理员密码为空。请设置环境变量 ADMIN_PASSWORD，"
        "或确保 data/ 目录可写以便自动生成初始密码。"
    )

# CORS 允许的源（多个用逗号分隔）。
# 留空 = 不放行任何跨域来源（管理后台与接口同源部署，无需 CORS）。
# 仅当确实需要从别的域名调用接口时才填写，切勿使用 *。
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "")

# 安全检查函数
def check_security_on_startup():
    """启动时安全检查，返回警告信息列表"""
    warnings = []
    if not _JWT_SECRET_FROM_ENV:
        warnings.append(
            "[安全提示] JWT_SECRET 未设置，已使用本机随机密钥"
            f"（{BASE_DIR / 'data' / '.jwt_secret'}，权限 600）。"
            "多实例部署时必须显式设置同一 JWT_SECRET，否则各实例签发的 Token 互不认可。"
        )
    if ADMIN_PASSWORD_IS_GENERATED:
        if ADMIN_PASSWORD_JUST_GENERATED:
            warnings.append(f"[安全提示] 已自动生成管理员密码（未设置 ADMIN_PASSWORD 环境变量）。\n"
                           f"  用户名: {ADMIN_USERNAME}\n"
                           f"  密码:   {ADMIN_PASSWORD}\n"
                           f"  已写入 {_ADMIN_PASSWORD_FILE}（权限 600），请登录后立即修改密码。")
        else:
            warnings.append(f"[安全提示] 管理员密码为自动生成，明文见 {_ADMIN_PASSWORD_FILE}（权限 600）。\n"
                           f"  用户名: {ADMIN_USERNAME}"
                           "  请登录后立即修改密码，并删除该文件。")
    if not HMAC_SECRET:
        warnings.append("[安全提示] HMAC_SECRET 未配置，响应签名校验已关闭。\n"
                       "  如需启用签名，请设置环境变量 HMAC_SECRET（客户端需配置同一值）。")
    if not CORS_ORIGINS:
        warnings.append("[提示] CORS_ORIGINS 未配置：不注册跨域中间件，仅允许同源访问"
                       "（管理后台与接口同源部署时这是正确设置）。")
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




