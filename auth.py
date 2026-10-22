# -*- coding: utf-8 -*-
"""JWT 认证工具"""
from datetime import datetime, timedelta, timezone
from typing import Optional
import hashlib
import secrets
import jwt
import os
import sys

# 确保能导入 libs 目录下的 bcrypt
_libs_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "libs")
if _libs_path not in sys.path:
    sys.path.insert(0, _libs_path)

try:
    import bcrypt
    _BCRYPT_AVAILABLE = True
except ImportError:
    _BCRYPT_AVAILABLE = False
    print("[警告] bcrypt 未安装，将使用 SHA-256 作为降级方案（不安全！请安装 bcrypt）")

from config import JWT_SECRET, JWT_ALGORITHM, JWT_USER_EXPIRE_DAYS, JWT_ADMIN_EXPIRE_DAYS

# bcrypt 工作因子（越大越安全，但也越慢）
_BCRYPT_ROUNDS = 12

# 旧版哈希前缀标识
_OLD_HASH_PREFIX = "$sha256$"


def hash_password(password: str) -> str:
    """密码哈希 — 优先使用 bcrypt"""
    if _BCRYPT_AVAILABLE:
        pwd_bytes = password.encode("utf-8")
        salt = bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)
        hashed = bcrypt.hashpw(pwd_bytes, salt)
        return hashed.decode("utf-8")
    else:
        # 降级方案：SHA-256 + 盐值（带前缀标识以便区分）
        salt = secrets.token_hex(16)
        hashed = hashlib.sha256(f"{salt}{password}".encode()).hexdigest()
        return f"{_OLD_HASH_PREFIX}{salt}:{hashed}"


def verify_password(password: str, password_hash: str) -> bool:
    """验证密码 — 自动识别 bcrypt 和旧版 SHA-256 哈希"""
    if not password_hash:
        return False

    # bcrypt 哈希以 $2b$ 或 $2a$ 开头
    if password_hash.startswith("$2"):
        if not _BCRYPT_AVAILABLE:
            print("[错误] 密码使用 bcrypt 存储，但 bcrypt 模块不可用")
            return False
        try:
            return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
        except Exception:
            return False

    # 旧版 SHA-256 格式（带或不带前缀）
    try:
        if password_hash.startswith(_OLD_HASH_PREFIX):
            # 新格式带前缀
            hash_part = password_hash[len(_OLD_HASH_PREFIX):]
            salt, hashed = hash_part.split(":")
        else:
            # 最旧格式：直接 salt:hash
            salt, hashed = password_hash.split(":")
        return hashlib.sha256(f"{salt}{password}".encode()).hexdigest() == hashed
    except (ValueError, AttributeError):
        return False


def create_token(user_id: int, username: str, is_admin: bool = False,
                 password_changed_at: str = None) -> str:
    """生成 JWT Token
    
    Args:
        user_id: 用户 ID
        username: 用户名
        is_admin: 是否管理员
        password_changed_at: 密码修改时间（ISO 格式），用于改密后旧 Token 失效
    """
    expire_days = JWT_ADMIN_EXPIRE_DAYS if is_admin else JWT_USER_EXPIRE_DAYS
    payload = {
        "user_id": user_id,
        "username": username,
        "is_admin": is_admin,
        "exp": datetime.now(timezone.utc) + timedelta(days=expire_days),
        "iat": datetime.now(timezone.utc),
    }
    # 如果提供了密码修改时间，记录到 Token 中
    if password_changed_at:
        payload["pct"] = password_changed_at
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def verify_token(token: str) -> Optional[dict]:
    """验证 JWT Token，返回 payload 或 None"""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def generate_machine_id() -> str:
    """生成简单的机器标识"""
    import platform
    info = f"{platform.node()}-{platform.machine()}-{os.getlogin()}"
    return hashlib.sha256(info.encode()).hexdigest()[:16]
