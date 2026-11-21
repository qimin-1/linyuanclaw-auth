# -*- coding: utf-8 -*-
"""
Lin渊Claw 授权服务 v2 - 主入口
改造：短信验证码注册 + 激活码激活，移除所有收费功能
"""
import os
import re
import sys
import hmac
import json
import random
import string
import secrets
import hashlib
import math
import time
from datetime import datetime, timedelta, timezone
from typing import Optional
from pathlib import Path
from collections import defaultdict

# lifespan 兼容 Python 3.6（使用 @app.on_event 替代 asynccontextmanager）
from fastapi import FastAPI, Depends, HTTPException, Request, Query
from fastapi.responses import JSONResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import desc, func, or_, case, text

# 项目路径
sys.path.insert(0, str(Path(__file__).parent))

from config import (
    ADMIN_USERNAME, ADMIN_PASSWORD, TRIAL_DAYS,
    ACTIVATION_CODE_LENGTH, ACTIVATION_CODE_BATCH_MAX,
    CORS_ORIGINS, HMAC_SECRET, HMAC_SIGN_ENABLED,
)
from database import get_db, init_db, SessionLocal, Base, engine
from models import User, ActivationCode, ActivationRecord, SystemConfig, OperationLog, Announcement, AppVersion, ServicePlan, Blacklist, PasswordResetRequest, DeviceRegLimit, AccountCodeRequest, UserDevice
from auth import hash_password, verify_password, create_token, verify_token, generate_machine_id
from config import ACCOUNT_CODE_LENGTH, DEFAULT_MAX_ACCOUNTS_PER_DEVICE
from notifier import send_notify, NOTIFY_EVENTS, send_test_notify


# ========== 生命周期 ==========

app = FastAPI(title="Lin渊Claw Auth Service", version="2.0.0")


@app.on_event("startup")
async def _startup():
    """启动时初始化 — 兼容 Python 3.6（替代 asynccontextmanager lifespan）"""
    init_db()
    _migrate_phone_field()
    _ensure_admin()
    _ensure_default_config()
    _cleanup_old_logs()
    from config import check_security_on_startup
    for w in check_security_on_startup():
        print(w)

# 跨域 — 从配置读取允许的源
# 留空时不注册 CORS 中间件：管理后台与接口同源，正常情况下根本不需要跨域。
# 只有当接口要被别的域名调用时才填 CORS_ORIGINS，且不要使用 *（配合携带凭证会放宽攻击面）。
_cors_origins = [o.strip() for o in CORS_ORIGINS.split(",") if o.strip()] if CORS_ORIGINS else []
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


from starlette.responses import Response as _StarletteResponse

# ========== HMAC 响应签名中间件 ==========
# 所有 /api/ 路径的 JSON 响应自动附加签名，客户端验证签名以防止假服务器伪造
# 始终开启，与环境变量 HMAC_SIGN_ENABLED 保持一致（默认开启）
@app.middleware("http")
async def _hmac_sign_middleware(request: Request, call_next):
    """对 /api/ 路径的 JSON 响应自动添加 HMAC-SHA256 签名"""
    response = await call_next(request)
    path = request.url.path

    # 只对 /api/ 路径签名，不签管理后台和其他路径
    if HMAC_SIGN_ENABLED and path.startswith("/api/"):
        try:
            body_bytes = b""
            async for chunk in response.body_iterator:
                body_bytes += chunk
            response_body = json.loads(body_bytes)

            # 用紧凑 JSON 格式（无多余空格，key 排序）生成确定性的签名
            canonical = json.dumps(
                response_body, ensure_ascii=False, separators=(",", ":"),
                sort_keys=True
            )
            sig = hmac.new(
                HMAC_SECRET.encode("utf-8"),
                canonical.encode("utf-8"),
                hashlib.sha256
            ).hexdigest()

            response_body["_sig"] = sig
            signed_bytes = json.dumps(
                response_body, ensure_ascii=False
            ).encode("utf-8")
            # 复制原始头但移除 content-length，让 Starlette 重新计算（签名后 body 已变化）
            new_headers = dict(response.headers)
            new_headers.pop("content-length", None)
            response = _StarletteResponse(
                content=signed_bytes,
                status_code=response.status_code,
                headers=new_headers,
                media_type=response.media_type,
            )
        except Exception:
            pass  # 签名失败不影响正常响应

    return response


# ========== 限流器 ==========

class RateLimiter:
    """内存限流器（适合小规模 SQLite 部署）"""
    def __init__(self):
        self._requests = defaultdict(list)  # key -> [timestamp, ...]
        self._last_cleanup = time.time()

    def is_limited(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.time()
        # 每10分钟清理一次过期 key，防止内存泄漏
        if now - self._last_cleanup > 600:
            self._cleanup(now)
            self._last_cleanup = now
        cutoff = now - window_seconds
        self._requests[key] = [t for t in self._requests[key] if t > cutoff]
        if len(self._requests[key]) >= max_requests:
            return True
        self._requests[key].append(now)
        return False

    def _cleanup(self, now: float):
        """清理所有超过10分钟无活动的 key"""
        stale_keys = [k for k, v in self._requests.items() if not v or v[-1] < now - 600]
        for k in stale_keys:
            del self._requests[k]

rate_limiter = RateLimiter()


# ========== IP 黑名单内存缓存 ==========

class BlacklistCache:
    """IP 黑名单内存缓存，避免每次请求都查数据库"""
    def __init__(self):
        self._blocked_ips = set()
        self._last_refresh = 0.0
        self._refresh_interval = 60  # 每60秒刷新一次

    def needs_refresh(self) -> bool:
        return time.time() - self._last_refresh >= self._refresh_interval

    def refresh(self, db):
        try:
            dt_now = datetime.now()
            rows = db.query(Blacklist.value).filter(
                Blacklist.type == "ip",
                or_(Blacklist.expire_at.is_(None), Blacklist.expire_at > dt_now),
            ).all()
            self._blocked_ips = {r[0] for r in rows}
        except Exception:
            # 数据库表尚未创建时不崩溃
            self._blocked_ips = set()
        self._last_refresh = time.time()

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked_ips

    def invalidate(self):
        """添加/删除黑名单后手动失效缓存"""
        self._last_refresh = 0.0

blacklist_cache = BlacklistCache()


# ========== 黑名单中间件 ==========

@app.middleware("http")
async def blacklist_middleware(request: Request, call_next):
    """全局黑名单检查 — 使用内存缓存，仅在缓存过期时查库"""
    client_ip = get_client_ip(request)
    if client_ip and client_ip != "unknown":
        if blacklist_cache.needs_refresh():
            db = SessionLocal()
            try:
                blacklist_cache.refresh(db)
            finally:
                db.close()
        if blacklist_cache.is_blocked(client_ip):
            return JSONResponse(status_code=403, content={"code": -1, "msg": "访问被拒绝"})
    response = await call_next(request)
    return response



# ========== 初始化函数 ==========


def _migrate_phone_field():
    """迁移旧数据：把 username 中的手机号同步到 phone 字段"""
    db = SessionLocal()
    try:
        phone_regex = re.compile(r'^1[3-9]\d{9}$')
        users = db.query(User).filter(User.phone.is_(None), User.username.isnot(None)).all()
        count = 0
        for u in users:
            if phone_regex.match(u.username):
                u.phone = u.username
                count += 1
        if count > 0:
            db.commit()
            print(f"[迁移] 已将 {count} 个旧用户的 username 同步到 phone 字段")
    finally:
        db.close()






def _cleanup_old_logs():
    """清理超过 80 天的操作日志"""
    db = SessionLocal()
    try:
        cutoff = datetime.now() - timedelta(days=80)
        count = db.query(OperationLog).filter(OperationLog.created_at < cutoff).delete()
        if count > 0:
            db.commit()
            print(f"[清理] 已删除 {count} 条超过 80 天的操作日志")
    except Exception as e:
        print(f"[清理] 日志清理异常: {e}")
        db.rollback()
    finally:
        db.close()


def _ensure_admin():
    """确保管理员账号存在"""
    db = SessionLocal()
    try:
        existing = db.query(SystemConfig).filter_by(config_key="admin_password_hash").first()
        if not existing:
            # 兜底：绝不允许用空密码初始化管理员（否则等于后台无鉴权）
            if not ADMIN_PASSWORD:
                raise RuntimeError(
                    "[致命错误] 拒绝以空密码初始化管理员账号。"
                    "请设置 ADMIN_PASSWORD 环境变量，或确保 data/ 目录可写。"
                )
            admin_hash = hash_password(ADMIN_PASSWORD)
            db.add(SystemConfig(config_key="admin_password_hash", config_value=admin_hash))
            db.commit()
            print(f"[初始化] 管理员账号已创建（用户名: {ADMIN_USERNAME}，请尽快修改密码）")
    finally:
        db.close()


def _ensure_default_config():
    """确保默认配置存在"""
    db = SessionLocal()
    try:
        defaults = {
            "site_name": "Lin渊Claw 智能助手",
            "trial_days": str(TRIAL_DAYS),
            "contact_info": "请添加联系方式",
            "user_agreement": "",
            "privacy_policy": "",
            "disclaimer": "",
            # --- 安全策略配置 ---
            "max_accounts_per_device": "3",          # 同设备最大注册账号数
            "login_fail_max": "5",                    # 连续登录失败锁定阈值
            "login_lock_minutes": "30",               # 登录锁定时长（分钟）
            "heartbeat_interval": "480",              # 心跳间隔（分钟），默认8小时
            "heartbeat_timeout": "600",               # 心跳超时（分钟），默认10小时（需大于间隔）
            "rate_limit_login": "10",                 # 登录接口每分钟最大请求数
            "rate_limit_register": "5",               # 注册接口每分钟最大请求数
            "invite_reward_days": "2",                # 邀请奖励天数
            "force_relogin_days": "7",                # 强制重新登录数值
            "force_relogin_unit": "day",              # 强制重新登录单位: hour / day
            "require_server_connection": "0",          # 强制服务器连接（1=必须联网才能用，0=允许离线使用）
            "max_devices_per_user": "5",               # 每个用户最多允许绑定几个不同设备指纹（累积记录上限）
            "max_accounts_per_ip": "10",                # 同一IP最多允许注册几个账号
        }
        for key, value in defaults.items():
            existing = db.query(SystemConfig).filter_by(config_key=key).first()
            if not existing:
                db.add(SystemConfig(config_key=key, config_value=value))
        db.commit()
    finally:
        db.close()


# ========== 数据模型 ==========


def _remaining_days(expire_at, now=None) -> int:
    """计算剩余天数（向上取整，不足整天算1天）"""
    if not expire_at:
        return 0
    if now is None:
        now = datetime.now()
    if expire_at <= now:
        return 0
    return math.ceil((expire_at - now).total_seconds() / 86400)


def _used_time_str(start_at, now=None) -> str:
    """计算已使用时长，返回格式如 '5天 23小时 50分钟'"""
    if not start_at:
        return ""
    if now is None:
        now = datetime.now()
    if start_at > now:
        return ""
    diff = now - start_at
    total_seconds = diff.total_seconds()
    days = int(total_seconds // 86400)
    hours = int((total_seconds % 86400) // 3600)
    minutes = int((total_seconds % 3600) / 60)
    parts = []
    if days > 0:
        parts.append(f"{days}天")
    parts.append(f"{hours}小时")
    parts.append(f"{minutes}分钟")
    return " ".join(parts)




def _time_to_parts(total_seconds):
    """将秒数拆分为 {days, hours, minutes}"""
    days = int(total_seconds // 86400)
    hours = int((total_seconds % 86400) // 3600)
    minutes = int((total_seconds % 3600) / 60)
    return {"days": days, "hours": hours, "minutes": minutes}


def _used_time_obj(start_at, now=None):
    """计算已使用时长，返回 {days, hours, minutes} 或 None"""
    if not start_at:
        return None
    if now is None:
        now = datetime.now()
    if start_at > now:
        return None
    return _time_to_parts((now - start_at).total_seconds())


def _remaining_time_obj(expire_at, now=None):
    """计算剩余时间，返回 {days, hours, minutes} 或 None"""
    if not expire_at:
        return None
    if now is None:
        now = datetime.now()
    if expire_at <= now:
        return None
    return _time_to_parts((expire_at - now).total_seconds())
def _remaining_time_str(expire_at, now=None) -> str:
    """计算剩余时间，返回格式如 '5天 23小时 50分钟'"""
    if not expire_at:
        return "未激活"
    if now is None:
        now = datetime.now()
    if expire_at <= now:
        return "已过期"
    diff = expire_at - now
    total_seconds = diff.total_seconds()
    days = int(total_seconds // 86400)
    hours = int((total_seconds % 86400) // 3600)
    minutes = int((total_seconds % 3600) // 60)
    parts = []
    if days > 0:
        parts.append(f"{days}天")
    parts.append(f"{hours}小时")
    parts.append(f"{minutes}分钟")
    return " ".join(parts)


def _get_config_int(db, key: str, default: int = 0) -> int:
    """获取整数类型的系统配置"""
    config = db.query(SystemConfig).filter_by(config_key=key).first()
    if config:
        try:
            return int(config.config_value)
        except (ValueError, TypeError):
            pass
    return default


def _generate_invite_code() -> str:
    """生成32位用户专属邀请码"""
    return secrets.token_urlsafe(24)[:32]


class LoginRequest(BaseModel):
    activation_code: str   # 激活码（登录账号）
    password: str
    machine_id: str = ""


class RegisterRequest(BaseModel):
    activation_code: str   # 服务端自动分配的激活码
    password: str
    machine_id: str = ""
    nickname: str = ""
    invite_code: str = ""  # 邀请人的邀请码（可选）


class ActivateRequest(BaseModel):
    code: str  # 激活码


class AdminLoginRequest(BaseModel):
    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str


class GenerateCodesRequest(BaseModel):
    count: int = 1        # 生成数量
    days: int = 30        # 每个码的天数
    batch_no: str = ""    # 批次备注
    remark: str = ""
    feature_tier: str = "basic"  # 功能等级：basic/premium


class UpdateUserRequest(BaseModel):
    nickname: Optional[str] = None
    is_active: Optional[bool] = None
    remark: Optional[str] = None


class ConfigUpdateRequest(BaseModel):
    config_key: str
    config_value: str


class ResetPasswordRequest(BaseModel):
    new_password: str


# ========== 工具函数 ==========

PASSWORD_STRENGTH_REGEX = re.compile(r'^(?=.*[a-z])(?=.*[A-Z]).+$')
PASSWORD_STRENGTH_MSG = "密码必须包含大写和小写英文字母，且至少6个字符"


def validate_password_strength(password: str):
    """校验密码强度：至少6位，必须包含大写和小写英文字母"""
    if len(password) < 6:
        raise HTTPException(status_code=400, detail=PASSWORD_STRENGTH_MSG)
    if not PASSWORD_STRENGTH_REGEX.match(password):
        raise HTTPException(status_code=400, detail=PASSWORD_STRENGTH_MSG)


def get_current_user(request: Request, db=None) -> dict:
    """从请求头获取当前用户信息，并检查密码是否已被修改（旧 Token 失效）"""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="未登录")
    payload = verify_token(auth[7:])
    if not payload:
        raise HTTPException(status_code=401, detail="Token 已过期，请重新登录")

    # 检查密码是否在 Token 签发后被修改（使旧 Token 失效）
    token_pct = payload.get("pct")  # password_changed_at
    if token_pct:
        _db = db or SessionLocal()
        try:
            if payload.get("is_admin"):
                # 管理员：从 system_config 读取
                pct_config = _db.query(SystemConfig).filter_by(config_key="admin_password_changed_at").first()
                if pct_config and pct_config.config_value:
                    if pct_config.config_value > token_pct:
                        raise HTTPException(status_code=401, detail="密码已修改，请重新登录")
            else:
                # 普通用户：从 users 表读取
                user = _db.query(User).filter_by(id=payload["user_id"]).first()
                if user and user.password_changed_at:
                    if user.password_changed_at.isoformat() > token_pct:
                        raise HTTPException(status_code=401, detail="密码已修改，请重新登录")
        finally:
            if db is None:
                _db.close()

    return payload


def require_admin(request: Request, db=None) -> dict:
    """要求管理员权限"""
    payload = get_current_user(request, db)
    if not payload.get("is_admin"):
        raise HTTPException(status_code=403, detail="无管理员权限")
    return payload


def get_client_ip(request: Request) -> str:
    """获取客户端 IP（安全版本）

    优先使用 request.client.host（由 ASGI 服务器设置，不可伪造）。
    仅在检测到可信代理（X-Real-IP 或 Nginx 标准 X-Forwarded-For）时才使用代理头。
    """
    # 优先使用 ASGI 提供的直接连接 IP（不可伪造）
    if request.client and request.client.host and request.client.host not in ("127.0.0.1", "::1", "unknown"):
        return request.client.host

    # 仅使用 X-Real-IP（由 Nginx 设置，更安全）
    real_ip = request.headers.get("X-Real-IP", "").strip()
    if real_ip and real_ip != "unknown":
        return real_ip

    # 最后 fallback 到 X-Forwarded-For（注意：如果未配置 Nginx 覆盖，此头可被伪造）
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()

    return request.client.host if request.client else "unknown"


def add_log(db, operator: str, action: str, target: str = "", detail: str = "", ip: str = ""):
    """添加操作日志"""
    db.add(OperationLog(operator=operator, action=action, target=target, detail=detail, ip=ip))


def _set_config(db, key: str, value: str):
    """设置系统配置（内部辅助函数）"""
    config = db.query(SystemConfig).filter_by(config_key=key).first()
    if config:
        config.config_value = value
        config.updated_at = datetime.now()
    else:
        config = SystemConfig(config_key=key, config_value=value)
        db.add(config)


def _is_device_online(device: "UserDevice", db=None) -> bool:
    """判断设备是否在线（基于心跳超时配置）"""
    if not device.last_login_at:
        return False
    now = datetime.now()
    timeout = 600  # 默认10小时
    if db:
        timeout = _get_config_int(db, "heartbeat_timeout", 600)
    delta = (now - device.last_login_at).total_seconds() / 60
    return delta < timeout


def _save_user_device(db, user_id: int, machine_id: str, login_ip: str = "") -> bool:
    """保存用户设备指纹到 user_devices 表（累积保存，不覆盖）

    每个用户+设备组合只保留一条记录，重复登录时更新 last_login_at 和 login_count。
    返回 True 表示保存成功，False 表示超出设备数量上限。
    """
    if not machine_id:
        return True
    existing = db.query(UserDevice).filter_by(user_id=user_id, machine_id=machine_id).first()
    now = datetime.now()
    if existing:
        existing.last_login_at = now
        existing.login_count = (existing.login_count or 0) + 1
        existing.last_login_ip = login_ip or ""
        return True

    # 新设备：检查设备数量上限
    max_devices = _get_config_int(db, "max_devices_per_user", 5)
    current_count = db.query(UserDevice).filter_by(user_id=user_id).count()
    if current_count >= max_devices:
        return False

    db.add(UserDevice(
        user_id=user_id,
        machine_id=machine_id,
        first_login_at=now,
        last_login_at=now,
        login_count=1,
        last_login_ip=login_ip or "",
    ))
    return True


def generate_activation_code() -> str:
    """生成长度型激活码，格式：XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX（7段×5字符=35位）"""
    # 去掉容易混淆的字符：O/0、I/L/1
    chars = string.ascii_uppercase.replace("O", "").replace("I", "").replace("L", "") + \
            string.digits.replace("0", "").replace("1", "")
    segments = []
    for _ in range(7):
        segment = ''.join(secrets.choice(chars) for _ in range(5))
        segments.append(segment)
    return '-'.join(segments)


def generate_account_code() -> str:
    """生成账号型激活码（纯数字9位，用于注册登录）"""
    code = ''.join(secrets.choice(string.digits) for _ in range(ACCOUNT_CODE_LENGTH))
    return code





# ========== 用户接口 ==========


@app.post("/api/register")
def register(req: RegisterRequest, request: Request, db=Depends(get_db)):
    """用户注册（账号型激活码+密码）— 激活码由服务端 /api/auto_generate_code 自动分配"""
    code = req.activation_code.strip()
    password = req.password.strip()

    if not code:
        raise HTTPException(status_code=400, detail="请输入激活码")
    validate_password_strength(password)

    # 限流检查
    client_ip = get_client_ip(request)
    rate_limit_register = _get_config_int(db, "rate_limit_register", 5)
    if rate_limiter.is_limited(f"register:{client_ip}", rate_limit_register, 60):
        raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")

    # 同IP注册账号数量限制
    max_accounts_per_ip = _get_config_int(db, "max_accounts_per_ip", 10)
    ip_account_count = db.query(User).filter(User.last_login_ip == client_ip).count()
    if ip_account_count >= max_accounts_per_ip:
        send_notify(db, "ip_limit_reject",
            "🚫 IP 注册超限 — 注册被拒绝",
            f"**同网络注册数已达上限**: {max_accounts_per_ip} 个\n"
            f"**当前该网络下已注册**: {ip_account_count} 个账号\n"
            f"> 有人尝试从同一网络注册新账号，已自动拒绝。",
            "warning")
        raise HTTPException(status_code=403, detail=f"同一网络下注册账号数量已达上限（{max_accounts_per_ip}个），如需更多请联系管理员")

    machine_id = req.machine_id.strip()
    if machine_id:
        # 设备黑名单检查
        now = datetime.now()
        device_blocked = db.query(Blacklist).filter(
            Blacklist.type == "device", Blacklist.value == machine_id,
            or_(Blacklist.expire_at.is_(None), Blacklist.expire_at > now),
        ).first()
        if device_blocked:
            raise HTTPException(status_code=403, detail="该设备已被限制")

    # 查找激活码（只接受账号型）
    activation = db.query(ActivationCode).filter(
        ActivationCode.code == code,
        ActivationCode.code_type == "account",
    ).first()
    if not activation:
        raise HTTPException(status_code=400, detail="激活码无效或不是账号型激活码")

    if activation.status == "used":
        raise HTTPException(status_code=400, detail="该激活码已被注册")
    if activation.status == "disabled":
        raise HTTPException(status_code=400, detail="该激活码已作废")
    if activation.expire_at and activation.expire_at < datetime.now():
        raise HTTPException(status_code=400, detail="该激活码已过期")

    now = datetime.now()

    # 检查是否已有用户占了这个激活码（username = code）
    existing = db.query(User).filter_by(username=code).first()
    if existing:
        raise HTTPException(status_code=400, detail="该激活码已被注册，请直接登录")

    # 完成注册：创建用户，激活码标记为已使用（防竞态：二次检查状态）
    # 再次确认激活码状态（防止并发请求同时通过检查）
    db.refresh(activation)
    if activation.status == "used":
        raise HTTPException(status_code=400, detail="该激活码已被注册，请直接登录")

    # 昵称校验：去控制字符、限长。引号等字符不在此处改写（渲染层已做上下文转义），
    # 但超长与控制字符会污染后台展示和日志，必须挡在入口。
    _nickname = re.sub(r"[\x00-\x1f\x7f]", "", (req.nickname or "")).strip()[:32]

    new_user = User(
        username=code,
        password_hash=hash_password(password),
        nickname=_nickname or ("用户" + code[-6:]),
        register_machine_id=machine_id,
        invite_code=_generate_invite_code(),
        feature_tier=activation.feature_tier or "basic",
    )
    # 新注册赠送试用天数
    new_user.expire_at = now + timedelta(days=TRIAL_DAYS)
    new_user.is_trial_used = True
    db.add(new_user)
    db.flush()

    # 标记激活码已使用
    activation.status = "used"
    activation.used_by_user_id = new_user.id
    activation.used_by_phone = ""
    activation.used_at = now

    # 记录激活历史
    record = ActivationRecord(
        user_id=new_user.id,
        username=new_user.username,
        phone="",
        activation_code=code,
        days=activation.days,
        old_expire_at=None,
        new_expire_at=new_user.expire_at,
        remark="注册赠送",
    )
    db.add(record)

    # 邀请奖励处理（双方都获得奖励天数）
    invite_reward = 0
    invitee_reward = 0
    inviter_info = ""
    invite_code_str = req.invite_code.strip() if req.invite_code else ""
    if invite_code_str:
        inviter = db.query(User).filter_by(invite_code=invite_code_str).first()
        if inviter and inviter.id != new_user.id:
            # 记录邀请关系
            new_user.invited_by = inviter.id
            inviter.invite_count = (inviter.invite_count or 0) + 1
            # 给邀请人加时间
            reward_days = _get_config_int(db, "invite_reward_days", 2)
            if reward_days > 0:
                # --- 给邀请人（邀请者）加时间 ---
                old_inviter_expire = inviter.expire_at
                if inviter.expire_at and inviter.expire_at > now:
                    inviter.expire_at = inviter.expire_at + timedelta(days=reward_days)
                else:
                    inviter.expire_at = now + timedelta(days=reward_days)
                # 记录邀请人的激活历史
                inviter_record = ActivationRecord(
                    user_id=inviter.id,
                    username=inviter.username,
                    phone=inviter.phone or "",
                    activation_code=f"[邀请奖励] {new_user.username}",
                    days=reward_days,
                    old_expire_at=old_inviter_expire,
                    new_expire_at=inviter.expire_at,
                    remark=f"邀请用户 {new_user.username} 注册，奖励 {reward_days} 天",
                )
                db.add(inviter_record)
                invite_reward = reward_days

                # --- 给被邀请人（新注册用户）也加时间 ---
                old_new_user_expire = new_user.expire_at
                if new_user.expire_at and new_user.expire_at > now:
                    new_user.expire_at = new_user.expire_at + timedelta(days=reward_days)
                else:
                    new_user.expire_at = now + timedelta(days=reward_days)
                # 更新注册赠送记录的到期时间（因为被邀请奖励可能叠加在试用之上）
                record.new_expire_at = new_user.expire_at
                # 记录被邀请人的激活历史
                invitee_record = ActivationRecord(
                    user_id=new_user.id,
                    username=new_user.username,
                    phone="",
                    activation_code=f"[受邀奖励] {inviter.username}",
                    days=reward_days,
                    old_expire_at=old_new_user_expire,
                    new_expire_at=new_user.expire_at,
                    remark=f"使用 {inviter.username} 的邀请码注册，奖励 {reward_days} 天",
                )
                db.add(invitee_record)
                invitee_reward = reward_days

                inviter_info = f"，双方各获得 {reward_days} 天奖励"

    db.commit()
    db.refresh(new_user)

    add_log(db, code, "注册", "", "新用户注册", client_ip)
    # 通知
    send_notify(db, "user_register", "🚀 新用户注册", f"**账号**：{new_user.username}\n**昵称**：{new_user.nickname}\n**设备**：{machine_id[:16]}...\n**IP**：{client_ip}", "green")
    db.commit()

    token = create_token(new_user.id, new_user.username, password_changed_at=new_user.password_changed_at.isoformat() if new_user.password_changed_at else None)
    return {
        "code": 0,
        "msg": "注册成功",
        "data": {
            "token": token,
            "server_time": now.isoformat(),
            "user": {
                "id": new_user.id,
                "username": new_user.username,
                "nickname": new_user.nickname,
                "phone": "",
                "activation_code": new_user.username,
                "expire_at": new_user.expire_at.isoformat() if new_user.expire_at else None,
                "invite_code": new_user.invite_code or "",
                "feature_tier": new_user.feature_tier or "basic",
            }
        }
    }


@app.post("/api/login")
def login(req: LoginRequest, request: Request, db=Depends(get_db)):
    """用户登录（激活码+密码）"""
    code = req.activation_code.strip().upper()
    password = req.password.strip()
    if not code:
        raise HTTPException(status_code=400, detail="请输入激活码")

    # 限流检查
    client_ip = get_client_ip(request)
    rate_limit_login = _get_config_int(db, "rate_limit_login", 10)
    if rate_limiter.is_limited(f"login:{client_ip}", rate_limit_login, 60):
        raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")

    machine_id = req.machine_id.strip()
    if machine_id:
        # 设备黑名单检查
        now = datetime.now()
        device_blocked = db.query(Blacklist).filter(
            Blacklist.type == "device", Blacklist.value == machine_id,
            or_(Blacklist.expire_at.is_(None), Blacklist.expire_at > now),
        ).first()
        if device_blocked:
            raise HTTPException(status_code=403, detail="该设备已被限制")

    # 通过激活码查找用户（username 存储激活码）
    user = db.query(User).filter_by(username=code).first()
    if not user:
        raise HTTPException(status_code=400, detail="激活码或密码错误")

    now = datetime.now()

    # 登录锁定检查
    if user.login_locked_until and user.login_locked_until > now:
        remaining = int((user.login_locked_until - now).total_seconds() / 60) + 1
        raise HTTPException(status_code=403, detail=f"账号已锁定，请 {remaining} 分钟后再试")

    if not verify_password(password, user.password_hash):
        # 登录失败计数
        user.login_fail_count = (user.login_fail_count or 0) + 1
        login_fail_max = _get_config_int(db, "login_fail_max", 5)
        if user.login_fail_count >= login_fail_max:
            lock_minutes = _get_config_int(db, "login_lock_minutes", 30)
            user.login_locked_until = now + timedelta(minutes=lock_minutes)
            db.commit()
            add_log(db, code, "登录锁定", "", f"连续失败 {user.login_fail_count} 次，锁定 {lock_minutes} 分钟", client_ip)
            send_notify(db, "account_locked",
                "🚨 账号被锁定",
                f"**用户**: {user.phone or code}\\n"
                f"**连续失败次数**: {user.login_fail_count} 次\\n"
                f"**锁定时长**: {lock_minutes} 分钟\\n"
                f"> 密码错误次数过多，账号已自动锁定。",
                "warning")
            db.commit()
            raise HTTPException(status_code=403, detail=f"密码错误次数过多，账号已锁定 {lock_minutes} 分钟")
        db.commit()
        raise HTTPException(status_code=400, detail="激活码或密码错误")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="账号已被禁用，请联系管理员")

    # 登录成功，重置失败计数
    user.login_fail_count = 0
    user.login_locked_until = None
    user.last_login_at = now
    user.last_login_ip = client_ip
    user.login_count = (user.login_count or 0) + 1

    # 一号一登：更新 machine_id（旧设备下次心跳会被踢）
    if machine_id:
        if not _save_user_device(db, user.id, machine_id, client_ip):
            db.commit()
            max_devices = _get_config_int(db, "max_devices_per_user", 5)
            send_notify(db, "device_limit_reject",
                "⚠️ 设备登录超限 — 登录被拒绝",
                f"**用户**: {user.phone or user.username}\n"
                f"**设备数已达上限**: {max_devices} 台\n"
                f"新设备指纹: {machine_id[:24]}...\n"
                f"> 该用户尝试在超出上限的新设备上登录，已自动拒绝。",
                "warning")
            raise HTTPException(
                status_code=403,
                detail=f"您已在 {max_devices} 台不同设备上登录过，如需更换设备请联系管理员"
            )
        user.machine_id = machine_id

    # 如果这是该用户首次登录，自动将关联的账号型激活码标记为已使用
    if user.login_count == 1:
        unused_code = db.query(ActivationCode).filter(
            ActivationCode.used_by_user_id == user.id,
            ActivationCode.code_type == "account",
            ActivationCode.status == "unused",
        ).first()
        if unused_code:
            unused_code.status = "used"
            unused_code.used_at = now
            unused_code.used_by_phone = user.phone or ""

    db.commit()

    # 为没有邀请码的老用户补生成
    if not user.invite_code:
        user.invite_code = _generate_invite_code()
        db.commit()

    token = create_token(user.id, user.username, password_changed_at=user.password_changed_at.isoformat() if user.password_changed_at else None)
    add_log(db, code, "登录", "", f"IP: {client_ip}, 设备: {machine_id[:16]}..." if machine_id else f"IP: {client_ip}", client_ip)
    db.commit()

    return {
        "code": 0,
        "msg": "登录成功",
        "data": {
            "token": token,
            "server_time": now.isoformat(),
            "user": {
                "id": user.id,
                "username": user.username,
                "nickname": user.nickname,
                "phone": user.phone or "",
                "activation_code": user.username or "",
                "expire_at": user.expire_at.isoformat() if user.expire_at else None,
                "invite_code": user.invite_code or "",
                "feature_tier": user.feature_tier or "basic",
            }
        }
    }


@app.post("/api/activate")
def activate(req: ActivateRequest, request: Request, db=Depends(get_db)):
    """用户使用激活码激活/续期"""
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=401, detail="用户不存在")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="账号已被禁用")

    code_str = req.code.strip().upper()
    if not code_str:
        raise HTTPException(status_code=400, detail="请输入激活码")

    # 查找激活码
    activation = db.query(ActivationCode).filter_by(code=code_str).first()
    if not activation:
        raise HTTPException(status_code=400, detail="激活码不存在")
    if activation.status == "used":
        raise HTTPException(status_code=400, detail="该激活码已被使用")
    if activation.status == "disabled":
        raise HTTPException(status_code=400, detail="该激活码已作废")

    # 激活码过期检查
    if activation.expire_at and activation.expire_at < datetime.now():
        raise HTTPException(status_code=400, detail="该激活码已过期")

    # 绑定手机号检查
    if activation.bind_phone and activation.bind_phone != user.phone:
        raise HTTPException(status_code=400, detail="该激活码已绑定其他手机号")

    # 计算新的到期时间
    now = datetime.now()
    old_expire_at = user.expire_at
    if user.expire_at and user.expire_at > now:
        new_expire_at = user.expire_at + timedelta(days=activation.days)
    else:
        new_expire_at = now + timedelta(days=activation.days)

    # 更新用户
    user.expire_at = new_expire_at
    user.updated_at = now
    user.total_days_charged = (user.total_days_charged or 0) + activation.days
    # 如果激活码等级高于当前用户等级，则升级（只升不降，降级由管理员手动操作）
    _tier_order = {"basic": 0, "premium": 1}
    user_tier = _tier_order.get(user.feature_tier, 0)
    code_tier = _tier_order.get(activation.feature_tier, 0)
    if code_tier > user_tier:
        user.feature_tier = activation.feature_tier

    # 标记激活码已使用
    activation.status = "used"
    activation.used_by_user_id = user.id
    activation.used_by_phone = user.phone
    activation.used_at = now

    # 记录激活历史
    record = ActivationRecord(
        user_id=user.id,
        username=user.username,
        phone=user.phone or "",
        activation_code=code_str,
        days=activation.days,
        old_expire_at=old_expire_at,
        new_expire_at=new_expire_at,
    )
    db.add(record)

    add_log(db, user.phone, "激活码激活", code_str, f"+{activation.days}天", get_client_ip(request))
    # 通知
    send_notify(db, "user_activate", "✅ 用户激活/续期", f"**用户**：{user.username}\n**激活码**：{code_str}\n**天数**：+{activation.days}天\n**到期**：{new_expire_at.strftime('%Y-%m-%d') if new_expire_at else '-'}", "green")
    db.commit()

    return {
        "code": 0,
        "msg": f"激活成功，已增加 {activation.days} 天使用时长",
        "data": {
            "days_added": activation.days,
            "new_expire_at": new_expire_at.isoformat(),
            "remaining_days": _remaining_days(new_expire_at, now),
            "remaining_time": _remaining_time_str(new_expire_at, now),            "feature_tier": user.feature_tier or "basic",
        }
    }


# ========== 账号型激活码自动生成（注册用，9位数字）==========

@app.post("/api/auto_generate_code")
async def auto_generate_code(request: Request, db=Depends(get_db)):
    """自动生成一个账号型激活码供注册使用（9位数字，带设备限制）"""
    client_ip = get_client_ip(request)

    # 解析 body 获取 machine_id
    try:
        body = await request.json()
    except Exception:
        body = {}
    machine_id = (body.get("machine_id") or "").strip()
    feature_tier = (body.get("feature_tier") or "basic").strip()
    if feature_tier not in ("basic", "premium"):
        feature_tier = "basic"

    # 限流：每IP每分钟最多5次
    if rate_limiter.is_limited(f"auto_gen:{client_ip}", 5, 60):
        raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")

    if not machine_id:
        raise HTTPException(status_code=400, detail="缺少设备指纹")

    # 查找该设备的注册限制
    device_limit = db.query(DeviceRegLimit).filter_by(machine_id=machine_id).first()
    global_default = _get_config_int(db, "max_accounts_per_device", DEFAULT_MAX_ACCOUNTS_PER_DEVICE)
    max_accounts = device_limit.max_accounts if device_limit else global_default
    extra_approved = device_limit.extra_approved if device_limit else 0
    effective_max = max_accounts + extra_approved

    # 统计该设备已注册的账号数（使用账号型激活码注册的）
    device_account_count = db.query(ActivationCode).filter(
        ActivationCode.machine_id == machine_id,
        ActivationCode.code_type == "account",
        ActivationCode.status == "used",
    ).count()

    if device_account_count >= effective_max:
        # 检查是否有 pending 的超限申请
        pending_request = db.query(AccountCodeRequest).filter(
            AccountCodeRequest.machine_id == machine_id,
            AccountCodeRequest.status == "pending",
        ).first()
        if pending_request:
            raise HTTPException(status_code=403, detail="已达到注册上限，超限申请正在审批中")
        else:
            raise HTTPException(status_code=403, detail=f"该设备已注册 {effective_max} 个账号，请申请额外名额")

    # 生成9位数字账号码
    code = generate_account_code()
    # 确保不重复
    for _ in range(100):
        existing = db.query(ActivationCode).filter_by(code=code).first()
        if not existing:
            break
        code = generate_account_code()

    # 创建账号型激活码
    new_code = ActivationCode(
        code=code,
        code_type="account",
        days=0,  # 账号型不涉及天数
        status="unused",
        batch_no="auto_register",
        remark="自动生成（注册用）",
        created_by="system",
        machine_id=machine_id,
        feature_tier=feature_tier,
    )
    db.add(new_code)
    db.commit()

    return {
        "code": 0,
        "msg": "激活码已生成",
        "data": {
            "activation_code": code,
            "code_type": "account",
            "feature_tier": feature_tier,
            "remaining": effective_max - device_account_count - 1,  # 减去这次生成的
        }
    }


# ========== 客户端安全配置 ==========

@app.get("/api/security/config")
def get_security_config(db=Depends(get_db)):
    """客户端获取公开安全配置（无需登录，用于邀请奖励天数等展示）"""
    keys = ["invite_reward_days", "trial_days"]
    configs = {}
    for key in keys:
        config = db.query(SystemConfig).filter_by(config_key=key).first()
        configs[key] = config.config_value if config else ""
    return {"code": 0, "data": configs}


# ========== 密码重置（激活码模式）==========

class RequestPasswordResetBody(BaseModel):
    activation_code: str


class ResetPasswordByCodeBody(BaseModel):
    activation_code: str
    new_password: str
    hardware_id: str = ""


@app.post("/api/request_password_reset")
def request_password_reset(req: RequestPasswordResetBody, request: Request, db=Depends(get_db)):
    """用户通过激活码申请密码重置（需管理员审批）"""
    code = req.activation_code.strip().upper()
    if not code:
        raise HTTPException(status_code=400, detail="请输入激活码")

    client_ip = get_client_ip(request)
    if rate_limiter.is_limited(f"reset_req:{client_ip}", 3, 60):
        raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")

    user = db.query(User).filter_by(username=code).first()
    if not user:
        raise HTTPException(status_code=400, detail="该激活码未注册")

    # 检查是否有待审批的申请
    existing_pending = db.query(PasswordResetRequest).filter(
        PasswordResetRequest.activation_code == code,
        PasswordResetRequest.status == "pending",
    ).first()
    if existing_pending:
        raise HTTPException(status_code=400, detail="已存在待审批的重置申请，请耐心等待管理员审批")

    # 创建重置申请
    reset_req = PasswordResetRequest(
        activation_code=code,
        user_id=user.id,
        phone=user.phone or "",
        status="pending",
        reason="用户申请密码重置",
    )
    db.add(reset_req)

    add_log(db, code, "申请密码重置", "", f"IP: {client_ip}", client_ip)
    send_notify(db, "password_reset_request",
        "🔑 密码重置申请 — 待审批",
        f"**用户**: {user.phone or user.username}\\n"
        f"**激活码**: {code}\\n"
        f"**时间**: {datetime.now().strftime('%Y-%m-%d %H:%M')}\\n"
        f"> 请前往管理后台审批密码重置申请。",
        "warning")
    db.commit()

    return {"code": 0, "msg": "申请已提交，请等待管理员审批"}


@app.post("/api/check_reset_approved")
async def check_reset_approved(request: Request, db=Depends(get_db)):
    """检查密码重置申请是否已被管理员审批通过"""
    try:
        body = await request.json()
    except Exception:
        body = {}
    code = (body.get("activation_code") or "").strip().upper()
    if not code:
        raise HTTPException(status_code=400, detail="请提供激活码")
    reset_req = db.query(PasswordResetRequest).filter(
        PasswordResetRequest.activation_code == code,
        PasswordResetRequest.status == "approved",
    ).order_by(desc(PasswordResetRequest.reviewed_at)).first()

    if reset_req:
        return {"code": 0, "data": {"approved": True}}
    return {"code": 0, "data": {"approved": False}}


@app.post("/api/user/reset_password")
def reset_password_by_code(req: ResetPasswordByCodeBody, request: Request, db=Depends(get_db)):
    """通过激活码重置密码（需管理员先审批通过）"""
    code = req.activation_code.strip().upper()
    new_password = req.new_password.strip()

    if not code:
        raise HTTPException(status_code=400, detail="请输入激活码")
    validate_password_strength(new_password)

    client_ip = get_client_ip(request)

    # 检查用户存在
    user = db.query(User).filter_by(username=code).first()
    if not user:
        raise HTTPException(status_code=400, detail="该激活码未注册")

    # 检查是否有已审批通过的重置申请
    approved_req = db.query(PasswordResetRequest).filter(
        PasswordResetRequest.activation_code == code,
        PasswordResetRequest.status == "approved",
    ).order_by(desc(PasswordResetRequest.reviewed_at)).first()

    if not approved_req:
        raise HTTPException(status_code=400, detail="管理员尚未审批通过，请先提交重置申请")

    # 重置密码
    user.password_hash = hash_password(new_password)
    # 消费审批记录（改为已使用状态）
    approved_req.status = "used"

    add_log(db, code, "密码重置成功", "", f"IP: {client_ip}", client_ip)
    send_notify(db, "password_reset_done",
        "🔐 密码重置完成",
        f"**用户**: {user.phone or user.username}\\n"
        f"**激活码**: {code}\\n"
        f"> 用户已通过审批流程成功重置密码。",
        "warning")
    db.commit()

    return {"code": 0, "msg": "密码重置成功"}




@app.get("/api/check_license")
def check_license(request: Request, db=Depends(get_db)):
    """校验授权状态（本地程序启动时调用）"""
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=401, detail="用户不存在")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="账号已被禁用")

    now = datetime.now()
    is_valid = False
    remaining_days = 0
    if user.expire_at and user.expire_at > now:
        is_valid = True
        remaining_days = _remaining_days(user.expire_at, now)
    register_time_str = user.created_at.strftime('%Y-%m-%d') if user.created_at else ""
    total_used_time_str = _used_time_str(user.created_at, now)
    total_used_time_obj = _used_time_obj(user.created_at, now)
    remaining_time_obj = _remaining_time_obj(user.expire_at, now)

    register_time_str = user.created_at.strftime('%Y-%m-%d') if user.created_at else ""
    total_used_time_str = _used_time_str(user.created_at, now)

    # 读取是否强制要求服务器连接
    require_server = _get_config_int(db, "require_server_connection", 0)

    return {
        "code": 0,
        "data": {
            "is_valid": is_valid,
            "expire_at": user.expire_at.isoformat() if user.expire_at else None,
            "remaining_days": remaining_days,
            "remaining_time": _remaining_time_str(user.expire_at, now),
            "username": user.username,
            "nickname": user.nickname,
            "activation_code": user.username or "",
            "register_time": register_time_str,
            "total_used_time": total_used_time_str,
            "remaining_time_obj": remaining_time_obj,
            "total_used_time_obj": total_used_time_obj,
            "register_time": register_time_str,
            "total_used_time": total_used_time_str,
            "feature_tier": user.feature_tier or "basic",
            "require_server_connection": bool(require_server),
            "server_time": now.isoformat(),
        }
    }


@app.get("/api/user/info")
def get_user_info(request: Request, db=Depends(get_db)):
    """获取当前用户信息"""
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    now = datetime.now()
    is_valid = user.expire_at is not None and user.expire_at > now
    remaining_days = _remaining_days(user.expire_at, now) if is_valid else 0

    # 获取最近激活记录
    records = db.query(ActivationRecord).filter_by(user_id=user.id).order_by(desc(ActivationRecord.created_at)).limit(10).all()

    return {
        "code": 0,
        "data": {
            "user": {
                "id": user.id,
                "username": user.username,
                "nickname": user.nickname,
                "expire_at": user.expire_at.isoformat() if user.expire_at else None,
                "is_valid": is_valid,
                "remaining_days": remaining_days,
                "remaining_time": _remaining_time_str(user.expire_at, now) if is_valid else "已过期",                "is_trial_used": user.is_trial_used,
                "invite_code": user.invite_code or "",
                "invite_count": user.invite_count or 0,
                "created_at": user.created_at.isoformat() if user.created_at else None,
                "feature_tier": user.feature_tier or "basic",
            },
            "recent_activations": [
                {
                    "activation_code": r.activation_code,
                    "days": r.days,
                    "new_expire_at": r.new_expire_at.isoformat() if r.new_expire_at else None,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in records
            ],
        }
    }


@app.post("/api/user/change_password")
def change_password(req: ChangePasswordRequest, request: Request, db=Depends(get_db)):
    """用户修改密码"""
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    if not verify_password(req.old_password, user.password_hash):
        raise HTTPException(status_code=400, detail="原密码错误")
    validate_password_strength(req.new_password)

    user.password_hash = hash_password(req.new_password)
    user.password_changed_at = datetime.now()
    add_log(db, user.username, "修改密码", "", f"IP: {get_client_ip(request)}", get_client_ip(request))
    send_notify(db, "password_changed",
        "🔑 用户修改密码",
        f"**用户**: {user.phone or user.username}\\n"
        f"> 用户自行修改了密码，旧 Token 将失效。",
        "warning")
    db.commit()


@app.get("/api/user/invite_info")
def get_invite_info(request: Request, db=Depends(get_db)):
    """获取当前用户的邀请信息"""
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    # 查询被邀请的用户列表
    invited_users = db.query(
        User.id, User.username, User.nickname, User.created_at
    ).filter_by(invited_by=user.id).order_by(desc(User.created_at)).limit(50).all()

    reward_days = _get_config_int(db, "invite_reward_days", 2)

    return {
        "code": 0,
        "data": {
            "invite_code": user.invite_code or "",
            "invite_count": user.invite_count or 0,
            "invite_reward_days": reward_days,
            "invited_users": [
                {
                    "username": u.username or "",
                    "nickname": u.nickname or "",
                    "created_at": u.created_at.isoformat() if u.created_at else None,
                }
                for u in invited_users
            ],
        }
    }


class RedeemInviteRequest(BaseModel):
    """兑换邀请码请求"""
    invite_code: str


@app.post("/api/user/redeem_invite")
def redeem_invite_code(req: RedeemInviteRequest, request: Request, db=Depends(get_db)):
    """
    兑换邀请码 —— 已注册用户输入他人邀请码，双方各获得奖励天数
    与注册时填邀请码的区别：本接口允许注册后随时使用，但每个邀请人只能被同一用户兑换一次
    """
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    code_str = req.invite_code.strip()
    if not code_str:
        raise HTTPException(status_code=400, detail="请输入邀请码")

    # 查找邀请人
    inviter = db.query(User).filter_by(invite_code=code_str).first()
    if not inviter:
        raise HTTPException(status_code=400, detail="邀请码不存在或无效")

    # 不能自己邀请自己
    if inviter.id == user.id:
        raise HTTPException(status_code=400, detail="不能使用自己的邀请码")

    # 检查是否已经通过该邀请人的邀请码获得过奖励（防止重复兑换）
    existing_redeem = db.query(ActivationRecord).filter(
        ActivationRecord.user_id == user.id,
        ActivationRecord.activation_code == f"[受邀奖励] {inviter.username}",
    ).first()
    if existing_redeem:
        raise HTTPException(status_code=400, detail="你已经使用过该用户的邀请码了")

    # 获取奖励天数配置
    reward_days = _get_config_int(db, "invite_reward_days", 2)
    now = datetime.now()

    # --- 给被邀请人（当前操作者）加时间 ---
    old_user_expire = user.expire_at
    if user.expire_at and user.expire_at > now:
        user.expire_at = user.expire_at + timedelta(days=reward_days)
    else:
        user.expire_at = now + timedelta(days=reward_days)

    invitee_record = ActivationRecord(
        user_id=user.id,
        username=user.username,
        phone=user.phone or "",
        activation_code=f"[受邀奖励] {inviter.username}",
        days=reward_days,
        old_expire_at=old_user_expire,
        new_expire_at=user.expire_at,
        remark=f"兑换邀请码：{inviter.username} 的邀请，奖励 {reward_days} 天",
    )
    db.add(invitee_record)

    # --- 给邀请人也加时间 ---
    old_inviter_expire = inviter.expire_at
    if inviter.expire_at and inviter.expire_at > now:
        inviter.expire_at = inviter.expire_at + timedelta(days=reward_days)
    else:
        inviter.expire_at = now + timedelta(days=reward_days)

    inviter_record = ActivationRecord(
        user_id=inviter.id,
        username=inviter.username,
        phone=inviter.phone or "",
        activation_code=f"[邀请奖励] {user.username}",
        days=reward_days,
        old_expire_at=old_inviter_expire,
        new_expire_at=inviter.expire_at,
        remark=f"用户 {user.username} 兑换了您的邀请码，奖励 {reward_days} 天",
    )
    db.add(inviter_record)

    # 更新邀请关系（如果之前没有记录过）
    if not user.invited_by:
        user.invited_by = inviter.id
    inviter.invite_count = (inviter.invite_count or 0) + 1

    db.commit()

    add_log(db, user.username or str(user.id), "兑换邀请码",
            inviter.username, f"双方各获 {reward_days} 天", get_client_ip(request))

    return {
        "code": 0,
        "msg": f"兑换成功！你和 {(inviter.username or inviter.nickname)} 各获得 {reward_days} 天使用时长",
        "data": {
            "days_added": reward_days,
            "new_expire_at": user.expire_at.isoformat() if user.expire_at else None,
            "remaining_days": _remaining_days(user.expire_at, now),
            "remaining_time": _remaining_time_str(user.expire_at, now),
            "inviter_name": inviter.username or inviter.nickname,
        }
    }


@app.get("/api/user/auto_login_policy")
def get_auto_login_policy(db=Depends(get_db)):
    """获取自动登录策略配置（前端用于判断是否需要强制重新登录）"""
    force_relogin_days = _get_config_int(db, "force_relogin_days", 7)
    force_relogin_unit_cfg = db.query(SystemConfig).filter_by(config_key="force_relogin_unit").first()
    force_relogin_unit = force_relogin_unit_cfg.config_value if force_relogin_unit_cfg else "day"
    if force_relogin_unit not in ("hour", "day"):
        force_relogin_unit = "day"
    now = datetime.now()
    return {
        "code": 0,
        "data": {
            "force_relogin_days": force_relogin_days,
            "force_relogin_unit": force_relogin_unit,
            "server_time": now.isoformat(),
        }
    }


# ========== 管理员接口 ==========

@app.post("/api/admin/login")
def admin_login(req: AdminLoginRequest, request: Request, db=Depends(get_db)):
    """管理员登录"""
    # 限流：每个 IP 每分钟最多 10 次尝试
    admin_ip = get_client_ip(request)
    if rate_limiter.is_limited(f"admin_login:{admin_ip}", 10, 60):
        raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")

    if req.username != ADMIN_USERNAME:
        raise HTTPException(status_code=400, detail="用户名或密码错误")

    config = db.query(SystemConfig).filter_by(config_key="admin_password_hash").first()
    if not config or not verify_password(req.password, config.config_value):
        raise HTTPException(status_code=400, detail="用户名或密码错误")

    token = create_token(user_id=0, username="admin", is_admin=True)
    add_log(db, "admin", "管理员登录", "", f"IP: {get_client_ip(request)}", get_client_ip(request))
    send_notify(db, "admin_login",
        "👤 管理员登录",
        f"**IP**: {get_client_ip(request)}\\n"
        f"> 管理员已登录后台。",
        "")
    db.commit()

    return {"code": 0, "msg": "登录成功", "data": {"token": token}}


@app.post("/api/admin/change_password")
def admin_change_password(req: ChangePasswordRequest, request: Request, db=Depends(get_db)):
    """管理员修改密码"""
    require_admin(request, db)
    config = db.query(SystemConfig).filter_by(config_key="admin_password_hash").first()

    if not config or not verify_password(req.old_password, config.config_value):
        raise HTTPException(status_code=400, detail="原密码错误")
    validate_password_strength(req.new_password)

    config.config_value = hash_password(req.new_password)
    # 记录管理员密码修改时间
    pct_config = db.query(SystemConfig).filter_by(config_key="admin_password_changed_at").first()
    now_str = datetime.now().isoformat()
    if pct_config:
        pct_config.config_value = now_str
    else:
        db.add(SystemConfig(config_key="admin_password_changed_at", config_value=now_str))
    db.commit()
    add_log(db, "admin", "修改管理员密码", "", "", get_client_ip(request))
    send_notify(db, "password_changed",
        "🔐 管理员密码已修改",
        f"> 管理员已修改后台登录密码，所有旧 Token 将失效。",
        "warning")
    db.commit()
    return {"code": 0, "msg": "管理员密码修改成功"}


# --- 激活码管理 ---

@app.post("/api/admin/codes/generate")
def admin_generate_codes(req: GenerateCodesRequest, request: Request, db=Depends(get_db)):
    """批量生成激活码"""
    admin = require_admin(request, db)

    if req.count < 1 or req.count > ACTIVATION_CODE_BATCH_MAX:
        raise HTTPException(status_code=400, detail=f"生成数量需在 1-{ACTIVATION_CODE_BATCH_MAX} 之间")
    if req.days < 1 or req.days > 3650:
        raise HTTPException(status_code=400, detail="天数需在 1-3650 之间")

    # 生成批次号
    batch_no = req.batch_no or datetime.now().strftime("B%Y%m%d%H%M%S")

    codes = []
    existing_codes = set(
        c[0] for c in db.query(ActivationCode.code).all()
    )

    for _ in range(req.count):
        # 确保不重复
        for _attempt in range(100):
            code = generate_activation_code()
            if code not in existing_codes:
                break
        existing_codes.add(code)
        codes.append(ActivationCode(
            code=code,
            code_type="time",  # 管理员批量生成的都是时长型（35位）
            days=req.days,
            status="unused",
            batch_no=batch_no,
            remark=req.remark,
            created_by="admin",
            feature_tier=req.feature_tier if req.feature_tier in ("basic", "premium") else "basic",
        ))

    db.add_all(codes)
    add_log(db, "admin", "生成激活码", batch_no, f"数量: {req.count}, 天数: {req.days}", get_client_ip(request))
    db.commit()

    return {
        "code": 0,
        "msg": f"已生成 {req.count} 个激活码",
        "data": {
            "batch_no": batch_no,
            "codes": [c.code for c in codes],
            "days": req.days,
        }
    }


@app.get("/api/admin/codes")
def admin_list_codes(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str = Query("", description="unused/used/disabled"),
    keyword: str = Query(""),
    batch_no: str = Query(""),
    code_type: str = Query("", description="time/account"),
    created_by: str = Query("", description="admin/system"),
    db=Depends(get_db),
):
    """查看激活码列表"""
    require_admin(request, db)

    query = db.query(ActivationCode)
    if status:
        query = query.filter_by(status=status)
    if keyword:
        query = query.filter(
            or_(
                ActivationCode.code.contains(keyword),
                ActivationCode.used_by_phone.contains(keyword),
                ActivationCode.remark.contains(keyword),
            )
        )
    if batch_no:
        query = query.filter_by(batch_no=batch_no)
    if code_type:
        query = query.filter_by(code_type=code_type)
    if created_by:
        query = query.filter_by(created_by=created_by)

    total = query.count()
    codes = query.order_by(desc(ActivationCode.created_at)).offset((page - 1) * page_size).limit(page_size).all()

    # 批量查询关联用户信息（用于账号型激活码显示真实使用状态）
    user_ids = [c.used_by_user_id for c in codes if c.used_by_user_id and c.code_type == "account"]
    users_map = {}
    if user_ids:
        users = db.query(User.id, User.login_count, User.last_login_at).filter(User.id.in_(user_ids)).all()
        users_map = {u.id: {"login_count": u.login_count or 0, "last_login_at": u.last_login_at} for u in users}

    return {
        "code": 0,
        "data": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "codes": [
                {
                    "id": c.id,
                    "code": c.code,
                    "code_type": c.code_type or "time",
                    "days": c.days,
                    "status": c.status,
                    "batch_no": c.batch_no,
                    "used_by_phone": c.used_by_phone or "",
                    "used_at": c.used_at.isoformat() if c.used_at else None,
                    "remark": c.remark,
                    "created_at": c.created_at.isoformat() if c.created_at else None,
                    "created_by": c.created_by or "",
                    "feature_tier": c.feature_tier or "basic",
                    # 账号型激活码：关联用户的登录状态
                    "user_id": c.used_by_user_id,
                    "user_login_count": users_map.get(c.used_by_user_id, {}).get("login_count", 0) if c.used_by_user_id else 0,
                    "user_last_login_at": users_map.get(c.used_by_user_id, {}).get("last_login_at") if c.used_by_user_id else None,
                }
                for c in codes
            ],
        }
    }


@app.put("/api/admin/codes/{code_id}/disable")
def admin_disable_code(code_id: int, request: Request, db=Depends(get_db)):
    """作废激活码"""
    require_admin(request, db)

    code = db.query(ActivationCode).filter_by(id=code_id).first()
    if not code:
        raise HTTPException(status_code=404, detail="激活码不存在")
    if code.status == "used":
        raise HTTPException(status_code=400, detail="已使用的激活码无法作废")

    old_status = code.status
    code.status = "disabled"
    add_log(db, "admin", "作废激活码", code.code, f"{old_status} -> disabled", get_client_ip(request))
    db.commit()

    return {"code": 0, "msg": f"激活码 {code.code} 已作废"}


@app.delete("/api/admin/codes/{code_id}")
def admin_delete_code(code_id: int, request: Request, db=Depends(get_db)):
    """删除激活码（含已使用）"""
    require_admin(request, db)

    code = db.query(ActivationCode).filter_by(id=code_id).first()
    if not code:
        raise HTTPException(status_code=404, detail="激活码不存在")

    code_str = code.code
    db.delete(code)
    add_log(db, "admin", "删除激活码", code_str, "", get_client_ip(request))
    db.commit()

    return {"code": 0, "msg": f"激活码 {code_str} 已删除"}


@app.post("/api/admin/codes/batch_disable")
async def admin_batch_disable_codes(request: Request, db=Depends(get_db)):
    """批量作废激活码"""
    require_admin(request, db)
    body = await request.json()
    code_ids = body.get("ids", [])
    if not code_ids:
        raise HTTPException(status_code=400, detail="请选择要作废的激活码")

    codes = db.query(ActivationCode).filter(ActivationCode.id.in_(code_ids)).all()
    count = 0
    for code in codes:
        if code.status == "used":
            continue
        code.status = "disabled"
        count += 1
    if count > 0:
        add_log(db, "admin", "批量作废激活码", "", f"数量: {count}", get_client_ip(request))
        db.commit()
    return {"code": 0, "msg": f"已作废 {count} 个激活码（跳过已使用的）"}


@app.post("/api/admin/codes/batch_delete")
async def admin_batch_delete_codes(request: Request, db=Depends(get_db)):
    """批量删除激活码（含已使用）"""
    require_admin(request, db)
    body = await request.json()
    code_ids = body.get("ids", [])
    if not code_ids:
        raise HTTPException(status_code=400, detail="请选择要删除的激活码")

    codes = db.query(ActivationCode).filter(ActivationCode.id.in_(code_ids)).all()
    count = 0
    for code in codes:
        db.delete(code)
        count += 1
    if count > 0:
        add_log(db, "admin", "批量删除激活码", "", f"数量: {count}", get_client_ip(request))
        db.commit()
    return {"code": 0, "msg": f"已删除 {count} 个激活码"}


@app.get("/api/admin/codes/export")
def admin_export_codes(
    request: Request,
    status: str = Query(""),
    batch_no: str = Query(""),
    db=Depends(get_db),
):
    """导出激活码"""
    require_admin(request, db)

    query = db.query(ActivationCode)
    if status:
        query = query.filter_by(status=status)
    if batch_no:
        query = query.filter_by(batch_no=batch_no)

    codes = query.order_by(ActivationCode.created_at).all()

    return {
        "code": 0,
        "data": {
            "codes": [
                {
                    "code": c.code,
                    "days": c.days,
                    "status": c.status,
                    "batch_no": c.batch_no,
                    "used_by_phone": c.used_by_phone or "",
                    "used_at": c.used_at.isoformat() if c.used_at else None,
                    "remark": c.remark,
                    "created_at": c.created_at.isoformat() if c.created_at else None,
                }
                for c in codes
            ]
        }
    }


# --- 激活记录 ---

@app.get("/api/admin/activations")
def admin_list_activations(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    user_id: int = Query(None),
    phone: str = Query(None),
    start_date: str = Query(None),
    end_date: str = Query(None),
    db=Depends(get_db),
):
    """查看激活记录"""
    require_admin(request, db)

    query = db.query(ActivationRecord)
    if user_id:
        query = query.filter_by(user_id=user_id)
    if phone:
        query = query.filter(ActivationRecord.phone.contains(phone))
    if start_date:
        query = query.filter(ActivationRecord.created_at >= start_date)
    if end_date:
        query = query.filter(ActivationRecord.created_at <= end_date + " 23:59:59.999999")

    total = query.count()
    records = query.order_by(desc(ActivationRecord.created_at)).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "code": 0,
        "data": {
            "total": total,
            "page": page,
            "records": [
                {
                    "id": r.id,
                    "user_id": r.user_id,
                    "username": r.username,
                    "phone": r.phone,
                    "activation_code": r.activation_code,
                    "days": r.days,
                    "old_expire_at": r.old_expire_at.isoformat() if r.old_expire_at else None,
                    "new_expire_at": r.new_expire_at.isoformat() if r.new_expire_at else None,
                    "remark": r.remark or "",
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                }
                for r in records
            ],
        }
    }


# --- 用户管理 ---

@app.get("/api/admin/users")
def admin_list_users(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    keyword: str = "",
    sort_by: str = Query("", description="排序字段：expire_at(到期时间)"),
    sort_order: str = Query("", description="排序方向：asc(升序) / desc(降序)"),
    db=Depends(get_db),
):
    """管理员获取用户列表"""
    require_admin(request, db)

    query = db.query(User)
    if keyword:
        query = query.filter(
            (User.username.contains(keyword)) | (User.nickname.contains(keyword)) | (User.remark.contains(keyword))
        )

    # 排序
    if sort_by == "expire_at" and sort_order in ("asc", "desc"):
        if sort_order == "asc":
            query = query.order_by(User.expire_at.asc().nullslast(), desc(User.created_at))
        else:
            query = query.order_by(User.expire_at.desc().nullsfirst(), desc(User.created_at))
    else:
        query = query.order_by(desc(User.created_at))

    total = query.count()
    users = query.offset((page - 1) * page_size).limit(page_size).all()
    now = datetime.now()

    # 心跳超时阈值（配置单位=分钟，需转换为秒）
    heartbeat_timeout_minutes = _get_config_int(db, "heartbeat_timeout", 600)
    online_cutoff = now - timedelta(minutes=heartbeat_timeout_minutes)

    return {
        "code": 0,
        "data": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "users": [
                {
                    "id": u.id,
                    "username": u.username,
                    "nickname": u.nickname,
                    "is_active": u.is_active,
                    "is_online": u.last_heartbeat_at is not None and u.last_heartbeat_at > online_cutoff,
                    "expire_at": u.expire_at.isoformat() if u.expire_at else None,
                    "is_valid": u.expire_at is not None and u.expire_at > now,
                    "remaining_days": _remaining_days(u.expire_at, now),
                    "remaining_time": _remaining_time_str(u.expire_at, now),
                    "is_trial_used": u.is_trial_used,
                    "machine_id": u.machine_id,
                    "register_machine_id": u.register_machine_id or "",
                    "invite_code": u.invite_code or "",
                    "invite_count": u.invite_count or 0,
                    "invited_by": u.invited_by,
                    "login_fail_count": u.login_fail_count or 0,
                    "last_heartbeat_at": u.last_heartbeat_at.isoformat() if u.last_heartbeat_at else None,
                    "remark": u.remark,
                    "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
                    "created_at": u.created_at.isoformat() if u.created_at else None,
                    "feature_tier": u.feature_tier or "basic",
                }
                for u in users
            ],
        }
    }


@app.put("/api/admin/users/{user_id}")
def admin_update_user(user_id: int, req: UpdateUserRequest, request: Request, db=Depends(get_db)):
    """管理员编辑用户"""
    require_admin(request, db)

    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    changes = []
    # 统一清洗：去控制字符 + 限长（防止污染后台展示、日志注入与通知内容）
    if req.nickname is not None:
        _nick = re.sub(r"[\x00-\x1f\x7f]", "", req.nickname or "").strip()[:32]
        user.nickname = _nick
        changes.append(f"昵称->{_nick}")
    if req.is_active is not None:
        user.is_active = req.is_active
        changes.append(f"启用->{req.is_active}")
    if req.remark is not None:
        _remark = re.sub(r"[\x00-\x1f\x7f]", "", req.remark or "").strip()[:200]
        user.remark = _remark
        changes.append(f"备注->{_remark}")

    user.updated_at = datetime.now()
    db.commit()

    add_log(db, "admin", "编辑用户", user.username, ", ".join(changes), get_client_ip(request))
    send_notify(db, "admin_edit_user",
        "✏️ 管理员编辑用户信息",
        f"**用户**: {user.phone or user.username}\\n"
        f"**修改内容**: {', '.join(changes) or '无实质变更'}\\n"
        f"> 管理员已修改该用户信息。",
        "")
    db.commit()

    return {"code": 0, "msg": "用户信息已更新"}


@app.post("/api/admin/users/{user_id}/reset_password")
def admin_reset_password(user_id: int, req: ResetPasswordRequest, request: Request, db=Depends(get_db)):
    """管理员重置用户密码"""
    require_admin(request, db)

    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")
    validate_password_strength(req.new_password)

    user.password_hash = hash_password(req.new_password)
    user.password_changed_at = datetime.now()
    db.commit()
    add_log(db, "admin", "重置密码", user.username, "", get_client_ip(request))
    send_notify(db, "admin_reset_pwd",
        "🔧 管理员重置用户密码",
        f"**用户**: {user.phone or user.username}\\n"
        f"> 管理员已手动重置该用户的密码。",
        "warning")
    db.commit()

    return {"code": 0, "msg": f"已重置 {user.username} 的密码"}


@app.delete("/api/admin/users/{user_id}")
def admin_delete_user(user_id: int, request: Request, db=Depends(get_db)):
    """管理员删除用户"""
    require_admin(request, db)

    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    username = user.username
    db.query(ActivationRecord).filter_by(user_id=user.id).delete()
    db.delete(user)
    add_log(db, "admin", "删除用户", username, "", get_client_ip(request))
    db.commit()

    return {"code": 0, "msg": f"用户 {username} 已删除"}


@app.get("/api/admin/users/grouped")
def admin_grouped_users(request: Request, db=Depends(get_db)):
    """按硬件指纹分组聚合用户，用于识别一人多号"""
    require_admin(request, db)

    now = datetime.now()

    # 心跳超时阈值（配置单位=分钟，需转换为秒）
    heartbeat_timeout_minutes = _get_config_int(db, "heartbeat_timeout", 600)
    online_cutoff = now - timedelta(minutes=heartbeat_timeout_minutes)

    # 获取所有用户的关键字段（不含 IP 隐私字段）
    users = db.query(
        User.id, User.username, User.nickname, User.is_active,
        User.expire_at, User.machine_id, User.register_machine_id,
        User.last_login_at, User.last_heartbeat_at, User.created_at,
    ).all()

    user_list = [
        {
            "id": u.id,
            "username": u.username or "",
            "nickname": u.nickname or "",
            "is_active": u.is_active,
            "is_online": u.last_heartbeat_at is not None and u.last_heartbeat_at > online_cutoff,
            "is_valid": u.expire_at is not None and u.expire_at > now,
            "expire_at": u.expire_at.isoformat() if u.expire_at else None,
            "machine_id": u.machine_id or "",
            "register_machine_id": u.register_machine_id or "",
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            "created_at": u.created_at.isoformat() if u.created_at else None,
        }
        for u in users
    ]

    # --- 按当前登录指纹分组 ---
    fp_groups = {}
    for u in user_list:
        fp = u["machine_id"]
        if not fp:
            continue
        if fp not in fp_groups:
            fp_groups[fp] = {"fingerprint": fp, "count": 0, "users": []}
        fp_groups[fp]["count"] += 1
        fp_groups[fp]["users"].append(u)

    # 只保留有多个账号的组，按账号数降序
    fp_result = sorted(
        [g for g in fp_groups.values() if g["count"] >= 2],
        key=lambda x: x["count"],
        reverse=True,
    )

    # --- 按注册指纹分组 ---
    reg_fp_groups = {}
    for u in user_list:
        fp = u["register_machine_id"]
        if not fp:
            continue
        if fp not in reg_fp_groups:
            reg_fp_groups[fp] = {"fingerprint": fp, "count": 0, "users": []}
        reg_fp_groups[fp]["count"] += 1
        reg_fp_groups[fp]["users"].append(u)

    reg_fp_result = sorted(
        [g for g in reg_fp_groups.values() if g["count"] >= 2],
        key=lambda x: x["count"],
        reverse=True,
    )

    # 汇总统计
    single_fp_users = sum(1 for u in user_list if u["machine_id"] and fp_groups.get(u["machine_id"], {}).get("count", 0) == 1)
    no_fp_users = sum(1 for u in user_list if not u["machine_id"])
    online_users = sum(1 for u in user_list if u["is_online"])

    return {
        "code": 0,
        "data": {
            "summary": {
                "total_users": len(user_list),
                "online_users": online_users,
                "unique_fingerprints": len(fp_groups),
                "fp_multi_account_groups": len(fp_result),
                "single_fp_users": single_fp_users,
                "no_fp_users": no_fp_users,
                "reg_fp_multi_account_groups": len(reg_fp_result),
            },
            "by_fingerprint": fp_result,
            "by_register_fingerprint": reg_fp_result,
        },
    }


# --- 统计 ---

@app.get("/api/admin/stats")
def admin_stats(request: Request, db=Depends(get_db)):
    """管理员统计概览"""
    require_admin(request, db)

    now = datetime.now()
    total_users = db.query(User).count()
    active_users = db.query(User).filter_by(is_active=True).count()
    valid_users = db.query(User).filter(User.expire_at.isnot(None), User.expire_at > now).count()
    expired_users = db.query(User).filter(
        (User.expire_at.isnot(None)) & (User.expire_at <= now)
    ).count()
    never_activated = db.query(User).filter(User.expire_at.is_(None)).count()

    total_codes = db.query(ActivationCode).count()
    unused_codes = db.query(ActivationCode).filter_by(status="unused").count()
    used_codes = db.query(ActivationCode).filter_by(status="used").count()

    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    today_new = db.query(User).filter(User.created_at >= today_start).count()
    today_activated = db.query(ActivationCode).filter(ActivationCode.used_at >= today_start).count()
    today_codes_generated = db.query(ActivationCode).filter(
        ActivationCode.created_at >= today_start,
        ActivationCode.status != "used"
    ).count()

    return {
        "code": 0,
        "data": {
            "total_users": total_users,
            "active_users": active_users,
            "valid_users": valid_users,
            "expired_users": expired_users,
            "never_activated": never_activated,
            "total_codes": total_codes,
            "unused_codes": unused_codes,
            "used_codes": used_codes,
            "today_new_users": today_new,
            "today_activated": today_activated,
            "today_codes_generated": today_codes_generated,
        }
    }


# --- 管理员手动续期 ---

class ManualRenewRequest(BaseModel):
    days: int = 30


@app.post("/api/admin/users/{user_id}/renew")
async def admin_renew_user(user_id: int, req: ManualRenewRequest, request: Request, db=Depends(get_db)):
    """管理员手动给用户续期"""
    require_admin(request, db)

    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")
    if req.days < 1 or req.days > 3650:
        raise HTTPException(status_code=400, detail="天数需在 1-3650 之间")

    now = datetime.now()
    old_expire_at = user.expire_at
    if user.expire_at and user.expire_at > now:
        new_expire_at = user.expire_at + timedelta(days=req.days)
    else:
        new_expire_at = now + timedelta(days=req.days)

    user.expire_at = new_expire_at
    user.updated_at = now
    user.total_days_charged = (user.total_days_charged or 0) + req.days

    # 记录激活历史
    record = ActivationRecord(
        user_id=user.id,
        username=user.username,
        phone=user.phone or "",
        activation_code="[管理员手动续期]",
        days=req.days,
        old_expire_at=old_expire_at,
        new_expire_at=new_expire_at,
        remark="管理员手动续期",
    )
    db.add(record)

    add_log(db, "admin", "手动续期", user.phone or user.username, f"+{req.days}天", get_client_ip(request))
    db.commit()

    return {"code": 0, "msg": f"已为用户续期 {req.days} 天，新到期时间: {new_expire_at.strftime('%Y-%m-%d %H:%M')}"}


# --- 规格配置 ---

class ServicePlanRequest(BaseModel):
    name: str
    days: int
    credits: float = 0
    is_active: bool = True
    sort_order: int = 0


@app.get("/api/admin/service_plans")
def admin_list_service_plans(request: Request, db=Depends(get_db)):
    """获取规格列表"""
    require_admin(request, db)
    plans = db.query(ServicePlan).order_by(ServicePlan.sort_order, ServicePlan.id).all()
    return {
        "code": 0,
        "data": {
            "plans": [
                {
                    "id": p.id,
                    "name": p.name,
                    "days": p.days,
                    "credits": p.credits,
                    "is_active": p.is_active,
                    "sort_order": p.sort_order,
                }
                for p in plans
            ]
        }
    }


@app.post("/api/admin/service_plans")
def admin_create_service_plan(req: ServicePlanRequest, request: Request, db=Depends(get_db)):
    """创建规格"""
    require_admin(request, db)
    plan = ServicePlan(
        name=req.name,
        days=req.days,
        credits=req.credits,
        is_active=req.is_active,
        sort_order=req.sort_order,
    )
    db.add(plan)
    add_log(db, "admin", "创建规格", req.name, f"{req.days}天 / {req.credits}积分", get_client_ip(request))
    db.commit()
    db.refresh(plan)
    return {"code": 0, "msg": "已创建", "data": {"id": plan.id}}


@app.put("/api/admin/service_plans/{plan_id}")
def admin_update_service_plan(plan_id: int, req: ServicePlanRequest, request: Request, db=Depends(get_db)):
    """编辑规格"""
    require_admin(request, db)
    plan = db.query(ServicePlan).filter_by(id=plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="不存在")
    plan.name = req.name
    plan.days = req.days
    plan.credits = req.credits
    plan.is_active = req.is_active
    plan.sort_order = req.sort_order
    add_log(db, "admin", "编辑规格", req.name, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "已更新"}


@app.delete("/api/admin/service_plans/{plan_id}")
def admin_delete_service_plan(plan_id: int, request: Request, db=Depends(get_db)):
    """删除规格"""
    require_admin(request, db)
    plan = db.query(ServicePlan).filter_by(id=plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail="不存在")
    name = plan.name
    db.delete(plan)
    add_log(db, "admin", "删除规格", name, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "已删除"}


@app.get("/api/service_plans")
def get_active_service_plans(db=Depends(get_db)):
    """客户端获取可用规格"""
    plans = db.query(ServicePlan).filter_by(is_active=True).order_by(ServicePlan.sort_order, ServicePlan.id).all()
    return {
        "code": 0,
        "data": {
            "plans": [{"id": p.id, "name": p.name, "days": p.days, "credits": p.credits} for p in plans]
        }
    }


# --- 增强统计 ---

@app.get("/api/admin/stats/enhanced")
def admin_stats_enhanced(request: Request, db=Depends(get_db)):
    """增强版统计（含即将到期、收入统计等）"""
    require_admin(request, db)

    now = datetime.now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    # 基础统计
    total_users = db.query(User).count()
    valid_users = db.query(User).filter(User.expire_at.isnot(None), User.expire_at > now).count()
    expired_users = db.query(User).filter(
        (User.expire_at.isnot(None)) & (User.expire_at <= now)
    ).count()

    # 即将到期用户（7天内）
    expiring_7d = db.query(User).filter(
        User.expire_at > now,
        User.expire_at <= now + timedelta(days=7),
        User.is_active == True,
    ).count()
    expiring_3d = db.query(User).filter(
        User.expire_at > now,
        User.expire_at <= now + timedelta(days=3),
        User.is_active == True,
    ).count()
    expiring_1d = db.query(User).filter(
        User.expire_at > now,
        User.expire_at <= now + timedelta(days=1),
        User.is_active == True,
    ).count()

    # 今日数据
    today_new = db.query(User).filter(User.created_at >= today_start).count()
    today_activated = db.query(ActivationCode).filter(ActivationCode.used_at >= today_start).count()

    # 总充值天数
    total_days_charged = db.query(func.sum(User.total_days_charged)).scalar() or 0
    total_codes_generated = db.query(ActivationCode).count()
    total_codes_used = db.query(ActivationCode).filter_by(status="used").count()

    # 最近7天新增趋势
    trend = []
    for i in range(6, -1, -1):
        day_start = today_start - timedelta(days=i)
        day_end = day_start + timedelta(days=1)
        day_new = db.query(User).filter(User.created_at >= day_start, User.created_at < day_end).count()
        day_activated = db.query(ActivationCode).filter(ActivationCode.used_at >= day_start, ActivationCode.used_at < day_end).count()
        trend.append({
            "date": day_start.strftime("%m-%d"),
            "new_users": day_new,
            "activated": day_activated,
        })

    return {
        "code": 0,
        "data": {
            "total_users": total_users,
            "valid_users": valid_users,
            "expired_users": expired_users,
            "expiring_7d": expiring_7d,
            "expiring_3d": expiring_3d,
            "expiring_1d": expiring_1d,
            "today_new": today_new,
            "today_activated": today_activated,
            "total_days_charged": total_days_charged,
            "total_codes_generated": total_codes_generated,
            "total_codes_used": total_codes_used,
            "trend": trend,
        }
    }


# --- 系统维护模式 ---

@app.get("/api/admin/maintenance")
def admin_get_maintenance(request: Request, db=Depends(get_db)):
    """获取维护模式状态"""
    require_admin(request, db)
    config = db.query(SystemConfig).filter_by(config_key="maintenance_mode").first()
    return {"code": 0, "data": {"enabled": config.config_value == "true" if config else False}}


@app.post("/api/admin/maintenance")
async def admin_set_maintenance(request: Request, db=Depends(get_db)):
    """设置维护模式"""
    require_admin(request, db)
    body = await request.json()
    enabled = body.get("enabled", False)

    config = db.query(SystemConfig).filter_by(config_key="maintenance_mode").first()
    if config:
        config.config_value = "true" if enabled else "false"
    else:
        config = SystemConfig(config_key="maintenance_mode", config_value="true" if enabled else "false")
        db.add(config)

    # 同时更新维护公告内容
    msg = body.get("message", "系统维护中，请稍后再试...")
    msg_config = db.query(SystemConfig).filter_by(config_key="maintenance_message").first()
    if msg_config:
        msg_config.config_value = msg
    else:
        db.add(SystemConfig(config_key="maintenance_message", config_value=msg))

    add_log(db, "admin", "维护模式", "", f"{'开启' if enabled else '关闭'}", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"维护模式已{'开启' if enabled else '关闭'}"}


@app.get("/api/maintenance")
def get_maintenance_status(db=Depends(get_db)):
    """客户端检查维护模式状态"""
    config = db.query(SystemConfig).filter_by(config_key="maintenance_mode").first()
    enabled = config.config_value == "true" if config else False
    msg_config = db.query(SystemConfig).filter_by(config_key="maintenance_message").first()
    message = msg_config.config_value if msg_config else "系统维护中，请稍后再试..."
    return {"code": 0, "data": {"enabled": enabled, "message": message if enabled else ""}}


# --- 系统配置 ---

@app.get("/api/admin/config/{key}")
def admin_get_config(key: str, request: Request, db=Depends(get_db)):
    """获取系统配置"""
    require_admin(request, db)
    config = db.query(SystemConfig).filter_by(config_key=key).first()
    return {"code": 0, "data": {"key": key, "value": config.config_value if config else ""}}


@app.post("/api/admin/config")
def admin_set_config(req: ConfigUpdateRequest, request: Request, db=Depends(get_db)):
    """设置系统配置"""
    require_admin(request, db)

    config = db.query(SystemConfig).filter_by(config_key=req.config_key).first()
    if config:
        config.config_value = req.config_value
        config.updated_at = datetime.now()
    else:
        config = SystemConfig(config_key=req.config_key, config_value=req.config_value)
        db.add(config)

    add_log(db, "admin", "修改配置", req.config_key, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "配置已保存"}



# ========== 通知配置 ==========

@app.get("/api/admin/notify/config")
def admin_get_notify_config(request: Request, db=Depends(get_db)):
    """获取通知配置"""
    require_admin(request, db)
    config = db.query(SystemConfig).filter(
        SystemConfig.config_key.like("notify_%")
    ).all()
    cfg = {c.config_key: c.config_value for c in config}
    events = []
    for key, (default_on, desc) in NOTIFY_EVENTS.items():
        ck = f"notify_event_{key}"
        events.append({"key": key, "desc": desc, "enabled": int(cfg.get(ck, "1" if default_on else "0")) == 1})
    return {"code": 0, "data": {"enabled": int(cfg.get("notify_enabled", "0")) == 1, "channel": cfg.get("notify_channel", "wecom"), "webhook_url": cfg.get("notify_webhook_url", ""), "events": events}}


class NotifyConfigBody(BaseModel):
    enabled: bool = False
    channel: str = "wecom"
    webhook_url: str = ""
    events: Optional[dict] = None


@app.post("/api/admin/notify/config")
def admin_set_notify_config(req: NotifyConfigBody, request: Request, db=Depends(get_db)):
    """保存通知配置"""
    require_admin(request, db)
    _save_notify_cfg(db, "notify_enabled", "1" if req.enabled else "0")
    _save_notify_cfg(db, "notify_channel", req.channel if req.channel in ("wecom", "dingtalk") else "wecom")
    _save_notify_cfg(db, "notify_webhook_url", req.webhook_url.strip())
    if req.events:
        for key, val in req.events.items():
            if key in NOTIFY_EVENTS:
                _save_notify_cfg(db, f"notify_event_{key}", "1" if val else "0")
    add_log(db, "admin", "修改通知配置", f"渠道:{req.channel}, 启用:{req.enabled}", "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "通知配置已保存"}


@app.post("/api/admin/notify/test")
async def admin_test_notify(request: Request, db=Depends(get_db)):
    """发送测试通知"""
    require_admin(request, db)
    try:
        body = await request.json()
    except Exception:
        body = {}
    url = body.get("webhook_url", "").strip()
    channel = body.get("channel", "wecom")
    if not url:
        c1 = db.query(SystemConfig).filter_by(config_key="notify_webhook_url").first()
        url = c1.config_value.strip() if c1 else ""
        c2 = db.query(SystemConfig).filter_by(config_key="notify_channel").first()
        channel = c2.config_value.strip() if c2 else "wecom"
    if not url:
        raise HTTPException(status_code=400, detail="请先配置 Webhook URL")
    ok, msg = send_test_notify(url, channel)
    return {"code": 0 if ok else 1, "msg": msg}


def _save_notify_cfg(db, key, value):
    """保存单个通知配置"""
    c = db.query(SystemConfig).filter_by(config_key=key).first()
    if c:
        c.config_value = value
        c.updated_at = datetime.now()
    else:
        db.add(SystemConfig(config_key=key, config_value=value))



@app.get("/api/admin/logs")
def admin_list_logs(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    action: str = Query(None),
    operator: str = Query(None),
    start_date: str = Query(None),
    end_date: str = Query(None),
    db=Depends(get_db),
):
    """管理员查看操作日志"""
    require_admin(request, db)

    query = db.query(OperationLog)
    if action:
        query = query.filter_by(action=action)
    if operator:
        query = query.filter(OperationLog.operator.contains(operator))
    if start_date:
        query = query.filter(OperationLog.created_at >= start_date)
    if end_date:
        query = query.filter(OperationLog.created_at <= end_date + " 23:59:59.999999")

    total = query.count()
    logs = query.order_by(desc(OperationLog.created_at)).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "code": 0,
        "data": {
            "total": total,
            "page": page,
            "logs": [
                {
                    "id": l.id,
                    "operator": l.operator,
                    "action": l.action,
                    "target": l.target,
                    "detail": l.detail,
                    "created_at": l.created_at.isoformat() if l.created_at else None,
                }
                for l in logs
            ],
        }
    }


# ========== 公告管理（管理员） ==========

class AnnouncementRequest(BaseModel):
    title: str
    content: str = ""
    type: str = "notice"     # notice / maintenance / update
    is_active: bool = True
    priority: int = 0


@app.get("/api/admin/announcements")
def admin_list_announcements(request: Request, db=Depends(get_db)):
    """管理员获取公告列表"""
    require_admin(request, db)
    announcements = db.query(Announcement).order_by(desc(Announcement.priority), desc(Announcement.created_at)).all()
    return {
        "code": 0,
        "data": {
            "announcements": [
                {
                    "id": a.id,
                    "title": a.title,
                    "content": a.content,
                    "type": a.type,
                    "is_active": a.is_active,
                    "priority": a.priority,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                    "updated_at": a.updated_at.isoformat() if a.updated_at else None,
                }
                for a in announcements
            ]
        }
    }


@app.post("/api/admin/announcements")
def admin_create_announcement(req: AnnouncementRequest, request: Request, db=Depends(get_db)):
    """管理员创建公告"""
    require_admin(request, db)
    announcement = Announcement(
        title=req.title,
        content=req.content,
        type=req.type,
        is_active=req.is_active,
        priority=req.priority,
    )
    db.add(announcement)
    add_log(db, "admin", "发布公告", req.title, f"类型: {req.type}", get_client_ip(request))
    db.commit()
    db.refresh(announcement)
    return {"code": 0, "msg": "公告已发布", "data": {"id": announcement.id}}


@app.put("/api/admin/announcements/{announcement_id}")
def admin_update_announcement(announcement_id: int, req: AnnouncementRequest, request: Request, db=Depends(get_db)):
    """管理员编辑公告"""
    require_admin(request, db)
    announcement = db.query(Announcement).filter_by(id=announcement_id).first()
    if not announcement:
        raise HTTPException(status_code=404, detail="公告不存在")
    announcement.title = req.title
    announcement.content = req.content
    announcement.type = req.type
    announcement.is_active = req.is_active
    announcement.priority = req.priority
    announcement.updated_at = datetime.now()
    add_log(db, "admin", "编辑公告", req.title, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "公告已更新"}


@app.delete("/api/admin/announcements/{announcement_id}")
def admin_delete_announcement(announcement_id: int, request: Request, db=Depends(get_db)):
    """管理员删除公告"""
    require_admin(request, db)
    announcement = db.query(Announcement).filter_by(id=announcement_id).first()
    if not announcement:
        raise HTTPException(status_code=404, detail="公告不存在")
    title = announcement.title
    db.delete(announcement)
    add_log(db, "admin", "删除公告", title, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "公告已删除"}


# ========== 版本管理（管理员） ==========

class AppVersionRequest(BaseModel):
    version: str
    download_url: str = ""
    update_log: str = ""
    is_force: bool = False
    min_version: str = ""
    is_active: bool = True


@app.get("/api/admin/versions")
def admin_list_versions(request: Request, db=Depends(get_db)):
    """管理员获取版本列表"""
    require_admin(request, db)
    versions = db.query(AppVersion).order_by(desc(AppVersion.created_at)).all()
    return {
        "code": 0,
        "data": {
            "versions": [
                {
                    "id": v.id,
                    "version": v.version,
                    "download_url": v.download_url,
                    "update_log": v.update_log,
                    "is_force": v.is_force,
                    "min_version": v.min_version,
                    "is_active": v.is_active,
                    "created_at": v.created_at.isoformat() if v.created_at else None,
                }
                for v in versions
            ]
        }
    }


@app.post("/api/admin/versions")
def admin_create_version(req: AppVersionRequest, request: Request, db=Depends(get_db)):
    """管理员创建版本"""
    require_admin(request, db)
    # 新版本发布时，自动把其他版本设为不活跃
    if req.is_active:
        db.query(AppVersion).update({AppVersion.is_active: False})
    version = AppVersion(
        version=req.version,
        download_url=req.download_url,
        update_log=req.update_log,
        is_force=req.is_force,
        min_version=req.min_version,
        is_active=req.is_active,
    )
    db.add(version)
    add_log(db, "admin", "发布版本", req.version, f"强制更新: {req.is_force}", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "版本已发布"}


@app.put("/api/admin/versions/{version_id}")
def admin_update_version(version_id: int, req: AppVersionRequest, request: Request, db=Depends(get_db)):
    """管理员编辑版本"""
    require_admin(request, db)
    version = db.query(AppVersion).filter_by(id=version_id).first()
    if not version:
        raise HTTPException(status_code=404, detail="版本不存在")
    if req.is_active:
        db.query(AppVersion).filter(AppVersion.id != version_id).update({AppVersion.is_active: False})
    version.version = req.version
    version.download_url = req.download_url
    version.update_log = req.update_log
    version.is_force = req.is_force
    version.min_version = req.min_version
    version.is_active = req.is_active
    add_log(db, "admin", "编辑版本", req.version, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "版本已更新"}


@app.delete("/api/admin/versions/{version_id}")
def admin_delete_version(version_id: int, request: Request, db=Depends(get_db)):
    """管理员删除版本"""
    require_admin(request, db)
    version = db.query(AppVersion).filter_by(id=version_id).first()
    if not version:
        raise HTTPException(status_code=404, detail="版本不存在")
    ver = version.version
    db.delete(version)
    add_log(db, "admin", "删除版本", ver, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "版本已删除"}


# ========== 客户端接口 ==========

@app.get("/api/announcements")
def get_active_announcements(db=Depends(get_db)):
    """客户端获取当前有效公告"""
    announcements = db.query(Announcement).filter_by(is_active=True).order_by(desc(Announcement.priority), desc(Announcement.created_at)).all()
    return {
        "code": 0,
        "data": {
            "announcements": [
                {
                    "id": a.id,
                    "title": a.title,
                    "content": a.content,
                    "type": a.type,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in announcements
            ]
        }
    }


@app.get("/api/version/check")
def check_app_version(client_version: str = Query("", description="客户端当前版本号"), db=Depends(get_db)):
    """客户端检查更新"""
    latest = db.query(AppVersion).filter_by(is_active=True).order_by(desc(AppVersion.created_at)).first()
    if not latest:
        return {"code": 0, "data": {"has_update": False, "current_is_latest": True}}

    has_update = False
    is_force = False
    download_url = latest.download_url
    update_log = latest.update_log

    if client_version:
        # 简单版本号比较
        try:
            client_parts = [int(x) for x in client_version.split(".")]
            latest_parts = [int(x) for x in latest.version.split(".")]
            # 补齐长度
            max_len = max(len(client_parts), len(latest_parts))
            client_parts += [0] * (max_len - len(client_parts))
            latest_parts += [0] * (max_len - len(latest_parts))
            if latest_parts > client_parts:
                has_update = True
                # 检查是否低于最低兼容版本（强制更新）
                if latest.min_version:
                    min_parts = [int(x) for x in latest.min_version.split(".")]
                    min_parts += [0] * (max_len - len(min_parts))
                    if client_parts < min_parts:
                        is_force = True
                    else:
                        is_force = latest.is_force
        except (ValueError, AttributeError):
            has_update = True
            is_force = latest.is_force
    else:
        has_update = True
        is_force = latest.is_force

    return {
        "code": 0,
        "data": {
            "has_update": has_update,
            "current_is_latest": not has_update,
            "latest_version": latest.version,
            "download_url": download_url,
            "update_log": update_log,
            "is_force": is_force,
        }
    }


@app.post("/api/device/login")
async def device_login(request: Request, db=Depends(get_db)):
    """设备登录（单设备限制）- 客户端启动时调用"""
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=401, detail="用户不存在")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="账号已被禁用")

    # 获取客户端机器码
    try:
        body = await request.json()
        machine_id = body.get("machine_id", "") if body else ""
    except Exception:
        machine_id = ""

    now = datetime.now()

    # 设备黑名单检查
    if machine_id:
        device_blocked = db.query(Blacklist).filter(
            Blacklist.type == "device", Blacklist.value == machine_id,
            or_(Blacklist.expire_at.is_(None), Blacklist.expire_at > now),
        ).first()
        if device_blocked:
            return {"code": 0, "data": {"allowed": False, "reason": "blocked", "message": "该设备已被限制"}}

    # 检查是否过期
    if user.expire_at and user.expire_at <= now:
        return {
            "code": 0,
            "data": {
                "allowed": False,
                "reason": "expired",
                "message": "账号已过期，请使用激活码续期",
                "expire_at": user.expire_at.isoformat() if user.expire_at else None,
            }
        }

    # 检查强制下线
    if user.force_logout_at and user.force_logout_at > (user.last_login_at or datetime.min):
        user.force_logout_at = None
        db.commit()
        return {"code": 0, "data": {"allowed": False, "reason": "force_logout", "message": "管理员已将您强制下线"}}

    # 一号一登：更新机器码（新设备自动踢掉旧设备）
    kicked = False
    if machine_id and user.machine_id and user.machine_id != machine_id:
        kicked = True
    if machine_id:
        if not _save_user_device(db, user.id, machine_id, get_client_ip(request)):
            db.commit()
            max_devices = _get_config_int(db, "max_devices_per_user", 5)
            send_notify(db, "device_limit_reject",
                "⚠️ 设备登录超限 — 设备登录被拒绝",
                f"**用户**: {user.phone or user.username}\n"
                f"**设备数已达上限**: {max_devices} 台\n"
                f"新设备指纹: {machine_id[:24]}...\n"
                f"> 该用户尝试在超出上限的新设备上登录（device_login 接口），已自动拒绝。",
                "warning")
            return {
                "code": 0,
                "data": {
                    "allowed": False,
                    "reason": "device_limit",
                    "message": f"您已在 {max_devices} 台不同设备上登录过，如需更换设备请联系管理员",
                }
            }
        user.machine_id = machine_id

    user.last_login_at = now
    user.last_login_ip = get_client_ip(request)
    user.last_heartbeat_at = now
    db.commit()

    if kicked:
        send_notify(db, "abnormal_login", "⚠️ 异常登录检测", f"**用户**：{user.username}\n**新设备**：{machine_id[:16]}...\n**IP**：{get_client_ip(request)}\n**旧设备已被踢下线**", "warning")

    return {
        "code": 0,
        "data": {
            "allowed": True,
            "kicked_other": kicked,
            "message": "登录成功" + ("，已在其他设备上踢出旧登录" if kicked else ""),
            "remaining_days": _remaining_days(user.expire_at, now),
            "remaining_time": _remaining_time_str(user.expire_at, now),
            "expire_at": user.expire_at.isoformat() if user.expire_at else None,
            "feature_tier": user.feature_tier or "basic",
        }
    }


@app.post("/api/heartbeat")
async def heartbeat(request: Request, db=Depends(get_db)):
    """客户端心跳 — 检查设备一致性、过期、维护模式、强制下线、公告"""
    payload = get_current_user(request, db)
    user = db.query(User).filter_by(id=payload["user_id"]).first()
    if not user:
        raise HTTPException(status_code=401, detail="用户不存在")

    try:
        body = await request.json()
        machine_id = body.get("machine_id", "") if body else ""
    except Exception:
        machine_id = ""

    now = datetime.now()
    result = {"allowed": True, "force_logout": False, "message": "", "announcements": []}

    # 1. 账号禁用检查
    if not user.is_active:
        result["allowed"] = False
        result["force_logout"] = True
        result["message"] = "账号已被禁用"
        return {"code": 0, "data": result}

    # 2. 强制下线检查
    if user.force_logout_at and user.force_logout_at > (user.last_heartbeat_at or datetime.min):
        user.force_logout_at = None
        db.commit()
        result["allowed"] = False
        result["force_logout"] = True
        result["message"] = "管理员已将您强制下线"
        return {"code": 0, "data": result}

    # 3. 一号一登：machine_id 不匹配 → 被踢
    if machine_id and user.machine_id and user.machine_id != machine_id:
        result["allowed"] = False
        result["force_logout"] = True
        result["message"] = "账号已在其他设备登录，您已被踢出"
        return {"code": 0, "data": result}

    # 4. 过期检查
    if user.expire_at and user.expire_at <= now:
        result["allowed"] = False
        result["message"] = "账号已过期，请使用激活码续期"
        return {"code": 0, "data": result}

    # 5. 维护模式检查
    maint_config = db.query(SystemConfig).filter_by(config_key="maintenance_mode").first()
    if maint_config and maint_config.config_value == "true":
        msg_config = db.query(SystemConfig).filter_by(config_key="maintenance_message").first()
        result["maintenance"] = True
        result["maintenance_message"] = msg_config.config_value if msg_config else "系统维护中，请稍后再试..."

    # 6. 更新心跳时间
    user.last_heartbeat_at = now
    db.commit()

    # 7. 获取活跃公告
    announcements = db.query(Announcement).filter_by(is_active=True).order_by(
        desc(Announcement.priority), desc(Announcement.created_at)
    ).limit(5).all()
    result["announcements"] = [
        {"id": a.id, "title": a.title, "content": a.content, "type": a.type}
        for a in announcements
    ]
    result["remaining_days"] = _remaining_days(user.expire_at, now)
    result["remaining_time"] = _remaining_time_str(user.expire_at, now)

    # 功能权限等级
    result["feature_tier"] = user.feature_tier or "basic"

    # 返回当前心跳间隔配置（分钟），客户端据此调整本地定时器
    result["heartbeat_interval_minutes"] = _get_config_int(db, "heartbeat_interval", 480)

    # 强制服务器连接配置
    require_server = _get_config_int(db, "require_server_connection", 0)
    result["require_server_connection"] = bool(require_server)

    # 返回服务器当前时间（北京时间）
    result["server_time"] = now.isoformat()

    # 强制心跳同步标记（管理员点击"立即触发"时为true）
    result["force_sync"] = _is_force_heartbeat_active(db)

    return {"code": 0, "data": result}


# ========== 黑名单管理 ==========

class BlacklistRequest(BaseModel):
    type: str          # ip / device / phone
    value: str
    reason: str = ""
    expire_days: int = 0  # 0=永久


@app.get("/api/admin/blacklist")
def admin_list_blacklist(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    type: str = Query(""),
    keyword: str = Query(""),
    db=Depends(get_db),
):
    """管理员获取黑名单列表"""
    require_admin(request, db)
    query = db.query(Blacklist)
    if type:
        query = query.filter_by(type=type)
    if keyword:
        query = query.filter(or_(Blacklist.value.contains(keyword), Blacklist.reason.contains(keyword)))
    total = query.count()
    items = query.order_by(desc(Blacklist.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    now = datetime.now()
    return {
        "code": 0,
        "data": {
            "total": total,
            "page": page,
            "items": [
                {
                    "id": b.id,
                    "type": b.type,
                    "value": b.value,
                    "reason": b.reason,
                    "is_active": b.expire_at is None or b.expire_at > now,
                    "expire_at": b.expire_at.isoformat() if b.expire_at else None,
                    "created_at": b.created_at.isoformat() if b.created_at else None,
                }
                for b in items
            ],
        }
    }


@app.post("/api/admin/blacklist")
def admin_add_blacklist(req: BlacklistRequest, request: Request, db=Depends(get_db)):
    """添加黑名单"""
    require_admin(request, db)
    if req.type not in ("ip", "device", "phone"):
        raise HTTPException(status_code=400, detail="类型必须是 ip/device/phone")
    if not req.value.strip():
        raise HTTPException(status_code=400, detail="值不能为空")

    # 检查是否已存在
    existing = db.query(Blacklist).filter_by(type=req.type, value=req.value.strip()).first()
    if existing:
        raise HTTPException(status_code=400, detail="该记录已存在")

    expire_at = None
    if req.expire_days > 0:
        expire_at = datetime.now() + timedelta(days=req.expire_days)

    item = Blacklist(type=req.type, value=req.value.strip(), reason=req.reason, expire_at=expire_at)
    db.add(item)
    add_log(db, "admin", "添加黑名单", f"{req.type}:{req.value}", req.reason, get_client_ip(request))
    send_notify(db, "blacklist_add",
        "🚫 添加黑名单",
        f"**类型**: {req.type}\\n"
        f"**值**: {req.value.strip()}\\n"
        f"**原因**: {req.reason or '未填写'}\\n"
        f"> 已添加到黑名单，相关请求将被拒绝。",
        "warning")
    db.commit()
    blacklist_cache.invalidate()
    return {"code": 0, "msg": "已添加到黑名单"}


@app.delete("/api/admin/blacklist/{item_id}")
def admin_delete_blacklist(item_id: int, request: Request, db=Depends(get_db)):
    """删除黑名单"""
    require_admin(request, db)
    item = db.query(Blacklist).filter_by(id=item_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="记录不存在")
    info = f"{item.type}:{item.value}"
    db.delete(item)
    add_log(db, "admin", "删除黑名单", info, "", get_client_ip(request))
    send_notify(db, "blacklist_remove",
        "✅ 移除黑名单",
        f"**类型**: {item.type}\\n"
        f"**值**: {item.value}\\n"
        f"> 已从黑名单中移除。",
        "")
    db.commit()
    blacklist_cache.invalidate()
    return {"code": 0, "msg": "已从黑名单移除"}


# ========== 强制下线 ==========

@app.get("/api/admin/users/{user_id}/devices")
def admin_list_user_devices(user_id: int, request: Request, db=Depends(get_db)):
    """管理员查看某用户所有历史登录设备"""
    require_admin(request, db)
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    devices = db.query(UserDevice).filter_by(user_id=user_id).order_by(
        desc(UserDevice.last_login_at)
    ).all()

    # 获取同IP账号数（不暴露IP，仅返回计数）
    ip_account_count = 0
    if user.last_login_ip:
        ip_account_count = db.query(User).filter(User.last_login_ip == user.last_login_ip).count()

    max_devices = _get_config_int(db, "max_devices_per_user", 5)
    max_accounts_per_ip = _get_config_int(db, "max_accounts_per_ip", 10)

    return {
        "code": 0,
        "data": {
            "username": user.username or "",
            "nickname": user.nickname or "",
            "current_machine_id": user.machine_id or "",
            "max_devices": max_devices,
            "max_accounts_per_ip": max_accounts_per_ip,
            "ip_account_count": ip_account_count,
            "devices": [
                {
                    "id": d.id,
                    "machine_id": d.machine_id,
                    "first_login_at": d.first_login_at.isoformat() if d.first_login_at else None,
                    "last_login_at": d.last_login_at.isoformat() if d.last_login_at else None,
                    "login_count": d.login_count or 1,
                    "remark": d.remark or "",
                    "is_current": d.machine_id == user.machine_id,
                    "is_online": _is_device_online(d, db),
                }
                for d in devices
            ],
        }
    }


@app.delete("/api/admin/users/{user_id}/devices/{device_id}")
def admin_delete_user_device(user_id: int, device_id: int, request: Request, db=Depends(get_db)):
    """管理员删除某用户的一条设备记录（释放设备配额）"""
    require_admin(request, db)
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    device = db.query(UserDevice).filter_by(id=device_id, user_id=user_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="设备记录不存在")

    machine_id = device.machine_id
    # 如果删除的是当前活跃设备，清除用户的 machine_id
    if user.machine_id == machine_id:
        user.machine_id = None
    db.delete(device)
    add_log(db, "admin", "删除设备", user.phone or user.username,
            f"已删除设备指纹: {machine_id[:20]}...", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"已删除设备 {machine_id[:20]}..."}


@app.post("/api/admin/users/{user_id}/force_logout")
def admin_force_logout(user_id: int, request: Request, db=Depends(get_db)):
    """管理员远程强制下线用户"""
    require_admin(request, db)
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")
    user.force_logout_at = datetime.now()
    add_log(db, "admin", "强制下线", user.phone or user.username, "", get_client_ip(request))
    send_notify(db, "force_logout", "⛔ 用户被强制下线", f"**用户**：{user.phone or user.username}\n**操作者**：管理员", "warning")
    db.commit()
    return {"code": 0, "msg": f"已对 {user.phone or user.username} 发起强制下线"}


# ========== 密码重置审批管理（管理员）==========

@app.get("/api/admin/password_reset_requests")
def admin_list_reset_requests(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str = Query(""),
    keyword: str = Query(""),
    db=Depends(get_db),
):
    """管理员获取密码重置申请列表"""
    require_admin(request, db)

    query = db.query(PasswordResetRequest)
    if status:
        query = query.filter_by(status=status)
    if keyword:
        query = query.filter(PasswordResetRequest.activation_code.contains(keyword))

    total = query.count()
    items = query.order_by(desc(PasswordResetRequest.created_at)).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "code": 0,
        "data": {
            "total": total,
            "page": page,
            "items": [
                {
                    "id": r.id,
                    "activation_code": r.activation_code,
                    "user_id": r.user_id,
                    "phone": r.phone or "",
                    "status": r.status,
                    "reason": r.reason,
                    "admin_remark": r.admin_remark or "",
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
                }
                for r in items
            ],
        }
    }


class ReviewResetRequest(BaseModel):
    action: str       # approve / reject
    remark: str = ""  # 审批备注


@app.post("/api/admin/password_reset_requests/{request_id}/review")
def admin_review_reset_request(request_id: int, req: ReviewResetRequest, request: Request, db=Depends(get_db)):
    """管理员审批密码重置申请"""
    require_admin(request, db)

    if req.action not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="action 必须是 approve 或 reject")

    reset_req = db.query(PasswordResetRequest).filter_by(id=request_id).first()
    if not reset_req:
        raise HTTPException(status_code=404, detail="申请不存在")
    if reset_req.status != "pending":
        raise HTTPException(status_code=400, detail="该申请已被处理")

    now = datetime.now()
    if req.action == "approve":
        reset_req.status = "approved"
    else:
        reset_req.status = "rejected"
    reset_req.admin_remark = req.remark
    reset_req.reviewed_at = now

    add_log(db, "admin", f"审批密码重置（{'通过' if req.action == 'approve' else '拒绝'}）",
            reset_req.activation_code, req.remark, get_client_ip(request))

    if req.action == "approve":
        send_notify(db, "password_reset_approve",
            "✅ 密码重置审批 — 已通过",
            f"**用户**: {reset_req.phone or reset_req.activation_code}\\n"
            f"**激活码**: {reset_req.activation_code}\\n"
            f"> 管理员已通过该用户的密码重置申请，用户现在可以重置密码了。",
            "green")
    db.commit()

    action_text = "通过" if req.action == "approve" else "拒绝"
    return {"code": 0, "msg": f"已{action_text}密码重置申请"}











# ========== 设备注册限制管理（管理员）==========

@app.get("/api/admin/device_limits")
def admin_list_device_limits(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    keyword: str = Query(""),
    db=Depends(get_db),
):
    """获取设备注册限制列表"""
    require_admin(request, db)
    query = db.query(DeviceRegLimit)
    if keyword:
        query = query.filter(DeviceRegLimit.machine_id.contains(keyword) | DeviceRegLimit.remark.contains(keyword))
    total = query.count()
    items = query.order_by(DeviceRegLimit.updated_at.desc()).offset((page - 1) * page_size).limit(page_size).all()

    result = []
    for d in items:
        # 统计该设备已注册的账号数
        account_count = db.query(ActivationCode).filter(
            ActivationCode.machine_id == d.machine_id,
            ActivationCode.code_type == "account",
            ActivationCode.status == "used",
        ).count()
        result.append({
            "id": d.id,
            "machine_id": d.machine_id,
            "max_accounts": d.max_accounts,
            "extra_approved": d.extra_approved,
            "effective_max": d.max_accounts + d.extra_approved,
            "registered": account_count,
            "remark": d.remark,
            "created_at": d.created_at.isoformat() if d.created_at else "",
            "updated_at": d.updated_at.isoformat() if d.updated_at else "",
        })

    return {"code": 0, "data": {"items": result, "total": total, "page": page, "page_size": page_size}}


class SetDeviceLimitBody(BaseModel):
    machine_id: str
    max_accounts: int = 3
    remark: str = ""


@app.post("/api/admin/device_limits")
def admin_set_device_limit(req: SetDeviceLimitBody, request: Request, db=Depends(get_db)):
    """设置/更新设备注册限制"""
    require_admin(request, db)
    machine_id = req.machine_id.strip()
    if not machine_id:
        raise HTTPException(status_code=400, detail="设备指纹不能为空")

    existing = db.query(DeviceRegLimit).filter_by(machine_id=machine_id).first()
    if existing:
        existing.max_accounts = req.max_accounts
        existing.remark = req.remark
        existing.updated_at = datetime.now()
    else:
        db.add(DeviceRegLimit(
            machine_id=machine_id,
            max_accounts=req.max_accounts,
            remark=req.remark,
        ))

    add_log(db, "admin", "设置设备注册限制", machine_id, f"最大账号数: {req.max_accounts}", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "设备限制已设置"}


# ========== 账号型激活码超限申请（客户端）==========

class RequestAccountCodeBody(BaseModel):
    machine_id: str
    reason: str = ""


@app.post("/api/request_account_code")
def request_account_code(req: RequestAccountCodeBody, request: Request, db=Depends(get_db)):
    """客户端申请额外的账号型激活码（超限时使用）"""
    machine_id = req.machine_id.strip()
    if not machine_id:
        raise HTTPException(status_code=400, detail="缺少设备指纹")

    client_ip = get_client_ip(request)

    # 检查设备当前状态
    device_limit = db.query(DeviceRegLimit).filter_by(machine_id=machine_id).first()
    global_default = _get_config_int(db, "max_accounts_per_device", DEFAULT_MAX_ACCOUNTS_PER_DEVICE)
    max_accounts = device_limit.max_accounts if device_limit else global_default
    extra_approved = device_limit.extra_approved if device_limit else 0
    effective_max = max_accounts + extra_approved

    registered = db.query(ActivationCode).filter(
        ActivationCode.machine_id == machine_id,
        ActivationCode.code_type == "account",
        ActivationCode.status == "used",
    ).count()

    if registered < effective_max:
        raise HTTPException(status_code=400, detail="尚未达到注册上限，可直接获取激活码")

    # 检查是否已有 pending 的申请
    pending = db.query(AccountCodeRequest).filter(
        AccountCodeRequest.machine_id == machine_id,
        AccountCodeRequest.status == "pending",
    ).first()
    if pending:
        raise HTTPException(status_code=429, detail="已有待审批的申请，请等待管理员处理")

    # 创建申请
    new_request = AccountCodeRequest(
        machine_id=machine_id,
        current_count=registered,
        max_limit=effective_max,
        status="pending",
        reason=req.reason,
    )
    db.add(new_request)
    add_log(db, machine_id, "申请额外账号", "", f"已注册{registered}个, 上限{effective_max}, IP: {client_ip}", client_ip)
    db.commit()

    return {"code": 0, "msg": "申请已提交，请等待管理员审批"}


@app.post("/api/check_account_request_approved")
async def check_account_request_approved(request: Request, db=Depends(get_db)):
    """客户端轮询检查超限申请是否已审批"""
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="请求体无效")

    machine_id = (body.get("machine_id") or "").strip()
    if not machine_id:
        raise HTTPException(status_code=400, detail="缺少设备指纹")

    approved = db.query(AccountCodeRequest).filter(
        AccountCodeRequest.machine_id == machine_id,
        AccountCodeRequest.status == "approved",
    ).order_by(AccountCodeRequest.reviewed_at.desc()).first()

    if approved:
        return {"code": 0, "data": {"approved": True, "extra": approved.admin_remark}}
    return {"code": 0, "data": {"approved": False}}


# ========== 超限申请审批管理（管理员）==========

@app.get("/api/admin/account_code_requests")
def admin_list_account_requests(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str = Query(""),
    db=Depends(get_db),
):
    """获取超限申请列表"""
    require_admin(request, db)
    query = db.query(AccountCodeRequest)
    if status:
        query = query.filter(AccountCodeRequest.status == status)
    total = query.count()
    items = query.order_by(AccountCodeRequest.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()

    result = []
    for r in items:
        result.append({
            "id": r.id,
            "machine_id": r.machine_id,
            "user_id": r.user_id,
            "current_count": r.current_count,
            "max_limit": r.max_limit,
            "status": r.status,
            "reason": r.reason,
            "admin_remark": r.admin_remark,
            "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else "",
            "created_at": r.created_at.isoformat() if r.created_at else "",
        })

    return {"code": 0, "data": {"items": result, "total": total, "page": page, "page_size": page_size}}


class ReviewAccountRequestBody(BaseModel):
    action: str  # approve / reject
    extra_accounts: int = 1  # 审批通过时额外给几个名额
    remark: str = ""


@app.post("/api/admin/account_code_requests/{request_id}/review")
def admin_review_account_request(request_id: int, req: ReviewAccountRequestBody, request: Request, db=Depends(get_db)):
    """管理员审批超限申请"""
    require_admin(request, db)

    if req.action not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="无效的操作")

    item = db.query(AccountCodeRequest).filter_by(id=request_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="申请不存在")
    if item.status != "pending":
        raise HTTPException(status_code=400, detail="该申请已处理")

    now = datetime.now()
    item.status = "approved" if req.action == "approve" else "rejected"
    item.admin_remark = req.remark
    item.reviewed_at = now

    if req.action == "approve":
        # 给该设备增加额外名额
        device_limit = db.query(DeviceRegLimit).filter_by(machine_id=item.machine_id).first()
        if device_limit:
            device_limit.extra_approved += req.extra_accounts
            device_limit.updated_at = now
        else:
            global_default = _get_config_int(db, "max_accounts_per_device", DEFAULT_MAX_ACCOUNTS_PER_DEVICE)
            db.add(DeviceRegLimit(
                machine_id=item.machine_id,
                max_accounts=global_default,
                extra_approved=req.extra_accounts,
                remark="超限申请自动创建",
            ))

    action_text = "通过" if req.action == "approve" else "拒绝"
    add_log(db, "admin", f"审批超限申请（{action_text}）", item.machine_id,
            f"额外名额: {req.extra_accounts if req.action == 'approve' else 0}, 备注: {req.remark}",
            get_client_ip(request))
    db.commit()

    return {"code": 0, "msg": f"已{action_text}超限申请"}


# ========== 管理员手动生成账号型激活码 ==========


def _generate_random_password(length=6):
    """生成随机密码（指定长度，包含大写+小写字母）"""
    import string as _s
    # 确保至少一个大写、一个小写
    chars = _s.ascii_letters
    upper = secrets.choice(_s.ascii_uppercase)
    lower = secrets.choice(_s.ascii_lowercase)
    rest = ''.join(secrets.choice(chars) for _ in range(length - 2))
    pwd_list = list(upper + lower + rest)
    secrets.SystemRandom().shuffle(pwd_list)
    return ''.join(pwd_list)


class GenerateAccountCodesBody(BaseModel):
    count: int = 1
    machine_id: str = ""
    remark: str = ""
    feature_tier: str = "basic"  # 功能等级：basic/premium


@app.post("/api/admin/account_codes/generate")
def admin_generate_account_codes(req: GenerateAccountCodesBody, request: Request, db=Depends(get_db)):
    """管理员手动生成账号型激活码（9位数字），自动创建用户并设置随机密码"""
    require_admin(request, db)

    if req.count < 1 or req.count > 100:
        raise HTTPException(status_code=400, detail="生成数量需在 1-100 之间")

    batch_no = datetime.now().strftime("AC%Y%m%d%H%M%S")
    existing_codes = set(c[0] for c in db.query(ActivationCode.code).all())
    existing_usernames = set(u[0] for u in db.query(User.username).filter(User.username.isnot(None)).all())
    result_items = []  # [{code, password}, ...]
    now = datetime.now()

    for _ in range(req.count):
        # 生成不重复的激活码
        for _attempt in range(100):
            code = generate_account_code()
            if code not in existing_codes:
                break
        existing_codes.add(code)

        # 生成6位随机密码
        pwd = _generate_random_password(6)

        # 创建激活码记录（初始状态为未使用，等用户首次登录后自动标记已使用）
        activation = ActivationCode(
            code=code,
            code_type="account",
            days=0,
            status="unused",
            batch_no=batch_no,
            remark=req.remark or "管理员手动生成",
            created_by="admin",
            machine_id=req.machine_id,
            feature_tier=req.feature_tier if req.feature_tier in ("basic", "premium") else "basic",
        )
        db.add(activation)
        db.flush()  # 获取 activation.id

        # 自动创建用户
        new_user = User(
            username=code,
            password_hash=hash_password(pwd),
            nickname="用户" + code[-6:],
            register_machine_id=req.machine_id,
            invite_code=_generate_invite_code(),
            feature_tier=req.feature_tier if req.feature_tier in ("basic", "premium") else "basic",
        )
        # 新用户赠送试用天数
        new_user.expire_at = now + timedelta(days=TRIAL_DAYS)
        new_user.is_trial_used = True
        db.add(new_user)
        db.flush()

        # 关联激活码与用户（但暂不标记为已使用，等用户首次登录）
        activation.used_by_user_id = new_user.id

        # 记录激活历史（预创建，标记为待登录激活）
        record = ActivationRecord(
            user_id=new_user.id,
            username=new_user.username,
            phone="",
            activation_code=code,
            days=activation.days,
            old_expire_at=None,
            new_expire_at=new_user.expire_at,
            remark="管理员手动创建（待首次登录）",
        )
        db.add(record)

        result_items.append({"code": code, "password": pwd, "source": "admin"})

    add_log(db, "admin", "手动生成账号型激活码", f"数量: {req.count}, 设备: {req.machine_id}", req.remark, get_client_ip(request))
    db.commit()

    return {"code": 0, "msg": f"已生成 {req.count} 个账号（含随机密码）", "data": {"items": result_items, "batch_no": batch_no}}


# ========== 安全策略批量配置 ==========

@app.get("/api/admin/security_config")
def admin_get_security_config(request: Request, db=Depends(get_db)):
    """获取所有安全策略配置"""
    require_admin(request, db)
    keys = [
        "max_accounts_per_device", "login_fail_max", "login_lock_minutes",
        "heartbeat_interval", "heartbeat_timeout",
        "rate_limit_login", "rate_limit_sms", "rate_limit_register",
        "invite_reward_days", "force_relogin_days", "force_relogin_unit",
        "require_server_connection",
    ]
    configs = {}
    for key in keys:
        config = db.query(SystemConfig).filter_by(config_key=key).first()
        configs[key] = config.config_value if config else ""
    return {"code": 0, "data": configs}


@app.post("/api/admin/security_config")
async def admin_set_security_config(request: Request, db=Depends(get_db)):
    """批量更新安全策略配置"""
    require_admin(request, db)
    body = await request.json()
    allowed_keys = {
        "max_accounts_per_device", "login_fail_max", "login_lock_minutes",
        "heartbeat_interval", "heartbeat_timeout",
        "rate_limit_login", "rate_limit_sms", "rate_limit_register",
        "invite_reward_days", "force_relogin_days", "force_relogin_unit",
        "require_server_connection",
    }
    updated = []
    for key, value in body.items():
        if key not in allowed_keys:
            continue
        config = db.query(SystemConfig).filter_by(config_key=key).first()
        if config:
            config.config_value = str(value)
            config.updated_at = datetime.now()
        else:
            db.add(SystemConfig(config_key=key, config_value=str(value)))
        updated.append(key)
    if updated:
        add_log(db, "admin", "更新安全策略", "", f"更新了: {', '.join(updated)}", get_client_ip(request))
        db.commit()
    return {"code": 0, "msg": f"已更新 {len(updated)} 项配置"}


# ========== 立即触发心跳同步 ==========

@app.post("/api/admin/force_heartbeat")
def admin_force_heartbeat(request: Request, db=Depends(get_db)):
    """管理员触发：强制所有客户端立即进行一次心跳校验"""
    require_admin(request, db)
    _set_config(db, "force_heartbeat_flag", "true")
    _set_config(db, "force_heartbeat_time", datetime.now().isoformat())
    add_log(db, "admin", "立即触发心跳", "", "管理员手动触发所有客户端立即校验", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": "已发送心跳触发指令，在线客户端将在下次请求时立即校验"}


def _is_force_heartbeat_active(db) -> bool:
    """检查强制心跳标记是否有效（5分钟内）"""
    flag_cfg = db.query(SystemConfig).filter_by(config_key="force_heartbeat_flag").first()
    if not flag_cfg or flag_cfg.config_value != "true":
        return False
    time_cfg = db.query(SystemConfig).filter_by(config_key="force_heartbeat_time").first()
    if not time_cfg or not time_cfg.config_value:
        return False
    try:
        # 兼容 Python 3.6（fromisoformat 在 3.7+ 才有）
        time_str = time_cfg.config_value
        flag_time = datetime.strptime(time_str, "%Y-%m-%dT%H:%M:%S.%f")
        if (datetime.now() - flag_time).total_seconds() > 300:
            # 过期，清除标记
            _set_config(db, "force_heartbeat_flag", "false")
            db.commit()
            return False
    except (ValueError, TypeError):
        return False
    return True


@app.get("/api/heartbeat_sync_flag")
def get_heartbeat_sync_flag(db=Depends(get_db)):
    """客户端查询是否有强制心跳标记（无需登录）"""
    return {
        "code": 0,
        "data": {
            "force_sync": _is_force_heartbeat_active(db),
        }
    }


@app.post("/api/heartbeat_sync_ack")
def ack_heartbeat_sync(request: Request, db=Depends(get_db)):
    """客户端确认已收到并执行了强制心跳校验"""
    try:
        payload = get_current_user(request, db)
    except Exception:
        payload = None
    _set_config(db, "force_heartbeat_flag", "false")
    db.commit()
    return {"code": 0, "msg": "ok"}


# ========== 异常检测（管理员手动审查） ==========

@app.get("/api/admin/anomaly")
def admin_anomaly_dashboard(request: Request, db=Depends(get_db)):
    """异常检测仪表盘 — 供管理员手动审查"""
    require_admin(request, db)
    now = datetime.now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    # 1. 高频登录失败用户（失败次数 >= 3）
    high_fail_users = db.query(User).filter(User.login_fail_count >= 3).order_by(
        desc(User.login_fail_count)
    ).limit(20).all()

    # 2. 同设备多账号注册
    max_accounts = _get_config_int(db, "max_accounts_per_device", 3)
    from sqlalchemy import literal_column
    multi_device = db.query(
        User.register_machine_id,
        func.count(User.id).label("count")
    ).filter(
        User.register_machine_id != "",
        User.register_machine_id.isnot(None),
        User.username.isnot(None),
    ).group_by(User.register_machine_id).having(
        func.count(User.id) >= max(max_accounts - 1, 2)
    ).all()

    # 3. 当前被锁定的用户
    locked_users = db.query(User).filter(
        User.login_locked_until.isnot(None),
        User.login_locked_until > now,
    ).all()

    # 4. 长时间未心跳但仍在有效期的用户（可能异常）
    heartbeat_timeout_min = _get_config_int(db, "heartbeat_timeout", 600)
    stale_cutoff = now - timedelta(minutes=heartbeat_timeout_min * 10)  # 10倍超时
    stale_users = db.query(User).filter(
        User.last_heartbeat_at.isnot(None),
        User.last_heartbeat_at < stale_cutoff,
        User.expire_at > now,
        User.is_active == True,
    ).limit(20).all()

    # 5. 过期但仍在活跃的用户（已过期，但心跳仍在继续）
    active_cutoff = now - timedelta(minutes=heartbeat_timeout_min)
    expired_active = db.query(User).filter(
        User.expire_at.isnot(None),
        User.expire_at < now,
        User.last_heartbeat_at > active_cutoff,
        User.is_active == True,
    ).order_by(desc(User.last_heartbeat_at)).limit(20).all()

    # 6. 今日操作频率异常高的用户（超过平均3倍，且至少10次）
    today_ops = db.query(
        OperationLog.operator,
        func.count(OperationLog.id).label("cnt")
    ).filter(
        OperationLog.created_at >= today_start,
        OperationLog.operator.notin_(["admin", "system", ""]),
    ).group_by(OperationLog.operator).all()

    abnormal_frequency = []
    if today_ops:
        all_counts = [o[1] for o in today_ops]
        avg_ops = sum(all_counts) / len(all_counts)
        threshold = max(avg_ops * 3, 10)
        abnormal_frequency = [
            {"operator": o[0], "count": o[1]}
            for o in today_ops if o[1] >= threshold
        ]
        abnormal_frequency.sort(key=lambda x: x["count"], reverse=True)

    # 7. 不存在的手机号尝试登录（非注册用户的登录失败）
    all_user_phones = set()
    phone_rows = db.query(User.phone).filter(User.phone.isnot(None)).all()
    if phone_rows:
        all_user_phones = {r[0] for r in phone_rows}

    unknown_attempts = db.query(OperationLog).filter(
        OperationLog.created_at >= today_start,
        OperationLog.action.in_(["登录失败", "登录锁定"]),
    )
    if all_user_phones:
        unknown_attempts = unknown_attempts.filter(
            ~OperationLog.operator.in_(all_user_phones)
        )
    unknown_attempts = unknown_attempts.order_by(desc(OperationLog.created_at)).limit(20).all()

    # 8. 试用滥用嫌疑（同设备多账号且全部已过期）
    trial_abuse = db.query(
        User.register_machine_id,
        func.count(User.id).label("cnt"),
        func.sum(case((User.expire_at > now, 1), else_=0)).label("active_cnt"),
    ).filter(
        User.register_machine_id != "",
        User.register_machine_id.isnot(None),
    ).group_by(User.register_machine_id).having(
        func.count(User.id) >= 2
    ).all()
    trial_abuse = [t for t in trial_abuse if (t.active_cnt or 0) == 0]

    return {
        "code": 0,
        "data": {
            "high_fail_users": [
                {"id": u.id, "username": u.username or "", "fail_count": u.login_fail_count,
                 "locked_until": u.login_locked_until.isoformat() if u.login_locked_until else None}
                for u in high_fail_users
            ],
            "multi_device_registrations": [
                {"machine_id": mid, "count": cnt}
                for mid, cnt in multi_device
            ],
            "locked_users": [
                {"id": u.id, "username": u.username or "",
                 "locked_until": u.login_locked_until.isoformat() if u.login_locked_until else None}
                for u in locked_users
            ],
            "stale_heartbeat_users": [
                {"id": u.id, "username": u.username or "",
                 "last_heartbeat": u.last_heartbeat_at.isoformat() if u.last_heartbeat_at else None}
                for u in stale_users
            ],
            "expired_active_users": [
                {"id": u.id, "username": u.username or "",
                 "expire_at": u.expire_at.isoformat() if u.expire_at else None,
                 "last_heartbeat": u.last_heartbeat_at.isoformat() if u.last_heartbeat_at else None}
                for u in expired_active
            ],
            "abnormal_frequency": abnormal_frequency,
            "unknown_access_attempts": [
                {"id": l.id, "operator": l.operator, "action": l.action,
                 "time": l.created_at.isoformat() if l.created_at else None}
                for l in unknown_attempts
            ],
            "trial_abuse_suspects": [
                {"machine_id": mid, "total_accounts": cnt}
                for mid, cnt, _ in trial_abuse
            ],
        }
    }


# ========== 用户行为时间线 ==========

@app.get("/api/admin/users/{user_id}/timeline")
def admin_user_timeline(
    user_id: int,
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db=Depends(get_db),
):
    """获取指定用户的操作日志时间线"""
    require_admin(request, db)
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")

    identifier = user.username or str(user.id)
    query = db.query(OperationLog).filter(
        or_(
            OperationLog.operator == identifier,
            OperationLog.target == identifier,
            OperationLog.operator == str(user.id),
            OperationLog.target == str(user.id),
        )
    )
    total = query.count()
    logs = query.order_by(desc(OperationLog.created_at)).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "code": 0,
        "data": {
            "total": total,
            "user": {"id": user.id, "username": user.username, "nickname": user.nickname},
            "logs": [
                {
                    "id": l.id,
                    "action": l.action,
                    "target": l.target,
                    "detail": l.detail,
                    "created_at": l.created_at.isoformat() if l.created_at else None,
                }
                for l in logs
            ],
        }
    }


# ========== 管理员解锁用户 ==========

@app.post("/api/admin/users/{user_id}/unlock")
def admin_unlock_user(user_id: int, request: Request, db=Depends(get_db)):
    """管理员解锁被锁定的用户"""
    require_admin(request, db)
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")
    user.login_fail_count = 0
    user.login_locked_until = None
    add_log(db, "admin", "解锁用户", user.phone or user.username, "", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"已解锁 {user.phone or user.username}"}


# ========== 管理员升降级用户功能等级 ==========

class SetUserTierBody(BaseModel):
    feature_tier: str  # "basic" 或 "premium"


@app.post("/api/admin/users/{user_id}/set_tier")
def admin_set_user_tier(user_id: int, req: SetUserTierBody, request: Request, db=Depends(get_db)):
    """管理员手动升降级用户的功能等级"""
    require_admin(request, db)
    if req.feature_tier not in ("basic", "premium"):
        raise HTTPException(status_code=400, detail="feature_tier 只能是 basic 或 premium")
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")
    old_tier = user.feature_tier or "basic"
    user.feature_tier = req.feature_tier
    tier_label = {"basic": "普通版", "premium": "升级版"}
    add_log(db, "admin", "变更功能等级",
            user.username or str(user.id),
            f"{tier_label.get(old_tier, old_tier)} → {tier_label.get(req.feature_tier, req.feature_tier)}",
            get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"已将 {user.username or user.nickname} 的功能等级调整为 {tier_label.get(req.feature_tier, req.feature_tier)}"}


@app.post("/api/admin/users/batch_set_tier")
async def admin_batch_set_user_tier(request: Request, db=Depends(get_db)):
    """批量升降级用户功能等级"""
    require_admin(request, db)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="请求格式错误")
    user_ids = body.get("user_ids", [])
    feature_tier = body.get("feature_tier", "")
    if not user_ids or feature_tier not in ("basic", "premium"):
        raise HTTPException(status_code=400, detail="参数错误")
    tier_label = {"basic": "普通版", "premium": "升级版"}
    updated = db.query(User).filter(User.id.in_(user_ids)).update(
        {"feature_tier": feature_tier}, synchronize_session="fetch"
    )
    add_log(db, "admin", "批量变更功能等级", f"{updated}个用户", tier_label.get(feature_tier, feature_tier), get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"已更新 {updated} 个用户为 {tier_label.get(feature_tier, feature_tier)}"}


# ========== 数据清理 ==========

@app.post("/api/admin/logs/clear")
def admin_clear_logs(request: Request, db=Depends(get_db)):
    """清空操作日志"""
    require_admin(request, db)
    count = db.query(OperationLog).count()
    db.query(OperationLog).delete()
    add_log(db, "admin", "清空日志", "", f"共删除 {count} 条日志", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"已清空 {count} 条操作日志"}


@app.post("/api/admin/activations/clear")
def admin_clear_activations(request: Request, db=Depends(get_db)):
    """清空激活记录"""
    require_admin(request, db)
    count = db.query(ActivationRecord).count()
    db.query(ActivationRecord).delete()
    add_log(db, "admin", "清空激活记录", "", f"共删除 {count} 条记录", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"已清空 {count} 条激活记录"}


@app.post("/api/admin/blacklist/clear")
def admin_clear_blacklist(request: Request, db=Depends(get_db)):
    """清空所有黑名单"""
    require_admin(request, db)
    count = db.query(Blacklist).count()
    db.query(Blacklist).delete()
    blacklist_cache.invalidate()
    add_log(db, "admin", "清空黑名单", "", f"共删除 {count} 条记录", get_client_ip(request))
    send_notify(db, "blacklist_remove",
        "🧹 清空黑名单",
        f"**操作**: 一键清空\\n"
        f"**删除数量**: {count} 条\\n"
        f"> 管理员已清空所有黑名单记录。",
        "")
    db.commit()
    return {"code": 0, "msg": f"已清空 {count} 条黑名单记录"}


@app.post("/api/admin/codes/clear_unused")
def admin_clear_unused_codes(request: Request, db=Depends(get_db)):
    """清空所有未使用的激活码"""
    require_admin(request, db)
    count = db.query(ActivationCode).filter(ActivationCode.status == "unused").count()
    db.query(ActivationCode).filter(ActivationCode.status == "unused").delete()
    add_log(db, "admin", "清空未使用激活码", "", f"共删除 {count} 个", get_client_ip(request))
    db.commit()
    return {"code": 0, "msg": f"已清空 {count} 个未使用的激活码"}


# ========== 用户操作频率分析 ==========

@app.get("/api/admin/user/frequency")
def admin_user_frequency(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    sort_by: str = Query("total_ops"),
    sort_order: str = Query("desc"),
    request: Request = None,
    db=Depends(get_db),
):
    """用户操作频率分析 — 按操作次数统计，支持排序"""
    require_admin(request, db)
    now = datetime.now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_start = now - timedelta(days=7)

    # 聚合操作日志 — 按用户分组、按操作类型计数
    action_types = ["登录", "登录失败", "激活码激活", "发送验证码", "注册", "邀请奖励", "修改密码", "设备登录"]

    # 全量聚合（按用户 x 操作类型）
    all_ops = db.query(
        OperationLog.operator,
        OperationLog.action,
        func.count(OperationLog.id).label("cnt"),
    ).filter(
        OperationLog.operator.notin_(["admin", "system", ""]),
        OperationLog.operator != "",
    ).group_by(OperationLog.operator, OperationLog.action).all()

    # 今日聚合
    today_ops = db.query(
        OperationLog.operator,
        func.count(OperationLog.id).label("cnt"),
    ).filter(
        OperationLog.created_at >= today_start,
        OperationLog.operator.notin_(["admin", "system", ""]),
        OperationLog.operator != "",
    ).group_by(OperationLog.operator).all()
    today_map = {op: cnt for op, cnt in today_ops}

    # 近7天聚合
    week_ops = db.query(
        OperationLog.operator,
        func.count(OperationLog.id).label("cnt"),
    ).filter(
        OperationLog.created_at >= week_start,
        OperationLog.operator.notin_(["admin", "system", ""]),
        OperationLog.operator != "",
    ).group_by(OperationLog.operator).all()
    week_map = {op: cnt for op, cnt in week_ops}

    # 最近/首次活跃时间
    time_range = db.query(
        OperationLog.operator,
        func.max(OperationLog.created_at).label("last_at"),
        func.min(OperationLog.created_at).label("first_at"),
    ).filter(
        OperationLog.operator.notin_(["admin", "system", ""]),
        OperationLog.operator != "",
    ).group_by(OperationLog.operator).all()
    time_map = {t[0]: {"last": t[1], "first": t[2]} for t in time_range}

    # 构建频率字典
    freq = defaultdict(lambda: {"total": 0})
    for operator, action, cnt in all_ops:
        freq[operator]["total"] += cnt
        freq[operator][action] = cnt

    # 获取所有用户信息，建立映射
    all_users = db.query(User).filter(User.username.isnot(None)).all()
    user_map = {}
    for u in all_users:
        if u.username:
            user_map[u.username] = u

    # 构建结果列表
    result = []
    for operator, counts in freq.items():
        user = user_map.get(operator)
        result.append({
            "operator": operator,
            "user_id": user.id if user else None,
            "username": user.username if user else operator,
            "nickname": user.nickname if user else "",
            "phone": user.phone if user else None,
            "is_active": user.is_active if user else False,
            "is_expired": (user.expire_at < now) if user and user.expire_at else None,
            "expire_at": user.expire_at.isoformat() if user and user.expire_at else None,
            "total_ops": counts["total"],
            "today_ops": today_map.get(operator, 0),
            "week_ops": week_map.get(operator, 0),
            "login_count": counts.get("登录", 0),
            "login_fail_count": counts.get("登录失败", 0),
            "activation_count": counts.get("激活码激活", 0),
            "register_count": counts.get("注册", 0),
            "invite_count": counts.get("邀请奖励", 0),
            "last_active": time_map.get(operator, {}).get("last"),
            "first_active": time_map.get(operator, {}).get("first"),
            "deleted": user is None,  # 标记该用户是否已被删除
        })

    # 排序
    allowed_sort = {"total_ops", "today_ops", "week_ops", "login_count", "login_fail_count",
                    "activation_count", "register_count", "invite_count", "user_id"}
    if sort_by not in allowed_sort:
        sort_by = "total_ops"
    reverse = sort_order.lower() != "asc"
    result.sort(key=lambda x: x.get(sort_by) or 0, reverse=reverse)

    total = len(result)
    paginated = result[(page - 1) * page_size : page * page_size]

    return {
        "code": 0,
        "data": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "sort_by": sort_by,
            "sort_order": sort_order,
            "users": [
                {**u, "last_active": u["last_active"].isoformat() if u["last_active"] else None,
                       "first_active": u["first_active"].isoformat() if u["first_active"] else None}
                for u in paginated
            ],
        }
    }


@app.post("/api/admin/cleanup_orphan_logs")
def cleanup_orphan_logs(request: Request, db=Depends(get_db)):
    """清理已删除用户的残留操作日志"""
    require_admin(request, db)
    # 获取所有现有用户名
    existing_usernames = set(u[0] for u in db.query(User.username).filter(User.username.isnot(None)).all())
    # 删除操作日志中 operator 不在现有用户列表中的记录
    orphan = db.query(OperationLog).filter(
        OperationLog.operator.notin_(existing_usernames),
        ~OperationLog.operator.in_(["admin", "system", ""]),
        OperationLog.operator != "",
    ).all()
    count = len(orphan)
    if count > 0:
        for log in orphan:
            db.delete(log)
        db.commit()
        add_log(db, "admin", "清理日志", "", f"已删除 {count} 条已删除用户的残留操作日志", get_client_ip(request))
    return {"code": 0, "msg": f"已清理 {count} 条残留记录"}


# ========== 静态文件 ==========

static_dir = Path(__file__).parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.get("/admin")
def admin_page():
    """管理后台页面"""
    admin_html = Path(__file__).parent / "static" / "admin.html"
    if admin_html.exists():
        return FileResponse(str(admin_html))
    raise HTTPException(status_code=404, detail="管理后台页面未找到")


# ========== PWA (admin only) ==========
PWA_DIR = Path(__file__).parent / "static" / "pwa"

@app.get("/admin/")
def admin_page_slash():
    """管理后台页面(带斜杠, 用于 PWA scope /admin/)"""
    admin_html = Path(__file__).parent / "static" / "admin.html"
    if admin_html.exists():
        return FileResponse(str(admin_html))
    raise HTTPException(status_code=404, detail="管理后台页面未找到")

@app.get("/admin/manifest.json")
def admin_manifest():
    return FileResponse(str(PWA_DIR / "manifest.json"), media_type="application/manifest+json")

@app.get("/admin/sw.js")
def admin_sw():
    return FileResponse(str(PWA_DIR / "sw.js"), media_type="application/javascript",
                        headers={"Service-Worker-Allowed": "/admin/"})

@app.get("/admin/pwa-192.png")
def admin_icon_192():
    return FileResponse(str(PWA_DIR / "pwa-192.png"), media_type="image/png")

@app.get("/admin/pwa-512.png")
def admin_icon_512():
    return FileResponse(str(PWA_DIR / "pwa-512.png"), media_type="image/png")

@app.get("/admin/apple-touch-icon.png")
def admin_apple_icon():
    return FileResponse(str(PWA_DIR / "apple-touch-icon.png"), media_type="image/png")


@app.get("/")
def index():
    """默认页面"""
    return {"msg": "Lin渊Claw Auth Service v2.0", "version": "2.0.0"}


# ========== 启动 ==========

if __name__ == "__main__":
    import uvicorn
    from config import SERVER_HOST, SERVER_PORT
    print(f"\n{'='*50}")
    print(f"  Lin渊Claw 授权服务 v2.0 启动中...")
    print(f"  地址: http://{SERVER_HOST}:{SERVER_PORT}")
    print(f"  管理后台: http://{SERVER_HOST}:{SERVER_PORT}/admin")
    print(f"{'='*50}\n")
    uvicorn.run(app, host=SERVER_HOST, port=SERVER_PORT)
