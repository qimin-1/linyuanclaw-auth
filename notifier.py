# -*- coding: utf-8 -*-
"""
通知模块 — 企业微信群机器人 Webhook 推送
支持企业微信、钉钉（后续可扩展）
"""
import json
import urllib.request
import urllib.error
import threading
from datetime import datetime


# ========== 通知事件定义 ==========
# key: 事件标识, value: (默认开关, 描述)
NOTIFY_EVENTS = {
    "user_register":          (True,  "新用户注册"),
    "user_activate":          (True,  "用户激活/续期"),
    "user_expire":            (True,  "用户即将过期(1天内)"),
    "user_expired":           (True,  "用户已过期"),
    "admin_login":            (False, "管理员登录"),
    "abnormal_login":         (True,  "异常登录(异地/新设备)"),
    "force_logout":           (True,  "强制下线"),
    "device_limit_reject":    (True,  "设备数量超限(登录被拒)"),
    "ip_limit_reject":        (True,  "同网络注册超限(IP限制)"),
    # ===== 密码相关 =====
    "password_reset_request": (True,  "密码重置申请(待审批)"),
    "password_reset_approve": (True,  "密码重置已审批通过"),
    "password_reset_done":    (True,  "密码重置成功"),
    "password_changed":       (True,  "用户修改密码"),
    "admin_reset_pwd":        (True,  "管理员重置用户密码"),
    # ===== 安全相关 =====
    "account_locked":         (True,  "账号锁定(多次失败)"),
    "blacklist_add":          (True,  "添加黑名单"),
    "blacklist_remove":       (True,  "移除黑名单"),
    # ===== 管理员操作 =====
    "admin_edit_user":        (True,  "管理员编辑用户信息"),
}


def _get_config(db, key: str, default: str = "") -> str:
    """从 system_config 表读取字符串配置"""
    from models import SystemConfig
    config = db.query(SystemConfig).filter_by(config_key=key).first()
    if config and config.config_value:
        return config.config_value.strip()
    return default


def _get_config_int(db, key: str, default: int = 0) -> int:
    """从 system_config 表读取整数配置"""
    from models import SystemConfig
    config = db.query(SystemConfig).filter_by(config_key=key).first()
    if config and config.config_value:
        try:
            return int(config.config_value)
        except (ValueError, TypeError):
            pass
    return default


def _build_wecom_message(title: str, content: str, color: str = "info") -> dict:
    """构造企业微信 Markdown 消息体"""
    color_map = {
        "info": "info",
        "warning": "warning",
        "green": "green",
        "red": "red",
        "comment": "comment",
    }
    msg_color = color_map.get(color, "info")
    return {
        "msgtype": "markdown",
        "markdown": {
            "content": f"### {title}\n\n{content}\n\n> <font color=\"comment\">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</font>"
        }
    }


def _build_dingtalk_message(title: str, content: str, color: str = "info") -> dict:
    """构造钉钉 Markdown 消息体"""
    return {
        "msgtype": "markdown",
        "markdown": {
            "title": title,
            "text": f"### {title}\n\n{content}\n\n---\n*{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*"
        }
    }


def _send_webhook(url: str, payload: dict, timeout: int = 5) -> bool:
    """发送 Webhook 请求（同步，在子线程中调用）"""
    if not url:
        return False
    try:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            # 企业微信: {"errcode": 0, "errmsg": "ok"}
            # 钉钉: {"errcode": 0, "errmsg": "ok"}
            return result.get("errcode", -1) == 0
    except Exception:
        return False


def _is_event_enabled(db, event: str) -> bool:
    """检查某个通知事件是否开启"""
    key = f"notify_event_{event}"
    default = 1 if NOTIFY_EVENTS.get(event, (False, ""))[0] else 0
    return _get_config_int(db, key, default) == 1


def send_notify(db, event: str, title: str, content: str, color: str = "info"):
    """
    发送通知（非阻塞，在子线程中执行）

    参数:
        db: SQLAlchemy session（需在主线程中读取配置后传入）
        event: 事件标识，如 "user_register"
        title: 消息标题
        content: 消息正文（支持 Markdown）
        color: 消息颜色 (info/warning/green/red/comment)
    """
    if not _is_event_enabled(db, event):
        return

    # 检查总开关
    if _get_config_int(db, "notify_enabled", 0) != 1:
        return

    # 读取 webhook URL 和渠道类型
    webhook_url = _get_config(db, "notify_webhook_url")
    notify_channel = _get_config(db, "notify_channel", "wecom")

    if not webhook_url:
        return

    # 构造消息
    if notify_channel == "dingtalk":
        payload = _build_dingtalk_message(title, content, color)
    else:
        payload = _build_wecom_message(title, content, color)

    # 子线程发送（不阻塞主请求）
    def _do_send():
        _send_webhook(webhook_url, payload)

    threading.Thread(target=_do_send, daemon=True).start()


def send_test_notify(webhook_url: str, channel: str = "wecom") -> tuple:
    """
    发送测试通知（同步，用于配置测试按钮）
    返回 (success: bool, message: str)
    """
    title = "🔔 通知测试"
    content = "这是一条测试通知，如果你看到了说明配置正确！"
    if channel == "dingtalk":
        payload = _build_dingtalk_message(title, content, "green")
    else:
        payload = _build_wecom_message(title, content, "green")

    ok = _send_webhook(webhook_url, payload)
    if ok:
        return (True, "测试通知发送成功，请检查手机是否收到")
    else:
        return (False, "发送失败，请检查 Webhook URL 是否正确")
