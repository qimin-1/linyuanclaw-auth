# -*- coding: utf-8 -*-
"""数据模型"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Boolean, Text, Float
from database import Base


class User(Base):
    """用户表"""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    phone = Column(String(20), unique=True, nullable=True, index=True)
    username = Column(String(50), unique=True, nullable=True, index=True)  # 兼容旧数据
    password_hash = Column(String(128), nullable=False)
    nickname = Column(String(50), default="")
    # 授权状态
    expire_at = Column(DateTime, nullable=True)      # 到期时间，None 表示未激活
    is_active = Column(Boolean, default=True)         # 账号是否启用
    is_trial_used = Column(Boolean, default=False)    # 是否已使用过试用
    # 设备绑定
    machine_id = Column(String(128), default="")
    # 手机验证码（发送记录）
    sms_code = Column(String(10), default="")
    sms_code_expire = Column(DateTime, nullable=True)
    # 注册设备指纹（用于同设备注册数量限制）
    register_machine_id = Column(String(128), default="")
    # 邀请码系统
    invite_code = Column(String(32), unique=True, nullable=True, index=True)  # 用户专属邀请码
    invited_by = Column(Integer, nullable=True)       # 邀请人 user_id
    invite_count = Column(Integer, default=0)         # 成功邀请人数
    # 登录安全
    login_fail_count = Column(Integer, default=0)     # 连续登录失败次数
    login_locked_until = Column(DateTime, nullable=True)  # 登录锁定截止时间
    force_logout_at = Column(DateTime, nullable=True)     # 远程强制下线时间戳
    last_heartbeat_at = Column(DateTime, nullable=True)   # 最后心跳时间
    # 备注
    remark = Column(String(200), default="")
    # 累计激活天数（所有激活码天数之和）
    total_days_charged = Column(Integer, default=0)
    # 累计登录次数
    login_count = Column(Integer, default=0)
    # 密码最后修改时间（用于改密后使旧 Token 失效）
    password_changed_at = Column(DateTime, nullable=True)
    # 功能权限等级：basic(普通版) / premium(升级版)
    feature_tier = Column(String(20), default="basic", index=True)
    # 时间
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)
    last_login_at = Column(DateTime, nullable=True)
    last_login_ip = Column(String(50), default="")


class ActivationCode(Base):
    """激活码表"""
    __tablename__ = "activation_codes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    code = Column(String(50), unique=True, nullable=False, index=True)  # 激活码
    code_type = Column(String(20), default="time", index=True)          # account(账号型9位) / time(时长型35位)
    days = Column(Integer, nullable=False, default=30)                  # 该码可激活的天数（账号型=0，无意义）
    status = Column(String(20), default="unused", index=True)           # unused / used / disabled
    batch_no = Column(String(50), default="")                           # 批次号（管理员生成时标记）
    used_by_user_id = Column(Integer, nullable=True, index=True)       # 使用该码的用户 ID
    used_by_phone = Column(String(20), default="")                     # 使用者手机号
    used_at = Column(DateTime, nullable=True)                          # 使用时间
    bind_phone = Column(String(20), default="")                        # 绑定手机号（空=不限）
    expire_at = Column(DateTime, nullable=True)                        # 激活码过期时间
    remark = Column(String(200), default="")                           # 备注
    created_at = Column(DateTime, default=datetime.now)
    created_by = Column(String(50), default="admin")                   # 创建者
    # 功能权限等级：basic(普通版) / premium(升级版)
    feature_tier = Column(String(20), default="basic", index=True)
    # 账号型专属字段
    machine_id = Column(String(128), default="")                       # 分配给哪台设备（账号型）


class DeviceRegLimit(Base):
    """设备注册数量限制表（按硬件指纹）"""
    __tablename__ = "device_reg_limits"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(128), unique=True, nullable=False, index=True)  # 硬件指纹
    max_accounts = Column(Integer, default=3)                                   # 该设备最多可注册几个账号
    extra_approved = Column(Integer, default=0)                                 # 管理员额外批准的数量
    remark = Column(String(200), default="")                                    # 备注（如：代理A的电脑）
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)


class AccountCodeRequest(Base):
    """账号型激活码超限申请表"""
    __tablename__ = "account_code_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    machine_id = Column(String(128), nullable=False, index=True)  # 申请设备指纹
    user_id = Column(Integer, nullable=True, index=True)          # 关联用户ID（最近注册的那个）
    current_count = Column(Integer, default=0)                    # 当前已注册数量
    max_limit = Column(Integer, default=3)                        # 当前限制
    status = Column(String(20), default="pending", index=True)    # pending / approved / rejected
    reason = Column(String(500), default="")                      # 申请理由
    admin_remark = Column(String(500), default="")                # 管理员审批备注
    reviewed_at = Column(DateTime, nullable=True)                 # 审批时间
    created_at = Column(DateTime, default=datetime.now)


class ActivationRecord(Base):
    """激活记录表（用户使用激活码的历史）"""
    __tablename__ = "activation_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    username = Column(String(50), nullable=False)
    phone = Column(String(20), default="")
    activation_code = Column(String(50), nullable=False)               # 使用的激活码
    days = Column(Integer, nullable=False)                             # 激活的天数
    old_expire_at = Column(DateTime, nullable=True)                    # 激活前的到期时间
    new_expire_at = Column(DateTime, nullable=True)                    # 激活后的到期时间
    remark = Column(String(200), default="")
    created_at = Column(DateTime, default=datetime.now)


class SystemConfig(Base):
    """系统配置表"""
    __tablename__ = "system_config"

    id = Column(Integer, primary_key=True, autoincrement=True)
    config_key = Column(String(100), unique=True, nullable=False)
    config_value = Column(Text, default="")
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)


class OperationLog(Base):
    """操作日志表"""
    __tablename__ = "operation_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    operator = Column(String(50), default="")
    action = Column(String(100), nullable=False)
    target = Column(String(100), default="")
    detail = Column(String(500), default="")
    ip = Column(String(50), default="")
    created_at = Column(DateTime, default=datetime.now)


class Announcement(Base):
    """公告表"""
    __tablename__ = "announcements"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(200), nullable=False)
    content = Column(Text, default="")
    type = Column(String(20), default="notice")        # notice(通知) / maintenance(维护) / update(更新)
    is_active = Column(Boolean, default=True)           # 是否显示
    priority = Column(Integer, default=0)                # 优先级，越大越靠前
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)


class AppVersion(Base):
    """软件版本管理表"""
    __tablename__ = "app_versions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    version = Column(String(50), nullable=False)        # 版本号，如 1.2.0
    download_url = Column(String(500), default="")      # 下载地址
    update_log = Column(Text, default="")               # 更新日志
    is_force = Column(Boolean, default=False)           # 是否强制更新
    min_version = Column(String(50), default="")        # 最低兼容版本
    is_active = Column(Boolean, default=True)           # 是否启用
    created_at = Column(DateTime, default=datetime.now)


class ServicePlan(Base):
    """服务规格表"""
    __tablename__ = "pricing_plans"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(50), nullable=False)          # 规格名称
    days = Column(Integer, nullable=False)             # 天数
    credits = Column(Float, default=0)                 # 参考额度（积分）
    is_active = Column(Boolean, default=True)          # 是否启用
    sort_order = Column(Integer, default=0)            # 排序
    created_at = Column(DateTime, default=datetime.now)


class Blacklist(Base):
    """黑名单表"""
    __tablename__ = "blacklist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    type = Column(String(20), nullable=False, index=True)   # ip / device / phone
    value = Column(String(200), nullable=False)              # 黑名单值
    reason = Column(String(500), default="")                 # 原因
    created_at = Column(DateTime, default=datetime.now)
    expire_at = Column(DateTime, nullable=True)              # 过期时间，None=永久


class PasswordResetRequest(Base):
    """密码重置申请表（客户端激活码模式）"""
    __tablename__ = "password_reset_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    activation_code = Column(String(50), nullable=False, index=True)  # 用户的激活码
    user_id = Column(Integer, nullable=True, index=True)              # 关联用户 ID
    phone = Column(String(20), default="")                            # 用户手机号（如有）
    status = Column(String(20), default="pending", index=True)        # pending / approved / rejected
    reason = Column(String(500), default="")                          # 申请原因/备注
    admin_remark = Column(String(500), default="")                    # 管理员审批备注
    reviewed_at = Column(DateTime, nullable=True)                     # 审批时间
    created_at = Column(DateTime, default=datetime.now)


class UserDevice(Base):
    """用户历史设备表 — 累积保存每个登录过的设备指纹"""
    __tablename__ = "user_devices"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)        # 关联用户 ID
    machine_id = Column(String(128), nullable=False)             # 设备硬件指纹
    first_login_at = Column(DateTime, default=datetime.now)      # 首次登录时间
    last_login_at = Column(DateTime, default=datetime.now)       # 最近一次登录时间
    login_count = Column(Integer, default=1)                     # 该设备登录次数
    last_login_ip = Column(String(50), default="")               # 最近一次登录 IP
    remark = Column(String(200), default="")                      # 备注（管理员可标注）



