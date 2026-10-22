# -*- coding: utf-8 -*-
"""数据库初始化"""
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base

from config import DATABASE_PATH

# 确保数据目录存在
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

SQLALCHEMY_DATABASE_URL = f"sqlite:///{DATABASE_PATH}"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """获取数据库会话"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """初始化数据库表"""
    Base.metadata.create_all(bind=engine)
    _migrate_add_columns()


def _migrate_add_columns():
    """手动为已有表添加新列（SQLite 兼容）"""
    inspector = inspect(engine)

    if 'users' not in inspector.get_table_names():
        return

    columns = [c['name'] for c in inspector.get_columns('users')]

    with engine.connect() as conn:
        new_columns = {
            'phone': "VARCHAR(20) DEFAULT ''",
            'sms_code': "VARCHAR(10) DEFAULT ''",
            'sms_code_expire': "DATETIME",
            'total_days_charged': "INTEGER DEFAULT 0",
            'login_count': "INTEGER DEFAULT 0",
            # --- 安全加固新增 ---
            'register_machine_id': "VARCHAR(128) DEFAULT ''",
            'invite_code': "VARCHAR(32)",
            'invited_by': "INTEGER",
            'invite_count': "INTEGER DEFAULT 0",
            'login_fail_count': "INTEGER DEFAULT 0",
            'login_locked_until': "DATETIME",
            'force_logout_at': "DATETIME",
            'last_heartbeat_at': "DATETIME",
            'password_changed_at': "DATETIME",
        }
        # feature_tier 单独检查，不在 new_columns dict 中因为它有 DEFAULT 和 INDEX
        if 'feature_tier' not in columns:
            new_columns['feature_tier'] = "VARCHAR(20) DEFAULT 'basic'"

        for col_name, col_type in new_columns.items():
            if col_name not in columns:
                try:
                    conn.execute(text(f'ALTER TABLE users ADD COLUMN {col_name} {col_type}'))
                    conn.commit()
                    print(f"[迁移] users 表添加新列: {col_name}")
                except Exception as e:
                    print(f"[迁移] 添加列 {col_name} 失败（可能已存在）: {e}")

    # activation_codes 表新增字段
    if 'activation_codes' in inspector.get_table_names():
        ac_columns = [c['name'] for c in inspector.get_columns('activation_codes')]
        with engine.connect() as conn:
            ac_new_columns = {
                'bind_phone': "VARCHAR(20) DEFAULT ''",
                'expire_at': "DATETIME",
                'feature_tier': "VARCHAR(20) DEFAULT 'basic'",
                'code_type': "VARCHAR(20) DEFAULT 'time'",
                'machine_id': "VARCHAR(128) DEFAULT ''",
            }
            for col_name, col_type in ac_new_columns.items():
                if col_name not in ac_columns:
                    try:
                        conn.execute(text(f'ALTER TABLE activation_codes ADD COLUMN {col_name} {col_type}'))
                        conn.commit()
                        print(f"[迁移] activation_codes 表添加新列: {col_name}")
                        # code_type 新增时回填已有数据
                        if col_name == 'code_type':
                            conn.execute(text("UPDATE activation_codes SET code_type = 'time' WHERE code_type IS NULL OR code_type = ''"))
                            conn.commit()
                    except Exception as e:
                        print(f"[迁移] 添加列 {col_name} 失败（可能已存在）: {e}")

    # 确保新表存在（blacklist、user_devices 等）
    Base.metadata.create_all(bind=engine)

    # user_devices 表字段迁移（如果表存在但缺少字段）
    if 'user_devices' in inspector.get_table_names():
        ud_columns = [c['name'] for c in inspector.get_columns('user_devices')]
        with engine.connect() as conn:
            ud_new_columns = {
                'login_count': "INTEGER DEFAULT 1",
                'last_login_ip': "VARCHAR(50) DEFAULT ''",
                'remark': "VARCHAR(200) DEFAULT ''",
            }
            for col_name, col_type in ud_new_columns.items():
                if col_name not in ud_columns:
                    try:
                        conn.execute(text(f'ALTER TABLE user_devices ADD COLUMN {col_name} {col_type}'))
                        conn.commit()
                        print(f"[迁移] user_devices 表添加新列: {col_name}")
                    except Exception as e:
                        print(f"[迁移] 添加列 {col_name} 失败（可能已存在）: {e}")

    # 迁移 pricing_plans 表：price 列 → credits 列
    if 'pricing_plans' in inspector.get_table_names():
        pp_columns = [c['name'] for c in inspector.get_columns('pricing_plans')]
        if 'price' in pp_columns and 'credits' not in pp_columns:
            with engine.connect() as conn:
                try:
                    conn.execute(text('ALTER TABLE pricing_plans RENAME COLUMN price TO credits'))
                    conn.commit()
                    print("[迁移] pricing_plans 表: price → credits")
                except Exception as e:
                    print(f"[迁移] 重命名列 price → credits 失败: {e}")
