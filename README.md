# Lin渊Claw 授权服务

[English](README.en.md) · [参与开发](CONTRIBUTING.md) · [架构](ARCHITECTURE.md) · [安全](SECURITY.md)

> Lin渊Claw 智能助手的账号与授权后端 —— FastAPI + SQLite + 自带管理后台

配套客户端：[linyuanclaw](https://github.com/qimin-1/linyuanclaw)

---

## 这是什么

客户端里的登录、注册、激活码、设备绑定、心跳续期，全部由这个服务提供。
它同时带一个**管理后台**（`/admin`），用来发激活码、管用户、看统计。

**如果你只是想用客户端，不需要部署这个服务**——直接编译客户端、在设置里填你自己的 AI Key 即可。只有当你需要「按授权码卖软件」这套模式时，才需要把它跑起来。

---

## 功能

### 账号体系

- 注册 / 登录（用户名密码，bcrypt 加盐存储）
- JWT 双令牌：用户 token 30 天，管理员 token 7 天
- 设备绑定：一个账号绑定一台机器，硬件指纹校验
- 每台设备默认最多注册 3 个账号（可配）
- 找回密码：验证码流程
- 邀请码 / 兑换码

### 授权

- **时长型激活码**：`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`（7 段 × 5 字符 = 35 位）
- **账号型激活码**：9 位纯数字
- 批量生成（单批最多 500 个）
- 到期时间、试用期（默认 3 天）、续费
- 禁用 / 启用 / 删除 / 批量操作 / 导出 CSV

### 管理后台

内置单页管理界面（`static/admin.html`，142 KB），包含：

| 模块 | 能做什么 |
|---|---|
| 授权码 | 生成、列表、禁用、删除、批量禁用/删除、清理未使用、导出 CSV |
| 账号码 | 批量生成、申请审核（通过/拒绝） |
| 用户 | 列表、按状态分组、编辑、重置密码、删除、续费、设置会员等级、批量改等级 |
| 用户设备 | 查看设备绑定、解绑、强制下线、强制心跳 |
| 套餐 | 服务套餐增删改查 |
| 公告 | 增删改查，带优先级排序，客户端拉取展示 |
| 版本 | 客户端版本发布管理（配合自动更新） |
| 黑名单 | 增删、清空 |
| 设备限制 | 每设备可注册账号数等策略 |
| 维护模式 | 一键开关，客户端进入维护提示 |
| 通知 | 短信服务商配置、发送测试 |
| 安全 | 修改管理员密码、安全策略配置 |
| 日志 | 查看、清空、清理孤儿日志 |
| 统计 | 基础统计 + 增强统计、异常检测、用户活跃频率 |
| 密码重置 | 重置申请审核 |
| 系统配置 | 按 key 读写运行期配置 |

### 其它

- 响应 HMAC-SHA256 签名（防中间人伪造响应）
- 短信验证码（阿里云 / 腾讯云，可选用）
- 条款文本下发（用户协议 / 隐私政策 / 免责声明 —— **内容需部署方自行撰写**，见 [templates/README.md](templates/README.md)）
- PWA 支持（后台可加到手机桌面）
- 启动自检：默认密钥、默认密码、CORS 通配都会打警告

---

## 技术栈

| 项 | 用的什么 |
|---|---|
| 框架 | FastAPI |
| 服务 | Uvicorn / Gunicorn（2 worker） |
| 数据库 | SQLite（`data/auth.db`） |
| ORM | SQLAlchemy 2.x |
| 认证 | PyJWT + bcrypt |
| 模板 | 纯静态 HTML（无前端框架） |
| 部署 | systemd + Nginx + certbot |

---

## 快速部署

### 1. 拉代码

```bash
git clone <repo> /opt/linclaw-auth
cd /opt/linclaw-auth
```

### 2. 配置环境变量

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # 生成 JWT_SECRET
vim .env
```

**必须改的：**

| 变量 | 说明 |
|---|---|
| `JWT_SECRET` | 至少 32 位随机串，不改等于谁都能伪造 token |
| `ADMIN_PASSWORD` | 管理员初始密码 |
| `CORS_ORIGINS` | 你的后台域名，留空等于允许所有来源 |
| `HMAC_SECRET` | 响应签名密钥，要和客户端 `LYCLAW_HMAC_SECRET` 一致；留空则关闭签名 |

**可选的：** 短信服务商（`SMS_PROVIDER=aliyun` 或 `tencent`，配合各自的 Key）、端口 `AUTH_PORT`（默认 9528）。

### 3. 一键部署

```bash
chmod +x deploy.sh
sudo ./deploy.sh
```

脚本会：建 `linclaw` 系统用户 → 建 venv 装依赖 → 生成 `.env` → 注册 systemd 服务 → 启动。

> 脚本里的安装目录默认取**脚本所在目录**，所以 clone 到哪就装到哪。

### 4. Nginx + HTTPS

参考仓库里的 `nginx.conf`：

```bash
sudo cp nginx.conf /etc/nginx/conf.d/linclaw-auth.conf
# 把 auth.example.com 改成你的域名
sudo vim /etc/nginx/conf.d/linclaw-auth.conf
sudo certbot --nginx -d auth.your-domain.com
sudo nginx -t && sudo systemctl reload nginx
```

### 5. 进后台

浏览器打开 `https://你的域名/admin` 登录。

- 用户名默认 `admin`（可用 `ADMIN_USERNAME` 改）
- 密码：设了 `ADMIN_PASSWORD` 环境变量就用它；没设则由服务首次启动时自动生成 16 位随机密码，写入 `data/initial_admin_password.txt`（权限 600），**首次登录后请立即修改密码并删除该文件**

---

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `JWT_SECRET` | 自动生成本机随机密钥（`data/.jwt_secret`，权限 600） | JWT 签名密钥。多实例部署时**必须显式设为同一个值**，否则各实例签发的 Token 互不认可 |
| `ADMIN_USERNAME` | `admin` | 管理员用户名 |
| `ADMIN_PASSWORD` | 空（自动生成 16 位随机密码并写入 `data/initial_admin_password.txt`，权限 600） | 管理员密码。首次登录后请立即修改并删除该文件 |
| `AUTH_HOST` | `0.0.0.0` | 监听地址，反代后面建议 `127.0.0.1` |
| `AUTH_PORT` | `9528` | 监听端口 |
| `CORS_ORIGINS` | 空（不放行任何跨域来源） | 允许的来源，逗号分隔。管理后台与接口同源，通常无需配置；**不要填 `*`** |
| `HMAC_SECRET` | 空（= 关闭签名） | 响应签名密钥 |
| `HMAC_SIGN_ENABLED` | `1` | 设为 `0` 关闭签名 |
| `SMS_PROVIDER` | 空 | `aliyun` / `tencent`，空则注册不走短信 |
| `SMS_ALIYUN_*` | 空 | 阿里云短信四件套 |
| `SMS_TENCENT_*` | 空 | 腾讯云短信五件套 |

---

## 和客户端怎么对接

客户端 `python/auth_proxy.py` 从两个环境变量读配置：

| 客户端变量 | 要填什么 |
|---|---|
| `LYCLAW_AUTH_SERVER` | 本服务的地址，例如 `https://auth.your-domain.com` |
| `LYCLAW_HMAC_SECRET` | 和本服务的 `HMAC_SECRET` 填同一个值 |

客户端把 `/api/*` 的授权请求全部代理到这个服务，路径白名单写在 `auth_proxy.py` 里。

---

## 数据与备份

- 数据库：`data/auth.db`（SQLite），**已被 `.gitignore` 排除**
- 备份：`backup.sh` 用 SQLite 的 `.backup` 命令做热备份，保留 30 天

加到 crontab 每天凌晨 3 点跑：

```cron
0 3 * * * /opt/linclaw-auth/backup.sh
```

---

## 安全提醒

1. **`JWT_SECRET` 不改 = 任何人都能伪造管理员 token**。启动日志里会警告，别无视。
2. **`ADMIN_PASSWORD` 不设**时会自动生成 16 位随机密码并打印到日志，首次登录后立刻改掉。
3. **`CORS_ORIGINS` 留空 = `allow_origins=['*']`**，生产环境务必填实际域名。
4. **`data/auth.db` 里是真实用户数据**，永远不要提交、不要随代码分发。
5. 服务默认只监听内网，对外统一走 Nginx + HTTPS。
6. `.env` 文件权限应为 `600`。

---

## 目录结构

```
linyuanclaw-auth/
├── main.py                   FastAPI 应用（97 个路由）
├── auth.py                   JWT / 密码 / 权限
├── config.py                 配置与启动自检
├── database.py               数据库连接与初始化
├── models.py                 SQLAlchemy 模型
├── notifier.py               短信通知
├── requirements.txt          运行时依赖
├── .env.example              环境变量模板
├── static/
│   ├── admin.html            管理后台（单页）
│   └── pwa/                  PWA 资源
├── templates/                条款文本目录（内容由部署方自行填写，本仓库不提供）
├── docs/                     开发文档与代码审查记录
├── deploy.sh                 一键部署
├── backup.sh                 数据库备份
├── start.sh                  前台启动（调试用）
├── nginx.conf                Nginx 反代示例
└── linclaw-auth.service      systemd 单元示例
```

---

## 图标

仓库不带品牌图标。`static/pwa/` 下的三张图标是中性占位图（蓝色圆角方块 + 空心框），
保证 PWA manifest 能正常加载。

换成自己的图标：把 512x512 以上的正方形 PNG 命名为 `icon_source.png`
放进 `static/pwa/`，然后运行：

```bash
python3 static/pwa/generate_pwa_icons.py
```

## 商标

「Lin渊Claw」名称与图标为作者所有，**不在 AGPL-3.0 的授权范围内**。
二次分发请换成你自己的名称和图标。详见客户端仓库的 `TRADEMARK.md`。

---

## 许可

[GNU Affero General Public License v3.0](LICENSE)

修改后分发必须同样以 AGPL-3.0 开源；即使只作为网络服务提供，也必须向使用者提供完整源码。