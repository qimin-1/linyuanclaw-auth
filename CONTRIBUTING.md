# 参与开发（Contributing）

Lin渊Claw 授权服务是配套客户端的账号与授权后端：FastAPI + SQLite，自带管理后台。
本文面向要改代码或部署自己实例的人；接口与功能说明见 `README.md`。

## 前置条件

| 项目 | 版本 | 说明 |
|---|---|---|
| Python | 3.10+ | `requirements.txt` 里的依赖都是纯 Python，无编译需求（bcrypt 有预编译轮子） |
| SQLite | 随 Python 自带 | 单文件数据库，无需单独安装 |
| Nginx | 可选 | 只有要上 HTTPS 或反代时才需要，见 `nginx.conf` |

## 本地跑起来

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --reload --port 8000
```

Windows 上也可以直接双击 `start.bat`；Linux 用 `start.sh`。

**上线前必须确认的三项**（见 README 的环境变量表）：

- `JWT_SECRET` —— 多实例部署时必须显式设成同一个值，否则各实例签发的 Token 互不认可。
  不设时服务会生成本机随机密钥写到 `data/.jwt_secret`（权限 600），单机可用。
- `ADMIN_PASSWORD` —— 不设时自动生成 16 位随机密码写入
  `data/initial_admin_password.txt`。首次登录后立即改密码并删掉该文件。
- `CORS_ORIGINS` —— 默认不放行任何跨域来源。管理后台与接口同源，通常不用配。
  **不要填 `*`。**

## 自检怎么做

这个项目没有自动化测试套件，改动靠三条：

1. **启动无异常**：`uvicorn main:app` 能起，`/` 返回登录页，`/admin` 返回后台。
2. **关键流程手动走一遍**：
   - 注册 → 登录 → 拿到 token
   - 用 token 调一个需要鉴权的接口（例如查询自己的授权状态）
   - 管理后台登录 → 发出一个授权码 → 客户端激活成功
   - 撤销授权 → 客户端下次请求被拒
3. **数据库落盘检查**：动作做完后确认关键表行数符合预期，
   而不是只在内存里成功、重启后丢失。

改动涉及鉴权、令牌签发或支付相关逻辑时，请把上面第 2 条每一步的实际请求与响应
贴进 PR 描述——这是唯一的证据。

## 改哪里

| 关注点 | 文件 |
|---|---|
| 路由与启动 | `main.py` |
| 鉴权、JWT、授权码 | `auth.py` |
| 数据模型 | `models.py` |
| 数据库连接与建表 | `database.py` |
| 配置读取 | `config.py` |
| 通知（短信等） | `notifier.py` |
| 管理后台前端 | `static/admin.html` |
| 部署脚本 | `deploy.sh`、`linclaw-auth.service`、`nginx.conf` |
| 备份 | `backup.sh` |

新增接口放在 `main.py` 里对应的分组下，不要另起一套并行路由；新增表放在
`models.py`，并确认 `database.py` 的建表逻辑能覆盖到。这个项目没有迁移框架，
建表是启动时执行的，**加字段需要显式处理已有库里的旧表**。

`docs/BUG_REPORT.md` 与 `docs/CODE_REVIEW.md` 是历史审查记录，保留原样以便追溯；
修复新问题时不必回填到里面。

## 提交规范

- Conventional Commit 前缀：`feat:`、`fix:`、`docs:`、`refactor:`、`chore:`。
- 一次提交一件事。修 bug 的提交请在描述里写清：现象、根因、怎么验证的。

## 安全与隐私

**绝对不要提交**：`.env`、数据库文件 `*.db`、`data/` 下的运行数据、任何真实密钥、
真实域名、真实手机号、短信服务密钥、日志文件。示例值一律用占位符
（`example.com`、`<your-domain>`）。

报告安全问题请不要开公开 issue——见 [SECURITY.md](SECURITY.md)。

## 许可

AGPL-3.0，见 [LICENSE](LICENSE)。把修改后的版本作为网络服务提供时，
AGPL 要求你同样向使用者提供源码。
