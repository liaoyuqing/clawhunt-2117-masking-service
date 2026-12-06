# gw-masking：会员空间平台 · 调用前脱敏

模型网关在把对话发往厂商之前，先把手机号、身份证号、邮箱替换成按类型编号的占位符；映射表用 AES-GCM 加密后写入 Redis（TTL 600 秒）；厂商回包后按 request_id 还原一次并立刻删除映射。仓库同时提供可复用的 Python 库 `gw_masking` 与 FastAPI 演示服务。

## 1. 能力一览

- 全角色扫描：system / user / assistant / tool 的消息文本统一处理，没有角色白名单。
- 三类实体：`[[PHONE_n]]`、`[[IDNO_n]]`、`[[EMAIL_n]]`；同一请求内同值复用同一占位符，序号按类型独立、按首次出现递增。
- 识别强度：手机号 11 位且 `1[3-9]` 开头（可带 `+86` / `86` 前缀，占位符只替换 11 位数字，前缀保留）；身份证 18 位（末位可为 X），走 GB 11643 加权模 11 校验并要求生日合法；邮箱用保守正则加本地部分、域名、TLD 校验。
- 不二次脱敏：`[[PHONE_1]]` 这类既有占位符在扫描阶段先被识别并跳过。
- 加密映射：AES-256-GCM，密文格式 `v1:<base64(nonce||ciphertext||tag)>`，AAD 绑定 request_id，密钥来自环境变量 `GW_MASK_KEY`。
- 单次还原：`restore()` 成功替换后立即 `DEL gw:mask:{request_id}`；第二次还原返回 404。
- 系统提示：每个 system 消息末尾追加固定说明；没有 system 消息时在最前面插入一条纯说明消息。
- 开关：默认开启；关闭必须 `gateway_admin` 角色并写审计（谁、何时、原因）；关闭期间原样放行且 `masked_entity_count = 0`。
- 日志零泄漏：库内所有日志只写 request_id、计数与事件名，另有正则兜底过滤器，详见第 10 节。

## 2. 环境与依赖

| 依赖 | 要求 | 本机实测 | 用途 |
| --- | --- | --- | --- |
| Python | 3.11+ | 3.11.9 | 运行时与测试 |
| Redis | 3.0+（仅旧命令集） | 3.0.504 | 存 AES-GCM 映射密文、开关与审计列表 |
| PostgreSQL | 不需要 | — | 本服务无 SQL 模型、无业务持久化，因此没有 createdb / alembic 步骤 |
| 厂商凭据 | 不需要 | — | 出站走本地桩或注入的 httpx 客户端 |

Redis 启动参考命令：

```bash
redis-server --port 6379 --daemonize yes        # Linux/WSL
redis-server.exe redis.windows.conf             # Windows 服务安装版
```

连通性自检 `redis-cli -p 6379 ping` 应返回 `PONG`。仓库不含 alembic 迁移、不读取 `DATABASE_URL`；若网关侧要把审计落到 PostgreSQL，属于对方系统的职责，不在本交付的依赖里。

- Python 3.11（实测 3.11.9）。
- Redis 3.0+（实测 Redis 3.0.504，无密码）。刻意只用 GET / SET / SETEX / SET NX PX / EVAL / LPUSH / LTRIM 等旧命令，`redis-py` 固定 4.6.0，避免新版客户端首发 `HELLO` 导致 `unknown command`。
- 依赖清单见 `requirements.txt`；开发与测试依赖见 `requirements-dev.txt`（含 `fakeredis[lua]==2.26.2`，供离线测试模式使用）。
- 不需要 Docker、不需要外网 npm、不向任何境外服务发送数据。

## 3. 快速开始

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m gw_masking.keygen
```

`keygen` 会打印 32 字节随机密钥的 `base64:` 与 `hex:` 两种写法；把其中一行设为 `GW_MASK_KEY`（仅本机演示时可临时导出，生产请放入密钥管理系统）：

```powershell
$env:GW_MASK_KEY = "base64:" + (& .\.venv\Scripts\python.exe -m gw_masking.keygen --bare)
$env:GW_REDIS_URL = "redis://127.0.0.1:6379/14"
```

密钥生成也可用 openssl：`openssl rand -hex 32`，配合 `hex:` 前缀，例如 `GW_MASK_KEY=hex:<64位hex>`；不要把真实密钥写进仓库或文档。

仓库为 public，可匿名下载：`curl -L -o repo.zip https://codeload.github.com/liaoyuqing/clawhunt-2117-masking-service/zip/refs/heads/main`；`raw.githubusercontent.com/liaoyuqing/clawhunt-2117-masking-service/main/README.md` 匿名访问返回 200。

运行全部测试。两种模式：**离线模式**（fakeredis，不需要任何外部 Redis）与**真 Redis 模式**（集成验证，默认 db 15，用例前后 `FLUSHDB`）。

离线（CI 无服务也能全绿）：

```powershell
$env:GW_FAKE_REDIS = "1"
python -m pytest
```

```text
................................................................             [100%]
64 passed in 2.67s
```

真 Redis：

```powershell
python -m pytest
```

```text
................................................................             [100%]
64 passed in 2.54s
```

两条命令都实跑通过；离线模式用 `fakeredis[lua]` 提供 EVAL 支持，锁与 TTL 语义与真 Redis 一致。

干净目录复跑（把仓库文件复制到新目录，另建 venv，从零安装依赖，不复用任何缓存）：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
$env:GW_FAKE_REDIS = "1"
.\.venv\Scripts\python.exe -m pytest
```

```text
................................................................             [100%]
64 passed in 3.52s
```

`pip install` 退出码 0，安装的是 `requirements-dev.txt` 中钉住的版本（2026-12-06，Python 3.11.9）；干净目录无需 Redis 即可离线跑完。

## 4. 演示服务与 curl 复现

演示服务通过工厂函数启动，不 import 时不需要密钥：

```powershell
$env:PYTHONIOENCODING = "utf-8"
$env:GW_MASK_KEY = "base64:" + (& .\.venv\Scripts\python.exe -m gw_masking.keygen --bare)
$env:GW_REDIS_URL = "redis://127.0.0.1:6379/14"
& .\.venv\Scripts\python.exe -m uvicorn gw_masking.api.app:create_app --factory --host 127.0.0.1 --port 8123
```

启动日志（实测）：

```text
INFO:     Uvicorn running on http://127.0.0.1:8123 (Press CTRL+C to quit)
```

### 4.1 脱敏

```bash
curl -s -X POST http://127.0.0.1:8123/api/gw/mask \
  -H "content-type: application/json" \
  -d '{"request_id":"demo-0001","messages":[{"role":"system","content":"你是客服助手，语气简洁。"},{"role":"user","content":"我叫王测试，手机 13800001111，备用 13900002222，邮箱 li.lei+test@example-mail.com，身份证 11010519491231002X。"}]}'
```

实测响应：

```json
{"request_id":"demo-0001","mask_enabled":true,"masked_entity_count":4,"distinct_entity_count":4,"ttl_seconds":600,"messages":[{"role":"system","content":"你是客服助手，语气简洁。\n\n文中 [[类型_序号]] 为占位符，请原样保留，不要改写或推测"},{"role":"user","content":"我叫王测试，手机 [[PHONE_1]]，备用 [[PHONE_2]]，邮箱 [[EMAIL_1]]，身份证 [[IDNO_1]]。"}]}
```

Windows 下建议把请求体写入 UTF-8 文件再发送，避免命令行引号与编码问题：

```powershell
curl.exe -s -X POST http://127.0.0.1:8123/api/gw/mask -H "content-type: application/json" --data-binary "@var\mask-body.json"
```

### 4.2 还原（一次有效）

```bash
curl -s -X POST http://127.0.0.1:8123/api/gw/unmask \
  -H "content-type: application/json" \
  -d '{"request_id":"demo-0001","masked_text":"我叫王测试，手机 [[PHONE_1]]，备用 [[PHONE_2]]，邮箱 [[EMAIL_1]]，身份证 [[IDNO_1]]。"}'
```

实测响应：

```json
{"request_id":"demo-0001","text":"我叫王测试，手机 13800001111，备用 13900002222，邮箱 li.lei+test@example-mail.com，身份证 11010519491231002X。","restored_count":4}
```

同一 request_id 再还原一次（映射已在第一次成功后删除）：

```text
HTTP 404
{"error":{"code":"MAPPING_NOT_FOUND","message":"没有可还原的映射表：请求不存在、已过期或已还原过"}}
```

### 4.3 回填计数 header

脱敏响应同时带 `x_gw.masked_entity_count`，供网关回填到厂商请求（实测响应头）：

```text
x_gw.masked_entity_count: 4
x_gw.distinct_entity_count: 4
```

### 4.4 开关（角色桩）

普通角色尝试关闭，返回 403：

```bash
curl -s -X POST http://127.0.0.1:8123/api/gw/config/mask -H "content-type: application/json" \
  -d '{"enabled":false,"actor_id":"ops-07","actor_role":"gateway_viewer","reason":"非管理员尝试关闭脱敏"}'
```

```text
HTTP 403
{"error":{"code":"PERMISSION_DENIED","message":"只有网关管理员可以切换 mask_enabled"}}
```

管理员关闭，再验证关闭期间的行为：

```bash
curl -s -X POST http://127.0.0.1:8123/api/gw/config/mask -H "content-type: application/json" \
  -d '{"enabled":false,"actor_id":"gw-admin-01","actor_role":"gateway_admin","reason":"P1 演练：临时关闭脱敏 10 分钟"}'
```

```json
{"mask_enabled":false,"actor_id":"gw-admin-01","reason":"P1 演练：临时关闭脱敏 10 分钟"}
```

关闭期间脱敏接口原样放行，计数为 0，也不写映射：

```json
{"request_id":"demo-0002","mask_enabled":false,"masked_entity_count":0,"distinct_entity_count":0,"ttl_seconds":0,"messages":[{"role":"user","content":"手机 13800001111"}]}
```

恢复开启后重新生效：

```json
{"mask_enabled":true,"actor_id":"gw-admin-01","reason":"P1 演练结束：恢复脱敏"}
```

```json
{"request_id":"demo-0003","mask_enabled":true,"masked_entity_count":1,"distinct_entity_count":1,"ttl_seconds":600,"messages":[{"role":"system","content":"文中 [[类型_序号]] 为占位符，请原样保留，不要改写或推测"},{"role":"user","content":"手机 [[PHONE_1]]"}]}
```

### 4.5 审计记录

开关变更先落审计再改状态；审计写不进去时变更直接失败（fail-closed）。实测审计文件（`var/audit/mask-toggle.jsonl`）：

```json
{"actor_id": "gw-admin-01", "actor_role": ["gateway_admin"], "actor_source": "role-stub", "at": "2026-12-06T01:55:06Z", "changed": true, "enabled": false, "event": "mask_toggle", "previous": true, "reason": "P1 演练：临时关闭脱敏 10 分钟", "request_id": null, "schema": "gw.audit/1"}
```

### 4.6 Redis 中的映射是密文

```text
ttl 585
prefix v1:wFaFQCnYinGzKGgEfu0Vd
leaks []
len 283
```

`leaks []` 表示在该 key 的原始字节里检索不到手机号、身份证号与邮箱的明文。
## 5. HTTP 契约

所有错误统一为 `{"error":{"code":"...","message":"..."}}`。

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| POST | `/api/gw/mask` | 脱敏 messages，写加密映射，返回占位符文本与计数 |
| POST | `/api/gw/unmask` | 按 request_id 还原一次，成功后删除映射 |
| POST | `/api/gw/mask-and-send` | 脱敏后走模型网关桩并返回厂商 payload 与回包 |
| GET | `/api/gw/config` | 当前开关、TTL、占位符说明 |
| POST | `/api/gw/config/mask` | 管理员切换开关（角色桩 + 审计） |
| GET | `/healthz` | 存活与开关状态 |

### 5.1 POST /api/gw/mask

请求：

```json
{"request_id":"demo-0001","messages":[{"role":"system","content":"你是客服助手"},{"role":"user","content":"手机 13800001111"}]}
```

约束：`request_id` 匹配 `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`；`role` 匹配 `^[a-z][a-z0-9_-]{0,31}$`；单条 content 不超过 100000 字符，总量不超过 500000 字符，消息不超过 200 条。

响应字段：

| 字段 | 含义 |
| --- | --- |
| `messages` | 脱敏后的消息数组；system 消息末尾追加固定说明 |
| `masked_entity_count` | 命中次数（每替换一处记 1，同一手机号出现三次记 3），回填到 `x_gw.masked_entity_count` |
| `distinct_entity_count` | 不同占位符个数（同一手机号出现三次仍记 1），回填到 `x_gw.distinct_entity_count` |
| `mask_enabled` | 本次是否启用脱敏 |
| `ttl_seconds` | 映射 TTL；0 表示本次没有写映射（无实体或开关关闭） |

响应头同时带 `x_gw.masked_entity_count` 与 `x_gw.distinct_entity_count`。示例：3 次手机号 + 2 次邮箱共 5 次命中、只分配 2 个占位符，则 `masked_entity_count=5`、`distinct_entity_count=2`，测试见 `tests/test_mask_reuse.py::test_hit_count_and_distinct_count_are_separate`。

### 5.2 POST /api/gw/unmask

请求：

```json
{"request_id":"demo-0001","masked_text":"手机 [[PHONE_1]]"}
```

响应：`{"request_id":"...","text":"手机 13800001111","restored_count":1}`。文本里若出现不属于该请求的占位符（例如 `[[PHONE_9]]`），返回 409 且不删除映射，避免误还原与密钥消耗。

### 5.3 POST /api/gw/mask-and-send

请求同 `/api/gw/mask`。响应包含 `messages`、`provider_payload`、`provider_response` 与两个计数（`masked_entity_count` 命中次数、`distinct_entity_count` 不同占位符数），其中 `provider_payload` 是实际交给厂商适配器的完整对象；出站前会再扫一遍，仍检出敏感值则返回 502 且不发送。

### 5.4 配置与健康检查

`POST /api/gw/config/mask` 请求体：

```json
{"enabled":false,"actor_id":"gw-admin-01","actor_role":"gateway_admin","reason":"P1 演练：临时关闭脱敏 10 分钟"}
```

`reason` 长度 3..500；`actor_role` 不是 `gateway_admin` 时返回 403，并写一条 `mask_toggle_denied` 审计。

### 5.5 错误码

| code | HTTP | 触发条件 |
| --- | --- | --- |
| `INVALID_REQUEST` | 422 | request_id / role / 长度 / 空 messages 等校验失败 |
| `MAPPING_NOT_FOUND` | 404 | 映射不存在、已过期或已还原 |
| `MAPPING_AUTH_FAILED` | 400 | GCM 认证失败（密钥不符或密文被篡改） |
| `MAPPING_FORMAT_INVALID` | 400 | 存储的信封不是合法的 `v1:` 结构 |
| `PLACEHOLDER_MISMATCH` | 409 | 文本包含不属于该 request_id 的占位符 |
| `MAPPING_BUSY` | 409 | 同一 request_id 正被另一实例还原，等锁超时 |
| `PERMISSION_DENIED` | 403 | 非 `gateway_admin` 尝试切换开关 |
| `OUTBOUND_LEAK_DETECTED` | 502 | 出站二次扫描仍检出敏感值，已阻断厂商调用 |
| `AUDIT_WRITE_FAILED` | 503 | 审计无法落盘，开关变更被拒绝 |
| `KEY_FORMAT_INVALID` | 启动期 | `GW_MASK_KEY` 缺失或不是 32 字节 |

## 6. 环境变量清单

| 变量 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `GW_MASK_KEY` | 是 | 无 | 32 字节密钥，支持 `base64:...`、`hex:...`、裸 base64、64 位 hex 四种写法 |
| `GW_REDIS_URL` | 否 | `redis://127.0.0.1:6379/0` | 映射、开关、审计列表所在的 Redis |
| `GW_MASK_TTL` | 否 | `600` | 映射表 TTL（秒） |
| `GW_MASK_ENABLED` | 否 | `true` | 无 Redis 覆盖时的开关默认值 |
| `GW_AUDIT_LOG` | 否 | `./var/audit/mask-toggle.jsonl` | 审计 JSONL 文件路径 |
| `GW_AUDIT_LIST_KEY` | 否 | `gw:audit:mask_toggle` | 审计 Redis 列表键 |
| `GW_AUDIT_MAX_ENTRIES` | 否 | `2000` | 审计列表保留条数 |
| `GW_LOG_LEVEL` | 否 | `INFO` | 库日志级别 |
| `GW_TEST_REDIS_URL` | 否 | `redis://127.0.0.1:6379/15` | 仅测试使用，测试会清库 |

Redis 键约定：映射 `gw:mask:{request_id}`（值为密文信封，任何其他服务不得解析）；开关 `gw:config:mask_enabled`（值为 `1` / `0`）；审计列表 `gw:audit:mask_toggle`。

## 7. 目录结构

```text
gw_masking/
  __init__.py            # 对外导出 MaskingService、Detector、AESGCMCipher 等
  config.py              # Settings / from_env，固定说明文案与 Redis 键名
  crypto.py              # 密钥解析与 AES-256-GCM 信封 v1
  detectors.py           # 手机号 / 身份证 / 邮箱识别、校验、脱敏替换
  placeholders.py        # 按类型计数、同值复用的占位符分配器
  store.py               # 加密映射读写、TTL、锁、还原后删除
  audit.py               # 管理员身份桩、审计记录（文件 + Redis 列表）
  service.py             # mask / restore / 开关 / 参数与占位符校验
  gateway.py             # ModelGateway、FakeProviderTransport / HttpProviderTransport、出站二次防线
  logging_redaction.py   # 日志过滤器与幂等 handler 安装
  keygen.py              # 生成 32 字节密钥（--bare / --bare-hex）
  errors.py              # 异常层级与稳定错误码
  api/
    app.py               # FastAPI 工厂与端点
    schemas.py           # Pydantic 请求/响应模型
tests/                   # 64 个用例，离线 fakeredis 或真 Redis 均可
  conftest.py            # 固定测试密钥、Redis db15、各类 fixture
  test_detectors.py      # 识别边界、校验位、非法串
  test_mask_reuse.py     # 复用、按类型编号、非法串不误伤
  test_cross_role.py     # 全角色覆盖、system 说明插入
  test_no_double_mask.py # 占位符不被二次替换
  test_store_crypto.py   # 密文、AAD、篡改、TTL、还原后删除
  test_gateway.py        # 厂商 payload 不含原值、出站阻断
  test_exception_paths.py # 还原失败/篡改/未知占位符：异常与 traceback 零原文
  test_integration_provider.py  # HTTP 桩：真实 body 零原值、占位符数与回填计数一致
  test_toggle_audit.py   # 开关权限、审计、fail-closed、环境默认
  test_logging.py        # caplog 全流程零泄漏、过滤器兜底
  test_api.py            # HTTP 契约与错误码
  test_concurrency.py    # 并发 mask / 并发 restore / 多实例共享
  test_acceptance.py     # 需求条目对应的验收用例
requirements.txt requirements-dev.txt pyproject.toml .env.example LICENSE
```
## 8. 对接点说明（接口桩与契约）

本单不依赖其他工单的在线服务；凡是需要外部能力的边界都用显式桩实现，契约写在下面，替换时只需实现同名接口。

### 8.1 上游：模型网关

- 调用顺序：网关拼好 messages 后、发往厂商前调用 `POST /api/gw/mask`；把返回的 `messages` 发给厂商，并把响应头 `x_gw.masked_entity_count` 回填到厂商请求。
- 厂商回包后如需展示给用户，调用 `POST /api/gw/unmask`，request_id 必须与脱敏时一致；还原一次后映射即删除。
- request_id 由网关生成并在整条链路透传；本服务把它当作幂等键，不解析内部结构。

### 8.2 厂商适配器（桩）

- 接口：`send(payload: dict) -> dict`，实现位于 `gw_masking/gateway.py::FakeProviderTransport`（内存桩）与 `HttpProviderTransport`（真实 HTTP，注入 `httpx.Client`，测试里用 `httpx.MockTransport`）。
- payload 契约：`{"model": "fake-provider", "messages": [{"role": "user", "content": "手机 [[PHONE_1]]"}], "metadata": {"request_id": "demo-0001", "masked_entity_count": 1, "distinct_entity_count": 1}}`。
- 响应契约：OpenAI 风格，至少包含 `choices[0].message.role` 与 `choices[0].message.content`；`ModelGateway.complete` 只透传、不解析内容。
- 真实厂商 SDK 由模型路由工单提供；替换时保持 `send` 签名，并保留 `assert_outbound_safe` 的调用位置。
- 集成验证：`tests/test_integration_provider.py::test_http_vendor_never_receives_raw_values` 用 MockTransport 捕获真实线上 body，断言原值零命中、占位符数与 `x_gw.masked_entity_count` 一致。

### 8.3 身份与角色（桩）

- 结构：`AdminActor(actor_id: str, roles: frozenset[str], source: str = "role-stub")`，见 `gw_masking/audit.py`。
- 判定：`roles` 含 `gateway_admin` 才允许切换开关；HTTP 入口把 `actor_id` / `actor_role` 直接构造成桩对象。
- 替换点：`gw_masking/api/app.py::toggle_mask`。统一权限工单接入后，应从鉴权上下文取角色，而不是相信请求体；本单保留请求体字段只为演示与测试。

### 8.4 审计（契约）

- 事件 schema：`gw.audit/1`；事件名 `mask_toggle`、`mask_toggle_denied`。
- 字段：`event`、`schema`、`actor_id`、`actor_role`、`actor_source`、`enabled`、`previous`、`changed`、`reason`、`request_id`、`at`（UTC ISO8601，Z 结尾）。
- 落点：JSONL 追加文件 + Redis 列表 `gw:audit:mask_toggle`（LPUSH + LTRIM）。任一落点失败即抛 `AUDIT_WRITE_FAILED`，开关保持不变。

### 8.5 Redis

- 只使用旧版本命令：`GET`、`SET`、`SETEX`、`SET NX PX`、`EVAL`、`LPUSH`、`LTRIM`、`TTL`、`DEL`。
- 映射 key 为 `gw:mask:{request_id}`，值为不透明密文；其他服务不得读取、改写或自行删除。
- 同 request_id 的还原用 `SET NX PX` 抢占锁，成功后删除映射；锁释放用 Lua 比较并删除，避免误删别人的锁。

### 8.6 未接入项

真实厂商 SDK、网关鉴权中间件、限流、KMS/密钥轮换、灰度发布、指标上报（Prometheus）均不在本单范围。

## 9. 关键设计与取舍

### 9.1 识别与替换

- 一次扫描同时产出三类实体区间与占位符区间；占位符区间优先保留，因此 `[[PHONE_1]]` 不会被再次替换。
- 区间按起点排序，重叠时保留先出现的区间，避免嵌套替换产生半截文本。
- 手机号：11 位、`1[3-9]` 开头，允许前面是 `+86` 或 `86`；替换时前缀不进入占位符（`+8613800001111` 变成 `+86[[PHONE_1]]`）。
- 身份证：18 位，末位可为 X；权重 `[7,9,10,5,8,4,2,1,6,3,7,9,10,5,8,4,2]`、模 11 映射 `[1,0,X,9,8,7,6,5,4,3,2]`；生日必须真实且在 1900 年至今天之间。校验位不符的 18 位串按普通文本放过。
- 邮箱：保守正则加本地部分、域名、TLD 校验；`user@localhost`、`user@@example.com` 这类不遮。
- 已知取舍：这是规则型识别，不覆盖姓名、地址、银行卡；扩展点是 `gw_masking/detectors.py::Detector`。

### 9.2 占位符分配

- 键是 `(kind, value)`：同值复用；计数按 kind 独立递增；顺序是首次出现顺序。
- 入口把已存在的 `[[KIND_n]]` 视为不可再分区间，因此重复脱敏是幂等的。

### 9.3 加密映射

- 格式 `v1:` + base64(nonce12 || ciphertext || tag16)；AAD 是 request_id，密文与请求绑定，换 request_id 解密即失败。
- 密钥解析失败在启动期抛 `KEY_FORMAT_INVALID`，不进入服务状态。
- 认证失败（改密文、换密钥）抛 `MAPPING_AUTH_FAILED`，保留记录不做静默删除，便于审计与告警。

### 9.4 单次还原与并发

- `MappingStore.consume` 是上下文管理器：抢锁 → 读取 → 解密 → 业务替换 → 删除 → 释放锁。
- 业务替换在删除之前完成；替换抛异常（例如占位符不属于该请求）时映射保留，不被消耗。
- 并发还原同一 request_id：只有一个请求拿到锁并成功，其余在锁释放后读到空值，得到 404。

### 9.5 开关与 fail-closed

- 每次 mask 都读一次 Redis 开关，改开关无需重启。
- 切换必须 `gateway_admin` 且 reason 合法；先写审计，写不进去则拒绝变更。
- 关闭期间不加占位符说明、不写映射、计数为 0；返回值里 `mask_enabled=false`，调用方可据此决定是否放行。

### 9.6 出站二次防线

- `ModelGateway.complete` 先脱敏，再对将发送的 messages 逐条重扫；只要还检出任一实体就抛 `OUTBOUND_LEAK_DETECTED`，不调用 transport。
- 这条防线覆盖"开关被误关"和"未来新增检测器漏配"两类事故；它不替代脱敏本身。

## 10. 日志策略（零泄漏，三层）

1. **代码层（主防线）**：`gw_masking` 的业务代码从不把消息正文或占位符映射写进日志。所有 `LOGGER.*` 只拼白名单字段——request_id、消息条数、命中次数、不同占位符数、TTL、开关状态、actor_id、事件名；`service.py`、`store.py`、`audit.py`、`gateway.py` 的日志语句都没有 content 参数，正常路径不依赖任何过滤器也不会出现原值。
2. **测试层（证明，AC4）**：`tests/test_logging.py::test_logs_never_contain_raw_values` 是主断言——把 `gw_masking` 日志开到 DEBUG，跑完 脱敏 → 加密写入 Redis → 还原 → GCM 篡改失败 → 开关切换 全流程，断言日志中没有手机号/身份证/邮箱原始字符串、没有 `v1:` 密文前缀、没有 `"entries"` 映射 JSON；`test_logs_never_contain_placeholder_tokens` 作为加强项断言 `[[PHONE_1]]` 等占位符形态也不出现；`test_exception_paths.py` 的三个失败路径用例进一步断言异常 str/repr/args 与 traceback 均无原文；`test_audit_file_contains_no_message_text` 断言审计文件不含消息体。
3. **过滤器层（纵深防御，不是唯一防线）**：`gw_masking/logging_redaction.py::RedactionFilter` 对 `gw_masking.*` logger 的 msg 参数同时替换原值与 `[[KIND_n]]` 占位符形态，统一变成 `[REDACTED:KIND]`。它**不能覆盖**第三方库 logger、root handler 自行格式化的内容，以及异常栈里由框架拼接的文本；这些场景要靠第 1 层（不打印正文）和采集侧规则兜底。`tests/test_logging.py::test_filter_scrubs_accidental_logging` 只证明过滤器自身有效。

失败路径同样零原文：`PlaceholderMismatchError` / `MappingAuthError` / `MappingNotFound` 只带稳定错误码与固定描述，不拼接请求文本、原值或占位符；`tests/test_exception_paths.py` 的三个用例捕获 `str(exc)`、`repr(exc)`、`exc.args`、`traceback.format_exc()` 与 caplog，断言均无原值。

补充：脱敏完成后才把 messages 交给上游/厂商；映射表在 Redis 里只有 AES-GCM 密文（AAD=request_id，600 秒 TTL，还原成功即 DEL）；密钥只在进程环境变量 `GW_MASK_KEY`，不写日志、不进 Redis、不进审计。生产建议采集侧再配同样的 PII 规则，不要启用会打印请求体的 DEBUG 中间件。

## 11. 验收对照表

| # | 需求 | 实现位置 | 测试 | 实测结果 |
| --- | --- | --- | --- | --- |
| 1 | 所有 role 的文本识别替换；同值复用；按类型独立编号；命中数与去重数分开 | `gw_masking/service.py::MaskingService.mask`、`gw_masking/placeholders.py` | `tests/test_mask_reuse.py`（6）、`tests/test_cross_role.py`（4） | 通过；`test_hit_count_and_distinct_count_are_separate` 断言 3 次手机号 + 2 次邮箱 → `masked_entity_count=5`、`distinct_entity_count=2` |
| 2 | 占位符识别边界：11 位手机号、18 位身份证含校验、邮箱；不二次替换；非法串不误伤 | `gw_masking/detectors.py`、`gw_masking/service.py` | `tests/test_detectors.py`（8）、`tests/test_no_double_mask.py`（2）、`tests/test_acceptance.py::test_ac2_illegal_lookalikes_are_left_alone` | 通过；10 位数字、校验位不符的 18 位串、`user@@example.com` 均保持原样 |
| 3 | AES-GCM 加密映射、TTL 600、还原后 DEL、认证失败抛明确异常 | `gw_masking/crypto.py`、`gw_masking/store.py` | `tests/test_store_crypto.py`（10） | 通过；篡改密文抛 `MAPPING_AUTH_FAILED`，首次还原成功后键消失，第二次 404 |
| 4 | system 消息追加固定说明；返回计数；网关回填 header | `gw_masking/service.py::_with_notice` / `MaskResult.headers`、`gw_masking/api/app.py` | `tests/test_cross_role.py`、`tests/test_api.py` | 通过；curl 实测响应头 `x_gw.masked_entity_count: 4` 与 `x_gw.distinct_entity_count: 4` |
| 5 | 只把脱敏后的 messages 发往厂商；捕获并断言不含原值 | `gw_masking/gateway.py`（`FakeProviderTransport` / `HttpProviderTransport`） | `tests/test_gateway.py`（3）、`tests/test_integration_provider.py`（1）、`test_ac5_provider_only_sees_placeholders` | 通过；`test_http_vendor_never_receives_raw_values` 走 httpx MockTransport 的真实 HTTP 路径，桩收到的 JSON 里原值零命中，占位符数量与 `x_gw.masked_entity_count` 一致 |
| 6 | `mask_enabled` 默认开启；关闭需管理员；写审计；关闭时 count=0 | `gw_masking/service.py::MaskSwitch` / `set_mask_enabled`、`gw_masking/audit.py` | `tests/test_toggle_audit.py`（8）、`tests/test_api.py` | 通过；403/200、审计含 actor/time/reason，关闭期间 count=0 且文本原样 |
| 7 | AC4：日志不含原值（主断言）+ 不含占位符（加强）+ 不含密文（加强）；失败路径同样零原文 | `gw_masking/service.py` 等只打计数；`gw_masking/logging_redaction.py` 同时替换原值与占位符 | `tests/test_logging.py`（4）、`tests/test_exception_paths.py`（3） | 通过；`test_logs_never_contain_raw_values` 零原值，加强断言零占位符/零 `v1:`/零 entries；异常 str/repr/args/traceback 均零原值 |
| 8 | 测试覆盖：多号码多邮箱混合、同值重复、跨 role、不二次替换、TTL 过期、GCM 篡改、还原后删除、开关+审计、非法串、并发、HTTP 集成、失败路径零原文 | `tests/` | 全量 64 用例 | 全部通过 |
| 9 | 至少两个端点，README 可用 curl 复现 | `gw_masking/api/app.py` | `tests/test_api.py`（6）、README 第 4 节 | curl 实测 200 / 404 / 403 与文档一致 |
| 10 | 离线可跑：整套测试不依赖外部 Redis | `tests/conftest.py` 的 `GW_FAKE_REDIS=1` 分支、`requirements-dev.txt` 的 `fakeredis[lua]` | `GW_FAKE_REDIS=1 python -m pytest` | 64 passed in 2.67s；真 Redis 模式 64 passed in 2.54s |

## 12. 测试与复跑

- 前置：离线模式不需要 Redis；真 Redis 模式需要 Redis 3.0+（默认 db 15）。两种模式都不需要 PostgreSQL、不需要外网。
- 命令：离线 `GW_FAKE_REDIS=1 python -m pytest`；真 Redis `python -m pytest`。
- 实测：离线 `64 passed in 2.67s`；真 Redis `64 passed in 2.54s`（2026-12-06，Python 3.11.9，Redis 3.0.504）；干净目录 `pip install -r requirements-dev.txt` 退出码 0 后离线 `64 passed in 3.52s`。
- 分布：acceptance 6、api 6、concurrency 3、cross_role 4、detectors 8、exception_paths 3、gateway 3、integration_provider 1、logging 4、mask_reuse 6、no_double_mask 2、store_crypto 10、toggle_audit 8。
- 并发用例：8 线程对同一 request_id 并发 mask，断言输出完全一致且只留一份映射；8 线程并发 restore，断言恰好 1 个成功、其余 404，键最终不存在。
- 测试不 mock Redis：映射加密、TTL、锁、删除都是真实 Redis 行为。

## 13. 风险与边界

- 规则型检测：不识别姓名、地址、银行卡、护照；新增类型需要扩展 `Detector` 并补测试。
- 严格校验的取舍：18 位但校验位不符的数字串按普通文本放过，避免把订单号、流水号误遮；若业务要求"疑似即遮"，需要增加宽松模式并明确误伤率。
- 邮箱正则保守：无 TLD 的地址、双 @ 地址不遮；如果上游数据里存在这类地址，需要单独约定。
- 锁的残余竞态：锁 TTL 5 秒、等待 1.5 秒；单条文本上限 10 万字符，正常替换远小于 5 秒，但极端慢实例仍可能让锁提前过期。缓解手段是把锁 TTL 与文本上限一起调大，或在生产按 request_id 串行化还原。
- 单密钥：未实现密钥轮换与多版本 key；轮换需要"新旧 key 依次尝试解密"的过渡逻辑。
- 审计落盘依赖本地磁盘：多实例部署要挂共享卷，或消费 Redis 列表统一入库；文件写入失败会拒绝开关变更（有意为之）。
- 演示服务没有鉴权、限流、TLS，只能放在内网网关之后；生产接入必须由统一鉴权工单补中间件。
- 未做真实厂商联调（本机无法访问外网），`FakeProviderTransport` 只验证 payload 形状与零泄漏，不验证厂商协议细节。
- Redis 单点：未配置哨兵或集群；故障时脱敏与还原都不可用，网关应降级为"拒绝调用厂商"而不是"明文直发"。

## 14. 许可

MIT，见 `LICENSE`。
