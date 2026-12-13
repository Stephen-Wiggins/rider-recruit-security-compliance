# 安全自测报告：依赖扫描、OWASP Top 10 自测与渗透自测记录（AC7）

> 适用范围：骑手招聘 Agent 化信息收集平台 · 任务 5/5（数据安全与合规模块）
> 明确不含：等保测评与第三方渗透测试（按需求由发单方另行安排）。

## 1. 依赖漏洞扫描与开源许可合规

| 检查项 | 执行命令 | 结果 | 原始报告路径 |
| :--- | :--- | :--- | :--- |
| 依赖 CVE 扫描 | `pip-audit --local --skip-editable` | **0 个已知漏洞（0 High / 0 Critical）**（已将初扫检出的 `cryptography` 升级至 `>=46.0.7`、`starlette` 升级至 `>=1.1.0`、`pytest` 升级至 `>=9.0.3`） | `artifacts/pip-audit-report.json` |
| Python SAST 静态安全审计 | `bandit -r app rider_pii_redactor -ll` | **0 Medium / 0 High**（覆盖 2,576 行代码；`HashiCorpVaultKMSProvider` 强制校验 `http://`/`https://` 协议防 `file://` 滥用） | `artifacts/bandit-report.json` |
| 开源许可证合规扫描 | `python scripts/check_licenses.py`（及 Docker 容器内 `--all-installed`） | **37/37 运行时依赖图 + 生产镜像全量核验合规**（SPDX `AND/OR` 严格求值、禁止 UNKNOWN、移除 `httpx`/`certifi` MPL-2.0，仅 MIT / MIT-0 / Apache-2.0 / BSD / PSF-2.0，**零 GPL / AGPL / LGPL / MPL**） | `artifacts/runtime-licenses.md` |

## 2. OWASP Top 10 (2021) 逐项自测清单

| 编号 | 风险类别 | 防护实现 | 自测验证与结果 |
| :--- | :--- | :--- | :--- |
| **A01** | 失效的访问控制 (Broken Access Control) | 5 角色 RBAC（`recruiter/station_manager/ops/admin/auditor`）+ 城市/站点范围强制校验 + 完整 PII 查看/导出需审批单 | `test_ac3_ac6_rbac_and_scope.py` 全角色跨城/跨站越权均返回 `403 FORBIDDEN_SCOPE` 并写入审计日志 — **PASS** |
| **A02** | 加密机制失效 (Cryptographic Failures) | 字段级 `AES-256-GCM`（96-bit 随机 nonce + `token\|type\|key_version` AAD 绑定，防跨行替换）+ 密钥与数据库物理分离（`KMSProvider` 独立密钥文件 `0600` 权限 / HashiCorp Vault 适配）+ 多版本轮换 | `test_ac1_vault_and_kms.py` 直查 SQL 表断言零明文；轮换 `v1→v2→v3` 后历史密文仍可解密 — **PASS** |
| **A03** | 注入攻击 (Injection) | SQLAlchemy 2 参数化 ORM + Pydantic v2 严格 Schema 校验；无字符串拼接 SQL、无 `eval`/`exec`/`shell=True` | `bandit` 0 中高危 + 异常输入返回标准 `{code, message}` 422 — **PASS** |
| **A04** | 不安全设计 (Insecure Design) | 送入大模型的文本强制先经 `PIIRedactor` 脱敏（`/api/v1/llm/safe-chat`）；未成年人自动识别 24h 清理；撤回同意即时加密擦除 | `test_ac2_redactor.py`、`test_ac5_retention_and_rights.py` — **PASS** |
| **A05** | 安全配置错误 (Security Misconfiguration) | 敏感密钥全部经环境变量注入；Docker 镜像使用非 root `appuser` 运行；统一异常处理避免泄漏堆栈 | `Dockerfile`、`app/main.py`、`.env.example` 审阅 — **PASS** |
| **A06** | 自带漏洞和过时的组件 | 锁定已修复全部 CVE 的最低版本并纳入 CI 门禁 `pip-audit` | `pip-audit` 0 漏洞 — **PASS** |
| **A07** | 身份识别和身份验证失效 | 员工端 Bearer JWT（`type=staff`）与求职者端 `X-Session-Token`（`type=candidate_session`）使用独立密钥与签发类型隔离，严禁混用 | 无令牌/畸形令牌/类型错用返回 `401` — **PASS** |
| **A08** | 软件和数据完整性故障 | 审计日志只追加 + SHA-256 哈希链（`seq` 连续性 + `prev_hash` + 规范 JSON `record_hash`）；Webhook 强制 HMAC-SHA256 常量时间比对 | `test_ac4_audit_chain_and_alerts.py`、`test_webhook_hmac_sha256_contract_v1` — **PASS** |
| **A09** | 安全日志和监控故障 | 查看/修改/导出/删除/配置变更及所有 `detokenize` 拒绝行为全量入链（保留 ≥185 天）；滑动窗口自动触发 `BULK_VIEW_ANOMALY` / `BULK_EXPORT_ANOMALY` 告警 | `test_ac3`、`test_ac4` 断言拒绝写审计且高频查看触发告警 — **PASS** |
| **A10** | 服务端请求伪造 (SSRF) | 脱敏与保险箱核心路径完全离线零外联；HashiCorp Vault / LLM 地址仅通过管理员环境变量配置，不接受请求体注入 URL | 代码静态审查确认无用户可控出站 URL — **PASS** |

## 3. 渗透自测发现与修复闭环

| 编号 | 自测攻击场景 | 初次测试发现 | 修复措施 | 复测状态 |
| :--- | :--- | :--- | :--- | :--- |
| PT-01 | 传递空白字符串 `"   "` 绕过 `detokenize` 理由必填 | 若仅判非 `None` 会放行纯空白理由 | 在 `routes.py` 强制 `(req.reason or "").strip()` 判空，返回 `422 REASON_REQUIRED` 并写入 `outcome=denied` 审计 | **已关闭** |
| PT-02 | 求职者用自己的 `X-Session-Token` 发起他人 `candidate_id` 的撤回同意/删除请求（IDOR） | 需防横向越权删除他人档案 | 在 `/consents`、`/rights/withdraw-consent`、`/rights/requests` 强制校验 `candidate.candidate_id == req.candidate_id`，不匹配返回 `403 FORBIDDEN_CANDIDATE` | **已关闭** |
| PT-03 | 直接篡改数据库 `audit_logs` 中间行 `reason` 字段企图掩盖违规查询 | 若仅检查末尾哈希无法定位具体行 | `verify_audit_chain` 逐行重算规范载荷 SHA-256 并校验 `seq` 连续性与 `prev_hash`，精确定位被篡改行号与 `event_id` | **已关闭** |
| PT-04 | 依赖组件已知 CVE（初版 `cryptography 45.0.7` / `starlette 0.48.0` / `pytest 8.4.2` 存在 27 条已知漏洞） | 首次运行 `pip-audit` 检出 27 条 CVE | 升级依赖下限至 `cryptography>=46.0.7`、`starlette>=1.1.0`、`pytest>=9.0.3` 并锁定于 `pyproject.toml`/`requirements.txt` | **已关闭（复扫 0 CVE）** |
| PT-05 | 试图在脱敏文本中混入带空格/连字符/+86/全角手机号及外文译名绕过脱敏进入 LLM | 初版对带前缀中文译名（如 `我叫亚历山大·陈`）与带动词前缀地址提取偏移 | 修复前缀剥离与全角归一化逻辑，240 条合成样本复测 5 类 PII 召回率 100%、负样本误报率 0.0% | **已关闭** |

> 结论：**当前 0 个未处理的高危/中危安全项**。
