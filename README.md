# 骑手招聘 Agent 化信息收集平台 · 任务 5/5：数据安全与合规模块

严格遵循「共用接口契约 v1」交付的可运行源码仓库：涵盖字段级 AES-256-GCM 个人信息保险箱（支持可替换 KMS 与密钥轮换）、中文/外文 PII 脱敏 Python SDK（240 条合成样本实测）、5 角色 RBAC + 城市/站点数据范围隔离、SHA-256 哈希链防篡改审计日志与异常告警、保留期自动清理/撤回同意即删/未成年人 24h 清理、PIPL 权利请求接口、OpenAPI 3.1 契约、依赖/OWASP 安全自测报告及 Docker Compose 一键部署。

## 一键启动（Docker Compose — PostgreSQL 16 + Valkey 7.2）

```bash
cp .env.example .env
docker compose up -d --build
# 验证健康检查与 OpenAPI 文档
curl http://127.0.0.1:8000/health
# 浏览交互式 OpenAPI 文档：http://127.0.0.1:8000/docs
# 运行对真实 PostgreSQL 16 + Valkey 7.2 的端到端集成冒烟测试
python scripts/smoke_e2e_docker.py
```

## 一条命令本地运行测试与安全检查（Python 3.12）

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 1. 全量单元测试与覆盖率（AC1–AC8，12/12 全绿，行覆盖 88%）
pytest -v --cov=app --cov=rider_pii_redactor

# 2. 240 条合成样本 PII 脱敏评测（AC2：手机/身份证 100%，姓名/地址 100%，误报率 0%）
python scripts/eval_redactor.py

# 3. 开源许可证合规检查（严格 MIT/Apache-2.0/BSD/PSF，零 GPL/AGPL/LGPL）
python scripts/check_licenses.py

# 4. SAST 与依赖漏洞扫描（AC7：0 中高危、0 已知 CVE）
bandit -r app rider_pii_redactor -ll
pip-audit --local --skip-editable
```

## 验收标准（AC0–AC8）逐项映射与证据

| AC | 验收项 | 实现路径 | 实测验证与证据 |
| :--- | :--- | :--- | :--- |
| **AC0** | 可运行源码仓库 + 启动说明 | 本仓库、`Dockerfile`、`docker-compose.yml`、`.github/workflows/ci.yml` | 干净 Linux 环境 GitHub Actions 实跑 `docker compose up` + `smoke_e2e_docker.py` |
| **AC1** | `tokenize/detokenize`、库表零明文、密钥轮换后旧数据可解密 | `app/security/kms.py`、`app/security/vault.py`、`POST /api/v1/vault/*` | `tests/test_ac1_vault_and_kms.py`（SQLite/PG 直查 `vault_records` 零明文，`v1→v2→v3` 轮换旧密文可解，掩码 `138****8000` / `王**`） |
| **AC2** | ≥200 合成样本脱敏 SDK，手机/身份证 100%、姓名/地址 ≥95%、写明误报率 | `rider_pii_redactor/redactor.py`、`datasets/pii_benchmark_240.json`、`scripts/eval_redactor.py` | `artifacts/redactor-benchmark-report.md`（240 样本含 40 负样本：5 类实体召回率 **100%**、Precision **100%**、负样本误报率 **0.0%**、无损回填 0 失败） |
| **AC3** | `detokenize` 无权限或未写理由被拒，且均写审计 | `app/api/routes.py`、`app/security/rbac.py` | `tests/test_ac3_ac6_rbac_and_scope.py`（空白理由 422、审计员 403、未审批专员 403，3 类拒绝全写入 `audit_logs`） |
| **AC4** | 篡改审计日志任意一行后，校验脚本精准指出篡改位置 | `app/security/audit.py`、`scripts/verify_audit_chain.py`、`GET /api/v1/audit/verify` | `tests/test_ac4_audit_chain_and_alerts.py`（直接 SQL 改 `seq=3` 后 API 与 CLI 均返回 `valid=false` 并精准指出 `seq=3` 与 `event_id`；同步验证 `BULK_VIEW_ANOMALY` 告警） |
| **AC5** | 时间快进到期清理并留删除记录；撤回同意即删；未成年人 24h 清理 | `app/services/retention.py`、`POST /api/v1/retention/run`、`POST /api/v1/rights/withdraw-consent` | `tests/test_ac5_retention_and_rights.py`（+25h 清未成年人、+31d 清对话、+91d 匿名未录用候选人并擦除保险箱；撤回同意即刻清除并写 `deletion_records`） |
| **AC6** | 越权访问其他城市/站点被拒，每个角色均有用例 | `app/security/rbac.py` | `tests/test_ac3_ac6_rbac_and_scope.py`（覆盖 `recruiter` / `station_manager` / `ops` / `auditor` / `admin` 全部 5 角色） |
| **AC7** | 依赖扫描 + OWASP 自测报告，无未处理高危 | `docs/security-self-assessment.md`、`artifacts/pip-audit-report.json`、`artifacts/bandit-report.json` | `pip-audit` **0 漏洞**、`bandit -ll` **0 中高危**、OWASP Top 10 与渗透自测 5 项发现全闭环 |
| **AC8** | OpenAPI 契约测试 + 单测一条命令全绿 + 验证记录 | `docs/openapi.json`、`tests/test_ac7_ac8_contract_and_security.py`、`artifacts/verification-record.md` | `pytest -v` 11/11 全绿、契约前缀 `/api/v1` 与 `{code, message}` 错误体全通过 |

## 供任务 1、3 直接调用的 SDK 与 FastAPI 依赖

```python
# 1) 任务 1（进大模型前脱敏）与任务 3（受控回填）直接导入 Python SDK：
from rider_pii_redactor import PIIRedactor

redactor = PIIRedactor()
res = redactor.redact("我叫欧阳建国，手机 138-0013-8000")
# res.redacted_text -> "我叫〔姓名_1〕，手机 〔手机号_1〕"
# res.mapping       -> {"〔姓名_1〕": "欧阳建国", "〔手机号_1〕": "138-0013-8000"}
original = redactor.restore(res.redacted_text, res.mapping)

# 2) 任务 3 FastAPI 路由直接复用 RBAC 与城市/站点数据范围依赖：
from app.security.rbac import Role, require_roles, enforce_scope_or_403
```

## 技术栈与开源许可证声明

- Python 3.12 + FastAPI + SQLAlchemy 2 + Alembic + `pg8000`（BSD-3-Clause）+ `cryptography`（Apache-2.0/BSD）+ `PyJWT`（MIT）+ `redis`（MIT）+ PostgreSQL 16（`pgvector/pgvector:pg16`）+ Valkey 7.2。
- 全部 37 个运行时依赖（经 `scripts/check_licenses.py` 按真实依赖图 + 生产 Docker 容器 `--all-installed` 双重核验，支持 SPDX `AND/OR` 严格求值，零 `certifi`/MPL-2.0、零 `UNKNOWN`、**零 GPL / AGPL / LGPL**），完整清单见 `artifacts/runtime-licenses.md`。
- 全部数据为 100% 合成虚构数据，零真实个人信息，零向境外大模型发送 PII。
