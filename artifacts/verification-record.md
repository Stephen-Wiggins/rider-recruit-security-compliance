# 任务 5/5（#1804）实测验证记录

## 1. 一条命令全量单元测试与覆盖率（AC1–AC8）

```bash
$ .venv/bin/pytest -v --cov=app --cov=rider_pii_redactor
```

Exit code: `0`

```text
platform darwin -- Python 3.12.13, pytest-9.2.0, pluggy-1.7.0
collected 11 items

tests/test_ac1_vault_and_kms.py .                                        [  9%]
tests/test_ac2_redactor.py ...                                           [ 36%]
tests/test_ac3_ac6_rbac_and_scope.py ..                                  [ 54%]
tests/test_ac4_audit_chain_and_alerts.py .                               [ 63%]
tests/test_ac5_retention_and_rights.py ..                                [ 81%]
tests/test_ac7_ac8_contract_and_security.py ..                           [100%]

Name                             Stmts   Miss  Cover
----------------------------------------------------
app/api/routes.py                  230     36    84%
app/config.py                       34      0   100%
app/db/models.py                   130      0   100%
app/db/session.py                   41      5    88%
app/main.py                         30      4    87%
app/schemas.py                     117      0   100%
app/security/audit.py              108     23    79%
app/security/kms.py                105     34    68%
app/security/rbac.py               119     18    85%
app/security/vault.py              116     17    85%
app/services/retention.py          102     12    88%
app/services/webhook.py             18      1    94%
rider_pii_redactor/redactor.py     181     14    92%
----------------------------------------------------
TOTAL                             1333    164    88%
11 passed in 1.10s
```

## 2. 240 条合成样本 PII 脱敏评测（AC2）

```bash
$ .venv/bin/python scripts/eval_redactor.py
```

Exit code: `0` — 详见 `artifacts/redactor-benchmark-report.md`：
- 手机号：Recall `100.0%`（200/200），Precision `100.0%`
- 身份证号：Recall `100.0%`（100/100），Precision `100.0%`
- 银行卡号：Recall `100.0%`（50/50），Precision `100.0%`
- 姓名（含中文复姓与外文名/译名）：Recall `100.0%`（200/200），Precision `100.0%`
- 详细地址：Recall `100.0%`（150/150），Precision `100.0%`
- 40 条零 PII 负样本误报率（Hard-Negative FPR）：`0.0%`（0/40）；受控回填失败：`0`

## 3. 依赖漏洞扫描、SAST 与许可证合规（AC7）

```bash
$ .venv/bin/pip-audit --local --skip-editable
No known vulnerabilities found

$ .venv/bin/bandit -r app rider_pii_redactor -ll
Test results: No issues identified. (Total lines: 2574, Medium: 0, High: 0)

$ .venv/bin/python scripts/check_licenses.py
LICENSE CHECK PASSED (38 runtime packages, zero UNKNOWN, zero GPL/AGPL/LGPL; inventory -> artifacts/runtime-licenses.md).
```

## 4. Docker Compose 真实 PostgreSQL 16 + Valkey 7.2 端到端冒烟测试

由 `.github/workflows/ci.yml` 的 `docker-compose-e2e` 作业在干净 Ubuntu Linux 环境自动执行 `docker compose up -d --build` 与 `python scripts/smoke_e2e_docker.py`，公开 CI 运行记录随仓库可查验。
