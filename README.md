# 智研盾 · Agent 工具授权与调用审计

一个 Agent 向本地业务库写入一条记录。系统能找到执行前的授权记录，却没收到工具返回。此时再写一次，会不会产生重复数据？

下面的例子让两个独立进程分别在 SQLite 提交前、提交后中断。两次都缺少结束记录。父进程先检查审计链，再用新的只读连接查询业务表。

## 复现两种结果

在仓库根目录使用 Python 3.12 运行。示例仅依赖标准库，使用临时目录和合成数据。两个子进程按预定位置退出，父进程核对结果后清理临时目录。

```bash
python -I -B examples/receipt_check.py
```

| 中断位置 | 未闭合调用 | 独立查库的记录数 | 可直接自动重试 |
| --- | ---: | ---: | --- |
| 事务提交前 | 1 | 0 | 否 |
| 事务提交后、记录返回前 | 1 | 1 | 否 |

两条审计记录呈现相同的缺口，业务结果却不同。线上恢复需要结合业务唯一键、查询接口或人工核对。示例中的 SQLite 查库只证明当前本地事务的状态。

## 从调用到恢复

| 要解决的问题 | 实现与检查 |
| --- | --- |
| 哪个主体可以调用哪个工具 | [权限和审批](app/security/operations.py)保存身份、工具范围及审批状态。新建的控制数据库没有预置身份，调用方要显式配置主体并把控制模块传给网关。 |
| 审核通过后，执行参数会不会变化 | [调用网关](app/security/gateway.py)和[执行前校验](app/security/guard.py)绑定工具、参数和任务上下文。一次性凭据在当前进程内校验并消费。见[授权测试](tests/test_authorization.py)。 |
| 写审计记录失败怎么办 | [审计写入](app/security/audit_journal.py)与[异常测试](tests/test_security_unresolved_calls.py)覆盖写入失败、追加恢复、并发和记录不完整。 |
| 保护措施有没有改变正常业务 | [本地工作区对照](tests/test_security_business_preservation.py)比较直接调用和经网关调用后的返回值、实际数据和操作次数。 |
| 如何定位仍需核对的调用 | [只读检查器](scripts/security/inspect_unresolved_calls.py)检查已停止写入的审计文件，报告可验证前缀与未闭合调用。它不会重发请求或更改原文件。 |

## 运行测试

```bash
python -m pip install pytest==8.4.2
python -B -m pytest -q -p no:cacheprovider tests
```

如需检查自己已停止写入的审计副本，在本机执行以下命令。请将路径替换为实际文件，保留原始记录供独立核对。

```bash
python -I -B scripts/security/inspect_unresolved_calls.py --input /path/to/stopped-audit.jsonl
```

## 接入边界

- 这是可以单独运行的 Python 核心模块。示例没有接入真实模型、账号系统、外部服务或生产数据。统计检测器默认关闭，仓库不含模型权重或外部评测材料。
- 持久审计需要显式配置 `audit_path`。使用身份审批还需要 `SecurityControlPlane` 和可信的身份来源。直接绕开网关调用业务函数时，上述检查不会生效。
- 进程内的一次性授权不提供跨节点幂等。日志一致性检查不能证明外部事务已经提交，也不能替代受保护的独立审计存储。

[许可范围](LICENSE)
