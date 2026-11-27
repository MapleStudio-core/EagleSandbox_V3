# EagleSandbox IOA / ATT&CK 规则

> 全部规则均为 EagleSandbox **独立编写**，基于 MITRE ATT&CK 公开行为分类与通用
> 恶意软件行为知识，**未复制任何第三方规则、正则或描述文本**（见 `COMPLIANCE.md`）。

IOA（Indicator of Attack，攻击指标）关注的是**行为/行为链**，而非静态特征。引擎支持
三类原语：单事件匹配、有序序列关联、滑动窗口阈值。

EagleSandbox 内置两套互补的规则集：

- **内置规则集**（`internal/ioa/rules/builtin.go`）：约 17 条高置信手工规则，覆盖勒索、
  注入、凭据窃取、C2 信标、持久化等核心行为链（含序列/阈值关联）。
- **ATT&CK 规则库**（`internal/attackdb`，由 `tools/gen_attack_rules.py` 生成）：一套
  **12541 条**原创规则，把公开 ATT&CK 行为的可观测信号（进程镜像名、命令行片段、
  API 名、注册表路径、文件片段、网络令牌、WMI 类、服务动作、行为细节）逐条映射到
  ATT&CK 技术与战术。规则数据以可审计 JSON 形式存放于 `internal/attackdb/data/`，
  通过 `//go:embed` 编译进二进制，避免在 Go 源码中堆积密集签名字符串触发 AV 启发式
  报毒。该库由脚本生成并提交，可随时扩展。

分析流水线会合并两套规则一起评估；报告按 ATT&CK 技术聚合覆盖度。

## 内置规则清单（builtin.go）

| ID | 名称 | ATT&CK | 严重度 | 检测原语 |
|----|------|--------|--------|----------|
| EAGLE-0001 | 编码的 PowerShell 命令行 | T1059.003 | high | 单事件（目标含 `powershell` 且 `-enc`） |
| EAGLE-0002 | 经典远端线程注入 | T1055.001 | critical | 序列：`VirtualAllocEx → WriteProcessMemory → CreateRemoteThread` |
| EAGLE-0003 | Run 键注册表持久化 | T1547.001 | high | 单事件（注册表 setvalue，目标含 `\Run`/`RunOnce`/`RunServices`） |
| EAGLE-0004 | 计划任务创建 | T1053.005 | high | 单事件（目标含 `schtasks` 且 `/create`） |
| EAGLE-0005 | Windows 服务创建 | T1543.003 | high | 单事件（service create） |
| EAGLE-0006 | 卷影副本删除 | T1490 | critical | 单事件（目标含 `vssadmin`+`delete`+`shadows`） |
| EAGLE-0007 | 批量文件写入 | T1486 | high | 阈值：15 秒内 ≥50 次 file write |
| EAGLE-0008 | LSASS 进程访问 | T1003.001 | critical | 单事件（process open，detail 含 `lsass`） |
| EAGLE-0009 | 通过 cmd 自删除 | T1027 | medium | 单事件（目标含 `cmd`+`/c`+`del`） |
| EAGLE-0010 | 疑似 C2 信标 | T1071 | medium | 阈值：30 秒内 ≥10 次 network request |
| EAGLE-0011 | WMI 方法执行 | T1047 | medium | 单事件（wmi exec） |
| EAGLE-0012 | 进程镂空（挂起+注入+恢复） | T1055.012 | critical | 序列：`create(suspended) → WriteProcessMemory → resume` |
| EAGLE-0013 | Mshta / 脚本宿主启动 | T1170 | medium | 单事件（目标含 `mshta`） |
| EAGLE-0014 | Rundll32 / Regsvr32 滥用 | T1218 | medium | 单事件（目标含 `rundll32`/`regsvr32`） |
| EAGLE-0015 | 沙箱/虚拟机指纹采集 | T1497.001 | low | 单事件（目标含 `csproduct`/`wmic`/`bios`） |
| EAGLE-0016 | 远程文件下载 | T1105 | medium | 单事件（network `URLDownloadToFileW`） |
| EAGLE-0017 | 注册表值修改 | T1112 | low | 单事件（registry setvalue） |

## ATT&CK 规则库（attackdb，12541 条）

`internal/attackdb`（由 `tools/gen_attack_rules.py` 生成）把公开 ATT&CK 行为的可观测信号
逐条展开为声明式规则。规则数据不再写入 Go 源码，而是以 JSON 形式存放于
`internal/attackdb/data/attack_rules.json`，由 `attackdb.go` 通过 `//go:embed` 在运行时惰性
解码（`sync.Once`）。`AttackRules()` 返回规则切片，`TechniqueNames` / `TechniqueName()`
提供技术 ID→名称映射。每条规则形如：

```json
{
  "id": "EAGLE-AT-00001",
  "name": "Data Obfuscation: Junk Data (command line: junk)",
  "tactic": "Command and Control",
  "technique": "T1001.001",
  "severity": "medium",
  "description": "Observed command line behavior 'junk' is associated with ...",
  "match": {
    "category": "process",
    "field": "target",
    "op": "contains",
    "value": "junk"
  }
}
```

信号类别（`kind`）与事件字段的对应关系：

| kind | 生成规则 | 匹配字段 |
|------|----------|----------|
| `proc` | 进程镜像名 | `cat=process` + `target` 包含镜像名 |
| `cmd` | 命令行片段 | `cat=process` + `target` 包含片段 |
| `api` | API 名称 | `api` 精确匹配（无 category） |
| `reg` | 注册表路径片段 | `cat=registry` + `target` 包含 |
| `file` | 文件路径片段 | `cat=file` + `target` 包含 |
| `net` | 网络令牌 | `cat=network` + `target` 包含 |
| `wmi` | WMI 类 | `cat=wmi` + `target` 包含 |
| `svc` | 服务动作 | `cat=service` + `target` 包含 |
| `detail` | 行为细节片段 | `cat=process` + `detail` 包含 |

覆盖战术：Initial Access、Execution、Persistence、Privilege Escalation、
Defense Evasion、Credential Access、Discovery、Lateral Movement、Collection、
Command and Control、Exfiltration、Impact、Reconnaissance、Resource Development。

### 低误报设计（信号置信度分级）

规则数量不等于每条都要高危。生成器维护一份 `low_confidence` 双用途信号表：
普通 HTTP 请求（`InternetOpenUrlW`/`WinHttpSendRequest`）、COM 调用
（`CoCreateInstance`）、通用注册表写入（`RegSetValueExW`）、子进程 `cmd.exe`、
`.exe` 文件等，良性程序与恶意程序同样会产生。这些信号的严重度**下调一级**
（critical→high→medium→low），只用于 ATT&CK 覆盖统计，绝不单独升级为 `high`/`critical`。

`high`/`critical` 判定只留给区分度高的专属信号：远程线程注入、LSASS 转储、
卷影副本删除、令牌窃取、驱动加载、编码 PowerShell 命令行、勒索软件扩展名等。
语义上明显错配的关联（例如把客户端 HTTP API 挂到「利用公网应用漏洞」、把
`cmd.exe` 挂到「破坏系统恢复」、把 `.exe` 挂到「签名伪造」）已从知识库移除。

实测校准：对 `eaglesandbox(1).zip` 样本（Adobe 更新程序，此前被第三方平台
报为「Patched 木马」），重分析结果的 `max_severity` 为 `medium`，且
`critical`/`high` 命中数为 **0**；而勒索软件场景仍正确判为 `critical`。

> 重新生成：`python3 tools/gen_attack_rules.py`（写入 `internal/attackdb/data/*.json`）
> 校验技术 ID：`python3 tools/gen_attack_rules.py --check`
> 统计规则数：`python3 tools/gen_attack_rules.py --count`

## 事件词表（代理→控制面约定）

IOA 规则依赖代理上报的字段。约定如下（详见 `internal/proto` 与 `agent/src/eagle_monitor.cpp`）：

- **进程**：`cat=process`，`api=CreateProcessW/WinExec/ShellExecuteW`，`action=create`，
  `target=命令行`，`detail=child_pid=...`
- **文件**：`cat=file`，`api=CreateFileW/WriteFile/ReadFile/DeleteFileW/MoveFileW`，
  `action=create/write/read/delete/move`，`target=路径`
- **注册表**：`cat=registry`，`api=RegSetValueExW/RegCreateKeyExW`，
  `action=setvalue/createkey`，`target=键路径`，`detail=值名`
- **网络**：`cat=network`，`api=InternetOpenUrlW/WinHttpSendRequest/URLDownloadToFileW/connect`，
  `action=request/connect/download`，`target=URL/IP:端口`
- **内存**：`cat=memory`，`api=VirtualAllocEx/WriteProcessMemory`，
  `action=alloc/writemem`，`target=target_pid=...`
- **线程**：`cat=thread`，`api=CreateRemoteThread/CreateRemoteThreadEx/ResumeThread`，
  `action=createremotethread/resume`
- **模块**：`cat=module`，`api=LoadLibraryW`，`action=load`
- **同步**：`cat=sync`，`api=CreateMutexW`，`action=create`，`target=互斥体名`

## 自定义/扩展

`Rule` 为纯数据结构，可直接从 JSON 加载，无需改代码即可新增规则。字段说明：

```json
{
  "id": "EAGLE-XXXX",
  "name": "规则名",
  "tactic": "战术",
  "technique": "TXXXX",
  "severity": "low|medium|high|critical",
  "description": "说明",
  "match": {
    "category": "process",
    "field": "target",
    "op": "contains",
    "values": ["a", "b"],
    "mode": "all"
  },
  "sequence": { "steps": [ ... ], "window_ms": 5000 },
  "threshold": { "count": 10, "within_ms": 30000 }
}
```

- `op`：`equals|contains|prefix|suffix|regex`，默认 `contains`。
- `values` + `mode`：`any`（或）/ `all`（与），支持多值组合。
- `sequence`：在 `match` 命中作为第一步后，要求 `steps` 在同进程、窗口内按序命中。
- `threshold`：`match` 在滑动窗口内命中 ≥ `count` 次即触发。
