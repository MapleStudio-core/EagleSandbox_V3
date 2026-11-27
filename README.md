# EagleSandbox

**EagleSandbox 是一个完全原创、独立实现的恶意代码行为分析沙箱**，由 Go 语言编写的
控制面（单二进制、零外部依赖）与自研 C++17 编写的 Windows 监控代理（DLL）组成。
项目以 GPL-3.0 发布，全部源码、规则数据与构建过程公开可审计。

与 Cuckoo / CAPEv2 等既有沙箱**无任何相同代码**（查重方法论见
[COMPLIANCE.md](COMPLIANCE.md) 第 5 节）。

## 目录

- [1. 核心能力](#1-核心能力)
- [2. 架构总览](#2-架构总览)
- [3. 目录结构](#3-目录结构)
- [4. 构建](#4-构建)
- [5. 快速上手](#5-快速上手)
- [6. 检测体系](#6-检测体系)
  - [6.1 ATT&CK IOA 规则库（12,541 条）](#61-attack-ioa-规则库12541-条)
  - [6.2 反反沙箱引擎（64 条规则 + 关联评分）](#62-反反沙箱引擎64-条规则--关联评分)
  - [6.3 防逃逸与遏制（21 个逃逸向量 + 出网审计）](#63-防逃逸与遏制21-个逃逸向量--出网审计)
  - [6.4 代理防篡改（10 类攻击面 + C++ 完整性守护）](#64-代理防篡改10-类攻击面--c-完整性守护)
  - [6.5 综合裁决与报告](#65-综合裁决与报告)
- [7. 环境画像与隐身](#7-环境画像与隐身)
- [8. 控制面 API](#8-控制面-api)
- [9. 命令行工具](#9-命令行工具)
- [10. 性能设计](#10-性能设计)
- [11. 杀毒软件误报说明](#11-杀毒软件误报说明)
- [12. 测试与质量](#12-测试与质量)
- [13. 合规与许可](#13-合规与许可)

## 1. 核心能力

| 能力 | 说明 |
|---|---|
| 行为监控 | guest 内注入 C++ 监控代理，IAT Hook 采集进程/文件/注册表/网络/内存/线程/WMI/服务/反分析等 API 级行为，批量 JSON 上报 |
| 行为检测（IOA） | **12,541 条**声明式规则覆盖 **622 个** ATT&CK 技术/子技术，单遍流式匹配 + 行为链序列匹配 |
| 反反沙箱 | **64 条**环境探测检测规则（虚拟化指纹/调试器/时间拖延/用户活动/反分析工具/主机指纹/固件表/CPUID/外设缺失等），外加跨类别**关联评分**与**探测爆发检测** |
| 防逃逸 | **21 个**逃逸前兆向量检测（容器/WSL 边界、VM 传输通道、元数据端点、网络路径探测、外设直通），出网审计、遏制健康度评分、控制面唯一回传、元数据端点黑洞 |
| 代理防篡改 | **10 类**针对监控代理自身的攻击检测（终止/卸载/改写 Hook/停服务/时钟篡改/事件流断档），guest 内 C++ 完整性守护线程（序言 CRC 自检 + 序号看门狗 + 篡改熔断） |
| 综合裁决 | 四轴加权评分（IOA/反沙箱/篡改/IOC）→ 0-100 分 + 五档结论 + 置信度 + 家族线索（勒索/窃密/注入器/下载器） |
| 指标提取 | IPv4/域名/URL/互斥体/注册表键/文件路径/哈希，全去重 |
| 报告输出 | 结构化 JSON + **自包含单文件 HTML**（内联 CSS、零外部资源、零 JS，可随案归档） |
| 环境画像 | 确定性伪随机生成真实办公机画像（主机名/MAC OUI/分辨率/软件清单/域 joined 等），代理端伪装对应 API 返回值 |

## 2. 架构总览

```
                 ┌────────────────────────────────────────────┐
                 │            eagle-server（控制面）           │
  eagle-cli ───► │  orchestrator：任务队列 / 并发分析 / 落盘      │
  submit/result  │  envprofile：/profile 画像签发               │
                 │  containment：/ingest 出网校验（控制面唯一）   │
                 └──────┬───────────────────────▲──────────────┘
                        │ TaskSubmission         │ AgentReport(JSON)
                        │ +EnvProfile            │
                 ┌──────▼──────────────────────┴──────────────┐
                 │        guest VM：eagle_agent.dll            │
                 │  IAT Hook（进程/文件/注册表/网络/内存/WMI）  │
                 │  spoof（环境伪装）  contain（出网遏制）       │
                 │  guard（序言 CRC 自检 + 序号看门狗 + 熔断）   │
                 │  attack（ATT&CK 现场映射） transport（上报）  │
                 └─────────────────────────────────────────────┘

  分析流水线（orchestrator → analysis.Analyze，一次事件流扫描产出全部维度）：
    ioa(12,541) ─ evasion(64)+correlate ─ containment.escape(21) ─ antitamper(10)
    ─ ioc ─ timeline(进程树) ─ scoring(裁决) ─ report(JSON/HTML)
```

- **控制面**（Go，仅标准库）：`internal/` 下 15 个包，编译为单个静态二进制。
- **代理端**（C++17）：`agent/`，CMake 构建，MinGW 可从 Linux 交叉编译。
- **数据面**：规则数据为明文 JSON，经 `go:embed` 编译期内嵌（见第 11 节）。

## 3. 目录结构

```
EagleSandbox/
├── cmd/
│   ├── eagle-server/        # 控制面 HTTP 服务
│   └── eagle-cli/           # 提交/查询/离线分析/HTML 导出
├── internal/
│   ├── proto/               # 事件模型与通信协议（唯一数据契约）
│   ├── ioa/                 # IOA 引擎（规则匹配/序列/阈值）
│   │   └── rules/           # 内置行为链规则
│   ├── attackdb/            # ATT&CK 规则库加载器（go:embed）
│   │   └── data/            # 12,541 条规则（明文 JSON，可审计）
│   ├── evasion/             # 反反沙箱引擎：64 规则 + correlate 关联评分/爆发检测
│   ├── containment/         # 防逃逸：遏制策略/21 逃逸向量/出网审计/健康度
│   ├── antitamper/          # 代理防篡改检测（10 类攻击面）
│   ├── scoring/             # 四轴加权裁决 + 家族线索
│   ├── timeline/            # 进程树重建 + 每进程行为摘要
│   ├── report/              # 自包含 HTML / JSON 报告渲染
│   ├── fuzz/                # 时间模糊策略 + 画像一致性自检
│   ├── envprofile/          # 环境画像生成（确定性 PRNG）
│   ├── analysis/            # 分析流水线编排
│   ├── orchestrator/        # 任务队列与并发调度
│   ├── storage/             # 本地落盘存储
│   └── ioc/                 # 指标提取
├── agent/                   # guest 端 C++17 监控代理
│   ├── include/ src/        # hook/monitor/spoof/contain/guard/attack/transport
│   └── CMakeLists.txt
├── tools/
│   ├── attackdb_catalog/    # 规则目录（techniques.json + signals.json，明文）
│   ├── gen_attack_rules.py  # 纯数据管道生成器（无行为词汇，见第 11 节）
│   ├── reanalyze.py         # 旧报告 → 事件流 → 离线再分析
│   └── samples/             # 示例数据
├── docs/                    # ARCHITECTURE / EVASION / CONTAINMENT / IOA_RULES
├── COMPLIANCE.md            # 许可、原创性、查重方法论、误报处置
└── Makefile
```

## 4. 构建

```bash
# 控制面 + CLI（Go ≥1.21，无第三方依赖）
make build            # 产物：bin/eagle-server、bin/eagle-cli

# 代理端（Windows 本机）
cd agent && cmake -B build && cmake --build build --config Release

# 代理端（Linux 交叉编译，MinGW-w64）
make agent-cross      # 产物：agent/build-mingw/libeagle_agent.dll

# 校验/再生成规则库数据
make gen              # --check 校验目录一致性，--count 输出规则总数

# 全量测试
make test
```

## 5. 快速上手

```bash
# 1) 启动控制面（仅监听本地回环，数据只落盘）
EAGLE_LISTEN=127.0.0.1:8099 EAGLE_DATA=/var/lib/eagle ./bin/eagle-server

# 2) 提交样本
./bin/eagle-cli submit --server http://127.0.0.1:8099 \
    --file /path/to/sample.exe --timeout 180 --tags win

# 3) 查询结果（文本摘要）
./bin/eagle-cli result --server http://127.0.0.1:8099 --task <ID>

# 4) 导出自包含 HTML 报告
./bin/eagle-cli report --server http://127.0.0.1:8099 --task <ID> --out report.html
#    或直接访问 http://127.0.0.1:8099/api/v1/reports/<ID>/html

# 无样本演示（内置三条合成行为流）
./bin/eagle-cli simulate --server http://127.0.0.1:8099 --scenario ransomware
./bin/eagle-cli simulate --server http://127.0.0.1:8099 --scenario evasion
./bin/eagle-cli simulate --server http://127.0.0.1:8099 --scenario escape

# 离线分析（不依赖服务）：guest 上报的 AgentReport JSON
./bin/eagle-cli analyze --report events.json
```

## 6. 检测体系

### 6.1 ATT&CK IOA 规则库（12,541 条）

- 规则目录以明文 JSON 维护：`tools/attackdb_catalog/techniques.json`（622 个技术的
  战术/名称/基线严重度）+ `signals.json`（API/注册表/文件/网络/服务/进程/WMI/命令行/
  细节九类信号 → 技术映射）。
- `tools/gen_attack_rules.py` 将目录展开为 `internal/attackdb/data/attack_rules.json`
  （12,541 条，ID 形如 `EAGLE-AT-00001`），`go:embed` 内嵌，`sync.Once` 惰性解码。
- 低置信度信号（通用 API/常见路径）在生成期自动降一级严重度，控制误报面。
- 引擎为单遍流式匹配：规则按类别/API 预分桶，正则构建期预编译缓存，序列规则
  （行为链）与阈值规则（窗口计数）在同一遍内完成。
- 详见 [docs/IOA_RULES.md](docs/IOA_RULES.md)。

### 6.2 反反沙箱引擎（64 条规则 + 关联评分）

目标：**检测样本对分析环境本身的探测**，让“反沙箱”行为本身成为高价值检测信号。
规则 ID `EAGLE-EV-001..064`，覆盖：

| 分组 | 探测面 |
|---|---|
| 虚拟化指纹 | 注册表厂商键、设备驱动、WMI 类、MAC OUI、CPUID hypervisor 厂商串（VMK8SHVX/XenVMMX/KVMKVMKVM/Hyper-V/TCG…）、VMware backdoor 端口 0x5658、VBox VMMDev magic、SGDT/SIDT/SLDT、固件表 RSMB/ACPI |
| 调试器 | IsDebuggerPresent、CheckRemoteDebuggerPresent、NtQueryInformationProcess 调试类信息、硬件断点、INT 2C/JIT、PEB NtGlobalFlag/堆标志、ThreadHideFromDebugger |
| 时间拖延 | 长 Sleep、NtDelayExecution、双时钟对比（QPC vs GetSystemTime）、tick 与开机时间矛盾 |
| 用户活动 | GetLastInputInfo、鼠标存在性、前台窗口、原始输入轮询 |
| 反分析工具 | wireshark/regshot/procmon/x64dbg 等进程与窗口枚举 |
| 主机指纹 | Anubis 式异常探测、低分辨率、容量/内存/电池/音频/打印机/USB 异常、进程数过少、prefetch 为空、激活宽限期、时区语言矛盾、MAC locally-administered 位、虚拟化管道/互斥体、guest agent 命令行 |
| 谱系异常 | 由 office 父进程直接派生 powershell/脚本宿主等可疑父子链 |

关联层（`internal/evasion/correlate.go`）：

- `Score()`：严重度加权 × 类别多样性 × 重复度的**累计反沙箱指数**（0-100，
  clean/suspect/likely/evasive 四档）；
- `DetectBursts()`：短窗口内跨 ≥3 类别的探测**爆发**（单条探测可能是噪声，
  密集组合就是指纹采集）；
- `PostureGaps()`：审计当前环境画像尚未覆盖的探测面。

详见 [docs/EVASION.md](docs/EVASION.md)。

### 6.3 防逃逸与遏制（21 个逃逸向量 + 出网审计）

`internal/containment` + `agent/src/eagle_contain.cpp`，控制面与 guest 双层执行：

- **硬遏制**：`/ingest` 校验上报来源；控制面是唯一回传目的地；代理端仅接受
  本地/RFC1918 控制面地址，公网目标一律拒绝并记录；元数据端点黑洞
  （169.254.169.254、100.100.100.100、metadata.google.internal、fd00:ec2::254 等 7 项）。
- **逃逸前兆检测**（`DetectEscapeVectors`，21 向量）：
  - 容器/WSL 边界：`.dockerenv`、`/proc/self/cgroup`、`nsenter`、`wsl.exe`、`kubectl`、`virsh`；
  - VM 传输通道：`\\.\vmci`、`\\.\hgfs`、VBoxSF/vboxguest、9p/virtiofs、vsock、COM 口
    DeviceIoControl、VMware backdoor、`qemu-ga`、共享剪贴板工具；
  - 网络路径：ARP/TTL 探测、桥接网关扫描、元数据端点访问；
  - 外设直通：USB/蓝牙枚举探测。
- **出网审计**（`AuditEgress`）：目的地四分类（allowed/private/public/metadata）+
  leak-attempt/contained/no-egress 结论。
- **遏制健康度**（`Integrity`）：事件流断档与代理存活综合评分 0-100。

详见 [docs/CONTAINMENT.md](docs/CONTAINMENT.md)。

### 6.4 代理防篡改（10 类攻击面 + C++ 完整性守护）

样本让监控“失明”是逃逸的第一步。EagleSandbox 双向防御：

- **控制面**（`internal/antitamper`，`EAGLE-AT-001..010`）：从事件流中检测对代理的
  OpenProcess(TERMINATE)/TerminateProcess、向代理模块 WriteProcessMemory/VirtualProtectEx
  （unhook 前兆）、FreeLibrary/LdrUnregisterDll、停代理服务、`NtSetSystemTime` 时钟篡改、
  事件序列号断档、对代理调试探测，每条附反制建议。
- **guest 端**（`agent/src/eagle_guard.cpp`）：
  - 被 Hook API 序言 **CRC32 周期自检**（2s），发现被改写即判定 unhook；
  - 代理自身 `.text` 段可写检测（PE 节区 + VirtualQuery）；
  - **事件序号连续性看门狗**；
  - 完整性破坏时置位熔断标志，**transport 拒绝上传**被污染的数据流——
    宁可缺数据，绝不把可被样本伪造的数据当可信数据交给控制面。

### 6.5 综合裁决与报告

`internal/scoring`：IOA（封顶 70）+ 反沙箱（20+多样性加成）+ 篡改（30）+ IOC（8）
四轴加权 → 0-100 总分、clean/low/medium/high/critical 五档、置信度、家族线索
（ransomware/infostealer/injector/downloader，基于技术前缀与规则名统计）。

`internal/timeline`：PPID 进程树重建（含孤儿挂载）+ 每进程首注入/首持久化/首外联摘要。

`internal/report`：单文件 HTML（评分徽章、ATT&CK 覆盖矩阵、IOA/反沙箱/逃逸/篡改/
隐身态势/IOC/时间线全表格；`html/template` 自动转义，样本字符串无法注入标记）。

## 7. 环境画像与隐身

`internal/envprofile` 以任务哈希为种子**确定性**生成真实办公机画像：主机名
（DESKTOP-XXXXXXX）、MAC（真实厂商 OUI 池）、分辨率/DPI、内存/CPU 拓扑、域 joined
状态、已安装软件清单、LastBoot 与开机时长一致性等。代理端 `eagle_spoof.cpp` 依据
画像 Hook `GetComputerNameExW/GetNativeSystemInfo/GetSystemMetrics/GetAdaptersInfo/
GetVolumeInformationW` 等，使样本的环境读取结果与画像一致。

`internal/fuzz` 提供控制面侧时间模糊策略（按开机时长分档的 Sleep 膨胀/抖动/粗化时钟）
与画像一致性自检（uptime↔LastBoot、MAC 合法性、核数↔CPU 名等 14 项），防止画像
自身成为逃逸线索。

## 8. 控制面 API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/healthz` | 健康检查 |
| GET | `/api/v1/profile` | 签发环境画像（含任务绑定） |
| POST | `/api/v1/submit` | 提交样本任务 |
| POST | `/api/v1/events` | 接收 guest 上报（出网校验 + 即时分析） |
| GET | `/api/v1/reports/{id}` | 结构化报告 JSON |
| GET | `/api/v1/reports/{id}/raw` | 原始上报事件流 |
| GET | `/api/v1/reports/{id}/html` | 自包含 HTML 报告 |
| GET | `/api/v1/results/{id}`、`/api/v1/list` | 结果与任务列表 |

## 9. 命令行工具

| 命令 | 用途 |
|---|---|
| `eagle-cli submit --server URL --file F [--timeout N] [--tags t]` | 提交样本 |
| `eagle-cli result --server URL --task ID` | 文本摘要（含逃逸/篡改/关联/裁决） |
| `eagle-cli report --server URL --task ID --out F.html` | 导出 HTML 报告 |
| `eagle-cli report --file R.json --out F.html` | 离线导出 HTML |
| `eagle-cli analyze --report events.json` | 离线全流水线分析 |
| `eagle-cli simulate --server URL --scenario ransomware\|evasion\|escape` | 合成行为流演示 |
| `eagle-cli list --server URL` | 任务列表 |
| `tools/reanalyze.py --in report.json --out events.json` | 旧报告再分析 |

## 10. 性能设计

- **规则预分桶**：IOA/evasion 引擎在构建期按 Category/API 建立索引，每事件只扫相关桶；
  正则构建期预编译并缓存；事件字符串小写化每事件一次并跨规则复用。
- **引擎共享**：`analysis.Analyze` 使用进程级单例引擎（扫描状态为调用局部），
  消除每任务重建 12,541 条规则索引的开销。
- **数据内嵌**：`go:embed` + `sync.Once` 惰性解码，控制面为单二进制、启动零 I/O 依赖。
- **排序**：全部 `sort.SliceStable`（O(n log n)），替换旧插入排序。
- **并发**：orchestrator 多 worker 并发分析；画像软件池洗牌改为副本操作，
  消除全局状态竞争（`go test -race` 通过）。
- **代理端**：批量压缩上报、上传期间抑制自身事件、Hook 表静态化。

## 11. 杀毒软件误报说明

本项目曾出现两类典型误报（旧版将 1.2 万条规则以 Go 源码字符串内嵌、生成器同时包含
行为词汇与代码生成逻辑，触发启发式引擎的漏洞利用/脚本木马判定）。现已从源头治理：

1. **数据与代码分离**：规则全部为明文 JSON（`internal/attackdb/data/`、
   `tools/attackdb_catalog/`），源代码中不再存在密集签名字符串；
2. **生成器净化**：`tools/gen_attack_rules.py` 为 ≤170 行纯数据管道，
   不含任何恶意行为词汇（`grep -i "remotethread|shellcode|exploit|inject"` 零命中）；
3. **全程可审计**：数据未压缩、未混淆，任何文本编辑器可逐条审阅；
   `python3 tools/gen_attack_rules.py --check` 可复现校验。

完整说明与申诉指引见 [COMPLIANCE.md](COMPLIANCE.md) 第 6 节。

## 12. 测试与质量

- **10 个包、100+ 表驱动用例**：`make test` 全绿，`go test -race` 通过；
- evasion 引擎的**分桶索引扫描与朴素扫描结果一致性**逐事件对照验证；
- 规则目录完整性校验（全部信号技术 ID 已注册、零未知引用）；
- 代理端 MinGW 全量交叉编译 + 链接验证（`make agent-cross`）；
- HTML 渲染含 XSS 转义断言（恶意 target 被消毒）；
- 端到端演示流：`simulate escape` 场景可复现 14 逃逸前兆 + 6 篡改告警 +
  关联指数 100/evasive + CRITICAL 裁决。

## 13. 合规与许可

- **GPL-3.0**（全文见 [LICENSE](LICENSE)）；
- 原创设计与实现声明、与 Cuckoo/CAPEv2 的**四层查重方法论**（标识符清查零命中）、
  误报处置说明见 [COMPLIANCE.md](COMPLIANCE.md)；
- 技术编号与战术名称引用自公开的 MITRE ATT&CK 知识库；
- 仅用于**授权环境**下的恶意代码分析与防御研究，使用者自负合规责任。
