# 反逃逸与反检测（Anti-Anti-Sandbox & Anti-Detection）

EagleSandbox 用两个**原创 Go 模块**实现“反逃逸 + 反检测”能力，二者构成一对互补的闭环：

- **让病毒检测不到沙箱（主动，环境伪装）**：`internal/envprofile` 在控制面生成
  一份“真实、非虚拟化”的主机画像，Guest 代理据此对识别类 API 返回干净值。
- **发现病毒在尝试逃逸（被动，逃逸探测检测）**：`internal/evasion` 检测样本自身的逃逸
  探测行为，并给出每条探测的推荐反制措施；再结合画像给出“隐身态势”评分。

> 合规：两个模块均为独立原创实现，未复制任何第三方项目的代码、规则、正则、阈值或
> 命名风格。详见 `COMPLIANCE.md`。

---

## 1. 环境伪装模块 `envprofile`（反检测）

### 1.1 它做什么
生成一个确定性、可复现的主机指纹，使分析环境看起来是一台“被使用过的普通办公机”，
而不是一台刚装好的空虚拟机。关键约束：**绝不含虚拟化痕迹**。

生成字段（`proto.EnvProfile`）：

| 字段 | 说明 | 反检测意义 |
|------|------|-----------|
| `hostname` | `DESKTOP-XXXX` 风格 | 规避 `WIN-*` / `*ANALYSIS*` 等沙箱命名 |
| `mac_address` | 消费级 OUI（Apple/Dell/Realtek…） | 规避 VMware/VirtualBox/QEMU 的 MAC OUI |
| `bios_vendor` / `board_vendor` | OEM 厂商（Lenovo/Dell/…） | 规避 VMware/innotek/QEMU/Xen 字符串 |
| `disk_model` / `gpu_name` / `cpu_name` | 真实消费级硬件 | 规避虚拟化设备名 |
| `logical_processors` | 4/6/8/12/16 | 规避“单核/逻辑核过少” |
| `mouse_present` / `keyboard_present` | 均为 true | 规避“无外设” |
| `uptime_seconds` | 2 小时 ~ 约 14 天 | 规避“刚开机 / 零使用时长” |
| `installed_software` | 6–9 个常见桌面软件 | 规避“纯净空机” |
| `system_locale` | en-US / de-DE / zh-CN … | 贴近真实区域 |

### 1.2 关键 API
- `Generate(seed string) Profile`：以任务 ID 为种子，使用 SHA-256 派生确定性 RNG。
- `IsVirtualizationOUI(mac)` / `LooksVirtualized(s)`：白名单式校验，确保画像不含虚拟化痕迹。

确定性意味着**同一任务重复分析得到一致环境**，便于比对与回溯。

---

## 2. 反逃逸检测模块 `evasion`（逃逸探测检测）

### 2.1 检测类别
| 类别 | 含义 | 示例 API / 指标 |
|------|------|----------------|
| `vm_fingerprint` | 虚拟化制品探测 | `VBox*.sys`、设备 `\\.\VBoxMiniRdr`、`VBoxService`、`SbieDll.dll` |
| `debugger_evasion` | 调试器 / 断点检测 | `IsDebuggerPresent`、`CheckRemoteDebuggerPresent`、`ProcessDebugPort` |
| `timing_evasion` | 时间拖延规避 | `Sleep(>=10s)`、`rdtsc`、`QueryPerformanceCounter` |
| `user_activity` | 人类在场检查 | `GetForegroundWindow`、`GetLastInputInfo`、`SM_MOUSEPRESENT` |
| `analysis_tool` | 反分析工具枚举 | `wireshark`、`procexp`、`x64dbg`、`ida`、`fiddler`… |
| `host_fingerprint` | 固件/主板/MAC 识别 | `Win32_BIOS`、`Win32_Baseboard`、`GetAdaptersInfo` |
| `parent_process` | 异常父进程 / 谱系 | （预留扩展位） |

### 2.2 内置规则（`internal/evasion/rules.go`）
共 **64 条**原创规则（编号 `EAGLE-EV-001` … `EAGLE-EV-064`），按七大类组织：虚拟化制品、
调试器、时间拖延、用户活动、反分析工具、主机指纹，以及异常父进程/谱系（lineage）。
每条包含：MITRE 技术映射、严重度、描述，以及 **`RecommendedControl`**（推荐反制措施）。
其中 EAGLE-EV-013…017 为谱系（lineage）规则，检测文档/浏览器/资源管理器/服务父进程派生
脚本宿主或 LOLBin 的异常组合。例如：

- `EAGLE-EV-001` 虚拟化驱动/设备访问（high）→ “过滤文件/设备名，使虚拟化驱动不可见”。
- `EAGLE-EV-003` 调试器存在性检查（high）→ “强制 `IsDebuggerPresent` 返回 FALSE”。
- `EAGLE-EV-005` 长 Sleep/拖延（medium）→ “对墙钟时间做时间膨胀（time fuzzing），长 Sleep 几乎瞬时返回”。
- `EAGLE-EV-008` 鼠标/键盘存在标志（low）→ “返回非零鼠标标志与真实分辨率”。
- `EAGLE-EV-011` 网卡 MAC 厂商查询（low）→ “对 `GetAdaptersInfo` 做消费级 MAC spoof”。

#### 新增规则 EAGLE-EV-029 … 064（公开文档化的沙箱探测技术）

| 编号 | 探测面 | 类别 | 严重度 |
|------|--------|------|--------|
| 029 | CPUID hypervisor 厂商串（VMK8SHVX / KVMKVMKVM / Microsoft Hv…） | vm_fingerprint | high |
| 030 | VMware backdoor 端口 0x5658 / magic 0x56425856 | vm_fingerprint | high |
| 031 | VirtualBox VMMDev magic 0x74056281 / HGCM | vm_fingerprint | high |
| 032 | 固件表原始读取 GetSystemFirmwareTable（RSMB/ACPI） | host_fingerprint | medium |
| 033 | 虚拟化注册表键（HARDWARE\DESCRIPTION\System\BIOS、innotek…） | vm_fingerprint | high |
| 034 | SystemBiosDate / BIOS 发布日期探测 | vm_fingerprint | medium |
| 035 | 磁盘容量异常（0 / 极小）探测 | vm_fingerprint | medium |
| 036 | 内存容量异常（GlobalMemoryStatusEx < 2GB） | vm_fingerprint | medium |
| 037 | 无电池探测（GetSystemPowerStatus） | vm_fingerprint | low |
| 038 | 无音频设备探测（waveIn/waveOut/MIDI 计数） | vm_fingerprint | low |
| 039 | 无打印机探测（EnumPrinters / winspool） | vm_fingerprint | low |
| 040 | USB 设备树为空（SetupDiGetClassDevs） | vm_fingerprint | medium |
| 041 | 低分辨率桌面（800x600 / SM_CXSCREEN） | vm_fingerprint | low |
| 042 | 进程数过少（Toolhelp32/PSAPI 快照） | vm_fingerprint | medium |
| 043 | prefetch / 最近文档为空 | user_activity | medium |
| 044 | Anubis 风格异常探测（异常过滤器 + 主动抛异常） | debugger_evasion | high |
| 045 | int 2C / JIT 调试器断点探测 | debugger_evasion | high |
| 046 | PEB NtGlobalFlag / 堆标志读取 | debugger_evasion | high |
| 047 | 调试对象句柄查询（ProcessDebugObjectHandle） | debugger_evasion | high |
| 048 | ThreadHideFromDebugger（NtSetInformationThread 0x11） | debugger_evasion | high |
| 049 | API 重复探测高频锤击（detail 中重复计数） | timing_evasion | medium |
| 050 | 虚拟化命名管道（pipe\VMware*、VMCI、HGFS、QGA） | vm_fingerprint | high |
| 051 | 虚拟化互斥体（Global\VMToolsHook、VBoxShell…） | vm_fingerprint | high |
| 052 | Guest agent 命令行（vmware-vix / VBoxControl / qemu-ga / vdagent） | vm_fingerprint | high |
| 053 | MAC locally-administered 位检查 | host_fingerprint | low |
| 054 | Windows 激活宽限期探测（SLGetLicenseInformation…） | timing_evasion | medium |
| 055 | 时区 / 语言不一致探测（GetDynamicTimeZoneInformation…） | host_fingerprint | low |
| 056 | GetTickCount64 与开机时间矛盾探测 | timing_evasion | medium |
| 057 | SGDT / SIDT 描述符表地址探测 | vm_fingerprint | high |
| 058 | SLDT / STR 段选择子探测 | vm_fingerprint | medium |
| 059 | I/O 端口 / PCI 配置空间探测（0x92、0xCF8/0xCFC…） | vm_fingerprint | medium |
| 060 | Hypervisor backdoor 设备打开（\\.\vmci、\\.\hgfs…） | vm_fingerprint | high |
| 061 | WMI hypervisor 类查询（HypervisorPresent / MSVM_*） | vm_fingerprint | high |
| 062 | 注册表设备树枚举（CurrentControlSet\Enum\SCSI/IDE/ACPI/USB） | host_fingerprint | medium |
| 063 | 显示适配器 / GPU 驱动指纹（Basic Display Adapter…） | host_fingerprint | medium |
| 064 | 合成输入 / 鼠标轨迹存在性检查（GetMouseMovePointsEx…） | user_activity | medium |

### 2.2.1 引擎性能（`engine.go`）
- `sortEvents` 使用 `sort.SliceStable`（O(n log n)，(timestamp, seq) 复合键，稳定序保持原插入排序语义）。
- `NewEngine` 在规则装载期构建**分桶索引**：lineage 规则单独成桶（只对进程创建事件求值）；
  带 `Match.Category` 约束的规则进对应类别桶；仅带 `Match.API` 约束的规则进 API 桶；
  其余进通配桶。`Scan` 对每个事件只遍历相关桶，把 O(事件×全部规则) 降为 O(事件×相关规则)。
- 正则操作数在规则构建期经 `compileRegex` 缓存**预编译**；事件字符串每事件小写化一次
  并在所有规则/字段间复用。
- 匹配语义与朴素实现**逐字节一致**（equals/prefix/suffix/regex/contains、any/all 模式、
  多字段探测、非法正则永不匹配），由测试 `TestIndexedScanMatchesNaiveScan` 对照校验。

### 2.3 隐身态势 `StealthPosture`
`Assess(profile)` 结合下发画像，统计“已准备的隐身环境”能击败多少类已知逃逸检查，给出
0–100 的 `score` 与 `checks_defeated` / `checks_exposed` 清单。评分项包括：主机名、MAC OUI、
BIOS/主板字符串、逻辑处理器数、鼠标外设、开机时长、画像本身是否下发。

### 2.4 关联评分与爆发检测（`internal/evasion/correlate.go`）

- **`Score(findings) Correlation`** — 把单条发现折叠为一个 **0–100 加权反沙箱指数**：
  每条发现贡献 = 严重度权重（critical=10 / high=6 / medium=3 / low=1）+ 重复度加成
  （命中事件数-1，封顶 +6）；总和再乘以**类别多样性系数**（每多一个不同探测类别 +12%）。
  指数分档给出 `verdict`：`clean`（<5）/ `suspect`（<25）/ `likely`（<55）/ `evasive`（≥55）。
  同时输出按类别的 `findings / events / weight` 统计。Score 单调：新增发现永不降低指数。
- **`DetectBursts(events, minCats, windowMs)`** — 时间窗（事件时间戳为微秒）内的
  **跨类别探测爆发**检测：用内置规则把单个事件归类（lineage 规则除外），贪心滑窗内
  若出现 ≥ `minCats` 个不同探测类别，产出一条合成发现 `EAGLE-EV-BURST`
  （类别 `probe_burst`，≥3 类为 high，否则 medium），事件序列即窗口内全部探测事件。
  爆发是“样本一次性跑完整环境检查例程”的时序签名，与单点命中互补。
- **`PostureGaps(profile)`** — 画像缺口清单：列出当前 `EnvProfile` **未能覆盖的探测面**。
  包含两类：条件缺口（画像字段存在但取值弱，如 VM OUI 的 MAC、<2GB 内存、800x600
  分辨率、无鼠标、开机时长 <1h、locale 缺失等）；结构缺口（画像 schema 尚无法表达的
  面：电池、音频、打印机、USB 树、prefetch、进程数、CPUID leaves、SMBIOS 固件表、
  激活宽限期）。结构缺口恒常列出，用于指导镜像/伪装准备工作排期。

---

## 3. Guest 代理侧落地 `eagle_spoof`（C++）

控制面下发画像 → 注入工具以环境变量 `EAGLE_SPOOF_*` 传给代理 → `eagle_spoof` 在加载时
对下列 API 做 IAT 钩取并覆盖返回值：

- `GetComputerNameExW` → 画像主机名
- `GetNativeSystemInfo` / `GetSystemInfo` → 画像逻辑处理器数 + 掩码
- `GetSystemMetrics` → 鼠标/键盘在场信号
- `GetAdaptersInfo` → 消费级 MAC 覆盖
- `GetVolumeInformationW` → 确定性良性卷序列号覆盖（防止真实磁盘序列号泄露）

> 原始实现，呈现干净环境这一公开设计目标，未复制任何第三方项目的注入逻辑或命名对象。

---

## 4. 端到端验证（无虚拟机也能跑）

控制面与 CLI 已内置演练场景，可直接验证整套反逃逸/反检测逻辑：

```bash
# 构建
make server cli

# 启动控制面
EAGLE_DATA=./eagle-data ./bin/eagle-server &

# 模拟一个“主动探测沙箱”的样本
./bin/eagle-cli simulate --server http://localhost:8080 --scenario evasion
# 模拟一个“勒索软件”
./bin/eagle-cli simulate --server http://localhost:8080 --scenario ransomware

# 查看该任务下发的伪装画像
./bin/eagle-cli profile --server http://localhost:8080 --task <ID>

# 查看报告（含逃逸发现 + 隐身态势）
./bin/eagle-cli result  --server http://localhost:8080 --task <ID>
```

预期结果：`evasion` 场景命中 22 条反逃逸规则（`EAGLE-EV-001`…`064` 中覆盖该样本
行为的子集，含异常父进程/谱系 `EAGLE-EV-013`…`017` 与新增的 `EAGLE-EV-060`
hypervisor backdoor 设备打开），`profile` 返回一份无虚拟化痕迹的
消费级画像，`stealth_posture.score` 接近满分。

---

## 5. 扩展建议
- 新增反逃逸规则：在 `internal/evasion/rules.go` 追加 `DetectionRule`（复用 `ioa.Matcher`
  的多字段匹配与 `regex` 操作数；`NewEngine` 会自动完成分桶与正则预编译，无需改引擎）。
- 调整反沙箱指数权重/分档：改 `correlate.go` 的 `severityWeight`、多样性系数与 verdict 阈值。
- 新增需 spoof 的 API：在 `agent/src/eagle_spoof.cpp` 增加 detour + `HookIATAll` 一行。
- 强化画像：把 `envprofile` 与真实硬件清单库对接，进一步丰富 `installed_software` 等字段。
