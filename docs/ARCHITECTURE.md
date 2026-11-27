# EagleSandbox 架构设计

EagleSandbox 采用**控制面 / 数据面分离**的两层架构，二者通过一套原创的 JSON 协议
通信。整体遵循“可独立审查、可替换组件、无隐藏全局状态”的原则。

## 1. 组件总览

```
            ┌──────────────────────────────┐
 提交样本   │         eagle-server          │   拉取报告
 ─────────► │  (Go, 控制面)                │ ◄─────────
            │  ┌────────────────────────┐  │
            │  │ REST API (net/http)    │  │
            │  ├────────────────────────┤  │
            │  │ orchestrator (任务)    │  │
            │  ├────────────────────────┤  │
            │  │ analysis (流水线)      │  │
│  │   ├─ ioa   (IOA引擎)  │  │
│  │   ├─ attackdb(ATT&CK规则库,12541,go:embed) │  │
│  │   ├─ evasion(反反沙箱64+关联评分/爆发)      │  │
│  │   ├─ containment(逃逸21向量/出网审计)       │  │
│  │   ├─ antitamper(代理防篡改10类)             │  │
│  │   ├─ scoring(四轴裁决) │  │
│  │   ├─ timeline(进程树)  │  │
│  │   ├─ report(HTML/JSON) │  │
│  │   ├─ fuzz(时间模糊/画像自检) │  │
│  │   ├─ ioc   (IOC提取)  │  │
            │  ├────────────────────────┤  │
            │  │ envprofile(环境伪装)   │  │
            │  ├────────────────────────┤  │
            │  │ storage (文件存储)     │  │
            │  └────────────────────────┘  │
            └───────────▲──────────────────┘
                        │  AgentReport (events JSON)
                        │
            ┌───────────┴──────────────────┐
            │      eagle_agent.dll          │  注入到被分析进程
            │  (C++, 数据面/Guest代理)      │
            │  ┌────────────────────────┐  │
            │  │ Hook Engine            │  │
            │  │  ├─ IAT 钩取 (主)      │  │
            │  │  └─ 内联钩取 (辅助)    │  │
            │  ├────────────────────────┤  │
            │  │ Monitors (API 处理器)   │  │
            │  ├────────────────────────┤  │
            │  │ Spoof (环境伪装钩取)    │  │
            │  ├────────────────────────┤  │
            │  │ Contain (出网遏制)      │  │
            │  ├────────────────────────┤  │
            │  │ Guard (序言CRC自检/    │  │
            │  │  序号看门狗/篡改熔断)   │  │
            │  ├────────────────────────┤  │
            │  │ Event Buffer (线程安全) │  │
            │  └────────────────────────┘  │
            │  Transport (WinHTTP 回传)    │
            └──────────────────────────────┘
```

## 2. 控制面（Go）

### 2.1 协议 `internal/proto`
定义 `BehaviorEvent`（单条行为事件）、`AgentReport`（整份上报）、
`TaskSubmission` 等结构。字段扁平，便于规则引擎与提取器直接消费，无需深层解析。

### 2.2 编排器 `internal/orchestrator`
- `Submit` 创建任务（crypto/rand 生成 ID），状态机：`pending → running → done/failed`。
- `IngestReport` 收到代理上报后：落盘原始事件 → 调用分析流水线 → 落盘结果 → 更新状态。
- 若上报的任务 ID 未知，自动隐式建任务，保证“无提交直接上报”也能工作。

### 2.3 分析流水线 `internal/analysis`
`Analyze` 在一次事件流扫描中串起全部检测支路（IOA/evasion 引擎为进程级单例，
扫描状态调用局部，可并发复用）：
1. `ioa.Scan(events)` —— 行为（IOA）检测，内置行为链规则 + ATT&CK 规则库（12,541 条，
   明文 JSON 经 `go:embed` 内嵌、`sync.Once` 惰性解码）；
2. `evasion.Scan(events)` + `evasion.DetectBursts` + `evasion.Score` —— 反反沙箱检测、
   跨类别探测爆发与累计反沙箱指数；
3. `containment.DetectEscapeVectors(events)` —— 逃逸前兆（容器/VM 通道/元数据/网络路径）；
4. `antitamper.Detect(events, "eagle_agent")` —— 针对监控代理的致盲/篡改行为；
5. `containment.Integrity(seqGaps, alive)` —— 事件流完整性与遏制健康度；
6. `ioc.Extract(events, artifacts)` —— 指标提取；
7. `timeline.BuildTree/ProcessSummary` —— 进程树与每进程关键行为；
8. `scoring.Verdict(...)` —— 四轴加权裁决（分数/结论/置信度/家族线索）。
随后计算汇总统计、按时间排序生成时间线，并基于 `envprofile` 给出的环境画像给出
**隐身态势（stealth posture）**评级；报告可经 `internal/report` 渲染为结构化 JSON 或
自包含单文件 HTML（控制面 `GET /api/v1/reports/{id}/html`）。

### 2.3b 环境伪装 `internal/envprofile`（反检测）
- `Generate(seed)` 以任务 ID 为种子，**确定性**地生成一份“真实、非虚拟化”的主机画像：
  主机名（如 `DESKTOP-XXXX`）、消费级 MAC OUI（绝不使用虚拟化厂商 OUI）、OEM BIOS/主板
  厂商、磁盘/CPU/GPU 型号、逻辑处理器数、内存、屏幕、鼠标/键盘、开机时长（模拟“已使用”
  的机器）、已装软件、区域设置。
- `IsVirtualizationOUI` / `LooksVirtualized` 两个判定函数保证生成的画像**绝不含虚拟化痕迹**。
- 画像随任务下发给 Guest 代理（`GET /api/v1/tasks/{id}/profile`），由代理据此 spoof。

### 2.3c 反逃逸检测 `internal/evasion`（逃逸探测检测）
- 检测样本**自身**的逃逸探测：虚拟化制品、调试器、时间拖延、用户活动、反分析工具、
  主机指纹查询等大类。
- 每条 `DetectionRule` 给出 MITRE 技术映射与**推荐反制措施**（如“强制
  IsDebuggerPresent 返回 FALSE”“对 GetAdaptersInfo 做 MAC spoof”）。
- `Assess(profile)` 结合上面下发的画像，量化“已准备的隐身环境”能击败多少类已知逃逸检查，
  给出 0–100 的 stealth 评分。详见 `docs/EVASION.md`。

### 2.4 IOA 引擎 `internal/ioa`
规则由 `Rule` 表达，包含可选的 `Sequence`（有序关联）或 `Threshold`（阈值）。
扫描时对事件按时间排序后顺序处理，维护每条规则的在途状态（在途序列、滑动窗口计数、
单事件命中分组），保证序列与阈值关联在时间维度上正确。

### 2.5 IOC 提取 `internal/ioc`
用正则从事件的目标/详情字段提取 IPv4、URL、域名，并按类别（互斥体、注册表、文件）
归集；对工件（artifact）提取哈希。全部去重排序。

### 2.6 存储 `internal/storage`
零依赖的 `FileStore`：原始事件存 `raw/`，分析结果存 `results/`。读写均加锁，
适合嵌入控制面，无需外部数据库。

## 3. 数据面（C++ 代理）

### 3.1 钩取引擎 `eagle_hook`
- **IAT 钩取（主）**：遍历 PE 导入表，对指定 DLL/函数名在所有已加载模块上打补丁。
  不依赖反汇编，稳健可靠。
- **内联钩取（辅助）**：基于原创 x86-64 指令长度解码器构建 trampoline；解码器仅覆盖
  常见指令并在遇到无法确认长度的指令时**拒绝挂钩（fail-closed）**，绝不错改函数。

### 3.2 监控处理器 `eagle_monitor`
为约 30 个常用 Win32/原生 API 编写处理器，覆盖进程、文件、注册表、网络、内存、
线程、模块、同步、服务等类别。通过“句柄→路径”“WinHTTP 连接/请求→URL”两张关联表
还原文件与网络目标的真实路径。

### 3.2b 环境伪装钩取 `eagle_spoof`（反检测）
- 代理加载时从环境（`EAGLE_SPOOF_HOSTNAME/MAC/CPUS/MOUSE`）读取控制面下发的画像，
  对四类识别 API 做 IAT 钩取并返回干净值：
  - `GetComputerNameExW` → 返回画像主机名；
  - `GetNativeSystemInfo` / `GetSystemInfo` → 返回画像逻辑处理器数与掩码；
  - `GetSystemMetrics` → 返回“鼠标存在 / 真实屏幕”等人类在场信号；
  - `GetAdaptersInfo` → 用消费级 MAC 覆盖真实（可能为虚拟化）MAC。
- 原始代码，呈现干净环境这一公开设计目标，未复制任何第三方项目的注入逻辑或命名对象。

### 3.3 事件缓冲与回传
- 全事件写入线程安全的 `vector<Event>` 环形缓冲；
- `SerializeEvents` 将缓冲序列化为 `AgentReport` JSON（含转义处理）；
- 后台线程每 15 秒回传一次；进程卸载时再做一次尽力回传；
- 回传期间通过 `SetReporting(false)` 抑制自身网络调用被记录，避免递归与噪声。

## 4. 数据流

1. 分析人员 `POST /api/v1/tasks` 提交样本 → 得到 `task_id`，控制面同时生成并存储
   该任务的**环境画像**。
2. Guest 内 `eagle_agent.dll` 被注入：先安装 `eagle_spoof` 应用环境画像（反检测），
   再安装行为监控钩子，按 `EAGLE_TASK_ID` 采集行为并周期性 `POST /api/v1/events` 上报。
   （可选：`GET /api/v1/tasks/{id}/profile` 拉取画像，由注入工具以环境变量形式喂给代理。）
3. 控制面 `IngestReport` 落盘并运行 `Analyze`（含 IOA + 反逃逸 `evasion` + IOC +
   stealth 态势评估），生成完整报告。
4. 分析人员 `GET /api/v1/reports/{id}` 获取最终报告（含逃逸发现与隐身态势）；
   `GET /api/v1/tasks/{id}/profile` 查看该任务的伪装画像。

## 5. 扩展点

- **新增 IOA 规则**：在 `internal/ioa/rules/builtin.go` 追加 `Rule`，或运行时从配置
  加载 JSON 规则（引擎已支持声明式 `Rule`）。
- **新增被钩取 API**：在 `eagle_monitor.cpp` 增加 `DECL` + 处理器 + `hook(...)` 一行。
- **多 Guest 编排**：当前为内存队列；可接入真实虚拟机管理（启动/快照/恢复）替换
  `orchestrator` 的任务分发层，协议与存储不变。
