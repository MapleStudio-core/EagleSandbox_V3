# 隔离与不出网（Containment）

EagleSandbox 的核心承诺之一：**分析样本产生的任何数据都不会离开运维方的控制面**。
本文件说明这一保证如何在部署、控制面、Guest 代理三层落地。

## 1. 隔离边界

```
+------------------------------+          +---------------------------+
|   分析虚拟机（隔离网）        |  仅允许   |   控制面（运维内网）       |
|                              | ───────► |                           |
|  eagle_agent.dll             |  回传     |  eagle-server (本地落盘)   |
|   采集行为事件               |  (本地/   |    /api/v1/events         |
|   环境伪装（反检测）         |   私网)   |    reports/ 存 ./eagle-data|
|   反逃逸检测                 |           |   不向任何第三方转发       |
|   禁止访问公网               | ──X────► |                           |
+------------------------------+   公网    +---------------------------+
```

- **分析 VM 默认网络隔离（default-deny egress）**：除指向控制面的回传通道外，样本
  的所有出网流量都被阻断；样本对外发起的 C2 / 下载 / DNS 只是被**记录**为行为事件，
  不会真正到达公网。
- **回传目标单一（control-plane-only）**：Guest 代理只向环境变量 `EAGLE_SERVER`
  指定的控制面 POST 行为事件；控制面地址由运维方配置为本地/私网地址。
- **本地存储（local-storage-only）**：控制面只把报告写入本地数据目录
  （`EAGLE_DATA`，默认 `./eagle-data`），**绝不**向任何外部服务转发样本数据。

## 2. 控制面侧保证 `internal/containment`（Go）

`containment` 包把上述保证编码为可校验的策略：

- `DefaultPolicy()`：返回 hardened 默认策略（default-deny egress / control-plane-only
  / local-storage-only）。
- `IsLocalOrPrivateHost(host)`：判断主机是否为回环或 RFC 1918 私网地址。
- `ValidateEgressURL(url)`：若上传目标是公网主机则报错——把分析数据发往公网等于泄密。
- `Enforce(url, policy)`：按完整 `Policy` 组合校验出网 URL；在 `ControlPlaneOnly`
  姿态下连 link-local 元数据端点（`IsLocalOrPrivateHost` 视为“私网”）也一并拒绝。
- `MetadataEndpoints()`：云元数据端点清单（169.254.169.254、169.254.170.2、
  100.100.100.100、fd00:ec2::254、metadata.google.internal、metadata.goog、
  metadata.tencentyun.com），与 Guest 侧拒绝清单逐条一致。
- `Check(bindAddr, dataDir)`：控制面启动时自检，对“监听在所有网卡”等暴露面给出告警。

`eagle-server` 启动时打印策略并运行 `Check`，对暴露面给出 advisory。

## 2.1 逃逸向量目录 `internal/containment/escape.go`

逃逸向量 = 样本试图跨越分析边界的一切前兆行为。`DetectEscapeVectors(events)` 对
事件流做离线检测，输出 `EscapeFinding{VectorID, Name, Severity, Technique,
Evidence, EventSeqs, Control}`，共 21 条目录项，分四类：

| 类别 | 向量 ID | 覆盖内容 |
|------|---------|----------|
| 容器/WSL 边界 | EAGLE-ESC-101..106 | `.dockerenv`、`/proc/self/cgroup`、`nsenter`、`wsl.exe`、`kubectl`、`virsh/libvirt` |
| 虚拟机逃逸前兆 | EAGLE-ESC-201..209 | `\\.\vmci`、`\\.\hgfs`、vboxsf/VBoxTray、9p/virtiofs 挂载、vsock、COM 口 DeviceIoControl、VMware backdoor、qemu-ga 通道、共享剪贴板工具 |
| 网络逃逸 | EAGLE-ESC-301..304 | ARP 探测、TTL/traceroute、桥接网关扫描、元数据端点 |
| 外设直通 | EAGLE-ESC-401..402 | USB 直通探测、蓝牙直通探测 |

每个向量都附带 `Control` 建议（运维方应如何在 VM 配置/镜像层面消除该边界面）。
即便探测失败，命中本身即记录为逃逸前兆并进入报告。

## 2.2 出网审计 `internal/containment/audit.go`

- `AuditEgress(events, allowHosts)`：把每条网络事件的目的地归类为
  `allowed`（控制面白名单）/ `private`（分析网段内部）/ `public`（潜在外泄，
  应已被 default-deny 阻断）/ `metadata`（元数据端点），并给出结论
  `leak-attempt / contained / no-egress`。
- `SinkholePolicy()`：默认拒绝清单（全部元数据端点 + 169.254.0.0/16 整段），
  供控制面下发 Guest 防火墙。
- `Integrity(seqGaps, agentEventsMissing)`：遏制健康度 `Posture`（0-100）。
  事件序列号每断档一处扣 15 分（封顶 60），代理事件流整体缺失扣 40 分，
  低于 70 判定不健康——沉默的代理正是逃逸前兆。

## 2.3 反篡改 `internal/antitamper`

样本针对**监控代理本身**的攻击由 `antitamper.Detect(events, agentModule)` 检测，
每条 `Finding` 含 `Countermeasure`：

| ID | 检测内容 |
|----|----------|
| EAGLE-AT-001 | `TerminateProcess` 指向 agent |
| EAGLE-AT-002 | `OpenProcess(PROCESS_TERMINATE)` 获取 agent 句柄 |
| EAGLE-AT-003 | `WriteProcessMemory` 写 agent（去 hook / 打补丁） |
| EAGLE-AT-004 | `VirtualProtectEx` 改 agent 页保护（unhook 前兆） |
| EAGLE-AT-005 | `FreeLibrary` 卸载 agent 模块 |
| EAGLE-AT-006 | `LdrUnregisterDll` 把 agent 摘出加载器链表 |
| EAGLE-AT-007 | 停止/删除 agent 服务 |
| EAGLE-AT-008 | 事件序列号断档（流被静默/删改） |
| EAGLE-AT-009 | `NtSetSystemTime` 时钟篡改 |
| EAGLE-AT-010 | 对 agent 的调试探测（DebugActiveProcess 等） |

## 3. Guest 代理侧保证 `agent/src/eagle_contain.cpp`（C++）

代理在每次回传前调用 `ValidateEgressTarget(EAGLE_SERVER)`：

- 仅允许 `http/https` 且主机为 **localhost / 回环 / RFC 1918 / link-local 私网**，
  私网判定规则与 Go 侧 `IsLocalOrPrivateHost` 对齐（含 `.local` 后缀、
  169.254.0.0/16、fe80::/10）；
- **元数据端点优先拒绝**：`IsMetadataEndpoint` 使用与 Go 侧
  `MetadataEndpoints()` 逐条一致的清单（169.254.169.254、169.254.170.2、
  100.100.100.100、fd00:ec2::254、metadata.google.internal 等）——它们虽然位于
  link-local/ULA 空间，但会向样本泄露宿主凭据，必须先于私网判定拦截；
- 公网主机（或无法安全解析的主机名）一律**拒绝上传**（fail-closed）；
- `DetectSharedMounts()` 探测跨越 guest↔host 的共享目录传输面：VMware
  `\\.\hgfs` / `\\vmware-host\Shared Folders`、VirtualBox `\\vboxsvr\` /
  `\\.\VBoxTrayIPC` / VBoxSF、Linux 侧 9p / virtio-fs 常见挂载路径
  （/mnt/hgfs、/media/sf_、/mnt/9p、/mnt/virtiofs 等），以及暴露边界的
  环境变量（`WSL_DISTRO_NAME`、`WSL_INTEROP`、`container`）；命中项作为
  逃逸前兆上报给运维方处置（见第 2.1 节的 Control 建议）。

此外，代理采集到的事件字段已使用 `eagle_spoof` 提供的**伪装值**（主机名、MAC、BIOS 等），
真实的主机标识从不进入上报内容——既防止泄露，也防止样本据此识别沙箱。

## 3.1 代理完整性守护 `agent/src/eagle_guard.cpp`（C++）

防篡改的 Guest 侧执行体，与第 2.3 节的控制面检测互补：

- **被 hook 函数序言 CRC32 周期自检线程**：`EagleGuardRegisterPrologue` 在 hook
  安装后快照目标函数前 16 字节；守护线程每 2 秒重算 CRC32，序言被还原/改写
  （unhook）即判定篡改。
- **agent 模块被写检测**：解析自身 PE 头找到 `.text` 节，`VirtualQuery` 检查其
  保护属性；代码节被改为可写即视为 unhook 前兆。
- **事件队列序号连续性看门狗**：`EagleGuardCheckReportSeqs` 解析序列化报告中的
  `"seq":` 字段，校验单调连续；出现断档说明事件流被静默或删改。守护线程对活动
  缓冲周期扫描，transport 在每次上传前也扫一遍。
- **`g_eagleIntegrityBreached` 标志**：任一自检失败即置位，并记录一条
  `eagle_guard / integrity-breach` 元事件（seq=0，不属于样本流）。置位后
  transport **拒绝一切上传**（`UploadReport` 先查 `ValidateEgressTarget` 再查
  该标志）——被篡改/删改的数据流绝不能作为可信数据离开 Guest（防伪造数据逃逸）。
  控制面通过事件流缺失 + `containment.Integrity()` 降分发现该任务已被 compromise，
  并在干净 VM 上重跑。

## 4. 部署清单（运维方责任）

1. 把分析 VM 放到**独立隔离网段/VPC**，默认禁止出公网；仅放行到控制面的回传端口。
2. 把 `EAGLE_SERVER` 设为控制面的**私网/本地**地址（如 `http://10.0.0.1:8080`）。
3. 把 `EAGLE_LISTEN` 绑定到 `127.0.0.1` 或私网地址，避免控制面暴露在公网。
4. `EAGLE_DATA` 使用本地/受控存储；定期归档而非外传。
5. 在 VM 配置中移除一切跨边界传输面：共享文件夹/剪贴板/拖拽、vsock、VMCI、
   COM 串口、USB/蓝牙直通、qemu-ga 通道（对应第 2.1 节各向量的 Control 建议）。
6. 按 `SinkholePolicy()` 在隔离网关 sinkhole 全部元数据端点与 169.254.0.0/16。
7. 复核任务报告的遏制健康度（`Integrity`）与反篡改发现（`antitamper.Detect`）；
   代理流断档/缺失的任务一律视为 compromised，在干净 VM 上重跑。

满足以上七条后，EagleSandbox 即实现：**样本数据不出网、VM 内产物不外泄、
分析环境不被样本识别、逃逸前兆与代理篡改可被检出**。
