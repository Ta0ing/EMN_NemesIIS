# 易网管智能检测-NemesIIS / CVE-2026-142748 批量排查工具

对应公告：[NemesIIS-CVE-2026-142748.md](../NemesIIS-CVE-2026-142748.md)、[紧急漏洞预警](../【紧急漏洞预警】ASP.NET动态编译远程代码执行漏洞(CVE-2026-142748).md)、[Searchlight 技术分析](https://www.slcyber.io/research/nemesiis-writeup)

## 三段式流程

```
① 指纹识别  →  ② 影响匹配  →  ③ PoC 验证（可选、非破坏性）
   IIS/ASP.NET     确实 / 疑似 /     注入面是否存在
   CLR/Cookie/      不受影响 / 未知
   ViewState/产品
```

### ① 指纹识别（给出指纹）

单次普通 GET，采集并展示：

| 字段 | 来源 |
|---|---|
| `iis` | `Server: Microsoft-IIS/10.0` → `10.0` |
| `httpapi` | `Server: Microsoft-HTTPAPI/2.0`（WSUS / RD Web / AD FS 常见） |
| `aspnet_clr` | `X-AspNet-Version`（**CLR 版本，不是补丁级别**） |
| `aspnet_mvc` | `X-AspNetMvc-Version` |
| `powered_by` | `X-Powered-By` |
| `cookies` | `ASP.NET_SessionId`、`.ASPXAUTH`、`.ASPXANONYMOUS`、`FedAuth`、`CsrfToken` |
| `viewstate` | 正文含 `__VIEWSTATE` / `__EVENTVALIDATION` / `__VIEWSTATEGENERATOR` |
| `compiled` | 正文含 `Temporary ASP.NET Files` / `Compiler Error Message` / `vbc` 等编译特征 |
| `products` | Exchange OWA/ECP、SharePoint、WSUS、AD FS、RD Web Access、Citrix StoreFront |
| `legacy_path` / `cookieless` | PoC 阶段补充：旧版路径处理、`aspnet_filter.dll` 是否生效 |

### ② 影响匹配（确实 / 疑似 / 不受影响 / 未知）

| 结论 | 触发条件 |
|---|---|
| **确实受影响** `CONFIRMED` | ① `X-AspNet-Version=2.0.50727.<build>` 且 build < **9192**（3.5 分支远程可直接判定）；或 ② 导入了服务器侧 `ProductVersion` 且 < 修复线；或 ③ PoC 注入验证通过 |
| **疑似受影响** `LIKELY` | IIS + 经典 ASP.NET 4.x，但 4.x 的补丁级别无法远程读取 |
| **不受影响** `NOT_AFFECTED` | ASP.NET Core / Kestrel；或非 IIS+ASP.NET；或版本 ≥ 修复线 |
| **未知** `UNKNOWN` | 版本无法解析、或不在已知修复分支 |
| **不可达** `UNREACHABLE` | 无有效 HTTP 响应 |

修复版本表（本工具内置）：

| 分支 | 修复版本 |
|---|---|
| 3.5 | `2.0.50727.9192` |
| 4.6.2 / 4.7 / 4.7.1 / 4.7.2 | `4.7.4152.0` |
| 4.8 | `4.8.4813.0` |
| 4.8.1 | `4.8.9366.0`（Windows 11 26H2 为 `4.8.10011.0`，导入时加 `win11-26h2`） |

> **关键点**：`X-AspNet-Version: 4.0.30319` 是 CLR 版本，4.6.2~4.8.1 全都显示这一串，
> 所以**看到它既不能证明已修复，也不能证明未修复** —— 4.x 必须做服务器侧核对。
> 3.5 分支例外：该头就是 `2.0.50727.<patch>`，可直接远程判定。

服务器侧核对（PowerShell，取 `ProductVersion`，不要用 Release 键）：

```powershell
(Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll").VersionInfo.ProductVersion
# 3.5 分支
(Get-Item "$env:windir\Microsoft.NET\Framework\v2.0.50727\mscorlib.dll").VersionInfo.ProductVersion
```

导出成「主机 + 版本」再喂给工具（CLI `-versions` 或页面「服务器侧版本核对」）：

```
10.1.2.3	4.8.4813.0
10.1.2.4	4.8.4526.0
10.1.2.5	win11-26h2 4.8.10011.0
10.1.2.6	528372          # 只写 Release 键只能定位分支，补丁级别仍为未知
```

### ③ PoC 验证（非破坏性注入验证）

**发送方式**：`rawhttp.go` 用原始 socket（`net.Dial` + TLS 握手 + 手写请求字节）发送，
**不经过 `net/http.Transport`，不做任何 URL 归一化**。请求行里的一切——反斜杠、`?`、
`%E2%80%9D`、`%E2%80%A8`、连续 `...`、超长路径——都逐字节原样上送，也不会被合并斜杠或丢弃 path info。

想核对 WAF/客户端有没有改写，用 `-raw-dump` 导出模板（不发包，Host 用占位符）：

```bash
./cve-2026-142748-scan -raw-dump -aspx /xysf/login.aspx
```

输出里带每条请求行的**字节长度**（注入行默认 607~609 字节，可用作审计特征），可直接对照 WAF / tcpdump 日志。

**它做什么**：向目标发 3 + N 个请求（基线 + 2 个前置探测 + N 个 WinSxS 注入尝试，N=内置目录数）：

1. `/<page>` —— 基线；
2. `/(X(A))/<page>` —— 判断 `aspnet_filter.dll` 的 cookieless token 是否被透明剥离；
3. `/<填充>/.../<page>` —— 判断旧版路径处理（`targetFramework < 4.6.2`）是否接受三点遍历；
4.. `/(X(A))/:%E2%80%9D,1)%E2%80%A8...Shared%20Sub%20New...%E2%80%A8'<nonce>/.../.../.../.../.../.../.../.../Windows/WinSxS/<目录名>/default.aspx/ssss.../..?\..\..?...?x` —— 与 writeup 最终 payload 完全一致：cookieless 剥离 + 冒号走私 + `Shared Sub New` 代码执行。

注入尝试逐个枚举内置的 **35 个** WinSxS 目录名（覆盖 Server 2016~2025 系统自带：`4.0.14305.0 / 4.0.15713.0 / 4.0.15806.0 / 4.0.15912.0`，各离线包：`4.0.15920.100 / 4.0.15840.3 / 4.0.15744.161 / 4.0.15552.17062 / 4.0.14928.17072 / 4.0.14320.17035 / 4.0.10608.17020`，Win7~2012R2：`4.0.9696.16561 / 4.0.9680.16462 / ... / 4.0.9232.17020`，以及 2.0/3.5 的 `10.0.19041.1 / 10.0.14393.0 / 6.3.9600.16384`，x86/amd64 分开），目录名随 .NET 累计更新变化，逐个尝试可避免单个目录名不匹配导致漏报；可用 `-winsxs` 覆盖。

**它做什么**：注入 `Shared Sub New`，页面实例化时执行——分两半写标记 `NEMESIIS-R` + `CE:`、再写主机名，并响应头回写随机 canary `X-NemesiIS:<nonce>`，`r.Flush` 后 `r.End` 结束响应。只有代码真正执行时，响应才会连续出现 `NEMESIIS-RCE:<主机名>` 或响应头出现 `X-NemesiIS:<nonce>`，URL 回显凑不出这个串，不误报。不执行系统命令、不落盘、不反弹。

结论：

结论：

| PoC 状态 | 含义 |
|---|---|
| `INJECTION_CONFIRMED` 注入确认 | 回显 `NEMESIIS-RCE:<主机名>` 或响应头 `X-NemesiIS:<nonce>`，代码已执行 → 确实受影响（升级影响结论） |
| `INJECTION_SUSPECT` 注入疑似 | 返回 ASP.NET 错误或通用 500 但未回显执行标记（可能被 customErrors 遮蔽），需人工复核 |
| `PATCHED` 未复现 | 400/404/无差异 → 可能已修复，或目标无可达 VB 页、或前置条件不满足（**不据此下调等级**） |
| `BLOCKED` 被拦截 | 403/406/WAF 拦截，无法判定 |
| `ERROR` | 请求失败（超时/TLS/连接问题） |

无回显时，PoC 结果里会附带**排查提示**（按前置条件自动生成），覆盖：补丁是否安装、`targetFramework ≥ 4.6.2`、
`Switch.System.IO.UseLegacyPathHandling=false`、ASP.NET Core、WinSxS 目录名不匹配、WAF 是否拦截/归一化了
`...`、`\..`、`%E2%80%A8`、以及请求是否被客户端改写。

授权要求：CLI 必须同时给 `-poc` 与 `-poc-ack`；页面必须先勾「已获授权」，且「一键全部 PoC」会二次确认。
**只对自有或已书面授权的资产使用。**

## 用法

```bash
cd verify
go build -o cve-2026-142748-scan .

# 只做指纹 + 影响匹配
./cve-2026-142748-scan -in targets.txt -c 16 -t 15s -json results.json -csv results.csv

# 加上服务器侧版本核对（把"疑似"变成"确实/不受影响"）
./cve-2026-142748-scan -in targets.txt -versions versions.txt -json results.json

# 授权环境下再跑非破坏性注入验证
./cve-2026-142748-scan -in targets.txt -poc -poc-ack -poc-c 2 -v
```

### 参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-in` | `targets.txt` | 目标文件，每行一个 URL，`#` 开头为注释 |
| `-c` | `16` | 并发数 |
| `-t` | `15s` | 单个目标总超时 |
| `-r` | `1` | 失败重试次数 |
| `-k` | `true` | 跳过 TLS 证书校验 |
| `-fallback` | `true` | `https` 不通时回退 `http`（反之亦然） |
| `-noproxy` | `false` | 忽略 `HTTP(S)_PROXY`，直连 |
| `-versions` | 空 | 服务器侧版本核对文件（`host<TAB>版本`） |
| `-poc` | `false` | 执行非破坏性注入验证 |
| `-poc-ack` | `false` | 确认已获授权（`-poc` 必需） |
| `-poc-c` | `2` | PoC 并发数 |
| `-aspx` | 空 | PoC 前置探测（基线/cookieless/三点遍历）使用的页面路径；注入请求使用 writeup 的 WinSxS 路径 |
| `-hosthdr` | 空 | PoC 请求的 Host 头（默认由目标推导） |
| `-winsxs` | 空 | 覆盖注入探测的 WinSxS 目录名（逗号分隔），默认使用内置 x86/amd64 常见版本 |
| `-raw-dump` | `false` | 只打印 PoC 原始请求模板（Host 占位符），不发包 |
| `-json` / `-csv` | 空 | 结果输出路径 |
| `-q` / `-v` | `false` | 关闭进度 / 展开证据行 |
| `-web` | `false` | 启动 Web 排查页面 |
| `-addr` | `127.0.0.1:7777` | Web 监听地址（`:7777` 监听所有网卡） |

## Web 排查页面

```bash
./cve-2026-142748-scan -web            # http://127.0.0.1:7777
./cve-2026-142748-scan -web -addr :7777
```

- 顶部统计卡按**影响分层**：确实 / 疑似 / 不受影响 / 未知 / 不可达；
- 表格列：`影响`（含 PoC 状态标签）、`指纹判定`、`指纹`（IIS/ASP.NET/产品/cookieless/legacy）、`操作`；
- 行内 **PoC** 按钮（单目标）与工具栏 **一键全部 PoC**（对所有确实/疑似目标，SSE 流式回填，3 并发）；
- 可填「探测页面」（`-aspx`）与「Host 头」（`-hosthdr`），用于指定前置探测页面 / 虚拟主机；
- 详情行显示全部 PoC 请求（基线/前置/多个注入尝试）的状态、每条请求行的字节数、注入请求行原文、以及自动生成的排查提示；
- **服务器侧版本核对**面板：粘贴 `host<TAB>版本` → 按主机精确匹配（不带端口时匹配任意端口）并即时重判；
- 「已获授权」勾选是 PoC 的总开关，未勾选时 PoC 按钮全部禁用；
- 导出 CSV/JSON 已包含指纹、影响依据、版本来源、PoC 明细；
- 支持「复制受影响清单」、影响分层筛选、关键字搜索、`Ctrl/Cmd+Enter` 开始、`停止` 中断。

页面背景使用 `bg.png`（`~/Documents/易网管/1.png`），`position:fixed` + `cover` + 灰色渐变蒙版，
顶栏「背景」开关可关；强度由 CSS 变量 `--bg-opacity`（默认 `.38`）与 `--veil-top/mid/bottom` 控制。
logo 取自 <https://www.emnsoft.com/favicon.ico>，与背景图一起 `go:embed` 进二进制（`/logo.ico`、`/bg.png`）。

## 本地靶场（CTF / 演练）

```bash
# 终端 A：起一个"可注入"的模拟 IIS
./cve-2026-142748-scan -lab -lab-mode vuln -lab-addr 127.0.0.1:18301

# 终端 B：按正常流程扫它
printf 'http://127.0.0.1:18301/xysf/login.aspx\n' > lab.txt
./cve-2026-142748-scan -in lab.txt -poc -poc-ack -v
```

四种模式，覆盖全部判定路径：

| 模式 | 预期结论 | 预期 PoC |
|---|---|---|
| `vuln` | 疑似（4.0 无法远程定补丁） | **注入确认**（编译错误回显 `NEMESIS_CANARY_xxxx`） |
| `patched` | 疑似 | 未复现（特制路径 400） |
| `core` | 不受影响 | 跳过 |
| `waf` | 疑似 | 被拦截（403） |

靶场只模拟**检测逻辑**（回显字符串），不执行任何注入代码，也不产生外部流量；
`-raw-dump` 导出的请求模板可以直接和靶场日志对照，验证请求行没有被改写。

## 合规提醒

- 仅对**已获授权**的资产执行；PoC 即使无破坏性，也是向目标发送攻击特征请求，未授权即违法；
- 指纹阶段每目标 1–2 次普通 GET，PoC 阶段每目标 6 次请求（基线 + 2 前置 + 3 注入尝试）；
- 需要完整 RCE 复现，请在自己的实验机（Windows Server + IIS + .NET Framework，启用旧版路径处理）上做。
