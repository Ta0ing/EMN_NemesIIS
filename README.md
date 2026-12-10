# 易网管智能检测-NemesIIS

针对 **CVE-2026-142748（NemesIIS）** 的资产排查与验证工具：一个二进制，完成
「指纹识别 → 影响匹配 → PoC 验证」，用于蓝队自查 IIS + ASP.NET 资产是否受影响。

- 漏洞：ASP.NET 动态编译机制导致的未认证远程代码执行（经典 ASP.NET / .NET Framework 受影响，ASP.NET Core 不受影响）
- 技术分析：[Searchlight Cyber](https://www.slcyber.io/research/nemesiis-writeup)、[VulnCheck RCA](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis)

> ⚠️ **仅限已获授权资产**。本工具会向目标发送攻击特征请求，未授权使用即违法。详见文末[合规声明](#合规声明)。

---

## 功能特性

| 能力 | 说明 |
|---|---|
| 指纹识别 | 一次 GET 识别 IIS / ASP.NET / CLR / Cookie / ViewState / 产品（Exchange、WSUS、AD FS 等） |
| 影响匹配 | 内置修复版本表，判定「确实 / 疑似 / 不受影响 / 未知 / 不可达」 |
| PoC 验证 | 注入 `Shared Sub New`，正文回显 `NEMESIIS-RCE:<主机名>` + 响应头回显随机 canary，双通道确认 |
| 载体枚举 | 内置 **35 条** WinSxS 目录名（Server 2016~2025 / 各离线包 / Win7~2012 / 2.0·3.5，x86·amd64 分开） |
| 目标解析 | 支持 URL / 裸 IP / CIDR / IP 段 / IPv6，裸 IP 自动按端口列表展开 |
| 历史任务 | 结果自动存入本地加密库（SQLite + AES-GCM） |
| 导出 | CSV / JSON，含指纹、影响依据、版本来源、PoC 明细 |

---

## 界面截图

**首次使用授权声明**（勾选授权 + 手动输入承诺后进入）

![授权声明](screenshots/01-首次使用授权声明.png)

**一键排查结果**（单目标自动展开详情，含指纹证据与影响依据）

![指纹排查结果](screenshots/04-指纹排查结果.png)

**PoC 注入验证**（回显 `NEMESIIS-RCE:<主机名>`，展示完整请求/响应数据包）

![PoC 验证结果](screenshots/05-PoC注入验证结果.png)

**历史任务**（自动加载，可回看 / 删除）

![历史任务](screenshots/06-历史任务.png)

**命令行批量排查**

![命令行](screenshots/07-命令行.png)

---

## 快速开始

### 方式一：直接下载二进制（推荐）

在 [Releases](../../releases) 或仓库 `dist/` 目录下载对应平台的二进制：

| 平台 | 文件 | 用法 |
|---|---|---|
| Windows 64 位 | `cve-2026-142748-scan-windows-amd64.exe` | 双击自动打开网页；或命令行 `.\xxx.exe -web` |
| Linux 64 位 | `cve-2026-142748-scan-linux-amd64` | `./cve-2026-142748-scan-linux-amd64 -web` |
| macOS Intel | `cve-2026-142748-scan-darwin-amd64` | `./cve-2026-142748-scan-darwin-amd64 -web` |
| macOS 苹果芯片 | `cve-2026-142748-scan-darwin-arm64` | `./cve-2026-142748-scan-darwin-arm64 -web` |

启动后浏览器打开 **http://127.0.0.1:7777**：

```bash
./cve-2026-142748-scan -web            # 仅本机访问
./cve-2026-142748-scan -web -addr :7777   # 局域网访问（请自行加访问控制）
```

### 方式二：从源码编译

```bash
git clone https://github.com/Ta0ing/EMN_NemesIIS.git
cd EMN_NemesIIS
go build -o cve-2026-142748-scan .
./cve-2026-142748-scan -web
```

跨平台编译（生成 `dist/` 下 4 个平台的二进制）：

```bash
./build.sh
```

---

## 三步使用教程

### 第 1 步：输入目标清单

打开页面，在「目标清单」每行填一个目标，支持 URL、裸 IP、CIDR、IP 段、IPv6：

```
https://Your.domain.name/
192.168.1.50
192.168.1.0/24
192.168.1.1-192.168.1.254
```

![输入目标](screenshots/03-输入目标.png)

### 第 2 步：一键排查（指纹 + 影响匹配）

点「一键排查」。结论分五档：

| 结论 | 含义 |
|---|---|
| 确实受影响 | 3.5 分支版本号明确低于修复线 / 导入了服务器侧版本 / PoC 确认 |
| 疑似受影响 | IIS + 经典 ASP.NET 4.x，但补丁级别无法远程读取 |
| 不受影响 | ASP.NET Core / Kestrel，或版本 ≥ 修复线 |
| 未知 | 版本无法解析 |
| 不可达 | 无有效 HTTP 响应 |

> 关键认知：`X-AspNet-Version: 4.0.30319` 只是 CLR 版本，4.6.2~4.8.1 全一样，**4.x 必须做服务器侧核对或 PoC 确认**。

### 第 3 步：PoC 验证（可选，需授权）

勾选「已获授权」，点目标行「PoC」或「一键全部 PoC」。工具会注入 `Shared Sub New`，
只有代码真正执行时才会：

- 正文连续出现 `NEMESIIS-RCE:<主机名>`；
- 响应头出现 `X-NemesiIS:<随机 canary>`。

任一命中即判「注入确认」，URL 回显凑不出这个组合，不误报。

---

## 命令行用法

```bash
# 只做指纹 + 影响匹配
./cve-2026-142748-scan -in targets.txt -c 16 -t 15s -json results.json -csv results.csv

# 加上服务器侧版本核对（把「疑似」变「确实 / 不受影响」）
./cve-2026-142748-scan -in targets.txt -versions versions.txt

# 授权环境下 PoC 验证
./cve-2026-142748-scan -in targets.txt -poc -poc-ack -poc-c 2 -v

# 导出 PoC 请求模板（不发包，用于核对 WAF / 抓包）
./cve-2026-142748-scan -raw-dump -aspx /xysf/login.aspx
```

常用参数：

| 参数 | 默认 | 说明 |
|---|---|---|
| `-in` | targets.txt | 目标文件，每行一个，`#` 开头为注释 |
| `-c` | 16 | 并发数 |
| `-t` | 15s | 单个目标总超时 |
| `-k` | true | 跳过 TLS 证书校验 |
| `-fallback` | true | https 不通时回退 http（反之亦然） |
| `-versions` | 空 | 服务器侧版本核对文件（`host<TAB>版本`） |
| `-poc` | false | 执行 PoC 注入验证 |
| `-poc-ack` | false | 确认已获授权（`-poc` 必需） |
| `-poc-c` | 2 | PoC 并发数 |
| `-winsxs` | 空 | 覆盖内置 WinSxS 目录名（逗号分隔） |
| `-dots` | 8 | 注入路径 `...` 穿越段数量（深 webroot 可调大） |
| `-raw-dump` | false | 只打印 PoC 原始请求模板，不发包 |
| `-json` / `-csv` | 空 | 结果输出路径 |
| `-web` | false | 启动 Web 排查页面 |
| `-addr` | 127.0.0.1:7777 | Web 监听地址 |
| `-auto-exit` | true | 页面全部关闭 45 秒后自动退出进程；服务器常驻用 `-auto-exit=false` |

---

## 目标展开规则

- CIDR 自动跳过网络号与广播地址（`/24` 展开为 254 个主机；`/31`、`/32` 按 RFC 3021 不跳）。
- 裸 IP / CIDR / 范围默认按端口列表展开（默认 top10，可在页面或 `-ports` 修改）。
- Web 单次排查上限 10 万个目标（展开后），超出部分截断并在结果中明确提示。

## 停止与退出

- **Ctrl+C**：Web 模式优雅关闭；CLI 模式停止派发新目标、进行中的请求收尾后照常输出部分结果与 JSON/CSV，再按一次强制退出。
- **页面「停止」按钮**：通知服务端停止派发新目标，进行中的请求结果照常推完，总结标记「已停止」。
- **关闭浏览器**：页面全部关闭超过 45 秒，进程自动退出，不会在后台残留（服务器常驻加 `-auto-exit=false`）。

## 服务器侧版本核对

4.x 无法远程判定补丁级别，到服务器侧取一次 `mscorlib.dll` 的 `ProductVersion`：

```powershell
(Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll").VersionInfo.ProductVersion
```

粘贴到页面「服务器侧版本核对」面板，或写成文件喂给 `-versions`：

```
10.1.2.3	4.8.4813.0
10.1.2.4	4.8.4526.0
10.1.2.6	win11-26h2 4.8.10011.0
```

内置修复版本表：

| 分支 | 修复版本 |
|---|---|
| 3.5 | 2.0.50727.9192 |
| 4.6.2 / 4.7 / 4.7.1 / 4.7.2 | 4.7.4152.0 |
| 4.8 | 4.8.4813.0 |
| 4.8.1 | 4.8.9366.0（Win11 26H2 为 4.8.10011.0） |

---

## 本地靶场（无外部目标时练习）

```bash
# 终端 A：启动模拟 IIS（vuln / patched / core / waf 四种模式）
./cve-2026-142748-scan -lab -lab-mode vuln -lab-addr 127.0.0.1:18301

# 终端 B：按正常流程排查
printf 'http://127.0.0.1:18301/xysf/login.aspx\n' > lab.txt
./cve-2026-142748-scan -in lab.txt -poc -poc-ack -v
```

---

## 合规声明

1. 本工具仅用于**已获授权**的安全测试、漏洞排查与整改验证。
2. 使用前必须取得目标系统所有者的**书面授权**；禁止对未授权目标进行扫描或注入验证。
3. 使用本工具产生的任何行为与后果由使用者自行承担，与工具作者无关。
4. 请遵守所在国家/地区的法律法规。

PoC 即使无破坏性，也是向目标发送攻击特征请求，未授权即违法。
