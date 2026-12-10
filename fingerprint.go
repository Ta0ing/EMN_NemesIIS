package main

// 指纹识别：只依据一次普通 GET 的响应头 / Cookie / 正文片段 / 最终 URL 推导。
// 不发送任何漏洞利用载荷。

import (
	"fmt"
	"strconv"
	"strings"
)

// Fingerprint 是本工具"给出的指纹"。
type Fingerprint struct {
	IIS        string   `json:"iis,omitempty"`         // Server: Microsoft-IIS/10.0 → 10.0
	AspNetCLR  string   `json:"aspnet_clr,omitempty"`  // X-AspNet-Version
	AspNetMVC  string   `json:"aspnet_mvc,omitempty"`  // X-AspNetMvc-Version
	HttpAPI    string   `json:"httpapi,omitempty"`     // Server: Microsoft-HTTPAPI/2.0
	PoweredBy  string   `json:"powered_by,omitempty"`  // X-Powered-By
	Products   []string `json:"products,omitempty"`    // Exchange OWA / SharePoint / WSUS / AD FS / RD Web / Citrix
	Cookies    []string `json:"cookies,omitempty"`     // 关键 Cookie（SessionId / ASPXAUTH / ...）
	ViewState  bool     `json:"viewstate,omitempty"`   // __VIEWSTATE 等 Web Forms 标记
	Compiled   bool     `json:"compiled,omitempty"`    // 命中动态编译相关的响应特征（错误页/编译信息）
	LegacyPath string   `json:"legacy_path,omitempty"` // PoC 前置：旧版路径处理是否接受 /.../.../
	Cookieless string   `json:"cookieless,omitempty"`  // PoC 前置：aspnet_filter.dll (X(A)) 是否生效
	Signals    []string `json:"signals,omitempty"`     // 原始证据
}

func (f Fingerprint) Empty() bool {
	return f.IIS == "" && f.AspNetCLR == "" && len(f.Signals) == 0 && len(f.Products) == 0
}

// Summary 给表格用的单行摘要。
func (f Fingerprint) Summary() string {
	var parts []string
	if f.IIS != "" {
		parts = append(parts, "IIS "+f.IIS)
	}
	if f.AspNetCLR != "" {
		parts = append(parts, "ASP.NET "+f.AspNetCLR)
	}
	if f.AspNetMVC != "" {
		parts = append(parts, "MVC "+f.AspNetMVC)
	}
	if f.HttpAPI != "" && f.IIS == "" {
		parts = append(parts, "HTTPAPI "+f.HttpAPI)
	}
	if len(f.Products) > 0 {
		parts = append(parts, strings.Join(f.Products, "/"))
	}
	if f.Cookieless != "" {
		parts = append(parts, "cookieless:"+f.Cookieless)
	}
	if f.LegacyPath != "" {
		parts = append(parts, "legacy:"+f.LegacyPath)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " · ")
}

type fingerInput struct {
	header     map[string]string
	cookies    []string
	bodySample string
	finalURL   string
	markers    []string
	status     int
}

var productRules = []struct {
	name string
	test func(in *fingerInput) bool
}{
	{"Exchange OWA", func(in *fingerInput) bool {
		return in.header["x-owa-version"] != "" || strings.Contains(strings.ToLower(in.finalURL), "/owa/")
	}},
	{"Exchange ECP", func(in *fingerInput) bool {
		return strings.Contains(strings.ToLower(in.finalURL), "/ecp/")
	}},
	{"SharePoint", func(in *fingerInput) bool {
		return in.header["microsoftsharepointteamservices"] != "" ||
			in.header["x-sharepointhealthscore"] != "" ||
			strings.Contains(strings.ToLower(in.bodySample), "_layouts/15") ||
			strings.Contains(strings.ToLower(in.bodySample), "microsoftsharepointteamservices")
	}},
	{"WSUS", func(in *fingerInput) bool {
		u := strings.ToLower(in.finalURL) + " " + strings.ToLower(in.bodySample)
		return strings.Contains(u, "/selfupdate") || strings.Contains(u, "clientwebservice") ||
			strings.Contains(u, "wsus")
	}},
	{"AD FS", func(in *fingerInput) bool {
		return strings.Contains(strings.ToLower(in.finalURL), "/adfs/") ||
			strings.Contains(strings.ToLower(in.bodySample), "adfs") ||
			strings.Contains(strings.ToLower(in.finalURL), "/adfs/ls")
	}},
	{"RD Web Access", func(in *fingerInput) bool {
		return strings.Contains(strings.ToLower(in.finalURL), "/rdweb")
	}},
	{"Citrix StoreFront", func(in *fingerInput) bool {
		return strings.Contains(strings.ToLower(in.finalURL), "/citrix/storeweb") ||
			strings.Contains(strings.ToLower(in.bodySample), "citrix")
	}},
}

func buildFingerprint(in *fingerInput) Fingerprint {
	fp := Fingerprint{
		IIS:       iisVersion(in.header["server"]),
		HttpAPI:   httpapiVersion(in.header["server"]),
		AspNetCLR: strings.TrimSpace(in.header["x-aspnet-version"]),
		AspNetMVC: strings.TrimSpace(in.header["x-aspnetmvc-version"]),
		PoweredBy: strings.TrimSpace(in.header["x-powered-by"]),
		Cookies:   keyCookies(in.cookies),
	}

	if fp.IIS != "" {
		fp.Signals = append(fp.Signals, "Server: Microsoft-IIS/"+fp.IIS)
	}
	if fp.AspNetCLR != "" {
		fp.Signals = append(fp.Signals, "X-AspNet-Version: "+fp.AspNetCLR)
	}
	if fp.AspNetMVC != "" {
		fp.Signals = append(fp.Signals, "X-AspNetMvc-Version: "+fp.AspNetMVC)
	}
	if fp.PoweredBy != "" {
		fp.Signals = append(fp.Signals, "X-Powered-By: "+fp.PoweredBy)
	}
	for _, c := range fp.Cookies {
		fp.Signals = append(fp.Signals, "Cookie: "+c)
	}

	vsMarkers := []string{"__VIEWSTATE", "__EVENTVALIDATION", "__VIEWSTATEGENERATOR"}
	for _, m := range in.markers {
		for _, vm := range vsMarkers {
			if m == vm {
				fp.ViewState = true
			}
		}
		if m == "WebResource.axd" || m == "ScriptResource.axd" {
			fp.Signals = append(fp.Signals, "正文含 "+m)
		}
	}
	if fp.ViewState {
		fp.Signals = append(fp.Signals, "正文含 __VIEWSTATE（ASP.NET Web Forms）")
	}

	low := strings.ToLower(in.bodySample)
	if strings.Contains(low, "temporary asp.net files") || strings.Contains(low, "compilation error") ||
		strings.Contains(low, "compilermessage") || strings.Contains(low, "vbc.exe") ||
		strings.Contains(low, "bc30516") || strings.Contains(low, "system.web.httpcompileexception") {
		fp.Compiled = true
		fp.Signals = append(fp.Signals, "响应含 ASP.NET 动态编译特征")
	}

	for _, r := range productRules {
		if r.test(in) {
			fp.Products = append(fp.Products, r.name)
		}
	}
	return fp
}

func iisVersion(server string) string {
	return versionAfter(server, "Microsoft-IIS/")
}

func httpapiVersion(server string) string {
	return versionAfter(server, "Microsoft-HTTPAPI/")
}

func versionAfter(server, prefix string) string {
	idx := strings.Index(strings.ToLower(server), strings.ToLower(prefix))
	if idx < 0 {
		return ""
	}
	rest := server[idx+len(prefix):]
	end := len(rest)
	for i, r := range rest {
		if r == ' ' || r == ',' || r == ';' || r == ')' {
			end = i
			break
		}
	}
	return strings.TrimSpace(rest[:end])
}

var keyCookieNames = map[string]bool{
	"ASP.NET_SessionId":   true,
	".ASPXAUTH":           true,
	".ASPXANONYMOUS":      true,
	".AspNet.Cookies":     true,
	".AspNetCore.Session": true,
	"FedAuth":             true,
	"CsrfToken":           true,
}

func keyCookies(all []string) []string {
	var out []string
	for _, c := range all {
		if keyCookieNames[c] {
			out = append(out, c)
		}
	}
	return out
}

// assessRemote 仅凭远程指纹给出初步结论。
func (r *Result) assessRemote() Impact {
	switch r.Verdict {
	case VerdictUnreachable:
		return Impact{Level: LevelUnreachable, Source: "remote", Reasons: []string{"目标不可达，未能取得任何 ASP.NET 指纹"}}
	case VerdictDotnetCore:
		return Impact{Level: LevelNotAffected, Source: "remote", Reasons: []string{"ASP.NET Core / Kestrel：article 明确指出该缺陷不影响 ASP.NET Core"}}
	case VerdictNotAspnet:
		return Impact{Level: LevelNotAffected, Source: "remote", Reasons: []string{"未发现 IIS + 经典 ASP.NET 特征，不在影响面内"}}
	}

	clr := strings.TrimSpace(r.Fingerprint.AspNetCLR)
	imp := Impact{Source: "remote"}

	// 3.5 分支：X-AspNet-Version 就是 2.0.50727.<补丁号>，可远程直接判定
	if strings.HasPrefix(clr, "2.0.50727") {
		if v, ok := parseVer(clr); ok {
			imp.Branch, imp.Version, imp.Fixed = "3.5", clr, "2.0.50727.9192"
			if v[3] < 9192 {
				imp.Level = LevelConfirmed
				imp.Reasons = []string{fmt.Sprintf("X-AspNet-Version=%s（build %d）< 2.0.50727.9192，3.5 分支明确未修复", clr, v[3])}
				return imp
			}
			imp.Level = LevelNotAffected
			imp.Reasons = []string{fmt.Sprintf("X-AspNet-Version=%s（build %d）≥ 2.0.50727.9192，3.5 分支已修复", clr, v[3])}
			return imp
		}
	}

	// 4.x：CLR 版本固定为 4.0.30319，无法远程判定补丁级别
	if strings.HasPrefix(clr, "4.0.30319") {
		imp.Branch = "4.x（CLR 4.0.30319）"
		imp.Level = LevelLikely
		imp.Reasons = []string{
			"IIS + 经典 ASP.NET 已确认，落在影响面内",
			"X-AspNet-Version=4.0.30319 是 CLR 版本，4.6.2/4.7/4.7.1/4.7.2/4.8/4.8.1 都一样，无法远程判定补丁级别",
			"需服务器侧核对 mscorlib.dll 的 ProductVersion（或用 -versions 导入后重新判定）",
		}
		return imp
	}

	// 有 ASP.NET 特征但版本头异常/缺失
	if clr != "" {
		imp.Branch = clr
		imp.Level = LevelLikely
		imp.Reasons = []string{"X-AspNet-Version=" + clr + "，不在已知修复分支表内，需人工确认"}
		return imp
	}
	imp.Level = LevelLikely
	imp.Branch = "4.x（未取到版本头）"
	imp.Reasons = []string{
		"存在 IIS / .aspx 特征，但未返回 X-AspNet-Version，需进一步确认",
	}
	return imp
}

// mergeServerImpact：服务器侧版本核对结果优先，但站点本身若已确认不是经典 ASP.NET，
// 不能因为"整台机器装了旧版框架"就改判为受影响——只补一条机器级风险提示。
func mergeServerImpact(remote Impact, server *Impact) Impact {
	if server == nil {
		return remote
	}
	if remote.Level == LevelNotAffected && remote.Source == "remote" {
		out := remote
		out.Reasons = append(append([]string{}, remote.Reasons...),
			"服务器侧 .NET Framework 版本："+orDash(compactJoin(" ", server.Branch, server.Version))+"（低于该分支修复线 "+server.Fixed+"）",
			"注意：本目标站点本身不是经典 ASP.NET，故站点结论仍为不受影响；同机其他 ASP.NET 应用需单独核对")
		return out
	}
	merged := *server
	merged.Source = "server"
	if remote.Level == LevelUnreachable {
		merged.Reasons = append(merged.Reasons, "该目标当前远程不可达，结论仅依据服务器侧版本")
	}
	return merged
}

// impactFromPoC 把 PoC 结论并入影响判定。
// 只有"注入确认"能升级为确实受影响；未复现/被拦截不下调等级（探测面有限）。
func impactFromPoC(base Impact, poc *PoCResult) Impact {
	if poc == nil {
		return base
	}
	out := base
	switch poc.Status {
	case PoCInjectionConfirmed:
		if base.Level != LevelConfirmed {
			out.Level = LevelConfirmed
			out.Source = "poc"
		}
		out.Reasons = dedupAppend(out.Reasons, "代码执行验证通过：注入的 Shared Sub New 已执行并回显 NEMESIIS-RCE:<token>:<主机名>")
	case PoCInjectionSuspect:
		out.Reasons = dedupAppend(out.Reasons, "注入验证疑似：返回 ASP.NET 错误但未回显执行标记，需人工复核")
	case PoCPatched:
		out.Reasons = dedupAppend(out.Reasons, "注入验证未复现（可能已修复、无可达 VB 页面或被前置条件挡住），等级不下调")
	case PoCBlocked:
		out.Reasons = dedupAppend(out.Reasons, "注入验证被拦截层拒绝，无法远程判定")
	case PoCError:
		out.Reasons = dedupAppend(out.Reasons, "注入验证失败："+poc.Message)
	}
	if poc.Precheck.LegacyPath == "接受" {
		out.Reasons = dedupAppend(out.Reasons, "前置条件：旧版路径处理（targetFramework < 4.6.2）在响应上表现为接受 ... 遍历")
	}
	return out
}

func dedupAppend(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

// 供 CLI 打印用
func impactShort(i Impact) string {
	s := i.Label()
	if i.Branch != "" {
		s += " | " + i.Branch
	}
	if i.Fixed != "" {
		s += " → 修复 " + i.Fixed
	}
	return s
}

func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}
