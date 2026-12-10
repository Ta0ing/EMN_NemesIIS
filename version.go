package main

// 版本判定：把"远程指纹"与"服务器侧版本"都折算成 CVE-2026-142748 的影响结论。
//
// 影响版本（MSRC / 公告原文）：
//
//	.NET Framework 3.5                        < 2.0.50727.9192
//	.NET Framework 4.6.2 / 4.7 / 4.7.1 / 4.7.2 < 4.7.4152.0
//	.NET Framework 4.8                        < 4.8.4813.0
//	.NET Framework 4.8.1                      < 4.8.9366.0   (Win11 26H2: < 4.8.10011.0)
//
// 结论分层（与界面一致）：
//
//	CONFIRMED     确实受影响
//	LIKELY        疑似受影响（远程无法定补丁级别，或仅命中前置条件）
//	NOT_AFFECTED  不受影响（非 ASP.NET / Core / 版本已达修复线）
//	UNKNOWN       信息不足
//	UNREACHABLE   不可达

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	LevelConfirmed   = "CONFIRMED"
	LevelLikely      = "LIKELY"
	LevelNotAffected = "NOT_AFFECTED"
	LevelUnknown     = "UNKNOWN"
	LevelUnreachable = "UNREACHABLE"
)

// Impact 是"是否受本 CVE 影响"的结论，与可达性/指纹判定分离。
type Impact struct {
	Level   string   `json:"level"`
	Branch  string   `json:"branch,omitempty"`  // 3.5 / 4.6.2~4.7.2 / 4.8 / 4.8.1
	Version string   `json:"version,omitempty"` // 已知的 .NET Framework 版本
	Fixed   string   `json:"fixed,omitempty"`   // 对应分支的修复版本
	Source  string   `json:"source,omitempty"`  // remote / server / poc
	Reasons []string `json:"reasons,omitempty"`
}

func (i Impact) Label() string {
	switch i.Level {
	case LevelConfirmed:
		return "确实受影响"
	case LevelLikely:
		return "疑似受影响"
	case LevelNotAffected:
		return "不受影响"
	case LevelUnreachable:
		return "不可达"
	default:
		return "未知"
	}
}

var verRe = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)

// parseVer 解析 "4.8.4813.0" / "2.0.50727.9192" 这类版本号，缺省位补 0。
func parseVer(s string) ([4]int, bool) {
	var v [4]int
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	if !verRe.MatchString(s) {
		return v, false
	}
	parts := strings.Split(s, ".")
	for i := 0; i < len(parts) && i < 4; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func cmpVer(a, b [4]int) int {
	for i := 0; i < 4; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// branchOf 依据版本号判断所属修复分支（4.8 与 4.8.1 以 build 段 9000 为分界）。
func branchOf(v [4]int) (branch, fixed string) {
	switch {
	case v[0] == 2 && v[1] == 0 && v[2] == 50727:
		return "3.5", "2.0.50727.9192"
	case v[0] == 4 && (v[1] == 6 || v[1] == 7):
		return "4.6.2~4.7.2", "4.7.4152.0"
	case v[0] == 4 && v[1] == 8 && v[2] >= 9000:
		return "4.8.1", "4.8.9366.0"
	case v[0] == 4 && v[1] == 8:
		return "4.8", "4.8.4813.0"
	case v[0] == 4 && v[1] == 5:
		return "4.5.x（不在 4.x 修复列表内）", ""
	}
	return "", ""
}

// Release 键（HKLM\...\NDP\v4\Full\Release）→ 分支。仅能定位分支，无法定位补丁。
var releaseBranches = []struct {
	release int
	branch  string
}{
	{533325, "4.8.1"}, {533320, "4.8.1"},
	{528372, "4.8"}, {528209, "4.8"}, {528049, "4.8"}, {528040, "4.8"},
	{461814, "4.7.2"}, {461808, "4.7.2"},
	{461310, "4.7.1"}, {461308, "4.7.1"},
	{460805, "4.7"}, {460798, "4.7"},
	{394806, "4.6.2"}, {394802, "4.6.2"},
	{394271, "4.6.1"}, {394254, "4.6.1"},
	{393297, "4.6"}, {393295, "4.6"},
	{379893, "4.5.2"},
	{378758, "4.5.1"}, {378675, "4.5.1"},
	{378389, "4.5"},
}

func branchFromRelease(n int) (string, bool) {
	for _, r := range releaseBranches {
		if r.release == n {
			return r.branch, true
		}
	}
	return "", false
}

// assessVersion 用"确切版本"给出结论，用于服务器侧核对结果的导入。
// osHint 支持 "win11-26h2"，用于 4.8.1 的 4.8.10011.0 分支阈值。
func assessVersion(verStr, osHint string) (Impact, error) {
	v, ok := parseVer(verStr)
	if !ok {
		return Impact{}, fmt.Errorf("无法解析版本号 %q（示例：4.8.4813.0 / 2.0.50727.9192）", verStr)
	}
	branch, fixed := branchOf(v)
	imp := Impact{Branch: branch, Version: verStr, Fixed: fixed, Source: "server"}
	if branch == "" {
		imp.Level = LevelUnknown
		imp.Reasons = []string{"版本号不在已知修复分支内，请人工核对 MSRC 公告"}
		return imp, nil
	}
	// 4.5.x 已停止支持，不在 2026-12 修复列表；保守标记为未知
	if branch != "3.5" && branch != "4.6.2~4.7.2" && branch != "4.8" && branch != "4.8.1" {
		imp.Level = LevelUnknown
		imp.Reasons = []string{"该分支不在公告的修复版本表中，需人工确认"}
		return imp, nil
	}

	fv, _ := parseVer(fixed)
	if cmpVer(v, fv) < 0 {
		imp.Level = LevelConfirmed
		imp.Reasons = []string{fmt.Sprintf("%s 分支：%s < 修复版本 %s", branch, verStr, fixed)}
		return imp, nil
	}

	// 4.8.1 在 Windows 11 26H2 上的修复线是 4.8.10011.0
	if branch == "4.8.1" {
		hard, _ := parseVer("4.8.10011.0")
		if cmpVer(v, hard) < 0 {
			if strings.EqualFold(osHint, "win11-26h2") {
				imp.Level = LevelConfirmed
				imp.Reasons = []string{fmt.Sprintf("Windows 11 26H2 的 4.8.1 修复线为 4.8.10011.0，当前 %s < 该版本", verStr)}
				return imp, nil
			}
			imp.Level = LevelNotAffected
			imp.Reasons = []string{
				fmt.Sprintf("4.8.1 分支：%s ≥ 4.8.9366.0", verStr),
				"若目标为 Windows 11 26H2，修复线为 4.8.10011.0，需按该阈值复核",
			}
			return imp, nil
		}
	}

	imp.Level = LevelNotAffected
	imp.Reasons = []string{fmt.Sprintf("%s 分支：%s ≥ 修复版本 %s", branch, verStr, fixed)}
	return imp, nil
}

// assessInput 解析"服务器侧核对"输入中的一行：主机 + 版本/Release 键。
// 支持：
//
//	host  4.8.4813.0
//	host  528372          (Release 键)
//	host  release=528372
//	host  win11-26h2 4.8.10011.0
func assessInput(host, payload string) (Impact, error) {
	payload = strings.TrimSpace(payload)
	fields := strings.Fields(payload)
	osHint := ""
	var raw string
	for _, f := range fields {
		lf := strings.ToLower(f)
		if strings.HasPrefix(lf, "release=") {
			raw = strings.TrimPrefix(lf, "release=")
			continue
		}
		if lf == "win11-26h2" || lf == "win11" {
			osHint = "win11-26h2"
			continue
		}
		raw = f
	}
	if raw == "" {
		return Impact{}, fmt.Errorf("未找到版本或 Release 值")
	}
	if n, err := strconv.Atoi(raw); err == nil {
		branch, ok := branchFromRelease(n)
		if !ok {
			return Impact{}, fmt.Errorf("未知的 Release 键 %d", n)
		}
		return Impact{
			Level:  LevelUnknown,
			Branch: branch,
			Source: "server",
			Reasons: []string{
				fmt.Sprintf("Release 键 %d → %s 分支", n, branch),
				"Release 键只能定位分支，补丁级别请用 ProductVersion（mscorlib.dll 文件版本）",
			},
		}, nil
	}
	return assessVersion(raw, osHint)
}
