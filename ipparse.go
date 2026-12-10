package main

// 目标清单展开：支持单个 IP / CIDR 段 / a-b 范围，IPv4 与 IPv6 都支持。
// 对裸 IP（不带 scheme 与端口）按常用端口列表展开，内网排查时可先扫 top 端口。

import (
	"bytes"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
)

// maxExpandTargets 单个 CIDR / 范围最多展开的 IP 数量，避免误填超大段导致内存爆炸。
const maxExpandTargets = 65536

// defaultPorts 裸 IP 默认先探测的常用端口（可用 -ports / 页面端口框覆盖）。
var defaultPorts = []int{80, 443, 8080, 8443, 8000, 8888, 9090, 3000, 5000, 7001}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// storedPorts 从 SQLite 设置表读取默认端口；读不到则回退内置列表。
func storedPorts() []int {
	if v, ok := getSetting("ports"); ok && strings.TrimSpace(v) != "" {
		if p := parsePorts(v); len(p) > 0 {
			return p
		}
	}
	return append([]int(nil), defaultPorts...)
}

// parsePorts 解析逗号分隔的端口列表；空时读取 SQLite 里保存的默认端口，全非法时回退内置列表。
func parsePorts(s string) []int {
	if strings.TrimSpace(s) == "" {
		return storedPorts()
	}
	var out []int
	seen := map[int]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	if len(out) == 0 {
		return storedPorts()
	}
	return out
}

// expandTargetLine 把一行目标展开成若干 URL；裸 IP 会按端口列表展开。
func expandTargetLine(line string, ports []int) []string {
	line = strings.TrimSpace(line)
	if strings.Contains(line, "://") {
		return []string{line}
	}
	// CIDR：192.168.1.0/24 或 fe80::/120
	if ip, ipnet, err := net.ParseCIDR(line); err == nil {
		return expandCIDR(ip, ipnet, ports)
	}
	// 范围：192.168.1.1-192.168.1.254
	if i := strings.Index(line, "-"); i > 0 {
		a := net.ParseIP(strings.TrimSpace(line[:i]))
		b := net.ParseIP(strings.TrimSpace(line[i+1:]))
		if a != nil && b != nil {
			return expandRange(a, b, ports)
		}
	}
	// 单个 IP
	if ip := net.ParseIP(line); ip != nil {
		return ipPortURLs(ip, ports)
	}
	// 域名 / 其他原样
	return []string{line}
}

func ipHost(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return "[" + ip.String() + "]"
}

func ipPortURL(ip net.IP, port int) string {
	host := ipHost(ip)
	switch port {
	case 80:
		return "http://" + host
	case 443:
		return "https://" + host
	default:
		return "http://" + host + ":" + strconv.Itoa(port)
	}
}

func ipPortURLs(ip net.IP, ports []int) []string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, ipPortURL(ip, p))
	}
	return out
}

func expandCIDR(ip net.IP, ipnet *net.IPNet, ports []int) []string {
	ones, bits := ipnet.Mask.Size()
	switch bits {
	case 32: // IPv4
		if ones > 32 || (32-ones) > 16 { // 最多 /16，即 65536 个
			return nil
		}
		total := 1 << (32 - ones)
		base := binary.BigEndian.Uint32(ip.To4())
		lo, hi := 0, total
		if total >= 4 { // 跳过网络号与广播地址（/31、/32 按 RFC 3021 不跳）
			lo, hi = 1, total-1
		}
		out := make([]string, 0, (hi-lo)*len(ports))
		for i := lo; i < hi; i++ {
			b := make(net.IP, 4)
			binary.BigEndian.PutUint32(b, base+uint32(i))
			out = append(out, ipPortURLs(b, ports)...)
		}
		return out
	case 128: // IPv6，只展开 /112 及更小范围（最多 65536 个）
		if ones > 128 || (128-ones) > 16 {
			return nil
		}
		total := 1 << (128 - ones)
		cur := append(net.IP(nil), ip.To16()...)
		out := make([]string, 0, total*len(ports))
		for i := 0; i < total; i++ {
			out = append(out, ipPortURLs(cur, ports)...)
			for j := 15; j >= 0; j-- {
				cur[j]++
				if cur[j] != 0 {
					break
				}
			}
		}
		return out
	default:
		return nil
	}
}

func expandRange(a, b net.IP, ports []int) []string {
	if a4, b4 := a.To4(), b.To4(); a4 != nil && b4 != nil {
		start := binary.BigEndian.Uint32(a4)
		end := binary.BigEndian.Uint32(b4)
		if end < start {
			return nil
		}
		if uint64(end)-uint64(start)+1 > maxExpandTargets {
			return nil
		}
		out := []string{}
		for v := start; ; v++ {
			b := make(net.IP, 4)
			binary.BigEndian.PutUint32(b, v)
			out = append(out, ipPortURLs(b, ports)...)
			if v == end {
				break
			}
		}
		return out
	}
	a16, b16 := a.To16(), b.To16()
	if a16 == nil || b16 == nil || bytes.Compare(a16, b16) > 0 {
		return nil
	}
	out := []string{}
	cur := append(net.IP(nil), a16...)
	for {
		out = append(out, ipPortURLs(cur, ports)...)
		if bytes.Equal(cur, b16) {
			break
		}
		if len(out) >= maxExpandTargets*len(ports) {
			return nil
		}
		for j := 15; j >= 0; j-- {
			cur[j]++
			if cur[j] != 0 {
				break
			}
		}
	}
	return out
}
