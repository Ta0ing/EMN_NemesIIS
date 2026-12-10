package main

import "testing"

func TestCIDRSkipsNetworkBroadcast(t *testing.T) {
	// /24 应跳过 .0 和 .255 → 254 个 IP
	targets, _, _ := parseTargets([]byte("192.168.1.0/24"), []int{80})
	if len(targets) != 254 {
		t.Fatalf("/24 应为 254 个目标（跳网络号/广播），实际 %d", len(targets))
	}
	// /31 两个地址都是主机（RFC 3021）
	targets, _, _ = parseTargets([]byte("192.168.1.0/31"), []int{80})
	if len(targets) != 2 {
		t.Fatalf("/31 应为 2 个目标，实际 %d", len(targets))
	}
	// /32 一个
	targets, _, _ = parseTargets([]byte("192.168.1.1/32"), []int{80})
	if len(targets) != 1 {
		t.Fatalf("/32 应为 1 个目标，实际 %d", len(targets))
	}
	// 范围包含两端
	targets, _, _ = parseTargets([]byte("192.168.1.1-192.168.1.10"), []int{80})
	if len(targets) != 10 {
		t.Fatalf("范围应为 10 个目标，实际 %d", len(targets))
	}
}
