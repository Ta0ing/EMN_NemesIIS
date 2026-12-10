package main

// 流水线：服务器侧版本导入、批量 PoC 调度。
// 两者都被 CLI 与 Web 复用。

import (
	"context"
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// versionEntry 是一行"主机 + 版本"的核对结果。
type versionEntry struct {
	Host    string
	Payload string
}

// parseVersionLines 解析：
//
//	host<TAB>4.8.4813.0
//	host  528372
//	https://host/path   4.8.4813.0 win11-26h2
func parseVersionLines(text string) []versionEntry {
	var out []versionEntry
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var host, payload string
		if i := strings.IndexAny(line, "\t"); i >= 0 {
			host, payload = line[:i], line[i+1:]
		} else {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			host = f[0]
			payload = strings.Join(f[1:], " ")
		}
		host = strings.TrimSpace(host)
		payload = strings.TrimSpace(payload)
		if host == "" || payload == "" {
			continue
		}
		out = append(out, versionEntry{Host: normalizeHost(host), Payload: payload})
	}
	return out
}

// normalizeHost 把 "https://a.b:8080/x/y" 归一成 "a.b:8080"，IPv6 去掉方括号。
func normalizeHost(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	return strings.ToLower(s)
}

// applyVersions 把核对结果合并进扫描结果（按 Host 精确匹配，其次按后缀匹配）。
func applyVersions(results []Result, text string) (int, []string) {
	entries := parseVersionLines(text)
	if len(entries) == 0 {
		return 0, []string{"没有可解析的『主机 + 版本』行"}
	}
	applied := 0
	var problems []string
	for _, e := range entries {
		imp, err := assessInput(e.Host, e.Payload)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", e.Host, err))
			continue
		}
		hit := false
		for i := range results {
			if hostMatches(strings.ToLower(results[i].Host), e.Host) {
				results[i].Impact = mergeServerImpact(results[i].Impact, &imp)
				hit = true
				applied++
			}
		}
		if !hit {
			problems = append(problems, fmt.Sprintf("%s: 列表中无该主机", e.Host))
		}
	}
	return applied, problems
}

func applyVersionFile(results []Result, path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	n, problems := applyVersions(results, string(b))
	for _, p := range problems {
		fmt.Fprintf(os.Stderr, "  ! %s\n", p)
	}
	return n, nil
}

// hostMatches 比对结果主机与核对条目的主机。
// 条目不带端口时，允许匹配同主机的任意端口；带端口时必须精确匹配；IPv6 先去掉方括号。
func hostMatches(resultHost, entryHost string) bool {
	resultHost = strings.TrimPrefix(strings.TrimSuffix(resultHost, "]"), "[")
	resultHost = strings.ToLower(resultHost)
	if resultHost == entryHost {
		return true
	}
	if strings.Contains(entryHost, ":") {
		return false
	}
	rh := resultHost
	if i := strings.LastIndex(rh, ":"); i > 0 {
		rh = rh[:i]
	}
	return rh == entryHost || strings.HasSuffix(rh, "."+entryHost)
}

// pocEligible 判断某条结果是否值得跑 PoC。
func pocEligible(r Result) bool {
	if r.Verdict != VerdictAspnetConfirmed && r.Verdict != VerdictAspnetSuspect {
		return false
	}
	return r.Impact.Level == LevelLikely || r.Impact.Level == LevelConfirmed
}

// runPoCAll 对满足条件的目标并发执行 PoC，并把结论回写进 Impact。
func runPoCAll(cfg *config, results []Result, conc int, quiet bool) {
	if conc < 1 {
		conc = 1
	}
	idx := make([]int, 0, len(results))
	for i := range results {
		if pocEligible(results[i]) {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		fmt.Fprintln(os.Stderr, "PoC：没有满足条件的目标（需 ASP.NET 指纹 且 结论为确实/疑似受影响）")
		return
	}
	fmt.Fprintf(os.Stderr, "PoC：对 %d 个目标执行注入验证（并发 %d）\n", len(idx), conc)

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var done int64
	var mu sync.Mutex
	for _, i := range idx {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[poc] panic target=%q: %v\n%s", results[i].Target, r, debug.Stack())
					poc := &PoCResult{Status: PoCError, Message: fmt.Sprintf("内部错误: %v", r), At: time.Now().Format(time.RFC3339)}
					results[i].PoC = poc
					results[i].Impact = impactFromPoC(results[i].Impact, poc)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout*3)
			defer cancel()
			poc := RunPoC(ctx, cfg, results[i])
			results[i].PoC = poc
			results[i].Impact = impactFromPoC(results[i].Impact, poc)
			if !quiet {
				mu.Lock()
				done++
				fmt.Fprintf(os.Stderr, "  [%d/%d] %-20s %s\n", done, len(idx), poc.Label(), results[i].Target)
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
}

// runPoCAllWithTransport 供 Web 复用（复用已有 transport 与结果切片指针）。
func runPoCAllWithTransport(cfg *config, results []*Result, conc int, onResult func(*Result)) {
	if conc < 1 {
		conc = 1
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for _, r := range results {
		if !pocEligible(*r) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(r *Result) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rcv := recover(); rcv != nil {
					log.Printf("[poc] panic target=%q: %v\n%s", r.Target, rcv, debug.Stack())
					poc := &PoCResult{Status: PoCError, Message: fmt.Sprintf("内部错误: %v", rcv), At: time.Now().Format(time.RFC3339)}
					r.PoC = poc
					r.Impact = impactFromPoC(r.Impact, poc)
					if onResult != nil {
						onResult(r)
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout*3)
			defer cancel()
			poc := RunPoC(ctx, cfg, *r)
			r.PoC = poc
			r.Impact = impactFromPoC(r.Impact, poc)
			if onResult != nil {
				onResult(r)
			}
		}(r)
	}
	wg.Wait()
}
