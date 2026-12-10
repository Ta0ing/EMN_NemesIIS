package main

// Web 排查页面：单文件 SSE 服务，复用 probe() 的指纹逻辑。
//
//	启动： ./cve-2026-142748-scan -web            # http://127.0.0.1:7777
//	对外： ./cve-2026-142748-scan -web -addr :7777
//
// 页面只做被动指纹识别，不发送任何漏洞利用载荷。

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed index.html
var indexHTML []byte

//go:embed logo.ico
var logoICO []byte

//go:embed bg.png
var bgPNG []byte

// maxWebTargets Web 单次排查的目标上限（展开后）。超出部分截断并在结果中明确提示。
const maxWebTargets = 100000

// 页面心跳：浏览器关闭后超过该时间无心跳，自动退出进程，避免后台残留。
const heartbeatTimeout = 45 * time.Second

var lastHeartbeat atomic.Int64 // 最近一次页面活动（打开页面或心跳）
var pageActivated atomic.Bool  // 是否已有页面连上过（未连过不启用自动退出）

func touchHeartbeat() {
	lastHeartbeat.Store(time.Now().UnixNano())
	pageActivated.Store(true)
}

type scanRequest struct {
	URLs        string `json:"urls"`
	Concurrency int    `json:"concurrency"`
	TimeoutMS   int    `json:"timeoutMs"`
	Retries     int    `json:"retries"`
	Insecure    bool   `json:"insecure"`
	Fallback    bool   `json:"fallback"`
	NoProxy     bool   `json:"noproxy"`
	Ports       string `json:"ports"`
	UA          string `json:"ua"`
}

type sseEvent struct {
	Type      string         `json:"type"`
	Total     int            `json:"total,omitempty"`
	Dup       int            `json:"dup,omitempty"`
	Result    *Result        `json:"result,omitempty"`
	Summary   *summaryCounts `json:"summary,omitempty"`
	ElapsedMS int64          `json:"elapsedMs,omitempty"`
	Message   string         `json:"message,omitempty"`
}

type summaryCounts struct {
	Total      int            `json:"total"`
	Affected   int            `json:"affected"`
	Counts     map[string]int `json:"counts"`
	ElapsedMS  int64          `json:"elapsedMs"`
	Truncated  int            `json:"truncated,omitempty"`
	Cancelled  bool           `json:"cancelled,omitempty"`
	Duplicates int            `json:"duplicates"`
}

func runWeb(addr string, ctx context.Context, autoExit bool) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		touchHeartbeat()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("/logo.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(logoICO)
	})
	mux.HandleFunc("/bg.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(bgPNG)
	})
	mux.HandleFunc("/api/scan", handleScan)
	mux.HandleFunc("/api/scan/stop", handleScanStop)
	mux.HandleFunc("/api/versions", handleVersions)
	mux.HandleFunc("/api/poc", handlePoC)
	mux.HandleFunc("/api/poc/all", handlePoCAll)
	mux.HandleFunc("/api/history", handleHistory)
	mux.HandleFunc("/api/settings", handleSettings)
	mux.HandleFunc("/api/heartbeat", handleHeartbeat)

	if !strings.Contains(addr, ":") {
		addr = ":" + addr
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(os.Stderr, "[web] ", log.LstdFlags),
	}
	log.Printf("易网管智能检测-NemesIIS 页面已启动: http://%s", displayAddr(addr))
	if !isLoopbackAddr(addr) {
		log.Printf("[web] 警告：监听地址 %s 不是本机回环地址，页面与 API 均无鉴权，任何能访问该端口的人都可发起扫描或 PoC。仅用于受控内网，切勿直接暴露到公网。", addr)
	}
	if autoExit {
		log.Printf("[web] 页面全部关闭超过 %s 后将自动退出（服务器常驻请加 -auto-exit=false）", heartbeatTimeout)
		go watchHeartbeat(ctx, srv)
	}
	// Ctrl+C / SIGTERM：优雅关闭，等进行中的请求收尾
	var shuttingDown atomic.Bool
	go func() {
		<-ctx.Done()
		if shuttingDown.Load() { // 心跳超时已走完关闭流程，不再重复打印
			return
		}
		log.Printf("收到退出信号，正在关闭 Web 服务…")
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err := srv.ListenAndServe()
	shuttingDown.Store(true) // main 返回时的 defer cancel 一定在此之后，不会误打印
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		const inUse = "address already in use"
		msg := err.Error()
		if strings.Contains(msg, inUse) || strings.Contains(msg, "bind: ") {
			fatalf("Web 服务启动失败: %v\n  端口 %s 已被占用，可改用其他端口，例如：\n    -addr 127.0.0.1:7778\n  查看占用进程：lsof -nP -iTCP:%s -sTCP:LISTEN", err, addr, portOf(addr))
		}
		fatalf("Web 服务启动失败: %v", err)
	}
	log.Printf("Web 服务已退出")
}

// handleHeartbeat 页面心跳：证明还有浏览器页面开着。
func handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	touchHeartbeat()
	w.WriteHeader(http.StatusNoContent)
}

// watchHeartbeat 页面全部关闭超过 heartbeatTimeout 后自动退出。
// 只有在至少打开过一次页面后才生效，避免刚启动还没来得及开浏览器就退出。
func watchHeartbeat(ctx context.Context, srv *http.Server) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !pageActivated.Load() {
				continue
			}
			if time.Since(time.Unix(0, lastHeartbeat.Load())) > heartbeatTimeout {
				log.Printf("页面已关闭超过 %s，自动退出", heartbeatTimeout)
				sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = srv.Shutdown(sctx)
				cancel()
				return
			}
		}
	}
}

// 当前进行中的扫描的取消函数（页面点「停止」时调用，优雅收尾而不是直接断开）
var (
	scanStopMu sync.Mutex
	scanStopFn context.CancelFunc
)

func handleScanStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "只支持 POST", http.StatusMethodNotAllowed)
		return
	}
	scanStopMu.Lock()
	fn := scanStopFn
	scanStopMu.Unlock()
	if fn != nil {
		fn()
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func portOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[i+1:]
	}
	return addr
}

func displayAddr(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	return addr
}

// isLoopbackAddr 判断监听地址是否只绑定在本机回环。
// 对外监听时页面无鉴权，需要显式告警。
func isLoopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	switch strings.ToLower(host) {
	case "", "localhost", "::1":
		return true
	}
	return strings.HasPrefix(host, "127.")
}

func handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "只支持 POST", http.StatusMethodNotAllowed)
		return
	}
	var req scanRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		http.Error(w, "请求体解析失败: "+err.Error(), http.StatusBadRequest)
		return
	}

	targets, _, dups := parseTargets([]byte(req.URLs), parsePorts(req.Ports))
	if strings.TrimSpace(req.Ports) != "" {
		_ = setSetting("ports", strings.TrimSpace(req.Ports))
	}
	if len(targets) == 0 {
		http.Error(w, "没有有效目标（每行一个 URL，# 开头为注释）", http.StatusBadRequest)
		return
	}
	truncated := 0
	if len(targets) > maxWebTargets {
		truncated = len(targets) - maxWebTargets
		targets = targets[:maxWebTargets]
	}

	cfg := &config{
		timeout:  clampDuration(req.TimeoutMS, 3000, 60000, 15000) * time.Millisecond,
		retries:  clampRange(req.Retries, 0, 3),
		insecure: req.Insecure,
		fallback: req.Fallback,
		noProxy:  req.NoProxy,
		ua:       strings.TrimSpace(req.UA),
	}
	if cfg.ua == "" {
		cfg.ua = defaultUA
	}
	conc := clampInt(req.Concurrency, 1, 64, 16)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "当前连接不支持流式输出", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	send := func(ev sseEvent) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	start := time.Now()
	if !send(sseEvent{Type: "start", Total: len(targets), Dup: dups}) {
		return
	}

	// 客户端断开或点「停止」都会取消 ctx；停止是优雅取消，进行中的请求结果仍会推完
	clientCtx := r.Context()
	ctx, cancel := context.WithCancel(clientCtx)
	scanStopMu.Lock()
	scanStopFn = cancel
	scanStopMu.Unlock()
	defer func() {
		scanStopMu.Lock()
		scanStopFn = nil
		scanStopMu.Unlock()
		cancel()
	}()
	results := make(chan Result, conc)
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)

	go func() {
		defer close(results)
		defer wg.Wait() // LIFO：先等在途 worker 全部结束再 close，防止 send on closed channel
		for i, t := range targets {
			select {
			case <-ctx.Done():
				return
			default:
			}
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(i int, t string) {
				defer wg.Done()
				defer func() { <-sem }()
				defer func() {
					if r := recover(); r != nil {
						log.Printf("[scan] panic target=%q: %v\n%s", t, r, debug.Stack())
						select {
						case results <- Result{Index: i + 1, Target: t, Verdict: VerdictUnreachable,
							Err: fmt.Sprintf("内部错误: %v", r)}:
						case <-clientCtx.Done():
						}
					}
				}()
				res := probe(cfg, i+1, t)
				// 只有客户端真正断开才丢弃结果；点「停止」时进行中的结果照常送达
				select {
				case results <- res:
				case <-clientCtx.Done():
				}
			}(i, t)
		}
	}()

	counts := make(map[string]int, 5)
	affected, received := 0, 0
	collected := make([]Result, 0, len(targets))
	for res := range results {
		received++
		counts[res.Verdict]++
		if res.affected() {
			affected++
		}
		collected = append(collected, res)
		r := res
		if !send(sseEvent{Type: "result", Result: &r}) {
			break // 客户端断开
		}
	}
	wg.Wait()

	if len(collected) > 0 {
		persistTask("web-scan", map[string]any{"urls": req.URLs, "results": collected})
	}

	cancelled := received < len(targets)
	send(sseEvent{
		Type: "done",
		Summary: &summaryCounts{
			Total:      len(targets),
			Affected:   affected,
			Counts:     counts,
			ElapsedMS:  time.Since(start).Milliseconds(),
			Truncated:  truncated,
			Cancelled:  cancelled,
			Duplicates: dups,
		},
		Message: "完成",
	})
}

func clampInt(v, lo, hi, def int) int {
	if v == 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// clampRange 夹紧到 [lo,hi]，0 是合法值（例如不重试）。
func clampRange(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampDuration(v, loMS, hiMS, defMS int) time.Duration {
	ms := clampInt(v, loMS, hiMS, defMS)
	return time.Duration(ms)
}

// ---------- 版本核对导入 ----------

type versionsRequest struct {
	Text string `json:"text"`
}

type versionHit struct {
	Host   string  `json:"host"`
	Impact *Impact `json:"impact,omitempty"`
	Error  string  `json:"error,omitempty"`
}

func handleVersions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "只支持 POST", http.StatusMethodNotAllowed)
		return
	}
	var req versionsRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		http.Error(w, "请求体解析失败: "+err.Error(), http.StatusBadRequest)
		return
	}
	entries := parseVersionLines(req.Text)
	if len(entries) == 0 {
		http.Error(w, "没有可解析的『主机 + 版本』行", http.StatusBadRequest)
		return
	}
	out := make([]versionHit, 0, len(entries))
	for _, e := range entries {
		imp, err := assessInput(e.Host, e.Payload)
		if err != nil {
			out = append(out, versionHit{Host: e.Host, Error: err.Error()})
			continue
		}
		hit := imp
		out = append(out, versionHit{Host: e.Host, Impact: &hit})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"items": out})
}

// ---------- PoC：单个 / 全部 ----------

type pocRequest struct {
	Ack       bool   `json:"ack"`
	TimeoutMS int    `json:"timeoutMs"`
	Insecure  bool   `json:"insecure"`
	NoProxy   bool   `json:"noproxy"`
	UA        string `json:"ua"`
	Aspx      string `json:"aspx"`
	HostHdr   string `json:"hosthdr"`
	Result    Result `json:"result"`
}

type pocAllRequest struct {
	Ack         bool     `json:"ack"`
	Concurrency int      `json:"concurrency"`
	TimeoutMS   int      `json:"timeoutMs"`
	Insecure    bool     `json:"insecure"`
	NoProxy     bool     `json:"noproxy"`
	UA          string   `json:"ua"`
	Aspx        string   `json:"aspx"`
	HostHdr     string   `json:"hosthdr"`
	Results     []Result `json:"results"`
}

func pocConfig(timeoutMS int, insecure, noProxy, ack bool, ua, aspx, hostHdr string) *config {
	if ua == "" {
		ua = defaultUA
	}
	return &config{
		timeout:       clampDuration(timeoutMS, 3000, 60000, 15000) * time.Millisecond,
		retries:       0,
		insecure:      insecure,
		noProxy:       noProxy,
		pocAck:        ack,
		pocAspx:       strings.TrimSpace(aspx),
		pocHostHeader: strings.TrimSpace(hostHdr),
		pocDots:       8,
		ua:            ua,
	}
}

func handlePoC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "只支持 POST", http.StatusMethodNotAllowed)
		return
	}
	var req pocRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "请求体解析失败: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !req.Ack {
		http.Error(w, "PoC 验证需要先确认授权", http.StatusForbidden)
		return
	}
	cfg := pocConfig(req.TimeoutMS, req.Insecure, req.NoProxy, true, req.UA, req.Aspx, req.HostHdr)
	ctx, cancel := context.WithTimeout(r.Context(), cfg.timeout*4)
	defer cancel()
	poc := RunPoC(ctx, cfg, req.Result)
	impact := impactFromPoC(req.Result.Impact, poc)

	persistTask("poc", map[string]any{"target": req.Result.Target, "poc": poc, "impact": impact})

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"index": req.Result.Index, "poc": poc, "impact": impact})
}

func handlePoCAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "只支持 POST", http.StatusMethodNotAllowed)
		return
	}
	var req pocAllRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&req); err != nil {
		http.Error(w, "请求体解析失败: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !req.Ack {
		http.Error(w, "PoC 验证需要先确认授权", http.StatusForbidden)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "当前连接不支持流式输出", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")

	cfg := pocConfig(req.TimeoutMS, req.Insecure, req.NoProxy, true, req.UA, req.Aspx, req.HostHdr)
	conc := clampInt(req.Concurrency, 1, 8, 3)

	results := make([]*Result, len(req.Results))
	for i := range req.Results {
		results[i] = &req.Results[i]
	}

	start := time.Now()
	var mu sync.Mutex
	send := func(v any) bool {
		b, err := json.Marshal(v)
		if err != nil {
			return false
		}
		_, err = fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
		return err == nil
	}

	total := 0
	for _, res := range results {
		if pocEligible(*res) {
			total++
		}
	}
	send(map[string]any{"type": "start", "total": total})
	if total == 0 {
		send(map[string]any{"type": "done", "message": "没有满足条件的目标（需 ASP.NET 指纹且结论为确实/疑似）"})
		return
	}

	done := 0
	runPoCAllWithTransport(cfg, results, conc, func(res *Result) {
		mu.Lock()
		done++
		mu.Unlock()
		send(map[string]any{"type": "poc", "index": res.Index, "poc": res.PoC, "impact": res.Impact, "done": done, "total": total})
	})

	pocResults := make([]map[string]any, 0, len(results))
	for _, res := range results {
		pocResults = append(pocResults, map[string]any{"index": res.Index, "target": res.Target, "poc": res.PoC, "impact": res.Impact})
	}
	if len(pocResults) > 0 {
		persistTask("poc-all", map[string]any{"results": pocResults})
	}

	send(map[string]any{"type": "done", "total": total, "elapsedMs": time.Since(start).Milliseconds()})
}

// ---------- 历史任务（加密 SQLite） ----------

func handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		http.Error(w, "只支持 GET / DELETE", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			http.Error(w, "无效的 id", http.StatusBadRequest)
			return
		}
		if err := deleteTask(id); err != nil {
			http.Error(w, "删除失败: "+err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		return
	}

	// GET
	if idStr := r.URL.Query().Get("id"); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			http.Error(w, "无效的 id", http.StatusBadRequest)
			return
		}
		kind, raw, err := getTask(id)
		if err != nil {
			http.Error(w, "读取失败: "+err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "kind": kind, "data": raw})
		return
	}

	items, err := listTasks()
	if err != nil {
		http.Error(w, "读取失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
}

// ---------- 设置（存 SQLite） ----------

func handleSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == http.MethodPost {
		var req struct {
			Ports string `json:"ports"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			http.Error(w, "请求体解析失败: "+err.Error(), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.Ports) != "" {
			if err := setSetting("ports", strings.TrimSpace(req.Ports)); err != nil {
				http.Error(w, "保存失败: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		return
	}
	ports := ""
	if v, ok := getSetting("ports"); ok {
		ports = v
	}
	if ports == "" {
		ports = joinPorts(defaultPorts)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ports": ports})
}
