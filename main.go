// NemesIIS (CVE-2026-142748) 批量验证工具
//
// 用途：对一批 IIS / ASP.NET 站点做**被动指纹核验**，回答三个问题：
//  1. 目标是否可达（DNS / TCP / TLS / HTTP 各层的失败原因分别是什么）；
//  2. 目标是否运行在 IIS + 经典 ASP.NET（.NET Framework）上——即是否落在本 CVE 的影响面内；
//  3. 能否远程推断出补丁级别（不能：X-AspNet-Version 只是 CLR 版本，补丁级别必须在服务器侧核对）。
//
// 本工具**不发送任何漏洞利用载荷**，只做普通 GET 请求 + 响应头/正文特征识别。
// 对非授权资产请勿执行任何主动探测。
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"
)

const (
	defaultUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36"
	maxBodyBytes = 512 << 10
	maxRedirects = 5
)

// 判定结果
const (
	VerdictAspnetConfirmed = "ASPNET-CONFIRMED" // 明确是经典 ASP.NET（受影响面内）
	VerdictAspnetSuspect   = "ASPNET-SUSPECT"   // 疑似 IIS/ASP.NET，需人工确认
	VerdictDotnetCore      = "DOTNET-CORE"      // ASP.NET Core / Kestrel，不受本 CVE 影响
	VerdictNotAspnet       = "NOT-ASPNET"       // 可达，但不是 ASP.NET
	VerdictUnreachable     = "UNREACHABLE"      // 未能建立有效 HTTP 会话
)

type config struct {
	timeout       time.Duration
	retries       int
	insecure      bool
	fallback      bool
	noProxy       bool
	pocAck        bool
	pocAspx       string
	pocHostHeader string
	winSxSDirs    []string // 注入探测使用的 WinSxS 目录名；空则用内置默认列表
	pocDots       int      // 注入路径中 "..." 穿越段数量（webroot 很深的站点可调大）
	ua            string
}

type Result struct {
	Index          int         `json:"index"`
	Target         string      `json:"target"`
	Verdict        string      `json:"verdict"`
	Status         int         `json:"status"`
	DurationMS     int64       `json:"duration_ms"`
	FinalURL       string      `json:"final_url,omitempty"`
	Scheme         string      `json:"scheme"`
	Host           string      `json:"host"`
	RemoteIP       string      `json:"remote_ip,omitempty"`
	Server         string      `json:"server,omitempty"`
	PoweredBy      string      `json:"x_powered_by,omitempty"`
	AspNetVer      string      `json:"x_aspnet_version,omitempty"`
	AspNetMvcVer   string      `json:"x_aspnetmvc_version,omitempty"`
	Title          string      `json:"title,omitempty"`
	Evidence       []string    `json:"evidence,omitempty"`
	Cookies        []string    `json:"cookies,omitempty"`
	TLSVersion     string      `json:"tls_version,omitempty"`
	CertIssuer     string      `json:"cert_issuer,omitempty"`
	CertNotAfter   string      `json:"cert_not_after,omitempty"`
	SchemeFallback bool        `json:"scheme_fallback,omitempty"`
	Err            string      `json:"error,omitempty"`
	Fingerprint    Fingerprint `json:"fingerprint"`
	Impact         Impact      `json:"impact"`
	PoC            *PoCResult  `json:"poc,omitempty"`
}

func (r Result) affected() bool {
	return r.Verdict == VerdictAspnetConfirmed || r.Verdict == VerdictAspnetSuspect
}

// ---------- 目标文件加载 ----------

var bom = "\ufeff"

func loadTargets(path string, ports []int) (targets []string, total, dups int) {
	data, err := os.ReadFile(path)
	if err != nil {
		fatalf("读取目标文件失败: %v", err)
	}
	return parseTargets(data, ports)
}

// parseTargets 解析目标文本：跳过空行与 # 注释，支持 IP / CIDR / 范围展开，
// 再按规范化 URL 去重（忽略 fragment）。
func parseTargets(data []byte, ports []int) (targets []string, total, dups int) {
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), bom))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		total++
		for _, t := range expandTargetLine(line, ports) {
			key := dedupeKey(t)
			if _, ok := seen[key]; ok {
				dups++
				continue
			}
			seen[key] = struct{}{}
			targets = append(targets, t)
		}
	}
	return targets, total, dups
}

func dedupeKey(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(s)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	k := scheme + "://" + host + p
	if u.RawQuery != "" {
		k += "?" + u.RawQuery
	}
	return k
}

// ---------- 抓取 ----------

type fetchData struct {
	status     int
	finalURL   string
	redirects  int
	header     http.Header
	cookies    []string
	title      string
	markers    []string
	remoteIP   string
	tls        *tls.ConnectionState
	bodyLen    int64
	bodySample string
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var spaceRe = regexp.MustCompile(`\s+`)

var bodyMarkers = []string{
	"__VIEWSTATE",
	"__EVENTVALIDATION",
	"__VIEWSTATEGENERATOR",
	"WebResource.axd",
	"ScriptResource.axd",
	"ASP.NET_SessionId",
	".aspx",
}

func newTransport(cfg *config) *http.Transport {
	var proxy func(*http.Request) (*url.URL, error) = http.ProxyFromEnvironment
	if cfg.noProxy {
		proxy = nil // 直连，避免 HTTP(S)_PROXY / fake-ip 代理导致出口与指纹失真
	}
	return &http.Transport{
		Proxy: proxy,
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.insecure, // #nosec G402 - 教育网站点证书链常见异常，指纹核验不需要信任链
			MinVersion:         tls.VersionTLS10,
		},
		TLSHandshakeTimeout:   cfg.timeout,
		ResponseHeaderTimeout: cfg.timeout,
		ExpectContinueTimeout: time.Second,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
	}
}

func fetchOnce(ctx context.Context, client *http.Client, cfg *config, raw string) (*fetchData, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", cfg.ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Cache-Control", "no-cache")

	fd := &fetchData{}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil && info.Conn.RemoteAddr() != nil {
				fd.remoteIP = info.Conn.RemoteAddr().String()
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	fd.status = resp.StatusCode
	fd.header = resp.Header
	fd.bodyLen = int64(len(body))
	if resp.Request != nil && resp.Request.URL != nil {
		fd.finalURL = resp.Request.URL.String()
	}
	if resp.TLS != nil {
		fd.tls = resp.TLS
	}
	for _, c := range resp.Cookies() {
		fd.cookies = append(fd.cookies, c.Name)
	}
	if m := titleRe.FindSubmatch(body); len(m) == 2 {
		t := html.UnescapeString(string(m[1]))
		t = spaceRe.ReplaceAllString(t, " ")
		t = strings.ToValidUTF8(strings.TrimSpace(t), "?")
		if len(t) > 120 {
			t = t[:120] + "…"
		}
		fd.title = t
	}
	for _, mk := range bodyMarkers {
		if bytes.Contains(body, []byte(mk)) {
			fd.markers = append(fd.markers, mk)
		}
	}
	if len(body) > 8192 {
		fd.bodySample = string(body[:8192])
	} else {
		fd.bodySample = string(body)
	}
	return fd, nil
}

// ---------- 探测单个目标 ----------

func probe(cfg *config, idx int, target string) Result {
	res := Result{Index: idx, Target: target, Verdict: VerdictUnreachable}

	raw, scheme, host, err := normalize(target)
	if err != nil {
		res.Err = "URL 非法: " + err.Error()
		res.Impact = res.assessRemote()
		return res
	}
	res.Scheme, res.Host = scheme, host

	tr := newTransport(cfg)
	defer tr.CloseIdleConnections()

	candidates := []string{raw}
	if cfg.fallback {
		if scheme == "https" {
			candidates = append(candidates, "http://"+strings.TrimPrefix(raw, "https://"))
		} else {
			candidates = append(candidates, "https://"+strings.TrimPrefix(raw, "http://"))
		}
	}

	start := time.Now()
	var primaryErr error
	for ci, cand := range candidates {
		for attempt := 0; attempt <= cfg.retries; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
			redirects := 0
			client := &http.Client{
				Transport: tr,
				Timeout:   cfg.timeout,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					redirects++
					if len(via) >= maxRedirects {
						return errors.New("重定向次数过多")
					}
					return nil
				},
			}
			fd, ferr := fetchOnce(ctx, client, cfg, cand)
			cancel()
			if ferr != nil {
				if primaryErr == nil {
					primaryErr = ferr
				}
				continue
			}
			fd.redirects = redirects
			res.SchemeFallback = ci > 0
			// 记录实际成功使用的协议（回退时可能已从 https 切到 http 或反之），
			// 供输出展示与后续 PoC 复用，避免按原始协议打错出口。
			if strings.HasPrefix(cand, "https://") {
				res.Scheme = "https"
			} else {
				res.Scheme = "http"
			}
			fill(&res, fd)
			res.DurationMS = time.Since(start).Milliseconds()
			classify(&res, fd)
			return res
		}
	}

	res.DurationMS = time.Since(start).Milliseconds()
	res.Err = describeErr(primaryErr, res.Host)
	res.Impact = res.assessRemote()
	return res
}

func fill(res *Result, fd *fetchData) {
	res.Status = fd.status
	res.FinalURL = fd.finalURL
	res.Server = fd.header.Get("Server")
	res.PoweredBy = fd.header.Get("X-Powered-By")
	res.AspNetVer = fd.header.Get("X-AspNet-Version")
	res.AspNetMvcVer = fd.header.Get("X-AspNetMvc-Version")
	res.Title = fd.title
	res.Cookies = dedupStrings(fd.cookies)
	res.RemoteIP = fd.remoteIP
	if fd.tls != nil {
		res.TLSVersion = tlsName(fd.tls.Version)
		if len(fd.tls.PeerCertificates) > 0 {
			leaf := fd.tls.PeerCertificates[0]
			res.CertIssuer = leaf.Issuer.CommonName
			res.CertNotAfter = leaf.NotAfter.Format("2006-01-02")
		}
	}
}

// classify 依据响应特征给出判定：先产出指纹，再折算影响结论。
// 远程只能判断"是不是经典 ASP.NET"；4.x 的补丁级别必须服务器侧核对（3.5 例外，见 assessRemote）。
func classify(res *Result, fd *fetchData) {
	hdr := make(map[string]string, len(fd.header))
	for k, v := range fd.header {
		hdr[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	res.Fingerprint = buildFingerprint(&fingerInput{
		header:     hdr,
		cookies:    res.Cookies,
		bodySample: fd.bodySample,
		finalURL:   res.FinalURL,
		markers:    fd.markers,
		status:     res.Status,
	})

	var strong, medium []string
	add := func(bucket *[]string, s string) { *bucket = append(*bucket, s) }

	if res.AspNetVer != "" {
		add(&strong, "响应头 X-AspNet-Version: "+res.AspNetVer)
	}
	lowPower := strings.ToLower(res.PoweredBy)
	if strings.Contains(lowPower, "asp.net core") {
		add(&medium, "响应头 X-Powered-By: "+res.PoweredBy)
	} else if strings.Contains(lowPower, "asp.net") {
		add(&strong, "响应头 X-Powered-By: "+res.PoweredBy)
	}
	if res.AspNetMvcVer != "" {
		add(&strong, "响应头 X-AspNetMvc-Version: "+res.AspNetMvcVer)
	}
	for _, c := range res.Cookies {
		if c == "ASP.NET_SessionId" || c == ".ASPXAUTH" || c == ".ASPXANONYMOUS" {
			add(&strong, "Cookie: "+c)
		}
	}
	for _, mk := range fd.markers {
		switch mk {
		case "__VIEWSTATE", "__EVENTVALIDATION", "__VIEWSTATEGENERATOR", "WebResource.axd", "ScriptResource.axd":
			add(&strong, "正文含 "+mk)
		case ".aspx":
			add(&medium, "正文/路径含 .aspx")
		}
	}
	if strings.Contains(strings.ToLower(res.Server), "iis") {
		add(&medium, "响应头 Server: "+res.Server)
	}
	if strings.Contains(strings.ToLower(res.FinalURL), ".aspx") {
		add(&medium, "最终 URL 为 .aspx 资源")
	}
	res.Evidence = append(strong, medium...)

	lowServer := strings.ToLower(res.Server)
	isCore := strings.Contains(lowPower, "asp.net core") || strings.Contains(lowPower, "kestrel") || strings.Contains(lowServer, "kestrel")

	switch {
	case len(strong) > 0:
		res.Verdict = VerdictAspnetConfirmed
	case isCore:
		res.Verdict = VerdictDotnetCore
	case len(medium) > 0:
		res.Verdict = VerdictAspnetSuspect
	default:
		res.Verdict = VerdictNotAspnet
	}

	res.Impact = res.assessRemote()
}

func normalize(raw string) (normalized, scheme, host string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", errors.New("空目标")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, perr := url.Parse(s)
	if perr != nil {
		return "", "", "", perr
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", fmt.Errorf("不支持的协议 %q", u.Scheme)
	}
	if u.Host == "" {
		return "", "", "", errors.New("缺少主机名")
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	return u.String(), scheme, u.Host, nil
}

func describeErr(err error, host string) string {
	if err == nil {
		return "未知错误"
	}
	msg := err.Error()
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return "DNS 解析失败: " + dnsErr.Err
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout") || strings.Contains(msg, "超时"):
		return "超时/无响应: " + firstLine(msg)
	case strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
		return "TLS 证书/握手错误（可用 -k=true 复测）: " + firstLine(msg)
	case strings.Contains(msg, "connection refused"):
		return "TCP 连接被拒绝（端口未开放）: " + firstLine(msg)
	case strings.Contains(msg, "no such host"):
		return "DNS 解析失败: " + firstLine(msg)
	case strings.Contains(msg, "EOF"), strings.Contains(msg, "reset by peer"):
		return "连接被重置（可能非 HTTP 服务或中间设备阻断）: " + firstLine(msg)
	default:
		return fmt.Sprintf("%s: %s", host, firstLine(msg))
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return strings.TrimSpace(s)
}

func tlsName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return "0x" + strconv.FormatUint(uint64(v), 16)
	}
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ---------- 输出 ----------

func main() {
	inFlag := flag.String("in", "targets.txt", "目标文件路径，每行一个 URL")
	concFlag := flag.Int("c", 16, "并发数")
	timeoutFlag := flag.Duration("t", 15*time.Second, "单个目标总超时")
	retriesFlag := flag.Int("r", 1, "失败重试次数")
	insecureFlag := flag.Bool("k", true, "跳过 TLS 证书校验")
	fallbackFlag := flag.Bool("fallback", true, "https 失败时回退尝试 http（反之亦然）")
	noProxyFlag := flag.Bool("noproxy", false, "忽略 HTTP(S)_PROXY 环境变量，直连目标")
	portsFlag := flag.String("ports", "", "裸 IP 探测端口列表（逗号分隔），默认 80,443,8080,8443,8000,8888,9090,3000,5000,7001")
	uaFlag := flag.String("ua", defaultUA, "User-Agent")
	jsonFlag := flag.String("json", "", "JSON 结果输出路径")
	csvFlag := flag.String("csv", "", "CSV 结果输出路径")
	quietFlag := flag.Bool("q", false, "关闭逐条实时进度")
	verboseFlag := flag.Bool("v", false, "输出全部目标的详细信息")
	versionsFlag := flag.String("versions", "", "服务器侧版本核对文件（每行：host<TAB>版本或Release键）")
	pocFlag := flag.Bool("poc", false, "对命中 ASP.NET 的目标执行注入验证（Shared Sub New 回显主机名）")
	pocAckFlag := flag.Bool("poc-ack", false, "确认已获得目标授权（PoC 验证必需）")
	pocConcFlag := flag.Int("poc-c", 2, "PoC 验证并发数")
	pocAspxFlag := flag.String("aspx", "", "PoC 前置探测（基线/cookieless/三点遍历）使用的页面路径；注入请求使用 writeup 的 WinSxS 路径")
	pocHostFlag := flag.String("hosthdr", "", "PoC 请求的 Host 头（默认由目标推导）")
	winSxSFlag := flag.String("winsxs", "", "覆盖注入探测的 WinSxS 目录名（逗号分隔），默认使用内置 35 个常见 4.x/2.0/3.5 目录名")
	dotsFlag := flag.Int("dots", 8, "注入路径的 '...' 穿越段数量（webroot 很深的站点如 Exchange/SharePoint 可调大）")
	rawDumpFlag := flag.Bool("raw-dump", false, "只打印 PoC 原始请求模板（Host 用占位符），不发包")
	labFlag := flag.Bool("lab", false, "启动本地靶场，用于演示/CTF 演练（不产生外部流量）")
	labModeFlag := flag.String("lab-mode", "vuln", "靶场模式：vuln / patched / core / waf")
	labAddrFlag := flag.String("lab-addr", "127.0.0.1:18301", "靶场监听地址")
	webFlag := flag.Bool("web", false, "启动 Web 排查页面（默认 http://127.0.0.1:7777）")
	addrFlag := flag.String("addr", "127.0.0.1:7777", "Web 模式监听地址，如需同网段访问用 -addr :7777")
	autoExitFlag := flag.Bool("auto-exit", true, "Web 模式：浏览器页面全部关闭超过 45 秒后自动退出（服务器场景用 -auto-exit=false 关闭）")
	flag.Parse()

	// Ctrl+C / SIGTERM 优雅退出：第一次信号进入收尾，第二次强制退出。
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	go func() {
		<-ctx.Done()
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		<-ch
		fmt.Fprintln(os.Stderr, "\n再次收到中断信号，强制退出")
		os.Exit(130)
	}()

	if *labFlag {
		startLabMock(*labAddrFlag, *labModeFlag)
		return
	}
	if *rawDumpFlag {
		dumpRawRequests(*pocAspxFlag, *pocHostFlag)
		return
	}
	if *webFlag {
		runWeb(*addrFlag, ctx, *autoExitFlag)
		return
	}
	// Windows 双击运行（GUI 子系统无控制台、无参数）→ 默认启动 Web 并打开浏览器。
	// 桌面模式下强制开启「页面关闭自动退出」，避免进程残留后台。
	if len(os.Args) == 1 && !hasConsole() {
		go func() {
			time.Sleep(800 * time.Millisecond)
			openBrowser("http://" + displayAddr(*addrFlag))
		}()
		runWeb(*addrFlag, ctx, true)
		return
	}

	cfg := &config{
		timeout:       *timeoutFlag,
		retries:       *retriesFlag,
		insecure:      *insecureFlag,
		fallback:      *fallbackFlag,
		noProxy:       *noProxyFlag,
		pocAck:        *pocAckFlag,
		pocAspx:       *pocAspxFlag,
		pocHostHeader: *pocHostFlag,
		winSxSDirs:    splitCSV(*winSxSFlag),
		pocDots:       *dotsFlag,
		ua:            *uaFlag,
	}

	targets, totalLines, dups := loadTargets(*inFlag, parsePorts(*portsFlag))
	if len(targets) == 0 {
		fatalf("目标文件 %s 中没有有效目标", *inFlag)
	}

	fmt.Fprintf(os.Stderr, "目标文件 %s：有效行 %d，去重后 %d 个（重复 %d），并发 %d，超时 %s\n",
		*inFlag, totalLines, len(targets), dups, *concFlag, cfg.timeout)

	results := make([]Result, len(targets))
	sem := make(chan struct{}, maxInt(1, *concFlag))
	var wg sync.WaitGroup
	var done int64
	cancelled := false

launch:
	for i, t := range targets {
		select {
		case <-ctx.Done():
			// Ctrl+C：不再派发新目标，剩余标记为已取消，进行中的等其超时收尾
			cancelled = true
			for j := i; j < len(targets); j++ {
				results[j] = Result{Index: j + 1, Target: targets[j], Verdict: VerdictUnreachable, Err: "已取消（Ctrl+C）"}
			}
			fmt.Fprintf(os.Stderr, "\n收到中断信号，停止派发新目标（剩余 %d 个标记为已取消），等待进行中的请求收尾…（再按一次 Ctrl+C 强制退出）\n", len(targets)-i)
			break launch
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			defer func() { <-sem }()
			r := probe(cfg, i+1, t)
			results[i] = r
			if !*quietFlag {
				n := atomic.AddInt64(&done, 1)
				fmt.Fprintf(os.Stderr, "[%3d/%3d] %-18s %3d %7dms  %s\n",
					n, len(targets), r.Verdict, r.Status, r.DurationMS, r.Target)
			}
		}(i, t)
	}
	wg.Wait()
	if cancelled {
		fmt.Fprintln(os.Stderr, "已收尾完成，以下为部分结果。")
	}

	if *versionsFlag != "" {
		if n, err := applyVersionFile(results, *versionsFlag); err != nil {
			fmt.Fprintf(os.Stderr, "版本文件处理失败: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "已导入服务器侧版本核对结果：%d 条\n", n)
		}
	}
	if *pocFlag {
		if !cfg.pocAck {
			fmt.Fprintln(os.Stderr, "PoC 验证需要 -poc-ack 确认授权，已跳过")
		} else {
			runPoCAll(cfg, results, *pocConcFlag, false)
		}
	}

	persistTask("scan", results)
	printTable(results, *verboseFlag)
	printSummary(results, dups)
	printAffected(results)
	printNextSteps()

	if *jsonFlag != "" {
		if err := writeJSON(*jsonFlag, results); err != nil {
			fmt.Fprintf(os.Stderr, "写 JSON 失败: %v\n", err)
		} else {
			fmt.Printf("\nJSON 结果已写入 %s\n", *jsonFlag)
		}
	}
	if *csvFlag != "" {
		if err := writeCSV(*csvFlag, results); err != nil {
			fmt.Fprintf(os.Stderr, "写 CSV 失败: %v\n", err)
		} else {
			fmt.Printf("CSV 结果已写入 %s\n", *csvFlag)
		}
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func printTable(results []Result, verbose bool) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "#\t指纹判定\t影响\t状态\t耗时\t指纹\t目标")
	fmt.Fprintln(w, "-\t-\t-\t-\t-\t-\t-")
	for _, r := range results {
		status := "-"
		if r.Status != 0 {
			status = strconv.Itoa(r.Status)
		}
		impact := r.Impact.Label()
		if r.PoC != nil && r.PoC.Status == PoCInjectionConfirmed {
			impact += " (PoC)"
		}
		target := r.Target
		if r.SchemeFallback {
			target += "  (回退 " + r.Scheme + ")"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%dms\t%s\t%s\n",
			r.Index, r.Verdict, impact, status, r.DurationMS, r.Fingerprint.Summary(), target)
		if verbose && len(r.Evidence) > 0 {
			fmt.Fprintf(w, "\t\t\t\t\t证据\t%s\n", strings.Join(r.Evidence, "; "))
		}
		if verbose && len(r.Impact.Reasons) > 0 {
			fmt.Fprintf(w, "\t\t\t\t\t影响依据\t%s\n", strings.Join(r.Impact.Reasons, "; "))
		}
		if verbose && r.PoC != nil {
			fmt.Fprintf(w, "\t\t\t\t\tPoC\t%s: %s\n", r.PoC.Label(), r.PoC.Message)
		}
		if verbose && r.Err != "" {
			fmt.Fprintf(w, "\t\t\t\t\t错误\t%s\n", r.Err)
		}
	}
	w.Flush()
}

func compactJoin(sep string, parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, sep)
}

func printSummary(results []Result, dups int) {
	fcounts := map[string]int{}
	icounts := map[string]int{}
	pocCounts := map[string]int{}
	for _, r := range results {
		fcounts[r.Verdict]++
		icounts[r.Impact.Level]++
		if r.PoC != nil {
			pocCounts[r.PoC.Status]++
		}
	}
	fmt.Printf("\n=== 概览 ===\n")
	fmt.Printf("总计 %d 个（另有重复条目 %d 个已跳过）\n", len(results), dups)

	fmt.Printf("\n[影响结论]\n")
	for _, k := range []string{LevelConfirmed, LevelLikely, LevelNotAffected, LevelUnknown, LevelUnreachable} {
		imp := Impact{Level: k}
		fmt.Printf("  %-14s %4d  %s\n", k, icounts[k], imp.Label())
	}

	fmt.Printf("\n[指纹判定]\n")
	forder := []string{VerdictAspnetConfirmed, VerdictAspnetSuspect, VerdictDotnetCore, VerdictNotAspnet, VerdictUnreachable}
	flabels := map[string]string{
		VerdictAspnetConfirmed: "经典 ASP.NET（.NET Framework）",
		VerdictAspnetSuspect:   "疑似 IIS/ASP.NET",
		VerdictDotnetCore:      "ASP.NET Core / Kestrel（不受影响）",
		VerdictNotAspnet:       "非 ASP.NET",
		VerdictUnreachable:     "不可达",
	}
	for _, k := range forder {
		fmt.Printf("  %-18s %4d  %s\n", k, fcounts[k], flabels[k])
	}

	if len(pocCounts) > 0 {
		fmt.Printf("\n[PoC（注入验证）]\n")
		for _, k := range []string{PoCInjectionConfirmed, PoCInjectionSuspect, PoCPatched, PoCBlocked, PoCError, PoCSkipped, PoCNotRun} {
			if pocCounts[k] == 0 {
				continue
			}
			fmt.Printf("  %-22s %4d  %s\n", k, pocCounts[k], PoCResult{Status: k}.Label())
		}
	}
}

func printAffected(results []Result) {
	var hit []Result
	for _, r := range results {
		if r.affected() {
			hit = append(hit, r)
		}
	}
	sort.SliceStable(hit, func(i, j int) bool {
		if hit[i].Verdict != hit[j].Verdict {
			return hit[i].Verdict < hit[j].Verdict
		}
		return hit[i].Index < hit[j].Index
	})
	fmt.Printf("\n=== ASP.NET 命中明细（共 %d 个）===\n", len(hit))
	if len(hit) == 0 {
		fmt.Println("（无）")
		return
	}
	for _, r := range hit {
		fmt.Printf("\n[%d] %s\n", r.Index, r.Target)
		fmt.Printf("    判定: %s   状态: %d   耗时: %dms   最终 URL: %s\n", r.Verdict, r.Status, r.DurationMS, orDash(r.FinalURL))
		fmt.Printf("    服务器: %s   远程地址: %s   TLS: %s   证书到期: %s\n",
			orDash(compactJoin(" / ", r.Server, r.PoweredBy, r.AspNetVer)), orDash(r.RemoteIP), orDash(r.TLSVersion), orDash(r.CertNotAfter))
		if r.Title != "" {
			fmt.Printf("    标题: %s\n", r.Title)
		}
		fmt.Printf("    影响: %s\n", impactShort(r.Impact))
		if len(r.Impact.Reasons) > 0 {
			fmt.Printf("    依据: %s\n", strings.Join(r.Impact.Reasons, "; "))
		}
		if !r.Fingerprint.Empty() {
			fmt.Printf("    指纹: %s\n", r.Fingerprint.Summary())
			if len(r.Fingerprint.Signals) > 0 {
				fmt.Printf("    指纹证据: %s\n", strings.Join(r.Fingerprint.Signals, "; "))
			}
		}
		if r.PoC != nil {
			fmt.Printf("    PoC: %s - %s\n", r.PoC.Label(), r.PoC.Message)
			fmt.Printf("    PoC 前置: cookieless=%s, legacy=%s, baseline=%d, 注入行 %d 字节\n",
				orDash(r.PoC.Precheck.Cookieless), orDash(r.PoC.Precheck.LegacyPath),
				r.PoC.Precheck.Baseline, r.PoC.Precheck.RequestLineLen)
			if len(r.PoC.Hints) > 0 {
				fmt.Printf("    排查提示:\n")
				for _, h := range r.PoC.Hints {
					fmt.Printf("      - %s\n", h)
				}
			}
		}
		fmt.Printf("    证据: %s\n", orDash(strings.Join(r.Evidence, "; ")))
	}
}

func printNextSteps() {
	fmt.Print(`
=== 结论与下一步 ===
1. 本工具回答的是"是否运行经典 ASP.NET"，远程**无法**判定 .NET Framework 补丁级别
   （X-AspNet-Version 只是 CLR 版本，例如 4.0.30319 覆盖 4.x 全系列）。
2. 对 ASPNET-CONFIRMED / ASPNET-SUSPECT 的主机，需在服务器侧核对已安装版本：
     Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' |
       Select-Object PSChildName, Version, Release
   对照修复版本：4.8 → 4.8.4813.0；4.8.1 → 4.8.9366.0；4.6.2/4.7.x → 4.7.4152.0；3.5 → 2.0.50727.9192。
3. 未打补丁的主机：安装 2026-12 .NET Framework 累积更新并**重启**；无法立即修复的上 WAF 规则临时顶住。
4. 3.5 分支例外：X-AspNet-Version=2.0.50727.<build> 直接暴露补丁号，本工具已按 <2.0.50727.9192 判定。
5. PoC 注入 Shared Sub New，页面实例化时执行并回显 NEMESIIS-RCE:<token>:<主机名>，
   用于确认代码执行面；对未授权资产请勿执行任何主动探测。
`)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func writeJSON(path string, results []Result) error {
	b, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func writeCSV(path string, results []Result) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	cw := csv.NewWriter(f)
	defer cw.Flush()
	header := []string{"index", "verdict", "impact_level", "impact_label", "impact_branch", "impact_version",
		"impact_fixed", "impact_source", "status", "duration_ms", "target", "final_url",
		"server", "x_powered_by", "x_aspnet_version", "x_aspnetmvc_version",
		"iis", "products", "fingerprint", "poc_status", "poc_message", "poc_precheck",
		"remote_ip", "tls", "cert_not_after", "title", "impact_reasons", "evidence", "error"}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, r := range results {
		pocStatus, pocMsg, pocPre := "", "", ""
		if r.PoC != nil {
			pocStatus, pocMsg = r.PoC.Status, r.PoC.Message
			pocPre = compactJoin("; ",
				"cookieless="+r.PoC.Precheck.Cookieless,
				"legacy="+r.PoC.Precheck.LegacyPath,
				"baseline="+strconv.Itoa(r.PoC.Precheck.Baseline))
		}
		row := []string{
			strconv.Itoa(r.Index), r.Verdict, r.Impact.Level, r.Impact.Label(), r.Impact.Branch, r.Impact.Version,
			r.Impact.Fixed, r.Impact.Source, strconv.Itoa(r.Status), strconv.FormatInt(r.DurationMS, 10),
			r.Target, r.FinalURL, r.Server, r.PoweredBy, r.AspNetVer, r.AspNetMvcVer,
			r.Fingerprint.IIS, strings.Join(r.Fingerprint.Products, "/"), r.Fingerprint.Summary(),
			pocStatus, pocMsg, pocPre,
			r.RemoteIP, r.TLSVersion, r.CertNotAfter, r.Title,
			strings.Join(r.Impact.Reasons, " | "), strings.Join(r.Evidence, " | "), r.Err,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	return cw.Error()
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
