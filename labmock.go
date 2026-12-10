package main

// 本地靶场（CTF / 演练用）：在本机模拟三种 IIS + ASP.NET 目标，
// 用于验证本工具"指纹 → 影响匹配 → 非执行注入探测"的完整链路。
//
//   vuln     4.0.30319，接受 (X(A)) 与 ... 遍历，注入标识符会出现在编译错误里
//   patched  4.0.30319，特制路径直接 400
//   core     Kestrel / ASP.NET Core，不受影响
//
// 它只服务于"自己的机器上演示/教学"，不对任何外部目标产生流量。
// 注意：这里模拟的是**检测逻辑**，不是真实漏洞的可利用行为；靶场不会执行任何注入代码。

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type labMock struct {
	mode string
}

func (m *labMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 用原始请求行判断，避免服务端解码丢失 %XX 信息
	uri := r.RequestURI

	switch m.mode {
	case "core":
		w.Header().Set("Server", "Kestrel")
		w.Header().Set("X-Powered-By", "ASP.NET Core")
		_, _ = w.Write([]byte("<html><head><title>lab core</title></head><body>ASP.NET Core</body></html>"))
		return
	case "waf":
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><head><title>Request Rejected</title></head></html>"))
		return
	}

	w.Header().Set("Server", "Microsoft-IIS/10.0")
	w.Header().Set("X-Powered-By", "ASP.NET")
	w.Header().Set("X-AspNet-Version", "4.0.30319")
	w.Header().Set("Cache-Control", "private")
	w.Header().Add("Set-Cookie", "ASP.NET_SessionId=lablablab; path=/")

	injected := strings.Contains(uri, "%E2%80%9D") || strings.Contains(uri, "\u201D")
	legacy := strings.Contains(uri, "/.../")

	if m.mode == "patched" {
		if injected || legacy {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("<html><h1>400 Bad Request</h1></html>"))
			return
		}
	} else if injected {
		// 模拟"特制文件名进入 VB 代码生成器"：把注入标识符回显在编译错误里。
		// 真实漏洞在这一步会执行代码；靶场只回显字符串，用于校验检测逻辑。
		marker := ""
		for _, seg := range strings.Split(uri, "%E2%80%A8") {
			if strings.Contains(seg, "NEMESIS_CANARY") {
				if i := strings.Index(seg, "NEMESIS_CANARY"); i >= 0 {
					marker = seg[i:]
					if j := strings.IndexAny(marker, "/%"); j > 0 {
						marker = marker[:j]
					}
				}
			}
		}
		if marker == "" {
			marker = "NEMESIS_CANARY_UNKNOWN"
		}
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, `<html><head><title>Server Error</title></head><body>
<h1>Server Error in '/' Application.</h1>
<h2>Compilation Error</h2>
<p>Compiler Error Message: BC30451: Name '%s' is not declared.</p>
<pre>Source File: C:\inetpub\wwwroot\...\App_Web_default.aspx</pre>
</body></html>`, marker)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<html><head><title>NemesIIS Lab</title></head><body>
<form method="post"><input type="hidden" name="__VIEWSTATE" value="lab"/></form>
<h3>NemesIIS lab target</h3></body></html>`))
}

// startLabMock 启动本地靶场，并提示如何用它跑一遍完整流程。
func startLabMock(addr, mode string) {
	m := &labMock{mode: strings.ToLower(strings.TrimSpace(mode))}
	if m.mode == "" {
		m.mode = "vuln"
	}
	switch m.mode {
	case "vuln", "patched", "core", "waf":
	default:
		fatalf("未知的靶场模式 %q（可选：vuln / patched / core / waf）", mode)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           m,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(os.Stderr, "[lab] ", log.LstdFlags),
	}
	display := addr
	if strings.HasPrefix(display, ":") {
		display = "127.0.0.1" + display
	}
	fmt.Fprintf(os.Stderr, "本地靶场已启动：http://%s   （模式 %s）\n", display, m.mode)
	fmt.Fprintf(os.Stderr, "  · vuln    : IIS/ASP.NET 4.0，注入标识符会出现在编译错误里\n")
	fmt.Fprintf(os.Stderr, "  · patched : 特制路径直接 400\n")
	fmt.Fprintf(os.Stderr, "  · core    : Kestrel / ASP.NET Core，不受影响\n")
	fmt.Fprintf(os.Stderr, "  · waf     : 全部 403，模拟拦截\n\n")
	fmt.Fprintf(os.Stderr, "验证一条龙：\n")
	fmt.Fprintf(os.Stderr, "  printf 'http://%s/xysf/login.aspx\\n' > lab.txt\n", display)
	fmt.Fprintf(os.Stderr, "  ./cve-2026-142748-scan -in lab.txt -poc -poc-ack -v\n")
	fmt.Fprintf(os.Stderr, "  ./cve-2026-142748-scan -raw-dump -aspx /xysf/login.aspx\n\n")

	if err := srv.ListenAndServe(); err != nil && !strings.Contains(err.Error(), "Server closed") {
		fatalf("靶场启动失败: %v", err)
	}
}
