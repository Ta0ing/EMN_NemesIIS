package main

// 原始 socket HTTP 发送器。
//
// 目的：请求行**逐字节**发出，绝不由客户端归一化。
// 这对本 CVE 至关重要 —— \、?、%E2%80%A8、连续 ... 和超长路径一旦被
// net/http、curl、代理改写，探测结论就完全失真。
//
// 因此这里不用 net/http.Transport，直接 net.Dial + 手写请求字节；
// 不经过任何 URL 解析、不合并斜杠、不转义、不丢弃 path info。

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const rawBodyLimit = 512 << 10

type rawResponse struct {
	StatusLine     string
	Status         int
	Header         map[string][]string
	Body           []byte
	HeaderRaw      string // 响应头原文
	RequestRaw     string // 完整发出的请求字节（含请求行与头，便于人工复核）
	ResponseRaw    string // 状态行 + 响应头 + 正文摘要
	RequestLine    string // 实际发出的请求行（不含 CRLF）
	RequestLineLen int    // 请求行字节数（不含 " HTTP/1.1"）
	BytesSent      int
	RemoteAddr     string
	TLSVersion     string
}

func (r *rawResponse) Get(key string) string {
	if r == nil {
		return ""
	}
	v := r.Header[strings.ToLower(key)]
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

type rawOptions struct {
	timeout    time.Duration
	insecure   bool
	ua         string
	hostHeader string            // 为空则用 hostport 推导
	headers    map[string]string // 附加头
}

// sendRaw 发送一条"请求行由调用方完全控制"的 HTTP/1.1 请求。
// target 必须已经是最终形态（含 %XX 与反斜杠），函数不做任何改写。
func sendRaw(scheme, hostport, target string, opt rawOptions) (*rawResponse, error) {
	if hostport == "" {
		return nil, errors.New("缺少主机")
	}
	hostHeader := opt.hostHeader
	if hostHeader == "" {
		hostHeader = stripDefaultPort(hostport, scheme)
	}
	ua := opt.ua
	if ua == "" {
		ua = defaultUA
	}

	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\n", target)
	fmt.Fprintf(&b, "Host: %s\r\n", hostHeader)
	fmt.Fprintf(&b, "User-Agent: %s\r\n", ua)
	fmt.Fprintf(&b, "Accept: */*\r\n")
	fmt.Fprintf(&b, "Accept-Encoding: identity\r\n")
	fmt.Fprintf(&b, "Cache-Control: no-cache\r\n")
	fmt.Fprintf(&b, "Connection: close\r\n")
	for k, v := range opt.headers {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n")
	reqBytes := []byte(b.String())

	timeout := opt.timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", dialAddr(scheme, hostport))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	out := &rawResponse{
		RequestLine:    "GET " + target,
		RequestLineLen: len(target),
		BytesSent:      len(reqBytes),
		RequestRaw:     b.String(),
	}
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		out.RemoteAddr = tcp.String()
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))

	if scheme == "https" {
		serverName := hostport
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			serverName = h
		}
		tlsConn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: opt.insecure, // #nosec G402 - 目标站证书链常见异常
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS10,
		})
		if err := tlsConn.Handshake(); err != nil {
			return nil, fmt.Errorf("TLS 握手失败: %w", err)
		}
		out.TLSVersion = tlsName(tlsConn.ConnectionState().Version)
		conn = tlsConn
	}

	if _, err := conn.Write(reqBytes); err != nil {
		return nil, fmt.Errorf("写入请求失败: %w", err)
	}

	br := bufio.NewReaderSize(conn, 16<<10)
	statusLine, err := br.ReadString('\n')
	if err != nil && statusLine == "" {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	out.StatusLine = strings.TrimRight(statusLine, "\r\n")
	out.Status = parseStatusCode(out.StatusLine)

	out.Header = map[string][]string{}
	var headerRaw strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			break
		}
		headerRaw.WriteString(line)
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if i := strings.IndexByte(trimmed, ':'); i > 0 {
			key := strings.ToLower(strings.TrimSpace(trimmed[:i]))
			val := strings.TrimSpace(trimmed[i+1:])
			out.Header[key] = append(out.Header[key], val)
		}
	}
	out.HeaderRaw = headerRaw.String()

	// 响应体：优先按 Transfer-Encoding: chunked 解码，其次 Content-Length，最后读到 EOF。
	if strings.Contains(strings.ToLower(out.Get("transfer-encoding")), "chunked") {
		out.Body, _ = readChunked(br, rawBodyLimit)
		out.ResponseRaw = rawResponseText(out.StatusLine, out.HeaderRaw, out.Body)
		return out, nil
	}
	if cl := out.Get("content-length"); cl != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(cl)); err == nil && n >= 0 {
			if n > rawBodyLimit {
				n = rawBodyLimit
			}
			buf := make([]byte, n)
			read, _ := io.ReadFull(br, buf)
			out.Body = buf[:read]
			out.ResponseRaw = rawResponseText(out.StatusLine, out.HeaderRaw, out.Body)
			return out, nil
		}
	}
	body, _ := io.ReadAll(io.LimitReader(br, rawBodyLimit))
	out.Body = body
	out.ResponseRaw = rawResponseText(out.StatusLine, out.HeaderRaw, out.Body)
	return out, nil
}

// readChunked 解码 HTTP/1.1 chunked 响应体，最多读取 limit 字节。
func readChunked(br *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return out, err
		}
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		n, err := strconv.ParseUint(strings.TrimSpace(line), 16, 64)
		if err != nil {
			return out, err
		}
		if n == 0 {
			// 0 长度块后是 trailer，读到空行结束。
			for {
				t, err := br.ReadString('\n')
				if err != nil || strings.TrimRight(t, "\r\n") == "" {
					break
				}
			}
			return out, nil
		}
		if rem := limit - len(out); int(n) > rem {
			n = uint64(rem)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return out, err
		}
		out = append(out, buf...)
		// 消费块数据后的 CRLF。
		if _, err := br.ReadString('\n'); err != nil {
			return out, nil
		}
		if len(out) >= limit {
			return out, nil
		}
	}
}

const rawRespSample = 8 << 10

// rawResponseText 组装供人工复核的响应原文：状态行 + 响应头 + 正文（超长截断）。
func rawResponseText(statusLine, headerRaw string, body []byte) string {
	var b strings.Builder
	b.WriteString(statusLine)
	b.WriteString("\r\n")
	b.WriteString(headerRaw)
	if len(body) > rawRespSample {
		fmt.Fprintf(&b, "…[响应正文截断，共 %d 字节]\r\n%s", len(body), body[:rawRespSample])
	} else if len(body) > 0 {
		b.Write(body)
	}
	return b.String()
}

func parseStatusCode(line string) int {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return n
}

// dialAddr 补全 hostport 的端口：无端口时按 scheme 默认 80/443。
// 裸主机名、带括号或不带括号的 IPv6 都能正确处理。
func dialAddr(scheme, hostport string) string {
	host, port := hostport, ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	}
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
		return net.JoinHostPort(host, port)
	}
	return hostport
}

func stripDefaultPort(hostport, scheme string) string {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		// 无端口（如 example.com）或 IPv6 不带端口（如 [::1]），原样使用。
		return hostport
	}
	if (scheme == "http" && p == "80") || (scheme == "https" && p == "443") {
		return h
	}
	return hostport
}

// rawGetH 是 sendRaw 的便捷包装：按 scheme://host 直连，可附加请求头。
func rawGetH(cfg *config, scheme, hostport, target string, headers map[string]string) (*rawResponse, error) {
	return sendRaw(scheme, hostport, target, rawOptions{
		timeout:    cfg.timeout,
		insecure:   cfg.insecure,
		ua:         cfg.ua,
		hostHeader: cfg.pocHostHeader,
		headers:    headers,
	})
}

// rawGet 是 rawGetH 的无附加头便捷包装。
func rawGet(cfg *config, scheme, hostport, target string) (*rawResponse, error) {
	return rawGetH(cfg, scheme, hostport, target, nil)
}
