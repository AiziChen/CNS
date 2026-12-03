package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"sync"
	"syscall"
	"time"
)

var errDestDenied = errors.New("destination address is not allowed")

/* 默认禁止通过代理访问的地址段: 本机、内网、链路本地(含云厂商元数据服务169.254.169.254)、运营商NAT、组播、保留地址.
   配置 Allow_private_dest=true 可以关闭这个限制 */
var deniedCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

var deniedNets []*net.IPNet

func init() {
	for _, c := range deniedCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		deniedNets = append(deniedNets, n)
	}
}

func isDeniedIP(ip net.IP) bool {
	if config.Allow_private_dest {
		return false
	}
	for _, n := range deniedNets {
		if n.Contains(ip) { /* Contains会自动处理ipv4-mapped ipv6地址 */
			return true
		}
	}
	return false
}

/* net.Dialer.Control在真正connect之前被调用, address是已经解析出来的"ip:port".
   所以域名解析到内网地址(包括DNS rebinding)也会被拦截 */
func aclControl(network, address string, c syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || isDeniedIP(ip) {
		return errDestDenied
	}
	return nil
}

/* 所有连接目标地址(TCP、DNS)都通过它拨号: 有连接超时, 并检查目标地址 */
var proxyDialer = &net.Dialer{
	Timeout: 10 * time.Second,
	Control: aclControl,
}

/* 默认只在 Verbose=true 时记录目标地址、客户端地址等敏感信息 */
func vlog(format string, v ...interface{}) {
	if config.Verbose {
		log.Printf(format, v...)
	}
}

/* 用于 defer recoverPanic("xxx"), 防止某个连接里的panic把整个进程带走 */
func recoverPanic(where string) {
	if r := recover(); r != nil {
		log.Printf("panic in %s: %v\n%s", where, r, debug.Stack())
	}
}

func remoteIP(c net.Conn) string {
	addr := c.RemoteAddr()
	if addr == nil {
		return ""
	}
	if t, ok := addr.(*net.TCPAddr); ok {
		return t.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

/* 限制总连接数和单个IP的连接数, 防止连接数耗尽 */
type connLimiter struct {
	mu    sync.Mutex
	total int
	perIP map[string]int
}

var limiter = connLimiter{perIP: make(map[string]int)}

func (l *connLimiter) acquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if config.Max_conns > 0 && l.total >= config.Max_conns {
		return false
	}
	/* 本机连接(比如nginx反向代理)看不出真实客户端, 不做单IP限制 */
	parsed := net.ParseIP(ip)
	limitIP := parsed == nil || !parsed.IsLoopback()
	if limitIP && config.Max_conns_per_ip > 0 && l.perIP[ip] >= config.Max_conns_per_ip {
		return false
	}
	l.total++
	l.perIP[ip]++
	return true
}

func (l *connLimiter) release(ip string) {
	l.mu.Lock()
	l.total--
	if l.perIP[ip] <= 1 {
		delete(l.perIP, ip)
	} else {
		l.perIP[ip]--
	}
	l.mu.Unlock()
}

/* 验证失败时的响应: 看起来像一个普通网站的404页面, 不暴露任何代理特征 */
var notFoundRsp []byte

func init() {
	body := "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n</body>\r\n</html>\r\n"
	notFoundRsp = []byte(fmt.Sprintf("HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body))
}

/* 接受一个新连接: 先检查连接数限制, 再在带recover的goroutine里处理 */
func serveAccepted(conn *net.TCPConn, handler func(net.Conn)) {
	ip := remoteIP(conn)
	if !limiter.acquire(ip) {
		conn.Close()
		return
	}
	go func() {
		defer limiter.release(ip)
		defer conn.Close()
		defer recoverPanic("connection handler")
		handler(conn)
	}()
}
