package main

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

/* 等待客户端发来下一个DNS查询的最长空闲时间 */
const dnsIdleTimeout = 30 * time.Second

/* tcpDNS转udpDNS, 一个连接可以连续处理多个查询. buffer用来读客户端的请求 */
func dns_tcpOverUdp(cConn net.Conn, host string, buffer []byte) {
	// log.Println("Start dns_tcpOverUdp")
	defer cConn.Close()

	/* 连接目标地址: 有连接超时, 并且会拒绝本机/内网等地址 */
	sConn, err := proxyDialer.Dial("udp", host)
	if err != nil {
		vlog("dns dial %s: %v", host, err)
		return
	}
	defer sConn.Close() /* 一个连接上的所有查询复用同一个udp socket */

	respBuf := getTcpBuf()
	defer putTcpBuf(respBuf)
	resp := *respBuf

	var have, decSub, encSub int /* have: buffer里已有的字节数; decSub/encSub: 两个方向的xor偏移 */
	for {
		/* 读到一个完整的(2字节长度+DNS报文)请求 */
		var n int
		for {
			if have >= 2 {
				n = int(buffer[0])<<8 | int(buffer[1])
				if n < 12 || 2+n > len(buffer) { /* DNS报文头至少12字节, 同时防止越界 */
					return
				}
				if have >= 2+n {
					break
				}
			}
			if have == len(buffer) {
				return
			}
			cConn.SetReadDeadline(time.Now().Add(dnsIdleTimeout))
			rn, rerr := cConn.Read(buffer[have:])
			if rn > 0 {
				if len(CuteBi_XorCrypt_password) != 0 {
					decSub = CuteBi_XorCrypt(buffer[have:have+rn], decSub)
				}
				have += rn
			}
			if rerr != nil {
				return
			}
		}

		/* 转发查询, 等待DNS ID相同的回复(跳过之前超时的查询迟到的回复) */
		sConn.SetDeadline(time.Now().Add(config.Udp_timeout))
		if _, err = sConn.Write(buffer[2 : 2+n]); err != nil {
			return
		}
		var rlen int
		for {
			if rlen, err = sConn.Read(resp[2:]); err != nil {
				return
			}
			if rlen >= 2 && resp[2] == buffer[2] && resp[3] == buffer[3] {
				break
			}
		}

		/* 加上长度, 加密, 发回客户端 */
		resp[0], resp[1] = byte(rlen>>8), byte(rlen)
		if len(CuteBi_XorCrypt_password) != 0 {
			encSub = CuteBi_XorCrypt(resp[:2+rlen], encSub)
		}
		cConn.SetWriteDeadline(time.Now().Add(config.Tcp_timeout))
		if _, err = cConn.Write(resp[:2+rlen]); err != nil {
			return
		}

		/* 保留这个请求后面已经读到的数据(客户端流水线发送的下一个请求) */
		have = copy(buffer, buffer[2+n:have])
	}
}

/* 同时进行的httpDNS查询数上限(httpDNS不需要验证, 防止被用来耗尽资源) */
var httpDnsSem = make(chan struct{}, 128)

func Respond_HttpDNS(cConn net.Conn, header []byte) bool {
	/* 只在请求行里找dn=, 否则Cookie/User-Agent等头里恰好有"dn="的普通隧道请求会被当成httpDNS */
	reqLine := header
	if end := bytes.IndexByte(header, '\n'); end >= 0 {
		reqLine = header[:end]
	}
	var domainBegin string
	httpDNS_DomainSub := bytes.Index(reqLine, []byte("dn="))
	if httpDNS_DomainSub < 0 {
		return false
	}
	if _, err := fmt.Sscanf(string(reqLine[httpDNS_DomainSub+3:]), "%s", &domainBegin); err != nil {
		log.Println(err)
		return false
	}
	domain := strings.Split(domainBegin, "&")
	//log.Println("httpDNS domain: [" + domain[0] + "]")
	defer cConn.Close()
	select {
	case httpDnsSem <- struct{}{}:
		defer func() { <-httpDnsSem }()
	default:
		cConn.Write([]byte("HTTP/1.0 503 Service Unavailable\r\nConnection: Close\r\n\r\n"))
		return true
	}
	const notFound = "HTTP/1.0 404 Not Found\r\nConnection: Close\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><head><title>404 Not Found</title></head><body>404 Not Found</body></html>"
	ips, err := cachedLookupHost(domain[0]) /* 带缓存, 并且同一个域名的并发查询只查一次 */
	if err != nil {
		cConn.Write([]byte(notFound))
		return true
	}
	isIpv6 := bytes.Contains(reqLine, []byte("type=AAAA"))
	withTTL := bytes.Contains(reqLine, []byte("ttl=1"))
	for i := 0; i < len(ips); i++ {
		/* 不返回内网/本机地址, 避免泄露服务器所在网络的内部DNS信息 */
		if ip := net.ParseIP(ips[i]); ip != nil && isDeniedIP(ip) {
			continue
		}
		if strings.Contains(ips[i], ":") /*只有ipv6才包含':'*/ == isIpv6 {
			if withTTL {
				ips[i] += ",60"
			}
			fmt.Fprintf(cConn, "HTTP/1.0 200 OK\r\nConnection: Close\r\nContent-Length: %d\r\n\r\n%s", len(ips[i]), ips[i])
			return true
		}
	}
	/* 没有可返回的地址(不存在该类型的记录, 或者全部被过滤): 回一个404, 而不是不回复直接断开 */
	cConn.Write([]byte(notFound))
	return true
}
