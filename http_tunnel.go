package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"log"
	"net"
	"strings"
	"time"
)

/* 区分http和httpUDP至少需要的字节数: 最长的请求方法(CONNECT/OPTIONS/WRAPPED)是7字节 */
const protoDetectLen = 7

func isHttpHeader(header []byte) bool {
	if bytes.HasPrefix(header, []byte("CONNECT")) == true ||
		bytes.HasPrefix(header, []byte("GET")) == true ||
		bytes.HasPrefix(header, []byte("POST")) == true ||
		bytes.HasPrefix(header, []byte("HEAD")) == true ||
		bytes.HasPrefix(header, []byte("PUT")) == true ||
		bytes.HasPrefix(header, []byte("COPY")) == true ||
		bytes.HasPrefix(header, []byte("DELETE")) == true ||
		bytes.HasPrefix(header, []byte("MOVE")) == true ||
		bytes.HasPrefix(header, []byte("OPTIONS")) == true ||
		bytes.HasPrefix(header, []byte("LINK")) == true ||
		bytes.HasPrefix(header, []byte("UNLINK")) == true ||
		bytes.HasPrefix(header, []byte("TRACE")) == true ||
		bytes.HasPrefix(header, []byte("PATCH")) == true ||
		bytes.HasPrefix(header, []byte("WRAPPED")) == true {
		return true
	}
	return false
}

/* 按RFC 6455计算Sec-WebSocket-Accept; 请求里没有key时(自定义客户端)返回RFC示例里的固定值 */
func wsAccept(header []byte) string {
	const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	const keyName = "sec-websocket-key:"
	for _, line := range bytes.Split(header, []byte("\n")) {
		if len(line) > len(keyName) && strings.EqualFold(string(line[:len(keyName)]), keyName) {
			sum := sha1.Sum([]byte(strings.TrimSpace(string(line[len(keyName):])) + guid))
			return base64.StdEncoding.EncodeToString(sum[:])
		}
	}
	return "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
}

/* 响应头不带任何自定义的Server标识, 避免被扫描器识别 */
func rspHeader(header []byte) []byte {
	if bytes.Contains(header, []byte("WebSocket")) == true {
		return []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(header) + "\r\n\r\n")
	} else if bytes.HasPrefix(header, []byte("CON")) == true {
		return []byte("HTTP/1.1 200 Connection established\r\nConnection: keep-alive\r\n\r\n")
	} else {
		return []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n")
	}
}

/* 把读请求头时多读到的数据(请求头后面紧跟的数据)放回连接的读取端 */
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

/* 让半关闭(CloseWrite)能穿透这一层包装 */
func (c *prefixConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

func handleTunnel(cConn net.Conn, bufPtr *[]byte, tlsConfig *tls.Config) {
	/* payload只在本函数的同步流程里使用, 不会再传给其他goroutine, 所以返回时放回池里是安全的 */
	defer putHdrBuf(bufPtr)
	payload := *bufPtr

	var payloadLen, headerEnd int
	/* 整个请求头(tls监听时包括握手)必须在Header_timeout内收完, 防止slowloris */
	headerDeadline := time.Now().Add(config.Header_timeout)
	for {
		if payloadLen == len(payload) { /* 请求头过大 */
			cConn.Close()
			return
		}
		cConn.SetReadDeadline(headerDeadline)
		RLen, err := cConn.Read(payload[payloadLen:]) /* 必须追加到已读数据后面, 不能从头覆盖 */
		if RLen > 0 {
			payloadLen += RLen
		}
		if err != nil || RLen <= 0 {
			cConn.Close()
			return
		}
		if payloadLen < protoDetectLen { /* 数据太少, 还不能判断是不是http */
			continue
		}
		if !isHttpHeader(payload[:payloadLen]) {
			break
		}
		if end := bytes.Index(payload[:payloadLen], []byte("\n\r\n")); end >= 0 {
			headerEnd = end + 3
			break
		}
	}
	cConn.SetReadDeadline(time.Time{}) /* 请求头阶段结束, 后面的流程会自己设置超时 */
	if isHttpHeader(payload[:payloadLen]) == false {
		/* 转为tls的conn */
		if tlsConfig != nil {
			cConn = tls.Server(cConn, tlsConfig)
		}
		handleUdpSession(cConn, payload[:payloadLen])
	} else {
		header := payload[:headerEnd]
		if headerEnd < payloadLen {
			/* 请求头后面还有数据, 复制出来放回读取端, 否则这部分数据会丢失 */
			cConn = &prefixConn{Conn: cConn, prefix: append([]byte(nil), payload[headerEnd:payloadLen]...)}
		}
		if config.Enable_httpDNS == false || Respond_HttpDNS(cConn, header) == false { /*优先处理httpDNS请求*/
			isUdp := bytes.Contains(header, []byte(config.Udp_flag))
			var host string
			if !isUdp {
				/* 先验证再响应: 没有(或解密不出)目标地址的请求伪装成普通网站的404, 不暴露代理特征 */
				host = getProxyHost(header)
				if host == "" {
					vlog("reject %s: no valid proxy host", remoteIP(cConn))
					cConn.Write(notFoundRsp)
					cConn.Close()
					return
				}
			}
			if WLen, err := cConn.Write(rspHeader(header)); err != nil || WLen <= 0 {
				cConn.Close()
				return
			}
			/* 转为tls的conn */
			if tlsConfig != nil {
				cConn = tls.Server(cConn, tlsConfig)
			}
			if isUdp {
				handleUdpSession(cConn, nil)
			} else {
				handleTcpSession(cConn, host)
			}
		}
	}
}

func startHttpTunnel(listen_addr string, started chan<- bool) {
	listener, err := net.Listen("tcp", listen_addr)
	if err != nil { /* 必须先检查err, listener为nil时调用它的方法会panic */
		log.Println(err)
		started <- false
		return
	}
	defer listener.Close()
	if config.Enable_TFO {
		enableTcpFastopen(listener)
	}
	tcpListener := listener.(*net.TCPListener)
	started <- true

	for {
		conn, err := tcpListener.AcceptTCP()
		if err != nil {
			log.Println(err)
			time.Sleep(3 * time.Second)
			continue
		}
		conn.SetKeepAlive(true)
		conn.SetKeepAlivePeriod(time.Minute)
		serveAccepted(conn, func(c net.Conn) {
			handleTunnel(c, getHdrBuf(), config.Tls.tlsConfig)
		})
	}
}
