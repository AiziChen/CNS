package main

import (
	"bytes"
	"crypto/tls"
	"log"
	"net"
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

func rspHeader(header []byte) []byte {
	if bytes.Contains(header, []byte("WebSocket")) == true {
		return []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: CuteBi Network Tunnel, (%>w<%)\r\n\r\n")
	} else if bytes.HasPrefix(header, []byte("CON")) == true {
		return []byte("HTTP/1.1 200 Connection established\r\nServer: CuteBi Network Tunnel, (%>w<%)\r\nConnection: keep-alive\r\n\r\n")
	} else {
		return []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nServer: CuteBi Network Tunnel, (%>w<%)\r\nConnection: keep-alive\r\n\r\n")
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
	defer putTcpBuf(bufPtr)

	payload := *bufPtr
	var payloadLen, headerEnd int
	for {
		if payloadLen == len(payload) { /* 请求头过大 */
			cConn.Close()
			return
		}
		cConn.SetReadDeadline(time.Now().Add(config.Tcp_timeout))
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
			if WLen, err := cConn.Write(rspHeader(header)); err != nil || WLen <= 0 {
				cConn.Close()
				return
			}
			/* 转为tls的conn */
			if tlsConfig != nil {
				cConn = tls.Server(cConn, tlsConfig)
			}
			if bytes.Contains(header, []byte(config.Udp_flag)) == true {
				handleUdpSession(cConn, nil)
			} else {
				handleTcpSession(cConn, header)
			}
		}
	}
}

func startHttpTunnel(listen_addr string) {

	listener, err := net.Listen("tcp", listen_addr)
	if err != nil { /* 必须先检查err, listener为nil时调用它的方法会panic */
		log.Println(err)
		return
	}
	defer listener.Close()
	if config.Enable_TFO {
		enableTcpFastopen(listener)
	}
	tcpListener := listener.(*net.TCPListener)

	for {
		conn, err := tcpListener.AcceptTCP()
		if err != nil {
			log.Println(err)
			time.Sleep(3 * time.Second)
			continue
		}
		conn.SetKeepAlive(true)
		conn.SetKeepAlivePeriod(time.Minute)
		go handleTunnel(conn, getTcpBuf(), config.Tls.tlsConfig)
	}
}
