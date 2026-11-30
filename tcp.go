package main

import (
	"bytes"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const TCP_BUFFER_SIZE = 32 * 1024

var tcpBufferPool sync.Pool = sync.Pool{
	New: func() interface{} {
		buff := make([]byte, TCP_BUFFER_SIZE)
		return &buff
	},
}

func getTcpBuf() *[]byte {
	return tcpBufferPool.Get().(*[]byte)
}

func putTcpBuf(buff *[]byte) {
	tcpBufferPool.Put(buff)
}

/* 关闭c的写方向(半关闭); 不支持半关闭或失败时直接关闭整个连接 */
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if cw.CloseWrite() == nil {
			return
		}
	}
	c.Close()
}

/*
把fromConn的数据转发到toConn

	fromConn正常结束(EOF)时只半关闭toConn, 另一个方向可以继续传输; 出错时关闭两端
*/
func tcpForward(fromConn, toConn net.Conn, payload []byte) {
	var RLen, CuteBi_XorCrypt_passwordSub int
	var err, wErr error
	for {
		now := time.Now()
		fromConn.SetReadDeadline(now.Add(config.Tcp_timeout))
		toConn.SetReadDeadline(now.Add(config.Tcp_timeout))
		RLen, err = fromConn.Read(payload)
		/* Read可能同时返回数据和错误(比如tls的close_notify), 要先处理完数据 */
		if RLen > 0 {
			if len(CuteBi_XorCrypt_password) != 0 {
				CuteBi_XorCrypt_passwordSub = CuteBi_XorCrypt(payload[:RLen], CuteBi_XorCrypt_passwordSub)
			}
			toConn.SetWriteDeadline(time.Now().Add(config.Tcp_timeout))
			if _, wErr = toConn.Write(payload[:RLen]); wErr != nil {
				fromConn.Close()
				toConn.Close()
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				closeWrite(toConn)
			} else {
				fromConn.Close()
				toConn.Close()
			}
			return
		}
	}
}

/* 从header中获取host */
func getProxyHost(header []byte) string {
	hostSub := bytes.Index(header, []byte(config.Proxy_key))
	if hostSub < 0 {
		return ""
	}
	hostSub += len(config.Proxy_key)
	hostEndSub := bytes.IndexByte(header[hostSub:], '\r')
	if hostEndSub < 0 {
		return ""
	}
	hostEndSub += hostSub
	if len(CuteBi_XorCrypt_password) != 0 {
		host, err := CuteBi_decrypt_host(header[hostSub:hostEndSub])
		if err != nil {
			log.Println(err)
			return ""
		}
		return string(host)
	} else {
		return string(header[hostSub:hostEndSub])
	}
}

/* 处理tcp会话, header只包含请求头, 只在本函数开头同步使用 */
func handleTcpSession(cConn net.Conn, header []byte) {
	// defer log.Println("A tcp client close")

	/* 获取请求头中的host */
	host := getProxyHost(header)
	if host == "" {
		log.Println("No proxy host: {" + string(header) + "}")
		cConn.Write([]byte("No proxy host"))
		cConn.Close()
		return
	}
	// log.Println("proxyHost: " + host)
	//tcpDNS over udpDNS
	if config.Enable_dns_tcpOverUdp && strings.HasSuffix(host, ":53") == true {
		dnsBuf := getTcpBuf()
		dns_tcpOverUdp(cConn, host, *dnsBuf)
		putTcpBuf(dnsBuf)
		return
	}
	/* 没有端口则默认使用80端口, 用SplitHostPort判断才能兼容不带方括号的ipv6地址 */
	if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
		host = net.JoinHostPort(strings.Trim(host, "[]"), "80")
	}
	/* 连接目标地址 */
	sConn, dialErr := net.Dial("tcp", host)
	if dialErr != nil {
		log.Println(dialErr)
		cConn.Write([]byte("Proxy address [" + host + "] DialTCP() error"))
		cConn.Close()
		return
	}
	/* 开始转发, 两个方向各用自己的缓冲区, 两个方向都结束后才归还缓冲区 */
	// log.Println("Start tcpForward")
	cBuf := getTcpBuf()
	sBuf := getTcpBuf()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tcpForward(cConn, sConn, *cBuf)
	}()
	tcpForward(sConn, cConn, *sBuf)
	wg.Wait()
	cConn.Close()
	sConn.Close()
	tcpBufferPool.Put(cBuf)
	tcpBufferPool.Put(sBuf)
}
