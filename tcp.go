package main

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

/* 转发数据用的缓冲区, 大小由Buffer_size配置(默认32KB). 池里存指针, Put时不会再分配内存 */
var tcpBufferPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, config.Buffer_size)
		return &b
	},
}

func getTcpBuf() *[]byte  { return tcpBufferPool.Get().(*[]byte) }
func putTcpBuf(b *[]byte) { tcpBufferPool.Put(b) }

/* 读请求头用的小缓冲区. 每个新连接一开始就要用它, 所以不能和转发缓冲区共用, 否则大量连接(包括恶意的半开连接)会让内存膨胀 */
const hdrBufSize = 8192

var hdrBufferPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, hdrBufSize)
		return &b
	},
}

func getHdrBuf() *[]byte  { return hdrBufferPool.Get().(*[]byte) }
func putHdrBuf(b *[]byte) { hdrBufferPool.Put(b) }

/* 限制设置超时的频率: SetDeadline每次都要操作定时器, 数据量大时每个包都设置一遍开销不小 */
type deadlineRefresher struct{ last time.Time }

func (d *deadlineRefresher) due(now time.Time) bool {
	if now.Sub(d.last) > time.Second {
		d.last = now
		return true
	}
	return false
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

/* 把fromConn的数据转发到toConn
   fromConn正常结束(EOF)时只半关闭toConn, 另一个方向可以继续传输; 出错时关闭两端 */
func tcpForward(fromConn, toConn net.Conn, payload []byte) {
	var (
		RLen, CuteBi_XorCrypt_passwordSub int
		err, wErr                         error
		rdRef, wrRef                      deadlineRefresher
	)
	for {
		/* 读超时最多每秒刷新一次. 两端都要刷新: 任意一个方向有数据都算连接活跃 */
		if now := time.Now(); rdRef.due(now) {
			deadline := now.Add(config.Tcp_timeout)
			fromConn.SetReadDeadline(deadline)
			toConn.SetReadDeadline(deadline)
		}
		RLen, err = fromConn.Read(payload)
		/* Read可能同时返回数据和错误(比如tls的close_notify), 要先处理完数据 */
		if RLen > 0 {
			if len(CuteBi_XorCrypt_password) != 0 {
				CuteBi_XorCrypt_passwordSub = CuteBi_XorCrypt(payload[:RLen], CuteBi_XorCrypt_passwordSub)
			}
			/* 写超时要以读到数据的时刻为准(Read可能阻塞了很久), 同样最多每秒刷新一次 */
			if now := time.Now(); wrRef.due(now) {
				toConn.SetWriteDeadline(now.Add(config.Tcp_timeout))
			}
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

/* 可选的零拷贝转发(Enable_splice): 两端都是原始TCP连接(没有加密、没有tls)时, io.Copy在Linux上会用splice(2), 数据不经过用户态.
   代价: 不再有空闲超时(无法在splice过程中刷新超时), 靠TCP keepalive发现断开的对端 */
func spliceCopy(from, to *net.TCPConn) {
	if _, err := io.Copy(to, from); err != nil {
		from.Close()
		to.Close()
		return
	}
	to.CloseWrite()
}

func spliceSession(cConn, sConn *net.TCPConn) {
	cConn.SetDeadline(time.Time{})
	sConn.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverPanic("spliceCopy")
		spliceCopy(cConn, sConn)
	}()
	spliceCopy(sConn, cConn)
	wg.Wait()
	cConn.Close()
	sConn.Close()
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
			vlog("decrypt host: %v", err)
			return ""
		}
		return string(host)
	} else {
		return string(header[hostSub:hostEndSub])
	}
}

/* 处理tcp会话, host是已经验证过的目标地址 */
func handleTcpSession(cConn net.Conn, host string) {
	// defer log.Println("A tcp client close")

	// log.Println("proxyHost: " + host)
	//tcpDNS over udpDNS
	/* 用SplitHostPort判断端口, HasSuffix(":53")会把没有端口的ipv6地址(如2001:db8::53)误判成DNS */
	if config.Enable_dns_tcpOverUdp {
		if _, port, splitErr := net.SplitHostPort(host); splitErr == nil && port == "53" {
			dnsBuf := getHdrBuf()
			dns_tcpOverUdp(cConn, host, *dnsBuf)
			putHdrBuf(dnsBuf)
			return
		}
	}
	/* 没有端口则默认使用80端口, 用SplitHostPort判断才能兼容不带方括号的ipv6地址 */
	if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
		host = net.JoinHostPort(strings.Trim(host, "[]"), "80")
	}
	/* 连接目标地址: 有连接超时, 并且会拒绝本机/内网等地址(见security.go) */
	sConn, dialErr := proxyDialer.Dial("tcp", host)
	if dialErr != nil {
		vlog("dial %s: %v", host, dialErr) /* 不把目标地址和错误信息回显给客户端 */
		cConn.Close()
		return
	}
	/* 零拷贝转发 */
	if config.Enable_splice && len(CuteBi_XorCrypt_password) == 0 {
		if cTCP, ok := cConn.(*net.TCPConn); ok {
			if sTCP, ok := sConn.(*net.TCPConn); ok {
				spliceSession(cTCP, sTCP)
				return
			}
		}
	}
	/* 开始转发, 两个方向各用自己的缓冲区, 两个方向都结束后才归还缓冲区 */
	// log.Println("Start tcpForward")
	cBuf := getTcpBuf()
	sBuf := getTcpBuf()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer recoverPanic("tcpForward")
		tcpForward(cConn, sConn, *cBuf)
	}()
	tcpForward(sConn, cConn, *sBuf)
	wg.Wait()
	cConn.Close()
	sConn.Close()
	putTcpBuf(cBuf)
	putTcpBuf(sBuf)
}
