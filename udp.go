package main

import (
	"bytes"
	"errors"
	"log"
	"net"
	"time"
)

type UdpSession struct {
	cConn                                                            net.Conn
	udpSConn                                                         *net.UDPConn
	c2s_CuteBi_XorCrypt_passwordSub, s2c_CuteBi_XorCrypt_passwordSub int
}

func (udpSess *UdpSession) udpServerToClient() {
	defer recoverPanic("udpServerToClient")
	defer func() {
		udpSess.cConn.Close()
		udpSess.udpSConn.Close()
	}()

	rc, err := udpSess.udpSConn.SyscallConn()
	if err != nil {
		return
	}
	/* 不要在for里用:=申请变量, 否则每次循环都会重新申请内存 */
	var (
		RAddr                              *net.UDPAddr
		size, payload_len, ignore_head_len int
		rdRef, wrRef                       deadlineRefresher
	)
	for {
		if now := time.Now(); rdRef.due(now) {
			deadline := now.Add(config.Udp_timeout)
			udpSess.cConn.SetReadDeadline(deadline)
			udpSess.udpSConn.SetReadDeadline(deadline)
		}
		/* 先不占用缓冲区地等待数据报到达, 知道大小后再取合适的缓冲区 */
		if size, err = peekUdpSize(rc); err != nil {
			return
		}
		bp, big := getUdpBuf(size)
		payload := *bp
		payload_len, RAddr, err = udpSess.udpSConn.ReadFromUDP(payload[udpHdr:] /*24为httpUDP协议头保留使用*/)
		if err != nil {
			putUdpBuf(bp, big)
			return
		}
		if payload_len <= 0 { /* 空数据报, 跳过 */
			putUdpBuf(bp, big)
			continue
		}
		//fmt.Println("readUdpServerLen: ", payload_len, "RAddr: ", RAddr.String())
		/* 用To4判断: 在没有ipv6的系统上RAddr.IP只有4字节, 按0xffff前缀判断会把ipv4误判成ipv6 */
		if ip4 := RAddr.IP.To4(); ip4 != nil {
			/* ipv4 */
			ignore_head_len = 12                 //数组前面的12字节不需要
			payload[12] = byte(payload_len + 10) //从第13个字节开始设置协议头
			payload[13] = byte((payload_len + 10) >> 8)
			copy(payload[14:18], []byte{0, 0, 0, 1})
			copy(payload[18:22], ip4)
		} else {
			/* ipv6 */
			ignore_head_len = 0
			payload[0] = byte(payload_len + 22)
			payload[1] = byte((payload_len + 22) >> 8)
			copy(payload[2:6], []byte{0, 0, 0, 3})
			copy(payload[6:22], []byte(RAddr.IP))
		}
		payload[22] = byte(RAddr.Port >> 8)
		payload[23] = byte(RAddr.Port)
		if len(CuteBi_XorCrypt_password) != 0 {
			udpSess.s2c_CuteBi_XorCrypt_passwordSub = CuteBi_XorCrypt(payload[ignore_head_len:udpHdr+payload_len], udpSess.s2c_CuteBi_XorCrypt_passwordSub)
		}
		if now := time.Now(); wrRef.due(now) {
			udpSess.cConn.SetWriteDeadline(now.Add(config.Udp_timeout))
		}
		_, err = udpSess.cConn.Write(payload[ignore_head_len : udpHdr+payload_len])
		putUdpBuf(bp, big)
		if err != nil {
			return
		}
	}
}

func (udpSess *UdpSession) writeToServer(httpUDP_data []byte) int {
	var (
		udpAddr                           net.UDPAddr
		err                               error
		pkgSub, httpUDP_protocol_head_len int
		pkgLen                            uint16
	)
	for pkgSub = 0; pkgSub+2 < len(httpUDP_data); pkgSub += 2 + int(pkgLen) {
		pkgLen = uint16(httpUDP_data[pkgSub]) | (uint16(httpUDP_data[pkgSub+1]) << 8) //2字节储存包的长度，包括socks5头
		//log.Println("pkgSub: ", pkgSub, ", pkgLen: ", pkgLen, "  ", uint16(len(httpUDP_data)))
		if pkgSub+2+int(pkgLen) > len(httpUDP_data) {
			return pkgSub /* 包还没收完整: 只消费前面已经转发过的包, 否则下次会把它们重复发送 */
		}
		if pkgLen <= 10 { /* 没有载荷的空包: 跳过它, 不能留在缓冲区里, 否则会堵住后面所有的包 */
			continue
		}
		if bytes.HasPrefix(httpUDP_data[pkgSub+3:pkgSub+5], []byte{0, 0}) == false {
			return -1 /* 协议头错误, 数据流无法重新同步, 结束会话 */
		}
		if httpUDP_data[pkgSub+5] == 1 {
			/* ipv4 */
			udpAddr.IP = net.IPv4(httpUDP_data[pkgSub+6], httpUDP_data[pkgSub+7], httpUDP_data[pkgSub+8], httpUDP_data[pkgSub+9])
			udpAddr.Port = int((uint16(httpUDP_data[pkgSub+10]) << 8) | uint16(httpUDP_data[pkgSub+11]))
			httpUDP_protocol_head_len = 12
		} else {
			if pkgLen <= 22 { /* ipv6没有载荷的空包, 同上跳过 */
				continue
			}
			/* ipv6 */
			udpAddr.IP = net.IP(httpUDP_data[pkgSub+6 : pkgSub+22])
			udpAddr.Port = int((uint16(httpUDP_data[pkgSub+22]) << 8) | uint16(httpUDP_data[pkgSub+23]))
			httpUDP_protocol_head_len = 24
		}
		//log.Println("WriteToUdpAddr: ", udpAddr.String())
		if isDeniedIP(udpAddr.IP) { /* 禁止通过代理向本机/内网地址发UDP包, 丢弃这个包 */
			continue
		}
		if _, err = udpSess.udpSConn.WriteToUDP(httpUDP_data[pkgSub+httpUDP_protocol_head_len:pkgSub+2+int(pkgLen)], &udpAddr); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return -1
			}
			/* 单个包发送失败(目标不可达、端口0等)只丢弃这个包, 不能中断整个UDP会话 */
			continue
		}
	}

	return int(pkgSub)
}

func (udpSess *UdpSession) udpClientToServer(httpUDP_data []byte) {
	defer recoverPanic("udpClientToServer")
	var (
		payload_len, RLen, WLen int
		err                     error
		rdRef                   deadlineRefresher
	)
	bp, big := getUdpBuf(0) /* 先用小缓冲区, 遇到装不下的大包再换成64KB的 */
	payload := *bp

	defer func() {
		putUdpBuf(bp, big)
		udpSess.cConn.Close()
		udpSess.udpSConn.Close()
	}()

	/* 换成大缓冲区(已经读到的数据复制过去); 本来就是大缓冲区或者还是装不下就返回false */
	grow := func(need int) bool {
		if need <= len(payload) {
			return true
		}
		if big {
			return false
		}
		nbp := udpBigPool.Get().(*[]byte)
		copy(*nbp, payload[:payload_len])
		putUdpBuf(bp, false)
		bp, big, payload = nbp, true, *nbp
		return need <= len(payload)
	}

	if httpUDP_data != nil {
		WLen = udpSess.writeToServer(httpUDP_data)
		if WLen == -1 {
			return
		}
		if WLen < len(httpUDP_data) {
			rest := httpUDP_data[WLen:]
			if !grow(len(rest)) {
				return
			}
			payload_len = copy(payload, rest)
		}
	}
	for {
		if payload_len == len(payload) { /* 缓冲区满了但还没有凑成一个完整的包 */
			if payload_len < 2 {
				return
			}
			if !grow(2 + (int(payload[0]) | int(payload[1])<<8)) {
				return
			}
		}
		if now := time.Now(); rdRef.due(now) {
			deadline := now.Add(config.Udp_timeout)
			udpSess.cConn.SetReadDeadline(deadline)
			udpSess.udpSConn.SetReadDeadline(deadline)
		}
		RLen, err = udpSess.cConn.Read(payload[payload_len:])
		if err != nil || RLen <= 0 {
			return
		}
		if len(CuteBi_XorCrypt_password) != 0 {
			udpSess.c2s_CuteBi_XorCrypt_passwordSub = CuteBi_XorCrypt(payload[payload_len:payload_len+RLen], udpSess.c2s_CuteBi_XorCrypt_passwordSub)
		}
		payload_len += RLen
		//log.Println("Read Client: ", payload_len)
		WLen = udpSess.writeToServer(payload[:payload_len])
		if WLen == -1 {
			return
		} else if WLen < payload_len {
			payload_len = copy(payload, payload[WLen:payload_len])
		} else {
			payload_len = 0
		}
	}
}

func (udpSess *UdpSession) initUdp(httpUDP_data []byte) bool {
	if httpUDP_data != nil && len(CuteBi_XorCrypt_password) != 0 {
		if len(httpUDP_data) < 5 {
			return false
		}
		de := make([]byte, 5)
		copy(de, httpUDP_data[0:5])
		CuteBi_XorCrypt(de, 0)
		if de[2] != 0 || de[3] != 0 || de[4] != 0 {
			return false
		}
		udpSess.c2s_CuteBi_XorCrypt_passwordSub = CuteBi_XorCrypt(httpUDP_data, 0)
	}
	var err error
	udpSess.udpSConn, err = net.ListenUDP("udp", nil)
	if err != nil {
		log.Println(err)
		return false
	}

	return true
}

func handleUdpSession(cConn net.Conn, httpUDP_data []byte) {
	//defer log.Println("A udp client close")

	/* httpUDP_data指向调用者的缓冲区, 调用者返回后会把它放回池里, 而udpClientToServer还在另一个goroutine里使用, 所以必须复制一份 */
	if httpUDP_data != nil {
		httpUDP_data = append([]byte(nil), httpUDP_data...)
	}
	udpSess := new(UdpSession)
	udpSess.cConn = cConn
	if udpSess.initUdp(httpUDP_data) == false {
		cConn.Close()
		log.Println("Is not httpUDP protocol or Decrypt failed")
		return
	}
	//log.Println("Start udpForward")
	go udpSess.udpClientToServer(httpUDP_data)
	udpSess.udpServerToClient()
}
