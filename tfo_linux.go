package main

import (
	"log"
	"net"
	"syscall"
)

/* Linux的TCP_FASTOPEN选项号是23(0x17). 用SyscallConn设置, 不用File().Fd():
   后者会复制fd并把共享的监听socket改成阻塞模式 */
const tcpFastopenOpt = 0x17

func enableTcpFastopen(listener net.Listener) {
	tl, ok := listener.(*net.TCPListener)
	if !ok {
		return
	}
	rc, err := tl.SyscallConn()
	if err != nil {
		log.Println(err)
		return
	}
	var serr error
	if err = rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpFastopenOpt, 1)
	}); err != nil {
		log.Println(err)
		return
	}
	if serr != nil {
		log.Println("enable TFO:", serr)
	}
}
