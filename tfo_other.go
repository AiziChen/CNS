//go:build !linux
// +build !linux

package main

import (
	"log"
	"net"
)

/* 其他系统的TCP_FASTOPEN选项号不同(macOS 0x105, FreeBSD 0x401, Windows不支持), 这里不启用 */
func enableTcpFastopen(listener net.Listener) {
	log.Println("Enable_TFO is only supported on Linux, ignored")
}
