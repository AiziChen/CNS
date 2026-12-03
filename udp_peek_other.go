//go:build !linux
// +build !linux

package main

import "syscall"

/* 非Linux系统没有MSG_TRUNC的保证, 直接按最大的数据报处理(和原来的行为一样) */
func peekUdpSize(rc syscall.RawConn) (int, error) { return 65536, nil }
