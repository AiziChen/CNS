package main

import "sync"

const (
	udpHdr      = 24   /* 为httpUDP协议头保留的字节数 */
	udpSmallMax = 2048 /* 不超过这个大小的数据报使用小缓冲区 */
)

/* UDP缓冲区按需分配: 大多数数据报都小于MTU, 用小缓冲区就够了; 只有遇到大包才用64KB的缓冲区.
   空闲的会话不再占用128KB内存 */
var udpSmallPool = sync.Pool{New: func() interface{} {
	b := make([]byte, udpHdr+udpSmallMax)
	return &b
}}

var udpBigPool = sync.Pool{New: func() interface{} {
	b := make([]byte, 65536)
	return &b
}}

/* 返回能放下datagramLen字节数据(外加udpHdr字节协议头)的缓冲区, 第二个返回值表示是不是大缓冲区 */
func getUdpBuf(datagramLen int) (*[]byte, bool) {
	if datagramLen <= udpSmallMax {
		return udpSmallPool.Get().(*[]byte), false
	}
	return udpBigPool.Get().(*[]byte), true
}

func putUdpBuf(b *[]byte, big bool) {
	if big {
		udpBigPool.Put(b)
	} else {
		udpSmallPool.Put(b)
	}
}
