package main

import "syscall"

/* 等到socket上有数据报到达(会遵守SetReadDeadline), 返回它的真实大小, 数据报仍然留在socket里.
   MSG_PEEK不取走数据, MSG_TRUNC让recvfrom返回数据报的真实长度(即使缓冲区只有1字节).
   这样等待数据期间不需要持有缓冲区 */
func peekUdpSize(rc syscall.RawConn) (int, error) {
	var size int
	var serr error
	err := rc.Read(func(fd uintptr) bool {
		var one [1]byte
		n, _, e := syscall.Recvfrom(int(fd), one[:], syscall.MSG_PEEK|syscall.MSG_TRUNC)
		if e == syscall.EAGAIN || e == syscall.EINTR {
			return false /* 还没有数据, 继续等 */
		}
		size, serr = n, e
		return true
	})
	if err != nil {
		return 0, err
	}
	return size, serr
}
