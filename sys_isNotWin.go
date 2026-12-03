//go:build !windows
// +build !windows

package main

import (
	"log"
	"syscall"
)

func setMaxNofile() {
	const want = 1048576
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: want, Max: want}); err != nil {
		/* 非root且没有CAP_SYS_RESOURCE时不能提高硬限制: 退而求其次, 把软限制提到当前硬限制 */
		var rl syscall.Rlimit
		if gerr := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); gerr != nil {
			log.Println("getrlimit:", gerr)
			return
		}
		if rl.Cur < rl.Max {
			rl.Cur = rl.Max
			if serr := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl); serr != nil {
				log.Println("setrlimit:", serr)
			}
		}
	}
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		log.Println("getrlimit:", err)
		return
	}
	cur := uint64(rl.Cur)
	if cur < want {
		log.Printf("WARNING: open files limit is %d (wanted %d); raise LimitNOFILE in the systemd unit or run `ulimit -n`", cur, want)
	}
	/* 每个代理会话要用2个文件描述符(客户端+目标) */
	if config.Max_conns > 0 && uint64(config.Max_conns)*2 > cur {
		log.Printf("WARNING: Max_conns=%d needs up to %d file descriptors but the limit is %d; lower Max_conns or raise the limit", config.Max_conns, config.Max_conns*2, cur)
	}
}

func setsid() {
	syscall.Setsid()
}
