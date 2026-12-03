package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type JsonConfig struct {
	Tls                                               TlsServer
	Listen_addr                                       []string
	Proxy_key, Udp_flag, Encrypt_password, Pid_path   string
	Log_path                                          string
	Tcp_timeout, Udp_timeout, Header_timeout          time.Duration
	Max_conns, Max_conns_per_ip, Buffer_size          int
	Enable_dns_tcpOverUdp, Enable_httpDNS, Enable_TFO bool
	Allow_private_dest, Verbose, Enable_splice        bool
}

var config = JsonConfig{
	Proxy_key:      "Host",
	Udp_flag:       "httpUDP",
	Tcp_timeout:    600,
	Udp_timeout:    30,
	Enable_httpDNS: true,

	Header_timeout:   10,
	Max_conns:        50000,
	Max_conns_per_ip: 2000,
	Buffer_size:      32768,
}

func jsonLoad(filename string, v *JsonConfig) {
	data, err := os.ReadFile(filename)
	if err != nil {
		log.Fatal(err)
		return
	}
	err = json.Unmarshal(data, v)
	if err != nil {
		log.Fatal(err)
		return
	}
}

func pidSaveToFile(pidPath string) {
	fp, err := os.Create(pidPath)
	if err != nil {
		fmt.Println(err)
		return
	}
	_, err = fp.WriteString(fmt.Sprintf("%d", os.Getpid()))
	if err != nil {
		fmt.Println(err)
	}
	fp.Close()
}

func handleCmd() {
	var (
		jsonConfigPath      string
		help, enable_daemon bool
	)

	flag.StringVar(&jsonConfigPath, "config", "", "json config path")
	flag.BoolVar(&enable_daemon, "daemon", false, "daemon mode switch")
	flag.BoolVar(&help, "h", false, "")
	flag.BoolVar(&help, "help", false, "display this message")
	flag.Parse()

	if help == true {
		fmt.Print("　/) /)\n" +
			"ฅ(՞•ﻌ•՞)ฅ\n" +
			"CuteBi Network Server 0.4.3\nAuthor: CuteBi(Mmmdbybyd)\nE-mail: supercutename@gmail.com\n\n")
		flag.Usage()
		os.Exit(0)
	}
	if jsonConfigPath == "" {
		flag.Usage()
		fmt.Println("\n\nFind't json config file")
		os.Exit(1)
	}
	/* 先读配置再判断daemon, 这样才能知道Log_path */
	jsonLoad(jsonConfigPath, &config)
	if enable_daemon == true {
		args := append(append([]string(nil), os.Args[1:]...), "-daemon=false")
		cmd := exec.Command(os.Args[0], args...)
		if config.Log_path != "" {
			/* daemon模式下stdout/stderr默认是/dev/null, 日志(警告、panic堆栈)会全部丢失, 所以写到Log_path */
			logFile, err := os.OpenFile(config.Log_path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			cmd.Stdout, cmd.Stderr = logFile, logFile
		} else {
			fmt.Println("WARNING: daemon mode without Log_path: all log output will be discarded")
		}
		if err := cmd.Start(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	/* 空值或<=0的配置用默认值: 超时为0会让所有连接立刻超时, Udp_flag为空会让每个请求都被当成UDP */
	if config.Proxy_key == "" {
		config.Proxy_key = "Host"
	}
	if config.Udp_flag == "" {
		config.Udp_flag = "httpUDP"
	}
	if config.Tcp_timeout <= 0 {
		config.Tcp_timeout = 600
	}
	if config.Udp_timeout <= 0 {
		config.Udp_timeout = 30
	}
	if config.Header_timeout <= 0 {
		config.Header_timeout = 10
	}
	config.Proxy_key = "\n" + config.Proxy_key + ": "
	CuteBi_XorCrypt_password = []byte(config.Encrypt_password)
	initXorKey()
	if config.Buffer_size < 4096 {
		config.Buffer_size = 4096
	} else if config.Buffer_size > 1<<20 {
		config.Buffer_size = 1 << 20
	}
	config.Tcp_timeout *= time.Second
	config.Udp_timeout *= time.Second
	config.Header_timeout *= time.Second
}

func strarChileProc() {
	if os.Getenv("CHILD_PORC") == "true" {
		return
	}
	/* pid文件记录守护(父)进程的pid, 这样kill这个pid时子进程不会被自动重新拉起 */
	if config.Pid_path != "" {
		pidSaveToFile(config.Pid_path)
	}

	var (
		mu    sync.Mutex
		child *os.Process
	)
	stopCh := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		<-sigCh
		close(stopCh)
		mu.Lock()
		if child != nil {
			child.Kill()
		}
		mu.Unlock()
	}()

	delay := time.Second
	for {
		select {
		case <-stopCh:
			os.Exit(0)
		default:
		}
		cmd := exec.Command(os.Args[0], os.Args[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Env = []string{"CHILD_PORC=true"}
		startTime := time.Now()
		mu.Lock()
		err := cmd.Start()
		if err == nil {
			child = cmd.Process
			select { /* 信号恰好在启动子进程的同时到达 */
			case <-stopCh:
				child.Kill()
			default:
			}
		}
		mu.Unlock()
		if err != nil {
			log.Println(err)
		} else {
			cmd.Wait()
			mu.Lock()
			child = nil
			mu.Unlock()
		}
		select {
		case <-stopCh:
			os.Exit(0)
		default:
		}
		/* 子进程退出后退避重启, 避免启动就崩溃时CPU空转 */
		if time.Since(startTime) > 10*time.Second {
			delay = time.Second
		} else {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
		select {
		case <-stopCh:
			os.Exit(0)
		case <-time.After(delay):
		}
	}
}

func initProcess() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
	handleCmd()
	strarChileProc()
	setsid()
	setMaxNofile()
	signal.Ignore(syscall.SIGPIPE)
}

func main() {
	initProcess()
	/* 设置TCP_FASTOPEN选项本身不需要root权限, 失败时enableTcpFastopen会打印错误, 所以不再强制要求root, 建议用非root用户运行 */
	if os.Geteuid() == 0 {
		log.Println("WARNING: running as root; run CNS as an unprivileged user (see cns.service)")
	}
	if len(config.Encrypt_password) == 0 {
		log.Println("WARNING: Encrypt_password is empty: anyone who can reach this server can use it as a proxy")
	} else if len(config.Encrypt_password) < 8 {
		log.Println("WARNING: Encrypt_password is short; the XOR scheme is weak, prefer TLS listeners (Tls.listen_addr) with a real certificate")
	}
	if config.Allow_private_dest {
		log.Println("WARNING: Allow_private_dest is true: loopback/private/link-local addresses are reachable through this proxy")
	}
	total := len(config.Tls.Listen_addr) + len(config.Listen_addr)
	if total == 0 {
		log.Fatal("no listen address configured")
	}
	started := make(chan bool, total) /* 每个监听goroutine恰好报告一次: 绑定成功true, 失败false */
	if len(config.Tls.Listen_addr) > 0 {
		config.Tls.makeCertificateConfig()
		for i := len(config.Tls.Listen_addr) - 1; i >= 0; i-- {
			go config.Tls.startTls(config.Tls.Listen_addr[i], started)
		}
	}
	for i := len(config.Listen_addr) - 1; i >= 0; i-- {
		go startHttpTunnel(config.Listen_addr[i], started)
	}
	/* 全部监听都失败时必须退出, 否则进程空转, 守护进程/systemd也不会重启它; 只有部分失败时继续运行 */
	ok := 0
	for i := 0; i < total; i++ {
		if <-started {
			ok++
		}
	}
	if ok == 0 {
		log.Fatal("no listener could be started")
	}
	select {}
}
