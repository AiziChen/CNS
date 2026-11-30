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
	Tcp_timeout, Udp_timeout                          time.Duration
	Enable_dns_tcpOverUdp, Enable_httpDNS, Enable_TFO bool
}

var config = JsonConfig{
	Proxy_key:      "Host",
	Udp_flag:       "httpUDP",
	Tcp_timeout:    600,
	Udp_timeout:    30,
	Enable_httpDNS: true,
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
	_, err = fmt.Fprintf(fp, "%d", os.Getpid())
	if err != nil {
		fmt.Println(err)
	}
	fp.Close()
}

func handleCmd() {
	var (
		err                 error
		jsonConfigPath      string
		help, enable_daemon bool
	)

	flag.StringVar(&jsonConfigPath, "config", "", "json config path")
	flag.BoolVar(&enable_daemon, "daemon", false, "daemon mode switch")
	flag.BoolVar(&help, "h", false, "")
	flag.BoolVar(&help, "help", false, "display this message")
	flag.Parse()

	if help == true {
		fmt.Println("　/) /)\n" +
			"ฅ(՞•ﻌ•՞)ฅ\n" +
			"CuteBi Network Server 0.4.3\nAuthor: CuteBi(Mmmdbybyd)\nE-mail: supercutename@gmail.com\n")
		flag.Usage()
		os.Exit(0)
	}
	if jsonConfigPath == "" {
		flag.Usage()
		fmt.Println("\n\nFind't json config file")
		os.Exit(1)
	}
	if enable_daemon == true {
		/*
			cmd := exec.Command(os.Args[0], []string(append(os.Args[1:], "-daemon=false"))...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			cmd.Start()
		*/
		exec.Command(os.Args[0], []string(append(os.Args[1:], "-daemon=false"))...).Start()
		os.Exit(0)
	}
	jsonLoad(jsonConfigPath, &config)

	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
	config.Proxy_key = "\n" + config.Proxy_key + ": "
	CuteBi_XorCrypt_password = []byte(config.Encrypt_password)
	config.Tcp_timeout *= time.Second
	config.Udp_timeout *= time.Second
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
	//有效uid不为0(root)的关闭tfo
	if config.Enable_TFO == true && os.Geteuid() != 0 {
		config.Enable_TFO = false
		fmt.Println("Warnning: TFO cannot be opened: CNS effective UID isn't 0(root).")
	}
	if len(config.Tls.Listen_addr) > 0 {
		config.Tls.makeCertificateConfig()
		for i := len(config.Tls.Listen_addr) - 1; i >= 0; i-- {
			go config.Tls.startTls(config.Tls.Listen_addr[i])
		}
	}
	for i := len(config.Listen_addr) - 1; i >= 0; i-- {
		go startHttpTunnel(config.Listen_addr[i])
	}
	select {}
}
