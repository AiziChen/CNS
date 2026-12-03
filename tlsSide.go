package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"time"
)

type TlsServer struct {
	Listen_addr, AutoCertHosts []string
	CertFile, KeyFile          string
	tlsConfig                  *tls.Config
}

func certCommonName(host string) string {
	if host == "" {
		return "localhost"
	}
	return host
}

func createCertificate(hosts string) ([]byte, []byte) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate key: %v", err)
	}
	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour)
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalf("Failed to generate serial number: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: certCommonName(hosts), /* 不再使用Go示例代码里众所周知的"Acme Co" */
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	/* hosts是一个字符串, 不能用range遍历(会按字符拆开) */
	if hosts != "" {
		template.DNSNames = []string{hosts}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		log.Fatalf("Failed to create certificate: %v", err)
	}
	keyBytes, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	return certPEM, keyPEM
}

func (cnsTls *TlsServer) makeCertificateConfig() {
	certs := make([]tls.Certificate, 0)
	if cnsTls.CertFile != "" && cnsTls.KeyFile != "" {
		cer, err := tls.LoadX509KeyPair(cnsTls.CertFile, cnsTls.KeyFile)
		if err != nil { /* 证书加载失败必须退出, 否则tlsConfig为nil, 第一个连接就会panic */
			log.Fatal(err)
		}
		certs = append(certs, cer)
	} else {
		if cnsTls.AutoCertHosts == nil {
			cnsTls.AutoCertHosts = []string{""}
		}
		for _, h := range cnsTls.AutoCertHosts {
			cer, err := tls.X509KeyPair(createCertificate(h))
			if err != nil {
				log.Fatal(err)
			}
			certs = append(certs, cer)
		}
	}
	cnsTls.tlsConfig = &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12}
}

func (cnsTls *TlsServer) startTls(listen_addr string, started chan<- bool) {
	listener, err := net.Listen("tcp", listen_addr)
	if err != nil { /* 必须先检查err, listener为nil时调用它的方法会panic */
		log.Println(err)
		started <- false
		return
	}
	defer listener.Close()
	if config.Enable_TFO {
		enableTcpFastopen(listener)
	}
	tcpListener := listener.(*net.TCPListener)
	started <- true

	for {
		conn, err := tcpListener.AcceptTCP()
		if err != nil {
			log.Println(err)
			time.Sleep(3 * time.Second)
			continue
		}
		conn.SetKeepAlive(true)
		conn.SetKeepAlivePeriod(time.Minute)
		serveAccepted(conn, func(c net.Conn) {
			handleTunnel(tls.Server(c, cnsTls.tlsConfig), getHdrBuf(), nil)
		})
	}
}
