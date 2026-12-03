package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
)

var CuteBi_XorCrypt_password []byte

/* 密钥流以len(password)为周期: key[i] = password[i] | byte(i).
   启动时预先算好并重复展开, 之后异或就不需要逐字节取模和判断, 并且可以一次异或8个字节 */
const xorChunk = 16384

var xorKeyStream []byte

func initXorKey() {
	xorKeyStream = nil
	n := len(CuteBi_XorCrypt_password)
	if n == 0 {
		return
	}
	ks := make([]byte, xorChunk+n) /* 窗口 [passwordSub : passwordSub+xorChunk] 永远不会越界 */
	for i := range ks {
		sub := i % n
		ks[i] = CuteBi_XorCrypt_password[sub] | byte(sub) //如果只是password[sub], 则密码"12"跟密码"1212"没用任何区别
	}
	xorKeyStream = ks
}

/* dst ^= ks, 一次处理8个字节 */
func xorBytes(dst, ks []byte) {
	i := 0
	for ; i+8 <= len(dst); i += 8 {
		binary.LittleEndian.PutUint64(dst[i:], binary.LittleEndian.Uint64(dst[i:])^binary.LittleEndian.Uint64(ks[i:]))
	}
	for ; i < len(dst); i++ {
		dst[i] ^= ks[i]
	}
}

/* 一个简单的异或加密, 返回下一次调用要传入的passwordSub */
func CuteBi_XorCrypt(data []byte, passwordSub int) int {
	if xorKeyStream == nil { /* 没有调用initXorKey时退回逐字节的实现 */
		for dataSub := 0; dataSub < len(data); {
			data[dataSub] ^= CuteBi_XorCrypt_password[passwordSub] | byte(passwordSub)
			dataSub++
			passwordSub++
			if passwordSub == len(CuteBi_XorCrypt_password) {
				passwordSub = 0
			}
		}
		return passwordSub
	}
	keyLen := len(CuteBi_XorCrypt_password)
	for len(data) > 0 {
		n := len(data)
		if n > xorChunk {
			n = xorChunk
		}
		xorBytes(data[:n], xorKeyStream[passwordSub:passwordSub+n])
		passwordSub = (passwordSub + n) % keyLen
		data = data[n:]
	}
	return passwordSub
}

func CuteBi_decrypt_host(host []byte) ([]byte, error) {
	hostDec := make([]byte, len(host))
	n, err := base64.StdEncoding.Decode(hostDec, host)
	if err != nil {
		return nil, err
	}
	if n == 0 { /* 空的host, 下面的hostDec[n-1]会panic */
		return nil, errors.New("Decrypt failed.")
	}
	CuteBi_XorCrypt(hostDec[:n], 0)
	if hostDec[n-1] != 0 {
		return nil, errors.New("Decrypt failed.")
	}

	return hostDec[:n-1], nil
}
