// totpgen 从标准输入读一行 Base32 种子，打印当前的 6 位 TOTP（RFC 6238，SHA-1，30 秒步长）。
// 只供实验网脚本模拟认证器 App 使用；种子不经参数传入。加 --next 打印下一个时间步的码。
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(strings.TrimRight(line, "="))))
	if err != nil || len(key) == 0 {
		fmt.Fprintln(os.Stderr, "totpgen: 种子不是有效的 Base32")
		os.Exit(2)
	}
	step := uint64(time.Now().Unix() / 30)
	if len(os.Args) > 1 && os.Args[1] == "--next" {
		step++
	}
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], step)
	m := hmac.New(sha1.New, key)
	m.Write(c[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0xf
	fmt.Printf("%06d\n", (binary.BigEndian.Uint32(h[o:o+4])&0x7fffffff)%1_000_000)
}
