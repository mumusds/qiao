package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 默认算法；认证器应用普遍只支持 SHA-1
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// TOTP（RFC 6238）第二因子，WEB-03。只用标准库，不引入依赖。
// 参数默认值见 docs/dev/10：步长 30 秒、6 位、允许相邻 1 步的时钟偏差。

const (
	TOTPStep   = 30 * time.Second
	TOTPDigits = 6
	// TOTPSecretLen 取 20 字节，与 HMAC-SHA1 输出等长（RFC 4226 第 4 节的建议长度）。
	TOTPSecretLen = 20
)

var (
	ErrTOTPInvalid = errors.New("auth: 动态码不正确")
	ErrTOTPReplay  = errors.New("auth: 该动态码已使用过")
)

// NewTOTPSecret 生成一个新的共享密钥。它是秘密：不进日志、URL 查询串之外的任何位置、诊断包。
func NewTOTPSecret() ([]byte, error) {
	b := make([]byte, TOTPSecretLen)
	_, err := rand.Read(b)
	return b, err
}

func hotp(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", TOTPDigits, v%1_000_000)
}

func stepOf(t time.Time) uint64 { return uint64(t.Unix()) / uint64(TOTPStep/time.Second) }

// VerifyTOTP 校验动态码。skew 是允许的相邻步数（0 或 1）。lastUsed 是该账号上次成功使用的时间步，
// 小于等于它的步一律拒绝，防止同一个码在有效窗口内被重放。
// 成功时返回本次匹配的时间步，调用方须在同一事务内把它存为新的 lastUsed。
func VerifyTOTP(secret []byte, code string, now time.Time, skew int, lastUsed uint64) (uint64, error) {
	if len(secret) < 16 || len(code) != TOTPDigits {
		return 0, ErrTOTPInvalid
	}
	if skew < 0 || skew > 1 {
		skew = 1
	}
	cur := stepOf(now)
	var matched uint64
	found := 0
	// 不提前退出，避免由耗时差异泄露匹配的是哪一步。
	for d := -skew; d <= skew; d++ {
		step := uint64(int64(cur) + int64(d))
		eq := subtle.ConstantTimeCompare([]byte(hotp(secret, step)), []byte(code))
		if eq == 1 && found == 0 {
			matched, found = step, 1
		}
	}
	if found == 0 {
		return 0, ErrTOTPInvalid
	}
	if matched <= lastUsed {
		return 0, ErrTOTPReplay
	}
	return matched, nil
}

// TOTPURI 生成供认证器应用扫描的 otpauth URI。返回值含密钥，只能展示给刚通过验证的账号本人一次。
func TOTPURI(issuer, account string, secret []byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	q := url.Values{"secret": {enc}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {fmt.Sprint(TOTPDigits)}, "period": {"30"}}
	return (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + account, RawQuery: q.Encode()}).String()
}

// decodeSecret 解析手填用的 Base32 种子（无填充）。
func decodeSecret(s string) ([]byte, error) {
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}
