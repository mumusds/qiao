package auth

import (
	"time"

	"github.com/mumusds/qiao/internal/totp"
)

// TOTP（RFC 6238）第二因子，WEB-03。实现在 internal/totp（与端点凭动态码批准共用），这里只是本包沿用的名字。
// 参数默认值见 docs/dev/10：步长 30 秒、6 位、允许相邻 1 步的时钟偏差。

const (
	TOTPStep      = totp.Step
	TOTPDigits    = totp.Digits
	TOTPSecretLen = totp.SecretLen
)

var (
	ErrTOTPInvalid = totp.ErrInvalid
	ErrTOTPReplay  = totp.ErrReplay
)

// NewTOTPSecret 生成一个新的共享密钥。它是秘密：不进日志、URL 查询串之外的任何位置、诊断包。
func NewTOTPSecret() ([]byte, error) { return totp.NewSecret() }

func hotp(secret []byte, counter uint64) string { return totp.Code(secret, counter) }

func stepOf(t time.Time) uint64 { return totp.StepOf(t) }

// VerifyTOTP 校验动态码，见 totp.Verify。
func VerifyTOTP(secret []byte, code string, now time.Time, skew int, lastUsed uint64) (uint64, error) {
	return totp.Verify(secret, code, now, skew, lastUsed)
}

// TOTPURI 生成供认证器应用扫描的 otpauth URI。返回值含密钥，只能展示给刚通过验证的账号本人一次。
func TOTPURI(issuer, account string, secret []byte) string { return totp.URI(issuer, account, secret) }

func decodeSecret(s string) ([]byte, error) { return totp.DecodeSecret(s) }
