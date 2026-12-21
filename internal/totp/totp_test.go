package totp

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// RFC 6238 附录 B 的 SHA-1 测试向量（8 位），取后 6 位与本实现的 6 位输出比较。
func TestRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want8 := range map[int64]string{59: "94287082", 1111111109: "07081804", 1111111111: "14050471", 1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"} {
		if got := Code(secret, StepOf(time.Unix(unix, 0))); got != want8[2:] {
			t.Errorf("T=%d: %s，应为 %s", unix, got, want8[2:])
		}
	}
}

func TestVerify(t *testing.T) {
	secret, _ := NewSecret()
	now := time.Unix(1_800_000_015, 0)
	cur := StepOf(now)
	code := Code(secret, cur)

	step, err := Verify(secret, code, now, 1, 0)
	if err != nil || step != cur {
		t.Fatalf("当前码: %d %v", step, err)
	}
	// 同一个码第二次使用被拒（T19）。
	if _, err := Verify(secret, code, now, 1, step); !errors.Is(err, ErrReplay) {
		t.Errorf("重放: %v", err)
	}
	// 上一步的码在允许偏差内可用，但若已用过更新的步则拒绝。
	prev := Code(secret, cur-1)
	if _, err := Verify(secret, prev, now, 1, 0); err != nil {
		t.Errorf("相邻步: %v", err)
	}
	if _, err := Verify(secret, prev, now, 1, cur); !errors.Is(err, ErrReplay) {
		t.Errorf("用过新码后再用旧码: %v", err)
	}
	if _, err := Verify(secret, prev, now, 0, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("偏差为 0 时接受了上一步: %v", err)
	}
	// 两步之前的码不接受。
	if _, err := Verify(secret, Code(secret, cur-2), now, 1, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("两步前: %v", err)
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, err := Verify(secret, bad, now, 1, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// 别人的密钥算出的码不接受。
	other, _ := NewSecret()
	if _, err := Verify(secret, Code(other, cur), now, 1, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("他人密钥: %v", err)
	}
}

func TestURI(t *testing.T) {
	u := URI("qiao", "admin@example.test", []byte("12345678901234567890"))
	for _, want := range []string{"otpauth://totp/qiao:admin@example.test?", "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "period=30", "digits=6"} {
		if !strings.Contains(u, want) {
			t.Errorf("URI 缺少 %q: %s", want, u)
		}
	}
}
