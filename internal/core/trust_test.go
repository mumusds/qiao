package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func sampleTrust(t *testing.T) (TrustBundle, *testSigner, *testSigner, *testSigner) {
	is, po, fr := newTestSigner(t, PurposeIdentityIssue), newTestSigner(t, PurposePolicy), newTestSigner(t, PurposeFreshness)
	return TrustBundle{NetworkID: testNet, Generation: 1, Overlay: "10.77.0.0/24", IssuerKey: is.pub(), PolicyKey: po.pub(), FreshnessKey: fr.pub(), CACertPEM: "-----BEGIN X-----\nabc\n-----END X-----\n"}, is, po, fr
}

func TestTrustBundle(t *testing.T) {
	tb, is, po, _ := sampleTrust(t)
	if err := tb.Validate(); err != nil {
		t.Fatal(err)
	}
	// 解析器各认各的用途：策略密钥签的设备绑定不被接受。
	raw, _ := Sign(is, sampleBinding())
	var out DeviceBinding
	if err := Verify(raw, testNet, tb.Resolver(), &out); err != nil {
		t.Errorf("签发密钥签的绑定: %v", err)
	}
	if err := Verify(forge(t, po, MsgDeviceBinding, sampleBinding()), testNet, tb.Resolver(), &out); !errors.Is(err, ErrWrongPurpose) {
		t.Errorf("策略密钥伪造绑定: %v", err)
	}
	// 两种角色共用一把密钥的信任根不合规。
	merged := tb
	merged.PolicyKey = merged.IssuerKey
	if err := merged.Validate(); !errors.Is(err, ErrBadTrust) {
		t.Errorf("角色合并: %v", err)
	}
	// 指纹与排版无关，但任何字段变化都会改变它。
	fp := tb.Fingerprint()
	spaced := tb
	spaced.CACertPEM = "\n" + tb.CACertPEM + "\n\n"
	if spaced.Fingerprint() != fp {
		t.Error("证书首尾空白改变了指纹")
	}
	for name, mut := range map[string]func(*TrustBundle){
		"网络": func(x *TrustBundle) { x.NetworkID += "x" }, "世代": func(x *TrustBundle) { x.Generation++ },
		"网段": func(x *TrustBundle) { x.Overlay = "10.78.0.0/24" }, "签发钥": func(x *TrustBundle) { x.IssuerKey = bytes.Repeat([]byte{1}, 32) },
		"状态钥": func(x *TrustBundle) { x.FreshnessKey = bytes.Repeat([]byte{2}, 32) }, "根证书": func(x *TrustBundle) { x.CACertPEM += "x" },
	} {
		c := tb
		mut(&c)
		if c.Fingerprint() == fp {
			t.Errorf("改动%s后指纹不变", name)
		}
	}
	if !EqualFingerprint(fp, strings.ToUpper(strings.ReplaceAll(fp, "-", " "))) || EqualFingerprint(fp, fp[:len(fp)-1]+"0") && fp[len(fp)-1] != '0' {
		t.Error("指纹比较有误")
	}
	if EqualFingerprint("", "") || EqualFingerprint("SHA256:abcd", "SHA256:abcd") {
		t.Error("截短的指纹被判为相等")
	}
}

func TestParseBootstrapStrict(t *testing.T) {
	tb, _, _, _ := sampleTrust(t)
	b := Bootstrap{Trust: tb, GatewayURL: "https://gw.example.test:8443", GatewayPin: strings.Repeat("ab", 32)}
	data, _ := json.Marshal(b)
	if _, err := ParseBootstrap(data); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(data, &m)
	m["extra"] = 1
	withExtra, _ := json.Marshal(m)
	if _, err := ParseBootstrap(withExtra); !errors.Is(err, ErrBadTrust) {
		t.Errorf("未知字段: %v", err)
	}
	b.GatewayURL = "http://gw.example.test"
	plain, _ := json.Marshal(b)
	if _, err := ParseBootstrap(plain); !errors.Is(err, ErrBadTrust) {
		t.Errorf("明文网关地址: %v", err)
	}
	if _, err := ParseBootstrap(append(data, []byte(`{"x":1}`)...)); !errors.Is(err, ErrBadTrust) {
		t.Errorf("尾部多余内容: %v", err)
	}
}

func TestEnrollChallengeBindsInvite(t *testing.T) {
	if bytes.Equal(EnrollChallenge("invite-a"), EnrollChallenge("invite-b")) || len(EnrollChallenge("x")) != 32 {
		t.Error("挑战值未与邀请绑定")
	}
}
