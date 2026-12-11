package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testKey struct {
	priv ed25519.PrivateKey
}

func (k testKey) Public() ed25519.PublicKey { return k.priv.Public().(ed25519.PublicKey) }
func (k testKey) Sign(msg []byte) ([]byte, error) {
	return ed25519.Sign(k.priv, msg), nil
}

func newKey(t *testing.T) testKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv}
}

func keyOf(k testKey) Key { return Key{ID: KeyID(k.Public()), Public: AuthorizedKey(k.Public())} }

var now = time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)

func mkRoot(version uint64, rootKeys []testKey, rt int, relKeys []testKey, lt int) *Root {
	r := &Root{Type: TypeRoot, Version: version, Expires: now.AddDate(3, 0, 0), Root: Role{Threshold: rt}, Release: Role{Threshold: lt}}
	for _, k := range rootKeys {
		r.Keys = append(r.Keys, keyOf(k))
		r.Root.Keys = append(r.Root.Keys, KeyID(k.Public()))
	}
	for _, k := range relKeys {
		r.Keys = append(r.Keys, keyOf(k))
		r.Release.Keys = append(r.Release.Keys, KeyID(k.Public()))
	}
	return r
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sign(t *testing.T, msg []byte, keys ...testKey) []byte {
	t.Helper()
	var out []byte
	for _, k := range keys {
		s, err := Sign(k, msg)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s...)
	}
	return out
}

func mkManifest(seq uint64, version, minSecure string) *Manifest {
	return &Manifest{
		Type: TypeManifest, Version: version, Sequence: seq, Expires: now.AddDate(1, 0, 0), MinSecure: minSecure,
		Commit: strings.Repeat("a", 40), SourceDateEpoch: 1765400000,
		Files: []File{{Name: "qiao-client_" + version + "_linux-amd64.tar.gz", Size: 5, SHA256: hexSum([]byte("hello")), Component: "qiao-client", Platform: "linux-amd64"}},
	}
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestSSHKeygenVerifies：本包签出的签名能用系统自带的 ssh-keygen -Y verify 独立核对（OPS-01、ADR 0027）。
func TestSSHKeygenVerifies(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("没有 ssh-keygen")
	}
	k := newKey(t)
	dir := t.TempDir()
	msg := []byte(`{"type":"qiao-release-manifest"}` + "\n")
	os.WriteFile(filepath.Join(dir, "m.json"), msg, 0o644)
	os.WriteFile(filepath.Join(dir, "m.json.sig"), sign(t, msg, k), 0o644)
	os.WriteFile(filepath.Join(dir, "allowed"), []byte("qiao-release namespaces=\""+Namespace+"\" "+AuthorizedKey(k.Public())+"\n"), 0o644)
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", "allowed", "-I", "qiao-release", "-n", Namespace, "-s", "m.json.sig")
	cmd.Dir = dir
	f, _ := os.Open(filepath.Join(dir, "m.json"))
	defer f.Close()
	cmd.Stdin = f
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen 不认：%v %s", err, out)
	}
	if !strings.Contains(string(out), KeyID(k.Public())) {
		t.Errorf("ssh-keygen 报的指纹与 KeyID 写法不同：%s（KeyID %s）", out, KeyID(k.Public()))
	}
	// 反向：ssh-keygen 签的也能被本包核对
	kf := filepath.Join(dir, "k")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", kf).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	os.WriteFile(filepath.Join(dir, "m2.json"), msg, 0o644)
	if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-f", kf, "-n", Namespace, filepath.Join(dir, "m2.json")).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pubLine, _ := os.ReadFile(kf + ".pub")
	f2 := strings.Fields(string(pubLine))
	pub, err := ParseAuthorizedKey(f2[0] + " " + f2[1])
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := os.ReadFile(filepath.Join(dir, "m2.json.sig"))
	if n, err := countValid(msg, sig, map[string]ed25519.PublicKey{KeyID(pub): pub}); err != nil || n != 1 {
		t.Errorf("ssh-keygen 签的不被认：%d %v", n, err)
	}
}

func TestSignatureRejects(t *testing.T) {
	k, other := newKey(t), newKey(t)
	msg := []byte("payload")
	allowed := map[string]ed25519.PublicKey{KeyID(k.Public()): k.Public()}
	if n, err := countValid(msg, sign(t, msg, k), allowed); err != nil || n != 1 {
		t.Fatalf("有效签名：%d %v", n, err)
	}
	for name, c := range map[string]struct {
		msg, sig []byte
	}{
		"内容被改":       {[]byte("payloaD"), sign(t, msg, k)},
		"不认识的密钥":     {msg, sign(t, msg, other)},
		"同一把签两次只算一个": {msg, sign(t, msg, k, k)},
	} {
		n, err := countValid(c.msg, c.sig, allowed)
		want := 0
		if name == "同一把签两次只算一个" {
			want = 1
		}
		if err != nil || n != want {
			t.Errorf("%s：%d %v", name, n, err)
		}
	}
	// 签名文件由发布工具写出，签名块之外不该有杂物
	bad := strings.Replace(string(sign(t, msg, k)), "-----BEGIN SSH SIGNATURE-----", "junk\n-----BEGIN SSH SIGNATURE-----", 1)
	if _, err := countValid(msg, []byte(bad), allowed); err == nil {
		t.Error("签名块外的杂物应拒绝")
	}
	if _, err := countValid(msg, []byte("nothing"), allowed); err == nil {
		t.Error("没有签名块应拒绝")
	}
}

// TestOtherNamespaceRejected：为别的用途签的 SSH 签名（例如 git 提交签名，命名空间 git）不能挪来当发行签名。
func TestOtherNamespaceRejected(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("没有 ssh-keygen")
	}
	dir := t.TempDir()
	kf := filepath.Join(dir, "k")
	exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", kf).Run()
	m := filepath.Join(dir, "m")
	os.WriteFile(m, []byte("x"), 0o644)
	if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-f", kf, "-n", "git", m).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	sig, _ := os.ReadFile(m + ".sig")
	if _, err := parseSigFile(sig); err == nil {
		t.Error("命名空间 git 的签名应被拒绝")
	}
}

func TestRootChecks(t *testing.T) {
	a, b, c := newKey(t), newKey(t), newKey(t)
	good := mkRoot(1, []testKey{a}, 1, []testKey{b}, 1)
	if _, err := ParseRoot(encode(t, good)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(r *Root){
		"阈值为 0":      func(r *Root) { r.Root.Threshold = 0 },
		"阈值超过密钥数":    func(r *Root) { r.Release.Threshold = 2 },
		"同一把兼任两个角色":  func(r *Root) { r.Release.Keys = append(r.Release.Keys, KeyID(a.Public())); r.Release.Threshold = 1 },
		"角色引用未登记的密钥": func(r *Root) { r.Release.Keys = []string{KeyID(c.Public())} },
		"指纹与公钥不符":    func(r *Root) { r.Keys[0].ID = KeyID(c.Public()) },
		"类型不对":       func(r *Root) { r.Type = TypeManifest },
		"版本为 0":      func(r *Root) { r.Version = 0 },
	}
	for name, mut := range cases {
		r := mkRoot(1, []testKey{a}, 1, []testKey{b}, 1)
		mut(r)
		if _, err := ParseRoot(encode(t, r)); !errors.Is(err, ErrBadMeta) {
			t.Errorf("%s：%v", name, err)
		}
	}
	raw := encode(t, good)
	for name, s := range map[string]string{
		"未知字段": strings.Replace(string(raw), `"type"`, `"extra": 1, "type"`, 1),
		"重复键":  strings.Replace(string(raw), `"version": 1`, `"version": 1, "version": 2`, 1),
		"尾随内容": string(raw) + "{}",
	} {
		if _, err := ParseRoot([]byte(s)); !errors.Is(err, ErrBadMeta) {
			t.Errorf("%s：%v", name, err)
		}
	}
}

func TestTrustAndAdvance(t *testing.T) {
	r1a, r1b, rel := newKey(t), newKey(t), newKey(t)
	v1 := mkRoot(1, []testKey{r1a}, 1, []testKey{rel}, 1)
	raw1 := encode(t, v1)
	sig1 := sign(t, raw1, r1a)
	if _, err := TrustRoot(raw1, sig1, Fingerprint(raw1)); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustRoot(raw1, sig1, Fingerprint([]byte("other"))); err == nil {
		t.Error("指纹不符应拒绝")
	}
	if _, err := TrustRoot(raw1, sign(t, raw1, rel), Fingerprint(raw1)); err == nil {
		t.Error("由发布密钥（不是根密钥）签的根应拒绝")
	}
	// 第 2 版换成两把根密钥、阈值 2：须旧根（r1a）与新根（r1a、r1b 两把）都认可
	v2 := mkRoot(2, []testKey{r1a, r1b}, 2, []testKey{rel}, 1)
	raw2 := encode(t, v2)
	if _, err := Advance(v1, raw2, sign(t, raw2, r1a, r1b)); err != nil {
		t.Fatalf("合法轮换：%v", err)
	}
	if _, err := Advance(v1, raw2, sign(t, raw2, r1a)); !errors.Is(err, ErrSignature) {
		t.Errorf("新根阈值不够：%v", err)
	}
	// 第 2 版完全换掉根密钥，却只有新密钥签：旧根没认可
	x := newKey(t)
	v2x := mkRoot(2, []testKey{x}, 1, []testKey{rel}, 1)
	raw2x := encode(t, v2x)
	if _, err := Advance(v1, raw2x, sign(t, raw2x, x)); !errors.Is(err, ErrSignature) {
		t.Errorf("旧根没认可：%v", err)
	}
	// 跳版
	v3 := mkRoot(3, []testKey{r1a}, 1, []testKey{rel}, 1)
	raw3 := encode(t, v3)
	if _, err := Advance(v1, raw3, sign(t, raw3, r1a)); !errors.Is(err, ErrRollback) {
		t.Errorf("跳版：%v", err)
	}
}

func TestVerifyManifest(t *testing.T) {
	rk, lk, other := newKey(t), newKey(t), newKey(t)
	root := mkRoot(1, []testKey{rk}, 1, []testKey{lk}, 1)
	m := mkManifest(5, "v1.0.0", "v1.0.0-rc.1")
	raw := encode(t, m)
	sig := sign(t, raw, lk)
	got, err := VerifyManifest(root, raw, sig, now, State{})
	if err != nil {
		t.Fatal(err)
	}
	st := State{}.Next(root, raw, got)
	if st.Sequence != 5 || st.MinSecure != "v1.0.0-rc.1" {
		t.Errorf("高水位：%+v", st)
	}
	// 同一份再验一次可以（重复安装）
	if _, err := VerifyManifest(root, raw, sig, now, st); err != nil {
		t.Errorf("同一份清单重装：%v", err)
	}
	reSign := func(m *Manifest) ([]byte, []byte) {
		r := encode(t, m)
		return r, sign(t, r, lk)
	}
	type tc struct {
		raw, sig []byte
		st       State
		at       time.Time
		want     error
	}
	expired := mkManifest(6, "v1.0.0", "v1.0.0")
	expired.Expires = now.Add(-time.Second)
	er, es := reSign(expired)
	old := mkManifest(4, "v1.0.1", "v1.0.0")
	or, os_ := reSign(old)
	same := mkManifest(5, "v1.0.1", "v1.0.0")
	sr, ss := reSign(same)
	below := mkManifest(6, "v0.9.0", "v1.0.0")
	br, bs := reSign(below)
	legalBack := mkManifest(6, "v1.0.0-rc.2", "v1.0.0-rc.1") // 合法回退：序号更高、载荷更旧、不低于最低安全版本
	lr, ls := reSign(legalBack)
	localMin := State{Sequence: 5, MinSecure: "v1.0.0"}
	cases := map[string]tc{
		"内容被改":        {[]byte(strings.Replace(string(raw), `"v1.0.0"`, `"v1.0.9"`, 1)), sig, State{}, now, ErrSignature},
		"根密钥签的清单":     {raw, sign(t, raw, rk), State{}, now, ErrSignature},
		"他人的发布密钥":     {raw, sign(t, raw, other), State{}, now, ErrSignature},
		"清单过期":        {er, es, State{}, now, ErrExpired},
		"根过期":         {raw, sig, State{}, root.Expires, ErrExpired},
		"序号回退":        {or, os_, st, now, ErrRollback},
		"同序号不同内容":     {sr, ss, st, now, ErrRollback},
		"低于清单的最低安全版本": {br, bs, State{}, now, ErrRollback},
		"合法回退但低于本机记下的最低安全版本": {lr, ls, localMin, now, ErrRollback},
	}
	for name, c := range cases {
		if _, err := VerifyManifest(root, c.raw, c.sig, c.at, c.st); !errors.Is(err, c.want) {
			t.Errorf("%s：得到 %v，预期 %v", name, err, c.want)
		}
	}
	if _, err := VerifyManifest(root, lr, ls, now, st); err != nil {
		t.Errorf("合法回退：%v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	order := []string{"v0.9.0", "v1.0.0-rc.1", "v1.0.0-rc.2", "v1.0.0-rc.10", "v1.0.0", "v1.0.1", "v1.1.0", "v10.0.0"}
	for i := range order {
		for j := range order {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := CompareVersions(order[i], order[j]); got != want {
				t.Errorf("%s vs %s：%d，应为 %d", order[i], order[j], got, want)
			}
		}
	}
	for _, bad := range []string{"1.0.0", "v1.0", "v01.0.0", "v1.0.0+build", ""} {
		if ValidVersion(bad) {
			t.Errorf("%q 不该算合法版本", bad)
		}
	}
}

// TestOpenAndStage：发行目录端到端——根链前进、清单核对、按清单暂存文件；篡改的文件不留下，清单外的文件不读。
func TestOpenAndStage(t *testing.T) {
	rk, lk := newKey(t), newKey(t)
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, RootsDir), 0o755)
	v1 := mkRoot(1, []testKey{rk}, 1, []testKey{lk}, 1)
	raw1 := encode(t, v1)
	sig1 := sign(t, raw1, rk)
	lk2 := newKey(t) // 第 2 版根换了发布密钥
	v2 := mkRoot(2, []testKey{rk}, 1, []testKey{lk2}, 1)
	raw2 := encode(t, v2)
	for n, r := range map[uint64][]byte{1: raw1, 2: raw2} {
		os.WriteFile(RootPath(dir, n), r, 0o644)
		os.WriteFile(RootPath(dir, n)+SigSuffix, sign(t, r, rk), 0o644)
	}
	payload := []byte("hello")
	m := mkManifest(1, "v1.0.0-rc.1", "v1.0.0-rc.1")
	mraw := encode(t, m)
	os.WriteFile(filepath.Join(dir, ManifestName), mraw, 0o644)
	os.WriteFile(filepath.Join(dir, ManifestName+SigSuffix), sign(t, mraw, lk2), 0o644)
	os.WriteFile(filepath.Join(dir, m.Files[0].Name), payload, 0o644)
	os.WriteFile(filepath.Join(dir, "evil.sh"), []byte("rm -rf /"), 0o755)

	v, err := Open(dir, v1, raw1, sig1, State{RootVersion: 1}, now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Root.Version != 2 || v.State.RootVersion != 2 || v.State.Sequence != 1 {
		t.Errorf("根链或高水位：根 %d，%+v", v.Root.Version, v.State)
	}
	f, ok := v.Manifest.Find("qiao-client", "linux-amd64")
	if !ok {
		t.Fatal("清单里找不到包")
	}
	stage := t.TempDir()
	p, err := v.Stage(f, stage)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "hello" {
		t.Error("暂存的内容不对")
	}
	// 篡改：同样大小、不同内容
	os.WriteFile(filepath.Join(dir, f.Name), []byte("HELLO"), 0o644)
	stage2 := t.TempDir()
	if _, err := v.Stage(f, stage2); !errors.Is(err, ErrFile) {
		t.Errorf("篡改的包：%v", err)
	}
	if ents, _ := os.ReadDir(stage2); len(ents) != 0 {
		t.Error("篡改的包留在了暂存目录里")
	}
	// 用旧发布密钥签的清单：第 2 版根不再认它
	os.WriteFile(filepath.Join(dir, ManifestName+SigSuffix), sign(t, mraw, lk), 0o644)
	if _, err := Open(dir, v1, raw1, sig1, State{}, now); !errors.Is(err, ErrSignature) {
		t.Errorf("旧发布密钥：%v", err)
	}
	// 本机信任的根低于记下的版本（有人把本机的根换回旧版）
	if _, err := Open(dir, v1, raw1, sig1, State{RootVersion: 2}, now); !errors.Is(err, ErrRollback) {
		t.Errorf("本机的根被换回旧版：%v", err)
	}
	// 缺清单
	os.Remove(filepath.Join(dir, ManifestName))
	if _, err := Open(dir, v1, raw1, sig1, State{}, now); err == nil {
		t.Error("缺清单应失败")
	}
}
