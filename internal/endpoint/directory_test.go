package endpoint

import (
	"reflect"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

func (f *syncFixture) name(k *keystore.Key, id, name string, ver uint64) []byte {
	return f.sign(k, core.DeviceName{NetworkID: f.trust.NetworkID, DeviceID: id, Name: name, NameVersion: ver, IssuedAt: f.now.Unix()})
}

func dirIDs(l *Loaded) (out []string) {
	for _, p := range l.Directory {
		out = append(out, p.DeviceID)
	}
	return
}

// ADR 0008、UX-01：目录条目必须是签发密钥签署的绑定，且与已验证的成员快照登记的那一份一致；
// 显示名必须是签发密钥签署、指向该设备、版本不低于绑定要求的对象。对不上的一律不显示。
func TestDirectoryAndNames(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")       // 与本机有规则
	c := f.peer("dev-c", "10.77.0.4")       // 只在目录里
	gone := f.peer("dev-gone", "10.77.0.5") // 不在成员快照里（例如已退网）
	// 伪造：网关自己造的绑定（不是签发密钥签的）。
	bogusKey := mustKey(t, core.PurposeIdentityIssue)
	bogusAuth := mustKey(t, core.PurposeDeviceAuth)
	bogus := f.signBinding(bogusKey, f.binding("dev-x", "10.77.0.6", bogusAuth))
	// 同一台 c 的另一份绑定（比如旧证书的）：成员快照登记的不是它。
	cOld := f.signBinding(f.issuer, f.binding("dev-c", "10.77.0.4", c.auth))

	st := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b, c)
	resp := st.resp(b)
	resp.Directory = [][]byte{c.raw, gone.raw, bogus, cOld, b.raw, f.self.raw}
	resp.Names = [][]byte{
		f.name(f.issuer, "dev-b", "推理机", 1),
		f.name(f.issuer, "dev-c", "旧名字", 1),
		f.name(f.issuer, "dev-c", "开发笔记本", 2),      // 版本更高的生效
		f.name(bogusKey, "dev-b", "冒名", 9),         // 不是签发密钥签的
		f.name(f.issuer, "dev-gone", "不在册", 1),     // 不可见的设备
		f.name(f.issuer, "dev-c", "带\u202e控制符", 3), // 签了名也不显示含双向控制符的名称
	}
	resp.Presence = []control.Presence{{DeviceID: "dev-b", LastSync: f.now.Unix() - 5, Tunnel: control.PresenceTunnelUp}, {DeviceID: "dev-c", LastSync: f.now.Unix() - 500, Tunnel: control.PresenceTunnelDown},
		{DeviceID: "dev-gone", LastSync: 1, Tunnel: control.PresenceTunnelUp}}
	if err := Accept(f.dir, f.en, resp, f.now); err != nil {
		t.Fatal(err)
	}
	l := f.world()
	if !reflect.DeepEqual(ids(l), []string{"dev-b"}) {
		t.Errorf("对端 %v", ids(l))
	}
	if !reflect.DeepEqual(dirIDs(l), []string{"dev-c"}) {
		t.Errorf("目录 %v，应只有 dev-c", dirIDs(l))
	}
	if want := map[string]string{"dev-b": "推理机", "dev-c": "开发笔记本"}; !reflect.DeepEqual(l.Names, want) {
		t.Errorf("名称 %v，应为 %v", l.Names, want)
	}
	if want := map[string]int64{"dev-b": f.now.Unix() - 5, "dev-c": f.now.Unix() - 500}; !reflect.DeepEqual(l.Presence, want) || l.PresenceAt != f.now.Unix() {
		t.Errorf("在线提示 %v @%d", l.Presence, l.PresenceAt)
	}
	if want := map[string]bool{"dev-b": true}; !reflect.DeepEqual(l.TunnelUp, want) {
		t.Errorf("隧道状态 %v，应为 %v", l.TunnelUp, want)
	}
	// 目录不进入判定用的世界：c 不是对端，没有任何规则指向它。
	if _, ok := l.World.Peers["dev-c"]; ok {
		t.Error("目录条目进了判定用的对端表")
	}

	// 网关不再下发目录（开关关闭）：下一次同步后目录消失，对端与名称仍在。
	st2 := f.next(st, 2, 2, r(f.self.id, b.id, "tcp", 22))
	resp = st2.resp(b)
	resp.Names = [][]byte{f.name(f.issuer, "dev-b", "推理机", 1)}
	if err := Accept(f.dir, f.en, resp, f.now); err != nil {
		t.Fatal(err)
	}
	l = f.world()
	if len(l.Directory) != 0 || len(l.Names) != 1 || l.Names["dev-b"] != "推理机" {
		t.Errorf("关闭目录后: 目录 %v 名称 %v", dirIDs(l), l.Names)
	}
}

// 没有可用的状态证明时不显示目录：没有成员快照可对照。
func TestDirectoryNeedsVerifiedMembership(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	c := f.peer("dev-c", "10.77.0.4")
	st := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b, c)
	resp := st.resp(b)
	resp.Directory = [][]byte{c.raw}
	resp.Names = [][]byte{f.name(f.issuer, "dev-c", "开发笔记本", 1), f.name(f.issuer, "dev-b", "推理机", 1)}
	if err := Accept(f.dir, f.en, resp, f.now); err != nil {
		t.Fatal(err)
	}
	if l := f.world(); len(l.Directory) != 1 {
		t.Fatalf("前提不成立：证明可用时目录 %v", dirIDs(l))
	}
	// 证明到期后成员快照不再作数：目录不显示，对端的名称保留。
	l := f.worldAt(f.now.Add(proofLife + time.Second))
	if len(l.Directory) != 0 {
		t.Errorf("没有可用证明却显示了目录 %v", dirIDs(l))
	}
	if l.Names["dev-b"] != "推理机" || l.Names["dev-c"] != "" {
		t.Errorf("名称 %v：对端的名称应保留，目录条目的不应出现", l.Names)
	}
}
