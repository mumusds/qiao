package grants

import (
	"bytes"
	"testing"
)

// FuzzHandle：从对端收到的任意字节（申请、决定、回执三类，外加不认识的种类）都不得让本机崩溃；
// 除逐字节等于对端真实签出的对象外一律拒绝；已生效的出口行在任何输入之后状态、序号、截止都不变
// （POL-03、POL-04；dev/08 第 1 节“模糊测试”）。签名的编码可塑性（同一签名换一种编码仍被接受）也会在这里暴露。
func FuzzHandle(f *testing.F) {
	l := newLab(f)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, 0, 0)

	// B 签出的另两类真实对象：B 发往 A 的申请、B 对 A 另一条申请的拒绝决定。都不投递，只作样本。
	rid, err := b.book.Draft(bg, a.id, "tcp", 22, h8)
	noErr(f, err)
	noErr(f, b.book.Submit(bg, b.w, rid))
	did := l.request(a, b, "udp", 53, h1)
	noErr(f, b.book.Refuse(bg, b.w, did, 0))
	var req, dec []byte
	for _, o := range b.pending(a.id) {
		switch {
		case o.Kind == KindRequest && o.RequestID == rid:
			req = o.Raw
		case o.Kind == KindDecision && o.RequestID == did:
			dec = o.Raw
		}
	}
	if req == nil || dec == nil {
		f.Fatal("没有拿到 B 签出的申请或决定")
	}
	genuine := map[int][]byte{KindRequest: req, KindDecision: dec, KindReceipt: rc}
	for k, raw := range genuine {
		f.Add(uint8(k), raw)
		f.Add(uint8(k), raw[:len(raw)-1])
		f.Add(uint8(k), append(append([]byte(nil), raw...), 0))
	}
	f.Add(uint8(KindReceipt), []byte{})
	f.Add(uint8(KindReceipt), []byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40})
	f.Add(uint8(7), rc)

	pin := a.out(id)
	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
		k := int(kind % 5) // 0、4 是不认识的种类
		_, _, _, err := a.book.Handle(bg, a.w, b.id, k, data)
		if g, ok := genuine[k]; err == nil && (!ok || !bytes.Equal(data, g)) {
			t.Fatalf("种类 %d：接受了不同于 B 真实签出对象的输入 %x", k, data)
		}
		r, err := a.book.OutRow(bg, id)
		if err != nil {
			t.Fatal(err)
		}
		if r.State != pin.State || r.Seq != pin.Seq || r.NotBefore != pin.NotBefore || r.NotAfter != pin.NotAfter {
			t.Fatalf("种类 %d 的输入 %x 改动了已生效的出口行：%+v → %+v", k, data, pin, r)
		}
	})
}
