package grants

import (
	"strings"
	"testing"
)

// 申请说明（UX-02）：随申请签名送达目的端；只有草稿能改；收到未规范化或含控制符的说明整份拒收。
func TestRequestNote(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.SetNote(bg, id, "部署新版本，用一小时"))
	noErr(t, a.book.Submit(bg, a.w, id))
	wantErr(t, a.book.SetNote(bg, id, "改一下"), ErrState, "已发出的申请改说明")
	l.deliver(a, b)
	if n := b.in(id).Note; n != "部署新版本，用一小时" {
		t.Fatalf("B 收到的说明 %q", n)
	}
	if a.out(id).Note != "部署新版本，用一小时" {
		t.Fatal("A 的出口行没有说明")
	}

	// 改动已发出的申请：成为草稿，说明保留，新修订照样带着它。
	noErr(t, a.book.Edit(bg, id, "tcp", 22, h1))
	noErr(t, a.book.SetNote(bg, id, ""))
	noErr(t, a.book.Submit(bg, a.w, id))
	l.deliver(a, b)
	if r := b.in(id); r.Note != "" || r.Revision != 2 {
		t.Fatalf("删除说明后的新修订：%+v", r)
	}
	wantErr(t, a.book.SetNote(bg, "req-none", "x"), ErrNotFound, "不存在的申请")
	wantErr(t, a.book.SetNote(bg, id, strings.Repeat("字", 201)), ErrBadRequest, "超过 200 个字符")
}

func TestRequestNoteRejectedUnlessNormalized(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	for i, note := range []string{" 前后有空白 ", "双向\u202e控制符", "零宽\u200b空格", "换\n行", "连续  空格", "e\u0301 未合成", strings.Repeat("字", 201)} {
		req := l.reqObj(a, b, "req-note-"+string(rune('a'+i)), 1, "tcp", 22)
		req.Note = note
		_, err := b.recv(a, KindRequest, sign(t, a.key, req))
		if err == nil {
			t.Fatalf("说明 %q 被收下", note)
		}
	}
	if rows, _ := b.book.Inbound(bg); len(rows) != 0 {
		t.Fatalf("拒收的申请留下了记录：%+v", rows)
	}
	req := l.reqObj(a, b, "req-note-ok", 1, "tcp", 22)
	req.Note = "已规范化的说明：全角标点（，）照原样"
	if _, err := b.recv(a, KindRequest, sign(t, a.key, req)); err != nil {
		t.Fatalf("规范化的说明被拒：%v", err)
	}
}
