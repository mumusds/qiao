package sink

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// 重启后接着已有的编号往下写，不覆盖先前收到的邮件。
func TestSeqContinuesAfterRestart(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"0001.eml", "0007.eml", "note.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Dir: dir}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	c, err := net.Dial("tcp", ln.Addr().String()) // 等 Serve 进到接受循环
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	ln.Close()
	<-done
	if s.Count() != 7 {
		t.Fatalf("编号从 %d 继续，应为 7", s.Count())
	}
}
