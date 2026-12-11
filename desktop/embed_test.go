package desktop

import (
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestEmbedCoversTray 核对逐类列出的嵌入清单没有漏掉托盘目录里的文件：
// 除测试、说明与解释器缓存外，目录里有的都必须嵌进安装器。新加一类文件而忘了改 embed.go 时这里失败。
func TestEmbedCoversTray(t *testing.T) {
	var want, got []string
	err := fs.WalkDir(os.DirFS("."), "qiao_tray", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := d.Name()
		if d.IsDir() && (base == "tests" || base == "__pycache__" || strings.HasPrefix(base, ".")) {
			return fs.SkipDir
		}
		if !d.IsDir() && base != "README.md" && !strings.HasPrefix(base, ".") && !strings.HasSuffix(base, ".pyc") {
			want = append(want, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fs.WalkDir(Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			got = append(got, p)
		}
		return err
	})
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Errorf("嵌入的托盘文件与目录不一致：\n嵌入 %v\n目录 %v", got, want)
	}
}
