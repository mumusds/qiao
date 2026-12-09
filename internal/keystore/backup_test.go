package keystore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func backupFixture(t *testing.T, files []BackupFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteBackup(&buf, PurposeGatewayBackup, []byte("backup secret"), testKDF, time.Unix(1_800_000_000, 0), map[string]string{"network": "net-x"}, files); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// 往返：多个文件（含空文件、跨多块的大文件）原样取回；头部记下清单与说明。
func TestBackupRoundTrip(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789abcdef"), backupChunk/16*2+100)
	files := []BackupFile{{Name: "gateway.db", Mode: 0o600, Data: big}, {Name: "empty", Mode: 0o644}, {Name: "trust.json", Mode: 0o644, Data: []byte(`{"a":1}`)}}
	data := backupFixture(t, files)
	if bytes.Contains(data, []byte("0123456789abcdef")) || bytes.Contains(data, []byte(`{"a":1}`)) {
		t.Fatal("备份里出现了明文内容")
	}
	h, got, err := ReadBackup(data, PurposeGatewayBackup, []byte("backup secret"))
	if err != nil {
		t.Fatal(err)
	}
	if h.CreatedAt != 1_800_000_000 || h.Meta["network"] != "net-x" || len(got) != 3 {
		t.Fatalf("头部 %+v", h)
	}
	for i := range files {
		if got[i].Name != files[i].Name || got[i].Mode != files[i].Mode || !bytes.Equal(got[i].Data, files[i].Data) {
			t.Errorf("第 %d 个文件取回不对", i)
		}
	}
	// 只读头部不需要秘密。
	if h2, err := ReadBackupHeader(data); err != nil || len(h2.Files) != 3 {
		t.Errorf("读头部: %v", err)
	}
	// 空备份也能往返。
	if _, got, err := ReadBackup(backupFixture(t, nil), PurposeGatewayBackup, []byte("backup secret")); err != nil || len(got) != 0 {
		t.Errorf("空备份: %v", err)
	}
}

// 秘密不对、用途不符、头部或正文任何一处被改动、截断、调换、追加都拒绝，不返回部分内容。
func TestBackupRejectsTampering(t *testing.T) {
	big := bytes.Repeat([]byte{7}, backupChunk*2+10) // 三块
	data := backupFixture(t, []BackupFile{{Name: "a", Data: big}, {Name: "b", Data: []byte("tail")}})
	open := func(d []byte) error {
		_, files, err := ReadBackup(d, PurposeGatewayBackup, []byte("backup secret"))
		if err == nil {
			return nil
		}
		if files != nil {
			t.Error("出错时仍返回了内容")
		}
		return err
	}
	if err := open(data); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadBackup(data, PurposeGatewayBackup, []byte("wrong")); !errors.Is(err, ErrBackup) {
		t.Errorf("错误的秘密: %v", err)
	}
	if _, _, err := ReadBackup(data, PurposeAdminBackup, []byte("backup secret")); !errors.Is(err, ErrBackup) {
		t.Errorf("用途不符: %v", err)
	}
	hdrLen := int(binary.BigEndian.Uint32(data[len(backupMagic):]))
	bodyAt := len(backupMagic) + 4 + hdrLen
	flip := func(at int) []byte {
		d := bytes.Clone(data)
		d[at] ^= 1
		return d
	}
	if open(flip(len(backupMagic)+4+hdrLen/2)) == nil {
		t.Error("改动头部后仍能打开")
	}
	if open(flip(bodyAt+100)) == nil || open(flip(len(data)-1)) == nil {
		t.Error("改动正文后仍能打开")
	}
	// 块的边界。
	var chunks [][2]int
	for at := bodyAt; at < len(data); {
		n := int(binary.BigEndian.Uint32(data[at:]))
		chunks = append(chunks, [2]int{at, at + 4 + n})
		at += 4 + n
	}
	if len(chunks) != 3 {
		t.Fatalf("应有 3 块，实际 %d", len(chunks))
	}
	if open(data[:chunks[2][0]]) == nil {
		t.Error("去掉末块（截断）后仍能打开")
	}
	if open(append(bytes.Clone(data), data[chunks[1][0]:chunks[1][1]]...)) == nil {
		t.Error("末块之后追加一块仍能打开")
	}
	swapped := append(append(append(bytes.Clone(data[:chunks[0][0]]), data[chunks[1][0]:chunks[1][1]]...), data[chunks[0][0]:chunks[0][1]]...), data[chunks[2][0]:]...)
	if open(swapped) == nil {
		t.Error("调换两块后仍能打开")
	}
	if open(data[:bodyAt]) == nil || open(data[:10]) == nil {
		t.Error("只有头部或残片仍能打开")
	}
}

// 文件名只能是单层名称；写备份时就拒绝。
func TestBackupNames(t *testing.T) {
	for _, n := range []string{"../x", "/etc/passwd", "a/b", "", ".", ".."} {
		if err := WriteBackup(&bytes.Buffer{}, PurposeGatewayBackup, []byte("s"), testKDF, time.Now(), nil, []BackupFile{{Name: n}}); err == nil {
			t.Errorf("文件名 %q 被接受", n)
		}
	}
	if err := WriteBackup(&bytes.Buffer{}, PurposeGatewayBackup, []byte("s"), testKDF, time.Now(), nil, []BackupFile{{Name: "a"}, {Name: "a"}}); err == nil {
		t.Error("重名文件被接受")
	}
}
