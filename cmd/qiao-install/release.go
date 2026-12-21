package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/release"
)

// 从签名的发行目录核对与安装（SC-03、CL-01、L216；ADR 0027）。

type releaseFlags struct {
	fs                 *flag.FlagSet
	root, rootFile, fp *string
}

func newReleaseFlags(name, synopsis string) *releaseFlags {
	fs := cli.NewFlagSet(program, name, synopsis)
	r := &releaseFlags{fs: fs, root: fs.String("root", "/", "安装根；实验网与打包时指向暂存目录"), rootFile: new(string)}
	if name == "upgrade" {
		// 升级只用本机保存的发布根：不接受换根文件，指纹只用来核对
		r.fp = fs.String("release-root-fingerprint", "", "核对用：给了就须与本机保存的发布根指纹相同，否则不升级")
		return r
	}
	fs.StringVar(r.rootFile, "release-root", "", "首次安装：第 1 版发布根文件（默认取发行目录里的 roots/1.json），签名在同名 .sig")
	r.fp = fs.String("release-root-fingerprint", "", "首次安装：发布者经独立途径公布的发布根指纹（SHA256:…）；以后用本机保存的根，给了也只用来核对")
	return r
}

// checkFP 核对给出的指纹（给了的话）与本机已信任的发布根相同。
func (r *releaseFlags) checkFP(t *release.Trust) error {
	if *r.fp != "" && strings.TrimSpace(*r.fp) != t.Fingerprint {
		return fmt.Errorf("本机已信任另一个发布根：\n  %s\n与给出的指纹不同。要换发布者，先确认原因，再删除 %s 后重新安装",
			t.Fingerprint, filepath.Join(*r.root, release.TrustDir, release.TrustFile))
	}
	return nil
}

// printKept 说明哪些服务单元因为被改过而没有换成这个版本的。
func printKept(root string, kept []string) {
	for _, u := range kept {
		fmt.Printf("注意：%s 与已装各版本包里的都不同（本机改过），没有覆盖；这个版本的单元放在 %s%s。比对后把需要的改动合进去（或用 systemd 的 drop-in 放本机改动），再 systemctl daemon-reload。\n",
			u, filepath.Join(root, u), release.UnitNewSuffix)
	}
}

// trust 取本机信任：装过的用本机保存的根与高水位；首次安装用给出的第 1 版根与指纹。
func (r *releaseFlags) trust(dir string) (*release.Trust, bool, error) {
	t, err := release.LoadTrust(*r.root)
	if err != nil {
		return nil, false, err
	}
	if t != nil {
		return t, false, r.checkFP(t)
	}
	if *r.fp == "" {
		return nil, false, errors.New("本机还没有信任的发布根：首次安装须给 --release-root-fingerprint（发布者经独立途径公布的指纹）")
	}
	p := *r.rootFile
	if p == "" {
		p = release.RootPath(dir, 1)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, false, fmt.Errorf("发布根文件（--release-root）：%w", err)
	}
	sig, err := os.ReadFile(p + release.SigSuffix)
	if err != nil {
		return nil, false, fmt.Errorf("发布根的签名：%w", err)
	}
	t, err = release.FirstTrust(raw, sig, *r.fp)
	return t, true, err
}

func (r *releaseFlags) lock() error {
	d, err := release.EnsureLockDir(*r.root)
	if err != nil {
		return err
	}
	return cli.LockDir(d)
}

func printVerified(v *release.Verified, first bool, fp string) {
	m := v.Manifest
	fmt.Printf("发行：%s（序号 %d，提交 %s）\n", m.Version, m.Sequence, m.Commit)
	fmt.Printf("签名：发布根第 %d 版的发布密钥，%d 把里至少 %d 把\n", v.Root.Version, len(v.Root.Release.Keys), v.Root.Release.Threshold)
	fmt.Printf("清单到期：%s；最低安全版本：%s\n", m.Expires.UTC().Format(time.RFC3339), m.MinSecure)
	if first {
		fmt.Printf("发布根指纹（与独立途径得到的相符）：\n  %s\n", fp)
	} else {
		fmt.Printf("发布根指纹（本机保存）：\n  %s\n", fp)
	}
}

// verifyRelease 只核对，不安装、不改本机的高水位。
func verifyRelease(args []string) (int, error) {
	r := newReleaseFlags("verify", "发行目录 [--release-root-fingerprint 指纹]")
	pos := cli.ParseFlags(r.fs, args, 1)
	if len(pos) != 1 {
		return cli.ExitUsage, errors.New("需要一个发行目录：qiao-install verify 发行目录 [--release-root-fingerprint 指纹]")
	}
	dir := pos[0]
	t, first, err := r.trust(dir)
	if err != nil {
		return cli.ExitFailed, err
	}
	v, err := t.OpenWith(dir, time.Now())
	if err != nil {
		return cli.ExitFailed, err
	}
	printVerified(v, first, t.Fingerprint)
	bad := 0
	fmt.Println("文件：")
	for _, f := range v.Manifest.Files {
		mark := "✓"
		if err := v.Check(f); err != nil {
			mark, bad = "✗", bad+1
		}
		line := "  " + mark + " " + f.Name
		if f.Component != "" {
			line += "  " + f.Component + " " + f.Platform
		}
		fmt.Println(line)
	}
	if extra, err := v.Extras(); err == nil && len(extra) > 0 {
		fmt.Printf("清单之外的文件（安装时不读）：%s\n", strings.Join(extra, "、"))
	}
	if bad > 0 {
		return cli.ExitFailed, fmt.Errorf("%d 个文件与清单不符", bad)
	}
	fmt.Println("→ 核对通过。安装：qiao-install install " + dir + " --component 组件（" + strings.Join(release.Components, "、") + "）")
	return cli.ExitOK, nil
}

// installRelease 核对后安装一个组件，成功后保存本机信任与高水位。
func installRelease(args []string) (int, error) {
	r := newReleaseFlags("install", "发行目录 --component 组件 [--release-root-fingerprint 指纹]")
	component := r.fs.String("component", "", "要装的组件："+strings.Join(release.Components, "、"))
	platform := r.fs.String("platform", "linux-"+runtime.GOARCH, "平台")
	stateDir := r.fs.String("state-dir", "", "组件的状态目录不在默认位置（/var/lib/qiao/{client,gateway,admin}）时给出：为提到默认目录的服务单元生成覆盖文件（<单元>.d/"+release.DropinName+"），升级与回退时自动跟着重新生成；给默认目录则删掉覆盖文件；不给则保持原样")
	pos := cli.ParseFlags(r.fs, args, 1)
	if *stateDir != "" {
		if err := release.ValidStateDir(*stateDir); err != nil {
			return cli.ExitUsage, err
		}
	}
	if _, err := componentOf(*component); err != nil {
		return cli.ExitUsage, err
	}
	if len(pos) != 1 {
		return cli.ExitUsage, errors.New("需要一个发行目录：qiao-install install 发行目录 --component 组件 [--release-root-fingerprint 指纹]")
	}
	dir := pos[0]
	if err := r.lock(); err != nil {
		return cli.ExitFailed, err
	}
	if j, err := release.LoadJournal(*r.root, *component); err != nil || j != nil {
		if err == nil {
			err = fmt.Errorf("%s 有一次没有完成的升级（%s → %s）：先运行 qiao-install upgrade，它会先回退", *component, j.From, j.To)
		}
		return cli.ExitFailed, err
	}
	t, first, err := r.trust(dir)
	if err != nil {
		return cli.ExitFailed, err
	}
	v, err := t.OpenWith(dir, time.Now())
	if err != nil {
		return cli.ExitFailed, err
	}
	printVerified(v, first, t.Fingerprint)
	res, err := release.Install(v, *component, *platform, *r.root)
	if err != nil {
		return cli.ExitFailed, err
	}
	if err := t.Accept(v).Save(*r.root); err != nil {
		return cli.ExitFailed, fmt.Errorf("程序已装好，但保存本机信任失败：%w", err)
	}
	switch {
	case res.Reused:
		fmt.Printf("已装：%s %s（与已解开的相同，沿用）\n", res.Component, res.Version)
	case res.Previous != "" && res.Previous != res.Version:
		fmt.Printf("已装：%s %s，当前版本从 %s 切换过来；旧版本留在 /%s 以便回退\n", res.Component, res.Version, res.Previous, filepath.Dir(res.Dir))
	default:
		fmt.Printf("已装：%s %s → /%s\n", res.Component, res.Version, res.Dir)
	}
	fmt.Printf("程序：%s（在 /%s）\n", strings.Join(res.Commands, "、"), release.BinDir)
	if len(res.Units) > 0 {
		fmt.Printf("服务单元：%s（在 /%s）\n", strings.Join(res.Units, "、"), release.UnitDir)
	}
	for _, p := range res.Replaced {
		fmt.Printf("注意：替换了原有的 %s\n", p)
	}
	printKept(*r.root, res.KeptUnits)
	if *stateDir != "" {
		wrote, err := release.SetStateDir(*r.root, res, *stateDir)
		if err != nil {
			return cli.ExitFailed, fmt.Errorf("程序已装好，但生成状态目录的单元覆盖文件失败：%w", err)
		}
		if len(wrote) > 0 {
			fmt.Printf("状态目录 %s：已为 %s 生成覆盖文件（/%s/<单元>.d/%s）。运行各命令时也要给同一个目录（--dir）。\n",
				*stateDir, strings.Join(wrote, "、"), release.UnitDir, release.DropinName)
		} else if *stateDir == release.DefaultStateDirs[res.Component] {
			fmt.Printf("状态目录 %s 是默认位置：单元不需要覆盖文件。\n", *stateDir)
		}
	}
	next := map[string]string{
		"qiao-gateway": "qiao-install gateway（登记信任根、建库、输出引导文件）",
		"qiao-client":  "qiao-install client（入网），再 systemctl enable --now qiao-guard.service qiaod.service（qiao-guard 在开机时、网络上线之前装入出站保护）",
		"qiao-admin":   "qiao-admin init（在离线的可信管理端建网），或 qiao-admin signer 的服务单元",
	}[res.Component]
	fmt.Printf("→ 接下来：systemctl daemon-reload，然后 %s。已在运行的服务要重启才用上新程序。\n", next)
	return cli.ExitOK, nil
}
