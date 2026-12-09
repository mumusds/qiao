package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// 设备生命周期：列表、续证、改名（T19、GW-04、UX-01；ADR 0019）。

func cmdDevices(ctx context.Context, c common, history string) error {
	return withAdmin(ctx, c, func(a *admin.Admin) error {
		if history != "" {
			hs, err := a.History(ctx, history)
			if err != nil {
				return err
			}
			if len(hs) == 0 {
				fmt.Println("这台设备没有续证或改名的历史。")
				return nil
			}
			for _, h := range hs {
				what := map[string]string{"renew": "续证", "rename": "改名"}[h.Change]
				fmt.Printf("%s\t%s之前\t绑定第 %d 版\t名称 %s\n", h.At.Format("2006-01-02 15:04"), what, h.BindingVersion, h.Name)
			}
			return nil
		}
		ds, err := a.Devices(ctx)
		names := map[string]string{}
		for _, d := range ds {
			names[d.DeviceID] = d.Name
		}
		for _, d := range ds {
			// 制表符分隔，便于脚本处理；第 6 列是证书到期时间，换机换上的设备多一列“替换自”。
			line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s", d.DeviceID, d.VirtualIP, d.State, d.Name, d.Fingerprint, expiryText(d.NotAfter))
			if d.Replaces != "" {
				line += fmt.Sprintf("\t替换自 %s（%s）", names[d.Replaces], d.Replaces)
			}
			fmt.Println(line)
		}
		return err
	})
}

func checkLifetime(d time.Duration) error {
	if d < admin.MinCertLifetime || d > nebcert.MaxDeviceCertLifetime {
		return fmt.Errorf("--cert-lifetime 须在 %s 与 %s 之间", control.DurationText(admin.MinCertLifetime), control.DurationText(nebcert.MaxDeviceCertLifetime))
	}
	return nil
}

func expiryText(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04")
}

// cmdRenew 为一台设备（--device）或所有在 --due 之内到期的设备换发证书：先列出将要续的设备，确认后执行，
// 每一台在登记簿里续好就交给网关。交给网关失败的可以原样重试：同一结果重复提交是幂等的。
func cmdRenew(ctx context.Context, c common, fs *flag.FlagSet, args []string) error {
	dev := fs.String("device", "", "设备编号")
	due := fs.Duration("due", 0, "续所有在这段时间内到期的活跃设备，如 240h（10 天）")
	life := fs.Duration("cert-lifetime", admin.DefaultCertLifetime, "新证书的有效期（不超过 90 天）")
	yes := fs.Bool("yes", false, "不再询问（非交互时必须给出）")
	fs.Parse(args)
	if (*dev == "") == (*due <= 0) {
		return errors.New("需要 --device 设备编号，或 --due 时长（二选一）")
	}
	if err := checkLifetime(*life); err != nil {
		return err
	}
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		a.CertLifetime = *life
		var list []admin.Device
		if *dev != "" {
			all, err := a.Devices(ctx)
			if err != nil {
				return err
			}
			for _, d := range all {
				if d.DeviceID == *dev {
					list = append(list, d)
				}
			}
			if len(list) == 0 {
				return fmt.Errorf("登记簿里没有设备 %s", *dev)
			}
		} else {
			var err error
			if list, err = a.Due(ctx, *due); err != nil {
				return err
			}
			if len(list) == 0 {
				fmt.Printf("没有在 %s 内到期的设备。\n", control.DurationText(*due))
				return nil
			}
		}
		fmt.Println("将要续证的设备（同一身份、同一地址，只换隧道证书；已有的授权不受影响）：")
		for _, d := range list {
			fmt.Printf("  %s\t%s\t%s\t证书到期 %s\n", d.DeviceID, d.VirtualIP, d.Name, expiryText(d.NotAfter))
		}
		if !*yes {
			if !cli.IsTTY(os.Stdin) {
				return errors.New("非交互运行须加 --yes")
			}
			fmt.Print("续证以上设备？输入 yes 确认：")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(line) != "yes" {
				return errors.New("已取消，未续证")
			}
		}
		failed := 0
		for _, d := range list {
			iss, err := a.Renew(ctx, d.DeviceID)
			if err != nil {
				fmt.Printf("✗ %s：%v\n", d.DeviceID, err)
				failed++
				continue
			}
			if err := gw.Renew(ctx, a, control.RenewPayload{Binding: iss.Binding, CertPEM: string(iss.CertPEM)}); err != nil {
				fmt.Printf("✗ %s：已在登记簿续证，但交给网关失败（重新运行本命令即可重试）：%v\n", d.DeviceID, err)
				failed++
				continue
			}
			fmt.Printf("✓ %s 已续证\n", d.DeviceID)
		}
		fmt.Println("→ 状态签名器（qiao-admin signer）签发下一份证明后，设备随同步领到新证书，等对端得知新指纹后自动换上；连接不中断。")
		if failed > 0 {
			return fmt.Errorf("%d 台设备未完成续证", failed)
		}
		return nil
	})
}

// cmdRename 给设备签一个新的显示名并交给网关。旧名保留在历史里（devices --history）。
func cmdRename(ctx context.Context, c common, fs *flag.FlagSet, args []string) error {
	dev := fs.String("device", "", "设备编号")
	name := fs.String("name", "", "新名称（1～32 个字符，支持中文）")
	fs.Parse(args)
	if *dev == "" || *name == "" {
		return errors.New("需要 --device 与 --name")
	}
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		raw, err := a.Rename(ctx, *dev, *name)
		if err != nil {
			return err
		}
		if err := gw.Rename(ctx, a, control.NamePayload{Name: raw}); err != nil {
			return fmt.Errorf("已在登记簿改名，但交给网关失败（可原样重试）：%w", err)
		}
		fmt.Printf("✓ %s 已改名\n→ 各端在下次同步后显示新名称；本机待审批卡片会重新展示，按旧卡片给出的 --expect 不再匹配。\n", *dev)
		return nil
	})
}

// cmdReplace 换机（T08、ID-01；ADR 0022 第 1 条）：并排显示新旧两台，确认后在签发端一个事务里批准新申请、
// 撤销旧设备、记下替换关系，交给网关；撤销送达网关、旧名字释放后，把新设备改成旧名字。授权不继承。
func cmdReplace(ctx context.Context, c common, fs *flag.FlagSet, args []string) error {
	oldID := fs.String("old", "", "被替换的旧设备编号")
	id := fs.String("id", "", "新机的入网申请编号")
	fp := fs.String("fingerprint", "", "新机屏幕上显示的完整指纹")
	life := fs.Duration("cert-lifetime", admin.DefaultCertLifetime, "新设备证书的有效期（不超过 90 天）")
	wait := fs.Duration("wait", 30*time.Second, "等网关释放旧名字、把新设备改成旧名字的最长时间；0 表示不改名")
	yes := fs.Bool("yes", false, "不再询问（非交互时必须给出）")
	fs.Parse(args)
	if *oldID == "" || *id == "" || *fp == "" {
		return errors.New("需要 --old 旧设备编号、--id 新申请编号与 --fingerprint（从新机屏幕带外读到的完整指纹）")
	}
	if err := checkLifetime(*life); err != nil {
		return err
	}
	if *wait < 0 {
		return errors.New("--wait 不能为负")
	}
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		a.CertLifetime = *life
		all, err := a.Devices(ctx)
		if err != nil {
			return err
		}
		var old *admin.Device
		for i := range all {
			if all[i].DeviceID == *oldID {
				old = &all[i]
			}
		}
		if old == nil {
			return fmt.Errorf("登记簿里没有设备 %s", *oldID)
		}
		items, err := gw.Pending(ctx, a)
		if err != nil {
			return err
		}
		var it *control.PendingItem
		for i := range items {
			if items[i].EnrollmentID == *id {
				it = &items[i]
			}
		}
		if it == nil {
			return fmt.Errorf("网关上没有编号为 %s 的待批申请", *id)
		}
		rv, err := a.Inspect(it.Request, it.CandidateIP)
		if err != nil {
			return err
		}
		if !core.EqualFingerprint(rv.Fingerprint, *fp) {
			return admin.ErrFingerprint
		}
		st := cli.StyleFor(os.Stdout)
		oldState := "活跃，将被撤销"
		if old.State != "active" {
			oldState = "已撤销"
		}
		w := max(cli.Width(old.Name), cli.Width(rv.Name))
		fmt.Println("换机：用新申请替换旧设备")
		fmt.Printf("  旧设备  %s  %s  %s  （%s）\n          指纹 %s\n", cli.Pad(old.Name, w), old.VirtualIP, old.DeviceID, oldState, old.Fingerprint)
		fmt.Printf("  新设备  %s  %s  申请 %s\n          指纹 %s %s\n", cli.Pad(rv.Name, w), rv.CandidateIP, *id, rv.Fingerprint, st.OK("（与 --fingerprint 一致）"))
		fmt.Println("新设备是新编号、新地址、新密钥；旧设备的授权不继承，需要重新申请，由目的设备的所有者重新批准。")
		if !*yes {
			if !cli.IsTTY(os.Stdin) {
				return errors.New("非交互运行须加 --yes")
			}
			fmt.Print("确认换机？输入 yes 确认：")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(line) != "yes" {
				return errors.New("已取消，没有改动")
			}
		}
		iss, err := a.Replace(ctx, *oldID, it.Request, it.CandidateIP, *fp)
		if err != nil {
			return err
		}
		if err := gw.Issue(ctx, a, control.IssuePayload{EnrollmentID: *id, Binding: iss.Binding, CertPEM: string(iss.CertPEM), Name: iss.Name}); err != nil {
			return fmt.Errorf("已在登记簿换机（旧设备已撤销），但交给网关失败（原样重新运行本命令即可重试）：%w", err)
		}
		fmt.Printf("%s 新设备 %s 已签发，替换自 %s（%s）；旧设备已撤销，由状态签名器随下一份证明发布\n", st.OK("✓"), iss.DeviceID, old.Name, old.DeviceID)
		_, oldKey, _ := identity.NormalizeName(old.Name)
		_, newKey, _ := identity.NormalizeName(rv.Name)
		if oldKey == newKey || *wait == 0 {
			return nil
		}
		// 旧名字在网关上要等撤销送达（签名器发现登记簿变了即签发推送）才释放；先在签发端签好新名称，再等网关接受。
		raw, err := a.Rename(ctx, iss.DeviceID, old.Name)
		if err != nil {
			return fmt.Errorf("新设备保留名称 %s：改回旧名字没有签成：%w", rv.Name, err)
		}
		deadline := time.Now().Add(*wait)
		for {
			err = gw.Rename(ctx, a, control.NamePayload{Name: raw})
			var ae *control.APIError
			if err == nil || !errors.As(err, &ae) || ae.Code != control.CodeNameTaken || time.Now().After(deadline) {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if err != nil {
			why := err.Error()
			if ae := (*control.APIError)(nil); errors.As(err, &ae) && ae.Code == control.CodeNameTaken {
				why = "旧设备的撤销还没送达网关，名字仍记在旧设备名下"
			}
			fmt.Printf("%s 新设备已在签发端改名为 %s，网关还没有接受：%s。\n→ 确认状态签名器在运行；撤销送达后运行 qiao-admin redeliver 补交新名称。\n", st.Warn("!"), old.Name, why)
			return nil
		}
		fmt.Printf("%s 新设备已改名为 %s\n", st.OK("✓"), old.Name)
		return nil
	})
}
