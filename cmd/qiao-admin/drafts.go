package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
)

// 草稿的状态文字。
func draftState(d *control.Draft) string {
	switch {
	case d.Stale:
		return "已过期（基线版本落后，须重新提交）"
	case d.State == "pending":
		return "待处理"
	case d.State == "signed":
		return fmt.Sprintf("已签署为第 %d 版", d.ResultVersion)
	case d.State == "rejected":
		return "已拒绝"
	}
	return d.State
}

// currentLines 把本地最新一版策略写成规则行（设备名取自登记簿）。
func currentLines(ctx context.Context, a *admin.Admin) (version uint64, lines []string, err error) {
	raw, err := a.CurrentPolicy(ctx)
	if err != nil || raw == nil {
		return 0, nil, err
	}
	var p core.PolicySnapshot
	if err := core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &p); err != nil {
		return 0, nil, err
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return 0, nil, err
	}
	name := map[string]string{}
	for _, d := range devs {
		name[d.DeviceID] = d.Name
	}
	of := func(id string) string {
		if n := name[id]; n != "" {
			return n
		}
		return id
	}
	for _, r := range p.Rules {
		lines = append(lines, control.RuleLine(of(r.SrcDeviceID), of(r.DstDeviceID), r.Proto, int(r.DstPort), r.MaxSeconds))
	}
	sort.Strings(lines)
	return p.Version, lines, nil
}

func diff(a, b []string) (removed, added []string) {
	in := func(xs []string) map[string]bool {
		m := map[string]bool{}
		for _, x := range xs {
			m[x] = true
		}
		return m
	}
	ma, mb := in(a), in(b)
	for _, x := range a {
		if !mb[x] {
			removed = append(removed, x)
		}
	}
	for _, x := range b {
		if !ma[x] {
			added = append(added, x)
		}
	}
	return
}

func printDraft(d *control.Draft, curVer uint64, cur []string) {
	fmt.Printf("草稿 #%d　%s\n  提交人：%s　提交于 %s\n  基线：策略第 %d 版（本地当前为第 %d 版）\n", d.ID, draftState(d), d.Author,
		time.Unix(d.CreatedAt, 0).Local().Format("2006-01-02 15:04:05"), d.BaseVersion, curVer)
	if d.Note != "" {
		fmt.Printf("  说明：%s\n", d.Note)
	}
	lines := d.Lines()
	fmt.Printf("  草稿的全部规则（%d 条）：\n", len(lines))
	for _, l := range lines {
		fmt.Println("    " + l)
	}
	removed, added := diff(cur, lines)
	if len(removed)+len(added) == 0 {
		fmt.Println("  与本地当前策略相比：没有差异")
		return
	}
	fmt.Println("  与本地当前策略相比：")
	for _, l := range removed {
		fmt.Println("    - " + l)
	}
	for _, l := range added {
		fmt.Println("    + " + l)
	}
}

// cmdDrafts 处理 qiao-admin policy drafts|show|sign|reject。
// 网站只能提交草稿；这里由持有策略密钥的人看过差异后签署并发布，或拒绝（GW-03、POL-07）。
func cmdDrafts(ctx context.Context, c common, fs *flag.FlagSet, sub string, args []string) error {
	id := fs.Int64("id", 0, "草稿编号")
	all := fs.Bool("all", false, "drafts：也列出已处理的")
	asJSON := fs.Bool("json", false, "输出 JSON")
	yes := fs.Bool("yes", false, "sign：不再询问（非交互时必须给出）")
	reason := fs.String("reason", "", "reject：拒绝的原因")
	fs.Parse(args)
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		curVer, cur, err := currentLines(ctx, a)
		if err != nil {
			return err
		}
		if sub == "drafts" {
			resp, err := gw.Drafts(ctx, a, control.DraftsRequest{All: *all})
			if err != nil {
				return err
			}
			if *asJSON {
				return json.NewEncoder(os.Stdout).Encode(resp)
			}
			if len(resp.Drafts) == 0 {
				fmt.Println("没有待处理的策略草稿。")
				return nil
			}
			for i := range resp.Drafts {
				d := &resp.Drafts[i]
				fmt.Printf("#%d\t%s\t%s\t%s\t基线第 %d 版\t%d 条规则\n", d.ID, draftState(d), d.Author, time.Unix(d.CreatedAt, 0).Local().Format("01-02 15:04"), d.BaseVersion, len(d.Rules))
			}
			fmt.Println("查看：qiao-admin policy show --id <编号>；签署：qiao-admin policy sign --id <编号>")
			return nil
		}
		if *id == 0 {
			return errors.New("需要 --id")
		}
		resp, err := gw.Drafts(ctx, a, control.DraftsRequest{ID: *id})
		if err != nil {
			return err
		}
		if len(resp.Drafts) != 1 {
			return errors.New("没有这份草稿")
		}
		d := &resp.Drafts[0]
		switch sub {
		case "show":
			if *asJSON {
				return json.NewEncoder(os.Stdout).Encode(d)
			}
			printDraft(d, curVer, cur)
			return nil
		case "reject":
			if err := gw.ResolveDraft(ctx, a, control.DraftResolve{ID: d.ID, State: "rejected", Reason: *reason}); err != nil {
				return err
			}
			fmt.Printf("草稿 #%d 已拒绝。\n", d.ID)
			return nil
		}
		// sign
		switch {
		case d.State != "pending":
			return fmt.Errorf("草稿 #%d %s，不能签署", d.ID, draftState(d))
		case d.Stale || d.BaseVersion != resp.Published:
			return fmt.Errorf("草稿 #%d 的基线是第 %d 版，网关已发布到第 %d 版：它没有包含之后的变更，须在网站上重新提交", d.ID, d.BaseVersion, resp.Published)
		case d.BaseVersion != curVer:
			return fmt.Errorf("草稿 #%d 的基线是第 %d 版，本地最新是第 %d 版（有已签署但尚未交给网关的版本？先重新发布它）", d.ID, d.BaseVersion, curVer)
		}
		printDraft(d, curVer, cur)
		if removed, added := diff(cur, d.Lines()); len(removed)+len(added) == 0 {
			if err := gw.ResolveDraft(ctx, a, control.DraftResolve{ID: d.ID, State: "rejected", Reason: "与当前已发布的策略相同"}); err != nil {
				return err
			}
			fmt.Println("草稿与当前策略相同：没有签署新版本，草稿已关闭。")
			return nil
		}
		if !*yes {
			if !cli.IsTTY(os.Stdin) {
				return errors.New("非交互运行须加 --yes（请先用 policy show 核对差异）")
			}
			fmt.Print("签署并发布以上规则？输入 yes 确认：")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(line) != "yes" {
				return errors.New("已取消，未签署")
			}
		}
		pf := &admin.PolicyFile{}
		for _, r := range d.Rules {
			pf.Rules = append(pf.Rules, admin.PolicyRule{Src: r.Src, Dst: r.Dst, Proto: r.Proto, Port: r.Port, Max: r.Max})
		}
		raw, ver, err := a.SignPolicy(ctx, pf)
		if err != nil {
			return err
		}
		if err := gw.PublishPolicy(ctx, a, raw); err != nil {
			return fmt.Errorf("策略第 %d 版已签署并保存在本地，但交给网关失败（可用 qiao-admin policy 原样重试）：%w", ver, err)
		}
		if err := gw.ResolveDraft(ctx, a, control.DraftResolve{ID: d.ID, State: "signed", Version: ver}); err != nil {
			return fmt.Errorf("策略第 %d 版已发布，但回报草稿状态失败：%w", ver, err)
		}
		fmt.Printf("草稿 #%d 已签署为策略第 %d 版并交给网关。状态签名器为它签发证明后设备才会采用。\n", d.ID, ver)
		return nil
	})
}
