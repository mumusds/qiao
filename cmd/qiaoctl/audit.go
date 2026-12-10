package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/ipc"
)

// 本文件是本机授权日志的查看、签名导出与离线验证（CL-05、X04）。

var auditKindText = map[string]string{
	core.AuditRequestSent: "发出申请", core.AuditRequestCancelled: "取消申请", core.AuditRequestDelivered: "申请已送达",
	core.AuditRequestReceived: "收到申请", core.AuditRequestExpired: "申请过期", core.AuditGrantApproved: "批准",
	core.AuditGrantApplied: "已生效", core.AuditGrantActive: "已生效", core.AuditGrantDenied: "拒绝",
	core.AuditGrantWithdrawn: "撤回", core.AuditGrantExpired: "批准到期", core.AuditGrantShortened: "缩短",
}

// parseWhen 解析 --since / --until：日期、日期加时间（本机时区）、RFC 3339，或“多久以前”（30m、2h、7d）。
func parseWhen(flagName, s string, now time.Time) (int64, error) {
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil && strings.HasSuffix(s, "d") && n > 0 {
		return now.Add(-time.Duration(n) * 24 * time.Hour).Unix(), nil
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return now.Add(-d).Unix(), nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t.Unix(), nil
		}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Unix(), nil
	}
	return 0, usageErr(fmt.Sprintf("%s 须为日期（2026-12-10）、日期加时间（\"2026-12-10 15:04\"）或多久以前（30m、2h、7d）：%q", flagName, s))
}

func auditCmd(fs *flag.FlagSet, cl func() *ipc.Client, asJSON *bool) error {
	since := fs.String("since", "", "只看这之后的：日期、日期加时间或多久以前（30m、2h、7d）")
	until := fs.String("until", "", "只看这之前的")
	peer := fs.String("peer", "", "只看这个对端：设备编号、组网地址或名称")
	kind := fs.String("kind", "", "只看这一种：如 grant.withdrawn；以“.”结尾表示一类，如 grant.")
	limit := fs.Int("limit", 200, fmt.Sprintf("最多列出最新的多少条（至多 %d）", grants.MaxAuditList))
	out := fs.String("out", "", "export：写入的新文件（不覆盖已有文件）")
	fp := fs.String("trust-fingerprint", "", "verify：经独立途径得到的信任根指纹（与入网时核对的是同一个）")
	boot := fs.String("bootstrap", "", "verify：或本组网的引导文件 bootstrap.json，取其中信任根的指纹")
	// 子命令与文件名可以写在选项前后任意位置：逐段解析，收集位置参数。
	var pos []string
	for args := os.Args[2:]; ; {
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos, args = append(pos, fs.Arg(0)), fs.Args()[1:]
	}
	sub := ""
	if len(pos) > 0 {
		sub, pos = pos[0], pos[1:]
	}
	allowed := map[string]string{"": " since until peer kind limit ", "export": " out ", "verify": " trust-fingerprint bootstrap "}
	own, known := allowed[sub]
	if !known {
		return usageErr("audit 的子命令只有 export 与 verify")
	}
	var stray []string
	fs.Visit(func(f *flag.Flag) {
		if !strings.Contains(" dir socket json tun "+own, " "+f.Name+" ") {
			stray = append(stray, "--"+f.Name)
		}
	})
	if len(stray) > 0 {
		return usageErr(fmt.Sprintf("qiaoctl audit %s 不接受 %s", sub, strings.Join(stray, "、")))
	}
	switch sub {
	case "export":
		if len(pos) > 0 {
			return usageErr("用法：qiaoctl audit export --out 文件")
		}
		return auditExport(cl(), *out, *asJSON)
	case "verify":
		if len(pos) != 1 {
			return usageErr("用法：qiaoctl audit verify 导出文件 --trust-fingerprint 指纹（或 --bootstrap 引导文件）")
		}
		return auditVerify(os.Stdout, pos[0], *fp, *boot, *asJSON)
	}
	if len(pos) > 0 {
		return usageErr("audit 的子命令只有 export 与 verify")
	}
	now := time.Now()
	var f grants.AuditFilter
	var err error
	if f.Since, err = parseWhen("--since", *since, now); err != nil {
		return err
	}
	if f.Until, err = parseWhen("--until", *until, now); err != nil {
		return err
	}
	if *limit < 1 || *limit > grants.MaxAuditList {
		return usageErr(fmt.Sprintf("--limit 须在 1～%d", grants.MaxAuditList))
	}
	f.Peer, f.Kind, f.Limit = *peer, *kind, *limit
	ctx := context.Background()
	c := cl()
	log, err := c.Audit(ctx, f)
	if err != nil {
		return err
	}
	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(log); err != nil {
			return err
		}
	} else {
		var st *ipc.Status
		if s, err := c.Status(ctx); err == nil {
			st = s
		}
		auditText(os.Stdout, cli.StyleFor(os.Stdout), log, st, time.Local)
	}
	if len(log.Bad) > 0 {
		return fmt.Errorf("本机授权日志有 %d 批验签或首尾核对不过：本机库被改动过", len(log.Bad))
	}
	return nil
}

func auditSpan(e *grants.AuditEntry, loc *time.Location) string {
	switch e.Kind {
	case core.AuditGrantApproved, core.AuditGrantApplied, core.AuditGrantActive, core.AuditGrantShortened:
		if e.NotAfter == 0 {
			return "永久"
		}
		return "至 " + time.Unix(e.NotAfter, 0).In(loc).Format("01-02 15:04")
	case core.AuditRequestSent, core.AuditRequestReceived, core.AuditRequestDelivered:
		return "申请 " + forText(e.Seconds)
	}
	return "—"
}

// auditText 写出本机授权日志：每条一行，按显示宽度对齐。
func auditText(w io.Writer, s cli.Style, log *grants.AuditLog, st *ipc.Status, loc *time.Location) {
	if len(log.Entries) == 0 {
		fmt.Fprintln(w, "没有符合条件的授权事件。")
	} else {
		peers := map[string]ipc.Peer{}
		if st != nil {
			for _, p := range st.Peers {
				peers[p.DeviceID] = p
			}
		}
		head := []string{"时间", "方向", "事件", "对端", "范围", "期限", "签名", "编号"}
		rows := make([][]string, len(log.Entries))
		width := make([]int, len(head))
		for i, h := range head {
			width[i] = cli.Width(h)
		}
		for i := range log.Entries {
			e := &log.Entries[i]
			p := peers[e.Peer]
			dir := "入口"
			if e.Direction == "out" {
				dir = "出口"
			}
			kind := auditKindText[e.Kind]
			if kind == "" {
				kind = e.Kind
			}
			sig := "待签"
			if e.Batch > 0 {
				sig = fmt.Sprintf("第 %d 批", e.Batch)
				if e.Acked {
					sig += " · 网关已收"
				}
			}
			rows[i] = []string{time.Unix(e.At, 0).In(loc).Format("01-02 15:04:05"), dir, kind, nameOf(p.Name, p.IP, e.Peer), scope(e.Proto, e.Port),
				auditSpan(e, loc), sig, e.RequestID}
			for j, v := range rows[i] {
				width[j] = max(width[j], cli.Width(v))
			}
		}
		line := func(cols []string) string {
			var b strings.Builder
			for j, v := range cols {
				if j < len(cols)-1 {
					b.WriteString(cli.Pad(v, width[j]) + "  ")
				} else {
					b.WriteString(v)
				}
			}
			return strings.TrimRight(b.String(), " ")
		}
		fmt.Fprintln(w, s.Dim(line(head)))
		for _, r := range rows {
			fmt.Fprintln(w, line(r))
		}
	}
	if log.Matched > len(log.Entries) {
		fmt.Fprintf(w, "共 %d 条符合条件，只列出最新的 %d 条；用 --since、--until 或 --limit 查看更早的。\n", log.Matched, len(log.Entries))
	}
	if log.FirstBatch > 1 {
		fmt.Fprintf(w, "更早的第 1～%d 批网关已收下、过了本机保留期，已从本机删除。\n", log.FirstBatch-1)
	}
	if len(log.Bad) > 0 {
		nums := make([]string, len(log.Bad))
		for i, b := range log.Bad {
			nums[i] = strconv.FormatUint(b, 10)
		}
		fmt.Fprintln(w, s.Bad("第 "+strings.Join(nums, "、")+" 批验签或首尾核对不过：本机库被改动过，其中的事件没有列出。"))
	}
	if log.Unsealed > 0 {
		fmt.Fprintf(w, "有 %d 条还没有签名（“待签”），下一次与网关同步或导出时签。\n", log.Unsealed)
	}
	fmt.Fprintln(w, s.Dim("以上是本机授权日志：本机观察，时间取本机时钟，由本机日志密钥签名后上传网关。连接日志另见 qiaoctl connections，只在本机，不签名、不导出。"))
}

// auditExport 让本机服务封批并导出签名日志，写到新文件，写完先自查一遍。
func auditExport(c *ipc.Client, out string, asJSON bool) (err error) {
	if out == "" {
		return usageErr("需要 --out 文件")
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(out) // 本次新建的文件：不完整或自查不过就删掉
		}
	}()
	bw := bufio.NewWriterSize(f, 1<<16)
	if err = c.AuditExport(context.Background(), bw); err != nil {
		return err
	}
	if err = bw.Flush(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	fp, err := exportTrustFP(out)
	if err != nil {
		return fmt.Errorf("导出的文件自查不通过，已删除：%w", err)
	}
	r, err := verifyFile(out, fp)
	if err != nil {
		return fmt.Errorf("导出的文件自查不通过，已删除：%w", err)
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	fmt.Printf("已导出到 %s：%d 批、%d 条授权事件，自查通过。\n", out, r.Batches, r.Events)
	fmt.Printf("文件里信任根的指纹是 %s。\n", r.TrustFP)
	fmt.Println("离线核对时不要信文件里的指纹，用经独立途径得到的：qiaoctl audit verify " + out + " --trust-fingerprint 指纹")
	fmt.Println("导出只含授权事件的签名原文与公开材料，不含密钥；连接日志不导出。")
	return nil
}

// exportTrustFP 读出导出文件里信任根的指纹（只供导出后的自查；离线核对必须用独立得到的指纹）。
func exportTrustFP(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	dec := json.NewDecoder(bufio.NewReader(f))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", errors.New("不是导出文件")
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return "", err
		}
		if t == "trust" {
			var tb core.TrustBundle
			if err := dec.Decode(&tb); err != nil {
				return "", err
			}
			return tb.Fingerprint(), nil
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return "", err
		}
	}
	return "", errors.New("导出文件里没有信任根")
}

func verifyFile(path, fp string) (*grants.AuditExportReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return grants.VerifyAuditExport(bufio.NewReaderSize(f, 1<<16), fp)
}

// auditVerify 离线验证导出文件：不需要本机服务，也不需要入网。
func auditVerify(w io.Writer, file, fp, bootFile string, asJSON bool) error {
	if (fp == "") == (bootFile == "") {
		return usageErr("须给出 --trust-fingerprint 或 --bootstrap 二者之一：信任根的指纹要经独立途径得到，不能取自导出文件本身")
	}
	if bootFile != "" {
		data, err := os.ReadFile(bootFile)
		if err != nil {
			return err
		}
		var b core.Bootstrap
		if err := json.Unmarshal(data, &b); err != nil {
			return fmt.Errorf("%s 不是引导文件：%w", bootFile, err)
		}
		if err := b.Trust.Validate(); err != nil {
			return err
		}
		fp = b.Trust.Fingerprint()
	}
	r, err := verifyFile(file, fp)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(w).Encode(r)
	}
	when := func(t int64) string { return time.Unix(t, 0).Local().Format("2006-01-02 15:04:05") }
	fmt.Fprintln(w, "验证通过：每一批都由这台设备的日志密钥签名，批次连续、首尾相接，内容没有被改动。")
	fmt.Fprintf(w, "  组网      %s（信任根指纹 %s）\n", r.NetworkID, r.TrustFP)
	fmt.Fprintf(w, "  设备      %s（设备绑定第 %d 版）\n", r.DeviceID, r.BindingVersion)
	fmt.Fprintf(w, "  批次      第 %d～%d 批，共 %d 批\n", r.FirstBatch, r.LastBatch, r.Batches)
	fmt.Fprintf(w, "  事件      第 %d～%d 条，共 %d 条，%s ～ %s\n", r.FirstEvent, r.LastEvent, r.Events, when(r.From), when(r.To))
	fmt.Fprintf(w, "  导出于    %s\n", when(r.ExportedAt))
	if r.FirstBatch > 1 {
		fmt.Fprintf(w, "更早的第 1～%d 批在导出前已过本机保留期删除，这份文件无从核对它们；网关保存的副本另查。\n", r.FirstBatch-1)
	}
	fmt.Fprintln(w, "事件时间取自设备自己的时钟。导出之后发生的事件不在其中。")
	return nil
}
