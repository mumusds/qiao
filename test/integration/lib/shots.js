// 用无头浏览器打开后台网站的各个页面：记录全部请求，断言没有任何站外请求，并截图。
//   node shots.js <站点地址> <会话 cookie 值> <输出目录> <路径>...
// 输出每页一行“路径 状态码 请求数”；出现站外请求或脚本时以 1 退出。输出目录为 - 时只查请求、不截图（出站核查用）。
const { chromium } = require('playwright');

(async () => {
  const [base, session, out, ...paths] = process.argv.slice(2);
  const origin = new URL(base).origin;
  const browser = await chromium.launch();
  let bad = 0;
  // 深色是设计的主配色；浅色跟随系统设置，各页也截一张宽窗对照。
  const variants = [['wide', 1280, 'dark'], ['narrow', 400, 'dark'], ['light', 1280, 'light']];
  for (const [tag, width, scheme] of out === '-' ? variants.slice(0, 1) : variants) {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width, height: 900 }, deviceScaleFactor: 2, locale: 'zh-CN', colorScheme: scheme });
    if (session) await ctx.addCookies([{ name: '__Host-qiao_s', value: session, url: origin, secure: true, httpOnly: true, sameSite: 'Strict' }]);
    const page = await ctx.newPage();
    for (const p of paths) {
      const seen = [];
      const on = (r) => seen.push(r.url());
      page.on('request', on);
      const resp = await page.goto(base + p, { waitUntil: 'networkidle' });
      page.off('request', on);
      const foreign = seen.filter((u) => !u.startsWith(origin + '/') && !u.startsWith('data:'));
      const scripts = await page.locator('script').count();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      if (tag === 'wide') console.log(`${p} ${resp.status()} requests=${seen.length} foreign=${foreign.length} scripts=${scripts}`);
      else if (tag === 'narrow') console.log(`${p} narrow overflow=${overflow}`);
      if (foreign.length || scripts) { bad = 1; foreign.forEach((u) => console.log('  站外请求: ' + u)); }
      const name = (p.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '') || 'root') + (tag === 'wide' ? '' : '-' + tag);
      if (out !== '-') await page.screenshot({ path: `${out}/${name}.png`, fullPage: true });
    }
    await ctx.close();
  }
  await browser.close();
  process.exit(bad);
})().catch((e) => { console.error(String(e)); process.exit(2); });
