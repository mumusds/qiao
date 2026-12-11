# 实验网用的程序从哪里来（M3-A 第九批起）。由 lib/lab.sh 与自带搭建步骤的脚本 source；调用前须已设置 W 与 BIN。
# 设置 BIN（程序所在目录）与 QIAO_BUILT（写在实验输出开头的来源说明）。
# 程序默认从当前源码编译。给了 QIAO_DIST（签名的发行目录，test/integration/lib/candidate.sh 生成）与 QIAO_RELEASE_FP
# （发布根指纹）时改用候选包：先按清单里的摘要取出网关包里的安装器，再由它核对发布根、清单签名与每个文件，
# 把三个组件装进暂存根，程序取自那里。
if [ -n "${QIAO_DIST:-}" ]; then
  : "${QIAO_RELEASE_FP:?给 QIAO_DIST 时须同时给发布根指纹 QIAO_RELEASE_FP}"
  _v="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$QIAO_DIST/release.json")"
  _pkg="qiao-gateway_${_v}_linux-$(go env GOARCH).tar.gz"
  _want="$(python3 -c 'import json,sys;print([f["sha256"] for f in json.load(open(sys.argv[1]))["files"] if f["name"]==sys.argv[2]][0])' "$QIAO_DIST/release.json" "$_pkg")"
  [ "$(sha256sum "$QIAO_DIST/$_pkg" | cut -d' ' -f1)" = "$_want" ] || { echo "候选包 $_pkg 与清单不符" >&2; exit 1; }
  mkdir -p "$W/pkg"; tar -xzf "$QIAO_DIST/$_pkg" -C "$W/pkg"
  for _c in qiao-gateway qiao-client qiao-admin; do
    "$W/pkg/${_pkg%.tar.gz}/bin/qiao-install" install --root "$W/pkgroot" --component "$_c" --release-root-fingerprint "$QIAO_RELEASE_FP" "$QIAO_DIST" >>"$W/pkg.log" 2>&1 \
      || { cat "$W/pkg.log" >&2; echo "候选包 $_c 装不上" >&2; exit 1; }
  done
  BIN="$W/pkgroot/usr/local/bin"
  QIAO_BUILT="候选包 $_v（$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["commit"][:12])' "$QIAO_DIST/release.json")），发布根 $QIAO_RELEASE_FP"
else
  for c in qiao-admin qiao-gateway qiao-install qiaod qiaoctl; do go build -o "$BIN/$c" "./cmd/$c"; done
  QIAO_BUILT="当前源码编译（$(git rev-parse --short=12 HEAD 2>/dev/null || echo 未知提交)$([ -z "$(git status --porcelain --untracked-files=no -- cmd internal third_party go.mod go.sum 2>/dev/null)" ] || echo '，含未提交的改动')）"
fi
