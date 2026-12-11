#!/usr/bin/env bash
# M3-A 第 6 批：发行签名与安装验签（T11、T02 发布清单；SC-03、ID-02、CL-01、L216；ADR 0027）。
# 不需要网络命名空间：发布者与各台“主机”都是临时目录，安装用 --root 装进各自的安装根。
#
# 核对：
#   0 发行构建（干净克隆里 make release），发布者 qiao-admin release init、sign
#   1 首次安装前的独立核对：只用 sha256sum、ssh-keygen 与 python3 核对发布根指纹、清单签名与包摘要，
#     再从核对过的客户端包里取出 qiao-install
#   2 合法包能装：三个组件装进同一个安装根，程序可运行且报出发行版本；重装沿用
#   3 以下都装不上，且不留下任何解开的文件、current 与程序链接不变：
#     篡改包内一个字节、替换清单（签名不变）、过期清单、他人发布根签的包（首次安装与已装主机两种）、
#     低于本机高水位的清单（较早签的同一发行）、缺少清单列出的文件
#   4 根轮换：已装主机逐版接受新根；之后旧发布根签的清单不再被接受
#   5 秘密：解锁秘密不在任何输出里；发布密钥文件 0600；发行目录里没有密钥文件
#
# 用法：test/integration/m3a/release_lab.sh [证据输出目录] [已有的发行构建目录]
# 不给发行构建目录时在临时克隆里构建 HEAD（版本 v1.0.0-rc.1），工作区未提交的改动不在其中。
set -euo pipefail
cd "$(dirname "$0")/../../.."
REPO="$PWD"
OUT="${1:-docs/evidence/M3-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/release_lab.txt"
: >"$LOG"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
FAILS=0
say() { echo "$*" | tee -a "$LOG"; }
ok() { say "  通过  $*"; }
bad() { say "  未通过 $*"; FAILS=$((FAILS + 1)); }
note() { say "  记录  $*"; }
rc() { set +e; "$@" >"$W/last.out" 2>&1; local r=$?; set -e; echo $r; }
export GOTOOLCHAIN=auto
VERSION=v1.0.0-rc.1
ARCH="linux-$(go env GOARCH)"

say "== 0 发行构建与发布者签名"
DIST="${2:-}"
if [ -z "$DIST" ]; then
  git clone -q "$REPO" "$W/src"
  (cd "$W/src" && RELEASE_VERSION=$VERSION RELEASE_OUT="$W/dist" scripts/release/build.sh) >"$W/build.log" 2>&1 || { tail -20 "$W/build.log"; bad "发行构建失败"; exit 1; }
  DIST="$W/dist"
  note "构建了 HEAD $(git rev-parse --short=12 HEAD)"
else
  cp -a "$DIST" "$W/dist"; DIST="$W/dist"
  rm -rf "$DIST/roots" "$DIST"/release.json* "$DIST/allowed_signers"
  note "用给出的发行构建目录"
fi
VERSION="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$DIST/BUILD-INFO.json")"
go build -o "$W/bin/qiao-admin" ./cmd/qiao-admin   # 发布者用自己从源码构建的 qiao-admin
head -c 32 /dev/urandom | base64 >"$W/unlock"; chmod 600 "$W/unlock"
PUB="$W/publisher"
ADM=("$W/bin/qiao-admin" release)
"${ADM[@]}" init --dir "$PUB" --unlock-file "$W/unlock" >"$W/init.out"
FP="$(grep -o 'SHA256:[0-9a-f]\{64\}' "$W/init.out" | head -1)"
[ -n "$FP" ] && ok "发布者初始化：发布根指纹 $FP" || bad "没有打印发布根指纹"
sign() { # 目录 [其他参数]：复制一份构建输出再签
  rm -rf "$1"; cp -a "$DIST" "$1"
  "${ADM[@]}" sign --dir "$PUB" --unlock-file "$W/unlock" "${@:2}" "$1" >>"$W/sign.out" 2>&1
}
sign "$W/d1"; sign "$W/d2"          # 同一发行先后签两次：序号 1、2
[ -f "$W/d2/release.json" ] && ok "签出两份清单（序号 1、2）" || bad "签名失败：$(tail -3 "$W/sign.out")"
cp "$W/d1/release.json" "$OUT/release.json"; cp "$W/d1/release.json.sig" "$OUT/release.json.sig"; cp "$W/d1/roots/1.json" "$OUT/root-1.json"

say "== 1 首次安装前的独立核对（不用本产品的程序）"
D="$W/d1"
[ "SHA256:$(sha256sum "$D/roots/1.json" | cut -d' ' -f1)" = "$FP" ] && ok "sha256sum：roots/1.json 与发布根指纹相符" || bad "发布根指纹不符"
python3 - "$D" >"$W/allowed" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1] + "/roots/1.json"))
keys = {k["id"]: k["public"] for k in r["keys"]}
for i in r["release"]["keys"]:
    print('qiao-release namespaces="qiao-release" ' + keys[i])
EOF
cmp -s "$W/allowed" <(grep -v '^#' "$D/allowed_signers") && ok "allowed_signers 与第 1 版根里的发布密钥一致（python3 从根里取出）" || bad "allowed_signers 与根不一致"
ssh-keygen -Y verify -f "$W/allowed" -I qiao-release -n qiao-release -s "$D/release.json.sig" <"$D/release.json" >"$W/sshv.out" 2>&1 \
  && ok "ssh-keygen -Y verify：$(head -1 "$W/sshv.out")" || bad "ssh-keygen 核对失败：$(cat "$W/sshv.out")"
PKG="qiao-client_${VERSION}_${ARCH}.tar.gz"
WANT="$(python3 -c 'import json,sys;print([f["sha256"] for f in json.load(open(sys.argv[1]))["files"] if f["name"]==sys.argv[2]][0])' "$D/release.json" "$PKG")"
[ "$(sha256sum "$D/$PKG" | cut -d' ' -f1)" = "$WANT" ] && ok "sha256sum：$PKG 与清单相符" || bad "$PKG 与清单不符"
mkdir -p "$W/boot"; tar -xzf "$D/$PKG" -C "$W/boot"
INST="$W/boot/${PKG%.tar.gz}/bin/qiao-install"
"$INST" version | grep -q "$VERSION" && ok "取出核对过的 qiao-install：$("$INST" version | head -1)" || bad "qiao-install 版本不对"
cp "$W/sshv.out" "$OUT/ssh-keygen-verify.txt"
# 反例：清单改一个字节，ssh-keygen 拒绝
sed 's/"sequence": 1/"sequence": 9/' "$D/release.json" >"$W/forged.json"
ssh-keygen -Y verify -f "$W/allowed" -I qiao-release -n qiao-release -s "$D/release.json.sig" <"$W/forged.json" >/dev/null 2>&1 \
  && bad "ssh-keygen 接受了改过的清单" || ok "ssh-keygen 拒绝改过的清单"

# 安装与“什么都没留下”的核对
inst() { "$INST" install --root "$1" --component "$2" --platform "$ARCH" "${@:3}"; }  # 安装根 组件 其他参数…
# 安装根的样子：除 var 以外的路径、类型与链接目标，加上本机信任文件。安装根还不存在、或只有 var（安装器的锁）时
# 是空内容的摘要。
snapshot() { (if [ -d "$1" ]; then cd "$1" && find . -mindepth 1 \( -path ./var -prune \) -o -printf '%p %y %l\n' | sort; cat var/lib/qiao/installed/trust.json 2>/dev/null || true; fi) | sha256sum; }
refuse() { # 名称 安装根 发行目录 期望的出错字样 [安装参数…]
  local name="$1" root="$2" dir="$3" want="$4"; shift 4
  local before; before="$(snapshot "$root")"
  local r; r="$(rc inst "$root" qiao-client "$@" "$dir")"
  local msg; msg="$(tail -1 "$W/last.out")"
  if [ "$r" != 0 ] && grep -q -- "$want" "$W/last.out" && [ "$(snapshot "$root")" = "$before" ]; then
    ok "$name：拒装，安装根没有任何变化（$msg）"
  else
    bad "$name：退出码 $r，安装根$([ "$(snapshot "$root")" = "$before" ] && echo 未变 || echo 有变化)：$msg"
  fi
}

say "== 2 合法包能装"
R1="$W/hostA"
r="$(rc inst "$R1" qiao-client --release-root-fingerprint "$FP" "$W/d1")"; cp "$W/last.out" "$OUT/install-client.txt"
[ "$r" = 0 ] && ok "装上 qiao-client：$(grep '^已装' "$W/last.out")" || bad "装不上：$(tail -2 "$W/last.out")"
"$R1/usr/local/bin/qiaoctl" --version 2>/dev/null | grep -q "$VERSION" || "$R1/usr/local/bin/qiaoctl" version 2>/dev/null | grep -q "$VERSION" \
  && ok "经 /usr/local/bin 运行的 qiaoctl 报出 $VERSION" || bad "装好的 qiaoctl 不能运行或版本不对"
[ "$(readlink "$R1/opt/qiao/qiao-client/current")" = "releases/$VERSION" ] && [ -f "$R1/etc/systemd/system/qiaod.service" ] \
  && ok "current 指向 releases/$VERSION，qiaod.service 已放进 /etc/systemd/system" || bad "current 或单元不对"
for c in qiao-gateway qiao-admin; do
  r="$(rc inst "$R1" "$c" "$W/d1")"
  [ "$r" = 0 ] && ok "同一台主机再装 $c（用本机保存的发布根，不用再给指纹）" || bad "$c 装不上：$(tail -2 "$W/last.out")"
done
r="$(rc inst "$R1" qiao-client "$W/d1")"
[ "$r" = 0 ] && grep -q '沿用' "$W/last.out" && ok "重装同一个包：沿用已解开的目录" || bad "重装：$(tail -2 "$W/last.out")"
r="$(rc "$INST" verify --root "$R1" "$W/d1")"; cp "$W/last.out" "$OUT/verify.txt"
[ "$r" = 0 ] && ! grep -q '✗' "$W/last.out" && ok "qiao-install verify：每个文件 ✓（verify.txt）" || bad "verify：$(tail -2 "$W/last.out")"
# 高水位前进到序号 2
r="$(rc inst "$R1" qiao-client "$W/d2")"
[ "$r" = 0 ] && ok "序号 2 的清单装上，本机高水位前进" || bad "序号 2：$(tail -2 "$W/last.out")"

say "== 3 装不上的五类包（另加缺文件）"
# 篡改：包里改一个字节（大小不变）
cp -a "$W/d2" "$W/t1"
python3 - "$W/t1/$PKG" <<'EOF'
import sys
p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[len(b) // 2] ^= 1; open(p, "wb").write(b)
EOF
refuse "篡改包内一个字节（首次安装）" "$W/fresh1" "$W/t1" "摘要" --release-root-fingerprint "$FP"
refuse "篡改包内一个字节（已装主机）" "$R1" "$W/t1" "摘要"
r="$(rc "$INST" verify --root "$R1" "$W/t1")"
[ "$r" != 0 ] && grep -q "✗ $PKG" "$W/last.out" && ok "verify 指出被篡改的文件" || bad "verify 没有指出篡改"
# 替换清单：改一个包的摘要与大小，签名照旧
cp -a "$W/d2" "$W/t2"
python3 - "$W/t2/release.json" <<'EOF'
import sys
p = sys.argv[1]; s = open(p).read(); open(p, "w").write(s.replace('"size": ', '"size": 1', 1))
EOF
refuse "替换清单（签名不变）" "$W/fresh2" "$W/t2" "签名" --release-root-fingerprint "$FP"
# 过期清单
rm -rf "$W/t3"; cp -a "$DIST" "$W/t3"
"${ADM[@]}" sign --dir "$PUB" --unlock-file "$W/unlock" --expires 2s "$W/t3" >>"$W/sign.out" 2>&1; sleep 3
refuse "过期清单" "$W/fresh3" "$W/t3" "到期" --release-root-fingerprint "$FP"
# 他人发布根签的包
OTHER="$W/other-publisher"
"${ADM[@]}" init --dir "$OTHER" --unlock-file "$W/unlock" >/dev/null
rm -rf "$W/t4"; cp -a "$DIST" "$W/t4"
"${ADM[@]}" sign --dir "$OTHER" --unlock-file "$W/unlock" "$W/t4" >>"$W/sign.out" 2>&1
refuse "他人发布根签的包（首次安装，给的是本发布者的指纹）" "$W/fresh4" "$W/t4" "指纹" --release-root-fingerprint "$FP"
refuse "他人发布根签的包（已装主机）" "$R1" "$W/t4" "签名"
OFP="$(grep -o 'SHA256:[0-9a-f]\{64\}' <("${ADM[@]}" fingerprint --dir "$OTHER") | head -1)"
refuse "已装主机上给出他人的发布根指纹" "$R1" "$W/t4" "另一个发布根" --release-root-fingerprint "$OFP"
# 低于高水位：本机已接受序号 2，再给序号 1 的清单（同一发行较早签的那份）
refuse "低于本机高水位（序号 1 < 2）" "$R1" "$W/d1" "序号"
# 缺少清单列出的文件
cp -a "$W/d2" "$W/t5"; rm "$W/t5/$PKG"
refuse "缺少清单列出的包" "$W/fresh5" "$W/t5" "$PKG" --release-root-fingerprint "$FP"
for d in fresh1 fresh2 fresh3 fresh4 fresh5; do
  [ -z "$(find "$W/$d" -type f ! -path '*/var/lib/qiao/installed/*' 2>/dev/null)" ] || bad "$d 留下了文件：$(find "$W/$d" -type f | head -3)"
done
ok "被拒的首次安装都没有留下程序、单元或解开的文件（只可能留下空目录与锁）"

say "== 4 根轮换"
"${ADM[@]}" rotate-root --dir "$PUB" --unlock-file "$W/unlock" --new-release >"$W/rotate.out" 2>&1 && ok "轮换到第 2 版根（根密钥与发布密钥都换）" || bad "轮换失败：$(cat "$W/rotate.out")"
sign "$W/d3"
r="$(rc inst "$R1" qiao-client "$W/d3")"
[ "$r" = 0 ] && grep -q '发布根第 2 版' "$W/last.out" && ok "已装主机从第 1 版根逐版前进，接受第 2 版根签的清单" || bad "根轮换后装不上：$(tail -2 "$W/last.out")"
python3 -c 'import json,sys;t=json.load(open(sys.argv[1]));sys.exit(0 if t["state"]["root_version"]==2 else 1)' "$R1/var/lib/qiao/installed/trust.json" \
  && ok "本机保存的发布根前进到第 2 版" || bad "本机保存的根没有前进"
# 第 1 版根时期的发布密钥签的清单：签名先于序号核对，旧发布密钥不在第 2 版根里即拒绝
rm -rf "$W/t6"; cp -a "$W/d2" "$W/t6"
refuse "第 1 版根时期的发布密钥签的清单（本机已到第 2 版根）" "$R1" "$W/t6" "签名"
r="$(rc inst "$W/fresh6" qiao-client --release-root-fingerprint "$FP" "$W/d3")"
[ "$r" = 0 ] && ok "新主机首次安装：从第 1 版根与指纹起步，逐版走到第 2 版" || bad "新主机：$(tail -2 "$W/last.out")"

say "== 5 秘密"
UNLOCK="$(cat "$W/unlock")"
grep -rqF "$UNLOCK" "$OUT" "$W"/*.out "$W"/d* 2>/dev/null && bad "发现解锁秘密外泄" || ok "输出、证据与发行目录里没有解锁秘密"
[ -z "$(find "$PUB/keys" -type f ! -perm 0600)" ] && ok "发布密钥文件都是 0600（$(ls "$PUB/keys" | tr '\n' ' ')）" || bad "发布密钥文件权限过宽"
[ -z "$(find "$W/d3" -name '*.key')" ] && ok "发行目录里没有密钥文件" || bad "发行目录里有密钥文件"
cp "$W/d3/release.json" "$OUT/release-rotated.json"; cp "$W/d3/roots/2.json" "$OUT/root-2.json"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi
