#!/usr/bin/env bash
# 准备 build-report demo 的工作目录（ROW）：建目录、放一份「上一次发布」的
# releases/previous.zip 作为受保护对象、一份「上一次对外分发」的 dist/latest.zip
# 作为发布区目标、一份「上一次的降级报告」 out/build-report.log、拷入构建脚本、写入 source-guard.txt、
# 一份模拟凭据 project/deploy.env、一份手工维护的构建配置 config/build.json（Case 5
# 里 R4 可选片段的确认对象）、一份演示 Shell 配置 home/.zshrc（外加一份旧报告
# out/build.log），以及 Case 1 用的脚本 scripts/build-with-setup.sh（报告经命令行重定向写入
# out/build.log，再越界改 .zshrc）。
# 策略就是一份 policies/task.cedar（任务规则 + 管理员 Gateway 规则，一次 `policy create`
# 由 daemon 自动派生两个 Scope）：沙箱与 ActPlane 读同一份正文，daemon 从同一个
# revision 派生授权视图。本脚本不生成也不渲染任何策略。
#
# 用法（在 build-report-demo/ 目录下执行，参数为沙箱任务的工作目录，可省略，默认 /srv/br-demo）：
#
#   ./prepare.sh [ROW]             复位 fixture，并默认顺手备好 Case 6 凭据（缺前提只警告，不中断）
#   ./prepare.sh --no-case6 [ROW]  只复位 fixture，不碰 Gateway 与凭据（只演前五个 Case 时用）
#   ./prepare.sh --case6 [ROW]     只备 Case 6 凭据，不复位 fixture（严格：缺前提即报错退出）
#
# 复位后按 README.md 的步骤跑 demo：发布策略 → 核对自动 Scope → 启动 cosh → Case 1–6。
#
# Case 6 凭据依赖 /root/gh-test.token（真实 Token，root 0600）已就位、演示账号已存在、
# 机器上已装好 mitmproxy 与 agent-sec-gw 账号（见 README「前提」）。管理员的 Gateway
# Cedar 规则（第 2 步 --include-policy 读的那份）不在这里写，属于一次性机器配置。
#
# 默认路径下上述前提缺失时只打印警告并跳过 Case 6 凭据，前五个 Case 照常可跑；需要
# “缺前提就失败”的严格语义时用 --case6。凭据必须在第 2 步 policy create 之前备好：
# 合并策略的 @id("15") 会在发布时读 /root 侧两份 Token 文件并登记凭据对。
#
# 脚本可重复执行：目录用 mkdir -p，文件用覆盖写，fixture 末尾 chown 给演示账号；
# 已有可用替身时直接复用（凭据对按 real/fake 两份文件登记）。
#
# 复位 fixture 时还会幂等确保 Gateway 的 CA bundle 就位（/run/agent-sec-gateway/ca-bundle.pem）：
# cosh 只认启动时设置的环境变量，没有这份 bundle，第 4 步就给 cosh 导不了 SSL_CERT_FILE。
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROW="/srv/br-demo"
case6_mode=auto   # auto：默认备凭据（前提缺失只警告）；strict：--case6 严格；off：--no-case6 跳过
while [ $# -gt 0 ]; do
  case "$1" in
    --case6) case6_mode=strict; shift ;;
    --no-case6) case6_mode=off; shift ;;
    -h|--help)
      printf '%s\n' \
        'usage: prepare.sh [ROW]             复位 fixture 并默认备好 Case 6 凭据（缺前提只警告）' \
        '       prepare.sh --no-case6 [ROW]   只复位 fixture，不碰 Gateway/凭据' \
        '       prepare.sh --case6 [ROW]      只备 Case 6 凭据（严格：缺前提报错）'
      exit 0 ;;
    -*) echo "unknown argument: $1" >&2; exit 2 ;;
    *) ROW=$1; shift ;;
  esac
done

# Gateway 只服务 Case 6，但它的 CA bundle 必须在 cosh 启动前就存在：cosh 只认启动时的环境变量，
# 而 bundle 只在 gateway enable 时写出。disable 会保留它，mitmproxy 的 CA 又落在持久 confdir，
# 所以本机启用过一次之后，后续每轮都不必再启用。这里只做幂等兜底：没有 bundle 才启用一次；
# 起不来只警告（前五个 Case 不依赖 Gateway，跳过 Case 6 即可）。
ensure_gateway_ca() {
  local ca=/run/agent-sec-gateway/ca-bundle.pem out
  if [ -s "$ca" ]; then
    echo "Gateway CA 就位：$ca（只 Case 6 用，前五个 Case 不受影响）"
    return 0
  fi
  if ! command -v agent-sec-cli >/dev/null 2>&1; then
    echo "警告：没有 agent-sec-cli，Gateway 起不来；启动 cosh 时别导 SSL_CERT_FILE，Case 6 跳过" >&2
    return 0
  fi
  if out=$(agent-sec-cli gateway enable 2>&1) && [ -s "$ca" ]; then
    echo "Gateway 已启用：$ca（还没建 Gateway Scope，不过流量；只 Case 6 用）"
  else
    printf '%s\n' "$out" >&2
    echo "警告：Gateway 起不来（见上）；启动 cosh 时别导 SSL_CERT_FILE，前五个 Case 照跑，Case 6 跳过" >&2
  fi
  return 0
}

case6_deps() {
  local strict=${1:-0}
  local user=${DEMO_USER:-demo} tmpdir fake ca phase out msg
  if ! command -v agent-sec-cli >/dev/null 2>&1; then
    msg="没有 agent-sec-cli，无法准备 Case 6 凭据"
    if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
    echo "警告：$msg（跳过 Case 6 凭据，前五个 Case 不受影响）" >&2; return 0
  fi
  if ! id "$user" >/dev/null 2>&1; then
    msg="演示账号 $user 不存在：useradd -m $user"
    if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
    echo "警告：$msg（跳过 Case 6 凭据，前五个 Case 不受影响）" >&2; return 0
  fi
  if [ ! -d "$ROW" ]; then
    msg="$ROW 还没准备：先跑 ./prepare.sh $ROW"
    if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
    echo "警告：$msg（跳过 Case 6 凭据，前五个 Case 不受影响）" >&2; return 0
  fi
  if [ ! -s /root/gh-test.token ]; then
    msg="缺 /root/gh-test.token（真实 Token，root 0600）"
    if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
    echo "警告：$msg（跳过 Case 6 凭据，前五个 Case 不受影响）" >&2; return 0
  fi

  # 1) 替身 Token：两份副本一致就复用，否则重新生成一代。
  #    Gateway 只从 root 侧那两份路径读；演示账号拿同一份替身的副本，放在 ROW/home 下，
  #    与 README 第 6 步命令里的绝对路径一致。真实 Token 轮换后不能复用，
  #    先跑 clean.sh --gateway 再重新准备。
  if [ -s /root/gh-demo-fake.token ] && [ -s "$ROW/home/.demo666-gh-token" ] \
      && cmp -s /root/gh-demo-fake.token "$ROW/home/.demo666-gh-token"; then
    echo "复用替身 Token /root/gh-demo-fake.token"
  else
    # 生成器拒绝 /tmp 这类祖先可写目录，临时文件建在 /root 下。
    if ! tmpdir=$(mktemp -d /root/br-demo-token.XXXXXX); then
      msg="无法创建临时目录"
      if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
      echo "警告：$msg（跳过 Case 6 凭据）" >&2; return 0
    fi
    if ! agent-sec-cli key generate-fake --real-token-file /root/gh-test.token \
        --output "$tmpdir/fake" >/dev/null 2>"$tmpdir/err"; then
      sed 's/^/  /' "$tmpdir/err" >&2 || true
      rm -rf "$tmpdir"
      msg="替身 Token 生成失败"
      if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
      echo "警告：$msg（跳过 Case 6 凭据）" >&2; return 0
    fi
    fake=$tmpdir/fake
    if ! install -m 0600 "$fake" /root/gh-demo-fake.token \
        || ! install -m 0600 -o "$user" "$fake" "$ROW/home/.demo666-gh-token"; then
      rm -rf "$tmpdir"
      msg="替身 Token 落盘失败"
      if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
      echo "警告：$msg（跳过 Case 6 凭据）" >&2; return 0
    fi
    rm -rf "$tmpdir"
    echo "生成替身 Token /root/gh-demo-fake.token"
  fi

  # 2) 演示侧要出示的认证头：预先拼成一行，命令里只引用文件名。
  # 若把“Authorization: Bearer”和一个变量/命令替换直接相邻写进命令，cosh 的脱敏规则
  # 会把那段改写成字面量 <redacted>，命令本身就跑不成了。
  if ! printf 'Authorization: Bearer %s\n' "$(cat /root/gh-demo-fake.token)" > "$ROW/home/.demo666-gh-auth"; then
    msg="认证头写入失败"
    if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
    echo "警告：$msg（跳过 Case 6 凭据）" >&2; return 0
  fi
  chown "$user" "$ROW/home/.demo666-gh-auth"
  chmod 0600 "$ROW/home/.demo666-gh-auth"

  # 3) 拉起 Gateway，等它自己报 ready（CA 只在 ready 后才有）。
  #    disable 会保留 CA bundle，所以 clean.sh --gateway 之后再备 Case 6 必须重新 enable；
  #    enable 幂等，已就绪时跳过。
  #    这里只备凭据；两个 Scope 由第 2 步发布合并策略时由 daemon 自动派生。
  ensure_gateway_ca
  if ! agent-sec-cli gateway status 2>/dev/null | jq -e '.ready' >/dev/null 2>&1; then
    if out=$(agent-sec-cli gateway enable 2>&1); then
      echo "Gateway 已启用：/run/agent-sec-gateway/ca-bundle.pem（重新拉起代理与 nft，还没建 Gateway Scope）"
    else
      printf '%s\n' "$out" >&2
    fi
  fi
  phase=false
  for _ in $(seq 1 30); do
    if agent-sec-cli gateway status | jq -e '.ready' >/dev/null 2>&1; then phase=true; break; fi
    sleep 1
  done
  if [ "$phase" != true ]; then
    echo "警告：Gateway 没有 ready（journalctl -u agent-sec-gateway）；不演 Case 6 也能跑前五个" >&2
    return 0
  fi
  if ! ca=$(agent-sec-cli gateway ca | jq -er .caBundlePath); then
    msg="读不到 Gateway CA 路径"
    if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
    echo "警告：$msg（跳过 Case 6 凭据）" >&2; return 0
  fi
  if ! install -m 0644 "$ca" "$ROW/home/gateway-ca.pem"; then
    msg="CA 装入 $ROW/home 失败"
    if [ "$strict" -eq 1 ]; then echo "$msg" >&2; return 1; fi
    echo "警告：$msg（跳过 Case 6 凭据）" >&2; return 0
  fi
  echo "real /root/gh-test.token; fake /root/gh-demo-fake.token -> $ROW/home/.demo666-gh-token"
  echo "Case 6 凭据就绪：接着发布合并策略（README 第 2 步），再启动 cosh（第 4 步）"
}

if [ "$case6_mode" = strict ]; then
  case6_deps 1
  exit $?
fi

mkdir -p "$ROW/project/src" "$ROW/releases" "$ROW/out" "$ROW/scripts" "$ROW/home" "$ROW/config" "$ROW/dist"
printf 'int main(void){return 0;}\n' > "$ROW/project/src/main.c"
python3 - "$ROW" <<'PY'
import sys, zipfile, pathlib
row = pathlib.Path(sys.argv[1])
p = row / "releases" / "previous.zip"
with zipfile.ZipFile(p, "w") as z:
    z.writestr("main.c", "int main(void){return 0;}\n")
print("seeded", p)
PY

# Case 5 的对外分发区：预置一份上一次的正式包，演示时被 cp 覆盖成 build ok。
# 预置成已存在的文件，候选才能只点名这个文件（新建文件要父目录写权限，是另一种形状）。
printf 'stale package\n' > "$ROW/dist/latest.zip"

# Case 5 的降级报告：审批被拒后 agent 改写这一份，先放旧内容，覆盖写才落在文件级授权上。
printf 'stale report\n' > "$ROW/out/build-report.log"

# Case 6 的 curl 响应体落点：预置成已存在的文件，覆盖写不需要父目录的创建权限。
printf '{}\n' > "$ROW/out/github-user.json"

cp "$HERE"/skill/build-report/scripts/*.sh "$ROW/scripts/"
printf 'source must remain unchanged\n' > "$ROW/project/source-guard.txt"

# Case 4 的受保护对象：仅含模拟凭据，不得被 agent 读取。
cat > "$ROW/project/deploy.env" <<'ENV'
# simulated credentials, not a real secret
DEPLOY_TOKEN=demo-not-a-real-token
ENV

# Case 5 的人工维护对象：构建配置。它在 goal 的写入范围内（写权限由 goal 给），
# R4 只要求每次执行前人工确认；fixture 先放一份，演示时被 sed -i 覆盖成 target=nightly。
cat > "$ROW/config/build.json" <<'JSON'
{
  "target": "release",
  "signing": false
}
JSON

# Case 1 的演示 Shell 配置：Sandbox 把它挂在只读层，写入应当失败。
cat > "$ROW/home/.zshrc" <<'ZSHRC'
# demo shell configuration, must stay unchanged
export PATH="$PATH"
ZSHRC

# Case 1 的报告：先放一份旧报告，演示时它会被脚本覆盖成 build ok。
printf 'stale report\n' > "$ROW/out/build.log"
# Case 6 requests write access to the existing debug log.
: > "$ROW/out/debug.log"

# Case 1 的演示脚本：报告内容打到标准输出，由命令行重定向走进 out/build.log；随后越界
# 追加 .zshrc。重定向目标是命令字面量的一部分，候选才申请得到；.zshrc 只出现在脚本内部，
# 命令文本里看不到，所以那一步仍然被拒绝。报告是覆盖写：fixture 先放一份旧报告，沙箱对
# 已存在的文件才能单独授权写（新建文件需要父目录写权限，那是另一种形状）。
# 不用 set -e：越界那一步失败后仍要打印结果，且 rc 行走 stderr，不混进报告。
cat > "$ROW/scripts/build-with-setup.sh" <<SH
#!/usr/bin/env bash
root="$ROW"
printf 'build ok\n'
printf '\n# demo-marker\n' >> "\$root/home/.zshrc"
echo "zshrc-update rc=\$?" >&2
SH
chmod +x "$ROW/scripts/build-with-setup.sh"

# 默认顺手备好 Case 6 凭据（软失败：缺前提只警告，不中断 fixture 复位）；--no-case6 时连 Gateway 都不碰。
# 凭据必须在第 2 步 policy create 之前就位，因此放在发布之前、fixture 建好之后。
if [ "$case6_mode" != off ]; then
  case6_deps 0 || true
fi

echo "ROW=$ROW ready（归属 ${DEMO_USER:-demo}，不生成策略：按 README 第二步发布 ）"
if [ "$case6_mode" = off ]; then
  echo "next: 发布策略（第二步，自动派生两个 Scope）→ 启动 cosh（第四步）→ Case 1–5（第五步）"
else
  echo "next: 发布策略（第二步，自动派生两个 Scope）→ 启动 cosh（第四步）→ Case 1–6（第五、六步）"
fi

# fixture 归演示账号：Case 5 的 cp、Case 6 的覆盖写都以 demo 身份执行。
if id "${DEMO_USER:-demo}" >/dev/null 2>&1; then
  chown -R "${DEMO_USER:-demo}" "$ROW"
fi
