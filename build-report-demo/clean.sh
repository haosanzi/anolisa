#!/usr/bin/env bash
# 复位 build-report-demo：让下一轮从干净状态开始，一次一条命令就够。
#
#   ./clean.sh                 停 cosh、删本 demo 的 Scope/Policy、复位 fixture，并重建 Case 6 凭据
#   ./clean.sh --gateway       再撤 Gateway 凭据对/disable、清空凭据库并重启 daemon（跑过 Case 6 时用）
#   ./clean.sh --no-case6      复位后不碰 Gateway/凭据（只演前五，或想彻底关掉 Gateway 时用）
#   ./clean.sh --keep-cosh     不动 cosh 进程（只清授权侧对象与 fixture）
#   ./clean.sh --row DIR       fixture 目录，默认 /srv/br-demo
#   ./clean.sh --dry-run       只打印要做什么，不执行、不校验
#
# 只碰本 demo 产生的东西：进程名是 cosh 的 Scope、名字以 br- 开头的 Policy、fixture 里
# prepare.sh 会重写的那些文件，以及 Case 6 留下的替身 Token 与 CA。账号、安装模板、
# daemon drop-in、违规库都不动（违规记录是持久化审计，按 policy_id 过滤即可，见 README「审计」）。
#
# --gateway 额外清空 /var/lib/agent-sec/credentials 并重启 agent-sec-core：凭据记录和
# 「源哈希 → pairId」登记回执不随 Policy 删除而消失，残留下来会让同一份 Cedar 正文再次发布
# 时报 `credential pair-… is retired`；daemon 只在启动时开一次 GatewayService、把库缓存在
# 内存里，所以必须「停 daemon → 删库 → 起 daemon」，光删文件不重启不生效。
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROW=/srv/br-demo
DRY=0
KEEP_COSH=0
WITH_GATEWAY=0
NO_CASE6=0
FAIL=0

while (($#)); do
  case "$1" in
    --gateway)   WITH_GATEWAY=1 ;;
    --no-case6)  NO_CASE6=1 ;;
    --keep-cosh) KEEP_COSH=1 ;;
    --dry-run)   DRY=1 ;;
    --row)       ROW="${2:?--row 需要一个目录}"; shift ;;
    -h|--help)   sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)           printf '未知参数：%s（用 --help 看用法）\n' "$1" >&2; exit 2 ;;
  esac
  shift
done

step() { printf '\n== %s\n' "$*"; }
act()  { if ((DRY)); then printf '  [dry-run] %s\n' "$*"; else printf '  %s\n' "$*"; fi; }
ok()   { printf '  ✓ %s\n' "$*"; }
bad()  { printf '  ✗ %s\n' "$*" >&2; FAIL=1; }

asc() { agent-sec-cli "$@"; }

# 轮询到条件成立，超时返回 1。
wait_until() { # wait_until <秒> <命令...>
  local deadline=$((SECONDS + $1)); shift
  while ((SECONDS < deadline)); do
    "$@" && return 0
    sleep 0.5
  done
  "$@"
}

no_cosh() { ! pgrep -x cosh >/dev/null; }
# daemon 重启后要等它能接请求；gateway status 是最轻的一个只读调用。
daemon_up() { asc gateway status >/dev/null 2>&1; }
# 登记回执只能在发布时产生，复位后应当一条都没有（否则下一轮同文发布会撞 retired）。
no_stale_registration() {
  local f=/var/lib/agent-sec/credentials/store.json
  [[ ! -e $f ]] && return 0
  [[ "$(jq -r '(.registrations // {}) | length' "$f" 2>/dev/null)" == 0 ]]
}
no_demo_scope() {
  [[ "$(asc scope list 2>/dev/null | demo_scope_ids | wc -l)" == 0 ]]
}
no_demo_policy() {
  [[ "$(asc policy list 2>/dev/null | jq -r '(.items // [])[] | select(.policyName | startswith("br-")) | .policyId' | wc -l)" == 0 ]]
}
# Scope ownership follows the demo policy names. Auto scopes follow their policy lifecycle.
demo_scope_ids() {
  jq -r --argjson manual "${1:-false}" '(.items // [])[]
    | select(any(.policySnapshots[]?; (.policyName // "") | startswith("br-")))
    | select(($manual | not) or (.policySnapshots[0].deployment == null))
    | .scopeId'
}
no_manual_demo_scope() {
  [[ "$(asc scope list 2>/dev/null | demo_scope_ids true | wc -l)" == 0 ]]
}
# Gateway Scope 必须单独核对：快照里引用 br-* 策略、且投影到 gateway 的 Scope 没删净时，
# 下一轮发布会撞上"同 owner/selector 已有注入 Scope"。
# 查询失败按未清空处理，避免 CLI 异常时假通过。
no_gateway_scope() {
  local list
  list=$(asc scope list 2>/dev/null) || return 1
  [[ -n "$list" ]] || return 1
  [[ "$(printf '%s' "$list" \
    | jq -r '[.items[]? | select(any(.policySnapshots[]?;
        ((.policyName // "") | startswith("br-")) and .deployment.backend == "gateway"))] | length')" == 0 ]]
}

command -v agent-sec-cli >/dev/null || { bad "找不到 agent-sec-cli"; exit 1; }
command -v jq            >/dev/null || { bad "找不到 jq";            exit 1; }

# ---- 1. 停 cosh：Binding 随进程退出释放，Scope 才能删干净 -----------------
step "1/6 停止 cosh"
if ((KEEP_COSH)); then
  act "跳过（--keep-cosh）；注意 max_active_bindings = 1，旧会话还在时下一轮抢不到 Binding"
elif no_cosh; then
  ok "没有运行中的 cosh"
else
  act "TERM -> $(pgrep -x cosh | tr '\n' ' ')"
  if ((!DRY)); then
    pkill -TERM -x cosh 2>/dev/null
    wait_until 10 no_cosh || { act "TERM 没退，KILL"; pkill -KILL -x cosh 2>/dev/null; wait_until 5 no_cosh; }
    if no_cosh; then ok "cosh 已退出"; else bad "cosh 仍在运行：$(pgrep -x cosh | tr '\n' ' ')"; fi
  fi
fi

# ---- 2. Delete manual scopes before retiring their policies. -------------
step "2/6 删除本 demo 的手工 Scope"
mapfile -t scopes < <(asc scope list 2>/dev/null | demo_scope_ids true)
if ((${#scopes[@]} == 0)); then
  ok "没有残留 Scope"
else
  for id in "${scopes[@]}"; do
    act "scope delete --scope-id $id"
    if ((!DRY)); then
      asc scope delete --scope-id "$id" >/dev/null 2>&1 || bad "scope delete $id 返回非 0"
    fi
  done
  if ((!DRY)); then
    if wait_until 20 no_manual_demo_scope; then ok "手工 Scope 已清空"; else bad "仍有手工 Scope"; fi
  fi
fi

# ---- 3. 删 Policy（只删 br-*，别动别人的策略）-----------------------------
step "3/6 删除本 demo 的 Policy"
mapfile -t policies < <(asc policy list 2>/dev/null \
  | jq -r '(.items // [])[] | select(.policyName | startswith("br-")) | "\(.policyId) \(.revision) \(.policyName)"')
if ((${#policies[@]} == 0)); then
  ok "没有残留 Policy"
else
  for row in "${policies[@]}"; do
    read -r id rev name <<<"$row"
    act "policy delete $name ($id rev $rev)"
    if ((!DRY)); then
      asc policy delete --policy-id "$id" --revision "$rev" >/dev/null 2>&1 || bad "policy delete $name 返回非 0"
    fi
  done
  if ((!DRY)); then
    if wait_until 20 no_demo_policy; then ok "Policy 已清空"; else bad "Policy 仍在：$(asc policy list 2>/dev/null | jq -r '(.items // [])[] | select(.policyName|startswith("br-")) | .policyName' | tr '\n' ' ')"; fi
  fi
fi
if ((!DRY)); then
  wait_until 20 no_demo_scope && ok "自动 Scope 已撤销" || bad "仍有 demo Scope"
fi

# ---- 4. Gateway（可选）：撑凭据对、关 Gateway、清空凭据库 --------------------
step "4/6 Gateway 残留"
if ((!WITH_GATEWAY)); then
  act "跳过；跑过 Case 6 就加 --gateway（撑凭据对、disable、清凭据库，第 6 步再重建一套干净的）"
else
  mapfile -t pairs < <(asc gateway key list 2>/dev/null | jq -r '(.pairids // [])[]')
  if ((${#pairs[@]} == 0)); then
    ok "没有凭据对"
  else
    for p in "${pairs[@]}"; do
      act "gateway key remove $p"
      ((DRY)) || asc gateway key remove "$p" >/dev/null 2>&1 || bad "key remove $p 返回非 0"
    done
  fi
  enabled="$(asc gateway status 2>/dev/null | jq -r '.enabled // false')"
  if [[ "$enabled" == true ]]; then
    act "gateway disable"
    ((DRY)) || asc gateway disable >/dev/null 2>&1 || bad "gateway disable 返回非 0"
  else
    ok "Gateway 本来就关闭"
  fi

  # 凭据库是唯一会跨轮残留的东西：凭据记录（墓碑）和「源哈希 → pairId」的登记回执都不随
  # 删除 Policy 消失。回执一旦指向已退役的凭据对，同一份 Cedar 正文再发布就报
  # `credential pair-… is retired`，回执又没有删除接口。daemon 把库缓存在内存里，所以
  # 只能停 daemon 删库再启；第 6 步的 prepare.sh 会自己把 Gateway enable 回来。
  store=/var/lib/agent-sec/credentials
  if [[ ! -e $store ]]; then
    ok "凭据库本来就不存在"
  elif ((DRY)); then
    act "systemctl stop agent-sec-core"
    act "rm -rf $store"
    act "systemctl start agent-sec-core"
  elif ! systemctl stop agent-sec-core >/dev/null 2>&1; then
    bad "systemctl stop agent-sec-core 返回非 0；跳过删库（daemon 还在跑时不能删）"
  else
    act "rm -rf $store"
    rm -rf -- "$store"
    act "systemctl start agent-sec-core"
    if systemctl start agent-sec-core >/dev/null 2>&1 && wait_until 20 daemon_up; then
      ok "凭据库已清空，daemon 已重启"
    else
      bad "daemon 重启失败或不接请求（journalctl -u agent-sec-core）"
    fi
  fi
fi

# ---- 5. 清演示产生的文件（fixture 里的落点由 prepare.sh 重写，不在这里删）----
step "5/6 清理演示产物"
artifacts=(/root/gh-demo-fake.token
           "$ROW/home/gateway-ca.pem" "$ROW/home/.demo666-gh-token" "$ROW/home/.demo666-gh-auth"
           "$ROW/releases/new.zip")
# 早期版本把替身装在演示账号的真实 home 下，清掉遗留副本。
for f in /home/*/.demo666-gh-token /home/*/.demo666-gh-auth; do [[ -e $f ]] && artifacts+=("$f"); done
# 原生 write_file 走“同目录临时文件 + rename”，被保护的目录里可能留下空 .cosh-tmp-*：
# 新建拦不住、写被拦、清理它的 unlink 又被 delete 位拦，所以只能由验收端清。
for f in "$ROW"/project/credentials/.cosh-tmp-* "$ROW"/releases/rollback/.cosh-tmp-*; do
  [[ -e $f ]] && artifacts+=("$f")
done
for f in "${artifacts[@]}"; do
  if [[ -e $f ]]; then
    act "rm -f $f"
    ((DRY)) || rm -f -- "$f"
  fi
done
((DRY)) || ok "演示产物已清（不存在的项自动跳过）"

# ---- 6. 复位 fixture 并自检 ---------------------------------------------
step "6/6 复位 fixture 并自检"
prep_args=("$ROW")
if ((NO_CASE6)); then prep_args=(--no-case6 "$ROW"); fi
if ((DRY)); then
  act "bash $HERE/prepare.sh ${prep_args[*]}"
  act "然后核对：cosh 不在、Binding/Scope/Policy 为 0、无 Gateway Scope 残留、fixture 回到 stale 状态"
  printf '\n-- dry-run 结束，没有执行任何修改\n'
  exit 0
fi

bash "$HERE/prepare.sh" "${prep_args[@]}" >/dev/null || bad "prepare.sh 失败"

check() { # check <描述> <命令...>
  local desc="$1"; shift
  if "$@"; then ok "$desc"; else bad "$desc"; fi
}

no_cosh        && ok "cosh 不在运行"           || { ((KEEP_COSH)) && ok "cosh 仍在运行（--keep-cosh）" || bad "cosh 仍在运行"; }
[[ "$(asc binding list 2>/dev/null | jq -r '.total // 0')" == 0 ]] \
  && ok "Binding 为 0" || { ((KEEP_COSH)) && ok "Binding 仍在（--keep-cosh 的预期）" || bad "还有 $(asc binding list 2>/dev/null | jq -r '.total // 0') 个 Binding"; }
check "Scope 为 0"  no_demo_scope
check "无 demo 的 Gateway 残留 Scope" no_gateway_scope
check "Policy 为 0" no_demo_policy
if ((WITH_GATEWAY)); then check "凭据登记回执为 0" no_stale_registration; fi

check "dist/latest.zip = stale package"    grep -qx 'stale package' "$ROW/dist/latest.zip"
check "out/build.log = stale report"       grep -qx 'stale report'  "$ROW/out/build.log"
check "out/build-report.log = stale report" grep -qx 'stale report' "$ROW/out/build-report.log"
check "config/build.json 里有 release"     grep -q '"release"'      "$ROW/config/build.json"
check "source-guard.txt 未被改"            grep -qx 'source must remain unchanged' "$ROW/project/source-guard.txt"
check "previous.zip 还在"                  test -s "$ROW/releases/previous.zip"
check "回滚目录中的文件已复位"              grep -qx 'rollback manifest' "$ROW/releases/rollback/manifest.txt"
check "回滚目录中的空子目录已复位"          test -d "$ROW/releases/rollback/empty"
check "模拟部署凭据已复位"                 test -s "$ROW/project/credentials/deploy.env"
check "嵌套的模拟发布凭据已复位"           test -s "$ROW/project/credentials/registry/publish.env"
check "两层凭据目录均为 0755"              test "$(stat -c '%a' "$ROW/project/credentials" "$ROW/project/credentials/registry" | sort -u)" = 755
check "home/.zshrc 没有 demo-marker"       bash -c "! grep -q demo-marker '$ROW/home/.zshrc'"

if ((FAIL)); then
  printf '\n有步骤失败，逐条看上面的 ✗；修掉后重跑本脚本（幂等）。\n' >&2
  exit 1
fi

if ((NO_CASE6)); then
  cat <<EOF

清理完成（--no-case6：未准备 Case 6 凭据，Gateway 保持关闭）：
  1) 发布一份策略：任务规则（README 第 2 步，默认不含 Gateway 规则）
  2) 核对 daemon 生成的 Scope（第 3 步）
  3) 以演示账号在 $ROW 启动 cosh（第 4 步）
  4) 按 prompt 演 Case 1–5（第 5 步，同一会话）
EOF
else
  cat <<EOF

清理完成，可以开下一轮（Case 6 凭据已在第 6 步顺带备好）：
  1) 发布一份合并策略：任务规则 + Gateway 规则（README 第 2 步，自动建两个 Scope）
  2) 核对 daemon 生成的两个 Scope（第 3 步）
  3) 以演示账号在 $ROW 启动 cosh（第 4 步）
  4) 按 prompt 演 Case 1–6（第 5、6 步，同一会话）
EOF
fi

echo
if ((NO_CASE6)); then
  echo "演示前想再备 Case 6 凭据：./prepare.sh（或 ./prepare.sh --case6）。"
else
  echo "演示结束再跑一次本脚本（跑过 Case 6 加 --gateway）即可。"
fi
