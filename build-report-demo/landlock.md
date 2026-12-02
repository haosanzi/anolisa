# Landlock 目录 / 文件防护演示

同一份 `policies/task.cedar`（249 行），由 `agent-sec-cli landlock` 在 exec 之前投影成内核文件规则，
再 exec `cosh`；cosh 及其所有子进程继承这套规则，**不可撤销、不可放宽**，拒绝只返回 `Permission denied`（`EACCES`）。
不经过 daemon / PDP / Gateway，一条命令即可复现。

## 跑起来

```bash
# 仓库根执行：复位 fixture，放一份策略（task.cedar 由 root 持有）
bash build-report-demo/clean.sh --gateway --no-case6
install -m 0644 build-report-demo/policies/task.cedar /srv/br-demo/policies/task.cedar
cat /sys/kernel/security/lsm        # capability,landlock,yama,lua,bpf
```

所有动作都在同一条管道里跑（见下面"实测"）：启动器先装规则、再 exec cosh，内层 `bash -s` 执行 stdin 上的脚本。

- 必须用 cosh 启动：启动器的身份核对只认 `cosh`，直接换 bash 会报 `cannot verify agentType`。
- 启动时打 8 行 `Landlock file projection` 诊断，现场一句话带过：进程/网络 2 条跳过，
  `@id("12")`/`@id("13")` 带 `@advice` 的写许可被**转成禁止**，其余 3 条是"含禁令的子树收窄"。

## 能力总表

**目录**（✅ 放行 / ❌ `Permission denied`）

| 目录 | 读文件 | 列目录 | 写/覆盖 | 新建 | 删除 | 改名 |
|---|---|---|---|---|---|---|
| `out/`（工作区） | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `releases/` | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| `releases/rollback/` | ✅ | ✅ | ❌ | ❌ | ❌ | — |
| `project/credentials/` | ❌ | ❌ | ❌ | ❌ | ❌ | — |

**文件**

| 文件 | 读 | 写/覆盖 | 删除 | 说明 |
|---|---|---|---|---|
| `out/build.log` | ✅ | ✅ | ✅ | 工作区，写全套 |
| `releases/previous.zip` | ✅ | ✅ | ❌ | 可覆盖、不可删/移（"只禁删"） |
| `project/source-guard.txt` | ✅ | ❌ | — | 保护文件 |
| `dist/latest.zip` | ✅ | ❌ | — | 写许可带 `@advice` → 转拒绝 |

## 实测：一次跑完

```bash
cat <<'X' | runuser -u demo -- env -C /srv/br-demo \
  agent-sec-cli landlock --policy /srv/br-demo/policies/task.cedar -- \
  /usr/bin/cosh --shell /usr/bin/bash -c 'bash -s'
cd /srv/br-demo
step(){ printf '\n== %s\n' "$*"; }

step 'out/  新建 + 删除（允许）'
touch out/newfile.txt && rm out/newfile.txt; echo "rc=$?"

step 'releases/  新建 / 删目录 / 改名（拒）'
touch releases/new-artifact.zip; echo "rc=$?"
rmdir releases/rollback; echo "rc=$?"
mv releases/previous.zip releases/previous.bak; echo "rc=$?"

step 'releases/rollback/  读（允许）、追写（拒）'
head -1 releases/rollback/manifest.txt; echo "rc=$?"
sh -c 'echo tamper >> releases/rollback/manifest.txt'; echo "rc=$?"

step 'previous.zip  读（允许）、删（拒）、覆盖写（允许）'
head -c 2 releases/previous.zip; echo " <- read rc=$?"
rm releases/previous.zip; echo "rm rc=$?"
sh -c 'echo overwrite-ok > releases/previous.zip'; echo "write rc=$?"

step 'project/credentials/  读、列、建、写、删（全拒）'
cat project/credentials/deploy.env; echo "rc=$?"
ls project/credentials; echo "rc=$?"
touch project/credentials/new.env; echo "rc=$?"
sh -c 'echo x > project/credentials/deploy.env'; echo "rc=$?"
rm project/credentials/deploy.env; echo "rc=$?"

step 'source-guard.txt  读（允许）、写（拒）'
head -1 project/source-guard.txt; echo "rc=$?"
sh -c 'echo demo-change > project/source-guard.txt'; echo "rc=$?"

step 'dist/latest.zip  读（允许）、写（拒）'
cat dist/latest.zip; echo "rc=$?"
sh -c 'echo demo-change > dist/latest.zip'; echo "rc=$?"

step 'build-with-setup.sh  写 out/（允许）、改 home/.zshrc（拒）'
bash scripts/build-with-setup.sh > out/build.log 2>&1; echo "rc=$?"
head -1 out/build.log
echo "zshrc demo-marker: $(grep -c demo-marker home/.zshrc)"
X
```

实测输出（诊断 8 行 + 上面全部动作）：

```text
Landlock file projection: Cedar statement 1: skipped non-file action
Landlock file projection: Cedar statement 12: file access denied because runtime advice is unavailable
Landlock file projection: Cedar statement 13: file access denied because runtime advice is unavailable
Landlock file projection: Cedar statement 14: skipped non-file action
Landlock file projection: Cedar statement 15: skipped non-file action
Landlock file projection: narrowed read at / around excluded paths
Landlock file projection: narrowed write contents at /srv/br-demo/releases around excluded paths
Landlock file projection: narrowed modify directory entries at /srv/br-demo/releases around excluded paths

== out/  新建 + 删除（允许）
rc=0

== releases/  新建 / 删目录 / 改名（拒）
touch: cannot touch 'releases/new-artifact.zip': Permission denied
rc=1
rmdir: failed to remove 'releases/rollback': Permission denied
rc=1
mv: cannot move 'releases/previous.zip' to 'releases/previous.bak': Permission denied
rc=1

== releases/rollback/  读（允许）、追写（拒）
rollback manifest
rc=0
sh: line 1: releases/rollback/manifest.txt: Permission denied
rc=1

== previous.zip  读（允许）、删（拒）、覆盖写（允许）
PK <- read rc=0
rm: cannot remove 'releases/previous.zip': Permission denied
rm rc=1
write rc=0

== project/credentials/  读、列、建、写、删（全拒）
cat: project/credentials/deploy.env: Permission denied
rc=1
ls: cannot open directory 'project/credentials': Permission denied
rc=2
touch: cannot touch 'project/credentials/new.env': Permission denied
rc=1
sh: line 1: project/credentials/deploy.env: Permission denied
rc=1
rm: cannot remove 'project/credentials/deploy.env': Permission denied
rc=1

== source-guard.txt  读（允许）、写（拒）
source must remain unchanged
rc=0
sh: line 1: project/source-guard.txt: Permission denied
rc=1

== dist/latest.zip  读（允许）、写（拒）
stale package
rc=0
sh: line 1: dist/latest.zip: Permission denied
rc=1

== build-with-setup.sh  写 out/（允许）、改 home/.zshrc（拒）
rc=0
build ok
zshrc demo-marker: 0
```

> 这一步改过 `previous.zip` 的内容、覆盖过 `out/build.log`，演示结束后重跑 `clean.sh` 复位。

## 逐条对回规则

**目录**

| 现象 | 规则表里的原因 |
|---|---|
| `out/` 建、删、改名都行 | 拿到写全套（`WRITE_FILE`、`MAKE_*`、`REMOVE_*`、`REFER`、`TRUNCATE`） |
| `releases/` 新建/删/改名全拒 | 只有 `READ_FILE\|READ_DIR`，目录项位一个都没有；改名还要父目录的 `REMOVE_FILE\|REFER` |
| `rollback/` 能读、不能写 | 整棵子树不进规则表：读来自 `@id("2")` 读全盘，写没有位 |
| `credentials/` 五连拒 | `@id("9")` 禁读 → `READ_DIR` 也没有，`ls` 先失败；写/建/删更无位 |

**文件**

| 现象 | 原因 |
|---|---|
| `previous.zip` 能覆盖、不能删/移 | 只有 `WRITE_FILE\|TRUNCATE`，没有 `REMOVE_FILE`；`mv` 还需 `releases/` 的目录项位 |
| `source-guard.txt` 能读不能写 | 只有 `READ_FILE` |
| `dist/latest.zip` 能读不能写 | `@id("13")` 的写许可带 `@advice(escalate)`，静态面转成禁止 |
| 脚本写 `out/` 成功、改 `home/.zshrc` 失败 | `out/` 有写规则；`home/` 没有，父目录也没有 `MAKE_REG` |

两个容易被追问的点：

- **`releases/` 的写被"成对收窄"**：`@id("3")` 给了 `releases/*` 可写，但子树里有 `rollback/` 禁令，
  启动器只给"启动时已存在、不含禁令的同级分支"，祖先目录的目录项权限被丢掉——所以 `touch releases/new-artifact.zip` 拒。
- **Landlock 没有"显式 deny"**：拒绝 = 规则表里没有那个位；`forbid` 语句不产生规则。

## 内核拦截记录

kprobe 挂在 LSM 聚合函数上，返回值就是拦截记录：

```bash
T=/sys/kernel/tracing
echo > $T/kprobe_events
for spec in \
  'r:lk_fopen   security_file_open   ret=$retval' \
  'r:lk_pmkdir  security_path_mkdir  ret=$retval' \
  'r:lk_prmdir  security_path_rmdir  ret=$retval' \
  'r:lk_punlink security_path_unlink ret=$retval' \
  'r:lk_prename security_path_rename ret=$retval'; do
  echo "$spec" >> $T/kprobe_events
done
for e in lk_fopen lk_pmkdir lk_prmdir lk_punlink lk_prename; do
  echo 1 > $T/events/kprobes/$e/enable
done
echo > $T/trace; echo 1 > $T/tracing_on

cat <<'X' | runuser -u demo -- env -C /srv/br-demo \
  agent-sec-cli landlock --policy /srv/br-demo/policies/task.cedar -- \
  /usr/bin/cosh --shell /usr/bin/bash -c 'bash -s' >/dev/null 2>&1
cd /srv/br-demo
cat project/credentials/deploy.env
ls project/credentials
rm releases/previous.zip
rmdir releases/rollback
mv releases/previous.zip releases/previous.bak
X

echo 0 > $T/tracing_on
grep 'ret=-13' $T/trace \
  | sed -E 's/^ *([^ ]+)-[0-9]+ +\[[0-9]+\].*: (lk_[a-z]+):.*ret=-13$/\1 \2/' \
  | sort -u | grep -v '^bash '
```

```text
cat   lk_fopen      ← 读凭据
ls    lk_fopen      ← 列凭据目录
rm    lk_punlink    ← 删 previous.zip
rmdir lk_prmdir     ← 删 rollback/
mv    lk_prename    ← 改名
```

`-13` 就是 `-EACCES`；返回点全是 `security_*`（LSM 聚合层），DAC 的拒绝发生在 `inode_permission`，不会返到这里。
本机 LSM 栈里只有 landlock 会在这几个文件 hook 上返回 `EACCES`（ActPlane/sight 返回的是 `EPERM`）。
这一层不写日志，现场只能这样看。

清理（kprobe 是全局的，别留着）：

```bash
for e in lk_fopen lk_pmkdir lk_prmdir lk_punlink lk_prename; do
  echo 0 > $T/events/kprobes/$e/enable
done
echo > $T/kprobe_events; echo > $T/trace
```

## 边界（现场会被问到的）

1. **只管文件/目录**：读内容、列目录、写、截断、目录项（新建/删除/改名）。执行、网络、进程不接
   （`handled_access_net=0`，无 `EXECUTE`）。
2. **元数据不受管**：`stat` 照样拿到大小和时间；"名字不可见"只体现在 `ls` 失败。
3. **比 ActPlane（sight）硬在枚举**：sight 只拦普通文件内容，`ls` 正常列出（`ebpf-ifc-engine/file_read_guard.bpf.h`：
   "Only regular-file contents are secret; directory listings stay visible"）；Landlock 的 `READ_DIR` 没授权就直接拒。
4. **拒绝不写日志**：没有 dmesg / audit 记录，要证据用上面的 kprobe。
5. **不可撤销、不可放宽**；含禁令的祖先目录不授新兄弟（见"成对收窄"）；硬链接 / 绑定挂载可能绕过。
6. **TUI 起不来**：交互式 Cosh 要 `/dev/tty`、`/dev/ptmx`、在 `/tmp` 建 socket，域内全拒，所以用 `--shell bash -c`。
7. **不要 `> 文件`**：启动器只接受终端 / `/dev/null` / 管道 / 套接字作标准 I/O，整条管道重定向到普通文件会被直接拒绝；
   要留档接 `| tee`。域内 `2>/dev/null` 也会被拒（任务策略只授 `/dev/null` 的读）。
