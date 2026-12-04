#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

usage() {
  cat <<'HELP'
sudo bash install.sh server|agent [选项]
sudo bash install.sh upgrade server|agent --version vX.Y.Z [选项]
  --repo OWNER/REPO        从 GitHub Release 下载，或使用 --bundle 本地压缩包
  --bundle FILE            读取发布包，同时要求 --checksums FILE
  --version TAG            安装时默认 latest
  --check                  检查平台、参数并显示计划，无系统写入
  --mode MODE              server: http / self-signed / files
  --listen IP:PORT         server: 默认为 0.0.0.0:2026
  --public-url URL         server: 面板实际访问的 HTTP/HTTPS origin
  --certificate FILE --key FILE --certificate-roots DIR[,DIR]
  --admin-user USER --admin-password-file FILE | --admin-password-stdin
  --manager-url URL --name NAME --interface IFACE --ca-file FILE
  --core-config FILE       agent: sbc-core 的 sing-box JSON 配置
  --ticket-file FILE | --ticket-stdin
  --sample-interval SECONDS --report-interval SECONDS
HELP
}
fail() { printf '%s\n' "$*" >&2; exit 1; }
need_arg() { [[ $# -ge 2 && -n "$2" ]] || fail "选项 $1 缺少值"; }
[[ $# -gt 0 ]] || { usage; exit 1; }
upgrade=0
if [[ $1 == upgrade ]]; then upgrade=1; shift; fi
role=${1:-}
case $role in
  server) binary=sbc-control; legacy_unit=sing-box-control-server.service ;;
  agent) binary=sbc-agent; legacy_unit=sing-box-control-agent.service ;;
  -h|--help|help) usage; exit 0 ;;
  *) usage; fail '请指定 server 或 agent' ;;
esac
shift
version=latest repo= bundle= checksums= check=0
mode=self-signed listen=0.0.0.0:2026 public= cert= key= roots= admin=admin password_file= password_stdin=0
manager= name= iface= ca= ticket_file= ticket_stdin=0 sample=10 report=30 core_config=
while (( $# )); do
  case $1 in
    --check) check=1; shift; continue ;;
    --admin-password-stdin) password_stdin=1; shift; continue ;;
    --ticket-stdin) ticket_stdin=1; shift; continue ;;
    --help) usage; exit 0 ;;
  esac
  need_arg "$@"
  case $1 in
    --repo) repo=$2 ;; --bundle) bundle=$2 ;; --checksums) checksums=$2 ;; --version) version=$2 ;;
    --mode) mode=$2 ;; --listen) listen=$2 ;; --public-url) public=$2 ;;
    --certificate) cert=$2 ;; --key) key=$2 ;; --certificate-roots) roots=$2 ;;
    --admin-user) admin=$2 ;; --admin-password-file) password_file=$2 ;;
    --manager-url) manager=$2 ;; --name) name=$2 ;; --interface) iface=$2 ;; --ca-file) ca=$2 ;;
    --core-config) core_config=$2 ;;
    --ticket-file) ticket_file=$2 ;; --sample-interval) sample=$2 ;; --report-interval) report=$2 ;;
    *) fail "未知选项 $1" ;;
  esac
  shift 2
done

[[ $(uname -s) == Linux ]] || fail '安装目标须使用 Linux/systemd'
case $(uname -m) in
  x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) fail '不支持当前架构' ;;
esac
[[ $version == latest || $version =~ ^v[0-9]+[.][0-9]+[.][0-9]+([-+][a-zA-Z0-9.-]+)?$ ]] || fail '版本号无效'
if (( upgrade )); then [[ $version != latest ]] || fail '升级须指定目标版本'; fi
if [[ -n $bundle ]]; then
  [[ -r $bundle && -r $checksums ]] || fail '本地发布包及校验文件必须可读'
else
  [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail '请指定 GitHub 仓库 OWNER/REPO 或本地发布包'
fi
conf=/etc/sing-box-control/$role.json
state=/var/lib/sing-box-control/$role
bin_dir=/usr/local/lib/sing-box-control
account=$binary
command_path=/usr/local/bin/$binary
unit=$binary.service
core_binary=sbc-core
core_unit=$core_binary.service
core_command_path=/usr/local/bin/$core_binary
core_target=/etc/sing-box-control/core.json
core_policy=50-sing-box-control.rules

if [[ $role == server && ! -f $conf ]]; then
  case $mode in
    http) scheme=http ;;
    self-signed) scheme=https ;;
    files)
      scheme=https
      [[ $cert == /* && $key == /* && -n $roots ]] || fail '证书文件模式须提供绝对路径和授权目录'
      ;;
    *) fail '无效传输模式' ;;
  esac
  if [[ -z $public ]]; then
    [[ $listen =~ :([0-9]+)$ ]] || fail '监听地址须包含端口'
    ip=$(hostname -I 2>/dev/null | awk '{print $1}') || ip=
    ip=${ip:-127.0.0.1}
    if [[ $ip == *:* ]]; then ip="[$ip]"; fi
    public="$scheme://$ip:${BASH_REMATCH[1]}"
  fi
fi
if [[ $role == agent ]]; then
  if [[ ! -f $conf ]]; then [[ $manager == https://* ]] || fail '节点须指定 HTTPS --manager-url'; fi
  if [[ -n $core_config ]]; then [[ -f $core_config && -r $core_config ]] || fail 'Core 配置文件不可读'; fi
  [[ -n $core_config || -f $core_target ]] || fail '首次安装节点须提供 --core-config'
fi
if [[ -n $password_file && $password_stdin == 1 || -n $ticket_file && $ticket_stdin == 1 ]]; then fail '每种凭据只能选择一种输入方式'; fi

printf '角色 %s，架构 %s，目标 %s，配置 %s，服务 %s\n' "$role" "$arch" "$version" "$conf" "$unit"
check_command_path() {
  local path=$1 binary_name=$2 target
  if [[ -L $path ]]; then
    target=$(readlink -- "$path")
    [[ $target == "$bin_dir/$binary_name" ||
       $binary_name == sbc-control && $target == "$bin_dir/control-server" ]] ||
      fail "命令路径已由其他链接占用：$path"
  elif [[ -e $path ]]; then
    [[ -f $path && $(stat -c %u -- "$path") == 0 ]] &&
      grep -Fxq -- '# sing-box-control CLI compatibility launcher' "$path" ||
      fail "命令路径已由其他文件占用：$path"
  fi
}
check_command_path "$command_path" "$binary"
printf '命令入口 %s\n' "$command_path"
if [[ $role == agent ]]; then
  check_command_path "$core_command_path" "$core_binary"
  printf 'Core 服务 %s，命令入口 %s\n' "$core_unit" "$core_command_path"
fi
if (( check )); then exit 0; fi
(( EUID==0 )) || fail '安装须在 root 下运行'
command -v systemctl >/dev/null || fail '缺少 systemctl'
check_legacy_unit() {
  local old_unit=$1 enabled
  enabled=$(systemctl is-enabled "$old_unit" 2>/dev/null || true)
  if systemctl is-active --quiet "$old_unit" || [[ $enabled == enabled || $enabled == enabled-runtime ]]; then
    fail "请先停止旧服务并取消开机启动：$old_unit"
  fi
}
check_legacy_unit "$legacy_unit"
if [[ $role == agent ]]; then check_legacy_unit sing-box-control-core.service; fi
for utility in tar sha256sum runuser useradd install flock; do command -v "$utility" >/dev/null || fail "缺少 $utility"; done
exec {install_lock_fd}>>/run/sing-box-control.install.lock
flock -n "$install_lock_fd" || fail '已有 Sing-box Control 安装或升级正在运行'
if [[ $role == agent ]]; then
  command -v pkcheck >/dev/null || fail '节点需要系统的 polkit 服务才能授权 Agent 管理 Core'
fi
if ! command -v sqlite3 >/dev/null || { [[ -z $bundle ]] && ! command -v curl >/dev/null; }; then
  if command -v apt-get >/dev/null; then
    apt-get update
    apt-get install -y sqlite3 curl
  elif command -v dnf >/dev/null; then
    dnf install -y sqlite curl
  else
    fail '请在系统安装 sqlite3 和 curl 后继续'
  fi
fi
sqlite3 -batch -json :memory: 'SELECT 1;' >/dev/null || fail 'SQLite CLI 须支持 JSON 输出'

work=$(mktemp -d)
transaction=0
was_active=0 was_enabled=0 core_was_active=0
rollback_paths=()
unit_path=/etc/systemd/system/$unit
core_unit_path=/etc/systemd/system/$core_unit
core_policy_path=/etc/polkit-1/rules.d/$core_policy
core_license=/usr/local/share/doc/sbc-core/LICENSE
rollback_runtime() {
  local path file i failed=0
  if [[ -f $unit_path ]]; then
    systemctl stop "$unit" || failed=1
    if (( !was_enabled )); then systemctl disable "$unit" || failed=1; fi
  fi
  if [[ $role == agent && -f $core_unit_path ]]; then systemctl stop "$core_unit" || failed=1; fi
  for i in "${!rollback_paths[@]}"; do
    path=${rollback_paths[i]}
    file=$work/rollback/$i
    if [[ -e $file || -L $file ]]; then
      cp -a --remove-destination -- "$file" "$path" || failed=1
    else
      rm -f -- "$path" || failed=1
    fi
  done
  rm -f -- "$bin_dir/$binary.new" || failed=1
  if [[ $role == agent ]]; then rm -f -- "$bin_dir/$core_binary.new" || failed=1; fi
  systemctl daemon-reload || failed=1
  if (( core_was_active )); then systemctl start "$core_unit" || failed=1; fi
  if (( was_active )); then systemctl start "$unit" || failed=1; fi
  return "$failed"
}
cleanup() {
  local result=$?
  trap - EXIT
  if (( transaction )); then
    if rollback_runtime; then
      printf '%s\n' '部署未完成，上一版程序和服务配置已恢复。' >&2
    else
      printf '自动回滚未完整完成，备份保留在 %s\n' "$work/rollback" >&2
      exit 1
    fi
  fi
  rm -rf -- "$work"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

begin_transaction() {
  local path i
  rollback_paths=("$conf" "$bin_dir/$binary" "$unit_path" "$command_path")
  if [[ $role == agent ]]; then
    rollback_paths+=("$core_target" "$bin_dir/$core_binary" "$core_unit_path" "$core_policy_path" "$core_license" "$core_command_path")
  fi
  mkdir "$work/rollback"
  for i in "${!rollback_paths[@]}"; do
    path=${rollback_paths[i]}
    if [[ -e $path || -L $path ]]; then cp -a -- "$path" "$work/rollback/$i"; fi
  done
  if systemctl is-active --quiet "$unit"; then was_active=1; fi
  if systemctl is-enabled --quiet "$unit"; then was_enabled=1; fi
  if [[ $role == agent ]] && systemctl is-active --quiet "$core_unit"; then core_was_active=1; fi
  transaction=1
  # Quiesce both old processes before replacing either executable.
  if (( was_active )); then systemctl stop "$unit"; fi
  if (( core_was_active )); then systemctl stop "$core_unit"; fi
}
asset="sing-box-control-linux-$arch.tar.gz"
if [[ -z $bundle ]]; then
  base="https://github.com/$repo/releases"
  if [[ $version == latest ]]; then base="$base/latest/download"; else base="$base/download/$version"; fi
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location "$base/$asset" -o "$work/$asset"
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location "$base/SHA256SUMS" -o "$work/SHA256SUMS"
else
  cp -- "$bundle" "$work/$asset"
  cp -- "$checksums" "$work/SHA256SUMS"
fi
hash=$(awk -v target="$asset" '$2==target { print $1 }' "$work/SHA256SUMS")
[[ $hash =~ ^[[:xdigit:]]{64}$ ]] || fail '校验文件中未找到唯一的发布包摘要'
(cd "$work"; printf '%s  %s\n' "$hash" "$asset" | sha256sum -c -)
mkdir "$work/package"
entries=("$binary" "$unit")
if [[ $role == agent ]]; then entries+=("$core_binary" "$core_unit" "$core_policy" sbc-core-LICENSE); fi
tar xzf "$work/$asset" -C "$work/package" --no-same-owner --no-same-permissions -- "${entries[@]}"
for entry in "${entries[@]}"; do
  [[ -f $work/package/$entry && ! -L $work/package/$entry ]] || fail "发布包缺少普通文件：$entry"
done
[[ -f $work/package/$binary && ! -L $work/package/$binary ]] || fail '发布包缺少可执行文件'
[[ -f $work/package/$unit && ! -L $work/package/$unit ]] || fail '发布包缺少服务定义'
chmod 0755 "$work/package/$binary"
if [[ $version != latest ]]; then
  [[ $("$work/package/$binary" version) == "$version" ]] || fail '发布包版本与所选版本不符'
fi
if (( upgrade )); then [[ -f $conf && -x $bin_dir/$binary ]] || fail '未检测到已安装的角色'; fi

if ! id "$account" >/dev/null 2>&1; then useradd --system --user-group --shell /usr/sbin/nologin "$account"; fi
install -d -m 0755 /etc/sing-box-control "$bin_dir" /usr/local/bin
install -d -m 0700 -o "$account" -g "$account" "$state"
app="$work/package/$binary"
as_role() { runuser -u "$account" -- "$bin_dir/$binary" --config "$conf" "$@"; }
check_secret() {
  [[ -f $1 && ! -L $1 ]] || fail '凭据必须为普通文件'
  perm=$(stat -c %a "$1")
  (( (8#$perm & 8#77) == 0 )) || fail '凭据文件须禁止组用户和其他用户读取'
}
password=
ticket=
if [[ $role == server ]] && { [[ ! -f $conf || ! -x $bin_dir/$binary ]] || ! as_role initialized >/dev/null 2>&1; }; then
  if [[ -n $password_file ]]; then
    check_secret "$password_file"; IFS= read -r password < "$password_file" || [[ -n $password ]]
  elif (( password_stdin )); then
    IFS= read -r password || [[ -n $password ]]
  else
    IFS= read -r -s -p '管理员密码（至少 12 字节）：' password </dev/tty; printf '\n' >&2
    IFS= read -r -s -p '再次输入密码：' repeat </dev/tty; printf '\n' >&2
    [[ $password == "$repeat" ]] || fail '两次输入的密码不同'
    unset repeat
  fi
  [[ ${#password} -ge 12 ]] || fail '密码太短'
  if [[ ! -f $conf ]]; then
    "$app" --config "$work/config.json" configure --mode "$mode" --listen "$listen" --public-url "$public" --certificate "$cert" --key "$key" --certificate-roots "$roots"
  fi
elif [[ ! -f $conf && $role == agent ]]; then
  "$app" --config "$work/config.json" configure --manager-url "$manager" --name "$name" --interface "$iface" --ca-file "$ca" --sample-interval "$sample" --report-interval "$report"
fi
if [[ $role == agent && ! -f $state/identity.json && ( -n $ticket_file || $ticket_stdin == 1 ) ]]; then
  if [[ -n $ticket_file ]]; then
    check_secret "$ticket_file"; IFS= read -r ticket < "$ticket_file" || [[ -n $ticket ]]
  else IFS= read -r ticket || [[ -n $ticket ]]; fi
fi
if [[ $role == agent ]]; then
  if ! id sbc-core >/dev/null 2>&1; then useradd --system --user-group --shell /usr/sbin/nologin sbc-core; fi
  if ! getent group sbc-core-socket >/dev/null; then groupadd --system sbc-core-socket; fi
  chmod 0755 "$work/package/sbc-core"
  if [[ $version != latest ]]; then
    [[ $("$work/package/sbc-core" version -n) == "$version" ]] || fail 'Core 发布版本与所选版本不符'
  fi
  install -d -m 0755 /etc/polkit-1/rules.d /usr/local/share/doc/sbc-core
  core_candidate=$core_target
  if [[ -n $core_config ]]; then
    core_candidate="$work/core.json"
    install -m 0640 -o root -g sbc-core "$core_config" "$core_candidate"
  fi
  chmod 0711 "$work" "$work/package"
  runuser -u sbc-core -- "$work/package/$core_binary" -c "$core_candidate" check || fail 'Core 配置预检失败'
  if [[ -f $conf ]]; then
    runuser -u "$account" -- "$app" --config "$conf" check || fail 'Agent 配置预检失败'
  fi
fi

begin_transaction
if [[ -f $work/config.json ]]; then
  install -m 0640 -o root -g "$account" "$work/config.json" "$conf"
fi
if [[ $role == agent ]]; then
  if [[ -n $core_config ]]; then install -m 0640 -o root -g sbc-core "$core_candidate" "$core_target"; fi
  install -m 0755 "$work/package/$core_binary" "$bin_dir/$core_binary.new"
  mv -f -- "$bin_dir/$core_binary.new" "$bin_dir/$core_binary"
  install -m 0644 "$work/package/$core_unit" "$core_unit_path"
  install -m 0644 "$work/package/$core_policy" "$core_policy_path"
  install -m 0644 "$work/package/sbc-core-LICENSE" "$core_license"
fi
install -m 0755 "$app" "$bin_dir/$binary.new"
mv -f -- "$bin_dir/$binary.new" "$bin_dir/$binary"
install -m 0644 "$work/package/$unit" "$unit_path"
if ! as_role check; then fail '配置预检失败'; fi
if [[ -n $password ]]; then
  if ! printf '%s\n' "$password" | as_role init --user "$admin"; then fail '管理员初始化失败'; fi
  unset password
fi
if [[ -n $ticket ]]; then
  if ! printf '%s\n' "$ticket" | as_role enroll; then fail '节点注册失败'; fi
  unset ticket
fi
systemctl daemon-reload
if ! systemctl enable "$unit" || ! systemctl start "$unit"; then fail '服务启动失败'; fi
sleep 1
if ! systemctl is-active --quiet "$unit"; then fail '服务启动验收失败'; fi
if (( core_was_active )); then
  deadline=$((SECONDS + 60))
  while :; do
    if systemctl is-active --quiet "$core_unit" && as_role status | grep -Eq '"applied":[1-9][0-9]*'; then break; fi
    if (( SECONDS >= deadline )); then fail '升级前运行的 Core 未恢复并应用授权'; fi
    sleep 2
  done
fi
ln -sfnT -- "$bin_dir/$binary" "$command_path"
if [[ $role == agent ]]; then ln -sfnT -- "$bin_dir/$core_binary" "$core_command_path"; fi
as_role status
transaction=0
