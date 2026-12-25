#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

usage() {
  cat <<'HELP'
sudo bash install.sh server|agent|core [选项]
sudo bash install.sh                  # 从终端选择安装角色
sudo bash install.sh both [选项]
sudo bash install.sh upgrade [server|agent|both|core] [选项]
                           upgrade core 只更新 Core，不要求 Agent 或管理端可用
  --agent-only             仅用于 upgrade agent，保持现有 Core 运行
  --repo OWNER/REPO        从 GitHub Release 下载，或使用 --bundle 本地压缩包
  --bundle FILE            读取发布包，同时要求 --checksums FILE
  --version TAG            安装时默认 latest
  --check                  检查平台、参数并显示计划，无系统写入
  --mode MODE              server: http / self-signed / files
  --listen IP:PORT         server: 默认为 0.0.0.0:2026
  --public-url URL         server: 面板实际访问的 HTTP/HTTPS origin
  --certificate FILE --key FILE --certificate-roots DIR[,DIR]
  --trusted-proxies CIDR[,CIDR]  server: 可信反向代理
  --admin-user USER --admin-password-file FILE | --admin-password-stdin
  --manager-url URL --name NAME --interface IFACE --ca-file FILE
                           agent: 省略 --manager-url 时不连接管理端，只在本机统计流量
  --core-config FILE       agent / core: sbc-core 的 sing-box JSON 配置
  --ticket-file FILE | --ticket-stdin
  --sample-interval SECONDS --report-interval SECONDS
HELP
}
fail() { printf '%s\n' "$*" >&2; exit 1; }
need_arg() { [[ $# -ge 2 && -n "$2" ]] || fail "选项 $1 缺少值"; }
version_pattern='^v[0-9]+[.][0-9]+[.][0-9]+([-+][a-zA-Z0-9.-]+)?$'
installer_path=${BASH_SOURCE[0]:-}
script_dir=
if [[ -n $installer_path && -f $installer_path ]]; then
  script_parent=.
  if [[ $installer_path == */* ]]; then script_parent=${installer_path%/*}; fi
  script_dir=$(cd -- "${script_parent:-/}" && pwd -P)
  installer_path=$script_dir/${installer_path##*/}
fi
installed_role() {
  local role=$1 binary
  case $role in server) binary=sbc-control ;; core) binary=sbc-core ;; *) binary=sbc-agent ;; esac
  [[ -f /etc/sing-box-control/$role.json && -x /usr/local/lib/sing-box-control/$binary ]]
}
detect_roles() {
  detected_role=
  if installed_role server; then detected_role=server; fi
  if installed_role agent; then
    if [[ -n $detected_role ]]; then detected_role=both; else detected_role=agent; fi
  elif [[ -z $detected_role ]] && installed_role core; then
    detected_role=core
  fi
}
prompt() {
  local variable=$1 label=$2 default=${3:-} value
  if [[ -n $default ]]; then label+=" [$default]"; fi
  IFS= read -r -p "$label：" value </dev/tty || fail '已取消安装'
  printf -v "$variable" '%s' "${value:-$default}"
}
if (( $# == 0 )); then
  if [[ ! -t 0 ]]; then usage; exit 1; fi
  detect_roles
  printf '%s\n' '1) 安装管理端' '2) 安装代理节点' '3) 同机安装管理端和代理节点' '4) 仅安装 Core'
  if [[ -n $detected_role ]]; then printf '5) 升级已安装角色 (%s)\n' "$detected_role"; fi
  if installed_role agent; then printf '%s\n' '6) 仅升级 Agent'; fi
  printf '%s\n' '0) 退出'
  prompt selection '选择操作'
  case $selection in
    1) set -- server --interactive ;;
    2) set -- agent --interactive ;;
    3) set -- both --interactive ;;
    4) set -- core --interactive ;;
    5) [[ -n $detected_role ]] || fail '未检测到已安装角色'; set -- upgrade "$detected_role" ;;
    6) set -- upgrade agent --agent-only ;;
    0) exit 0 ;;
    *) fail '无效的操作选项' ;;
  esac
fi
upgrade=0
if [[ $1 == upgrade ]]; then
  upgrade=1
  shift
  if [[ ${1:-} != server && ${1:-} != agent && ${1:-} != both && ${1:-} != core && ${1:-} != --help ]]; then
    detect_roles
    [[ -n $detected_role ]] || fail '未检测到已安装角色'
    set -- "$detected_role" "$@"
  fi
fi
role=${1:-}
case $role in
  server) binary=sbc-control ;;
  agent) binary=sbc-agent ;;
  core) binary=sbc-core ;;
  both)
    [[ -n $installer_path ]] || fail '请先将安装脚本保存到本地文件'
    shift
    action=()
    check_only=0
    for option in "$@"; do
      case $option in
        --help) usage; exit 0 ;;
        --check) check_only=1 ;;
        --agent-only) fail '--agent-only 仅用于 upgrade agent' ;;
      esac
    done
    if (( upgrade )); then
      installed_role server && installed_role agent || fail '同机升级需要已安装管理端和代理节点'
      action=(upgrade)
    fi
    # A failed Control must not hold back the node on the same host.
    server_result=0
    bash "$installer_path" "${action[@]}" server "$@" || server_result=$?
    if (( server_result >= 128 )); then exit "$server_result"; fi
    if (( server_result )); then printf '%s\n' '管理端操作失败，继续处理节点。' >&2; fi
    if (( !check_only && !server_result )); then
      installed_version=$(/usr/local/lib/sing-box-control/sbc-control version)
      if [[ $installed_version =~ $version_pattern ]]; then set -- "$@" --version "$installed_version"; fi
    fi
    if ! bash "$installer_path" "${action[@]}" agent "$@"; then
      (( !server_result )) || fail '管理端和节点操作均失败。'
      fail '节点操作失败，管理端已完成。可单独重新执行节点操作。'
    fi
    (( !server_result )) || fail '管理端操作失败，节点已完成。可单独重新执行管理端操作。'
    exit 0 ;;
  -h|--help|help) usage; exit 0 ;;
  *) usage; fail '请指定 server、agent 或 core' ;;
esac
shift
version=latest repo= bundle= checksums= check=0 interactive=0 package_dir= agent_only=0
mode=self-signed listen=0.0.0.0:2026 public= cert= key= roots= trusted_proxies= admin=admin password_file= password_stdin=0
manager= name= iface= ca= ticket_file= ticket_stdin=0 sample=10 report=30 core_config=
while (( $# )); do
  case $1 in
    --check) check=1; shift; continue ;;
    --agent-only) agent_only=1; shift; continue ;;
    --interactive) interactive=1; shift; continue ;;
    --admin-password-stdin) password_stdin=1; shift; continue ;;
    --ticket-stdin) ticket_stdin=1; shift; continue ;;
    --help) usage; exit 0 ;;
  esac
  need_arg "$@"
  case $1 in
    --repo) repo=$2 ;; --bundle) bundle=$2 ;; --checksums) checksums=$2 ;; --version) version=$2 ;;
    --mode) mode=$2 ;; --listen) listen=$2 ;; --public-url) public=$2 ;;
    --certificate) cert=$2 ;; --key) key=$2 ;; --certificate-roots) roots=$2 ;;
    --trusted-proxies) trusted_proxies=$2 ;;
    --admin-user) admin=$2 ;; --admin-password-file) password_file=$2 ;;
    --manager-url) manager=$2 ;; --name) name=$2 ;; --interface) iface=$2 ;; --ca-file) ca=$2 ;;
    --core-config) core_config=$2 ;;
    --ticket-file) ticket_file=$2 ;; --sample-interval) sample=$2 ;; --report-interval) report=$2 ;;
    *) fail "未知选项 $1" ;;
  esac
  shift 2
done

if (( agent_only )) && [[ $upgrade != 1 || $role != agent ]]; then
  fail '--agent-only 仅用于 upgrade agent'
fi
[[ $(uname -s) == Linux ]] || fail '安装目标须使用 Linux/systemd'
case $(uname -m) in
  x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) fail '不支持当前架构' ;;
esac
[[ $version == latest || $version =~ $version_pattern ]] || fail '版本号无效'
if [[ -n $bundle ]]; then
  [[ -r $bundle && -r $checksums ]] || fail '本地发布包及校验文件必须可读'
elif [[ -z $repo && -n $script_dir ]] && [[ -e $script_dir/PACKAGE || -L $script_dir/PACKAGE || -e $script_dir/PACKAGE-SHA256SUMS ]]; then
  package_dir=$script_dir
else
  repo=${repo:-niu-hb/sing-box-control}
  [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail 'GitHub 仓库须为 OWNER/REPO'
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
core_clear_unit=sbc-core-clear.service
agent_ca=/etc/sing-box-control/agent-ca.pem
manage_core=0
if (( agent_only )); then
  [[ -x $bin_dir/$core_binary && -f $core_target ]] || fail '仅升级 Agent 需要已安装 Core'
  [[ -z $core_config && -z $ticket_file && $ticket_stdin == 0 ]] || fail '仅升级 Agent 时不能更换 Core 配置或注册票据'
elif [[ $role != server ]]; then
  manage_core=1
fi
if [[ $role == core && $upgrade == 0 ]] && installed_role agent; then fail '已安装 Agent，请使用 agent 角色安装，或用 upgrade core 仅升级 Core'; fi

entries=("$binary" "$unit")
if (( manage_core )); then entries+=(sbc-core-LICENSE "$core_clear_unit" "$core_policy"); fi
if [[ $role == agent ]] && (( manage_core )); then entries+=("$core_binary" "$core_unit"); fi
read_package() {
  local dir=$1 package_version package_arch extra
  [[ -f $dir/PACKAGE && ! -L $dir/PACKAGE ]] || fail '缺少发布包元数据'
  IFS=' ' read -r package_version package_arch extra < "$dir/PACKAGE" || fail '无法读取发布包元数据'
  [[ ( $package_version == dev || $package_version =~ $version_pattern ) && -z $extra ]] || fail '发布包版本无效'
  [[ $package_arch == "$arch" ]] || fail "发布包架构不匹配，需要 $arch"
  [[ $version == latest || $version == "$package_version" ]] || fail '发布包版本与指定版本不符'
  version=$package_version
}
if [[ -n $package_dir ]]; then read_package "$package_dir"; fi
if (( upgrade )) && ! installed_role "$role"; then fail '未检测到已安装的角色'; fi
if [[ $role == core && $upgrade == 1 ]] && installed_role agent; then
  # Older Agents can stop Core but cannot withdraw users saved across restarts.
  "$bin_dir/sbc-agent" --supports-core-clear >/dev/null 2>&1 ||
    fail '无法确认现有 Agent 支持清空 Core 持久化授权。请先升级 Agent，或使用 upgrade agent 一并升级 Agent 和 Core。'
fi

if (( interactive )); then
  (( EUID == 0 )) || fail '请使用 sudo 运行安装器'
  if [[ $role == server && ! -f $conf ]]; then
    prompt transport_choice '访问方式 1) 自签证书 HTTPS  2) 本机反代 HTTP' 1
    case $transport_choice in
      1) prompt public '公开 HTTPS 地址，留空自动使用本机地址'
         prompt listen '监听地址' "$listen" ;;
      2) mode=http
         prompt public '反向代理对外 HTTPS 地址'
         [[ $public == https://* ]] || fail '请填写反代的 HTTPS 地址'
         prompt listen '监听地址' '127.0.0.1:2026'
         prompt trusted_proxies '可信反向代理网段' '127.0.0.1/32,::1/128' ;;
      *) fail '无效的访问方式' ;;
    esac
  fi
  if [[ $role == agent && ! -f $conf ]]; then
    prompt manager '控制端 HTTPS 地址，留空不连接管理端'
    prompt name '节点名称，留空用主机名'
    prompt iface '统计网卡，留空跳过网卡统计'
    if [[ -n $manager ]]; then prompt ca '私有 CA 或自签证书文件，公开证书可留空'; fi
  fi
  if [[ $role != server && ! -f $core_target ]]; then
    prompt core_config '节点 sing-box JSON 配置文件'
  fi
fi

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
if [[ $role != server ]]; then
  if [[ $role == agent && ! -f $conf && -n $manager ]]; then [[ $manager == https://* ]] || fail '--manager-url 须为 HTTPS 地址'; fi
  if [[ $role == agent && ! -f $conf && -z $manager ]] && [[ -n $ticket_file || $ticket_stdin == 1 ]]; then fail '使用注册票据须指定 --manager-url'; fi
  if [[ -n $core_config ]]; then [[ -f $core_config && -r $core_config ]] || fail 'Core 配置文件不可读'; fi
  [[ -n $core_config || -f $core_target ]] || fail '首次安装 Core 须提供 --core-config'
  if [[ ! -f $conf && -n $ca && ! -r $ca ]]; then fail 'CA 文件不可读'; fi
fi
if [[ -n $password_file && $password_stdin == 1 || -n $ticket_file && $ticket_stdin == 1 ]]; then fail '每种凭据只能选择一种输入方式'; fi

printf '角色 %s，架构 %s，目标 %s，配置 %s，服务 %s\n' "$role" "$arch" "$version" "$conf" "$unit"
check_command_path() {
  local path=$1 binary_name=$2 target
  if [[ -L $path ]]; then
    target=$(readlink -- "$path")
    [[ $target == "$bin_dir/$binary_name" ]] || fail "命令路径已由其他链接占用：$path"
  elif [[ -e $path ]]; then
    fail "命令路径已由其他文件占用：$path"
  fi
}
check_command_path "$command_path" "$binary"
printf '命令入口 %s\n' "$command_path"
if (( manage_core )); then
  check_command_path "$core_command_path" "$core_binary"
  printf 'Core 服务 %s，命令入口 %s\n' "$core_unit" "$core_command_path"
fi
if (( agent_only )); then printf '%s\n' '仅升级 Agent，保留 Core'; fi
package_file() {
  [[ -f $1/$2 && ! -L $1/$2 ]] || fail "发布包缺少普通文件：$2"
}
verify_package() {
  local dir=$1 entry hash
  package_file "$dir" PACKAGE-SHA256SUMS
  for entry in PACKAGE "${entries[@]}"; do
    package_file "$dir" "$entry"
    hash=$(awk -v target="$entry" '$2==target { print $1 }' "$dir/PACKAGE-SHA256SUMS")
    [[ $hash =~ ^[[:xdigit:]]{64}$ ]] || fail "发布包缺少唯一的校验值：$entry"
    (cd "$dir"; printf '%s  %s\n' "$hash" "$entry" | sha256sum -c -)
  done
}
if (( check )); then
  if [[ -n $package_dir ]]; then verify_package "$package_dir"; fi
  exit 0
fi
(( EUID==0 )) || fail '安装须在 root 下运行'
command -v systemctl >/dev/null || fail '缺少 systemctl'
for utility in tar sha256sum runuser useradd install flock cmp df; do command -v "$utility" >/dev/null || fail "缺少 $utility"; done
exec {install_lock_fd}>>/run/sing-box-control.install.lock
flock -n "$install_lock_fd" || fail '已有 Sing-box Control 安装或升级正在运行'
if [[ $role == agent ]]; then
  command -v pkcheck >/dev/null || fail '节点需要系统的 polkit 服务才能授权 Agent 管理 Core'
fi
if { [[ $role != core ]] && ! command -v sqlite3 >/dev/null; } || { [[ -z $bundle && -z $package_dir ]] && ! command -v curl >/dev/null; }; then
  if command -v apt-get >/dev/null; then
    apt-get update
    apt-get install -y sqlite3 curl
  elif command -v dnf >/dev/null; then
    dnf install -y sqlite curl
  else
    fail '请在系统安装 sqlite3 和 curl 后继续'
  fi
fi
[[ $role == core ]] || sqlite3 -batch -json :memory: 'SELECT 1;' >/dev/null || fail 'SQLite CLI 须支持 JSON 输出'

# A failed rollback leaves its backup here, which has to survive a reboot.
work=$(mktemp -d /var/tmp/sing-box-control-XXXXXX)
transaction=0
was_active=0 was_enabled=0 core_was_active=0 core_was_enabled=0 core_was_installed=0 fresh_server_state=0
rollback_paths=()
state_database=$state/control.db state_backup= state_saved=0 state_in_use=0 state_saved_at= installed_program_version= role_path_count=0 was_held=0 core_was_held=0 core_should_run=0
core_block_dir=/var/lib/sing-box-control/agent
core_block_file=$core_block_dir/core.blocked
unit_path=/etc/systemd/system/$unit
core_unit_path=/etc/systemd/system/$core_unit
core_clear_unit_path=/etc/systemd/system/$core_clear_unit
core_policy_path=/etc/polkit-1/rules.d/$core_policy
core_license=/usr/local/share/doc/sbc-core/LICENSE
note() { printf '%s\n' "$*" >&2; }
# Describes the table layout and the business data version without writing to the database.
state_format() {
  sqlite3 -batch -bail -readonly -init /dev/null "$1" <<'SQL'
.timeout 5000
SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_master
UNION ALL SELECT 'model ' || json_type(value, '$.Version') || ' ' || json_extract(value, '$.Version') FROM records WHERE bucket='settings' AND key='model'
ORDER BY 1;
SQL
}
# The old program must not probe the newest data itself, as opening a database can change it.
state_downgradable() {
  local old_series new_series old_format new_format
  old_series=$(release_series "$installed_program_version") && new_series=$(release_series "$version") &&
    [[ $old_series == "$new_series" ]] || return 1
  old_format=$(state_format "$state_backup/control.db") && new_format=$(state_format "$state_database") || return 1
  # Only Control stores a model. Without a valid version its data cannot be compared.
  [[ $role != server ]] || grep -Eq '^model integer [0-9]+$' <<< "$old_format" || return 1
  [[ -n $old_format && $old_format == "$new_format" ]]
}
restore_state() {
  local path
  # Once started, the new program may have exchanged traffic batches with the other side.
  # Going back in time would lose or repeat them, so keep the newest data when its format is unchanged.
  if (( state_in_use )) && state_downgradable; then
    note '新服务已运行过，数据格式未变，保留最新数据。'
    return 0
  fi
  # Copy first, so that a full disk leaves both the current database and the backup intact.
  for path in "$state_backup"/control.db*; do
    cp -a -- "$path" "$state/.restore-${path##*/}" || return 1
  done
  mkdir "$state_backup/latest" || return 1
  # The journal belongs to the newest database and must not be replayed into the restored one.
  for path in "$state_database-journal" "$state_database"; do
    if [[ -e $path ]]; then mv -- "$path" "$state_backup/latest/" || return 1; fi
  done
  for path in "$state_backup"/control.db*; do
    mv -- "$state/.restore-${path##*/}" "$state/${path##*/}" || return 1
  done
  if (( state_in_use )); then
    note "已还原升级前的数据库。$state_saved_at 之后的数据保留在 $state_backup/latest，请核对这段时间的流量和设置变更。"
  else
    rm -rf -- "$state_backup/latest" || note "临时数据未能清理：$state_backup/latest"
  fi
}
# Restores as much as possible, so that only the reported files need a manual repair.
restore_files() {
  local i path file failed=0
  for (( i = $1; i < $2; i++ )); do
    path=${rollback_paths[i]}
    file=$work/rollback/$i
    if [[ -e $file || -L $file ]]; then
      cp -a --remove-destination -- "$file" "$path.rollback" && mv -fT -- "$path.rollback" "$path" || { note "无法恢复 $path，备份为 $file"; failed=1; }
    else
      rm -f -- "$path" || { note "无法删除 $path"; failed=1; }
    fi
  done
  return "$failed"
}
# While its marker exists, systemd refuses to start the service for anyone, including the
# Agent and a reboot. The drop-in is separate from the unit file, which a rollback replaces.
hold_marker() { printf '/etc/sing-box-control/%s.hold' "$1"; }
hold_dropin() { printf '/etc/systemd/system/%s.d/90-installer-hold.conf' "$1"; }
install_hold() {
  local dropin
  dropin=$(hold_dropin "$1")
  # Rewriting it on a full disk would lose a restriction that is still needed.
  if [[ -e $(hold_marker "$1") && -s $dropin ]]; then return 0; fi
  mkdir -p -- "${dropin%/*}" && printf '[Unit]\nAssertPathExists=!%s\n' "$(hold_marker "$1")" > "$dropin"
}
# The marker records whether the service was running before the first failed upgrade.
hold_service() { [[ -e $(hold_marker "$1") ]] || printf '%s\n' "$2" > "$(hold_marker "$1")"; }
# Renaming keeps the record and needs no space when a rollback holds the service again. The
# loaded condition stays in place until the transaction ends, so that needs no reload either.
release_service() { mv -fT -- "$(hold_marker "$1")" "$(hold_marker "$1").released"; }
hold_again() { [[ -e $(hold_marker "$1") ]] || mv -fT -- "$(hold_marker "$1").released" "$(hold_marker "$1")"; }
remove_hold() {
  local dropin marker
  dropin=$(hold_dropin "$1") marker=$(hold_marker "$1")
  rm -f -- "$marker" "$marker.released" && rm -f -- "$dropin" && { [[ ! -d ${dropin%/*} ]] || rmdir --ignore-fail-on-non-empty -- "${dropin%/*}"; } ||
    { note "$1 的启动限制未能解除，请手动删除 $marker 和 $dropin 并执行 systemctl daemon-reload"; return 1; }
}
report_held() {
  local marker restart=
  marker=$(hold_marker "$1")
  if [[ ! -e $marker ]]; then
    note "$1 未恢复完整，且未能设置启动限制 $marker，请勿启动该服务"
    return 0
  fi
  if [[ $(< "$marker") == active ]]; then restart=" && systemctl restart $1"; fi
  note "$1 未恢复完整，已禁止启动，重启主机后仍有效。修复后执行："
  note "  systemctl daemon-reload && rm $marker$restart"
  if [[ -z $restart ]]; then note "  $1 升级前未运行或状态不明，解除后请按管理端的启停要求决定是否启动"; fi
}
start_restored() {
  systemctl restart "$1" && sleep 1 && systemctl is-active --quiet "$1" || { note "上一版 $1 启动失败"; return 1; }
}
# Each service ends up as ok, running (it could not be stopped, so its files stay) or broken.
rollback_runtime() {
  local failed=0 own=ok core=ok
  if [[ $role == core ]]; then own=skip; fi
  if (( !manage_core )); then core=skip; fi
  # Hold first, as a running Agent could start Core while its files are being restored.
  if [[ $own == ok ]] && ! hold_again "$unit"; then
    own=running
    note "无法恢复启动限制 $(hold_marker "$unit")，保留 $unit 当前程序、配置和数据"
  fi
  if [[ $core == ok ]] && ! hold_again "$core_unit"; then
    core=running
    note "无法恢复启动限制 $(hold_marker "$core_unit")，保留 $core_unit 当前程序和配置"
  fi
  if [[ $own == ok && -f $unit_path ]] && ! systemctl stop "$unit"; then
    own=running
    note "无法停止 $unit，保留其当前程序、配置和数据"
  fi
  if [[ $core == ok && -f $core_unit_path ]] && ! systemctl stop "$core_unit"; then
    core=running
    note "无法停止 $core_unit，保留其当前程序和配置"
  fi
  if [[ $own == ok ]]; then
    if (( !was_enabled )) && [[ -f $unit_path ]]; then systemctl disable "$unit" || failed=1; fi
    restore_files 0 "$role_path_count" || own=broken
    if [[ $own == ok ]] && (( state_saved )) && ! restore_state; then
      own=broken
      note "无法还原状态数据库 $state_database"
    fi
    # Leftover administrator or listener settings would block or override a retried first install.
    if [[ $own == ok ]] && (( fresh_server_state )); then find "$state" -xdev -mindepth 1 -delete || failed=1; fi
  fi
  if [[ $core == ok ]]; then
    if (( !core_was_enabled )) && [[ -f $core_unit_path ]]; then systemctl disable "$core_unit" || failed=1; fi
    restore_files "$role_path_count" "${#rollback_paths[@]}" || core=broken
  fi
  rm -f -- "$bin_dir/$binary.new" "$bin_dir/$core_binary.new" || note '临时程序文件未能清理'
  # Without a reload systemd would run the restored files with the newer service definition.
  if ! systemctl daemon-reload; then
    note 'systemctl daemon-reload 失败，服务定义可能与已恢复的文件不一致'
    if [[ $own == ok ]]; then own=broken; fi
    if [[ $core == ok ]]; then core=broken; fi
  fi
  # A service held by an earlier failed upgrade was incomplete before this one as well.
  if [[ $own == ok ]] && (( was_held )); then own=broken; fi
  if [[ $core == ok ]] && (( core_was_held )); then core=broken; fi
  # Likewise, only a restriction added by this upgrade may be lifted for files that stay.
  if [[ $own == running ]] && (( was_held )); then own=broken; fi
  if [[ $core == running ]] && (( core_was_held )); then core=broken; fi
  case $core in
    ok) remove_hold "$core_unit" && { (( !core_was_active )) || start_restored "$core_unit"; } || failed=1 ;;
    running) failed=1; remove_hold "$core_unit" || true ;;
    broken) failed=1; report_held "$core_unit" ;;
  esac
  case $own in
    ok) remove_hold "$unit" && { (( !was_active )) || start_restored "$unit"; } || failed=1 ;;
    running) failed=1; remove_hold "$unit" || true ;;
    broken) failed=1; report_held "$unit" ;;
  esac
  systemctl daemon-reload || failed=1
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
      if (( state_saved )); then printf '数据库备份保留在 %s\n' "$state_backup" >&2; fi
      exit 1
    fi
  fi
  rm -rf -- "$work"
  if [[ -n $state_backup && ! -d $state_backup/latest ]]; then rm -rf -- "$state_backup"; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

save_state() {
  local path
  [[ $role != core && -e $state_database ]] || return 0
  # Keep the copy on the same filesystem, as the database can be too large for a memory-backed /tmp.
  state_backup=$(mktemp -d "${state%/*}/.upgrade-$role-XXXXXX")
  for path in "$state_database" "$state_database-journal"; do
    if [[ -e $path || -L $path ]]; then
      [[ -f $path && ! -L $path ]] || fail "状态数据库须为普通文件：$path"
      cp -a -- "$path" "$state_backup/" && cmp -s -- "$path" "$state_backup/${path##*/}" || fail '无法备份状态数据库，请检查磁盘空间'
    fi
  done
  state_saved_at=$(date '+%F %T %z')
  state_saved=1
}
available_bytes() { df -PB1 -- "$1" | awk 'NR==2 { print $4 }'; }
# A rollback needs the backup and one more copy next to it, besides the newest database.
check_space() {
  local margin=$((64 << 20)) size=0 path parent=${state%/*}/ available
  [[ $role != core && -e $state_database ]] || return 0
  for path in "$state_database" "$state_database-journal"; do
    if [[ -e $path ]]; then size=$((size + $(stat -c %s -- "$path"))); fi
  done
  available=$(available_bytes "$parent")
  (( available >= 2 * size + margin )) || fail "磁盘空间不足，未做任何更改：$parent 需要 $(( (2 * size + margin) >> 20 )) MiB"
  if [[ $(stat -c %d -- "$parent") != "$(stat -c %d -- "$state")" ]]; then
    available=$(available_bytes "$state")
    (( available >= size + margin )) || fail "磁盘空间不足，未做任何更改：$state 需要 $(( (size + margin) >> 20 )) MiB"
  fi
}
drop_new_holds() {
  if [[ $role != core ]] && (( !was_held )); then remove_hold "$unit" || true; fi
  if (( manage_core && !core_was_held )); then remove_hold "$core_unit" || true; fi
}
# Control may have stopped the node while an earlier failed upgrade held Core.
core_stop_requested() {
  local agent=$bin_dir/sbc-agent agent_conf=/etc/sing-box-control/agent.json saved
  [[ -x $agent && -f $agent_conf ]] && saved=$(runuser -u sbc-agent -- "$agent" --config "$agent_conf" status) &&
    grep -Eq '"desired_stopped":true[,}]' <<< "$saved"
}
abort_transaction() {
  transaction=0
  drop_new_holds
  systemctl daemon-reload || true
  fail "$1，未做任何更改"
}
begin_transaction() {
  local path i held_state
  if [[ $role != core ]]; then rollback_paths=("$conf" "$bin_dir/$binary" "$unit_path" "$command_path"); fi
  if [[ $role == agent ]]; then rollback_paths+=("$agent_ca"); fi
  role_path_count=${#rollback_paths[@]}
  if (( manage_core )); then
    rollback_paths+=("$core_target" "$bin_dir/$core_binary" "$core_unit_path" "$core_clear_unit_path" "$core_policy_path" "$core_license" "$core_command_path")
  fi
  if [[ $role != core && -x $bin_dir/$binary ]]; then installed_program_version=$("$bin_dir/$binary" version) || installed_program_version=; fi
  mkdir "$work/rollback"
  for i in "${!rollback_paths[@]}"; do
    path=${rollback_paths[i]}
    if [[ -e $path || -L $path ]]; then cp -a -- "$path" "$work/rollback/$i"; fi
  done
  if systemctl is-active --quiet "$unit"; then was_active=1; fi
  if systemctl is-enabled --quiet "$unit"; then was_enabled=1; fi
  if (( manage_core )); then
    if [[ -f $core_unit_path ]]; then core_was_installed=1; fi
    if systemctl is-active --quiet "$core_unit"; then core_was_active=1; fi
    if [[ $(systemctl is-enabled "$core_unit" 2>/dev/null) == enabled ]]; then core_was_enabled=1; fi
  fi
  held_units=()
  if [[ $role != core ]]; then held_units+=("$unit"); fi
  if (( manage_core )); then held_units+=("$core_unit"); fi
  if [[ $role != core && -e $(hold_marker "$unit") ]]; then was_held=1; fi
  if (( manage_core )); then
    # A Core that was stopped before the upgrade stays stopped, so a requested shutdown holds.
    if (( core_was_active || !core_was_installed )); then core_should_run=1; fi
    if [[ -e $(hold_marker "$core_unit") ]]; then
      # Only the first upgrade that failed saw the state to return to.
      core_was_held=1 core_should_run=0
      held_state=$(< "$(hold_marker "$core_unit")")
      if [[ $held_state == active ]]; then
        if ! core_stop_requested; then core_should_run=1; fi
      elif [[ $held_state != inactive ]]; then
        note "$(hold_marker "$core_unit") 未记录升级前的状态，$core_unit 升级后保持停止，请核对管理端的启停要求"
      fi
    fi
    # The Agent still has to remove withdrawn users and starts Core itself for that.
    if [[ -e $core_block_file ]]; then
      core_should_run=0
      note "节点磁盘可能保留已撤销的授权（$core_block_file），$core_unit 升级后由 Agent 清除授权再决定是否启动"
    fi
  fi
  for path in "${held_units[@]}"; do
    install_hold "$path" || abort_transaction "无法写入 $(hold_dropin "$path")"
  done
  systemctl daemon-reload || abort_transaction 'systemctl daemon-reload 失败'
  transaction=1
  for path in "${held_units[@]}"; do
    held_state=inactive
    if [[ $path == "$core_unit" ]]; then
      if (( core_should_run )); then held_state=active; fi
    elif (( was_active )); then
      held_state=active
    fi
    hold_service "$path" "$held_state" || abort_transaction "无法设置启动限制 $(hold_marker "$path")"
  done
  # Stop only the services whose executables are being replaced.
  if (( was_active )) && ! systemctl stop "$unit"; then abort_transaction "无法停止 $unit"; fi
  if (( core_was_active )); then systemctl stop "$core_unit"; fi
  save_state
}
stage_archive() {
  local prefix="sing-box-control-linux-$arch" asset base hash listing entry
  local -a members=()
  asset="$prefix.tar.gz"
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
  listing=$(tar -tzf "$work/$asset")
  if grep -Fxq "$prefix/PACKAGE" <<< "$listing"; then
    for entry in PACKAGE PACKAGE-SHA256SUMS "${entries[@]}"; do members+=("$prefix/$entry"); done
    tar -xzf "$work/$asset" -C "$work/package" --strip-components=1 --no-same-owner --no-same-permissions -- "${members[@]}"
    read_package "$work/package"
    verify_package "$work/package"
  else
    (( !agent_only )) || fail '仅升级 Agent 需要带版本元数据的发布包'
    tar -xzf "$work/$asset" -C "$work/package" --no-same-owner --no-same-permissions -- "${entries[@]}"
  fi
}
mkdir "$work/package"
if [[ -z $package_dir ]]; then
  stage_archive
else
  for entry in PACKAGE PACKAGE-SHA256SUMS "${entries[@]}"; do
    package_file "$package_dir" "$entry"
    cp -- "$package_dir/$entry" "$work/package/$entry"
  done
  read_package "$work/package"
  verify_package "$work/package"
fi
for entry in "${entries[@]}"; do package_file "$work/package" "$entry"; done
chmod 0755 "$work/package/$binary"
if [[ $version != latest ]]; then
  version_args=(version)
  if [[ $role == core ]]; then version_args+=(-n); fi
  [[ $("$work/package/$binary" "${version_args[@]}") == "$version" ]] || fail '发布包版本与所选版本不符'
fi

release_series() {
  [[ $1 =~ $version_pattern && $1 =~ ^(v[0-9]+[.][0-9]+)[.] ]] || return 1
  printf '%s\n' "${BASH_REMATCH[1]}"
}
if (( agent_only )); then
  target_series=$(release_series "$version") || fail '仅升级 Agent 需要正式版本发布包'
  getent group sbc-core-socket >/dev/null || fail '缺少 Core 套接字服务组，请完整升级节点'
  current_core=$("$bin_dir/$core_binary" version -n) || fail '无法读取已安装 Core 版本'
  core_series=$(release_series "$current_core") || fail '无法识别已安装 Core 版本'
  [[ $target_series == "$core_series" ]] || fail 'Agent 与 Core 须属于同一主次版本，否则请完整升级节点'
  retained_core_pid=$(systemctl show -p MainPID --value "$core_unit")
  [[ $retained_core_pid =~ ^[0-9]+$ ]] || fail '无法读取 Core 运行状态'
fi

if [[ $role != core ]] && ! id "$account" >/dev/null 2>&1; then useradd --system --user-group --shell /usr/sbin/nologin "$account"; fi
# Name the state parent, as some install versions apply the umask to implicit parents.
install -d -m 0755 /etc/sing-box-control "$bin_dir" /usr/local/bin "${state%/*}"
default_state=$state
configured_state() {
  local quote="'" text
  text=$(<"$conf") || return 1
  sqlite3 -batch -bail -init /dev/null :memory: <<SQL
.timeout 5000
SELECT json_extract('${text//$quote/$quote$quote}', '\$.data_dir');
SQL
}
if [[ $role != core && -f $conf ]]; then
  state=$(configured_state) || fail "无法解析配置：$conf"
  state=${state:-$default_state}
  if [[ $state != / ]]; then state=${state%/}; fi
  [[ $state == /* ]] || fail '配置中的 data_dir 须为绝对路径'
  state_database=$state/control.db
  # Check this before running any program that would create a missing database.
  (( !upgrade )) || [[ -s $state_database ]] || fail "未找到状态数据库，未做任何更改：$state_database"
  if [[ $state != "$default_state" ]]; then
    runuser -u "$account" -- test -w "$state" || fail "$account 无法写入状态目录：$state"
  fi
fi
if [[ $role == server && ! -f $conf && ! -L $state ]]; then
  if [[ ! -e $state ]]; then
    fresh_server_state=1
  elif [[ -d $state ]]; then
    stored_file=$(find "$state" -mindepth 1 -maxdepth 1 -printf 'present' -quit) || fail '无法检查管理端状态目录'
    if [[ -z $stored_file ]]; then fresh_server_state=1; fi
  fi
fi
# The Agent keeps the block file for Core in the default directory even with another data_dir.
if [[ $role != core && ( $role == agent || $state == "$default_state" ) ]]; then
  install -d -m 0700 -o "$account" -g "$account" "$default_state" || fail "无法创建目录，未做任何更改：$default_state"
  runuser -u "$account" -- test -w "$default_state" || fail "$account 无法写入目录，未做任何更改：$default_state"
fi
app="$work/package/$binary"
chmod 0711 "$work" "$work/package"
as_app() { runuser -u "$account" -- "$app" --config "$conf" "$@"; }
as_role() {
  if [[ $role == agent && $1 == status ]]; then
    # Match the Agent service's supplementary group when checking the Core socket.
    runuser -u "$account" -g "$account" -G sbc-core-socket -- "$bin_dir/$binary" --config "$conf" "$@"
  else
    runuser -u "$account" -- "$bin_dir/$binary" --config "$conf" "$@"
  fi
}
check_secret() {
  [[ -f $1 && ! -L $1 ]] || fail '凭据必须为普通文件'
  perm=$(stat -c %a "$1")
  (( (8#$perm & 8#77) == 0 )) || fail '凭据文件须禁止组用户和其他用户读取'
}
password=
ticket=
if [[ $role == server && $upgrade == 1 ]]; then
  as_app check || fail '管理端配置或数据预检失败，未做任何更改'
  as_app initialized || fail '无法确认管理员账号，未做任何更改'
elif [[ $role == server ]] && { [[ ! -f $conf ]] || ! as_app initialized; }; then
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
    proxy_args=()
    if [[ -n $trusted_proxies ]]; then proxy_args=(--trusted-proxies "$trusted_proxies"); fi
    "$app" --config "$work/config.json" configure --mode "$mode" --listen "$listen" --public-url "$public" --certificate "$cert" --key "$key" --certificate-roots "$roots" "${proxy_args[@]}"
  fi
elif [[ ! -f $conf && $role == agent ]]; then
  ca_path=
  if [[ -n $ca ]]; then
    cp -- "$ca" "$work/agent-ca.pem"
    ca_path=$agent_ca
  fi
  "$app" --config "$work/config.json" configure --manager-url "$manager" --name "$name" --interface "$iface" --ca-file "$ca_path" --sample-interval "$sample" --report-interval "$report"
fi
# A node without a manager URL never enrolls.
managed=0
if [[ $role == agent ]]; then
  if [[ -f $conf ]]; then
    if grep -Eq '"manager_url"[[:space:]]*:[[:space:]]*"[^"]' "$conf"; then managed=1; fi
  elif [[ -n $manager ]]; then
    managed=1
  fi
fi
if [[ $role == agent && ! -f $state/identity.json && ( -n $ticket_file || $ticket_stdin == 1 ) ]]; then
  if [[ -n $ticket_file ]]; then
    check_secret "$ticket_file"; IFS= read -r ticket < "$ticket_file" || [[ -n $ticket ]]
  else IFS= read -r ticket || [[ -n $ticket ]]; fi
elif [[ ! -f $state/identity.json ]] && (( managed && interactive && !agent_only )); then
  IFS= read -r -s -p '节点注册票据，留空稍后注册：' ticket </dev/tty || fail '已取消安装'
  printf '\n' >&2
fi
if (( manage_core )); then
  if ! id sbc-core >/dev/null 2>&1; then useradd --system --user-group --shell /usr/sbin/nologin sbc-core; fi
  if ! getent group sbc-core-socket >/dev/null; then groupadd --system sbc-core-socket; fi
  chmod 0755 "$work/package/sbc-core"
  if [[ $version != latest ]]; then
    [[ $("$work/package/sbc-core" version -n) == "$version" ]] || fail 'Core 发布版本与所选版本不符'
  fi
  # Keep the distribution's restricted mode when the polkit directory already exists.
  [[ $role == core || -d /etc/polkit-1/rules.d ]] || install -d -m 0755 /etc/polkit-1/rules.d
  install -d -m 0755 /usr/local/share/doc/sbc-core
  core_candidate=$core_target
  if [[ -n $core_config ]]; then
    core_candidate="$work/core.json"
    install -m 0640 -o root -g sbc-core "$core_config" "$core_candidate"
  fi
  runuser -u sbc-core -- "$work/package/$core_binary" -c "$core_candidate" check || fail 'Core 配置预检失败'
  if [[ $role == agent && -f $conf ]]; then
    as_app check || fail 'Agent 配置预检失败'
  fi
elif (( agent_only )); then
  as_app check || fail 'Agent 配置预检失败'
fi

check_space
begin_transaction
if [[ -f $work/config.json ]]; then
  if [[ -f $work/agent-ca.pem ]]; then install -m 0640 -o root -g "$account" "$work/agent-ca.pem" "$agent_ca"; fi
  install -m 0640 -o root -g "$account" "$work/config.json" "$conf"
fi
if (( manage_core )); then
  if [[ -n $core_config ]]; then install -m 0640 -o root -g sbc-core "$core_candidate" "$core_target"; fi
  install -m 0755 "$work/package/$core_binary" "$bin_dir/$core_binary.new"
  mv -f -- "$bin_dir/$core_binary.new" "$bin_dir/$core_binary"
  install -m 0644 "$work/package/$core_unit" "$core_unit_path"
  install -m 0644 "$work/package/$core_clear_unit" "$core_clear_unit_path"
  # An Agent installed earlier also needs the rules that match this Core.
  if [[ $role == agent || -f $core_policy_path ]]; then install -m 0644 "$work/package/$core_policy" "$core_policy_path"; fi
  install -m 0644 "$work/package/sbc-core-LICENSE" "$core_license"
fi
install -m 0755 "$app" "$bin_dir/$binary.new"
mv -f -- "$bin_dir/$binary.new" "$bin_dir/$binary"
install -m 0644 "$work/package/$unit" "$unit_path"
ln -sfnT -- "$bin_dir/$binary" "$command_path"
if (( manage_core )); then ln -sfnT -- "$bin_dir/$core_binary" "$core_command_path"; fi
if [[ $role != core ]] && ! as_role check; then fail '配置预检失败'; fi
if [[ -n $password ]]; then
  if ! printf '%s\n' "$password" | as_role init --user "$admin"; then fail '管理员初始化失败'; fi
  unset password
fi
if [[ -n $ticket ]]; then
  if ! printf '%s\n' "$ticket" | as_role enroll; then
    printf '%s\n' '节点注册失败，其余部署继续。管理端恢复后执行 sudo sbc-agent enroll 并重启 sbc-agent.service。' >&2
  fi
  unset ticket
fi
systemctl daemon-reload
if [[ $role != core && $(systemctl show -p ProtectSystem --value "$unit") == strict ]]; then
  required_paths=()
  if [[ $state != "$default_state" ]]; then required_paths+=("$state"); fi
  if [[ $role == agent ]]; then required_paths+=("$core_block_dir"); fi
  for required in "${required_paths[@]}"; do
    state_writable=0
    for path in $(systemctl show -p ReadWritePaths --value "$unit"); do
      path=${path#[-+]}
      if [[ $required/ == "${path%/}"/* ]]; then state_writable=1; fi
    done
    (( state_writable )) || fail "$unit 未允许写入 $required，请先用 systemctl edit 添加 ReadWritePaths"
  done
fi
if (( agent_only )); then agent_start_ns=$(date +%s%N); fi
if (( manage_core )); then
  systemctl enable "$core_unit" || fail 'Core 服务启用失败'
  release_service "$core_unit"
  if (( core_should_run )); then
    systemctl restart "$core_unit" || fail 'Core 服务启动失败'
  fi
fi
state_in_use=1
if [[ $role != core ]]; then release_service "$unit"; fi
if [[ $role != core ]] && { ! systemctl enable "$unit" || ! systemctl start "$unit"; }; then fail '服务启动失败'; fi
sleep 1
if [[ $role == server ]]; then
  # Control writes this file once it listens, and systemd removes it when the service stops.
  listen_timeout=30
  deadline=$((SECONDS + listen_timeout))
  until [[ -s /run/$binary/status.json ]]; do
    if (( SECONDS >= deadline )); then fail '管理端未能开始监听，请查看 sbc-control 日志'; fi
    sleep 1
  done
fi
if [[ $role != core ]] && ! systemctl is-active --quiet "$unit"; then fail '服务启动验收失败'; fi
if (( core_should_run )); then
  systemctl is-active --quiet "$core_unit" || fail 'Core 服务启动验收失败'
fi
# Only expect an authorization that the Agent already holds, as Control may be unreachable.
core_recovered() {
  grep -Eq '"core_online":true[,}]' <<< "$1" || return 1
  (( managed )) && grep -Eq '"desired_revision":[1-9]' <<< "$1" || return 0
  grep -Eq '"applied":[1-9]' <<< "$1"
}
if [[ $role == agent ]] && (( core_should_run && core_was_installed )); then
  deadline=$((SECONDS + 60))
  while :; do
    if systemctl is-active --quiet "$core_unit" && agent_status=$(as_role status) &&
       core_recovered "$agent_status"; then break; fi
    if (( SECONDS >= deadline )); then fail '升级前运行的 Core 未恢复'; fi
    sleep 2
  done
fi
if (( agent_only )); then
  agent_sync_timeout=60
  # An Agent that has not enrolled yet cannot report.
  enrolled=0
  if (( managed )) && [[ -f $state/identity.json ]]; then enrolled=1; fi
  deadline=$((SECONDS + agent_sync_timeout))
  while :; do
    agent_ready=0 agent_reported=0
    if (( retained_core_pid > 0 )); then
      [[ $(systemctl show -p MainPID --value "$core_unit") == "$retained_core_pid" ]] || fail '仅升级 Agent 期间 Core 进程发生变化'
    fi
    last_sync=
    if agent_status=$(as_role status); then
      if (( retained_core_pid == 0 )) || core_recovered "$agent_status"; then agent_ready=1; fi
      last_sync=$(sed -n 's/.*"last_sync":"\([^"]*\)".*/\1/p' <<< "$agent_status")
    fi
    if (( !enrolled )) || { [[ -n $last_sync ]] && last_sync_ns=$(date -d "$last_sync" +%s%N) && (( last_sync_ns >= agent_start_ns )); }; then
      agent_reported=1
    fi
    if (( agent_ready && agent_reported )); then break; fi
    if (( SECONDS >= deadline )); then
      (( agent_ready )) || fail '新 Agent 已启动，但本机状态或 Core 未就绪'
      # Control may be down. The new Agent keeps retrying and holds the traffic locally.
      printf '%s\n' 'Agent 已升级，但尚未成功上报。请检查管理端和 sbc-agent 日志。' >&2
      break
    fi
    sleep 2
  done
  if (( managed && !enrolled )); then printf '%s\n' 'Agent 已升级，节点尚未注册。' >&2; fi
  if (( retained_core_pid > 0 )); then
    [[ $(systemctl show -p MainPID --value "$core_unit") == "$retained_core_pid" ]] || fail '仅升级 Agent 期间 Core 进程发生变化'
  fi
  systemctl is-active --quiet "$unit" || fail '新 Agent 在验收期间退出'
fi
if [[ $role != core ]]; then as_role status; fi
transaction=0
for path in "${held_units[@]}"; do remove_hold "$path" || true; done
systemctl daemon-reload || note 'systemctl daemon-reload 失败，请稍后手动执行'
if [[ ! -f $state/identity.json ]] && (( managed && interactive && !agent_only )); then
  printf '%s\n' '节点已安装。取得票据后运行 sudo sbc-agent enroll，并从标准输入提供票据。'
fi
