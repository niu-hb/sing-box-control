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
  server) binary=control-server; account=sbc-server; cli=sbc-control ;;
  agent) binary=node-agent; account=sbc-agent; cli=sbc-node ;;
  -h|--help|help) usage; exit 0 ;;
  *) usage; fail '请指定 server 或 agent' ;;
esac
shift
version=latest repo= bundle= checksums= check=0
mode=http listen=0.0.0.0:2026 public= cert= key= roots= admin=admin password_file= password_stdin=0
manager= name= iface= ca= ticket_file= ticket_stdin=0 sample=10 report=30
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
command_path=/usr/local/bin/$cli
unit=sing-box-control-$role.service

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
    [[ $mode == http ]] || fail 'HTTPS 模式须明确指定 --public-url'
  fi
fi
if [[ $role == agent && ! -f $conf ]]; then [[ $manager =~ ^https?:// ]] || fail '节点须指定 --manager-url'; fi
if [[ -n $password_file && $password_stdin == 1 || -n $ticket_file && $ticket_stdin == 1 ]]; then fail '每种凭据只能选择一种输入方式'; fi

printf '角色 %s，架构 %s，目标 %s，配置 %s，服务 %s\n' "$role" "$arch" "$version" "$conf" "$unit"
if [[ -L $command_path ]]; then
  [[ $(readlink -- "$command_path") == "$bin_dir/$binary" ]] || fail "命令路径已由其他链接占用：$command_path"
elif [[ -e $command_path ]]; then
  [[ -f $command_path && $(stat -c %u -- "$command_path") == 0 ]] &&
    grep -Fxq -- '# sing-box-control CLI compatibility launcher' "$command_path" ||
    fail "命令路径已由其他文件占用：$command_path"
fi
printf '命令入口 %s\n' "$command_path"
if (( check )); then exit 0; fi
(( EUID==0 )) || fail '安装须在 root 下运行'
command -v systemctl >/dev/null || fail '缺少 systemctl'
for utility in tar sha256sum runuser useradd install; do command -v "$utility" >/dev/null || fail "缺少 $utility"; done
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
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT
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
tar xzf "$work/$asset" -C "$work/package" --no-same-owner --no-same-permissions -- "$binary" "$unit"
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
if [[ -f $work/config.json ]]; then
  install -m 0640 -o root -g "$account" "$work/config.json" "$conf"
fi

if [[ -x $bin_dir/$binary ]]; then
  install -m 0755 "$bin_dir/$binary" "$bin_dir/$binary.previous"
fi
if [[ -f /etc/systemd/system/$unit ]]; then cp -- "/etc/systemd/system/$unit" "$work/previous.service"; fi
install -m 0755 "$app" "$bin_dir/$binary.new"
mv -f -- "$bin_dir/$binary.new" "$bin_dir/$binary"
install -m 0644 "$work/package/$unit" "/etc/systemd/system/$unit"
rollback_runtime() {
  if [[ -x $bin_dir/$binary.previous ]]; then
    install -m 0755 "$bin_dir/$binary.previous" "$bin_dir/$binary.new"
    mv -f -- "$bin_dir/$binary.new" "$bin_dir/$binary"
    if [[ -f $work/previous.service ]]; then install -m 0644 "$work/previous.service" "/etc/systemd/system/$unit"; fi
    systemctl daemon-reload
    systemctl restart "$unit"
  fi
}
if ! as_role check; then rollback_runtime; fail '配置预检失败'; fi
if [[ -n $password ]]; then
  if ! printf '%s\n' "$password" | as_role init --user "$admin"; then rollback_runtime; fail '管理员初始化失败'; fi
  unset password
fi
if [[ -n $ticket ]]; then
  if ! printf '%s\n' "$ticket" | as_role enroll; then rollback_runtime; fail '节点注册失败'; fi
  unset ticket
fi
systemctl daemon-reload
if ! systemctl enable "$unit" || ! systemctl restart "$unit"; then rollback_runtime; fail '服务启动失败'; fi
sleep 1
if ! systemctl is-active --quiet "$unit"; then rollback_runtime; fail '服务启动验收失败'; fi
ln -sfnT -- "$bin_dir/$binary" "$command_path"
as_role status
