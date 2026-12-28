#!/usr/bin/env bash
# Wukong NetGuard | https://wukongvps.cloud
set -euo pipefail
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 022

name=wukong-netguard
bin=/usr/local/sbin/$name
unit=/etc/systemd/system/$name.service
table=wukong_netguard
marker=wkng_owner_v1
bridge=incusbr0

die() { echo "错误：$*" >&2; exit 1; }
banner() { echo "欢迎使用 Wukong VPS · BT 防护  https://wukongvps.cloud"; }
valid() {
    [[ $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$ && $1 != lo ]] ||
        die "无效网桥名"
}

# All comparisons use bits relative to the transport header. The first 20
# bytes of a peer handshake are 0x13 followed by 'BitTorrent protocol'.
rules() {
    local b=$1 h n
    valid "$b"
    echo "create table inet $table"
    echo "table inet $table {"
    echo " chain $marker { }"
    for n in peer_tcp tracker_http peer_utp tracker_udp dht; do
        echo " chain drop_$n { counter drop; }"
    done
    for h in 5 8 6 7 9 10 11 12 13 14 15; do
        n=$((h * 32))
        echo " chain tcp_$h {"
        echo "  @th,$n,128 0x13426974546f7272656e742070726f74 @th,$((n+128)),32 0x6f636f6c goto drop_peer_tcp"
        # GET /announce?info_hash=
        echo "  @th,$n,128 0x474554202f616e6e6f756e63653f696e @th,$((n+128)),64 0x666f5f686173683d goto drop_tracker_http"
        echo " }"
    done
    echo " chain check_tcp {"
    for h in 5 8 6 7 9 10 11 12 13 14 15; do
        echo "  tcp doff $h goto tcp_$h"
    done
    echo " }"
    # uTP v1 DATA without extensions, BEP 15 connect, BEP 5 query prefix
    # d1:ad2:id20: + 20-byte node ID + 9:info_hash20: or 6:target20:
    cat <<'UDP'
 chain check_udp {
  @th,64,16 0x0100 @th,224,128 0x13426974546f7272656e742070726f74 @th,352,32 0x6f636f6c goto drop_peer_utp
  @th,64,96 0x000004172710198000000000 goto drop_tracker_udp
  @th,64,96 0x64313a6164323a696432303a @th,320,112 0x393a696e666f5f6861736832303a goto drop_dht
  @th,64,96 0x64313a6164323a696432303a @th,320,88 0x363a74617267657432303a goto drop_dht
 }
UDP
    cat <<EOF
 chain inspect {
  meta l4proto tcp goto check_tcp
  meta l4proto udp goto check_udp
 }
 chain forward {
  type filter hook forward priority -10; policy accept;
  iifname "$b" goto inspect
  oifname "$b" goto inspect
 }
}
EOF
}

owned_table() {
    local tables
    tables=$(nft list tables) || die "无法读取 nftables"
    grep -Fxq "table inet $table" <<<"$tables" || return 1
    nft list chain inet "$table" "$marker" >/dev/null 2>&1 ||
        die "同名表不属于本工具，已停止"
}
prepare() {
    local batch
    batch=$(rules "$1") || exit 1
    if owned_table; then
        batch="delete table inet $table
$batch"
    fi
    nft -c -f - <<<"$batch" || die "规则检查失败"
    printf '%s\n' "$batch"
}
apply_rules() {
    local batch
    batch=$(prepare "$1")
    nft -f - <<<"$batch"
}
clear_rules() {
    if owned_table; then nft delete table inet "$table"; fi
}
stats() {
    if ! owned_table; then echo "BT 拦截未加载"; return; fi
    echo "已加载 · 命中数据包数和字节数（重新加载后清零）"
    nft list table inet "$table" | awk '
      /chain drop_/ { name=$2 }
      /counter packets/ { printf "%-20s %12s packets %14s bytes\n",name,$3,$5 }
      /iifname/ { print "bridge", $2 }'
}

# Refuse to replace unrelated files, including symlinks.
check_paths() {
    local f
    for f in "$bin" "$unit"; do
        [[ ! -L $f ]] || die "不覆盖符号链接 $f"
        if [[ -e $f ]]; then
            if [[ ! -f $f ]] || ! grep -Fxq '# Wukong NetGuard | https://wukongvps.cloud' "$f"; then
                die "文件已被其他程序占用 $f"
            fi
        fi
    done
}
require_install() {
    check_paths
    [[ -x $bin && -f $unit ]] || die "请先安装"
}
setup() {
    local b=$1
    valid "$b"
    [[ -d /sys/class/net/$b/bridge ]] || die "未找到 Linux 网桥 $b，请用 ip -br link 核对网桥名"
    [[ -d /run/systemd/system ]] || die "需要 systemd"
    check_paths
    if [[ ! -e $unit ]] && systemctl cat "$name.service" >/dev/null 2>&1; then
        die "发现同名服务"
    fi
    if ! command -v nft >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nftables
    fi
    prepare "$b" >/dev/null
    [[ -d /usr/local/sbin ]] || install -d -m 0755 /usr/local/sbin
    tmp=$(mktemp -d)
    trap 'rm -f -- "$tmp/program" "$tmp/unit"; rmdir "$tmp"' EXIT
    install -m 0755 "$0" "$tmp/program"
    cat > "$tmp/unit" <<EOF
# Wukong NetGuard | https://wukongvps.cloud
[Unit]
Description=Wukong NetGuard ($b)
After=nftables.service
Before=incus.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$bin apply $b
ExecReload=$bin apply $b
ExecStop=$bin clear
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    install -m 0755 "$tmp/program" "$bin"
    install -m 0644 "$tmp/unit" "$unit"
    systemctl daemon-reload
    systemctl enable "$name.service"
    systemctl reload-or-restart "$name.service"
    echo "已开启 BT 拦截 · 网桥 $b · 管理命令 $name"
    stats
}
menu() {
    banner
    echo "1. 安装并开启 BT 拦截"
    echo "2. 开启 BT 拦截"
    echo "3. 关闭 BT 拦截"
    echo "4. 查看拦截统计"
    echo "5. 卸载"
    echo "0. 退出"
    local choice answer
    read -rp '请选择 [1] ' choice
    case ${choice:-1} in
        1) read -rp '小鸡网桥 [incusbr0] ' answer; setup "${answer:-incusbr0}" ;;
        2) main enable ;;
        3) main disable ;;
        4) stats ;;
        5) read -rp '确认卸载？[y/N] ' answer; if [[ $answer == [yY] ]]; then main uninstall; fi ;;
        0) return ;;
        *) die '无效选项' ;;
    esac
}
main() {
    case ${1:-menu} in
        rules) rules "${2:-$bridge}"; return ;;
        help|-h|--help) echo "$name [install [BRIDGE] | enable | disable | status | uninstall | rules [BRIDGE]]"; return ;;
    esac
    (( EUID == 0 )) || die "请用 root 运行"
    case ${1:-menu} in
        menu) menu ;;
        install) banner; setup "${2:-$bridge}" ;;
        apply) apply_rules "${2:?missing bridge}" ;;
        clear) clear_rules ;;
        enable) require_install; systemctl enable "$name.service"; systemctl reload-or-restart "$name.service"; stats ;;
        disable) require_install; systemctl disable --now "$name.service"; clear_rules; echo '已关闭 BT 拦截' ;;
        status) stats ;;
        uninstall)
            require_install
            systemctl disable --now "$name.service"
            clear_rules
            rm -f -- "$unit" "$bin"
            systemctl daemon-reload
            echo '已卸载 Wukong NetGuard'
            ;;
        *) die "未知命令，使用 $name --help" ;;
    esac
}
main "$@"
