# Wukong NetGuard

**NAT VPS 母鸡一键开启 BT 拦截。** 在宿主机安装一次，网桥下的小鸡无需安装软件。规则由 Linux 内核执行，无需额外常驻进程，也无需接入管理面板。

[访问 Wukong VPS · wukongvps.cloud](https://wukongvps.cloud) · [查看安装脚本](netguard.sh) · [查看测试](test.py)

## 快速开始

适用于 **Debian 12+ / Ubuntu 22.04 LTS+**，需要 systemd、Linux 网桥和支持 nftables 的内核。以 root 登录母鸡，确认小鸡网桥是 `incusbr0`，然后执行一行命令。

```bash
(set -e; f=$(mktemp); trap 'rm -f "$f"' EXIT; curl -fsSL https://raw.githubusercontent.com/suzhen1866-commits/wukong-netguard/main/netguard.sh -o "$f"; bash "$f" install)
```

安装需要 curl。缺少 nft 时脚本会通过 apt 安装 nftables。安装后立即开启 BT 拦截，重启自动加载。欢迎到 [Wukong VPS](https://wukongvps.cloud) 体验 NAT VPS。

### 自定义网桥

可先用 `ip -br link show type bridge` 核对网桥名。下例指定 `br0`，请替换为实际承载小鸡流量的网桥。再次安装会更新当前配置，一次管理一个网桥。

```bash
curl -fsSLo netguard.sh https://raw.githubusercontent.com/suzhen1866-commits/wukong-netguard/main/netguard.sh
bash netguard.sh rules br0     # 仅预览规则
bash netguard.sh install br0
```

## 日常管理

执行 `wukong-netguard` 打开中文菜单，也可以直接使用命令。

| 命令 | 功能 |
| --- | --- |
| `wukong-netguard status` | 查看网桥及各类拦截统计 |
| `wukong-netguard disable` | 关闭拦截并取消开机加载 |
| `wukong-netguard enable` | 开启拦截并恢复开机加载 |
| `wukong-netguard uninstall` | 移除本工具的规则、服务和管理脚本 |

统计按命中的数据包和字节累计，包含重传。重新加载规则或重启后计数从零开始。

## 工作方式

- 在指定网桥的 IPv4 / IPv6 双向转发路径检查 TCP 和 UDP。按单个数据包中的协议特征匹配，覆盖常见 BT 握手、µTP、HTTP / UDP Tracker 和 DHT 查询。命中即丢包，其余流量继续经过已有策略。
- 使用独立的 `inet wukong_netguard` 表，挂载于 `forward`，优先级 `-10`。保留现有 Incus、NAT、端口映射和宿主机管理规则。支持内核 DNAT，宿主机本地代理及绕过该转发路径的流量不在检查范围内。
- 管理命令位于 `/usr/local/sbin/wukong-netguard`，服务文件位于 `/etc/systemd/system/wukong-netguard.service`。服务加载完成后显示 `active (exited)` 属于正常状态。若其他工具清空了整套规则，执行 `wukong-netguard enable` 重新加载。

## 本地测试

在支持网络命名空间的 Linux 测试机上安装 Python 3、iproute2、procps 和 nftables。在项目目录以 root 执行 `python3 test.py`。测试创建临时网络命名空间，用合成报文核对转发、端口映射、拦截统计和规则清理。无需接入外部 BT 网络。
