"""Run with sudo python3 test.py. No packets leave the private test networks."""
import ctypes
import os
from pathlib import Path
import socket
import subprocess
import sys

libc = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNET = 0x40000000
os.chdir(Path(__file__).resolve().parent)


def check(result):
    if result != 0:
        raise OSError(ctypes.get_errno(), "network namespace operation failed")


def enter(fd):
    check(libc.setns(fd, CLONE_NEWNET))


def new_net():
    check(libc.unshare(CLONE_NEWNET))
    return os.open("/proc/self/ns/net", os.O_RDONLY)


def run(*args, data=None, fail=False):
    result = subprocess.run(args, text=True, capture_output=True, input=data)
    if bool(result.returncode) != fail:
        sys.exit(f"{args} failed test: {result.stderr} {result.stdout}")
    return result.stdout


def guard(*args, **kwargs):
    return run("bash", "netguard.sh", *args, **kwargs)


def wire(n, dev):
    fd = new_net()
    # Keep one process in the new namespace until ip has moved the veth.
    with subprocess.Popen(["cat"], stdin=subprocess.PIPE) as holder:
        try:
            enter(router)
            run("ip", "link", "add", dev, "type", "veth", "peer", "name",
                "eth0", "netns", str(holder.pid))
        finally:
            holder.stdin.close()
    for ns, name, host in [(router, dev, 1), (fd, "eth0", 2)]:
        enter(ns)
        run("ip", "addr", "add", f"192.0.{n}.{host}/24", "dev", name)
        run("ip", "-6", "addr", "add", f"fd00:{n}::{host}/64", "dev", name, "nodad")
        run("ip", "link", "set", name, "up")
    run("ip", "route", "add", "default", "via", f"192.0.{n}.1")
    run("ip", "-6", "route", "add", "default", "via", f"fd00:{n}::1")
    enter(router)
    return fd


tcp, udp = socket.SOCK_STREAM, socket.SOCK_DGRAM


def endpoint(fd, family, kind):
    enter(fd)
    sock = socket.socket(family, kind)
    sock.settimeout(2)
    return sock


def test(kind, payload, blocked, reverse=False, v6=False, port=0):
    global count
    src, dst = (right, left) if reverse else (left, right)
    n = 1 if reverse else 2
    family = socket.AF_INET6 if v6 else socket.AF_INET
    address = f"fd00:{n}::2" if v6 else f"192.0.{n}.2"
    with endpoint(dst, family, kind) as server, endpoint(src, family, kind) as client:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((address, port))
        if kind == tcp:
            server.listen()
        target = server.getsockname()
        if port == 19001:
            target = ("192.0.2.1", port)
        client.connect(target)
        receiver = server.accept()[0] if kind == tcp else server
        with receiver:
            receiver.settimeout(.28 if blocked else 2)
            client.sendall(payload)
            try:
                data = receiver.recv(2048)
            except socket.timeout:
                data = None
            if data != (None if blocked else payload):
                raise RuntimeError((blocked, payload[:24], reverse, v6, port, data))
    count += 1


def probe(state):
    global count
    active = state == "on"
    count = 0
    hello = b"\x13BitTorrent protocol" + bytes(48)
    query = b"d1:ad2:id20:" + b"A" * 20
    for direction in [True, False]:
        test(tcp, hello, active, direction)
        test(udp, b"\x01" + bytes(19) + hello, active, direction)
        test(tcp, b"GET / HTTP/1.1\r\n\r\n", False, direction)
        test(udp, b"ordinary datagram", False, direction)
    test(tcp, hello, active, reverse=True, port=19001)
    test(tcp, b"SSH-2.0-test\r\n", False, reverse=True, port=19001)
    test(udp, b"existing policy", True, port=19002)
    if active:
        test(tcp, hello, True, v6=True)
        test(tcp, b"GET /announce?info_hash=test HTTP/1.1\r\n\r\n", True)
        test(udp, bytes.fromhex("000004172710198000000000abcdef12"), True)
        test(udp, query + b"9:info_hash20:" + bytes(20), True)
        test(udp, query + b"6:target20:" + bytes(20), True, v6=True)
        test(udp, query + b"6:other", False)
        test(tcp, b"\x13BitTorrent protocoX" + bytes(48), False)
        test(tcp, b"GET /announce?other=test HTTP/1.1\r\n\r\n", False)
        test(udp, os.urandom(256), False, v6=True)
    print(f"PASS {state} · {count} packet checks")
    enter(router)


router = new_net()
run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
left = wire(1, "incusbr0")
right = wire(2, "wan")
run("nft", "-f", "-", data="""
table ip lab {
 chain port_map {
  type nat hook prerouting priority -100; policy accept;
  iifname "wan" ip daddr 192.0.2.1 tcp dport 19001 dnat to 192.0.1.2:19001
 }
 chain existing {
  type filter hook forward priority 0; policy accept;
  udp dport 19002 drop
 }
}
""")
original = run("nft", "list", "table", "ip", "lab")
run("nft", "add", "table", "inet", "wukong_netguard")
guard("apply", "incusbr0", fail=True)
guard("clear", fail=True)
run("nft", "delete", "table", "inet", "wukong_netguard")
guard("rules", "bad*", fail=True)
probe("off")
guard("apply", "otherbr")
probe("off")
guard("apply", "incusbr0")
guard("apply", "incusbr0")
probe("on")
stats = guard("status")
print(stats)
if len([s for s in stats.splitlines() if s.startswith("drop_") and int(s.split()[1])]) != 5:
    sys.exit("Missing packet counters")
guard("clear")
guard("clear")
probe("off")
if original != run("nft", "list", "table", "ip", "lab"):
    sys.exit("Unrelated table changed")
print("PASS · isolated forwarding, DNAT, ownership, reload and cleanup")
