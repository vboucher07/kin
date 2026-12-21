"""Run TCP over a pair of tunnels on a private copy of a netcmp link (Linux)."""

import argparse
import json
import os
from pathlib import Path
import signal
import statistics
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager


def run(*args, **kwargs):
    return sp.check_output(args, text=True, **kwargs).strip()


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except sp.TimeoutExpired:
            process.kill()
            process.wait()


class Host:
    def __init__(self, stack, side, mtu):
        self.side = side
        self.ip = f"10.9.0.{side}"
        self.ns = f"cmp{os.getpid()}{side}"
        self.dev = f"v{side}"
        self.stack = stack
        self.mtu = mtu
        self.daemon = None
        run("ip", "netns", "add", self.ns)
        stack.callback(run, "ip", "netns", "del", self.ns)

    def cmd(self, *args):
        return ["ip", "netns", "exec", self.ns, *args]

    def run(self, *args, **kwargs):
        return run(*self.cmd(*args), **kwargs)

    def start(self, *args):
        log = self.stack.enter_context(open(f"node{self.side}.log", "w"))
        self.daemon = sp.Popen(self.cmd(*args), stdout=log, stderr=sp.STDOUT)
        self.stack.callback(stop, self.daemon)

    def cpu_ns(self):
        if not self.daemon:
            return None  # Kernel WireGuard has no daemon to charge.
        if self.daemon.poll() is not None:
            raise RuntimeError(f"{self.ns}: tunnel exited")
        # Linux MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED): all threads, user + system.
        return time.clock_gettime_ns((~self.daemon.pid << 3) | 2)


def wait_for(test, what, timeout=15):
    deadline = time.monotonic() + timeout
    while not test():
        if time.monotonic() >= deadline:
            raise TimeoutError(what)
        time.sleep(0.05)


def wireguard(hosts, userspace, keys):
    for host, side, peer in zip(hosts, "ab", "ba"):
        # wireguard-go's control socket lives outside the network namespace.
        dev = host.tun = host.ns if userspace else "wg0"
        if userspace:
            host.start("wireguard-go", "-f", dev)
            wait_for(lambda: dev in host.run("wg", "show", "interfaces").split(), dev)
        else:
            host.run("ip", "link", "add", dev, "type", "wireguard")
        remote = 3 - host.side
        host.run("wg", "set", dev, "listen-port", "51820",
                 "private-key", keys / f"wg-{side}.key",
                 "peer", (keys / f"wg-{peer}.pub").read_text().strip(),
                 "allowed-ips", f"10.10.0.{remote}/32",
                 "endpoint", f"10.9.0.{remote}:51820")
        host.run("ip", "addr", "add", f"10.10.0.{host.side}/24", "dev", dev)
        host.run("ip", "link", "set", dev, "mtu", "1420", "up")
    return "10.10.0.2"


def nebula(hosts):
    run("nebula-cert", "ca", "-name", "netcmp")
    for host in reversed(hosts):
        name = f"bench{host.side}"
        host.tun = "neb0"
        run("nebula-cert", "sign", "-name", name, "-ip", f"10.11.0.{host.side}/24")
        lighthouse = host.side == 2
        allow = [{"port": "any", "proto": "any", "host": "any"}]
        config = {
            "pki": {"ca": "ca.crt", "cert": name + ".crt", "key": name + ".key"},
            "cipher": "aes",
            "tun": {"dev": host.tun},
            "listen": {"host": host.ip, "port": 4242},
            "static_host_map": {} if lighthouse else {"10.11.0.2": ["10.9.0.2:4242"]},
            "lighthouse": {"am_lighthouse": lighthouse, "hosts": [] if lighthouse else ["10.11.0.2"]},
            "firewall": {"inbound": allow, "outbound": allow},
        }
        Path(name + ".yml").write_text(json.dumps(config))
        host.start("nebula", "-config", name + ".yml")
    return "10.11.0.2"


def yggdrasil(hosts):
    for host in reversed(hosts):
        host.tun = "ygg0"
        config = json.loads(run("yggdrasil", "-genconf", "-json"))
        config.update(IfName=host.tun, MulticastInterfaces=[], AdminListen="none")
        config["Listen" if host.side == 2 else "Peers"] = ["tcp://10.9.0.2:9001"]
        path = Path(f"ygg{host.side}.json")
        path.write_text(json.dumps(config))
        host.start("yggdrasil", "-useconffile", path)
    return run("yggdrasil", "-useconffile", "ygg2.json", "-address")


def kin(hosts, binary, rate):
    for host, peer in zip(hosts, reversed(hosts)):
        host.tun = "kin0"
        path = Path(f"kin{host.side}.conf")
        path.write_text(f"iface bench udp bind={host.ip}:4247 broadcast=off peer={peer.ip}:4247 rate={rate}\n")
        host.start(binary, "--identity", f"{host.side}.id", "--no-daemon",
                   "--config", path, "tun", "--dev", host.tun, "--no-dns")
    dest = hosts[1]
    def addresses():
        return [a["local"] for dev in json.loads(dest.run("ip", "-j", "-6", "addr"))
                if dev["ifname"] == dest.tun for a in dev["addr_info"] if a["scope"] == "global"]
    wait_for(addresses, "Kin TUN address")
    return addresses()[0]


@contextmanager
def server(host, *args):
    proc = sp.Popen(host.cmd(*args), stdout=sp.DEVNULL)
    try:
        wait_for(lambda: host.run("ss", "-Hlnt", "sport = :5201"), "TCP listener")
        yield
    finally:
        stop(proc)


def measure(hosts, address, seconds, byte_count):
    a, b = hosts
    # Match the book's warm WireGuard connect measurement. Measure a new TCP
    # connection separately, since iperf3 uses a control and a data connection.
    listener = """import socket, sys
s = socket.create_server((sys.argv[1],5201), family=socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET)
s.accept()
"""
    client = """import socket, sys, time
s = socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET)
s.settimeout(15)
start = time.monotonic_ns()
s.connect((sys.argv[1],5201))
print((time.monotonic_ns()-start)/1e6)
"""
    with server(b, "python3", "-c", listener, address):
        connect = float(a.run("python3", "-c", client, address))
    with server(b, "iperf3", "-s", "-1", "-B", address):
        before = [h.cpu_ns() for h in hosts]
        if byte_count:
            args = ["-n", str(byte_count), "-l", str(min(byte_count, 128 * 1024))]
        else:
            args = ["-t", str(seconds)]
        proc = sp.run(a.cmd("iperf3", "-c", address, *args, "-J"),
                      stdout=sp.PIPE, text=True, timeout=None if byte_count else seconds + 60)
        after = [h.cpu_ns() for h in hosts]
    result = json.loads(proc.stdout)
    if "error" in result:
        raise RuntimeError(result["error"])
    proc.check_returncode()
    received = result["end"]["sum_received"]
    size = received["bytes"]
    if not size or received["seconds"] <= 0:
        raise RuntimeError("no payload received")
    sample = dict(connect_ms=connect, bytes=size, seconds=received["seconds"],
                  bulk_mb_s=size / received["seconds"] / 1e6)
    if before[0] is not None:
        tx, rx = [(end - start) / size for start, end in zip(before, after)]
        sample.update(sender_s_gb=tx, receiver_s_gb=rx, cpu_s_per_gb=tx+rx)
    return sample


def bench(proto, profile, seconds, runs, mtu, rate, shape, binary, keys, *, byte_count=None, cpu=False):
    seconds, runs = int(seconds), int(runs)
    if min(seconds, runs) < 1 or (byte_count is not None and byte_count < 1):
        raise ValueError("positive duration and run count required")
    binary, keys = Path(binary).absolute(), Path(keys).absolute()
    with tempfile.TemporaryDirectory(prefix="netcmp-") as work, ExitStack() as stack:
        stack.callback(os.chdir, os.getcwd())
        os.chdir(work)
        hosts = a, b = [Host(stack, side, mtu) for side in (1, 2)]
        run("ip", "link", "add", a.dev, "netns", a.ns, "type", "veth",
            "peer", "name", b.dev, "netns", b.ns)
        for h in hosts:
            h.run("ip", "link", "set", "lo", "up")
            h.run("ip", "addr", "add", h.ip + "/24", "dev", h.dev)
            h.run("ip", "link", "set", h.dev, "mtu", h.mtu, "up")
        try:
            if proto in ("wg-go", "wg-tcp"):
                address = wireguard(hosts, proto == "wg-go", keys)
            elif proto == "yggdrasil":
                address = yggdrasil(hosts)
            elif proto == "nebula":
                address = nebula(hosts)
            elif proto == "kin-tun":
                address = kin(hosts, binary, rate)
            else:
                raise ValueError(f"unknown overlay: {proto}")
            def ready():
                for h in hosts:
                    h.cpu_ns()
                return sp.call(a.cmd("ping", "-c1", "-W1", address),
                               stdout=sp.DEVNULL, stderr=sp.DEVNULL) == 0
            wait_for(ready, f"{proto} did not connect")
            for h in hosts:
                if shape:
                    h.run("tc", "qdisc", "add", "dev", h.dev, "root", "netem", *shape.split())
            tun_mtu = json.loads(a.run("ip", "-j", "link", "show", a.tun))[0]["mtu"]
            samples = []
            for _ in range(runs):
                try:
                    sample = measure(hosts, address, seconds, byte_count)
                except (RuntimeError, sp.CalledProcessError, json.JSONDecodeError) as e:
                    # A run that fails is a result too: record it and stop this series.
                    if cpu or byte_count:
                        raise
                    print(json.dumps(dict(proto=proto, profile=profile, mtu=tun_mtu,
                                          error=str(e).strip() or type(e).__name__)), flush=True)
                    break
                if cpu:
                    samples.append(sample)
                elif byte_count:
                    print("connect_ms={connect_ms:.3f} bulk_mb_s={bulk_mb_s:.6f}".format(**sample))
                else:
                    print(json.dumps(dict(proto=proto, profile=profile, mtu=tun_mtu, **sample)), flush=True)
            if cpu:
                tx, rx, total = [statistics.median(row[key] for row in samples)
                                 for key in ("sender_s_gb", "receiver_s_gb", "cpu_s_per_gb")]
                print(f"{proto}: sender {tx:.2f} s/GB  receiver {rx:.2f} s/GB  total {total:.2f} s/GB")
        except Exception:
            for log in Path(".").glob("node*.log"):
                print(log.read_text()[-1000:], file=sys.stderr)
            raise


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("proto", "profile", "seconds", "runs", "mtu", "rate", "shape", "binary", "keys"):
        parser.add_argument(name)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bytes", dest="byte_count", type=int)
    mode.add_argument("--cpu", action="store_true")
    bench(**vars(parser.parse_args()))
