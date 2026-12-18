"""Reticulum's side of bench.sh (the `rns` package from PyPI, its own API).

    rns_bench.py serve <my ip> <peer ip>              receiver: announces, accepts every resource
    rns_bench.py send <my ip> <peer ip> <bytes> <dest hash>

`send` prints the same line as netcmp: link setup time, the link's RTT, one Resource transfer.
Each side runs its own Reticulum instance (no shared instance) with one UDPInterface.
"""
import os
import sys
import tempfile
import time

import RNS

APP = "netcmp"


def start(my_ip, peer_ip):
    d = tempfile.mkdtemp(prefix="rns-")
    with open(os.path.join(d, "config"), "w") as f:
        f.write(f"""[reticulum]
  enable_transport = False
  share_instance = No
[logging]
  loglevel = 2
[interfaces]
  [[UDP]]
    type = UDPInterface
    enabled = yes
    listen_ip = {my_ip}
    listen_port = 4242
    forward_ip = {peer_ip}
    forward_port = 4242
""")
    return RNS.Reticulum(configdir=d)


def serve(my_ip, peer_ip):
    start(my_ip, peer_ip)
    ident = RNS.Identity()
    dest = RNS.Destination(ident, RNS.Destination.IN, RNS.Destination.SINGLE, APP, "sink")

    def established(link):
        link.set_resource_strategy(RNS.Link.ACCEPT_ALL)

    dest.set_link_established_callback(established)
    with open("/root/cmp/rns-addr", "w") as f:
        f.write(RNS.hexrep(dest.hash, delimit=False))
    print("serving", RNS.hexrep(dest.hash, delimit=False), flush=True)
    while True:
        dest.announce()
        time.sleep(5)


def send(my_ip, peer_ip, size, dest_hex):
    start(my_ip, peer_ip)
    h = bytes.fromhex(dest_hex)
    t = time.time()
    if not RNS.Transport.has_path(h):
        RNS.Transport.request_path(h)
        while not RNS.Transport.has_path(h) and time.time() - t < 30:
            time.sleep(0.05)
    ident = RNS.Identity.recall(h)
    if ident is None:
        print("no path", flush=True)
        sys.exit(1)
    dest = RNS.Destination(ident, RNS.Destination.OUT, RNS.Destination.SINGLE, APP, "sink")
    t0 = time.time()
    link = RNS.Link(dest)
    while link.status != RNS.Link.ACTIVE and time.time() - t0 < 30:
        time.sleep(0.001)
    connect_ms = (time.time() - t0) * 1e3
    rtt_ms = (link.rtt or 0) * 1e3
    done = {"ok": None}

    def concluded(r):
        done["ok"] = r.status == RNS.Resource.COMPLETE

    data = os.urandom(size)
    t1 = time.time()
    RNS.Resource(data, link, callback=concluded)
    while done["ok"] is None and time.time() - t1 < 600:
        time.sleep(0.01)
    took = time.time() - t1
    mb = size / 1e6 / took if done["ok"] else 0.0
    print(f"connect_ms={connect_ms:.3f} ping_avg_ms={rtt_ms:.3f} bulk_mb_s={mb:.3f}", flush=True)
    link.teardown()
    os._exit(0)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3])
    else:
        send(sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5])
