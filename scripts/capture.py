#!/usr/bin/env python3
"""Captures the frames on one Linux interface into a classic pcap file, for `kin dump`, on hosts
without tcpdump. Root only (AF_PACKET). Standard library only.

    capture.py <interface> <out.pcap> [--snap BYTES] [--udp-port P]

Runs until SIGTERM or SIGINT, then flushes and exits. `--udp-port` keeps only IPv4/IPv6 UDP frames to
or from that port.
"""
import signal
import socket
import struct
import sys
import time


def main():
    args = sys.argv[1:]
    if len(args) < 2:
        sys.exit(__doc__)
    iface, out = args[0], args[1]
    snap, port = 65535, None
    rest = args[2:]
    while rest:
        flag, val, rest = rest[0], rest[1], rest[2:]
        if flag == "--snap":
            snap = int(val)
        elif flag == "--udp-port":
            port = int(val)
        else:
            sys.exit(f"unknown option {flag}")

    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((iface, 0))
    s.settimeout(0.2)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    n = 0
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snap, 1))  # Ethernet
        while not stop:
            try:
                frame = s.recv(65535)
            except socket.timeout:
                continue
            if port is not None and port not in (udp_port(frame), udp_port(frame, 2)):
                continue
            t = time.time()
            kept = frame[:snap]
            f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(kept), len(frame)) + kept)
            n += 1
    print(f"capture.py: {n} frames from {iface} in {out}", file=sys.stderr)


def udp_port(frame, which=0):
    """The UDP source (`which` = 0) or destination (2) port of an Ethernet frame, or None."""
    if len(frame) < 14:
        return None
    et = struct.unpack("!H", frame[12:14])[0]
    ip = frame[14:]
    if et == 0x0800 and len(ip) >= 20 and ip[9] == 17:
        l4 = ip[(ip[0] & 0x0F) * 4:]
    elif et == 0x86DD and len(ip) >= 40 and ip[6] == 17:
        l4 = ip[40:]
    else:
        return None
    return struct.unpack("!H", l4[which:which + 2])[0] if len(l4) >= 4 else None


if __name__ == "__main__":
    main()
