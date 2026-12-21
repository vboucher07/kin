"""Check the raw iperf3 samples and refresh the two published overlay tables."""

import argparse
from collections import defaultdict
import json
from math import floor, isclose, isfinite, log10
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
DOCS = HERE.parents[1] / "docs"
NAMES = {
    "kin-tun": "Kin TUN",
    "wg-tcp": "Kernel WireGuard",
    "wg-go": "wireguard-go",
    "nebula": "Nebula",
    "yggdrasil": "Yggdrasil",
}
PROFILES = {
    "lan": "1 Gbit/s, 0.25 ms RTT",
    "local": "No link limit",
    "jumbo": "No limit, 9,000-byte veth MTU",
    "wan": "100 Mbit/s, 40 ms RTT",
    "wan1": "100 Mbit/s, 40 ms RTT, 1% loss",
    "wan5": "100 Mbit/s, 40 ms RTT, 5% loss",
    "wan10": "100 Mbit/s, 40 ms RTT, 10% loss",
    "jitter": "0–10 ms jitter each way",
    "radio": "1 Mbit/s, 100 ms RTT, 2% loss",
    "mp": "First path, 100 Mbit/s, 10 ms RTT",
}
METRICS = ("bulk_mb_s", "connect_ms", "sender_s_gb", "receiver_s_gb", "cpu_s_per_gb")


def number(x):
    """Three significant digits, without exponents."""
    if x >= 100:
        return f"{x:.0f}"
    return f"{x:.{max(0, 2 - floor(log10(x)))}f}"


def summary(lines):
    groups = defaultdict(list)
    for i, line in enumerate(lines, 1):
        sample = json.loads(line)
        profile, proto = sample["profile"], sample["proto"]
        if profile not in PROFILES or proto not in NAMES:
            raise ValueError(f"line {i}: unexpected benchmark {profile}/{proto}")
        if "error" in sample:
            groups[profile, proto].append(sample)
            continue
        fields = METRICS[:2] if proto == "wg-tcp" else METRICS
        for key in ("seconds", "bytes", *fields):
            if not isfinite(sample[key]) or sample[key] <= 0:
                raise ValueError(f"line {i}: invalid {key}")
        if not isclose(sample["bulk_mb_s"], sample["bytes"] / sample["seconds"] / 1e6):
            raise ValueError(f"line {i}: inconsistent throughput")
        if proto != "wg-tcp" and not isclose(
            sample["cpu_s_per_gb"], sample["sender_s_gb"] + sample["receiver_s_gb"]
        ):
            raise ValueError(f"line {i}: inconsistent CPU time")
        groups[profile, proto].append(sample)

    data = {}
    for profile in PROFILES:
        data[profile] = {}
        for proto in NAMES:
            runs = groups[profile, proto]
            if any("error" in r for r in runs):
                # A failed run: the cell says so (the book's text gives the reason).
                data[profile][proto] = ["fails"] * len(METRICS)
                continue
            if len(runs) != 3:
                raise ValueError(f"{profile}/{proto}: expected three runs, got {len(runs)}")
            if len({r["mtu"] for r in runs}) != 1:
                raise ValueError(f"{profile}/{proto}: inconsistent tunnel MTU")
            data[profile][proto] = [
                number(median(r[key] for r in runs)) if key in runs[0] else "—"
                for key in METRICS
            ]
    return data


def book(data):
    titles = ["TCP throughput in MB/s", "TCP connect time in ms",
              "CPU seconds per GB at the sender / receiver / both ends"]
    lines = []
    for index, title in enumerate(titles):
        protos = [key for key in NAMES if index != 2 or key != "wg-tcp"]
        lines += [f"#### {title}", "", "| Profile | " + " | ".join(NAMES[p] for p in protos) + " |",
                  "|---|" + "---:|" * len(protos)]
        for profile, label in PROFILES.items():
            values = [data[profile][proto] for proto in protos]
            cells = [v[index] if index < 2 or v[0] == "fails" else " / ".join(v[2:])
                     for v in values]
            lines.append(f"| {label} | " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines)


def site(data):
    lines = ["  const overlays = ["]
    for profile, label in PROFILES.items():
        rows = [[name, *data[profile][proto]] for proto, name in NAMES.items()]
        lines.append("    " + json.dumps([label, rows], ensure_ascii=False) + ",")
    return "\n".join([*lines, "  ];"])


def update(path, marker, content, check):
    old = path.read_text()
    start, end = [marker.format(x) for x in ("begin", "end")]
    left, right = old.split(start)
    _, right = right.split(end)
    new = left + start + "\n" + content + "\n" + end + right
    if check:
        if old != new:
            raise SystemExit(f"{path} is out of date")
    else:
        path.write_text(new)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the tables differ")
    args = parser.parse_args()
    with (HERE / "overlay-results.jsonl").open() as source:
        data = summary(source)
    update(DOCS / "book/src/comparison.md", "<!-- overlays {} -->", book(data), args.check)
    update(DOCS / "site/index.html", "  // overlays {}", site(data), args.check)
