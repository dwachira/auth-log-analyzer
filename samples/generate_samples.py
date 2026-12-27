"""Builds the synthetic sample logs in this folder.

All names are invented and every public address comes from the
documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24,
so nothing here points at a real person or network.

Run:  python3 generate_samples.py
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(2026)
HERE = Path(__file__).parent
STAFF = ["akinyi", "kamau", "wanjiru", "otieno", "njeri", "mutua", "chebet", "barasa"]
SPRAY_NAMES = ["admin", "test", "akinyi", "kamau", "wanjiru", "otieno", "njeri",
               "mutua", "chebet", "barasa", "support", "finance"]


def syslog(ts, host, pid, msg):
    return f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')} {host} sshd[{pid}]: {msg}"


def linux_log():
    lines = []
    pid = 3000
    days = [datetime(2026, 12, 18), datetime(2026, 12, 19), datetime(2026, 12, 20)]
    for day in days:
        for user in STAFF:
            for _ in range(random.randint(1, 3)):
                ts = day + timedelta(hours=random.randint(7, 17), minutes=random.randint(0, 59),
                                     seconds=random.randint(0, 59))
                host = random.choice(["web01", "files01"])
                ip = f"10.10.{random.randint(1, 6)}.{random.randint(10, 250)}"
                pid += 1
                if random.random() < 0.15:
                    lines.append((ts, syslog(ts, host, pid, f"Failed password for {user} from {ip} port {random.randint(40000, 65000)} ssh2")))
                    ts += timedelta(seconds=random.randint(5, 20))
                lines.append((ts, syslog(ts, host, pid, f"Accepted password for {user} from {ip} port {random.randint(40000, 65000)} ssh2")))
        for hour in (9, 13, 17):
            ts = day + timedelta(hours=hour, minutes=5)
            pid += 1
            lines.append((ts, syslog(ts, "web01", pid, "Accepted publickey for deploy from 192.0.2.10 port 40122 ssh2: ED25519 SHA256:q7Vb2sample")))

    # Brute force against root and common names, early on 19 December
    ts = datetime(2026, 12, 19, 1, 12, 4)
    for i in range(48):
        user = random.choice(["root", "root", "invalid user admin", "invalid user ubuntu"])
        pid += 1
        lines.append((ts, syslog(ts, "web01", pid, f"Failed password for {user} from 203.0.113.45 port {random.randint(30000, 60000)} ssh2")))
        ts += timedelta(seconds=random.randint(4, 12))

    # Password spray, one attempt per account, afternoon of 19 December
    ts = datetime(2026, 12, 19, 14, 5, 10)
    for name in SPRAY_NAMES:
        prefix = "" if name in STAFF else "invalid user "
        pid += 1
        lines.append((ts, syslog(ts, "files01", pid, f"Failed password for {prefix}{name} from 198.51.100.77 port {random.randint(30000, 60000)} ssh2")))
        ts += timedelta(seconds=random.randint(70, 110))

    # Repeated failures then a success, late on 20 December
    ts = datetime(2026, 12, 20, 22, 35, 2)
    for _ in range(7):
        pid += 1
        lines.append((ts, syslog(ts, "web01", pid, f"Failed password for otieno from 203.0.113.99 port {random.randint(30000, 60000)} ssh2")))
        ts += timedelta(seconds=random.randint(30, 60))
    pid += 1
    lines.append((ts, syslog(ts, "web01", pid, "Accepted password for otieno from 203.0.113.99 port 51544 ssh2")))

    # One legitimate night login
    ts = datetime(2026, 12, 18, 2, 13, 40)
    lines.append((ts, syslog(ts, "files01", pid + 1, "Accepted publickey for kamau from 10.10.2.15 port 50122 ssh2: RSA SHA256:k3Ysample")))

    # Noise the parser must skip
    noise_ts = datetime(2026, 12, 19, 9, 0, 0)
    lines.append((noise_ts, f"Dec 19 09:00:00 web01 CRON[{pid + 2}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
    lines.append((noise_ts, f"Dec 19 09:00:01 web01 sshd[{pid + 3}]: Invalid user admin from 203.0.113.45 port 51122"))

    lines.sort(key=lambda x: x[0])
    (HERE / "auth.log").write_text("\n".join(line for _, line in lines) + "\n")


def windows_csv():
    rows = []
    for day in (datetime(2026, 12, 18), datetime(2026, 12, 19), datetime(2026, 12, 20)):
        for user in STAFF:
            for _ in range(random.randint(2, 4)):
                ts = day + timedelta(hours=random.randint(7, 17), minutes=random.randint(0, 59),
                                     seconds=random.randint(0, 59))
                ip = f"10.10.{random.randint(1, 6)}.{random.randint(10, 250)}"
                if random.random() < 0.1:
                    rows.append([ts, "DC01", 4625, user, ip, 3])
                    ts += timedelta(seconds=15)
                rows.append([ts, "DC01", 4624, user, ip, random.choice([2, 3, 3, 3])])
    ts = datetime(2026, 12, 20, 3, 30, 12)
    for _ in range(25):
        rows.append([ts, "DC01", 4625, random.choice(["administrator", "administrator", "admin"]), "203.0.113.80", 10])
        ts += timedelta(seconds=random.randint(6, 14))
    rows.sort(key=lambda r: r[0])
    with open(HERE / "windows-security.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["TimeCreated", "Computer", "EventID", "TargetUserName", "IpAddress", "LogonType"])
        for r in rows:
            w.writerow([r[0].strftime("%Y-%m-%dT%H:%M:%S")] + r[1:])


if __name__ == "__main__":
    linux_log()
    windows_csv()
    print("Wrote auth.log and windows-security.csv")
