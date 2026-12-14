"""Generate a realistic fake auth.log so you can test detector.py on any computer."""
import random
from datetime import datetime, timedelta

random.seed(7)
start = datetime(2026, 12, 14, 8, 0, 0)
lines = []


def add(ts, msg):
    pid = random.randint(1000, 9999)
    lines.append((ts, f"{ts:%b %d %H:%M:%S} web01 sshd[{pid}]: {msg}"))


# Normal users logging in, with the occasional typo
for user, ip in [("njuke", "192.168.1.20"), ("admin", "192.168.1.5"), ("deploy", "10.0.0.12")]:
    for _ in range(6):
        t = start + timedelta(minutes=random.randint(0, 600))
        if random.random() < 0.3:
            add(t, f"Failed password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")
        add(t + timedelta(seconds=20),
            f"Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")

# Attack 1: brute force against root that never gets in
t = start + timedelta(hours=2)
for _ in range(40):
    t += timedelta(seconds=random.randint(2, 8))
    add(t, f"Failed password for root from 203.0.113.45 port {random.randint(40000, 60000)} ssh2")

# Attack 2: password spraying across many usernames
t = start + timedelta(hours=4)
for user in ["admin", "test", "oracle", "ubuntu", "guest", "pi", "support", "backup"]:
    t += timedelta(seconds=random.randint(10, 30))
    add(t, f"Failed password for invalid user {user} from 198.51.100.77 port "
           f"{random.randint(40000, 60000)} ssh2")

# Attack 3: brute force that SUCCEEDS (the one to escalate)
t = start + timedelta(hours=6)
for _ in range(12):
    t += timedelta(seconds=random.randint(3, 10))
    add(t, f"Failed password for deploy from 45.83.64.9 port {random.randint(40000, 60000)} ssh2")
add(t + timedelta(seconds=5), "Accepted password for deploy from 45.83.64.9 port 51234 ssh2")

with open("sample_auth.log", "w") as f:
    f.write("\n".join(l for _, l in sorted(lines)) + "\n")
print(f"Wrote sample_auth.log ({len(lines)} lines)")
