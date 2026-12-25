"""Generate a labelled synthetic dataset: auth.log + access.log + ground truth.

The point of this generator is reproducibility. Anyone who clones the repo can
regenerate the exact same logs with the same seed and get the same detection
numbers - which is what separates a measurable project from a screenshot of a
SIEM dashboard.

    python datasets/generate.py --out datasets/sample --seed 7

Everything here is fabricated. No real host, user or address is involved; the
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are
reserved by RFC 5737 for exactly this purpose.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

BENIGN_USERS = {
    "10.20.4.11": ["ahmed.m", "mona.k"],
    "10.20.4.12": ["sara.h", "omar.t"],
    "10.20.4.13": ["youssef.a"],
    "10.20.4.14": ["nour.e", "karim.s"],
    "10.20.5.21": ["devops"],
    "10.20.5.22": ["backup"],
}
WEB_CLIENTS = ["41.32.14.8", "41.32.14.9", "156.203.7.44", "197.44.9.12", "102.40.18.3"]
NORMAL_PATHS = [
    "/", "/index.html", "/products", "/api/v1/items", "/api/v1/cart",
    "/static/app.css", "/static/app.js", "/images/logo.png", "/about",
    "/api/v1/orders", "/contact", "/favicon.ico",
]
BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
]
SCAN_PATHS = [
    "/admin.php", "/wp-login.php", "/.env", "/phpmyadmin/", "/.git/config",
    "/backup.zip", "/config.php.bak", "/server-status", "/actuator/env",
    "/xmlrpc.php", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "/cgi-bin/luci", "/solr/admin/info/system", "/manager/html", "/.aws/credentials",
    "/api/v1/users", "/api/v1/admin", "/db.sql", "/web.config", "/console",
]


def syslog_ts(ts: datetime) -> str:
    return f"{MONTH[ts.month - 1]} {ts.day:02d} {ts:%H:%M:%S}"


def web_ts(ts: datetime) -> str:
    return f"{ts.day:02d}/{MONTH[ts.month - 1]}/{ts.year}:{ts:%H:%M:%S} +0200"


class Builder:
    def __init__(self, start: datetime, rng: random.Random):
        self.start = start
        self.rng = rng
        self.auth: list[str] = []
        self.web: list[str] = []
        self.scenarios: list[dict] = []

    # --- writers -------------------------------------------------------
    def _auth(self, ts, host, proc, pid, msg):
        self.auth.append(f"{syslog_ts(ts)} {host} {proc}[{pid}]: {msg}")

    def fail(self, ts, ip, user, host="web01"):
        self._auth(ts, host, "sshd", self.rng.randint(1000, 32000),
                   f"Failed password for {'invalid user ' if user not in sum(BENIGN_USERS.values(), []) else ''}{user} from {ip} port {self.rng.randint(30000, 65000)} ssh2")

    def success(self, ts, ip, user, host="web01"):
        self._auth(ts, host, "sshd", self.rng.randint(1000, 32000),
                   f"Accepted password for {user} from {ip} port {self.rng.randint(30000, 65000)} ssh2")

    def http(self, ts, ip, path, status=200, ua=None, method="GET", size=None):
        ua = ua or self.rng.choice(BROWSER_UAS)
        size = size if size is not None else self.rng.randint(180, 24000)
        self.web.append(
            f'{ip} - - [{web_ts(ts)}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'
        )

    # --- benign --------------------------------------------------------
    def benign_auth(self, days_hours=24):
        users = sum(BENIGN_USERS.values(), [])
        for hour in range(days_hours):
            day = self.start + timedelta(hours=hour)
            for ip, accts in BENIGN_USERS.items():
                if day.hour < 7 or day.hour > 19:
                    continue
                for user in accts:
                    if self.rng.random() < 0.45:
                        continue
                    ts = day.replace(minute=self.rng.randint(0, 59), second=self.rng.randint(0, 59))
                    if self.rng.random() < 0.04:
                        self.fail(ts, ip, user)
                        ts = ts + timedelta(seconds=self.rng.randint(4, 40))
                    self.success(ts, ip, user)
        # occasional real user typos, spread thin
        for _ in range(25):
            ts = self.start + timedelta(minutes=self.rng.randint(0, days_hours * 60))
            if 7 <= ts.hour <= 19:
                ip = self.rng.choice(list(BENIGN_USERS))
                self.fail(ts, ip, self.rng.choice(BENIGN_USERS[ip]))

    def benign_web(self, days_hours=24):
        for _ in range(4200):
            ts = self.start + timedelta(seconds=self.rng.randint(0, days_hours * 3600))
            if ts.hour < 6 or ts.hour > 22:
                continue
            ip = self.rng.choice(WEB_CLIENTS)
            path = self.rng.choice(NORMAL_PATHS)
            status = 200 if self.rng.random() > 0.08 else self.rng.choice([301, 304, 404])
            self.http(ts, ip, path, status)
        # uptime monitor
        for i in range(days_hours * 12):
            ts = self.start + timedelta(minutes=5 * i)
            self.http(ts, "10.20.9.5", "/health", 200,
                      ua="kube-probe/1.29", size=17)

    def noise(self):
        for _ in range(400):
            ts = self.start + timedelta(seconds=self.rng.randint(0, 86400))
            self._auth(ts, "web01", "CRON", self.rng.randint(1000, 32000),
                       f"(root) CMD (/usr/lib/sysstat/sa1 1 1)")
            self._auth(ts, "web01", "systemd", 1, "Started Daily apt download activities.")

    # --- attacks -------------------------------------------------------
    def ssh_bruteforce(self, sid, ip, users, attempts, minutes, start_hour=2):
        t0 = self.start + timedelta(hours=start_hour, minutes=self.rng.randint(0, 40))
        step = (minutes * 60) / attempts
        for i in range(attempts):
            ts = t0 + timedelta(seconds=step * i)
            self.fail(ts, ip, self.rng.choice(users), host="bastion")
        self.scenarios.append({
            "id": sid, "technique": "T1110.001", "entity": ip,
            "label": f"{attempts} failed SSH logins against {', '.join(users)} in {minutes} min",
            "expected_rule": "SSH-001",
        })

    def brute_then_success(self, sid, ip, user, attempts=25):
        t0 = self.start + timedelta(hours=13, minutes=10)
        for i in range(attempts):
            self.fail(t0 + timedelta(seconds=20 * i), ip, user, host="bastion")
        self.success(t0 + timedelta(seconds=20 * attempts + 15), ip, user, host="bastion")
        self.scenarios.append({
            "id": sid + "-brute", "technique": "T1110.001", "entity": ip,
            "label": "Brute force preceding a successful login",
            "expected_rule": "SSH-001",
        })
        self.scenarios.append({
            "id": sid + "-breach", "technique": "T1078", "entity": ip,
            "label": f"Successful authentication as '{user}' after {attempts} failures",
            "expected_rule": "SSH-003",
        })

    def credential_stuffing(self, sid, ip, attempts=90, users=30):
        t0 = self.start + timedelta(hours=4, minutes=5)
        pool = [f"user{i:02d}" for i in range(users)] + ["admin", "test", "info"]
        for i in range(attempts):
            self.fail(t0 + timedelta(seconds=5 * i), ip, self.rng.choice(pool), host="bastion")
        self.scenarios.append({
            "id": sid + "-brute", "technique": "T1110.001", "entity": ip,
            "label": "Same burst also meets the brute-force threshold",
            "expected_rule": "SSH-001",
        })
        self.scenarios.append({
            "id": sid, "technique": "T1110.004", "entity": ip,
            "label": f"{attempts} failures across {len(pool)} usernames in under 8 minutes",
            "expected_rule": "SSH-002",
        })

    def password_spraying(self, sid, ip, hours=8):
        """Low and slow across many accounts: every rate-based rule misses it."""
        t0 = self.start + timedelta(hours=8, minutes=47)
        targets = [f"staff{i:02d}" for i in range(1, 46)]
        for i, user in enumerate(targets):
            ts = t0 + timedelta(minutes=10 * i + self.rng.randint(0, 120))
            self.fail(ts, ip, user, host="bastion")
        self.scenarios.append({
            "id": sid, "technique": "T1110.003", "entity": ip,
            "label": f"Password spraying: one attempt against each of {len(targets)} accounts over {hours} hours",
            "expected_rule": "ML-001",
        })

    def web_scan(self, sid, ip, requests=220):
        t0 = self.start + timedelta(hours=6, minutes=20)
        for i in range(requests):
            ts = t0 + timedelta(seconds=self.rng.uniform(0, 360))
            path = self.rng.choice(SCAN_PATHS) + (f"?id={self.rng.randint(1, 999)}" if self.rng.random() < 0.5 else "")
            self.http(ts, ip, path, self.rng.choice([404, 404, 404, 403, 200]), ua="Mozilla/5.0 (compatible; Nmap Scripting Engine)")
        self.scenarios.append({
            "id": sid, "technique": "T1595.002", "entity": ip,
            "label": f"{requests} requests over {len(SCAN_PATHS)}+ probe paths, mostly 404",
            "expected_rule": "WEB-001",
        })

    def web_exploit(self, sid, ip, payloads, technique="T1190"):
        t0 = self.start + timedelta(hours=13, minutes=44)
        for i, path in enumerate(payloads):
            self.http(t0 + timedelta(seconds=40 * i), ip, path, 500)
        self.scenarios.append({
            "id": sid, "technique": technique, "entity": ip,
            "label": "Exploitation payloads in request path/query",
            "expected_rule": "WEB-002",
        })

    def off_hours_login(self, sid, ip, user):
        ts = self.start + timedelta(hours=3, minutes=12)
        self.success(ts, ip, user, host="bastion")
        self.scenarios.append({
            "id": sid, "technique": "T1078", "entity": user,
            "label": f"'{user}' authenticated at 03:12 from {ip}",
            "expected_rule": "AUTH-001",
        })

    def new_source(self, sid, ip, user):
        ts = self.start + timedelta(hours=15, minutes=30)
        self.success(ts, ip, user)
        self.scenarios.append({
            "id": sid, "technique": "T1078.004", "entity": ip,
            "label": f"'{user}' authenticated from a never-before-seen address",
            "expected_rule": "AUTH-002",
        })

    def write(self, out: Path):
        out.mkdir(parents=True, exist_ok=True)
        (out / "auth.log").write_text("\n".join(sorted(self.auth)) + "\n", encoding="utf-8")
        (out / "access.log").write_text("\n".join(sorted(self.web)) + "\n", encoding="utf-8")
        payload = {
            "description": "Synthetic 24-hour dataset with injected, labelled attack scenarios.",
            "window_start": self.start.isoformat(),
            "seed": self.rng.seed if isinstance(self.rng.seed, int) else None,
            "scenarios": self.scenarios,
        }
        (out / "ground_truth.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def build(out: Path, seed: int = 7) -> Builder:
    rng = random.Random(seed)
    b = Builder(datetime(2026, 12, 24, 0, 0, 0), rng)

    b.benign_auth()
    b.benign_web()
    b.noise()

    b.ssh_bruteforce("ssh-brute-1", "203.0.113.45", ["root", "admin", "oracle", "postgres"], 140, 12, start_hour=2)
    b.ssh_bruteforce("ssh-brute-2", "198.51.100.23", ["ubuntu"], 60, 6, start_hour=5)
    b.brute_then_success("ssh-breach", "192.0.2.77", "backup")
    b.credential_stuffing("cred-stuffing-1", "203.0.113.99")
    b.password_spraying("spray-1", "203.0.113.180")
    b.web_scan("web-scan-1", "198.51.100.140")
    b.web_exploit("web-sqli-1", "192.0.2.201", [
        "/product.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
        "/search?q=1'%20OR%20'1'='1",
        "/api/v1/items?id=1;SELECT%20*%20FROM%20information_schema.tables",
        "/login?user=admin'--",
        "/product.php?id=1%20AND%20SLEEP(5)",
    ])
    b.web_exploit("web-traversal-1", "192.0.2.202", [
        "/download?file=../../../../etc/passwd",
        "/download?file=..%2F..%2F..%2Fetc%2Fpasswd",
        "/view?page=../../win.ini",
        "/assets/../../../etc/passwd",
    ])
    b.off_hours_login("off-hours-1", "198.51.100.55", "ahmed.m")
    b.new_source("new-source-1", "192.0.2.88", "sara.h")

    b.write(out)
    return b


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate the labelled synthetic dataset.")
    ap.add_argument("--out", default="datasets/sample")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    b = build(Path(args.out), args.seed)
    print(f"wrote {len(b.auth)} auth lines, {len(b.web)} web lines, "
          f"{len(b.scenarios)} labelled scenarios to {args.out}")


if __name__ == "__main__":
    main()
