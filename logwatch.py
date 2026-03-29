#!/usr/bin/env python3
"""
LogWatch - SOC Log Analyzer
Parses Linux auth logs, web server logs, and syslog to detect
security threats: brute force, credential stuffing, privilege
escalation, web attacks, and suspicious behavior.
"""

import argparse
import gzip
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path


# ── Thresholds ────────────────────────────────────────────────────────────────

BRUTE_FORCE_THRESHOLD   = 5    # failed logins from same IP within window
SPRAY_THRESHOLD         = 3    # failed logins targeting many users from same IP
RECON_THRESHOLD         = 10   # invalid user attempts from same IP
WEB_SCAN_THRESHOLD      = 20   # 4xx errors from same IP
WINDOW_MINUTES          = 10   # time window for rate-based detections

# ── Regex patterns ────────────────────────────────────────────────────────────

# auth.log / secure
RE_FAILED_PASS   = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*Failed password for (?:invalid user )?(\S+) from ([\d.]+)')
RE_ACCEPTED      = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*Accepted (?:password|publickey) for (\S+) from ([\d.]+)')
RE_INVALID_USER  = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*Invalid user (\S+) from ([\d.]+)')
RE_SUDO          = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*sudo.*:\s+(\S+)\s+:.*COMMAND=(.*)')
RE_SUDO_FAIL     = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*sudo.*authentication failure.*user=(\S+)')
RE_NEW_USER      = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*useradd.*new user: name=(\S+)')
RE_PASSWD_CHANGE = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*passwd.*password changed for (\S+)')
RE_ROOT_LOGIN    = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*Accepted.*for root from ([\d.]+)')
RE_DISCONNECT    = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*Disconnected from.*authenticating user (\S+) ([\d.]+)')
RE_SCAN_DETECTED = re.compile(
    r'(\w+\s+\d+\s[\d:]+).*Did not receive identification string from ([\d.]+)')

# Apache / Nginx access log (Combined Log Format)
RE_WEB_ACCESS = re.compile(
    r'([\d.]+) - - \[(.+?)\] "(\w+) (\S+) HTTP/[\d.]+" (\d{3}) (\d+|-)')

# Common web attack patterns
WEB_ATTACK_PATTERNS = {
    "SQLi":           re.compile(r"(?i)(union.*select|select.*from|'.*or.*'|1=1|;drop|--\s)", re.IGNORECASE),
    "XSS":            re.compile(r"(?i)(<script|onerror=|javascript:|onload=)", re.IGNORECASE),
    "Path Traversal": re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e)", re.IGNORECASE),
    "RCE Attempt":    re.compile(r"(?i)(;(id|whoami|uname|cat /etc|wget|curl)|`id`|\$\(id\))", re.IGNORECASE),
    "Scanner":        re.compile(r"(?i)(nikto|sqlmap|nmap|masscan|zgrab|dirbuster|gobuster|hydra)", re.IGNORECASE),
    "Shell Upload":   re.compile(r"(?i)(\.php\?cmd=|shell\.php|c99\.php|r57\.php|eval\(base64)", re.IGNORECASE),
}

SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEV_COLORS = {
    "CRITICAL": "\033[91m",  # red
    "HIGH":     "\033[93m",  # yellow
    "MEDIUM":   "\033[94m",  # blue
    "LOW":      "\033[96m",  # cyan
    "INFO":     "\033[37m",  # gray
    "RESET":    "\033[0m",
}


# ── Alert ─────────────────────────────────────────────────────────────────────

class Alert:
    def __init__(self, severity, category, message, src_ip=None, user=None, count=1):
        self.severity = severity
        self.category = category
        self.message  = message
        self.src_ip   = src_ip
        self.user     = user
        self.count    = count
        self.time     = datetime.now().isoformat()

    def to_dict(self):
        return {k: v for k, v in {
            "severity": self.severity,
            "category": self.category,
            "message":  self.message,
            "src_ip":   self.src_ip,
            "user":     self.user,
            "count":    self.count,
        }.items() if v is not None}


alerts = []

def alert(severity, category, message, src_ip=None, user=None, count=1):
    alerts.append(Alert(severity, category, message, src_ip, user, count))


# ── File reader ───────────────────────────────────────────────────────────────

def read_log(path):
    path = Path(path)
    if not path.exists():
        print(f"  [!] File not found: {path}")
        return []
    opener = gzip.open if str(path).endswith(".gz") else open
    try:
        with opener(path, "rt", errors="replace") as f:
            return f.readlines()
    except Exception as e:
        print(f"  [!] Cannot read {path}: {e}")
        return []


# ── Auth log analysis ─────────────────────────────────────────────────────────

def analyze_auth(lines):
    failed_by_ip      = defaultdict(list)   # ip -> [timestamps]
    failed_by_user    = defaultdict(set)    # ip -> {users}
    invalid_by_ip     = defaultdict(int)
    successful_logins = []
    sudo_commands     = []
    sudo_failures     = []
    new_users         = []
    root_logins       = []
    scan_attempts     = []

    for line in lines:
        m = RE_FAILED_PASS.search(line)
        if m:
            ts, user, ip = m.groups()
            failed_by_ip[ip].append(ts)
            failed_by_user[ip].add(user)
            continue

        m = RE_INVALID_USER.search(line)
        if m:
            ts, user, ip = m.groups()
            invalid_by_ip[ip] += 1
            failed_by_ip[ip].append(ts)
            failed_by_user[ip].add(user)
            continue

        m = RE_ACCEPTED.search(line)
        if m:
            ts, user, ip = m.groups()
            successful_logins.append((ts, user, ip))
            continue

        m = RE_SUDO.search(line)
        if m:
            ts, user, cmd = m.groups()
            sudo_commands.append((ts, user, cmd.strip()))
            continue

        m = RE_SUDO_FAIL.search(line)
        if m:
            sudo_failures.append(m.groups())
            continue

        m = RE_NEW_USER.search(line)
        if m:
            new_users.append(m.groups())
            continue

        m = RE_ROOT_LOGIN.search(line)
        if m:
            ts, ip = m.groups()
            root_logins.append((ts, ip))
            continue

        m = RE_SCAN_DETECTED.search(line)
        if m:
            scan_attempts.append(m.group(2))
            continue

    # ── Brute force detection ─────────────────────────────────────────────────
    for ip, timestamps in failed_by_ip.items():
        count = len(timestamps)
        if count >= BRUTE_FORCE_THRESHOLD:
            sev = "CRITICAL" if count >= 50 else "HIGH" if count >= 20 else "MEDIUM"
            alert(sev, "Brute Force",
                  f"{count} failed SSH login attempts from {ip}",
                  src_ip=ip, count=count)

    # ── Password spray ────────────────────────────────────────────────────────
    for ip, users in failed_by_user.items():
        if len(users) >= SPRAY_THRESHOLD:
            alert("HIGH", "Password Spray",
                  f"Failed logins targeting {len(users)} different users from {ip}: "
                  f"{', '.join(list(users)[:5])}{'...' if len(users)>5 else ''}",
                  src_ip=ip, count=len(users))

    # ── Recon / invalid users ─────────────────────────────────────────────────
    for ip, count in invalid_by_ip.items():
        if count >= RECON_THRESHOLD:
            alert("MEDIUM", "User Enumeration",
                  f"{count} attempts with invalid usernames from {ip}",
                  src_ip=ip, count=count)

    # ── Successful logins ─────────────────────────────────────────────────────
    for ts, user, ip in successful_logins:
        # Flag successful login after many failures
        if ip in failed_by_ip and len(failed_by_ip[ip]) >= BRUTE_FORCE_THRESHOLD:
            alert("CRITICAL", "Brute Force Success",
                  f"Successful login as '{user}' from {ip} after "
                  f"{len(failed_by_ip[ip])} failures — possible compromise",
                  src_ip=ip, user=user)
        else:
            alert("INFO", "Successful Login",
                  f"Login accepted: user='{user}' from {ip}",
                  src_ip=ip, user=user)

    # ── Root logins ───────────────────────────────────────────────────────────
    for ts, ip in root_logins:
        alert("HIGH", "Root Login",
              f"Direct root login accepted from {ip}",
              src_ip=ip, user="root")

    # ── Sudo usage ────────────────────────────────────────────────────────────
    for ts, user, cmd in sudo_commands:
        sev = "HIGH" if any(x in cmd for x in ["/bin/bash", "/bin/sh", "passwd", "visudo", "chmod 777"]) else "LOW"
        alert(sev, "Sudo Command",
              f"User '{user}' ran sudo: {cmd[:80]}",
              user=user)

    for ts, user in sudo_failures:
        alert("MEDIUM", "Sudo Failure",
              f"Sudo authentication failure for user '{user}'",
              user=user)

    # ── New user creation ─────────────────────────────────────────────────────
    for ts, username in new_users:
        alert("HIGH", "Account Created",
              f"New system user created: '{username}'",
              user=username)

    # ── SSH scan ──────────────────────────────────────────────────────────────
    scan_ips = Counter(scan_attempts)
    for ip, count in scan_ips.items():
        if count >= 3:
            alert("MEDIUM", "SSH Scan",
                  f"SSH banner scan from {ip} ({count} probes with no auth)",
                  src_ip=ip, count=count)


# ── Web log analysis ──────────────────────────────────────────────────────────

def analyze_web(lines):
    errors_by_ip  = defaultdict(int)
    requests_by_ip = defaultdict(int)
    attack_hits   = defaultdict(list)

    for line in lines:
        m = RE_WEB_ACCESS.match(line)
        if not m:
            continue
        ip, ts, method, path, status, size = m.groups()
        status = int(status)
        requests_by_ip[ip] += 1

        if status in (400, 401, 403, 404, 405):
            errors_by_ip[ip] += 1

        # Check for web attack patterns in URL
        for attack_name, pattern in WEB_ATTACK_PATTERNS.items():
            if pattern.search(path):
                attack_hits[ip].append((attack_name, path[:100], status))
                break

    # ── Web scanning ─────────────────────────────────────────────────────────
    for ip, count in errors_by_ip.items():
        if count >= WEB_SCAN_THRESHOLD:
            sev = "HIGH" if count >= 100 else "MEDIUM"
            alert(sev, "Web Scanning",
                  f"{count} HTTP 4xx errors from {ip} — possible directory brute-force",
                  src_ip=ip, count=count)

    # ── Attack signatures ─────────────────────────────────────────────────────
    for ip, hits in attack_hits.items():
        types = list({h[0] for h in hits})
        for attack_type in types:
            examples = [h[1] for h in hits if h[0] == attack_type][:2]
            sev = "HIGH" if attack_type in ("SQLi", "RCE Attempt", "Shell Upload") else "MEDIUM"
            alert(sev, f"Web Attack: {attack_type}",
                  f"{attack_type} attempt from {ip}: {examples[0]}",
                  src_ip=ip, count=len(examples))

    # ── High request rate ─────────────────────────────────────────────────────
    for ip, count in requests_by_ip.items():
        if count >= 500:
            alert("MEDIUM", "High Request Rate",
                  f"{count} requests from {ip} — possible automated scanning or DoS",
                  src_ip=ip, count=count)


# ── Report ────────────────────────────────────────────────────────────────────

def print_report(show_info=False):
    visible = [a for a in alerts if show_info or a.severity != "INFO"]
    visible.sort(key=lambda a: SEVERITY.get(a.severity, 99))

    C = SEV_COLORS
    use_color = sys.stdout.isatty()

    def colored(sev, text):
        if not use_color:
            return text
        return f"{C.get(sev, '')}{text}{C['RESET']}"

    counts = Counter(a.severity for a in alerts)

    print("\n" + "=" * 65)
    print("  LOGWATCH — SECURITY ANALYSIS REPORT")
    print("=" * 65)
    print(f"  Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Alerts    : {len(alerts)} total  "
          f"({counts.get('CRITICAL',0)} critical, "
          f"{counts.get('HIGH',0)} high, "
          f"{counts.get('MEDIUM',0)} medium, "
          f"{counts.get('LOW',0)} low)")
    print("=" * 65)

    if not visible:
        print("\n  No significant threats detected.")
    else:
        icons = {"CRITICAL": "[!!!]", "HIGH": " [!] ", "MEDIUM": " [~] ", "LOW": " [i] ", "INFO": " [-] "}
        current_sev = None
        for a in visible:
            if a.severity != current_sev:
                current_sev = a.severity
                print(f"\n  {'─'*62}")
                print(f"  {colored(a.severity, a.severity)}")
                print(f"  {'─'*62}")
            icon = icons.get(a.severity, " [?] ")
            header = f"{icon} {a.category}"
            print(f"\n  {colored(a.severity, header)}")
            print(f"       {a.message}")
            details = []
            if a.src_ip:
                details.append(f"src_ip={a.src_ip}")
            if a.user:
                details.append(f"user={a.user}")
            if a.count > 1:
                details.append(f"count={a.count}")
            if details:
                print(f"       {' | '.join(details)}")

    print("\n" + "=" * 65)

    # Top attacking IPs
    ip_alerts = [a for a in alerts if a.src_ip and a.severity not in ("INFO",)]
    if ip_alerts:
        top_ips = Counter(a.src_ip for a in ip_alerts).most_common(10)
        print("\n  TOP THREAT SOURCES:")
        for ip, count in top_ips:
            bar = "█" * min(count * 2, 30)
            print(f"    {ip:<20} {count:>3} alerts  {bar}")
        print()

    print("=" * 65 + "\n")


def export_json(output_path):
    data = {
        "generated": datetime.now().isoformat(),
        "total":     len(alerts),
        "alerts":    [a.to_dict() for a in alerts],
    }
    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)
    print(f"  Report exported → {output_path}")


# ── Sample log generator ──────────────────────────────────────────────────────

def generate_sample_logs(output_dir):
    """Generate realistic sample log files for demo purposes."""
    Path(output_dir).mkdir(exist_ok=True)

    auth_lines = [
        # Brute force from 185.234.218.42
        *[f"Mar 26 02:{str(m).zfill(2)}:07 server sshd[1234]: Failed password for root from 185.234.218.42 port 445{m} ssh2\n"
          for m in range(1, 52)],
        # Password spray from 91.92.251.103
        "Mar 26 02:15:01 server sshd[1235]: Failed password for admin from 91.92.251.103 port 51234 ssh2\n",
        "Mar 26 02:15:03 server sshd[1235]: Failed password for ubuntu from 91.92.251.103 port 51235 ssh2\n",
        "Mar 26 02:15:05 server sshd[1235]: Failed password for deploy from 91.92.251.103 port 51236 ssh2\n",
        "Mar 26 02:15:07 server sshd[1235]: Failed password for git from 91.92.251.103 port 51237 ssh2\n",
        "Mar 26 02:15:09 server sshd[1235]: Failed password for oracle from 91.92.251.103 port 51238 ssh2\n",
        # Successful login after brute force — critical!
        "Mar 26 02:18:44 server sshd[1236]: Accepted password for root from 185.234.218.42 port 55123 ssh2\n",
        # Invalid user recon
        *[f"Mar 26 03:10:{str(m).zfill(2)} server sshd[1300]: Invalid user user{m} from 45.141.84.213 port 4{m}000 ssh2\n"
          for m in range(1, 16)],
        # Legitimate login
        "Mar 26 08:01:12 server sshd[2000]: Accepted publickey for noah from 192.168.1.5 port 52000 ssh2\n",
        # Sudo activity
        "Mar 26 08:05:30 server sudo: noah : TTY=pts/0 ; PWD=/home/noah ; USER=root ; COMMAND=/bin/bash\n",
        "Mar 26 08:10:11 server sudo: noah : TTY=pts/0 ; PWD=/home/noah ; USER=root ; COMMAND=/usr/bin/passwd root\n",
        # New user created
        "Mar 26 09:22:01 server useradd[3001]: new user: name=backdoor, UID=1337, GID=1337\n",
        # SSH scan probes
        *[f"Mar 26 04:{str(m).zfill(2)}:00 server sshd[900]: Did not receive identification string from 194.165.16.{m}\n"
          for m in range(1, 6)],
    ]

    web_lines = [
        # Normal traffic
        *[f'192.168.1.1 - - [26/Mar/2026:10:{str(m).zfill(2)}:00 +0000] "GET /index.html HTTP/1.1" 200 1024\n'
          for m in range(1, 10)],
        # Web scanner (lots of 404s)
        *[f'203.0.113.5 - - [26/Mar/2026:11:{str(m).zfill(2)}:{str(m*3%60).zfill(2)} +0000] "GET /{p} HTTP/1.1" 404 0\n'
          for m, p in enumerate(["admin","login","wp-admin",".env","config.php","backup.sql",
                                 "phpinfo.php","shell.php","uploads","api/v1","dashboard",
                                 ".git/config","robots.txt","sitemap.xml","debug","console",
                                 "manager","phpmyadmin","adminer","setup","install",
                                 "wp-login.php","xmlrpc.php","cgi-bin","test.php"], 1)],
        # SQLi attempts
        '45.33.32.100 - - [26/Mar/2026:12:01:00 +0000] "GET /products?id=1\' OR \'1\'=\'1 HTTP/1.1" 200 512\n',
        '45.33.32.100 - - [26/Mar/2026:12:01:02 +0000] "GET /search?q=1 UNION SELECT username,password FROM users-- HTTP/1.1" 500 0\n',
        # XSS attempt
        '78.141.200.50 - - [26/Mar/2026:12:05:00 +0000] "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 200 1024\n',
        # Path traversal
        '91.92.100.11 - - [26/Mar/2026:12:10:00 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 0\n',
        # Known scanner UA
        '1.2.3.4 - - [26/Mar/2026:13:00:00 +0000] "GET /login HTTP/1.1" 200 512\n'.replace(
            '"GET', '"GET').replace('512\n', '512 "python-requests/2.28.0" "sqlmap/1.7"\n'),
    ]

    # Fix the last line — proper combined log format
    web_lines[-1] = '1.2.3.4 - - [26/Mar/2026:13:00:00 +0000] "GET /login HTTP/1.1" 200 512\n'
    web_lines.append('5.6.7.8 - - [26/Mar/2026:13:01:00 +0000] "GET /vuln?cmd=;id;whoami HTTP/1.1" 200 128\n')

    auth_path = os.path.join(output_dir, "auth.log")
    web_path  = os.path.join(output_dir, "access.log")

    with open(auth_path, "w") as f:
        f.writelines(auth_lines)
    with open(web_path, "w") as f:
        f.writelines(web_lines)

    print(f"  Sample logs created:")
    print(f"    {auth_path}")
    print(f"    {web_path}")
    print(f"\n  Run the analyzer:")
    print(f"    python logwatch.py --auth {auth_path} --web {web_path}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def print_banner():
    print("""
  _                __        __    _       _
 | |    ___   __ _\\ \\      / /_ _| |_ ___| |__
 | |   / _ \\ / _` |\\ \\ /\\ / / _` | __/ __| '_ \\
 | |__| (_) | (_| | \\ V  V / (_| | || (__| | | |
 |_____\\___/ \\__, |  \\_/\\_/ \\__,_|\\__\\___|_| |_|
             |___/
  SOC Log Analyzer  |  github.com/nmoore7w8/logwatch
""")


def main():
    parser = argparse.ArgumentParser(
        description="LogWatch - SOC security log analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze real system logs
  python logwatch.py --auth /var/log/auth.log --web /var/log/nginx/access.log

  # Generate sample logs and analyze them
  python logwatch.py --demo

  # Analyze only auth logs
  python logwatch.py --auth /var/log/auth.log

  # Export findings to JSON
  python logwatch.py --demo --json report.json

  # Show all events including informational
  python logwatch.py --demo --verbose
        """
    )
    parser.add_argument("--auth",    help="Path to auth.log or /var/log/secure")
    parser.add_argument("--web",     help="Path to Apache/Nginx access log")
    parser.add_argument("--syslog",  help="Path to syslog")
    parser.add_argument("--demo",    action="store_true", help="Generate and analyze sample logs")
    parser.add_argument("--json",    help="Export JSON report to file")
    parser.add_argument("--verbose", action="store_true", help="Include informational events")
    args = parser.parse_args()

    print_banner()

    if not any([args.auth, args.web, args.syslog, args.demo]):
        parser.print_help()
        sys.exit(0)

    if args.demo:
        print("  Generating sample logs...\n")
        generate_sample_logs("sample_logs")
        args.auth = "sample_logs/auth.log"
        args.web  = "sample_logs/access.log"
        print()

    log_files = []
    if args.auth:
        log_files.append(("auth", args.auth))
    if args.web:
        log_files.append(("web", args.web))

    total_lines = 0
    for log_type, path in log_files:
        print(f"  [*] Parsing {log_type} log: {path}")
        lines = read_log(path)
        total_lines += len(lines)
        if log_type == "auth":
            analyze_auth(lines)
        elif log_type == "web":
            analyze_web(lines)

    print(f"  [*] Parsed {total_lines} log lines — running detections...\n")

    print_report(show_info=args.verbose)

    if args.json:
        export_json(args.json)


if __name__ == "__main__":
    main()
