# LogWatch

A SOC-oriented security log analyzer that parses Linux auth logs and web server logs to detect threats — brute force attacks, password spraying, privilege escalation, web application attacks, and more.

![demo](demo.png)

## Features

- **Brute Force Detection** — flags IPs with repeated SSH login failures (configurable threshold)
- **Password Spray Detection** — identifies single IPs targeting many different usernames
- **Brute Force Success** — critical alert when a login succeeds after many failures (possible compromise)
- **Privilege Escalation** — tracks sudo usage, sudo failures, and high-risk commands (`/bin/bash`, `passwd`)
- **Account Monitoring** — alerts on new user creation and password changes
- **Web Attack Detection** — SQLi, XSS, path traversal, RCE attempts, shell uploads
- **Directory Scanning** — detects automated web scanners via 4xx error rate
- **User Enumeration** — flags SSH probes using invalid usernames
- **Threat Source Ranking** — top attacking IPs sorted by alert count
- **JSON Export** — structured output for SIEM ingestion
- **Gzip support** — reads `.gz` rotated log files natively
- No external dependencies

## Detected Threat Types

| Category | Severity | Description |
|----------|----------|-------------|
| Brute Force | CRITICAL/HIGH | 5+ failed SSH logins from same IP |
| Brute Force Success | CRITICAL | Successful login after repeated failures |
| Password Spray | HIGH | Failed logins targeting 3+ different users |
| Root Login | HIGH | Direct root SSH login accepted |
| Account Created | HIGH | New system user added via `useradd` |
| Sudo High-Risk | HIGH | `sudo` used to run shell or passwd |
| Web Attack: SQLi | HIGH | SQL injection patterns in URL |
| Web Attack: RCE | HIGH | Command injection patterns in URL |
| Web Attack: Shell Upload | HIGH | Known webshell filenames requested |
| User Enumeration | MEDIUM | 10+ invalid username attempts |
| Web Scanning | MEDIUM | 20+ HTTP 4xx errors from one IP |
| Web Attack: XSS | MEDIUM | XSS patterns in URL |
| Web Attack: Path Traversal | MEDIUM | Directory traversal in URL |
| SSH Scan | MEDIUM | SSH banner probes with no auth attempt |

## Installation

No dependencies — runs on Python 3.6+.

## Usage

```bash
# Run demo with built-in sample logs
python logwatch.py --demo

# Analyze real system logs
python logwatch.py --auth /var/log/auth.log --web /var/log/nginx/access.log

# Auth logs only
python logwatch.py --auth /var/log/auth.log

# Export findings to JSON (for SIEM/further analysis)
python logwatch.py --demo --json report.json

# Include informational events (logins, low-risk sudo)
python logwatch.py --demo --verbose
```

## Example Output

```
=================================================================
  LOGWATCH — SECURITY ANALYSIS REPORT
=================================================================
  Generated : 2026-03-26 02:18:55
  Alerts    : 16 total  (2 critical, 7 high, 6 medium, 0 low)
=================================================================

  CRITICAL
  ──────────────────────────────────────────────────────────────
  [!!!] Brute Force
       51 failed SSH login attempts from 185.234.218.42
       src_ip=185.234.218.42 | count=51

  [!!!] Brute Force Success
       Successful login as 'root' from 185.234.218.42 after 51 failures — possible compromise
       src_ip=185.234.218.42 | user=root

  HIGH
  ──────────────────────────────────────────────────────────────
  [!]  Password Spray
       Failed logins targeting 5 different users from 91.92.251.103: admin, oracle, deploy, ubuntu, git
       src_ip=91.92.251.103 | count=5

  [!]  Account Created
       New system user created: 'backdoor'

  [!]  Web Attack: RCE Attempt
       RCE attempt from 5.6.7.8: /vuln?cmd=;id;whoami

  TOP THREAT SOURCES:
    45.141.84.213          3 alerts  ██████
    185.234.218.42         2 alerts  ████
    91.92.251.103          2 alerts  ████
=================================================================
```

## JSON Export Format

```json
{
  "generated": "2026-03-26T02:18:55",
  "total": 16,
  "alerts": [
    {
      "severity": "CRITICAL",
      "category": "Brute Force Success",
      "message": "Successful login as 'root' from 185.234.218.42 after 51 failures",
      "src_ip": "185.234.218.42",
      "user": "root",
      "count": 51
    }
  ]
}
```

## Supported Log Formats

- **Linux auth log** — `/var/log/auth.log` (Debian/Ubuntu), `/var/log/secure` (RHEL/CentOS)
- **Apache/Nginx access log** — Combined Log Format
- **Gzip rotated logs** — `.gz` files read natively

## Real-World Use

```bash
# Analyze last 7 days of auth logs (including rotated)
for f in /var/log/auth.log /var/log/auth.log.1 /var/log/auth.log.2.gz; do
  [ -f "$f" ] && python logwatch.py --auth "$f"
done

# Cron job — daily report emailed to admin
0 7 * * * python /opt/logwatch/logwatch.py --auth /var/log/auth.log --json /var/reports/daily.json
```
