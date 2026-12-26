# TinySSHTrap 🔐
### A Python SSH Honeypot for Local Security Monitoring and Threat Detection

I built **TinySSHTrap** to learn how SSH honeypots work, how security events can be collected, and how simple detection rules can turn raw activity into useful alerts. It started as a basic SSH listener and has grown into a four-phase project with a simulated Linux environment, a Flask monitoring dashboard, and incremental threat detection.

**Project status:** Phase 4 implementation, with further testing and hardening planned.  
**Scope:** Local lab only (`127.0.0.1`). This is an educational prototype, not a production honeypot.

## 🎯 What I Wanted to Learn

- Handle incoming SSH connections using Python and Paramiko.
- Observe test authentication attempts without collecting real passwords.
- Build a simulated terminal and virtual filesystem that never runs visitor commands on the host.
- Store structured security events in JSON Lines (JSONL) format.
- Explore activity through a Flask dashboard.
- Detect repeated authentication attempts, high connection frequency, and suspicious command patterns.

## 🛠️ Tech Stack

| Technology | Use |
|---|---|
| Python 3 | SSH server, simulated shell, logging, detection |
| Paramiko | SSH protocol handling |
| Flask | Local monitoring dashboard |
| HTML / CSS / Jinja2 | Dashboard interface |
| JSON Lines (`.jsonl`) | Event and alert records |
| Kali Linux / OpenSSH | Development and local SSH testing |
| `unittest` | Detection rule tests |

## ✨ Features by Phase

### Phase 1: Basic SSH Honeypot ✅

- SSH listener on `127.0.0.1:2222`.
- Simulated password authentication for local testing; submitted password values are **not** saved.
- Connection, login-attempt, and command-event logging.
- Timestamp, source IP, and attempted username metadata.
- JSONL event storage in `logs/events.jsonl`.

### Phase 2: Simulated Linux Environment ✅

- In-memory virtual filesystem with sample directories and files.
- Fake terminal responses to supported commands such as `pwd`, `whoami`, `ls`, and `cat`.
- Command activity recorded for later analysis.
- Visitor commands are simulated rather than executed by the host operating system.

### Phase 3: Flask Monitoring Dashboard ✅

- Local dashboard at `http://127.0.0.1:5000`.
- Connection totals and source-IP statistics.
- Username and command frequency tables.
- Activity timeline and recent event view.

### Phase 4: Threat Detection and Alerts ✅

- Repeated authentication-attempt detection.
- High connection-frequency detection.
- Suspicious-command matching.
- Incremental event processing through `process_event(record)`.
- Alerts appended to `logs/alerts.jsonl` and displayed in the Flask dashboard.
- Basic automated detection tests (run them before treating the suite as verified).

**Current lab rule settings:**

| Rule | Initial Trigger | Interpretation |
|---|---|---|
| Repeated authentication attempts | 5 attempts from one IP in 60 seconds | Unusual login activity, not necessarily failed authentication |
| High connection frequency | 10 connections from one IP in 60 seconds | Potential burst of SSH activity |
| Suspicious command | Commands containing configured terms such as `sudo`, `wget`, `curl`, `chmod`, `nc`, or `netcat` | Investigation indicator, not proof of an attack |

These are **demonstration thresholds**, not production detection standards.

The current incremental detector keeps recent counters in memory, so restarting the honeypot resets its detection windows. Its alert history is stored separately in JSONL.

## ⚙️ How It Works

1. TinySSHTrap listens for SSH connections on localhost.
2. A local SSH client connects and submits a **dummy** password.
3. The server opens a simulated Linux terminal and responds using the virtual filesystem.
4. Connection, authentication, and command events are written to `logs/events.jsonl`.
5. The incremental detection function checks each new event and appends matching alerts to `logs/alerts.jsonl`.
6. The Flask dashboard reads the event and alert files to display activity and detections.

The dashboard shows recorded activity when the page is refreshed. This version does not require a public network listener or real shell execution.

## 📁 Project Structure

```text
TinySSHTrap/
├── honeypot.py              # SSH listener, simulated shell, event logging
├── detection.py             # Detection rules and incremental processing
├── dashboard.py             # Flask monitoring application
├── requirements.txt         # Python dependencies
├── README.md
├── .gitignore
├── templates/
│   └── index.html           # Dashboard template
├── tests/
│   └── test_detection.py    # Detection tests, if added
├── examples/
│   └── sample_events.jsonl  # Sanitized illustrative events, if added
├── screenshots/             # Project demonstrations, added
└── logs/                    # Runtime-only data (not committed)
    ├── events.jsonl
    └── alerts.jsonl
```

`venv/` and `server_host.key` are created locally and **must not** be uploaded.

The optional `tests/`, `examples/`, and `screenshots/` entries should be included in GitHub only after those files are actually added.

## 🚀 Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Pratham-crtl/TinySSHTrap.git
cd TinySSHTrap
```

### 2. Install System Tools (Kali Linux / Ubuntu)

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv openssh-client -y
```

### 3. Create and Activate a Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install Python Dependencies

```bash
python -m pip install -r requirements.txt
```

Ensure `requirements.txt` includes **Paramiko** and **Flask**.

If the dependency list has not yet been updated, install them inside the virtual environment with:

```bash
python -m pip install paramiko flask
```

### 5. Prepare Local Logs

```bash
mkdir -p logs
```

## ▶️ Run the Honeypot

In **Terminal 1**:

```bash
cd ~/TinySSHTrap
source venv/bin/activate
python honeypot.py
```

The listener should report:

```text
127.0.0.1:2222
```

Keep it running while testing.

## 🧪 Connect to the Simulated SSH Terminal

In **Terminal 2**, on the same machine:

```bash
ssh -p 2222 guest@127.0.0.1
```

Confirm the host key belongs to your local test server and enter a **dummy password**.

Example commands to try:

```text
help
whoami
pwd
ls
cat notes.txt
echo hello
sudo whoami
exit
```

Supported commands return simulated output; unsupported commands may return a fake error.

`sudo whoami` is useful for testing the suspicious-command rule even if the simulated shell does not implement `sudo`.

## 📊 View Events and Alerts

In **Terminal 3**:

```bash
cd ~/TinySSHTrap
tail -n 10 logs/events.jsonl
tail -n 10 logs/alerts.jsonl
```

### Illustrative Event Records

```json
{"timestamp":"2026-01-01T10:00:00+00:00","event":"connection","source_ip":"127.0.0.1"}
{"timestamp":"2026-01-01T10:00:01+00:00","event":"login_attempt","source_ip":"127.0.0.1","username":"guest","password_submitted":true}
{"timestamp":"2026-01-01T10:00:02+00:00","event":"command","source_ip":"127.0.0.1","username":"guest","command":"whoami"}
```

### Illustrative Alert Record

```json
{"timestamp":"2026-01-01T10:00:03+00:00","alert_type":"suspicious_command","severity":"medium","source_ip":"127.0.0.1","details":"Command observed: sudo whoami"}
```

These records are **synthetic examples**, not evidence of real attacks. Actual timestamps and values will differ.

## 🖥️ Run the Dashboard

In another terminal:

```bash
cd ~/TinySSHTrap
source venv/bin/activate
python dashboard.py
```

Open:

**http://127.0.0.1:5000**

Refresh **e page after generating new events to see updated statistics and alerts.

The dashboard includes:

- SSH connection count and unique source IPs
- Most observed usernames and commands
- Activity timeline and recent visitor activity
- Total security alerts, severity counts, and recent alerts

## ✅ Run Detection Tests

If `tests/test_detection.py` has been added, run:

```bash
python -m unittest discover -s tests -v
```

The test suite should cover:

- Repeated authentication attempts
- High connection frequency
- Suspicious commands
- Benign commands

Only mark the suite as passing after confirming the terminal output shows:

```text
OK
```

**Manual batch analysis:** `detection.py` also contains `run_detection()`, which rebuilds the alert file from historical events when executed directly.

**Do not run `python detection.py` during incremental operation unless you intentionally want to replace the existing alert snapshot.**

## 📸 Screenshots

For the GitHub repository, add screenshots of:

1. Honeypot listening on localhost
2. Simulated SSH session and virtual filesystem
3. Flask dashboard showing activity
4. Phase 4 security alerts

Suggested filenames under `screenshots/`:

```text
01-honeypot-running.png
02-ssh-session.png
03-monitoring-dashboard.png
04-security-alerts.png
```

## 🔒 Security and Limitations

- **Local testing only:** The SSH listener is bound to `127.0.0.1`; do not expose it publicly.
- Use only systems and networks you own or have explicit authorization to test.
- Authentication is simulated: accepted test passwords are **not** proof of real account access.
- Never enter real passwords, tokens, or credentials.
- The virtual shell must never execute visitor-supplied commands on the host.
- Logs may contain usernames, IP addresses, and command input. Keep real logs private and sanitize examples.
- Detection rules are basic heuristics and may produce false positives or miss activity.
- Incremental detection windows reset on process restart.
- Further work is needed for persistent state, robust concurrency, rate limiting, timeouts, and log rotation.
- Flask's built-in server is for local development, not production deployment.

### Recommended `.gitignore`

```gitignore
venv/
.venv/
myenv/
__pycache__/
*.py[cod]
.env
.env.*
server_host.key
*.pem
logs/*.jsonl
*.bak
*.save
```

If a sensitive file was previously committed, adding it to `.gitignore` **does not remove it from Git history**.

Review tracked files before publishing.

## 🗺️ Roadmap

- [x] **Phase 1:** Local SSH listener, simulated authentication, JSONL event logging
- [x] **Phase 2:** Virtual Linux filesystem and simulated commands
- [x] **Phase 3:** Flask monitoring dashboard
- [x] **Phase 4:** Detection rules, incremental alerts, dashboard alert views
- [ ] Confirm automated test suite passes and add edge-case tests
- [ ] Improve detection state persistence and alert deduplication
- [ ] Add session timeouts, resource limits, log rotation, and error handling
- [ ] Improve dashboard filtering and automatic refresh
- [ ] **Phase 5:** Explore SIEM integration in an isolated lab

## 📚 What I Learned

TinySSHTrap helped me connect several defensive security concepts in one project: SSH session handling, simulated services, structured logging, rule-based detection, and presenting activity in a monitoring dashboard.

It also showed me why controlled testing, clear event data, and separating detection logic from the SSH server matter.

I plan to keep improving it as I develop my Blue Team and SOC analysis skills.

## ⚠️ Disclaimer

TinySSHTrap is intended for **education and authorized security testing only**.

It is not a production security control or a substitute for a hardened SSH service.

## 👨‍💻 Author

**Pratham Bhosale**  
Cybersecurity Enthusiast | Blue Team & SOC Security  

GitHub: https://github.com/Pratham-crtl

## 📄 License

No license has been selected yet.

Add a `LICENSE` file if you decide to specify reuse and distribution terms.
