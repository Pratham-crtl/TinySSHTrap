# TinySSHTrap 🔐
### A Lightweight SSH Honeypot Built with Python

TinySSHTrap is a simple SSH honeypot I built using Python and Paramiko to get hands-on experience with SSH connections, authentication attempts, and security event logging.

The idea behind this project is to understand how honeypots work and how they can help security analysts observe suspicious activity.

This is currently a Phase 1 prototype designed for local testing. It runs on localhost and provides a simulated Linux terminal without executing real system commands.

## 🎯 Project Objectives

The main goals of TinySSHTrap are to:

- Understand how SSH connections and authentication work.
- Simulate a basic SSH environment.
- Capture connection and login-attempt information.
- Record commands entered during test sessions.
- Store security events in a structured format.
- Build a foundation for future threat monitoring and analysis.

## 🛠️ Technologies Used

- **Python 3:** Core programming language
- **Paramiko:** SSH server implementation
- **Kali Linux:** Development and testing environment
- **JSON Lines (JSONL):** Security event logging
- **OpenSSH:** Testing SSH connections

## ✨ Features

The current version includes:

- A lightweight SSH listener running on `127.0.0.1:2222`.
- Simulated SSH password authentication.
- Logging of connection attempts and usernames.
- Source IP address and timestamp collection.
- A basic simulated Linux terminal.
- Command activity logging.
- Structured JSONL event storage.

For testing purposes, the honeypot accepts any submitted password. However, it does not save the actual password.

## ⚙️ How It Works

The honeypot follows a simple workflow:

1. TinySSHTrap starts an SSH listener on localhost.
2. A user connects through an SSH client.
3. The honeypot accepts the test login.
4. A simulated Linux terminal is displayed.
5. Commands entered during the session are recorded.
6. Events are saved to `logs/events.jsonl`.

The terminal is simulated using Python. Commands are not executed on the actual operating system.

## 📁 Project Structure

```text
TinySSHTrap/
├── honeypot.py
├── README.md
├── requirements.txt
├── .gitignore
├── logs/
│   └── events.jsonl
└── venv/
```

The `logs/` directory and `venv/` environment are created locally and should not be uploaded with runtime data.

The application also generates a private SSH host key named `server_host.key`. This file must not be committed to GitHub.

## 🚀 Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Pratham-crtl/TinySSHTrap.git
cd TinySSHTrap
```

### 2. Install Required Packages

On Kali Linux or Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv openssh-client -y
```

### 3. Create a Virtual Environment

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

### 4. Install Python Dependencies

If `requirements.txt` is available:

```bash
pip install -r requirements.txt
```

Otherwise:

```bash
pip install paramiko
```

### 5. Create the Logs Directory

```bash
mkdir -p logs
```

## ▶️ Running TinySSHTrap

Start the honeypot:

```bash
python honeypot.py
```

The server should display a startup message indicating that it is listening on:

```text
127.0.0.1:2222
```

Keep this terminal running while testing the honeypot.

## 🧪 Testing the Honeypot

Open another terminal on the same machine.

Connect using SSH:

```bash
ssh -p 2222 guest@127.0.0.1
```

If prompted, verify that you are connecting to your own local test server before accepting the SSH host key.

Enter a dummy password when prompted.

After connecting, try commands such as:

```bash
help
whoami
pwd
hostname
uname
id
ls
cat notes.txt
echo hello
date
exit
```

These commands are handled by the simulated terminal and are not executed on the host system.

## 📊 Security Event Logging

One of the main features of TinySSHTrap is its ability to record activity during SSH sessions.

The honeypot records information such as:

- Connection timestamps
- Source IP addresses
- Attempted usernames
- Password submission status
- Commands entered during sessions

Events are stored in:

```text
logs/events.jsonl
```

To view recorded events:

```bash
cat logs/events.jsonl
```

To monitor events as they are generated:

```bash
tail -f logs/events.jsonl
```

### Example Log Entries

The following entries are illustrative examples:

```json
{"timestamp":"2026-01-01T10:00:00+00:00","event":"connection","source_ip":"127.0.0.1"}
{"timestamp":"2026-01-01T10:00:01+00:00","event":"login_attempt","source_ip":"127.0.0.1","username":"guest","password_submitted":true}
{"timestamp":"2026-01-01T10:00:02+00:00","event":"command","source_ip":"127.0.0.1","username":"guest","command":"whoami"}
```

Actual timestamps and event values will vary.

## 🔒 Security Considerations

TinySSHTrap is an educational project and is not intended for production deployment.

A few important precautions:

- The honeypot runs on localhost (`127.0.0.1`).
- It should not be exposed directly to the public internet.
- Only dummy credentials should be used during testing.
- Real passwords are not stored.
- Logs should be handled carefully because they may contain usernames, IP addresses, and command input.
- The simulated terminal must never execute user-supplied commands on the host.

For future network-based testing, an isolated virtual machine with appropriate firewall restrictions would be a safer environment.

## 🗺️ Project Roadmap

### Phase 1: Basic SSH Honeypot
- [x] Build an SSH listener using Paramiko
- [x] Implement simulated password authentication
- [x] Capture connection and login-attempt metadata
- [x] Create a simulated Linux terminal
- [x] Log commands and events in JSONL format

### Phase 2: Virtual Linux Environment
- [ ] Build an in-memory virtual filesystem
- [ ] Improve simulated Linux commands
- [ ] Make the terminal interaction more realistic

### Phase 3: Monitoring and Analysis
- [ ] Develop a Flask-based monitoring dashboard
- [ ] Display SSH connection activity
- [ ] Visualize login attempts and command activity
- [ ] Add basic suspicious-activity detection

### Future Improvements
- [ ] Automated testing
- [ ] Session timeouts and resource limits
- [ ] Improved error handling
- [ ] Log rotation
- [ ] Additional security hardening

## 📚 What I Learned

Building TinySSHTrap has been a practical way for me to explore SSH communication and security monitoring.

The project focuses on understanding:

- How SSH servers handle incoming connections.
- How authentication attempts can be observed.
- How simulated environments can be used for security research.
- How structured logs can support security investigations.
- Why isolation and safe testing matter when developing honeypots.

I plan to keep improving the project as I learn more about defensive security, threat detection, and SOC operations.

## ⚠️ Disclaimer

This project is intended strictly for educational purposes and authorized security testing.

It should only be used in environments where testing is permitted.

## 👨‍💻 Author

**Pratham Bhosale**

Cybersecurity Enthusiast | Blue Team & SOC Security

GitHub: [Pratham-crtl](https://github.com/Pratham-crtl)

## 📄 License

No license has been selected for this project yet.
