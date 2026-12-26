
import paramiko
import socket
import json
import os
import threading
import shlex
import posixpath

from detection import run_detection
from datetime import datetime, timezone

# ==========================================
# CONFIGURATION
# ==========================================

HOST = "127.0.0.1"
PORT = 2222

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "events.jsonl")
HOST_KEY_FILE = "server_host.key"

os.makedirs(LOG_DIR, exist_ok=True)

log_lock = threading.Lock()

# ==========================================
# EVENT LOGGER
# ==========================================

def log_event(event, **details):

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **details
    }

    with log_lock:
        with open(LOG_FILE, "a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")

    # Phase 4: Automatically run threat detection
    try:
       process_event(record)

    except Exception as error:
        print(f"[Detection Error] {error}")


# ==========================================
# VIRTUAL LINUX FILESYSTEM
# ==========================================

# Dictionaries represent directories.
# Strings represent files.
# Nothing here accesses real Linux directories.

FILESYSTEM = {
    "home": {
        "guest": {
            "notes.txt": "Remember to update the server.\n",
            "welcome.txt": "Welcome to Ubuntu Linux!\n",
            ".bashrc": "# Guest shell configuration\n",
            "documents": {
                "report.txt": "Project status: confidential demo.\n",
                "todo.txt": "1. Update server\n2. Check logs\n"
            },
            "downloads": {},
            "Desktop": {}
        }
    },

    "etc": {
        "hostname": "ubuntu-server\n",
        "os-release": (
            'NAME="Ubuntu"\n'
            'VERSION="22.04 LTS"\n'
            'ID=ubuntu\n'
        ),
        "passwd": (
            "root:x:0:0:root:/root:/bin/bash\n"
            "guest:x:1000:1000:Guest:/home/guest:/bin/bash\n"
        ),
        "hosts": (
            "127.0.0.1 localhost\n"
            "127.0.1.1 ubuntu-server\n"
        ),
        "ssh": {
            "sshd_config": (
                "# Simulated SSH configuration\n"
                "Port 22\n"
                "PermitRootLogin no\n"
            )
        }
    },

    "var": {
        "log": {
            "syslog": (
                "System started successfully.\n"
                "Network service initialized.\n"
            ),
            "auth.log": (
                "SSH service started.\n"
                "Authentication service initialized.\n"
            )
        }
    },

    "tmp": {},

    "root": {
        "root.txt": "This is a simulated root directory.\n"
    },

    "usr": {
        "bin": {
            "python3": "[simulated executable]",
            "bash": "[simulated executable]",
            "ssh": "[simulated executable]"
        }
    }
}

HOME = "/home/guest"


# ==========================================
# PATH HANDLING
# ==========================================

def resolve_path(current_path, requested_path):

    if not requested_path or requested_path == "~":
        return HOME

    requested_path = requested_path.replace("~", HOME, 1) \
        if requested_path.startswith("~/") else requested_path

    if requested_path.startswith("/"):
        new_path = requested_path
    else:
        new_path = posixpath.join(current_path, requested_path)

    return posixpath.normpath(new_path)


def get_node(path):

    if path == "/":
        return FILESYSTEM

    parts = path.strip("/").split("/")
    node = FILESYSTEM

    for part in parts:

        if not isinstance(node, dict):
            return None

        node = node.get(part)

        if node is None:
            return None

    return node


# ==========================================
# DIRECTORY LISTING
# ==========================================

def list_directory(path):

    node = get_node(path)

    if node is None:
        return f"ls: cannot access '{path}': No such file or directory"

    if not isinstance(node, dict):
        return posixpath.basename(path)

    entries = sorted(node.keys())

    return "  ".join(entries) if entries else "(empty directory)"


# ==========================================
# FILE READING
# ==========================================

def read_file(path):

    node = get_node(path)

    if node is None:
        return f"cat: {path}: No such file or directory"

    if isinstance(node, dict):
        return f"cat: {path}: Is a directory"

    return node.rstrip("\n")


# ==========================================
# TREE COMMAND
# ==========================================

def tree_directory(path, depth=0, max_depth=4):

    node = get_node(path)

    if not isinstance(node, dict):
        return f"tree: {path}: Not a directory"

    lines = [posixpath.basename(path) or "/"]

    def walk(directory, prefix, level):

        if level >= max_depth:
            return

        entries = sorted(directory.items())

        for index, (name, child) in enumerate(entries):

            last = index == len(entries) - 1

            branch = "`-- " if last else "|-- "
            lines.append(prefix + branch + name)

            if isinstance(child, dict):

                extension = "    " if last else "|   "

                walk(
                    child,
                    prefix + extension,
                    level + 1
                )

    walk(node, "", depth)

    return "\n".join(lines)


# ==========================================
# FAKE LINUX COMMAND HANDLER
# ==========================================

def fake_command(command, current_path):

    try:
        args = shlex.split(command)
    except ValueError:
        return "bash: syntax error: invalid command"

    if not args:
        return ""

    cmd = args[0]
    params = args[1:]

    # HELP
    if cmd == "help":

        return (
            "Available commands:\n"
            "-------------------\n"
            "pwd       Show current directory\n"
            "ls        List directory contents\n"
            "cd        Change directory\n"
            "cat       Read a simulated file\n"
            "tree      Display directory tree\n"
            "whoami    Show current user\n"
            "hostname  Show hostname\n"
            "uname     Show operating system\n"
            "id        Show user ID\n"
            "date      Show current date\n"
            "echo      Display text\n"
            "clear     Clear terminal\n"
            "help      Show this help\n"
            "exit      Disconnect\n"
        )

    # PWD
    if cmd == "pwd":
        return current_path

    # WHOAMI
    if cmd == "whoami":
        return "guest"

    # HOSTNAME
    if cmd == "hostname":
        return "ubuntu-server"

    # UNAME
    if cmd == "uname":

        if "-a" in params:
            return (
                "Linux ubuntu-server 5.15.0-generic "
                "#1 SMP x86_64 GNU/Linux"
            )

        return "Linux"

    # ID
    if cmd == "id":
        return "uid=1000(guest) gid=1000(guest) groups=1000(guest)"

    # DATE
    if cmd == "date":
        return datetime.now().strftime("%a %b %d %H:%M:%S %Y")

    # ECHO
    if cmd == "echo":
        return " ".join(params)

    # LS
    if cmd == "ls":

        target = next(
            (arg for arg in params if not arg.startswith("-")),
            "."
        )

        target_path = resolve_path(current_path, target)

        return list_directory(target_path)

    # CD
    if cmd == "cd":

        target = params[0] if params else "~"
        target_path = resolve_path(current_path, target)

        node = get_node(target_path)

        if node is None:
            return f"bash: cd: {target}: No such file or directory"

        if not isinstance(node, dict):
            return f"bash: cd: {target}: Not a directory"

        return target_path

    # CAT
    if cmd == "cat":

        if not params:
            return "Usage: cat filename"

        results = []

        for filename in params:

            target_path = resolve_path(current_path, filename)
            results.append(read_file(target_path))

        return "\n".join(results)

    # TREE
    if cmd == "tree":

        target = params[0] if params else "."
        target_path = resolve_path(current_path, target)

        return tree_directory(target_path)

    # CLEAR
    if cmd == "clear":
        return "\033[2J\033[H"

    # EXIT
    if cmd == "exit":
        return "__EXIT__"

    # UNKNOWN COMMAND
    return f"bash: {cmd}: command not found"


# ==========================================
# SSH SERVER
# ==========================================

class HoneypotServer(paramiko.ServerInterface):

    def __init__(self, ip):

        self.ip = ip
        self.username = "unknown"
        self.shell_requested = False

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):

        # Never save the submitted password.

        self.username = username

        log_event(
            "login_attempt",
            source_ip=self.ip,
            username=username,
            password_submitted=True
        )

        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):

        if kind == "session":
            return paramiko.OPEN_SUCCEEDED

        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(
        self, channel, term, width, height,
        pixelwidth, pixelheight, modes
    ):

        return True

    def check_channel_shell_request(self, channel):

        self.shell_requested = True
        return True


# ==========================================
# INTERACTIVE FAKE SHELL
# ==========================================

def run_shell(channel, ip, username):

    current_path = HOME

    channel.send(
        "\r\nUbuntu 22.04 LTS\r\n"
        "Welcome to Ubuntu!\r\n"
        "Type 'help' for available commands.\r\n\r\n"
    )

    def prompt():

        channel.send(
            f"guest@ubuntu-server:{current_path}$ "
        )

    prompt()

    buffer = ""

    while True:

        try:

            data = channel.recv(1024)

            if not data:
                break

            for char in data.decode(
                "utf-8", errors="ignore"
            ):

                if char in ("\r", "\n"):

                    channel.send("\r\n")

                    command = buffer.strip()
                    buffer = ""

                    if not command:
                        prompt()
                        continue

                    log_event(
                        "command",
                        source_ip=ip,
                        username=username,
                        directory=current_path,
                        command=command
                    )

                    if command == "exit":

                        channel.send("logout\r\n")
                        return

                    # Handle directory navigation.
                    if command == "cd" or command.startswith("cd "):

                        result = fake_command(
                            command, current_path
                        )

                        if result.startswith("/"):
                            current_path = result

                        elif result.startswith("bash:"):
                            channel.send(result + "\r\n")

                    else:

                        result = fake_command(
                            command, current_path
                        )

                        if result == "__EXIT__":
                            channel.send("logout\r\n")
                            return

                        if result:
                            channel.send(result + "\r\n")

                    prompt()

                elif char in ("\x7f", "\b"):

                    if buffer:
                        buffer = buffer[:-1]
                        channel.send("\b \b")

                elif char >= " ":

                    if len(buffer) < 1024:
                        buffer += char
                        channel.send(char)

        except Exception as error:

            log_event(
                "session_error",
                source_ip=ip,
                error=str(error)
            )

            break


# ==========================================
# CONNECTION HANDLER
# ==========================================

def handle_client(client, address, host_key):

    ip = address[0]

    server = HoneypotServer(ip)
    transport = None

    log_event(
        "connection",
        source_ip=ip
    )

    try:

        transport = paramiko.Transport(client)

        transport.add_server_key(host_key)

        transport.start_server(server=server)

        channel = transport.accept(20)

        if channel is None:
            return

        if server.shell_requested:

            log_event(
                "shell_opened",
                source_ip=ip,
                username=server.username
            )

            run_shell(
                channel,
                ip,
                server.username
            )

    except Exception as error:

        log_event(
            "connection_error",
            source_ip=ip,
            error=str(error)
        )

    finally:

        if transport:
            transport.close()
        else:
            client.close()


# ==========================================
# MAIN SERVER
# ==========================================

def main():

    if os.path.exists(HOST_KEY_FILE):

        host_key = paramiko.RSAKey.from_private_key_file(
            HOST_KEY_FILE
        )

    else:

        host_key = paramiko.RSAKey.generate(2048)

        host_key.write_private_key_file(
            HOST_KEY_FILE
        )

    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server_socket.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server_socket.bind((HOST, PORT))
    server_socket.listen(10)

    print("=" * 45)
    print("       TinySSHTrap SSH Honeypot")
    print("=" * 45)
    print(f"Listening on {HOST}:{PORT}")
    print("Virtual filesystem enabled.")
    print("Local testing mode only.")
    print("Press CTRL+C to stop.")

    try:

        while True:

            client, address = server_socket.accept()

            thread = threading.Thread(
                target=handle_client,
                args=(client, address, host_key),
                daemon=True
            )

            thread.start()

    except KeyboardInterrupt:

        print("\nStopping TinySSHTrap...")

    finally:

        server_socket.close()


if __name__ == "__main__":
    main()

