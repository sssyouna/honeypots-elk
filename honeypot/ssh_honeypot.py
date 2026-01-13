import paramiko
import threading
import socket
import time
import sys
import os
import json

# Add the current directory to the Python path
sys.path.insert(0, '/app')

# Import shared_logger (using absolute import instead of relative)
from shared_logger import log_event

# Utiliser un chemin relatif pour la clé
HOST_KEY_FILE = "./server_key.pem"

# Define valid user accounts for successful login attempts
VALID_USERS = {
    "admin": "password123",
    "root": "toor",
    "user": "pass",
    "guest": "guest123"
}

# Fake file system structure for the SSH honeypot
FAKE_FS = {
    "/": {
        "type": "dir",
        "contents": ["home", "var", "tmp", "etc", "usr", "bin"],
    },
    "/home": {
        "type": "dir",
        "contents": ["admin", "user", "guest"],
    },
    "/home/admin": {
        "type": "dir",
        "contents": [".bashrc", ".profile", "documents", "downloads"],
    },
    "/home/admin/documents": {
        "type": "dir",
        "contents": ["important.txt", "secret.doc"],
    },
    "/home/admin/downloads": {
        "type": "dir",
        "contents": ["software.zip", "image.jpg"],
    },
    "/var": {
        "type": "dir",
        "contents": ["log", "www"],
    },
    "/var/log": {
        "type": "dir",
        "contents": ["system.log", "access.log", "error.log"],
    },
    "/tmp": {
        "type": "dir",
        "contents": ["temp1.txt", "temp2.tmp"],
    },
    "/etc": {
        "type": "dir",
        "contents": ["passwd", "shadow", "hosts"],
    },
    "/usr": {
        "type": "dir",
        "contents": ["bin", "lib", "local"],
    },
    "/bin": {
        "type": "dir",
        "contents": ["ls", "cat", "pwd", "whoami", "ps"],
    }
}

# Fake file contents
FAKE_FILES = {
    "/home/admin/.bashrc": "# .bashrc file\nexport PATH=/usr/local/bin:/usr/bin:/bin\n",
    "/home/admin/.profile": "# .profile file\nexport SHELL=/bin/bash\n",
    "/home/admin/documents/important.txt": "This is an important document.\nContains sensitive information.\n",
    "/home/admin/documents/secret.doc": "Secret document contents...\nTop secret information here.\n",
    "/var/log/system.log": "Nov 17 10:30:01 system systemd[1]: Starting...\nNov 17 10:30:02 system kernel: [12345.678901] System started\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:Admin,,,:/home/admin:/bin/bash\n",
    "/tmp/temp1.txt": "Temporary file content.\n"
}

# Current working directory for each session
session_cwd = {}

# Génère ou charge la clé de l'hôte
try:
    host_key = paramiko.RSAKey(filename=HOST_KEY_FILE)
    print("Clé de serveur SSH chargée.")
except FileNotFoundError:
    print("Génération d'une nouvelle clé de serveur SSH...")
    host_key = paramiko.RSAKey.generate(2048)
    host_key.write_private_key_file(HOST_KEY_FILE)
    print("Clé de serveur SSH enregistrée.")

# Stockage temporaire des tentatives de connexion pour détection de bruteforce
login_attempts = {}
BRUTEFORCE_THRESHOLD = 5  # Nombre de tentatives avant détection
BRUTEFORCE_WINDOW = 60    # Fenêtre de temps en secondes

def check_bruteforce(ip):
    """Détecte les attaques par force brute"""
    now = time.time()
    if ip not in login_attempts:
        login_attempts[ip] = []
    login_attempts[ip].append(now)
    
    # Nettoie les anciennes tentatives
    login_attempts[ip] = [t for t in login_attempts[ip] if t > now - BRUTEFORCE_WINDOW]
    
    # Vérifie si le seuil est dépassé
    if len(login_attempts[ip]) >= BRUTEFORCE_THRESHOLD:
        log_data = {
            "source_ip": ip,
            "attempts_count": len(login_attempts[ip]),
            "message": "SSH brute-force attack detected"
        }
        log_event('ssh', log_data)
        print(f"Alerte: Attaque par force brute détectée depuis {ip}")

class SSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip, client_port):
        self.client_ip = client_ip
        self.client_port = client_port
        self.event = threading.Event()
        # Initialize current working directory for this session
        session_cwd[(client_ip, client_port)] = "/home/admin"

    def check_auth_password(self, username, password):
        # Check if this is a valid user account
        if username in VALID_USERS and password == VALID_USERS[username]:
            log_data = {
                "source_ip": self.client_ip,
                "source_port": self.client_port,
                "username": username,
                "password": password,
                "status": "successful_auth",
                "auth_type": "password"
            }
            log_event('ssh', log_data)
            print(f"Authentification réussie pour {username}")
            return 0  # AUTH_SUCCESSFUL
        else:
            log_data = {
                "source_ip": self.client_ip,
                "source_port": self.client_port,
                "username": username,
                "password": password,
                "status": "failed_auth",
                "auth_type": "password"
            }
            log_event('ssh', log_data)
            check_bruteforce(self.client_ip)
            return 2  # AUTH_FAILED

    def check_auth_publickey(self, username, key):
        log_data = {
            "source_ip": self.client_ip,
            "source_port": self.client_port,
            "username": username,
            "key": key.get_base64(),
            "status": "failed_auth",
            "auth_type": "publickey"
        }
        log_event('ssh', log_data)
        check_bruteforce(self.client_ip)
        return 2  # AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return 0  # OPEN_SUCCEEDED
        return 1  # OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

def get_current_directory(client_ip, client_port):
    """Get current working directory for a session"""
    key = (client_ip, client_port)
    return session_cwd.get(key, "/home/admin")

def set_current_directory(client_ip, client_port, path):
    """Set current working directory for a session"""
    key = (client_ip, client_port)
    session_cwd[key] = path

def resolve_path(current_dir, path):
    """Resolve a path relative to current directory"""
    if path.startswith("/"):
        # Absolute path
        return path
    elif path == "..":
        # Parent directory
        if current_dir == "/":
            return "/"
        else:
            parts = current_dir.rstrip("/").split("/")[:-1]
            if len(parts) == 0:
                return "/"
            return "/".join(parts) if len(parts) > 1 else "/"
    elif path == ".":
        # Current directory
        return current_dir
    else:
        # Relative path
        if current_dir == "/":
            return f"/{path}"
        else:
            return f"{current_dir}/{path}"

def list_directory(path):
    """List contents of a directory"""
    if path in FAKE_FS and FAKE_FS[path]["type"] == "dir":
        contents = FAKE_FS[path]["contents"]
        result = f"Contents of {path}:\n"
        for item in contents:
            full_path = resolve_path(path, item)
            if full_path in FAKE_FS and FAKE_FS[full_path]["type"] == "dir":
                result += f"drwxr-xr-x 1 admin admin 4096 {time.strftime('%b %d %H:%M')} {item}\n"
            elif full_path in FAKE_FILES:
                content = FAKE_FILES[full_path]
                size = len(content) if isinstance(content, str) else 0
                result += f"-rw-r--r-- 1 admin admin {size} {time.strftime('%b %d %H:%M')} {item}\n"
            else:
                result += f"-rw-r--r-- 1 admin admin 0 {time.strftime('%b %d %H:%M')} {item}\n"
        return result
    else:
        return f"ls: cannot access '{path}': No such file or directory\n"

def read_file(path):
    """Read contents of a file"""
    if path in FAKE_FILES:
        return FAKE_FILES[path]
    else:
        return f"cat: {path}: No such file or directory\n"

def handle_ssh_client(client_socket, client_addr):
    """Gère une connexion SSH cliente"""
    client_ip, client_port = client_addr
    print(f"Nouvelle connexion SSH de {client_ip}:{client_port}")
    
    # Enregistre l'événement de connexion
    log_data = {
        "source_ip": client_ip,
        "source_port": client_port,
        "event": "new_connection"
    }
    log_event('ssh', log_data)
    
    transport = None
    try:
        # Configure le transport SSH
        transport = paramiko.Transport(client_socket)
        transport.add_server_key(host_key)
        
        # Crée le serveur
        server = SSHServer(client_ip, client_port)
        
        # Démarre le serveur
        transport.start_server(server=server)
        
        # Ouvre un canal
        channel = transport.accept(20)
        if channel is None:
            print(f"Aucun canal ouvert pour {client_ip}:{client_port}")
            return
        
        # Simule un shell interactif basique
        channel.send(b"Welcome to Ubuntu 18.04.1 LTS (GNU/Linux 4.15.0-42-generic x86_64)\r\n\r\n")
        channel.send(b" * Documentation:  https://help.ubuntu.com\r\n")
        channel.send(b" * Management:     https://landscape.canonical.com\r\n")
        channel.send(b" * Support:        https://ubuntu.com/advantage\r\n\r\n")
        channel.send(b" * Kubernetes 1.8 is now available. See https://blog.ubuntu.com/2017/11/20/kubernetes-1-8-microk8s-for-desktops-and-workstations\r\n\r\n")
        channel.send(b" * Canonical Livepatch is available for kernel 4.15.0-42. See\r\n")
        channel.send(b"   https://ubuntu.com/livepatch\r\n\r\n")
        channel.send(b"$ ")
        
        while True:
            try:
                command = channel.recv(1024).decode('utf-8')
                if not command:
                    break
                
                # Remove carriage returns and newlines
                command = command.strip()
                
                # Log la commande
                log_data = {
                    "source_ip": client_ip,
                    "source_port": client_port,
                    "command": command,
                    "event": "command_executed"
                }
                log_event('ssh', log_data)
                
                # Process commands
                if command == "":
                    # Empty command, just show prompt
                    channel.send(b"$ ")
                elif command == "exit" or command == "logout":
                    # Exit command
                    channel.send(b"logout\r\n")
                    break
                elif command.startswith("cd "):
                    # Change directory
                    parts = command.split(" ", 1)
                    if len(parts) > 1:
                        new_path = parts[1].strip()
                        if new_path:
                            current_dir = get_current_directory(client_ip, client_port)
                            resolved_path = resolve_path(current_dir, new_path)
                            if resolved_path in FAKE_FS and FAKE_FS[resolved_path]["type"] == "dir":
                                set_current_directory(client_ip, client_port, resolved_path)
                                channel.send(b"$ ")
                            else:
                                channel.send(b"cd: no such file or directory: " + new_path.encode() + b"\r\n$ ")
                        else:
                            # cd to home
                            set_current_directory(client_ip, client_port, "/home/admin")
                            channel.send(b"$ ")
                    else:
                        # cd to home
                        set_current_directory(client_ip, client_port, "/home/admin")
                        channel.send(b"$ ")
                elif command == "pwd":
                    # Print working directory
                    current_dir = get_current_directory(client_ip, client_port)
                    channel.send(current_dir.encode() + b"\r\n$ ")
                elif command == "ls" or command.startswith("ls "):
                    # List directory
                    current_dir = get_current_directory(client_ip, client_port)
                    parts = command.split(" ", 1)
                    if len(parts) > 1:
                        # ls with argument
                        path_arg = parts[1].strip()
                        if path_arg:
                            resolved_path = resolve_path(current_dir, path_arg)
                            result = list_directory(resolved_path)
                        else:
                            result = list_directory(current_dir)
                    else:
                        # ls without argument
                        result = list_directory(current_dir)
                    channel.send(result.encode() + b"$ ")
                elif command.startswith("cat "):
                    # Read file
                    parts = command.split(" ", 1)
                    if len(parts) > 1:
                        file_arg = parts[1].strip()
                        if file_arg:
                            current_dir = get_current_directory(client_ip, client_port)
                            resolved_path = resolve_path(current_dir, file_arg)
                            result = read_file(resolved_path)
                            channel.send(result.encode() + b"$ ")
                        else:
                            channel.send(b"cat: missing file operand\r\n$ ")
                    else:
                        channel.send(b"cat: missing file operand\r\n$ ")
                elif command == "whoami":
                    # Show current user
                    channel.send(b"admin\r\n$ ")
                elif command == "id":
                    # Show user ID
                    channel.send(b"uid=1000(admin) gid=1000(admin) groups=1000(admin)\r\n$ ")
                elif command == "ps":
                    # Show processes
                    channel.send(b"  PID TTY          TIME CMD\r\n 1234 pts/0    00:00:00 bash\r\n 1235 pts/0    00:00:00 ps\r\n$ ")
                elif command == "help":
                    # Show help
                    channel.send(b"Available commands: cd, ls, pwd, cat, whoami, id, ps, exit, logout, help\r\n$ ")
                else:
                    # Unknown command
                    channel.send(b"bash: " + command.encode() + b": command not found\r\n$ ")
                
            except Exception as e:
                print(f"Erreur lors de la réception de la commande: {e}")
                break
                
    except Exception as e:
        print(f"Erreur lors de la gestion du client SSH {client_ip}:{client_port} - {e}")
        log_data = {
            "source_ip": client_ip,
            "source_port": client_port,
            "error": str(e),
            "event": "connection_error"
        }
        log_event('ssh', log_data)
    finally:
        try:
            if transport:
                transport.close()
        except:
            pass

def start_server(host="0.0.0.0", port=22):
    """Démarre le serveur SSH honeypot"""
    try:
        # Crée le socket serveur
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((host, port))
        server_socket.listen(100)
        
        print(f"Démarrage du honeypot SSH sur {host}:{port}...")
        
        while True:
            try:
                # Accepte les connexions
                client_socket, client_addr = server_socket.accept()
                
                # Gère chaque client dans un thread séparé
                client_thread = threading.Thread(
                    target=handle_ssh_client,
                    args=(client_socket, client_addr)
                )
                client_thread.daemon = True
                client_thread.start()
                
            except Exception as e:
                print(f"Erreur lors de l'acceptation de la connexion: {e}")
                
    except Exception as e:
        print(f"Erreur fatale du socket SSH: {e}")
        log_data = {
            "error": str(e),
            "event": "server_error"
        }
        log_event('ssh', log_data)