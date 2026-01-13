import os
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler, DTPHandler
from pyftpdlib.servers import FTPServer
from pyftpdlib.filesystems import AbstractedFS
import time
from shared_logger import log_event

# Define valid user accounts for successful login attempts
VALID_USERS = {
    "admin": "admin123",
    "user": "user123",
    "guest": "guest123",
    "ftpuser": "ftp123"
}

# Fake file system structure
FAKE_FS = {
    "/": {
        "type": "dir",
        "contents": ["home", "var", "tmp", "etc", "usr"],
        "mtime": time.time(),
        "size": 4096
    },
    "/home": {
        "type": "dir",
        "contents": ["admin", "user", "guest"],
        "mtime": time.time(),
        "size": 4096
    },
    "/home/admin": {
        "type": "dir",
        "contents": ["documents", "downloads", ".bashrc", ".profile"],
        "mtime": time.time(),
        "size": 4096
    },
    "/home/admin/documents": {
        "type": "dir",
        "contents": ["important.txt", "secret.doc"],
        "mtime": time.time(),
        "size": 4096
    },
    "/home/admin/downloads": {
        "type": "dir",
        "contents": ["software.zip", "image.jpg"],
        "mtime": time.time(),
        "size": 4096
    },
    "/var": {
        "type": "dir",
        "contents": ["log", "www"],
        "mtime": time.time(),
        "size": 4096
    },
    "/var/log": {
        "type": "dir",
        "contents": ["system.log", "access.log", "error.log"],
        "mtime": time.time(),
        "size": 4096
    },
    "/tmp": {
        "type": "dir",
        "contents": ["temp1.txt", "temp2.tmp"],
        "mtime": time.time(),
        "size": 4096
    },
    "/etc": {
        "type": "dir",
        "contents": ["passwd", "shadow", "hosts"],
        "mtime": time.time(),
        "size": 4096
    },
    "/usr": {
        "type": "dir",
        "contents": ["bin", "lib"],
        "mtime": time.time(),
        "size": 4096
    }
}

# Add some fake files with content
FAKE_FILES = {
    "/home/admin/.bashrc": {
        "content": "# .bashrc file\nexport PATH=/usr/local/bin:/usr/bin:/bin\n",
        "mtime": time.time(),
        "size": 58
    },
    "/home/admin/.profile": {
        "content": "# .profile file\nexport SHELL=/bin/bash\n",
        "mtime": time.time(),
        "size": 35
    },
    "/home/admin/documents/important.txt": {
        "content": "This is an important document.\nContains sensitive information.\n",
        "mtime": time.time(),
        "size": 58
    },
    "/home/admin/documents/secret.doc": {
        "content": "Secret document contents...\nTop secret information here.\n",
        "mtime": time.time(),
        "size": 52
    },
    "/var/log/system.log": {
        "content": "Nov 17 10:30:01 system systemd[1]: Starting...\nNov 17 10:30:02 system kernel: [12345.678901] System started\n",
        "mtime": time.time(),
        "size": 100
    },
    "/etc/passwd": {
        "content": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:Admin,,,:/home/admin:/bin/bash\n",
        "mtime": time.time(),
        "size": 75
    },
    "/tmp/temp1.txt": {
        "content": "Temporary file content.\n",
        "mtime": time.time(),
        "size": 24
    }
}

class HoneypotFTPHandler(FTPHandler):
    """
    Handler FTP qui logue les tentatives et les commandes.
    """
    
    def on_connect(self):
        """Appelé lors de la connexion."""
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "status": "connect"
        }
        log_event('ftp', log_data)

    def on_login(self, username):
        """Appelé lors d'une tentative de login."""
        # We don't have the password here, so we'll just log the username
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "username": username,
            "status": "login_attempt"
        }
        log_event('ftp', log_data)

    def on_login_failed(self, username, password, *args, **kwargs):
        """Alternative si on_login n'est pas appelé (ex: user inconnu)."""
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "username": username,
            "password": password,
            "status": "failed_auth_unknown_user"
        }
        log_event('ftp', log_data)
        
    def on_disconnect(self):
        """Appelé lors de la déconnexion."""
        pass # Optionnel

    def ftp_CWD(self, path):
        """Logue les tentatives de changement de répertoire."""
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "command": "CWD",
            "argument": path,
            "status": "directory_change"
        }
        log_event('ftp', log_data)
        
        # Check if directory exists in fake FS
        if path in FAKE_FS and FAKE_FS[path]["type"] == "dir":
            self.respond("250 Directory successfully changed.")
        else:
            self.respond("550 No such file or directory.")

    def ftp_LIST(self, path):
        """Handle LIST command to show fake directory contents."""
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "command": "LIST",
            "argument": path,
            "status": "directory_list"
        }
        log_event('ftp', log_data)
        
        # Get directory contents from fake FS
        if path in FAKE_FS and FAKE_FS[path]["type"] == "dir":
            contents = FAKE_FS[path]["contents"]
            response = ""
            for item in contents:
                full_path = os.path.join(path, item).replace("//", "/")
                if full_path in FAKE_FS and FAKE_FS[full_path]["type"] == "dir":
                    # Directory
                    response += f"drwxr-xr-x 1 owner group {FAKE_FS[full_path]['size']} {time.ctime(FAKE_FS[full_path]['mtime'])} {item}\r\n"
                elif full_path in FAKE_FILES:
                    # File
                    response += f"-rw-r--r-- 1 owner group {FAKE_FILES[full_path]['size']} {time.ctime(FAKE_FILES[full_path]['mtime'])} {item}\r\n"
                else:
                    # Default entry
                    response += f"-rw-r--r-- 1 owner group 0 {time.ctime()} {item}\r\n"
            
            self.push("150 Here comes the directory listing.\r\n")
            self.push(response)
            self.push("226 Directory send OK.\r\n")
        else:
            self.respond("550 No such file or directory.")

    def ftp_NLST(self, path):
        """Handle NLST command to show file names only."""
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "command": "NLST",
            "argument": path,
            "status": "name_list"
        }
        log_event('ftp', log_data)
        
        # Get directory contents from fake FS
        if path in FAKE_FS and FAKE_FS[path]["type"] == "dir":
            contents = FAKE_FS[path]["contents"]
            response = "\r\n".join(contents) + "\r\n"
            self.push("150 Here comes the name listing.\r\n")
            self.push(response)
            self.push("226 Name listing completed.\r\n")
        else:
            self.respond("550 No such file or directory.")

    def ftp_PWD(self, line):
        """Handle PWD command to show current directory."""
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "command": "PWD",
            "argument": line,
            "status": "print_working_directory"
        }
        log_event('ftp', log_data)
        
        # For simplicity, always return root
        self.respond('257 "/" is the current directory')

    def ftp_RETR(self, file):
        """Handle RETR command to download files."""
        log_data = {
            "source_ip": self.remote_ip,
            "source_port": self.remote_port,
            "command": "RETR",
            "argument": file,
            "status": "file_download"
        }
        log_event('ftp', log_data)
        
        # Check if file exists in fake FS
        if file in FAKE_FILES:
            content = FAKE_FILES[file]["content"]
            self.push("150 Opening BINARY mode data connection for file transfer.\r\n")
            self.push(content)
            self.push("226 Transfer complete.\r\n")
        else:
            self.respond("550 Failed to open file.")

# Vous pouvez surcharger d'autres commandes FTP (STOR, RETR, etc.) de la même manière

def start_server(host="0.0.0.0", port=21):
    """Fonction de démarrage pour le thread FTP."""
    
    # L'authorizer rejette tout mais est nécessaire
    authorizer = DummyAuthorizer()
    # Add valid users to the authorizer
    for username, password in VALID_USERS.items():
        authorizer.add_user(username, password, "/tmp", perm="elradfmw")
    
    # On ajoute un utilisateur "anonyme" que l'on ne validera jamais,
    # pour permettre à l'handler de traiter 'on_login'
    authorizer.add_user("anonymous", "nopass", "/tmp", perm="r") 
    
    handler = HoneypotFTPHandler
    handler.authorizer = authorizer
    
    # Bannière FTP
    handler.banner = "220 Microsoft FTP Service"
    
    server_address = (host, port)
    server = FTPServer(server_address, handler)
    
    # configurer le logging
    server.max_cons = 256
    server.max_cons_per_ip = 5
    
    print(f"Démarrage du honeypot FTP sur {host}:{port}...")
    try:
        server.serve_forever()
    except Exception as e:
        print(f"Erreur fatale du serveur FTP: {e}")
        import sys
        sys.exit(1)

if __name__ == '__main__':
    # Pour des tests directs
    start_server()