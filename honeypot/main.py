#!/usr/bin/env python3
import os
import sys
import time
import threading
import signal
import json

# Add the current directory to the Python path
sys.path.insert(0, '/app')

# Import the honeypot modules (using absolute imports instead of relative)
import ssh_honeypot
import http_honeypot
import ftp_honeypot

# Import seccomp
SECCOMP_AVAILABLE = False
try:
    import seccomp
    SECCOMP_AVAILABLE = True
except ImportError:
    print("pyseccomp non disponible. Le confinement Seccomp sera ignoré.")

# Dossier de logs partagé
LOG_DIR = "/var/log/honeypot"
print(f"Vérification du dossier de log : {LOG_DIR}")
os.makedirs(LOG_DIR, exist_ok=True)

def apply_seccomp_filter():
    """Applique un filtre Seccomp pour bloquer les appels système dangereux"""
    if not SECCOMP_AVAILABLE:
        print("Seccomp non disponible.")
        return
        
    print("Seccomp global non appliqué. Les filtres spécifiques seront appliqués par module.")
    return

def apply_ssh_seccomp_filter():
    """Applique un filtre Seccomp spécifique pour le module SSH"""
    if not SECCOMP_AVAILABLE:
        print("Seccomp non disponible pour SSH.")
        return
        
    print("Application du filtre Seccomp pour SSH...")
    try:
        # Crée un filtre seccomp
        filter = seccomp.SyscallFilter(seccomp.ALLOW)
        
        # Bloque les appels système dangereux pour SSH
        # Permet uniquement les appels nécessaires: socket, accept, read, write, etc.
        dangerous_calls = [
            "execve", "execveat", "fork", "vfork", "clone",
            "mount", "umount", "umount2", "pivot_root", "chroot",
            "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid"
        ]
        for call in dangerous_calls:
            filter.add_rule(seccomp.ERRNO(1), call)
        
        # Charge le filtre
        filter.load()
        print("Filtre Seccomp SSH chargé.")
    except Exception as e:
        print(f"Erreur lors de l'application du filtre Seccomp SSH : {e}")

def apply_http_seccomp_filter():
    """Applique un filtre Seccomp spécifique pour le module HTTP"""
    if not SECCOMP_AVAILABLE:
        print("Seccomp non disponible pour HTTP.")
        return
        
    print("Application du filtre Seccomp pour HTTP...")
    try:
        # Crée un filtre seccomp
        filter = seccomp.SyscallFilter(seccomp.ALLOW)
        
        # Bloque les appels système dangereux pour HTTP
        # Permet uniquement les appels nécessaires: bind, write, read, etc.
        dangerous_calls = [
            "execve", "execveat", "fork", "vfork",
            "mount", "umount", "umount2", "pivot_root", "chroot",
            "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid"
        ]
        for call in dangerous_calls:
            filter.add_rule(seccomp.ERRNO(1), call)
        
        # Charge le filtre
        filter.load()
        print("Filtre Seccomp HTTP chargé.")
    except Exception as e:
        print(f"Erreur lors de l'application du filtre Seccomp HTTP : {e}")

def apply_ftp_seccomp_filter():
    """Applique un filtre Seccomp spécifique pour le module FTP"""
    if not SECCOMP_AVAILABLE:
        print("Seccomp non disponible pour FTP.")
        return
        
    print("Application du filtre Seccomp pour FTP...")
    try:
        # Crée un filtre seccomp
        filter = seccomp.SyscallFilter(seccomp.ALLOW)
        
        # Bloque les appels système dangereux pour FTP
        dangerous_calls = [
            "execve", "execveat", "fork", "vfork",
            "mount", "umount", "umount2", "pivot_root", "chroot",
            "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid"
        ]
        for call in dangerous_calls:
            filter.add_rule(seccomp.ERRNO(1), call)
        
        # Charge le filtre
        filter.load()
        print("Filtre Seccomp FTP chargé.")
    except Exception as e:
        print(f"Erreur lors de l'application du filtre Seccomp FTP : {e}")

def signal_handler(sig, frame):
    """Gère les signaux pour un arrêt propre"""
    print("\nArrêt des services...")
    sys.exit(0)

def main():
    # Enregistre le gestionnaire de signal
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # 1. Ne pas appliquer le confinement Seccomp global
    apply_seccomp_filter()
    
    # 2. Assurer que le dossier de log existe
    print(f"Vérification du dossier de log : {LOG_DIR}")
    os.makedirs(LOG_DIR, exist_ok=True)
    
    # 3. Démarrer les services
    services = {
        "SSH": ssh_honeypot.start_server,
        "HTTP": http_honeypot.start_server,
        "FTP": ftp_honeypot.start_server,
    }
    
    threads = {}
    
    # Démarrer chaque service dans un thread séparé
    for name, start_func in services.items():
        print(f"Démarrage du service {name}...")
        try:
            if name == "SSH":
                # Appliquer le filtre Seccomp spécifique pour SSH
                apply_ssh_seccomp_filter()
                thread = threading.Thread(target=start_func, args=("0.0.0.0", 22), name=f"{name}-Thread")
            elif name == "HTTP":
                # Appliquer le filtre Seccomp spécifique pour HTTP
                apply_http_seccomp_filter()
                thread = threading.Thread(target=start_func, args=("0.0.0.0", 80), name=f"{name}-Thread")
            elif name == "FTP":
                # Appliquer le filtre Seccomp spécifique pour FTP
                apply_ftp_seccomp_filter()
                thread = threading.Thread(target=start_func, args=("0.0.0.0", 21), name=f"{name}-Thread")
            else:
                thread = threading.Thread(target=start_func, name=f"{name}-Thread")
                
            thread.daemon = True
            thread.start()
            threads[name] = thread
            print(f"Service {name} démarré.")
        except Exception as e:
            print(f"Erreur lors du démarrage du service {name}: {e}")
    
    # Surveiller les threads
    try:
        while True:
            time.sleep(1)
            for name, thread in threads.items():
                if not thread.is_alive():
                    print(f"ERREUR: Le thread {name}-Thread est mort !")
    except KeyboardInterrupt:
        print("\nArrêt des services...")
        sys.exit(0)

if __name__ == "__main__":
    main()