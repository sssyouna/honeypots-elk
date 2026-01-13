#!/usr/bin/env python3

import json
import os
from datetime import datetime

# Use the Docker log directory
LOG_DIR = './logs'

def log_event_with_public_ip(service_name, log_data):
    """
    Enregistre un événement dans le fichier de log JSON approprié avec une IP publique.
    :param service_name: 'ssh', 'http', 'ftp', etc.
    :param log_data: Un dictionnaire contenant les données à logger.
    """
    
    log_file = os.path.join(LOG_DIR, f"{service_name}-honeypot.log")
    
    # Enrichir le log avec des données communes
    full_log_entry = {
        "timestamp": datetime.utcnow().isoformat(),
        "service": service_name,
        "data": log_data
    }
    
    try:
        with open(log_file, 'a') as f:
            f.write(json.dumps(full_log_entry) + '\n')
        print(f"Log entry added to {log_file}")
    except Exception as e:
        print(f"Erreur lors de l'écriture du log pour {service_name}: {e}")

if __name__ == "__main__":
    # Test with a public IP address (Google's DNS server)
    test_data = {
        "source_ip": "8.8.8.8",
        "source_port": 12345,
        "path": "/test",
        "status": "login_attempt",
        "method": "GET",
        "data": {
            "username": "test_user",
            "password": "test_password"
        }
    }
    
    log_event_with_public_ip("http", test_data)
    print("Test log entry with public IP created successfully!")