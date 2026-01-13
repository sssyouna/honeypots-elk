# Honeypot Platform

This is a multi-service honeypot platform that simulates SSH, HTTP, and FTP services to detect and log malicious activity. The platform uses Docker containers and includes logging capabilities with Elasticsearch, Logstash, and Kibana (ELK stack).

## Features

- SSH honeypot service
- HTTP honeypot service  
- FTP honeypot service
- Security sandboxing using seccomp filters
- Comprehensive logging with ELK stack integration
- Containerized deployment with Docker Compose

## Architecture

The platform consists of:
- `honeypot-platform`: Main service running SSH, HTTP, and FTP honeypots
- `elasticsearch`: Stores and indexes logs
- `logstash`: Processes and forwards logs
- `kibana`: Provides visualization and analysis interface

## Prerequisites

- Docker
- Docker Compose

## Installation

1. Clone the repository:
   ```bash
   git clone <repository-url>
   cd <repository-name>
   ```

2. Start the services:
   ```bash
   docker-compose up -d
   ```

## Services

- SSH honeypot: Port 2223 (mapped from port 22)
- HTTP honeypot: Port 8080 (mapped from port 80)
- FTP honeypot: Port 2121 (mapped from port 21)
- Elasticsearch: Port 9200
- Kibana: Port 5601

## Security Features

- Seccomp filters to restrict system calls
- Capability dropping
- Non-root container execution
- Isolated network environment

## Logs

Logs are stored in the `./logs` directory and processed by the ELK stack.

## Configuration

- Main configuration: `docker-compose.yml`
- Honeypot logic: `honeypot/main.py`, `honeypot/ssh_honeypot.py`, `honeypot/http_honeypot.py`, `honeypot/ftp_honeypot.py`
- Logstash pipeline: `logstash/pipeline/logstash-project3.conf`
- Seccomp profile: `honeypot/honeypot-seccomp.json`

## Contributing

Feel free to submit issues and enhancement requests!