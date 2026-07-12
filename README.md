# Attack Path Analyzer

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-orange)]()
[![Maintenance](https://img.shields.io/badge/maintenance-active-blue)]()

> Discover and visualize attack paths in your network infrastructure through automated reconnaissance and graph analysis.

```
┌────────────────────────────────────────────────────────────────────────┐
│                      ATTACK PATH ANALYSIS                             │
├────────────────────────────────────────────────────────────────────────┤
│                                                                        │
│   ┌──────────────┐                                                      │
│   │   Network    │  Discover hosts, services, vulnerabilities          │
│   │  Discovery   │                                                      │
│   └──────┬───────┘                                                      │
│          │                                                              │
│          ▼                                                              │
│   ┌──────────────┐                                                      │
│   │   Service    │  Identify open ports, services, versions           │
│   │  Detection   │                                                      │
│   └──────┬───────┘                                                      │
│          │                                                              │
│          ▼                                                              │
│   ┌──────────────┐                                                      │
│   │  Vulnerability│  Map vulnerabilities to services                   │
│   │  Assessment  │                                                      │
│   └──────┬───────┘                                                      │
│          │                                                              │
│          ▼                                                              │
│   ┌──────────────┐                                                      │
│   │    Graph     │  Build attack path graph                           │
│   │   Builder    │                                                      │
│   └──────┬───────┘                                                      │
│          │                                                              │
│          ▼                                                              │
│   ┌──────────────┐  ┌──────────────┐  ┌──────────────┐                │
│   │  Path        │  │  Risk        │  │  Visualize   │                │
│   │  Analysis    │→ │  Scoring     │→ │  Results     │                │
│   └──────────────┘  └──────────────┘  └──────────────┘                │
│                                                                        │
└────────────────────────────────────────────────────────────────────────┘
```

## Features

- **Network Discovery**: Automatically discover hosts on your network
- **Service Detection**: Identify open ports, running services, and versions
- **Vulnerability Mapping**: Map known vulnerabilities to discovered services
- **Attack Graph**: Build comprehensive attack path graphs
- **Path Analysis**: Find shortest and most critical attack paths
- **Risk Scoring**: Calculate risk scores for discovered paths
- **Visualization**: Generate visual representations of attack paths
- **Export Options**: Export to JSON, DOT, and HTML formats

## Quick Start

### Prerequisites

- Python 3.8 or higher
- Root/Admin access for network scanning

### Installation

```bash
# Clone the repository
git clone https://github.com/janderik/attack-path-analyzer.git
cd attack-path-analyzer

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or
venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt
```

### Basic Usage

```bash
# Scan a network
python main.py scan --target 192.168.1.0/24 --output results.json

# Analyze attack paths
python main.py analyze --input results.json --output attack_paths.json

# Visualize results
python main.py visualize --input attack_paths.json --output attack_graph.html
```

## Scan Options

```bash
# Quick scan
python main.py scan --target 192.168.1.0/24 --quick

# Full scan with version detection
python main.py scan --target 192.168.1.0/24 --full --version-detect

# Scan specific ports
python main.py scan --target 192.168.1.0/24 --ports 22,80,443,3306,8080

# Scan with vulnerability detection
python main.py scan --target 192.168.1.0/24 --vuln-scan
```

## Analysis Options

```bash
# Find shortest paths
python main.py analyze --input results.json --method shortest

# Find critical paths (highest risk)
python main.py analyze --input results.json --method critical

# Find all paths
python main.py analyze --input results.json --method all
```

## Graph Visualization Example

```
                    ┌─────────────┐
                    │  Attacker   │
                    └──────┬──────┘
                           │
                           ▼
                    ┌─────────────┐
                    │  Firewall   │
                    │  (Port 22)  │
                    │  CVE-2024-X │
                    └──────┬──────┘
                           │
              ┌────────────┼────────────┐
              │            │            │
              ▼            ▼            ▼
        ┌──────────┐ ┌──────────┐ ┌──────────┐
        │ Web      │ │ Database │ │ File     │
        │ Server   │ │ Server   │ │ Server   │
        │ (80/443) │ │ (3306)   │ │ (445)    │
        └────┬─────┘ └────┬─────┘ └────┬─────┘
             │            │            │
             ▼            ▼            ▼
        ┌──────────┐ ┌──────────┐ ┌──────────┐
        │ App      │ │ Customer │ │ Backup   │
        │ Logic    │ │ Data     │ │ Data     │
        └──────────┘ └──────────┘ └──────────┘
```

## Configuration

Create a `config.yaml` file:

```yaml
scan:
  target: "192.168.1.0/24"
  ports: "1-10000"
  timeout: 5
  threads: 100
  
discovery:
  ping_scan: true
  port_scan: true
  service_detection: true
  os_detection: false
  
vulnerability:
  enabled: true
  cve_database: "./data/cve.db"
  severity_threshold: "medium"
  
analysis:
  method: "critical"
  max_paths: 100
  include_medium_risk: true
  
visualization:
  format: "html"
  interactive: true
  show_labels: true
  color_by_risk: true
```

## Architecture

The Attack Path Analyzer follows a modular pipeline:

1. **Discovery Module**: Network scanning and host enumeration
2. **Service Detection**: Port scanning and service fingerprinting
3. **Vulnerability Assessment**: CVE matching and risk calculation
4. **Graph Builder**: Constructs attack path graph
5. **Path Analyzer**: Finds and scores attack paths
6. **Visualization**: Generates visual representations

## Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
