# nt_scanner

A lightweight command-line TCP port scanner written in Python. It scans single ports or port ranges on a target host, identifies common network services, resolves hostnames and MAC addresses, looks up device manufacturers, and optionally exports the results to a text file.

## Features

- **TCP Port Scanning:** Scan a single port, a custom port range, or the default range (`1–3299`).
- **Service & Protocol Detection:** Identifies common ports and protocols (SSH, HTTP, HTTPS, FTP, SMB, RDP, MySQL, PostgreSQL, etc.).
- **Host & Hardware Reconnaissance:** Resolves reverse DNS hostnames, target MAC addresses, and hardware vendors using the MAC Vendors API.
- **File Export:** Appends formatted scan results to a specified output file.

## Requirements

- Python 3.x
- `getmac`
- `requests`

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/doummas/network_scanner.git
   cd network_scanner
   ```

2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

```bash
python nt_scanner.py <host> [port | start_port-end_port] [output_file]
```

### Arguments

| Argument | Required | Description |
| :--- | :---: | :--- |
| `<host>` | Yes | Target IPv4 address or hostname (e.g., `127.0.0.1` or `192.168.1.1`). |
| `[ports]` | No | Single port (`80`) or port range (`20-1000`). Defaults to `1-3299`. |
| `[output_file]` | No | File path where open port details will be appended. |

### Examples

Scan default ports (`1–3299`) on localhost:
```bash
python network_scanner.py 127.0.0.1
```

Scan a custom port range:
```bash
python network_scanner.py 192.168.1.1 20-1000
```

Scan a single port:
```bash
python network_scanner.py 192.168.1.1 80
```

Scan a port range and save results to a file:
```bash
python network_scanner.py 192.168.1.1 1-1024 results.txt
```

Display the help menu:
```bash
python network_scannerr.py -h
```

## Example Output

### Terminal Output
```text
 [+]port 22 is open
 [+]mac adresse:00:1a:2b:3c:4d:5e
 [+]hostname : server.local
 [+]service: protocol:TCP/ service:SSH
 [+]Manufacturer: Cisco Systems, Inc
```

### Saved File Output (`results.txt`)
```text
ip: 192.168.1.1
port: 22
status: Open
mac_address: 00:1a:2b:3c:4d:5e
hostname: server.local
service: protocol:TCP/ service:SSH
manufacturer: Cisco Systems, Inc
//////////////////
```

## Disclaimer

This tool is intended for educational purposes and authorized network diagnostics only. Always obtain explicit permission before scanning networks or devices you do not own.
