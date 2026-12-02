from socket import *
from sys import *
from getmac import get_mac_address
import requests


def show_help():
    help_text = """
nt_scanner - Lightweight Python TCP Port & Host Scanner

Usage:
  python nt_scanner.py <host> [port | start_port-end_port] [output_file]
  python nt_scanner.py -h | --help

Arguments:
  host          Target IPv4 address or domain name (e.g., 127.0.0.1)
  ports         (Optional) Single port (e.g., 80) or range (e.g., 20-443).
                Defaults to ports 1-3299 if omitted.
  output_file   (Optional) File path to save open port results.
  verbose        (Optional)  for verbose output

Options:
  -h, --help    Show this help message and exit.
  -v            for verbose output

Examples:
  python nt_scanner.py 127.0.0.1 -v
  python nt_scanner.py 192.168.1.1 20-1000
  python nt_scanner.py 192.168.1.1 1-1024 scan_results.txt
"""
    print(help_text.strip())
    exit(0)


def parametres():
    global verbose
    if len(argv) < 2:
        print("Usage: python nt_scanner.py <host> [start_port-end_port]")
        exit(1)
    verbose = "-v" in argv
    if verbose:
        argv.remove("-v")
    host = argv[1]
    ports = argv[2] if len(argv) > 2 else ""
    output = argv[3] if len(argv) > 3 else ""

    if ports != "":
        try:
            if ports.find("-") != -1:
                p1 = int(ports[0:ports.find("-")])
                p2 = int(ports[ports.find("-") + 1:])
                if p1<0 or p2>65535:
                    print("Ports range incorrect\n")
                    exit(0)
                if p1 > p2:
                    print("The second ports must be superior of the first port\n")
                    exit(1)
                

            else:
                p1 = p2 = int(ports)
        except:
            print("the port must be integer ")
            exit(1)
        
    port = []
    if ports == "":
        for i in range(1, 3300):
            port.append(i)
    else:
        for i in range(p1, p2 + 1):
            port.append(i)

    return host, port, output


def detect_ports(p):
    known_ports = {
        20: {"protocol": "TCP", "service": "FTP Data"},
        21: {"protocol": "TCP", "service": "FTP Control"},
        22: {"protocol": "TCP", "service": "SSH"},
        23: {"protocol": "TCP", "service": "Telnet"},
        25: {"protocol": "TCP", "service": "SMTP"},
        53: {"protocol": "TCP/UDP", "service": "DNS"},
        67: {"protocol": "UDP", "service": "DHCP Server"},
        68: {"protocol": "UDP", "service": "DHCP Client"},
        69: {"protocol": "UDP", "service": "TFTP"},
        80: {"protocol": "TCP", "service": "HTTP"},
        88: {"protocol": "TCP/UDP", "service": "Kerberos"},
        110: {"protocol": "TCP", "service": "POP3"},
        123: {"protocol": "UDP", "service": "NTP"},
        137: {"protocol": "TCP/UDP", "service": "NetBIOS Name Service"},
        138: {"protocol": "TCP/UDP", "service": "NetBIOS Datagram Service"},
        139: {"protocol": "TCP/UDP", "service": "NetBIOS Session Service"},
        143: {"protocol": "TCP", "service": "IMAP"},
        161: {"protocol": "UDP", "service": "SNMP"},
        162: {"protocol": "UDP", "service": "SNMP Trap"},
        179: {"protocol": "TCP", "service": "BGP"},
        389: {"protocol": "TCP/UDP", "service": "LDAP"},
        443: {"protocol": "TCP/UDP", "service": "HTTPS"},
        445: {"protocol": "TCP", "service": "SMB"},
        636: {"protocol": "TCP", "service": "LDAPS"},
        993: {"protocol": "TCP", "service": "IMAPS"},
        995: {"protocol": "TCP", "service": "POP3S"},
        1433: {"protocol": "TCP", "service": "Microsoft SQL Server"},
        1521: {"protocol": "TCP", "service": "Oracle Database"},
        1723: {"protocol": "TCP", "service": "PPTP"},
        3306: {"protocol": "TCP", "service": "MySQL / MariaDB"},
        3389: {"protocol": "TCP/UDP", "service": "RDP"},
        5432: {"protocol": "TCP", "service": "PostgreSQL"},
        5900: {"protocol": "TCP", "service": "VNC"},
        8000: {"protocol": "TCP", "service": "HTTP Alternate / Proxy"},
        8080: {"protocol": "TCP", "service": "HTTP Alternate / Proxy"},
    }
    return f'protocol:{known_ports[p]["protocol"]}/ service:{known_ports[p]["service"]}'


def get_host_details(host):
    if host in ("127.0.0.1", "localhost"):
        mac_address = get_mac_address()
    else:
        mac_address = get_mac_address(ip=host) or get_mac_address(hostname=host)

    try:
        hostname = gethostbyaddr(host)[0]
    except:
        hostname = "Unknown"

    manufacturer = None
    if mac_address:
        try:
            response = requests.get(f"https://api.macvendors.com/{mac_address}", timeout=3)
            if response.status_code == 200:
                manufacturer = response.text
        except:
            print("api expired")

    return mac_address, hostname, manufacturer


def scan(host, port, output):
    r = 0
    info_list = []
    mac_address, hostname, manufacturer = get_host_details(host)
    
    for p in port:
        info = {
            "ip": host,
            "port": p,
            "status": "Closed",
            "mac_address": mac_address,
            "hostname": hostname,
            "service": None,
            "manufacturer": manufacturer,
        }
        if verbose and p%(len(port)//10) == 0:
            print(f"[+]Now scanning port: {p} ",flush=True)
        with socket(AF_INET, SOCK_STREAM) as s:
            s.settimeout(0.05)
            if s.connect_ex((host, p)) == 0:
                r += 1
                info["status"] = "Open"
                try:
                    info["service"] = detect_ports(int(p))
                except:
                    info["service"] = "Unknown"

                print(
                    f' [+]port {p} is open\n'
                    f' [+]mac adresse:{info["mac_address"]}\n'
                    f' [+]hostname : {info["hostname"]} \n'
                    f' [+]service: {info["service"]}'
                )
                if info["manufacturer"]:
                    print(f" [+]Manufacturer: {info['manufacturer']}")

                if output != "":
                    with open(output, "a") as f:
                        f.write(
                            f'ip: {info["ip"]}\n'
                            f'port: {info["port"]}\n'
                            f'status: {info["status"]}\n'
                            f'mac_address: {info["mac_address"]}\n'
                            f'hostname: {info["hostname"]}\n'
                            f'service: {info["service"]}\n'
                            f'manufacturer: {info["manufacturer"]}\n'
                            f'//////////////////\n'
                        )
                

                info_list.append(info)

    if r == 0:
        print("All ports in the port list is closed")


if __name__ == "__main__":
    if ("-h" in argv) or ("--help" in argv):
        show_help()
    host, port, output = parametres()
    scan(host, port, output)
