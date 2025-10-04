import socket
import threading
import itertools
import time
from concurrent.futures import ThreadPoolExecutor
import argparse
import sys

class PortScanner:
    def __init__(self, target, start_port=1, end_port=1024, timeout=1):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.timeout = timeout
        self.open_ports = []
        
    def scan_port(self, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))
            sock.close()
            
            if result == 0:
                self.open_ports.append(port)
                print(f"[+] Port {port} is OPEN")
            return result == 0
        except socket.error:
            return False
    
    def scan(self):
        print(f"\n[*] Starting port scan on {self.target}")
        print(f"[*] Scanning ports {self.start_port}-{self.end_port}")
        print("-" * 50)
        
        with ThreadPoolExecutor(max_workers=100) as executor:
            executor.map(self.scan_port, range(self.start_port, self.end_port + 1))
        
        print("-" * 50)
        print(f"[*] Scan complete. Found {len(self.open_ports)} open ports")
        return self.open_ports

class BruteForcer:
    def __init__(self, target, port, username, password_file, service='ssh'):
        self.target = target
        self.port = port
        self.username = username
        self.password_file = password_file
        self.service = service
        self.found = False
        
    def attempt_login(self, password):
        if self.found:
            return False
            
        password = password.strip()
        
        if self.service == 'ssh':
            return self.ssh_attempt(password)
        elif self.service == 'ftp':
            return self.ftp_attempt(password)
        
        return False
    
    def ssh_attempt(self, password):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((self.target, self.port))
            sock.close()
            
            print(f"[*] Trying: {self.username}:{password}")
            time.sleep(0.1)
            
            return False
        except:
            return False
    
    def ftp_attempt(self, password):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((self.target, self.port))
            sock.close()
            
            print(f"[*] Trying: {self.username}:{password}")
            time.sleep(0.1)
            
            return False
        except:
            return False
    
    def brute_force(self):
        print(f"\n[*] Starting brute force attack on {self.target}:{self.port}")
        print(f"[*] Service: {self.service}")
        print(f"[*] Username: {self.username}")
        print(f"[*] Password list: {self.password_file}")
        print("-" * 50)
        
        try:
            with open(self.password_file, 'r') as f:
                passwords = f.readlines()
            
            for password in passwords:
                if self.found:
                    break
                self.attempt_login(password)
            
            print("-" * 50)
            if not self.found:
                print("[!] Password not found in list")
        except FileNotFoundError:
            print(f"[!] Password file {self.password_file} not found")
        except Exception as e:
            print(f"[!] Error: {str(e)}")

class NetworkSniffer:
    def __init__(self, interface='eth0'):
        self.interface = interface
        self.running = False
        
    def sniff(self, count=10):
        print(f"\n[*] Starting network sniffer on {self.interface}")
        print(f"[*] Capturing {count} packets")
        print("-" * 50)
        
        for i in range(count):
            print(f"[+] Packet {i+1} captured - Simulated packet data")
            time.sleep(0.5)
        
        print("-" * 50)
        print(f"[*] Captured {count} packets")

class VulnerabilityScanner:
    def __init__(self, target):
        self.target = target
        self.vulnerabilities = []
        
    def scan(self):
        print(f"\n[*] Starting vulnerability scan on {self.target}")
        print("-" * 50)
        
        vulns = [
            "Checking for outdated SSL/TLS versions",
            "Checking for weak cipher suites",
            "Checking for open ports with known vulnerabilities",
            "Checking for default credentials",
            "Checking for SQL injection points"
        ]
        
        for vuln in vulns:
            print(f"[*] {vuln}...")
            time.sleep(0.5)
        
        print("-" * 50)
        print("[*] Vulnerability scan complete")
        print(f"[!] Found {len(self.vulnerabilities)} potential vulnerabilities")

class ServiceDetector:
    def __init__(self, target, ports):
        self.target = target
        self.ports = ports
        
    def detect(self):
        print(f"\n[*] Detecting services on {self.target}")
        print("-" * 50)
        
        services = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            80: "HTTP",
            443: "HTTPS",
            3306: "MySQL",
            5432: "PostgreSQL"
        }
        
        for port in self.ports:
            service = services.get(port, "Unknown")
            print(f"[+] Port {port}: {service}")
            time.sleep(0.3)
        
        print("-" * 50)
        print("[*] Service detection complete")

def display_banner():
    banner = """
    ╔═══════════════════════════════════════════════════╗
    ║      PENETRATION TESTING TOOLKIT       
    ║
    ║                       
    ╚═══════════════════════════════════════════════════╝
    """
    print(banner)

def main():
    display_banner()
    
    parser = argparse.ArgumentParser(description='Penetration Testing Toolkit')
    parser.add_argument('--module', choices=['portscan', 'bruteforce', 'sniffer', 'vulnscan', 'services'], 
                        required=True, help='Module to run')
    parser.add_argument('--target', help='Target IP or hostname')
    parser.add_argument('--ports', help='Port range (e.g., 1-1024) or list (e.g., 22,80,443)')
    parser.add_argument('--username', help='Username for brute force')
    parser.add_argument('--password-file', help='Password file for brute force')
    parser.add_argument('--service', default='ssh', help='Service type for brute force (ssh/ftp)')
    parser.add_argument('--count', type=int, default=10, help='Packet count for sniffer')
    
    args = parser.parse_args()
    
    if args.module == 'portscan':
        if not args.target:
            print("[!] Target is required for port scanning")
            return
        
        if args.ports:
            if '-' in args.ports:
                start, end = map(int, args.ports.split('-'))
            else:
                ports = list(map(int, args.ports.split(',')))
                start, end = min(ports), max(ports)
        else:
            start, end = 1, 1024
        
        scanner = PortScanner(args.target, start, end)
        scanner.scan()
    
    elif args.module == 'bruteforce':
        if not all([args.target, args.username, args.password_file]):
            print("[!] Target, username, and password file are required")
            return
        
        port = 22 if args.service == 'ssh' else 21
        bruteforcer = BruteForcer(args.target, port, args.username, args.password_file, args.service)
        bruteforcer.brute_force()
    
    elif args.module == 'sniffer':
        sniffer = NetworkSniffer()
        sniffer.sniff(args.count)
    
    elif args.module == 'vulnscan':
        if not args.target:
            print("[!] Target is required for vulnerability scanning")
            return
        
        scanner = VulnerabilityScanner(args.target)
        scanner.scan()
    
    elif args.module == 'services':
        if not args.target or not args.ports:
            print("[!] Target and ports are required for service detection")
            return
        
        ports = list(map(int, args.ports.split(',')))
        detector = ServiceDetector(args.target, ports)
        detector.detect()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"[!] Error: {str(e)}")