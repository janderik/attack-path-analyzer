"""
Network Discovery Module
"""

import logging
import socket
from typing import Dict, Any, List
from datetime import datetime
import ipaddress


class NetworkDiscovery:
    """Discovers hosts and services on the network."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.logger = logging.getLogger("attack_path.discovery")
        self.timeout = self.config.get("timeout", 1)
        self.threads = self.config.get("threads", 100)
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 
                            443, 445, 993, 995, 1433, 1521, 3306, 3389, 
                            5432, 5900, 8080, 8443]
    
    def discover_hosts(self, target: str) -> List[Dict[str, Any]]:
        """Discover hosts in the target network."""
        self.logger.info(f"Discovering hosts in: {target}")
        
        hosts = []
        
        try:
            network = ipaddress.ip_network(target, strict=False)
            
            for ip in network.hosts():
                host = self._probe_host(str(ip))
                if host:
                    hosts.append(host)
                    
        except ValueError:
            # Single IP
            host = self._probe_host(target)
            if host:
                hosts.append(host)
        
        self.logger.info(f"Discovered {len(hosts)} hosts")
        return hosts
    
    def _probe_host(self, ip: str) -> Dict[str, Any]:
        """Probe a single host for responsiveness."""
        try:
            # Try to create a socket connection
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Try common ports
            for port in [80, 443, 22, 445]:
                result = sock.connect_ex((ip, port))
                if result == 0:
                    sock.close()
                    return {
                        "ip": ip,
                        "hostname": self._resolve_hostname(ip),
                        "status": "up",
                        "discovered_at": datetime.utcnow().isoformat(),
                        "open_ports": [port]
                    }
            
            sock.close()
            
            # Check if host responds to ping (ICMP)
            if self._ping(ip):
                return {
                    "ip": ip,
                    "hostname": self._resolve_hostname(ip),
                    "status": "up",
                    "discovered_at": datetime.utcnow().isoformat(),
                    "open_ports": []
                }
                
        except Exception as e:
            self.logger.debug(f"Failed to probe {ip}: {e}")
        
        return None
    
    def _ping(self, ip: str) -> bool:
        """Ping a host."""
        import subprocess
        import platform
        
        param = "-n" if platform.system().lower() == "windows" else "-c"
        timeout_param = "-w" if platform.system().lower() == "windows" else "-W"
        
        try:
            result = subprocess.run(
                ["ping", param, "1", timeout_param, "1", ip],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False
    
    def _resolve_hostname(self, ip: str) -> str:
        """Resolve IP to hostname."""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except socket.herror:
            return ""
    
    def scan_ports(self, ip: str, ports: List[int] = None) -> List[Dict[str, Any]]:
        """Scan ports on a host."""
        ports = ports or self.common_ports
        open_ports = []
        
        self.logger.info(f"Scanning ports on {ip}")
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                
                result = sock.connect_ex((ip, port))
                
                if result == 0:
                    service = self._detect_service(ip, port)
                    open_ports.append({
                        "port": port,
                        "state": "open",
                        "service": service,
                        "version": ""
                    })
                
                sock.close()
                
            except Exception as e:
                self.logger.debug(f"Port scan error on {ip}:{port}: {e}")
        
        return open_ports
    
    def _detect_service(self, ip: str, port: int) -> str:
        """Detect service running on a port."""
        # Common port to service mapping
        service_map = {
            21: "ftp",
            22: "ssh",
            23: "telnet",
            25: "smtp",
            53: "dns",
            80: "http",
            110: "pop3",
            135: "msrpc",
            139: "netbios-ssn",
            143: "imap",
            443: "https",
            445: "microsoft-ds",
            993: "imaps",
            995: "pop3s",
            1433: "ms-sql-s",
            1521: "oracle",
            3306: "mysql",
            3389: "ms-wbt-server",
            5432: "postgresql",
            5900: "vnc",
            8080: "http-proxy",
            8443: "https-alt"
        }
        
        # Try to get banner
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((ip, port))
            
            # Try to receive banner
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            
            sock.close()
            
            # Parse banner for service info
            if "HTTP" in banner:
                return "http"
            elif "SSH" in banner:
                return "ssh"
            
        except Exception:
            pass
        
        return service_map.get(port, "unknown")
    
    def get_network_info(self, ip: str) -> Dict[str, Any]:
        """Get network information for a host."""
        info = {
            "ip": ip,
            "hostname": self._resolve_hostname(ip),
            "interfaces": [],
            "routes": []
        }
        
        try:
            import psutil
            
            # Get network interfaces
            for name, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.address == ip:
                        info["interfaces"].append({
                            "name": name,
                            "address": addr.address,
                            "netmask": addr.netmask
                        })
        except ImportError:
            pass
        
        return info
