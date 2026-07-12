"""
Attack Path Graph Builder
"""

import logging
import json
from typing import Dict, Any, List, Tuple, Optional
from datetime import datetime
import networkx as nx


class AttackGraphBuilder:
    """Builds attack path graphs from discovery data."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.logger = logging.getLogger("attack_path.graph")
        self.graph = nx.DiGraph()
        self.node_counter = 0
    
    def build_graph(self, hosts: List[Dict[str, Any]], 
                   services: Dict[str, List[Dict[str, Any]]] = None,
                   vulnerabilities: Dict[str, List[Dict[str, Any]]] = None) -> nx.DiGraph:
        """Build attack graph from discovery data."""
        self.logger.info("Building attack graph")
        
        # Add host nodes
        for host in hosts:
            self._add_host_node(host)
        
        # Add service nodes
        if services:
            for host_ip, host_services in services.items():
                for service in host_services:
                    self._add_service_node(host_ip, service)
        
        # Add vulnerability nodes
        if vulnerabilities:
            for service_key, vulns in vulnerabilities.items():
                for vuln in vulns:
                    self._add_vulnerability_node(service_key, vuln)
        
        # Add network connections
        self._add_network_connections(hosts)
        
        self.logger.info(f"Graph built: {self.graph.number_of_nodes()} nodes, "
                        f"{self.graph.number_of_edges()} edges")
        
        return self.graph
    
    def _add_host_node(self, host: Dict[str, Any]) -> str:
        """Add a host node to the graph."""
        ip = host.get("ip", f"host-{self.node_counter}")
        node_id = f"host_{ip}"
        
        self.graph.add_node(node_id,
            type="host",
            ip=ip,
            hostname=host.get("hostname", ""),
            os=host.get("os", "unknown"),
            label=f"{host.get('hostname', ip)}\n({ip})"
        )
        
        self.node_counter += 1
        return node_id
    
    def _add_service_node(self, host_ip: str, service: Dict[str, Any]) -> str:
        """Add a service node to the graph."""
        port = service.get("port", 0)
        node_id = f"service_{host_ip}_{port}"
        host_node_id = f"host_{host_ip}"
        
        self.graph.add_node(node_id,
            type="service",
            host=host_ip,
            port=port,
            service_name=service.get("service", "unknown"),
            version=service.get("version", ""),
            label=f"{service.get('service', 'unknown')}\n({port})"
        )
        
        # Add edge from host to service
        self.graph.add_edge(host_node_id, node_id,
            relationship="runs",
            label="runs"
        )
        
        return node_id
    
    def _add_vulnerability_node(self, service_key: str, vuln: Dict[str, Any]) -> str:
        """Add a vulnerability node to the graph."""
        vuln_id = vuln.get("id", f"vuln-{self.node_counter}")
        node_id = f"vuln_{vuln_id}"
        
        severity = vuln.get("severity", "low").lower()
        
        self.graph.add_node(node_id,
            type="vulnerability",
            vuln_id=vuln_id,
            name=vuln.get("name", "Unknown Vulnerability"),
            severity=severity,
            cve=vuln.get("cve", ""),
            cvss=vuln.get("cvss", 0),
            label=f"{vuln.get('name', 'Vuln')}\n({severity})"
        )
        
        # Add edge from service to vulnerability
        self.graph.add_edge(service_key, node_id,
            relationship="has_vulnerability",
            label="has vuln"
        )
        
        return node_id
    
    def _add_network_connections(self, hosts: List[Dict[str, Any]]) -> None:
        """Add network connections between hosts."""
        # Add edges based on network proximity
        host_ips = [h.get("ip") for h in hosts if h.get("ip")]
        
        for i, ip1 in enumerate(host_ips):
            for ip2 in host_ips[i+1:]:
                # Check if hosts are in same subnet
                if self._same_subnet(ip1, ip2):
                    self.graph.add_edge(
                        f"host_{ip1}", f"host_{ip2}",
                        relationship="network",
                        label="network"
                    )
    
    def _same_subnet(self, ip1: str, ip2: str) -> bool:
        """Check if two IPs are in the same subnet."""
        try:
            import ipaddress
            net1 = ipaddress.ip_network(f"{ip1}/24", strict=False)
            net2 = ipaddress.ip_network(f"{ip2}/24", strict=False)
            return net1 == net2
        except:
            return False
    
    def find_critical_paths(self, start_nodes: List[str] = None,
                           end_nodes: List[str] = None) -> List[List[str]]:
        """Find critical attack paths."""
        if not start_nodes:
            start_nodes = [n for n, d in self.graph.nodes(data=True) 
                          if d.get("type") == "host"][:3]
        
        if not end_nodes:
            end_nodes = [n for n, d in self.graph.nodes(data=True) 
                        if d.get("type") == "vulnerability"][:3]
        
        critical_paths = []
        
        for start in start_nodes:
            for end in end_nodes:
                try:
                    if nx.has_path(self.graph, start, end):
                        # Find all simple paths
                        paths = list(nx.all_simple_paths(
                            self.graph, start, end, cutoff=5
                        ))
                        
                        # Calculate path scores
                        scored_paths = []
                        for path in paths:
                            score = self._calculate_path_score(path)
                            scored_paths.append((path, score))
                        
                        # Sort by score
                        scored_paths.sort(key=lambda x: x[1], reverse=True)
                        
                        # Add top paths
                        for path, score in scored_paths[:3]:
                            critical_paths.append(path)
                            
                except nx.NetworkXError:
                    continue
        
        return critical_paths
    
    def _calculate_path_score(self, path: List[str]) -> float:
        """Calculate a score for an attack path."""
        score = 0.0
        
        for node in path:
            node_data = self.graph.nodes.get(node, {})
            node_type = node_data.get("type", "")
            
            if node_type == "vulnerability":
                severity = node_data.get("severity", "low")
                severity_scores = {
                    "critical": 40,
                    "high": 30,
                    "medium": 20,
                    "low": 10
                }
                score += severity_scores.get(severity, 10)
            
            elif node_type == "service":
                port = node_data.get("port", 0)
                if port in [22, 445, 3389, 3306]:
                    score += 20
                else:
                    score += 10
            
            elif node_type == "host":
                score += 5
        
        return score
    
    def get_node_neighbors(self, node_id: str, direction: str = "both") -> List[str]:
        """Get neighbors of a node."""
        if direction == "out":
            return list(self.graph.successors(node_id))
        elif direction == "in":
            return list(self.graph.predecessors(node_id))
        else:
            return list(self.graph.neighbors(node_id))
    
    def export_graph(self, format: str = "json") -> str:
        """Export graph in specified format."""
        if format == "json":
            graph_data = {
                "nodes": [
                    {"id": node, **data}
                    for node, data in self.graph.nodes(data=True)
                ],
                "edges": [
                    {"source": u, "target": v, **data}
                    for u, v, data in self.graph.edges(data=True)
                ]
            }
            return json.dumps(graph_data, indent=2)
        
        elif format == "dot":
            return nx.drawing.nx_pydot.to_pydot(self.graph).to_string()
        
        return str(self.graph)
