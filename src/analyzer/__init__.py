"""
Core Analysis Engine
"""

import logging
import json
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime
import networkx as nx


class AttackPath:
    """Represents a discovered attack path."""
    
    def __init__(self, path_id: str, nodes: List[str], edges: List[Tuple[str, str]]):
        self.id = path_id
        self.nodes = nodes
        self.edges = edges
        self.risk_score = 0.0
        self.steps = []
        self.created_at = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "nodes": self.nodes,
            "edges": self.edges,
            "risk_score": self.risk_score,
            "steps": self.steps,
            "created_at": self.created_at.isoformat()
        }


class AnalysisEngine:
    """Core analysis engine for attack path discovery."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.logger = logging.getLogger("attack_path.analyzer")
        self.graph = nx.DiGraph()
        self.attack_paths = []
        self.hosts = {}
        self.services = {}
        self.vulnerabilities = {}
    
    def add_host(self, host_data: Dict[str, Any]) -> None:
        """Add a host to the analysis."""
        ip = host_data.get("ip")
        if not ip:
            return
        
        self.hosts[ip] = host_data
        
        # Add node to graph
        self.graph.add_node(ip, 
            type="host",
            hostname=host_data.get("hostname", ""),
            os=host_data.get("os", "unknown"),
            **{k: v for k, v in host_data.items() if k not in ["ip", "hostname", "os"]}
        )
    
    def add_service(self, host_ip: str, service_data: Dict[str, Any]) -> None:
        """Add a service to a host."""
        port = service_data.get("port")
        if not port:
            return
        
        service_key = f"{host_ip}:{port}"
        self.services[service_key] = service_data
        
        # Add service node
        self.graph.add_node(service_key,
            type="service",
            host=host_ip,
            port=port,
            **{k: v for k, v in service_data.items() if k not in ["port"]}
        )
        
        # Add edge from host to service
        self.graph.add_edge(host_ip, service_key, relationship="runs")
    
    def add_vulnerability(self, service_key: str, vuln_data: Dict[str, Any]) -> None:
        """Add a vulnerability to a service."""
        vuln_id = vuln_data.get("id", f"vuln-{len(self.vulnerabilities)}")
        self.vulnerabilities[vuln_id] = vuln_data
        
        # Add vulnerability node
        self.graph.add_node(vuln_id,
            type="vulnerability",
            service=service_key,
            **vuln_data
        )
        
        # Add edge from service to vulnerability
        self.graph.add_edge(service_key, vuln_id, relationship="has_vulnerability")
    
    def add_network_connection(self, source_ip: str, dest_ip: str, 
                              connection_type: str = "tcp") -> None:
        """Add a network connection between hosts."""
        self.graph.add_edge(source_ip, dest_ip,
            type="connection",
            protocol=connection_type,
            relationship="connects_to"
        )
    
    def analyze(self, method: str = "critical") -> List[AttackPath]:
        """Analyze attack paths."""
        self.logger.info(f"Starting attack path analysis (method: {method})")
        
        # Find entry points (external facing hosts)
        entry_points = self._find_entry_points()
        
        # Find high-value targets
        high_value_targets = self._find_high_value_targets()
        
        # Find paths based on method
        if method == "shortest":
            paths = self._find_shortest_paths(entry_points, high_value_targets)
        elif method == "critical":
            paths = self._find_critical_paths(entry_points, high_value_targets)
        else:
            paths = self._find_all_paths(entry_points, high_value_targets)
        
        # Calculate risk scores
        for path in paths:
            path.risk_score = self._calculate_risk_score(path)
            path.steps = self._generate_steps(path)
        
        # Sort by risk score
        paths.sort(key=lambda x: x.risk_score, reverse=True)
        
        self.attack_paths = paths
        self.logger.info(f"Found {len(paths)} attack paths")
        
        return paths
    
    def _find_entry_points(self) -> List[str]:
        """Find potential entry points (external facing hosts)."""
        entry_points = []
        
        for ip, host_data in self.hosts.items():
            # Check if host has external-facing services
            has_external = False
            
            for service_key, service_data in self.services.items():
                if service_key.startswith(ip):
                    port = service_data.get("port", 0)
                    # Common external ports
                    if port in [22, 80, 443, 8080, 8443, 21, 25, 53]:
                        has_external = True
                        break
            
            if has_external:
                entry_points.append(ip)
        
        return entry_points if entry_points else list(self.hosts.keys())[:3]
    
    def _find_high_value_targets(self) -> List[str]:
        """Find high-value target hosts."""
        targets = []
        
        for ip, host_data in self.hosts.items():
            hostname = host_data.get("hostname", "").lower()
            os = host_data.get("os", "").lower()
            
            # Check for high-value indicators
            if any(indicator in hostname for indicator in 
                   ["db", "database", "sql", "domain", "dc", "mail", "backup"]):
                targets.append(ip)
            elif any(indicator in os for indicator in ["windows server", "domain"]):
                targets.append(ip)
        
        return targets if targets else list(self.hosts.keys())[-3:]
    
    def _find_shortest_paths(self, entry_points: List[str], 
                            targets: List[str]) -> List[AttackPath]:
        """Find shortest paths from entry points to targets."""
        paths = []
        
        for entry in entry_points:
            for target in targets:
                try:
                    if nx.has_path(self.graph, entry, target):
                        shortest = nx.shortest_path(self.graph, entry, target)
                        edges = list(zip(shortest[:-1], shortest[1:]))
                        
                        path = AttackPath(
                            path_id=f"{entry}-to-{target}",
                            nodes=shortest,
                            edges=edges
                        )
                        paths.append(path)
                except nx.NetworkXError:
                    continue
        
        return paths
    
    def _find_critical_paths(self, entry_points: List[str], 
                            targets: List[str]) -> List[AttackPath]:
        """Find critical (highest risk) paths."""
        paths = []
        
        for entry in entry_points:
            for target in targets:
                try:
                    if nx.has_path(self.graph, entry, target):
                        # Use all simple paths
                        all_paths = list(nx.all_simple_paths(
                            self.graph, entry, target, cutoff=5
                        ))
                        
                        for path_nodes in all_paths[:10]:  # Limit paths
                            edges = list(zip(path_nodes[:-1], path_nodes[1:]))
                            path = AttackPath(
                                path_id=f"{entry}-to-{target}-critical",
                                nodes=path_nodes,
                                edges=edges
                            )
                            paths.append(path)
                except nx.NetworkXError:
                    continue
        
        return paths
    
    def _find_all_paths(self, entry_points: List[str], 
                       targets: List[str]) -> List[AttackPath]:
        """Find all paths from entry points to targets."""
        return self._find_critical_paths(entry_points, targets)
    
    def _calculate_risk_score(self, path: AttackPath) -> float:
        """Calculate risk score for an attack path."""
        score = 0.0
        
        for node in path.nodes:
            node_data = self.graph.nodes.get(node, {})
            
            # Host risk
            if node_data.get("type") == "host":
                score += 10
            
            # Service risk
            elif node_data.get("type") == "service":
                port = node_data.get("port", 0)
                # Higher risk for common vulnerable ports
                if port in [22, 445, 3389, 3306, 1433]:
                    score += 20
                else:
                    score += 10
            
            # Vulnerability risk
            elif node_data.get("type") == "vulnerability":
                severity = node_data.get("severity", "low").lower()
                severity_scores = {
                    "critical": 50,
                    "high": 40,
                    "medium": 25,
                    "low": 10
                }
                score += severity_scores.get(severity, 10)
        
        # Normalize to 0-100
        max_possible = len(path.nodes) * 50
        if max_possible > 0:
            score = (score / max_possible) * 100
        
        return min(score, 100.0)
    
    def _generate_steps(self, path: AttackPath) -> List[Dict[str, Any]]:
        """Generate human-readable steps for the attack path."""
        steps = []
        
        for i, node in enumerate(path.nodes):
            node_data = self.graph.nodes.get(node, {})
            
            step = {
                "step": i + 1,
                "node": node,
                "type": node_data.get("type", "unknown"),
                "description": self._generate_step_description(node, node_data)
            }
            steps.append(step)
        
        return steps
    
    def _generate_step_description(self, node: str, node_data: Dict[str, Any]) -> str:
        """Generate description for a step."""
        node_type = node_data.get("type", "unknown")
        
        if node_type == "host":
            hostname = node_data.get("hostname", "Unknown")
            return f"Access host {hostname} ({node})"
        
        elif node_type == "service":
            port = node_data.get("port", "unknown")
            service = node_data.get("service", "unknown")
            return f"Exploit {service} service on port {port}"
        
        elif node_type == "vulnerability":
            name = node_data.get("name", "Unknown")
            severity = node_data.get("severity", "unknown")
            return f"Exploit vulnerability: {name} (Severity: {severity})"
        
        return f"Access {node}"
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get analysis statistics."""
        return {
            "total_hosts": len(self.hosts),
            "total_services": len(self.services),
            "total_vulnerabilities": len(self.vulnerabilities),
            "total_paths": len(self.attack_paths),
            "graph_nodes": self.graph.number_of_nodes(),
            "graph_edges": self.graph.number_of_edges(),
            "avg_risk_score": sum(p.risk_score for p in self.attack_paths) / 
                             max(len(self.attack_paths), 1)
        }
    
    def export_graph(self, format: str = "json") -> str:
        """Export the attack graph."""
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
