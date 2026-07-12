"""
Attack Path Visualization
"""

import logging
import json
from typing import Dict, Any, List, Optional
from pathlib import Path


class AttackPathVisualizer:
    """Visualizes attack paths and graphs."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.logger = logging.getLogger("attack_path.visualization")
        self.color_scheme = {
            "host": "#4a90d9",
            "service": "#7b68ee",
            "vulnerability": "#dc3545",
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745"
        }
    
    def visualize_html(self, graph_data: Dict[str, Any], 
                      attack_paths: List[Dict[str, Any]] = None,
                      output_path: str = "attack_graph.html") -> str:
        """Generate interactive HTML visualization."""
        self.logger.info("Generating HTML visualization")
        
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])
        
        # Create D3.js visualization
        html = self._generate_d3_html(nodes, edges, attack_paths)
        
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output, 'w', encoding='utf-8') as f:
            f.write(html)
        
        self.logger.info(f"HTML visualization saved to: {output_path}")
        return output_path
    
    def _generate_d3_html(self, nodes: List[Dict], edges: List[Dict],
                         attack_paths: List[Dict] = None) -> str:
        """Generate D3.js HTML visualization."""
        
        # Prepare data for D3
        d3_nodes = []
        for node in nodes:
            node_type = node.get("type", "unknown")
            color = self.color_scheme.get(node_type, "#666")
            
            d3_nodes.append({
                "id": node.get("id", ""),
                "label": node.get("label", node.get("id", "")),
                "type": node_type,
                "color": color,
                "size": self._get_node_size(node_type)
            })
        
        d3_links = []
        for edge in edges:
            d3_links.append({
                "source": edge.get("source", ""),
                "target": edge.get("target", ""),
                "label": edge.get("label", "")
            })
        
        # Create attack paths data
        paths_data = []
        if attack_paths:
            for path in attack_paths:
                paths_data.append({
                    "nodes": path.get("nodes", []),
                    "risk_score": path.get("risk_score", 0)
                })
        
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Attack Path Visualization</title>
    <script src="https://d3js.org/d3.v7.min.js"></script>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                background: #1a1a2e; color: #eee; overflow: hidden; }}
        #container {{ width: 100vw; height: 100vh; position: relative; }}
        #graph {{ width: 100%; height: 100%; }}
        .controls {{ position: absolute; top: 20px; left: 20px; background: rgba(22, 33, 62, 0.9);
                    padding: 15px; border-radius: 8px; z-index: 100; }}
        .legend {{ position: absolute; bottom: 20px; left: 20px; background: rgba(22, 33, 62, 0.9);
                  padding: 15px; border-radius: 8px; z-index: 100; }}
        .legend-item {{ display: flex; align-items: center; margin: 5px 0; }}
        .legend-color {{ width: 20px; height: 20px; border-radius: 50%; margin-right: 10px; }}
        .stats {{ position: absolute; top: 20px; right: 20px; background: rgba(22, 33, 62, 0.9);
                 padding: 15px; border-radius: 8px; z-index: 100; }}
        .node {{ cursor: pointer; }}
        .node:hover {{ filter: brightness(1.2); }}
        .link {{ stroke-opacity: 0.6; }}
        .link:hover {{ stroke-opacity: 1; }}
        .tooltip {{ position: absolute; background: rgba(0,0,0,0.8); color: white;
                   padding: 10px; border-radius: 5px; pointer-events: none;
                   font-size: 12px; z-index: 1000; }}
        button {{ background: #e94560; color: white; border: none; padding: 8px 16px;
                 border-radius: 4px; cursor: pointer; margin: 5px; }}
        button:hover {{ background: #c73e54; }}
    </style>
</head>
<body>
    <div id="container">
        <svg id="graph"></svg>
        
        <div class="controls">
            <h3>Attack Path Analyzer</h3>
            <button onclick="resetZoom()">Reset View</button>
            <button onclick="highlightCriticalPath()">Highlight Critical Path</button>
            <button onclick="toggleLabels()">Toggle Labels</button>
        </div>
        
        <div class="legend">
            <h4>Legend</h4>
            <div class="legend-item">
                <div class="legend-color" style="background: {self.color_scheme['host']}"></div>
                <span>Host</span>
            </div>
            <div class="legend-item">
                <div class="legend-color" style="background: {self.color_scheme['service']}"></div>
                <span>Service</span>
            </div>
            <div class="legend-item">
                <div class="legend-color" style="background: {self.color_scheme['vulnerability']}"></div>
                <span>Vulnerability</span>
            </div>
        </div>
        
        <div class="stats">
            <h4>Statistics</h4>
            <p>Nodes: {len(d3_nodes)}</p>
            <p>Edges: {len(d3_links)}</p>
            <p>Attack Paths: {len(paths_data)}</p>
        </div>
    </div>
    
    <div class="tooltip" id="tooltip" style="display: none;"></div>
    
    <script>
        const nodes = {json.dumps(d3_nodes)};
        const links = {json.dumps(d3_links)};
        const attackPaths = {json.dumps(paths_data)};
        
        const width = window.innerWidth;
        const height = window.innerHeight;
        
        const svg = d3.select("#graph")
            .attr("width", width)
            .attr("height", height);
        
        const g = svg.append("g");
        
        const zoom = d3.zoom()
            .scaleExtent([0.1, 4])
            .on("zoom", (event) => {{
                g.attr("transform", event.transform);
            }});
        
        svg.call(zoom);
        
        const simulation = d3.forceSimulation(nodes)
            .force("link", d3.forceLink(links).id(d => d.id).distance(100))
            .force("charge", d3.forceManyBody().strength(-300))
            .force("center", d3.forceCenter(width / 2, height / 2))
            .force("collision", d3.forceCollide().radius(50));
        
        const link = g.append("g")
            .selectAll("line")
            .data(links)
            .enter().append("line")
            .attr("class", "link")
            .attr("stroke", "#999")
            .attr("stroke-width", 2)
            .attr("marker-end", "url(#arrow)");
        
        const node = g.append("g")
            .selectAll("circle")
            .data(nodes)
            .enter().append("circle")
            .attr("class", "node")
            .attr("r", d => d.size)
            .attr("fill", d => d.color)
            .call(d3.drag()
                .on("start", dragstarted)
                .on("drag", dragged)
                .on("end", dragended));
        
        const label = g.append("g")
            .selectAll("text")
            .data(nodes)
            .enter().append("text")
            .attr("dx", 15)
            .attr("dy", 4)
            .text(d => d.label)
            .style("fill", "#fff")
            .style("font-size", "10px");
        
        // Tooltip
        const tooltip = d3.select("#tooltip");
        
        node.on("mouseover", (event, d) => {{
            tooltip.style("display", "block")
                .html(`<strong>${{d.label}}</strong><br>Type: ${{d.type}}`)
                .style("left", (event.pageX + 10) + "px")
                .style("top", (event.pageY - 10) + "px`);
        }})
        .on("mouseout", () => {{
            tooltip.style("display", "none");
        }});
        
        simulation.on("tick", () => {{
            link
                .attr("x1", d => d.source.x)
                .attr("y1", d => d.source.y)
                .attr("x2", d => d.target.x)
                .attr("y2", d => d.target.y);
            
            node
                .attr("cx", d => d.x)
                .attr("cy", d => d.y);
            
            label
                .attr("x", d => d.x)
                .attr("y", d => d.y);
        }});
        
        function dragstarted(event, d) {{
            if (!event.active) simulation.alphaTarget(0.3).restart();
            d.fx = d.x;
            d.fy = d.y;
        }}
        
        function dragged(event, d) {{
            d.fx = event.x;
            d.fy = event.y;
        }}
        
        function dragended(event, d) {{
            if (!event.active) simulation.alphaTarget(0);
            d.fx = null;
            d.fy = null;
        }}
        
        function resetZoom() {{
            svg.transition().duration(750).call(zoom.transform, d3.zoomIdentity);
        }}
        
        function highlightCriticalPath() {{
            if (attackPaths.length > 0) {{
                const path = attackPaths[0].nodes;
                node.attr("opacity", d => path.includes(d.id) ? 1 : 0.3);
                link.attr("opacity", d => {{
                    const sourceId = typeof d.source === 'object' ? d.source.id : d.source;
                    const targetId = typeof d.target === 'object' ? d.target.id : d.target;
                    for (let i = 0; i < path.length - 1; i++) {{
                        if (path[i] === sourceId && path[i+1] === targetId) return 1;
                    }}
                    return 0.1;
                }});
            }}
        }}
        
        let showLabels = true;
        function toggleLabels() {{
            showLabels = !showLabels;
            label.style("display", showLabels ? "block" : "none");
        }}
        
        // Add arrow marker
        svg.append("defs").append("marker")
            .attr("id", "arrow")
            .attr("viewBox", "0 -5 10 10")
            .attr("refX", 20)
            .attr("refY", 0)
            .attr("markerWidth", 6)
            .attr("markerHeight", 6)
            .attr("orient", "auto")
            .append("path")
            .attr("d", "M0,-5L10,0L0,5")
            .attr("fill", "#999");
    </script>
</body>
</html>"""
    
    def _get_node_size(self, node_type: str) -> int:
        """Get node size based on type."""
        sizes = {
            "host": 20,
            "service": 15,
            "vulnerability": 25
        }
        return sizes.get(node_type, 10)
    
    def visualize_text(self, graph_data: Dict[str, Any],
                      attack_paths: List[Dict[str, Any]] = None) -> str:
        """Generate text-based visualization."""
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])
        
        lines = ["=" * 60]
        lines.append("ATTACK PATH GRAPH")
        lines.append("=" * 60)
        lines.append("")
        
        # Group nodes by type
        hosts = [n for n in nodes if n.get("type") == "host"]
        services = [n for n in nodes if n.get("type") == "service"]
        vulns = [n for n in nodes if n.get("type") == "vulnerability"]
        
        lines.append(f"HOSTS ({len(hosts)}):")
        for host in hosts:
            lines.append(f"  - {host.get('label', host.get('id', ''))}")
        
        lines.append(f"\nSERVICES ({len(services)}):")
        for service in services:
            lines.append(f"  - {service.get('label', service.get('id', ''))}")
        
        lines.append(f"\nVULNERABILITIES ({len(vulns)}):")
        for vuln in vulns:
            lines.append(f"  - {vuln.get('label', vuln.get('id', ''))}")
        
        if attack_paths:
            lines.append("\n" + "=" * 60)
            lines.append("ATTACK PATHS")
            lines.append("=" * 60)
            
            for i, path in enumerate(attack_paths[:5], 1):
                lines.append(f"\nPath {i} (Risk: {path.get('risk_score', 0):.1f}):")
                for node in path.get("nodes", []):
                    lines.append(f"  -> {node}")
        
        return "\n".join(lines)
