#!/usr/bin/env python3
"""
Attack Path Analyzer - Main Entry Point
"""

import argparse
import logging
import sys
import json
import yaml
from pathlib import Path

from src.analyzer import AnalysisEngine
from src.discovery import NetworkDiscovery
from src.graph import AttackGraphBuilder
from src.visualization import AttackPathVisualizer


def setup_logging(level: str = "INFO") -> None:
    """Configure logging."""
    logging.basicConfig(
        level=getattr(logging, level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout)
        ]
    )


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Attack Path Analyzer - Network Attack Path Discovery',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py scan --target 192.168.1.0/24 --output results.json
  python main.py analyze --input results.json --output attack_paths.json
  python main.py visualize --input attack_paths.json --output attack_graph.html
  python main.py full --target 192.168.1.0/24 --output ./output
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to run')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Scan network')
    scan_parser.add_argument('--target', '-t', required=True, help='Target network (CIDR)')
    scan_parser.add_argument('--output', '-o', default='scan_results.json', help='Output file')
    scan_parser.add_argument('--config', '-c', help='Configuration file')
    scan_parser.add_argument('--quick', action='store_true', help='Quick scan')
    scan_parser.add_argument('--full', action='store_true', help='Full scan with version detection')
    scan_parser.add_argument('--ports', '-p', help='Ports to scan (comma-separated)')
    scan_parser.add_argument('--vuln-scan', action='store_true', help='Enable vulnerability scanning')
    
    # Analyze command
    analyze_parser = subparsers.add_parser('analyze', help='Analyze attack paths')
    analyze_parser.add_argument('--input', '-i', required=True, help='Input file (scan results)')
    analyze_parser.add_argument('--output', '-o', default='attack_paths.json', help='Output file')
    analyze_parser.add_argument('--method', '-m', choices=['shortest', 'critical', 'all'],
                               default='critical', help='Analysis method')
    
    # Visualize command
    viz_parser = subparsers.add_parser('visualize', help='Visualize attack paths')
    viz_parser.add_argument('--input', '-i', required=True, help='Input file (attack paths)')
    viz_parser.add_argument('--output', '-o', default='attack_graph.html', help='Output file')
    viz_parser.add_argument('--format', '-f', choices=['html', 'text'], default='html',
                           help='Output format')
    
    # Full workflow command
    full_parser = subparsers.add_parser('full', help='Run full workflow')
    full_parser.add_argument('--target', '-t', required=True, help='Target network')
    full_parser.add_argument('--output', '-o', default='./output', help='Output directory')
    full_parser.add_argument('--config', '-c', help='Configuration file')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Setup logging
    setup_logging("INFO")
    logger = logging.getLogger('attack_path')
    
    # Load configuration
    config = {}
    if hasattr(args, 'config') and args.config and Path(args.config).exists():
        with open(args.config) as f:
            config = yaml.safe_load(f)
    
    if args.command == 'scan':
        logger.info(f"Starting network scan on: {args.target}")
        
        # Initialize discovery
        discovery = NetworkDiscovery(config.get('discovery', {}))
        
        # Discover hosts
        hosts = discovery.discover_hosts(args.target)
        
        # Scan ports on discovered hosts
        services = {}
        for host in hosts:
            ip = host.get("ip")
            if args.ports:
                ports = [int(p) for p in args.ports.split(',')]
            else:
                ports = None
            
            host_services = discovery.scan_ports(ip, ports)
            if host_services:
                services[ip] = host_services
        
        # Prepare results
        results = {
            "target": args.target,
            "hosts": hosts,
            "services": services,
            "scan_time": __import__('datetime').datetime.utcnow().isoformat()
        }
        
        # Save results
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        
        logger.info(f"Scan complete. Results saved to: {args.output}")
        logger.info(f"Discovered {len(hosts)} hosts with {sum(len(s) for s in services.values())} services")
    
    elif args.command == 'analyze':
        logger.info("Starting attack path analysis")
        
        # Load scan results
        with open(args.input) as f:
            scan_results = json.load(f)
        
        # Initialize analyzer
        analyzer = AnalysisEngine(config.get('analysis', {}))
        
        # Add hosts
        for host in scan_results.get('hosts', []):
            analyzer.add_host(host)
        
        # Add services
        for host_ip, host_services in scan_results.get('services', {}).items():
            for service in host_services:
                analyzer.add_service(host_ip, service)
        
        # Run analysis
        attack_paths = analyzer.analyze(method=args.method)
        
        # Prepare results
        results = {
            "analysis_method": args.method,
            "statistics": analyzer.get_statistics(),
            "attack_paths": [p.to_dict() for p in attack_paths]
        }
        
        # Save results
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        
        logger.info(f"Analysis complete. Results saved to: {args.output}")
        logger.info(f"Found {len(attack_paths)} attack paths")
    
    elif args.command == 'visualize':
        logger.info("Generating visualization")
        
        # Load attack path results
        with open(args.input) as f:
            results = json.load(f)
        
        # Initialize visualizer
        visualizer = AttackPathVisualizer(config.get('visualization', {}))
        
        # Build graph data
        attack_paths = results.get('attack_paths', [])
        
        # Create graph data from paths
        graph_data = {"nodes": [], "edges": []}
        seen_nodes = set()
        
        for path in attack_paths:
            for node in path.get('nodes', []):
                if node not in seen_nodes:
                    graph_data['nodes'].append({
                        'id': node,
                        'label': node,
                        'type': 'host' if '.' in node else 'service'
                    })
                    seen_nodes.add(node)
        
        # Generate visualization
        if args.format == 'html':
            output_path = visualizer.visualize_html(graph_data, attack_paths, args.output)
        else:
            text = visualizer.visualize_text(graph_data, attack_paths)
            with open(args.output, 'w') as f:
                f.write(text)
            output_path = args.output
        
        logger.info(f"Visualization saved to: {output_path}")
    
    elif args.command == 'full':
        logger.info("Starting full attack path analysis workflow")
        
        output_dir = Path(args.output)
        output_dir.mkdir(parents=True, exist_ok=True)
        
        # Step 1: Scan
        logger.info("Step 1: Network scanning")
        discovery = NetworkDiscovery(config.get('discovery', {}))
        hosts = discovery.discover_hosts(args.target)
        
        services = {}
        for host in hosts:
            ip = host.get("ip")
            host_services = discovery.scan_ports(ip)
            if host_services:
                services[ip] = host_services
        
        # Save scan results
        scan_results = {
            "target": args.target,
            "hosts": hosts,
            "services": services
        }
        
        scan_file = output_dir / 'scan_results.json'
        with open(scan_file, 'w') as f:
            json.dump(scan_results, f, indent=2)
        
        # Step 2: Analyze
        logger.info("Step 2: Attack path analysis")
        analyzer = AnalysisEngine(config.get('analysis', {}))
        
        for host in hosts:
            analyzer.add_host(host)
        
        for host_ip, host_services in services.items():
            for service in host_services:
                analyzer.add_service(host_ip, service)
        
        attack_paths = analyzer.analyze(method='critical')
        
        # Save analysis results
        analysis_results = {
            "statistics": analyzer.get_statistics(),
            "attack_paths": [p.to_dict() for p in attack_paths]
        }
        
        analysis_file = output_dir / 'attack_paths.json'
        with open(analysis_file, 'w') as f:
            json.dump(analysis_results, f, indent=2)
        
        # Step 3: Visualize
        logger.info("Step 3: Visualization")
        visualizer = AttackPathVisualizer(config.get('visualization', {}))
        
        graph_data = {
            "nodes": [{"id": n, "label": n, "type": "host"} for n in analyzer.hosts.keys()],
            "edges": []
        }
        
        viz_file = output_dir / 'attack_graph.html'
        visualizer.visualize_html(graph_data, [p.to_dict() for p in attack_paths], str(viz_file))
        
        logger.info(f"Full workflow complete. Results saved to: {output_dir}")


if __name__ == '__main__':
    main()
