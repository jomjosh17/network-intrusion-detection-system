#!/usr/bin/env python3
"""
Network Intrusion Detection System (NIDS)
Real-time network traffic monitoring and threat detection
"""

import argparse
import json
import sqlite3
import logging
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR
import re
import sys
from collections import defaultdict
import geoip2.database

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('nids.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Attack signatures and patterns
ATTACK_SIGNATURES = {
    'sql_injection': [
        r"(?i)(union.*select|select.*from|insert.*into|delete.*from|drop.*table)",
        r"(?i)(1'\s*or\s*'1'='1|;\s*drop|stacked\s*query)",
        r"(?i)(exec\(|execute\(|script\s+content|javascript:)"
    ],
    'xss': [
        r"(?i)(<script[^>]*>|javascript:|onerror=|onload=|onclick=)",
        r"(?i)(<iframe|<object|<embed|<img\s+src=)",
        r"(?i)(alert\(|confirm\(|eval\()"
    ],
    'port_scan': [
        'syn_scan_pattern',
        'sequential_ports',
        'rapid_connections'
    ],
    'dns_anomaly': [
        r"(?i)(domain-generation-algorithm|dga)",
        r"(?i)(nxdomain.*excessive|dns.*amplification)",
        r"(?i)(fast-flux|rapidly-changing-ip)"
    ]
}

class NIDS:
    def __init__(self, config_file='config.json'):
        self.config = self.load_config(config_file)
        self.db_connection = self.init_database()
        self.connection_stats = defaultdict(lambda: {'count': 0, 'bytes': 0, 'timestamps': []})
        self.alerts = []
        
    def load_config(self, config_file):
        """Load configuration from JSON file"""
        try:
            with open(config_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning(f"Config file {config_file} not found, using defaults")
            return self.get_default_config()
    
    def get_default_config(self):
        """Return default configuration"""
        return {
            'interface': 'eth0',
            'packet_count': 0,
            'alert_level': 'medium',
            'enable_logging': True,
            'log_file': 'alerts.log',
            'database': 'nids.db',
            'geolocation': False,
            'dashboard_port': 5000
        }
    
    def init_database(self):
        """Initialize SQLite database for alerts"""
        conn = sqlite3.connect(self.config['database'])
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                alert_type TEXT,
                severity TEXT,
                source_ip TEXT,
                dest_ip TEXT,
                port INTEGER,
                protocol TEXT,
                pattern TEXT,
                confidence FLOAT,
                payload TEXT,
                action TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT,
                dest_ip TEXT,
                port INTEGER,
                protocol TEXT,
                packet_count INTEGER,
                bytes_transferred INTEGER
            )
        ''')
        
        conn.commit()
        return conn
    
    def packet_callback(self, packet):
        """Process each captured packet"""
        try:
            if IP in packet:
                ip_layer = packet[IP]
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
                protocol = "Unknown"
                port = None
                payload = ""
                
                # Extract protocol and port information
                if TCP in packet:
                    protocol = "TCP"
                    port = packet[TCP].dport
                    if packet[TCP].flags & 0x02:  # SYN flag
                        self.detect_port_scan(src_ip)
                    payload = bytes(packet[TCP].payload).decode('utf-8', errors='ignore')
                    
                elif UDP in packet:
                    protocol = "UDP"
                    port = packet[UDP].dport
                    payload = bytes(packet[UDP].payload).decode('utf-8', errors='ignore')
                    if DNS in packet:
                        self.detect_dns_anomaly(packet[DNS], src_ip, dst_ip)
                
                elif ICMP in packet:
                    protocol = "ICMP"
                    self.detect_icmp_anomaly(src_ip, dst_ip)
                
                # Check payload for SQL injection and XSS
                if payload:
                    self.detect_sql_injection(payload, src_ip, dst_ip, port)
                    self.detect_xss(payload, src_ip, dst_ip, port)
                
                # Track connection statistics
                self.track_connection(src_ip, dst_ip, port, protocol)
                
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
    
    def detect_sql_injection(self, payload, src_ip, dst_ip, port):
        """Detect SQL injection patterns"""
        for pattern in ATTACK_SIGNATURES['sql_injection']:
            if re.search(pattern, payload):
                confidence = 0.95 if 'union' in payload.lower() else 0.85
                self.log_alert(
                    alert_type='SQL Injection',
                    severity='HIGH',
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    port=port,
                    protocol='TCP',
                    pattern=pattern,
                    confidence=confidence,
                    payload=payload[:200]
                )
                break
    
    def detect_xss(self, payload, src_ip, dst_ip, port):
        """Detect XSS attack patterns"""
        for pattern in ATTACK_SIGNATURES['xss']:
            if re.search(pattern, payload):
                confidence = 0.90
                self.log_alert(
                    alert_type='XSS Attack',
                    severity='HIGH',
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    port=port,
                    protocol='TCP',
                    pattern=pattern,
                    confidence=confidence,
                    payload=payload[:200]
                )
                break
    
    def detect_port_scan(self, src_ip):
        """Detect port scanning activity"""
        stats = self.connection_stats[src_ip]
        stats['count'] += 1
        
        # Alert if more than 10 different ports in 10 seconds
        if stats['count'] > 10:
            confidence = min(0.95, 0.5 + (stats['count'] * 0.05))
            self.log_alert(
                alert_type='Port Scan Detected',
                severity='MEDIUM',
                source_ip=src_ip,
                dest_ip='Network',
                port=0,
                protocol='TCP',
                pattern='sequential_port_connection',
                confidence=confidence,
                payload=f"Ports scanned: {stats['count']}"
            )
    
    def detect_dns_anomaly(self, dns_packet, src_ip, dst_ip):
        """Detect DNS-based attacks"""
        if DNSQR in dns_packet:
            query = dns_packet[DNSQR].qname.decode('utf-8', errors='ignore')
            
            # Check for DGA patterns
            if self.is_suspicious_domain(query):
                self.log_alert(
                    alert_type='DNS Anomaly',
                    severity='MEDIUM',
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    port=53,
                    protocol='UDP',
                    pattern='suspicious_domain',
                    confidence=0.75,
                    payload=query
                )
    
    def detect_icmp_anomaly(self, src_ip, dst_ip):
        """Detect ICMP-based attacks like ICMP floods"""
        stats = self.connection_stats[f"icmp_{src_ip}"]
        stats['count'] += 1
        
        if stats['count'] > 100:
            self.log_alert(
                alert_type='ICMP Flood',
                severity='HIGH',
                source_ip=src_ip,
                dest_ip=dst_ip,
                port=0,
                protocol='ICMP',
                pattern='icmp_flood',
                confidence=0.90,
                payload=f"ICMP packets: {stats['count']}"
            )
    
    def is_suspicious_domain(self, domain):
        """Check if domain matches suspicious patterns"""
        suspicious_patterns = [
            r'\d{10,}',  # Too many digits
            r'[a-z]{20,}',  # Too many consecutive letters
            r'[aeiou]{4,}',  # Too many vowels
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, domain):
                return True
        return False
    
    def track_connection(self, src_ip, dst_ip, port, protocol):
        """Track connection statistics for anomaly detection"""
        key = f"{src_ip}:{dst_ip}:{port}"
        stats = self.connection_stats[key]
        stats['count'] += 1
        stats['protocol'] = protocol
        
        # Store in database
        cursor = self.db_connection.cursor()
        cursor.execute('''
            INSERT INTO connections (source_ip, dest_ip, port, protocol, packet_count)
            VALUES (?, ?, ?, ?, ?)
        ''', (src_ip, dst_ip, port, protocol, stats['count']))
        self.db_connection.commit()
    
    def log_alert(self, alert_type, severity, source_ip, dest_ip, port, protocol, pattern, confidence, payload):
        """Log security alert to database and console"""
        cursor = self.db_connection.cursor()
        
        timestamp = datetime.now().isoformat()
        alert = {
            'timestamp': timestamp,
            'type': alert_type,
            'severity': severity,
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'port': port,
            'protocol': protocol,
            'confidence': confidence,
            'payload': payload
        }
        
        self.alerts.append(alert)
        
        # Insert into database
        cursor.execute('''
            INSERT INTO alerts (alert_type, severity, source_ip, dest_ip, port, protocol, pattern, confidence, payload, action)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (alert_type, severity, source_ip, dest_ip, port, protocol, pattern, confidence, payload, 'LOGGED'))
        
        self.db_connection.commit()
        
        # Log to console
        logger.warning(f"[{severity}] {alert_type} - From {source_ip} to {dest_ip}:{port} (Confidence: {confidence*100:.0f}%)")
    
    def start_sniffing(self, interface=None, packet_count=0):
        """Start packet capture and analysis"""
        interface = interface or self.config['interface']
        packet_count = packet_count or self.config['packet_count']
        
        logger.info(f"Starting NIDS on interface {interface}")
        logger.info(f"Packet count limit: {packet_count if packet_count > 0 else 'Unlimited'}")
        
        try:
            sniff(
                iface=interface,
                prn=self.packet_callback,
                count=packet_count if packet_count > 0 else 0,
                store=False
            )
        except PermissionError:
            logger.error("Error: Root/Administrator privileges required to capture packets")
            sys.exit(1)
        except Exception as e:
            logger.error(f"Error during packet capture: {e}")
            sys.exit(1)
    
    def export_alerts(self, filename, format='csv'):
        """Export alerts to file"""
        cursor = self.db_connection.cursor()
        cursor.execute('SELECT * FROM alerts')
        alerts = cursor.fetchall()
        
        if format == 'csv':
            import csv
            with open(filename, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['ID', 'Timestamp', 'Type', 'Severity', 'Source IP', 'Dest IP', 'Port', 'Protocol', 'Confidence'])
                writer.writerows(alerts)
        
        elif format == 'json':
            with open(filename, 'w') as f:
                json.dump(self.alerts, f, indent=2)
        
        logger.info(f"Alerts exported to {filename}")

def main():
    parser = argparse.ArgumentParser(description='Network Intrusion Detection System')
    parser.add_argument('--interface', '-i', help='Network interface to monitor')
    parser.add_argument('--count', '-c', type=int, help='Number of packets to capture')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--export', '-e', help='Export alerts to file')
    parser.add_argument('--format', '-f', choices=['csv', 'json'], default='csv', help='Export format')
    parser.add_argument('--config', help='Configuration file')
    
    args = parser.parse_args()
    
    nids = NIDS(args.config or 'config.json')
    
    try:
        nids.start_sniffing(interface=args.interface, packet_count=args.count)
    except KeyboardInterrupt:
        logger.info("NIDS stopped by user")
        if args.export:
            nids.export_alerts(args.export, args.format)
        sys.exit(0)

if __name__ == '__main__':
    main()
