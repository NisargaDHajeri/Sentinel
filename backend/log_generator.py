"""
Live Log Generation System for Demo
Generates realistic network logs and threat analysis for live demonstration
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import json
import logging
from dataclasses import dataclass
from enum import Enum
import random
import time

class LogType(Enum):
    NETWORK = "Network"
    ENDPOINT = "Endpoint"
    APPLICATION = "Application"
    SECURITY = "Security"
    SYSTEM = "System"

class ThreatCategory(Enum):
    BRUTE_FORCE = "Brute Force"
    DDOS = "DDoS"
    PORT_SCAN = "Port Scan"
    WEB_ATTACK = "Web Attack"
    BOTNET = "Botnet"
    INFLITRATION = "Infiltration"
    DATA_EXFILTRATION = "Data Exfiltration"
    MALWARE = "Malware"
    RANSOMWARE = "Ransomware"

@dataclass
class NetworkPacket:
    """Network packet information"""
    timestamp: str
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str
    packet_size: int
    flags: List[str]
    payload: str
    is_malicious: bool
    threat_type: Optional[str]
    confidence: float

@dataclass
class LogEntry:
    """Log entry with detailed analysis"""
    timestamp: str
    log_type: str
    source: str
    message: str
    severity: str
    threat_category: Optional[str]
    network_packets: List[NetworkPacket]
    analysis: Dict
    mitigation_steps: List[str]
    prevention_tips: List[str]

class LiveLogGenerator:
    """Live log generation system for demo"""
    
    def __init__(self):
        self.active_threats = {}
        self.network_packets = []
        self.log_entries = []
        self.threat_patterns = self._load_threat_patterns()
        self.ip_ranges = self._generate_ip_ranges()
        self.port_ranges = self._generate_port_ranges()
        self.protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'SSH', 'FTP', 'DNS']
        
    def _load_threat_patterns(self) -> Dict:
        """Load realistic threat patterns"""
        return {
            ThreatCategory.BRUTE_FORCE: {
                'indicators': ['Multiple failed attempts', 'Short intervals', 'Same source IP'],
                'patterns': ['SSH brute force', 'RDP brute force', 'Web login attempts'],
                'mitigation': ['Block source IP', 'Account lockout', 'Enable MFA'],
                'prevention': ['Password complexity', 'Account lockout policies', 'Geo-blocking']
            },
            ThreatCategory.DDOS: {
                'indicators': ['High packet volume', 'Multiple sources', 'Protocol flooding'],
                'patterns': ['SYN flood', 'UDP flood', 'HTTP flood', 'Amplification attacks'],
                'mitigation': ['Rate limiting', 'Traffic filtering', 'Blackhole routing'],
                'prevention': ['DDoS protection service', 'Traffic monitoring', 'CDN usage']
            },
            ThreatCategory.PORT_SCAN: {
                'indicators': ['Sequential ports', 'Short intervals', 'Same source'],
                'patterns': ['TCP SYN scan', 'UDP scan', 'Service enumeration', 'Banner grabbing'],
                'mitigation': ['Block scanning IP', 'Port filtering', 'Deception'],
                'prevention': ['Port scan detection', 'Network segmentation', 'Honeypots']
            },
            ThreatCategory.WEB_ATTACK: {
                'indicators': ['Malicious payload', 'Parameter manipulation', 'Authentication bypass'],
                'patterns': ['SQL injection', 'XSS', 'Directory traversal', 'Command injection'],
                'mitigation': ['WAF rules', 'Input validation', 'Security headers'],
                'prevention': ['Regular security testing', 'Code review', 'Secure coding practices']
            },
            ThreatCategory.BOTNET: {
                'indicators': ['Beaconing patterns', 'C2 communication', 'Coordinated activity'],
                'patterns': ['HTTP beaconing', 'DNS C2', 'IRC communication', 'Peer-to-peer'],
                'mitigation': ['C2 takedown', 'Bot disruption', 'Sinkholing'],
                'prevention': ['Endpoint protection', 'Network monitoring', 'Threat hunting']
            },
            ThreatCategory.INFLITRATION: {
                'indicators': ['Lateral movement', 'Privilege escalation', 'Unusual access'],
                'patterns': ['Pass-the-hash', 'Golden ticket', 'Credential reuse', 'Living off the land'],
                'mitigation': ['Network segmentation', 'Account isolation', 'Credential monitoring'],
                'prevention': ['Zero Trust', 'PAM implementation', 'Behavior analytics']
            },
            ThreatCategory.DATA_EXFILTRATION: {
                'indicators': ['Large transfers', 'Unusual destinations', 'Encrypted channels'],
                'patterns': ['FTP exfil', 'HTTP POST exfil', 'DNS tunneling', 'Cloud sync abuse'],
                'mitigation': ['Block transfers', 'Egress filtering', 'DLP activation'],
                'prevention': ['Data classification', 'Access controls', 'Encryption']
            }
        }
    
    def _generate_ip_ranges(self) -> Dict[str, List[str]]:
        """Generate realistic IP ranges"""
        return {
            'internal': ['192.168.1.{}'.format(i) for i in range(1, 255)] + 
                      ['10.0.0.{}'.format(i) for i in range(1, 255)] +
                      ['172.16.{}.{}'.format(i, j) for i in range(0, 32) for j in range(0, 255)],
            'external': ['203.0.113.{}'.format(i) for i in range(1, 255)] +
                       ['198.51.100.{}'.format(i) for i in range(1, 255)] +
                       ['192.0.2.{}'.format(i) for i in range(1, 255)]
        }
    
    def _generate_port_ranges(self) -> Dict[str, List[int]]:
        """Generate realistic port ranges"""
        return {
            'common': [22, 23, 53, 80, 443, 993, 995, 143, 993],
            'services': [21, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 5432, 5900],
            'scanned': list(range(1, 1024)),
            'dynamic': list(range(49152, 65535))
        }
    
    def generate_network_packets(self, threat_type: ThreatCategory, count: int = 10) -> List[NetworkPacket]:
        """Generate realistic network packets for threat"""
        packets = []
        pattern = self.threat_patterns.get(threat_type, {})
        
        for i in range(count):
            timestamp = datetime.now().strftime('%H:%M:%S.%f')[:-3]
            
            # Generate source and destination IPs
            if i % 3 == 0:  # Some packets from internal
                source_ip = random.choice(self.ip_ranges['internal'])
                dest_ip = random.choice(self.ip_ranges['internal'])
            else:  # Most from external
                source_ip = random.choice(self.ip_ranges['external'])
                dest_ip = random.choice(self.ip_ranges['internal'])
            
            # Generate ports based on threat type
            if threat_type == ThreatCategory.BRUTE_FORCE:
                source_port = random.randint(1024, 65535)
                dest_port = random.choice([22, 23, 3389, 5900])  # SSH, RDP, RDP, VNC
                protocol = 'TCP'
                packet_size = random.randint(64, 1500)
                flags = ['SYN', 'ACK']
                payload = 'SSH/Authentication_Request'
                is_malicious = True
                confidence = random.uniform(0.8, 0.95)
                
            elif threat_type == ThreatCategory.DDOS:
                source_port = random.randint(1024, 65535)
                dest_port = random.choice([80, 443, 53])  # HTTP, HTTPS, DNS
                protocol = random.choice(['TCP', 'UDP'])
                packet_size = random.randint(1500, 9000)  # Larger packets for DDoS
                flags = ['SYN', 'RST', 'FIN']
                payload = 'DDoS_Packet_Flood'
                is_malicious = True
                confidence = random.uniform(0.85, 0.98)
                
            elif threat_type == ThreatCategory.PORT_SCAN:
                source_port = random.randint(1024, 65535)
                dest_port = random.choice(self.port_ranges['scanned'])
                protocol = 'TCP'
                packet_size = random.randint(40, 64)  # Small packets for scanning
                flags = ['SYN']
                payload = 'Port_Scan_Probe'
                is_malicious = True
                confidence = random.uniform(0.75, 0.92)
                
            elif threat_type == ThreatCategory.WEB_ATTACK:
                source_port = random.randint(1024, 65535)
                dest_port = random.choice([80, 443])  # HTTP, HTTPS
                protocol = 'HTTP'
                packet_size = random.randint(500, 8000)
                flags = ['PSH', 'ACK']
                payload = random.choice(['SQL_INJECTION', 'XSS_PAYLOAD', 'DIRECTORY_TRAVERSAL'])
                is_malicious = True
                confidence = random.uniform(0.82, 0.96)
                
            elif threat_type == ThreatCategory.BOTNET:
                source_port = random.randint(1024, 65535)
                dest_port = random.choice([80, 443, 53, 123])  # HTTP, HTTPS, DNS, NTP
                protocol = random.choice(['TCP', 'UDP'])
                packet_size = random.randint(200, 1500)
                flags = ['PSH', 'ACK']
                payload = 'C2_Beacon_Command'
                is_malicious = True
                confidence = random.uniform(0.78, 0.94)
                
            elif threat_type == ThreatCategory.INFLITRATION:
                source_port = random.randint(1024, 65535)
                dest_port = random.choice([445, 139, 135, 3389])  # SMB, NetBIOS, RPC, RDP
                protocol = 'TCP'
                packet_size = random.randint(300, 1500)
                flags = ['PSH', 'ACK']
                payload = 'Lateral_Movement_Attempt'
                is_malicious = True
                confidence = random.uniform(0.70, 0.90)
                
            elif threat_type == ThreatCategory.DATA_EXFILTRATION:
                source_port = random.randint(1024, 65535)
                dest_port = random.choice([21, 22, 80, 443, 993])  # FTP, SSH, HTTP, HTTPS, IMAPS
                protocol = random.choice(['TCP', 'UDP'])
                packet_size = random.randint(1000, 15000)  # Large packets for data transfer
                flags = ['PSH', 'ACK', 'FIN']
                payload = 'Data_Exfiltration_Transfer'
                is_malicious = True
                confidence = random.uniform(0.80, 0.95)
                
            else:
                # Normal traffic
                source_port = random.randint(1024, 65535)
                dest_port = random.choice(self.port_ranges['services'])
                protocol = random.choice(self.protocols)
                packet_size = random.randint(64, 1500)
                flags = ['PSH', 'ACK']
                payload = 'Normal_Traffic'
                is_malicious = False
                confidence = random.uniform(0.1, 0.3)
            
            packet = NetworkPacket(
                timestamp=timestamp,
                source_ip=source_ip,
                dest_ip=dest_ip,
                source_port=source_port,
                dest_port=dest_port,
                protocol=protocol,
                packet_size=packet_size,
                flags=flags,
                payload=payload,
                is_malicious=is_malicious,
                threat_type=threat_type.value if is_malicious else None,
                confidence=confidence
            )
            
            packets.append(packet)
            
            # Add small delay between packets
            time.sleep(0.01)
        
        return packets
    
    def generate_log_entry(self, threat_type: ThreatCategory, packets: List[NetworkPacket]) -> LogEntry:
        """Generate detailed log entry with analysis"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        pattern = self.threat_patterns.get(threat_type, {})
        
        # Count malicious packets
        malicious_packets = [p for p in packets if p.is_malicious]
        malicious_count = len(malicious_packets)
        
        # Generate analysis
        analysis = {
            'threat_detected': True,
            'threat_category': threat_type.value,
            'malicious_packets': malicious_count,
            'total_packets': len(packets),
            'indicators_detected': pattern.get('indicators', []),
            'attack_patterns': pattern.get('patterns', []),
            'source_analysis': self._analyze_packet_sources(malicious_packets),
            'target_analysis': self._analyze_packet_targets(malicious_packets),
            'timeline': self._generate_attack_timeline(malicious_packets),
            'risk_score': self._calculate_risk_score(malicious_packets, packets),
            'attack_vector': self._determine_attack_vector(malicious_packets),
            'impact_assessment': self._assess_impact(threat_type, malicious_packets)
        }
        
        # Generate log message
        if malicious_count > 0:
            message = f"Threat detected: {threat_type.value} attack with {malicious_count} malicious packets"
            severity = 'HIGH'
        else:
            message = f"Normal network activity: {len(packets)} packets processed"
            severity = 'INFO'
        
        log_entry = LogEntry(
            timestamp=timestamp,
            log_type='SECURITY',
            source='Network Monitor',
            message=message,
            severity=severity,
            threat_category=threat_type.value if malicious_count > 0 else None,
            network_packets=packets,
            analysis=analysis,
            mitigation_steps=pattern.get('mitigation', []),
            prevention_tips=pattern.get('prevention', [])
        )
        
        return log_entry
    
    def _analyze_packet_sources(self, packets: List[NetworkPacket]) -> Dict:
        """Analyze packet sources"""
        sources = {}
        for packet in packets:
            if packet.source_ip not in sources:
                sources[packet.source_ip] = {
                    'count': 0,
                    'protocols': set(),
                    'ports': set(),
                    'total_bytes': 0
                }
            
            sources[packet.source_ip]['count'] += 1
            sources[packet.source_ip]['protocols'].add(packet.protocol)
            sources[packet.source_ip]['ports'].add(packet.dest_port)
            sources[packet.source_ip]['total_bytes'] += packet.packet_size
        
        # Convert sets to lists for JSON serialization
        for ip in sources:
            sources[ip]['protocols'] = list(sources[ip]['protocols'])
            sources[ip]['ports'] = list(sources[ip]['ports'])
        
        return sources
    
    def _analyze_packet_targets(self, packets: List[NetworkPacket]) -> Dict:
        """Analyze packet targets"""
        targets = {}
        for packet in packets:
            if packet.dest_ip not in targets:
                targets[packet.dest_ip] = {
                    'hit_count': 0,
                    'protocols': set(),
                    'ports': set(),
                    'total_bytes': 0
                }
            
            targets[packet.dest_ip]['hit_count'] += 1
            targets[packet.dest_ip]['protocols'].add(packet.protocol)
            targets[packet.dest_ip]['ports'].add(packet.dest_port)
            targets[packet.dest_ip]['total_bytes'] += packet.packet_size
        
        # Convert sets to lists for JSON serialization
        for ip in targets:
            targets[ip]['protocols'] = list(targets[ip]['protocols'])
            targets[ip]['ports'] = list(targets[ip]['ports'])
        
        return targets
    
    def _generate_attack_timeline(self, packets: List[NetworkPacket]) -> List[Dict]:
        """Generate attack timeline"""
        timeline = []
        for packet in packets:
            if packet.is_malicious:
                timeline.append({
                    'timestamp': packet.timestamp,
                    'source': f"{packet.source_ip}:{packet.source_port}",
                    'target': f"{packet.dest_ip}:{packet.dest_port}",
                    'protocol': packet.protocol,
                    'payload': packet.payload,
                    'confidence': packet.confidence
                })
        
        return sorted(timeline, key=lambda x: x['timestamp'])
    
    def _calculate_risk_score(self, malicious_packets: List[NetworkPacket], all_packets: List[NetworkPacket]) -> float:
        """Calculate risk score"""
        if not malicious_packets:
            return 0.1
        
        # Factors: confidence, packet count, payload size
        avg_confidence = np.mean([p.confidence for p in malicious_packets])
        packet_factor = min(1.0, len(malicious_packets) / 10.0)  # Normalize to 0-1
        size_factor = min(1.0, np.mean([p.packet_size for p in malicious_packets]) / 15000.0)
        
        risk_score = (avg_confidence * 0.5 + packet_factor * 0.3 + size_factor * 0.2)
        return min(1.0, risk_score)
    
    def _determine_attack_vector(self, packets: List[NetworkPacket]) -> str:
        """Determine attack vector"""
        if not packets:
            return "Unknown"
        
        protocols = set(p.protocol for p in packets if p.is_malicious)
        ports = set(p.dest_port for p in packets if p.is_malicious)
        
        if 'TCP' in protocols and 22 in ports:
            return "SSH Brute Force"
        elif 'TCP' in protocols and 3389 in ports:
            return "RDP Brute Force"
        elif 'TCP' in protocols and len(ports) > 10:
            return "Port Scanning"
        elif 'HTTP' in protocols:
            return "Web Application Attack"
        elif 'UDP' in protocols and len(packets) > 100:
            return "DDoS Amplification"
        else:
            return "Unknown Attack Vector"
    
    def _assess_impact(self, threat_type: ThreatCategory, packets: List[NetworkPacket]) -> Dict:
        """Assess attack impact"""
        impact_levels = {
            ThreatCategory.BRUTE_FORCE: {'confidentiality': 'HIGH', 'integrity': 'MEDIUM', 'availability': 'LOW'},
            ThreatCategory.DDOS: {'confidentiality': 'LOW', 'integrity': 'LOW', 'availability': 'HIGH'},
            ThreatCategory.PORT_SCAN: {'confidentiality': 'MEDIUM', 'integrity': 'LOW', 'availability': 'LOW'},
            ThreatCategory.WEB_ATTACK: {'confidentiality': 'HIGH', 'integrity': 'HIGH', 'availability': 'MEDIUM'},
            ThreatCategory.BOTNET: {'confidentiality': 'HIGH', 'integrity': 'HIGH', 'availability': 'HIGH'},
            ThreatCategory.INFLITRATION: {'confidentiality': 'HIGH', 'integrity': 'HIGH', 'availability': 'MEDIUM'},
            ThreatCategory.DATA_EXFILTRATION: {'confidentiality': 'HIGH', 'integrity': 'LOW', 'availability': 'LOW'}
        }
        
        return impact_levels.get(threat_type, {
            'confidentiality': 'UNKNOWN', 
            'integrity': 'UNKNOWN', 
            'availability': 'UNKNOWN'
        })
    
    def generate_live_logs(self, threat_type: ThreatCategory, duration_minutes: int = 5) -> List[LogEntry]:
        """Generate live logs for specified duration"""
        logs = []
        start_time = datetime.now()
        end_time = start_time + timedelta(minutes=duration_minutes)
        
        while datetime.now() < end_time:
            # Generate network packets
            if threat_type == ThreatCategory.DDOS:
                packet_count = random.randint(50, 200)  # More packets for DDoS
            elif threat_type == ThreatCategory.PORT_SCAN:
                packet_count = random.randint(20, 100)  # Moderate for port scan
            else:
                packet_count = random.randint(10, 50)  # Standard for other attacks
            
            packets = self.generate_network_packets(threat_type, packet_count)
            
            # Generate log entry
            log_entry = self.generate_log_entry(threat_type, packets)
            logs.append(log_entry)
            
            # Add delay between log entries
            time.sleep(random.uniform(0.5, 2.0))
        
        return logs
    
    def get_current_logs(self, limit: int = 100) -> List[LogEntry]:
        """Get current logs"""
        return self.log_entries[-limit:] if self.log_entries else []
    
    def get_network_packets(self, limit: int = 200) -> List[NetworkPacket]:
        """Get current network packets"""
        return self.network_packets[-limit:] if self.network_packets else []
    
    def clear_logs(self):
        """Clear all logs"""
        self.log_entries.clear()
        self.network_packets.clear()
        self.active_threats.clear()

# Global log generator instance
log_generator = LiveLogGenerator()

if __name__ == "__main__":
    # Example usage
    generator = LiveLogGenerator()
    
    print("=== Live Log Generation Demo ===")
    
    # Generate logs for different threat types
    threat_types = [
        ThreatCategory.BRUTE_FORCE,
        ThreatCategory.DDOS,
        ThreatCategory.PORT_SCAN,
        ThreatCategory.WEB_ATTACK
    ]
    
    for threat_type in threat_types:
        print(f"\nGenerating logs for {threat_type.value}...")
        logs = generator.generate_live_logs(threat_type, duration_minutes=1)
        
        for log in logs:
            print(f"[{log.timestamp}] {log.severity}: {log.message}")
            print(f"  Analysis: {log.analysis['threat_detected']}")
            print(f"  Malicious packets: {log.analysis['malicious_packets']}")
            print(f"  Risk score: {log.analysis['risk_score']:.3f}")
            print(f"  Mitigation steps: {', '.join(log.mitigation_steps[:2])}")
            print()
