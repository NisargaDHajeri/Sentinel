"""
Fixed Simulation Engine for Real-time Attack Generation
Generates realistic attack scenarios based on CICIDS2017 dataset patterns
"""

import pandas as pd
import asyncio
import logging
import random
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass
from enum import Enum
from log_generator import log_generator, ThreatCategory
import time

class AttackType(Enum):
    BRUTE_FORCE = "Brute Force"
    DDOS = "DDoS"
    PORT_SCAN = "Port Scan"
    WEB_ATTACK = "Web Attack (XSS/SQLi)"
    BOTNET = "Botnet Activity"
    INFLITRATION = "Infiltration"
    DATA_EXFILTRATION = "Data Exfiltration"
    C2_BEACONING = "C2 Beaconing"

@dataclass
class AttackScenario:
    """Attack scenario configuration"""
    attack_type: AttackType
    duration_minutes: int
    intensity: float  # 0.1 to 1.0
    source_ips: List[str]
    target_systems: List[str]
    patterns: List[str]
    description: str

class FixedSimulationEngine:
    """Fixed real-time attack simulation engine"""
    
    def __init__(self, data_path: str = None):
        self.data_path = data_path
        self.is_running = False
        self.simulation_task = None
        self.alert_callback = None
        self.progress_callback = None
        self.current_scenario = None
        self.simulation_start_time = None
        self.generated_alerts = []
        
        # CICIDS2017 realistic patterns
        self.cicids_patterns = {
            AttackType.BRUTE_FORCE: {
                'source_ip_patterns': ['192.168.{}.{}', '10.0.{}.{}'],
                'target_ports': [22, 23, 3389, 5900, 445],
                'failed_attempts_range': (5, 50),
                'time_between_attempts': (1, 10),  # seconds
                'success_rate': 0.1
            },
            AttackType.DDOS: {
                'source_ip_patterns': ['{}.{}.{}', '172.16.{}.{}'],
                'target_ports': [80, 443, 53, 25],
                'packets_per_second_range': (1000, 10000),
                'duration_range': (5, 30),  # minutes
                'source_ip_count': (10, 100)
            },
            AttackType.PORT_SCAN: {
                'source_ip_patterns': ['192.168.{}.{}'],
                'port_ranges': [(1, 1024), (8000, 8100), (3300, 3400)],
                'scan_rate': (50, 200),  # ports per second
                'scan_types': ['TCP', 'UDP', 'SYN']
            },
            AttackType.WEB_ATTACK: {
                'source_ip_patterns': ['{}.{}.{}'],
                'target_uris': ['/admin', '/login', '/wp-admin', '/api/users'],
                'attack_payloads': ['<script>', 'OR 1=1', 'UNION SELECT', '../../etc/passwd'],
                'methods': ['GET', 'POST'],
                'status_codes': [200, 403, 404, 500]
            },
            AttackType.BOTNET: {
                'source_ip_patterns': ['{}.{}.{}', '10.0.{}.{}'],
                'c2_domains': ['malicious.com', 'botnet.net', 'c2.org'],
                'beacon_intervals': [30, 60, 120, 300],  # seconds
                'bot_count': (50, 500)
            },
            AttackType.INFLITRATION: {
                'source_ip_patterns': ['192.168.{}.{}'],
                'lateral_movement_tools': ['PsExec', 'WMI', 'SMB', 'RDP'],
                'privilege_escalation': ['token impersonation', 'pass-the-hash', 'kerberoasting'],
                'persistence_methods': ['scheduled tasks', 'registry keys', 'services']
            },
            AttackType.DATA_EXFILTRATION: {
                'source_ip_patterns': ['192.168.{}.{}'],
                'file_types': ['.pdf', '.doc', '.xls', '.sql', '.db'],
                'exfil_methods': ['HTTP POST', 'DNS tunneling', 'ICMP tunneling'],
                'volume_range': (100, 10000),  # MB
                'destinations': ['external.com', 'cloud.storage', 'ftp.server']
            },
            AttackType.C2_BEACONING: {
                'source_ip_patterns': ['192.168.{}.{}'],
                'beacon_patterns': ['regular', 'jitter', 'sleep'],
                'protocols': ['HTTP', 'HTTPS', 'DNS', 'ICMP'],
                'intervals': [60, 300, 900, 1800]  # seconds
            }
        }
        
        # Realistic attack scenarios based on CICIDS2017
        self.attack_scenarios = [
            AttackScenario(
                AttackType.BRUTE_FORCE,
                duration_minutes=15,
                intensity=0.7,
                source_ips=['192.168.1.100', '10.0.0.50'],
                target_systems=['Server-1', 'Database-1'],
                patterns=['SSH brute force', 'RDP brute force'],
                description="SSH/RDP brute force attack from external IP"
            ),
            AttackScenario(
                AttackType.DDOS,
                duration_minutes=10,
                intensity=0.9,
                source_ips=['172.16.1.1', '172.16.1.2'],
                target_systems=['Web-Server', 'API-Gateway'],
                patterns=['HTTP flood', 'SYN flood'],
                description="DDoS attack targeting web services"
            ),
            AttackScenario(
                AttackType.PORT_SCAN,
                duration_minutes=5,
                intensity=0.5,
                source_ips=['192.168.1.200'],
                target_systems=['Firewall', 'Router-1'],
                patterns=['TCP port scan', 'Service enumeration'],
                description="Network reconnaissance and port scanning"
            ),
            AttackScenario(
                AttackType.WEB_ATTACK,
                duration_minutes=8,
                intensity=0.6,
                source_ips=['203.0.113.1'],
                target_systems=['Web-Server', 'App-Server'],
                patterns=['SQL injection', 'XSS attack'],
                description="Web application attacks with injection attempts"
            ),
            AttackScenario(
                AttackType.BOTNET,
                duration_minutes=20,
                intensity=0.8,
                source_ips=['10.0.1.1', '10.0.1.2', '10.0.1.3'],
                target_systems=['C2-Server', 'Bot-Net'],
                patterns=['Bot communication', 'C2 beaconing'],
                description="Botnet activity with command and control"
            ),
            AttackScenario(
                AttackType.INFLITRATION,
                duration_minutes=25,
                intensity=0.7,
                source_ips=['192.168.1.50'],
                target_systems=['Workstation-1', 'Server-2', 'DC-1'],
                patterns=['Lateral movement', 'Privilege escalation'],
                description="Multi-stage attack with lateral movement"
            ),
            AttackScenario(
                AttackType.DATA_EXFILTRATION,
                duration_minutes=12,
                intensity=0.9,
                source_ips=['192.168.1.75'],
                target_systems=['File-Server', 'Database-1'],
                patterns=['Data theft', 'File exfiltration'],
                description="Data exfiltration to external destinations"
            ),
            AttackScenario(
                AttackType.C2_BEACONING,
                duration_minutes=30,
                intensity=0.4,
                source_ips=['192.168.1.25'],
                target_systems=['Compromised-Host', 'C2-Server'],
                patterns=['Regular beacons', 'C2 communication'],
                description="Command and control beaconing activity"
            )
        ]
    
    def set_alert_callback(self, callback: Callable):
        """Set callback function for real-time alert generation"""
        self.alert_callback = callback
    
    def set_progress_callback(self, callback: Callable):
        """Set callback function for simulation progress updates"""
        self.progress_callback = callback
    
    def generate_ip(self, pattern: str, index: int) -> str:
        """Generate IP address based on pattern"""
        if '{}' in pattern:
            parts = pattern.split('.')
            if len(parts) == 4:
                # Replace pattern parts
                new_parts = []
                for part in parts:
                    if '{}' in part:
                        new_parts.append(part.format(random.randint(1, 254), random.randint(1, 254)))
                    else:
                        new_parts.append(part)
                return '.'.join(new_parts)
        return pattern
    
    def generate_alert(self, scenario: AttackScenario, progress: float) -> Dict:
        """Generate a single alert based on scenario"""
        pattern_config = self.cicids_patterns[scenario.attack_type]
        
        # Generate source IP
        source_ip = self.generate_ip(
            random.choice(pattern_config['source_ip_patterns']),
            random.randint(0, 10)
        )
        
        # Generate target system
        target_system = random.choice(scenario.target_systems)
        
        # Calculate anomaly score based on intensity and progress
        base_score = scenario.intensity
        variation = random.uniform(-0.2, 0.2)
        anomaly_score = max(0.1, min(1.0, base_score + variation))
        
        # Determine severity based on anomaly score
        if anomaly_score >= 0.8:
            severity = 'critical'
        elif anomaly_score >= 0.6:
            severity = 'high'
        elif anomaly_score >= 0.4:
            severity = 'medium'
        else:
            severity = 'low'
        
        # Generate confidence score
        confidence = min(1.0, anomaly_score + random.uniform(0.1, 0.3))
        
        # Generate explanation based on attack type
        explanation = self._generate_explanation(scenario.attack_type, pattern_config, anomaly_score)
        
        # Generate signals
        signals = self._generate_signals(scenario.attack_type, pattern_config)
        
        # Generate affected systems
        affected_systems = [target_system]
        if scenario.attack_type in [AttackType.INFLITRATION, AttackType.DATA_EXFILTRATION]:
            # Add additional systems for these attack types
            additional_systems = random.sample(
                [f'System-{i}' for i in range(1, 20)], 
                min(3, random.randint(1, 3))
            )
            affected_systems.extend(additional_systems)
        
        # Determine if false positive (lower probability for high intensity)
        false_positive_prob = 0.05 * (1 - scenario.intensity)
        is_false_positive = random.random() < false_positive_prob
        
        alert = {
            'id': len(self.generated_alerts),
            'timestamp': datetime.now().strftime('%H:%M:%S'),
            'threat_type': scenario.attack_type.value,
            'severity': severity,
            'source_ip': source_ip,
            'target_system': target_system,
            'status': 'active',
            'anomaly_score': anomaly_score,
            'confidence_score': confidence,
            'explanation': explanation,
            'signals': signals,
            'affected_systems': affected_systems,
            'is_false_positive': is_false_positive,
            'simulation_id': f"sim_{int(time.time())}",
            'scenario_description': scenario.description
        }
        
        return alert
    
    def _generate_explanation(self, attack_type: AttackType, pattern_config: Dict, anomaly_score: float) -> str:
        """Generate realistic explanation based on CICIDS2017 patterns"""
        explanations = {
            AttackType.BRUTE_FORCE: f"Brute force attack detected with {random.randint(*pattern_config['failed_attempts_range'])} failed login attempts over {random.randint(*pattern_config['time_between_attempts'])} seconds. Anomaly score: {anomaly_score:.3f}",
            AttackType.DDOS: f"DDoS attack detected with {random.randint(*pattern_config['packets_per_second_range'])} packets per second targeting port {random.choice(pattern_config['target_ports'])}. Anomaly score: {anomaly_score:.3f}",
            AttackType.PORT_SCAN: f"Port scanning activity detected with {random.randint(*pattern_config['scan_rate'])} ports scanned per second using {random.choice(pattern_config['scan_types'])} method. Anomaly score: {anomaly_score:.3f}",
            AttackType.WEB_ATTACK: f"Web attack detected with {random.choice(pattern_config['attack_payloads'])} payload using {random.choice(pattern_config['methods'])} method. Status: {random.choice(pattern_config['status_codes'])}. Anomaly score: {anomaly_score:.3f}",
            AttackType.BOTNET: f"Botnet activity detected with {random.randint(*pattern_config['bot_count'])} compromised hosts communicating with C2 server every {random.choice(pattern_config['beacon_intervals'])} seconds. Anomaly score: {anomaly_score:.3f}",
            AttackType.INFLITRATION: f"Lateral movement detected using {random.choice(pattern_config['lateral_movement_tools'])} with {random.choice(pattern_config['privilege_escalation'])} technique. Anomaly score: {anomaly_score:.3f}",
            AttackType.DATA_EXFILTRATION: f"Data exfiltration detected with {random.randint(*pattern_config['volume_range'])}MB of {random.choice(pattern_config['file_types'])} files transferred via {random.choice(pattern_config['exfil_methods'])}. Anomaly score: {anomaly_score:.3f}",
            AttackType.C2_BEACONING: f"C2 beaconing detected with {random.choice(pattern_config['beacon_patterns'])} pattern every {random.choice(pattern_config['intervals'])} seconds using {random.choice(pattern_config['protocols'])} protocol. Anomaly score: {anomaly_score:.3f}"
        }
        
        return explanations.get(attack_type, f"Anomalous activity detected with score {anomaly_score:.3f}")
    
    def _convert_to_threat_category(self, attack_type: AttackType) -> Optional[ThreatCategory]:
        """Convert AttackType to ThreatCategory"""
        conversion_map = {
            AttackType.BRUTE_FORCE: ThreatCategory.BRUTE_FORCE,
            AttackType.DDOS: ThreatCategory.DDOS,
            AttackType.PORT_SCAN: ThreatCategory.PORT_SCAN,
            AttackType.WEB_ATTACK: ThreatCategory.WEB_ATTACK,
            AttackType.BOTNET: ThreatCategory.BOTNET,
            AttackType.INFLITRATION: ThreatCategory.INFLITRATION,
            AttackType.DATA_EXFILTRATION: ThreatCategory.DATA_EXFILTRATION,
            AttackType.C2_BEACONING: ThreatCategory.BOTNET  # Map to botnet for now
        }
        return conversion_map.get(attack_type)
    
    def _generate_signals(self, attack_type: AttackType, pattern_config: Dict) -> List[str]:
        """Generate contributing signals for the alert"""
        signal_options = {
            AttackType.BRUTE_FORCE: [
                'Multiple failed authentication attempts',
                'Unusual source IP geolocation',
                'High-frequency connection attempts',
                'Non-standard login times',
                'Suspicious user agent patterns'
            ],
            AttackType.DDOS: [
                'Unusually high packet volume',
                'Multiple source IPs',
                'Targeted port flooding',
                'Protocol anomaly detected',
                'Traffic pattern deviation'
            ],
            AttackType.PORT_SCAN: [
                'Sequential port access',
                'Service enumeration attempts',
                'Reconnaissance behavior',
                'Network mapping activity',
                'Unusual connection patterns'
            ],
            AttackType.WEB_ATTACK: [
                'Malicious payload detected',
                'SQL injection patterns',
                'XSS attack vectors',
                'Directory traversal attempts',
                'Abnormal HTTP headers'
            ],
            AttackType.BOTNET: [
                'Regular communication intervals',
                'C2 domain resolution',
                'Beaconing behavior',
                'Coordinated activity',
                'Automated patterns'
            ],
            AttackType.INFLITRATION: [
                'Lateral movement detected',
                'Privilege escalation attempts',
                'Unusual process execution',
                'System modification',
                'Credential access'
            ],
            AttackType.DATA_EXFILTRATION: [
                'Large data transfers',
                'Unusual destination connections',
                'Encrypted traffic patterns',
                'File access anomalies',
                'Network egress monitoring'
            ],
            AttackType.C2_BEACONING: [
                'Periodic communication',
                'Command and control traffic',
                'Beacon interval consistency',
                'C2 protocol usage',
                'Covert channels'
            ]
        }
        
        available_signals = signal_options.get(attack_type, ['Anomalous activity detected'])
        # Select 2-4 random signals
        return random.sample(available_signals, random.randint(2, min(4, len(available_signals))))
    
    async def run_simulation(self, scenario: AttackScenario = None):
        """Run the attack simulation"""
        if self.is_running:
            return
        
        self.is_running = True
        self.simulation_start_time = datetime.now()
        
        if scenario is None:
            # Random scenario
            scenario = random.choice(self.attack_scenarios)
        
        self.current_scenario = scenario
        
        try:
            # Calculate total alerts to generate
            total_duration = scenario.duration_minutes * 60  # Convert to seconds
            # Fixed: Use reasonable alert interval (every 2-5 seconds for real-time feel)
            alert_interval = max(2, min(5, total_duration / 20))  
            
            # Generate alerts over time
            elapsed_time = 0
            while elapsed_time < total_duration and self.is_running:
                # Generate alert
                progress = elapsed_time / total_duration
                alert = self.generate_alert(scenario, progress)
                
                # Add to generated alerts
                self.generated_alerts.append(alert)
                
                # Send alert via callback
                if self.alert_callback:
                    await self.alert_callback(alert)
                
                # Generate logs for this alert
                threat_type = self._convert_to_threat_category(scenario.attack_type)
                if threat_type:
                    packets = log_generator.generate_network_packets(threat_type, random.randint(10, 30))
                    log_entry = log_generator.generate_log_entry(threat_type, packets)
                    log_generator.log_entries.append(log_entry)
                    log_generator.network_packets.extend(packets)
                
                # Send progress update
                if self.progress_callback:
                    await self.progress_callback({
                        'scenario': scenario.description,
                        'progress': progress * 100,
                        'elapsed_time': elapsed_time,
                        'total_time': total_duration,
                        'alerts_generated': len(self.generated_alerts),
                        'is_running': self.is_running
                    })
                
                # Wait for next alert (1-3 seconds for immediate real-time feel)
                await asyncio.sleep(max(1, min(3, alert_interval)))
                elapsed_time += max(1, min(3, alert_interval))
            
        except Exception as e:
            logging.error(f"Simulation error: {e}")
        finally:
            self.is_running = False
            if self.progress_callback:
                await self.progress_callback({
                    'scenario': scenario.description,
                    'progress': 100,
                    'elapsed_time': elapsed_time,
                    'total_time': total_duration,
                    'alerts_generated': len(self.generated_alerts),
                    'is_running': False,
                    'completed': True
                })
    
    async def start_simulation(self, scenario_type: str = None):
        """Start simulation with specific attack type or random"""
        if self.is_running:
            return {"error": "Simulation already running"}
        
        # Select scenario
        if scenario_type:
            try:
                attack_enum = AttackType(scenario_type)
                scenario = next((s for s in self.attack_scenarios if s.attack_type == attack_enum), None)
                if not scenario:
                    scenario = random.choice(self.attack_scenarios)
            except ValueError:
                scenario = random.choice(self.attack_scenarios)
        else:
            scenario = random.choice(self.attack_scenarios)
        
        # Start simulation in background
        self.simulation_task = asyncio.create_task(self.run_simulation(scenario))
        
        return {
            "message": f"Started {scenario.attack_type.value} simulation",
            "scenario": scenario.description,
            "duration_minutes": scenario.duration_minutes,
            "intensity": scenario.intensity
        }
    
    async def stop_simulation(self):
        """Stop the running simulation"""
        if not self.is_running:
            return {"message": "No simulation running"}
        
        self.is_running = False
        
        if self.simulation_task:
            self.simulation_task.cancel()
            try:
                await self.simulation_task
            except asyncio.CancelledError:
                pass
        
        return {
            "message": "Simulation stopped",
            "alerts_generated": len(self.generated_alerts),
            "duration_seconds": (datetime.now() - self.simulation_start_time).total_seconds() if self.simulation_start_time else 0
        }
    
    def get_simulation_status(self) -> Dict:
        """Get current simulation status"""
        return {
            'is_running': self.is_running,
            'current_scenario': self.current_scenario.description if self.current_scenario else None,
            'alerts_generated': len(self.generated_alerts),
            'start_time': self.simulation_start_time.isoformat() if self.simulation_start_time else None,
            'available_scenarios': [s.attack_type.value for s in self.attack_scenarios]
        }
    
    def get_generated_alerts(self, limit: int = 50) -> List[Dict]:
        """Get recently generated alerts"""
        return self.generated_alerts[-limit:] if self.generated_alerts else []

# Global fixed simulation engine instance
fixed_simulation_engine = FixedSimulationEngine()

if __name__ == "__main__":
    # Example usage
    async def test_simulation():
        engine = FixedSimulationEngine()
        
        async def alert_callback(alert):
            print(f"ALERT: {alert['threat_type']} - {alert['source_ip']} -> {alert['target_system']} (Score: {alert['anomaly_score']:.3f})")
        
        async def progress_callback(progress):
            print(f"Progress: {progress['progress']:.1f}% - {progress['alerts_generated']} alerts")
        
        engine.set_alert_callback(alert_callback)
        engine.set_progress_callback(progress_callback)
        
        # Start simulation
        result = await engine.start_simulation("DDoS")
        print(f"Started: {result}")
        
        # Let it run for a bit
        await asyncio.sleep(30)
        
        # Stop simulation
        result = await engine.stop_simulation()
        print(f"Stopped: {result}")
    
    # Run test
    asyncio.run(test_simulation())
