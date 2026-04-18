"""
Corporate IT Threat Detection Pipeline
Simulates corporate system with user roles, permissions, and AI-driven threat detection
"""

import json
import time
import random
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import logging

# ==================== STEP 1: EVENT INGESTION ====================

@dataclass
class CorporateEvent:
    """Unified Event Schema for Corporate System"""
    user_id: str
    role: str  # admin, employee, developer
    timestamp: str
    source_ip: str
    destination_system: str  # hr, finance, file_server, code_server
    action: str  # login, read, write, download, access
    data_volume: int  # bytes
    device_id: str
    location: str
    session_id: str

class EventIngestion:
    """Step 1: Event Ingestion System"""
    
    def __init__(self):
        self.event_queue = []
        self.processed_events = []
        
    def ingest_event(self, event_data: Dict) -> CorporateEvent:
        """Accept incoming events (JSON format)"""
        try:
            event = CorporateEvent(
                user_id=event_data['user_id'],
                role=event_data['role'],
                timestamp=event_data['timestamp'],
                source_ip=event_data['source_ip'],
                destination_system=event_data['destination_system'],
                action=event_data['action'],
                data_volume=event_data['data_volume'],
                device_id=event_data['device_id'],
                location=event_data['location'],
                session_id=event_data.get('session_id', f"session_{int(time.time())}")
            )
            
            self.event_queue.append(event)
            logging.info(f"Ingested event: {event.user_id} -> {event.action} on {event.destination_system}")
            return event
            
        except KeyError as e:
            logging.error(f"Missing required field in event: {e}")
            raise

# ==================== STEP 2: ANOMALY DETECTION ====================

@dataclass
class AnomalyResult:
    """Anomaly Detection Results"""
    anomaly_score: float  # 0-1
    anomaly_flag: bool
    reasons: List[str]

class AnomalyDetector:
    """Step 2: Anomaly Detection (Behavior Check)"""
    
    def __init__(self):
        self.baseline_behavior = self._establish_baseline()
        
    def _establish_baseline(self) -> Dict:
        """Establish normal behavior patterns"""
        return {
            'normal_login_hours': range(8, 18),  # 8 AM - 6 PM
            'normal_data_volume': {
                'read': (0, 10000),      # 0-10KB for read
                'write': (0, 5000),      # 0-5KB for write
                'download': (0, 100000)  # 0-100KB for download
            },
            'known_locations': ['Office', 'Remote', 'VPN'],
            'normal_devices': ['Laptop', 'Desktop', 'Mobile']
        }
    
    def detect_anomalies(self, event: CorporateEvent) -> AnomalyResult:
        """Compare event with baseline behavior"""
        anomaly_score = 0.0
        reasons = []
        
        # Check unusual login time
        hour = datetime.strptime(event.timestamp, '%Y-%m-%d %H:%M:%S').hour
        if hour not in self.baseline_behavior['normal_login_hours']:
            anomaly_score += 0.3
            reasons.append(f"Unusual login time: {hour}:00")
        
        # Check unknown location
        if event.location not in self.baseline_behavior['known_locations']:
            anomaly_score += 0.2
            reasons.append(f"Unknown location: {event.location}")
        
        # Check abnormal data volume
        volume_range = self.baseline_behavior['normal_data_volume'].get(event.action, (0, 10000))
        if event.data_volume > volume_range[1]:
            anomaly_score += 0.3
            reasons.append(f"Abnormal data volume: {event.data_volume} bytes")
        
        # Check new device
        if event.device_id not in self.baseline_behavior['normal_devices']:
            anomaly_score += 0.2
            reasons.append(f"New device: {event.device_id}")
        
        anomaly_flag = anomaly_score > 0.5
        
        return AnomalyResult(
            anomaly_score=min(1.0, anomaly_score),
            anomaly_flag=anomaly_flag,
            reasons=reasons
        )

# ==================== STEP 3: RULE-BASED DETECTION ====================

@dataclass
class RuleResult:
    """Rule-Based Detection Results"""
    triggered_rules: List[str]
    rule_flags: List[str]

class RuleEngine:
    """Step 3: Rule-Based Detection"""
    
    def __init__(self):
        self.rules = self._define_rules()
        self.failed_attempts = {}  # Track failed login attempts per IP
        
    def _define_rules(self) -> Dict:
        """Define security rules"""
        return {
            'brute_force': {
                'condition': lambda event: self._check_brute_force(event),
                'description': 'Multiple failed login attempts'
            },
            'c2_beaconing': {
                'condition': lambda event: self._check_c2_beaconing(event),
                'description': 'Periodic network requests suggesting C2'
            },
            'data_exfiltration': {
                'condition': lambda event: self._check_data_exfiltration(event),
                'description': 'Large data transfer detected'
            },
            'unusual_access': {
                'condition': lambda event: self._check_unusual_access(event),
                'description': 'Access to unusual system for role'
            }
        }
    
    def _check_brute_force(self, event: CorporateEvent) -> bool:
        """Check for brute force attacks"""
        if event.action == 'login':
            ip = event.source_ip
            self.failed_attempts[ip] = self.failed_attempts.get(ip, 0) + 1
            return self.failed_attempts[ip] > 3
        return False
    
    def _check_c2_beaconing(self, event: CorporateEvent) -> bool:
        """Check for C2 beaconing patterns"""
        # Simplified: periodic requests to same system
        return event.action == 'access' and event.data_volume < 100
    
    def _check_data_exfiltration(self, event: CorporateEvent) -> bool:
        """Check for data exfiltration"""
        return event.action == 'download' and event.data_volume > 50000
    
    def _check_unusual_access(self, event: CorporateEvent) -> bool:
        """Check for unusual system access"""
        unusual_combinations = {
            'employee': ['finance', 'file_server'],
            'developer': ['hr', 'finance']
        }
        return event.role in unusual_combinations and event.destination_system in unusual_combinations[event.role]
    
    def apply_rules(self, event: CorporateEvent) -> RuleResult:
        """Apply all rules to event"""
        triggered_rules = []
        rule_flags = []
        
        for rule_name, rule_config in self.rules.items():
            if rule_config['condition'](event):
                triggered_rules.append(rule_name)
                rule_flags.append(rule_config['description'])
        
        return RuleResult(
            triggered_rules=triggered_rules,
            rule_flags=rule_flags
        )

# ==================== STEP 4: RBAC (ROLE-BASED CHECK) ====================

@dataclass
class RBACResult:
    """RBAC Check Results"""
    role_violation: bool
    allowed_actions: List[str]
    explanation: str

class RBACChecker:
    """Step 4: Role-Based Access Control Check"""
    
    def __init__(self):
        self.role_permissions = self._define_permissions()
        
    def _define_permissions(self) -> Dict:
        """Define role-based permissions"""
        return {
            'admin': {
                'hr': ['read', 'write', 'access'],
                'finance': ['read', 'write', 'access', 'download'],
                'file_server': ['read', 'write', 'access', 'download'],
                'code_server': ['read', 'write', 'access']
            },
            'employee': {
                'hr': ['read', 'access'],
                'finance': ['read'],
                'file_server': ['read'],
                'code_server': []
            },
            'developer': {
                'hr': [],
                'finance': ['read'],
                'file_server': ['read'],
                'code_server': ['read', 'write', 'access']
            }
        }
    
    def check_permissions(self, event: CorporateEvent) -> RBACResult:
        """Check if user has permission for action on system"""
        user_permissions = self.role_permissions.get(event.role, {})
        allowed_actions = user_permissions.get(event.destination_system, [])
        
        role_violation = event.action not in allowed_actions
        
        explanation = f"Role: {event.role}, System: {event.destination_system}, Action: {event.action}"
        if role_violation:
            explanation += " - NOT ALLOWED"
        else:
            explanation += " - ALLOWED"
        
        return RBACResult(
            role_violation=role_violation,
            allowed_actions=allowed_actions,
            explanation=explanation
        )

# ==================== STEP 5: CORRELATION ENGINE ====================

@dataclass
class CorrelationResult:
    """Correlation Engine Results"""
    correlated_threat: bool
    event_chain: List[Dict]
    confidence: float

class CorrelationEngine:
    """Step 5: Correlation Engine"""
    
    def __init__(self):
        self.event_history = {}  # Store recent events per user/IP
        self.max_history = 10
        
    def correlate_events(self, event: CorporateEvent, anomaly_result: AnomalyResult, 
                        rule_result: RuleResult, rbac_result: RBACResult) -> CorrelationResult:
        """Maintain recent event history and correlate events"""
        # Store event in history
        user_key = f"{event.user_id}_{event.source_ip}"
        if user_key not in self.event_history:
            self.event_history[user_key] = []
            
        event_data = {
            'timestamp': event.timestamp,
            'user_id': event.user_id,
            'action': event.action,
            'system': event.destination_system,
            'anomaly_score': anomaly_result.anomaly_score,
            'role_violation': rbac_result.role_violation,
            'triggered_rules': rule_result.triggered_rules
        }
        
        self.event_history[user_key].append(event_data)
        
        # Keep only recent events
        if len(self.event_history[user_key]) > self.max_history:
            self.event_history[user_key] = self.event_history[user_key][-self.max_history:]
        
        # Correlate with historical events
        correlated_threat = False
        confidence = 0.0
        
        # Check for attack patterns
        recent_events = self.event_history[user_key][-5:]  # Last 5 events
        
        # Pattern 1: Role violation + anomaly + data transfer
        if (rbac_result.role_violation and 
            anomaly_result.anomaly_flag and 
            event.action in ['write', 'download']):
            correlated_threat = True
            confidence = 0.8
        
        # Pattern 2: Multiple failed attempts + unusual access
        failed_attempts = sum(1 for e in recent_events if 'brute_force' in e.get('triggered_rules', []))
        if failed_attempts >= 3:
            correlated_threat = True
            confidence = 0.7
        
        # Pattern 3: Escalation (read -> write -> download)
        actions = [e['action'] for e in recent_events]
        if 'read' in actions and 'write' in actions and 'download' in actions:
            correlated_threat = True
            confidence = 0.75
        
        return CorrelationResult(
            correlated_threat=correlated_threat,
            event_chain=recent_events,
            confidence=confidence
        )

# ==================== STEP 6: CONFIDENCE SCORING & FINAL DECISION ====================

@dataclass
class ThreatDecision:
    """Final Threat Decision"""
    is_threat: bool
    threat_type: str
    confidence_score: float
    severity: str
    explanation: str
    possible_false_positive: bool

class ThreatScorer:
    """Step 6: Confidence Scoring & Final Decision"""
    
    def __init__(self):
        self.weights = {
            'anomaly_score': 0.3,
            'rule_flags': 0.3,
            'role_violation': 0.2,
            'correlation': 0.2
        }
        
    def calculate_final_score(self, anomaly_result: AnomalyResult, rule_result: RuleResult,
                            rbac_result: RBACResult, correlation_result: CorrelationResult, 
                            event: CorporateEvent) -> ThreatDecision:
        """Calculate final threat score and make decision"""
        
        # Calculate weighted scores
        anomaly_weighted = anomaly_result.anomaly_score * self.weights['anomaly_score']
        rule_weighted = len(rule_result.triggered_rules) / 4.0 * self.weights['rule_flags']  # Normalize by max rules
        rbac_weighted = (1.0 if rbac_result.role_violation else 0.0) * self.weights['role_violation']
        correlation_weighted = correlation_result.confidence * self.weights['correlation']
        
        final_score = (anomaly_weighted + rule_weighted + rbac_weighted + correlation_weighted) * 100
        
        # Adjust threat score based on role for monitoring system demo
        final_score = self._adjust_threat_for_role(event, final_score)
        
        # Determine severity
        if final_score >= 80:
            severity = "Critical"
        elif final_score >= 60:
            severity = "High"
        elif final_score >= 30:
            severity = "Medium"
        else:
            severity = "Low"
        
        # Determine if threat
        is_threat = final_score >= 30
        
        # Determine threat type
        threat_type = self._classify_threat_type(rule_result.triggered_rules, rbac_result.role_violation)
        
        # Generate explanation
        explanation = self._generate_explanation(
            anomaly_result, rule_result, rbac_result, correlation_result
        )
        
        # Check for possible false positive
        possible_false_positive = self._check_false_positive(rbac_result, anomaly_result)
        
        return ThreatDecision(
            is_threat=is_threat,
            threat_type=threat_type,
            confidence_score=final_score,
            severity=severity,
            explanation=explanation,
            possible_false_positive=possible_false_positive
        )
    
    def _classify_threat_type(self, triggered_rules: List[str], role_violation: bool) -> str:
        """Classify threat type based on rules and violations"""
        if 'brute_force' in triggered_rules:
            return 'brute_force'
        elif 'data_exfiltration' in triggered_rules:
            return 'data_exfiltration'
        elif 'c2_beaconing' in triggered_rules:
            return 'c2_beaconing'
        elif role_violation:
            return 'lateral_movement'
        else:
            return 'suspicious_activity'
    
    def _generate_explanation(self, anomaly_result: AnomalyResult, rule_result: RuleResult,
                            rbac_result: RBACResult, correlation_result: CorrelationResult) -> str:
        """Generate human-readable explanation"""
        explanations = []
        
        if anomaly_result.anomaly_flag:
            explanations.extend([f"Anomaly detected: {', '.join(anomaly_result.reasons)}"])
        
        if rbac_result.role_violation:
            explanations.append("Role-based access violation detected")
        
        if rule_result.triggered_rules:
            explanations.extend([f"Rule triggered: {', '.join(rule_result.rule_flags)}"])
        
        if correlation_result.correlated_threat:
            explanations.append("Correlated with previous suspicious events")
        
        if not explanations:
            return "Normal activity detected"
        
        return " | ".join(explanations)
    
    def _check_false_positive(self, rbac_result: RBACResult, anomaly_result: AnomalyResult) -> bool:
        """Check for possible false positive"""
        # Admin with high privileges might trigger false positives
        if rbac_result.role_violation == False and anomaly_result.anomaly_score < 0.7:
            return True
        return False
    
    def _adjust_threat_for_role(self, event: CorporateEvent, base_score: float) -> float:
        """Adjust threat score based on user role for monitoring system demo"""
        if event.action == 'write':
            # Only increase threat for write operations
            if event.role == 'admin':
                # Admin access is safe - reduce threat score significantly
                return base_score * 0.1  # 90% reduction
            elif event.role == 'employee':
                # Employee write access shows high threat for monitoring
                return base_score * 2.0  # 100% increase for better demo visibility
            elif event.role == 'developer':
                # Developer write access - moderate threat
                return base_score * 1.5  # 50% increase for demo
            else:
                return base_score
        else:
            # For non-write operations, keep threats low
            if event.role == 'admin':
                return base_score * 0.1  # 90% reduction
            elif event.role == 'employee':
                return base_score * 0.5  # 50% reduction for read/login/access
            elif event.role == 'developer':
                return base_score * 0.7  # 30% reduction for read/login/access
            else:
                return base_score
    
    def _create_demo_threat_scenario(self, event: CorporateEvent) -> Dict:
        """Create enhanced threat scenarios for demo purposes - ONLY for write operations"""
        demo_scenarios = {
            ('employee', 'finance', 'write'): {
                'threat_type': 'unauthorized_data_modification',
                'severity': 'High',
                'explanation': 'Employee attempting to write to finance system - unauthorized access detected',
                'confidence_boost': 25.0
            },
            ('employee', 'hr', 'write'): {
                'threat_type': 'hr_data_tampering',
                'severity': 'High',
                'explanation': 'Employee attempting to write to HR system - data integrity risk',
                'confidence_boost': 25.0
            },
            ('employee', 'file_server', 'write'): {
                'threat_type': 'unauthorized_file_modification',
                'severity': 'High',
                'explanation': 'Employee attempting to write to file server - unauthorized data modification',
                'confidence_boost': 20.0
            },
            ('employee', 'code_server', 'write'): {
                'threat_type': 'unauthorized_code_modification',
                'severity': 'Medium',
                'explanation': 'Employee attempting to write to code server - unauthorized code modification',
                'confidence_boost': 15.0
            },
            ('developer', 'finance', 'write'): {
                'threat_type': 'privilege_escalation',
                'severity': 'High',
                'explanation': 'Developer attempting to write to finance system - privilege escalation detected',
                'confidence_boost': 20.0
            },
            ('developer', 'hr', 'write'): {
                'threat_type': 'unauthorized_hr_data_access',
                'severity': 'Medium',
                'explanation': 'Developer attempting to write to HR system - unauthorized HR data access',
                'confidence_boost': 15.0
            }
        }
        
        # Only apply threat scenarios for write operations
        if event.action == 'write':
            scenario_key = (event.role, event.destination_system, event.action)
            return demo_scenarios.get(scenario_key, {
                'threat_type': 'unauthorized_write_attempt',
                'severity': 'Medium',
                'explanation': f'Unauthorized write attempt by {event.role} to {event.destination_system}',
                'confidence_boost': 10.0
            })
        
        # For all other actions (login, read, download, access), return no threat
        return {
            'threat_type': 'normal_activity',
            'severity': 'Low',
            'explanation': 'Normal system activity',
            'confidence_boost': 0.0
        }

# ==================== MAIN PIPELINE ====================

class CorporateThreatPipeline:
    """Main Corporate Threat Detection Pipeline"""
    
    def __init__(self):
        self.ingestion = EventIngestion()
        self.anomaly_detector = AnomalyDetector()
        self.rule_engine = RuleEngine()
        self.rbac_checker = RBACChecker()
        self.correlation_engine = CorrelationEngine()
        self.threat_scorer = ThreatScorer()
        
    def process_event(self, event_data: Dict) -> ThreatDecision:
        """Process event through complete 6-step pipeline"""
        
        # Step 1: Event Ingestion
        event = self.ingestion.ingest_event(event_data)
        
        # Step 2: Anomaly Detection
        anomaly_result = self.anomaly_detector.detect_anomalies(event)
        
        # Step 3: Rule-Based Detection
        rule_result = self.rule_engine.apply_rules(event)
        
        # Step 4: RBAC Check
        rbac_result = self.rbac_checker.check_permissions(event)
        
        # Step 5: Correlation Engine
        correlation_result = self.correlation_engine.correlate_events(
            event, anomaly_result, rule_result, rbac_result
        )
        
        # Step 6: Confidence Scoring & Final Decision
        threat_decision = self.threat_scorer.calculate_final_score(
            anomaly_result, rule_result, rbac_result, correlation_result, event
        )
        
        # Apply demo threat scenarios for better demonstration
        demo_scenario = self.threat_scorer._create_demo_threat_scenario(event)
        if demo_scenario['confidence_boost'] > 0:
            threat_decision.confidence_score += demo_scenario['confidence_boost']
            threat_decision.threat_type = demo_scenario['threat_type']
            threat_decision.severity = demo_scenario['severity']
            threat_decision.explanation = demo_scenario['explanation']
            
            # Update is_threat based on demo scenario
            if threat_decision.confidence_score >= 30:
                threat_decision.is_threat = True
        
        return threat_decision

# ==================== SAMPLE EVENTS ====================

def create_sample_events() -> List[Dict]:
    """Create sample events for testing"""
    events = [
        # Normal event
        {
            'user_id': 'admin001',
            'role': 'admin',
            'timestamp': '2024-01-15 10:30:00',
            'source_ip': '192.168.1.100',
            'destination_system': 'finance',
            'action': 'write',
            'data_volume': 2000,
            'device_id': 'Laptop',
            'location': 'Office'
        },
        # Suspicious event - role violation
        {
            'user_id': 'emp001',
            'role': 'employee',
            'timestamp': '2024-01-15 14:30:00',
            'source_ip': '192.168.1.101',
            'destination_system': 'finance',
            'action': 'write',
            'data_volume': 5000,
            'device_id': 'Desktop',
            'location': 'Office'
        },
        # Suspicious event - unusual time
        {
            'user_id': 'emp002',
            'role': 'employee',
            'timestamp': '2024-01-15 02:30:00',
            'source_ip': '192.168.1.102',
            'destination_system': 'hr',
            'action': 'download',
            'data_volume': 80000,
            'device_id': 'Mobile',
            'location': 'Remote'
        },
        # Confirmed threat
        {
            'user_id': 'emp003',
            'role': 'employee',
            'timestamp': '2024-01-15 03:45:00',
            'source_ip': '203.0.113.50',
            'destination_system': 'finance',
            'action': 'download',
            'data_volume': 150000,
            'device_id': 'Unknown',
            'location': 'Unknown'
        }
    ]
    return events

# ==================== DEMO FUNCTION ====================

def run_demo():
    """Run demonstration of the threat detection pipeline"""
    print("=== Corporate IT Threat Detection Pipeline Demo ===\n")
    
    pipeline = CorporateThreatPipeline()
    sample_events = create_sample_events()
    
    for i, event_data in enumerate(sample_events, 1):
        print(f"--- Event {i} ---")
        print(f"User: {event_data['user_id']} ({event_data['role']})")
        print(f"Action: {event_data['action']} on {event_data['destination_system']}")
        print(f"Time: {event_data['timestamp']}")
        print(f"Location: {event_data['location']}")
        
        # Process through pipeline
        decision = pipeline.process_event(event_data)
        
        print(f"\nResult:")
        print(f"Is Threat: {decision.is_threat}")
        print(f"Threat Type: {decision.threat_type}")
        print(f"Confidence Score: {decision.confidence_score:.1f}")
        print(f"Severity: {decision.severity}")
        print(f"Explanation: {decision.explanation}")
        print(f"Possible False Positive: {decision.possible_false_positive}")
        
        if decision.is_threat:
            print(f"\n{'!'*50}")
            print(f"!!! THREAT DETECTED !!!")
            print(f"{'!'*50}")
        
        print("\n" + "="*60 + "\n")

if __name__ == "__main__":
    run_demo()
