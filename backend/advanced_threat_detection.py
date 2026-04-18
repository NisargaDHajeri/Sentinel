"""
Advanced Threat Detection System
6-Step Threat Detection Process:
1. Event Input
2. Anomaly Detection  
3. Rule-Based Detection
4. Role-Based Access Control (RBAC)
5. Correlation
6. Scoring & Decision
"""

from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
import json
import random
import statistics
from collections import defaultdict, deque

class UserRole(Enum):
    ADMIN = "admin"
    EMPLOYEE = "employee"
    MANAGER = "manager"
    DEVELOPER = "developer"
    GUEST = "guest"

class ActionType(Enum):
    LOGIN = "login"
    LOGOUT = "logout"
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    DOWNLOAD = "download"
    UPLOAD = "upload"
    ACCESS = "access"

class ThreatLevel(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

@dataclass
class Event:
    """Step 1: Event Input - User action with all required fields"""
    user_id: str
    role: UserRole
    timestamp: datetime
    ip_address: str
    device_id: str
    system: str
    action: ActionType
    data_size: int  # bytes
    session_id: str
    success: bool
    metadata: Dict = None

@dataclass
class AnomalyResult:
    """Step 2: Anomaly Detection Result"""
    is_anomaly: bool
    anomaly_score: float  # 0.0 to 1.0
    reasons: List[str]

@dataclass
class RuleViolation:
    """Step 3: Rule-Based Detection Result"""
    rule_name: str
    violated: bool
    severity: str
    description: str

@dataclass
class RBACViolation:
    """Step 4: Role-Based Access Control Result"""
    is_violation: bool
    required_role: UserRole
    actual_role: UserRole
    system_access: str

@dataclass
class CorrelationResult:
    """Step 5: Correlation Result"""
    correlated_signals: int
    risk_factors: List[str]
    combined_risk_score: float

@dataclass
class ThreatDecision:
    """Step 6: Scoring & Decision Result"""
    confidence_score: int  # 0-100
    threat_level: ThreatLevel
    is_threat: bool
    classification: str
    recommended_actions: List[str]

class AnomalyDetector:
    """Step 2: Anomaly Detection Module"""
    
    def __init__(self):
        self.user_behavior_history = defaultdict(lambda: deque(maxlen=100))
        self.ip_history = defaultdict(lambda: deque(maxlen=50))
        self.time_patterns = defaultdict(list)
        self.data_size_history = defaultdict(lambda: deque(maxlen=30))
        
    def detect_anomaly(self, event: Event) -> AnomalyResult:
        """Check if behavior is unusual based on multiple factors"""
        anomaly_indicators = []
        anomaly_score = 0.0
        
        # 1. Time-based anomaly
        if self._is_unusual_time(event):
            anomaly_indicators.append("Unusual access time")
            anomaly_score += 0.3
            
        # 2. IP-based anomaly
        if self._is_unusual_ip(event):
            anomaly_indicators.append("Unusual IP address")
            anomaly_score += 0.4
            
        # 3. Device-based anomaly
        if self._is_unusual_device(event):
            anomaly_indicators.append("Unusual device")
            anomaly_score += 0.2
            
        # 4. Data size anomaly
        if self._is_unusual_data_size(event):
            anomaly_indicators.append("Unusual data transfer size")
            anomaly_score += 0.3
            
        # 5. Frequency anomaly
        if self._is_unusual_frequency(event):
            anomaly_indicators.append("Unusual activity frequency")
            anomaly_score += 0.2
            
        # Update history
        self._update_history(event)
        
        return AnomalyResult(
            is_anomaly=anomaly_score > 0.5,
            anomaly_score=min(anomaly_score, 1.0),
            reasons=anomaly_indicators
        )
    
    def _is_unusual_time(self, event: Event) -> bool:
        """Check if access time is unusual for this user"""
        hour = event.timestamp.hour
        user_times = self.time_patterns[event.user_id]
        
        if not user_times:
            return True
            
        # Check if hour is outside user's normal pattern (2 standard deviations)
        mean_hour = statistics.mean(user_times)
        std_hour = statistics.stdev(user_times) if len(user_times) > 1 else 1
        
        return abs(hour - mean_hour) > 2 * std_hour
    
    def _is_unusual_ip(self, event: Event) -> bool:
        """Check if IP is unusual for this user"""
        # Admins often access from different IPs, so be less strict
        if event.role == UserRole.ADMIN:
            return False
            
        user_ips = [h['ip'] for h in self.user_behavior_history[event.user_id]]
        
        if not user_ips:
            return True
            
        return event.ip_address not in user_ips
    
    def _is_unusual_device(self, event: Event) -> bool:
        """Check if device is unusual for this user"""
        # Admins often use different devices, so be less strict
        if event.role == UserRole.ADMIN:
            return False
            
        user_devices = [h['device'] for h in self.user_behavior_history[event.user_id]]
        
        if not user_devices:
            return True
            
        return event.device_id not in user_devices
    
    def _is_unusual_data_size(self, event: Event) -> bool:
        """Check if data size is unusual"""
        if event.data_size == 0:
            return False
            
        user_sizes = list(self.data_size_history[event.user_id])
        
        if not user_sizes:
            return event.data_size > 1000000  # 1MB threshold for first time
            
        mean_size = statistics.mean(user_sizes)
        std_size = statistics.stdev(user_sizes) if len(user_sizes) > 1 else mean_size
        
        return event.data_size > mean_size + 3 * std_size
    
    def _is_unusual_frequency(self, event: Event) -> bool:
        """Check if action frequency is unusual"""
        recent_events = [
            h for h in self.user_behavior_history[event.user_id]
            if (event.timestamp - h['timestamp']).total_seconds() < 3600  # Last hour
        ]
        
        # More than 100 actions per hour is unusual
        return len(recent_events) > 100
    
    def _update_history(self, event: Event):
        """Update user behavior history"""
        self.user_behavior_history[event.user_id].append({
            'timestamp': event.timestamp,
            'ip': event.ip_address,
            'device': event.device_id,
            'action': event.action.value,
            'data_size': event.data_size
        })
        
        self.time_patterns[event.user_id].append(event.timestamp.hour)
        self.data_size_history[event.user_id].append(event.data_size)

class RuleBasedDetector:
    """Step 3: Rule-Based Detection Module"""
    
    def __init__(self):
        self.failed_login_attempts = defaultdict(int)
        self.large_transfers = defaultdict(list)
        self.repeated_requests = defaultdict(lambda: defaultdict(int))
        
    def detect_violations(self, event: Event) -> List[RuleViolation]:
        """Detect rule-based pattern violations"""
        violations = []
        
        # Rule 1: Multiple failed logins
        if event.action == ActionType.LOGIN and not event.success:
            self.failed_login_attempts[event.user_id] += 1
            if self.failed_login_attempts[event.user_id] >= 3:
                violations.append(RuleViolation(
                    rule_name="Multiple Failed Logins",
                    violated=True,
                    severity="High",
                    description=f"User {event.user_id} has {self.failed_login_attempts[event.user_id]} failed login attempts"
                ))
        elif event.action == ActionType.LOGIN and event.success:
            self.failed_login_attempts[event.user_id] = 0
            
        # Rule 2: Large data transfer
        if event.data_size > 100000000:  # 100MB
            self.large_transfers[event.user_id].append({
                'timestamp': event.timestamp,
                'size': event.data_size
            })
            
            # Check for multiple large transfers
            recent_transfers = [
                t for t in self.large_transfers[event.user_id]
                if (event.timestamp - t['timestamp']).total_seconds() < 3600
            ]
            
            if len(recent_transfers) >= 3:
                violations.append(RuleViolation(
                    rule_name="Multiple Large Data Transfers",
                    violated=True,
                    severity="Critical",
                    description=f"User {event.user_id} made {len(recent_transfers)} large transfers in 1 hour"
                ))
        
        # Rule 3: Repeated requests to same system
        key = f"{event.user_id}:{event.system}"
        self.repeated_requests[event.action.value][key] += 1
        
        if self.repeated_requests[event.action.value][key] >= 50:  # 50+ requests
            violations.append(RuleViolation(
                rule_name="Repeated System Access",
                violated=True,
                severity="Medium",
                description=f"User {event.user_id} made {self.repeated_requests[event.action.value][key]} requests to {event.system}"
            ))
        
        # Rule 4: Suspicious action combinations
        if event.action == ActionType.DELETE and event.role == UserRole.GUEST:
            violations.append(RuleViolation(
                rule_name="Privilege Escalation Attempt",
                violated=True,
                severity="Critical",
                description=f"Guest user {event.user_id} attempted delete action"
            ))
        
        return violations

class RBACController:
    """Step 4: Role-Based Access Control Module"""
    
    def __init__(self):
        self.role_permissions = self._define_permissions()
        self.system_access_rules = self._define_system_access()
        
    def _define_permissions(self) -> Dict[UserRole, List[ActionType]]:
        """Define permissions for each role"""
        return {
            UserRole.ADMIN: list(ActionType),  # Full access
            UserRole.MANAGER: [ActionType.LOGIN, ActionType.LOGOUT, ActionType.READ, 
                              ActionType.ACCESS, ActionType.DOWNLOAD, ActionType.UPLOAD],
            UserRole.EMPLOYEE: [ActionType.LOGIN, ActionType.LOGOUT, ActionType.READ, 
                                ActionType.ACCESS, ActionType.DOWNLOAD],
            UserRole.DEVELOPER: [ActionType.LOGIN, ActionType.LOGOUT, ActionType.READ, 
                                ActionType.WRITE, ActionType.ACCESS, ActionType.UPLOAD],
            UserRole.GUEST: [ActionType.LOGIN, ActionType.READ, ActionType.ACCESS]
        }
    
    def _define_system_access(self) -> Dict[str, List[UserRole]]:
        """Define which roles can access which systems"""
        return {
            "hr_system": [UserRole.ADMIN, UserRole.MANAGER],
            "finance_system": [UserRole.ADMIN, UserRole.MANAGER],
            "database": [UserRole.ADMIN, UserRole.DEVELOPER],
            "file_server": [UserRole.ADMIN, UserRole.MANAGER, UserRole.EMPLOYEE],
            "development": [UserRole.ADMIN, UserRole.DEVELOPER],
            "admin_panel": [UserRole.ADMIN],  # Only admins can access admin panel
            "public": list(UserRole)  # All roles
        }
    
    def check_violation(self, event: Event) -> RBACViolation:
        """Check RBAC violations"""
        # Check action permission
        allowed_actions = self.role_permissions.get(event.role, [])
        action_violation = event.action not in allowed_actions
        
        # Check system access
        allowed_roles = self.system_access_rules.get(event.system, [])
        system_violation = event.role not in allowed_roles
        
        if action_violation or system_violation:
            return RBACViolation(
                is_violation=True,
                required_role=self._get_required_role(event.system, event.action),
                actual_role=event.role,
                system_access=f"{event.system}:{event.action.value}"
            )
        
        return RBACViolation(
            is_violation=False,
            required_role=event.role,
            actual_role=event.role,
            system_access="Authorized"
        )
    
    def _get_required_role(self, system: str, action: ActionType) -> UserRole:
        """Get the minimum required role for system/action"""
        for role in [UserRole.ADMIN, UserRole.MANAGER, UserRole.DEVELOPER, UserRole.EMPLOYEE, UserRole.GUEST]:
            if (action in self.role_permissions.get(role, []) and 
                role in self.system_access_rules.get(system, [])):
                return role
        return UserRole.ADMIN  # Default to admin if no match

class CorrelationEngine:
    """Step 5: Correlation Module"""
    
    def correlate_signals(self, event: Event, anomaly: AnomalyResult, 
                        rule_violations: List[RuleViolation], 
                        rbac_violation: RBACViolation) -> CorrelationResult:
        """Combine multiple suspicious signals"""
        risk_factors = []
        combined_score = 0.0
        
        # Anomaly correlation
        if anomaly.is_anomaly:
            risk_factors.append(f"Anomaly detected (score: {anomaly.anomaly_score:.2f})")
            combined_score += anomaly.anomaly_score * 0.3
            
        # Rule violations correlation
        if rule_violations:
            high_severity_count = sum(1 for v in rule_violations if v.severity == "High")
            critical_count = sum(1 for v in rule_violations if v.severity == "Critical")
            
            if critical_count > 0:
                risk_factors.append(f"{critical_count} critical rule violations")
                combined_score += 0.5
            elif high_severity_count > 0:
                risk_factors.append(f"{high_severity_count} high severity violations")
                combined_score += 0.3
            else:
                risk_factors.append(f"{len(rule_violations)} rule violations")
                combined_score += 0.2
        
        # RBAC violation correlation
        if rbac_violation.is_violation:
            risk_factors.append("RBAC violation detected")
            combined_score += 0.4
        
        # Time-based correlation (multiple suspicious activities in short time)
        current_hour = event.timestamp.hour
        if current_hour in [22, 23, 0, 1, 2, 3, 4, 5]:  # Late night
            risk_factors.append("Suspicious timing (off-hours)")
            combined_score += 0.2
        
        # Geographic correlation (if IP is from suspicious location)
        if self._is_suspicious_location(event.ip_address):
            risk_factors.append("Suspicious geographic location")
            combined_score += 0.3
        
        return CorrelationResult(
            correlated_signals=len(risk_factors),
            risk_factors=risk_factors,
            combined_risk_score=min(combined_score, 1.0)
        )
    
    def _is_suspicious_location(self, ip_address: str) -> bool:
        """Check if IP is from suspicious location (simplified)"""
        # In real implementation, this would use GeoIP databases
        # Only flag truly suspicious IPs, not private network ranges
        suspicious_ranges = ["203.0.113.", "198.51.100.", "192.0.2."]  # Documentation ranges
        # Don't flag private networks: 10.0.0., 192.168., 172.16.
        return any(ip_address.startswith(prefix) for prefix in suspicious_ranges)

class ScoringDecisionEngine:
    """Step 6: Scoring & Decision Module"""
    
    def make_decision(self, event: Event, anomaly: AnomalyResult,
                     rule_violations: List[RuleViolation], rbac_violation: RBACViolation,
                     correlation: CorrelationResult) -> ThreatDecision:
        """Make final threat decision with confidence score"""
        
        # Calculate base confidence score
        base_score = correlation.combined_risk_score * 100
        
        # Adjust based on specific factors
        confidence_adjustments = []
        
        # Critical violations increase confidence
        critical_violations = [v for v in rule_violations if v.severity == "Critical"]
        if critical_violations:
            base_score += len(critical_violations) * 15
            confidence_adjustments.append(f"+{len(critical_violations) * 15} for critical violations")
        
        # RBAC violations increase confidence
        if rbac_violation.is_violation:
            base_score += 25
            confidence_adjustments.append("+25 for RBAC violation")
        
        # High anomaly score increases confidence
        if anomaly.anomaly_score > 0.8:
            base_score += 20
            confidence_adjustments.append("+20 for high anomaly score")
        
        # Multiple correlated signals increase confidence
        if correlation.correlated_signals >= 3:
            base_score += 10
            confidence_adjustments.append("+10 for multiple correlated signals")
        
        # Cap confidence at 100
        confidence_score = min(int(base_score), 100)
        
        # Determine threat level
        if confidence_score >= 80:
            threat_level = ThreatLevel.CRITICAL
        elif confidence_score >= 60:
            threat_level = ThreatLevel.HIGH
        elif confidence_score >= 40:
            threat_level = ThreatLevel.MEDIUM
        else:
            threat_level = ThreatLevel.LOW
        
        # Determine if it's a threat
        is_threat = confidence_score >= 30  # Threshold for threat classification
        
        # Classify threat type
        classification = self._classify_threat(event, rule_violations, rbac_violation)
        
        # Generate recommended actions
        recommended_actions = self._generate_actions(threat_level, classification)
        
        return ThreatDecision(
            confidence_score=confidence_score,
            threat_level=threat_level,
            is_threat=is_threat,
            classification=classification,
            recommended_actions=recommended_actions
        )
    
    def _classify_threat(self, event: Event, rule_violations: List[RuleViolation], 
                        rbac_violation: RBACViolation) -> str:
        """Classify the type of threat"""
        if rbac_violation.is_violation:
            return "Unauthorized Access Attempt"
        
        critical_rules = [v for v in rule_violations if v.severity == "Critical"]
        if critical_rules:
            for rule in critical_rules:
                if "Data Transfer" in rule.rule_name:
                    return "Data Exfiltration"
                elif "Failed Login" in rule.rule_name:
                    return "Brute Force Attack"
                elif "Privilege Escalation" in rule.rule_name:
                    return "Privilege Escalation"
        
        if event.action == ActionType.WRITE and event.role in [UserRole.GUEST, UserRole.EMPLOYEE]:
            return "Unauthorized Data Modification"
        
        if event.data_size > 100000000:  # 100MB
            return "Large Data Transfer"
        
        return "Suspicious Activity"
    
    def _generate_actions(self, threat_level: ThreatLevel, classification: str) -> List[str]:
        """Generate recommended actions based on threat level and classification"""
        actions = []
        
        if threat_level == ThreatLevel.CRITICAL:
            actions.extend([
                "Immediate user account suspension",
                "Block source IP address",
                "Isolate affected system",
                "Notify security team immediately",
                "Preserve forensic evidence"
            ])
        elif threat_level == ThreatLevel.HIGH:
            actions.extend([
                "Require password reset",
                "Monitor user activity closely",
                "Review access permissions",
                "Notify system administrator"
            ])
        elif threat_level == ThreatLevel.MEDIUM:
            actions.extend([
                "Log for investigation",
                "Increase monitoring frequency",
                "Verify user identity"
            ])
        else:  # LOW
            actions.extend([
                "Log activity",
                "Continue normal monitoring"
            ])
        
        # Add classification-specific actions
        if "Data Exfiltration" in classification:
            actions.append("Audit data access logs")
        elif "Unauthorized Access" in classification:
            actions.append("Review RBAC policies")
        elif "Brute Force" in classification:
            actions.append("Implement rate limiting")
        
        return actions

class AdvancedThreatDetectionSystem:
    """Main threat detection system implementing all 6 steps"""
    
    def __init__(self):
        self.anomaly_detector = AnomalyDetector()
        self.rule_detector = RuleBasedDetector()
        self.rbac_controller = RBACController()
        self.correlation_engine = CorrelationEngine()
        self.scoring_engine = ScoringDecisionEngine()
        
    def process_event(self, event: Event) -> ThreatDecision:
        """Process event through all 6 detection steps"""
        
        # Step 1: Event Input (already provided as Event object)
        
        # Step 2: Anomaly Detection
        anomaly_result = self.anomaly_detector.detect_anomaly(event)
        
        # Step 3: Rule-Based Detection
        rule_violations = self.rule_detector.detect_violations(event)
        
        # Step 4: Role-Based Access Control
        rbac_violation = self.rbac_controller.check_violation(event)
        
        # Step 5: Correlation
        correlation_result = self.correlation_engine.correlate_signals(
            event, anomaly_result, rule_violations, rbac_violation
        )
        
        # Step 6: Scoring & Decision
        final_decision = self.scoring_engine.make_decision(
            event, anomaly_result, rule_violations, rbac_violation, correlation_result
        )
        
        return final_decision
    
    def create_sample_events(self) -> List[Event]:
        """Create sample events for testing"""
        events = []
        base_time = datetime.now()
        
        # Normal events
        events.append(Event(
            user_id="john_doe",
            role=UserRole.EMPLOYEE,
            timestamp=base_time - timedelta(hours=2),
            ip_address="192.168.1.100",
            device_id="laptop_john",
            system="file_server",
            action=ActionType.READ,
            data_size=1024,
            session_id="sess_001",
            success=True
        ))
        
        # Suspicious event - unusual time
        events.append(Event(
            user_id="jane_smith",
            role=UserRole.EMPLOYEE,
            timestamp=base_time - timedelta(hours=1),
            ip_address="10.0.0.50",  # Unusual IP
            device_id="unknown_device",
            system="hr_system",  # Restricted system
            action=ActionType.WRITE,  # Unauthorized action
            data_size=50000000,  # Large data
            session_id="sess_002",
            success=True
        ))
        
        # Critical event - privilege escalation
        events.append(Event(
            user_id="guest_user",
            role=UserRole.GUEST,
            timestamp=base_time,
            ip_address="172.16.0.25",
            device_id="mobile_guest",
            system="database",
            action=ActionType.DELETE,  # Guest trying to delete
            data_size=0,
            session_id="sess_003",
            success=False
        ))
        
        return events

# Global instance
advanced_threat_system = AdvancedThreatDetectionSystem()
