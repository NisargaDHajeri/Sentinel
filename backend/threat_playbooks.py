"""
Threat Playbooks System
Specific playbooks for different threat types
"""

from typing import Dict, List
from dataclasses import dataclass
from enum import Enum

class ThreatType(Enum):
    UNAUTHORIZED_DATA_MODIFICATION = "unauthorized_data_modification"
    DATA_EXFILTRATION_ATTEMPT = "data_exfiltration_attempt"
    HR_DATA_TAMPERING = "hr_data_tampering"
    UNAUTHORIZED_FILE_MODIFICATION = "unauthorized_file_modification"
    UNAUTHORIZED_CODE_MODIFICATION = "unauthorized_code_modification"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    UNAUTHORIZED_HR_DATA_ACCESS = "unauthorized_hr_data_access"
    BRUTE_FORCE = "brute_force"
    DDOS = "ddos"
    PORT_SCAN = "port_scan"
    MALWARE = "malware"

@dataclass
class PlaybookStep:
    """Individual playbook step"""
    step_number: int
    action: str
    description: str
    priority: str  # critical, high, medium, low
    automated: bool
    estimated_time: str
    responsible_team: str

@dataclass
class ThreatPlaybook:
    """Complete threat playbook"""
    threat_type: str
    threat_name: str
    severity: str
    overview: str
    immediate_actions: List[PlaybookStep]
    investigation_steps: List[PlaybookStep]
    containment_actions: List[PlaybookStep]
    recovery_actions: List[PlaybookStep]
    prevention_measures: List[str]

class ThreatPlaybookSystem:
    """System for managing threat-specific playbooks"""
    
    def __init__(self):
        self.playbooks = self._create_playbooks()
    
    def _create_playbooks(self) -> Dict[str, ThreatPlaybook]:
        """Create playbooks for different threat types"""
        return {
            ThreatType.UNAUTHORIZED_DATA_MODIFICATION.value: ThreatPlaybook(
                threat_type=ThreatType.UNAUTHORIZED_DATA_MODIFICATION.value,
                threat_name="Unauthorized Data Modification",
                severity="High",
                overview="An unauthorized user is attempting to modify sensitive data in a restricted system. This could indicate insider threat, compromised credentials, or privilege escalation.",
                immediate_actions=[
                    PlaybookStep(1, "Block User Access", "Immediately block the user's access to all systems", "critical", True, "1 min", "Security Team"),
                    PlaybookStep(2, "Isolate System", "Isolate the affected system from the network", "critical", True, "2 min", "Infrastructure Team"),
                    PlaybookStep(3, "Preserve Evidence", "Take a snapshot of the system for forensic analysis", "high", True, "5 min", "Security Team"),
                    PlaybookStep(4, "Alert Stakeholders", "Notify system owners and security leadership", "high", False, "5 min", "Security Team")
                ],
                investigation_steps=[
                    PlaybookStep(1, "Review User Logs", "Analyze user's recent activity and login patterns", "high", False, "15 min", "Security Team"),
                    PlaybookStep(2, "Check Data Integrity", "Verify if any data was actually modified", "critical", False, "10 min", "Data Team"),
                    PlaybookStep(3, "Interview User", "Contact the user to understand the activity", "medium", False, "30 min", "HR & Security"),
                    PlaybookStep(4, "Analyze Permissions", "Review user's current permissions and recent changes", "high", False, "20 min", "IT Team")
                ],
                containment_actions=[
                    PlaybookStep(1, "Revoke Credentials", "Revoke all user credentials and force password reset", "critical", True, "5 min", "IT Team"),
                    PlaybookStep(2, "System Hardening", "Apply additional security controls to affected systems", "high", True, "30 min", "Infrastructure Team"),
                    PlaybookStep(3, "Network Segmentation", "Implement network segmentation to prevent lateral movement", "high", True, "45 min", "Network Team")
                ],
                recovery_actions=[
                    PlaybookStep(1, "Restore Data", "Restore any modified data from backups", "critical", False, "1 hour", "Data Team"),
                    PlaybookStep(2, "Update Permissions", "Review and update user permissions based on investigation", "high", False, "30 min", "IT Team"),
                    PlaybookStep(3, "System Recovery", "Restore systems to normal operation after containment", "medium", True, "30 min", "Infrastructure Team")
                ],
                prevention_measures=[
                    "Implement role-based access control (RBAC)",
                    "Enable multi-factor authentication for all users",
                    "Regular access reviews and permission audits",
                    "Implement just-in-time access for privileged operations",
                    "Enhanced monitoring of data modification activities"
                ]
            ),
            
            ThreatType.DATA_EXFILTRATION_ATTEMPT.value: ThreatPlaybook(
                threat_type=ThreatType.DATA_EXFILTRATION_ATTEMPT.value,
                threat_name="Data Exfiltration Attempt",
                severity="Critical",
                overview="A user is attempting to download or transfer sensitive data outside the organization. This could indicate data theft, insider threat, or external attack.",
                immediate_actions=[
                    PlaybookStep(1, "Block Data Transfer", "Immediately block all data transfers for the user", "critical", True, "1 min", "Security Team"),
                    PlaybookStep(2, "Isolate Network", "Isolate the user's system from the network", "critical", True, "2 min", "Network Team"),
                    PlaybookStep(3, "Preserve Evidence", "Capture network traffic and system logs", "critical", True, "5 min", "Security Team"),
                    PlaybookStep(4, "Alert Management", "Notify security leadership and legal team", "critical", False, "5 min", "Security Team")
                ],
                investigation_steps=[
                    PlaybookStep(1, "Data Classification", "Identify what type of data was being accessed", "critical", False, "15 min", "Data Team"),
                    PlaybookStep(2, "Transfer Analysis", "Analyze the data transfer methods and destinations", "critical", False, "20 min", "Security Team"),
                    PlaybookStep(3, "User Behavior Analysis", "Review user's historical behavior patterns", "high", False, "30 min", "Security Team"),
                    PlaybookStep(4, "External Connections", "Check for external connections or devices", "critical", False, "25 min", "Network Team")
                ],
                containment_actions=[
                    PlaybookStep(1, "Disable Accounts", "Disable all user accounts immediately", "critical", True, "2 min", "IT Team"),
                    PlaybookStep(2, "Block External Access", "Block all external network access from affected systems", "critical", True, "5 min", "Network Team"),
                    PlaybookStep(3, "Data Loss Prevention", "Activate DLP systems to prevent further data loss", "critical", True, "10 min", "Security Team")
                ],
                recovery_actions=[
                    PlaybookStep(1, "Legal Notification", "Notify legal team for potential breach notification", "critical", False, "1 hour", "Legal Team"),
                    PlaybookStep(2, "Forensic Analysis", "Conduct full forensic analysis of affected systems", "critical", False, "4 hours", "Forensic Team"),
                    PlaybookStep(3, "Breach Assessment", "Assess the scope and impact of the data breach", "critical", False, "2 hours", "Security Team")
                ],
                prevention_measures=[
                    "Implement data loss prevention (DLP) systems",
                    "Encrypt sensitive data at rest and in transit",
                    "Implement network egress monitoring",
                    "Regular data access pattern analysis",
                    "Employee security awareness training"
                ]
            ),
            
            ThreatType.HR_DATA_TAMPERING.value: ThreatPlaybook(
                threat_type=ThreatType.HR_DATA_TAMPERING.value,
                threat_name="HR Data Tampering",
                severity="High",
                overview="Unauthorized modification of HR system data, potentially affecting employee records, payroll, or sensitive HR information.",
                immediate_actions=[
                    PlaybookStep(1, "Block HR System Access", "Immediately block access to HR systems", "critical", True, "2 min", "IT Team"),
                    PlaybookStep(2, "Backup HR Data", "Create immediate backup of HR system data", "critical", True, "5 min", "IT Team"),
                    PlaybookStep(3, "Notify HR Leadership", "Alert HR department leadership immediately", "critical", False, "5 min", "Security Team"),
                    PlaybookStep(4, "Preserve Evidence", "Secure logs and system snapshots", "high", True, "10 min", "Security Team")
                ],
                investigation_steps=[
                    PlaybookStep(1, "Data Impact Assessment", "Identify what HR data was modified", "critical", False, "20 min", "HR Team"),
                    PlaybookStep(2, "User Motive Analysis", "Investigate potential motives for data tampering", "high", False, "30 min", "Security Team"),
                    PlaybookStep(3, "Payroll Verification", "Verify payroll data integrity", "critical", False, "1 hour", "Payroll Team"),
                    PlaybookStep(4, "Employee Impact", "Assess impact on affected employees", "high", False, "45 min", "HR Team")
                ],
                containment_actions=[
                    PlaybookStep(1, "System Lockdown", "Lock down HR system until investigation complete", "critical", True, "10 min", "IT Team"),
                    PlaybookStep(2, "Access Review", "Review all recent HR system access", "high", True, "30 min", "IT Team"),
                    PlaybookStep(3, "Communication Control", "Control internal communications about the incident", "medium", False, "20 min", "HR Team")
                ],
                recovery_actions=[
                    PlaybookStep(1, "Data Restoration", "Restore HR data from clean backups", "critical", False, "2 hours", "IT Team"),
                    PlaybookStep(2, "Employee Notification", "Notify affected employees if necessary", "high", False, "3 hours", "HR Team"),
                    PlaybookStep(3, "System Recovery", "Restore HR system to normal operation", "medium", True, "1 hour", "IT Team")
                ],
                prevention_measures=[
                    "Implement strict HR system access controls",
                    "Enable audit logging for all HR data changes",
                    "Regular HR data integrity checks",
                    "Separation of duties for HR system administration",
                    "Enhanced monitoring of HR system access patterns"
                ]
            ),
            
            ThreatType.PRIVILEGE_ESCALATION.value: ThreatPlaybook(
                threat_type=ThreatType.PRIVILEGE_ESCALATION.value,
                threat_name="Privilege Escalation",
                severity="High",
                overview="A user is attempting to gain elevated privileges beyond their authorized level, potentially to access restricted systems or data.",
                immediate_actions=[
                    PlaybookStep(1, "Revoke Elevated Privileges", "Immediately revoke any elevated privileges", "critical", True, "2 min", "IT Team"),
                    PlaybookStep(2, "Monitor Account Activity", "Intensify monitoring of the user's account", "critical", True, "5 min", "Security Team"),
                    PlaybookStep(3, "System Isolation", "Isolate systems where escalation was attempted", "high", True, "10 min", "Infrastructure Team"),
                    PlaybookStep(4, "Alert Security Team", "Notify security team of potential breach", "critical", False, "5 min", "Security Team")
                ],
                investigation_steps=[
                    PlaybookStep(1, "Privilege Audit", "Audit all recent privilege changes for the user", "critical", False, "30 min", "IT Team"),
                    PlaybookStep(2, "Method Analysis", "Analyze how the privilege escalation was attempted", "critical", False, "45 min", "Security Team"),
                    PlaybookStep(3, "Vulnerability Assessment", "Check for system vulnerabilities that enabled escalation", "critical", False, "1 hour", "Security Team"),
                    PlaybookStep(4, "Account Compromise Check", "Verify if the user account was compromised", "high", False, "30 min", "Security Team")
                ],
                containment_actions=[
                    PlaybookStep(1, "Account Suspension", "Suspend the user's account pending investigation", "critical", True, "5 min", "IT Team"),
                    PlaybookStep(2, "System Patching", "Patch any vulnerabilities that enabled escalation", "critical", True, "2 hours", "Infrastructure Team"),
                    PlaybookStep(3, "Access Review", "Review all user accounts for similar privilege issues", "high", True, "3 hours", "IT Team")
                ],
                recovery_actions=[
                    PlaybookStep(1, "Secure Accounts", "Secure all potentially compromised accounts", "critical", False, "2 hours", "IT Team"),
                    PlaybookStep(2, "System Hardening", "Implement additional security controls", "high", True, "4 hours", "Infrastructure Team"),
                    PlaybookStep(3, "Policy Update", "Update access control policies", "medium", False, "1 hour", "Security Team")
                ],
                prevention_measures=[
                    "Implement principle of least privilege",
                    "Regular privilege audits and reviews",
                    "Multi-factor authentication for privileged operations",
                    "Privileged access management (PAM) systems",
                    "Enhanced monitoring of privilege changes"
                ]
            )
        }
    
    def get_playbook(self, threat_type: str) -> ThreatPlaybook:
        """Get playbook for specific threat type"""
        return self.playbooks.get(threat_type, self._get_default_playbook())
    
    def _get_default_playbook(self) -> ThreatPlaybook:
        """Default playbook for unknown threats"""
        return ThreatPlaybook(
            threat_type="unknown",
            threat_name="Unknown Threat",
            severity="Medium",
            overview="An unknown threat has been detected. Follow standard security procedures.",
            immediate_actions=[
                PlaybookStep(1, "Isolate System", "Isolate the affected system", "high", True, "10 min", "IT Team"),
                PlaybookStep(2, "Preserve Evidence", "Collect logs and system snapshots", "high", True, "15 min", "Security Team"),
                PlaybookStep(3, "Alert Security Team", "Notify security team", "critical", False, "5 min", "Security Team")
            ],
            investigation_steps=[
                PlaybookStep(1, "Analyze Logs", "Review system and security logs", "high", False, "30 min", "Security Team"),
                PlaybookStep(2, "System Assessment", "Assess system for compromise", "high", False, "45 min", "Security Team")
            ],
            containment_actions=[
                PlaybookStep(1, "System Lockdown", "Lock down affected systems", "high", True, "20 min", "IT Team"),
                PlaybookStep(2, "Access Control", "Review and tighten access controls", "medium", True, "1 hour", "IT Team")
            ],
            recovery_actions=[
                PlaybookStep(1, "System Recovery", "Restore systems to normal operation", "medium", True, "1 hour", "IT Team"),
                PlaybookStep(2, "Post-Incident Review", "Conduct post-incident review", "low", False, "2 hours", "Security Team")
            ],
            prevention_measures=[
                "Enhanced monitoring and alerting",
                "Regular security assessments",
                "Employee security training",
                "System hardening procedures"
            ]
        )

# Global playbook system instance
threat_playbook_system = ThreatPlaybookSystem()
