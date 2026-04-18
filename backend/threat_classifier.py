"""
Threat Detection & Classification System
Detects specific threat types: Brute Force, Lateral Movement, Data Exfiltration, C2 Beaconing
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Set
import re
import logging
from collections import defaultdict, Counter
import json

class ThreatPattern:
    """Base class for threat detection patterns"""
    
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.confidence_threshold = 0.7
    
    def detect(self, data: pd.DataFrame, time_window: timedelta = timedelta(hours=1)) -> pd.DataFrame:
        """Detect threat pattern in data"""
        raise NotImplementedError
    
    def calculate_confidence(self, evidence: Dict) -> float:
        """Calculate confidence score for threat detection"""
        raise NotImplementedError

class BruteForcePattern(ThreatPattern):
    """Detect brute force attacks"""
    
    def __init__(self):
        super().__init__("Brute Force", "Multiple failed login attempts from same source")
        self.failed_login_threshold = 5  # Minimum failed attempts
        self.time_window = timedelta(minutes=15)  # Time window for detection
    
    def detect(self, data: pd.DataFrame, time_window: timedelta = None) -> pd.DataFrame:
        """Detect brute force patterns"""
        if time_window is None:
            time_window = self.time_window
        
        threats = []
        
        # Filter for login-related events
        login_events = data[data['activity'].str.contains('login', case=False, na=False)]
        
        if login_events.empty:
            return pd.DataFrame(threats)
        
        # Group by source and time windows
        login_events['timestamp'] = pd.to_datetime(login_events['timestamp'])
        login_events = login_events.sort_values('timestamp')
        
        for source in login_events['source_entity'].unique():
            source_events = login_events[login_events['source_entity'] == source]
            
            # Find failed login attempts
            failed_logins = source_events[
                (source_events['activity'].str.contains('failed', case=False, na=False)) |
                (source_events.get('status_code', 0).isin([401, 403]))
            ]
            
            if len(failed_logins) < self.failed_login_threshold:
                continue
            
            # Check time clustering
            for i, event in failed_logins.iterrows():
                window_events = failed_logins[
                    (failed_logins['timestamp'] >= event['timestamp']) &
                    (failed_logins['timestamp'] <= event['timestamp'] + time_window)
                ]
                
                if len(window_events) >= self.failed_login_threshold:
                    confidence = self.calculate_confidence({
                        'failed_attempts': len(window_events),
                        'time_span': (window_events['timestamp'].max() - window_events['timestamp'].min()).total_seconds() / 60,
                        'unique_targets': window_events['target_entity'].nunique()
                    })
                    
                    if confidence >= self.confidence_threshold:
                        threats.append({
                            'threat_type': self.name,
                            'source_entity': source,
                            'target_entity': window_events['target_entity'].iloc[0],
                            'start_time': window_events['timestamp'].min(),
                            'end_time': window_events['timestamp'].max(),
                            'confidence': confidence,
                            'evidence': {
                                'failed_attempts': len(window_events),
                                'time_span_minutes': (window_events['timestamp'].max() - window_events['timestamp'].min()).total_seconds() / 60,
                                'unique_targets': window_events['target_entity'].nunique(),
                                'events': window_events.to_dict('records')
                            }
                        })
                    break  # Avoid overlapping detections
        
        return pd.DataFrame(threats)
    
    def calculate_confidence(self, evidence: Dict) -> float:
        """Calculate confidence for brute force detection"""
        failed_attempts = evidence.get('failed_attempts', 0)
        time_span = evidence.get('time_span_minutes', 0)
        unique_targets = evidence.get('unique_targets', 1)
        
        # Base confidence from number of failed attempts
        base_confidence = min(failed_attempts / 20.0, 1.0)  # Max at 20 attempts
        
        # Adjust for time clustering (shorter time = higher confidence)
        time_factor = max(0.5, 1.0 - (time_span / 60.0))  # Reduce confidence if spread over > 1 hour
        
        # Adjust for multiple targets (could be legitimate)
        target_factor = max(0.7, 1.0 - (unique_targets - 1) * 0.1)
        
        confidence = base_confidence * time_factor * target_factor
        return min(confidence, 1.0)

class LateralMovementPattern(ThreatPattern):
    """Detect lateral movement patterns"""
    
    def __init__(self):
        super().__init__("Lateral Movement", "Unauthorized access to multiple systems")
        self.system_threshold = 3  # Minimum number of systems
        self.time_window = timedelta(hours=2)
    
    def detect(self, data: pd.DataFrame, time_window: timedelta = None) -> pd.DataFrame:
        """Detect lateral movement patterns"""
        if time_window is None:
            time_window = self.time_window
        
        threats = []
        
        # Filter for successful login/access events
        access_events = data[data['activity'].str.contains('login|access', case=False, na=False)]
        
        if access_events.empty:
            return pd.DataFrame(threats)
        
        access_events['timestamp'] = pd.to_datetime(access_events['timestamp'])
        access_events = access_events.sort_values('timestamp')
        
        for source in access_events['source_entity'].unique():
            source_events = access_events[access_events['source_entity'] == source]
            
            # Look for access to multiple systems
            successful_access = source_events[
                ~source_events['activity'].str.contains('failed', case=False, na=False)
            ]
            
            unique_systems = successful_access['target_entity'].nunique()
            if unique_systems < self.system_threshold:
                continue
            
            # Check time clustering
            for i, event in successful_access.iterrows():
                window_events = successful_access[
                    (successful_access['timestamp'] >= event['timestamp']) &
                    (successful_access['timestamp'] <= event['timestamp'] + time_window)
                ]
                
                unique_systems_in_window = window_events['target_entity'].nunique()
                if unique_systems_in_window >= self.system_threshold:
                    confidence = self.calculate_confidence({
                        'systems_accessed': unique_systems_in_window,
                        'time_span': (window_events['timestamp'].max() - window_events['timestamp'].min()).total_seconds() / 3600,
                        'access_events': len(window_events)
                    })
                    
                    if confidence >= self.confidence_threshold:
                        threats.append({
                            'threat_type': self.name,
                            'source_entity': source,
                            'target_entity': f"{unique_systems_in_window} systems",
                            'start_time': window_events['timestamp'].min(),
                            'end_time': window_events['timestamp'].max(),
                            'confidence': confidence,
                            'evidence': {
                                'systems_accessed': unique_systems_in_window,
                                'time_span_hours': (window_events['timestamp'].max() - window_events['timestamp'].min()).total_seconds() / 3600,
                                'access_events': len(window_events),
                                'systems_list': window_events['target_entity'].unique().tolist(),
                                'events': window_events.to_dict('records')
                            }
                        })
                    break
        
        return pd.DataFrame(threats)
    
    def calculate_confidence(self, evidence: Dict) -> float:
        """Calculate confidence for lateral movement detection"""
        systems_accessed = evidence.get('systems_accessed', 0)
        time_span = evidence.get('time_span_hours', 0)
        access_events = evidence.get('access_events', 0)
        
        # Base confidence from number of systems
        base_confidence = min(systems_accessed / 10.0, 1.0)  # Max at 10 systems
        
        # Adjust for time clustering (faster movement = higher confidence)
        time_factor = max(0.6, 1.0 - (time_span / 6.0))  # Reduce confidence if spread over > 6 hours
        
        # Adjust for number of access events
        event_factor = min(access_events / 20.0, 1.0)
        
        confidence = base_confidence * time_factor * event_factor
        return min(confidence, 1.0)

class DataExfiltrationPattern(ThreatPattern):
    """Detect data exfiltration patterns"""
    
    def __init__(self):
        super().__init__("Data Exfiltration", "Unusual data transfer patterns")
        self.volume_threshold = 100 * 1024 * 1024  # 100MB
        self.connection_threshold = 10  # Number of connections
    
    def detect(self, data: pd.DataFrame, time_window: timedelta = timedelta(hours=1)) -> pd.DataFrame:
        """Detect data exfiltration patterns"""
        threats = []
        
        # Filter for data transfer events
        transfer_events = data[
            data['activity'].str.contains('upload|download|transfer', case=False, na=False) |
            data['log_type'].str.contains('network_traffic', case=False, na=False)
        ]
        
        if transfer_events.empty:
            return pd.DataFrame(threats)
        
        transfer_events['timestamp'] = pd.to_datetime(transfer_events['timestamp'])
        transfer_events = transfer_events.sort_values('timestamp')
        
        # Calculate data volumes
        if 'bytes_sent' in transfer_events.columns:
            transfer_events['data_volume'] = transfer_events['bytes_sent'].fillna(0) + transfer_events.get('bytes_received', pd.Series([0] * len(transfer_events))).fillna(0)
        else:
            # Simulate data volumes
            transfer_events['data_volume'] = np.random.exponential(10000, len(transfer_events))
        
        for source in transfer_events['source_entity'].unique():
            source_events = transfer_events[transfer_events['source_entity'] == source]
            
            # Look for high volume transfers
            for i, event in source_events.iterrows():
                window_events = source_events[
                    (source_events['timestamp'] >= event['timestamp']) &
                    (source_events['timestamp'] <= event['timestamp'] + time_window)
                ]
                
                total_volume = window_events['data_volume'].sum()
                num_connections = len(window_events)
                
                if total_volume > self.volume_threshold or num_connections > self.connection_threshold:
                    confidence = self.calculate_confidence({
                        'total_volume_mb': total_volume / (1024 * 1024),
                        'num_connections': num_connections,
                        'unique_targets': window_events['target_entity'].nunique(),
                        'time_span': (window_events['timestamp'].max() - window_events['timestamp'].min()).total_seconds() / 3600
                    })
                    
                    if confidence >= self.confidence_threshold:
                        threats.append({
                            'threat_type': self.name,
                            'source_entity': source,
                            'target_entity': f"{window_events['target_entity'].nunique()} destinations",
                            'start_time': window_events['timestamp'].min(),
                            'end_time': window_events['timestamp'].max(),
                            'confidence': confidence,
                            'evidence': {
                                'total_volume_mb': total_volume / (1024 * 1024),
                                'num_connections': num_connections,
                                'unique_targets': window_events['target_entity'].nunique(),
                                'time_span_hours': (window_events['timestamp'].max() - window_events['timestamp'].min()).total_seconds() / 3600,
                                'destinations': window_events['target_entity'].unique().tolist(),
                                'events': window_events.to_dict('records')
                            }
                        })
                    break
        
        return pd.DataFrame(threats)
    
    def calculate_confidence(self, evidence: Dict) -> float:
        """Calculate confidence for data exfiltration detection"""
        total_volume = evidence.get('total_volume_mb', 0)
        num_connections = evidence.get('num_connections', 0)
        unique_targets = evidence.get('unique_targets', 1)
        
        # Base confidence from volume
        volume_confidence = min(total_volume / 1000.0, 1.0)  # Max at 1GB
        
        # Base confidence from connections
        connection_confidence = min(num_connections / 50.0, 1.0)  # Max at 50 connections
        
        # Combine both factors
        base_confidence = max(volume_confidence, connection_confidence)
        
        # Adjust for multiple destinations (could be exfiltration)
        target_factor = min(unique_targets / 5.0, 1.0)
        
        confidence = base_confidence * (0.7 + 0.3 * target_factor)
        return min(confidence, 1.0)

class C2BeaconingPattern(ThreatPattern):
    """Detect Command and Control beaconing patterns"""
    
    def __init__(self):
        super().__init__("C2 Beaconing", "Periodic communication with C2 servers")
        self.beacon_interval_min = 30  # seconds
        self.beacon_interval_max = 300  # seconds
        self.min_beacons = 5  # Minimum beacons to detect pattern
    
    def detect(self, data: pd.DataFrame, time_window: timedelta = timedelta(hours=1)) -> pd.DataFrame:
        """Detect C2 beaconing patterns"""
        threats = []
        
        # Filter for network connections
        network_events = data[data['layer'] == 'network']
        
        if network_events.empty:
            return pd.DataFrame(threats)
        
        network_events['timestamp'] = pd.to_datetime(network_events['timestamp'])
        network_events = network_events.sort_values('timestamp')
        
        for source in network_events['source_entity'].unique():
            for target in network_events[network_events['source_entity'] == source]['target_entity'].unique():
                source_target_events = network_events[
                    (network_events['source_entity'] == source) &
                    (network_events['target_entity'] == target)
                ]
                
                if len(source_target_events) < self.min_beacons:
                    continue
                
                # Calculate time intervals between connections
                timestamps = source_target_events['timestamp'].sort_values()
                intervals = timestamps.diff().dt.total_seconds().dropna()
                
                if len(intervals) < self.min_beacons - 1:
                    continue
                
                # Check for regular intervals (beaconing)
                regular_intervals = intervals[
                    (intervals >= self.beacon_interval_min) &
                    (intervals <= self.beacon_interval_max)
                ]
                
                if len(regular_intervals) >= self.min_beacons - 1:
                    # Calculate interval consistency
                    interval_std = regular_intervals.std()
                    interval_mean = regular_intervals.mean()
                    consistency = 1 - (interval_std / interval_mean) if interval_mean > 0 else 0
                    
                    confidence = self.calculate_confidence({
                        'num_beacons': len(source_target_events),
                        'interval_consistency': consistency,
                        'avg_interval': interval_mean,
                        'time_span': (timestamps.max() - timestamps.min()).total_seconds() / 3600
                    })
                    
                    if confidence >= self.confidence_threshold:
                        threats.append({
                            'threat_type': self.name,
                            'source_entity': source,
                            'target_entity': target,
                            'start_time': timestamps.min(),
                            'end_time': timestamps.max(),
                            'confidence': confidence,
                            'evidence': {
                                'num_beacons': len(source_target_events),
                                'interval_consistency': consistency,
                                'avg_interval_seconds': interval_mean,
                                'time_span_hours': (timestamps.max() - timestamps.min()).total_seconds() / 3600,
                                'intervals': regular_intervals.tolist(),
                                'events': source_target_events.to_dict('records')
                            }
                        })
        
        return pd.DataFrame(threats)
    
    def calculate_confidence(self, evidence: Dict) -> float:
        """Calculate confidence for C2 beaconing detection"""
        num_beacons = evidence.get('num_beacons', 0)
        consistency = evidence.get('interval_consistency', 0)
        avg_interval = evidence.get('avg_interval', 0)
        
        # Base confidence from number of beacons
        beacon_confidence = min(num_beacons / 20.0, 1.0)  # Max at 20 beacons
        
        # Adjust for consistency (more regular = higher confidence)
        consistency_factor = consistency
        
        # Adjust for interval (within expected range = higher confidence)
        if self.beacon_interval_min <= avg_interval <= self.beacon_interval_max:
            interval_factor = 1.0
        else:
            interval_factor = max(0.5, 1.0 - abs(avg_interval - 150) / 150)  # Center around 150 seconds
        
        confidence = beacon_confidence * consistency_factor * interval_factor
        return min(confidence, 1.0)

class ThreatClassifier:
    """Main threat classification system"""
    
    def __init__(self):
        self.patterns = [
            BruteForcePattern(),
            LateralMovementPattern(),
            DataExfiltrationPattern(),
            C2BeaconingPattern()
        ]
        self.confidence_threshold = 0.7
    
    def classify_threats(self, data: pd.DataFrame) -> pd.DataFrame:
        """Classify all threats in the data"""
        all_threats = []
        
        for pattern in self.patterns:
            try:
                threats = pattern.detect(data)
                if not threats.empty:
                    all_threats.append(threats)
                    logging.info(f"Detected {len(threats)} {pattern.name} threats")
            except Exception as e:
                logging.error(f"Error in {pattern.name} detection: {e}")
        
        if all_threats:
            combined_threats = pd.concat(all_threats, ignore_index=True)
            
            # Add severity classification
            combined_threats['severity'] = combined_threats['confidence'].apply(self._classify_severity)
            
            # Sort by confidence
            combined_threats = combined_threats.sort_values('confidence', ascending=False)
            
            return combined_threats
        else:
            return pd.DataFrame()
    
    def _classify_severity(self, confidence: float) -> str:
        """Classify severity based on confidence score"""
        if confidence >= 0.9:
            return 'critical'
        elif confidence >= 0.8:
            return 'high'
        elif confidence >= 0.7:
            return 'medium'
        else:
            return 'low'
    
    def get_threat_summary(self, threats: pd.DataFrame) -> Dict:
        """Get summary of detected threats"""
        if threats.empty:
            return {
                'total_threats': 0,
                'threat_types': {},
                'severity_distribution': {},
                'high_confidence_threats': 0
            }
        
        threat_types = threats['threat_type'].value_counts().to_dict()
        severity_dist = threats['severity'].value_counts().to_dict()
        high_confidence = len(threats[threats['confidence'] >= 0.8])
        
        return {
            'total_threats': len(threats),
            'threat_types': threat_types,
            'severity_distribution': severity_dist,
            'high_confidence_threats': high_confidence,
            'avg_confidence': threats['confidence'].mean(),
            'max_confidence': threats['confidence'].max()
        }
    
    def explain_threat(self, threat: pd.Series) -> str:
        """Generate human-readable explanation for a threat"""
        threat_type = threat['threat_type']
        confidence = threat['confidence']
        evidence = threat['evidence']
        
        explanations = {
            'Brute Force': f"Brute force attack detected with {evidence.get('failed_attempts', 0)} failed login attempts over {evidence.get('time_span_minutes', 0):.1f} minutes",
            'Lateral Movement': f"Lateral movement detected with access to {evidence.get('systems_accessed', 0)} systems over {evidence.get('time_span_hours', 0):.1f} hours",
            'Data Exfiltration': f"Data exfiltration detected with {evidence.get('total_volume_mb', 0):.1f}MB transferred over {evidence.get('num_connections', 0)} connections",
            'C2 Beaconing': f"C2 beaconing detected with {evidence.get('num_beacons', 0)} regular communications every {evidence.get('avg_interval_seconds', 0):.1f} seconds"
        }
        
        base_explanation = explanations.get(threat_type, f"{threat_type} threat detected")
        return f"{base_explanation}. Confidence: {confidence:.1%}"

if __name__ == "__main__":
    # Example usage
    from data_ingestion import DataIngestionEngine
    
    # Get some data
    engine = DataIngestionEngine()
    logs = engine.get_unified_logs()
    
    if not logs.empty:
        # Initialize classifier
        classifier = ThreatClassifier()
        
        # Classify threats
        threats = classifier.classify_threats(logs)
        
        if not threats.empty:
            print(f"Detected {len(threats)} threats:")
            for _, threat in threats.iterrows():
                explanation = classifier.explain_threat(threat)
                print(f"- {explanation}")
            
            # Get summary
            summary = classifier.get_threat_summary(threats)
            print(f"\nThreat Summary: {summary}")
        else:
            print("No threats detected")
    else:
        print("No data available for threat classification")
