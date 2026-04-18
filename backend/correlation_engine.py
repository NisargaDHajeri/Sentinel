"""
Correlation Engine for Multi-Stage Attack Detection
Combines signals across layers to detect complex attack patterns
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Set
from collections import defaultdict, Counter
import logging
import json

class AttackCorrelation:
    """Base class for attack correlation patterns"""
    
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.time_window = timedelta(hours=2)
        self.min_correlations = 2
    
    def correlate(self, alerts: pd.DataFrame, logs: pd.DataFrame) -> List[Dict]:
        """Correlate alerts and logs to detect attack patterns"""
        raise NotImplementedError
    
    def calculate_confidence(self, correlations: List[Dict]) -> float:
        """Calculate confidence for correlated attack"""
        raise NotImplementedError

class MultiStageAttackCorrelation(AttackCorrelation):
    """Detect multi-stage attacks by correlating different threat types"""
    
    def __init__(self):
        super().__init__(
            "Multi-Stage Attack",
            "Multiple attack stages indicating coordinated attack"
        )
        self.attack_stages = {
            'reconnaissance': ['Port Scan', 'Network Discovery'],
            'initial_access': ['Brute Force', 'Credential Stuffing'],
            'lateral_movement': ['Lateral Movement', 'Pass the Hash'],
            'persistence': ['Scheduled Task', 'Registry Modification'],
            'privilege_escalation': ['Privilege Escalation', 'Token Manipulation'],
            'defense_evasion': ['Obfuscated Files', 'Rootkit'],
            'credential_access': ['Credential Dumping', 'Password Cracking'],
            'discovery': ['System Information Discovery', 'Process Discovery'],
            'lateral_movement_2': ['Remote Services', 'Remote File Copy'],
            'collection': ['Data from Network', 'Data from Local System'],
            'exfiltration': ['Data Exfiltration', 'Exfiltration Over C2'],
            'command_control': ['C2 Beaconing', 'C2 Traffic'],
            'impact': ['Data Destruction', 'Service Stop']
        }
    
    def correlate(self, alerts: pd.DataFrame, logs: pd.DataFrame) -> List[Dict]:
        """Correlate alerts to detect multi-stage attacks"""
        multi_stage_attacks = []
        
        if alerts.empty:
            return multi_stage_attacks
        
        # Group alerts by source entity
        alerts['timestamp'] = pd.to_datetime(alerts['timestamp'])
        alerts = alerts.sort_values('timestamp')
        
        for source in alerts['source_entity'].unique():
            source_alerts = alerts[alerts['source_entity'] == source]
            
            # Look for multiple threat types from same source
            threat_types = source_alerts['threat_type'].unique()
            
            if len(threat_types) < 2:
                continue
            
            # Check for attack progression
            attack_sequence = self._identify_attack_sequence(source_alerts)
            
            if len(attack_sequence) >= self.min_correlations:
                confidence = self.calculate_confidence(attack_sequence)
                
                if confidence >= 0.7:
                    multi_stage_attacks.append({
                        'attack_type': self.name,
                        'source_entity': source,
                        'start_time': attack_sequence[0]['timestamp'],
                        'end_time': attack_sequence[-1]['timestamp'],
                        'confidence': confidence,
                        'attack_stages': len(attack_sequence),
                        'threat_types_involved': list(threat_types),
                        'attack_sequence': attack_sequence,
                        'evidence': {
                            'stage_count': len(attack_sequence),
                            'unique_threat_types': len(threat_types),
                            'time_span_hours': (attack_sequence[-1]['timestamp'] - attack_sequence[0]['timestamp']).total_seconds() / 3600,
                            'alerts': source_alerts.to_dict('records')
                        }
                    })
        
        return multi_stage_attacks
    
    def _identify_attack_sequence(self, alerts: pd.DataFrame) -> List[Dict]:
        """Identify the sequence of attack stages"""
        sequence = []
        
        for _, alert in alerts.iterrows():
            threat_type = alert['threat_type']
            stage = self._get_attack_stage(threat_type)
            
            if stage:
                sequence.append({
                    'timestamp': alert['timestamp'],
                    'threat_type': threat_type,
                    'stage': stage,
                    'confidence': alert['confidence'],
                    'target': alert['target_entity']
                })
        
        return sequence
    
    def _get_attack_stage(self, threat_type: str) -> Optional[str]:
        """Map threat type to attack stage"""
        for stage, threats in self.attack_stages.items():
            if threat_type in threats:
                return stage
        return None
    
    def calculate_confidence(self, correlations: List[Dict]) -> float:
        """Calculate confidence for multi-stage attack"""
        if not correlations:
            return 0.0
        
        # Base confidence from number of stages
        stage_confidence = min(len(correlations) / 5.0, 1.0)  # Max at 5 stages
        
        # Check for logical progression
        progression_score = self._calculate_progression_score(correlations)
        
        # Time factor (shorter time = higher confidence)
        if len(correlations) > 1:
            time_span = (correlations[-1]['timestamp'] - correlations[0]['timestamp']).total_seconds() / 3600
            time_factor = max(0.6, 1.0 - (time_span / 24.0))  # Reduce confidence if spread over > 24 hours
        else:
            time_factor = 1.0
        
        # Average confidence of individual alerts
        avg_confidence = np.mean([c['confidence'] for c in correlations])
        
        confidence = stage_confidence * progression_score * time_factor * avg_confidence
        return min(confidence, 1.0)
    
    def _calculate_progression_score(self, correlations: List[Dict]) -> float:
        """Calculate how well the attack follows logical progression"""
        stage_order = ['reconnaissance', 'initial_access', 'lateral_movement', 'privilege_escalation', 'collection', 'exfiltration']
        
        progression_score = 0.0
        for i in range(len(correlations) - 1):
            current_stage = correlations[i]['stage']
            next_stage = correlations[i + 1]['stage']
            
            if current_stage in stage_order and next_stage in stage_order:
                current_idx = stage_order.index(current_stage)
                next_idx = stage_order.index(next_stage)
                
                if next_idx > current_idx:
                    progression_score += 1.0
                elif next_idx == current_idx:
                    progression_score += 0.5
                else:
                    progression_score -= 0.5
        
        # Normalize score
        if len(correlations) > 1:
            progression_score = max(0.0, progression_score / (len(correlations) - 1))
        else:
            progression_score = 1.0
        
        return progression_score

class CrossLayerCorrelation(AttackCorrelation):
    """Detect attacks that span multiple layers (network, endpoint, application)"""
    
    def __init__(self):
        super().__init__(
            "Cross-Layer Attack",
            "Attack patterns spanning multiple system layers"
        )
    
    def correlate(self, alerts: pd.DataFrame, logs: pd.DataFrame) -> List[Dict]:
        """Correlate attacks across different layers"""
        cross_layer_attacks = []
        
        if alerts.empty or logs.empty:
            return cross_layer_attacks
        
        # Group by time windows
        alerts['timestamp'] = pd.to_datetime(alerts['timestamp'])
        logs['timestamp'] = pd.to_datetime(logs['timestamp'])
        
        # Find overlapping events across layers
        for _, alert in alerts.iterrows():
            alert_time = alert['timestamp']
            alert_source = alert['source_entity']
            
            # Find logs from same source within time window
            window_logs = logs[
                (logs['source_entity'] == alert_source) &
                (logs['timestamp'] >= alert_time - self.time_window) &
                (logs['timestamp'] <= alert_time + self.time_window)
            ]
            
            if window_logs.empty:
                continue
            
            # Check for multiple layers
            layers_involved = set(window_logs['layer'].unique())
            if len(layers_involved) >= 2:
                confidence = self.calculate_confidence([
                    {'layer': layer, 'events': len(window_logs[window_logs['layer'] == layer])}
                    for layer in layers_involved
                ])
                
                if confidence >= 0.6:
                    cross_layer_attacks.append({
                        'attack_type': self.name,
                        'source_entity': alert_source,
                        'start_time': window_logs['timestamp'].min(),
                        'end_time': window_logs['timestamp'].max(),
                        'confidence': confidence,
                        'layers_involved': list(layers_involved),
                        'primary_threat': alert['threat_type'],
                        'evidence': {
                            'layer_count': len(layers_involved),
                            'total_events': len(window_logs),
                            'layers': {layer: len(window_logs[window_logs['layer'] == layer]) for layer in layers_involved},
                            'alert': alert.to_dict(),
                            'logs': window_logs.to_dict('records')
                        }
                    })
        
        return cross_layer_attacks
    
    def calculate_confidence(self, correlations: List[Dict]) -> float:
        """Calculate confidence for cross-layer attack"""
        if not correlations:
            return 0.0
        
        # Base confidence from number of layers
        layer_confidence = min(len(correlations) / 3.0, 1.0)  # Max at 3 layers
        
        # Event volume factor
        total_events = sum(c['events'] for c in correlations)
        event_factor = min(total_events / 50.0, 1.0)  # Max at 50 events
        
        confidence = layer_confidence * 0.7 + event_factor * 0.3
        return min(confidence, 1.0)

class TemporalCorrelation(AttackCorrelation):
    """Detect attacks based on temporal patterns"""
    
    def __init__(self):
        super().__init__(
            "Temporal Attack Pattern",
            "Attack with specific temporal characteristics"
        )
    
    def correlate(self, alerts: pd.DataFrame, logs: pd.DataFrame) -> List[Dict]:
        """Detect temporal attack patterns"""
        temporal_attacks = []
        
        if alerts.empty:
            return temporal_attacks
        
        alerts['timestamp'] = pd.to_datetime(alerts['timestamp'])
        alerts = alerts.sort_values('timestamp')
        
        # Look for clustering of alerts
        for source in alerts['source_entity'].unique():
            source_alerts = alerts[alerts['source_entity'] == source]
            
            if len(source_alerts) < 3:
                continue
            
            # Find time clusters
            clusters = self._find_time_clusters(source_alerts)
            
            for cluster in clusters:
                if len(cluster) >= 3:  # Minimum 3 alerts for pattern
                    confidence = self.calculate_confidence(cluster)
                    
                    if confidence >= 0.6:
                        temporal_attacks.append({
                            'attack_type': self.name,
                            'source_entity': source,
                            'start_time': cluster[0]['timestamp'],
                            'end_time': cluster[-1]['timestamp'],
                            'confidence': confidence,
                            'alert_count': len(cluster),
                            'pattern_type': self._identify_pattern_type(cluster),
                            'evidence': {
                                'alert_count': len(cluster),
                                'time_span_minutes': (cluster[-1]['timestamp'] - cluster[0]['timestamp']).total_seconds() / 60,
                                'threat_types': [a['threat_type'] for a in cluster],
                                'alerts': cluster
                            }
                        })
        
        return temporal_attacks
    
    def _find_time_clusters(self, alerts: pd.DataFrame) -> List[List[Dict]]:
        """Find clusters of alerts in time"""
        clusters = []
        current_cluster = []
        
        for _, alert in alerts.iterrows():
            if not current_cluster:
                current_cluster.append(alert.to_dict())
            else:
                # Check if within reasonable time window (30 minutes)
                time_diff = alert['timestamp'] - current_cluster[-1]['timestamp']
                if time_diff.total_seconds() <= 1800:  # 30 minutes
                    current_cluster.append(alert.to_dict())
                else:
                    if len(current_cluster) >= 3:
                        clusters.append(current_cluster)
                    current_cluster = [alert.to_dict()]
        
        if len(current_cluster) >= 3:
            clusters.append(current_cluster)
        
        return clusters
    
    def _identify_pattern_type(self, cluster: List[Dict]) -> str:
        """Identify the type of temporal pattern"""
        if len(cluster) < 2:
            return "single_event"
        
        # Calculate time intervals
        intervals = []
        for i in range(len(cluster) - 1):
            interval = (cluster[i + 1]['timestamp'] - cluster[i]['timestamp']).total_seconds()
            intervals.append(interval)
        
        if not intervals:
            return "unknown"
        
        avg_interval = np.mean(intervals)
        std_interval = np.std(intervals)
        
        # Pattern classification
        if std_interval / avg_interval < 0.2:  # Very regular intervals
            return "periodic"
        elif avg_interval < 60:  # Very fast
            return "burst"
        elif avg_interval > 3600:  # Very slow
            return "slow_burn"
        else:
            return "irregular"
    
    def calculate_confidence(self, correlations: List[Dict]) -> float:
        """Calculate confidence for temporal pattern"""
        if not correlations:
            return 0.0
        
        # Base confidence from number of alerts
        alert_confidence = min(len(correlations) / 10.0, 1.0)  # Max at 10 alerts
        
        # Time factor (shorter time = higher confidence)
        if len(correlations) > 1:
            time_span = (correlations[-1]['timestamp'] - correlations[0]['timestamp']).total_seconds() / 3600
            time_factor = max(0.5, 1.0 - (time_span / 12.0))  # Reduce confidence if spread over > 12 hours
        else:
            time_factor = 1.0
        
        confidence = alert_confidence * time_factor
        return min(confidence, 1.0)

class CorrelationEngine:
    """Main correlation engine for multi-stage attack detection"""
    
    def __init__(self):
        self.correlators = [
            MultiStageAttackCorrelation(),
            CrossLayerCorrelation(),
            TemporalCorrelation()
        ]
        self.confidence_threshold = 0.7
    
    def correlate_attacks(self, alerts: pd.DataFrame, logs: pd.DataFrame) -> pd.DataFrame:
        """Correlate all attacks using different correlation methods"""
        all_correlations = []
        
        for correlator in self.correlators:
            try:
                correlations = correlator.correlate(alerts, logs)
                if correlations:
                    all_correlations.extend(correlations)
                    logging.info(f"Found {len(correlations)} {correlator.name} correlations")
            except Exception as e:
                logging.error(f"Error in {correlator.name} correlation: {e}")
        
        if all_correlations:
            # Convert to DataFrame
            correlated_attacks = pd.DataFrame(all_correlations)
            
            # Add severity classification
            correlated_attacks['severity'] = correlated_attacks['confidence'].apply(self._classify_severity)
            
            # Sort by confidence
            correlated_attacks = correlated_attacks.sort_values('confidence', ascending=False)
            
            return correlated_attacks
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
    
    def get_correlation_summary(self, correlations: pd.DataFrame) -> Dict:
        """Get summary of correlated attacks"""
        if correlations.empty:
            return {
                'total_correlations': 0,
                'correlation_types': {},
                'severity_distribution': {},
                'high_confidence_correlations': 0
            }
        
        correlation_types = correlations['attack_type'].value_counts().to_dict()
        severity_dist = correlations['severity'].value_counts().to_dict()
        high_confidence = len(correlations[correlations['confidence'] >= 0.8])
        
        return {
            'total_correlations': len(correlations),
            'correlation_types': correlation_types,
            'severity_distribution': severity_dist,
            'high_confidence_correlations': high_confidence,
            'avg_confidence': correlations['confidence'].mean(),
            'max_confidence': correlations['confidence'].max()
        }
    
    def explain_correlation(self, correlation: pd.Series) -> str:
        """Generate human-readable explanation for correlation"""
        attack_type = correlation['attack_type']
        confidence = correlation['confidence']
        evidence = correlation['evidence']
        
        explanations = {
            'Multi-Stage Attack': f"Multi-stage attack detected with {evidence.get('stage_count', 0)} attack stages involving {evidence.get('unique_threat_types', 0)} different threat types",
            'Cross-Layer Attack': f"Cross-layer attack detected spanning {evidence.get('layer_count', 0)} different system layers with {evidence.get('total_events', 0)} total events",
            'Temporal Attack Pattern': f"Temporal attack pattern detected with {evidence.get('alert_count', 0)} alerts occurring in a {evidence.get('pattern_type', 'unknown')} pattern"
        }
        
        base_explanation = explanations.get(attack_type, f"{attack_type} correlation detected")
        return f"{base_explanation}. Confidence: {confidence:.1%}"

if __name__ == "__main__":
    # Example usage
    from data_ingestion import DataIngestionEngine
    from threat_classifier import ThreatClassifier
    
    # Get some data
    engine = DataIngestionEngine()
    logs = engine.get_unified_logs()
    
    if not logs.empty:
        # Generate some alerts for testing
        classifier = ThreatClassifier()
        alerts = classifier.classify_threats(logs)
        
        if not alerts.empty:
            # Initialize correlation engine
            correlation_engine = CorrelationEngine()
            
            # Correlate attacks
            correlations = correlation_engine.correlate_attacks(alerts, logs)
            
            if not correlations.empty:
                print(f"Found {len(correlations)} correlated attacks:")
                for _, correlation in correlations.iterrows():
                    explanation = correlation_engine.explain_correlation(correlation)
                    print(f"- {explanation}")
                
                # Get summary
                summary = correlation_engine.get_correlation_summary(correlations)
                print(f"\nCorrelation Summary: {summary}")
            else:
                print("No attack correlations detected")
        else:
            print("No threats detected for correlation")
    else:
        print("No data available for correlation")
