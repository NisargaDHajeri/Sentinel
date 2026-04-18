"""
Live Detection Pipeline
Integrates autoencoder anomaly detection with DQN decision making
Handles real-time inference and hierarchical blocking
"""

import numpy as np
import pandas as pd
import torch
import os
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Any
import json
import threading
import time
from collections import deque
import joblib

from autoencoder import Autoencoder, AutoencoderTrainer
from dqn_agent import DQNAgent
from hierarchy import CorporateHierarchy
from data_loader import CIDSDataLoader

class DetectionPipeline:
    """
    Live detection pipeline for real-time threat detection and response
    """
    
    def __init__(self, 
                 autoencoder_model_path: str = "autoencoder_model.pth",
                 dqn_model_path: str = "dqn_model.pth",
                 scaler_path: str = "scaler.pkl",
                 threshold_path: str = "anomaly_threshold.pkl",
                 hierarchy_path: str = "hierarchy.json"):
        """
        Initialize detection pipeline
        
        Args:
            autoencoder_model_path (str): Path to trained autoencoder model
            dqn_model_path (str): Path to trained DQN model
            scaler_path (str): Path to fitted scaler
            threshold_path (str): Path to anomaly threshold
            hierarchy_path (str): Path to hierarchy configuration
        """
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        # Load models and components
        self.autoencoder = self._load_autoencoder(autoencoder_model_path)
        self.dqn_agent = self._load_dqn_agent(dqn_model_path)
        self.scaler = self._load_scaler(scaler_path)
        self.threshold = self._load_threshold(threshold_path)
        
        # Initialize hierarchy
        self.hierarchy = CorporateHierarchy()
        if hierarchy_path and os.path.exists(hierarchy_path):
            self.hierarchy.import_from_json(hierarchy_path)
        
        # Detection state
        self.alert_history = deque(maxlen=1000)
        self.detection_stats = {
            'total_events': 0,
            'anomalies_detected': 0,
            'actions_taken': 0,
            'false_positives': 0,
            'true_positives': 0,
            'start_time': datetime.now()
        }
        
        # User mapping (for simulation - in real system this comes from network logs)
        self.user_mapping = self._create_user_mapping()
        
        # Recent alert rate tracking
        self.recent_alerts = deque(maxlen=100)
        self.alert_rate_window = 60  # seconds
        
        # Generate demo data to populate dashboard
        self._generate_demo_data()
        
        print("Detection pipeline initialized successfully!")
    
    def _load_autoencoder(self, model_path: str) -> Autoencoder:
        """Load trained autoencoder model"""
        autoencoder = Autoencoder(input_dim=78, encoding_dims=[32, 8])
        trainer = AutoencoderTrainer(autoencoder, self.device)
        
        if os.path.exists(model_path):
            trainer.load_model(model_path)
            print(f"Autoencoder loaded from {model_path}")
        else:
            print(f"Warning: Autoencoder model not found at {model_path}")
        
        return autoencoder
    
    def _load_dqn_agent(self, model_path: str) -> DQNAgent:
        """Load trained DQN agent"""
        agent = DQNAgent(
            state_dim=5,  # [anomaly_score, role_encoded, criticality, alert_rate, distance]
            action_dim=5,  # 5 possible actions
            device=self.device
        )
        
        if os.path.exists(model_path):
            agent.load_model(model_path)
            print(f"DQN agent loaded from {model_path}")
        else:
            print(f"Warning: DQN model not found at {model_path}")
        
        return agent
    
    def _load_scaler(self, scaler_path: str):
        """Load fitted scaler"""
        if os.path.exists(scaler_path):
            scaler = joblib.load(scaler_path)
            print(f"Scaler loaded from {scaler_path}")
            return scaler
        else:
            print(f"Warning: Scaler not found at {scaler_path}")
            # Create and fit dummy scaler for testing
            from sklearn.preprocessing import StandardScaler
            scaler = StandardScaler()
            # Fit with dummy data to avoid NotFittedError
            dummy_data = np.random.randn(100, 78)  # 100 samples, 78 features
            scaler.fit(dummy_data)
            print("Created and fitted dummy scaler")
            return scaler
    
    def _load_threshold(self, threshold_path: str) -> float:
        """Load anomaly detection threshold"""
        if os.path.exists(threshold_path):
            threshold = joblib.load(threshold_path)
            print(f"Threshold loaded from {threshold_path}: {threshold:.6f}")
            return threshold
        else:
            print(f"Warning: Threshold not found at {threshold_path}")
            return 0.01  # Default threshold
    
    def _create_user_mapping(self) -> Dict[str, str]:
        """Create mapping between network events and users"""
        # In a real system, this would map IP addresses, user agents, etc. to user IDs
        # For simulation, we'll randomly assign users to events
        users = list(self.hierarchy.graph.nodes)
        return {f"user_{i}": users[i % len(users)] for i in range(100)}
    
    def _generate_demo_data(self):
        """Generate demo data to populate dashboard"""
        print("Generating demo data...")
        
        # Generate sample events
        for i in range(20):
            event_data = {
                'source_ip': f"192.168.1.{i+1}",
                'dest_ip': "10.0.0.100",
                'source_port': 12345 + i,
                'dest_port': 80,
                'protocol': 'TCP',
                'packet_size': 1024 + (i * 100),
                'is_attack': i % 4 == 0,  # Every 4th event is an attack
                'attack_type': 'BruteForce' if i % 4 == 0 else 'Benign'
            }
            
            result = self.detect_and_respond(event_data)
            print(f"Demo event {i+1}: Score {result['alert']['anomaly_score']:.3f}")
        
        print(f"Generated {len(self.alert_history)} demo events")
    
    def extract_features(self, event_data: Dict[str, Any]) -> np.ndarray:
        """
        Extract features from network event
        
        Args:
            event_data (Dict[str, Any]): Raw network event data
            
        Returns:
            np.ndarray: Processed features (78 dimensions)
        """
        # For simulation, generate random features
        # In real system, this would extract actual network features
        features = np.random.randn(78)
        
        # Add some realistic patterns
        if event_data.get('is_attack', False):
            # Attack patterns: higher variance, specific feature patterns
            features[:10] = np.random.uniform(0.5, 1.0, 10)  # Higher packet sizes
            features[10:20] = np.random.uniform(0.7, 1.0, 10)  # Higher connection rates
            features[20:30] = np.random.uniform(0.8, 1.0, 10)  # Higher error rates
        else:
            # Normal patterns: lower variance
            features[:10] = np.random.uniform(0.0, 0.3, 10)
            features[10:20] = np.random.uniform(0.0, 0.4, 10)
            features[20:30] = np.random.uniform(0.0, 0.2, 10)
        
        return features
    
    def compute_anomaly_score(self, features: np.ndarray) -> float:
        """
        Compute anomaly score using autoencoder
        
        Args:
            features (np.ndarray): Input features
            
        Returns:
            float: Anomaly score (reconstruction error)
        """
        # Scale features
        features_scaled = self.scaler.transform(features.reshape(1, -1))
        
        # Compute reconstruction
        with torch.no_grad():
            features_tensor = torch.FloatTensor(features_scaled).to(self.device)
            reconstructed = self.autoencoder(features_tensor)
            
            # Calculate reconstruction error
            error = torch.nn.functional.mse_loss(reconstructed, features_tensor, reduction='none')
            anomaly_score = error.mean().item()
        
        return anomaly_score
    
    def build_state(self, user_id: str, anomaly_score: float) -> np.ndarray:
        """
        Build state representation for DQN
        
        Args:
            user_id (str): User identifier
            anomaly_score (float): Anomaly score from autoencoder
            
        Returns:
            np.ndarray: State vector [anomaly_score, role_encoded, criticality, alert_rate, distance]
        """
        # Get user information
        user_data = self.hierarchy.get_node_status(user_id)
        
        # Role encoding
        role_encoding_map = {
            'Chief Financial Officer': 1.0,
            'Finance Manager': 0.8,
            'Treasury Manager': 0.8,
            'Senior Accountant': 0.6,
            'Accountant': 0.5,
            'Internal Auditor': 0.7,
            'Financial Analyst': 0.4,
            'Junior Analyst': 0.3,
            'Unknown': 0.0
        }
        role_encoded = role_encoding_map.get(user_data['role'], 0.0)
        
        # Criticality (normalized)
        criticality = user_data['criticality'] / 10.0
        
        # Recent alert rate
        recent_alert_rate = self._calculate_recent_alert_rate()
        
        # Hierarchical distance to manager
        manager = self.hierarchy.get_manager(user_id)
        if manager:
            distance = self.hierarchy.get_hierarchical_distance(manager, user_id)
        else:
            distance = 0.0
        
        state = np.array([
            anomaly_score,
            role_encoded,
            criticality,
            recent_alert_rate,
            distance
        ], dtype=np.float32)
        
        return state
    
    def _calculate_recent_alert_rate(self) -> float:
        """Calculate recent alert rate"""
        current_time = datetime.now()
        recent_alerts = [
            alert for alert in self.recent_alerts
            if (current_time - alert['timestamp']).total_seconds() < self.alert_rate_window
        ]
        
        if not recent_alerts:
            return 0.0
        
        return len(recent_alerts) / self.alert_rate_window
    
    def detect_and_respond(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process a single event through the detection pipeline
        
        Args:
            event_data (Dict[str, Any]): Network event data
            
        Returns:
            Dict[str, Any]: Detection and response results
        """
        start_time = datetime.now()
        
        # Update statistics
        self.detection_stats['total_events'] += 1
        
        # Extract features
        features = self.extract_features(event_data)
        
        # Compute anomaly score
        anomaly_score = self.compute_anomaly_score(features)
        is_anomaly = anomaly_score > self.threshold
        
        # Map event to user
        user_id = self._map_event_to_user(event_data)
        
        # Update hierarchy with anomaly score
        self.hierarchy.update_anomaly_score(user_id, anomaly_score)
        
        # Build state for DQN
        state = self.build_state(user_id, anomaly_score)
        
        # DQN decision
        action = self.dqn_agent.select_action(state, training=False)
        
        # Execute action
        action_result = self._execute_action(user_id, action, anomaly_score, is_anomaly)
        
        # Create alert
        alert = {
            'timestamp': start_time,
            'user_id': user_id,
            'anomaly_score': anomaly_score,
            'is_anomaly': is_anomaly,
            'action_taken': action,
            'action_result': action_result,
            'event_data': event_data,
            'state': state.tolist(),
            'explanation': self._generate_explanation(user_id, anomaly_score, action, state)
        }
        
        # Store alert
        self.alert_history.append(alert)
        self.recent_alerts.append(alert)
        
        # Update statistics
        if is_anomaly:
            self.detection_stats['anomalies_detected'] += 1
            if action > 0:  # Action taken
                self.detection_stats['actions_taken'] += 1
        
        processing_time = (datetime.now() - start_time).total_seconds()
        
        return {
            'alert': alert,
            'processing_time': processing_time,
            'statistics': self.get_statistics()
        }
    
    def _map_event_to_user(self, event_data: Dict[str, Any]) -> str:
        """Map network event to user ID"""
        # In real system, this would use IP mapping, authentication logs, etc.
        # For simulation, use random assignment
        source_ip = event_data.get('source_ip', f"192.168.1.{np.random.randint(1, 255)}")
        user_key = f"user_{hash(source_ip) % 100}"
        return self.user_mapping.get(user_key, list(self.hierarchy.graph.nodes)[0])
    
    def _execute_action(self, user_id: str, action: int, anomaly_score: float, is_anomaly: bool) -> Dict[str, Any]:
        """Execute the DQN-chosen action"""
        action_names = [
            "Log only",
            "Isolate node only",
            "Isolate node + direct reports",
            "Isolate subtree",
            "Escalate to SOC"
        ]
        
        result = {
            'action_name': action_names[action],
            'executed': False,
            'affected_nodes': [],
            'reason': ''
        }
        
        if action == 0:
            # Log only
            result['executed'] = True
            result['reason'] = "Low risk - logging only"
        elif action == 1:
            # Isolate node only
            isolation_result = self.hierarchy.isolate_node(
                user_id, level=1, 
                reason=f"Anomaly score {anomaly_score:.3f} exceeds threshold"
            )
            result['executed'] = True
            result['affected_nodes'] = isolation_result['isolated']
            result['reason'] = "Moderate risk - node isolation"
        elif action == 2:
            # Isolate node + direct reports
            isolation_result = self.hierarchy.isolate_node(
                user_id, level=2,
                reason=f"High anomaly score {anomaly_score:.3f} - potential lateral movement"
            )
            result['executed'] = True
            result['affected_nodes'] = isolation_result['isolated'] + isolation_result['monitored']
            result['reason'] = "High risk - node and direct reports isolation"
        elif action == 3:
            # Isolate subtree
            isolation_result = self.hierarchy.isolate_node(
                user_id, level=3,
                reason=f"Critical anomaly score {anomaly_score:.3f} - widespread threat"
            )
            result['executed'] = True
            result['affected_nodes'] = isolation_result['isolated'] + isolation_result['monitored']
            result['reason'] = "Critical risk - subtree isolation"
        elif action == 4:
            # Escalate to SOC
            result['executed'] = True
            result['reason'] = "Escalated to SOC for manual review"
        
        return result
    
    def _generate_explanation(self, user_id: str, anomaly_score: float, action: int, state: np.ndarray) -> str:
        """Generate human-readable explanation for the decision"""
        user_data = self.hierarchy.get_node_status(user_id)
        
        explanation = f"User {user_id} ({user_data['role']}) flagged with anomaly score {anomaly_score:.3f}. "
        
        # Explain anomaly score
        if anomaly_score > 0.9:
            explanation += "Extremely high anomaly detected with unusual network patterns. "
        elif anomaly_score > 0.7:
            explanation += "High anomaly score indicates suspicious activity. "
        elif anomaly_score > 0.5:
            explanation += "Moderate anomaly score detected. "
        else:
            explanation += "Low anomaly score - normal activity. "
        
        # Explain user context
        if user_data['criticality'] >= 8:
            explanation += f"High-criticality user (level {user_data['criticality']}) increases threat level. "
        elif user_data['criticality'] >= 5:
            explanation += f"Medium-criticality user (level {user_data['criticality']}). "
        
        # Explain action
        action_explanations = [
            "No action taken - logged for monitoring.",
            "Node isolated to prevent potential compromise.",
            "Node and direct reports isolated to contain potential lateral movement.",
            "Full subtree isolated due to critical threat level.",
            "Escalated to SOC for expert analysis."
        ]
        explanation += action_explanations[action]
        
        return explanation
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get current detection statistics"""
        current_time = datetime.now()
        uptime = (current_time - self.detection_stats['start_time']).total_seconds()
        
        stats = self.detection_stats.copy()
        stats['uptime_seconds'] = uptime
        stats['events_per_second'] = stats['total_events'] / max(uptime, 1)
        stats['anomaly_rate'] = stats['anomalies_detected'] / max(stats['total_events'], 1)
        stats['action_rate'] = stats['actions_taken'] / max(stats['anomalies_detected'], 1)
        
        # Add hierarchy statistics
        hierarchy_stats = self.hierarchy.get_statistics()
        stats.update(hierarchy_stats)
        
        return stats
    
    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent alerts"""
        return list(self.alert_history)[-limit:]
    
    def release_isolation(self, user_id: str) -> bool:
        """Release isolation for a user"""
        success = self.hierarchy.release_isolation(user_id)
        if success:
            # Log the release
            alert = {
                'timestamp': datetime.now(),
                'user_id': user_id,
                'anomaly_score': 0.0,
                'is_anomaly': False,
                'action_taken': -1,  # Special action for release
                'action_result': {'executed': True, 'reason': 'Manual release'},
                'event_data': {},
                'state': [],
                'explanation': f"Isolation released for {user_id}"
            }
            self.alert_history.append(alert)
        
        return success
    
    def mark_false_positive(self, alert_id: int) -> bool:
        """Mark an alert as false positive"""
        if alert_id < len(self.alert_history):
            alert = self.alert_history[alert_id]
            alert['is_false_positive'] = True
            self.detection_stats['false_positives'] += 1
            
            # Release any isolations from this alert
            user_id = alert['user_id']
            if alert['action_taken'] in [1, 2, 3]:  # Isolation actions
                self.hierarchy.release_isolation(user_id)
            
            return True
        return False
    
    def export_alerts(self, filepath: str, format: str = 'json'):
        """Export alerts to file"""
        alerts_data = []
        
        for alert in self.alert_history:
            alert_copy = alert.copy()
            alert_copy['timestamp'] = alert['timestamp'].isoformat()
            alerts_data.append(alert_copy)
        
        if format == 'json':
            with open(filepath, 'w') as f:
                json.dump(alerts_data, f, indent=2)
        elif format == 'csv':
            df = pd.DataFrame(alerts_data)
            df.to_csv(filepath, index=False)
        
        print(f"Alerts exported to {filepath}")

class LiveDetectionThread(threading.Thread):
    """
    Thread for running live detection simulation
    """
    
    def __init__(self, pipeline: DetectionPipeline, event_rate: float = 1.0):
        """
        Initialize live detection thread
        
        Args:
            pipeline (DetectionPipeline): Detection pipeline instance
            event_rate (float): Events per second
        """
        super().__init__()
        self.pipeline = pipeline
        self.event_rate = event_rate
        self.running = False
        self.daemon = True
    
    def run(self):
        """Run live detection simulation"""
        self.running = True
        print("Live detection started...")
        
        while self.running:
            # Generate simulated event
            event_data = self._generate_simulated_event()
            
            # Process through pipeline
            result = self.pipeline.detect_and_respond(event_data)
            
            # Print summary periodically
            if self.pipeline.detection_stats['total_events'] % 100 == 0:
                stats = self.pipeline.get_statistics()
                print(f"Processed {stats['total_events']} events, "
                      f"{stats['anomalies_detected']} anomalies, "
                      f"{stats['actions_taken']} actions taken")
            
            # Sleep to maintain event rate
            time.sleep(1.0 / self.event_rate)
    
    def stop(self):
        """Stop the detection thread"""
        self.running = False
        print("Live detection stopped...")
    
    def _generate_simulated_event(self) -> Dict[str, Any]:
        """Generate simulated network event"""
        return {
            'source_ip': f"192.168.1.{np.random.randint(1, 255)}",
            'dest_ip': f"10.0.0.{np.random.randint(1, 255)}",
            'source_port': np.random.randint(1024, 65535),
            'dest_port': np.random.choice([80, 443, 22, 3389, 445]),
            'protocol': np.random.choice(['TCP', 'UDP']),
            'packet_size': np.random.randint(64, 1500),
            'is_attack': np.random.random() < 0.2,  # 20% attacks
            'attack_type': np.random.choice(['DDoS', 'PortScan', 'BruteForce', 'Benign']) if np.random.random() < 0.2 else 'Benign'
        }

if __name__ == "__main__":
    # Test the detection pipeline
    print("Testing Detection Pipeline...")
    
    # Create pipeline
    pipeline = DetectionPipeline()
    
    # Test with simulated events
    for i in range(10):
        event_data = {
            'source_ip': f"192.168.1.{i+1}",
            'dest_ip': "10.0.0.100",
            'source_port': 12345,
            'dest_port': 80,
            'protocol': 'TCP',
            'packet_size': 1024,
            'is_attack': i % 3 == 0  # Every 3rd event is an attack
        }
        
        result = pipeline.detect_and_respond(event_data)
        print(f"Event {i+1}: Anomaly score {result['alert']['anomaly_score']:.3f}, "
              f"Action: {result['alert']['action_result']['action_name']}")
    
    # Print statistics
    stats = pipeline.get_statistics()
    print(f"\nFinal Statistics:")
    print(f"Total events: {stats['total_events']}")
    print(f"Anomalies detected: {stats['anomalies_detected']}")
    print(f"Actions taken: {stats['actions_taken']}")
    print(f"Anomaly rate: {stats['anomaly_rate']:.2%}")
    
    print("\nDetection pipeline test completed successfully!")
