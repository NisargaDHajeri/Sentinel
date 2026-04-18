"""
Isolation Forest Anomaly Detection
Core AI model for detecting deviations from normal behavior
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.feature_extraction import FeatureHasher
import joblib
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
import json

class IsolationForestDetector:
    """Isolation Forest based anomaly detection system"""
    
    def __init__(self, contamination: float = 0.1, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state
        self.model = None
        self.scaler = StandardScaler()
        self.feature_columns = []
        self.label_encoders = {}
        self.is_trained = False
        self.threshold = -0.5  # Default threshold for Isolation Forest
        
    def preprocess_features(self, data: pd.DataFrame) -> pd.DataFrame:
        """Preprocess and engineer features for anomaly detection"""
        if data.empty:
            return data
        
        processed_data = data.copy()
        
        # Time-based features
        if 'timestamp' in processed_data.columns:
            processed_data['timestamp'] = pd.to_datetime(processed_data['timestamp'])
            processed_data['hour'] = processed_data['timestamp'].dt.hour
            processed_data['day_of_week'] = processed_data['timestamp'].dt.dayofweek
            processed_data['is_weekend'] = processed_data['day_of_week'].isin([5, 6]).astype(int)
            processed_data['is_night'] = processed_data['hour'].isin([22, 23, 0, 1, 2, 3, 4, 5]).astype(int)
        
        # Network-specific features
        if 'layer' in processed_data.columns:
            network_logs = processed_data[processed_data['layer'] == 'network'].copy()
            if not network_logs.empty:
                # Port-based features
                if 'source_port' in network_logs.columns:
                    network_logs['is_privileged_port'] = (network_logs['source_port'] < 1024).astype(int)
                    network_logs['is_ephemeral_port'] = (network_logs['source_port'] >= 32768).astype(int)
                
                # IP-based features
                if 'source_ip' in network_logs.columns:
                    network_logs['is_internal_ip'] = network_logs['source_ip'].str.startswith('192.168.').astype(int)
                
                # Protocol features
                if 'protocol' in network_logs.columns:
                    network_logs['is_tcp'] = (network_logs['protocol'] == 'TCP').astype(int)
                    network_logs['is_udp'] = (network_logs['protocol'] == 'UDP').astype(int)
                
                # Update processed data
                processed_data.update(network_logs)
        
        # Endpoint-specific features
        endpoint_logs = processed_data[processed_data['layer'] == 'endpoint'].copy()
        if not endpoint_logs.empty:
            # User-based features
            if 'user' in endpoint_logs.columns:
                endpoint_logs['is_admin_user'] = endpoint_logs['user'].str.lower().isin(['admin', 'administrator', 'root']).astype(int)
                endpoint_logs['is_service_account'] = endpoint_logs['user'].str.contains('service', case=False).astype(int)
            
            # Process-based features
            if 'process' in endpoint_logs.columns:
                suspicious_processes = ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe']
                endpoint_logs['is_suspicious_process'] = endpoint_logs['process'].str.lower().isin(suspicious_processes).astype(int)
                
                # Action-based features
                if 'action' in endpoint_logs.columns:
                    sensitive_actions = ['login', 'process_start', 'registry_change']
                    endpoint_logs['is_sensitive_action'] = endpoint_logs['action'].str.lower().isin(sensitive_actions).astype(int)
            
            # Update processed data
            processed_data.update(endpoint_logs)
        
        # Application-specific features
        app_logs = processed_data[processed_data['layer'] == 'application'].copy()
        if not app_logs.empty:
            # HTTP-based features
            if 'status_code' in app_logs.columns:
                app_logs['is_error_status'] = (app_logs['status_code'] >= 400).astype(int)
                app_logs['is_success_status'] = (app_logs['status_code'] < 400).astype(int)
                app_logs['is_server_error'] = (app_logs['status_code'] >= 500).astype(int)
            
            # Response time features
            if 'response_time' in app_logs.columns:
                app_logs['is_slow_response'] = (app_logs['response_time'] > 1000).astype(int)  # > 1 second
                app_logs['is_very_slow_response'] = (app_logs['response_time'] > 5000).astype(int)  # > 5 seconds
            
            # Update processed data
            processed_data.update(app_logs)
        
        # Encode categorical variables
        categorical_columns = processed_data.select_dtypes(include=['object', 'category']).columns
        for col in categorical_columns:
            if col not in ['timestamp', 'log_id']:
                if col not in self.label_encoders:
                    self.label_encoders[col] = LabelEncoder()
                    processed_data[col + '_encoded'] = self.label_encoders[col].fit_transform(processed_data[col].fillna('unknown'))
                else:
                    processed_data[col + '_encoded'] = self.label_encoders[col].transform(processed_data[col].fillna('unknown'))
        
        return processed_data
    
    def select_features(self, data: pd.DataFrame) -> List[str]:
        """Select relevant features for anomaly detection"""
        # Get all numeric columns
        numeric_columns = data.select_dtypes(include=[np.number]).columns.tolist()
        
        # Remove irrelevant columns
        exclude_columns = ['log_id', 'timestamp']
        feature_columns = [col for col in numeric_columns if col not in exclude_columns]
        
        # Add engineered categorical features
        for col in data.select_dtypes(include=['object', 'category']).columns:
            if col + '_encoded' in data.columns:
                feature_columns.append(col + '_encoded')
        
        self.feature_columns = feature_columns
        return feature_columns
    
    def train(self, training_data: pd.DataFrame) -> Dict[str, any]:
        """Train the Isolation Forest model"""
        if training_data.empty:
            raise ValueError("Training data is empty")
        
        # Preprocess features
        processed_data = self.preprocess_features(training_data)
        
        # Select features
        feature_columns = self.select_features(processed_data)
        
        if not feature_columns:
            raise ValueError("No valid features found for training")
        
        # Prepare training data
        X = processed_data[feature_columns].fillna(0)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Isolation Forest
        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100,
            max_samples='auto',
            max_features=1.0
        )
        
        self.model.fit(X_scaled)
        self.is_trained = True
        
        # Calculate threshold based on training scores
        scores = self.model.decision_function(X_scaled)
        self.threshold = np.percentile(scores, self.contamination * 100)
        
        training_results = {
            'samples_trained': len(X_scaled),
            'features_used': feature_columns,
            'contamination': self.contamination,
            'threshold': self.threshold,
            'training_score_mean': np.mean(scores),
            'training_score_std': np.std(scores)
        }
        
        logging.info(f"Isolation Forest trained on {len(X_scaled)} samples with {len(feature_columns)} features")
        return training_results
    
    def detect_anomalies(self, data: pd.DataFrame) -> pd.DataFrame:
        """Detect anomalies in new data"""
        if not self.is_trained:
            raise ValueError("Model must be trained before detection")
        
        if data.empty:
            return data
        
        # Preprocess features
        processed_data = self.preprocess_features(data.copy())
        
        # Prepare data
        X = processed_data[self.feature_columns].fillna(0)
        X_scaled = self.scaler.transform(X)
        
        # Predict anomalies
        predictions = self.model.predict(X_scaled)  # -1 for anomalies, 1 for normal
        scores = self.model.decision_function(X_scaled)
        
        # Add results to data
        processed_data['is_anomaly'] = predictions == -1
        processed_data['anomaly_score'] = scores
        processed_data['anomaly_confidence'] = np.abs(scores)
        
        # Normalize anomaly scores to 0-1 scale (higher = more anomalous)
        min_score = scores.min()
        max_score = scores.max()
        if max_score != min_score:
            processed_data['normalized_anomaly_score'] = (scores - min_score) / (max_score - min_score)
        else:
            processed_data['normalized_anomaly_score'] = 0.5
        
        return processed_data
    
    def explain_anomaly(self, data_row: pd.Series) -> Dict[str, any]:
        """Explain why a specific data point is anomalous"""
        if not self.is_trained:
            return {"error": "Model not trained"}
        
        # Preprocess the single row
        processed_row = self.preprocess_features(pd.DataFrame([data_row]))
        
        # Get feature values
        feature_values = processed_row[self.feature_columns].fillna(0).iloc[0]
        
        # Calculate feature importance based on deviation from normal
        # For Isolation Forest, we can use the path length concept
        X = processed_row[self.feature_columns].fillna(0)
        X_scaled = self.scaler.transform(X)
        
        # Get anomaly score
        anomaly_score = self.model.decision_function(X_scaled)[0]
        
        # Find features that contribute most to anomaly (high absolute values)
        feature_contributions = {}
        for feature in self.feature_columns:
            value = feature_values[feature]
            # Simple heuristic: features with extreme values contribute more
            if feature in X_scaled.columns:
                scaled_value = X_scaled[0][list(self.feature_columns).index(feature)]
                contribution = abs(scaled_value)
                feature_contributions[feature] = {
                    'value': value,
                    'scaled_value': scaled_value,
                    'contribution': contribution
                }
        
        # Sort by contribution
        sorted_contributions = sorted(feature_contributions.items(), key=lambda x: x[1]['contribution'], reverse=True)
        
        explanation = {
            'anomaly_score': float(anomaly_score),
            'is_anomaly': anomaly_score < self.threshold,
            'top_contributing_features': sorted_contributions[:5],
            'threshold': float(self.threshold),
            'explanation': self._generate_explanation(sorted_contributions[:3], anomaly_score)
        }
        
        return explanation
    
    def _generate_explanation(self, top_features: List[Tuple], anomaly_score: float) -> str:
        """Generate human-readable explanation"""
        if anomaly_score >= self.threshold:
            return "Normal behavior detected"
        
        explanations = []
        for feature_name, feature_data in top_features[:3]:
            value = feature_data['value']
            contribution = feature_data['contribution']
            
            if 'hour' in feature_name.lower():
                if value < 6 or value > 22:
                    explanations.append(f"Unusual activity time ({value}:00)")
            elif 'is_admin' in feature_name.lower() and value == 1:
                explanations.append("Administrator account activity")
            elif 'is_suspicious_process' in feature_name.lower() and value == 1:
                explanations.append("Suspicious process execution")
            elif 'is_error_status' in feature_name.lower() and value == 1:
                explanations.append("High error rate")
            elif 'is_slow_response' in feature_name.lower() and value == 1:
                explanations.append("Unusually slow response times")
            elif contribution > 2:
                explanations.append(f"Unusual {feature_name} value")
        
        if explanations:
            return f"Anomaly detected: {', '.join(explanations)}"
        else:
            return f"Anomaly detected with score {anomaly_score:.3f}"
    
    def save_model(self, model_path: str):
        """Save the trained model and preprocessing objects"""
        if not self.is_trained:
            raise ValueError("No trained model to save")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_columns': self.feature_columns,
            'label_encoders': self.label_encoders,
            'threshold': self.threshold,
            'contamination': self.contamination
        }
        
        joblib.dump(model_data, model_path)
        logging.info(f"Model saved to {model_path}")
    
    def load_model(self, model_path: str):
        """Load a trained model"""
        try:
            model_data = joblib.load(model_path)
            
            self.model = model_data['model']
            self.scaler = model_data['scaler']
            self.feature_columns = model_data['feature_columns']
            self.label_encoders = model_data['label_encoders']
            self.threshold = model_data['threshold']
            self.contamination = model_data['contamination']
            self.is_trained = True
            
            logging.info(f"Model loaded from {model_path}")
            return True
        except Exception as e:
            logging.error(f"Error loading model: {e}")
            return False

if __name__ == "__main__":
    # Example usage
    from data_ingestion import DataIngestionEngine
    
    # Get some data
    engine = DataIngestionEngine()
    logs = engine.get_unified_logs()
    
    if not logs.empty:
        # Initialize and train detector
        detector = IsolationForestDetector(contamination=0.1)
        
        # Train on first 80% of data
        train_size = int(len(logs) * 0.8)
        train_data = logs[:train_size]
        test_data = logs[train_size:]
        
        training_results = detector.train(train_data)
        print(f"Training completed: {training_results}")
        
        # Detect anomalies
        anomaly_results = detector.detect_anomalies(test_data)
        anomalies = anomaly_results[anomaly_results['is_anomaly']]
        
        print(f"Detected {len(anomalies)} anomalies out of {len(test_data)} samples")
        
        # Explain first anomaly
        if not anomalies.empty:
            explanation = detector.explain_anomaly(anomalies.iloc[0])
            print(f"Anomaly explanation: {explanation['explanation']}")
        
        # Save model
        detector.save_model('isolation_forest_model.pkl')
    else:
        print("No data available for training")
