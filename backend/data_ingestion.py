"""
Data Ingestion & Normalization Layer
Collects logs from Network, Endpoint, and Application layers
"""

import pandas as pd
import numpy as np
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
import logging
from abc import ABC, abstractmethod

class LogSource(ABC):
    """Abstract base class for log sources"""
    
    @abstractmethod
    def ingest(self) -> pd.DataFrame:
        """Ingest logs from the source"""
        pass
    
    @abstractmethod
    def normalize(self, raw_data: pd.DataFrame) -> pd.DataFrame:
        """Normalize logs to unified schema"""
        pass

class NetworkLogSource(LogSource):
    """Network layer log ingestion"""
    
    def __init__(self, data_path: str):
        self.data_path = data_path
        self.columns = [
            'timestamp', 'source_ip', 'dest_ip', 'source_port', 'dest_port',
            'protocol', 'packet_size', 'flags', 'duration', 'bytes_sent', 'bytes_received'
        ]
    
    def ingest(self) -> pd.DataFrame:
        """Ingest network logs from CICIDS2017 dataset"""
        try:
            if self.data_path.endswith('.csv'):
                df = pd.read_csv(self.data_path, low_memory=False)
            elif self.data_path.endswith('.parquet'):
                df = pd.read_parquet(self.data_path)
            else:
                raise ValueError("Unsupported file format")
            
            # Select relevant columns and rename
            available_columns = [col for col in self.columns if col in df.columns]
            df = df[available_columns]
            
            return df
        except Exception as e:
            logging.error(f"Error ingesting network logs: {e}")
            return pd.DataFrame()
    
    def normalize(self, raw_data: pd.DataFrame) -> pd.DataFrame:
        """Normalize network logs to unified schema"""
        if raw_data.empty:
            return raw_data
        
        # Standardize timestamp
        if 'timestamp' in raw_data.columns:
            raw_data['timestamp'] = pd.to_datetime(raw_data['timestamp'], errors='coerce')
        
        # Add layer type
        raw_data['layer'] = 'network'
        raw_data['log_type'] = 'network_traffic'
        
        # Standardize protocol
        if 'protocol' in raw_data.columns:
            raw_data['protocol'] = raw_data['protocol'].str.upper()
        
        return raw_data

class EndpointLogSource(LogSource):
    """Endpoint layer log ingestion (synthetic)"""
    
    def __init__(self):
        self.users = ['admin', 'user1', 'user2', 'guest', 'service_account']
        self.processes = ['chrome.exe', 'explorer.exe', 'cmd.exe', 'powershell.exe', 'svchost.exe']
        self.actions = ['login', 'logout', 'file_access', 'process_start', 'process_stop', 'registry_change']
    
    def ingest(self) -> pd.DataFrame:
        """Generate synthetic endpoint logs"""
        logs = []
        base_time = datetime.now() - timedelta(hours=24)
        
        for i in range(1000):
            timestamp = base_time + timedelta(minutes=i * 1.5)
            user = np.random.choice(self.users)
            process = np.random.choice(self.processes)
            action = np.random.choice(self.actions)
            
            # Add some suspicious activities
            is_suspicious = np.random.random() > 0.9
            if is_suspicious:
                if action == 'login' and user == 'admin':
                    # Suspicious admin login at odd hours
                    timestamp = timestamp.replace(hour=np.random.randint(22, 24) % 24)
                elif 'powershell' in process or 'cmd' in process:
                    # Suspicious command line activity
                    action = 'process_start'
            
            logs.append({
                'timestamp': timestamp,
                'user': user,
                'process': process,
                'action': action,
                'workstation': f'WS-{np.random.randint(1, 50):02d}',
                'event_id': np.random.randint(4624, 4689),
                'is_suspicious': is_suspicious
            })
        
        return pd.DataFrame(logs)
    
    def normalize(self, raw_data: pd.DataFrame) -> pd.DataFrame:
        """Normalize endpoint logs to unified schema"""
        if raw_data.empty:
            return raw_data
        
        # Add layer type
        raw_data['layer'] = 'endpoint'
        raw_data['log_type'] = 'endpoint_activity'
        
        # Create unified fields
        raw_data['source_entity'] = raw_data['user']
        raw_data['target_entity'] = raw_data['process']
        raw_data['activity'] = raw_data['action']
        
        return raw_data

class ApplicationLogSource(LogSource):
    """Application layer log ingestion (synthetic)"""
    
    def __init__(self):
        self.applications = ['web_server', 'database', 'auth_service', 'api_gateway', 'file_server']
        self.events = ['http_request', 'sql_query', 'auth_attempt', 'file_upload', 'api_call']
        self.status_codes = [200, 201, 400, 401, 403, 404, 500, 502]
    
    def ingest(self) -> pd.DataFrame:
        """Generate synthetic application logs"""
        logs = []
        base_time = datetime.now() - timedelta(hours=24)
        
        for i in range(800):
            timestamp = base_time + timedelta(minutes=i * 2)
            app = np.random.choice(self.applications)
            event = np.random.choice(self.events)
            status = np.random.choice(self.status_codes)
            
            # Add suspicious application activities
            is_suspicious = np.random.random() > 0.85
            if is_suspicious:
                if event == 'auth_attempt' and status in [401, 403]:
                    # Failed authentication attempts
                    pass
                elif event == 'sql_query' and status == 500:
                    # Potential SQL injection
                    pass
                elif event == 'file_upload' and status == 200:
                    # Suspicious file upload
                    pass
            
            logs.append({
                'timestamp': timestamp,
                'application': app,
                'event_type': event,
                'status_code': status,
                'response_time': np.random.exponential(100),  # ms
                'user_agent': 'Mozilla/5.0' if event == 'http_request' else None,
                'session_id': f'sess_{np.random.randint(10000, 99999)}',
                'ip_address': f'192.168.{np.random.randint(1,255)}.{np.random.randint(1,255)}',
                'is_suspicious': is_suspicious
            })
        
        return pd.DataFrame(logs)
    
    def normalize(self, raw_data: pd.DataFrame) -> pd.DataFrame:
        """Normalize application logs to unified schema"""
        if raw_data.empty:
            return raw_data
        
        # Add layer type
        raw_data['layer'] = 'application'
        raw_data['log_type'] = 'application_activity'
        
        # Create unified fields
        raw_data['source_entity'] = raw_data['ip_address']
        raw_data['target_entity'] = raw_data['application']
        raw_data['activity'] = raw_data['event_type']
        
        return raw_data

class DataIngestionEngine:
    """Main data ingestion engine"""
    
    def __init__(self, network_data_path: Optional[str] = None):
        self.sources = []
        
        # Initialize log sources
        if network_data_path:
            self.sources.append(NetworkLogSource(network_data_path))
        
        self.sources.append(EndpointLogSource())
        self.sources.append(ApplicationLogSource())
        
        self.unified_schema = {
            'timestamp': 'datetime64[ns]',
            'layer': 'category',
            'log_type': 'category',
            'source_entity': 'object',
            'target_entity': 'object',
            'activity': 'object',
            'is_suspicious': 'bool'
        }
    
    def ingest_all(self) -> pd.DataFrame:
        """Ingest and normalize all log sources"""
        all_logs = []
        
        for source in self.sources:
            try:
                # Ingest raw data
                raw_data = source.ingest()
                
                if not raw_data.empty:
                    # Normalize to unified schema
                    normalized_data = source.normalize(raw_data)
                    all_logs.append(normalized_data)
                    logging.info(f"Ingested {len(normalized_data)} logs from {source.__class__.__name__}")
                
            except Exception as e:
                logging.error(f"Error processing {source.__class__.__name__}: {e}")
        
        if all_logs:
            # Combine all logs
            combined_logs = pd.concat(all_logs, ignore_index=True)
            
            # Sort by timestamp
            if 'timestamp' in combined_logs.columns:
                combined_logs = combined_logs.sort_values('timestamp')
            
            # Add unified ID
            combined_logs['log_id'] = range(len(combined_logs))
            
            return combined_logs
        else:
            return pd.DataFrame()
    
    def get_unified_logs(self) -> pd.DataFrame:
        """Get logs in unified format"""
        return self.ingest_all()
    
    def export_logs(self, logs: pd.DataFrame, format: str = 'json', output_path: str = 'unified_logs'):
        """Export unified logs in specified format"""
        try:
            if format.lower() == 'json':
                logs.to_json(f"{output_path}.json", orient='records', date_format='iso')
            elif format.lower() == 'csv':
                logs.to_csv(f"{output_path}.csv", index=False)
            elif format.lower() == 'parquet':
                logs.to_parquet(f"{output_path}.parquet")
            else:
                raise ValueError(f"Unsupported format: {format}")
            
            logging.info(f"Exported {len(logs)} logs to {output_path}.{format}")
            return True
        except Exception as e:
            logging.error(f"Error exporting logs: {e}")
            return False

if __name__ == "__main__":
    # Example usage
    engine = DataIngestionEngine()
    unified_logs = engine.get_unified_logs()
    
    if not unified_logs.empty:
        print(f"Total logs ingested: {len(unified_logs)}")
        print(f"Layers: {unified_logs['layer'].unique()}")
        print(f"Log types: {unified_logs['log_type'].unique()}")
        print(f"Time range: {unified_logs['timestamp'].min()} to {unified_logs['timestamp'].max()}")
        
        # Export logs
        engine.export_logs(unified_logs, 'json', 'sample_logs')
    else:
        print("No logs were ingested")
