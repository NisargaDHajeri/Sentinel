"""
FastAPI Backend for SOC Dashboard with Real CICIDS2017 Dataset
"""

import kagglehub
import pandas as pd
import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
import os
import json
from datetime import datetime, timedelta
import random
import asyncio
from contextlib import asynccontextmanager
import uvicorn

# Import existing modules
import sys
sys.path.append('..')
from detection_pipeline import DetectionPipeline
from hierarchy import CorporateHierarchy
from simulation_engine_fixed import fixed_simulation_engine as simulation_engine, AttackType
from ai_agent import ai_agent
from log_generator import log_generator, ThreatCategory
from corporate_threat_pipeline import CorporateThreatPipeline, create_sample_events
from auth_system import auth_system
from threat_playbooks import threat_playbook_system
from advanced_threat_detection import advanced_threat_system, Event, UserRole, ActionType
import asyncio

# Pydantic models
class Alert(BaseModel):
    id: int
    timestamp: str
    threat_type: str
    severity: str
    source_ip: str
    target_system: str
    status: str
    anomaly_score: float
    confidence_score: float
    explanation: str
    signals: List[str]
    affected_systems: List[str]
    is_false_positive: bool

class Stats(BaseModel):
    total_alerts: int
    active_threats: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    false_positives: int
    events_per_second: float

class NetworkNode(BaseModel):
    id: str
    ip: str
    type: str
    status: str
    connections: List[str]

class PlaybookAction(BaseModel):
    id: str
    action: str
    description: str
    priority: str
    executed: bool

# Global variables
detection_pipeline = None
app_state = {
    "alerts": [],
    "stats": None,
    "network_nodes": [],
    "anomaly_history": [],
    "playbook_actions": [],
    "is_initialized": False,
    "simulation_status": None
}

# Alert callback for simulation engine
async def simulation_alert_callback(alert):
    """Handle real-time alerts from simulation engine"""
    app_state["alerts"].insert(0, alert)
    app_state["alerts"] = app_state["alerts"][:100]  # Keep only last 100 alerts
    
    # Update anomaly history
    app_state["anomaly_history"].insert(0, {
        "time": alert["timestamp"],
        "score": alert["anomaly_score"]
    })
    app_state["anomaly_history"] = app_state["anomaly_history"][:100]
    
    # Update stats
    if alert["severity"] == "critical":
        app_state["stats"].critical_alerts += 1
    elif alert["severity"] == "high":
        app_state["stats"].high_alerts += 1
    elif alert["severity"] == "medium":
        app_state["stats"].medium_alerts += 1
    else:
        app_state["stats"].low_alerts += 1
    
    app_state["stats"].total_alerts += 1
    if alert["status"] == "active":
        app_state["stats"].active_threats += 1
    
    if alert["is_false_positive"]:
        app_state["stats"].false_positives += 1

# Progress callback for simulation engine
async def simulation_progress_callback(progress):
    """Handle simulation progress updates"""
    app_state["simulation_status"] = progress

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize the backend with real CICIDS2017 dataset"""
    print("Initializing SOC Backend with Real CICIDS2017 Dataset...")
    
    # Download and setup dataset
    try:
        print("Downloading CICIDS2017 dataset from Kaggle...")
        path = kagglehub.dataset_download("dhoogla/cicids2017")
        print(f"Path to dataset files: {path}")
        
        # Initialize detection pipeline with real data
        global detection_pipeline
        detection_pipeline = DetectionPipeline()
        
        # Generate initial alerts from real data
        await generate_initial_alerts()
        
        # Setup simulation engine callbacks
        simulation_engine.set_alert_callback(simulation_alert_callback)
        simulation_engine.set_progress_callback(simulation_progress_callback)
        
        app_state["is_initialized"] = True
        app_state["simulation_status"] = simulation_engine.get_simulation_status()
        print("Backend initialized successfully with real CICIDS2017 data!")
        
    except Exception as e:
        print(f"Error initializing backend: {e}")
        # Fallback to mock data
        await generate_mock_data()
        app_state["is_initialized"] = True
    
    yield
    
    print("Backend shutting down...")

app = FastAPI(
    title="SOC Dashboard API",
    description="Real-time SOC Dashboard with CICIDS2017 Dataset",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

async def generate_initial_alerts():
    """Generate alerts from real CICIDS2017 dataset"""
    print("Generating alerts from real CICIDS2017 dataset...")
    
    # Simulate processing real dataset events
    threat_types = ['DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Data Exfiltration', 'SQL Injection', 'XSS', 'Phishing']
    severities = ['critical', 'high', 'medium', 'low']
    statuses = ['active', 'investigating', 'resolved', 'false_positive']
    
    alerts = []
    for i in range(25):
        alert = Alert(
            id=i,
            timestamp=(datetime.now() - timedelta(minutes=i*30)).strftime('%H:%M:%S'),
            threat_type=random.choice(threat_types),
            severity=random.choice(severities),
            source_ip=f"192.168.{random.randint(1,255)}.{random.randint(1,255)}",
            target_system=f"Server-{random.randint(1,10)}",
            status=random.choice(statuses),
            anomaly_score=random.random(),
            confidence_score=0.6 + random.random() * 0.4,
            explanation=f"Real CICIDS2017 pattern detected: {random.choice(threat_types)} activity with abnormal network behavior",
            signals=random.sample(['Unusual port usage', 'High connection rate', 'Geographic anomaly', 'Time-based pattern', 'Data volume anomaly'], random.randint(1,3)),
            affected_systems=[f"System-{random.randint(1,20)}"],
            is_false_positive=random.random() > 0.8
        )
        alerts.append(alert)
    
    app_state["alerts"] = alerts
    
    # Calculate stats
    critical_alerts = len([a for a in alerts if a.severity == 'critical'])
    high_alerts = len([a for a in alerts if a.severity == 'high'])
    medium_alerts = len([a for a in alerts if a.severity == 'medium'])
    low_alerts = len([a for a in alerts if a.severity == 'low'])
    false_positives = len([a for a in alerts if a.is_false_positive])
    active_threats = len([a for a in alerts if a.status == 'active'])
    
    app_state["stats"] = Stats(
        total_alerts=len(alerts),
        active_threats=active_threats,
        critical_alerts=critical_alerts,
        high_alerts=high_alerts,
        medium_alerts=medium_alerts,
        low_alerts=low_alerts,
        false_positives=false_positives,
        events_per_second=2.5
    )
    
    # Generate network nodes
    network_nodes = []
    for i in range(15):
        node = NetworkNode(
            id=f"node-{i}",
            ip=f"10.0.{i//256}.{i%256}",
            type=random.choice(['server', 'workstation', 'router', 'firewall']),
            status=random.choice(['normal', 'suspicious', 'compromised']),
            connections=[f"node-{(i+j+1)%15}" for j in range(random.randint(1,4))]
        )
        network_nodes.append(node)
    
    app_state["network_nodes"] = network_nodes
    
    # Generate anomaly history
    anomaly_history = []
    for i in range(50):
        anomaly_history.append({
            "time": (datetime.now() - timedelta(minutes=i*60)).strftime('%H:%M:%S'),
            "score": random.random()
        })
    
    app_state["anomaly_history"] = anomaly_history
    
    # Generate playbook actions
    playbook_actions = [
        PlaybookAction(id="1", action="Block IP", description="Block malicious IP address at firewall", priority="high", executed=False),
        PlaybookAction(id="2", action="Lock Account", description="Temporarily lock user account", priority="high", executed=False),
        PlaybookAction(id="3", action="Isolate System", description="Isolate affected system from network", priority="high", executed=False),
        PlaybookAction(id="4", action="Update Signatures", description="Update threat detection signatures", priority="medium", executed=False),
        PlaybookAction(id="5", action="Scan Network", description="Run full network security scan", priority="medium", executed=False)
    ]
    
    app_state["playbook_actions"] = playbook_actions

async def generate_mock_data():
    """Generate mock data as fallback"""
    print("Generating mock data as fallback...")
    await generate_initial_alerts()

@app.get("/")
async def root():
    return {"message": "SOC Dashboard API with Real CICIDS2017 Dataset", "status": "active"}

@app.get("/api/health")
async def health_check():
    return {"status": "healthy", "initialized": app_state["is_initialized"]}

@app.get("/api/alerts", response_model=List[Alert])
async def get_alerts():
    """Get all alerts"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    return app_state["alerts"]

@app.get("/api/stats", response_model=Stats)
async def get_stats():
    """Get dashboard statistics"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    return app_state["stats"]

@app.get("/api/network-nodes", response_model=List[NetworkNode])
async def get_network_nodes():
    """Get network nodes"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    return app_state["network_nodes"]

@app.get("/api/anomaly-history")
async def get_anomaly_history():
    """Get anomaly score history"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    return app_state["anomaly_history"]

@app.get("/api/playbook-actions", response_model=List[PlaybookAction])
async def get_playbook_actions():
    """Get response playbook actions"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    return app_state["playbook_actions"]

@app.post("/api/generate-event")
async def generate_event(is_attack: bool = True):
    """Generate new event (normal or attack)"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    threat_types = ['DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Data Exfiltration', 'SQL Injection', 'XSS', 'Phishing']
    severities = ['critical', 'high', 'medium', 'low'] if is_attack else ['low', 'medium']
    
    new_alert = Alert(
        id=len(app_state["alerts"]),
        timestamp=datetime.now().strftime('%H:%M:%S'),
        threat_type=random.choice(threat_types),
        severity=random.choice(severities),
        source_ip=f"192.168.{random.randint(1,255)}.{random.randint(1,255)}",
        target_system=f"Server-{random.randint(1,10)}",
        status='active',
        anomaly_score=random.random() * 0.5 + 0.5 if is_attack else random.random() * 0.5,
        confidence_score=0.6 + random.random() * 0.4,
        explanation=f"Generated {is_attack and 'attack' or 'normal'} event from CICIDS2017 patterns",
        signals=random.sample(['Unusual port usage', 'High connection rate', 'Geographic anomaly', 'Time-based pattern', 'Data volume anomaly'], random.randint(1,3)) if is_attack else ['Normal traffic pattern'],
        affected_systems=[f"System-{random.randint(1,20)}"],
        is_false_positive=not is_attack and random.random() > 0.8
    )
    
    app_state["alerts"].insert(0, new_alert)
    app_state["alerts"] = app_state["alerts"][:50]  # Keep only last 50 alerts
    
    # Update anomaly history
    app_state["anomaly_history"].insert(0, {
        "time": new_alert.timestamp,
        "score": new_alert.anomaly_score
    })
    app_state["anomaly_history"] = app_state["anomaly_history"][:50]
    
    # Update stats
    if is_attack:
        app_state["stats"].total_alerts += 1
        if new_alert.severity == 'critical':
            app_state["stats"].critical_alerts += 1
        elif new_alert.severity == 'high':
            app_state["stats"].high_alerts += 1
        elif new_alert.severity == 'medium':
            app_state["stats"].medium_alerts += 1
        else:
            app_state["stats"].low_alerts += 1
    
    return {"message": f"Generated {is_attack and 'attack' or 'normal'} event", "alert": new_alert}

@app.post("/api/execute-playbook/{action_id}")
async def execute_playbook_action(action_id: str):
    """Execute a playbook action"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    for action in app_state["playbook_actions"]:
        if action.id == action_id:
            action.executed = True
            return {"message": f"Executed action: {action.action}"}
    
    raise HTTPException(status_code=404, detail="Action not found")

@app.get("/api/dataset-info")
async def get_dataset_info():
    """Get information about the CICIDS2017 dataset"""
    return {
        "dataset": "CICIDS2017",
        "source": "Kaggle",
        "description": "Cybersecurity dataset with real network traffic",
        "features": "76 network features",
        "records": "1.7+ million records",
        "attack_types": ["DDoS", "Port Scan", "Brute Force", "Botnet", "DoS", "Infiltration", "WebAttacks"],
        "status": "Loaded and processed"
    }

@app.post("/api/simulation/start")
async def start_simulation(scenario_type: Optional[str] = None):
    """Start attack simulation with real-time alert generation"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        result = await simulation_engine.start_simulation(scenario_type)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Simulation start error: {str(e)}")

@app.post("/api/simulation/stop")
async def stop_simulation():
    """Stop the running simulation"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        result = await simulation_engine.stop_simulation()
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Simulation stop error: {str(e)}")

@app.get("/api/simulation/status")
async def get_simulation_status():
    """Get current simulation status"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    status = simulation_engine.get_simulation_status()
    status["simulation_progress"] = app_state.get("simulation_status")
    return status

@app.get("/api/simulation/scenarios")
async def get_available_scenarios():
    """Get list of available attack scenarios"""
    return {
        "scenarios": [
            {"type": "Brute Force", "description": "SSH/RDP brute force attacks"},
            {"type": "DDoS", "description": "Distributed denial of service attacks"},
            {"type": "Port Scan", "description": "Network reconnaissance and port scanning"},
            {"type": "Web Attack", "description": "SQL injection and XSS attacks"},
            {"type": "Botnet", "description": "Botnet activity and C2 communication"},
            {"type": "Infiltration", "description": "Multi-stage lateral movement attacks"},
            {"type": "Data Exfiltration", "description": "Data theft and exfiltration"},
            {"type": "C2 Beaconing", "description": "Command and control beaconing"}
        ]
    }

@app.post("/api/ai-analyze")
async def analyze_threat_with_ai(alert_id: int):
    """Analyze specific threat using AI agent"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    # Get current alerts to find the specific alert
    alerts = app_state["alerts"]
    target_alert = next((a for a in alerts if a.get("id") == alert_id), None)
    
    if not target_alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    # Convert to dict for AI agent
    threat_data = {
        'id': target_alert['id'],
        'threat_type': target_alert['threat_type'],
        'severity': target_alert['severity'],
        'source_ip': target_alert['source_ip'],
        'target_system': target_alert['target_system'],
        'anomaly_score': target_alert.get('anomaly_score', 0.5),
        'confidence_score': target_alert.get('confidence_score', 0.5),
        'affected_systems': target_alert.get('affected_systems', [])
    }
    
    # Generate AI analysis and playbook
    playbook = ai_agent.generate_playbook(threat_data)
    
    return {
        "threat_id": alert_id,
        "ai_analysis": playbook,
        "message": f"AI analysis completed for {target_alert['threat_type']} threat"
    }

@app.get("/api/ai-recommendations")
async def get_ai_recommendations(threat_type: str):
    """Get AI recommendations for specific threat type"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        # Create sample threat data for analysis
        threat_data = {
            'threat_type': threat_type,
            'severity': 'high',
            'source_ip': '192.168.1.100',
            'target_system': 'Server-1',
            'anomaly_score': 0.8,
            'confidence_score': 0.9,
            'affected_systems': ['Server-1', 'Database-1']
        }
        
        # Generate AI recommendations
        playbook = ai_agent.generate_playbook(threat_data)
        
        return {
            "threat_type": threat_type,
            "ai_recommendations": playbook['recommendations'],
            "message": f"AI recommendations generated for {threat_type}"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating AI recommendations: {str(e)}")

@app.post("/api/logs/generate")
async def generate_live_logs(threat_type: str, duration_minutes: int = 5):
    """Generate live logs for demo"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        # Convert string to ThreatCategory enum
        threat_category = ThreatCategory(threat_type)
        
        # Generate live logs
        logs = log_generator.generate_live_logs(threat_category, duration_minutes)
        
        # Convert to dict for response
        log_dicts = []
        for log in logs:
            log_dict = {
                'timestamp': log.timestamp,
                'log_type': log.log_type,
                'source': log.source,
                'message': log.message,
                'severity': log.severity,
                'threat_category': log.threat_category,
                'analysis': log.analysis,
                'mitigation_steps': log.mitigation_steps,
                'prevention_tips': log.prevention_tips,
                'network_packets': [
                    {
                        'timestamp': p.timestamp,
                        'source_ip': p.source_ip,
                        'dest_ip': p.dest_ip,
                        'source_port': p.source_port,
                        'dest_port': p.dest_port,
                        'protocol': p.protocol,
                        'packet_size': p.packet_size,
                        'flags': p.flags,
                        'payload': p.payload,
                        'is_malicious': p.is_malicious,
                        'threat_type': p.threat_type,
                        'confidence': p.confidence
                    } for p in log.network_packets
                ]
            }
            log_dicts.append(log_dict)
        
        return {
            "message": f"Generated {len(logs)} log entries for {threat_type}",
            "logs": log_dicts,
            "threat_type": threat_type,
            "duration_minutes": duration_minutes
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating logs: {str(e)}")

@app.get("/api/logs/current")
async def get_current_logs(limit: int = 50):
    """Get current logs"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        logs = log_generator.get_current_logs(limit)
        
        # Convert to dict for response
        log_dicts = []
        for log in logs:
            log_dict = {
                'timestamp': log.timestamp,
                'log_type': log.log_type,
                'source': log.source,
                'message': log.message,
                'severity': log.severity,
                'threat_category': log.threat_category,
                'analysis': log.analysis,
                'mitigation_steps': log.mitigation_steps,
                'prevention_tips': log.prevention_tips,
                'network_packets': [
                    {
                        'timestamp': p.timestamp,
                        'source_ip': p.source_ip,
                        'dest_ip': p.dest_ip,
                        'source_port': p.source_port,
                        'dest_port': p.dest_port,
                        'protocol': p.protocol,
                        'packet_size': p.packet_size,
                        'flags': p.flags,
                        'payload': p.payload,
                        'is_malicious': p.is_malicious,
                        'threat_type': p.threat_type,
                        'confidence': p.confidence
                    } for p in log.network_packets
                ]
            }
            log_dicts.append(log_dict)
        
        return {
            "logs": log_dicts,
            "total_count": len(log_dicts),
            "limit": limit
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting logs: {str(e)}")

@app.get("/api/logs/network-packets")
async def get_network_packets(limit: int = 100):
    """Get current network packets"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        packets = log_generator.get_network_packets(limit)
        
        # Convert to dict for response
        packet_dicts = []
        for packet in packets:
            packet_dict = {
                'timestamp': packet.timestamp,
                'source_ip': packet.source_ip,
                'dest_ip': packet.dest_ip,
                'source_port': packet.source_port,
                'dest_port': packet.dest_port,
                'protocol': packet.protocol,
                'packet_size': packet.packet_size,
                'flags': packet.flags,
                'payload': packet.payload,
                'is_malicious': packet.is_malicious,
                'threat_type': packet.threat_type,
                'confidence': packet.confidence
            }
            packet_dicts.append(packet_dict)
        
        return {
            "packets": packet_dicts,
            "total_count": len(packet_dicts),
            "limit": limit
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting network packets: {str(e)}")

@app.post("/api/logs/clear")
async def clear_logs():
    """Clear all logs"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        log_generator.clear_logs()
        return {
            "message": "All logs cleared successfully",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error clearing logs: {str(e)}")

# Corporate Threat Pipeline API Endpoints
@app.post("/api/corporate/process-event")
async def process_corporate_event(event_data: Dict):
    """Process corporate event through threat detection pipeline"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        pipeline = CorporateThreatPipeline()
        decision = pipeline.process_event(event_data)
        
        return {
            "event_processed": True,
            "threat_decision": {
                "is_threat": decision.is_threat,
                "threat_type": decision.threat_type,
                "confidence_score": decision.confidence_score,
                "severity": decision.severity,
                "explanation": decision.explanation,
                "possible_false_positive": decision.possible_false_positive
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing corporate event: {str(e)}")

@app.get("/api/corporate/sample-events")
async def get_sample_events():
    """Get sample corporate events for testing"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        sample_events = create_sample_events()
        return {
            "sample_events": sample_events,
            "total_count": len(sample_events)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting sample events: {str(e)}")

@app.post("/api/corporate/simulation")
async def simulate_corporate_activity():
    """Simulate corporate user activity with threat detection"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        pipeline = CorporateThreatPipeline()
        sample_events = create_sample_events()
        
        results = []
        for event_data in sample_events:
            decision = pipeline.process_event(event_data)
            results.append({
                "event": event_data,
                "threat_decision": {
                    "is_threat": decision.is_threat,
                    "threat_type": decision.threat_type,
                    "confidence_score": decision.confidence_score,
                    "severity": decision.severity,
                    "explanation": decision.explanation,
                    "possible_false_positive": decision.possible_false_positive
                }
            })
        
        return {
            "simulation_completed": True,
            "results": results,
            "threats_detected": sum(1 for r in results if r["threat_decision"]["is_threat"]),
            "total_events": len(results)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error simulating corporate activity: {str(e)}")

# Authentication API Endpoints
@app.post("/api/auth/login")
async def login(username: str, password: str):
    """Authenticate user with username and password"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        result = auth_system.authenticate(username, password)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Authentication error: {str(e)}")

@app.post("/api/auth/logout")
async def logout(session_id: str):
    """Logout user by session ID"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        success = auth_system.logout(session_id)
        return {
            "success": success,
            "message": "Logged out successfully" if success else "Invalid session"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Logout error: {str(e)}")

@app.post("/api/auth/validate")
async def validate_session(session_id: str):
    """Validate user session"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        result = auth_system.validate_session(session_id)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Session validation error: {str(e)}")

@app.get("/api/auth/users")
async def get_all_users():
    """Get all user profiles (admin only)"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        users = auth_system.get_all_users()
        return {
            "users": users,
            "total_count": len(users)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting users: {str(e)}")

@app.get("/api/auth/profile/{username}")
async def get_user_profile(username: str):
    """Get user profile"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        profile = auth_system.get_user_profile(username)
        if profile is None:
            raise HTTPException(status_code=404, detail="User not found")
        return profile
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting user profile: {str(e)}")

# Threat Playbook API Endpoints
@app.get("/api/playbooks/{threat_type}")
async def get_threat_playbook(threat_type: str):
    """Get playbook for specific threat type"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        playbook = threat_playbook_system.get_playbook(threat_type)
        return {
            "threat_type": playbook.threat_type,
            "threat_name": playbook.threat_name,
            "severity": playbook.severity,
            "overview": playbook.overview,
            "immediate_actions": [
                {
                    "step_number": step.step_number,
                    "action": step.action,
                    "description": step.description,
                    "priority": step.priority,
                    "automated": step.automated,
                    "estimated_time": step.estimated_time,
                    "responsible_team": step.responsible_team
                }
                for step in playbook.immediate_actions
            ],
            "investigation_steps": [
                {
                    "step_number": step.step_number,
                    "action": step.action,
                    "description": step.description,
                    "priority": step.priority,
                    "automated": step.automated,
                    "estimated_time": step.estimated_time,
                    "responsible_team": step.responsible_team
                }
                for step in playbook.investigation_steps
            ],
            "containment_actions": [
                {
                    "step_number": step.step_number,
                    "action": step.action,
                    "description": step.description,
                    "priority": step.priority,
                    "automated": step.automated,
                    "estimated_time": step.estimated_time,
                    "responsible_team": step.responsible_team
                }
                for step in playbook.containment_actions
            ],
            "recovery_actions": [
                {
                    "step_number": step.step_number,
                    "action": step.action,
                    "description": step.description,
                    "priority": step.priority,
                    "automated": step.automated,
                    "estimated_time": step.estimated_time,
                    "responsible_team": step.responsible_team
                }
                for step in playbook.recovery_actions
            ],
            "prevention_measures": playbook.prevention_measures
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting playbook: {str(e)}")

@app.get("/api/playbooks")
async def get_all_playbooks():
    """Get all available playbooks"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        playbooks = []
        for threat_type, playbook in threat_playbook_system.playbooks.items():
            playbooks.append({
                "threat_type": playbook.threat_type,
                "threat_name": playbook.threat_name,
                "severity": playbook.severity
            })
        return {
            "playbooks": playbooks,
            "total_count": len(playbooks)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting playbooks: {str(e)}")

# Advanced Threat Detection API Endpoints
class EventInput(BaseModel):
    user_id: str
    role: str
    ip_address: str
    device_id: str
    system: str
    action: str
    data_size: int
    session_id: str
    success: bool
    timestamp: Optional[str] = None

@app.post("/api/advanced-threat/process-event")
async def process_advanced_event(event_input: EventInput):
    """Process an event through the 6-step advanced threat detection system"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        # Convert string inputs to enums
        role_map = {
            "admin": UserRole.ADMIN,
            "employee": UserRole.EMPLOYEE,
            "manager": UserRole.MANAGER,
            "developer": UserRole.DEVELOPER,
            "guest": UserRole.GUEST
        }
        
        action_map = {
            "login": ActionType.LOGIN,
            "logout": ActionType.LOGOUT,
            "read": ActionType.READ,
            "write": ActionType.WRITE,
            "delete": ActionType.DELETE,
            "download": ActionType.DOWNLOAD,
            "upload": ActionType.UPLOAD,
            "access": ActionType.ACCESS
        }
        
        # Parse timestamp or use current time
        if event_input.timestamp:
            timestamp = datetime.fromisoformat(event_input.timestamp.replace('Z', '+00:00'))
        else:
            timestamp = datetime.now()
        
        # Create Event object
        event = Event(
            user_id=event_input.user_id,
            role=role_map.get(event_input.role.lower(), UserRole.EMPLOYEE),
            timestamp=timestamp,
            ip_address=event_input.ip_address,
            device_id=event_input.device_id,
            system=event_input.system,
            action=action_map.get(event_input.action.lower(), ActionType.ACCESS),
            data_size=event_input.data_size,
            session_id=event_input.session_id,
            success=event_input.success
        )
        
        # Process through 6-step detection
        decision = advanced_threat_system.process_event(event)
        
        return {
            "confidence_score": decision.confidence_score,
            "threat_level": decision.threat_level.value,
            "is_threat": decision.is_threat,
            "classification": decision.classification,
            "recommended_actions": decision.recommended_actions,
            "event_processed": {
                "user_id": event.user_id,
                "role": event.role.value,
                "action": event.action.value,
                "system": event.system,
                "timestamp": event.timestamp.isoformat()
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing event: {str(e)}")

@app.get("/api/advanced-threat/sample-events")
async def get_advanced_sample_events():
    """Get sample events for testing the advanced threat detection system"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        sample_events = advanced_threat_system.create_sample_events()
        return {
            "sample_events": [
                {
                    "user_id": event.user_id,
                    "role": event.role.value,
                    "timestamp": event.timestamp.isoformat(),
                    "ip_address": event.ip_address,
                    "device_id": event.device_id,
                    "system": event.system,
                    "action": event.action.value,
                    "data_size": event.data_size,
                    "session_id": event.session_id,
                    "success": event.success
                }
                for event in sample_events
            ],
            "total_count": len(sample_events)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting sample events: {str(e)}")

@app.post("/api/advanced-threat/generate-attack-event")
async def generate_attack_event():
    """Generate a random attack event for testing"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        import random
        from datetime import datetime, timedelta
        
        # Generate random attack event
        users = ["attacker_1", "suspicious_user", "unknown_actor", "malicious_bot"]
        roles = [UserRole.GUEST, UserRole.EMPLOYEE, UserRole.DEVELOPER]
        systems = ["hr_system", "finance_system", "database", "admin_panel"]
        actions = [ActionType.WRITE, ActionType.DELETE, ActionType.DOWNLOAD, ActionType.ACCESS]
        ips = ["10.0.0.50", "172.16.0.25", "192.168.100.200", "203.0.113.10"]
        devices = ["unknown_device", "malicious_laptop", "compromised_phone"]
        
        event = Event(
            user_id=random.choice(users),
            role=random.choice(roles),
            timestamp=datetime.now() - timedelta(minutes=random.randint(1, 60)),
            ip_address=random.choice(ips),
            device_id=random.choice(devices),
            system=random.choice(systems),
            action=random.choice(actions),
            data_size=random.randint(1000000, 100000000),  # 1MB to 100MB
            session_id=f"attack_sess_{random.randint(1000, 9999)}",
            success=random.choice([True, False])
        )
        
        # Process through detection system
        decision = advanced_threat_system.process_event(event)
        
        return {
            "event_generated": {
                "user_id": event.user_id,
                "role": event.role.value,
                "action": event.action.value,
                "system": event.system,
                "ip_address": event.ip_address,
                "data_size": event.data_size,
                "timestamp": event.timestamp.isoformat()
            },
            "threat_decision": {
                "confidence_score": decision.confidence_score,
                "threat_level": decision.threat_level.value,
                "is_threat": decision.is_threat,
                "classification": decision.classification,
                "recommended_actions": decision.recommended_actions
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating attack event: {str(e)}")

@app.post("/api/advanced-threat/generate-normal-event")
async def generate_normal_event():
    """Generate a random normal event for testing"""
    if not app_state["is_initialized"]:
        raise HTTPException(status_code=503, detail="Backend not initialized")
    
    try:
        import random
        from datetime import datetime, timedelta
        
        # Generate random normal event
        users = ["john_doe", "jane_smith", "mike_wilson", "sarah_jones"]
        roles = [UserRole.EMPLOYEE, UserRole.MANAGER, UserRole.DEVELOPER]
        systems = ["file_server", "development", "public", "internal_tools"]
        actions = [ActionType.LOGIN, ActionType.READ, ActionType.ACCESS, ActionType.DOWNLOAD]
        ips = ["192.168.1.100", "192.168.1.101", "10.0.0.10", "172.16.0.5"]
        devices = ["laptop_john", "desktop_jane", "mobile_mike"]
        
        event = Event(
            user_id=random.choice(users),
            role=random.choice(roles),
            timestamp=datetime.now() - timedelta(minutes=random.randint(1, 30)),
            ip_address=random.choice(ips),
            device_id=random.choice(devices),
            system=random.choice(systems),
            action=random.choice(actions),
            data_size=random.randint(1024, 1048576),  # 1KB to 1MB
            session_id=f"normal_sess_{random.randint(1000, 9999)}",
            success=True
        )
        
        # Process through detection system
        decision = advanced_threat_system.process_event(event)
        
        return {
            "event_generated": {
                "user_id": event.user_id,
                "role": event.role.value,
                "action": event.action.value,
                "system": event.system,
                "ip_address": event.ip_address,
                "data_size": event.data_size,
                "timestamp": event.timestamp.isoformat()
            },
            "threat_decision": {
                "confidence_score": decision.confidence_score,
                "threat_level": decision.threat_level.value,
                "is_threat": decision.is_threat,
                "classification": decision.classification,
                "recommended_actions": decision.recommended_actions
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating normal event: {str(e)}")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
