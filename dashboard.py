"""
Corporate SOC AI Threat Dashboard
Streamlit interface for real-time threat monitoring and response
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import matplotlib.pyplot as plt
import networkx as nx
from datetime import datetime, timedelta
import time
import threading
from typing import Dict, List, Any
import json
import os
import logging

from detection_pipeline import DetectionPipeline, LiveDetectionThread
from hierarchy import CorporateHierarchy

# Configure logging to save to logs folder
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/threats.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Configure page
st.set_page_config(
    page_title="Corporate SOC AI Threat Dashboard",
    page_icon=":shield:",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for styling
def load_custom_css():
    st.markdown("""
    <style>
        .main-header {
            background: linear-gradient(90deg, #1e3c72, #2a5298);
            color: white;
            padding: 1rem;
            border-radius: 10px;
            margin-bottom: 1rem;
        }
        .status-indicator {
            display: inline-block;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            margin-right: 8px;
        }
        .status-active { background-color: #28a745; }
        .status-incident { background-color: #dc3545; }
        .metric-card {
            background: white;
            padding: 1rem;
            border-radius: 8px;
            border-left: 4px solid #007bff;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .alert-row {
            border-left: 4px solid #ffc107;
            padding: 0.5rem;
            margin: 0.5rem 0;
            background: #fff3cd;
        }
        .alert-critical {
            border-left-color: #dc3545;
            background: #f8d7da;
        }
        .alert-normal {
            border-left-color: #28a745;
            background: #d4edda;
        }
        .node-details {
            background: #f8f9fa;
            padding: 1rem;
            border-radius: 8px;
            border: 1px solid #dee2e6;
            color: #333333;
        }
        .playbook-item {
            background: #e3f2fd;
            padding: 0.5rem;
            margin: 0.25rem 0;
            border-radius: 4px;
            border-left: 3px solid #2196f3;
        }
    </style>
    """, unsafe_allow_html=True)

def initialize_session_state():
    """Initialize Streamlit session state"""
    if 'pipeline' not in st.session_state:
        st.session_state.pipeline = DetectionPipeline()
    
    if 'detection_thread' not in st.session_state:
        st.session_state.detection_thread = None
    
    if 'selected_node' not in st.session_state:
        st.session_state.selected_node = None
    
    if 'selected_alert' not in st.session_state:
        st.session_state.selected_alert = None
    
    if 'auto_refresh' not in st.session_state:
        st.session_state.auto_refresh = True
    
    if 'last_refresh' not in st.session_state:
        st.session_state.last_refresh = datetime.now()

def render_header():
    """Render dashboard header"""
    pipeline = st.session_state.pipeline
    stats = pipeline.get_statistics()
    
    # Determine status
    if stats['compromised_nodes'] > 0:
        status_color = "status-incident"
        status_text = "Incident in progress"
    else:
        status_color = "status-active"
        status_text = "Active"
    
    st.markdown(f"""
    <div class="main-header">
        <h1>Corporate SOC AI Threat Dashboard</h1>
        <p>Two-Tier Autoencoder + DQN | Hierarchical Blocking</p>
        <div>
            <span class="status-indicator {status_color}"></span>
            <span>{status_text}</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

def render_metrics():
    """Render key metrics"""
    pipeline = st.session_state.pipeline
    stats = pipeline.get_statistics()
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.markdown(f"""
        <div class="metric-card">
            <h3>{stats['total_events']}</h3>
            <p>Total Events</p>
        </div>
        """, unsafe_allow_html=True)
    
    with col2:
        st.markdown(f"""
        <div class="metric-card">
            <h3>{stats['anomalies_detected']}</h3>
            <p>Anomalies Detected</p>
        </div>
        """, unsafe_allow_html=True)
    
    with col3:
        st.markdown(f"""
        <div class="metric-card">
            <h3>{stats['isolated_nodes']}</h3>
            <p>Isolated Nodes</p>
        </div>
        """, unsafe_allow_html=True)
    
    with col4:
        st.markdown(f"""
        <div class="metric-card">
            <h3>{stats['events_per_second']:.2f}</h3>
            <p>Events/Second</p>
        </div>
        """, unsafe_allow_html=True)

def render_hierarchy_tree():
    """Render interactive hierarchy tree"""
    pipeline = st.session_state.pipeline
    hierarchy = pipeline.hierarchy
    
    st.subheader("Corporate Hierarchy")
    
    # Create figure
    fig, ax = plt.subplots(figsize=(10, 8))
    
    # Create layout
    pos = nx.spring_layout(hierarchy.graph, k=3, iterations=50)
    
    # Define colors based on status
    colors = []
    for node in hierarchy.graph.nodes:
        node_data = hierarchy.graph.nodes[node]
        if node_data['is_compromised']:
            colors.append('purple')
        elif node_data['is_isolated']:
            colors.append('red')
        elif node_data['is_monitoring']:
            colors.append('orange')
        else:
            colors.append('green')
    
    # Draw the graph
    nx.draw(hierarchy.graph, pos, with_labels=True, node_color=colors,
            node_size=2000, font_size=10, font_weight='bold',
            arrows=True, arrowsize=20, alpha=0.8, ax=ax)
    
    # Add legend
    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor='green', label='Normal'),
        Patch(facecolor='orange', label='Monitoring'),
        Patch(facecolor='red', label='Isolated'),
        Patch(facecolor='purple', label='Compromised')
    ]
    ax.legend(handles=legend_elements, loc='upper right')
    
    ax.set_title('Corporate Hierarchy - Security Status')
    ax.axis('off')
    
    st.pyplot(fig)
    
    # Node selection
    nodes = list(hierarchy.graph.nodes)
    if nodes:
        selected_node = st.selectbox("Select Node for Details:", nodes)
        st.session_state.selected_node = selected_node

def render_alerts_table():
    """Render real-time alerts table"""
    pipeline = st.session_state.pipeline
    recent_alerts = pipeline.get_recent_alerts(50)
    
    st.subheader("Real-Time Alerts")
    
    # Debug info
    st.write(f"Debug: Found {len(recent_alerts)} alerts")
    
    if not recent_alerts:
        st.info("No recent alerts")
        return
    
    # Log alerts to file
    for alert in recent_alerts:
        logger.info(f"THREAT DETECTED: {alert['user_id']} - Score: {alert['anomaly_score']:.3f} - Action: {alert['action_result']['action_name']} - Status: {'Anomaly' if alert['is_anomaly'] else 'Normal'}")
    
    # Convert to DataFrame
    alerts_df = []
    for i, alert in enumerate(recent_alerts):
        alerts_df.append({
            'ID': i,
            'Time': alert['timestamp'].strftime('%H:%M:%S'),
            'User': alert['user_id'],
            'Anomaly Score': f"{alert['anomaly_score']:.3f}",
            'Action': alert['action_result']['action_name'],
            'Status': 'Anomaly' if alert['is_anomaly'] else 'Normal'
        })
    
    df = pd.DataFrame(alerts_df)
    
    # Display table with expandable details
    for i, row in df.iterrows():
        alert_idx = row['ID']
        alert = recent_alerts[alert_idx]
        
        # Determine alert class
        if alert['anomaly_score'] > 0.8:
            alert_class = "alert-critical"
        elif alert['is_anomaly']:
            alert_class = "alert-row"
        else:
            alert_class = "alert-normal"
        
        st.markdown(f"""
        <div class="{alert_class}">
            <strong>{row['Time']}</strong> - {row['User']} - 
            Score: {row['Anomaly Score']} - {row['Action']}
        </div>
        """, unsafe_allow_html=True)
        
        # Explain button
        if st.button(f"Explain Alert #{alert_idx}", key=f"explain_{alert_idx}"):
            st.session_state.selected_alert = alert_idx
            st.expander("Explanation").write(alert['explanation'])
        
        # Playbook button
        if st.button(f"Playbook #{alert_idx}", key=f"playbook_{alert_idx}"):
            playbook = generate_playbook(alert)
            st.expander("Incident Playbook").write(playbook)

def generate_playbook(alert: Dict[str, Any]) -> str:
    """Generate incident playbook based on alert"""
    playbook_steps = []
    
    if alert['anomaly_score'] > 0.9:
        playbook_steps.append("1. CRITICAL: Immediate isolation (already executed)")
        playbook_steps.append("2. Block source IP address in firewall")
        playbook_steps.append("3. Force password reset for affected user")
        playbook_steps.append("4. Run full antivirus scan on user workstation")
        playbook_steps.append("5. Review recent authentication logs")
        playbook_steps.append("6. Escalate to incident response team")
    elif alert['anomaly_score'] > 0.7:
        playbook_steps.append("1. Isolation executed (monitor effectiveness)")
        playbook_steps.append("2. Review user activity logs")
        playbook_steps.append("3. Check for lateral movement indicators")
        playbook_steps.append("4. Consider temporary password reset")
        playbook_steps.append("5. Monitor for 24 hours")
    else:
        playbook_steps.append("1. Continue monitoring user activity")
        playbook_steps.append("2. Review network traffic patterns")
        playbook_steps.append("3. Update user risk profile")
        playbook_steps.append("4. Consider additional training")
    
    # Add action-specific steps
    action = alert['action_taken']
    if action in [1, 2, 3]:  # Isolation actions
        playbook_steps.append("5. Document isolation decision and impact")
        playbook_steps.append("6. Plan isolation release strategy")
    elif action == 4:  # Escalation
        playbook_steps.append("5. Prepare SOC incident report")
        playbook_steps.append("6. Coordinate with security team")
    
    return "\n".join(playbook_steps)

def render_node_details():
    """Render selected node details"""
    selected_node = st.session_state.selected_node
    
    if not selected_node:
        st.info("Select a node from the hierarchy tree to view details")
        return
    
    pipeline = st.session_state.pipeline
    hierarchy = pipeline.hierarchy
    
    st.subheader(f"Node Details: {selected_node}")
    
    node_status = hierarchy.get_node_status(selected_node)
    
    # Node information
    st.markdown(f"""
    <div class="node-details">
        <h4>User Information</h4>
        <p><strong>User ID:</strong> {selected_node}</p>
        <p><strong>Role:</strong> {node_status['role']}</p>
        <p><strong>Department:</strong> {node_status['department']}</p>
        <p><strong>Criticality:</strong> {node_status['criticality']}/10</p>
        <p><strong>Status:</strong> {node_status['status'].upper()}</p>
        <p><strong>Last Anomaly Score:</strong> {node_status['last_anomaly_score']:.3f}</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Action buttons
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("Release Isolation", key=f"release_{selected_node}"):
            if hierarchy.release_isolation(selected_node):
                st.success(f"Isolation released for {selected_node}")
            else:
                st.warning("No isolation to release")
    
    with col2:
        if st.button("Mark False Positive", key=f"fp_{selected_node}"):
            st.warning("Feature to mark as false positive")
    
    with col3:
        if st.button("Run Playbook", key=f"playbook_{selected_node}"):
            st.info("Executing playbook steps...")
    
    # Recent alerts for this node
    st.subheader("Recent Alerts")
    node_alerts = [alert for alert in pipeline.get_recent_alerts(100) 
                   if alert['user_id'] == selected_node]
    
    if node_alerts:
        for alert in node_alerts[-5:]:  # Show last 5
            st.write(f"**{alert['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}** - "
                    f"Score: {alert['anomaly_score']:.3f} - "
                    f"Action: {alert['action_result']['action_name']}")
    else:
        st.write("No recent alerts for this node")

def render_timeline_chart():
    """Render anomaly score timeline"""
    pipeline = st.session_state.pipeline
    recent_alerts = pipeline.get_recent_alerts(100)
    
    if not recent_alerts:
        st.info("No data for timeline chart")
        return
    
    st.subheader("Anomaly Score Timeline")
    
    # Prepare data
    timestamps = [alert['timestamp'] for alert in recent_alerts]
    scores = [alert['anomaly_score'] for alert in recent_alerts]
    users = [alert['user_id'] for alert in recent_alerts]
    
    # Create plotly figure
    fig = go.Figure()
    
    fig.add_trace(go.Scatter(
        x=timestamps,
        y=scores,
        mode='lines+markers',
        name='Anomaly Score',
        line=dict(color='blue', width=2),
        marker=dict(size=6),
        hovertemplate='<b>%{fullData.name}</b><br>' +
                     'Time: %{x}<br>' +
                     'Score: %{y:.3f}<br>' +
                     'User: %{text}<extra></extra>',
        text=users
    ))
    
    # Add threshold line
    threshold = pipeline.threshold
    fig.add_hline(y=threshold, line_dash="dash", line_color="red", 
                 annotation_text=f"Threshold: {threshold:.3f}")
    
    fig.update_layout(
        title="Anomaly Scores Over Time",
        xaxis_title="Time",
        yaxis_title="Anomaly Score",
        hovermode='x unified',
        height=400
    )
    
    st.plotly_chart(fig, use_container_width=True)

def render_control_panel():
    """Render control panel"""
    st.sidebar.subheader("Control Panel")
    
    # Auto-refresh toggle
    auto_refresh = st.sidebar.checkbox("Auto Refresh (5s)", value=st.session_state.auto_refresh)
    st.session_state.auto_refresh = auto_refresh
    
    # Start/Stop detection
    pipeline = st.session_state.pipeline
    
    if st.sidebar.button("Start Live Detection"):
        if st.session_state.detection_thread is None or not st.session_state.detection_thread.is_alive():
            st.session_state.detection_thread = LiveDetectionThread(pipeline, event_rate=2.0)
            st.session_state.detection_thread.start()
            st.sidebar.success("Live detection started")
        else:
            st.sidebar.warning("Detection already running")
    
    if st.sidebar.button("Stop Live Detection"):
        if st.session_state.detection_thread and st.session_state.detection_thread.is_alive():
            st.session_state.detection_thread.stop()
            st.session_state.detection_thread = None
            st.sidebar.success("Live detection stopped")
    
    # Manual event generation
    st.sidebar.subheader("Manual Event")
    if st.sidebar.button("Generate Attack Event"):
        event_data = {
            'source_ip': "192.168.1.100",
            'dest_ip': "10.0.0.50",
            'source_port': 12345,
            'dest_port': 22,
            'protocol': 'TCP',
            'packet_size': 1500,
            'is_attack': True,
            'attack_type': 'BruteForce'
        }
        result = pipeline.detect_and_respond(event_data)
        st.sidebar.success(f"Attack event generated - Score: {result['alert']['anomaly_score']:.3f}")
    
    if st.sidebar.button("Generate Normal Event"):
        event_data = {
            'source_ip': "192.168.1.50",
            'dest_ip': "10.0.0.100",
            'source_port': 54321,
            'dest_port': 443,
            'protocol': 'TCP',
            'packet_size': 1024,
            'is_attack': False
        }
        result = pipeline.detect_and_respond(event_data)
        st.sidebar.info(f"Normal event generated - Score: {result['alert']['anomaly_score']:.3f}")
    
    # Export data
    st.sidebar.subheader("Export Data")
    if st.sidebar.button("Export Alerts (JSON)"):
        pipeline.export_alerts("alerts_export.json", "json")
        st.sidebar.success("Alerts exported to alerts_export.json")
    
    if st.sidebar.button("Export Alerts (CSV)"):
        pipeline.export_alerts("alerts_export.csv", "csv")
        st.sidebar.success("Alerts exported to alerts_export.csv")

def render_footer():
    """Render dashboard footer"""
    pipeline = st.session_state.pipeline
    stats = pipeline.get_statistics()
    
    st.markdown("---")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Active Alerts", stats['anomalies_detected'])
    
    with col2:
        st.metric("Isolated Nodes", stats['isolated_nodes'])
    
    with col3:
        st.metric("Compromised Nodes", stats['compromised_nodes'])
    
    with col4:
        st.metric("Uptime", f"{stats['uptime_seconds']:.0f}s")
    
    # Last refresh time
    st.caption(f"Last refresh: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

def auto_refresh_check():
    """Check if auto-refresh is needed"""
    if st.session_state.auto_refresh:
        time_since_refresh = (datetime.now() - st.session_state.last_refresh).total_seconds()
        if time_since_refresh >= 5:  # 5 second refresh
            st.session_state.last_refresh = datetime.now()
            st.rerun()

def main():
    """Main dashboard application"""
    # Load custom CSS
    load_custom_css()
    
    # Initialize session state
    initialize_session_state()
    
    # Check auto-refresh
    auto_refresh_check()
    
    # Render components
    render_header()
    render_metrics()
    
    # Main layout
    col_left, col_middle, col_right = st.columns([3, 4, 3])
    
    with col_left:
        render_hierarchy_tree()
    
    with col_middle:
        render_alerts_table()
    
    with col_right:
        render_node_details()
    
    # Timeline chart (full width)
    render_timeline_chart()
    
    # Control panel in sidebar
    render_control_panel()
    
    # Footer
    render_footer()

if __name__ == "__main__":
    main()
