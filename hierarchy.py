"""
Corporate Hierarchy Management
Defines organizational structure using NetworkX graph
Supports hierarchical isolation and propagation
"""

import networkx as nx
import json
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from datetime import datetime
import numpy as np
from typing import Dict, List, Tuple, Optional, Set

class CorporateHierarchy:
    """
    Manages corporate organizational hierarchy using NetworkX
    """
    
    def __init__(self):
        """Initialize empty hierarchy"""
        self.graph = nx.DiGraph()  # Directed graph for hierarchy
        self.node_status = {}  # Track node isolation status
        self.isolation_history = []  # Track isolation events
        self._build_default_hierarchy()
        
    def _build_default_hierarchy(self):
        """Build default corporate hierarchy as specified in requirements"""
        
        # Define hierarchy structure
        hierarchy_data = {
            "CFO": {
                "role": "Chief Financial Officer",
                "department": "Finance",
                "criticality": 10,
                "level": 1,
                "reports": ["Finance Manager", "Treasury Manager"]
            },
            "Finance Manager": {
                "role": "Finance Manager",
                "department": "Finance",
                "criticality": 8,
                "level": 2,
                "reports": ["Accountant A", "Accountant B", "Auditor"],
                "manager": "CFO"
            },
            "Treasury Manager": {
                "role": "Treasury Manager", 
                "department": "Finance",
                "criticality": 8,
                "level": 2,
                "reports": ["Analyst A", "Analyst B"],
                "manager": "CFO"
            },
            "Accountant A": {
                "role": "Senior Accountant",
                "department": "Finance",
                "criticality": 6,
                "level": 3,
                "manager": "Finance Manager"
            },
            "Accountant B": {
                "role": "Accountant",
                "department": "Finance", 
                "criticality": 5,
                "level": 3,
                "manager": "Finance Manager"
            },
            "Auditor": {
                "role": "Internal Auditor",
                "department": "Finance",
                "criticality": 7,
                "level": 3,
                "manager": "Finance Manager"
            },
            "Analyst A": {
                "role": "Financial Analyst",
                "department": "Finance",
                "criticality": 4,
                "level": 3,
                "manager": "Treasury Manager"
            },
            "Analyst B": {
                "role": "Junior Analyst",
                "department": "Finance",
                "criticality": 3,
                "level": 3,
                "manager": "Treasury Manager"
            }
        }
        
        # Add nodes to graph
        for user_id, attributes in hierarchy_data.items():
            self.add_node(user_id, **attributes)
        
        # Add edges (manager -> reports)
        for user_id, attributes in hierarchy_data.items():
            if "reports" in attributes:
                for report in attributes["reports"]:
                    self.add_edge(user_id, report)
    
    def add_node(self, user_id: str, **attributes):
        """
        Add a node to the hierarchy
        
        Args:
            user_id (str): Unique user identifier
            **attributes: Node attributes (role, department, criticality, etc.)
        """
        # Default attributes
        default_attrs = {
            'role': 'Unknown',
            'department': 'Unknown',
            'criticality': 5,
            'level': 0,
            'is_isolated': False,
            'is_compromised': False,
            'is_monitoring': False,
            'last_anomaly_score': 0.0,
            'isolation_time': None,
            'compromise_time': None
        }
        
        # Merge with provided attributes
        default_attrs.update(attributes)
        
        self.graph.add_node(user_id, **default_attrs)
        self.node_status[user_id] = {
            'status': 'normal',
            'last_updated': datetime.now()
        }
    
    def add_edge(self, manager_id: str, report_id: str):
        """
        Add hierarchical relationship
        
        Args:
            manager_id (str): Manager user ID
            report_id (str): Report user ID
        """
        if manager_id in self.graph.nodes and report_id in self.graph.nodes:
            self.graph.add_edge(manager_id, report_id)
    
    def get_manager(self, user_id: str) -> Optional[str]:
        """Get manager of a user"""
        try:
            return next(self.graph.predecessors(user_id))
        except (nx.NetworkXError, StopIteration):
            return None
    
    def get_reports(self, user_id: str) -> List[str]:
        """Get direct reports of a user"""
        return list(self.graph.successors(user_id))
    
    def get_all_subordinates(self, user_id: str) -> Set[str]:
        """Get all subordinates (direct and indirect)"""
        try:
            return set(nx.descendants(self.graph, user_id))
        except nx.NetworkXError:
            return set()
    
    def get_subtree_nodes(self, user_id: str) -> Set[str]:
        """Get nodes in subtree (user + manager + all reports)"""
        subtree = {user_id}
        
        # Add manager
        manager = self.get_manager(user_id)
        if manager:
            subtree.add(manager)
        
        # Add all reports
        subtree.update(self.get_all_subordinates(user_id))
        
        return subtree
    
    def get_hierarchical_distance(self, user_id: str, target_id: str) -> int:
        """Calculate hierarchical distance between two users"""
        try:
            return nx.shortest_path_length(self.graph, user_id, target_id)
        except (nx.NetworkXError, nx.NodeNotFound):
            return -1  # No path exists
    
    def get_criticality_score(self, user_id: str) -> float:
        """Get normalized criticality score (0-1)"""
        if user_id not in self.graph.nodes:
            return 0.0
        
        criticality = self.graph.nodes[user_id]['criticality']
        return min(criticality / 10.0, 1.0)
    
    def isolate_node(self, user_id: str, level: int = 1, reason: str = "") -> Dict[str, List[str]]:
        """
        Isolate node(s) based on level
        
        Args:
            user_id (str): User ID to isolate
            level (int): Isolation level (1=node, 2=node+reports, 3=subtree)
            reason (str): Reason for isolation
            
        Returns:
            dict: Dictionary with isolation results
        """
        if user_id not in self.graph.nodes:
            return {'isolated': [], 'monitored': [], 'error': 'User not found'}
        
        isolated = []
        monitored = []
        
        if level == 1:
            # Isolate only the node
            self._set_node_status(user_id, 'isolated', reason)
            isolated.append(user_id)
            
        elif level == 2:
            # Isolate node + direct reports
            self._set_node_status(user_id, 'isolated', reason)
            isolated.append(user_id)
            
            # Put direct reports under monitoring
            for report in self.get_reports(user_id):
                self._set_node_status(report, 'monitoring', f"Monitoring due to {user_id} isolation")
                monitored.append(report)
                
        elif level == 3:
            # Isolate entire subtree
            subtree_nodes = self.get_subtree_nodes(user_id)
            
            for node in subtree_nodes:
                if node == user_id:
                    self._set_node_status(node, 'isolated', reason)
                    isolated.append(node)
                elif node == self.get_manager(user_id):
                    self._set_node_status(node, 'isolated', f"Manager of isolated node {user_id}")
                    isolated.append(node)
                else:
                    self._set_node_status(node, 'monitoring', f"Monitoring due to {user_id} subtree isolation")
                    monitored.append(node)
        
        # Record isolation event
        self.isolation_history.append({
            'timestamp': datetime.now(),
            'user_id': user_id,
            'level': level,
            'isolated': isolated,
            'monitored': monitored,
            'reason': reason
        })
        
        return {'isolated': isolated, 'monitored': monitored}
    
    def _set_node_status(self, user_id: str, status: str, reason: str = ""):
        """Set node status and update graph attributes"""
        if user_id not in self.graph.nodes:
            return
        
        # Reset all status flags
        self.graph.nodes[user_id]['is_isolated'] = False
        self.graph.nodes[user_id]['is_compromised'] = False
        self.graph.nodes[user_id]['is_monitoring'] = False
        
        # Set new status
        if status == 'isolated':
            self.graph.nodes[user_id]['is_isolated'] = True
            self.graph.nodes[user_id]['isolation_time'] = datetime.now()
        elif status == 'compromised':
            self.graph.nodes[user_id]['is_compromised'] = True
            self.graph.nodes[user_id]['compromise_time'] = datetime.now()
        elif status == 'monitoring':
            self.graph.nodes[user_id]['is_monitoring'] = True
        
        self.node_status[user_id] = {
            'status': status,
            'last_updated': datetime.now(),
            'reason': reason
        }
    
    def release_isolation(self, user_id: str) -> bool:
        """
        Release isolation for a node
        
        Args:
            user_id (str): User ID to release
            
        Returns:
            bool: Success status
        """
        if user_id not in self.graph.nodes:
            return False
        
        self._set_node_status(user_id, 'normal', 'Isolation released')
        return True
    
    def mark_compromised(self, user_id: str, reason: str = ""):
        """Mark a node as compromised"""
        if user_id not in self.graph.nodes:
            return False
        
        self._set_node_status(user_id, 'compromised', reason)
        return True
    
    def get_node_status(self, user_id: str) -> Dict:
        """Get current status of a node"""
        if user_id not in self.graph.nodes:
            return {'status': 'not_found'}
        
        node = self.graph.nodes[user_id]
        return {
            'status': self.node_status[user_id]['status'],
            'role': node['role'],
            'department': node['department'],
            'criticality': node['criticality'],
            'level': node['level'],
            'is_isolated': node['is_isolated'],
            'is_compromised': node['is_compromised'],
            'is_monitoring': node['is_monitoring'],
            'last_anomaly_score': node['last_anomaly_score'],
            'isolation_time': node['isolation_time'],
            'compromise_time': node['compromise_time'],
            'last_updated': self.node_status[user_id]['last_updated']
        }
    
    def update_anomaly_score(self, user_id: str, score: float):
        """Update last anomaly score for a node"""
        if user_id in self.graph.nodes:
            self.graph.nodes[user_id]['last_anomaly_score'] = score
    
    def get_isolated_nodes(self) -> List[str]:
        """Get list of isolated nodes"""
        return [node for node in self.graph.nodes 
                if self.graph.nodes[node]['is_isolated']]
    
    def get_compromised_nodes(self) -> List[str]:
        """Get list of compromised nodes"""
        return [node for node in self.graph.nodes 
                if self.graph.nodes[node]['is_compromised']]
    
    def get_monitoring_nodes(self) -> List[str]:
        """Get list of nodes under monitoring"""
        return [node for node in self.graph.nodes 
                if self.graph.nodes[node]['is_monitoring']]
    
    def get_statistics(self) -> Dict:
        """Get hierarchy statistics"""
        total_nodes = len(self.graph.nodes)
        isolated = len(self.get_isolated_nodes())
        compromised = len(self.get_compromised_nodes())
        monitoring = len(self.get_monitoring_nodes())
        
        return {
            'total_nodes': total_nodes,
            'isolated_nodes': isolated,
            'compromised_nodes': compromised,
            'monitoring_nodes': monitoring,
            'normal_nodes': total_nodes - isolated - compromised - monitoring
        }
    
    def visualize_hierarchy(self, figsize=(12, 8), save_path=None):
        """
        Visualize the hierarchy with color-coded nodes
        
        Args:
            figsize (tuple): Figure size
            save_path (str): Path to save the figure
            
        Returns:
            matplotlib.figure.Figure
        """
        plt.figure(figsize=figsize)
        
        # Create layout
        pos = nx.spring_layout(self.graph, k=2, iterations=50)
        
        # Define colors for different statuses
        colors = []
        for node in self.graph.nodes:
            if self.graph.nodes[node]['is_compromised']:
                colors.append('purple')
            elif self.graph.nodes[node]['is_isolated']:
                colors.append('red')
            elif self.graph.nodes[node]['is_monitoring']:
                colors.append('orange')
            else:
                colors.append('green')
        
        # Draw the graph
        nx.draw(self.graph, pos, with_labels=True, node_color=colors, 
                node_size=1500, font_size=8, font_weight='bold',
                arrows=True, arrowsize=20, alpha=0.8)
        
        # Add legend
        legend_elements = [
            mpatches.Patch(color='green', label='Normal'),
            mpatches.Patch(color='orange', label='Monitoring'),
            mpatches.Patch(color='red', label='Isolated'),
            mpatches.Patch(color='purple', label='Compromised')
        ]
        plt.legend(handles=legend_elements, loc='upper right')
        
        plt.title('Corporate Hierarchy - Security Status')
        plt.axis('off')
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
        
        return plt.gcf()
    
    def export_to_json(self, filepath: str):
        """Export hierarchy to JSON format"""
        data = {
            'nodes': [],
            'edges': [],
            'isolation_history': [
                {
                    'timestamp': event['timestamp'].isoformat(),
                    'user_id': event['user_id'],
                    'level': event['level'],
                    'isolated': event['isolated'],
                    'monitored': event['monitored'],
                    'reason': event['reason']
                }
                for event in self.isolation_history
            ]
        }
        
        # Export nodes
        for node in self.graph.nodes:
            node_data = self.graph.nodes[node].copy()
            node_data['user_id'] = node
            # Convert datetime objects to strings
            if node_data.get('isolation_time'):
                node_data['isolation_time'] = node_data['isolation_time'].isoformat()
            if node_data.get('compromise_time'):
                node_data['compromise_time'] = node_data['compromise_time'].isoformat()
            data['nodes'].append(node_data)
        
        # Export edges
        for edge in self.graph.edges:
            data['edges'].append({'source': edge[0], 'target': edge[1]})
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
        
        print(f"Hierarchy exported to {filepath}")
    
    def import_from_json(self, filepath: str):
        """Import hierarchy from JSON format"""
        with open(filepath, 'r') as f:
            data = json.load(f)
        
        # Clear existing graph
        self.graph.clear()
        self.node_status.clear()
        self.isolation_history.clear()
        
        # Import nodes
        for node_data in data['nodes']:
            user_id = node_data.pop('user_id')
            self.add_node(user_id, **node_data)
        
        # Import edges
        for edge in data['edges']:
            self.add_edge(edge['source'], edge['target'])
        
        # Import isolation history
        for event in data.get('isolation_history', []):
            event['timestamp'] = datetime.fromisoformat(event['timestamp'])
            self.isolation_history.append(event)
        
        print(f"Hierarchy imported from {filepath}")

if __name__ == "__main__":
    # Test the hierarchy
    hierarchy = CorporateHierarchy()
    
    print("Default Hierarchy:")
    print(f"Total nodes: {len(hierarchy.graph.nodes)}")
    print(f"Total edges: {len(hierarchy.graph.edges)}")
    
    # Test isolation
    print("\nTesting isolation:")
    result = hierarchy.isolate_node("Accountant A", level=2, reason="Suspicious network activity")
    print(f"Isolation result: {result}")
    
    # Test statistics
    print("\nHierarchy Statistics:")
    stats = hierarchy.get_statistics()
    for key, value in stats.items():
        print(f"{key}: {value}")
    
    # Test node details
    print("\nNode Details:")
    for node in ["Accountant A", "Finance Manager"]:
        details = hierarchy.get_node_status(node)
        print(f"{node}: {details['status']}")
    
    # Visualize
    fig = hierarchy.visualize_hierarchy()
    plt.show()
    
    # Export/Import test
    hierarchy.export_to_json("hierarchy_test.json")
    
    print("\nHierarchy module test completed successfully!")
