"""
Custom OpenAI Gym Environment for DQN Security Agent
Defines state space, action space, and reward structure
"""

import gym
from gym import spaces
import numpy as np
import random
from typing import Dict, List, Tuple, Any
from hierarchy import CorporateHierarchy
import pandas as pd

class SecurityEnvironment(gym.Env):
    """
    Custom environment for training DQN security agent
    
    State: [anomaly_score, user_role_encoded, criticality, recent_alert_rate, hierarchical_distance]
    Actions: 0=log only, 1=isolate node, 2=isolate node + direct reports, 3=isolate subtree, 4=escalate
    """
    
    def __init__(self, hierarchy: CorporateHierarchy, max_steps=1000):
        """
        Initialize the security environment
        
        Args:
            hierarchy (CorporateHierarchy): Corporate hierarchy object
            max_steps (int): Maximum steps per episode
        """
        super(SecurityEnvironment, self).__init__()
        
        self.hierarchy = hierarchy
        self.max_steps = max_steps
        self.current_step = 0
        
        # Define action space: 5 possible actions
        # 0: Log only
        # 1: Isolate node only
        # 2: Isolate node + direct reports
        # 3: Isolate subtree (node + manager + all reports)
        # 4: Escalate to SOC
        self.action_space = spaces.Discrete(5)
        
        # Define observation space
        # [anomaly_score, user_role_encoded, criticality, recent_alert_rate, hierarchical_distance]
        self.observation_space = spaces.Box(
            low=np.array([0.0, 0.0, 0.0, 0.0, 0.0]),
            high=np.array([1.0, 1.0, 1.0, 1.0, 10.0]),
            dtype=np.float32
        )
        
        # Role encoding mapping
        self.role_encoding = {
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
        
        # Episode tracking
        self.episode_reward = 0
        self.total_attacks_stopped = 0
        self.false_positives = 0
        self.missed_attacks = 0
        
        # Alert history for recent_alert_rate calculation
        self.alert_history = []
        self.alert_window = 10  # Consider last 10 alerts
        
        # Current event data
        self.current_user = None
        self.current_anomaly_score = 0
        self.is_real_attack = False
        
        # Available users for simulation
        self.available_users = list(hierarchy.graph.nodes)
        
    def reset(self):
        """Reset the environment for a new episode"""
        self.current_step = 0
        self.episode_reward = 0
        self.alert_history = []
        
        # Reset hierarchy (release isolations)
        for user_id in self.hierarchy.get_isolated_nodes():
            self.hierarchy.release_isolation(user_id)
        
        return self._get_observation()
    
    def step(self, action: int) -> Tuple[np.ndarray, float, bool, Dict[str, Any]]:
        """
        Execute one step in the environment
        
        Args:
            action (int): Action to take
            
        Returns:
            tuple: (observation, reward, done, info)
        """
        self.current_step += 1
        
        # Calculate reward based on action and current state
        reward = self._calculate_reward(action)
        self.episode_reward += reward
        
        # Execute the action
        self._execute_action(action)
        
        # Get new observation
        observation = self._get_observation()
        
        # Check if episode is done
        done = self.current_step >= self.max_steps
        
        # Additional info
        info = {
            'episode_reward': self.episode_reward,
            'current_user': self.current_user,
            'is_real_attack': self.is_real_attack,
            'action_taken': action,
            'total_attacks_stopped': self.total_attacks_stopped,
            'false_positives': self.false_positives,
            'missed_attacks': self.missed_attacks
        }
        
        return observation, reward, done, info
    
    def _get_observation(self) -> np.ndarray:
        """Get current observation state"""
        # Select a random user for the current event
        self.current_user = random.choice(self.available_users)
        
        # Generate random anomaly score (in real scenario, this comes from autoencoder)
        # For training, we simulate both benign and attack scenarios
        self.is_real_attack = random.random() < 0.3  # 30% chance of real attack
        
        if self.is_real_attack:
            # Higher anomaly scores for attacks
            self.current_anomaly_score = random.uniform(0.7, 1.0)
        else:
            # Lower anomaly scores for benign activity
            self.current_anomaly_score = random.uniform(0.0, 0.6)
        
        # Get user attributes
        user_data = self.hierarchy.get_node_status(self.current_user)
        user_role = user_data['role']
        criticality = user_data['criticality'] / 10.0  # Normalize to 0-1
        
        # Encode user role
        role_encoded = self.role_encoding.get(user_role, 0.0)
        
        # Calculate recent alert rate
        recent_alert_rate = self._calculate_recent_alert_rate()
        
        # Calculate hierarchical distance to manager
        hierarchical_distance = self._calculate_hierarchical_distance()
        
        # Construct observation
        observation = np.array([
            self.current_anomaly_score,
            role_encoded,
            criticality,
            recent_alert_rate,
            hierarchical_distance
        ], dtype=np.float32)
        
        # Update alert history
        self.alert_history.append({
            'user': self.current_user,
            'score': self.current_anomaly_score,
            'is_attack': self.is_real_attack
        })
        
        # Keep only recent alerts
        if len(self.alert_history) > self.alert_window:
            self.alert_history = self.alert_history[-self.alert_window:]
        
        return observation
    
    def _calculate_recent_alert_rate(self) -> float:
        """Calculate rate of recent alerts"""
        if len(self.alert_history) < 2:
            return 0.0
        
        # Count alerts in recent window
        recent_alerts = len([alert for alert in self.alert_history[-5:] if alert['score'] > 0.5])
        return min(recent_alerts / 5.0, 1.0)
    
    def _calculate_hierarchical_distance(self) -> float:
        """Calculate hierarchical distance to manager"""
        manager = self.hierarchy.get_manager(self.current_user)
        if manager is None:
            return 0.0  # Top level
        
        distance = self.hierarchy.get_hierarchical_distance(manager, self.current_user)
        return float(distance)
    
    def _calculate_reward(self, action: int) -> float:
        """
        Calculate reward based on action effectiveness
        
        Reward structure:
        +100 for stopping real attack
        -50 for false positive
        -10 for missed attack
        -1 per action (to encourage efficiency)
        """
        reward = -1  # Base cost for any action
        
        if self.is_real_attack:
            # This is a real attack
            if action == 0:  # Log only
                reward -= 10  # Missed attack penalty
                self.missed_attacks += 1
            elif action in [1, 2, 3]:  # Isolation actions
                reward += 100  # Successfully stopped attack
                self.total_attacks_stopped += 1
                # Bonus for appropriate isolation level
                criticality = self.hierarchy.get_criticality_score(self.current_user)
                reward += criticality * 20  # Higher reward for high-value targets
            elif action == 4:  # Escalate
                reward += 50  # Partial credit for escalation
                self.total_attacks_stopped += 0.5
        else:
            # This is a false alarm (benign activity)
            if action == 0:  # Log only - correct for benign
                reward += 10  # Correctly identified as benign
            elif action in [1, 2, 3]:  # Isolation actions - false positive
                reward -= 50  # False positive penalty
                self.false_positives += 1
            elif action == 4:  # Escalate - minor false positive
                reward -= 20  # Minor false positive penalty
                self.false_positives += 0.5
        
        return reward
    
    def _execute_action(self, action: int):
        """Execute the chosen action"""
        if action == 0:
            # Log only
            pass  # No state change
        elif action == 1:
            # Isolate node only
            self.hierarchy.isolate_node(self.current_user, level=1, 
                                       reason=f"DQN action {action}: High anomaly score")
        elif action == 2:
            # Isolate node + direct reports
            self.hierarchy.isolate_node(self.current_user, level=2, 
                                       reason=f"DQN action {action}: High anomaly score")
        elif action == 3:
            # Isolate subtree
            self.hierarchy.isolate_node(self.current_user, level=3, 
                                       reason=f"DQN action {action}: High anomaly score")
        elif action == 4:
            # Escalate to SOC
            # In a real system, this would trigger SOC notification
            pass
    
    def render(self, mode='human'):
        """Render the environment state"""
        if mode == 'human':
            print(f"Step: {self.current_step}")
            print(f"Current User: {self.current_user}")
            print(f"Anomaly Score: {self.current_anomaly_score:.3f}")
            print(f"Is Real Attack: {self.is_real_attack}")
            print(f"Episode Reward: {self.episode_reward}")
            print(f"Attacks Stopped: {self.total_attacks_stopped}")
            print(f"False Positives: {self.false_positives}")
            print(f"Missed Attacks: {self.missed_attacks}")
            print("-" * 50)
    
    def get_action_meanings(self) -> List[str]:
        """Get human-readable action meanings"""
        return [
            "Log only",
            "Isolate node only",
            "Isolate node + direct reports", 
            "Isolate subtree (node + manager + all reports)",
            "Escalate to SOC"
        ]
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get environment statistics"""
        return {
            'total_episodes': getattr(self, 'total_episodes', 0),
            'total_attacks_stopped': self.total_attacks_stopped,
            'total_false_positives': self.false_positives,
            'total_missed_attacks': self.missed_attacks,
            'average_reward': getattr(self, 'total_reward', 0) / max(getattr(self, 'total_episodes', 1), 1)
        }

class SimulationEnvironment(SecurityEnvironment):
    """
    Extended environment for simulation with real attack patterns
    """
    
    def __init__(self, hierarchy: CorporateHierarchy, attack_data: List[Dict], max_steps=1000):
        """
        Initialize simulation environment with attack data
        
        Args:
            hierarchy (CorporateHierarchy): Corporate hierarchy object
            attack_data (List[Dict]): List of attack scenarios
            max_steps (int): Maximum steps per episode
        """
        super().__init__(hierarchy, max_steps)
        self.attack_data = attack_data
        self.current_attack_index = 0
        self.attack_patterns = self._prepare_attack_patterns()
    
    def _prepare_attack_patterns(self) -> List[Dict]:
        """Prepare attack patterns from data"""
        patterns = []
        
        for attack in self.attack_data:
            pattern = {
                'user': attack.get('user', random.choice(self.available_users)),
                'anomaly_score': attack.get('anomaly_score', random.uniform(0.7, 1.0)),
                'is_attack': True,
                'attack_type': attack.get('attack_type', 'Unknown'),
                'severity': attack.get('severity', 'medium')
            }
            patterns.append(pattern)
        
        return patterns
    
    def _get_observation(self) -> np.ndarray:
        """Get observation using attack patterns"""
        if self.current_attack_index < len(self.attack_patterns):
            # Use attack pattern
            pattern = self.attack_patterns[self.current_attack_index]
            self.current_user = pattern['user']
            self.current_anomaly_score = pattern['anomaly_score']
            self.is_real_attack = pattern['is_attack']
            self.current_attack_index += 1
        else:
            # Use random benign activity
            self.current_user = random.choice(self.available_users)
            self.current_anomaly_score = random.uniform(0.0, 0.4)
            self.is_real_attack = False
        
        # Rest of the observation calculation remains the same
        user_data = self.hierarchy.get_node_status(self.current_user)
        user_role = user_data['role']
        criticality = user_data['criticality'] / 10.0
        role_encoded = self.role_encoding.get(user_role, 0.0)
        recent_alert_rate = self._calculate_recent_alert_rate()
        hierarchical_distance = self._calculate_hierarchical_distance()
        
        observation = np.array([
            self.current_anomaly_score,
            role_encoded,
            criticality,
            recent_alert_rate,
            hierarchical_distance
        ], dtype=np.float32)
        
        # Update alert history
        self.alert_history.append({
            'user': self.current_user,
            'score': self.current_anomaly_score,
            'is_attack': self.is_real_attack
        })
        
        if len(self.alert_history) > self.alert_window:
            self.alert_history = self.alert_history[-self.alert_window:]
        
        return observation
    
    def reset(self):
        """Reset simulation environment"""
        super().reset()
        self.current_attack_index = 0
        return self._get_observation()

if __name__ == "__main__":
    # Test the environment
    from hierarchy import CorporateHierarchy
    
    # Create hierarchy
    hierarchy = CorporateHierarchy()
    
    # Create environment
    env = SecurityEnvironment(hierarchy)
    
    print("Environment Info:")
    print(f"Action Space: {env.action_space}")
    print(f"Observation Space: {env.observation_space}")
    print(f"Action Meanings: {env.get_action_meanings()}")
    
    # Test a few episodes
    for episode in range(3):
        print(f"\n=== Episode {episode + 1} ===")
        obs = env.reset()
        done = False
        total_reward = 0
        
        while not done:
            # Random action for testing
            action = env.action_space.sample()
            obs, reward, done, info = env.step(action)
            total_reward += reward
            
            if episode == 0:  # Show details for first episode
                env.render()
        
        print(f"Episode {episode + 1} Total Reward: {total_reward}")
    
    print("\nEnvironment test completed successfully!")
