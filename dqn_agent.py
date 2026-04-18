"""
Deep Q-Network (DQN) Agent for Security Response
Implements experience replay, epsilon-greedy exploration, and target network
"""

import torch
import torch.nn as nn
import torch.optim as optim
import torch.nn.functional as F
import numpy as np
import random
from collections import deque, namedtuple
import matplotlib.pyplot as plt
from typing import List, Tuple, Optional
import os

# Experience tuple for replay buffer
Experience = namedtuple('Experience', 
                       ['state', 'action', 'reward', 'next_state', 'done'])

class DQNetwork(nn.Module):
    """
    Deep Q-Network architecture
    """
    
    def __init__(self, state_dim: int, action_dim: int, hidden_dims: List[int] = [128, 64, 32]):
        """
        Initialize DQN
        
        Args:
            state_dim (int): Dimension of state space
            action_dim (int): Dimension of action space
            hidden_dims (List[int]): Hidden layer dimensions
        """
        super(DQNetwork, self).__init__()
        
        layers = []
        prev_dim = state_dim
        
        # Hidden layers
        for hidden_dim in hidden_dims:
            layers.append(nn.Linear(prev_dim, hidden_dim))
            layers.append(nn.ReLU())
            layers.append(nn.Dropout(0.2))
            prev_dim = hidden_dim
        
        # Output layer
        layers.append(nn.Linear(prev_dim, action_dim))
        
        self.network = nn.Sequential(*layers)
    
    def forward(self, x):
        """Forward pass"""
        return self.network(x)

class ReplayBuffer:
    """
    Experience replay buffer for DQN training
    """
    
    def __init__(self, capacity: int = 10000):
        """
        Initialize replay buffer
        
        Args:
            capacity (int): Maximum number of experiences to store
        """
        self.buffer = deque(maxlen=capacity)
    
    def push(self, state, action, reward, next_state, done):
        """Add experience to buffer"""
        experience = Experience(state, action, reward, next_state, done)
        self.buffer.append(experience)
    
    def sample(self, batch_size: int) -> List[Experience]:
        """Sample random experiences from buffer"""
        return random.sample(self.buffer, batch_size)
    
    def __len__(self):
        """Get current buffer size"""
        return len(self.buffer)

class DQNAgent:
    """
    DQN Agent with experience replay and target network
    """
    
    def __init__(self, 
                 state_dim: int,
                 action_dim: int,
                 learning_rate: float = 0.001,
                 gamma: float = 0.95,
                 epsilon_start: float = 1.0,
                 epsilon_end: float = 0.01,
                 epsilon_decay: float = 0.995,
                 target_update_freq: int = 1000,
                 batch_size: int = 64,
                 buffer_size: int = 10000,
                 device: str = 'cpu'):
        """
        Initialize DQN Agent
        
        Args:
            state_dim (int): State space dimension
            action_dim (int): Action space dimension
            learning_rate (float): Learning rate for optimizer
            gamma (float): Discount factor
            epsilon_start (float): Starting exploration rate
            epsilon_end (float): Final exploration rate
            epsilon_decay (float): Epsilon decay rate
            target_update_freq (int): Frequency of target network updates
            batch_size (int): Training batch size
            buffer_size (int): Experience replay buffer size
            device (str): Device for training
        """
        self.state_dim = state_dim
        self.action_dim = action_dim
        self.gamma = gamma
        self.epsilon_start = epsilon_start
        self.epsilon_end = epsilon_end
        self.epsilon_decay = epsilon_decay
        self.epsilon = epsilon_start
        self.target_update_freq = target_update_freq
        self.batch_size = batch_size
        self.device = device
        
        # Initialize networks
        self.q_network = DQNetwork(state_dim, action_dim).to(device)
        self.target_network = DQNetwork(state_dim, action_dim).to(device)
        self.optimizer = optim.Adam(self.q_network.parameters(), lr=learning_rate)
        
        # Initialize target network weights
        self.update_target_network()
        
        # Experience replay buffer
        self.replay_buffer = ReplayBuffer(buffer_size)
        
        # Training statistics
        self.training_step = 0
        self.episode_rewards = []
        self.losses = []
        self.q_values = []
        
    def select_action(self, state: np.ndarray, training: bool = True) -> int:
        """
        Select action using epsilon-greedy policy
        
        Args:
            state (np.ndarray): Current state
            training (bool): Whether in training mode
            
        Returns:
            int: Selected action
        """
        if training and random.random() < self.epsilon:
            # Explore: random action
            return random.randrange(self.action_dim)
        else:
            # Exploit: best action from Q-network
            with torch.no_grad():
                state_tensor = torch.FloatTensor(state).unsqueeze(0).to(self.device)
                q_values = self.q_network(state_tensor)
                return q_values.argmax().item()
    
    def store_experience(self, state, action, reward, next_state, done):
        """Store experience in replay buffer"""
        self.replay_buffer.push(state, action, reward, next_state, done)
    
    def train_step(self) -> Optional[float]:
        """
        Perform one training step
        
        Returns:
            Optional[float]: Training loss
        """
        if len(self.replay_buffer) < self.batch_size:
            return None
        
        # Sample batch from replay buffer
        experiences = self.replay_buffer.sample(self.batch_size)
        
        # Convert to tensors
        states = torch.FloatTensor([e.state for e in experiences]).to(self.device)
        actions = torch.LongTensor([e.action for e in experiences]).to(self.device)
        rewards = torch.FloatTensor([e.reward for e in experiences]).to(self.device)
        next_states = torch.FloatTensor([e.next_state for e in experiences]).to(self.device)
        dones = torch.BoolTensor([e.done for e in experiences]).to(self.device)
        
        # Get current Q-values
        current_q_values = self.q_network(states).gather(1, actions.unsqueeze(1))
        
        # Get next Q-values from target network
        next_q_values = self.target_network(next_states).max(1)[0].detach()
        target_q_values = rewards + (self.gamma * next_q_values * ~dones)
        
        # Calculate loss
        loss = F.mse_loss(current_q_values.squeeze(), target_q_values)
        
        # Optimize the model
        self.optimizer.zero_grad()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(self.q_network.parameters(), 1.0)
        self.optimizer.step()
        
        # Update target network
        self.training_step += 1
        if self.training_step % self.target_update_freq == 0:
            self.update_target_network()
        
        # Decay epsilon
        if self.epsilon > self.epsilon_end:
            self.epsilon *= self.epsilon_decay
        
        # Record statistics
        self.losses.append(loss.item())
        self.q_values.append(current_q_values.mean().item())
        
        return loss.item()
    
    def update_target_network(self):
        """Update target network with current network weights"""
        self.target_network.load_state_dict(self.q_network.state_dict())
    
    def train(self, env, num_episodes: int = 1000, max_steps_per_episode: int = 1000):
        """
        Train the DQN agent
        
        Args:
            env: Training environment
            num_episodes (int): Number of training episodes
            max_steps_per_episode (int): Maximum steps per episode
        """
        print("Starting DQN training...")
        
        for episode in range(num_episodes):
            state = env.reset()
            episode_reward = 0
            
            for step in range(max_steps_per_episode):
                # Select and perform action
                action = self.select_action(state, training=True)
                next_state, reward, done, info = env.step(action)
                
                # Store experience
                self.store_experience(state, action, reward, next_state, done)
                
                # Train the agent
                loss = self.train_step()
                
                state = next_state
                episode_reward += reward
                
                if done:
                    break
            
            # Record episode statistics
            self.episode_rewards.append(episode_reward)
            
            # Print progress
            if (episode + 1) % 100 == 0:
                avg_reward = np.mean(self.episode_rewards[-100:])
                avg_loss = np.mean(self.losses[-100:]) if self.losses else 0
                current_epsilon = self.epsilon
                
                print(f"Episode {episode + 1}/{num_episodes}")
                print(f"Average Reward (last 100): {avg_reward:.2f}")
                print(f"Average Loss (last 100): {avg_loss:.4f}")
                print(f"Epsilon: {current_epsilon:.4f}")
                print("-" * 50)
        
        print("Training completed!")
    
    def evaluate(self, env, num_episodes: int = 100) -> dict:
        """
        Evaluate the trained agent
        
        Args:
            env: Evaluation environment
            num_episodes (int): Number of evaluation episodes
            
        Returns:
            dict: Evaluation statistics
        """
        print("Evaluating DQN agent...")
        
        total_rewards = []
        total_steps = []
        actions_taken = {i: 0 for i in range(self.action_dim)}
        
        for episode in range(num_episodes):
            state = env.reset()
            episode_reward = 0
            steps = 0
            
            while True:
                # Select action (no exploration)
                action = self.select_action(state, training=False)
                next_state, reward, done, info = env.step(action)
                
                actions_taken[action] += 1
                episode_reward += reward
                steps += 1
                state = next_state
                
                if done:
                    break
            
            total_rewards.append(episode_reward)
            total_steps.append(steps)
        
        # Calculate statistics
        stats = {
            'mean_reward': np.mean(total_rewards),
            'std_reward': np.std(total_rewards),
            'mean_steps': np.mean(total_steps),
            'action_distribution': actions_taken,
            'total_episodes': num_episodes
        }
        
        print("Evaluation Results:")
        print(f"Mean Reward: {stats['mean_reward']:.2f} ± {stats['std_reward']:.2f}")
        print(f"Mean Steps: {stats['mean_steps']:.2f}")
        print("Action Distribution:")
        for action, count in actions_taken.items():
            print(f"  Action {action}: {count} times ({count/sum(actions_taken.values())*100:.1f}%)")
        
        return stats
    
    def save_model(self, filepath: str):
        """Save the trained model"""
        torch.save({
            'q_network_state_dict': self.q_network.state_dict(),
            'target_network_state_dict': self.target_network.state_dict(),
            'optimizer_state_dict': self.optimizer.state_dict(),
            'epsilon': self.epsilon,
            'training_step': self.training_step,
            'episode_rewards': self.episode_rewards,
            'losses': self.losses,
            'q_values': self.q_values
        }, filepath)
        print(f"Model saved to {filepath}")
    
    def load_model(self, filepath: str):
        """Load a trained model"""
        checkpoint = torch.load(filepath, map_location=self.device)
        
        self.q_network.load_state_dict(checkpoint['q_network_state_dict'])
        self.target_network.load_state_dict(checkpoint['target_network_state_dict'])
        self.optimizer.load_state_dict(checkpoint['optimizer_state_dict'])
        self.epsilon = checkpoint.get('epsilon', self.epsilon_end)
        self.training_step = checkpoint.get('training_step', 0)
        self.episode_rewards = checkpoint.get('episode_rewards', [])
        self.losses = checkpoint.get('losses', [])
        self.q_values = checkpoint.get('q_values', [])
        
        print(f"Model loaded from {filepath}")
    
    def plot_training_progress(self, save_path: str = None):
        """Plot training progress"""
        fig, axes = plt.subplots(2, 2, figsize=(15, 10))
        
        # Episode rewards
        if self.episode_rewards:
            axes[0, 0].plot(self.episode_rewards)
            axes[0, 0].set_title('Episode Rewards')
            axes[0, 0].set_xlabel('Episode')
            axes[0, 0].set_ylabel('Reward')
            axes[0, 0].grid(True)
            
            # Moving average
            if len(self.episode_rewards) > 100:
                moving_avg = np.convolve(self.episode_rewards, np.ones(100)/100, mode='valid')
                axes[0, 0].plot(range(99, len(self.episode_rewards)), moving_avg, 'r-', label='100-episode average')
                axes[0, 0].legend()
        
        # Training loss
        if self.losses:
            axes[0, 1].plot(self.losses)
            axes[0, 1].set_title('Training Loss')
            axes[0, 1].set_xlabel('Training Step')
            axes[0, 1].set_ylabel('Loss')
            axes[0, 1].grid(True)
        
        # Q-values
        if self.q_values:
            axes[1, 0].plot(self.q_values)
            axes[1, 0].set_title('Average Q-Values')
            axes[1, 0].set_xlabel('Training Step')
            axes[1, 0].set_ylabel('Q-Value')
            axes[1, 0].grid(True)
        
        # Epsilon decay
        epsilon_history = []
        eps = self.epsilon_start
        for _ in range(len(self.episode_rewards)):
            epsilon_history.append(eps)
            if eps > self.epsilon_end:
                eps *= self.epsilon_decay
        
        axes[1, 1].plot(epsilon_history)
        axes[1, 1].set_title('Epsilon (Exploration Rate)')
        axes[1, 1].set_xlabel('Episode')
        axes[1, 1].set_ylabel('Epsilon')
        axes[1, 1].grid(True)
        
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
        
        plt.show()
    
    def get_action_explanation(self, state: np.ndarray, action: int) -> str:
        """
        Get explanation for why an action was chosen
        
        Args:
            state (np.ndarray): Current state
            action (int): Chosen action
            
        Returns:
            str: Explanation
        """
        action_meanings = [
            "Log only - Low risk detected",
            "Isolate node only - Moderate risk, contained threat",
            "Isolate node + direct reports - High risk, potential lateral movement",
            "Isolate subtree - Critical risk, widespread compromise",
            "Escalate to SOC - Uncertain or high-impact threat"
        ]
        
        with torch.no_grad():
            state_tensor = torch.FloatTensor(state).unsqueeze(0).to(self.device)
            q_values = self.q_network(state_tensor)
            q_values = q_values.cpu().numpy().flatten()
        
        explanation = f"Action: {action_meanings[action]}\n"
        explanation += f"Q-values: {q_values}\n"
        explanation += f"Selected action has highest Q-value: {q_values[action]:.3f}\n"
        
        # Add state-based reasoning
        anomaly_score = state[0]
        criticality = state[2]
        
        if anomaly_score > 0.8:
            explanation += "High anomaly score contributed to aggressive action"
        elif criticality > 0.7:
            explanation += "High user criticality influenced defensive action"
        else:
            explanation += "Moderate risk factors led to measured response"
        
        return explanation

if __name__ == "__main__":
    # Test the DQN agent
    from dqn_env import SecurityEnvironment
    from hierarchy import CorporateHierarchy
    
    # Set device
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    print(f"Using device: {device}")
    
    # Create environment and agent
    hierarchy = CorporateHierarchy()
    env = SecurityEnvironment(hierarchy)
    
    state_dim = env.observation_space.shape[0]
    action_dim = env.action_space.n
    
    agent = DQNAgent(
        state_dim=state_dim,
        action_dim=action_dim,
        learning_rate=0.001,
        gamma=0.95,
        epsilon_start=1.0,
        epsilon_end=0.01,
        epsilon_decay=0.995,
        target_update_freq=1000,
        batch_size=64,
        buffer_size=10000,
        device=device
    )
    
    print("DQN Agent created successfully!")
    print(f"State dimension: {state_dim}")
    print(f"Action dimension: {action_dim}")
    print(f"Device: {device}")
    
    # Test a few training steps
    state = env.reset()
    action = agent.select_action(state)
    next_state, reward, done, info = env.step(action)
    
    print(f"Test step: State shape {state.shape}, Action {action}, Reward {reward}")
    
    print("\nDQN agent test completed successfully!")
