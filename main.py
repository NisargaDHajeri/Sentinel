"""
Main Orchestrator for Corporate SOC AI System
Coordinates training, detection, and dashboard components
"""

import os
import sys
import argparse
import time
import threading
from datetime import datetime
import subprocess
import signal

# Import all modules
from data_loader import CIDSDataLoader
from autoencoder import Autoencoder, AutoencoderTrainer, prepare_data_loaders
from hierarchy import CorporateHierarchy
from dqn_env import SecurityEnvironment, SimulationEnvironment
from dqn_agent import DQNAgent
from detection_pipeline import DetectionPipeline, LiveDetectionThread
import torch

class SOCSystem:
    """
    Main SOC system orchestrator
    """
    
    def __init__(self, data_dir="./data"):
        """
        Initialize SOC system
        
        Args:
            data_dir (str): Directory containing CIC-IDS2017 data
        """
        self.data_dir = data_dir
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        print(f"Initializing SOC System...")
        print(f"Data directory: {data_dir}")
        print(f"Device: {self.device}")
        
        # System components
        self.data_loader = None
        self.hierarchy = None
        self.autoencoder = None
        self.autoencoder_trainer = None
        self.dqn_agent = None
        self.detection_pipeline = None
        self.detection_thread = None
        
        # Model paths
        self.model_paths = {
            'autoencoder': 'autoencoder_model.pth',
            'dqn': 'dqn_model.pth',
            'scaler': 'scaler.pkl',
            'threshold': 'anomaly_threshold.pkl',
            'hierarchy': 'hierarchy.json'
        }
        
        # Training flags
        self.autoencoder_trained = False
        self.dqn_trained = False
    
    def check_data_availability(self) -> bool:
        """Check if CIC-IDS2017 data is available"""
        if not os.path.exists(self.data_dir):
            print(f"Error: Data directory {self.data_dir} does not exist")
            return False
        
        # Check for data files (CSV and Parquet)
        import glob
        csv_files = glob.glob(os.path.join(self.data_dir, "*.csv"))
        parquet_files = glob.glob(os.path.join(self.data_dir, "*.parquet"))
        
        all_files = csv_files + parquet_files
        
        if not all_files:
            print(f"Error: No data files (CSV/Parquet) found in {self.data_dir}")
            print("Please download CIC-IDS2017 dataset and extract to ./data/ folder")
            return False
        
        print(f"Found {len(all_files)} data files ({len(csv_files)} CSV, {len(parquet_files)} Parquet)")
        return True
    
    def train_autoencoder(self, force_retrain=False) -> bool:
        """
        Train the autoencoder model
        
        Args:
            force_retrain (bool): Force retraining even if model exists
            
        Returns:
            bool: Training success
        """
        model_path = self.model_paths['autoencoder']
        
        if not force_retrain and os.path.exists(model_path):
            print(f"Autoencoder model already exists at {model_path}")
            print("Use --force-retrain to retrain")
            self.autoencoder_trained = True
            return True
        
        print("Training Autoencoder...")
        
        try:
            # Load data
            if self.data_loader is None:
                self.data_loader = CIDSDataLoader(self.data_dir)
            
            day_data = self.data_loader.load_data()
            X_train, X_val, X_test, y_test = self.data_loader.prepare_training_data(day_data)
            
            # Create data loaders
            train_loader, val_loader, input_dim = prepare_data_loaders(X_train, X_val, batch_size=32)
            
            # Create and train autoencoder
            self.autoencoder = Autoencoder(input_dim=input_dim, encoding_dims=[32, 8])
            self.autoencoder_trainer = AutoencoderTrainer(self.autoencoder, self.device)
            
            # Train the model
            history = self.autoencoder_trainer.train(train_loader, val_loader, epochs=50)
            
            # Calculate and save threshold
            val_errors = self.autoencoder_trainer.calculate_reconstruction_errors(val_loader)
            threshold = self.autoencoder_trainer.set_threshold(val_errors)
            
            # Save models and components
            self.autoencoder_trainer.save_model(model_path)
            self.data_loader.save_scaler(self.model_paths['scaler'])
            
            import joblib
            joblib.dump(threshold, self.model_paths['threshold'])
            
            print("Autoencoder training completed successfully!")
            self.autoencoder_trained = True
            return True
            
        except Exception as e:
            print(f"Error training autoencoder: {str(e)}")
            return False
    
    def train_dqn(self, force_retrain=False) -> bool:
        """
        Train the DQN agent
        
        Args:
            force_retrain (bool): Force retraining even if model exists
            
        Returns:
            bool: Training success
        """
        model_path = self.model_paths['dqn']
        
        if not force_retrain and os.path.exists(model_path):
            print(f"DQN model already exists at {model_path}")
            print("Use --force-retrain to retrain")
            self.dqn_trained = True
            return True
        
        if not self.autoencoder_trained:
            print("Error: Autoencoder must be trained first")
            return False
        
        print("Training DQN Agent...")
        
        try:
            # Create hierarchy
            if self.hierarchy is None:
                self.hierarchy = CorporateHierarchy()
            
            # Create environment
            env = SecurityEnvironment(self.hierarchy, max_steps=1000)
            
            # Create DQN agent
            state_dim = env.observation_space.shape[0]
            action_dim = env.action_space.n
            
            self.dqn_agent = DQNAgent(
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
                device=self.device
            )
            
            # Train the agent
            self.dqn_agent.train(env, num_episodes=1000, max_steps_per_episode=1000)
            
            # Evaluate the agent
            eval_stats = self.dqn_agent.evaluate(env, num_episodes=100)
            
            # Save the model
            self.dqn_agent.save_model(model_path)
            
            print("DQN training completed successfully!")
            print(f"Evaluation - Mean Reward: {eval_stats['mean_reward']:.2f}")
            
            self.dqn_trained = True
            return True
            
        except Exception as e:
            print(f"Error training DQN: {str(e)}")
            return False
    
    def initialize_detection_pipeline(self) -> bool:
        """Initialize the detection pipeline"""
        try:
            self.detection_pipeline = DetectionPipeline(
                autoencoder_model_path=self.model_paths['autoencoder'],
                dqn_model_path=self.model_paths['dqn'],
                scaler_path=self.model_paths['scaler'],
                threshold_path=self.model_paths['threshold'],
                hierarchy_path=self.model_paths['hierarchy']
            )
            
            print("Detection pipeline initialized successfully!")
            return True
            
        except Exception as e:
            print(f"Error initializing detection pipeline: {str(e)}")
            return False
    
    def launch_dashboard(self, port=8501):
        """Launch Streamlit dashboard"""
        print(f"Launching dashboard on port {port}...")
        
        try:
            # Run streamlit in a subprocess
            cmd = [
                sys.executable, "-m", "streamlit", "run", 
                "dashboard.py", "--server.port", str(port),
                "--server.headless", "true"
            ]
            
            process = subprocess.Popen(cmd)
            
            print(f"Dashboard launched at http://localhost:{port}")
            print("Press Ctrl+C to stop the dashboard")
            
            # Wait for the process
            process.wait()
            
        except KeyboardInterrupt:
            print("\nStopping dashboard...")
            process.terminate()
        except Exception as e:
            print(f"Error launching dashboard: {str(e)}")
    
    def run_simulation(self, duration=300, event_rate=2.0):
        """
        Run detection simulation
        
        Args:
            duration (int): Simulation duration in seconds
            event_rate (float): Events per second
        """
        if not self.detection_pipeline:
            print("Error: Detection pipeline not initialized")
            return
        
        print(f"Running simulation for {duration} seconds at {event_rate} events/sec")
        
        # Create and start detection thread
        self.detection_thread = LiveDetectionThread(self.detection_pipeline, event_rate)
        self.detection_thread.start()
        
        try:
            # Run for specified duration
            time.sleep(duration)
            
            # Stop the thread
            self.detection_thread.stop()
            self.detection_thread.join()
            
            # Print final statistics
            stats = self.detection_pipeline.get_statistics()
            print("\nSimulation Results:")
            print(f"Total events processed: {stats['total_events']}")
            print(f"Anomalies detected: {stats['anomalies_detected']}")
            print(f"Actions taken: {stats['actions_taken']}")
            print(f"False positives: {stats['false_positives']}")
            print(f"True positives: {stats['true_positives']}")
            
        except KeyboardInterrupt:
            print("\nSimulation stopped by user")
            if self.detection_thread:
                self.detection_thread.stop()
                self.detection_thread.join()
    
    def run_full_pipeline(self):
        """Run the complete SOC system pipeline"""
        print("=== Corporate SOC AI System - Full Pipeline ===")
        
        # Step 1: Check data availability
        if not self.check_data_availability():
            return False
        
        # Step 2: Train autoencoder
        print("\n--- Step 1: Training Autoencoder ---")
        if not self.train_autoencoder():
            return False
        
        # Step 3: Train DQN
        print("\n--- Step 2: Training DQN Agent ---")
        if not self.train_dqn():
            return False
        
        # Step 4: Initialize detection pipeline
        print("\n--- Step 3: Initializing Detection Pipeline ---")
        if not self.initialize_detection_pipeline():
            return False
        
        # Step 5: Run simulation
        print("\n--- Step 4: Running Simulation ---")
        self.run_simulation(duration=60, event_rate=2.0)
        
        # Step 6: Launch dashboard
        print("\n--- Step 5: Launching Dashboard ---")
        self.launch_dashboard()
        
        return True
    
    def cleanup(self):
        """Clean up resources"""
        if self.detection_thread and self.detection_thread.is_alive():
            self.detection_thread.stop()
            self.detection_thread.join()

def signal_handler(signum, frame):
    """Handle shutdown signals"""
    print("\nShutting down SOC system...")
    if hasattr(signal_handler, 'soc_system'):
        signal_handler.soc_system.cleanup()
    sys.exit(0)

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='Corporate SOC AI System')
    parser.add_argument('--data-dir', default='./data', 
                       help='Directory containing CIC-IDS2017 data')
    parser.add_argument('--train-autoencoder', action='store_true',
                       help='Train autoencoder only')
    parser.add_argument('--train-dqn', action='store_true',
                       help='Train DQN only')
    parser.add_argument('--force-retrain', action='store_true',
                       help='Force retraining of models')
    parser.add_argument('--dashboard-only', action='store_true',
                       help='Launch dashboard only')
    parser.add_argument('--simulate', action='store_true',
                       help='Run simulation only')
    parser.add_argument('--simulate-duration', type=int, default=300,
                       help='Simulation duration in seconds')
    parser.add_argument('--event-rate', type=float, default=2.0,
                       help='Events per second for simulation')
    parser.add_argument('--port', type=int, default=8501,
                       help='Dashboard port')
    
    args = parser.parse_args()
    
    # Create SOC system
    soc_system = SOCSystem(args.data_dir)
    
    # Register signal handler
    signal_handler.soc_system = soc_system
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    try:
        if args.dashboard_only:
            # Launch dashboard only
            if not soc_system.initialize_detection_pipeline():
                print("Error: Could not initialize detection pipeline")
                return
            
            soc_system.launch_dashboard(args.port)
            
        elif args.train_autoencoder:
            # Train autoencoder only
            soc_system.train_autoencoder(args.force_retrain)
            
        elif args.train_dqn:
            # Train DQN only
            soc_system.train_dqn(args.force_retrain)
            
        elif args.simulate:
            # Run simulation only
            if not soc_system.initialize_detection_pipeline():
                print("Error: Could not initialize detection pipeline")
                return
            
            soc_system.run_simulation(args.simulate_duration, args.event_rate)
            
        else:
            # Run full pipeline
            soc_system.run_full_pipeline()
    
    except Exception as e:
        print(f"Error: {str(e)}")
        import traceback
        traceback.print_exc()
    
    finally:
        soc_system.cleanup()

if __name__ == "__main__":
    main()
