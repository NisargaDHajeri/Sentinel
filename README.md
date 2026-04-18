# Corporate SOC AI Threat Dashboard

A comprehensive cybersecurity SOC dashboard powered by a two-tier AI model (Autoencoder + DQN) for detecting novel attacks and autonomously blocking hierarchical nodes in corporate networks.

## Overview

This system uses deep learning to detect anomalous network traffic patterns and automatically implements hierarchical containment strategies based on corporate organizational structure. It combines unsupervised anomaly detection with reinforcement learning for intelligent security response.

## Architecture

### Two-Tier AI Model
1. **Autoencoder (78×32×8×32×78)**: Trained on benign network traffic to detect anomalies
2. **Deep Q-Network (DQN)**: Reinforcement learning agent for optimal security response decisions

### Key Components
- **Data Loader**: Processes CIC-IDS2017 dataset for training and simulation
- **Corporate Hierarchy**: NetworkX graph representing organizational structure
- **Detection Pipeline**: Real-time inference and response coordination
- **Interactive Dashboard**: Streamlit-based SOC monitoring interface

## Features

### Anomaly Detection
- Reconstruction error-based anomaly detection
- 99.9th percentile thresholding on benign data
- Real-time scoring of network events

### Hierarchical Response
- **Level 1**: Isolate individual node
- **Level 2**: Isolate node + direct reports  
- **Level 3**: Isolate entire subtree (node + manager + all reports)
- **Level 4**: Escalate to SOC team

### Dashboard Interface
- **Hierarchy Tree**: Interactive organizational chart with color-coded security status
- **Real-time Alerts**: Live alert feed with explanations and playbooks
- **Node Details**: Comprehensive user information and recent activity
- **Timeline Charts**: Anomaly score visualization over time
- **Control Panel**: Manual overrides and system controls

## Installation

### Prerequisites
- Python 3.8+
- CUDA-compatible GPU (optional, for faster training)

### Setup Steps

1. **Clone and Setup Environment**
```bash
git clone <repository-url>
cd corporate-soc-ai
pip install -r requirements.txt
```

2. **Download Dataset**
```bash
# Download CIC-IDS2017 MachineLearningCSV.zip
# Extract to ./data/ directory
mkdir data
# Extract CSV files to data folder
```

3. **Run the System**
```bash
# Full pipeline (training + simulation + dashboard)
python main.py

# Or run components individually
python main.py --train-autoencoder
python main.py --train-dqn
python main.py --dashboard-only
python main.py --simulate
```

## Usage

### Command Line Options

```bash
python main.py [OPTIONS]

Options:
  --data-dir DIR          Data directory containing CIC-IDS2017 CSV files
  --train-autoencoder     Train autoencoder only
  --train-dqn            Train DQN only
  --force-retrain        Force retraining of existing models
  --dashboard-only       Launch dashboard only
  --simulate             Run simulation only
  --simulate-duration N  Simulation duration in seconds (default: 300)
  --event-rate N         Events per second for simulation (default: 2.0)
  --port N               Dashboard port (default: 8501)
```

### Dashboard Features

The Streamlit dashboard provides:

1. **Header Section**
   - System status indicator
   - Active/incident status
   - Real-time metrics

2. **Hierarchy Visualization**
   - Interactive organizational chart
   - Color-coded security status:
     - Green: Normal
     - Orange: Under monitoring
     - Red: Isolated
     - Purple: Compromised
   - Click nodes for detailed information

3. **Alert Management**
   - Real-time alert feed
   - Expandable explanations
   - Auto-generated incident playbooks
   - Manual override capabilities

4. **Analytics**
   - Anomaly score timeline
   - Detection statistics
   - System performance metrics

## Training

### Autoencoder Training
- Uses Monday benign data from CIC-IDS2017
- Architecture: 78×32×8×32×78
- 50 training epochs with early stopping
- Adam optimizer with MSE loss

### DQN Training
- 1000 training episodes
- Experience replay with 10,000 capacity buffer
- Epsilon-greedy exploration (1.0 to 0.01)
- Target network updates every 1000 steps
- Reward structure:
  - +100 for stopping real attacks
  - -50 for false positives
  - -10 for missed attacks
  - -1 per action (efficiency penalty)

## File Structure

```
corporate-soc-ai/
|
|--- data_loader.py          # CIC-IDS2017 dataset processing
|--- autoencoder.py           # Deep autoencoder for anomaly detection
|--- hierarchy.py             # Corporate hierarchy management
|--- dqn_env.py              # Custom OpenAI Gym environment
|--- dqn_agent.py            # DQN agent with experience replay
|--- detection_pipeline.py   # Live inference and response system
|--- dashboard.py            # Streamlit dashboard interface
|--- main.py                 # Main orchestrator
|--- requirements.txt        # Python dependencies
|--- README.md              # This file
|
|--- data/                   # CIC-IDS2017 CSV files
|--- models/                 # Trained models (auto-generated)
|--- logs/                   # System logs and exports
```

## Model Performance

### Autoencoder Metrics
- Reconstruction error threshold: 99.9th percentile
- Feature dimension: 78 network features
- Training data: Monday benign traffic only

### DQN Performance
- State space: 5 dimensions (anomaly score, role, criticality, alert rate, distance)
- Action space: 5 discrete actions
- Average reward after training: ~50-70 (varies by simulation)

## Corporate Hierarchy

Default organizational structure:
```
CFO (Level 1, Criticality: 10)
|
|-- Finance Manager (Level 2, Criticality: 8)
|   |-- Accountant A (Level 3, Criticality: 6)
|   |-- Accountant B (Level 3, Criticality: 5)
|   |-- Auditor (Level 3, Criticality: 7)
|
|-- Treasury Manager (Level 2, Criticality: 8)
    |-- Analyst A (Level 3, Criticality: 4)
    |-- Analyst B (Level 3, Criticality: 3)
```

## Detection Pipeline

The system processes network events through these steps:

1. **Feature Extraction**: Extract 78-dimensional feature vector
2. **Anomaly Scoring**: Compute reconstruction error via autoencoder
3. **State Building**: Create state representation for DQN
4. **Action Selection**: DQN chooses optimal response
5. **Hierarchical Execution**: Apply isolation at appropriate level
6. **Alert Generation**: Create human-readable alert with explanation

## API Reference

### DetectionPipeline Class

```python
pipeline = DetectionPipeline()
result = pipeline.detect_and_respond(event_data)
```

**Parameters:**
- `event_data`: Dictionary with network event information

**Returns:**
- `result`: Dictionary containing alert, processing time, and statistics

### CorporateHierarchy Class

```python
hierarchy = CorporateHierarchy()
result = hierarchy.isolate_node(user_id, level=2, reason="Suspicious activity")
```

**Parameters:**
- `user_id`: Target user identifier
- `level`: Isolation level (1-3)
- `reason`: Isolation reason

**Returns:**
- `result`: Dictionary with isolated and monitored nodes

## Troubleshooting

### Common Issues

1. **Dataset Not Found**
   - Ensure CIC-IDS2017 CSV files are in `./data/` directory
   - Check file permissions and paths

2. **CUDA Out of Memory**
   - Reduce batch size in training
   - Use CPU mode: `device='cpu'`

3. **Dashboard Not Loading**
   - Check Streamlit installation
   - Verify port is not in use
   - Try different port with `--port` argument

4. **Poor Detection Performance**
   - Retrain with more data
   - Adjust anomaly threshold
   - Check feature preprocessing

### Performance Optimization

- Use GPU for faster training (CUDA recommended)
- Increase batch size for better GPU utilization
- Use mixed precision training for memory efficiency
- Implement early stopping to prevent overfitting

## Contributing

1. Fork the repository
2. Create feature branch
3. Make changes with proper testing
4. Submit pull request

## License

This project is for educational and demonstration purposes. Please ensure compliance with all applicable licenses and regulations when using in production environments.

## Acknowledgments

- CIC-IDS2017 Dataset: Canadian Institute for Cybersecurity
- PyTorch: Deep learning framework
- Streamlit: Dashboard framework
- NetworkX: Graph manipulation library
- OpenAI Gym: Reinforcement learning environment

## Support

For issues and questions:
1. Check the troubleshooting section
2. Review the code documentation
3. Create an issue with detailed information

---

**Note**: This system is designed for demonstration and educational purposes. Production deployment requires additional security measures, testing, and compliance checks.
