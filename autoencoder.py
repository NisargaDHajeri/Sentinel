"""
Deep Autoencoder for Anomaly Detection
Architecture: 78->32->8->32->78
Trained on benign network traffic data
"""

import torch
import torch.nn as nn
import torch.optim as optim
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset
import numpy as np
import pandas as pd
from sklearn.metrics import mean_squared_error
import matplotlib.pyplot as plt
import os
import joblib

class Autoencoder(nn.Module):
    """
    Deep Autoencoder with architecture 78->32->8->32->78
    """
    
    def __init__(self, input_dim=78, encoding_dims=[32, 8]):
        super(Autoencoder, self).__init__()
        
        self.input_dim = input_dim
        self.encoding_dims = encoding_dims
        
        # Encoder layers
        encoder_layers = []
        prev_dim = input_dim
        
        for dim in encoding_dims:
            encoder_layers.append(nn.Linear(prev_dim, dim))
            encoder_layers.append(nn.ReLU())
            encoder_layers.append(nn.Dropout(0.1))
            prev_dim = dim
        
        self.encoder = nn.Sequential(*encoder_layers)
        
        # Decoder layers (reverse of encoder)
        decoder_layers = []
        reversed_dims = encoding_dims[::-1]
        
        for i, dim in enumerate(reversed_dims):
            if i == 0:
                decoder_layers.append(nn.Linear(prev_dim, dim))
            else:
                decoder_layers.append(nn.Linear(prev_dim, dim))
            decoder_layers.append(nn.ReLU())
            decoder_layers.append(nn.Dropout(0.1))
            prev_dim = dim
        
        # Final layer to reconstruct input
        decoder_layers.append(nn.Linear(prev_dim, input_dim))
        
        self.decoder = nn.Sequential(*decoder_layers)
    
    def forward(self, x):
        """Forward pass through autoencoder"""
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded
    
    def encode(self, x):
        """Encode input to latent representation"""
        return self.encoder(x)
    
    def decode(self, encoded):
        """Decode latent representation to reconstruction"""
        return self.decoder(encoded)

class AutoencoderTrainer:
    """
    Trainer class for the autoencoder
    """
    
    def __init__(self, model, device='cpu'):
        """
        Initialize trainer
        
        Args:
            model (Autoencoder): Autoencoder model
            device (str): Device to use for training
        """
        self.model = model.to(device)
        self.device = device
        self.criterion = nn.MSELoss()
        self.optimizer = optim.Adam(model.parameters(), lr=0.001, weight_decay=1e-5)
        self.training_history = {'loss': [], 'val_loss': []}
        
    def train_epoch(self, dataloader):
        """Train for one epoch"""
        self.model.train()
        total_loss = 0
        
        for batch_idx, (data,) in enumerate(dataloader):
            data = data.to(self.device)
            
            # Forward pass
            self.optimizer.zero_grad()
            reconstructed = self.model(data)
            loss = self.criterion(reconstructed, data)
            
            # Backward pass
            loss.backward()
            self.optimizer.step()
            
            total_loss += loss.item()
        
        return total_loss / len(dataloader)
    
    def validate(self, dataloader):
        """Validate the model"""
        self.model.eval()
        total_loss = 0
        
        with torch.no_grad():
            for data, in dataloader:
                data = data.to(self.device)
                reconstructed = self.model(data)
                loss = self.criterion(reconstructed, data)
                total_loss += loss.item()
        
        return total_loss / len(dataloader)
    
    def train(self, train_loader, val_loader, epochs=50, patience=10):
        """
        Train the autoencoder
        
        Args:
            train_loader (DataLoader): Training data loader
            val_loader (DataLoader): Validation data loader
            epochs (int): Number of training epochs
            patience (int): Early stopping patience
            
        Returns:
            dict: Training history
        """
        best_val_loss = float('inf')
        patience_counter = 0
        
        print("Starting autoencoder training...")
        
        for epoch in range(epochs):
            train_loss = self.train_epoch(train_loader)
            val_loss = self.validate(val_loader)
            
            self.training_history['loss'].append(train_loss)
            self.training_history['val_loss'].append(val_loss)
            
            # Early stopping
            if val_loss < best_val_loss:
                best_val_loss = val_loss
                patience_counter = 0
                # Save best model
                torch.save(self.model.state_dict(), 'best_autoencoder.pth')
            else:
                patience_counter += 1
            
            if (epoch + 1) % 10 == 0:
                print(f'Epoch {epoch+1}/{epochs}, Train Loss: {train_loss:.6f}, Val Loss: {val_loss:.6f}')
            
            if patience_counter >= patience:
                print(f'Early stopping at epoch {epoch+1}')
                break
        
        # Load best model
        self.model.load_state_dict(torch.load('best_autoencoder.pth'))
        
        return self.training_history
    
    def calculate_reconstruction_errors(self, dataloader):
        """
        Calculate reconstruction errors for all samples
        
        Args:
            dataloader (DataLoader): Data loader
            
        Returns:
            np.ndarray: Reconstruction errors
        """
        self.model.eval()
        errors = []
        
        with torch.no_grad():
            for data, in dataloader:
                data = data.to(self.device)
                reconstructed = self.model(data)
                
                # Calculate MSE for each sample
                batch_errors = F.mse_loss(reconstructed, data, reduction='none')
                batch_errors = batch_errors.mean(dim=1)
                
                errors.extend(batch_errors.cpu().numpy())
        
        return np.array(errors)
    
    def set_threshold(self, train_errors, percentile=99.9):
        """
        Set anomaly detection threshold based on training errors
        
        Args:
            train_errors (np.ndarray): Training reconstruction errors
            percentile (float): Percentile for threshold
            
        Returns:
            float: Threshold value
        """
        threshold = np.percentile(train_errors, percentile)
        print(f"Anomaly detection threshold (99.9th percentile): {threshold:.6f}")
        return threshold
    
    def detect_anomalies(self, data, threshold):
        """
        Detect anomalies in data
        
        Args:
            data (np.ndarray): Input data
            threshold (float): Anomaly threshold
            
        Returns:
            tuple: (anomaly_scores, is_anomaly)
        """
        self.model.eval()
        
        # Convert to tensor
        if not isinstance(data, torch.Tensor):
            data_tensor = torch.FloatTensor(data).to(self.device)
        else:
            data_tensor = data.to(self.device)
        
        with torch.no_grad():
            reconstructed = self.model(data_tensor)
            
            # Calculate reconstruction error for each sample
            errors = F.mse_loss(reconstructed, data_tensor, reduction='none')
            anomaly_scores = errors.mean(dim=1).cpu().numpy()
            
            # Detect anomalies
            is_anomaly = anomaly_scores > threshold
        
        return anomaly_scores, is_anomaly
    
    def save_model(self, filepath):
        """Save the trained model"""
        torch.save({
            'model_state_dict': self.model.state_dict(),
            'optimizer_state_dict': self.optimizer.state_dict(),
            'training_history': self.training_history
        }, filepath)
        print(f"Model saved to {filepath}")
    
    def load_model(self, filepath):
        """Load a trained model"""
        checkpoint = torch.load(filepath, map_location=self.device)
        self.model.load_state_dict(checkpoint['model_state_dict'])
        self.optimizer.load_state_dict(checkpoint['optimizer_state_dict'])
        self.training_history = checkpoint['training_history']
        print(f"Model loaded from {filepath}")
    
    def plot_training_history(self):
        """Plot training and validation loss"""
        plt.figure(figsize=(10, 6))
        plt.plot(self.training_history['loss'], label='Training Loss')
        plt.plot(self.training_history['val_loss'], label='Validation Loss')
        plt.title('Autoencoder Training History')
        plt.xlabel('Epoch')
        plt.ylabel('Loss')
        plt.legend()
        plt.grid(True)
        plt.show()

def prepare_data_loaders(X_train, X_val, batch_size=32):
    """
    Prepare data loaders for training
    
    Args:
        X_train (np.ndarray): Training data
        X_val (np.ndarray): Validation data
        batch_size (int): Batch size
        
    Returns:
        tuple: (train_loader, val_loader)
    """
    # Get actual input dimension
    input_dim = X_train.shape[1]
    print(f"Using input dimension: {input_dim}")
    
    # Convert to tensors
    train_tensor = torch.FloatTensor(X_train)
    val_tensor = torch.FloatTensor(X_val)
    
    # Create datasets
    train_dataset = TensorDataset(train_tensor)
    val_dataset = TensorDataset(val_tensor)
    
    # Create data loaders
    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
    val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False)
    
    return train_loader, val_loader, input_dim

if __name__ == "__main__":
    # Test the autoencoder
    from data_loader import CIDSDataLoader
    
    # Set device
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    print(f"Using device: {device}")
    
    try:
        # Load and prepare data
        loader = CIDSDataLoader()
        day_data = loader.load_data()
        X_train, X_val, X_test, y_test = loader.prepare_training_data(day_data)
        
        # Create data loaders
        train_loader, val_loader = prepare_data_loaders(X_train, X_val)
        
        # Create and train autoencoder
        model = Autoencoder(input_dim=78, encoding_dims=[32, 8])
        trainer = AutoencoderTrainer(model, device)
        
        # Train the model
        history = trainer.train(train_loader, val_loader, epochs=50)
        
        # Calculate threshold
        val_loader_for_threshold = DataLoader(TensorDataset(torch.FloatTensor(X_val)), 
                                            batch_size=32, shuffle=False)
        val_errors = trainer.calculate_reconstruction_errors(val_loader_for_threshold)
        threshold = trainer.set_threshold(val_errors)
        
        # Test on test data
        test_scores, test_anomalies = trainer.detect_anomalies(X_test, threshold)
        
        print(f"\nTest Results:")
        print(f"Total test samples: {len(X_test)}")
        print(f"Detected anomalies: {np.sum(test_anomalies)}")
        print(f"Actual attacks: {np.sum(y_test)}")
        
        # Calculate some metrics
        from sklearn.metrics import precision_score, recall_score, f1_score
        
        precision = precision_score(y_test, test_anomalies, zero_division=0)
        recall = recall_score(y_test, test_anomalies, zero_division=0)
        f1 = f1_score(y_test, test_anomalies, zero_division=0)
        
        print(f"Precision: {precision:.3f}")
        print(f"Recall: {recall:.3f}")
        print(f"F1-Score: {f1:.3f}")
        
        # Save the model and threshold
        trainer.save_model('autoencoder_model.pth')
        joblib.dump(threshold, 'anomaly_threshold.pkl')
        
        print("\nTraining completed successfully!")
        
    except Exception as e:
        print(f"Error: {str(e)}")
        print("Please ensure CIC-IDS2017 CSV files are in the ./data directory")
