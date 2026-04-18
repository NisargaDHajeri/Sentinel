"""
Data Loader for CIC-IDS2017 Dataset
Handles loading, preprocessing, and splitting of network traffic data
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import os
import glob
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

class CIDSDataLoader:
    def __init__(self, data_dir="./data"):
        """
        Initialize data loader
        
        Args:
            data_dir (str): Directory containing CIC-IDS2017 CSV files
        """
        self.data_dir = data_dir
        self.scaler = StandardScaler()
        self.feature_columns = None
        self.threshold = None
        
    def load_data(self):
        """
        Load all data files (CSV and Parquet) from the data directory
        
        Returns:
            dict: Dictionary with day names as keys and DataFrames as values
        """
        if not os.path.exists(self.data_dir):
            raise FileNotFoundError(f"Data directory {self.data_dir} not found")
            
        # Find all data files (CSV and Parquet)
        csv_files = glob.glob(os.path.join(self.data_dir, "*.csv"))
        parquet_files = glob.glob(os.path.join(self.data_dir, "*.parquet"))
        
        all_files = csv_files + parquet_files
        
        if not all_files:
            raise FileNotFoundError(f"No data files (CSV/Parquet) found in {self.data_dir}")
            
        day_data = {}
        
        for file_path in all_files:
            try:
                # Extract day name from filename
                filename = os.path.basename(file_path)
                day_name = self._extract_day_name(filename)
                
                print(f"Loading {filename} as {day_name}...")
                
                # Load file based on extension
                if filename.endswith('.csv'):
                    df = pd.read_csv(file_path, encoding='utf-8', low_memory=False)
                elif filename.endswith('.parquet'):
                    df = pd.read_parquet(file_path)
                else:
                    continue
                
                # Clean and preprocess
                df = self._clean_data(df)
                
                day_data[day_name] = df
                print(f"Loaded {len(df)} records for {day_name}")
                
            except Exception as e:
                print(f"Error loading {file_path}: {str(e)}")
                continue
                
        return day_data
    
    def _extract_day_name(self, filename):
        """Extract day name from CIC-IDS2017 filename"""
        filename_lower = filename.lower()
        
        if 'monday' in filename_lower:
            return 'Monday'
        elif 'tuesday' in filename_lower:
            return 'Tuesday'
        elif 'wednesday' in filename_lower:
            return 'Wednesday'
        elif 'thursday' in filename_lower:
            return 'Thursday'
        elif 'friday' in filename_lower:
            return 'Friday'
        else:
            # Default to filename without extension
            filename_no_ext = filename.replace('.csv', '').replace('.parquet', '')
            return filename_no_ext
    
    def _clean_data(self, df):
        """
        Clean and preprocess the data
        
        Args:
            df (pd.DataFrame): Raw dataframe
            
        Returns:
            pd.DataFrame: Cleaned dataframe
        """
        print(f"Original shape: {df.shape}")
        
        # Remove duplicates
        df = df.drop_duplicates()
        print(f"After removing duplicates: {df.shape}")
        
        # Handle missing values
        # Remove columns with all NaN values
        df = df.dropna(axis=1, how='all')
        
        # For remaining NaN values, fill with median for numeric columns
        numeric_columns = df.select_dtypes(include=[np.number]).columns
        for col in numeric_columns:
            if df[col].isnull().sum() > 0:
                median_val = df[col].median()
                df[col].fillna(median_val, inplace=True)
        
        # Remove rows with any remaining NaN values
        df = df.dropna()
        print(f"After handling missing values: {df.shape}")
        
        return df
    
    def extract_features(self, df):
        """
        Extract numeric features for model training
        
        Args:
            df (pd.DataFrame): Input dataframe
            
        Returns:
            np.ndarray: Feature matrix
        """
        # Select only numeric columns
        numeric_df = df.select_dtypes(include=[np.number])
        
        # Remove columns that are identifiers or timestamps
        exclude_columns = ['Flow ID', 'Source IP', 'Source Port', 'Destination IP', 
                          'Destination Port', 'Protocol', 'Timestamp']
        
        # Remove any excluded columns that exist
        feature_columns = [col for col in numeric_df.columns if col not in exclude_columns]
        
        # Ensure we have exactly 78 features as specified
        if len(feature_columns) > 78:
            # Take first 78 features
            feature_columns = feature_columns[:78]
        elif len(feature_columns) < 78:
            # Pad with zeros if less than 78 (shouldn't happen with proper dataset)
            print(f"Warning: Only {len(feature_columns)} features found, expected 78")
        
        self.feature_columns = feature_columns
        
        features = numeric_df[feature_columns].values
        
        # Handle any remaining NaN or infinite values
        features = np.nan_to_num(features, nan=0.0, posinf=1e6, neginf=-1e6)
        
        return features
    
    def prepare_training_data(self, day_data):
        """
        Prepare training and testing data
        
        Args:
            day_data (dict): Dictionary with day names as keys and DataFrames as values
            
        Returns:
            tuple: (X_train_benign, X_test_mixed, y_test, scaler, threshold)
        """
        # Monday data for benign training (autoencoder)
        if 'Monday' not in day_data:
            raise ValueError("Monday data not found for benign training")
            
        monday_df = day_data['Monday']
        
        # Filter for benign traffic on Monday
        if 'Label' in monday_df.columns:
            benign_monday = monday_df[monday_df['Label'].str.contains('Benign', na=False)]
        else:
            # If no Label column, assume all Monday data is benign
            benign_monday = monday_df
        
        print(f"Benign Monday samples: {len(benign_monday)}")
        
        # Extract features
        X_benign = self.extract_features(benign_monday)
        
        # Fit scaler on benign data
        X_benign_scaled = self.scaler.fit_transform(X_benign)
        
        # Split benign data for autoencoder training
        X_train, X_val = train_test_split(X_benign_scaled, test_size=0.2, random_state=42)
        
        # Prepare test data from other days (mixed benign and attack)
        test_days = ['Tuesday', 'Wednesday', 'Thursday', 'Friday']
        test_data = []
        test_labels = []
        
        for day in test_days:
            if day in day_data:
                df = day_data[day]
                features = self.extract_features(df)
                features_scaled = self.scaler.transform(features)
                
                test_data.append(features_scaled)
                
                # Extract labels
                if 'Label' in df.columns:
                    labels = df['Label'].apply(lambda x: 0 if 'Benign' in str(x) else 1).values
                else:
                    # If no Label column, assume mixed (some attacks)
                    labels = np.zeros(len(features))  # Default to benign
                
                test_labels.append(labels)
        
        if test_data:
            X_test = np.vstack(test_data)
            y_test = np.hstack(test_labels)
        else:
            # If no test data, use some benign data for testing
            X_test = X_val
            y_test = np.zeros(len(X_val))
        
        print(f"Training data shape: {X_train.shape}")
        print(f"Test data shape: {X_test.shape}")
        print(f"Test attacks: {np.sum(y_test)} out of {len(y_test)}")
        
        return X_train, X_val, X_test, y_test
    
    def save_scaler(self, filepath):
        """Save the fitted scaler"""
        import joblib
        joblib.dump(self.scaler, filepath)
        print(f"Scaler saved to {filepath}")
    
    def load_scaler(self, filepath):
        """Load a fitted scaler"""
        import joblib
        self.scaler = joblib.load(filepath)
        print(f"Scaler loaded from {filepath}")
    
    def get_feature_info(self):
        """Get information about extracted features"""
        if self.feature_columns is None:
            return "No features extracted yet"
        
        return {
            'num_features': len(self.feature_columns),
            'feature_names': self.feature_columns
        }

if __name__ == "__main__":
    # Test the data loader
    loader = CIDSDataLoader()
    
    try:
        day_data = loader.load_data()
        X_train, X_val, X_test, y_test = loader.prepare_training_data(day_data)
        
        # Save scaler for later use
        loader.save_scaler("scaler.pkl")
        
        print("Data loading and preprocessing completed successfully!")
        print(f"Feature info: {loader.get_feature_info()}")
        
    except Exception as e:
        print(f"Error: {str(e)}")
        print("Please ensure CIC-IDS2017 CSV files are in the ./data directory")
