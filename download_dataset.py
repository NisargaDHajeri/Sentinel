"""
Download and setup CICIDS2017 dataset from Kaggle
"""

import kagglehub
import os
import shutil
import pandas as pd
from pathlib import Path

def download_and_setup_dataset():
    """Download CICIDS2017 dataset and setup for training"""
    
    print("Downloading CICIDS2017 dataset from Kaggle...")
    
    # Download latest version
    try:
        path = kagglehub.dataset_download("dhoogla/cicids2017")
        print(f"Path to dataset files: {path}")
        
        # Create data directory
        data_dir = Path("./data")
        data_dir.mkdir(exist_ok=True)
        
        # Find and copy CSV files
        csv_files = []
        for root, dirs, files in os.walk(path):
            for file in files:
                if file.endswith('.csv'):
                    csv_files.append(os.path.join(root, file))
        
        print(f"Found {len(csv_files)} CSV files")
        
        # Copy CSV files to data directory
        copied_files = []
        for csv_file in csv_files:
            filename = os.path.basename(csv_file)
            dest_path = data_dir / filename
            
            try:
                shutil.copy2(csv_file, dest_path)
                copied_files.append(filename)
                print(f"Copied: {filename}")
            except Exception as e:
                print(f"Error copying {filename}: {e}")
        
        print(f"Successfully copied {len(copied_files)} files to ./data/")
        
        # List files in data directory
        print("\nFiles in ./data/ directory:")
        for file in sorted(data_dir.glob("*.csv")):
            size_mb = file.stat().st_size / (1024 * 1024)
            print(f"  {file.name} ({size_mb:.1f} MB)")
        
        return True
        
    except Exception as e:
        print(f"Error downloading dataset: {e}")
        return False

if __name__ == "__main__":
    success = download_and_setup_dataset()
    if success:
        print("\nDataset setup completed successfully!")
        print("You can now run: python main.py --train-autoencoder")
    else:
        print("Dataset setup failed!")
