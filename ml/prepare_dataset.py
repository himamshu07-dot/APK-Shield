
import pandas as pd
import numpy as np

# Load the dataset
file_path = "ml/dataset/feature_vectors_syscallsbinders_frequency_5_Cat.csv"

df = pd.read_csv(file_path)

print("Original dataset shape:", df.shape)

# Separate input features and target
X = df.drop(columns=["Class"])
y = df["Class"]

print("\nFeatures shape:", X.shape)
print("Target shape:", y.shape)

# Check missing values
print("\nMissing values:", X.isna().sum().sum())

# Check duplicate records
print("Duplicate rows:", df.duplicated().sum())

# Check infinite values
print("Infinite values:", np.isinf(X.to_numpy()).sum())

# Display class distribution
print("\nClass distribution:")
print(y.value_counts().sort_index())

print("\nDataset preparation inspection completed.")
df = df.drop_duplicates()

X = df.drop(columns=["Class"])
y = df["Class"]

print("\nAfter removing duplicates:")
print("Dataset shape:", df.shape)
print("Features shape:", X.shape)
print("Target shape:", y.shape)

print("\nClass distribution:")
print(y.value_counts().sort_index())
from sklearn.model_selection import train_test_split

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("\nTraining data:", X_train.shape)
print("Testing data:", X_test.shape)

print("\nDataset split completed.")