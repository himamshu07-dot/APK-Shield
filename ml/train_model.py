import pandas as pd
import joblib
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# Load dataset
file_path = "ml/dataset/feature_vectors_syscallsbinders_frequency_5_Cat.csv"
df = pd.read_csv(file_path)

# Remove duplicates
df = df.drop_duplicates()

# Separate features and labels
X = df.drop(columns=["Class"])
y = df["Class"]

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# Train model
model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

model.fit(X_train, y_train)

# Predictions
y_pred = model.predict(X_test)

# Evaluation
print("Accuracy:", accuracy_score(y_test, y_pred))

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix:")
# Plot confusion matrix
cm = confusion_matrix(y_test, y_pred)

labels = [
    "Adware",
    "Banking",
    "SMS",
    "Riskware",
    "Benign"
]

plt.figure(figsize=(8, 6))
sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=labels,
    yticklabels=labels
)

plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.title("APKShield - Confusion Matrix")
plt.tight_layout()

plt.savefig("ml/saved_model/confusion_matrix.png")
plt.show()
print(confusion_matrix(y_test, y_pred))
from sklearn.metrics import accuracy_score, classification_report

# Save evaluation report
report = classification_report(
    y_test,
    y_pred,
    target_names=["Adware", "Banking", "SMS", "Riskware", "Benign"]
)

with open("ml/saved_model/evaluation_report.txt", "w") as file:
    file.write("APKShield Model Evaluation\n\n")
    file.write(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}\n\n")
    file.write(report)

print("Evaluation report saved!")

# Save model
joblib.dump(model, "ml/saved_model/apkshield_rf_model.pkl")

print("\nModel saved successfully!")
import os
from sklearn.metrics import accuracy_score, classification_report

os.makedirs("ml/saved_model", exist_ok=True)

report = classification_report(
    y_test,
    y_pred,
    labels=[1, 2, 3, 4, 5],
    target_names=["Adware", "Banking", "SMS", "Riskware", "Benign"]
)

with open("ml/saved_model/evaluation_report.txt", "w") as file:
    file.write("APKShield Model Evaluation\n\n")
    file.write(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}\n\n")
    file.write(report)

print("Evaluation report saved successfully!")