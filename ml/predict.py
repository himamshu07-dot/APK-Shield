import pandas as pd
import joblib

from sklearn.model_selection import train_test_split

model = joblib.load("ml/saved_model/apkshield_rf_model.pkl")

df = pd.read_csv(
    "ml/dataset/feature_vectors_syscallsbinders_frequency_5_Cat.csv"
).drop_duplicates()

X = df.drop(columns=["Class"])
y = df["Class"]

_, X_test, _, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

sample = X_test.iloc[[0]]
actual = y_test.iloc[0]
prediction = model.predict(sample)[0]

classes = {
    1: "Adware",
    2: "Banking Malware",
    3: "SMS Malware",
    4: "Riskware",
    5: "Benign"
}

print("Actual:", classes[actual])
print("Predicted:", classes[prediction])
print("Correct:", actual == prediction)