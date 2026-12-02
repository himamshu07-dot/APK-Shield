import pandas as pd
from ml_predictor import predict_dynamic

df = pd.read_csv(
    "ml/dataset/feature_vectors_syscallsbinders_frequency_5_Cat.csv"
).drop_duplicates()

sample = df.drop(columns=["Class"]).iloc[0].tolist()

result = predict_dynamic(sample)

print("ML Prediction Result:")
print(result)