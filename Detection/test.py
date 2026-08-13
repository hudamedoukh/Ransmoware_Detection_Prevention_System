import os
import pandas as pd
from inference import predict
import pandas as pd
import random
from inference import predict
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR,
    "..",
    "Final Dataset",
    "Final_API_Dataset.csv"
)

df = pd.read_csv(DATASET_PATH)


correct = 0

for idx in random.sample(range(len(df)), 20):

    row = df.iloc[idx]

    sequence = row[[f"t_{i}" for i in range(100)]].tolist()

    label, confidence, inference_time = predict(sequence)

    expected = "Ransomware" if row["target"] == 1 else "Benign"

    ok = expected.lower() == label.lower()

    if ok:
        correct += 1

    print("=" * 50)
    print(f"Sample      : {idx}")
    print(f"Expected    : {expected}")
    print(f"Predicted   : {label}")
    print(f"Confidence  : {confidence*100:.2f}%")
    print(f"Correct     : {ok}")

print("\nAccuracy on sampled data:", correct, "/20")
