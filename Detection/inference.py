import torch
import time
import os
from model import LSTMClassifier

model = LSTMClassifier()

MODEL_PATH = os.path.join(
    os.path.dirname(__file__),
    "..",
    "trained_models",
    "final_lstm_model.pth"
)

model.load_state_dict(
    torch.load(
        MODEL_PATH,
        map_location="cpu"
    )
)

model.eval()


def predict(sequence):

    x = torch.tensor(
        sequence,
        dtype=torch.long
    ).unsqueeze(0)

    # بداية قياس الزمن
    start = time.perf_counter()

    with torch.no_grad():

        output = model(x)

        probability = torch.sigmoid(output).item()

    # نهاية قياس الزمن
    end = time.perf_counter()

    inference_time = (end - start) * 1000  # بالملي ثانية

    label = "Ransomware" if probability >= 0.5 else "Benign"

    return label, probability, inference_time