import json
import os

MAX_LEN = 100

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MAPPING_PATH = os.path.join(BASE_DIR, "api_mapping_dict.json")

with open(MAPPING_PATH, "r", encoding="utf-8") as f:
    API_MAPPING = json.load(f)


def preprocess_sequence(api_sequence):
    """
    api_sequence:
        List[str]
        Example:
        ["NtOpenFile", "NtOpenFile", "NtSetInformationFile", ...]

    Returns:
        List[int] of length 100 (padded with 0)
    """

    ids = [API_MAPPING.get(api, 0) for api in api_sequence]

    # Drop consecutive duplicates
    cleaned = []
    previous = None

    for api_id in ids:
        if api_id != previous:
            cleaned.append(api_id)
            previous = api_id

    cleaned = cleaned[:MAX_LEN]

    if len(cleaned) < MAX_LEN:
        cleaned.extend([0] * (MAX_LEN - len(cleaned)))

    return cleaned
