# -*- coding: utf-8 -*-

import pandas as pd


# 1. Load datasets
df_benign = pd.read_csv("data_4/MalBehavD_Benign_API100.csv")
df_ransomware = pd.read_csv("data_5/WinMET_Ransomware_API100.csv")


print("=== Test 1: Checking API sequence dimensions ===")


# Remove non-API columns
non_api_cols = ['sha256', 'hash', 'labels', 'label']

api_cols_benign = [
    c for c in df_benign.columns 
    if c.lower() not in non_api_cols
]

api_cols_ransomware = [
    c for c in df_ransomware.columns 
    if c.lower() not in non_api_cols
]


print(f"Number of API columns in benign: {len(api_cols_benign)}")
print(f"Number of API columns in ransomware: {len(api_cols_ransomware)}")


if len(api_cols_benign) == len(api_cols_ransomware):
    print("[OK] Sequence length is identical.")
else:
    print("[WARNING] Sequence lengths are different.")



print("\n=== Test 2: Checking data types ===")


if len(api_cols_benign) == 0 or len(api_cols_ransomware) == 0:
    raise Exception("No API columns found. Check your CSV structure.")


sample_b = df_benign[api_cols_benign[0]].dropna().iloc[0]
sample_r = df_ransomware[api_cols_ransomware[0]].dropna().iloc[0]


print(f"Benign sample: {sample_b} | Type: {type(sample_b).__name__}")
print(f"Ransomware sample: {sample_r} | Type: {type(sample_r).__name__}")


if type(sample_b) == type(sample_r):
    print("[OK] Data types are compatible.")
else:
    print("[ERROR] Data types are different. Do not merge.")



print("\n=== Test 3: Vocabulary overlap analysis ===")


# Extract unique APIs
all_b_apis = set(
    df_benign[api_cols_benign]
    .values
    .flatten()
)

all_r_apis = set(
    df_ransomware[api_cols_ransomware]
    .values
    .flatten()
)


# Remove padding and NaN
all_b_apis = {
    str(x).lower()
    for x in all_b_apis
    if pd.notna(x) and str(x) != "0"
}


all_r_apis = {
    str(x).lower()
    for x in all_r_apis
    if pd.notna(x) and str(x) != "0"
}


shared_apis = all_b_apis.intersection(all_r_apis)


if min(len(all_b_apis), len(all_r_apis)) > 0:
    overlap_ratio = (
        len(shared_apis) / min(len(all_b_apis), len(all_r_apis))
    ) * 100
else:
    overlap_ratio = 0



print(f"Unique APIs in benign: {len(all_b_apis)}")
print(f"Unique APIs in ransomware: {len(all_r_apis)}")
print(f"Shared APIs: {len(shared_apis)}")
print(f"Overlap ratio: {overlap_ratio:.2f}%")



if overlap_ratio > 50:
    print("\nFINAL RESULT: Datasets are compatible and can be merged.")
else:
    print("\nFINAL RESULT: Low overlap. Check API extraction methods.")