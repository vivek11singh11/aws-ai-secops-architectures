import hashlib
import os
import pandas as pd
from sklearn.model_selection import train_test_split

INPUT_PATH = "/opt/ml/processing/input/raw_emails.csv"
TRAIN_OUT = "/opt/ml/processing/train/train.csv"
TEST_OUT = "/opt/ml/processing/test/test.csv"
FEATURE_OUT = "/opt/ml/processing/features/feature_group_records.csv"
PII_SALT = os.environ.get("PII_HASH_SALT", "ephemeral-soc-salt")

os.makedirs(os.path.dirname(TRAIN_OUT), exist_ok=True)
os.makedirs(os.path.dirname(TEST_OUT), exist_ok=True)
os.makedirs(os.path.dirname(FEATURE_OUT), exist_ok=True)


def hash_pii(value: str) -> str:
    return hashlib.sha256(f"{PII_SALT}:{value}".encode("utf-8")).hexdigest()[:16]


df = pd.read_csv(INPUT_PATH)

# 1. PII Pseudonymization
df["sender_hash"] = df["sender_email"].apply(hash_pii)
df["recipient_hash"] = df["recipient_email"].apply(hash_pii)
df["ip_hash"] = df["source_ip"].apply(hash_pii)
df = df.drop(columns=["sender_email", "recipient_email", "source_ip"])

# 2. Behavioral Threat Feature Engineering
df["link_to_word_ratio"] = df["external_links"] / (df["word_count"] + 1)
df["high_risk_score"] = (
    (df["spf_pass"] == 0).astype(int) * 2
    + (df["urgent_keywords"] > 2).astype(int)
    + (df["link_to_word_ratio"] > 0.15).astype(int)
)

df.to_csv(FEATURE_OUT, index=False)

# 3. Stratified Split Before Upsampling (Prevents Data Leakage)
train_df, test_df = train_test_split(
    df, test_size=0.2, random_state=42, stratify=df["is_phishing"]
)

majority = train_df[train_df["is_phishing"] == 0]
minority = train_df[train_df["is_phishing"] == 1]
minority_upsampled = minority.sample(n=len(majority), replace=True, random_state=42)
balanced_train = pd.concat([majority, minority_upsampled]).sample(frac=1, random_state=42)

balanced_train.to_csv(TRAIN_OUT, index=False)
test_df.to_csv(TEST_OUT, index=False)
print(f"Train shape (balanced): {balanced_train.shape}, Test shape (realistic): {test_df.shape}")
