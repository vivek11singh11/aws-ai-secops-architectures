import os
import time
import boto3
import numpy as np
import pandas as pd

STACK_NAME = "secops-phishing-pipeline-stack"
cfn = boto3.client("cloudformation")
s3 = boto3.client("s3")
sm_client = boto3.client("sagemaker")
fs_runtime = boto3.client("sagemaker-featurestore-runtime")
region = boto3.Session().region_name

outputs = {
    o["OutputKey"]: o["OutputValue"]
    for o in cfn.describe_stacks(StackName=STACK_NAME)["Stacks"][0]["Outputs"]
}
BUCKET = outputs["BucketName"]
ROLE_ARN = outputs["ExecutionRoleArn"]
KMS_KEY = outputs["KmsKeyArn"]

# 1. Generate synthetic PII-heavy imbalanced telemetry (2% phishing)
np.random.seed(42)
n = 2000
is_phishing = np.random.choice([0, 1], size=n, p=[0.98, 0.02])
raw_df = pd.DataFrame({
    "event_id": [f"evt-{i:05d}" for i in range(n)],
    "event_time": [float(time.time()) for _ in range(n)],
    "sender_email": [f"user{i}@external-domain.com" for i in range(n)],
    "recipient_email": [f"employee{i % 50}@corp.internal" for i in range(n)],
    "source_ip": [f"198.51.100.{i % 255}" for i in range(n)],
    "spf_pass": np.where(is_phishing == 1, np.random.choice([0, 1], n, p=[0.8, 0.2]), 1),
    "urgent_keywords": np.where(is_phishing == 1, np.random.randint(2, 6, n), np.random.randint(0, 2, n)),
    "external_links": np.where(is_phishing == 1, np.random.randint(3, 10, n), np.random.randint(0, 3, n)),
    "word_count": np.random.randint(30, 300, n),
    "is_phishing": is_phishing,
})
raw_df.to_csv("sample-data/raw_emails.csv", index=False)
s3.upload_file("sample-data/raw_emails.csv", BUCKET, "raw/raw_emails.csv")
s3.upload_file("src/preprocess_phishing.py", BUCKET, "code/preprocess_phishing.py")
print(f"Uploaded {n} synthetic telemetry records and processing script to s3://{BUCKET}/")

# 2. Run KMS-encrypted SageMaker Processing Job via native Boto3
# AWS managed Scikit-Learn container URI (available across standard commercial regions)
SKLEARN_IMAGES = {
    "us-east-1": "amazonaws.com",
    "us-west-2": "amazonaws.com",
    "eu-west-1": "amazonaws.com",
    "eu-west-2": "amazonaws.com",
    "eu-central-1": "amazonaws.com",
    "ap-south-1": "amazonaws.com",
    "ap-southeast-1": "amazonaws.com",
}
image_uri = SKLEARN_IMAGES.get(region)
if not image_uri:
    raise ValueError(f"Add Scikit-Learn ECR URI for region {region}")

job_name = f"secops-phishing-prep-{int(time.time())}"
sm_client.create_processing_job(
    ProcessingJobName=job_name,
    RoleArn=ROLE_ARN,
    AppSpecification={
        "ImageUri": image_uri,
        "ContainerEntrypoint": ["python3", "/opt/ml/processing/input/code/preprocess_phishing.py"],
    },
    ProcessingInputs=[
        {
            "InputName": "raw-data",
            "S3Input": {
                "S3Uri": f"s3://{BUCKET}/raw/",
                "LocalPath": "/opt/ml/processing/input",
                "S3DataType": "S3Prefix",
                "S3InputMode": "File",
            },
        },
        {
            "InputName": "code",
            "S3Input": {
                "S3Uri": f"s3://{BUCKET}/code/",
                "LocalPath": "/opt/ml/processing/input/code",
                "S3DataType": "S3Prefix",
                "S3InputMode": "File",
            },
        },
    ],
    ProcessingOutputConfig={
        "KmsKeyId": KMS_KEY,
        "Outputs": [
            {
                "OutputName": "train",
                "S3Output": {
                    "S3Uri": f"s3://{BUCKET}/processed/train",
                    "LocalPath": "/opt/ml/processing/train",
                    "S3UploadMode": "EndOfJob",
                },
            },
            {
                "OutputName": "test",
                "S3Output": {
                    "S3Uri": f"s3://{BUCKET}/processed/test",
                    "LocalPath": "/opt/ml/processing/test",
                    "S3UploadMode": "EndOfJob",
                },
            },
            {
                "OutputName": "features",
                "S3Output": {
                    "S3Uri": f"s3://{BUCKET}/processed/features",
                    "LocalPath": "/opt/ml/processing/features",
                    "S3UploadMode": "EndOfJob",
                },
            },
        ],
    },
    ProcessingResources={
        "ClusterConfig": {
            "InstanceCount": 1,
            "InstanceType": "ml.m5.large",
            "VolumeSizeInGB": 10,
            "VolumeKmsKeyId": KMS_KEY,
        }
    },
    Environment={"PII_HASH_SALT": os.environ.get("PII_HASH_SALT", "ephemeral-soc-salt")},
)

print(f"Running SageMaker Processing Job '{job_name}'...")
while True:
    desc = sm_client.describe_processing_job(ProcessingJobName=job_name)
    status = desc["ProcessingJobStatus"]
    if status == "Completed":
        print("Processing Job Completed!")
        break
    if status in ("Failed", "Stopped"):
        raise RuntimeError(f"Processing Job failed: {desc.get('FailureReason')}")
    time.sleep(15)

# 3. Register & Ingest into SageMaker Feature Store (Offline Store via Boto3)
fg_name = f"phishing-threat-features-{int(time.time())}"
s3.download_file(BUCKET, "processed/features/feature_group_records.csv", "sample-data/feature_group_records.csv")
features_df = pd.read_csv("sample-data/feature_group_records.csv")

feature_definitions = []
for col, dtype in features_df.dtypes.items():
    if pd.api.types.is_integer_dtype(dtype):
        ftype = "Integral"
    elif pd.api.types.is_float_dtype(dtype):
        ftype = "Fractional"
    else:
        ftype = "String"
    feature_definitions.append({"FeatureName": col, "FeatureType": ftype})

sm_client.create_feature_group(
    FeatureGroupName=fg_name,
    RecordIdentifierFeatureName="event_id",
    EventTimeFeatureName="event_time",
    FeatureDefinitions=feature_definitions,
    OfflineStoreConfig={
        "S3StorageConfig": {
            "S3Uri": f"s3://{BUCKET}/feature-store/",
            "KmsKeyId": KMS_KEY,
        }
    },
    RoleArn=ROLE_ARN,
)

print(f"Creating Feature Group '{fg_name}'...")
while True:
    status = sm_client.describe_feature_group(FeatureGroupName=fg_name)["FeatureGroupStatus"]
    if status == "Created":
        break
    if status == "CreateFailed":
        raise RuntimeError(f"Feature Group creation failed: {fg_name}")
    time.sleep(5)

sample_records = features_df.head(100)
for _, row in sample_records.iterrows():
    record = [{"FeatureName": col, "ValueAsString": str(row[col])} for col in features_df.columns]
    fs_runtime.put_record(
        FeatureGroupName=fg_name,
        Record=record,
        TargetStores=["OfflineStore"],
    )

print(f"Successfully ingested {len(sample_records)} records into Offline Feature Group: {fg_name}")
