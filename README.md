# AWS AI & SecOps Reference Architectures

Production-oriented Infrastructure as Code (CloudFormation) and Boto3 reference implementations addressing cloud security operations, privacy-preserving data pipelines, and generative AI governance.

## Architecture Matrix

| Architecture Folder | Security Problem Addressed | Core AWS Services | Status |
| l------------------------ | l-------------------------------- | l----------------------- | l---------------------- |
| [`phishing-telemetry-feature-pipeline`](./phishing-telemetry-feature-pipeline) | PII-safe phishing telemetry ingestion & class imbalance | SageMaker Processing, Feature Store, KMS, S3 | Ia C Ready (Compute Quota Pending) |
| [`network-c2-anomaly-detection`](./network-c2-anomaly-detection) | Zero-day C2 beaconing detection in VPC/DNS telemetry | SageMaker Training, HPO, Functional Endpoints | Planned |
| [`private-secops-rag-guardrails`](./private-secops-rag-guardrails) | Prompt injection & secret/leakage prevention in SOC RAG | Amazon Bedrock Guardrails, Boto3, S3 | Verified & Documented |
| [`autonomous-soc-triage-agent`](./autonomous-soc-triage-agent) | Policy-gated GuardDuty alert enrichment & staged isolation | Bedrock Converse Tool-Use, Lambda, IAM | Verified & Documented |
| [`automated-drift-retraining-canary`](./automated-drift-retraining-canary) | Silent concept drift detection & automated canary rollout | SageMaker Model Monitor, Pipelines, EventBridge | Planned |

## Repository Standards
* **Zero ClickOps:** Every architecture is provisioned deterministically via AWS CloudFormation (`infra/stack.yaml`) and orchestrated via Boto3 (`src/`).
* **Security By Default:** Customer-managed KMS keys, public-access-blocked S3 buckets, least-privilege IAM roles, and synthetic datasets only.
* **Verified Execution Logs:** Each completed project includes sanitized terminal execution traces in `docs/execution-log.txt`.
