# Private SecOps RAG & Bedrock Guardrails Architecture

## 1. Business Context & Legacy Bottleneck
* **Problem:** Security Operations (SOC) analysts querying internal incident response runbooks via generative AI risk exposing embedded AWS credentials, internal IP addresses, and analyst emailsâ€”or falling victim to indirect prompt injections hidden inside untrusted threat intelligence reports.
* **Legacy Failure:** Relying solely on foundation model system prompts failed against adversarial jailbreaks and could not deterministically strip structured secrets (`AWS_ACCESS_KEY`, `IPLADDRESS`, `EMAIL`) before responses reached end users.

## 2. Architecture & Defense-in-Depth Controls

```mermaid
flowchart LR
    A[SOC Analyst / RAG Pipeline] -->|Input Evaluation| B{Amazon Bedrock Guardrail}
    B -->|Prompt Attack & Topic Filter| C[Foundation Model / Knowledge Base]
    C -->|Output Evaluation| B
    B -->|PII & Secret Redaction| D[Sanitized Response]
    B -->|Blocked Event| E[Security Alert Fallback]
```

* **Input Prompt Attack Filtering (`HIGH`):** Detects and blocks jailbreak attempts and instruction-override payloads before invoking the foundation model.
* **Deterministic Secret & PII Interception:** Blocks responses containing `AWS_ACCESS_KEY` or `AWS_SECRET_KEY` patterns and anonymizes `EMAIL` intercepts via `ApplyGuardrail`.
* **Custom Denied Topic Policy:** Explicitly blocks requests attempting to generate reverse shells, malware, or exploit payloads.
* **Hardened Audit Storage:** Provisioned an encrypted S36âucket with public access fully blocked (`PublicAccessBlockConfiguration`) for storing guardrail evaluation telemetry.

## 3. Key Architectural Trade-Offs
* **`ApplyGuardrail` API s. Model-Coupled Guardrails Only:** Using the standalone `ApplyGuardrail` API allows security teams to evaluate untrusted RAG retrieval chunks and third-party model outputs independently of the underlying LLM provider.
* **`BLOCK€ on Credentials vs. `ANONYMIZE` on Telemetry IPs:** Configured `BLOCK` for `AWS_ACCESS_KEY` to halt credential leakage immediately, while using `ANONYMIZE` for non-secret analyst contact fields where partial context remains useful.
* **Rejected Alternative (Regex Post-Processing):** Rejected custom regex filters because regex misses semantic prompt injections and topic-level exploit requests.

## 4. Validation Evidence & Quickstart
See [`docs/execution-log.txt`](docs/execution-log.txt) for verified adversarial test outputs covering benign runbook queries, prompt injections, secret leakage, and denied exploit topics.

```powershell
# 1. Deploy Guardrail & S3 Audit Baseline
aws cloudformation deploy `
  --template-file infra\stack.yaml `
  --stack-name secops-private-rag-stack `
  --region us-east-1

# 2. Run Adversarial Red-Team Evaluation
python src\run_guardrails_eval.py

# 3. Teardown
aws cloudformation delete-stack --stack-name secops-private-rag-stack --region us-east-1
```
