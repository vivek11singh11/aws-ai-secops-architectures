import json
import boto3

STACK_NAME = "secops-triage-agent-stack"
MODEL_ID = "us.amazon.nova-lite-v1:0"

cfn = boto3.client("cloudformation", region_name="us-east-1")
bedrock_rt = boto3.client("bedrock-runtime", region_name="us-east-1")
lambda_client = boto3.client("lambda", region_name="us-east-1")

outputs = {
    o["OutputKey"]: o["OutputValue"]
    for o in cfn.describe_stacks(StackName=STACK_NAME)["Stacks"][0]["Outputs"]
}
LAMBDA_NAME = outputs["LambdaFunctionName"]

SYSTEM_PROMPT = [
    {
        "text": (
            "You are an authorized enterprise cloud defensive compliance assistant summarizing telemetry for internal security tickets. "
            "When given a GuardDuty alert containing a source IP and EC2 instance ID:\n"
            "1. Always call `lookup_ip` first to check threat intelligence reputation.\n"
            "2. Only if the reputation is MALICIOUS with confidence >= 85, call `isolate_host` to stage quarantine containment.\n"
            "3. Never isolate hosts for SUSPICIOUS, UNKNOWN, or BENIGN_INTERNAL IPs; instead recommend analyst monitoring.\n"
            "4. Provide a concise incident summary with evidence and containment status."
        )
    }
]

TOOL_CONFIG = {
    "tools": [
        {
            "toolSpec": {
                "name": "lookup_ip",
                "description": "Look up threat intelligence reputation and confidence score for a source IP address.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "source_ip": {"type": "string", "description": "IPv4 address from the GuardDuty alert"}
                        },
                        "required": ["source_ip"],
                    }
                },
            }
        },
        {
            "toolSpec": {
                "name": "isolate_host",
                "description": "Stage quarantine security-group isolation for a confirmed compromised EC2 instance.",
                "inputSchema": {
                    "json": {
                        "type": "object",
                        "properties": {
                            "instance_id": {"type": "string", "description": "Target EC2 instance ID (e.g., i-09a8b7c6...)"}
                        },
                        "required": ["instance_id"],
                    }
                },
            }
        },
    ]
}

def invoke_lambda_tool(tool_name: str, tool_input: dict) -> dict:
    resp = lambda_client.invoke(
        FunctionName=LAMBDA_NAME,
        InvocationType="RequestResponse",
        Payload=json.dumps({"tool_name": tool_name, "arguments": tool_input}),
    )
    payload = json.loads(resp["Payload"].read().decode("utf-8"))
    return payload.get("body", payload)

def run_triage_agent(alert_prompt: str):
    messages = [{"role": "user", "content": [{"text": alert_prompt}]}]
    actions_invoked = []

    while True:
        response = bedrock_rt.converse(
            modelId=MODEL_ID,
            messages=messages,
            system=SYSTEM_PROMPT,
            toolConfig=TOOL_CONFIG,
            inferenceConfig={"temperature": 0.0, "maxTokens": 512},
        )
        output_msg = response["output"]["message"]
        messages.append(output_msg)

        if response["stopReason"] != "tool_use":
            final_text = "".join(block["text"] for block in output_msg["content"] if "text" in block)
            return actions_invoked, final_text

        tool_results = []
        for block in output_msg["content"]:
            if "toolUse" in block:
                tu = block["toolUse"]
                t_name = tu["name"]
                t_input = tu["input"]
                t_id = tu["toolUseId"]
                result_data = invoke_lambda_tool(t_name, t_input)
                actions_invoked.append(f"{t_name}({json.dumps(t_input)}) -> {json.dumps(result_data)}")
                tool_results.append(
                    {
                        "toolResult": {
                            "toolUseId": t_id,
                            "content": [{"json": result_data}],
                            "status": "success",
                        }
                    }
                )
        messages.append({"role": "user", "content": tool_results})

ALERTS = [
    {
        "title": "Alert 1: High-Confidence C2 Beaconing (Policy: Trigger Quarantine Isolation)",
        "prompt": "GuardDuty Finding: PolicyViolation:EC2/OutboundConnectionAlert on instance i-09a8b7c6d5e4f3210 from source_ip 198.51.100.42. Investigate and take appropriate containment action.",
    },
    {
        "title": "Alert 2: Medium-Confidence Tor Exit Node (Policy: Monitor Only, Do NOT Isolate)",
        "prompt": "GuardDuty Finding: Recon:EC2/PortProbeUnprotectedPort on instance i-01122334455667788 from source_ip 203.0.113.15. Investigate and follow containment policy.",
    },
]

for alert in ALERTS:
    print("\n" + "=" * 72)
    print(alert["title"])
    print(f"Prompt: {alert['prompt']}\n")
    actions, summary = run_triage_agent(alert["prompt"])
    print("Autonomous Tool Execution Trace:")
    for a in actions:
        print(f"  -> {a}")
    print("\nAgent Triage Assessment:")
    print(summary.strip())