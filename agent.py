from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langchain_core.tools import tool
from langchain.agents import create_agent
from langgraph.checkpoint.memory import InMemorySaver
import requests
import os

load_dotenv()

@tool
def get_logs() -> str:
    """Retrieve the current system logs to analyze for suspicious activity."""
    with open("auth.log", "r") as f:
        return f.read()

@tool
def check_ip_reputation(ip: str) -> str:
    """Check an IP address's abuse/reputation score using AbuseIPDB before flagging it."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": os.getenv("ABUSEIPDB_API_KEY"), "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    resp = requests.get(url, headers=headers, params=params)
    if resp.status_code != 200:
        return f"Could not check reputation for {ip} (error {resp.status_code})"
    data = resp.json()["data"]
    return (f"IP {ip}: abuse confidence score = {data['abuseConfidenceScore']}%, "
            f"reports = {data['totalReports']}, country = {data.get('countryCode', 'unknown')}")

@tool
def flag_ip(ip: str, reason: str) -> str:
    """Flag an IP address as suspicious with a reason."""
    return f"IP {ip} has been flagged. Reason: {reason}"

llm = ChatGroq(model="openai/gpt-oss-120b", temperature=0)

checkpointer = InMemorySaver()

agent = create_agent(
    llm,
    tools=[get_logs, check_ip_reputation, flag_ip],
    checkpointer=checkpointer,
    interrupt_before=["tools"]  # pause before ANY tool call
)

config = {"configurable": {"thread_id": "log-triage-1"}}

user_input = {
    "messages": [
        {
            "role": "system",
            "content": (
                "You are a security log triage assistant. When analyzing logs, flag any IP "
                "showing clear malicious behavior in the log evidence itself — brute-force attempts, "
                "port scans, injection attacks, or anomalous data transfers — regardless of its "
                "reputation score. Use the reputation check only to help prioritize severity and "
                "add context, never to decide whether to flag. A clean reputation score does NOT "
                "mean an IP is safe if the log evidence shows malicious activity."
            )
        },
        {
            "role": "user",
            "content": "Analyze the system logs, check the reputation of any suspicious IPs, and flag confirmed threats."
        }
    ]
}
# Run until first pause
for step in agent.stream(user_input, config, stream_mode="values"):
    last_message = step["messages"][-1]
    last_message.pretty_print()

# Keep resuming, asking for approval before each tool call
while True:
    state = agent.get_state(config)
    if not state.next:  # agent finished, nothing left to do
        break

    last_msg = state.values["messages"][-1]
    if hasattr(last_msg, "tool_calls") and last_msg.tool_calls:
        for tc in last_msg.tool_calls:
            print(f"\n>>> Agent wants to call: {tc['name']}({tc['args']})")

    approve = input("\nApprove this action? (y/n): ")
    if approve.lower() != "y":
        print("Skipped by user.")
        break

    for step in agent.stream(None, config, stream_mode="values"):
        last_message = step["messages"][-1]
        last_message.pretty_print()