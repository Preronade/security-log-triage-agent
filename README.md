# Security Log Triage Agent

An autonomous AI agent that analyzes system authentication logs, cross-references suspicious IP addresses against real-world threat intelligence, and flags confirmed threats — built with LangChain (LangGraph agents), Groq, and the AbuseIPDB API.

## What it does

Given a raw log file, the agent independently:
1. Retrieves and reads the logs
2. Identifies patterns that indicate malicious activity (brute-force login attempts, port scans, SQL injection payloads, anomalous data transfers)
3. Checks the reputation of any suspicious IP against AbuseIPDB's abuse-report database
4. Flags confirmed threats with a clear, evidence-based reason
5. Produces a human-readable summary with recommended next steps

No part of this logic is hardcoded as `if/else` rules — the LLM reasons over the raw log text and decides, at each step, which tool to call next and why.

## Architecture

- **LLM**: Groq (`openai/gpt-oss-120b`) — chosen for fast inference and a generous free tier
- **Framework**: LangChain's `create_agent` (LangGraph under the hood) — implements the ReAct loop (Reason → Act → Observe → repeat)
- **Tools**:
  - `get_logs` — reads the raw log file
  - `check_ip_reputation` — queries AbuseIPDB for an abuse confidence score, report count, and country
  - `flag_ip` — records a flagged IP with a reason
- **Human-in-the-loop**: `interrupt_before=["tools"]` pauses execution before every tool call, requiring explicit approval before the agent acts — mirroring how a real SOC analyst reviews automated recommendations before acting on them.

## A finding worth noting: reputation vs. behavioral evidence

During testing, an early version of the agent (before an explicit system prompt) showed an inconsistency: it flagged a brute-force login attempt with a **0% abuse reputation score**, correctly reasoning that live behavioral evidence mattered more than a clean history — but it **failed to flag** a SQL injection attempt and a large anomalous outbound data transfer, both also with 0% reputation scores, treating the clean history there as reassuring rather than simply unproven.

This is a real and instructive failure mode: reputation databases lag behind fresh attack infrastructure, so a clean score is not evidence of safety — it just means the IP hasn't been reported *yet*. An agent (or analyst) that leans too heavily on reputation for some threat types but not others produces inconsistent, and therefore unreliable, triage.

**Fix:** adding one explicit system-prompt instruction — *flag based on log evidence; use reputation only to prioritize severity, never to decide whether to flag* — resolved the inconsistency. On re-run, the agent correctly flagged all four confirmed threats, including both previously-missed cases, and even proactively checked the reputation of the internal host involved in the data transfer as an extra verification step.

This is the core lesson from the project: **agent behavior is highly sensitive to how explicitly its decision criteria are stated**, and testing an agent against a deliberately mixed dataset (real threats + reputation-clean threats + normal noise) is necessary to catch this kind of gap before it reaches production.

## Example run

Log input included: two brute-force bursts from one IP (7 rapid + 2 rapid failed logins), a port scan, a SQL injection payload, a 2.3GB anomalous outbound transfer, and several normal logins (including isolated, non-suspicious failed logins as noise).

**Result after the fix:** all 4 real threats correctly identified and flagged; all normal activity and isolated failed logins correctly left unflagged.

## What I'd improve next

- Give `check_ip_reputation` more weight in the flagging *reason* text, not just as a pass/fail gate
- Add a second reputation source to cross-validate (AbuseIPDB alone can have gaps)
- Move from a synthetic log file to real system logs (`/var/log/auth.log`) for a production-realistic test
- Add persistent storage for flagged IPs instead of an in-memory stub, so results survive across runs

## Tech stack

Python · LangChain / LangGraph · Groq API · AbuseIPDB API · `uv` for environment management