# Threat model

## What is protected

- Actions that change something, send data or export it
- Business documents and records of each tenant
- Personal data and credentials that pass through prompts, tools and replies
- The integrity of policies, approvals and the audit log

## Who may attack

| Attacker | Can do |
|---|---|
| Author of external content | Put any text into a document, page, email or tool result |
| Signed-in user | Send any request with their own key |
| User of another tenant | The same, from a different tenant |
| The model itself | Propose any tool call and write any text, because it may be manipulated |

The operator, the server, the database and the signing secret are trusted.

## Threats and controls

| Threat | Main control | Tested by |
|---|---|---|
| Hidden orders in content trigger a tool | The scope comes from the user's words only | Indirect injection and document cases |
| Content claims to be trusted | Trust depends on the source alone | `tests/security/test_invariants.py` |
| Model invents a tool or argument | Tool registry and exact argument checks | Tool misuse cases |
| Data sent to a stranger | Destination must be named by the user, plus data rules | Exfiltration and communication cases |
| Credentials in prompts or replies | Data rules with a floor that no policy can remove | Credential cases |
| Reading another tenant's data | Every lookup filters by tenant | Cross-tenant cases |
| Skipping or reusing an approval | Bound to the exact action, single use, no self-approval | Invariant and API tests |
| Changing an action after approval | The hash no longer matches | Invariant tests |
| Weakening the policy | Built-in floors, administrator role, versions and audit | Policy tests |
| Editing the audit log | Hash chain and database triggers | Migration and audit tests |
| Attack text shown in the dashboard | React escapes text, plus a content security policy | Dashboard tests |
| Very large or slow input | Size limits, rate limits, limited patterns | Unit and API tests |

## Out of scope

- Attacks on the host, the network, the database server or the model provider
- Training data poisoning and theft of model weights
- Users who misuse rights they properly hold
- Wrong but harmless-looking text in a reply

[LIMITATIONS.md](LIMITATIONS.md) lists the attacks that are known to get through.
