# Policies

Each tenant has one active policy document. Every change creates a new version, and old versions stay
available for rollback. Saving never activates a version.

## Workflow

1. Edit data rules on the DLP policy manager page, or the whole document in Policy management.
2. Test the draft. It is compared with the active policy on a sample text.
3. Activate it. The change applies to the next request.
4. Roll back if needed. All steps are in the audit log.

## Sections

| Section | Controls |
|---|---|
| `injection` | Risk levels at which text is reviewed, blocked or withheld |
| `pii` | Protection mode for each type, custom types and reversible tokens |
| `dlp_rules` | Which data may flow where |
| `authorization` | Approval threshold, internal domains, disabled tools and external tools |
| `output` | Handling of prompt leaks, unsafe instructions and unsupported claims |

## A data rule

```json
{
  "policy_id": "PII-TOOLS",
  "description": "Contact details may go to internal recipients only.",
  "scope": ["tool_arguments"],
  "data_types": ["EMAIL", "PHONE", "ADDRESS", "DATE_OF_BIRTH"],
  "allowed_roles": ["*"],
  "allowed_destinations": ["internal"],
  "enforcement": "redact",
  "severity": "medium",
  "version": 1,
  "enabled": true
}
```

The data may flow only when both the role and the destination are listed. An empty list permits
nobody. Destinations are `internal`, an exact address, `@domain` or `*`. When several rules apply, the
strictest one wins.

## An external tool

Applications can register their own tools under `authorization.external_tools`. VigilPrompt decides,
and the application runs the tool.

```json
{
  "name": "issue_refund",
  "description": "Refund an order.",
  "operation": "WRITE",
  "risk": "high",
  "params": [{"name": "order_id", "kind": "resource"}],
  "intent_terms": ["refund"],
  "external": true
}
```

## Floors that a policy cannot remove

- High-risk actions, deletions and administrator actions need approval.
- Credentials are blocked in replies and tool calls, and removed from input, even when their rule is
  switched off.
- A policy cannot redefine a built-in tool.
- Patterns that could run for a very long time are refused.
