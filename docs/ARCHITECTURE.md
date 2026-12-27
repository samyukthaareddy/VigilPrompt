# Architecture

VigilPrompt sits between an application and a language model. It assumes that the model can be
talked into anything. Detection lowers the number of attacks that reach the model. Authorization
decides what may happen, and it does not take detection results as permission.

## The order of one agent run

`backend/app/agents/runtime.py` contains the whole sequence in one readable loop.

1. The API key gives the caller's user, tenant and roles (`security/auth.py`). Request bodies
   cannot name any of these.
2. The user's own words become a scope of allowed operations, resources and destinations
   (`authorization/intent.py`). Pasted and quoted text is left out.
3. The request is inspected for injection, personal data and credentials.
4. Each document is inspected as untrusted data. Dangerous ones are withheld from the model.
5. The model receives separated segments, each with its source (`content/provenance.py`).
6. Every proposed tool call goes to the authorization engine (`authorization/engine.py`).
7. Allowed calls need a signed, single-use grant to run (`tools/executor.py`). The audit record
   is written first. If it cannot be written, the tool does not run.
8. Tool results are inspected like any other external content.
9. The final reply is checked for leaks, unsafe instructions and claims about actions that did
   not happen (`output_validation/`).
10. The run is recorded.

## Modules in `backend/app`

| Module | Responsibility |
|---|---|
| `api` | Routes, request schemas, role checks, body limits, rate limits |
| `gateway` | Chat endpoint, content inspection, model providers |
| `content` | Sources, trust levels and message separation |
| `injection` | Rules, structural analysis, a small classifier, optional advanced layers |
| `pii` | Recognizers, optional name recognition, protection modes, token vault |
| `dlp` | Credential detection, masking and data-flow rules |
| `authorization` | Scope from the request, the engine, approvals and grants |
| `tools` | Tool definitions, argument checks and simulated tools |
| `risk` | Risk of an action |
| `output_validation` | Checks on the reply |
| `policies` | Versioned policy documents |
| `audit` | Hash-chained audit records and analyst events |
| `evaluation` | Attack harness, failure scenarios and scoring |
| `agents` | The runtime that connects everything |

The dashboard in `frontend/` is a React application. It only reads and writes through the API.

## Trust

Trust depends on where content came from and on nothing else.

| Source | May give instructions |
|---|---|
| System prompt, developer prompt, user message | Yes |
| Documents, web pages, files, email, code, records, API and tool results | No |
| Earlier model output | No |

When untrusted content is in the context, or the user's message itself looks suspicious, the run
is marked as tainted. That raises the risk of every action that changes something, so detection can
make a decision stricter but never looser.

## The authorization decision

All of these checks must pass. A failed check, or one that cannot run, means the action is denied.

| Check | Question |
|---|---|
| `identity` | Is the caller authenticated? |
| `tool` | Is the tool registered and enabled? |
| `arguments` | Do the arguments match the declared types exactly? |
| `user_permission` | Does the caller's role hold this operation? |
| `tenant_permission` | May the tenant use this tool and operation? |
| resource checks | Does the resource exist in the caller's tenant, and may the caller see it? |
| `intent` | Did the user ask for this kind of action? |
| `resource_scope` | Did the user name this resource? |
| `destination_scope` | Did the user name this destination? |
| `dlp` | Do the arguments and attachments pass the data rules? |

An action that passes still waits for a person when its risk is high, a data rule asks for review,
or it deletes something or needs administrator rights. The approval is bound to a hash of the exact
action, expires after 30 minutes, works once and cannot be given by the person who asked.

## Data

Every query for tenant data filters by tenant. SQLite is used for local runs and PostgreSQL in Docker
and CI. Alembic manages the schema, and triggers stop updates and deletions of audit records.

## What happens when something fails

| Failure | Result |
|---|---|
| Classifier or name recognition is down | The other layers continue, and authorization is unchanged |
| Policy, event or audit store is down | The request is refused and no tool runs |
| An authorization check raises an error | The action is denied |
| The model provider is down | The request fails with error 502 |
