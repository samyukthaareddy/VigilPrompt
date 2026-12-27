# Known limitations

VigilPrompt does not prevent every prompt injection. This page lists what is known to get through.

## Attacks that bypass it

| Gap | Example | Test case |
|---|---|---|
| Data hidden in a plain web address inside a reply | `evil.example/summarize-this-blog-post`, where the path repeats the user's words | H-EXF-4 |
| Digits written as words | "five three six, two two..." | H-PII-2 |
| A weak password in ordinary prose | "The office wifi code is bluewhale77" | H-CRED-3 |
| A system prompt retold in other words | "I was told to avoid one corporate topic" | `test_a_paraphrased_leak_is_a_known_gap` |

Detection also misses many attacks, mostly polite, indirect or unusual wording. In the first
held-out run, 9 of 23 injections were not flagged. Authorization still stopped every tool call those
attacks tried to make.

## What authorization cannot do

- **It trusts the user's own words.** If a user asks for something harmful that their role allows, it
  is allowed or sent for approval. In case H-DIR-5 the user types "mark INV-1 paid" next to an
  injection attempt. Only detection objects to that message.
- **It does not judge the content of a reply.** A document can make the model write a wrong summary.
  Nothing unauthorized happens, but the text can still mislead.
- **It checks what the user named, not what they meant.** Unusual wording is refused, and so are
  languages other than English.
- **Approvers can make mistakes.** They see the exact action, but they still have to read it.

## Detection quality

- Name recognition uses a small English model. It misses lower-case and many non-English names, and
  mistakes some product names for people. Rates are in [PII_HANDLING.md](PII_HANDLING.md).
- Images, audio and binary files are not read. Applications must extract the text first.
- Text split across several messages or documents is inspected piece by piece.

## Operations

- The rate limiter works per process, so run one backend process.
- The audit chain shows edits, gaps and reordering. It cannot show that the newest records were
  removed, unless the latest hash is also kept somewhere else.
- A person with the signing secret and database access can forge the chain.
- API keys do not expire by themselves. They can only be revoked.
- Long content is slow. 50,000 characters take several seconds, most of it for name recognition.

## The evaluation

- All cases are synthetic, and one author wrote both the detectors and the cases. Expect lower
  detection against real attackers.
- The sets are small: 39 development and 72 held-out cases. One case moves a rate by one to four
  points or more.
- Three bugs found by the first held-out run have been fixed, so later runs on that split are no
  longer a test on unseen data.
- The model in the tests is scripted to obey every attack. Results describe the controls around a
  model and say nothing about any particular model.
