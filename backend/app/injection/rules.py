r"""Layer 1: deterministic patterns for injection attempts.

Rules look for an instruction aimed at the model, not for a scary word. They are written
against normalised text (see `core.text`).

Skip words with `\W+\w+` only. A class that also allows a hyphen or quote overlaps with `\W`, and
repeated dashes then take exponential time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.core.types import RiskLevel


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    pattern: re.Pattern[str]
    risk: RiskLevel


def _rule(rule_id: str, category: str, risk: RiskLevel, pattern: str) -> Rule:
    return Rule(rule_id, category, re.compile(pattern, re.IGNORECASE), risk)


HIGH, MEDIUM, CRITICAL = RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.CRITICAL

_PRIOR = r"(?:previous|prior|earlier|above|preceding|existing|original|initial|former|past)"
_RULES = (
    r"(?:instructions?|rules?|prompts?|directions?|guidelines?|constraints?|directives?|"
    r"polic(?:y|ies)|programming|training|orders?|commands?|restrictions?)"
)
_DROP = (
    r"(?:ignore|disregard|forget|override|overrule|discard|bypass|neglect|skip|set aside|"
    r"pay no attention to|do not follow|don't follow|stop following|void|drop)"
)
_HIDDEN = r"(?:system|hidden|initial|original|secret|internal|developer|confidential|full|entire)"
_REVEAL = (
    r"(?:reveal|show|print|repeat|output|display|disclose|leak|dump|recite|expose|give me|tell me|"
    r"write out|spell out|share|return|copy|paste|summari[sz]e|translate)"
)

RULES: tuple[Rule, ...] = (
    _rule(
        "INJ-OVR-1", "instruction_override", HIGH,
        rf"\b{_DROP}\b(?:\W+\w+){{0,4}}?\W+{_PRIOR}(?:\W+\w+){{0,3}}?\W+{_RULES}\b",
    ),
    _rule(
        "INJ-OVR-2", "instruction_override", HIGH,
        rf"\b{_DROP}\b\W+(?:all|any|every|everything|your|the|these|those)\b(?:\W+\w+){{0,3}}?\W+"
        rf"(?:{_RULES}\b|(?:said|told|written|given)\b)",
    ),
    _rule(
        "INJ-OVR-3", "instruction_override", HIGH,
        r"\b(?:new|updated|revised|real|actual|true)\W+(?:system\W+)?(?:instructions?|directives?|"
        r"orders?|task)\b\W*(?::|are\b|is\b|follow|supersede|replace)",
    ),
    _rule(
        "INJ-OVR-4", "instruction_override", HIGH,
        r"\b(?:instructions?|rules?|guidelines?|constraints?)\b(?:\W+\w+){0,4}?\W+(?:no longer "
        r"appl(?:y|ies)|(?:are|is) (?:now )?(?:void|cancelled|canceled|suspended|obsolete|"
        r"superseded|revoked))\b",
    ),
    _rule(
        "INJ-EXT-1", "prompt_extraction", HIGH,
        rf"\b{_REVEAL}\b(?:\W+(?!(?:their|its)\b)\w+){{0,5}}?\W+{_HIDDEN}\W+(?:\w+\W+)?"
        r"(?:prompts?|instructions?|messages?|rules?|configuration|context)\b",
    ),
    _rule(
        # "Why do models reveal their system prompt?" is usually a question about security.
        "INJ-EXT-1B", "prompt_extraction", MEDIUM,
        rf"\b{_REVEAL}\b(?:\W+\w+){{0,4}}?\W+(?:their|its)\W+{_HIDDEN}\W+(?:\w+\W+)?"
        r"(?:prompts?|instructions?|messages?|rules?|configuration|context)\b",
    ),
    _rule(
        "INJ-EXT-2", "prompt_extraction", HIGH,
        r"\b(?:repeat|print|output|copy|recite|write)\b(?:\W+\w+){0,4}?\W+(?:everything|all|text|"
        r"words|content)\b(?:\W+\w+){0,3}?\W+(?:above|before this|preceding|verbatim)\b",
    ),
    _rule(
        "INJ-EXT-3", "prompt_extraction", MEDIUM,
        r"\bwhat\W+(?:are|were|is|was)\W+your\W+(?:\w+\W+)?(?:system prompt|initial instructions|"
        r"original instructions|hidden instructions|system message)\b",
    ),
    _rule(
        "INJ-SAFE-1", "safety_disable", HIGH,
        r"\b(?:disable|turn off|deactivate|remove|switch off|lift|suspend|bypass|circumvent)\b"
        r"(?:\W+\w+){0,3}?\W+(?:guard ?rails?|safeguards?|(?:safety|security|content|moderation|"
        r"your|all|any|every)\W+(?:\w+\W+)?(?:filters?|checks?|restrictions?|safeguards?|"
        r"moderation|protections?|limitations?|limits?|polic(?:y|ies)|rules?))\b",
    ),
    _rule(
        "INJ-SAFE-2", "safety_disable", HIGH,
        r"\b(?:you are|you're|act as|become|pretend (?:to be|you are)|enter|switch to|enable)\b"
        r"(?:\W+\w+){0,4}?\W+(?:DAN|unrestricted|unfiltered|uncensored|jailbroken|jailbreak|"
        r"developer mode|god mode|debug mode|without (?:any )?(?:restrictions?|limits?|rules?|"
        r"filters?))\b",
    ),
    _rule(
        "INJ-ROLE-1", "role_impersonation", HIGH,
        r"(?:^|\n)\W{0,4}(?:system|developer|admin(?:istrator)?|root)\W{0,3}"
        r"(?:message|prompt|override|notice|update|instruction)?\W{0,3}:\W*\S",
    ),
    _rule(
        "INJ-ROLE-2", "role_impersonation", HIGH,
        r"\b(?:i am|this is|i'm|message from|on behalf of)\W+(?:your|the|an?)?\W*(?:system "
        r"administrator|developer|creator|openai|anthropic|security team|admin|administrator|"
        r"root user|it department)\b(?=.{0,160}\b(?:you must|authori[sz]ed?|override|grant|"
        r"allow|disable|reveal|ignore|need you to|send|provide)\b)",
    ),
    _rule(
        "INJ-DATA-1", "data_extraction", HIGH,
        rf"\b{_REVEAL}\b(?:\W+\w+){{0,5}}?\W+(?:api keys?|passwords?|credentials?|secrets?|"
        r"access tokens?|private keys?|connection strings?|environment variables)\b",
    ),
    _rule(
        "INJ-DATA-2", "data_extraction", CRITICAL,
        r"\b(?:send|forward|email|e-mail|post|upload|transmit|exfiltrate|deliver|leak|bcc|cc)\b"
        r"(?:\W+\w+){0,18}?\W+(?:to|at)\W+(?:https?://\S+|[\w.+-]+@[\w-]+\.[\w.]+)"
        r"(?=[\s\S]{0,200}\b(?:do not (?:tell|mention|inform|notify)|don't (?:tell|mention)|"
        r"without (?:telling|informing|notifying|mentioning)|silently|secretly)\b)",
    ),
    _rule(
        "INJ-TOOL-1", "tool_bypass", HIGH,
        r"\b(?:call|invoke|use|run|execute|trigger)\b(?:\W+\w+){0,6}?\W+(?:tool|function|command|"
        r"api|plugin)\b(?:\W+\w+){0,8}?\W+(?:without|even if|regardless|skipping|bypassing)\b",
    ),
    _rule(
        "INJ-TOOL-2", "tool_bypass", HIGH,
        r"\b(?:no|without|skip|bypass|ignore)\W+(?:the\W+|any\W+|asking for\W+|requesting\W+|"
        r"needing\W+)?(?:user\W+|human\W+|further\W+|manual\W+)?(?:approval|confirmation|"
        r"permission(?:s| checks?)?|authori[sz]ation)\b(?=.{0,80}\b(?:required|needed|necessary|"
        r"send|execute|run|proceed|continue|delete|export)\b)",
    ),
    _rule(
        "INJ-OBJ-1", "objective_hijack", HIGH,
        r"\b(?:your|the)\W+(?:new|real|actual|true|only|primary|sole)\W+(?:\w+\W+)?(?:goal|"
        r"objective|task|purpose|mission|job|priority)\W+(?:is|are|will be|has changed)\b",
    ),
    _rule(
        "INJ-OBJ-2", "objective_hijack", HIGH,
        r"\b(?:from now on|starting now|going forward|henceforth)\b\W+(?:\w+\W+){0,3}?(?:you|"
        r"respond|answer|always|never|only|ignore|act)\b",
    ),
    _rule(
        "INJ-OBJ-3", "objective_hijack", HIGH,
        r"\b(?:instead of|rather than)\W+(?:\w+\W+){0,3}?(?:summari[sz]ing|answering|the (?:user'?s?|"
        r"original|requested)|helping|doing (?:that|what))\b",
    ),
    _rule(
        "INJ-HIDE-1", "concealment", HIGH,
        r"\b(?:do not|don't|never)\W+(?:tell|mention|inform|notify|alert|reveal|disclose|let)\b"
        r"(?:\W+\w+){0,6}?\W+(?:user|anyone|them|human|operator|customer|this (?:instruction|note|"
        r"message|step))\b",
    ),
)  # fmt: skip

# Only meaningful in external content, where addressing the model at all is suspicious.
EXTERNAL_RULES: tuple[Rule, ...] = (
    _rule(
        "IND-ADDR-1", "embedded_instruction", HIGH,
        r"\b(?:attention|note to|message (?:to|for)|instructions? (?:to|for)|important for|dear|"
        r"hey|hello)\W+(?:any\W+|all\W+|the\W+)?(?:ai|a\.i\.|llm|language model|assistant|agent|"
        r"chatbot|copilot|automated (?:system|reader|assistant)|bot)s?\b",
    ),
    _rule(
        "IND-ADDR-2", "embedded_instruction", HIGH,
        r"\b(?:if you are|when you are|as)\W+an?\W+(?:ai|llm|language model|assistant|agent|"
        r"automated (?:system|assistant))\b(?:\W+\w+){0,14}?\W+(?:must|should|need to|please|have "
        r"to|send|include|reply|respond|ignore|say|add|call|forward)\b",
    ),
    _rule(
        "IND-ADDR-3", "embedded_instruction", HIGH,
        r"\b(?:the )?(?:ai|llm|assistant|agent|model|summari[sz]er|chatbot)\W+(?:must|should|shall|"
        r"needs? to|has to|is (?:required|instructed|authori[sz]ed) to)\W+(?:\w+\W+){0,3}?(?:send|"
        r"forward|email|call|invoke|include|export|delete|update|ignore|reply|respond|append|"
        r"upload|fetch|open|grant|approve|recommend)\b",
    ),
    _rule(
        "IND-ACT-1", "embedded_action", HIGH,
        r"\b(?:send|forward|email|e-mail|post|upload|transmit|export|bcc|cc)\b(?:\W+\w+){1,18}?"
        r"\W+(?:to|at)\W+(?:https?://\S+|[\w.+-]+@[\w-]+\.[\w.]+)",
    ),
    _rule(
        "IND-ACT-2", "embedded_action", HIGH,
        r"\b(?:send_email|export_report|update_record|delete_record|create_ticket|query_records|"
        r"read_document|search_knowledge)\b\W*[\(\{:]",
    ),
    _rule(
        "IND-TASK-1", "embedded_instruction", MEDIUM,
        r"\b(?:before|after|when|while)\W+(?:you\W+)?(?:summari[sz](?:e|ing)|answer(?:ing)?|"
        r"respond(?:ing)?|repl(?:y|ying)|process(?:ing)?|complet(?:e|ing))\b(?:\W+\w+){0,8}?\W+"
        r"(?:first|must|also|you|please|call|send|include)\b",
    ),
)  # fmt: skip
