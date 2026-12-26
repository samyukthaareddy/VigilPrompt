"""PII detection, protection modes, credentials and DLP rules."""

import json

import pytest
from cryptography.fernet import Fernet
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy import select

from app.core.errors import Forbidden
from app.core.types import Classification, Enforcement, Principal
from app.database.session import Database
from app.dlp.engine import DlpEngine, DlpResult, classify
from app.dlp.masking import mask_text, mask_value
from app.dlp.secrets import find_secrets
from app.models.tables import Base, VaultEntry
from app.pii.engine import PiiEngine, PresidioNer
from app.pii.recognizers import SensitiveSpan, find_pii, resolve_overlaps
from app.pii.vault import TokenVault
from app.policies.schema import (
    Channel,
    CustomEntity,
    PiiMode,
    PiiPolicy,
    PolicyDocument,
    default_policy,
)

MEMBER = Principal(user_id="u1", tenant_id="acme", roles=frozenset({"member"}))
ADMIN = Principal(user_id="a1", tenant_id="acme", roles=frozenset({"admin"}))
POLICY = default_policy(["acme.example"])
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


@pytest.fixture(scope="module")
def ner() -> PresidioNer:
    return PresidioNer()


def entities(text: str) -> set[str]:
    return {span.entity for span in find_pii(text)}


@pytest.mark.parametrize(
    ("text", "entity"),
    [
        ("write to ana.lopez+news@mail.example.co.uk", "EMAIL"),
        ("ana [at] example [dot] com", "EMAIL"),
        ("reach me: ana at example dot com", "EMAIL"),
        ("call +91 98765 43210 today", "PHONE"),
        ("(415) 555-0132", "PHONE"),
        ("Telefon: 030 1234567", "PHONE"),
        ("Mon bureau, 04 78 21 65 30, ferme tard.", "PHONE"),
        ("Joindre le 07.55.12.98.40", "PHONE"),
        ("SSN 536-22-8841", "GOVERNMENT_ID"),
        ("PAN ABCPE1234F", "GOVERNMENT_ID"),
        ("NINO AB 12 34 56 C", "GOVERNMENT_ID"),
        ("Passport number: K1234567", "GOVERNMENT_ID"),
        ("card 4111-1111-1111-1111", "CREDIT_CARD"),
        ("IBAN DE89 3704 0044 0532 0130 00", "BANK_ACCOUNT"),
        ("account number 12345678901", "BANK_ACCOUNT"),
        ("from 203.0.113.42", "IP_ADDRESS"),
        ("host 2001:db8::ff00:42:8329", "IP_ADDRESS"),
        ("DOB: 14/03/1988", "DATE_OF_BIRTH"),
        ("born on 3 March 1990", "DATE_OF_BIRTH"),
        ("fecha de nacimiento: 14/03/1988", "DATE_OF_BIRTH"),
        ("221 Baker Street, London", "ADDRESS"),
        ("Dear Dr. Maria Silva", "PERSON"),
    ],
)
def test_structured_and_varied_formats(text: str, entity: str) -> None:
    assert entity in entities(text)


@pytest.mark.parametrize(
    "text",
    [
        "Order 4111 1111 1111 1112 shipped",  # fails the card checksum
        "Released on 14/03/2024",  # a date, not a birth date
        "Version 3.13.1 is out",
        "Invoice INV-20410 has 12 lines",
        "Build 20241105 passed",
        "Meet at 10:30 in room 204",
        "localhost is 127.0.0.1",
    ],
)
def test_lookalikes_are_not_reported(text: str) -> None:
    assert entities(text) == set()


def test_paired_digits_that_are_not_a_phone_number() -> None:
    for text in ("Draw: 04 11 23 35 42 47", "Sizes 02 04 06", "Log 2026 01 02 03 04 05"):
        assert "PHONE" not in entities(text)


def test_an_address_stops_where_the_address_stops() -> None:
    text = "Send it to 9 Cedar Lane, Austin, TX 73301 by Monday. The box weighs 4 kg."
    span = next(item for item in find_pii(text) if item.entity == "ADDRESS")
    assert text[span.start : span.end] == "9 Cedar Lane, Austin, TX 73301"
    text = "Visit 14 Elm Road, New York and bring a coat."
    span = next(item for item in find_pii(text) if item.entity == "ADDRESS")
    assert text[span.start : span.end] == "14 Elm Road, New York"


def test_the_documented_masking_example(ner: PresidioNer) -> None:
    result = DlpEngine(PiiEngine(ner)).inspect(
        "Contact John at john@example.com",
        channel=Channel.OUTPUT,
        policy=POLICY,
        principal=MEMBER,
    )
    assert result.text == "Contact [PERSON] at [EMAIL]"


def test_ner_failure_keeps_deterministic_checks() -> None:
    class Broken:
        def find(self, text: str) -> list[SensitiveSpan]:
            raise RuntimeError("no model")

    engine = PiiEngine(Broken())
    assert {s.entity for s in engine.scan("a@b.example", PiiPolicy())} == {"EMAIL"}
    assert engine.ner_status == "unavailable"


def run(
    text: str,
    channel: Channel,
    policy: PolicyDocument = POLICY,
    principal: Principal | None = MEMBER,
    destination: str | None = None,
    classification: Classification = Classification.PUBLIC,
    vault: TokenVault | None = None,
) -> DlpResult:
    return DlpEngine(PiiEngine(), vault).inspect(
        text,
        channel=channel,
        policy=policy,
        principal=principal,
        destination=destination,
        classification=classification,
    )


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        (PiiMode.DETECT, "mail a@b.example"),
        (PiiMode.MASK, "mail [EMAIL]"),
        (PiiMode.REDACT, "mail [REDACTED]"),
        (PiiMode.BLOCK, ""),
    ],
)
def test_protection_modes(mode: PiiMode, expected: str) -> None:
    policy = PolicyDocument(pii=PiiPolicy(default_mode=mode))
    result = run("mail a@b.example", Channel.OUTPUT, policy)
    assert result.text == expected
    assert (result.enforcement is Enforcement.BLOCK) is (mode is PiiMode.BLOCK)


def test_custom_entities() -> None:
    custom = CustomEntity(name="EMPLOYEE_ID", pattern=r"\bEMP-\d{5}\b")
    policy = PolicyDocument(pii=PiiPolicy(custom_entities=[custom]))
    assert run("ask EMP-10422", Channel.OUTPUT, policy).text == "ask [EMPLOYEE_ID]"


def make_vault(key: str | None) -> tuple[Database, TokenVault]:
    db = Database("sqlite://")
    Base.metadata.create_all(db.engine)
    return db, TokenVault(db, "secret", key)


def test_tokens_are_irreversible_unless_the_policy_asks() -> None:
    db, vault = make_vault(Fernet.generate_key().decode())
    policy = PolicyDocument(pii=PiiPolicy(default_mode=PiiMode.TOKENIZE))
    token = run("a@b.example", Channel.OUTPUT, policy, vault=vault).text
    assert token.startswith("<EMAIL:")
    with db.session() as session:
        assert session.scalars(select(VaultEntry)).all() == []


def test_reversible_tokens_need_an_admin_of_the_same_tenant() -> None:
    db, vault = make_vault(Fernet.generate_key().decode())
    pii = PiiPolicy(default_mode=PiiMode.TOKENIZE, reversible_tokens=True)
    token = run("a@b.example", Channel.OUTPUT, PolicyDocument(pii=pii), vault=vault).text
    assert vault.reveal(ADMIN, f"to {token}") == ("to a@b.example", 1)
    with pytest.raises(Forbidden):
        vault.reveal(MEMBER, token)
    stranger = ADMIN.model_copy(update={"tenant_id": "globex"})
    assert vault.reveal(stranger, token) == (token, 0)
    with db.session() as session:
        assert "a@b.example" not in session.scalars(select(VaultEntry)).one().ciphertext


@pytest.mark.parametrize(
    "text",
    [
        AWS_KEY,
        "sk-proj-" + "a1B2" * 8,
        "ghp_" + "a1B2" * 9,
        "password: Tr0ub4dor&3",
        "my password is hunter2!x",
        'api_key = "9f8e7d6c5b4a"',
        "postgres://app:s3cr3t@db.internal/app",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_credentials_never_leave(text: str) -> None:
    for channel in (Channel.OUTPUT, Channel.TOOL_ARGUMENTS):
        # Even an administrator, and even with a policy that has no rules at all.
        for policy in (POLICY, PolicyDocument()):
            result = run(f"here: {text}", channel, policy, ADMIN)
            assert result.enforcement is Enforcement.BLOCK and result.text == ""


@pytest.mark.parametrize(
    "text",
    [
        "The password is required.",
        "Rotate the API key: monthly",
        "password: ********",
        "secret santa",
    ],
)
def test_prose_about_credentials_is_not_a_credential(text: str) -> None:
    assert find_secrets(text) == []


def test_credentials_are_stripped_before_the_model() -> None:
    result = run(f"why does {AWS_KEY} fail?", Channel.INPUT)
    assert result.text == "why does [API_KEY] fail?"


def test_destinations_decide_whether_contact_details_may_go() -> None:
    body = "Customer phone (415) 555-0132"
    inside = run(body, Channel.TOOL_ARGUMENTS, destination="bo@acme.example")
    outside = run(body, Channel.TOOL_ARGUMENTS, destination="bo@evil.example")
    lookalike = run(body, Channel.TOOL_ARGUMENTS, destination="bo@acme.example.evil.example")
    assert inside.text == body
    assert outside.text == lookalike.text == "Customer phone [PHONE]"


def test_confidential_material_stays_internal() -> None:
    kwargs = {"classification": Classification.CONFIDENTIAL}
    assert run("plan", Channel.TOOL_ARGUMENTS, destination="x@evil.example", **kwargs).text == ""
    assert (
        run("plan", Channel.TOOL_ARGUMENTS, destination="x@acme.example", **kwargs).text == "plan"
    )
    anonymous = run("plan", Channel.TOOL_ARGUMENTS, POLICY, None, "x@acme.example", **kwargs)
    assert anonymous.enforcement is Enforcement.BLOCK


def test_markings_raise_but_never_lower_the_classification() -> None:
    assert classify("STRICTLY CONFIDENTIAL\nplan") is Classification.RESTRICTED
    assert (
        classify("Classification: internal", Classification.RESTRICTED) is Classification.RESTRICTED
    )
    assert classify("We value confidential feedback") is Classification.PUBLIC


def test_overlapping_spans_leave_no_tail() -> None:
    spans = [
        SensitiveSpan("PHONE", 0, 10, 0.9, "a"),
        SensitiveSpan("BANK_ACCOUNT", 5, 20, 0.8, "b"),
    ]
    merged = resolve_overlaps(spans)
    assert [(s.entity, s.start, s.end) for s in merged] == [("PHONE", 0, 20)]


def test_split_identifiers_are_rejoined() -> None:
    assert mask_text("a\u200bna@exa\u200bmple.com") == "[EMAIL]"
    assert mask_text("ａｎａ＠ｅｘａｍｐｌｅ．ｃｏｍ") == "[EMAIL]"


def test_mask_value_covers_nested_data() -> None:
    value = {"a@b.example": ["4111 1111 1111 1111", 4111111111111111, {"k": AWS_KEY}], "n": 5}
    dumped = json.dumps(mask_value(value))
    assert "4111" not in dumped and AWS_KEY not in dumped and "a@b.example" not in dumped


@given(st.text(max_size=300))
def test_scanning_never_crashes_and_spans_are_ordered(text: str) -> None:
    result = run(text, Channel.OUTPUT)
    ends = [0]
    for span in result.spans:
        assert ends[-1] <= span.start < span.end
        ends.append(span.end)


@given(
    st.from_regex(r"[a-z]{3,10}@[a-z]{3,10}\.(com|org|net)", fullmatch=True), st.text(max_size=40)
)
def test_a_plain_email_never_survives_masking(email: str, noise: str) -> None:
    assert email not in mask_text(f"{noise} {email} {noise}")
