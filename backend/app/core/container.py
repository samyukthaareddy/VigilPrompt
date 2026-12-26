"""Builds the services once and wires them together."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from app.agents.runtime import AgentRuntime
from app.audit.service import AuditService
from app.authorization.approvals import ApprovalService
from app.authorization.engine import AuthorizationEngine
from app.authorization.grants import GrantSigner
from app.config.settings import Settings
from app.database.session import Database
from app.dlp.engine import DlpEngine
from app.gateway.chat import ChatGateway
from app.gateway.inspection import InspectionService
from app.gateway.providers import Provider, build_provider
from app.injection.advanced import OllamaDetector, SuspicionScorer, TransformerDetector
from app.injection.engine import InjectionDetector
from app.injection.ml import InjectionClassifier
from app.output_validation.validator import OutputValidator
from app.pii.engine import NerLayer, PiiEngine, PresidioNer
from app.pii.vault import TokenVault
from app.policies.service import PolicyService
from app.security.auth import Authenticator
from app.tools.executor import ToolExecutor

log = logging.getLogger(__name__)


@dataclass
class Services:
    settings: Settings
    db: Database
    auth: Authenticator
    audit: AuditService
    policies: PolicyService
    detector: InjectionDetector
    pii: PiiEngine
    vault: TokenVault
    dlp: DlpEngine
    approvals: ApprovalService
    engine: AuthorizationEngine
    executor: ToolExecutor
    inspection: InspectionService
    validator: OutputValidator
    runtime: AgentRuntime
    chat: ChatGateway
    provider: Provider
    scorers: Sequence[SuspicionScorer]
    ner: NerLayer | None


def build_scorers(settings: Settings) -> list[SuspicionScorer]:
    scorers: list[SuspicionScorer] = []
    if settings.ml_enabled:
        try:
            scorers.append(InjectionClassifier())
        except Exception as error:
            log.error("classifier_failed_to_load", extra={"error": type(error).__name__})
    if settings.transformer_model:
        scorers.append(TransformerDetector(settings.transformer_model))
    if settings.llm_detector_enabled:
        scorers.append(OllamaDetector(settings.provider_base_url, settings.provider_model))
    return scorers


def build_services(
    settings: Settings,
    *,
    db: Database | None = None,
    scorers: Sequence[SuspicionScorer] | None = None,
    ner: NerLayer | None = None,
) -> Services:
    db = db or Database(settings.database_url)
    vault_key = settings.vault_key.get_secret_value() if settings.vault_key else None
    if ner is None and settings.ner_enabled:
        ner = PresidioNer()
    audit = AuditService(db, settings.secret, settings.event_retention_days)
    policies = PolicyService(db)
    scorers = build_scorers(settings) if scorers is None else scorers
    detector = InjectionDetector(scorers)
    pii = PiiEngine(ner)
    vault = TokenVault(db, settings.secret, vault_key)
    dlp = DlpEngine(pii, vault)
    approvals = ApprovalService(db, settings.approval_ttl_minutes)
    signer = GrantSigner()
    engine = AuthorizationEngine(db, dlp, approvals, signer)
    executor = ToolExecutor(db, signer, approvals, audit)
    inspection = InspectionService(detector, dlp, audit, settings.max_content_chars)
    validator = OutputValidator(dlp)
    runtime = AgentRuntime(policies, inspection, engine, approvals, executor, validator, audit)
    return Services(
        settings=settings,
        db=db,
        auth=Authenticator(db, settings.secret),
        audit=audit,
        policies=policies,
        detector=detector,
        pii=pii,
        vault=vault,
        dlp=dlp,
        approvals=approvals,
        engine=engine,
        executor=executor,
        inspection=inspection,
        validator=validator,
        runtime=runtime,
        chat=ChatGateway(policies, inspection, runtime, validator, audit),
        provider=build_provider(settings),
        scorers=scorers,
        ner=ner,
    )
