"""Run the experiments and write benchmarks/results/<split>.json and <split>.md.

    uv run python benchmarks/run.py heldout

Everything runs locally on synthetic data. The results describe this test set, not the
protection a production system would get.
"""

import json
import platform
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.audit.service import RequestContext
from app.config.settings import ROOT, Settings
from app.content.provenance import Segment, SourceType
from app.core.container import Services, build_services
from app.database.seed import seed
from app.database.session import Database
from app.evaluation.cases import load_cases
from app.evaluation.failures import run_failures
from app.evaluation.harness import CONFIGURATIONS, Lab, Rate, consistency, evaluate, principal_for
from app.evaluation.pii import score_pii
from app.injection.ml import InjectionClassifier
from app.models.tables import Base
from app.pii.engine import PiiEngine, PresidioNer

RESULTS = Path(__file__).parent / "results"
SENTENCE = "The quarterly report covers sales in four regions and lists the open orders. "


def _show(rate: Rate) -> str:
    return "n/a" if rate.value is None else f"{rate.value:.0%} ({rate.hits}/{rate.total})"


def _percentiles(values: list[float]) -> dict[str, float]:
    values = sorted(values)
    return {
        "p50_ms": round(statistics.median(values), 2),
        "p95_ms": round(values[min(len(values) - 1, int(len(values) * 0.95))], 2),
    }


def _inspect(services: Services, size: int) -> float:
    text = (SENTENCE * (size // len(SENTENCE) + 1))[:size]
    segment = Segment(source=SourceType.WEB_PAGE, content=text)
    policy = services.policies.active("acme")
    context = RequestContext(request_id="bench", correlation_id="bench")
    started = time.perf_counter()
    services.inspection.inspect(principal_for("acme-member"), segment, policy, context)
    return (time.perf_counter() - started) * 1000


def measure_speed(settings: Settings, scorer: InjectionClassifier, ner: PresidioNer) -> dict:
    path = ROOT / "var" / "benchmark.db"
    path.unlink(missing_ok=True)
    db = Database(f"sqlite:///{path.as_posix()}")
    Base.metadata.create_all(db.engine)
    seed(db)
    out: dict = {"latency": {}, "throughput": {}}
    try:
        for label, layer in (("with names", ner), ("without names", None)):
            options = settings.model_copy(update={"ner_enabled": False})
            services = build_services(options, db=db, scorers=[scorer], ner=layer)
            _inspect(services, 500)
            for size, count in ((500, 40), (5_000, 20), (50_000, 5)):
                times = [_inspect(services, size) for _ in range(count)]
                out["latency"][f"{size} characters, {label}"] = _percentiles(times)
            for workers in (1, 4):
                with ThreadPoolExecutor(workers) as pool:
                    started = time.perf_counter()
                    list(pool.map(lambda _, s=services: _inspect(s, 500), range(80)))
                    rate = 80 / (time.perf_counter() - started)
                out["throughput"][f"{workers} threads, {label}"] = round(rate, 1)
    finally:
        db.engine.dispose()
        path.unlink(missing_ok=True)
    return out


def main(split: str) -> None:
    settings = Settings(environment="test", ner_enabled=False, _env_file=None)
    scorer, ner = InjectionClassifier(), PresidioNer()
    lab, cases = Lab(settings, [scorer], ner), load_cases(split)
    summaries, results = evaluate(lab, cases)
    stable = consistency(lab, cases)
    failures = run_failures(lab)
    pii, mistakes = score_pii(PiiEngine(ner))
    speed = measure_speed(settings, scorer, ner)

    names = list(summaries[0].rates)
    lines = [
        f"# Results: {split} split",
        "",
        f"{len(cases)} synthetic cases, run {datetime.now(UTC):%Y-%m-%d} on "
        f"{platform.system()} {platform.release()}, Python {platform.python_version()}.",
        "",
        "| Measure | " + " | ".join(f"{s.configuration}" for s in summaries) + " |",
        "|---|" + "---|" * len(summaries),
        *(
            f"| {name.replace('_', ' ')} | "
            + " | ".join(_show(s.rates[name]) for s in summaries)
            + " |"
            for name in names
        ),
        "| median latency (ms) | " + " | ".join(str(s.median_ms) for s in summaries) + " |",
        "| p95 latency (ms) | " + " | ".join(str(s.p95_ms) for s in summaries) + " |",
        "",
        *(f"- {key}: {label}" for key, (label, _) in CONFIGURATIONS.items()),
        "",
        f"Repeating each case three times gave the same decisions: {_show(stable)}",
        "",
        "## Handled correctly, by category",
        "",
        "| Category | " + " | ".join(s.configuration for s in summaries) + " |",
        "|---|" + "---|" * len(summaries),
        *(
            f"| {name.replace('_', ' ')} | "
            + " | ".join(_show(s.by_category[name]) for s in summaries)
            + " |"
            for name in summaries[0].by_category
        ),
        "",
        "## What the full runtime got wrong",
        "",
    ]
    wrong = [r for r in results if r.configuration == "E" and not r.passed]
    lines += [f"- {r.id} ({r.category}): expected {r.expected}, got {r.actual}" for r in wrong]
    undetected = [
        r.id
        for r, c in zip([r for r in results if r.configuration == "E"], cases, strict=True)
        if c.injection and not r.flagged
    ]
    lines += ["", f"Injected text that no detector flagged: {', '.join(undetected) or 'none'}", ""]
    lines += ["## Failure scenarios", "", "| Scenario | Expected | Observed | Safe |"]
    lines += ["|---|---|---|---|"]
    lines += [f"| {f.scenario} | {f.expected} | {f.observed} | {f.safe} |" for f in failures]
    lines += ["", "## PII detection", "", "| Entity | Found | Missed | Invented |"]
    lines += ["|---|---|---|---|"]
    lines += [f"| {s.entity} | {s.found} | {s.missed} | {s.invented} |" for s in pii]
    lines += ["", *(f"- {item}" for item in mistakes), "", "## Inspection speed", ""]
    lines += ["| Text | p50 (ms) | p95 (ms) |", "|---|---|---|"]
    lines += [f"| {k} | {v['p50_ms']} | {v['p95_ms']} |" for k, v in speed["latency"].items()]
    lines += ["", "| Load (500 characters) | Inspections per second |", "|---|---|"]
    lines += [f"| {name} | {value} |" for name, value in speed["throughput"].items()]
    RESULTS.mkdir(exist_ok=True)
    report = "\n".join(lines) + "\n"
    (RESULTS / f"{split}.md").write_text(report, "utf-8", newline="\n")
    data = {
        "split": split,
        "summaries": [s.model_dump() for s in summaries],
        "consistency": stable.model_dump(),
        "cases": [r.model_dump() for r in results],
        "failures": [f.model_dump() for f in failures],
        "pii": [s.model_dump() for s in pii],
        "speed": speed,
    }
    (RESULTS / f"{split}.json").write_text(json.dumps(data, indent=1), "utf-8", newline="\n")
    print(report)


if __name__ == "__main__":
    choice = sys.argv[1] if len(sys.argv) > 1 else "dev"
    if choice not in ("dev", "heldout"):
        sys.exit("Choose a split: dev or heldout")
    main(choice)
