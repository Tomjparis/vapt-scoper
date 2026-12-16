import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vaptscoper import importers  # noqa: E402
from vaptscoper.db import Database, register_app  # noqa: E402

FIXTURES = ROOT / "fixtures" / "expenseflow"
FP_HOSTS = ["assets.expenses.internal.example.com"]


@pytest.fixture()
def db(tmp_path):
    d = Database(str(tmp_path / "test.db"))
    yield d
    d.close()


@pytest.fixture()
def app_id(db):
    return register_app(
        db, name="ExpenseFlow",
        canonical_url="https://expenses.internal.example.com",
        environment="staging", owner_team="Finance Engineering",
        description="Expense claim submission, approval and reimbursement export.",
        expected_roles=["submitter", "manager", "finance_admin"],
        scope_note="In scope: web + API. Out of scope: Acme SFTP.")


def load(db, app, relpath, kind, journey="", role="", screen_url="",
         first_party=None, captured_at="2026-12-01T10:00:00Z"):
    content = (FIXTURES / relpath).read_bytes()
    meta = {"kind": kind, "journey": journey, "role": role,
            "captured_at": captured_at, "source_label": Path(relpath).name,
            "screen_url": screen_url}
    return importers.confirm(db, app, Path(relpath).name, content, meta,
                             first_party if first_party is not None else FP_HOSTS)


@pytest.fixture()
def loaded_app(db, app_id):
    """Full baseline evidence set."""
    for f, j, r, su in [
        ("dom/login.html", "login", "submitter",
         "https://expenses.internal.example.com/login"),
        ("dom/claim-form.html", "submit claim", "submitter",
         "https://expenses.internal.example.com/claims/new"),
        ("dom/manager-queue.html", "approve claim", "manager",
         "https://expenses.internal.example.com/manager/queue"),
        ("dom/finance-export.html", "reimbursement export", "finance_admin",
         "https://expenses.internal.example.com/finance/export"),
    ]:
        load(db, app_id, f, "dom", j, r, screen_url=su)
    load(db, app_id, "openapi/openapi.yaml", "openapi")
    load(db, app_id, "notes/owner-notes.yaml", "notes")
    load(db, app_id, "har/submitter.har", "har", "submit claim", "submitter")
    load(db, app_id, "har/manager_baseline.har", "har", "approve claim", "manager")
    load(db, app_id, "har/finance.har", "har", "reimbursement export", "finance_admin")
    return app_id


SYNTH_SECRETS = [
    "SYNTH-SECRET-AUTH-7f3d9c1e",
    "syn_sess_4f8a2b7d1c9e",
    "SYNTH-PASS-hunter2!",
    "SYNTH-ACCT-998877665544",
    "SYNTH-QTOK-123456",
    "SYNTH-CSRF-5e5e5e5e",
    "SYNTH-SSN-12-34-5678",
    "SYNTH-FIN-EXPORT-KEY-deadbeef",
    "SYNTH-IBAN-IN99-0001-4455",
    "SYNTH-RESP-TOKEN-aa11",
    "stored-xss",
    "onerror=alert",
    "alert(1)",
]


def assert_no_secrets(text: str):
    for secret in SYNTH_SECRETS:
        assert secret not in text, f"leaked secret {secret!r}"
