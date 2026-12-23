"""redact sensitive url parts from stored scans and report content

Revision ID: 8c1d4e7a2b9f
Revises: 7b3e9c2d4a61
Create Date: 2026-12-23 12:00:00.000000

Existing rows were saved before URL redaction was added. This data migration
removes userinfo, query strings and fragments from stored URL scans, embedded
links in message/QR scans, redirect chains and report text. Host and path are
kept so scan history, indicator matching and AI explanations keep working.
The original secret values cannot be restored, so downgrade is a no-op.
"""
from __future__ import annotations

import json
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.services.redact import (
    sanitize_url_for_storage,
    strip_sensitive_url_parts,
)

revision: str = "8c1d4e7a2b9f"
down_revision: Union[str, None] = "7b3e9c2d4a61"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _decode_chain(raw) -> list | None:
    if isinstance(raw, list):
        return list(raw)
    if isinstance(raw, str):
        try:
            decoded = json.loads(raw)
        except (TypeError, ValueError):
            return None
        return decoded if isinstance(decoded, list) else None
    return None


def _clean_chain(chain: list) -> list:
    return [
        sanitize_url_for_storage(item) if isinstance(item, str) else item
        for item in chain
    ]


def upgrade() -> None:
    bind = op.get_bind()

    scans = sa.table(
        "scans",
        sa.column("id", sa.String),
        sa.column("input_type", sa.String),
        sa.column("raw_input", sa.Text),
        sa.column("redirect_chain", sa.JSON),
    )
    rows = bind.execute(
        sa.select(
            scans.c.id,
            scans.c.input_type,
            scans.c.raw_input,
            scans.c.redirect_chain,
        )
    ).all()
    for scan_id, input_type, raw_input, redirect_chain in rows:
        new_raw = raw_input
        if isinstance(raw_input, str):
            if input_type == "url":
                new_raw = sanitize_url_for_storage(raw_input)
            elif input_type in ("message", "qr"):
                new_raw = strip_sensitive_url_parts(raw_input)

        chain = _decode_chain(redirect_chain)
        new_chain = _clean_chain(chain) if chain is not None else redirect_chain

        if new_raw != raw_input or new_chain != redirect_chain:
            bind.execute(
                sa.update(scans)
                .where(scans.c.id == scan_id)
                .values(raw_input=new_raw, redirect_chain=new_chain)
            )

    reports = sa.table(
        "reports",
        sa.column("id", sa.String),
        sa.column("content", sa.Text),
    )
    report_rows = bind.execute(
        sa.select(reports.c.id, reports.c.content)
    ).all()
    for report_id, content in report_rows:
        if not isinstance(content, str):
            continue
        cleaned = strip_sensitive_url_parts(content)
        if cleaned != content:
            bind.execute(
                sa.update(reports)
                .where(reports.c.id == report_id)
                .values(content=cleaned)
            )


def downgrade() -> None:
    # Redacted values are not retained anywhere, so they cannot be restored.
    pass
