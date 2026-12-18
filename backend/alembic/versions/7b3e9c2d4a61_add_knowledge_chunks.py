"""add knowledge chunks

Revision ID: 7b3e9c2d4a61
Revises: 41902a37e43e
Create Date: 2026-12-17 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '7b3e9c2d4a61'
down_revision: Union[str, None] = '41902a37e43e'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'knowledge_chunks',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('document_id', sa.String(length=64), nullable=False),
        sa.Column('source_type', sa.String(length=32), nullable=False),
        sa.Column('source_id', sa.String(length=128), nullable=False),
        sa.Column('chunk_index', sa.Integer(), nullable=False),
        sa.Column('title', sa.String(length=300), nullable=False),
        sa.Column('content', sa.Text(), nullable=False),
        sa.Column('content_hash', sa.String(length=64), nullable=False),
        sa.Column('embedding', sa.JSON(), nullable=False),
        sa.Column('embedding_dimension', sa.Integer(), nullable=False),
        sa.Column('embedding_model', sa.String(length=200), nullable=False),
        sa.Column('model_version', sa.String(length=64), nullable=False),
        sa.Column('source_metadata', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'document_id',
            'chunk_index',
            name='uq_knowledge_chunks_document_chunk',
        ),
    )
    op.create_index(
        'ix_knowledge_chunks_document_id',
        'knowledge_chunks',
        ['document_id'],
        unique=False,
    )
    op.create_index(
        'ix_knowledge_chunks_source',
        'knowledge_chunks',
        ['source_type', 'source_id'],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index('ix_knowledge_chunks_source', table_name='knowledge_chunks')
    op.drop_index(
        'ix_knowledge_chunks_document_id', table_name='knowledge_chunks'
    )
    op.drop_table('knowledge_chunks')
