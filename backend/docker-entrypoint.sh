#!/bin/sh
# Docker entrypoint for the ScamShield backend.
# - Runs "alembic upgrade head" only when RUN_MIGRATIONS=true.
# - Then starts whatever CMD was given (default: uvicorn).
# SECRET_KEY must come from the environment at runtime; it is never baked in.
set -e

if [ "${RUN_MIGRATIONS:-false}" = "true" ]; then
  echo "RUN_MIGRATIONS=true, running: alembic upgrade head"
  alembic upgrade head
else
  echo "Skipping migrations (set RUN_MIGRATIONS=true to run them)."
fi

# Index the built-in curated knowledge documents without touching approved
# community-report chunks. Safe to run on every start (idempotent).
if [ "${RUN_KNOWLEDGE_REINDEX:-false}" = "true" ]; then
  echo "RUN_KNOWLEDGE_REINDEX=true, indexing curated knowledge documents"
  python scripts/reindex_knowledge.py --curated-only
else
  echo "Skipping knowledge reindex (set RUN_KNOWLEDGE_REINDEX=true to run it)."
fi

exec "$@"


