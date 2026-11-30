"""
GuardianNet X — FastAPI Application Entry Point
"""
import logging
import sys
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.core.database import init_db, init_neo4j, close_neo4j
from app.api.routes import router
from app.api.auth_audit_routes import router as auth_audit_router
from app.api.doc_audit_routes import router as doc_audit_router
from app.api.sync_routes import sync_router, portal_router, audit_alias_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
    stream=sys.stdout,
)
log = logging.getLogger("guardiannet")


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("GuardianNet X backend starting up…")
    await init_db()
    await init_neo4j()

    if not settings.GEMINI_API_KEY:
        log.warning(
            "GEMINI_API_KEY not set — AI analysis will be skipped. "
            "Set GEMINI_API_KEY in your .env to enable Gemini."
        )
    if not settings.NVD_API_KEY:
        log.info(
            "NVD_API_KEY not set — using unauthenticated NVD API (5 req/30s). "
            "Set NVD_API_KEY for 50 req/30s."
        )

    log.info("Target subnets: %s", settings.target_subnets_list)
    log.info("GuardianNet X ready on port 8000")
    yield
    await close_neo4j()
    log.info("GuardianNet X shut down")


app = FastAPI(
    title="GuardianNet X API",
    description="AI-powered predictive cybersecurity platform — Predict · Simulate · Stop",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
app.include_router(auth_audit_router)
app.include_router(doc_audit_router)
app.include_router(sync_router)
app.include_router(portal_router)
app.include_router(audit_alias_router)

# Expose db session factory on app.state for SSE generator
from app.core.database import AsyncSessionLocal
app.state.db_session = AsyncSessionLocal
