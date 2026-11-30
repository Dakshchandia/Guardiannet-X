"""
GuardianNet X — API Routes (7 endpoints + /health)
"""
import asyncio
import json
import logging
from typing import AsyncGenerator, List, Optional

import networkx as nx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.database import get_db
from app.core.events import EventBroadcaster, StageProgressEvent, drop_queue, get_or_create_queue
from app.models.db_models import (
    Asset, AssetPort, AttackPath, ScanRun, VerificationReport, Vulnerability,
)
from app.schemas.api_schemas import (
    DashboardStateResponse, LabResetResponse, PostureKpis, StartScanResponse,
    VulnCountsBySeverity, VerifyRemediationRequest, WhatIfRequest,
)

router = APIRouter()
log    = logging.getLogger(__name__)

# ── In-process graph cache: scan_id → nx.DiGraph ─────────
_graph_cache: dict[str, nx.DiGraph] = {}


# ── Utilities ─────────────────────────────────────────────

async def _latest_scan(db: AsyncSession) -> Optional[ScanRun]:
    res = await db.execute(
        select(ScanRun).order_by(ScanRun.started_at.desc()).limit(1)
    )
    return res.scalar_one_or_none()


def _build_kpis(scan: ScanRun, assets: List[Asset], paths: List[AttackPath],
                verifs: List[VerificationReport]) -> PostureKpis:
    sev_counts = VulnCountsBySeverity()
    for a in assets:
        for v in a.vulnerabilities:
            if   v.severity == "CRITICAL": sev_counts.CRITICAL += 1
            elif v.severity == "HIGH":     sev_counts.HIGH     += 1
            elif v.severity == "MEDIUM":   sev_counts.MEDIUM   += 1
            elif v.severity == "LOW":      sev_counts.LOW      += 1

    return PostureKpis(
        assets_discovered      = len(assets),
        vuln_counts_by_severity= sev_counts,
        critical_assets_exposed= sum(
            1 for a in assets
            if a.internet_exposed and a.role == "CRITICAL_ASSET"
        ),
        active_paths_count= sum(1 for p in paths if p.status == "REACHABLE"),
        verified_fixes_count = sum(1 for v in verifs if v.verified),
        max_path_risk = max((p.risk_score for p in paths), default=0.0),
    )


# ── 1. Health ─────────────────────────────────────────────

@router.get("/health")
async def health():
    return {"status": "ok", "service": "guardiannet-x"}


# ── 2. POST /api/v1/scans/start ───────────────────────────

@router.post("/api/v1/scans/start", response_model=StartScanResponse, status_code=202)
async def start_scan(
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    import uuid
    from datetime import datetime, timezone

    scan = ScanRun(
        id=str(uuid.uuid4()),
        status="RUNNING",
        current_stage="DISCOVER",
        target_subnets=settings.target_subnets_list,
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    get_or_create_queue(scan.id)

    background_tasks.add_task(_run_pipeline, scan.id)
    return StartScanResponse(scan_id=scan.id)


# ── 3. GET /api/v1/scans/{scan_id}/stream (SSE) ───────────

@router.get("/api/v1/scans/{scan_id}/stream")
async def stream_scan(scan_id: str, request: Request):
    async def _gen() -> AsyncGenerator[str, None]:
        q = get_or_create_queue(scan_id)
        while True:
            if await request.is_disconnected():
                break
            try:
                event = await asyncio.wait_for(q.get(), timeout=30.0)
                yield event
                payload = json.loads(event.replace("data: ", "").strip())
                if payload.get("stage") in ("COMPLETED", "FAILED"):
                    break
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── 4. GET /api/v1/scans/latest ───────────────────────────

@router.get("/api/v1/scans/latest", response_model=DashboardStateResponse)
async def latest_scan(db: AsyncSession = Depends(get_db)):
    scan = await _latest_scan(db)
    if not scan:
        return DashboardStateResponse()

    assets_res = await db.execute(
        select(Asset)
        .where(Asset.scan_id == scan.id)
        .options(selectinload(Asset.ports), selectinload(Asset.vulnerabilities))
    )
    assets = assets_res.scalars().all()

    paths_res = await db.execute(
        select(AttackPath)
        .where(AttackPath.scan_id == scan.id)
        .order_by(AttackPath.rank)
    )
    paths = paths_res.scalars().all()

    verifs_res = await db.execute(
        select(VerificationReport)
        .where(VerificationReport.scan_id == scan.id)
        .order_by(VerificationReport.executed_at.desc())
    )
    verifs = verifs_res.scalars().all()

    all_vulns_res = await db.execute(
        select(Vulnerability).where(
            Vulnerability.asset_id.in_([a.id for a in assets])
        )
    )
    all_vulns = all_vulns_res.scalars().all()

    # Ensure all attack paths have complete threat analysis & remediation playbooks
    if paths:
        from app.ai_analyst.gemini_service import _build_heuristic_analysis
        updated_any = False
        for p in paths:
            if not p.ai_narrative or not p.ai_remediations:
                p_assets = [a for a in assets if a.id in (p.hop_asset_ids or [])]
                p_vulns  = [v for v in all_vulns if v.asset_id in (p.hop_asset_ids or [])]
                analysis = _build_heuristic_analysis(p, p_assets, p_vulns)
                p.ai_narrative = analysis.get("executive_summary")
                p.ai_likelihood_rationale = analysis.get("attack_likelihood_rationale")
                p.ai_kill_chain = analysis.get("kill_chain_steps")
                p.ai_remediations = analysis.get("remediation_plan")
                updated_any = True
        if updated_any:
            try:
                await db.commit()
            except Exception as exc:
                log.warning("Could not persist auto-generated heuristic analysis: %s", exc)

    # Graph — rebuild from DB if not in in-process cache (e.g. after restart)
    graph_payload = None
    G = _graph_cache.get(scan.id)
    if G is None and assets:
        try:
            from app.graph_engine.graph_builder import build_graph, graph_to_react_flow
            from app.graph_engine.risk_scorer import compute_node_risk_scores
            from sqlalchemy.orm import selectinload as _sli
            # Reload assets with ports eagerly
            ar = await db.execute(
                select(Asset)
                .where(Asset.scan_id == scan.id)
                .options(_sli(Asset.ports))
            )
            assets_with_ports = ar.scalars().all()
            asset_vulns_map: dict = {}
            for v in all_vulns:
                asset_vulns_map.setdefault(v.asset_id, []).append(v)

            from app.models.db_models import EmployeeAccount
            comp_res = await db.execute(
                select(EmployeeAccount).where(
                    EmployeeAccount.audit_status.in_(["CRACKED_PERSONAL_LINK", "CRACKED_COMMON_PATTERN"])
                )
            )
            compromised_emps = comp_res.scalars().all()

            G = build_graph(assets_with_ports, asset_vulns_map, compromised_employees=compromised_emps)
            compute_node_risk_scores(G)
            _graph_cache[scan.id] = G
            log.info("Graph rebuilt from DB for scan %s: %d nodes %d edges",
                     scan.id[:8], G.number_of_nodes(), G.number_of_edges())
        except Exception as exc:
            log.warning("Graph rebuild failed (non-fatal): %s", exc)

    if G:
        from app.graph_engine.graph_builder import graph_to_react_flow
        graph_payload = graph_to_react_flow(G)

    from app.schemas.api_schemas import AssetOut, AttackPathOut, VulnerabilityOut, VerificationReportOut
    from app.simulator.profiles import get_active_profile
    active_profile = get_active_profile()

    # Collect leakage data from most recent attack path
    from app.schemas.api_schemas import DataLeakageSummary, ExposedDataAsset
    from app.simulator.data_leak_probe import build_safe_exposure_summary
    leak_data = None
    if paths:
        top_path   = paths[0]
        raw_exposures = top_path.exposed_data_assets or []
        if raw_exposures:
            leak_data = DataLeakageSummary(**build_safe_exposure_summary(raw_exposures))

    return DashboardStateResponse(
        scan_run        = scan,
        kpis            = _build_kpis(scan, assets, paths, verifs),
        assets          = [AssetOut.model_validate(a) for a in assets],
        vulnerabilities = [VulnerabilityOut.model_validate(v) for v in all_vulns],
        attack_paths    = [AttackPathOut.model_validate(p) for p in paths],
        graph           = graph_payload,
        verifications   = [VerificationReportOut.model_validate(v) for v in verifs],
        active_profile  = active_profile.id,
        data_leakage    = leak_data,
    )


# ── 5. POST /api/v1/simulate/what-if ──────────────────────

@router.post("/api/v1/simulate/what-if")
async def what_if(req: WhatIfRequest, db: AsyncSession = Depends(get_db)):
    G = _graph_cache.get(req.scan_id)
    if G is None:
        raise HTTPException(404, f"No graph for scan {req.scan_id} — run a scan first")

    asset_res = await db.execute(
        select(Asset).where(Asset.scan_id == req.scan_id)
        .options(selectinload(Asset.vulnerabilities))
    )
    assets    = asset_res.scalars().all()
    hostnames = {str(a.id): (a.hostname or a.container_name or a.id) for a in assets}
    roles     = {str(a.id): a.role  for a in assets}
    max_cvss  = {
        str(a.id): max((v.cvss_score or 0.0 for v in a.vulnerabilities), default=0.0)
        for a in assets
    }

    from app.simulator.what_if import run_what_if
    return run_what_if(G, req, hostnames, roles, max_cvss)


# ── 6. POST /api/v1/remediate/verify ──────────────────────

@router.post("/api/v1/remediate/verify")
async def remediate_verify(
    req: VerifyRemediationRequest,
    db:  AsyncSession = Depends(get_db),
):
    broadcaster = EventBroadcaster(req.scan_id)
    from app.simulator.verifier import execute_remediation_and_verify
    try:
        report = await execute_remediation_and_verify(db, req, broadcaster)
        await db.commit()
        # Invalidate cached graph so next /latest fetches fresh data
        _graph_cache.pop(req.scan_id, None)
        from app.schemas.api_schemas import VerificationReportOut
        return VerificationReportOut.model_validate(report)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc))


# ── 7. GET /api/v1/verifications ──────────────────────────

@router.get("/api/v1/verifications")
async def list_verifications(db: AsyncSession = Depends(get_db)):
    res = await db.execute(
        select(VerificationReport).order_by(VerificationReport.executed_at.desc())
    )
    verifs = res.scalars().all()
    from app.schemas.api_schemas import VerificationReportOut
    return [VerificationReportOut.model_validate(v) for v in verifs]


# ── 8. POST /api/v1/lab/reset ─────────────────────────────

@router.post("/api/v1/lab/reset", response_model=LabResetResponse)
async def lab_reset(db: AsyncSession = Depends(get_db)):
    from app.simulator.verifier import reset_target_lab
    msg = await reset_target_lab()
    try:
        from app.models.db_models import EmployeeAccount
        res = await db.execute(select(EmployeeAccount))
        all_emps = res.scalars().all()
        for emp in all_emps:
            emp.audit_status = "UNAUDITED"
            emp.risk_score = 0.0
            emp.reset_required = False
            emp.matched_attack_rule = None
            emp.linked_profile_fields = []
            emp.masked_cracked_pattern = None
            emp.last_audited_at = None
        await db.commit()
        msg += f" | {len(all_emps)} employee accounts reset to UNAUDITED baseline."
    except Exception as exc:
        log.warning("Could not reset employees during lab reset: %s", exc)
    status = "RESET_COMPLETE" if "failed" not in msg.lower() else "RESET_FAILED"
    return LabResetResponse(status=status, message=msg)


# ── 9. GET /api/v1/lab/profiles ───────────────────────────

@router.get("/api/v1/lab/profiles")
async def get_lab_profiles():
    """Return all available lab profiles and which one is active."""
    from app.simulator.profiles import list_profiles
    return {"profiles": list_profiles()}


# ── 10. POST /api/v1/lab/switch-profile ──────────────────

@router.post("/api/v1/lab/switch-profile")
async def switch_lab_profile(req: dict):
    """Switch the active lab profile and apply config changes to containers."""
    from app.simulator.profiles import switch_profile
    from app.schemas.api_schemas import SwitchProfileRequest
    profile_id = req.get("profile_id", "")
    if not profile_id:
        raise HTTPException(400, "profile_id is required")
    try:
        result = await asyncio.get_event_loop().run_in_executor(
            None, lambda: __import__("asyncio").run(switch_profile(profile_id))
        )
    except Exception:
        # run switch_profile as a coroutine directly
        from app.simulator.profiles import switch_profile as _sp
        try:
            result = await _sp(profile_id)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except Exception as exc:
            raise HTTPException(500, f"Profile switch failed: {exc}")
    return result


# ── 11. POST /api/v1/ai/analyze ──────────────────────────

@router.post("/api/v1/ai/analyze")
async def analyze_with_ai(req: dict, db: AsyncSession = Depends(get_db)):
    """
    Live Gemini Security Analyst endpoint.
    Performs real-time AI threat analysis and contextual synthesis for a specific
    target node or interactive user prompt.
    """
    from app.ai_analyst.gemini_service import analyze_target_node_real
    target_node = req.get("target_node", "aarav-identity")
    prompt = req.get("prompt", "")
    context = req.get("context", {})
    try:
        result = await analyze_target_node_real(target_node, prompt, context)
        return result
    except Exception as exc:
        log.error("AI analysis route error: %s", exc)
        raise HTTPException(500, f"AI analysis failed: {exc}")


# ── Background pipeline ───────────────────────────────────

async def _run_pipeline(scan_id: str) -> None:
    """Full 4-stage pipeline executed as a background task."""
    from app.core.database import AsyncSessionLocal
    from app.scanners.docker_inspector import inspect_lab_containers, build_ip_to_meta
    from app.scanners.nmap_scanner     import run_nmap_scan
    from app.scanners.trivy_scanner    import run_trivy_scan
    from app.scanners.web_dast_scanner import run_web_dast_scan
    from app.scanners.nvd_client       import enrich_with_nvd
    from app.graph_engine.graph_builder import build_graph, sync_to_neo4j
    from app.graph_engine.path_analyzer import compute_attack_paths
    from app.ai_analyst.gemini_service  import generate_ai_analysis
    from app.models.db_models           import Asset, AssetPort, Vulnerability
    import uuid

    async with AsyncSessionLocal() as db:
        broadcaster = EventBroadcaster(scan_id)

        try:
            scan = (await db.execute(select(ScanRun).where(ScanRun.id == scan_id))).scalar_one()

            # ── STAGE 1: DISCOVER ──────────────────────────
            scan.current_stage = "DISCOVER"
            await db.flush()

            containers = inspect_lab_containers()
            ip_to_meta = build_ip_to_meta(containers)
            await broadcaster.emit("DISCOVER", 2, f"Docker inspector: {len(containers)} managed containers")

            nmap_hosts = await run_nmap_scan(settings.target_subnets_list, ip_to_meta, broadcaster)

            # Persist assets — one per NmapHost (already deduped by container_id)
            assets:         list[Asset] = []
            asset_id_map:   dict        = {}
            for host in nmap_hosts:
                cm   = host.container_meta
                # ContainerMeta is always present (non-managed IPs are filtered out)
                role     = cm.role            if cm else "STANDARD"
                crit     = cm.criticality     if cm else 5
                # Use clean zone labels from ContainerMeta (e.g. ["DMZ","INTERNAL"])
                zones    = cm.network_zones   if cm else []
                # Use ALL IPs from ContainerMeta (merged multi-homed)
                ips      = cm.ip_addresses    if cm else ([host.ip] if host.ip else [])
                trust    = cm.trust_targets   if cm else []
                img      = cm.image_name      if cm else ""
                cname    = cm.container_name  if cm else host.hostname
                cid      = cm.container_id    if cm else ""
                exposed  = cm.internet_exposed if cm else False

                a = Asset(
                    id=str(uuid.uuid4()),
                    scan_id=scan_id,
                    container_id=cid,
                    container_name=cname,
                    image_name=img,
                    hostname=cname,          # use container name, not nmap reverse-DNS
                    ip_addresses=ips,        # all IPs from ContainerMeta
                    network_zones=zones,     # clean labels: ["DMZ","INTERNAL"]
                    role=role,
                    criticality=crit,
                    internet_exposed=exposed,
                    os_fingerprint=host.os_fingerprint or None,
                    trust_targets=trust,
                    risk_score=0.0,
                )
                db.add(a)
                await db.flush()

                for p in host.ports:
                    db.add(AssetPort(
                        id=str(uuid.uuid4()),
                        asset_id=a.id,
                        port=p.port,
                        protocol=p.protocol,
                        state=p.state,
                        service_name=p.service_name,
                        product=p.product or None,
                        version=p.version or None,
                        cpe=p.cpe or None,
                    ))
                await db.flush()
                assets.append(a)
                asset_id_map[a.id] = a

            await db.commit()
            await broadcaster.emit("DISCOVER", 22, f"{len(assets)} assets persisted with ports")

            # Build a pre-loaded port map {asset_id: [port_numbers]}
            # This is passed to DAST scanner to avoid lazy-load errors
            asset_ports_map: dict[str, list[int]] = {}
            for host in nmap_hosts:
                # Match by container_name to find the asset
                a_match = next(
                    (a for a in assets if a.container_name == (host.container_meta.container_name if host.container_meta else host.hostname)),
                    None
                )
                if a_match:
                    asset_ports_map[a_match.id] = [p.port for p in host.ports]

            # ── STAGE 2: ASSESS ────────────────────────────
            scan.current_stage = "ASSESS"
            await db.flush()

            # Build Trivy image map: {asset_id: (image_name, image_id)}
            # ContainerMeta has both image_name (tag) and image_id (sha256)
            asset_images: dict[str, tuple] = {}
            for host in nmap_hosts:
                cm = host.container_meta
                a_match = next(
                    (a for a in assets if a.container_name == (cm.container_name if cm else "")),
                    None
                )
                if a_match and cm:
                    asset_images[a_match.id] = (cm.image_name, cm.image_id)

            trivy_results = await run_trivy_scan(asset_images, broadcaster)

            # Pass pre-loaded port map so DAST doesn't lazy-load ORM relationships
            dast_results = await run_web_dast_scan(assets, broadcaster, asset_ports_map)

            # Persist all vulnerabilities
            # BUG-FIX: iterate trivy and DAST results separately to avoid
            # dict-merge overwrite when both scanners cover the same asset_id.
            all_vulns: list[Vulnerability] = []
            asset_vulns_map: dict[str, list[Vulnerability]] = {a.id: [] for a in assets}

            for src_results in (trivy_results, dast_results):
                for asset_id, vulns in src_results.items():
                    for v in vulns:
                        db.add(v)
                    asset_vulns_map[asset_id] = asset_vulns_map.get(asset_id, []) + vulns
                    all_vulns.extend(vulns)

            await db.flush()
            await enrich_with_nvd(db, all_vulns, broadcaster)
            await db.commit()

            # Update asset risk scores
            from app.graph_engine.risk_scorer import compute_node_risk
            for a in assets:
                vulns  = asset_vulns_map.get(a.id, [])
                mcvss  = max((v.cvss_score or 0.0 for v in vulns), default=0.0)
                ccnt   = sum(1 for v in vulns if v.severity == "CRITICAL")
                a.risk_score = compute_node_risk(mcvss, a.criticality, a.internet_exposed, ccnt)
            await db.commit()

            total_vulns  = len(all_vulns)
            crit_vulns   = sum(1 for v in all_vulns if v.severity == "CRITICAL")
            await broadcaster.emit("ASSESS", 67, f"{total_vulns} vulnerabilities ({crit_vulns} CRITICAL)")

            # ── DATA-LEAKAGE PROBE ─────────────────────────
            # Run controlled data-leak probes to prove actual exfiltration risk.
            # All returned evidence is masked — no raw PII is stored.
            from app.simulator.data_leak_probe import run_data_leak_probe, build_safe_exposure_summary
            from app.simulator.profiles import get_active_profile

            active_profile = get_active_profile()
            entry_ips:    list[str] = []
            internal_ips: list[str] = []
            for a in assets:
                if a.role == "ENTRY_POINT":
                    entry_ips.extend(a.ip_addresses or [])
                elif a.role == "PIVOT_SERVER":
                    internal_ips.extend(a.ip_addresses or [])

            await broadcaster.emit("ASSESS", 68, f"Running data-leakage probe for profile: {active_profile.name}")
            try:
                exposures = await run_data_leak_probe(entry_ips, internal_ips, active_profile.id)
                leak_summary = build_safe_exposure_summary(exposures)
                await broadcaster.emit(
                    "ASSESS", 69,
                    f"Data-leak probe: {leak_summary['total_exposures']} exposure(s) confirmed "
                    f"({leak_summary['severity']})",
                )
            except Exception as exc:
                log.warning("Data-leak probe failed (non-fatal): %s", exc)
                exposures    = []
                leak_summary = build_safe_exposure_summary([])

            # ── CREDENTIAL & OSINT PASSWORD AUDIT ──────────
            await broadcaster.emit("ASSESS", 69, "Auditing corporate employee credentials against OSINT & breach wordlists...")
            try:
                from app.password_audit.audit_runner import run_audit_all
                cred_audit_res = await run_audit_all(db)
                cracked_n = len(cred_audit_res.get('cracked_accounts', []))
                await broadcaster.emit(
                    "ASSESS", 70,
                    f"Credential Audit: {cracked_n} employee account(s) cracked via profile OSINT/HIBP dictionaries"
                )
            except Exception as exc:
                log.warning("Credential audit in scan failed (non-fatal): %s", exc)

            # ── STAGE 3: CORRELATE ─────────────────────────
            scan.current_stage = "CORRELATE"
            await db.flush()
            await broadcaster.emit("CORRELATE", 70, "Building attack graph...")

            # Reload assets with ports eagerly so build_graph (sync) can access
            # asset.ports without triggering lazy-load MissingGreenlet errors.
            from sqlalchemy.orm import selectinload as _sli
            assets_full_res = await db.execute(
                select(Asset)
                .where(Asset.scan_id == scan_id)
                .options(_sli(Asset.ports))
            )
            assets_with_ports = assets_full_res.scalars().all()

            from app.models.db_models import EmployeeAccount
            comp_res = await db.execute(
                select(EmployeeAccount).where(
                    EmployeeAccount.audit_status.in_(["CRACKED_PERSONAL_LINK", "CRACKED_COMMON_PATTERN"])
                )
            )
            compromised_emps = comp_res.scalars().all()

            G = build_graph(assets_with_ports, asset_vulns_map, compromised_employees=compromised_emps)
            # Update asset_id_map to use the freshly-loaded objects
            asset_id_map = {a.id: a for a in assets_with_ports}
            # Compute node risk scores so they appear in the graph
            from app.graph_engine.risk_scorer import compute_node_risk_scores
            compute_node_risk_scores(G)
            _graph_cache[scan_id] = G
            # Neo4j sync is non-blocking best-effort
            try:
                await sync_to_neo4j(G)
            except Exception as exc_neo4j:
                log.warning("Neo4j sync failed (non-fatal): %s", exc_neo4j)

            await broadcaster.emit("CORRELATE", 76,
                                   f"Graph: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")

            # ── STAGE 4: PREDICT ───────────────────────────
            scan.current_stage = "PREDICT"
            await db.flush()
            await broadcaster.emit("PREDICT", 78, "Computing attack paths...")

            paths = compute_attack_paths(G, scan_id, asset_id_map)
            for p in paths:
                db.add(p)
            await db.flush()
            await broadcaster.emit("PREDICT", 85, f"{len(paths)} attack paths ranked")

            # Gemini AI analysis for top path (non-fatal if unavailable)
            if paths:
                top  = paths[0]
                path_assets = [a for a in assets if a.id in top.hop_asset_ids]
                path_vulns  = [v for v in all_vulns if v.asset_id in top.hop_asset_ids]
                await broadcaster.emit("PREDICT", 86, "Calling Gemini AI analyst...")
                try:
                    analysis = await generate_ai_analysis(top, path_assets, path_vulns)
                    if analysis:
                        top.ai_narrative            = analysis.get("executive_summary")
                        top.ai_likelihood_rationale = analysis.get("attack_likelihood_rationale")
                        top.ai_kill_chain           = analysis.get("kill_chain_steps")
                        top.ai_remediations         = analysis.get("remediation_plan")
                        if analysis.get("_is_fallback"):
                            await broadcaster.emit("PREDICT", 88, "AI Threat Analysis ready (telemetry-grounded model)")
                        else:
                            await broadcaster.emit("PREDICT", 88, "Gemini AI analysis complete")
                    else:
                        await broadcaster.emit("PREDICT", 88,
                            "Gemini: no response — set GEMINI_API_KEY to enable AI analysis")
                except Exception as exc_gem:
                    log.warning("Gemini call failed (non-fatal): %s", exc_gem)
                    await broadcaster.emit("PREDICT", 88, f"Gemini unavailable: {str(exc_gem)[:80]}")
                await db.flush()

            # Attach leakage evidence to top attack path
            if paths and exposures:
                paths[0].exposed_data_assets = exposures
                await db.flush()

            # Update summary metrics
            sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for v in all_vulns:
                sev[v.severity] = sev.get(v.severity, 0) + 1
            scan.summary_metrics = {
                "assets_count":           len(assets),
                "vuln_counts_by_severity": sev,
                "critical_assets_exposed": sum(1 for a in assets if a.internet_exposed and a.role == "CRITICAL_ASSET"),
                "active_paths_count":     len(paths),
                "verified_fixes_count":   0,
                "max_path_risk":          paths[0].risk_score if paths else 0.0,
            }
            scan.status      = "COMPLETED"
            scan.current_stage = "COMPLETED"
            from datetime import datetime, timezone
            scan.completed_at = datetime.now(timezone.utc)
            await db.commit()
            await broadcaster.emit("COMPLETED", 100, "✅ Pipeline complete — ready for simulation")

        except Exception as exc:
            log.error("Pipeline failed for scan %s: %s", scan_id, exc, exc_info=True)
            try:
                scan.status        = "FAILED"
                scan.error_message = str(exc)[:1000]
                await db.commit()
            except Exception:
                pass
            await broadcaster.emit("FAILED", 0, f"Pipeline failed: {exc}", error=str(exc))
        finally:
            # Let SSE consumers drain then clean up
            await asyncio.sleep(5)
            drop_queue(scan_id)
