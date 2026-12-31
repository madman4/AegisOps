import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import desc, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from secops_soar.adapters.im.base import IMPlatform
from secops_soar.adapters.im.registry import adapter_registry
from secops_soar.api.models import (
    CreateAssetRequest,
    CreateIncidentRequest,
    DemoEventRequest,
    DispatchBattleReportRequest,
    DispatchExternalTicketRequest,
    ExternalTicketCallbackRequest,
    LinkRuleRequest,
    PlaybookRequest,
    RenderResponse,
    ResponderRequest,
    RunPlaybookRequest,
    TicketConnectorRequest,
    UpdateIncidentStatusRequest,
    UpdateWorkOrderRequest,
)
from secops_soar.application.edr_client import (
    fetch_edr_impact_for_incident,
    trigger_edr_fix,
    trigger_edr_rollback,
    trigger_edr_scan,
)
from secops_soar.application.im_group_service import (
    create_real_im_group,
    invite_members_to_im_group,
)
from secops_soar.application.playbook_executor import execute_playbook_steps
from secops_soar.application.ticket_dispatcher import dispatch_work_order_to_itsm, test_ticket_connector
from secops_soar.application.timeline_service import append_timeline, timeline_channel, to_dict
from secops_soar.config import get_settings
from secops_soar.domain.battle_reports.models import BattleReport
from secops_soar.infrastructure.database import (
    DEFAULT_TENANT_ID,
    EnterpriseAsset,
    Incident,
    IncidentTimeline,
    IncidentWorkOrder,
    SoarChatGroup,
    SoarImApp,
    SoarPlaybook,
    SoarPlaybookRun,
    SoarResponder,
    SoarTicketConnector,
    get_session,
)
from secops_soar.infrastructure.redis import redis_client

router = APIRouter()

SEVERITY_META = {
    "critical": ("P0 超危", "#DC2626", 4),
    "high": ("P1 高危", "#EA580C", 24),
    "medium": ("P2 中危", "#D97706", 72),
    "low": ("P3 低危", "#2563EB", 168),
}

INCIDENT_STATUS_LABELS = {
    "triage": "研判排查中",
    "remediating": "应急处置中",
    "verifying": "复测验证中",
    "closed": "已闭环",
}

WO_STATUS_LABELS = {
    "unclaimed": "待认领",
    "claimed": "已认领排查",
    "waf_patched": "WAF虚拟补丁已防护",
    "upgraded": "已升级修复",
    "verified": "复测已验证",
    "exempted": "已审批豁免",
}


def _normalize_severity(raw: str | None) -> str:
    val = (raw or "high").strip().lower()
    return val if val in SEVERITY_META else "high"


async def _fetch_tip_cve(session: AsyncSession, cve_id: str | None) -> dict | None:
    if not cve_id:
        return None
    row = (
        await session.execute(
            text(
                """
                SELECT cve_id, avd_id, title, description, severity, cvss_v3_score, epss_score,
                       is_kev, has_public_exploit, vendor, product, ecosystem, published_date
                FROM vulnerabilities
                WHERE cve_id = :cve_id
                LIMIT 1
                """
            ),
            {"cve_id": cve_id.strip().upper()},
        )
    ).mappings().first()
    return dict(row) if row else None


async def _fetch_tip_osv(session: AsyncSession, cve_id: str | None) -> list[dict]:
    if not cve_id:
        return []
    rows = (
        await session.execute(
            text(
                """
                SELECT ecosystem, package_name, affected_range, fixed_version
                FROM osv_affected
                WHERE cve_id = :cve_id
                LIMIT 20
                """
            ),
            {"cve_id": cve_id.strip().upper()},
        )
    ).mappings().all()
    return [dict(r) for r in rows]


async def _fetch_tip_rules(session: AsyncSession, cve_id: str | None, linked_ids: list[str]) -> list[dict]:
    if not cve_id and not linked_ids:
        return []
    rows = (
        await session.execute(
            text(
                """
                SELECT id, cve_id, rule_type, title, generated_code, explanation, mode, created_at
                FROM ai_generated_rules
                WHERE (CAST(:cve_id AS TEXT) IS NOT NULL AND cve_id = CAST(:cve_id AS TEXT))
                   OR (id = ANY(CAST(:linked_ids AS TEXT[])))
                ORDER BY created_at DESC
                LIMIT 30
                """
            ),
            {"cve_id": cve_id.strip().upper() if cve_id else None, "linked_ids": linked_ids or []},
        )
    ).mappings().all()
    return [
        {
            "id": r["id"],
            "cve_id": r["cve_id"],
            "rule_type": r["rule_type"],
            "title": r["title"],
            "content": r["generated_code"] or "",
            "explanation": r["explanation"] or "",
            "mode": r["mode"],
            "linked": r["id"] in (linked_ids or []),
            "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        }
        for r in rows
    ]


async def _build_battle_report(
    session: AsyncSession,
    incident: Incident,
    work_orders: list[IncidentWorkOrder],
    timelines: list[IncidentTimeline],
    reason: str = "live_snapshot",
) -> BattleReport:
    now = datetime.now(UTC)
    sev_code = _normalize_severity(incident.severity)
    sev_label, sev_color, _ = SEVERITY_META[sev_code]
    total_assets = int(await session.scalar(select(func.count()).select_from(EnterpriseAsset)) or 0)

    matched = len(work_orders)
    waf_patched = sum(1 for w in work_orders if w.status in ("waf_patched", "upgraded", "verified"))
    upgraded = sum(1 for w in work_orders if w.status in ("upgraded", "verified"))
    verified = sum(1 for w in work_orders if w.status == "verified")
    exempted = sum(1 for w in work_orders if w.status == "exempted")
    unclaimed = sum(1 for w in work_orders if w.status == "unclaimed")
    overdue_orders = [
        w
        for w in work_orders
        if w.status not in ("verified", "exempted") and w.due_at is not None and w.due_at < now
    ]

    denom = max(matched, 1)
    done_count = verified + exempted
    pct = round((done_count / denom) * 100.0, 2) if matched > 0 else (100.0 if incident.status == "closed" else 0.0)
    disp_pct = int(round(pct))
    prog_status = "on_track"
    if len(overdue_orders) > 0:
        prog_status = "delayed"
    elif unclaimed > 0 and disp_pct < 50:
        prog_status = "at_risk"

    # Business unit rankings
    bu_map: dict[str, dict] = {}
    for w in work_orders:
        b = bu_map.setdefault(
            w.business_unit,
            {"name": w.business_unit, "total": 0, "claimed": 0, "fixed": 0, "verified": 0, "mttr_list": []},
        )
        b["total"] += 1
        if w.status != "unclaimed":
            b["claimed"] += 1
        if w.status in ("waf_patched", "upgraded", "verified", "exempted"):
            b["fixed"] += 1
        if w.status in ("verified", "exempted"):
            b["verified"] += 1
            if w.verified_at and w.created_at:
                b["mttr_list"].append(max(1, int((w.verified_at - w.created_at).total_seconds() // 60)))

    sorted_bus = sorted(
        bu_map.values(),
        key=lambda x: (-(x["verified"] / max(x["total"], 1)), -x["fixed"], x["name"]),
    )
    rankings = [
        {
            "rank": idx + 1,
            "business_unit_code": f"bu_{idx + 1}",
            "business_unit_name": b["name"],
            "total": b["total"],
            "claimed": b["claimed"],
            "fixed": b["fixed"],
            "verified": b["verified"],
            "percent": int(round((b["verified"] / max(b["total"], 1)) * 100)),
            "mttr_minutes": int(sum(b["mttr_list"]) / len(b["mttr_list"])) if b["mttr_list"] else None,
        }
        for idx, b in enumerate(sorted_bus[:10])
    ]

    # Unclaimed or overdue blacklist
    blacklist_candidates = [w for w in work_orders if w.status == "unclaimed" or (w in overdue_orders)]
    blacklist = [
        {
            "work_order_id": str(w.id),
            "work_order_no": w.work_order_no,
            "business_unit_name": w.business_unit,
            "owner_display_name": w.owner,
            "due_at": w.due_at or (now + timedelta(hours=2)),
            "overdue_minutes": max(0, int((now - w.due_at).total_seconds() // 60)) if (w.due_at and w.due_at < now) else 0,
            "mention": {},
        }
        for w in blacklist_candidates[:8]
    ]

    milestones = [
        {
            "time": t.occurred_at,
            "label": t.title,
            "status": "failed" if t.level in ("error", "critical") else "success",
        }
        for t in timelines[-5:]
    ]

    return BattleReport.model_validate(
        {
            "schema": "secops.battle_report/v1",
            "report_id": f"br_{incident.incident_no}_{incident.battle_report_revision}",
            "incident_id": incident.id,
            "incident_no": incident.incident_no,
            "revision": int(incident.battle_report_revision or 1),
            "generated_at": now,
            "reason": reason,
            "severity": {"code": sev_code, "label": sev_label, "color": sev_color},
            "vulnerability": {
                "title": incident.title,
                "cve_ids": [incident.cve_id] if incident.cve_id else [],
                "summary": (incident.summary or incident.title)[:240],
            },
            "incident": {
                "status": incident.status,
                "status_label": INCIDENT_STATUS_LABELS.get(incident.status, incident.status),
                "commander": {"user_id": incident.commander, "display_name": incident.commander},
                "started_at": incident.created_at or now,
                "sla_deadline_at": incident.sla_deadline_at,
            },
            "metrics": {
                "total_assets": total_assets,
                "matched_risk_assets": matched,
                "waf_patched_assets": waf_patched,
                "upgraded_assets": upgraded,
                "verified_assets": verified,
                "unclaimed_work_orders": unclaimed,
                "overdue_work_orders": len(overdue_orders),
                "exempted_assets": exempted,
            },
            "progress": {
                "numerator": done_count,
                "denominator": matched,
                "percent": pct,
                "display_percent": disp_pct,
                "calculation": "verified_and_exempted / matched_risk_assets",
                "status": prog_status,
            },
            "business_rankings": rankings,
            "unclaimed_blacklist": blacklist,
            "milestones": milestones,
            "actions": [
                {"id": "claim", "label": "认领处置工单", "style": "primary", "url": "http://localhost:8080/"},
                {"id": "open_incident", "label": "打开AegisOps指挥台", "style": "default", "url": "http://localhost:8080/"},
            ],
        }
    )


def _serialize_wo(w: IncidentWorkOrder) -> dict:
    now = datetime.now(UTC)
    overdue = w.status not in ("verified", "exempted") and w.due_at is not None and w.due_at < now
    return {
        "id": str(w.id),
        "incident_id": str(w.incident_id),
        "work_order_no": w.work_order_no,
        "asset_id": str(w.asset_id) if w.asset_id else None,
        "hostname": w.hostname,
        "ip_address": w.ip_address,
        "business_unit": w.business_unit,
        "owner": w.owner,
        "component": w.component,
        "status": w.status,
        "status_label": WO_STATUS_LABELS.get(w.status, w.status),
        "overdue": overdue,
        "due_at": w.due_at.isoformat() if w.due_at else None,
        "claimed_at": w.claimed_at.isoformat() if w.claimed_at else None,
        "fixed_at": w.fixed_at.isoformat() if w.fixed_at else None,
        "verified_at": w.verified_at.isoformat() if w.verified_at else None,
        "note": w.note,
        "external_ticket_system": getattr(w, "external_ticket_system", "") or "",
        "external_ticket_id": getattr(w, "external_ticket_id", "") or "",
        "external_ticket_url": getattr(w, "external_ticket_url", "") or "",
        "external_sync_status": getattr(w, "external_sync_status", "") or "unsynced",
        "external_synced_at": w.external_synced_at.isoformat() if getattr(w, "external_synced_at", None) else None,
        "created_at": w.created_at.isoformat() if w.created_at else None,
    }


def _serialize_ticket_connector(c: SoarTicketConnector) -> dict:
    secret = c.auth_secret or ""
    masked = f"{secret[:3]}***{secret[-3:]}" if len(secret) > 6 else ("***" if secret else "")
    return {
        "id": str(c.id),
        "name": c.name,
        "platform": c.platform,
        "base_url": c.base_url,
        "auth_type": c.auth_type,
        "auth_username": c.auth_username,
        "has_secret": bool(secret),
        "secret_masked": masked,
        "auth_header": c.auth_header,
        "project_key": c.project_key,
        "issue_type": c.issue_type,
        "custom_headers_json": c.custom_headers_json or {},
        "payload_template": c.payload_template or "",
        "enabled": c.enabled,
        "is_default": c.is_default,
        "last_test_status": c.last_test_status or "",
        "last_test_message": c.last_test_message or "",
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
    }


def _serialize_asset(a: EnterpriseAsset) -> dict:
    return {
        "id": str(a.id),
        "hostname": a.hostname,
        "ip_address": a.ip_address,
        "business_unit": a.business_unit,
        "owner": a.owner,
        "vendor": a.vendor,
        "product": a.product,
        "version": a.version,
        "ecosystem": a.ecosystem,
        "edr_status": a.edr_status,
        "waf_protected": a.waf_protected,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


@router.get("/health/live", tags=["health"])
async def live() -> dict:
    return {"status": "ok"}


@router.get("/health/ready", tags=["health"])
async def ready(session: AsyncSession = Depends(get_session)) -> dict:
    await session.execute(text("SELECT 1"))
    await redis_client.ping()
    return {"status": "ready", "postgres": "ok", "redis": "ok"}


# 1. Real SOAR Overview KPIs
@router.get("/api/v1/overview", tags=["overview"])
async def soar_overview(session: AsyncSession = Depends(get_session)) -> dict:
    now = datetime.now(UTC)
    incidents = list((await session.scalars(select(Incident).order_by(desc(Incident.created_at)))).all())
    work_orders = list((await session.scalars(select(IncidentWorkOrder))).all())
    total_assets = int(await session.scalar(select(func.count()).select_from(EnterpriseAsset)) or 0)

    active_incidents = sum(1 for i in incidents if i.status != "closed")
    closed_incidents = sum(1 for i in incidents if i.status == "closed")
    total_wo = len(work_orders)
    verified_wo = sum(1 for w in work_orders if w.status in ("verified", "exempted"))
    protected_wo = sum(1 for w in work_orders if w.status in ("waf_patched", "upgraded", "verified", "exempted"))
    overdue_wo = sum(
        1 for w in work_orders if w.status not in ("verified", "exempted") and w.due_at and w.due_at < now
    )

    mttr_hours_list = [
        max(0.1, (i.closed_at - i.created_at).total_seconds() / 3600.0)
        for i in incidents
        if i.closed_at and i.created_at
    ]
    sla_total = sum(1 for i in incidents if i.sla_deadline_at is not None)
    sla_met = sum(
        1
        for i in incidents
        if i.sla_deadline_at is not None
        and ((i.closed_at and i.closed_at <= i.sla_deadline_at) or (not i.closed_at and now <= i.sla_deadline_at))
    )

    return {
        "total_incidents": len(incidents),
        "active_incidents": active_incidents,
        "closed_incidents": closed_incidents,
        "total_assets": total_assets,
        "total_work_orders": total_wo,
        "verified_work_orders": verified_wo,
        "protected_work_orders": protected_wo,
        "overdue_work_orders": overdue_wo,
        "overall_progress": round((verified_wo / total_wo) * 100, 1) if total_wo > 0 else 100.0 if closed_incidents else 0.0,
        "avg_mttr_hours": round(sum(mttr_hours_list) / len(mttr_hours_list), 1) if mttr_hours_list else 0.0,
        "sla_rate": round((sla_met / sla_total) * 100, 1) if sla_total > 0 else 100.0,
    }


# 2. List & Create Real Incidents (Linked to TIP Vulnerabilities)
@router.get("/api/v1/incidents", tags=["incidents"])
async def list_incidents(
    status: str | None = Query(default=None),
    cve_id: str | None = Query(default=None),
    session: AsyncSession = Depends(get_session),
) -> dict:
    stmt = select(Incident).order_by(desc(Incident.created_at))
    if status:
        stmt = stmt.where(Incident.status == status)
    if cve_id:
        stmt = stmt.where(Incident.cve_id == cve_id.strip().upper())

    incidents = list((await session.scalars(stmt.limit(100))).all())
    inc_ids = [i.id for i in incidents]
    wos = list((await session.scalars(select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id.in_(inc_ids)))).all()) if inc_ids else []
    wo_by_inc: dict[UUID, list[IncidentWorkOrder]] = {}
    for w in wos:
        wo_by_inc.setdefault(w.incident_id, []).append(w)

    now = datetime.now(UTC)
    items = []
    for inc in incidents:
        inc_wos = wo_by_inc.get(inc.id, [])
        total_w = len(inc_wos)
        done_w = sum(1 for w in inc_wos if w.status in ("verified", "exempted"))
        overdue_w = sum(1 for w in inc_wos if w.status not in ("verified", "exempted") and w.due_at and w.due_at < now)
        sev_code = _normalize_severity(inc.severity)
        sev_label, sev_color, _ = SEVERITY_META[sev_code]
        items.append(
            {
                "id": str(inc.id),
                "tenant_id": str(inc.tenant_id),
                "incident_no": inc.incident_no,
                "cve_id": inc.cve_id,
                "title": inc.title,
                "summary": inc.summary,
                "severity": sev_code,
                "severity_label": sev_label,
                "severity_color": sev_color,
                "status": inc.status,
                "status_label": INCIDENT_STATUS_LABELS.get(inc.status, inc.status),
                "commander": inc.commander,
                "trigger_source": inc.trigger_source,
                "sla_deadline_at": inc.sla_deadline_at.isoformat() if inc.sla_deadline_at else None,
                "closed_at": inc.closed_at.isoformat() if inc.closed_at else None,
                "linked_rule_count": len(inc.linked_rule_ids or []),
                "total_work_orders": total_w,
                "verified_work_orders": done_w,
                "overdue_work_orders": overdue_w,
                "progress_pct": int(round((done_w / total_w) * 100)) if total_w > 0 else (100 if inc.status == "closed" else 0),
                "created_at": inc.created_at.isoformat() if inc.created_at else None,
                "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
            }
        )
    return {"items": items}


@router.post("/api/v1/incidents", tags=["incidents"], status_code=201)
async def create_incident(
    body: CreateIncidentRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    now = datetime.now(UTC)
    cve_norm = body.cve_id.strip().upper() if body.cve_id else None
    tip_cve = await _fetch_tip_cve(session, cve_norm)
    osv_rows = await _fetch_tip_osv(session, cve_norm)

    # Deduplicate: if an active incident already exists for this CVE, return it directly
    if cve_norm:
        existing = await session.scalar(
            select(Incident).where(Incident.cve_id == cve_norm, Incident.status != "closed").limit(1)
        )
        if existing:
            return {
                "ok": True,
                "reused": True,
                "incident": {
                    "id": str(existing.id),
                    "tenant_id": str(existing.tenant_id),
                    "incident_no": existing.incident_no,
                    "cve_id": existing.cve_id,
                    "title": existing.title,
                    "status": existing.status,
                },
            }

    sev_code = _normalize_severity(body.severity or (tip_cve["severity"] if tip_cve else "high"))
    _, _, default_sla_h = SEVERITY_META[sev_code]
    sla_hours = body.sla_hours or default_sla_h
    title = body.title or (
        f"{tip_cve['cve_id']} {tip_cve['title']}" if tip_cve else (f"{cve_norm} 漏洞应急响应" if cve_norm else "高危漏洞应急响应事件")
    )
    summary = body.summary or (tip_cve["description"][:400] if tip_cve and tip_cve.get("description") else title)

    count_today = int(
        await session.scalar(
            select(func.count()).select_from(Incident).where(Incident.created_at >= now.replace(hour=0, minute=0, second=0, microsecond=0))
        )
        or 0
    )
    inc_no = f"INC-{now.strftime('%Y%m%d')}-{count_today + 1:04d}"
    sla_deadline = now + timedelta(hours=sla_hours)

    incident = Incident(
        tenant_id=DEFAULT_TENANT_ID,
        incident_no=inc_no,
        cve_id=cve_norm,
        title=title[:500],
        summary=summary,
        severity=sev_code,
        status="remediating",
        commander=body.commander or "admin",
        trigger_source=body.trigger_source or "manual",
        sla_deadline_at=sla_deadline,
        linked_rule_ids=[],
        battle_report_revision=1,
    )
    session.add(incident)
    await session.flush()

    # Auto-match enterprise assets AND unified_assets (Asset Center) using TIP vendor/product, OSV packages & event hints
    match_tokens: set[str] = set()
    if tip_cve:
        for field in ("vendor", "product"):
            val = (tip_cve.get(field) or "").strip()
            if val and val.lower() not in ("unknown", "n/a", "unspecified"):
                match_tokens.add(val)
    for osv in osv_rows:
        pkg = (osv.get("package_name") or "").strip()
        if pkg:
            match_tokens.add(pkg)

    # Extract explicit IPv4 or hostname tokens from title/summary (e.g. from Security Events or Asset Center)
    import re as _re
    hint_text = f"{title or ''} {summary or ''}"
    hint_ips = list(dict.fromkeys(_re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", hint_text)))[:5]
    for ip_tok in hint_ips:
        match_tokens.add(ip_tok)

    matched_assets: list[EnterpriseAsset] = []
    if match_tokens:
        conds = []
        for tok in list(match_tokens)[:8]:
            pattern = f"%{tok}%"
            conds.append(EnterpriseAsset.vendor.ilike(pattern))
            conds.append(EnterpriseAsset.product.ilike(pattern))
            conds.append(EnterpriseAsset.hostname.ilike(pattern))
            conds.append(EnterpriseAsset.ip_address.ilike(pattern))
        matched_assets = list((await session.scalars(select(EnterpriseAsset).where(or_(*conds)).limit(30))).all())

    created_wos: list[IncidentWorkOrder] = []
    seen_wo_keys: set[str] = set()
    for idx, asset in enumerate(matched_assets, 1):
        seen_wo_keys.add(f"{asset.hostname}|{asset.ip_address}".lower())
        wo = IncidentWorkOrder(
            incident_id=incident.id,
            work_order_no=f"WO-{now.strftime('%Y%m%d')}-{count_today + 1:02d}{idx:02d}",
            asset_id=asset.id,
            hostname=asset.hostname,
            ip_address=asset.ip_address,
            business_unit=asset.business_unit,
            owner=asset.owner,
            component=f"{asset.vendor} {asset.product} {asset.version}".strip(),
            status="waf_patched" if asset.waf_protected else "unclaimed",
            due_at=sla_deadline,
            note="由TIP漏洞情报自动碰撞命中资产并派单",
        )
        session.add(wo)
        created_wos.append(wo)

    # Also collide against unified_assets (Asset Center) so real enterprise assets are covered
    unified_matched_count = 0
    if match_tokens:
        try:
            ua_rows = (
                await session.execute(
                    text(
                        """
                        SELECT display_name, primary_ip, business_system, owner_name, asset_type
                        FROM unified_assets
                        WHERE lifecycle_status = 'active'
                          AND EXISTS (
                            SELECT 1 FROM unnest(CAST(:tokens AS text[])) AS tok
                            WHERE display_name ILIKE '%' || tok || '%'
                               OR COALESCE(primary_ip, '') ILIKE '%' || tok || '%'
                               OR COALESCE(business_system, '') ILIKE '%' || tok || '%'
                               OR COALESCE(fingerprints_json::text, '') ILIKE '%' || tok || '%'
                               OR COALESCE(hostnames_json::text, '') ILIKE '%' || tok || '%'
                          )
                        ORDER BY CASE criticality WHEN 'P0' THEN 1 WHEN 'P1' THEN 2 WHEN 'P2' THEN 3 ELSE 4 END
                        LIMIT 15
                        """
                    ),
                    {"tokens": list(match_tokens)[:8]},
                )
            ).mappings().all()
            for ua in ua_rows:
                u_host = str(ua.get("display_name") or "").strip()
                u_ip = str(ua.get("primary_ip") or "").strip() or "内部资产"
                key = f"{u_host}|{u_ip}".lower()
                if not u_host or key in seen_wo_keys:
                    continue
                seen_wo_keys.add(key)
                unified_matched_count += 1
                idx_num = len(created_wos) + 1
                wo = IncidentWorkOrder(
                    incident_id=incident.id,
                    work_order_no=f"WO-{now.strftime('%Y%m%d')}-{count_today + 1:02d}{idx_num:02d}",
                    hostname=u_host[:120],
                    ip_address=u_ip[:64],
                    business_unit=str(ua.get("business_system") or "资产中心")[:120],
                    owner=str(ua.get("owner_name") or body.commander or "admin")[:80],
                    component=f"{ua.get('asset_type') or 'asset'} · {cve_norm or '关联资产'}"[:160],
                    status="unclaimed",
                    due_at=sla_deadline,
                    note="由统一资产中心(unified_assets)自动关联碰撞命中并派单",
                )
                session.add(wo)
                created_wos.append(wo)
        except Exception:
            pass

    total_matched_assets = len(matched_assets) + unified_matched_count

    # Always create at least 1 security ops triage work order if no CMDB asset directly matched
    if not created_wos:
        comp_label = (
            f"{tip_cve.get('vendor', 'Unknown')} {tip_cve.get('product', '')}".strip()
            if tip_cve
            else (cve_norm or "全网资产排查")
        )
        wo = IncidentWorkOrder(
            incident_id=incident.id,
            work_order_no=f"WO-{now.strftime('%Y%m%d')}-{count_today + 1:02d}01",
            hostname="secops-triage-scope",
            ip_address="全网资产扫描",
            business_unit="安全运营中心",
            owner=body.commander or "admin",
            component=comp_label,
            status="unclaimed",
            due_at=sla_deadline,
            note="CMDB暂未直接命中指纹，已自动指派安全运营团队开展全网排查",
        )
        session.add(wo)
        created_wos.append(wo)

    await session.commit()
    await session.refresh(incident)

    await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="incident",
        action_type="incident.created",
        level="critical" if sev_code == "critical" else "warning",
        title=f"启动漏洞应急响应：{inc_no} ({cve_norm or '自定义事件'})",
        summary=f"触发来源：{incident.trigger_source} · 负责人：{incident.commander} · SLA截止：{sla_deadline.strftime('%Y-%m-%d %H:%M UTC')}",
        actor={"type": "user", "name": incident.commander},
        detail={"cve_id": cve_norm, "severity": sev_code, "matched_assets": total_matched_assets},
    )
    await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="asset",
        action_type="assets.matched",
        level="info",
        title=f"自动资产碰撞完成：命中 {total_matched_assets} 台资产（台账+统一资产中心），生成 {len(created_wos)} 张处置工单",
        summary="、".join(w.business_unit for w in created_wos[:5]),
        actor={"type": "system", "name": "AegisOps SOAR"},
        detail={"work_order_count": len(created_wos)},
    )

    # Execute selected or default enabled playbook if requested
    playbook_run_summary = None
    target_pb = None
    if body.playbook_id:
        try:
            target_pb = await session.get(SoarPlaybook, UUID(body.playbook_id))
        except Exception:
            target_pb = None
    else:
        target_pb = await session.scalar(
            select(SoarPlaybook).where(SoarPlaybook.enabled.is_(True), SoarPlaybook.is_default.is_(True)).limit(1)
        )

    if target_pb:
        all_timelines = list(
            (
                await session.scalars(
                    select(IncidentTimeline)
                    .where(IncidentTimeline.incident_id == incident.id)
                    .order_by(IncidentTimeline.sequence_no.asc())
                )
            ).all()
        )
        rep = await _build_battle_report(session, incident, created_wos, all_timelines, reason="incident_created")
        run = await execute_playbook_steps(
            session, incident=incident, playbook=target_pb, report=rep, executed_by=incident.commander
        )
        playbook_run_summary = {
            "id": str(run.id),
            "playbook_name": run.playbook_name,
            "status": run.status,
            "step_results": run.step_results_json,
        }

    return {
        "ok": True,
        "reused": False,
        "incident": {
            "id": str(incident.id),
            "tenant_id": str(incident.tenant_id),
            "incident_no": incident.incident_no,
            "cve_id": incident.cve_id,
            "title": incident.title,
            "status": incident.status,
            "matched_assets": len(matched_assets),
            "work_order_count": len(created_wos),
        },
        "playbook_run": playbook_run_summary,
    }


# 3. Single Incident Detail (TIP CVE + Work Orders + Timelines + Linked AI Rules + BattleReport)
@router.get("/api/v1/incidents/{incident_id}", tags=["incidents"])
async def get_incident_detail(
    incident_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    work_orders = list(
        (
            await session.scalars(
                select(IncidentWorkOrder)
                .where(IncidentWorkOrder.incident_id == incident_id)
                .order_by(IncidentWorkOrder.created_at.asc())
            )
        ).all()
    )
    timelines = list(
        (
            await session.scalars(
                select(IncidentTimeline)
                .where(IncidentTimeline.incident_id == incident_id)
                .order_by(IncidentTimeline.sequence_no.asc())
            )
        ).all()
    )
    tip_cve = await _fetch_tip_cve(session, incident.cve_id)
    osv_rows = await _fetch_tip_osv(session, incident.cve_id)
    rules = await _fetch_tip_rules(session, incident.cve_id, list(incident.linked_rule_ids or []))
    report = await _build_battle_report(session, incident, work_orders, timelines)
    rendered_cards = {
        adapter.platform.value: {
            "content_type": (card := adapter.render_battle_report(report)).content_type,
            "supports_in_place_update": card.supports_in_place_update,
            "payload": card.payload,
        }
        for adapter in adapter_registry.all()
    }

    runs = list(
        (
            await session.scalars(
                select(SoarPlaybookRun)
                .where(SoarPlaybookRun.incident_id == incident_id)
                .order_by(desc(SoarPlaybookRun.executed_at))
                .limit(10)
            )
        ).all()
    )
    chat_groups = list(
        (
            await session.scalars(
                select(SoarChatGroup)
                .where(SoarChatGroup.incident_id == incident_id)
                .order_by(desc(SoarChatGroup.created_at))
            )
        ).all()
    )

    sev_code = _normalize_severity(incident.severity)
    sev_label, sev_color, _ = SEVERITY_META[sev_code]
    return {
        "incident": {
            "id": str(incident.id),
            "tenant_id": str(incident.tenant_id),
            "incident_no": incident.incident_no,
            "cve_id": incident.cve_id,
            "title": incident.title,
            "summary": incident.summary,
            "severity": sev_code,
            "severity_label": sev_label,
            "severity_color": sev_color,
            "status": incident.status,
            "status_label": INCIDENT_STATUS_LABELS.get(incident.status, incident.status),
            "commander": incident.commander,
            "trigger_source": incident.trigger_source,
            "sla_deadline_at": incident.sla_deadline_at.isoformat() if incident.sla_deadline_at else None,
            "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
            "linked_rule_ids": incident.linked_rule_ids or [],
            "battle_report_revision": int(incident.battle_report_revision or 1),
            "created_at": incident.created_at.isoformat() if incident.created_at else None,
        },
        "tip_cve": tip_cve,
        "osv_affected": osv_rows,
        "work_orders": [_serialize_wo(w) for w in work_orders],
        "timelines": [to_dict(t) for t in timelines],
        "linked_rules": rules,
        "playbook_runs": [
            {
                "id": str(r.id),
                "playbook_id": str(r.playbook_id) if r.playbook_id else None,
                "playbook_name": r.playbook_name,
                "status": r.status,
                "step_results": r.step_results_json,
                "executed_by": r.executed_by,
                "executed_at": r.executed_at.isoformat() if r.executed_at else None,
            }
            for r in runs
        ],
        "chat_groups": [
            {
                "id": str(g.id),
                "platform": g.platform,
                "chat_id": g.chat_id,
                "chat_name": g.chat_name,
                "members": g.members_json or [],
                "created_by": g.created_by,
                "created_at": g.created_at.isoformat() if g.created_at else None,
            }
            for g in chat_groups
        ],
        "battle_report": report.model_dump(mode="json", by_alias=True),
        "im_cards": rendered_cards,
    }


@router.patch("/api/v1/incidents/{incident_id}/status", tags=["incidents"])
async def update_incident_status(
    incident_id: UUID,
    body: UpdateIncidentStatusRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    old_status = incident.status
    incident.status = body.status
    incident.battle_report_revision = int(incident.battle_report_revision or 0) + 1
    reopened_wos = 0
    if body.status == "closed":
        incident.closed_at = datetime.now(UTC)
    elif old_status == "closed":
        incident.closed_at = None
        wos = list((await session.scalars(select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident_id))).all())
        for w in wos:
            if w.status == "verified":
                w.status = "claimed"
                w.verified_at = None
                w.note = f"事件重新激活，工单已退回排查复测（操作人：{body.actor_name}）"
                reopened_wos += 1
    await session.commit()

    summary_msg = body.note or f"操作人：{body.actor_name}"
    if reopened_wos > 0:
        summary_msg = f"{summary_msg} · 已将 {reopened_wos} 项已验证工单重置为「已认领排查」待重新复测"

    ev = await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="incident",
        action_type="incident.status_changed",
        level="warning" if old_status == "closed" else "info",
        title=f"应急事件状态变更：{INCIDENT_STATUS_LABELS.get(old_status, old_status)} → {INCIDENT_STATUS_LABELS.get(body.status, body.status)}",
        summary=summary_msg,
        actor={"type": "user", "name": body.actor_name},
    )
    return {"ok": True, "status": incident.status, "reopened_work_orders": reopened_wos, "event": to_dict(ev)}


@router.post("/api/v1/incidents/{incident_id}/link-rule", tags=["incidents"])
async def link_ai_rule(
    incident_id: UUID,
    body: LinkRuleRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    linked = list(incident.linked_rule_ids or [])
    if body.rule_id not in linked:
        linked.append(body.rule_id)
        incident.linked_rule_ids = linked
    incident.battle_report_revision = int(incident.battle_report_revision or 0) + 1

    patched_count = 0
    if body.apply_waf_patch:
        wos = list((await session.scalars(select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident_id))).all())
        for w in wos:
            if w.status in ("unclaimed", "claimed"):
                w.status = "waf_patched"
                w.note = f"已下发AI防护规则 {body.rule_title}"
                patched_count += 1
    await session.commit()

    ev = await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="defense",
        action_type="rule.deployed",
        level="info",
        title=f"关联并发布AI防护规则：[{body.rule_type}] {body.rule_title}",
        summary=f"规则ID：{body.rule_id}" + (f" · 已同步标记 {patched_count} 项工单进入WAF虚拟补丁防护状态" if patched_count else ""),
        actor={"type": "user", "name": body.actor_name},
        detail={"rule_id": body.rule_id, "rule_type": body.rule_type, "patched_count": patched_count},
    )
    return {"ok": True, "linked_rule_ids": incident.linked_rule_ids, "patched_count": patched_count, "event": to_dict(ev)}


# 4. Work Order State Machine
async def _apply_work_order_transition(
    session: AsyncSession,
    *,
    wo: IncidentWorkOrder,
    incident: Incident,
    new_status: str,
    note: str = "",
    actor_name: str = "admin",
    actor_type: str = "user",
    external_sync_status: str | None = None,
) -> dict:
    now = datetime.now(UTC)
    old_status = wo.status
    wo.status = new_status
    if note:
        wo.note = note
    if new_status == "claimed" and not wo.claimed_at:
        wo.claimed_at = now
    elif new_status in ("waf_patched", "upgraded") and not wo.fixed_at:
        wo.fixed_at = now
    elif new_status in ("verified", "exempted") and not wo.verified_at:
        wo.verified_at = now
    if external_sync_status:
        wo.external_sync_status = external_sync_status
        wo.external_synced_at = now

    incident.battle_report_revision = int(incident.battle_report_revision or 0) + 1
    await session.commit()

    ev = await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="remediation",
        action_type="work_order.updated",
        level="info",
        title=f"工单 {wo.work_order_no} ({wo.hostname})：{WO_STATUS_LABELS.get(old_status, old_status)} → {WO_STATUS_LABELS.get(new_status, new_status)}",
        summary=note or f"业务线：{wo.business_unit} · 责任人：{wo.owner}",
        actor={"type": actor_type, "name": actor_name},
        detail={"work_order_id": str(wo.id), "status": wo.status},
    )

    all_wos = list((await session.scalars(select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident.id))).all())
    if all_wos and all(w.status in ("verified", "exempted") for w in all_wos) and incident.status != "closed":
        incident.status = "closed"
        incident.closed_at = now
        await session.commit()
        await append_timeline(
            session,
            tenant_id=incident.tenant_id,
            incident_id=incident.id,
            category="incident",
            action_type="incident.auto_closed",
            level="info",
            title=f"全部 {len(all_wos)} 项工单已验证闭环，应急事件 {incident.incident_no} 自动结案",
            summary="处置指标已归档至MTTR与SLA统计",
            actor={"type": "system", "name": "AegisOps SOAR"},
        )
    return {"ok": True, "work_order": _serialize_wo(wo), "incident_status": incident.status, "event": to_dict(ev)}


@router.patch("/api/v1/work-orders/{work_order_id}", tags=["work-orders"])
async def update_work_order(
    work_order_id: UUID,
    body: UpdateWorkOrderRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    wo = await session.get(IncidentWorkOrder, work_order_id)
    if not wo:
        raise HTTPException(status_code=404, detail="Work order not found")
    incident = await session.get(Incident, wo.incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Parent incident not found")
    return await _apply_work_order_transition(
        session,
        wo=wo,
        incident=incident,
        new_status=body.status,
        note=body.note,
        actor_name=body.actor_name,
    )


@router.get("/api/v1/work-orders", tags=["work-orders"])
async def list_all_work_orders(
    q: str = Query(default=""),
    status: str = Query(default="all"),
    overdue: str = Query(default=""),
    external_sync: str = Query(default="all"),
    business_unit: str = Query(default=""),
    incident_id: str = Query(default=""),
    limit: int = Query(default=300, ge=1, le=1000),
    session: AsyncSession = Depends(get_session),
) -> dict:
    rows = (
        await session.execute(
            select(IncidentWorkOrder, Incident)
            .join(Incident, IncidentWorkOrder.incident_id == Incident.id)
            .order_by(desc(IncidentWorkOrder.created_at))
        )
    ).all()

    now = datetime.now(UTC)
    all_items: list[dict] = []
    bu_set: set[str] = set()
    total = 0
    open_cnt = 0
    verified_cnt = 0
    overdue_cnt = 0
    synced_ext_cnt = 0

    for wo, inc in rows:
        total += 1
        is_closed = wo.status in ("verified", "exempted")
        is_overdue = (not is_closed) and wo.due_at is not None and wo.due_at < now
        if is_closed:
            verified_cnt += 1
        else:
            open_cnt += 1
        if is_overdue:
            overdue_cnt += 1
        if (wo.external_sync_status or "unsynced") in ("synced", "closed_remote"):
            synced_ext_cnt += 1
        if wo.business_unit:
            bu_set.add(wo.business_unit)

        sev_code = _normalize_severity(inc.severity)
        sev_label, sev_color, _ = SEVERITY_META[sev_code]
        item = {
            **_serialize_wo(wo),
            "incident_no": inc.incident_no,
            "incident_title": inc.title,
            "incident_severity": sev_code,
            "incident_severity_label": sev_label,
            "incident_severity_color": sev_color,
            "incident_status": inc.status,
            "cve_id": inc.cve_id,
        }
        all_items.append(item)

    q_low = q.strip().lower()
    st_filter = status.strip().lower()
    ext_filter = external_sync.strip().lower()
    bu_filter = business_unit.strip()
    inc_filter = incident_id.strip()
    overdue_only = overdue.strip().lower() in ("1", "true", "yes")

    filtered: list[dict] = []
    for item in all_items:
        if inc_filter and item["incident_id"] != inc_filter:
            continue
        if bu_filter and item["business_unit"] != bu_filter:
            continue
        if overdue_only and not item["overdue"]:
            continue
        if st_filter == "open" and item["status"] in ("verified", "exempted"):
            continue
        elif st_filter == "closed" and item["status"] not in ("verified", "exempted"):
            continue
        elif st_filter not in ("", "all", "open", "closed") and item["status"] != st_filter:
            continue
        if ext_filter not in ("", "all") and item["external_sync_status"] != ext_filter:
            continue
        if q_low:
            hay = " ".join(
                str(x or "")
                for x in (
                    item["work_order_no"],
                    item["incident_no"],
                    item["cve_id"],
                    item["hostname"],
                    item["ip_address"],
                    item["owner"],
                    item["business_unit"],
                    item["component"],
                    item["external_ticket_id"],
                    item["incident_title"],
                )
            ).lower()
            if q_low not in hay:
                continue
        filtered.append(item)

    return {
        "items": filtered[:limit],
        "stats": {
            "total": total,
            "open": open_cnt,
            "verified": verified_cnt,
            "overdue": overdue_cnt,
            "synced_external": synced_ext_cnt,
        },
        "business_units": sorted(bu_set),
    }


@router.post("/api/v1/work-orders/{work_order_id}/dispatch-external", tags=["work-orders", "itsm"])
async def dispatch_work_order_external(
    work_order_id: UUID,
    body: DispatchExternalTicketRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    wo = await session.get(IncidentWorkOrder, work_order_id)
    if not wo:
        raise HTTPException(status_code=404, detail="工单不存在")
    incident = await session.get(Incident, wo.incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="所属应急事件不存在")

    connector = None
    if body.connector_id:
        try:
            connector = await session.get(SoarTicketConnector, UUID(body.connector_id))
        except Exception:
            connector = None
    if connector is None:
        connector = await session.scalar(
            select(SoarTicketConnector)
            .where(SoarTicketConnector.enabled.is_(True))
            .order_by(SoarTicketConnector.is_default.desc(), SoarTicketConnector.created_at.asc())
        )
    if connector is None or not connector.enabled:
        raise HTTPException(status_code=400, detail="未配置可用的外部工单系统连接器，请先在「应急流程编排 → 工单系统集成」中添加")

    res = await dispatch_work_order_to_itsm(
        session,
        connector=connector,
        incident=incident,
        work_order=wo,
        actor_name=body.actor_name,
        priority_override=body.priority_override,
        extra_note=body.extra_note,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=502, detail=res.get("error") or "外部工单下发失败")
    return {"ok": True, "dispatch": res, "work_order": _serialize_wo(wo)}


@router.post("/api/v1/work-orders/external-callback", tags=["work-orders", "itsm"])
async def external_ticket_callback(
    body: ExternalTicketCallbackRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    wo = None
    if body.work_order_no:
        wo = await session.scalar(
            select(IncidentWorkOrder).where(IncidentWorkOrder.work_order_no == body.work_order_no.strip())
        )
    if wo is None and body.external_ticket_id:
        wo = await session.scalar(
            select(IncidentWorkOrder).where(IncidentWorkOrder.external_ticket_id == body.external_ticket_id.strip())
        )
    if wo is None:
        raise HTTPException(status_code=404, detail="未匹配到对应 SOAR 工单（请提供有效的 work_order_no 或 external_ticket_id）")
    incident = await session.get(Incident, wo.incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="所属应急事件不存在")

    raw_status = body.status.strip().lower()
    status_map = {
        "unclaimed": "unclaimed",
        "open": "unclaimed",
        "claimed": "claimed",
        "in_progress": "claimed",
        "assigned": "claimed",
        "processing": "claimed",
        "waf_patched": "waf_patched",
        "mitigated": "waf_patched",
        "upgraded": "upgraded",
        "fixed": "upgraded",
        "resolved": "upgraded",
        "verified": "verified",
        "closed": "verified",
        "done": "verified",
        "completed": "verified",
        "exempted": "exempted",
        "wontfix": "exempted",
        "rejected": "exempted",
    }
    mapped_status = status_map.get(raw_status)
    if not mapped_status:
        raise HTTPException(status_code=400, detail=f"不支持的回调状态：{body.status}")

    ext_sync = "closed_remote" if mapped_status in ("verified", "exempted") else "synced"
    return await _apply_work_order_transition(
        session,
        wo=wo,
        incident=incident,
        new_status=mapped_status,
        note=body.note or f"外部工单状态回传：{body.status}",
        actor_name=body.actor_name,
        actor_type="webhook",
        external_sync_status=ext_sync,
    )


# 5. Live Battle Report Render & Multi-IM Dispatch
@router.post("/api/v1/incidents/{incident_id}/battle-report/dispatch", tags=["battle-report"])
async def dispatch_battle_report(
    incident_id: UUID,
    body: DispatchBattleReportRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    work_orders = list((await session.scalars(select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident_id))).all())
    timelines = list(
        (
            await session.scalars(
                select(IncidentTimeline)
                .where(IncidentTimeline.incident_id == incident_id)
                .order_by(IncidentTimeline.sequence_no.asc())
            )
        ).all()
    )
    incident.battle_report_revision = int(incident.battle_report_revision or 0) + 1
    report = await _build_battle_report(session, incident, work_orders, timelines, reason="manual_dispatch")
    incident.battle_report_snapshot = report.model_dump(mode="json", by_alias=True)
    await session.commit()

    settings = get_settings()
    # Read enabled IM webhooks from TIP's shared alert_channels table
    ch_rows = (
        await session.execute(
            text("SELECT id, name, channel_type, config_json FROM alert_channels WHERE enabled = TRUE")
        )
    ).mappings().all()
    webhook_by_platform: dict[str, list[dict]] = {}
    for ch in ch_rows:
        ctype = (ch["channel_type"] or "").lower()
        cfg = ch["config_json"] if isinstance(ch["config_json"], dict) else {}
        url = cfg.get("webhook") or cfg.get("webhook_url") or ""
        if ctype in ("dingtalk", "feishu", "wecom") and url.startswith("http"):
            webhook_by_platform.setdefault(ctype, []).append({"name": ch["name"], "url": url})

    # Also collect real IM webhooks configured inside enabled SOAR playbooks
    pb_rows = list((await session.scalars(select(SoarPlaybook).where(SoarPlaybook.enabled.is_(True)))).all())
    for pb in pb_rows:
        for st in (pb.steps_json or []):
            if st.get("type") == "im_webhook" and st.get("enabled", True):
                scfg = st.get("config") or {}
                plat_key = str(scfg.get("platform") or "").lower()
                wurl = str(scfg.get("webhook_url") or "").strip()
                if plat_key in ("dingtalk", "feishu", "wecom") and wurl.startswith("http"):
                    webhook_by_platform.setdefault(plat_key, []).append({"name": f"剧本:{pb.name}", "url": wurl})

    results = []
    async with httpx.AsyncClient(timeout=8.0) as client:
        for plat in body.platforms:
            card = adapter_registry.get(plat).render_battle_report(report)
            targets = webhook_by_platform.get(plat.value, [])
            if not targets:
                results.append(
                    {
                        "platform": plat.value,
                        "mode": "unconfigured",
                        "ok": False,
                        "message": f"未配置 {plat.value} 真实群Webhook（请在「应急流程编排」或「高危预警订阅」中填入真实Webhook地址）",
                    }
                )
            else:
                for tgt in targets:
                    try:
                        resp = await client.post(tgt["url"], json=card.payload)
                        results.append(
                            {
                                "platform": plat.value,
                                "channel": tgt["name"],
                                "mode": "live",
                                "ok": resp.status_code < 400,
                                "http_status": resp.status_code,
                                "message": f"已真实推送至 {tgt['name']} (HTTP {resp.status_code})",
                            }
                        )
                    except Exception as exc:
                        results.append(
                            {
                                "platform": plat.value,
                                "channel": tgt["name"],
                                "mode": "live",
                                "ok": False,
                                "message": f"推送 {tgt['name']} 失败: {str(exc)[:180]}",
                            }
                        )

    ev = await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="notification",
        action_type="battle_report.dispatched",
        level="info",
        title=f"下发多IM实时战报 (Rev.{incident.battle_report_revision})",
        summary=" · ".join(f"{r['platform']}: {'成功' if r['ok'] else '失败'}" for r in results),
        actor={"type": "user", "name": body.actor_name},
        detail={"results": results},
    )
    return {"ok": True, "revision": incident.battle_report_revision, "results": results, "event": to_dict(ev)}


@router.post("/api/v1/battle-reports/render/{platform}", response_model=RenderResponse, tags=["battle-report"])
async def render_report(platform: IMPlatform, report: BattleReport) -> RenderResponse:
    rendered = adapter_registry.get(platform).render_battle_report(report)
    return RenderResponse(
        platform=rendered.platform,
        content_type=rendered.content_type,
        supports_in_place_update=rendered.supports_in_place_update,
        payload=rendered.payload,
    )


# 6. Timeline Append & SSE Live Stream
@router.post("/api/v1/incidents/{incident_id}/timeline/events", tags=["timeline"])
async def create_timeline_event(
    incident_id: UUID,
    body: DemoEventRequest,
    tenant_id: UUID = Query(default=DEFAULT_TENANT_ID),
    session: AsyncSession = Depends(get_session),
) -> dict:
    event = await append_timeline(
        session,
        tenant_id=tenant_id,
        incident_id=incident_id,
        category=body.category,
        action_type=body.action_type,
        title=body.title,
        summary=body.summary,
        level=body.level,
        actor={"type": "user", "name": body.actor_name},
    )
    return to_dict(event)


@router.get("/api/v1/incidents/{incident_id}/timeline/stream", tags=["timeline"])
async def stream_timeline(
    request: Request,
    incident_id: UUID,
    tenant_id: UUID = Query(default=DEFAULT_TENANT_ID),
    after_sequence: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_session),
) -> EventSourceResponse:
    header_sequence = request.headers.get("last-event-id")
    cursor = max(after_sequence, int(header_sequence or 0))

    async def events() -> AsyncIterator[dict]:
        nonlocal cursor
        backlog = await session.scalars(
            select(IncidentTimeline)
            .where(
                IncidentTimeline.tenant_id == tenant_id,
                IncidentTimeline.incident_id == incident_id,
                IncidentTimeline.sequence_no > cursor,
            )
            .order_by(IncidentTimeline.sequence_no)
        )
        for item in backlog:
            cursor = item.sequence_no
            yield {"id": str(cursor), "event": "timeline", "data": json.dumps(to_dict(item))}

        pubsub = redis_client.pubsub()
        await pubsub.subscribe(timeline_channel(tenant_id, incident_id))
        try:
            while not await request.is_disconnected():
                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=15.0)
                if message:
                    data = json.loads(message["data"])
                    if data["sequence_no"] > cursor:
                        cursor = data["sequence_no"]
                        yield {"id": str(cursor), "event": "timeline", "data": json.dumps(data)}
                else:
                    yield {"event": "heartbeat", "data": json.dumps({"time": datetime.now(UTC).isoformat()})}
                await asyncio.sleep(0.05)
        finally:
            await pubsub.unsubscribe(timeline_channel(tenant_id, incident_id))
            await pubsub.aclose()

    return EventSourceResponse(events())


# 7. Enterprise CMDB / Asset Inventory CRUD
@router.get("/api/v1/assets", tags=["assets"])
async def list_assets(session: AsyncSession = Depends(get_session)) -> dict:
    assets = list((await session.scalars(select(EnterpriseAsset).order_by(desc(EnterpriseAsset.created_at)))).all())
    return {"items": [_serialize_asset(a) for a in assets]}


@router.post("/api/v1/assets", tags=["assets"], status_code=201)
async def create_asset(body: CreateAssetRequest, session: AsyncSession = Depends(get_session)) -> dict:
    existing = await session.scalar(select(EnterpriseAsset).where(EnterpriseAsset.hostname == body.hostname.strip()))
    if existing:
        raise HTTPException(status_code=409, detail="该主机名已存在")
    asset = EnterpriseAsset(
        hostname=body.hostname.strip(),
        ip_address=body.ip_address.strip(),
        business_unit=body.business_unit.strip(),
        owner=body.owner.strip(),
        vendor=body.vendor.strip(),
        product=body.product.strip(),
        version=body.version.strip(),
        ecosystem=body.ecosystem.strip(),
        edr_status=body.edr_status,
        waf_protected=body.waf_protected,
    )
    session.add(asset)
    await session.commit()
    await session.refresh(asset)
    return {"ok": True, "asset": _serialize_asset(asset)}


@router.delete("/api/v1/assets/{asset_id}", tags=["assets"])
async def delete_asset(asset_id: UUID, session: AsyncSession = Depends(get_session)) -> dict:
    asset = await session.get(EnterpriseAsset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    await session.delete(asset)
    await session.commit()
    return {"ok": True}


# 8. SLA Overdue Check (callable on-demand & by Celery Beat)
@router.post("/api/v1/sla/check", tags=["sla"])
async def run_sla_check(session: AsyncSession = Depends(get_session)) -> dict:
    now = datetime.now(UTC)
    overdue_wos = list(
        (
            await session.scalars(
                select(IncidentWorkOrder).where(
                    IncidentWorkOrder.status.notin_(["verified", "exempted"]),
                    IncidentWorkOrder.due_at.is_not(None),
                    IncidentWorkOrder.due_at < now,
                )
            )
        ).all()
    )
    by_inc: dict[UUID, list[IncidentWorkOrder]] = {}
    for w in overdue_wos:
        by_inc.setdefault(w.incident_id, []).append(w)

    alerted = 0
    for inc_id, wos in by_inc.items():
        inc = await session.get(Incident, inc_id)
        if not inc or inc.status == "closed":
            continue
        await append_timeline(
            session,
            tenant_id=inc.tenant_id,
            incident_id=inc.id,
            category="sla",
            action_type="sla.overdue_reminder",
            level="warning",
            title=f"SLA超时催办提醒：{len(wos)} 项工单已超期未闭环",
            summary="涉及责任人：" + "、".join({w.owner for w in wos}),
            actor={"type": "system", "name": "Celery SLA Guard"},
        )
        alerted += 1
    return {"ok": True, "overdue_work_orders": len(overdue_wos), "incidents_reminded": alerted}


# 9. Responders (Real Staff & On-Call Directory CRUD)
def _serialize_responder(r: SoarResponder) -> dict:
    return {
        "id": str(r.id),
        "name": r.name,
        "role": r.role,
        "business_unit": r.business_unit,
        "phone": r.phone,
        "email": r.email,
        "im_user_id": r.im_user_id,
        "on_call": r.on_call,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


@router.get("/api/v1/responders", tags=["responders"])
async def list_responders(session: AsyncSession = Depends(get_session)) -> dict:
    rows = list((await session.scalars(select(SoarResponder).order_by(desc(SoarResponder.on_call), SoarResponder.name))).all())
    return {"items": [_serialize_responder(r) for r in rows]}


@router.post("/api/v1/responders", tags=["responders"], status_code=201)
async def create_responder(body: ResponderRequest, session: AsyncSession = Depends(get_session)) -> dict:
    r = SoarResponder(**body.model_dump())
    session.add(r)
    await session.commit()
    await session.refresh(r)
    return {"ok": True, "responder": _serialize_responder(r)}


@router.put("/api/v1/responders/{responder_id}", tags=["responders"])
async def update_responder(responder_id: UUID, body: ResponderRequest, session: AsyncSession = Depends(get_session)) -> dict:
    r = await session.get(SoarResponder, responder_id)
    if not r:
        raise HTTPException(status_code=404, detail="人员不存在")
    for k, v in body.model_dump().items():
        setattr(r, k, v)
    await session.commit()
    await session.refresh(r)
    return {"ok": True, "responder": _serialize_responder(r)}


@router.delete("/api/v1/responders/{responder_id}", tags=["responders"])
async def delete_responder(responder_id: UUID, session: AsyncSession = Depends(get_session)) -> dict:
    r = await session.get(SoarResponder, responder_id)
    if not r:
        raise HTTPException(status_code=404, detail="人员不存在")
    await session.delete(r)
    await session.commit()
    return {"ok": True}


# 10. Playbooks (Real SOAR Workflow Orchestration CRUD + Execute)
def _serialize_playbook(pb: SoarPlaybook) -> dict:
    return {
        "id": str(pb.id),
        "name": pb.name,
        "description": pb.description,
        "enabled": pb.enabled,
        "is_default": pb.is_default,
        "trigger_severities": pb.trigger_severities or [],
        "commander_name": pb.commander_name,
        "sla_hours": int(pb.sla_hours or 4),
        "steps_json": pb.steps_json or [],
        "created_at": pb.created_at.isoformat() if pb.created_at else None,
        "updated_at": pb.updated_at.isoformat() if pb.updated_at else None,
    }


@router.get("/api/v1/playbooks", tags=["playbooks"])
async def list_playbooks(session: AsyncSession = Depends(get_session)) -> dict:
    rows = list((await session.scalars(select(SoarPlaybook).order_by(desc(SoarPlaybook.is_default), desc(SoarPlaybook.created_at)))).all())
    return {"items": [_serialize_playbook(pb) for pb in rows]}


@router.post("/api/v1/playbooks", tags=["playbooks"], status_code=201)
async def create_playbook(body: PlaybookRequest, session: AsyncSession = Depends(get_session)) -> dict:
    if body.is_default:
        await session.execute(text("UPDATE soar_playbooks SET is_default = FALSE"))
    pb = SoarPlaybook(**body.model_dump())
    session.add(pb)
    await session.commit()
    await session.refresh(pb)
    return {"ok": True, "playbook": _serialize_playbook(pb)}


@router.put("/api/v1/playbooks/{playbook_id}", tags=["playbooks"])
async def update_playbook(playbook_id: UUID, body: PlaybookRequest, session: AsyncSession = Depends(get_session)) -> dict:
    pb = await session.get(SoarPlaybook, playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail="应急编排剧本不存在")
    if body.is_default:
        await session.execute(text("UPDATE soar_playbooks SET is_default = FALSE"))
    for k, v in body.model_dump().items():
        setattr(pb, k, v)
    await session.commit()
    await session.refresh(pb)
    return {"ok": True, "playbook": _serialize_playbook(pb)}


@router.delete("/api/v1/playbooks/{playbook_id}", tags=["playbooks"])
async def delete_playbook(playbook_id: UUID, session: AsyncSession = Depends(get_session)) -> dict:
    pb = await session.get(SoarPlaybook, playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail="应急编排剧本不存在")
    await session.delete(pb)
    await session.commit()
    return {"ok": True}


@router.post("/api/v1/incidents/{incident_id}/run-playbook", tags=["playbooks"])
async def run_incident_playbook(
    incident_id: UUID,
    body: RunPlaybookRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="应急事件不存在")
    pb = await session.get(SoarPlaybook, UUID(body.playbook_id))
    if not pb:
        raise HTTPException(status_code=404, detail="应急编排剧本不存在")

    work_orders = list((await session.scalars(select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident_id))).all())
    timelines = list(
        (
            await session.scalars(
                select(IncidentTimeline)
                .where(IncidentTimeline.incident_id == incident_id)
                .order_by(IncidentTimeline.sequence_no.asc())
            )
        ).all()
    )
    incident.battle_report_revision = int(incident.battle_report_revision or 0) + 1
    report = await _build_battle_report(session, incident, work_orders, timelines, reason="playbook_run")
    run = await execute_playbook_steps(
        session, incident=incident, playbook=pb, report=report, executed_by=body.actor_name
    )
    return {
        "ok": True,
        "run": {
            "id": str(run.id),
            "playbook_name": run.playbook_name,
            "status": run.status,
            "step_results": run.step_results_json,
            "executed_by": run.executed_by,
            "executed_at": run.executed_at.isoformat() if run.executed_at else None,
        },
    }


@router.get("/api/v1/incidents/{incident_id}/edr-impact", tags=["edr"])
async def get_incident_edr_impact(
    incident_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="应急事件不存在")
    product_hint = None
    if incident.cve_id:
        row = (
            await session.execute(
                text("SELECT product, vendor FROM vulnerabilities WHERE cve_id = :cve LIMIT 1"),
                {"cve": incident.cve_id.upper()},
            )
        ).mappings().first()
        if row:
            product_hint = row.get("product") or row.get("vendor")
    return await fetch_edr_impact_for_incident(
        cve_id=incident.cve_id,
        title=incident.title,
        product=product_hint,
    )


@router.post("/api/v1/incidents/{incident_id}/edr-sync-workorders", tags=["edr"])
async def sync_edr_hosts_to_workorders(
    incident_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="应急事件不存在")
    body = await request.json() if await request.body() else {}
    actor_name = str(body.get("actor_name") or "安全运维")
    impact = await fetch_edr_impact_for_incident(cve_id=incident.cve_id, title=incident.title)
    if not impact.get("connected"):
        raise HTTPException(status_code=502, detail=f"EDR服务暂不可达：{impact.get('error')}")

    existing_wos = list(
        (await session.scalars(select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident_id))).all()
    )
    existing_hosts = {(w.hostname, w.ip_address) for w in existing_wos}
    created = 0
    for h in impact.get("matched_hosts") or []:
        hn = str(h.get("hostname") or "edr-host")[:120]
        ip = str(h.get("ip") or "未知IP")[:64]
        if (hn, ip) in existing_hosts:
            continue
        comp = f"{h.get('component') or ''} {h.get('version') or ''}".strip()
        pid_str = f"PID:{h.get('pid')}" if h.get("pid") else "已安装/未运行"
        ports_str = f" 端口:{h.get('ports')}" if h.get("ports") else ""
        session.add(
            IncidentWorkOrder(
                incident_id=incident.id,
                hostname=hn,
                ip_address=ip,
                business_unit="公网暴露面" if h.get("public_exposed") else "内网主机",
                owner=incident.commander,
                status="unclaimed",
                note=f"[EDR实测发现] {comp} ({pid_str}{ports_str}) OS:{h.get('os') or '-'}",
            )
        )
        existing_hosts.add((hn, ip))
        created += 1
    await session.commit()

    await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="work_order",
        action_type="edr.sync_workorders",
        level="info",
        title=f"EDR 发现同步：新增 {created} 台受影响主机工单",
        summary=f"由 {actor_name} 从 EDR 实测主机快照导入 {created} 项处置工单（共匹配 {len(impact.get('matched_hosts') or [])} 台主机）",
        actor={"type": "user", "name": actor_name},
        detail={"created": created, "matched_hosts": len(impact.get("matched_hosts") or [])},
    )
    return {"ok": True, "created": created, "matched_hosts": len(impact.get("matched_hosts") or [])}


@router.post("/api/v1/incidents/{incident_id}/edr-action", tags=["edr"])
async def execute_incident_edr_action(
    incident_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="应急事件不存在")
    body = await request.json() if await request.body() else {}
    action = str(body.get("action") or "scan").lower()
    actor_name = str(body.get("actor_name") or "安全运维")

    try:
        if action == "scan":
            res = await trigger_edr_scan()
            title = "执行 EDR 全网主机漏洞重算扫描"
            summary = f"由 {actor_name} 触发 EDR 实时复扫，返回：{json.dumps(res, ensure_ascii=False)[:220]}"
        elif action == "fix":
            rule_ids = body.get("rule_ids") or []
            hit_ids = body.get("hit_ids") or []
            res = await trigger_edr_fix(rule_ids=rule_ids, hit_ids=hit_ids)
            title = "执行 EDR Ansible 一键修复"
            summary = f"由 {actor_name} 发起 EDR 软件包一键修复（rules={len(rule_ids)}, hits={len(hit_ids)}）：{json.dumps(res, ensure_ascii=False)[:200]}"
        elif action == "rollback":
            job_id = str(body.get("job_id") or "")
            if not job_id:
                raise HTTPException(status_code=400, detail="请提供需要回滚的 job_id")
            res = await trigger_edr_rollback(job_id)
            title = f"执行 EDR 修复任务回滚 ({job_id})"
            summary = f"由 {actor_name} 发起包版本回滚：{json.dumps(res, ensure_ascii=False)[:220]}"
        else:
            raise HTTPException(status_code=400, detail=f"不支持的 EDR 操作类型：{action}")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"EDR 操作执行失败：{exc}") from exc

    await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="defense",
        action_type=f"edr.{action}",
        level="info",
        title=title,
        summary=summary,
        actor={"type": "user", "name": actor_name},
        detail={"action": action, "result": res},
    )
    return {"ok": True, "action": action, "result": res}


@router.get("/api/v1/im-apps", tags=["im-group"])
async def list_im_apps(session: AsyncSession = Depends(get_session)) -> dict:
    rows = list((await session.scalars(select(SoarImApp))).all())
    by_plat = {r.platform: r for r in rows}
    items = []
    for plat in ("feishu", "dingtalk", "wecom"):
        r = by_plat.get(plat)
        sec = (r.app_secret if r else "") or ""
        items.append(
            {
                "platform": plat,
                "app_id": (r.app_id if r else "") or "",
                "has_secret": bool(sec.strip()),
                "secret_masked": f"{sec[:4]}****{sec[-4:]}" if len(sec) > 8 else ("****" if sec else ""),
                "enabled": bool(r.enabled) if r else True,
            }
        )
    return {"items": items}


@router.put("/api/v1/im-apps/{platform}", tags=["im-group"])
async def save_im_app(
    platform: str,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> dict:
    plat = platform.lower().strip()
    if plat not in ("feishu", "dingtalk", "wecom"):
        raise HTTPException(status_code=400, detail="仅支持 feishu / dingtalk / wecom")
    body = await request.json()
    app_id = str(body.get("app_id") or "").strip()
    app_secret = str(body.get("app_secret") or "").strip()
    row = await session.get(SoarImApp, plat)
    if not row:
        row = SoarImApp(platform=plat, app_id=app_id, app_secret=app_secret, enabled=True)
        session.add(row)
    else:
        row.app_id = app_id
        if app_secret:
            row.app_secret = app_secret
        row.enabled = bool(body.get("enabled", True))
    await session.commit()
    return {"ok": True, "platform": plat, "app_id": row.app_id, "has_secret": bool(row.app_secret)}


@router.post("/api/v1/incidents/{incident_id}/chat-group/create", tags=["im-group"])
async def create_incident_chat_group(
    incident_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="应急事件不存在")
    body = await request.json() if await request.body() else {}
    plat = str(body.get("platform") or "feishu").lower().strip()
    group_name = str(body.get("group_name") or f"[应急]{incident.incident_no} {incident.cve_id or incident.title}")[:80]
    responder_names = body.get("member_names") or []
    actor_name = str(body.get("actor_name") or "安全运维")

    app_cfg = await session.get(SoarImApp, plat)
    app_id = (app_cfg.app_id if app_cfg else "") or ""
    app_secret = (app_cfg.app_secret if app_cfg else "") or ""

    all_resps = list((await session.scalars(select(SoarResponder))).all())
    selected = [r for r in all_resps if r.name in responder_names] if responder_names else [r for r in all_resps if r.on_call]
    im_ids = [r.im_user_id for r in selected if r.im_user_id]
    member_labels = [{"name": r.name, "role": r.role, "im_user_id": r.im_user_id} for r in selected]
    owner_im = next((r.im_user_id for r in selected if r.name == incident.commander and r.im_user_id), im_ids[0] if im_ids else "")

    try:
        res = await create_real_im_group(
            platform=plat,
            app_id=app_id,
            app_secret=app_secret,
            group_name=group_name,
            description=f"AegisOps 应急作战群 | {incident.incident_no} | {incident.title}",
            owner_im_id=owner_im,
            member_im_ids=im_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"调用 {plat} 拉群接口失败：{exc}") from exc

    grp = SoarChatGroup(
        incident_id=incident.id,
        platform=plat,
        chat_id=res["chat_id"],
        chat_name=group_name,
        members_json=member_labels,
        created_by=actor_name,
    )
    session.add(grp)
    await session.commit()
    await session.refresh(grp)

    await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="battle_report",
        action_type="im_group.created",
        level="info",
        title=f"已创建 {plat} 应急作战群「{group_name}」",
        summary=f"群ID：{grp.chat_id} · 已拉入 {len(member_labels)} 人（{'、'.join(m['name'] for m in member_labels)}）",
        actor={"type": "user", "name": actor_name},
        detail={"platform": plat, "chat_id": grp.chat_id, "members": member_labels},
    )
    return {
        "ok": True,
        "group": {
            "id": str(grp.id),
            "platform": grp.platform,
            "chat_id": grp.chat_id,
            "chat_name": grp.chat_name,
            "members": grp.members_json,
        },
    }


@router.post("/api/v1/incidents/{incident_id}/chat-group/invite", tags=["im-group"])
async def invite_to_incident_chat_group(
    incident_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> dict:
    incident = await session.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="应急事件不存在")
    body = await request.json() if await request.body() else {}
    group_id = body.get("group_id")
    member_names = body.get("member_names") or []
    actor_name = str(body.get("actor_name") or "安全运维")

    grp = await session.get(SoarChatGroup, UUID(group_id)) if group_id else None
    if not grp or grp.incident_id != incident.id:
        raise HTTPException(status_code=404, detail="未找到该事件的应急作战群，请先一键拉群")

    app_cfg = await session.get(SoarImApp, grp.platform)
    all_resps = list((await session.scalars(select(SoarResponder))).all())
    selected = [r for r in all_resps if r.name in member_names]
    im_ids = [r.im_user_id for r in selected if r.im_user_id]
    try:
        await invite_members_to_im_group(
            platform=grp.platform,
            app_id=(app_cfg.app_id if app_cfg else ""),
            app_secret=(app_cfg.app_secret if app_cfg else ""),
            chat_id=grp.chat_id,
            member_im_ids=im_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"拉人进群失败：{exc}") from exc

    existing = list(grp.members_json or [])
    existing_names = {m.get("name") for m in existing}
    for r in selected:
        if r.name not in existing_names:
            existing.append({"name": r.name, "role": r.role, "im_user_id": r.im_user_id})
    grp.members_json = existing
    await session.commit()

    await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="battle_report",
        action_type="im_group.invited",
        level="info",
        title=f"已拉入新成员进入 {grp.platform} 应急群「{grp.chat_name}」",
        summary=f"新增成员：{'、'.join(r.name for r in selected)}",
        actor={"type": "user", "name": actor_name},
        detail={"chat_id": grp.chat_id, "added": [r.name for r in selected]},
    )
    return {"ok": True, "members": grp.members_json}


# 10. External Ticketing / ITSM System Connectors (Jira / ServiceNow / Feishu Approval / DingTalk OA / REST)
@router.get("/api/v1/ticket-connectors", tags=["itsm"])
async def list_ticket_connectors(session: AsyncSession = Depends(get_session)) -> dict:
    rows = list(
        (
            await session.scalars(
                select(SoarTicketConnector).order_by(SoarTicketConnector.is_default.desc(), SoarTicketConnector.created_at.desc())
            )
        ).all()
    )
    return {"items": [_serialize_ticket_connector(r) for r in rows]}


@router.post("/api/v1/ticket-connectors", tags=["itsm"])
async def create_ticket_connector(
    body: TicketConnectorRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    existing = await session.scalar(select(SoarTicketConnector).where(SoarTicketConnector.name == body.name.strip()))
    if existing:
        raise HTTPException(status_code=400, detail=f"连接器名称「{body.name}」已存在")
    if body.is_default:
        await session.execute(text("UPDATE soar_ticket_connectors SET is_default = FALSE"))
    row = SoarTicketConnector(
        name=body.name.strip(),
        platform=body.platform,
        base_url=body.base_url.strip(),
        auth_type=body.auth_type,
        auth_username=body.auth_username.strip(),
        auth_secret=body.auth_secret.strip(),
        auth_header=body.auth_header.strip() or "X-API-Key",
        project_key=body.project_key.strip(),
        issue_type=body.issue_type.strip() or "Task",
        custom_headers_json=body.custom_headers_json or {},
        payload_template=body.payload_template or "",
        enabled=body.enabled,
        is_default=body.is_default,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return {"ok": True, "connector": _serialize_ticket_connector(row)}


@router.put("/api/v1/ticket-connectors/{connector_id}", tags=["itsm"])
async def update_ticket_connector(
    connector_id: UUID,
    body: TicketConnectorRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    row = await session.get(SoarTicketConnector, connector_id)
    if not row:
        raise HTTPException(status_code=404, detail="工单系统连接器不存在")
    if body.is_default:
        await session.execute(text("UPDATE soar_ticket_connectors SET is_default = FALSE"))
    row.name = body.name.strip()
    row.platform = body.platform
    row.base_url = body.base_url.strip()
    row.auth_type = body.auth_type
    row.auth_username = body.auth_username.strip()
    if body.auth_secret.strip():
        row.auth_secret = body.auth_secret.strip()
    row.auth_header = body.auth_header.strip() or "X-API-Key"
    row.project_key = body.project_key.strip()
    row.issue_type = body.issue_type.strip() or "Task"
    row.custom_headers_json = body.custom_headers_json or {}
    row.payload_template = body.payload_template or ""
    row.enabled = body.enabled
    row.is_default = body.is_default
    await session.commit()
    await session.refresh(row)
    return {"ok": True, "connector": _serialize_ticket_connector(row)}


@router.delete("/api/v1/ticket-connectors/{connector_id}", tags=["itsm"])
async def delete_ticket_connector(
    connector_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> dict:
    row = await session.get(SoarTicketConnector, connector_id)
    if not row:
        raise HTTPException(status_code=404, detail="工单系统连接器不存在")
    await session.delete(row)
    await session.commit()
    return {"ok": True}


@router.post("/api/v1/ticket-connectors/{connector_id}/test", tags=["itsm"])
async def run_ticket_connector_test(
    connector_id: UUID,
    session: AsyncSession = Depends(get_session),
) -> dict:
    row = await session.get(SoarTicketConnector, connector_id)
    if not row:
        raise HTTPException(status_code=404, detail="工单系统连接器不存在")
    try:
        res = await test_ticket_connector(row)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    row.last_test_status = "OK" if res.get("ok") else "FAILED"
    row.last_test_message = str(res.get("message") or "")[:400]
    await session.commit()
    await session.refresh(row)
    return {"ok": bool(res.get("ok")), "result": res, "connector": _serialize_ticket_connector(row)}
