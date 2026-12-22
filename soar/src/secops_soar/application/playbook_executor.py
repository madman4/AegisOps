import base64
import hashlib
import hmac
import ipaddress
import json
import os
import time
import urllib.parse
from datetime import UTC, datetime

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from secops_soar.adapters.im.base import IMPlatform
from secops_soar.adapters.im.registry import adapter_registry
from secops_soar.application.edr_client import (
    fetch_edr_impact_for_incident,
    trigger_edr_fix,
    trigger_edr_scan,
)
from secops_soar.application.ticket_dispatcher import dispatch_work_order_to_itsm
from secops_soar.application.timeline_service import append_timeline
from secops_soar.domain.battle_reports.models import BattleReport
from secops_soar.infrastructure.database import (
    Incident,
    IncidentWorkOrder,
    SoarPlaybook,
    SoarPlaybookRun,
    SoarResponder,
    SoarTicketConnector,
)


def _check_safe_url(raw_url: str, *, enforce_allowlist: bool = False) -> str:
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("未配置目标URL，请先在编排步骤中填入真实Webhook或API地址")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("目标URL必须以 http:// 或 https:// 开头")
    host = parsed.hostname.lower()
    if host in ("169.254.169.254", "metadata.google.internal", "100.100.100.200"):
        raise ValueError("安全策略拦截：禁止访问云元数据地址")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local:
            raise ValueError("安全策略拦截：禁止访问链路本地地址")
    except ValueError as exc:
        if "安全策略拦截" in str(exc):
            raise
    if enforce_allowlist:
        allow_raw = os.environ.get("SOAR_CALLBACK_ALLOWLIST", "").strip()
        if allow_raw:
            allowed = [a.strip().lower() for a in allow_raw.split(",") if a.strip()]
            if not any(host == a or host.endswith(f".{a}") for a in allowed):
                raise ValueError(f"安全策略拦截：目标域名 {host} 不在 SOAR_CALLBACK_ALLOWLIST 白名单中")
    return url


def _sign_dingtalk(url: str, secret: str) -> str:
    if not secret:
        return url
    ts = str(int(time.time() * 1000))
    string_to_sign = f"{ts}\n{secret}".encode("utf-8")
    sign = urllib.parse.quote_plus(
        base64.b64encode(hmac.new(secret.encode("utf-8"), string_to_sign, hashlib.sha256).digest())
    )
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}timestamp={ts}&sign={sign}"


def _render_template(template: str, ctx: dict[str, str]) -> str:
    out = template or ""
    for k, v in ctx.items():
        out = out.replace(f"{{{{{k}}}}}", str(v or ""))
    return out


def _resolve_step_assignees(
    all_responders: list[SoarResponder],
    target_role: str,
    explicit_names: list[str],
) -> list[dict[str, str]]:
    """Resolve real people from soar_responders by explicit names or target_role."""
    role = (target_role or "").strip()
    names = [str(n).strip() for n in (explicit_names or []) if str(n).strip()]
    by_name = {r.name: r for r in all_responders}

    resolved: list[dict[str, str]] = []
    if names:
        for n in names:
            r = by_name.get(n)
            if r:
                resolved.append(
                    {
                        "name": r.name,
                        "role": r.role,
                        "business_unit": r.business_unit,
                        "phone": r.phone or "",
                        "email": r.email or "",
                        "im_user_id": r.im_user_id or "",
                    }
                )
            else:
                resolved.append(
                    {
                        "name": n,
                        "role": role or "指定人员",
                        "business_unit": "未归属业务线",
                        "phone": "",
                        "email": "",
                        "im_user_id": "",
                    }
                )
        return resolved

    if role:
        matched_on_call = [r for r in all_responders if r.role == role and r.on_call]
        matched = matched_on_call or [r for r in all_responders if r.role == role]
        for r in matched:
            resolved.append(
                {
                    "name": r.name,
                    "role": r.role,
                    "business_unit": r.business_unit,
                    "phone": r.phone or "",
                    "email": r.email or "",
                    "im_user_id": r.im_user_id or "",
                }
            )
    return resolved


def _inject_im_mentions(
    plat: IMPlatform,
    payload: dict,
    resolved: list[dict[str, str]],
    target_role: str,
    mention_all: bool,
) -> dict:
    if not resolved and not mention_all:
        return payload

    role_label = f"[{target_role}] " if target_role else ""
    if plat == IMPlatform.FEISHU:
        tags = []
        if mention_all:
            tags.append('<at id="all">所有人</at>')
        for p in resolved:
            uid = p.get("im_user_id")
            tags.append(f'<at id="{uid}">{p["name"]}</at>' if uid else f'@{p["name"]}')
        mention_line = f"**责任人提醒（{role_label.strip() or '指定人员'}）**：" + " ".join(tags)
        card = payload.get("card")
        if isinstance(card, dict) and isinstance(card.get("body"), dict):
            elems = card["body"].get("elements")
            if isinstance(elems, list):
                elems.append({"tag": "markdown", "content": mention_line})
        return payload

    if plat == IMPlatform.DINGTALK:
        phones = [p["phone"] for p in resolved if p.get("phone")]
        uids = [p["im_user_id"] for p in resolved if p.get("im_user_id")]
        payload["at"] = {
            "atMobiles": phones,
            "atUserIds": uids,
            "isAtAll": bool(mention_all),
        }
        names_str = " ".join(f"@{p['name']}" for p in resolved)
        if isinstance(payload.get("actionCard"), dict) and names_str:
            payload["actionCard"]["text"] = (
                f"{payload['actionCard'].get('text', '')}\n\n**责任人({role_label.strip() or '指定'})**：{names_str}"
            )
        return payload

    if plat == IMPlatform.WECOM:
        tags = [f"<@{p['im_user_id']}>" if p.get("im_user_id") else f"@{p['name']}" for p in resolved]
        if mention_all:
            tags.append("@all")
        if isinstance(payload.get("markdown"), dict) and tags:
            payload["markdown"]["content"] = (
                f"{payload['markdown'].get('content', '')}\n> 责任人({role_label.strip() or '指定'})：{' '.join(tags)}"
            )
        return payload

    return payload


async def execute_playbook_steps(
    session: AsyncSession,
    *,
    incident: Incident,
    playbook: SoarPlaybook,
    report: BattleReport,
    executed_by: str = "admin",
) -> SoarPlaybookRun:
    steps = list(playbook.steps_json or [])
    all_responders = list(
        (await session.scalars(select(SoarResponder).order_by(SoarResponder.created_at.asc()))).all()
    )
    results = []
    base_ctx = {
        "incident_id": str(incident.id),
        "incident_no": incident.incident_no,
        "cve_id": incident.cve_id or "",
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "commander": incident.commander,
    }

    any_failed = False
    any_ok = False

    async with httpx.AsyncClient(timeout=10.0) as client:
        for idx, step in enumerate(steps, 1):
            st_id = step.get("id") or f"step_{idx}"
            st_name = step.get("name") or f"步骤 {idx}"
            st_type = step.get("type") or "http_callback"
            enabled = step.get("enabled", True)
            cfg = step.get("config") or {}
            target_role = str(step.get("target_role") or cfg.get("target_role") or "").strip()
            explicit_assignees = step.get("assignees") or cfg.get("assignees") or []
            if not isinstance(explicit_assignees, list):
                explicit_assignees = []

            resolved = _resolve_step_assignees(all_responders, target_role, explicit_assignees)
            resolved_names = [p["name"] for p in resolved]
            role_prefix = f"[{target_role}] " if target_role else ""
            assignee_tag = f"{role_prefix}{'、'.join(resolved_names)}" if resolved_names else (role_prefix.strip() or "")

            t0 = time.monotonic()

            if not enabled:
                results.append(
                    {
                        "id": st_id,
                        "name": st_name,
                        "type": st_type,
                        "target_role": target_role,
                        "resolved_assignees": resolved_names,
                        "status": "SKIPPED",
                        "duration_ms": 0,
                        "detail": "步骤已禁用，跳过执行",
                    }
                )
                continue

            try:
                if st_type == "role_assign":
                    if not resolved:
                        raise ValueError(
                            f"人员库中未找到角色为「{target_role or '未指定'}」的人员，请先在「人员与值班」中配置对应角色成员"
                        )
                    existing_wos = list(
                        (
                            await session.scalars(
                                select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident.id)
                            )
                        ).all()
                    )
                    existing_keys = {(w.hostname, w.owner) for w in existing_wos}
                    created_count = 0
                    note_text = str(cfg.get("task_note") or "").strip() or f"编排节点「{st_name}」自动派发处置任务"
                    for wo_idx, p in enumerate(resolved, 1):
                        task_host = f"[{p['role']}] {st_name}"[:120]
                        if (task_host, p["name"]) not in existing_keys:
                            session.add(
                                IncidentWorkOrder(
                                    incident_id=incident.id,
                                    work_order_no=f"WO-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}-{wo_idx:02d}",
                                    hostname=task_host,
                                    ip_address="任务派单",
                                    business_unit=p["business_unit"],
                                    owner=p["name"],
                                    status="unclaimed",
                                    note=note_text,
                                )
                            )
                            existing_keys.add((task_host, p["name"]))
                            created_count += 1
                    await session.commit()
                    any_ok = True
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": "OK",
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                            "detail": f"已指派 {assignee_tag}（新建 {created_count} 项处置工单）",
                        }
                    )

                elif st_type == "asset_match":
                    wos = list(
                        (
                            await session.scalars(
                                select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident.id)
                            )
                        ).all()
                    )
                    reassigned = 0
                    if cfg.get("auto_assign_on_call", True):
                        scoped_pool = resolved if resolved else [
                            {"name": r.name, "business_unit": r.business_unit}
                            for r in all_responders
                            if r.on_call
                        ]
                        by_bu = {p["business_unit"]: p["name"] for p in scoped_pool}
                        fallback_owner = scoped_pool[0]["name"] if scoped_pool else None
                        for w in wos:
                            if w.ip_address == "任务派单":
                                continue
                            new_owner = by_bu.get(w.business_unit) or (fallback_owner if (target_role or explicit_assignees) else None)
                            if new_owner and w.owner != new_owner:
                                w.owner = new_owner
                                reassigned += 1
                        await session.commit()
                    any_ok = True
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": "OK",
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                            "detail": f"当前命中 {len(wos)} 项工单"
                            + (f"，按角色/值班表指派 {reassigned} 项给 {assignee_tag or '业务线值班人'}" if reassigned else ""),
                        }
                    )

                elif st_type == "ai_rule_bind":
                    cve_norm = (incident.cve_id or "").strip().upper()
                    bound_now = 0
                    patched = 0
                    if cve_norm:
                        rule_rows = (
                            await session.execute(
                                text("SELECT id, rule_type, title FROM ai_generated_rules WHERE cve_id = :cve LIMIT 20"),
                                {"cve": cve_norm},
                            )
                        ).mappings().all()
                        linked = list(incident.linked_rule_ids or [])
                        has_waf = False
                        for r in rule_rows:
                            if r["id"] not in linked:
                                linked.append(r["id"])
                                bound_now += 1
                            if r["rule_type"] == "waf_modsec":
                                has_waf = True
                        incident.linked_rule_ids = linked
                        if has_waf and cfg.get("apply_waf_patch", False):
                            wos = list(
                                (
                                    await session.scalars(
                                        select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident.id)
                                    )
                                ).all()
                            )
                            for w in wos:
                                if w.status in ("unclaimed", "claimed"):
                                    w.status = "waf_patched"
                                    patched += 1
                        await session.commit()
                    any_ok = True
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": "OK",
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                            "detail": (f"负责：{assignee_tag} · " if assignee_tag else "")
                            + f"新关联 {bound_now} 条AI规则（累计 {len(incident.linked_rule_ids or [])} 条）"
                            + (f"，标记 {patched} 项工单WAF已防护" if patched else ""),
                        }
                    )

                elif st_type == "edr_scan_fix":
                    await trigger_edr_scan()
                    impact = await fetch_edr_impact_for_incident(cve_id=incident.cve_id, title=incident.title)
                    if not impact.get("connected"):
                        raise ValueError(f"EDR服务不可达：{impact.get('error')}")
                    matched_hosts = impact.get("matched_hosts") or []
                    matched_vulns = impact.get("matched_vulns") or []
                    created_wo = 0
                    if matched_hosts:
                        existing_wos = list(
                            (
                                await session.scalars(
                                    select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident.id)
                                )
                            ).all()
                        )
                        existing_hosts = {str(w.hostname or "").strip().lower() for w in existing_wos}
                        default_owner = resolved_names[0] if resolved_names else (
                            next((r.name for r in all_responders if r.on_call), incident.commander)
                        )
                        for h_idx, h in enumerate(matched_hosts, 1):
                            hname = str(h.get("hostname") or h.get("name") or h.get("ip") or f"host-{h_idx}").strip()
                            if hname.lower() in existing_hosts:
                                continue
                            hip = str(h.get("ip") or h.get("ip_address") or "-").strip()
                            hbu = str(h.get("business_unit") or h.get("dept_name") or "核心业务线").strip()
                            hcomp = str(h.get("matched_component") or h.get("component") or incident.cve_id or "受影响组件").strip()
                            session.add(
                                IncidentWorkOrder(
                                    incident_id=incident.id,
                                    work_order_no=f"WO-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}-E{h_idx:02d}",
                                    hostname=hname[:120],
                                    ip_address=hip[:64],
                                    business_unit=hbu[:80],
                                    owner=str(h.get("owner") or default_owner)[:64],
                                    component=hcomp[:120],
                                    status="unclaimed",
                                    due_at=incident.sla_deadline_at,
                                    note=f"编排节点「{st_name}」自动碰撞资产并下发处置工单",
                                )
                            )
                            existing_hosts.add(hname.lower())
                            created_wo += 1
                        if created_wo:
                            await session.commit()
                    fix_note = ""
                    if cfg.get("auto_fix", False) and matched_vulns:
                        fixable_ids = [
                            str(v.get("rule_id") or v.get("id"))
                            for v in matched_vulns
                            if v.get("fixable") and (v.get("rule_id") or v.get("id"))
                        ]
                        if fixable_ids:
                            await trigger_edr_fix(rule_ids=fixable_ids)
                            fix_note = f"，已触发 {len(fixable_ids)} 条可修复规则 Ansible 自动修复"
                    any_ok = True
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": "OK",
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                            "detail": (f"负责：{assignee_tag} · " if assignee_tag else "")
                            + f"EDR 已纳管 {impact.get('total_edr_hosts', 0)} 台主机，命中 {len(matched_hosts)} 台受影响主机 / {len(matched_vulns)} 条漏洞规则，自动生成 {created_wo} 项主机处置工单{fix_note}",
                        }
                    )

                elif st_type == "im_webhook":
                    plat_str = str(cfg.get("platform") or "feishu").lower()
                    plat = IMPlatform(plat_str) if plat_str in ("feishu", "dingtalk", "wecom") else IMPlatform.FEISHU
                    raw_url = str(cfg.get("webhook_url") or "").strip()
                    secret = str(cfg.get("secret") or "").strip()
                    url = _check_safe_url(raw_url)
                    if plat == IMPlatform.DINGTALK and secret:
                        url = _sign_dingtalk(url, secret)
                    card = adapter_registry.get(plat).render_battle_report(report)
                    payload = json.loads(json.dumps(card.payload))
                    payload = _inject_im_mentions(
                        plat, payload, resolved, target_role, bool(cfg.get("mention_all", False))
                    )
                    if plat == IMPlatform.FEISHU and secret:
                        ts = str(int(time.time()))
                        sign_key = f"{ts}\n{secret}".encode("utf-8")
                        payload["timestamp"] = ts
                        payload["sign"] = base64.b64encode(hmac.new(sign_key, digestmod=hashlib.sha256).digest()).decode("utf-8")

                    resp = await client.post(url, json=payload)
                    ms = int((time.monotonic() - t0) * 1000)
                    ok = resp.status_code < 400
                    if ok:
                        any_ok = True
                    else:
                        any_failed = True
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": "OK" if ok else "FAILED",
                            "http_status": resp.status_code,
                            "duration_ms": ms,
                            "detail": f"[{plat.value}]"
                            + (f" @{assignee_tag}" if assignee_tag else "")
                            + f" HTTP {resp.status_code}: {resp.text[:160]}",
                        }
                    )

                elif st_type == "itsm_ticket":
                    wos = list(
                        (
                            await session.scalars(
                                select(IncidentWorkOrder).where(IncidentWorkOrder.incident_id == incident.id)
                            )
                        ).all()
                    )
                    if not wos:
                        new_wo = IncidentWorkOrder(
                            incident_id=incident.id,
                            work_order_no=f"WO-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}-ITSM",
                            hostname=(incident.cve_id or incident.incident_no)[:120],
                            ip_address="-",
                            business_unit=resolved[0]["business_unit"] if resolved else "安全运营中心",
                            owner=resolved_names[0] if resolved_names else incident.commander,
                            component=incident.cve_id or "安全事件",
                            status="unclaimed",
                            due_at=incident.sla_deadline_at,
                            note=str(cfg.get("extra_note") or incident.title)[:400],
                        )
                        session.add(new_wo)
                        await session.commit()
                        await session.refresh(new_wo)
                        wos = [new_wo]

                    conn_id = str(cfg.get("connector_id") or "").strip()
                    connector = None
                    if conn_id:
                        try:
                            from uuid import UUID as _UUID
                            connector = await session.get(SoarTicketConnector, _UUID(conn_id))
                        except Exception:
                            connector = None
                    if connector is None:
                        connector = await session.scalar(
                            select(SoarTicketConnector)
                            .where(SoarTicketConnector.enabled.is_(True))
                            .order_by(SoarTicketConnector.is_default.desc(), SoarTicketConnector.created_at.asc())
                        )
                    if connector is None or not connector.enabled:
                        any_ok = True
                        results.append(
                            {
                                "id": st_id,
                                "name": st_name,
                                "type": st_type,
                                "target_role": target_role,
                                "resolved_assignees": resolved_names,
                                "status": "OK",
                                "duration_ms": int((time.monotonic() - t0) * 1000),
                                "detail": f"已生成/保留 {len(wos)} 项本地 SOAR 处置工单（未配置外部工单连接器，可在「应急流程编排 → 工单系统集成」接入）",
                            }
                        )
                        continue

                    unsynced_wos = [w for w in wos if w.external_sync_status != "synced"]
                    if not unsynced_wos:
                        any_ok = True
                        results.append(
                            {
                                "id": st_id,
                                "name": st_name,
                                "type": st_type,
                                "target_role": target_role,
                                "resolved_assignees": resolved_names,
                                "status": "OK",
                                "duration_ms": int((time.monotonic() - t0) * 1000),
                                "detail": f"全部 {len(wos)} 项工单已下发至「{connector.name}」，无需重复建单",
                            }
                        )
                        continue

                    ok_ids: list[str] = []
                    fail_msgs: list[str] = []
                    last_http = 0
                    for w in unsynced_wos:
                        res_disp = await dispatch_work_order_to_itsm(
                            session,
                            connector=connector,
                            incident=incident,
                            work_order=w,
                            actor_name=executed_by,
                            priority_override=str(cfg.get("priority") or ""),
                            extra_note=str(cfg.get("extra_note") or ""),
                        )
                        last_http = int(res_disp.get("http_status") or 0)
                        if res_disp.get("ok"):
                            ok_ids.append(str(res_disp.get("external_ticket_id") or w.work_order_no))
                        else:
                            fail_msgs.append(f"{w.work_order_no}: {res_disp.get('error')}")

                    ms = int((time.monotonic() - t0) * 1000)
                    if ok_ids:
                        any_ok = True
                    if fail_msgs:
                        any_failed = True
                    step_status = "OK" if (ok_ids and not fail_msgs) else ("FAILED" if not ok_ids else "PARTIAL")
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": step_status,
                            "http_status": last_http,
                            "duration_ms": ms,
                            "detail": (f"成功下发 {len(ok_ids)}/{len(unsynced_wos)} 至「{connector.name}」({', '.join(ok_ids[:4])})" if ok_ids else "")
                            + (f" 失败：{'; '.join(fail_msgs[:2])}" if fail_msgs else ""),
                        }
                    )

                elif st_type == "http_callback":
                    url = _check_safe_url(str(cfg.get("url") or ""), enforce_allowlist=True)
                    method = str(cfg.get("method") or "POST").upper()
                    if method not in ("GET", "POST", "PUT", "PATCH"):
                        method = "POST"
                    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
                    step_ctx = {
                        **base_ctx,
                        "target_role": target_role,
                        "assignees": ",".join(resolved_names),
                        "assignee_phones": ",".join(p["phone"] for p in resolved if p.get("phone")),
                        "assignee_emails": ",".join(p["email"] for p in resolved if p.get("email")),
                        "assignee_im_ids": ",".join(p["im_user_id"] for p in resolved if p.get("im_user_id")),
                    }
                    rendered_body = _render_template(str(cfg.get("body_template") or ""), step_ctx)
                    req_kwargs: dict = {"headers": headers}
                    if method != "GET" and rendered_body.strip():
                        try:
                            req_kwargs["json"] = json.loads(rendered_body)
                        except json.JSONDecodeError:
                            req_kwargs["content"] = rendered_body.encode("utf-8")
                    resp = await client.request(method, url, **req_kwargs)
                    ms = int((time.monotonic() - t0) * 1000)
                    ok = resp.status_code < 400
                    if ok:
                        any_ok = True
                    else:
                        any_failed = True
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": "OK" if ok else "FAILED",
                            "http_status": resp.status_code,
                            "duration_ms": ms,
                            "detail": (f"指派 {assignee_tag} · " if assignee_tag else "")
                            + f"{method} {url} -> HTTP {resp.status_code}: {resp.text[:160]}",
                        }
                    )

                else:
                    results.append(
                        {
                            "id": st_id,
                            "name": st_name,
                            "type": st_type,
                            "target_role": target_role,
                            "resolved_assignees": resolved_names,
                            "status": "SKIPPED",
                            "duration_ms": 0,
                            "detail": f"未知步骤类型: {st_type}",
                        }
                    )
            except Exception as exc:
                any_failed = True
                results.append(
                    {
                        "id": st_id,
                        "name": st_name,
                        "type": st_type,
                        "target_role": target_role,
                        "resolved_assignees": resolved_names,
                        "status": "FAILED",
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                        "detail": str(exc)[:240],
                    }
                )

    overall = "FAILED" if (any_failed and not any_ok) else ("PARTIAL" if any_failed else "SUCCESS")
    if incident.status == "triage" and any_ok:
        incident.status = "remediating"
    run = SoarPlaybookRun(
        incident_id=incident.id,
        playbook_id=playbook.id,
        playbook_name=playbook.name,
        status=overall,
        step_results_json=results,
        executed_by=executed_by,
        executed_at=datetime.now(UTC),
    )
    session.add(run)
    await session.commit()
    await session.refresh(run)

    summary_text = " | ".join(f"{r['name']}: {r['status']}" for r in results)
    await append_timeline(
        session,
        tenant_id=incident.tenant_id,
        incident_id=incident.id,
        category="defense",
        action_type="playbook.executed",
        level="warning" if overall != "SUCCESS" else "info",
        title=f"执行应急编排剧本「{playbook.name}」({overall})",
        summary=summary_text[:450],
        actor={"type": "user", "name": executed_by},
        detail={"run_id": str(run.id), "results": results},
    )
    return run
