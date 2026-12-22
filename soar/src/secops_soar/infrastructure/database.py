from collections.abc import AsyncIterator
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, String, Text, UniqueConstraint, func, select, text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PGUUID
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from secops_soar.config import get_settings

DEFAULT_TENANT_ID = UUID("019ab3fe-3fe8-71cb-a1dd-2e0bd9df2190")


class Base(DeclarativeBase):
    pass


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), index=True, default=DEFAULT_TENANT_ID)
    incident_no: Mapped[str] = mapped_column(String(64), index=True)
    cve_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(500))
    summary: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(32), default="high")
    status: Mapped[str] = mapped_column(String(32), default="remediating", index=True)
    commander: Mapped[str] = mapped_column(String(128), default="admin")
    trigger_source: Mapped[str] = mapped_column(String(64), default="manual")
    sla_deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    linked_rule_ids: Mapped[list] = mapped_column(JSONB, default=list)
    battle_report_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict)
    battle_report_revision: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (UniqueConstraint("tenant_id", "incident_no"),)


class IncidentTimeline(Base):
    __tablename__ = "incident_timelines"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), index=True, default=DEFAULT_TENANT_ID)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    sequence_no: Mapped[int] = mapped_column(BigInteger)
    category: Mapped[str] = mapped_column(String(32), index=True)
    action_type: Mapped[str] = mapped_column(String(64), index=True)
    level: Mapped[str] = mapped_column(String(16), default="info")
    title: Mapped[str] = mapped_column(String(500))
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict)
    detail_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (UniqueConstraint("incident_id", "sequence_no"),)


class EnterpriseAsset(Base):
    __tablename__ = "enterprise_assets"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    hostname: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(64))
    business_unit: Mapped[str] = mapped_column(String(128), index=True)
    owner: Mapped[str] = mapped_column(String(128))
    vendor: Mapped[str] = mapped_column(String(128), index=True)
    product: Mapped[str] = mapped_column(String(128), index=True)
    version: Mapped[str] = mapped_column(String(64), default="")
    ecosystem: Mapped[str] = mapped_column(String(64), default="General / CNA")
    edr_status: Mapped[str] = mapped_column(String(32), default="online")
    waf_protected: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class IncidentWorkOrder(Base):
    __tablename__ = "incident_work_orders"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    work_order_no: Mapped[str] = mapped_column(String(64), index=True)
    asset_id: Mapped[UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("enterprise_assets.id", ondelete="SET NULL"), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(128))
    ip_address: Mapped[str] = mapped_column(String(64), default="-")
    business_unit: Mapped[str] = mapped_column(String(128), index=True)
    owner: Mapped[str] = mapped_column(String(128))
    component: Mapped[str] = mapped_column(String(200), default="")
    status: Mapped[str] = mapped_column(String(32), default="unclaimed", index=True)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    external_ticket_system: Mapped[str] = mapped_column(String(64), default="")
    external_ticket_id: Mapped[str] = mapped_column(String(128), default="", index=True)
    external_ticket_url: Mapped[str] = mapped_column(String(500), default="")
    external_sync_status: Mapped[str] = mapped_column(String(32), default="unsynced")
    external_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SoarResponder(Base):
    __tablename__ = "soar_responders"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(128), index=True)
    role: Mapped[str] = mapped_column(String(64), default="安全运维")
    business_unit: Mapped[str] = mapped_column(String(128), default="安全运营中心", index=True)
    phone: Mapped[str] = mapped_column(String(64), default="")
    email: Mapped[str] = mapped_column(String(160), default="")
    im_user_id: Mapped[str] = mapped_column(String(128), default="")
    on_call: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SoarPlaybook(Base):
    __tablename__ = "soar_playbooks"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    trigger_severities: Mapped[list] = mapped_column(JSONB, default=lambda: ["critical", "high"])
    commander_name: Mapped[str] = mapped_column(String(128), default="admin")
    sla_hours: Mapped[int] = mapped_column(BigInteger, default=4)
    steps_json: Mapped[list] = mapped_column(JSONB, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SoarPlaybookRun(Base):
    __tablename__ = "soar_playbook_runs"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    playbook_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    playbook_name: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(32), default="SUCCESS")
    step_results_json: Mapped[list] = mapped_column(JSONB, default=list)
    executed_by: Mapped[str] = mapped_column(String(128), default="admin")
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SoarImApp(Base):
    __tablename__ = "soar_im_apps"

    platform: Mapped[str] = mapped_column(String(32), primary_key=True)  # feishu | dingtalk | wecom
    app_id: Mapped[str] = mapped_column(String(200), default="")
    app_secret: Mapped[str] = mapped_column(String(300), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SoarChatGroup(Base):
    __tablename__ = "soar_chat_groups"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    platform: Mapped[str] = mapped_column(String(32))
    chat_id: Mapped[str] = mapped_column(String(200))
    chat_name: Mapped[str] = mapped_column(String(255))
    members_json: Mapped[list] = mapped_column(JSONB, default=list)
    created_by: Mapped[str] = mapped_column(String(128), default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SoarTicketConnector(Base):
    __tablename__ = "soar_ticket_connectors"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    platform: Mapped[str] = mapped_column(String(32), default="jira")
    base_url: Mapped[str] = mapped_column(String(500))
    auth_type: Mapped[str] = mapped_column(String(32), default="bearer")
    auth_username: Mapped[str] = mapped_column(String(160), default="")
    auth_secret: Mapped[str] = mapped_column(String(400), default="")
    auth_header: Mapped[str] = mapped_column(String(64), default="X-API-Key")
    project_key: Mapped[str] = mapped_column(String(64), default="")
    issue_type: Mapped[str] = mapped_column(String(64), default="Task")
    custom_headers_json: Mapped[dict] = mapped_column(JSONB, default=dict)
    payload_template: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    last_test_status: Mapped[str] = mapped_column(String(32), default="")
    last_test_message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


settings = get_settings()
engine = create_async_engine(settings.database_url, pool_pre_ping=True)
session_factory = async_sessionmaker(engine, expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        yield session


INITIAL_ASSETS = [
    ("edge-nginx-prod-01", "10.21.8.31", "互联网接入区", "张伟", "Nginx", "NGINX", "1.26.2", "General / CNA", True),
    ("api-gateway-prod-02", "10.18.4.16", "API网关", "李明", "Apache Software Foundation", "Tomcat", "10.1.34", "Maven", True),
    ("pay-core-linux-01", "10.18.9.28", "支付业务线", "王芳", "Linux", "Linux", "6.1.82", "General / CNA", False),
    ("order-win-ad-01", "10.35.2.19", "订单业务线", "赵强", "Microsoft", "Windows Server", "2022", "General / CNA", False),
    ("member-java-prod-03", "10.35.7.47", "会员业务线", "刘洋", "Oracle Corporation", "Java SE", "17.0.11", "Maven", True),
    ("k8s-ctrl-prod-01", "10.60.12.10", "云原生平台", "陈晨", "Linux", "Kubernetes", "1.30.4", "Go", False),
    ("cache-redis-prod-01", "10.42.7.18", "缓存平台", "周杰", "Redis", "Redis", "7.2.4", "General / CNA", False),
    ("sec-fortigate-gw-01", "10.10.1.1", "边界安全域", "吴敏", "Fortinet", "FortiOS", "7.4.3", "General / CNA", True),
    ("office-chrome-mac-01", "10.88.3.42", "办公终端域", "孙丽", "Google", "Chrome", "131.0", "General / CNA", False),
    ("web-next-portal-01", "10.22.5.14", "门户业务线", "郑涛", "Vercel", "Next.js", "15.2.0", "npm", True),
]


INITIAL_RESPONDERS = [
    ("张伟", "一线值班", "互联网接入区", "13800001001", "zhangwei@corp.local", "ou_zhangwei", True),
    ("李明", "二线安全", "API网关", "13800001002", "liming@corp.local", "ou_liming", True),
    ("王芳", "业务运维", "支付业务线", "13800001003", "wangfang@corp.local", "ou_wangfang", True),
    ("赵强", "业务开发", "订单业务线", "13800001004", "zhaoqiang@corp.local", "ou_zhaoqiang", True),
    ("陈晨", "产研", "云原生平台", "13800001005", "chenchen@corp.local", "ou_chenchen", True),
    ("周磊", "安全负责人", "安全中心", "13800001006", "zhoulei@corp.local", "ou_zhoulei", True),
]

VULN_DEFAULT_PLAYBOOK_STEPS = [
    {
        "id": "step_vuln_l1_asset",
        "name": "[L1] 初级安全工程师：资产指纹碰撞与暴露面核查",
        "type": "asset_match",
        "target_role": "L1 初级安全工程师",
        "assignees": [],
        "enabled": True,
        "config": {"auto_assign_on_call": True, "tier": "L1"},
    },
    {
        "id": "step_vuln_l2_rule",
        "name": "[L2] 应急响应工程师：关联检测/防护AI规则与虚拟补丁",
        "type": "ai_rule_bind",
        "target_role": "L2 应急响应工程师",
        "assignees": [],
        "enabled": True,
        "config": {"apply_waf_patch": True, "tier": "L2"},
    },
    {
        "id": "step_vuln_l3_fix",
        "name": "[L3] 安全架构与研发专家：补丁修复、配置加固与复测验收",
        "type": "role_assign",
        "target_role": "L3 安全架构与研发专家",
        "assignees": [],
        "enabled": True,
        "config": {"task_note": "L3 专家评估核心业务影响面，安排补丁升级并复测闭环", "tier": "L3"},
    },
    {
        "id": "step_vuln_l3_im",
        "name": "[L3] 安全负责人：推送漏洞应急战报至IM作战群",
        "type": "im_webhook",
        "target_role": "L3 安全负责人",
        "assignees": [],
        "enabled": True,
        "config": {"platform": "feishu", "webhook_url": "", "secret": "", "mention_all": False, "tier": "L3"},
    },
]

SOC_DEFAULT_PLAYBOOK_STEPS = [
    {
        "id": "step_soc_l1_triage",
        "name": "[L1] SOC值守分析师：告警归并、ATT&CK战术研判与只读取证",
        "type": "role_assign",
        "target_role": "L1 SOC值守分析师",
        "assignees": [],
        "enabled": True,
        "config": {"task_note": "15分钟内完成告警真实性研判、提取攻击源IP与受害主机上下文", "tier": "L1"},
    },
    {
        "id": "step_soc_l2_asset",
        "name": "[L2] SOC处置工程师：受影响资产定位与遏制工单派发",
        "type": "asset_match",
        "target_role": "L2 SOC处置工程师",
        "assignees": [],
        "enabled": True,
        "config": {"auto_assign_on_call": True, "tier": "L2"},
    },
    {
        "id": "step_soc_l2_rule",
        "name": "[L2] 规则防护工程师：联动WAF/FW封禁攻击源与检测规则同步",
        "type": "ai_rule_bind",
        "target_role": "L2 规则防护工程师",
        "assignees": [],
        "enabled": True,
        "config": {"apply_waf_patch": True, "tier": "L2"},
    },
    {
        "id": "step_soc_l3_hunt",
        "name": "[L3] 威胁狩猎专家：横向移动排查、效果验证与根因复盘",
        "type": "role_assign",
        "target_role": "L3 威胁狩猎专家",
        "assignees": [],
        "enabled": True,
        "config": {"task_note": "排查同网段横向渗透痕迹，验证攻击完全停止后留存证据结案", "tier": "L3"},
    },
]

DEFAULT_PLAYBOOK_STEPS = VULN_DEFAULT_PLAYBOOK_STEPS


async def create_schema() -> None:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        for ddl in (
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_ticket_system VARCHAR(64) DEFAULT ''",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_ticket_id VARCHAR(128) DEFAULT ''",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_ticket_url VARCHAR(500) DEFAULT ''",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_sync_status VARCHAR(32) DEFAULT 'unsynced'",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_synced_at TIMESTAMPTZ NULL",
            "CREATE INDEX IF NOT EXISTS ix_incident_work_orders_external_ticket_id ON incident_work_orders (external_ticket_id)",
        ):
            await connection.execute(text(ddl))
    async with session_factory() as session:
        existing_asset = await session.scalar(select(func.count()).select_from(EnterpriseAsset))
        if not existing_asset:
            for h, ip, bu, owner, vendor, prod, ver, eco, waf in INITIAL_ASSETS:
                session.add(
                    EnterpriseAsset(
                        hostname=h,
                        ip_address=ip,
                        business_unit=bu,
                        owner=owner,
                        vendor=vendor,
                        product=prod,
                        version=ver,
                        ecosystem=eco,
                        edr_status="online",
                        waf_protected=waf,
                    )
                )
        existing_resp = await session.scalar(select(func.count()).select_from(SoarResponder))
        if not existing_resp:
            for name, role, bu, phone, email, im_uid, on_call in INITIAL_RESPONDERS:
                session.add(
                    SoarResponder(
                        name=name,
                        role=role,
                        business_unit=bu,
                        phone=phone,
                        email=email,
                        im_user_id=im_uid,
                        on_call=on_call,
                    )
                )
        else:
            await session.execute(
                text(
                    "UPDATE soar_responders SET role = CASE name "
                    "WHEN '张伟' THEN '一线值班' "
                    "WHEN '李明' THEN '二线安全' "
                    "WHEN '王芳' THEN '业务运维' "
                    "WHEN '赵强' THEN '业务开发' "
                    "WHEN '陈晨' THEN '产研' "
                    "ELSE role END "
                    "WHERE role IN ('应急总指挥', '安全负责人', '网关/中间件负责人', '核心系统运维', '系统运维', '基础设施安全', '云原生安全专家', '容器/K8s运维')"
                )
            )
            has_lead = await session.scalar(
                select(func.count()).select_from(SoarResponder).where(SoarResponder.role == "安全负责人")
            )
            if not has_lead:
                session.add(
                    SoarResponder(
                        name="周磊",
                        role="安全负责人",
                        business_unit="安全中心",
                        phone="13800001006",
                        email="zhoulei@corp.local",
                        im_user_id="ou_zhoulei",
                        on_call=True,
                    )
                )
        # Unify & simplify built-in playbook names on existing DBs
        await session.execute(
            text(
                "UPDATE soar_playbooks SET name = '漏洞标准应急编排流程' "
                "WHERE name IN ('P0/高危漏洞标准应急编排流程', '[漏洞应急] L1→L2→L3 分级漏洞应急编排')"
            )
        )
        await session.execute(
            text(
                "UPDATE soar_playbooks SET name = '安全事件标准应急编排流程' "
                "WHERE name IN ('[SOC安全事件] L1→L2→L3 分级入侵响应编排')"
            )
        )
        has_vuln_pb = await session.scalar(
            select(func.count()).select_from(SoarPlaybook).where(SoarPlaybook.name.like("%漏洞%"))
        )
        if not has_vuln_pb:
            session.add(
                SoarPlaybook(
                    name="漏洞标准应急编排流程",
                    description="L1 资产碰撞核查 → L2 规则关联与虚拟补丁 → L3 架构研发修复与战报推送",
                    enabled=True,
                    is_default=True,
                    trigger_severities=["critical", "high"],
                    commander_name="张伟",
                    sla_hours=4,
                    steps_json=VULN_DEFAULT_PLAYBOOK_STEPS,
                )
            )
        has_soc_pb = await session.scalar(
            select(func.count()).select_from(SoarPlaybook).where(SoarPlaybook.name.like("%安全事件%"))
        )
        if not has_soc_pb:
            session.add(
                SoarPlaybook(
                    name="安全事件标准应急编排流程",
                    description="L1 告警研判取证 → L2 资产定位与规则封禁 → L3 威胁狩猎与验证结案",
                    enabled=True,
                    is_default=False,
                    trigger_severities=["critical", "high", "medium"],
                    commander_name="李明",
                    sla_hours=2,
                    steps_json=SOC_DEFAULT_PLAYBOOK_STEPS,
                )
            )
        await session.commit()


async def dispose_database() -> None:
    await engine.dispose()
