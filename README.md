<p align="center">
  简体中文 | <a href="./README_en.md">English</a>
</p>

# AegisOps — 神盾安全运营平台

> AegisOps — Enterprise SecOps, Attack Surface Governance & SOAR Platform

AegisOps（神盾安全运营平台）是一款融合全量漏洞情报(TIP)、全网高热舆情雷达、主机暴露面治理（205规则运行时指纹采集、内外网高危端口/弱口令管理与Ansible一键修复回滚）、AI自动规则生成与应急响应自动化处置(SOAR)的一体化企业级安全运营平台。

平台围绕企业安全运营真实业务流，构建了「全局态势大盘 → 01 情报监测与预警 → 02 应急响应处置 → 03 资产治理 → 04 风险治理（暴露面管理 EASM） → 05 安全事件中心（MITRE ATT&CK） → 06 规则与防护能力 → 07 数据安全治理 → 08 平台与系统管理 → 09 其他（AgenticSOC）」风险驱动全链路闭环，并支持全站中英双语实时切换。

系统底层采用7大官方开源漏洞数据源 + 8大主流安全媒体实时RSS，全部以标准`CVE-ID`主键关联入库PostgreSQL 16，结合Redis 7实时推送、Celery异步SLA巡检、独立暴露面治理引擎与原生 AgenticSOC 安全检测引擎，8容器一键启动，零API Key门槛、无请求频率限制。

---

## 一、全链路核心功能一览

### 0. 全局总览：风险驱动安全运营与应急态势大盘
- 风险驱动运营闭环与全局 AI Security Copilot：基于统一资产与身份主数据（`unified_assets` / `asset_relations` / `unified_identities`）、分类型差异化统一风险引擎（`Risk = f(T, A, E, B, C)` 含统一公式提示、复测验证关闭约束与带有效期豁免）、五大核心运营指标（资产覆盖率、风险验证闭环率、告警有效率、MTTR、MTTD）、核心风险优先队列、统一待办与高风险审批中心（白名单预检、人工审批、执行验证、重试/回滚/转人工补偿与 `platform_audit_logs` 全链路审计）、情报-资产-风险自动碰撞及证据化 AI Security Copilot 侧边助手（`POST /api/copilot/analyze`，所有高风险动作须经人工审批）。
- 全自动实时应急播报跑马灯(SSE 推送)：融合高热应急漏洞 TOP 6 与全网权威安全媒体最新快讯，后端按配置周期自动抓取全网安全媒体 RSS 并通过 `/api/hot-intel/stream` SSE 实时推送至前端，实现后端更新即前端秒级同步。
- 网安与数安一体化四维决策视图：顶部 4 阶段 KPI 联动主体视图按真实防御递进逻辑编排 —— 「01 外部威胁」（高热应急漏洞 TOP 6 含披露时间与一键应急 + 页签切换全网权威安全媒体 RSS 实时情报）→「02 风险治理」（暴露面管理按「资产重要性 × 可利用性」综合优先评估 + 数安基线合规与 L3/L4 高敏资产盘点）→「03 检测事件」（SOAR 应急处置进展、MITRE ATT&CK 安全事件与跨场景统一风险事件审计）→「04 防护趋势质量」（防裁剪双曲线近期漏洞与高危披露趋势图、AI 规则 01发现/02检测/03防护 三阶段覆盖度、数据列加密/API 动态脱敏覆盖率、SOAR 修复闭环率与 SLA/MTTR 及 7 官方源/多 IM 联动）；首页采用路由级按需代码分割、渐进式非阻塞渲染、`sessionStorage` 秒开缓存及后端启动/同步后自动预热。
- 全站中英双语切换(`EN / 中文`)：顶部一键免刷新切换全站界面、弹窗、状态标签与 ECharts 图表，自动跳过代码块确保规则与脚本原样展示。
- 窄轨图标导航与二/三级展开抽屉：左侧采用 72px 窄一级图标栏最大化内容区视野；点击任一主模块弹出支持固定（Pin）的二/三级菜单抽屉，完整覆盖 9 大业务域全部子页面。

---

### 01 情报监测与预警

#### 1. 全网热点情报与企业组件应急研判(Hot Intel Radar)
- 降噪聚焦企业通用组件与近 14/30 天高危保底召回：内置 99+ 企业高频核心组件白名单（精准识别 Linux 内核、Node.js、Nginx/Tomcat/Spring/WebLogic、MySQL/PostgreSQL/Redis/Kafka/ClickHouse/ES、Docker/Kubernetes/Harbor/Jenkins/GitLab 等），采用双路候选池确保近 14/30 天新披露核心组件超危/高危漏洞不被历史老洞挤出，并对新洞做时效加权、对超过 90 天的非活跃老洞引入衰减。
- 实时舆情聚合与媒体组件联动热度：自动抓取`BleepingComputer`、`The Hacker News`、`Wiz Blog`、`Google Cloud Security`、`Reddit r/netsec`、`Reddit r/cybersecurity`、`Ars Technica`、`Wired`等主流安全媒体RSS，当媒体报道核心组件高危漏洞未写明 CVE 号时自动关联同期（±3 天）同组件高危漏洞并加权，综合计算炒作热度(`hype_score`)、利用难度(`exploit_ease_score`)与应急优先级(`emergency_score`)。
- AI智能研判与一键立案：支持调用已配置的DeepSeek/OpenAI等大模型对高热CVE做实战利用难度与应急建议研判，并一键启动SOAR应急响应。

#### 2. 漏洞趋势（折叠子菜单：趋势大盘 / 漏洞情报库 / 厂商与生态）
- 趋势大盘：展示历史全库总数、当前自然年累计、每日实际新增高/超危、每日更新、CISA KEV 与公开 PoC 统计；支持按日/周/月/季度/年度切换，联动 1999~2026 趋势图（含底部 `dataZoom` 缩放与 2024 年 8 月 NVD 积压清理说明）、三环图、扁平化三维度韦恩图与多维分布图。
- 漏洞情报库（含 PoC/KEV 与全局秒搜）：支持 `Cmd/Ctrl+K` 快捷全局秒搜、时间快捷选择与可折叠高级筛选，并支持输入任意标准 `CVE-YYYY-NNNN+` 实时回源 `CVEProject/cvelistV5`、Google OSV 与 FIRST EPSS 入库；详情抽屉一键发起 SOAR 应急或生成 AI 规则。
- 厂商与生态：厂商漏洞风险热力树图（Treemap，7 级高/超危占比色阶与点击下钻）及 8 大 OSV 开源生态分布。

#### 3. 高危预警订阅
- 支持钉钉、飞书、企业微信、短信、邮件 5 大通道，支持自定义触发条件、一键测试推送与完整 `alert_logs` 推送审计。

---

### 02 应急响应处置(SOAR)

#### 4. 安全事件作战室（页内页签：安全事件作战室 / 工单与历史归档 / 应急流程编排 / 人员与值班）
- 列表卡片一键启动应急与分类型自动编排：在「应急响应事件列表」的每条事件卡片上直接提供「启动应急响应」入口，自动引用该事件的 CVE 编号与标题（无需手工二次填写），按事件类型自动匹配内置两套 L1→L2→L3 分级剧本（「漏洞标准应急编排流程」与「安全事件标准应急编排流程」），自动执行资产碰撞与工单下发并转入处置状态。
- 工单全验自动结案与手动兜底：当事件下所有处置工单完成复测验证（无论在作战室操作或外部 ITSM 回调完成），引擎自动完成事件结案并在作战室展示「工单全验后自动结案」状态徽标，同时保留次级「手动结案」兜底操作。
- 漏洞应急与 SOC 安全事件双轨协同处置：统一事件队列提供「全部 / 漏洞应急 / SOC安全事件」分类筛选与明确类型徽章；支持一键引入安全事件与统一风险审计开放事件转入作战室；针对 SOC 事件内置快速遏制栏（封禁攻击源 IP、隔离受影响主机、吊销异常会话、阻断外联/查杀进程），处置动作实时持久化并推送至作战室 SSE 时间线。
- 聚焦三页签作战室布局：将单个事件的作战室拆分为「处置与工单」、「发现·检测·防护」、「协同与时间线」三个专注页签，消除长页面滚屏干扰；直连「03 资产治理 → 资产中心」与「05 安全事件中心」。
- 跨事件工单与历史归档台账：独立「工单与历史归档」视图（`GET /api/v1/work-orders`），支持跨所有历史与进行中事件按工单号、CVE、资产主机、责任人、业务线、SLA 超期与外部单号检索、CSV 导出及一键下发外部工单平台。
- 可视化应急流程编排与工单系统集成：
  - 支持自由增删、启停及上下调整节点顺序，内置 7 类真实执行节点：按 L1/L2/L3 角色派单(`role_assign`)、企业资产碰撞(`asset_match`)、暴露面发现与一键治理(`edr_scan_fix`)、关联 AI 规则(`ai_rule_bind`)、下发外部工单系统(`itsm_ticket`)、IM 群 Webhook 推送(`im_webhook`)、外部 HTTP/REST API 回调(`http_callback`)。
  - 原生外部工单系统对接与双向回传：内置 Jira、ServiceNow、飞书审批、钉钉 OA、禅道及通用 REST 工单连接器管理与连通性测试（`/api/v1/ticket-connectors`），支持编排自动建单或手动下发；双向回调接口（`/soar/api/v1/work-orders/external-callback`）在外部工单完结后自动流转 SOAR 状态并触发自动结案。
  - 一键拉真实应急群 / 加人进群：直接对接飞书、钉钉、企业微信官方建群与拉人 OpenAPI，在作战室勾选角色成员即可一键拉建专属应急群并随时邀请新成员。

---

### 03 资产治理

#### 5. 独立资产中心（统一底座 / 主机 / 数据库 / 容器 / 网站 / 采集与平台对接）
- 紧凑单行 6 列指标栏与统一资产底座（`统一底座`）：顶部 KPI 收缩为紧凑单行 6 列布局，同时内置统一资产治理底座，实现 UUID + 多维指纹唯一标识（不以 IP 作为唯一主键）、五阶段资产生命周期（发现 → 登记 → 运行 → 变更 → 下线）、资产数据质量监控（来源可信度、最近发现时间、数据完整性）、资产归属信息（责任人、业务部门、系统等级、环境）及资产依赖关系图谱（主机 → 组件 → 应用 → 数据库）。
- 业务属性、树形标准多标签与批量打标（`GET/PUT /api/asset-platform/business-profiles`、`POST /api/asset-platform/batch-tag`、`PATCH /api/asset-platform/hosts|databases|websites/:id`、`POST /api/asset-platform/scan-target`）：支持在主机、数据库与网站全类资产上维护业务属性及多标签（`tags_json`，基于四类企业标准标签树与自定义标签），列表提供勾选框与「批量打标」弹窗（支持追加/覆盖模式及可选属性批量覆盖）；主机明细行提供直达 `SOAR处置` 与 `更多 ▾`（保留 5 项：`SOAR处置`、`查看详情`、`编辑`、`检测`、`删除`）。
- 主机资产（自动字段解析 API + 原生 EDR 客户端 + 采集脚本 + Ansible + 手工录入）：统一主机台账内置多来源筛选（`API / EDR客户端 / 脚本 / Ansible / 手工`）与五合一接入弹窗；API 接入新增自动字段解析与映射预览接口（`POST /api/asset-platform/hosts/preview-map`）并升级 `POST /api/asset-platform/hosts/batch` 及云平台/PAM 拉取同步，自动解包嵌套云厂商/堡垒机/中文 CMDB JSON、展开标签并匹配 60+ 中英文字段别名，自动标准化重要性、环境、密级与状态；EDR 客户端、Linux/Windows/Python 引导脚本与 Ansible 统一调度原生 `edr/client/` v1.6.12（205 规则）采集器直报 `/edr/api/ingest`。
- 数据库资产（接口对接 + 手工添加 + TCP/协议扫描）：支持 PostgreSQL、MySQL、Redis、MongoDB、ClickHouse、Oracle、SQL Server 实例的手工录入或 API 对接，内置实时 TCP 连通与安全握手扫描（`POST /api/asset-platform/databases/:id/scan`），精确采集可达状态、时延与服务 Banner。
- 网站与域名资产（一级域名探测 + 域名/IP 手工添加与 HTTP/TLS 探测）：支持输入一级域名自动批量解析子域并识别存活站点（`POST /api/asset-platform/websites/discover-domain`），同时支持手工录入域名或 IP 地址并实时探测 HTTP 状态码、网页标题、Server 技术栈与 TLS 证书。
- 采集器与平台对接中心：支持 AegisOps v1.6.12 只读指纹采集器、开源公开 Agent 接入网关（`osquery`、`Telegraf`、`Node Exporter`、`Wazuh`、`Zabbix`、`Salt Minion` 通过 `/api/asset-platform/agents/heartbeat` 上报）、AES-256-GCM 凭证加密的云平台/PAM/数据库 API 对接（`/api/asset-platform/integrations`），以及无代理 Ansible SSH 批采与漏洞修复连接器。

---

### 04 风险治理

#### 6. 暴露面管理（EASM）（左侧可折叠 4 项子菜单：漏洞 / 高危端口 / ACL审计 / 弱口令与身份暴露）
- 五大暴露面治理支柱：统一纳管外部攻击面、CAASM 资产关联、Vulnerability 漏洞管理、Configuration 配置风险评估与 Identity 身份权限暴露，结合「资产重要性 × 可利用性」计算 `0–100` 综合风险分与 `P0/P1/P2/P3` 治理优先级。
- 漏洞（`vulns`）：将 EDR 多资产漏洞、扫描工具 API（Nuclei/Trivy/CSV）、代码审计结果（`POST /api/attack-surface/code-audit/ingest`，自动解析 SARIF 2.1.0、Semgrep JSON、SonarQube JSON 与 CSV）及手工上传报告全部统一落入 `attack_surface_findings` 标准表字段（含 `cwe_id`、`rule_id`、`repo_name`、`file_path`、`line_number`、`language`、`code_snippet`），支持统一筛选、Ansible 修复与一键转交 SOAR。
- 高危端口（`ports`）：独立管理 EDR 发现的暴露端口及端口探测工具报告（支持 `JSON / JSONL / CSV / Nmap XML` 自动解析），按公网与内网分类治理并支持一键转交 SOAR。
- ACL审计（`acl_audit`，`/api/acl-audit/*`）：纯净的防火墙 ACL 合规审计工作台（仅展示 ACL 审计相关指标，去除无关全局风险卡片），自动检测过粗/高危暴露（Any-to-Any、宽网段、互联网高危端口）、冗余/遮蔽策略（区分 `acl-first-match` 与 `application-form` 模型）、过期/14天临期策略，以及与离线资产或已下线业务系统绑定的孤儿策略；资产中心编辑/删除资产或标记业务系统下线时自动触发重审计并生成未读提示（`acl_audit_alerts`）。
- 弱口令与身份暴露（`weak_pass`）：统一纳管 EDR 弱口令检测结果、身份权限暴露记录、工具扫描报告 API 推送与人工报告上传/单条录入（自动识别中英文 CSV 表头），支持来源筛选、处置闭环与 SOAR 应急立案。

---

### 05 安全事件中心（MITRE ATT&CK）

#### 7. 独立安全事件中心（ATT&CK 事件闭环工作台 / 事件值守流 / 统一风险审计 / API 对接配置）
- MITRE ATT&CK 检测分析框架（`GET /api/alerts/attack-coverage`）：围绕 8 大核心攻击战术与技术（初始访问、执行、持久化、权限提升、防御规避、凭据访问、横向移动、数据渗出）实时展示检测规则覆盖度热力条与活跃告警统计。
- 事件自动归并与五步闭环工作台（`POST /api/alerts/auto-correlate`）：自动将多条关联告警归并为同一安全事件，并按「安全事件 → 影响资产 → 关联风险与检测规则 → 受控处置动作 → 效果验证与证据留存」全链路推进闭环。
- 高风险处置审批、失败补偿与证据留存：对主机隔离、封禁 IP、下发 WAF 规则、禁用账号等高风险动作强制人工审批；支持执行失败后的重试、一键回滚或转人工补偿；支持处置后效果验证（确认攻击停止、风险消除）与完整操作人/时间/结果留证。
- 外部平台事件 API 值守流与统一风险审计（`/api/security-events`、`/api/data-security/audit/ingest`）：接收 SIEM、SOC、NDR、防火墙、WAF、EDR 与云安全平台推送的安全事件（Webhook `POST /api/security-events/ingest/:sourceId` 含 `X-Ingest-Token` 校验）与预留主动 API 拉取源，同时内置五大场景统一风险审计（数据防泄漏、特权越权、数据库高危操作、API 异常与主机入侵）及一键 SOAR 处置联动。

---

### 06 规则与防护能力

#### 8. 防护规则中心（检测规则与防护规则分离 · 策略 7 阶段全生命周期）
- 检测规则与防护规则清晰分离：统一纳管但严格区分 Detection Rules（检测规则：异常登录、WebShell、恶意行为、SIEM/IDS 检测模型）与 Prevention Rules（防护规则：WAF 拦截、防火墙访问控制、EDR 隔离），避免执行逻辑与效果评估混淆。
- 策略 7 阶段全生命周期治理（`/api/defense-rules`、`/api/p1/defense-rules/*`）：完整覆盖策略创建（模板/人工/AI 辅助）、策略审核（风险评估、冲突检测、审批）、策略测试（模拟验证与灰度测试）、策略发布（API 下发与批量发布，强制弹窗二次风险确认防误影响业务）、策略监控（生效状态与回读校验）、策略回收（过期检查与自动撤销过期策略）及策略审计（变更记录、责任人、版本号 `vN`、关联申请单号 `ticket_no` 与关联 CVE）。
- 预留 API 对接与规则导出（`/api/defense-rules/connectors`、`/api/defense-rules/export`）：为防火墙、WAF、EDR 与检测模型预留标准 REST API 连接器配置，支持规则导出、一键从 AI 工坊同步（`POST /api/defense-rules/sync-ai`）及完整下发审计记录。

#### 9. AI检测和防护规则工坊（已并入防护规则中心辅助工具）
- 作为「AI规则工坊（辅助工具）」页签内置于「06 规则与防护能力 → 防护规则中心」，支持接入 DeepSeek、OpenAI、通义千问(Qwen)、Google Gemini、本地 Ollama 及任意 OpenAI 兼容接口，支持应用层 AES-256-GCM 静态密钥加密、连通性分类诊断与 5 类防御规则批量队列生成及本地库复用。
- 内置规则代码编辑、语法校验与报文模拟测试台（`POST /api/ai/validate-rule`），覆盖 ModSecurity、Suricata、Nuclei、Sigma 与 Python 巡检脚本的语法/正则/安全合规检查及测试样本命中判定，并支持一键发布至防护规则中心（`POST /api/defense-rules`）。

---

### 07 数据安全治理

#### 10. 数据安全中心（左侧 6 项可折叠子菜单）
- 数据资产：自动扫描 PostgreSQL 全库表结构与行规模（`information_schema` / `pg_class`），并纳管核心 REST/SSE API 接口与 IAM 账号库（`users` / `soar_responders`）。
- 数据血缘：交互式点阵画布支持「表级血缘」、「字段血缘」与「应用调用血缘」三视图切换，区分大数据 Hive ETL 血缘（表级与字段级脱敏传递）与关系型数据库应用调用关系，支持节点点击切换中心、上下游折叠、画布缩放及右侧资产信息面板。
- 数据目录：采用左树右表结构，左侧按库表、API 接口与账号数据三级类型树及下属数据域折叠展示数量与高敏统计，右侧集中呈现节点汇总指标、资产明细列表及字段/属性结构检查面板。
- 四阶段智能分类分级工作流：
  - 01 分类体系与识别规则：支持最多 4 级分类分级目录树（`dsc_classification_categories`），支持字段名/内容/注释三维度正则与 `AND/OR` 组合逻辑、AI 大模型语义识别及 4 套合规模板库（`GB/T 43697`、`JR/T 0197`、`PIPL / GDPR`、研发凭据套件）。
  - 02 识别任务调度（`dsc_classification_tasks`）：支持单次/每日/每周/每月定时扫描任务创建与执行，启动前强制弹窗二次风险确认。
  - 03 识别结果与人工核验：展示 `L1`~`L4` 分级统计，支持行内人工修正分类分级（`PATCH /api/data-security/assets/:id/classification`）以及批量 AI 识别复核与一键写回（`POST /api/data-security/classification/ai-scan`、`POST /api/data-security/classification/apply`）。
  - 04 规则在线测试沙箱（`POST /api/data-security/rules/test`）：支持实时输入样例字段与值验证规则命中效果。
- 静态加密与动态脱敏：
  - 静态加密·列加密（KMS 别名绑定、轮转周期与场景管理）与静态加密·数据与卷加密（表空间 TDE/备份归档/传输层策略）。
  - 三步向导式静态脱敏任务（`dsc_static_masking_jobs`）：严格按「01 目标选择 → 02 算法选择 → 03 脱敏存储目标」分步创建任务，内置脱敏前后实时样例预览，启动任务前强制弹窗二次风险确认。
  - 动态脱敏与算法演练台（`POST /api/data-security/api-masking/transform`）：支持掩码遮蔽、AES-256-GCM 加解密、SHA-256 哈希假名化、固定替换、截断泛化、格式保留扰动 6 大类算法与角色豁免白名单放行（`whitelist_roles`）。
- 数据安全基线：覆盖身份安全、列加密与密钥管理、数据与备份加密、动态脱敏与 DLP、接口访问控制、日志审计留存六大检查域，支持高/中/低危筛选与一键基线重扫描（`POST /api/data-security/baselines/scan`），并将风险事件审计统一联动至「05 安全事件中心 → 统一风险审计」。

---

### 08 平台与系统管理

#### 11. 数据源、统一连接器中心与实时播报配置
- CVE 漏洞数据源管理：可视化管理 7 大官方数据源与自定义源，支持 Cron 调度配置、启停开关、手动触发同步与 `sync_logs` 审计追踪。
- 统一连接器中心（`unified_connectors`）：统一管理采集（`collector`）、查询（`query`）、执行（`actuator`）三类外部连接器，提供配置维护与实时健康检查。
- 统一 1 小时全链路情报同步与实时播报配置：可视化配置全链路定时同步开关与周期（`5 / 15 / 30 / 60 / 120 分钟`，默认每 1 小时，保存后无需重启立即生效）。每轮按顺序严格对齐执行：1) 拉取 `CVEProject/cvelistV5` 官方 Delta ZIP 增量包 → 2) 同步 CISA KEV 与 FIRST EPSS → 3) 拉取安全媒体 RSS → 4) 统一清空趋势大盘与热点排行缓存 → 5) 执行已启用高危预警订阅去重推送 → 6) 通过 `/api/hot-intel/stream` SSE 广播通知所有在线浏览器静默刷新。

#### 12. 账号与安全审计及实时系统监控
- 强制登录门禁与简洁浅色登录页：访问全站功能前需通过简洁清爽的浅色单卡片登录/注册页（`src/components/LoginPage.tsx`）完成认证；保留服务端 SVG 图形验证码、`scrypt` 随机加盐密码存储、SHA-256 会话令牌、统一管理员 RBAC 鉴权与 `login_audit_logs` 审计。
- 平台操作与自动化审计（`platform_audit_logs`）：内置独立审计页签，完整记录风险状态变更、高风险审批决策、自动化遏制执行、回滚操作与策略下发日志。
- 左下角每 10 秒实时展示 CPU、内存、数据库存储大小与在线人数。

---

### 09 其他

#### 13. AgenticSOC 安全检测（完整自主研判套件）
- 原重量级 AgenticSOC 值守台与自主研判套件归入「09 · 其他」菜单组，保留 5 项可折叠子菜单：值守台、事件调查（安全事件与六岗调查 / 统一风险审计 / 四层日志降噪）、资产威胁（单资产威胁溯源与止血 / 组织拓扑与越权路径 / 暴露与有毒组合）、检测规则（风险检测模型 DaC / 六岗智能体编排）、接入设置（数据源 OCSF / 大模型推理配置 / MCP 工具与护栏 / 告警通道与工单 / Token 与成本配额）。
- 基于 `/agentic-soc/api/*` 与 PostgreSQL 持久化，支持 SSH 暴力破解回放验证、四层日志降噪、五大场景统一风险审计（`POST /api/data-security/audit/ingest`）、有毒组合排序与一键转交 SOAR。

---

## 二、7大官方漏洞源与8大安全媒体舆情源

| 数据源 | 官方仓库/直链 | 作用维度 | 实测入库规模 |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | `https://github.com/CVEProject/cvelistV5` | 1999年至今全量CVE主表、CVSS V3/V2、CWE、厂商与受影响产品 | 424,661条CVE（1999~2026） |
| Google OSV | `https://github.com/google/osv.dev` | 精准开源组件版本影响区间与修复版本（8大主流生态） | 65,799条去重版本区间 |
| CISA KEV | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` | 美国CISA官方确认的在野已利用高危漏洞目录 | 1,821条在野利用记录 |
| FIRST EPSS | `https://www.first.org/epss/` | 未来30天内被实战利用的概率预测与百分位 | 423,977条实时评分 |
| Exploit-DB | `https://gitlab.com/exploit-database/exploitdb` | 经典漏洞利用代码（EDB）索引关联 | 33,237条利用映射 |
| Nuclei Templates | `https://github.com/projectdiscovery/nuclei-templates` | ProjectDiscovery官方无害化自动化检测模板 | 4,955条检测模板 |
| PoC-in-GitHub | `https://github.com/nomi-sec/PoC-in-GitHub` | GitHub公开PoC/EXP仓库实时汇总 | 19,133条公开PoC |
| 安全媒体RSS(8源) | BleepingComputer/THN/Wiz/Google Cloud/Reddit/Ars/Wired | 实时舆情热度提取、CVE自动抽取与炒作趋势分析 | 定时增量拉取 |

---

## 三、技术架构与目录结构

```mermaid
flowchart LR
  User["浏览器(React 19 + TypeScript + Tailwind v4 + ECharts 5 + 中英双语)"] --> Nginx["Nginx 1.27(:8080 动态DNS反代)"]
  Nginx -->|"/api/*"| Backend["TIP Backend(Node.js 22 + Express 5 :3001)"]
  Nginx -->|"/soar/* SSE"| SoarAPI["SOAR API(Python 3.11 + FastAPI :8000)"]
  Nginx -->|"/edr/*"| EdrSvc["暴露面治理引擎(Python 3.12 + Ansible :8088)"]
  Nginx -->|"/agentic-soc/api/*"| SocSvc["AgenticSOC 检测引擎(Fastify + TypeScript :8787)"]
  Backend --> PG["PostgreSQL 16(:5432 统一数据底座)"]
  SoarAPI --> PG
  SocSvc --> PG
  SoarAPI <-->|Pub/Sub & Broker| Redis["Redis 7(:6379)"]
  SoarWorker["SOAR Worker(Celery + Beat SLA巡检)"] <--> Redis
  SoarWorker --> PG
  SoarAPI <-->|主机发现与一键修复| EdrSvc
  EdrSvc -->|管理员鉴权校验| Backend
  Ingest["7源同步引擎(real_ingest.py)"] -->|全量/增量入库| PG
  Backend -->|AI规则与研判| LLM["DeepSeek/OpenAI/Qwen/Gemini/Ollama"]
  Backend -->|预警订阅| AlertCh["钉钉/飞书/企微/短信/邮件"]
  SoarAPI -->|建群/Webhook/外部API| ExtSys["飞书/钉钉/企微/Jira/ITSM/WAF"]
```

```text
aegisops/
├── docker-compose.yml           # 8容器一体化编排(PG16 + Redis7 + Backend + SOAR API + Worker + 暴露面治理/Ansible + AgenticSOC + Frontend)
├── agentic-soc/                 # AgenticSOC安全检测引擎(Fastify / TypeScript / OCSF与四层降噪)
├── .env.example                 # 生产安全、鉴权与静态加密环境变量模板
├── deploy/
│   └── nginx-https.conf.example # 生产TLS 1.2/1.3 HTTPS反向代理配置模板
├── scripts/
│   └── backup_and_sync.sh       # 每日自动备份(PG+SQLite)与7源增量同步脚本
├── edr/                         # 暴露面治理引擎(Python 3.12 + Ansible SSH + v1.6.12 205规则采集器)
├── server/                      # TIP核心后端(Node.js 22 / Express 5 / AES-256-GCM / 统一鉴权)
├── soar/                        # SOAR应急响应引擎(Python 3.11 / FastAPI / Celery / 真实拉群与编排)
└── src/                         # 统一前端(React 19 / TypeScript / Tailwind v4 / ECharts 5 / 全站双语)
```

---

## 四、快速开始与生产部署

### 第 1 步：确认基础环境
- 已安装 **Docker** 与 **Docker Compose**（v2）
- 宿主机可用内存建议 `>= 4 GB`，开放 `8080` 端口（或自定义 `WEB_PORT`）

### 第 2 步：拉取代码并配置环境变量（必做，不可省略）
> **重要提示**：仓库仅提供模板文件 `.env.example`，**必须先生成 `.env` 并替换默认密钥后再启动容器**，否则数据库鉴权或后端密钥加密会启动失败。

```bash
git clone https://github.com/madman4/AegisOps.git
cd AegisOps

# 1) 复制环境变量模板
cp .env.example .env

# 2) 生成随机强密钥（可分别填入 .env 对应项）
openssl rand -hex 16   # 用作 POSTGRES_PASSWORD
openssl rand -hex 32   # 用作 APP_SECRET_KEY（AI/KMS 凭证 AES-256-GCM 静态加密密钥）
openssl rand -hex 32   # 用作 ADMIN_API_TOKEN（可选，自动化调用令牌）

# 3) 编辑 .env，务必修改以下关键项：
#    - POSTGRES_PASSWORD=<强密码>
#    - APP_SECRET_KEY=<32字节十六进制密钥>
#    - WEB_PORT=8080（如需修改对外访问端口）
#    - REQUIRE_AUTH=true / SOAR_REQUIRE_AUTH=true / EDR_REQUIRE_AUTH=true
#    - CORS_ORIGINS=http://<服务器公网或内网IP>:8080
vi .env
```

### 第 3 步：一键构建并启动 8 容器服务
```bash
docker compose up -d --build

# 查看全部 8 个容器健康状态
docker compose ps
```
- Web控制台：`http://<服务器IP>:8080`
- 初始管理员账号：`admin` / `Admin@2026`（首次登录后请立即修改密码）
- 后端启动约 10 秒后会自动初始化 5 大官方漏洞数据源并执行首次实时同步与媒体情报抓取。

### 第 4 步：全量同步 7 大官方历史漏洞数据（可选，推荐首次部署执行）
```bash
python3 server/sync/real_ingest.py --stage all
```
日常定时备份与增量同步可将 `scripts/backup_and_sync.sh` 加入宿主机 `crontab`。

### 第 5 步：上报主机/容器资产指纹至暴露面治理
```bash
python3 edr/client/python/collect_server_info_v1.6.12_20261211.py \
  -r edr/client/rules/services.yaml \
  --submit http://<平台IP>:8080/edr/api/ingest
```

---

## 五、安全设计要点

- TIP + SOAR + 暴露面治理统一RBAC鉴权：在`.env`中开启`REQUIRE_AUTH=true`后，全部`/api/*`、`/soar/api/v1/*`、`/edr/api/*`写操作统一校验活跃`user_sessions`管理员会话或`ADMIN_API_TOKEN`。
- 敏感密钥AES-256-GCM静态加密：配置`APP_SECRET_KEY`后，AI模型API Key自动以`enc:v1:...`认证加密落库，前端回显一律脱敏掩码。
- 防SQL注入与SSRF：全链路参数化查询；AI接口、预警Webhook与SOAR外部回调均拦截云元数据/链路本地地址，并支持`SOAR_CALLBACK_ALLOWLIST`域名白名单。
- 最小端口暴露与HTTPS就绪：PostgreSQL、Redis、TIP API、SOAR API与暴露面引擎均仅绑定内网或`127.0.0.1`，生产可在边缘套用`deploy/nginx-https.conf.example`启用TLS 1.2/1.3。

---

## 六、数据源开源许可说明与免责声明

本项目本身不在代码仓库中打包、托管或分发任何上游漏洞数据集或漏洞利用代码（PoC/EXP），所有数据均由部署方自行通过官方公开接口同步至本地数据库：

| 数据源 | 发布机构 | 适用协议/条款 | 本项目集成方式与合规说明 |
| :--- | :--- | :--- | :--- |
| CVEProject/cvelistV5 | CVE Program/MITRE | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | 公开免费、允许商业与非商业使用，保留标准CVE编号与归属 |
| CISA KEV | 美国网络安全和基础设施安全局(CISA) | Public Domain（公共领域） | 无版权限制，直接引用在野利用状态与到期日期 |
| Google OSV | Google(`osv.dev`) | CC-BY-4.0（数据） | 遵循署名义务，明确标注受影响版本区间来源于Google OSV |
| FIRST EPSS | FIRST.org | [EPSS Terms of Use](https://www.first.org/epss/) | 遵循来源署名要求，仅用于风险优先级辅助评估 |
| Nuclei Templates | ProjectDiscovery | MIT License | 仅索引CVE关联元数据与官方仓库链接，不打包分发模板源码 |
| Exploit-DB | OffSec | GPL v2/v3（仓库脚本） | 仅解析`files_exploits.csv`索引映射与外链，不托管、不分发利用脚本 |
| PoC-in-GitHub | `nomi-sec`及各GitHub作者 | 各上游仓库独立协议 | 仅提取CVE-ID与GitHub仓库链接元数据，不托管任何第三方PoC代码 |

1. 仅限防御与授权用途：本项目仅限用于已获得明确书面授权的企业防御性漏洞管理、暴露面治理、应急响应编排与安全规则生成，严禁用于未授权扫描或攻击行为。
2. 数据按现状（AS-IS）提供：所有漏洞情报、评分与扫描结果均同步自上游公开源或主机采集快照，不对绝对完整性作担保。
3. 生产变更灰度要求：AI生成的防护/检测规则及Ansible软件包一键修复/回滚任务，上线生产前务必经过人工复核与快照/灰度验证。
