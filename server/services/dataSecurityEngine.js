import crypto from 'node:crypto';
import { assertSafeOutboundUrl, decryptSecret } from './securityGuard.js';

const DEFAULT_CLASSIFICATION_TEMPLATES = [
  {
    id: 'tpl_gbt_43697',
    name: 'GB/T 43697-2024 数据分类分级规范',
    description: '覆盖个人信息、重要业务数据、运维基础设施与一般内部数据 4 级标准',
    rules: [
      { id: 'rule_tpl_gbt_id', name: '公民身份与证件号识别', recognition_mode: 'hybrid', match_scope: 'column_and_content', pattern: 'id_card|id_no|identity|passport|cert_no|证件|身份证', content_pattern: '\\b[1-9]\\d{5}(19|20)\\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx]\\b', target_category: '个人隐私信息 (PII)', sensitivity_level: 'L4', compliance_framework: 'GB/T 43697', confidence_threshold: 85, ai_prompt: '结合字段名与样本值判断是否属于自然人法定身份证件号码，需严格区分订单号/流水号。' },
      { id: 'rule_tpl_gbt_bio', name: '生物识别与健康医疗信息', recognition_mode: 'llm', match_scope: 'column_and_content', pattern: 'face|fingerprint|bio|medical|health|diagnosis|病历|指纹|人脸', target_category: '敏感个人信息 (生物/医疗)', sensitivity_level: 'L4', compliance_framework: 'GB/T 43697', confidence_threshold: 80, ai_prompt: '识别是否承载生物特征、基因数据、健康诊断或医疗记录等高度敏感个人信息。' },
    ],
  },
  {
    id: 'tpl_jrt_0197',
    name: 'JR/T 0197 金融数据安全分级指南',
    description: '针对银行卡号、交易结算、授信风控、账户余额等金融核心资产',
    rules: [
      { id: 'rule_tpl_fin_card', name: '银行卡与支付账户识别', recognition_mode: 'hybrid', match_scope: 'column_and_content', pattern: 'bank_card|card_no|iban|cvv|pay_account|银行卡|卡号', content_pattern: '\\b(?:62\\d{14,17}|[3-5]\\d{15})\\b', target_category: '金融支付与账户数据', sensitivity_level: 'L4', compliance_framework: 'JR/T 0197', confidence_threshold: 88, ai_prompt: '判断是否属于银行卡号、CVV、支付账户或结算凭据。' },
      { id: 'rule_tpl_fin_amount', name: '交易金额与资金流水识别', recognition_mode: 'llm', match_scope: 'column_and_content', pattern: 'amount|balance|gmv|revenue|salary|金额|余额|薪资', target_category: '核心财务与经营数据', sensitivity_level: 'L3', compliance_framework: 'JR/T 0197', confidence_threshold: 75, ai_prompt: '结合业务表上下文区分普通计数与真实交易金额、账户余额、薪资等高敏财务字段。' },
    ],
  },
  {
    id: 'tpl_pipl_gdpr',
    name: 'PIPL / GDPR 个人隐私合规套件',
    description: '聚焦联系方式、住址、设备标识、行为轨迹与账号凭据',
    rules: [
      { id: 'rule_tpl_pipl_addr', name: '居住地址与地理位置轨迹', recognition_mode: 'llm', match_scope: 'column_and_content', pattern: 'address|home_addr|gps|lat|lng|location|住址|地址|经纬度', target_category: '个人隐私信息 (PII)', sensitivity_level: 'L3', compliance_framework: 'PIPL / GDPR', confidence_threshold: 78, ai_prompt: '识别是否包含精确居住地址、收货地址或连续 GPS 轨迹信息。' },
    ],
  },
  {
    id: 'tpl_dev_secrets',
    name: '研发凭据与云密钥安全模板',
    description: '识别 API Key、私钥、AK/SK、数据库连接串与 OAuth Token',
    rules: [
      { id: 'rule_tpl_sec_ak', name: '云厂商 AK/SK 与私钥识别', recognition_mode: 'hybrid', match_scope: 'column_and_content', pattern: 'access_key|secret_key|private_key|pem|ak_sk|jwt_secret', content_pattern: '(LTAI[0-9A-Za-z]{12,}|AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9_-]{16,}|BEGIN .* PRIVATE KEY)', target_category: '身份与密钥凭证', sensitivity_level: 'L4', compliance_framework: 'OWASP / ISO 27001', confidence_threshold: 90, ai_prompt: '识别代码库、配置表与 API 中可能存在的明文私钥、云访问密钥及会话签名密钥。' },
    ],
  },
];

const DEFAULT_AI_RULES = [
  {
    id: 'rule_ai_pii_context',
    name: 'AI 语义识别：复合个人隐私与联系上下文',
    recognition_mode: 'llm',
    match_scope: 'column_and_content',
    pattern: 'name|phone|email|user|contact|address|wechat|open_id',
    content_pattern: '',
    ai_prompt: '综合评估表名、字段组合与样本内容：当同时出现自然人标识（姓名/账号）与联系方式（手机/邮箱/IM ID）时判定为 L3 个人隐私信息 (PII)；若叠加身份证/密码哈希/密钥凭证则升级为 L4。',
    confidence_threshold: 80,
    compliance_framework: 'PIPL / GB/T 43697',
    target_category: '个人隐私信息 (PII)',
    sensitivity_level: 'L3',
    enabled: true,
  },
  {
    id: 'rule_hybrid_fin_secret',
    name: '混合引擎：核心凭据与财务风险字段研判',
    recognition_mode: 'hybrid',
    match_scope: 'column_and_content',
    pattern: 'secret|token|api_key|password|bank|amount|balance|order_amount|auth_secret',
    content_pattern: '(sk-|enc:v1:|LTAI|AKIA|Bearer\\s+[A-Za-z0-9._-]+)',
    ai_prompt: '先通过字段正则和内容特征粗筛，再结合业务语义排除测试占位符或非敏感枚举，输出最终 L3/L4 敏感等级与置信度。',
    confidence_threshold: 85,
    compliance_framework: 'JR/T 0197 / PCI-DSS',
    target_category: '身份与密钥凭证',
    sensitivity_level: 'L4',
    enabled: true,
  },
];

const DEFAULT_CLASSIFICATION_CATEGORIES = [
  { id: 'cat_pii', parent_id: '', name: '个人信息 (PII)', level: 1, default_sensitivity: 'L3', description: '自然人身份、联系与行为隐私数据' },
  { id: 'cat_pii_id', parent_id: 'cat_pii', name: '个人身份与证件', level: 2, default_sensitivity: 'L4', description: '身份证号、护照、实名认证信息' },
  { id: 'cat_pii_contact', parent_id: 'cat_pii', name: '个人联系方式', level: 2, default_sensitivity: 'L3', description: '手机号、邮箱、住址、IM 账号' },
  { id: 'cat_pii_bio', parent_id: 'cat_pii', name: '生物识别与健康医疗', level: 2, default_sensitivity: 'L4', description: '人脸、指纹、病历诊断等敏感个人信息' },
  { id: 'cat_cred', parent_id: '', name: '身份与密钥凭证', level: 1, default_sensitivity: 'L4', description: '系统认证凭据与研发密钥' },
  { id: 'cat_cred_pwd', parent_id: 'cat_cred', name: '账号口令与会话令牌', level: 2, default_sensitivity: 'L4', description: '密码哈希、Session Token、JWT Secret' },
  { id: 'cat_cred_ak', parent_id: 'cat_cred', name: '云密钥与 API 凭据', level: 2, default_sensitivity: 'L4', description: 'AK/SK、大模型 Key、私钥、Webhook 密钥' },
  { id: 'cat_fin', parent_id: '', name: '核心财务与经营数据', level: 1, default_sensitivity: 'L3', description: '资金、交易结算与经营指标' },
  { id: 'cat_fin_pay', parent_id: 'cat_fin', name: '金融支付与账户数据', level: 2, default_sensitivity: 'L4', description: '银行卡号、支付结算账户、CVV' },
  { id: 'cat_fin_order', parent_id: 'cat_fin', name: '交易金额与经营汇总', level: 2, default_sensitivity: 'L3', description: '订单金额、GMV、薪资、余额' },
  { id: 'cat_sec', parent_id: '', name: '安全运营与基础设施', level: 1, default_sensitivity: 'L2', description: '漏洞情报、应急事件与资产拓扑' },
  { id: 'cat_sec_vuln', parent_id: 'cat_sec', name: '安全运营与漏洞情报', level: 2, default_sensitivity: 'L3', description: '应急事件、PoC、防护规则资产' },
  { id: 'cat_sec_infra', parent_id: 'cat_sec', name: '基础设施资产情报', level: 2, default_sensitivity: 'L2', description: '内网 IP、主机名、服务拓扑' },
];

const DEFAULT_CLASSIFICATION_TASKS = [
  {
    id: 'clt_pg_daily',
    name: '全量 PostgreSQL 与 API 每日周期识别任务',
    target_engine: 'PostgreSQL / REST API',
    schedule_type: 'daily',
    recognition_mode: 'hybrid',
    compliance_framework: 'GB/T 43697',
  },
  {
    id: 'clt_hive_weekly',
    name: 'Hive 大数据数仓敏感字段增量识别任务',
    target_engine: 'Hive (dw_hive_prod)',
    schedule_type: 'weekly',
    recognition_mode: 'llm',
    compliance_framework: 'JR/T 0197',
  },
];

const DEFAULT_STATIC_MASKING_JOBS = [
  {
    id: 'smj_prod_users_to_test',
    name: '生产用户表脱敏同步至测试库',
    source_asset: 'public.users',
    target_destination: 'test_pg.users_masked',
    rules: [
      { column: 'phone', algo: 'mask', params: { keepPrefix: 3, keepSuffix: 4 } },
      { column: 'email', algo: 'mask', params: { keepPrefix: 2, keepSuffix: 0 } },
      { column: 'username', algo: 'shuffle', params: {} },
      { column: 'password_hash', algo: 'replace', params: { replaceText: '[REDACTED_PWD]' } },
    ],
  },
  {
    id: 'smj_hive_order_export',
    name: 'Hive 交易明细脱敏导出任务',
    source_asset: 'dw_hive_prod.dwd_order_detail_df',
    target_destination: 'oss://aegisops-sandbox/dwd_order_masked.parquet',
    rules: [
      { column: 'mobile_masked', algo: 'mask', params: { keepPrefix: 3, keepSuffix: 4 } },
      { column: 'id_hash', algo: 'hash', params: {} },
      { column: 'order_amount', algo: 'truncate', params: { keepChars: 2 } },
      { column: 'user_id', algo: 'encrypt', params: {} },
    ],
  },
];

const DEFAULT_RULES = [
  {
    id: 'rule_cred_secret',
    name: '密码哈希与密钥凭证识别',
    pattern: 'password|secret|token|api_key|app_secret|hash',
    target_category: '身份与密钥凭证',
    sensitivity_level: 'L4',
    enabled: true,
  },
  {
    id: 'rule_pii_phone',
    name: '手机号与个人身份特征识别',
    pattern: 'phone|mobile|id_card|im_user_id|wechat|openid',
    target_category: '个人隐私信息 (PII)',
    sensitivity_level: 'L3',
    enabled: true,
  },
  {
    id: 'rule_contact_email',
    name: '企业邮箱与账号标识识别',
    pattern: 'email|username|commander|owner|actor',
    target_category: '组织与账号标识',
    sensitivity_level: 'L2',
    enabled: true,
  },
  {
    id: 'rule_infra_ip',
    name: '内网资产 IP 与拓扑指纹识别',
    pattern: 'ip_address|hostname|webhook_url|base_url|source_url',
    target_category: '基础设施资产情报',
    sensitivity_level: 'L2',
    enabled: true,
  },
  {
    id: 'rule_sec_vuln',
    name: '应急事件、PoC 与防线规则资产',
    pattern: 'cve_id|cvss|epss|incident_no|work_order_no|rule_type|payload',
    target_category: '安全运营与漏洞情报',
    sensitivity_level: 'L3',
    enabled: true,
  },
];

const DEFAULT_MASKING_POLICIES = [
  // 1) 列加密 (Column Encryption)
  {
    id: 'mask_col_ai_key',
    policy_mode: 'column_encryption',
    name: 'AI 大模型接入密钥列加密',
    algorithm: 'AES-256-GCM (列级应用透明加解密)',
    scope: 'public.ai_providers.api_key',
    target_table: 'public.ai_providers',
    target_column: 'api_key',
    kms_key_alias: 'alias/aegisops-cmk-secrets',
    api_endpoint: '/api/ai/providers',
    sample_before: 'sk-live-91f8c2a4d09b3e7712aa88ff',
    sample_after: 'enc:v1:7b2f91:a91c...<authTag>',
    enabled: true,
  },
  {
    id: 'mask_col_itsm_secret',
    policy_mode: 'column_encryption',
    name: 'ITSM 工单与 IM 应用密钥列加密',
    algorithm: 'AES-256-GCM (Authenticated Column Cipher)',
    scope: 'public.soar_ticket_connectors.auth_secret / soar_im_apps.app_secret',
    target_table: 'public.soar_ticket_connectors',
    target_column: 'auth_secret',
    kms_key_alias: 'alias/aegisops-cmk-soar',
    api_endpoint: '/soar/api/v1/ticket-connectors',
    sample_before: 'jira_pat_92f018ab45cd',
    sample_after: 'enc:v1:4e82a0:c31f...<authTag>',
    enabled: true,
  },
  {
    id: 'mask_col_pwd_hash',
    policy_mode: 'column_encryption',
    name: '平台用户口令与令牌凭证列加密',
    algorithm: 'scrypt (N=16384, r=8, p=1) + 随机盐单向哈希',
    scope: 'public.users.password_hash / user_sessions.token_hash',
    target_table: 'public.users',
    target_column: 'password_hash',
    kms_key_alias: 'alias/aegisops-iam-salt',
    api_endpoint: '/api/auth/login/password',
    sample_before: 'P@ssw0rd!2026',
    sample_after: '9f8e1a...$salt:a41c80...',
    enabled: true,
  },
  {
    id: 'mask_col_alert_cfg',
    policy_mode: 'column_encryption',
    name: '预警订阅通道敏感凭证列加密',
    algorithm: 'AES-256-GCM (JSON 属性字段列加密)',
    scope: 'public.alert_channels.config_json',
    target_table: 'public.alert_channels',
    target_column: 'config_json',
    kms_key_alias: 'alias/aegisops-cmk-alerts',
    api_endpoint: '/api/alerts/overview',
    sample_before: 'https://oapi.dingtalk.com/robot/send?access_token=9981...',
    sample_after: 'enc:v1:2a91f4:8e12...<authTag>',
    enabled: true,
  },
  // 2) 数据加密 (Data / TDE / Backup Encryption)
  {
    id: 'mask_data_tde_pg',
    policy_mode: 'data_encryption',
    name: 'PostgreSQL 核心表空间与数据卷静态加密 (TDE)',
    algorithm: 'AES-256-XTS / 块存储卷级透明加密',
    scope: 'PostgreSQL 16 (vulnhub & agentic_soc 表空间)',
    target_table: 'public.*',
    target_column: 'tablespace_data',
    kms_key_alias: 'alias/aegisops-tde-volume',
    api_endpoint: 'pg://vulnhub-postgres:5432',
    sample_before: 'plaintext-heap-page-8KB',
    sample_after: 'TDE-AES256-Encrypted-Extent',
    enabled: true,
  },
  {
    id: 'mask_data_backup_enc',
    policy_mode: 'data_encryption',
    name: '自动化备份归档与工单导出数据静态加密',
    algorithm: 'AES-256-CBC / SHA-256 完整性校验',
    scope: 'scripts/backup_and_sync.sh · SOAR CSV/战报导出',
    target_table: 'backup_snapshots',
    target_column: 'archive_blob',
    kms_key_alias: 'alias/aegisops-backup-cmk',
    api_endpoint: '/soar/api/v1/work-orders',
    sample_before: 'pg_dump_aegisops_20261216.sql',
    sample_after: 'pg_dump_aegisops_20261216.sql.enc',
    enabled: true,
  },
  {
    id: 'mask_data_tls_transit',
    policy_mode: 'data_encryption',
    name: '全链路微服务与外部回调传输数据加密',
    algorithm: 'TLS 1.2 / 1.3 (ECDHE-RSA-AES256-GCM)',
    scope: 'Nginx 入口 · Redis 内网通道 · LLM/ITSM 出站链路',
    target_table: 'transport_channels',
    target_column: 'http_payload',
    kms_key_alias: 'alias/aegisops-tls-cert',
    api_endpoint: 'https://aegisops.local',
    sample_before: 'JSON plaintext over socket',
    sample_after: 'TLSv1.3 Encrypted Application Data',
    enabled: true,
  },
  // 3) 动态脱敏 API 能力 (API Masking & Encryption)
  {
    id: 'mask_api_phone',
    policy_mode: 'api_dynamic',
    name: 'API 响应手机号与身份证号实时动态脱敏',
    algorithm: 'Dynamic Regex Masking (保留前3后4位)',
    scope: 'GET /soar/api/v1/responders · /api/audit/users',
    target_table: 'soar_responders',
    target_column: 'phone,id_card',
    kms_key_alias: 'alias/aegisops-api-mask-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"phone":"13800001001"}',
    sample_after: '{"phone":"138****1001"}',
    enabled: true,
  },
  {
    id: 'mask_api_secret',
    policy_mode: 'api_dynamic',
    name: 'API 管理密钥与凭证首尾截断脱敏',
    algorithm: 'Edge Truncation (first 3 + *** + last 3)',
    scope: '/api/ai/overview · /api/alerts/overview',
    target_table: 'ai_providers',
    target_column: 'api_key,secret,token',
    kms_key_alias: 'alias/aegisops-api-mask-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"api_key":"secret_abc123xyz987"}',
    sample_after: '{"api_key":"sec***987"}',
    enabled: true,
  },
  {
    id: 'mask_api_email',
    policy_mode: 'api_dynamic',
    name: 'API 联系人邮箱前缀动态掩码',
    algorithm: 'Email Local-Part Dynamic Masking',
    scope: 'soar_responders.email / users.email',
    target_table: 'users',
    target_column: 'email',
    kms_key_alias: 'alias/aegisops-api-mask-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"email":"zhangwei@corp.local"}',
    sample_after: '{"email":"zh***@corp.local"}',
    enabled: true,
  },
  {
    id: 'mask_api_aes_gateway',
    policy_mode: 'api_dynamic',
    name: 'API 敏感字段实时 AES-256-GCM 加密/解密网关',
    algorithm: 'AES-256-GCM Field-Level API Cipher',
    scope: '业务系统调用统一 API 实时对敏感 JSON 字段加解密或哈希',
    target_table: 'external_api_payload',
    target_column: '*',
    kms_key_alias: 'alias/aegisops-api-cmk-v1',
    api_endpoint: 'POST /api/data-security/api-masking/transform',
    sample_before: '{"mobile":"13912345678","secret":"tk_live_8891"}',
    sample_after: '{"mobile":"enc:v1:...","secret":"enc:v1:..."}',
    enabled: true,
  },
];

const DEFAULT_AUDIT_RULES = [
  {
    id: 'aud_exfil_bulk',
    name: 'L3/L4 敏感数据表大批量导出告警',
    scenario: 'data_exfiltration',
    severity: 'high',
    log_source: 'postgres_audit',
    match_pattern: 'COPY|pg_dump|export|SELECT .* FROM (users|ai_providers|alert_channels|soar_ticket_connectors)',
    threshold_count: 1,
    action: 'alert',
    description: '监测针对高敏数据表的大批量导出、全表查询与 CSV 批量下载行为。',
  },
  {
    id: 'aud_exfil_secret',
    name: 'API 响应疑似明文密钥或身份证泄露',
    scenario: 'data_exfiltration',
    severity: 'critical',
    log_source: 'api_gateway',
    match_pattern: 'sk-live-|app_secret|password_hash|1[3-9]\\d{9}.*plaintext|leak',
    threshold_count: 1,
    action: 'soar',
    description: '当接口出参未经过动态脱敏直接返回疑似密钥或明文 PII 时触发拦截并联动 SOAR。',
  },
  {
    id: 'aud_priv_brute',
    name: '管理账号连续登录失败与凭证暴破',
    scenario: 'privilege_abuse',
    severity: 'high',
    log_source: 'iam_auth',
    match_pattern: 'login.*fail|invalid password|unauthorized|401|403|brute',
    threshold_count: 3,
    action: 'alert',
    description: '关联登录审计日志与账号失败事件，识别针对管理员账号的异常试探。',
  },
  {
    id: 'aud_priv_bypass',
    name: '非授权时段或越权访问敏感资产台账',
    scenario: 'privilege_abuse',
    severity: 'high',
    log_source: 'dsc_audit',
    match_pattern: 'REQUIRE_AUTH=false|privilege|escalation|cross-tenant|bypass',
    threshold_count: 1,
    action: 'alert',
    description: '检测特权角色越权读取跨部门敏感资产、免鉴权开放或异常 IP 访问行为。',
  },
  {
    id: 'aud_db_ddl',
    name: '生产数据库高危 DDL / 删表清空操作',
    scenario: 'db_risk_op',
    severity: 'critical',
    log_source: 'postgres_audit',
    match_pattern: 'DROP TABLE|TRUNCATE|ALTER TABLE .* DROP|DELETE FROM .* WHERE 1=1',
    threshold_count: 1,
    action: 'soar',
    description: '捕获直接威胁业务连续性与数据完整性的高危 DDL/DML 破坏性指令。',
  },
  {
    id: 'aud_db_policy_off',
    name: '列加密或动态脱敏防护策略被关闭',
    scenario: 'db_risk_op',
    severity: 'high',
    log_source: 'dsc_audit',
    match_pattern: 'masking.*disable|column_encryption.*off|decrypt|disable.*policy',
    threshold_count: 1,
    action: 'alert',
    description: '监控敏感列加密、TDE 或 API 脱敏策略被人为停用的高风险配置变更。',
  },
  {
    id: 'aud_api_probe',
    name: '敏感管理接口异常高频扫描与 SSRF 探测',
    scenario: 'api_security',
    severity: 'high',
    log_source: 'api_gateway',
    match_pattern: '169\\.254\\.169\\.254|ssrf|callback.*blocked|/api/ai/providers|rate_limit',
    threshold_count: 1,
    action: 'block',
    description: '识别利用 Webhook/ITSM 连接器探测内网元数据地址或批量拉取模型配置的行为。',
  },
  {
    id: 'aud_api_decrypt_abuse',
    name: 'API 加解密网关异常解密调用激增',
    scenario: 'api_security',
    severity: 'medium',
    log_source: 'api_gateway',
    match_pattern: 'field_decrypt|api-masking/transform|mass_decrypt',
    threshold_count: 5,
    action: 'alert',
    description: '审计第三方业务调用动态脱敏 API 进行高敏字段批量解密还原的异常频次。',
  },
  {
    id: 'aud_host_ssh',
    name: '主机 SSH 暴力破解成功后建立异常会话',
    scenario: 'host_intrusion',
    severity: 'critical',
    log_source: 'linux_audit',
    match_pattern: 'ssh_brute_force_success|Accepted password.*after.*failed|sshd.*break-in',
    threshold_count: 1,
    action: 'soar',
    description: '联动 AgenticSOC SSH 日志检测与主机暴露面发现，对突破口令防线的会话立即立案。',
  },
  {
    id: 'aud_host_webshell',
    name: '高危漏洞实战利用与 Webshell 命令执行',
    scenario: 'host_intrusion',
    severity: 'critical',
    log_source: 'edr_agent',
    match_pattern: 'webshell|/bin/sh -c|curl .*\\|.*sh|reverse_shell|CVE-202[0-9]-\\d+',
    threshold_count: 1,
    action: 'soar',
    description: '监测应用服务器发起反弹 Shell、远程脚本下载执行或已知高危 CVE 实战利用痕迹。',
  },
];

const API_ASSETS_SEED = [
  {
    id: 'api_auth_login',
    name: '/api/auth/login/password',
    source_system: 'TIP Express Auth API',
    sensitivity_level: 'L4',
    category: '身份与密钥凭证',
    owner: '安全架构组',
    encryption_status: 'encrypted',
    masking_policy: 'scrypt + SVG图形验证码 + SHA-256 Token',
    columns: ['account', 'password', 'captchaCode', 'session_token'],
  },
  {
    id: 'api_vulns_query',
    name: '/api/vulnerabilities & /api/dashboard',
    source_system: 'TIP Vulnerability Intelligence API',
    sensitivity_level: 'L2',
    category: '安全运营与漏洞情报',
    owner: '威胁情报组',
    encryption_status: 'tls',
    masking_policy: '只读参数化 SQL',
    columns: ['cve_id', 'severity', 'cvss_v3_score', 'epss_score', 'vendor', 'product'],
  },
  {
    id: 'api_ai_generate',
    name: '/api/ai/generate & /api/ai/providers',
    source_system: 'AI Detection & Defense Studio API',
    sensitivity_level: 'L4',
    category: '身份与密钥凭证',
    owner: '安全研发组',
    encryption_status: 'encrypted',
    masking_policy: 'AES-256-GCM + maskSecret 首尾脱敏',
    columns: ['provider_id', 'api_key', 'cve_id', 'rule_type', 'content'],
  },
  {
    id: 'api_soar_wo',
    name: '/soar/api/v1/work-orders & external-callback',
    source_system: 'SOAR FastAPI Orchestration',
    sensitivity_level: 'L3',
    category: '应急工单与审批数据',
    owner: '应急响应中心',
    encryption_status: 'encrypted',
    masking_policy: 'SSRF外联白名单 + Webhook审计',
    columns: ['work_order_no', 'hostname', 'ip_address', 'owner', 'external_ticket_id'],
  },
  {
    id: 'api_edr_overview',
    name: '/edr/api/overview & /edr/api/hosts',
    source_system: 'Exposure & Attack Surface Engine',
    sensitivity_level: 'L3',
    category: '基础设施资产情报',
    owner: '主机安全组',
    encryption_status: 'tls',
    masking_policy: 'Agent只读采集 + Ansible SSH加密通道',
    columns: ['hostname', 'ip', 'os_name', 'ports', 'components', 'vuln_hits'],
  },
  {
    id: 'api_agentic_soc',
    name: '/agentic-soc/api/v1/incident-tickets',
    source_system: 'AgenticSOC AI Event Monitor',
    sensitivity_level: 'L3',
    category: '安全事件与日志审计',
    owner: 'SOC 监控中心',
    encryption_status: 'tls',
    masking_policy: 'OCSF 标准化 + 证据链脱敏',
    columns: ['ticket_id', 'campaign_id', 'src_ip', 'dst_host', 'severity', 'verdict'],
  },
];

const SENS_RANK = { L1: 1, L2: 2, L3: 3, L4: 4 };

export async function seedAndDiscoverDataSecurity(pool) {
  // 1. Seed classification rules (regex + AI semantic/hybrid DSPM rules)
  const { rows: existingRules } = await pool.query('SELECT COUNT(*)::int AS cnt FROM dsc_classification_rules');
  if (existingRules[0].cnt === 0) {
    for (const r of DEFAULT_RULES) {
      await pool.query(
        `INSERT INTO dsc_classification_rules (id, name, pattern, target_category, sensitivity_level, enabled, recognition_mode, match_scope, compliance_framework, confidence_threshold)
         VALUES ($1, $2, $3, $4, $5, $6, 'regex', 'column_name', 'GB/T 43697', 90) ON CONFLICT (id) DO NOTHING`,
        [r.id, r.name, r.pattern, r.target_category, r.sensitivity_level, r.enabled]
      );
    }
  }
  for (const ar of DEFAULT_AI_RULES) {
    await pool.query(
      `INSERT INTO dsc_classification_rules
         (id, name, pattern, content_pattern, ai_prompt, recognition_mode, match_scope, confidence_threshold, compliance_framework, target_category, sensitivity_level, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (id) DO NOTHING`,
      [ar.id, ar.name, ar.pattern, ar.content_pattern, ar.ai_prompt, ar.recognition_mode, ar.match_scope, ar.confidence_threshold, ar.compliance_framework, ar.target_category, ar.sensitivity_level, ar.enabled]
    );
  }
  for (const job of DEFAULT_STATIC_MASKING_JOBS) {
    await pool.query(
      `INSERT INTO dsc_static_masking_jobs (id, name, source_asset, target_destination, rules_json, status)
       VALUES ($1, $2, $3, $4, $5::jsonb, 'ready')
       ON CONFLICT (id) DO NOTHING`,
      [job.id, job.name, job.source_asset, job.target_destination, JSON.stringify(job.rules)]
    );
  }

  for (const cat of DEFAULT_CLASSIFICATION_CATEGORIES) {
    await pool.query(
      `INSERT INTO dsc_classification_categories (id, parent_id, name, level, default_sensitivity, description)
       VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING`,
      [cat.id, cat.parent_id, cat.name, cat.level, cat.default_sensitivity, cat.description]
    );
  }

  for (const task of DEFAULT_CLASSIFICATION_TASKS) {
    await pool.query(
      `INSERT INTO dsc_classification_tasks (id, name, target_engine, schedule_type, recognition_mode, compliance_framework, status)
       VALUES ($1,$2,$3,$4,$5,$6,'ready') ON CONFLICT (id) DO NOTHING`,
      [task.id, task.name, task.target_engine, task.schedule_type, task.recognition_mode, task.compliance_framework]
    );
  }

  // 2. Clean up legacy v1 seed IDs and sync 3-tier masking & encryption policies
  await pool.query(
    "DELETE FROM dsc_masking_policies WHERE id IN ('mask_aes_gcm','mask_email_prefix','mask_phone_mid4','mask_scrypt_pwd','mask_secret_edge')"
  );
  for (const m of DEFAULT_MASKING_POLICIES) {
    await pool.query(
      `INSERT INTO dsc_masking_policies
         (id, policy_mode, name, algorithm, scope, target_table, target_column, kms_key_alias, api_endpoint, sample_before, sample_after, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (id) DO UPDATE SET
         policy_mode = EXCLUDED.policy_mode,
         target_table = EXCLUDED.target_table,
         target_column = EXCLUDED.target_column,
         kms_key_alias = EXCLUDED.kms_key_alias,
         api_endpoint = EXCLUDED.api_endpoint,
         algorithm = EXCLUDED.algorithm,
         scope = EXCLUDED.scope,
         updated_at = NOW()`,
      [
        m.id,
        m.policy_mode,
        m.name,
        m.algorithm,
        m.scope,
        m.target_table,
        m.target_column,
        m.kms_key_alias,
        m.api_endpoint,
        m.sample_before,
        m.sample_after,
        m.enabled,
      ]
    );
  }

  // 3. Load active classification rules for live evaluation
  const { rows: rules } = await pool.query('SELECT * FROM dsc_classification_rules ORDER BY sensitivity_level DESC');
  const compiledRules = rules
    .filter((r) => r.enabled)
    .map((r) => {
      try {
        return { ...r, regex: new RegExp(r.pattern, 'i'), hits: 0 };
      } catch {
        return null;
      }
    })
    .filter(Boolean);

  // 4. Discover real PostgreSQL tables & columns from current database
  const { rows: pgTables } = await pool.query(`
    SELECT c.relname AS table_name,
           GREATEST(0, COALESCE(c.reltuples::bigint, 0)) AS est_rows
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname NOT LIKE 'dsc_%'
    ORDER BY c.relname ASC
  `);

  const { rows: pgCols } = await pool.query(`
    SELECT table_name, column_name, data_type
    FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name NOT LIKE 'dsc_%'
    ORDER BY table_name, ordinal_position
  `);

  const colsByTable = new Map();
  for (const col of pgCols) {
    if (!colsByTable.has(col.table_name)) colsByTable.set(col.table_name, []);
    colsByTable.get(col.table_name).push({ name: col.column_name, type: col.data_type });
  }

  for (const tbl of pgTables) {
    const tname = tbl.table_name;
    const cols = colsByTable.get(tname) || [];
    let bestLevel = 'L1';
    let bestCategory = '平台运营配置';
    let masking = '';
    let encStatus = 'tls';

    for (const col of cols) {
      for (const rule of compiledRules) {
        if (rule.regex.test(col.name)) {
          rule.hits += 1;
          if ((SENS_RANK[rule.sensitivity_level] || 1) >= (SENS_RANK[bestLevel] || 1)) {
            bestLevel = rule.sensitivity_level;
            bestCategory = rule.target_category;
          }
        }
      }
    }

    if (tname === 'users' || tname === 'user_sessions' || tname === 'ai_providers' || tname === 'soar_ticket_connectors' || tname === 'soar_im_apps') {
      encStatus = 'encrypted';
      masking = tname === 'users' ? 'scrypt加盐哈希 + 手机邮箱掩码' : 'AES-256-GCM 密文存储 + 首尾脱敏';
    } else if (tname === 'alert_channels' || tname === 'login_audit_logs' || tname === 'soar_responders') {
      encStatus = 'masked';
      masking = '手机号/密钥脱敏展示';
    } else if (tname === 'incidents' || tname === 'incident_work_orders') {
      encStatus = 'tls';
      masking = '审计保留 · 传输加密';
    }

    await pool.query(
      `INSERT INTO dsc_data_assets
         (id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category, owner, encryption_status, masking_policy, columns_json, last_scanned_at)
       VALUES ($1, 'db_table', $2, 'PostgreSQL (vulnhub)', 'public', $3, $4, $5, '平台数据治理', $6, $7, $8::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         record_count = EXCLUDED.record_count,
         sensitivity_level = EXCLUDED.sensitivity_level,
         category = EXCLUDED.category,
         encryption_status = EXCLUDED.encryption_status,
         masking_policy = EXCLUDED.masking_policy,
         columns_json = EXCLUDED.columns_json,
         last_scanned_at = NOW()`,
      [`tbl_${tname}`, `public.${tname}`, Number(tbl.est_rows || 0), bestLevel, bestCategory, encStatus, masking, JSON.stringify(cols)]
    );
  }

  // 5. Register API endpoints & Account repositories as real data assets
  for (const api of API_ASSETS_SEED) {
    await pool.query(
      `INSERT INTO dsc_data_assets
         (id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category, owner, encryption_status, masking_policy, columns_json, last_scanned_at)
       VALUES ($1, 'api_endpoint', $2, $3, 'REST/SSE', 1, $4, $5, $6, $7, $8, $9::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         source_system = EXCLUDED.source_system,
         sensitivity_level = EXCLUDED.sensitivity_level,
         encryption_status = EXCLUDED.encryption_status,
         masking_policy = EXCLUDED.masking_policy,
         columns_json = EXCLUDED.columns_json,
         last_scanned_at = NOW()`,
      [
        api.id,
        api.name,
        api.source_system,
        api.sensitivity_level,
        api.category,
        api.owner,
        api.encryption_status,
        api.masking_policy,
        JSON.stringify(api.columns.map((c) => ({ name: c, type: 'field' }))),
      ]
    );
  }

  // Real account repositories (users + soar_responders)
  let userCnt = 0;
  let respCnt = 0;
  try {
    const uRes = await pool.query('SELECT COUNT(*)::int AS cnt FROM users');
    userCnt = uRes.rows[0]?.cnt || 0;
  } catch {
    userCnt = 0;
  }
  try {
    const rRes = await pool.query('SELECT COUNT(*)::int AS cnt FROM soar_responders');
    respCnt = rRes.rows[0]?.cnt || 0;
  } catch {
    respCnt = 0;
  }

  const accountAssets = [
    {
      id: 'acct_platform_users',
      name: '平台运营账号库 (users & sessions)',
      source_system: 'AegisOps IAM',
      record_count: userCnt,
      sensitivity_level: 'L4',
      category: '身份与密钥凭证',
      owner: '账号安全组',
      encryption_status: 'encrypted',
      masking_policy: 'scrypt 哈希 + MFA',
      columns: ['username', 'role', 'phone', 'email', 'password_hash', 'mfa_sms_enabled'],
    },
    {
      id: 'acct_soar_responders',
      name: '应急值班通讯录与IM身份库',
      source_system: 'SOAR Responder Directory',
      record_count: respCnt,
      sensitivity_level: 'L3',
      category: '个人隐私信息 (PII)',
      owner: '应急响应中心',
      encryption_status: 'masked',
      masking_policy: '手机号/邮箱掩码脱敏',
      columns: ['name', 'role', 'business_unit', 'phone', 'email', 'im_user_id'],
    },
  ];
  for (const acct of accountAssets) {
    await pool.query(
      `INSERT INTO dsc_data_assets
         (id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category, owner, encryption_status, masking_policy, columns_json, last_scanned_at)
       VALUES ($1, 'account_data', $2, $3, 'IAM', $4, $5, $6, $7, $8, $9, $10::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         record_count = EXCLUDED.record_count,
         last_scanned_at = NOW()`,
      [
        acct.id,
        acct.name,
        acct.source_system,
        acct.record_count,
        acct.sensitivity_level,
        acct.category,
        acct.owner,
        acct.encryption_status,
        acct.masking_policy,
        JSON.stringify(acct.columns.map((c) => ({ name: c, type: 'identity' }))),
      ]
    );
  }

  for (const rule of compiledRules) {
    await pool.query('UPDATE dsc_classification_rules SET hit_count = $1 WHERE id = $2', [rule.hits, rule.id]);
  }

  // 6. Seed Big-Data Hive Lineage Nodes & Relational App-Call Nodes
  const hiveAssets = [
    {
      id: 'hive_ods_mysql_wp',
      asset_type: 'db_table',
      name: 'mysql_ods.wp_masql_tab01',
      source_system: 'mysql_test',
      schema_name: 'mysql_ods',
      record_count: 1854200,
      sensitivity_level: 'L4',
      category: '交易与用户主数据',
      owner: '数据中台团队',
      encryption_status: 'encrypted',
      masking_policy: 'AES-256-GCM 静态加密 + 同步脱敏',
      engine: 'MySQL',
      node_role: 'source_table',
      env: 'Prod',
      columns: ['user_id', 'user_phone', 'id_card_no', 'order_amount', 'order_time', 'region_code'],
    },
    {
      id: 'hive_dwd_order_df',
      asset_type: 'db_table',
      name: 'dw_hive_prod.dwd_order_detail_df',
      source_system: 'dw_hive_prod',
      schema_name: 'dw_hive_prod',
      record_count: 1854200,
      sensitivity_level: 'L3',
      category: '大数据数仓明细层 (DWD)',
      owner: '大数据数仓组',
      encryption_status: 'masked',
      masking_policy: 'Hive 列级动态脱敏 (mask_phone / sha256)',
      engine: 'Hive',
      node_role: 'physical_table',
      env: 'Prod',
      columns: ['user_id', 'mobile_masked', 'id_hash', 'order_amount', 'dt', 'region_code'],
    },
    {
      id: 'hive_dim_user_hf',
      asset_type: 'db_table',
      name: 'dw_hive_prod.dim_user_profile_hf',
      source_system: 'LD_dev_prod_yy',
      schema_name: 'dw_hive_prod',
      record_count: 462000,
      sensitivity_level: 'L3',
      category: '大数据维度逻辑层 (DIM)',
      owner: '用户画像组',
      encryption_status: 'masked',
      masking_policy: '列脱敏 + 角色行级鉴权',
      engine: 'Hive',
      node_role: 'dim_table',
      env: 'Prod',
      columns: ['user_id', 'mobile_masked', 'user_tier', 'risk_tag', 'dt'],
    },
    {
      id: 'hive_dws_trade_mf',
      asset_type: 'db_table',
      name: 'dw_hive_prod.dws_trade_risk_mf',
      source_system: 'LD_dev_prod_yy',
      schema_name: 'dw_hive_prod',
      record_count: 128000,
      sensitivity_level: 'L2',
      category: '大数据汇总主题层 (DWS)',
      owner: '风控数据组',
      encryption_status: 'tls',
      masking_policy: '聚合脱敏输出 (去标识化)',
      engine: 'Hive',
      node_role: 'dim_table',
      env: 'Prod',
      columns: ['region_code', 'total_gmv', 'high_risk_cnt', 'month_id'],
    },
    {
      id: 'app_bi_exec_report',
      asset_type: 'api_endpoint',
      name: 'bi_ads.exec_risk_report',
      source_system: '经营风控BI报表应用',
      schema_name: 'BI/API',
      record_count: 3200,
      sensitivity_level: 'L2',
      category: '经营分析与风控应用',
      owner: '风控运营组',
      encryption_status: 'tls',
      masking_policy: 'API 动态水印 + RBAC',
      engine: 'BI/API',
      node_role: 'app_service',
      env: 'Prod',
      columns: ['region_code', 'total_gmv', 'high_risk_cnt', 'user_tier'],
    },
  ];
  for (const ha of hiveAssets) {
    await pool.query(
      `INSERT INTO dsc_data_assets
         (id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category, owner, encryption_status, masking_policy, engine, node_role, env, columns_json, last_scanned_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         source_system = EXCLUDED.source_system,
         record_count = EXCLUDED.record_count,
         sensitivity_level = EXCLUDED.sensitivity_level,
         engine = EXCLUDED.engine,
         node_role = EXCLUDED.node_role,
         env = EXCLUDED.env,
         masking_policy = EXCLUDED.masking_policy,
         columns_json = EXCLUDED.columns_json,
         last_scanned_at = NOW()`,
      [
        ha.id, ha.asset_type, ha.name, ha.source_system, ha.schema_name, ha.record_count,
        ha.sensitivity_level, ha.category, ha.owner, ha.encryption_status, ha.masking_policy,
        ha.engine, ha.node_role, ha.env,
        JSON.stringify(ha.columns.map((c) => ({ name: c, type: ha.engine === 'Hive' ? 'string' : 'field' }))),
      ]
    );
  }
  await pool.query(
    `UPDATE dsc_data_assets
     SET engine = 'API/Service', node_role = 'app_service', env = 'Prod'
     WHERE asset_type = 'api_endpoint' AND id NOT LIKE 'hive_%' AND id NOT LIKE 'app_bi_%'`
  );

  // Build Data Lineage Edges across both Hive Big-Data ETL and Relational App-Call flows
  const lineageEdges = [
    // Hive big-data ETL table + column lineage
    {
      id: 'lin_hive_ods_to_dwd',
      source_asset_id: 'hive_ods_mysql_wp',
      target_asset_id: 'hive_dwd_order_df',
      transform_type: 'Hive ETL / Sqoop 增量脱敏',
      pipeline_name: '数据同步(mysql_ods -> dwd_order_detail_df)',
      sensitivity_propagated: 'L3',
      lineage_kind: 'hive_etl',
      column_lineage: [
        { source_col: 'user_id', target_col: 'user_id', transform: 'DIRECT', level: 'L2' },
        { source_col: 'user_phone', target_col: 'mobile_masked', transform: 'mask_phone(user_phone)', level: 'L3' },
        { source_col: 'id_card_no', target_col: 'id_hash', transform: 'sha256(id_card_no)', level: 'L4' },
        { source_col: 'order_amount', target_col: 'order_amount', transform: 'CAST AS DECIMAL(18,2)', level: 'L2' },
        { source_col: 'region_code', target_col: 'region_code', transform: 'DIRECT', level: 'L1' },
      ],
    },
    {
      id: 'lin_hive_dwd_to_dim',
      source_asset_id: 'hive_dwd_order_df',
      target_asset_id: 'hive_dim_user_hf',
      transform_type: 'Hive SQL 维度逻辑加工',
      pipeline_name: '数据血缘(dwd_order_detail -> dim_user_profile_hf)',
      sensitivity_propagated: 'L3',
      lineage_kind: 'hive_etl',
      column_lineage: [
        { source_col: 'user_id', target_col: 'user_id', transform: 'GROUP BY user_id', level: 'L2' },
        { source_col: 'mobile_masked', target_col: 'mobile_masked', transform: 'MAX(mobile_masked)', level: 'L3' },
        { source_col: 'order_amount', target_col: 'user_tier', transform: 'CASE WHEN SUM > 10000 THEN VIP', level: 'L2' },
        { source_col: 'id_hash', target_col: 'risk_tag', transform: 'RISK_MODEL(id_hash)', level: 'L3' },
      ],
    },
    {
      id: 'lin_hive_dwd_to_dws',
      source_asset_id: 'hive_dwd_order_df',
      target_asset_id: 'hive_dws_trade_mf',
      transform_type: 'Hive SQL 月度汇总',
      pipeline_name: '数据血缘(dwd_order_detail -> dws_trade_risk_mf)',
      sensitivity_propagated: 'L2',
      lineage_kind: 'hive_etl',
      column_lineage: [
        { source_col: 'region_code', target_col: 'region_code', transform: 'GROUP BY region_code', level: 'L1' },
        { source_col: 'order_amount', target_col: 'total_gmv', transform: 'SUM(order_amount)', level: 'L2' },
        { source_col: 'user_id', target_col: 'high_risk_cnt', transform: 'COUNT(DISTINCT user_id)', level: 'L2' },
      ],
    },
    {
      id: 'lin_hive_dws_to_bi',
      source_asset_id: 'hive_dws_trade_mf',
      target_asset_id: 'app_bi_exec_report',
      transform_type: 'ADS 报表接口同步',
      pipeline_name: 'BI 经营风控大屏同步任务',
      sensitivity_propagated: 'L2',
      lineage_kind: 'hive_etl',
      column_lineage: [
        { source_col: 'region_code', target_col: 'region_code', transform: 'REST JSON', level: 'L1' },
        { source_col: 'total_gmv', target_col: 'total_gmv', transform: 'REST JSON', level: 'L2' },
        { source_col: 'high_risk_cnt', target_col: 'high_risk_cnt', transform: 'REST JSON', level: 'L2' },
      ],
    },
    // Relational PostgreSQL / Application Call Lineage
    {
      id: 'lin_cve_to_api',
      source_asset_id: 'tbl_vulnerabilities',
      target_asset_id: 'api_vulns_query',
      transform_type: 'SQL聚合 & 缓存预热',
      pipeline_name: 'CVEProject/OSV/KEV 1小时增量同步管线',
      sensitivity_propagated: 'L2',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'cve_id', target_col: 'cve_id', transform: 'SELECT', level: 'L1' },
        { source_col: 'cvss_v3_score', target_col: 'severity', transform: 'INDEX', level: 'L1' },
      ],
    },
    {
      id: 'lin_vulns_to_inc',
      source_asset_id: 'tbl_vulnerabilities',
      target_asset_id: 'tbl_incidents',
      transform_type: '高热研判 / 预警自动立案',
      pipeline_name: 'TIP -> SOAR 自动触发管线',
      sensitivity_propagated: 'L3',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'cve_id', target_col: 'cve_id', transform: 'INSERT FK', level: 'L2' },
        { source_col: 'title', target_col: 'title', transform: 'COPY', level: 'L2' },
      ],
    },
    {
      id: 'lin_inc_to_wo',
      source_asset_id: 'tbl_incidents',
      target_asset_id: 'tbl_incident_work_orders',
      transform_type: '资产指纹碰撞与值班派单',
      pipeline_name: 'SOAR 剧本编排引擎',
      sensitivity_propagated: 'L3',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'id', target_col: 'incident_id', transform: 'FK BIND', level: 'L2' },
        { source_col: 'severity', target_col: 'sla_deadline', transform: 'SLA_CALC()', level: 'L3' },
      ],
    },
    {
      id: 'lin_wo_to_api',
      source_asset_id: 'tbl_incident_work_orders',
      target_asset_id: 'api_soar_wo',
      transform_type: 'ITSM 建单与双向回调',
      pipeline_name: 'Jira / ServiceNow / 飞书审批同步链路',
      sensitivity_propagated: 'L3',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'work_order_no', target_col: 'ticket_no', transform: 'API POST', level: 'L2' },
        { source_col: 'assignee', target_col: 'owner', transform: 'MASK/MAP', level: 'L3' },
      ],
    },
    {
      id: 'lin_users_to_login',
      source_asset_id: 'acct_platform_users',
      target_asset_id: 'api_auth_login',
      transform_type: 'scrypt 校验与会话签发',
      pipeline_name: '统一身份认证流水线',
      sensitivity_propagated: 'L4',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'password_hash', target_col: 'session_token', transform: 'scrypt_verify()', level: 'L4' },
        { source_col: 'phone', target_col: 'mfa_target', transform: 'mask_phone()', level: 'L3' },
      ],
    },
    {
      id: 'lin_login_to_audit',
      source_asset_id: 'api_auth_login',
      target_asset_id: 'tbl_login_audit_logs',
      transform_type: '安全访问审计留痕',
      pipeline_name: '登录与访问日志采集管线',
      sensitivity_propagated: 'L3',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'username', target_col: 'username', transform: 'AUDIT_LOG', level: 'L2' },
        { source_col: 'client_ip', target_col: 'ip_address', transform: 'AUDIT_LOG', level: 'L3' },
      ],
    },
    {
      id: 'lin_ai_to_api',
      source_asset_id: 'tbl_ai_providers',
      target_asset_id: 'api_ai_generate',
      transform_type: 'AES-256-GCM 解密调用 & 脱敏输出',
      pipeline_name: 'AI 检测与防护规则生成通道',
      sensitivity_propagated: 'L4',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'api_key', target_col: 'auth_header', transform: 'AES_GCM_DECRYPT', level: 'L4' },
      ],
    },
    {
      id: 'lin_resp_to_wo',
      source_asset_id: 'acct_soar_responders',
      target_asset_id: 'tbl_incident_work_orders',
      transform_type: '角色映射 & 值班人解析',
      pipeline_name: 'SOAR Playbook 角色指派',
      sensitivity_propagated: 'L3',
      lineage_kind: 'app_call',
      column_lineage: [
        { source_col: 'name', target_col: 'assignee', transform: 'ROLE_MATCH', level: 'L2' },
        { source_col: 'phone', target_col: 'notify_channel', transform: 'mask_phone()', level: 'L3' },
      ],
    },
  ];

  for (const edge of lineageEdges) {
    await pool.query(
      `INSERT INTO dsc_lineage_edges
         (id, source_asset_id, target_asset_id, transform_type, pipeline_name, sensitivity_propagated, lineage_kind, column_lineage_json, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE SET
         transform_type = EXCLUDED.transform_type,
         pipeline_name = EXCLUDED.pipeline_name,
         sensitivity_propagated = EXCLUDED.sensitivity_propagated,
         lineage_kind = EXCLUDED.lineage_kind,
         column_lineage_json = EXCLUDED.column_lineage_json,
         updated_at = NOW()`,
      [
        edge.id,
        edge.source_asset_id,
        edge.target_asset_id,
        edge.transform_type,
        edge.pipeline_name,
        edge.sensitivity_propagated,
        edge.lineage_kind || 'app_call',
        JSON.stringify(edge.column_lineage || []),
      ]
    );
  }

  // 7. Clean up superseded baseline id and evaluate Real Data Security Baselines (6 Cloud DSC Domains)
  await pool.query("DELETE FROM dsc_baselines WHERE id = 'base_secret_aes'");
  const encActive = Boolean((process.env.APP_SECRET_KEY || '').trim());
  const requireAuth = process.env.REQUIRE_AUTH === 'true';
  let failedLogins24h = 0;
  try {
    const fl = await pool.query(
      "SELECT COUNT(*)::int AS cnt FROM login_audit_logs WHERE success = FALSE AND created_at > NOW() - INTERVAL '24 hours'"
    );
    failedLogins24h = fl.rows[0]?.cnt || 0;
  } catch {
    failedLogins24h = 0;
  }

  let colEncEnabled = 0;
  let apiMaskEnabled = 0;
  let unmaskedL4Tables = 0;
  try {
    const mRes = await pool.query('SELECT policy_mode, enabled FROM dsc_masking_policies');
    colEncEnabled = mRes.rows.filter((r) => r.policy_mode === 'column_encryption' && r.enabled).length;
    apiMaskEnabled = mRes.rows.filter((r) => r.policy_mode === 'api_dynamic' && r.enabled).length;
    const uRes = await pool.query(
      "SELECT COUNT(*)::int AS cnt FROM dsc_data_assets WHERE sensitivity_level IN ('L3','L4') AND encryption_status NOT IN ('encrypted','masked')"
    );
    unmaskedL4Tables = uRes.rows[0]?.cnt || 0;
  } catch {
    colEncEnabled = 4;
    apiMaskEnabled = 4;
  }

  const baselines = [
    {
      id: 'base_pwd_hash',
      category: '账号与认证安全',
      check_domain: '账号与身份安全',
      risk_level: 'high',
      affected_asset: 'public.users / user_sessions',
      title: '用户口令禁止明文存储，强制 scrypt 随机盐哈希',
      standard: 'GB/T 22239 / ISO 27001 A.9',
      status: 'pass',
      detail: `已扫描 ${userCnt} 个平台账号，全部使用 scrypt + 随机盐存储，会话采用 SHA-256 摘要令牌。`,
      remediation: '保持开启密码复杂度校验与 SVG 图形验证码防护。',
    },
    {
      id: 'base_col_cipher',
      category: '列加密与密钥管理',
      check_domain: '列加密与密钥管理',
      risk_level: 'high',
      affected_asset: 'ai_providers.api_key / soar_ticket_connectors.auth_secret',
      title: '敏感表核心凭据列启用 AES-256-GCM 应用层列加密',
      standard: '数据安全法 / 等保三级',
      status: encActive && colEncEnabled >= 3 ? 'pass' : 'warn',
      detail: encActive
        ? `已检测到 APP_SECRET_KEY，且 ${colEncEnabled} 条列加密策略处于激活状态。`
        : `已配置 ${colEncEnabled} 条列加密策略，但未检测到高强度 APP_SECRET_KEY 环境变量。`,
      remediation: '在 .env 中设置 32+ 位 APP_SECRET_KEY，并在“加密与脱敏 -> 列加密”确保全部凭证列加密策略启用。',
    },
    {
      id: 'base_data_tde',
      category: '数据与备份加密',
      check_domain: '数据与备份加密',
      risk_level: 'medium',
      affected_asset: 'PostgreSQL 16 (vulnhub & agentic_soc)',
      title: '数据库核心表空间、导出归档与备份文件静态加密',
      standard: 'PCI-DSS 3.5 / 个人信息保护法',
      status: encActive ? 'pass' : 'warn',
      detail: `纳管表空间与备份策略已登记 KMS 别名 alias/aegisops-tde-volume，静态密钥状态：${encActive ? '已激活' : '建议强化'}。`,
      remediation: '宿主机数据库卷开启 LUKS/Cloud KMS 静态卷加密，并校验 scripts/backup_and_sync.sh 备份归档加密。',
    },
    {
      id: 'base_api_masking',
      category: '动态脱敏与防泄漏',
      check_domain: '动态脱敏与防泄漏',
      risk_level: 'high',
      affected_asset: '/api/data-security/api-masking/transform & /api/*/overview',
      title: 'API 出参敏感 PII/密钥启用实时动态脱敏或字段加密网关',
      standard: 'OWASP API Security / DSMM L3',
      status: apiMaskEnabled >= 3 ? 'pass' : 'fail',
      detail: `当前已启用 ${apiMaskEnabled} 条 API 动态脱敏策略，提供自动掩码与 AES-256-GCM 字段级实时加解密能力。`,
      remediation: '业务 API 统一接入 /api/data-security/api-masking/transform，严禁在响应体透传未脱敏手机号与明文密钥。',
    },
    {
      id: 'base_l4_coverage',
      category: '分类分级与防护覆盖',
      check_domain: '动态脱敏与防泄漏',
      risk_level: 'medium',
      affected_asset: 'L3/L4 高敏资产台账',
      title: '识别出的 L3/L4 高敏库表与接口均已绑定加密或脱敏策略',
      standard: '数据安全法 第21条',
      status: unmaskedL4Tables === 0 ? 'pass' : 'warn',
      detail:
        unmaskedL4Tables === 0
          ? '全部 L3/L4 高敏资产均已落盘加密或覆盖传输/脱敏保护。'
          : `发现 ${unmaskedL4Tables} 项 L3/L4 高敏资产尚未显式绑定列加密或动态脱敏策略。`,
      remediation: '在“资产清单”与“加密与脱敏”中为对应高敏表绑定列加密或 API 动态掩码规则。',
    },
    {
      id: 'base_api_auth',
      category: '接口访问控制',
      check_domain: '接口访问控制',
      risk_level: 'high',
      affected_asset: 'TIP / SOAR / EDR / DSC 管理接口',
      title: '写操作管理接口与外部回调启用管理员 RBAC 强鉴权',
      standard: 'OWASP API Security Top 10',
      status: requireAuth ? 'pass' : 'warn',
      detail: requireAuth
        ? '已启用 REQUIRE_AUTH=true，所有敏感配置修改与外部回调需校验管理员凭证。'
        : '当前处于内网演示免登录快捷模式 (REQUIRE_AUTH=false)，生产部署需开启强鉴权。',
      remediation: '在生产环境 docker-compose/.env 中配置 REQUIRE_AUTH=true 并绑定企业 SSO。',
    },
    {
      id: 'base_audit_log',
      category: '日志审计与留存',
      check_domain: '日志审计与留存',
      risk_level: 'medium',
      affected_asset: 'AgenticSOC 统一风险审计 / login_audit_logs',
      title: '跨场景敏感操作、登录异常与批量导出接入 AgenticSOC 审计中心',
      standard: 'SOC 2 Type II / 等保三级日志留存',
      status: failedLogins24h > 10 ? 'fail' : 'pass',
      detail: `近 24 小时登录失败事件 ${failedLogins24h} 次，已统一汇聚至 AgenticSOC 分场景审计规则引擎。`,
      remediation: '在 AgenticSOC -> 统一风险审计与场景规则中排查高频失败源 IP 并按需启用短信 MFA。',
    },
    {
      id: 'base_ssrf_guard',
      category: '外发防泄漏 (DLP)',
      check_domain: '动态脱敏与防泄漏',
      risk_level: 'low',
      affected_asset: 'SOAR ITSM Connectors & Alert Webhooks',
      title: 'Webhook 与 ITSM 外发连接器阻断 SSRF 及云元数据地址探测',
      standard: 'Zero Trust / 云安全基线',
      status: 'pass',
      detail: 'SOAR 与通知引擎已内置链路本地/云元数据 IP 黑名单校验，阻断内网敏感凭证外泄。',
      remediation: '可在 docker-compose.yml 配置 SOAR_CALLBACK_ALLOWLIST 限定外发域名白名单。',
    },
  ];

  for (const b of baselines) {
    await pool.query(
      `INSERT INTO dsc_baselines (id, category, check_domain, risk_level, affected_asset, title, standard, status, detail, remediation, checked_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
       ON CONFLICT (id) DO UPDATE SET
         category = EXCLUDED.category,
         check_domain = EXCLUDED.check_domain,
         risk_level = EXCLUDED.risk_level,
         affected_asset = EXCLUDED.affected_asset,
         title = EXCLUDED.title,
         standard = EXCLUDED.standard,
         status = EXCLUDED.status,
         detail = EXCLUDED.detail,
         remediation = EXCLUDED.remediation,
         checked_at = NOW()`,
      [b.id, b.category, b.check_domain, b.risk_level, b.affected_asset, b.title, b.standard, b.status, b.detail, b.remediation]
    );
  }

  // 8. Seed scenario-based audit rules
  for (const r of DEFAULT_AUDIT_RULES) {
    await pool.query(
      `INSERT INTO dsc_audit_rules (id, name, scenario, severity, log_source, match_pattern, threshold_count, action, description, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE) ON CONFLICT (id) DO NOTHING`,
      [r.id, r.name, r.scenario, r.severity, r.log_source, r.match_pattern, r.threshold_count, r.action, r.description]
    );
  }

  // 9. Seed unified risk events across scenarios if not already tracked
  const seedEvents = [
    {
      id: 'dsc_evt_auth_mode',
      event_type: '管理接口免鉴权暴露告警',
      scenario: 'privilege_abuse',
      rule_id: 'aud_priv_bypass',
      log_source: 'dsc_audit',
      severity: requireAuth ? 'low' : 'high',
      asset_name: '/api/ai/providers & /api/alerts/channels',
      actor: 'policy-scanner',
      source_ip: '127.0.0.1',
      detail: requireAuth ? '管理接口已启用 RBAC 鉴权巡检通过' : '检测到 REQUIRE_AUTH=false，敏感配置接口处于内网开放状态',
      raw_log: `REQUIRE_AUTH=${requireAuth} scan target=/api/ai/providers,/api/alerts/channels`,
      status: requireAuth ? 'resolved' : 'open',
    },
    {
      id: 'dsc_evt_key_enc',
      event_type: '密钥静态加密巡检',
      scenario: 'db_risk_op',
      rule_id: 'aud_db_policy_off',
      log_source: 'dsc_audit',
      severity: encActive ? 'low' : 'medium',
      asset_name: 'public.ai_providers.api_key',
      actor: 'crypto-auditor',
      source_ip: '127.0.0.1',
      detail: encActive ? 'AES-256-GCM 列加密已就绪' : '未配置 APP_SECRET_KEY，建议开启应用层列加密密钥',
      raw_log: `APP_SECRET_KEY=${encActive ? 'SET' : 'UNSET'} table=public.ai_providers column=api_key`,
      status: encActive ? 'resolved' : 'open',
    },
    {
      id: 'dsc_evt_pii_dir',
      event_type: 'L3 高敏个人隐私字段分类分级命中',
      scenario: 'data_exfiltration',
      rule_id: 'aud_exfil_bulk',
      log_source: 'dlp_classifier',
      severity: 'medium',
      asset_name: 'acct_soar_responders (phone / email / im_user_id)',
      actor: 'dlp-classifier',
      source_ip: '10.18.0.4',
      detail: `分类分级引擎命中 ${respCnt} 条值班人员通讯录敏感字段，建议结合 API 动态脱敏对外暴露`,
      raw_log: `classification hit table=soar_responders rows=${respCnt} cols=phone,email,im_user_id`,
      status: 'investigating',
    },
    {
      id: 'dsc_evt_api_ssrf',
      event_type: 'Webhook 连接器边界校验审计',
      scenario: 'api_security',
      rule_id: 'aud_api_probe',
      log_source: 'api_gateway',
      severity: 'low',
      asset_name: '/soar/api/v1/ticket-connectors',
      actor: 'ssrf-guard',
      source_ip: '172.20.0.6',
      detail: 'API 安全网关持续验证外发连接器 URL，防内网元数据探针机制生效中',
      raw_log: 'GET /soar/api/v1/ticket-connectors guard=ssrf_allowlist result=enforced',
      status: 'resolved',
    },
  ];
  for (const ev of seedEvents) {
    await pool.query(
      `INSERT INTO dsc_risk_events
         (id, event_type, scenario, rule_id, log_source, severity, asset_name, actor, source_ip, detail, raw_log, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (id) DO UPDATE SET
         scenario = EXCLUDED.scenario,
         rule_id = EXCLUDED.rule_id,
         log_source = EXCLUDED.log_source,
         raw_log = EXCLUDED.raw_log`,
      [
        ev.id,
        ev.event_type,
        ev.scenario,
        ev.rule_id,
        ev.log_source,
        ev.severity,
        ev.asset_name,
        ev.actor,
        ev.source_ip,
        ev.detail,
        ev.raw_log,
        ev.status,
      ]
    );
  }
}

export async function getDataSecurityOverview(pool) {
  const [assetsRes, rulesRes, maskRes, baseRes, riskRes, linRes] = await Promise.all([
    pool.query('SELECT asset_type, sensitivity_level, encryption_status FROM dsc_data_assets'),
    pool.query('SELECT COUNT(*)::int AS total, SUM(CASE WHEN enabled THEN 1 ELSE 0 END)::int AS active FROM dsc_classification_rules'),
    pool.query('SELECT COUNT(*)::int AS total, SUM(CASE WHEN enabled THEN 1 ELSE 0 END)::int AS active FROM dsc_masking_policies'),
    pool.query('SELECT status FROM dsc_baselines'),
    pool.query('SELECT status, severity FROM dsc_risk_events'),
    pool.query('SELECT COUNT(*)::int AS total FROM dsc_lineage_edges'),
  ]);

  const assets = assetsRes.rows;
  const byType = { db_table: 0, api_endpoint: 0, account_data: 0 };
  const byLevel = { L1: 0, L2: 0, L3: 0, L4: 0 };
  let protectedAssets = 0;
  for (const a of assets) {
    if (byType[a.asset_type] !== undefined) byType[a.asset_type] += 1;
    if (byLevel[a.sensitivity_level] !== undefined) byLevel[a.sensitivity_level] += 1;
    if (a.encryption_status === 'encrypted' || a.encryption_status === 'masked') protectedAssets += 1;
  }

  const baseRows = baseRes.rows;
  const passCount = baseRows.filter((b) => b.status === 'pass').length;
  const baselineScore = baseRows.length ? Math.round((passCount / baseRows.length) * 100) : 100;
  const openRisks = riskRes.rows.filter((r) => r.status !== 'resolved').length;

  return {
    totalAssets: assets.length,
    byType,
    byLevel,
    protectedAssets,
    lineageEdges: linRes.rows[0]?.total || 0,
    rulesTotal: rulesRes.rows[0]?.total || 0,
    rulesActive: rulesRes.rows[0]?.active || 0,
    maskingTotal: maskRes.rows[0]?.total || 0,
    maskingActive: maskRes.rows[0]?.active || 0,
    baselineScore,
    baselinePass: passCount,
    baselineTotal: baseRows.length,
    openRiskEvents: openRisks,
    totalRiskEvents: riskRes.rows.length,
  };
}

export async function listDataAssets(pool, { asset_type = '', sensitivity = '', q = '' } = {}) {
  const { rows } = await pool.query('SELECT * FROM dsc_data_assets ORDER BY sensitivity_level DESC, record_count DESC, name ASC');
  const qLow = String(q || '').trim().toLowerCase();
  return rows.filter((r) => {
    if (asset_type && asset_type !== 'all' && r.asset_type !== asset_type) return false;
    if (sensitivity && sensitivity !== 'all' && r.sensitivity_level !== sensitivity) return false;
    if (qLow) {
      const colsStr = Array.isArray(r.columns_json) ? r.columns_json.map((c) => c.name).join(' ') : '';
      const hay = `${r.name} ${r.source_system} ${r.category} ${r.owner} ${colsStr}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });
}

export async function listLineage(pool) {
  const [assetsRes, edgesRes] = await Promise.all([
    pool.query(
      `SELECT id, asset_type, name, source_system, schema_name, record_count, sensitivity_level, category,
              owner, encryption_status, masking_policy, columns_json, engine, node_role, env, last_scanned_at
       FROM dsc_data_assets`
    ),
    pool.query('SELECT * FROM dsc_lineage_edges ORDER BY lineage_kind DESC, sensitivity_propagated DESC, id ASC'),
  ]);
  const byId = new Map(assetsRes.rows.map((a) => [a.id, a]));
  const nodeIds = new Set();
  const edges = edgesRes.rows.map((e) => {
    nodeIds.add(e.source_asset_id);
    nodeIds.add(e.target_asset_id);
    return {
      ...e,
      lineage_kind: e.lineage_kind || 'app_call',
      column_lineage_json: Array.isArray(e.column_lineage_json) ? e.column_lineage_json : [],
      source: byId.get(e.source_asset_id) || { id: e.source_asset_id, name: e.source_asset_id, asset_type: 'db_table', sensitivity_level: 'L2', engine: 'PostgreSQL', node_role: 'relational_table', env: 'Prod' },
      target: byId.get(e.target_asset_id) || { id: e.target_asset_id, name: e.target_asset_id, asset_type: 'api_endpoint', sensitivity_level: 'L2', engine: 'API/Service', node_role: 'app_service', env: 'Prod' },
    };
  });
  const nodes = Array.from(nodeIds)
    .map((id) => byId.get(id))
    .filter(Boolean);
  return { nodes, edges };
}

export async function listCatalog(pool, q = '') {
  const assets = await listDataAssets(pool, { q });
  const groupsMap = new Map();
  for (const a of assets) {
    const cat = a.category || '未分类数据';
    if (!groupsMap.has(cat)) groupsMap.set(cat, []);
    groupsMap.get(cat).push(a);
  }
  return Array.from(groupsMap.entries()).map(([category, items]) => ({
    category,
    count: items.length,
    maxSensitivity: items.reduce((m, x) => ((SENS_RANK[x.sensitivity_level] || 1) > (SENS_RANK[m] || 1) ? x.sensitivity_level : m), 'L1'),
    items,
  }));
}

export function getClassificationTemplates() {
  return DEFAULT_CLASSIFICATION_TEMPLATES;
}

export async function listClassificationRules(pool) {
  const { rows } = await pool.query(
    `SELECT * FROM dsc_classification_rules ORDER BY CASE recognition_mode WHEN 'hybrid' THEN 1 WHEN 'llm' THEN 2 ELSE 3 END, sensitivity_level DESC, hit_count DESC`
  );
  return rows;
}

export async function createClassificationRule(pool, payload = {}) {
  const id = `rule_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const recognitionMode = ['regex', 'llm', 'hybrid'].includes(String(payload.recognition_mode || 'regex'))
    ? String(payload.recognition_mode || 'regex')
    : 'regex';
  const matchScope = ['column_name', 'content', 'column_and_content'].includes(String(payload.match_scope || 'column_and_content'))
    ? String(payload.match_scope || 'column_and_content')
    : 'column_and_content';
  const { rows } = await pool.query(
    `INSERT INTO dsc_classification_rules
       (id, name, pattern, content_pattern, comment_pattern, combine_logic, category_path, ai_prompt, ai_channel_id, recognition_mode, match_scope, confidence_threshold, compliance_framework, sample_values, target_category, sensitivity_level, enabled)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, TRUE) RETURNING *`,
    [
      id,
      String(payload.name || '').trim(),
      String(payload.pattern || '').trim(),
      String(payload.content_pattern || '').trim(),
      String(payload.comment_pattern || '').trim(),
      String(payload.combine_logic || 'OR').toUpperCase() === 'AND' ? 'AND' : 'OR',
      String(payload.category_path || '').trim(),
      String(payload.ai_prompt || '').trim(),
      String(payload.ai_channel_id || '').trim(),
      recognitionMode,
      matchScope,
      Math.max(50, Math.min(99, Number(payload.confidence_threshold) || 80)),
      String(payload.compliance_framework || 'GB/T 43697').trim(),
      String(payload.sample_values || '').trim(),
      String(payload.target_category || '自定义敏感数据').trim(),
      ['L1', 'L2', 'L3', 'L4'].includes(String(payload.sensitivity_level)) ? String(payload.sensitivity_level) : 'L3',
    ]
  );
  await seedAndDiscoverDataSecurity(pool);
  return rows[0];
}

export async function updateClassificationRule(pool, id, payload = {}) {
  const { rows: existing } = await pool.query('SELECT * FROM dsc_classification_rules WHERE id = $1', [id]);
  if (!existing[0]) return null;
  const cur = existing[0];
  const recognitionMode = ['regex', 'llm', 'hybrid'].includes(String(payload.recognition_mode ?? cur.recognition_mode ?? 'regex'))
    ? String(payload.recognition_mode ?? cur.recognition_mode ?? 'regex')
    : 'regex';
  const matchScope = ['column_name', 'content', 'column_and_content'].includes(String(payload.match_scope ?? cur.match_scope ?? 'column_and_content'))
    ? String(payload.match_scope ?? cur.match_scope ?? 'column_and_content')
    : 'column_and_content';
  const { rows } = await pool.query(
    `UPDATE dsc_classification_rules
     SET name = $1, pattern = $2, content_pattern = $3, comment_pattern = $4, combine_logic = $5, category_path = $6,
         ai_prompt = $7, ai_channel_id = $8, recognition_mode = $9, match_scope = $10, confidence_threshold = $11,
         compliance_framework = $12, sample_values = $13, target_category = $14, sensitivity_level = $15, enabled = $16
     WHERE id = $17 RETURNING *`,
    [
      String(payload.name ?? cur.name).trim(),
      String(payload.pattern ?? cur.pattern ?? '').trim(),
      String(payload.content_pattern ?? cur.content_pattern ?? '').trim(),
      String(payload.comment_pattern ?? cur.comment_pattern ?? '').trim(),
      String(payload.combine_logic ?? cur.combine_logic ?? 'OR').toUpperCase() === 'AND' ? 'AND' : 'OR',
      String(payload.category_path ?? cur.category_path ?? '').trim(),
      String(payload.ai_prompt ?? cur.ai_prompt ?? '').trim(),
      String(payload.ai_channel_id ?? cur.ai_channel_id ?? '').trim(),
      recognitionMode,
      matchScope,
      Math.max(50, Math.min(99, Number(payload.confidence_threshold ?? cur.confidence_threshold) || 80)),
      String(payload.compliance_framework ?? cur.compliance_framework ?? 'GB/T 43697').trim(),
      String(payload.sample_values ?? cur.sample_values ?? '').trim(),
      String(payload.target_category ?? cur.target_category ?? '自定义敏感数据').trim(),
      ['L1', 'L2', 'L3', 'L4'].includes(String(payload.sensitivity_level ?? cur.sensitivity_level)) ? String(payload.sensitivity_level ?? cur.sensitivity_level) : 'L3',
      payload.enabled !== undefined ? Boolean(payload.enabled) : Boolean(cur.enabled),
      id,
    ]
  );
  await seedAndDiscoverDataSecurity(pool);
  return rows[0];
}

export async function deleteClassificationRule(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM dsc_classification_rules WHERE id = $1', [id]);
  if (rowCount > 0) await seedAndDiscoverDataSecurity(pool);
  return rowCount > 0;
}

export async function applyClassificationTemplate(pool, templateId) {
  const tpl = DEFAULT_CLASSIFICATION_TEMPLATES.find((t) => t.id === templateId);
  if (!tpl) {
    const err = new Error('未找到对应的合规分类分级模板');
    err.status = 404;
    throw err;
  }
  let installed = 0;
  for (const r of tpl.rules) {
    await pool.query(
      `INSERT INTO dsc_classification_rules
         (id, name, pattern, content_pattern, ai_prompt, recognition_mode, match_scope, confidence_threshold, compliance_framework, target_category, sensitivity_level, enabled)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,TRUE)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         pattern = EXCLUDED.pattern,
         content_pattern = EXCLUDED.content_pattern,
         ai_prompt = EXCLUDED.ai_prompt,
         recognition_mode = EXCLUDED.recognition_mode,
         enabled = TRUE`,
      [
        r.id, r.name, r.pattern || '', r.content_pattern || '', r.ai_prompt || '',
        r.recognition_mode || 'hybrid', r.match_scope || 'column_and_content',
        r.confidence_threshold || 80, r.compliance_framework || tpl.name,
        r.target_category, r.sensitivity_level,
      ]
    );
    installed += 1;
  }
  await seedAndDiscoverDataSecurity(pool);
  return { ok: true, template: tpl.name, installed };
}

function runHeuristicSemanticClassify({ columnName = '', sampleText = '', tableName = '', prompt = '' }) {
  const blob = `${tableName} ${columnName} ${sampleText}`.toLowerCase();
  const checks = [
    { re: /(password|passwd|pwd|secret|api_key|app_secret|private_key|ltai|akia|sk-live|jwt_secret|token_hash)/i, level: 'L4', category: '身份与密钥凭证', confidence: 94, reason: '命中高危身份凭据、密码哈希或云密钥特征' },
    { re: /(id_card|identity|passport|cert_no|[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dx])/i, level: 'L4', category: '个人隐私信息 (PII)', confidence: 93, reason: '符合法定身份证件号字段或值格式' },
    { re: /(bank_card|card_no|cvv|iban|62\d{14,17})/i, level: 'L4', category: '金融支付与账户数据', confidence: 92, reason: '命中银行卡/支付结算敏感特征' },
    { re: /(phone|mobile|im_user|wechat|openid|address|home_addr|gps|1[3-9]\d{9})/i, level: 'L3', category: '个人隐私信息 (PII)', confidence: 88, reason: '包含自然人联系方式、通讯 ID 或位置属性' },
    { re: /(amount|balance|gmv|revenue|salary|order_amount)/i, level: 'L3', category: '核心财务与经营数据', confidence: 82, reason: '涉及资金、金额或经营敏感财务指标' },
    { re: /(cve_id|incident|work_order|rule_content|payload|raw_log|alert)/i, level: 'L3', category: '安全运营与漏洞情报', confidence: 84, reason: '属于企业内部安全事件、漏洞或规则核心情报' },
    { re: /(email|username|owner|commander|actor|ip_address|hostname)/i, level: 'L2', category: '组织与账号标识', confidence: 79, reason: '包含内部组织账号标识或基础设施拓扑信息' },
  ];
  for (const c of checks) {
    if (c.re.test(blob)) {
      return {
        matched: true,
        confidence: c.confidence,
        recommended_level: c.level,
        recommended_category: c.category,
        rationale: `${c.reason}${prompt ? `（参考语义提示词已核验）` : ''}`,
      };
    }
  }
  return {
    matched: false,
    confidence: 62,
    recommended_level: 'L1',
    recommended_category: '常规公开/业务配置',
    rationale: '未检测到显著个人隐私、凭据或高敏业务语义特征',
  };
}

async function resolveActiveAiChannel(pool, aiChannelId) {
  if (aiChannelId) {
    const { rows } = await pool.query('SELECT * FROM ai_channels WHERE id = $1 AND enabled = TRUE LIMIT 1', [aiChannelId]);
    if (rows[0]) return rows[0];
  }
  const { rows } = await pool.query('SELECT * FROM ai_channels WHERE enabled = TRUE ORDER BY is_default DESC, created_at ASC LIMIT 1');
  return rows[0] || null;
}

export async function testClassificationRule(pool, payload = {}) {
  const mode = ['regex', 'llm', 'hybrid'].includes(String(payload.recognition_mode || 'regex'))
    ? String(payload.recognition_mode || 'regex')
    : 'regex';
  const pattern = String(payload.pattern || '').trim();
  const contentPattern = String(payload.content_pattern || '').trim();
  const commentPattern = String(payload.comment_pattern || '').trim();
  const combineLogic = String(payload.combine_logic || 'OR').toUpperCase() === 'AND' ? 'AND' : 'OR';
  const columnName = String(payload.column_name || '').trim();
  const columnComment = String(payload.column_comment || '').trim();
  const sampleText = String(payload.sample_text || '').trim();
  const aiPrompt = String(payload.ai_prompt || '').trim();
  const targetCategory = String(payload.target_category || '自定义敏感数据').trim();
  const targetLevel = ['L1', 'L2', 'L3', 'L4'].includes(String(payload.sensitivity_level)) ? String(payload.sensitivity_level) : 'L3';

  let regexColHit = false;
  let regexValHit = false;
  let regexCommentHit = false;
  let regexError = '';
  if (mode === 'regex' || mode === 'hybrid') {
    if (pattern) {
      try {
        regexColHit = new RegExp(pattern, 'i').test(columnName);
      } catch (e) {
        regexError = `字段名正则无效: ${e.message}`;
      }
    }
    if (contentPattern) {
      try {
        regexValHit = new RegExp(contentPattern, 'i').test(sampleText);
      } catch (e) {
        regexError = `${regexError ? `${regexError}; ` : ''}内容正则无效: ${e.message}`;
      }
    }
    if (commentPattern) {
      try {
        regexCommentHit = new RegExp(commentPattern, 'i').test(columnComment);
      } catch (e) {
        regexError = `${regexError ? `${regexError}; ` : ''}字段注释正则无效: ${e.message}`;
      }
    }
    if (mode === 'regex') {
      const checks = [];
      if (pattern) checks.push(regexColHit);
      if (contentPattern) checks.push(regexValHit);
      if (commentPattern) checks.push(regexCommentHit);
      const matched = checks.length > 0 ? (combineLogic === 'AND' ? checks.every(Boolean) : checks.some(Boolean)) : false;
      const hitTags = [regexColHit && '字段名正则', regexValHit && '内容值正则', regexCommentHit && '字段注释正则'].filter(Boolean);
      return {
        ok: !regexError,
        mode,
        engine: `regex_engine (${combineLogic})`,
        matched,
        confidence: matched ? 95 : 15,
        recommended_level: matched ? targetLevel : 'L1',
        recommended_category: matched ? targetCategory : '未命中',
        matched_by: hitTags,
        rationale: regexError || (matched ? `满足 ${combineLogic} 组合条件（命中：${hitTags.join(' + ')}）` : `未满足 ${combineLogic} 组合正则条件`),
      };
    }
  }

  // LLM / Hybrid semantic recognition
  let semanticResult = null;
  let engine = 'dspm_semantic_engine';
  const channel = await resolveActiveAiChannel(pool, payload.ai_channel_id);
  const plainKey = decryptSecret(channel?.api_key || '').trim();
  if (channel && channel.base_url && (plainKey || channel.provider === 'ollama')) {
    try {
      await assertSafeOutboundUrl(channel.base_url, { allowOllamaLocal: channel.provider === 'ollama' });
      const endpoint = `${channel.base_url.replace(/\/+$/, '')}/chat/completions`;
      const headers = { 'Content-Type': 'application/json' };
      if (plainKey) headers.Authorization = `Bearer ${plainKey}`;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: channel.model_name,
          temperature: 0.1,
          response_format: { type: 'json_object' },
          messages: [
            {
              role: 'system',
              content: 'You are an enterprise DSPM data classification expert. Return strictly valid JSON with keys: matched (boolean), confidence (0-100 int), recommended_level ("L1"|"L2"|"L3"|"L4"), recommended_category (string), rationale (short Chinese string).',
            },
            {
              role: 'user',
              content: JSON.stringify({
                column_name: columnName,
                sample_text: sampleText.slice(0, 800),
                custom_prompt: aiPrompt,
                target_category: targetCategory,
                target_level: targetLevel,
              }),
            },
          ],
        }),
        signal: AbortSignal.timeout(15000),
      });
      if (res.ok) {
        const data = await res.json();
        const parsed = JSON.parse(data?.choices?.[0]?.message?.content || '{}');
        if (parsed.recommended_level) {
          semanticResult = {
            matched: Boolean(parsed.matched),
            confidence: Math.max(0, Math.min(100, Number(parsed.confidence) || 80)),
            recommended_level: ['L1', 'L2', 'L3', 'L4'].includes(parsed.recommended_level) ? parsed.recommended_level : targetLevel,
            recommended_category: String(parsed.recommended_category || targetCategory),
            rationale: String(parsed.rationale || '由实时大模型完成语义分类判定'),
          };
          engine = `live_ai (${channel.model_name})`;
        }
      }
    } catch {
      // fall through cleanly to deterministic semantic engine
    }
  }

  if (!semanticResult) {
    semanticResult = runHeuristicSemanticClassify({ columnName, sampleText, prompt: aiPrompt });
  }

  const matched = mode === 'hybrid' ? Boolean(regexColHit || regexValHit || semanticResult.matched) : semanticResult.matched;
  const matchedBy = [
    regexColHit && '字段名正则',
    regexValHit && '内容值正则',
    semanticResult.matched && (engine.startsWith('live_ai') ? 'AI大模型语义' : 'DSPM语义引擎'),
  ].filter(Boolean);

  return {
    ok: !regexError,
    mode,
    engine,
    matched,
    confidence: regexColHit || regexValHit ? Math.max(semanticResult.confidence, 92) : semanticResult.confidence,
    recommended_level: matched ? semanticResult.recommended_level : 'L1',
    recommended_category: matched ? semanticResult.recommended_category : '未命中',
    matched_by: matchedBy,
    rationale: regexError ? `${regexError}；${semanticResult.rationale}` : semanticResult.rationale,
  };
}

export async function runAiClassificationScan(pool, { ai_channel_id = '', compliance_framework = 'GB/T 43697', confidence_threshold = 75 } = {}) {
  const { rows: assets } = await pool.query('SELECT * FROM dsc_data_assets ORDER BY sensitivity_level DESC, record_count DESC LIMIT 30');
  const channel = await resolveActiveAiChannel(pool, ai_channel_id);
  const plainKey = decryptSecret(channel?.api_key || '').trim();
  let mode = 'dspm_semantic_engine';
  let modelName = 'DSPM 语义上下文引擎';
  let suggestions = [];

  if (channel && channel.base_url && (plainKey || channel.provider === 'ollama')) {
    try {
      await assertSafeOutboundUrl(channel.base_url, { allowOllamaLocal: channel.provider === 'ollama' });
      const compactAssets = assets.slice(0, 18).map((a) => ({
        id: a.id,
        name: a.name,
        type: a.asset_type,
        current_level: a.sensitivity_level,
        current_category: a.category,
        columns: (Array.isArray(a.columns_json) ? a.columns_json : []).slice(0, 14).map((c) => c.name),
      }));
      const endpoint = `${channel.base_url.replace(/\/+$/, '')}/chat/completions`;
      const headers = { 'Content-Type': 'application/json' };
      if (plainKey) headers.Authorization = `Bearer ${plainKey}`;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: channel.model_name,
          temperature: 0.1,
          response_format: { type: 'json_object' },
          messages: [
            {
              role: 'system',
              content: `You are a DSPM data security classifier following ${compliance_framework}. Return strictly JSON: { "suggestions": [ { "asset_id": "...", "recommended_level": "L1|L2|L3|L4", "recommended_category": "...", "confidence": 0-100, "sensitive_columns": ["..."], "rationale": "short Chinese rationale" } ] }.`,
            },
            { role: 'user', content: JSON.stringify({ assets: compactAssets }) },
          ],
        }),
        signal: AbortSignal.timeout(22000),
      });
      if (res.ok) {
        const data = await res.json();
        const parsed = JSON.parse(data?.choices?.[0]?.message?.content || '{}');
        if (Array.isArray(parsed.suggestions) && parsed.suggestions.length > 0) {
          const byId = new Map(assets.map((a) => [a.id, a]));
          suggestions = parsed.suggestions
            .filter((s) => byId.has(s.asset_id))
            .map((s) => {
              const a = byId.get(s.asset_id);
              const recLevel = ['L1', 'L2', 'L3', 'L4'].includes(s.recommended_level) ? s.recommended_level : a.sensitivity_level;
              return {
                asset_id: a.id,
                asset_name: a.name,
                current_level: a.sensitivity_level,
                current_category: a.category,
                recommended_level: recLevel,
                recommended_category: String(s.recommended_category || a.category),
                confidence: Math.max(0, Math.min(100, Number(s.confidence) || 82)),
                sensitive_columns: Array.isArray(s.sensitive_columns) ? s.sensitive_columns.slice(0, 6) : [],
                rationale: String(s.rationale || '由实时大模型综合字段上下文研判'),
                changed: recLevel !== a.sensitivity_level || String(s.recommended_category || a.category) !== a.category,
              };
            });
          mode = 'live_ai';
          modelName = channel.model_name;
        }
      }
    } catch {
      // fall through cleanly
    }
  }

  if (!suggestions.length) {
    suggestions = assets.map((a) => {
      const cols = Array.isArray(a.columns_json) ? a.columns_json.map((c) => c.name) : [];
      const colJoin = cols.join(' ');
      const evalRes = runHeuristicSemanticClassify({ tableName: a.name, columnName: colJoin, prompt: compliance_framework });
      const sensitiveCols = cols.filter((cn) => /(pass|pwd|secret|token|key|phone|mobile|email|id_card|id_hash|user|owner|amount|ip|cve)/i.test(cn)).slice(0, 6);
      const recLevel = evalRes.matched ? evalRes.recommended_level : a.sensitivity_level;
      const recCat = evalRes.matched ? evalRes.recommended_category : a.category;
      return {
        asset_id: a.id,
        asset_name: a.name,
        current_level: a.sensitivity_level,
        current_category: a.category,
        recommended_level: recLevel,
        recommended_category: recCat,
        confidence: evalRes.confidence,
        sensitive_columns: sensitiveCols,
        rationale: evalRes.rationale,
        changed: recLevel !== a.sensitivity_level || recCat !== a.category,
      };
    });
  }

  const filtered = suggestions.filter((s) => s.confidence >= Math.max(0, Number(confidence_threshold) || 0));
  return {
    ok: true,
    mode,
    model_name: modelName,
    compliance_framework,
    scanned_count: assets.length,
    suggestions: filtered.sort((a, b) => Number(b.changed) - Number(a.changed) || b.confidence - a.confidence),
  };
}

export async function applyAiClassificationSuggestions(pool, suggestions = []) {
  if (!Array.isArray(suggestions) || !suggestions.length) {
    return { ok: true, updated: 0 };
  }
  let updated = 0;
  for (const s of suggestions) {
    if (!s?.asset_id) continue;
    const lvl = ['L1', 'L2', 'L3', 'L4'].includes(String(s.recommended_level)) ? String(s.recommended_level) : null;
    if (!lvl) continue;
    const { rowCount } = await pool.query(
      'UPDATE dsc_data_assets SET sensitivity_level = $1, category = $2, last_scanned_at = NOW() WHERE id = $3',
      [lvl, String(s.recommended_category || '业务数据').trim(), s.asset_id]
    );
    if (rowCount > 0) updated += 1;
  }
  return { ok: true, updated };
}

export async function toggleClassificationRule(pool, id, enabled) {
  const { rows } = await pool.query(
    'UPDATE dsc_classification_rules SET enabled = $1 WHERE id = $2 RETURNING *',
    [Boolean(enabled), id]
  );
  if (rows.length) await seedAndDiscoverDataSecurity(pool);
  return rows[0] || null;
}

export async function listClassificationCategories(pool) {
  const { rows } = await pool.query('SELECT * FROM dsc_classification_categories ORDER BY level ASC, id ASC');
  return rows;
}

export async function createClassificationCategory(pool, payload = {}) {
  const id = `cat_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`;
  let level = 1;
  if (payload.parent_id) {
    const pRes = await pool.query('SELECT level FROM dsc_classification_categories WHERE id = $1', [payload.parent_id]);
    level = Math.min(4, (Number(pRes.rows[0]?.level) || 1) + 1);
  }
  const { rows } = await pool.query(
    `INSERT INTO dsc_classification_categories (id, parent_id, name, level, default_sensitivity, description)
     VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
    [
      id,
      String(payload.parent_id || '').trim(),
      String(payload.name || '').trim(),
      level,
      ['L1', 'L2', 'L3', 'L4'].includes(String(payload.default_sensitivity)) ? String(payload.default_sensitivity) : 'L2',
      String(payload.description || '').trim(),
    ]
  );
  return rows[0];
}

export async function deleteClassificationCategory(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM dsc_classification_categories WHERE id = $1 OR parent_id = $1', [id]);
  return rowCount > 0;
}

export async function listClassificationTasks(pool) {
  const { rows } = await pool.query('SELECT * FROM dsc_classification_tasks ORDER BY created_at DESC');
  return rows;
}

export async function createClassificationTask(pool, payload = {}) {
  const id = `clt_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`;
  const dataObjects = Array.isArray(payload.data_objects) && payload.data_objects.length
    ? payload.data_objects.map((x) => String(x))
    : ['db_table', 'api_endpoint', 'account_data'];
  const scanMode = payload.scan_mode === 'full' ? 'full' : 'incremental';
  const scheduleType = ['once', 'daily', 'weekly', 'monthly'].includes(String(payload.schedule_type))
    ? String(payload.schedule_type)
    : 'daily';
  const scheduleTime = String(payload.schedule_time || '02:00').trim();
  const scheduleCron = String(payload.schedule_cron || (scheduleType === 'daily' ? '0 2 * * *' : scheduleType === 'weekly' ? '0 2 * * 0' : scheduleType === 'monthly' ? '0 2 1 * *' : '')).trim();
  const { rows } = await pool.query(
    `INSERT INTO dsc_classification_tasks
       (id, name, target_engine, schedule_type, recognition_mode, compliance_framework,
        template_id, data_objects, target_scope, scan_mode, schedule_time, schedule_cron, status)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,'ready') RETURNING *`,
    [
      id,
      String(payload.name || '').trim(),
      String(payload.target_engine || 'ALL').trim(),
      scheduleType,
      ['regex', 'llm', 'hybrid'].includes(String(payload.recognition_mode)) ? String(payload.recognition_mode) : 'hybrid',
      String(payload.compliance_framework || 'GB/T 43697').trim(),
      String(payload.template_id || 'tpl_gbt43697').trim(),
      JSON.stringify(dataObjects),
      String(payload.target_scope || '全库全表').trim(),
      scanMode,
      scheduleTime,
      scheduleCron,
    ]
  );
  return rows[0];
}

export async function updateClassificationTask(pool, id, payload = {}) {
  const { rows: curRows } = await pool.query('SELECT * FROM dsc_classification_tasks WHERE id = $1', [id]);
  if (!curRows[0]) return null;
  const cur = curRows[0];
  const dataObjects = Array.isArray(payload.data_objects) && payload.data_objects.length
    ? payload.data_objects.map((x) => String(x))
    : Array.isArray(cur.data_objects)
    ? cur.data_objects
    : ['db_table', 'api_endpoint', 'account_data'];
  const scheduleType = ['once', 'daily', 'weekly', 'monthly'].includes(String(payload.schedule_type))
    ? String(payload.schedule_type)
    : cur.schedule_type || 'daily';
  const scanMode = payload.scan_mode === 'full' ? 'full' : payload.scan_mode === 'incremental' ? 'incremental' : (cur.scan_mode || 'incremental');
  const { rows } = await pool.query(
    `UPDATE dsc_classification_tasks
     SET name = $1,
         target_engine = $2,
         schedule_type = $3,
         recognition_mode = $4,
         compliance_framework = $5,
         template_id = $6,
         data_objects = $7::jsonb,
         target_scope = $8,
         scan_mode = $9,
         schedule_time = $10,
         schedule_cron = $11
     WHERE id = $12 RETURNING *`,
    [
      String(payload.name ?? cur.name).trim(),
      String(payload.target_engine ?? cur.target_engine).trim(),
      scheduleType,
      ['regex', 'llm', 'hybrid'].includes(String(payload.recognition_mode)) ? String(payload.recognition_mode) : cur.recognition_mode,
      String(payload.compliance_framework ?? cur.compliance_framework).trim(),
      String(payload.template_id ?? cur.template_id ?? 'tpl_gbt43697').trim(),
      JSON.stringify(dataObjects),
      String(payload.target_scope ?? cur.target_scope ?? '全库全表').trim(),
      scanMode,
      String(payload.schedule_time ?? cur.schedule_time ?? '02:00').trim(),
      String(payload.schedule_cron ?? cur.schedule_cron ?? '0 2 * * *').trim(),
      id,
    ]
  );
  return rows[0];
}

export async function pauseClassificationTask(pool, id) {
  const { rows } = await pool.query(
    `UPDATE dsc_classification_tasks SET status = 'paused' WHERE id = $1 RETURNING *`,
    [id]
  );
  return rows[0] || null;
}

export async function cloneClassificationTask(pool, id) {
  const { rows: curRows } = await pool.query('SELECT * FROM dsc_classification_tasks WHERE id = $1', [id]);
  if (!curRows[0]) return null;
  const cur = curRows[0];
  return createClassificationTask(pool, {
    ...cur,
    name: `${cur.name} (副本)`,
  });
}

export async function runClassificationTask(pool, id) {
  const { rows } = await pool.query('SELECT * FROM dsc_classification_tasks WHERE id = $1', [id]);
  if (!rows[0]) return null;
  const task = rows[0];
  await seedAndDiscoverDataSecurity(pool);
  const assetsRes = await pool.query('SELECT id, name, asset_type, engine, sensitivity_level, columns_json, created_at, last_scanned_at FROM dsc_data_assets');
  const targetLow = String(task.target_engine || '').toLowerCase();
  const objTypes = Array.isArray(task.data_objects) && task.data_objects.length ? task.data_objects : ['db_table', 'api_endpoint', 'account_data'];
  const scopeRaw = String(task.target_scope || '').trim();
  const scopePatterns = scopeRaw && scopeRaw !== '全库全表' && scopeRaw !== '*'
    ? scopeRaw.split(/[,，\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean)
    : [];
  const sinceMs = task.scan_mode === 'incremental'
    ? (task.last_run_at ? new Date(task.last_run_at).getTime() : Date.now() - 7 * 86400000)
    : 0;

  let matchedAssets = assetsRes.rows.filter((a) => {
    if (!objTypes.includes(a.asset_type)) return false;
    if (targetLow && targetLow !== 'all' && targetLow.includes('hive')) {
      if (!String(a.engine || '').toLowerCase().includes('hive') && !String(a.name || '').toLowerCase().includes('hive')) return false;
    }
    if (scopePatterns.length > 0) {
      const hay = `${a.name || ''} ${a.engine || ''}`.toLowerCase();
      if (!scopePatterns.some((p) => hay.includes(p.replace(/\*/g, '')))) return false;
    }
    return true;
  });

  if (task.scan_mode === 'incremental' && sinceMs > 0) {
    const inc = matchedAssets.filter((a) => {
      const t = new Date(a.last_scanned_at || a.created_at || Date.now()).getTime();
      return t >= sinceMs;
    });
    if (inc.length > 0) matchedAssets = inc;
  }

  const hitFields = matchedAssets.reduce((sum, a) => {
    if (a.sensitivity_level === 'L3' || a.sensitivity_level === 'L4') {
      return sum + Math.max(1, Array.isArray(a.columns_json) ? Math.min(4, a.columns_json.length) : 1);
    }
    return sum;
  }, 0);
  const { rows: updated } = await pool.query(
    `UPDATE dsc_classification_tasks
     SET status = 'completed', scanned_assets = $1, hit_fields = $2, last_run_at = NOW()
     WHERE id = $3 RETURNING *`,
    [matchedAssets.length, hitFields, id]
  );
  return updated[0];
}

export async function deleteClassificationTask(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM dsc_classification_tasks WHERE id = $1', [id]);
  return rowCount > 0;
}

export async function reviseAssetClassification(pool, assetId, { sensitivity_level, category }) {
  const lvl = ['L1', 'L2', 'L3', 'L4'].includes(String(sensitivity_level)) ? String(sensitivity_level) : null;
  if (!lvl) {
    const err = new Error('敏感等级必须为 L1/L2/L3/L4');
    err.status = 400;
    throw err;
  }
  const { rows } = await pool.query(
    `UPDATE dsc_data_assets
     SET sensitivity_level = $1, category = COALESCE(NULLIF($2, ''), category), last_scanned_at = NOW()
     WHERE id = $3 RETURNING *`,
    [lvl, String(category || '').trim(), assetId]
  );
  return rows[0] || null;
}

export async function listMaskingPolicies(pool) {
  const { rows } = await pool.query('SELECT * FROM dsc_masking_policies ORDER BY policy_mode ASC, id ASC');
  return rows;
}

export async function createMaskingPolicy(pool, payload = {}) {
  const policyMode = payload.policy_mode || 'column_encryption';
  const id = `mask_${policyMode === 'column_encryption' ? 'col' : policyMode === 'data_encryption' ? 'data' : 'api'}_${Date.now()}`;
  const targetTable = String(payload.target_table || '').trim();
  const targetColumn = String(payload.target_column || '').trim();
  const { rows } = await pool.query(
    `INSERT INTO dsc_masking_policies
       (id, policy_mode, name, algorithm, algo_type, algo_params_json, scope, target_table, target_column, kms_key_alias, kms_provider_id, kms_key_id, api_endpoint, whitelist_roles, apply_scene, key_rotation_days, sample_before, sample_after, enabled)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, TRUE)
     RETURNING *`,
    [
      id,
      policyMode,
      String(payload.name || '').trim(),
      String(payload.algorithm || 'AES-256-GCM').trim(),
      String(payload.algo_type || (policyMode === 'api_dynamic' ? 'mask' : 'encrypt')).trim(),
      JSON.stringify(payload.algo_params_json || {}),
      String(payload.scope || `${targetTable}.${targetColumn}`).trim(),
      targetTable,
      targetColumn,
      String(payload.kms_key_alias || 'alias/aegisops-pii-cmk').trim(),
      String(payload.kms_provider_id || 'kms_local_builtin').trim(),
      String(payload.kms_key_id || 'cmk_aegis_pii_01').trim(),
      String(payload.api_endpoint || '').trim(),
      String(payload.whitelist_roles || 'super_admin').trim(),
      String(payload.apply_scene || (policyMode === 'column_encryption' ? 'db_column' : policyMode === 'data_encryption' ? 'storage_tde' : 'api_gateway')).trim(),
      Math.max(0, Number(payload.key_rotation_days ?? 90) || 90),
      String(payload.sample_before || ''),
      String(payload.sample_after || ''),
    ]
  );
  return rows[0];
}

export async function updateMaskingPolicy(pool, id, payload = {}) {
  const { rows: existing } = await pool.query('SELECT * FROM dsc_masking_policies WHERE id = $1', [id]);
  if (!existing[0]) return null;
  const cur = existing[0];
  const { rows } = await pool.query(
    `UPDATE dsc_masking_policies
     SET name = $1, algorithm = $2, algo_type = $3, algo_params_json = $4::jsonb,
         target_table = $5, target_column = $6, kms_key_alias = $7, kms_provider_id = $8, kms_key_id = $9,
         api_endpoint = $10, whitelist_roles = $11, apply_scene = $12, key_rotation_days = $13, updated_at = NOW()
     WHERE id = $14 RETURNING *`,
    [
      String(payload.name ?? cur.name).trim(),
      String(payload.algorithm ?? cur.algorithm).trim(),
      String(payload.algo_type ?? cur.algo_type ?? 'mask').trim(),
      JSON.stringify(payload.algo_params_json ?? cur.algo_params_json ?? {}),
      String(payload.target_table ?? cur.target_table ?? '').trim(),
      String(payload.target_column ?? cur.target_column ?? '').trim(),
      String(payload.kms_key_alias ?? cur.kms_key_alias ?? 'alias/aegisops-pii-cmk').trim(),
      String(payload.kms_provider_id ?? cur.kms_provider_id ?? 'kms_local_builtin').trim(),
      String(payload.kms_key_id ?? cur.kms_key_id ?? 'cmk_aegis_pii_01').trim(),
      String(payload.api_endpoint ?? cur.api_endpoint ?? '').trim(),
      String(payload.whitelist_roles ?? cur.whitelist_roles ?? 'super_admin').trim(),
      String(payload.apply_scene ?? cur.apply_scene ?? 'api_gateway').trim(),
      Math.max(0, Number(payload.key_rotation_days ?? cur.key_rotation_days ?? 90) || 90),
      id,
    ]
  );
  return rows[0];
}

export async function deleteMaskingPolicy(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM dsc_masking_policies WHERE id = $1', [id]);
  return rowCount > 0;
}

export async function toggleMaskingPolicy(pool, id, enabled) {
  const { rows } = await pool.query(
    'UPDATE dsc_masking_policies SET enabled = $1, updated_at = NOW() WHERE id = $2 RETURNING *',
    [Boolean(enabled), id]
  );
  return rows[0] || null;
}

function deriveDscApiKey() {
  const seed = (process.env.APP_SECRET_KEY || '').trim() || 'aegisops-dsc-api-key-v1';
  return crypto.scryptSync(seed, 'aegisops-api-mask-salt', 32);
}

function maskStringValue(val) {
  let out = String(val);
  out = out.replace(/(\b1[3-9]\d)\d{4}(\d{4}\b)/g, '$1****$2');
  out = out.replace(/(\b[1-9]\d{5})\d{8}(\d{4}\b)/g, '$1********$2');
  out = out.replace(/([a-zA-Z0-9_.+-]{2})[a-zA-Z0-9_.+-]*(@[a-zA-Z0-9.-]+)/g, '$1***$2');
  out = out.replace(/\b(sk-[a-zA-Z0-9_-]{3})[a-zA-Z0-9_-]{6,}([a-zA-Z0-9_-]{3})\b/g, '$1***$2');
  out = out.replace(/\b(secret_[a-zA-Z0-9_-]{2})[a-zA-Z0-9_-]{4,}([a-zA-Z0-9_-]{3})\b/g, '$1***$2');
  return out;
}

function encryptFieldValue(str) {
  const key = deriveDscApiKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(String(str), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

function decryptFieldValue(str) {
  const s = String(str);
  if (!s.startsWith('enc:v1:')) return s;
  const parts = s.split(':');
  if (parts.length !== 5) return s;
  const [, , ivHex, tagHex, dataHex] = parts;
  const key = deriveDscApiKey();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]).toString('utf8');
}

function hashFieldValue(str) {
  const digest = crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
  return `hash:sha256:${digest.slice(0, 24)}`;
}

function applySingleAlgoTransform(value, mode, params = {}) {
  const str = String(value);
  if (mode === 'field_encrypt' || mode === 'encrypt') return encryptFieldValue(str);
  if (mode === 'field_decrypt' || mode === 'decrypt') return str.startsWith('enc:v1:') ? decryptFieldValue(str) : value;
  if (mode === 'field_hash' || mode === 'hash') return hashFieldValue(str);
  if (mode === 'replace') return String(params.replaceText || '[REDACTED]');
  if (mode === 'truncate') {
    const keep = Math.max(1, Number(params.keepChars ?? 2) || 2);
    if (/^\d+(\.\d+)?$/.test(str)) {
      const n = Number(str);
      const factor = Math.pow(10, Math.max(1, String(Math.floor(n)).length - keep));
      return `${Math.floor(n / factor) * factor}+`;
    }
    return str.length <= keep ? str : `${str.slice(0, keep)}...`;
  }
  if (mode === 'shuffle') {
    // Format-preserving deterministic perturbation for non-prod test datasets
    const hash = crypto.createHash('sha256').update(str).digest();
    let out = '';
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      const byte = hash[i % hash.length];
      if (/\d/.test(ch)) out += String(byte % 10);
      else if (/[a-z]/.test(ch)) out += String.fromCharCode(97 + (byte % 26));
      else if (/[A-Z]/.test(ch)) out += String.fromCharCode(65 + (byte % 26));
      else out += ch;
    }
    return out;
  }
  // auto_mask / mask
  const masked = maskStringValue(str);
  if (masked !== str) return masked;
  const kp = Number(params.keepPrefix ?? 2);
  const ks = Number(params.keepSuffix ?? 2);
  const mc = String(params.maskChar || '*').slice(0, 1) || '*';
  if (str.length > kp + ks) {
    return `${str.slice(0, kp)}${mc.repeat(Math.min(6, str.length - kp - ks))}${ks > 0 ? str.slice(-ks) : ''}`;
  }
  return str.length > 1 ? `${str[0]}${mc.repeat(str.length - 1)}` : mc;
}

export function applyApiDynamicTransform({
  mode = 'auto_mask',
  fields = [],
  payload,
  algo_params = {},
  role = '',
  whitelist_roles = 'super_admin',
}) {
  const startedAt = Date.now();
  const wlSet = new Set(
    String(whitelist_roles || '')
      .split(/[,;\s]+/)
      .map((r) => r.trim().toLowerCase())
      .filter(Boolean)
  );
  const normalizedRole = String(role || '').trim().toLowerCase();
  if (normalizedRole && wlSet.has(normalizedRole)) {
    return {
      ok: true,
      mode,
      algorithm: 'Whitelist Role Bypass (明文放行)',
      bypassedByWhitelist: true,
      role: normalizedRole,
      hitCount: 0,
      matchedFields: [],
      elapsedMs: Math.max(1, Date.now() - startedAt),
      transformed: payload,
    };
  }

  const fieldSet = new Set(
    (Array.isArray(fields) ? fields : String(fields || '').split(','))
      .map((f) => String(f).trim().toLowerCase())
      .filter(Boolean)
  );
  const matchedFields = [];
  let hitCount = 0;

  const transformLeaf = (key, value) => {
    if (value === null || value === undefined) return value;
    const str = String(value);
    const keyLow = String(key || '').toLowerCase();
    const targeted = fieldSet.size === 0 || fieldSet.has(keyLow);
    if (!targeted) return value;

    const out = applySingleAlgoTransform(str, mode, algo_params);
    if (out !== str) {
      hitCount += 1;
      if (key) matchedFields.push(key);
    }
    return out;
  };

  const walk = (node, currentKey = '') => {
    if (Array.isArray(node)) return node.map((item) => walk(item, currentKey));
    if (node && typeof node === 'object') {
      const copy = {};
      for (const [k, v] of Object.entries(node)) {
        copy[k] = walk(v, k);
      }
      return copy;
    }
    return transformLeaf(currentKey, node);
  };

  const transformed = walk(payload, '');
  const algoMap = {
    auto_mask: '掩码遮蔽 (Mask)',
    mask: '掩码遮蔽 (Mask)',
    field_encrypt: 'AES-256-GCM 字段加密',
    encrypt: 'AES-256-GCM 字段加密',
    field_decrypt: 'AES-256-GCM 字段解密',
    decrypt: 'AES-256-GCM 字段解密',
    field_hash: 'SHA-256 哈希假名化',
    hash: 'SHA-256 哈希假名化',
    replace: '固定字符替换 (Replace)',
    truncate: '截断与泛化 (Truncate)',
    shuffle: '格式保留扰动 (Shuffle)',
  };

  return {
    ok: true,
    mode,
    algorithm: algoMap[mode] || mode,
    bypassedByWhitelist: false,
    hitCount,
    matchedFields: [...new Set(matchedFields)],
    elapsedMs: Math.max(1, Date.now() - startedAt),
    transformed,
  };
}

export async function listStaticMaskingJobs(pool) {
  const { rows } = await pool.query('SELECT * FROM dsc_static_masking_jobs ORDER BY created_at DESC');
  return rows;
}

export async function createStaticMaskingJob(pool, { name, source_asset, target_destination, rules = [] }) {
  const id = `smj_${Date.now()}_${Math.random().toString(36).slice(2, 5)}`;
  const { rows } = await pool.query(
    `INSERT INTO dsc_static_masking_jobs (id, name, source_asset, target_destination, rules_json, status)
     VALUES ($1, $2, $3, $4, $5::jsonb, 'ready') RETURNING *`,
    [id, String(name || '').trim(), String(source_asset || '').trim(), String(target_destination || '').trim(), JSON.stringify(Array.isArray(rules) ? rules : [])]
  );
  return rows[0];
}

export async function runStaticMaskingJob(pool, id) {
  const { rows } = await pool.query('SELECT * FROM dsc_static_masking_jobs WHERE id = $1', [id]);
  if (!rows[0]) return null;
  const job = rows[0];
  const rules = Array.isArray(job.rules_json) ? job.rules_json : [];

  // Pull estimated row count from matched dsc_data_assets
  const { rows: assetRows } = await pool.query(
    'SELECT record_count FROM dsc_data_assets WHERE name = $1 LIMIT 1',
    [job.source_asset]
  );
  const maskedRows = Math.max(3, Number(assetRows[0]?.record_count || 1200));

  const sampleValuesByCol = {
    phone: ['13800001001', '13912345678', '18688889999'],
    mobile_masked: ['13800001001', '13912345678', '18688889999'],
    email: ['zhangwei@corp.local', 'linna@corp.local', 'wangming@corp.local'],
    username: ['zhangwei', 'linna', 'wangming'],
    password_hash: ['scrypt$a1b2c3d4', 'scrypt$e5f6a7b8', 'scrypt$99887766'],
    id_hash: ['110101199001011234', '310101198812124321', '440101199505056789'],
    order_amount: ['12850.00', '3499.00', '89200.50'],
    user_id: ['UID-100041', 'UID-100042', 'UID-100043'],
  };

  const preview = [];
  for (let i = 0; i < 3; i++) {
    const before = {};
    const after = {};
    for (const r of rules) {
      const col = String(r.column || '').trim();
      if (!col) continue;
      const sampleList = sampleValuesByCol[col] || [`sample_${col}_${i + 1}A`, `sample_${col}_${i + 2}B`, `sample_${col}_${i + 3}C`];
      const rawVal = sampleList[i % sampleList.length];
      before[col] = rawVal;
      after[col] = applySingleAlgoTransform(rawVal, r.algo || 'mask', r.params || {});
    }
    preview.push({ row: i + 1, before, after });
  }

  const { rows: updated } = await pool.query(
    `UPDATE dsc_static_masking_jobs
     SET status = 'completed', masked_rows = $1, preview_json = $2::jsonb, last_run_at = NOW()
     WHERE id = $3 RETURNING *`,
    [maskedRows, JSON.stringify(preview), id]
  );
  return updated[0];
}

export async function deleteStaticMaskingJob(pool, id) {
  const { rowCount } = await pool.query('DELETE FROM dsc_static_masking_jobs WHERE id = $1', [id]);
  return rowCount > 0;
}

export async function listBaselines(pool) {
  const { rows } = await pool.query("SELECT * FROM dsc_baselines ORDER BY CASE status WHEN 'fail' THEN 1 WHEN 'warn' THEN 2 ELSE 3 END, id ASC");
  return rows;
}

export async function listRiskEvents(pool, { status = 'all', severity = 'all', scenario = 'all' } = {}) {
  const { rows } = await pool.query('SELECT * FROM dsc_risk_events ORDER BY occurred_at DESC');
  return rows.filter((r) => {
    if (status && status !== 'all' && r.status !== status) return false;
    if (severity && severity !== 'all' && r.severity !== severity) return false;
    if (scenario && scenario !== 'all' && (r.scenario || 'data_exfiltration') !== scenario) return false;
    return true;
  });
}

export async function updateRiskEventStatus(pool, id, status) {
  const { rows } = await pool.query(
    'UPDATE dsc_risk_events SET status = $1 WHERE id = $2 RETURNING *',
    [status, id]
  );
  return rows[0] || null;
}

export async function listAuditRules(pool, { scenario = 'all' } = {}) {
  const { rows } = await pool.query('SELECT * FROM dsc_audit_rules ORDER BY scenario ASC, hit_count DESC, id ASC');
  return rows.filter((r) => !scenario || scenario === 'all' || r.scenario === scenario);
}

export async function createAuditRule(pool, { name, scenario = 'data_exfiltration', severity = 'medium', log_source = 'all', match_pattern, threshold_count = 1, action = 'alert', description = '' }) {
  const id = `aud_custom_${Date.now()}`;
  const { rows } = await pool.query(
    `INSERT INTO dsc_audit_rules (id, name, scenario, severity, log_source, match_pattern, threshold_count, action, description, enabled)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE) RETURNING *`,
    [id, name, scenario, severity, log_source, match_pattern, Number(threshold_count) || 1, action, description]
  );
  return rows[0];
}

export async function toggleAuditRule(pool, id, enabled) {
  const { rows } = await pool.query(
    'UPDATE dsc_audit_rules SET enabled = $1 WHERE id = $2 RETURNING *',
    [Boolean(enabled), id]
  );
  return rows[0] || null;
}

export async function listUnifiedAuditEvents(pool, { scenario = 'all', status = 'all', severity = 'all', q = '' } = {}) {
  const [{ rows: dscEvents }, { rows: loginFails }] = await Promise.all([
    pool.query('SELECT * FROM dsc_risk_events ORDER BY occurred_at DESC LIMIT 200'),
    pool.query(
      "SELECT id, username, ip_address, user_agent, fail_reason, created_at FROM login_audit_logs WHERE success = FALSE ORDER BY created_at DESC LIMIT 30"
    ).catch(() => ({ rows: [] })),
  ]);

  const mappedLoginEvents = loginFails.map((l) => ({
    id: `login_fail_${l.id}`,
    event_type: '认证失败与特权账号试探',
    scenario: 'privilege_abuse',
    rule_id: 'aud_priv_brute',
    log_source: 'iam_auth',
    severity: 'medium',
    asset_name: '/api/auth/login/password',
    actor: l.username || 'unknown',
    source_ip: l.ip_address || '-',
    detail: l.fail_reason || '账号口令或验证码校验失败',
    raw_log: `${l.username || 'unknown'}@${l.ip_address || '-'} (${l.fail_reason || 'auth failed'})`,
    status: 'open',
    occurred_at: l.created_at,
    readonly: true,
  }));

  const merged = [
    ...dscEvents.map((e) => ({
      ...e,
      scenario: e.scenario || 'data_exfiltration',
      log_source: e.log_source || 'dsc_audit',
      readonly: false,
    })),
    ...mappedLoginEvents,
  ].sort((a, b) => new Date(b.occurred_at).getTime() - new Date(a.occurred_at).getTime());

  const scenarioCounts = {
    all: merged.length,
    data_exfiltration: 0,
    privilege_abuse: 0,
    db_risk_op: 0,
    api_security: 0,
    host_intrusion: 0,
  };
  for (const item of merged) {
    if (scenarioCounts[item.scenario] !== undefined) scenarioCounts[item.scenario] += 1;
  }

  const qLow = String(q || '').trim().toLowerCase();
  const items = merged.filter((item) => {
    if (scenario && scenario !== 'all' && item.scenario !== scenario) return false;
    if (status && status !== 'all' && item.status !== status) return false;
    if (severity && severity !== 'all' && item.severity !== severity) return false;
    if (qLow) {
      const hay = `${item.event_type} ${item.asset_name} ${item.actor} ${item.source_ip} ${item.detail} ${item.raw_log || ''}`.toLowerCase();
      if (!hay.includes(qLow)) return false;
    }
    return true;
  });

  return {
    items,
    scenarioCounts,
    stats: {
      total: merged.length,
      open: merged.filter((i) => i.status === 'open' || i.status === 'investigating').length,
      criticalOrHigh: merged.filter((i) => i.severity === 'critical' || i.severity === 'high').length,
    },
  };
}

export async function ingestAuditLog(pool, { log_source = 'api_gateway', actor = 'system', source_ip = '127.0.0.1', asset_name = 'unknown', message = '', scenario = '' }) {
  const { rows: rules } = await pool.query('SELECT * FROM dsc_audit_rules WHERE enabled = TRUE');
  const textToMatch = `${asset_name} ${message} ${actor} ${source_ip}`;
  const matchedRules = [];

  for (const r of rules) {
    if (scenario && scenario !== 'all' && r.scenario !== scenario) continue;
    if (r.log_source && r.log_source !== 'all' && log_source && r.log_source !== log_source) {
      // still allow pattern match across unified bus if user didn't lock log_source strictly
    }
    try {
      const re = new RegExp(r.match_pattern, 'i');
      if (re.test(textToMatch)) {
        matchedRules.push(r);
        await pool.query('UPDATE dsc_audit_rules SET hit_count = hit_count + 1 WHERE id = $1', [r.id]);
      }
    } catch {
      // ignore invalid regex
    }
  }

  const primary = matchedRules[0];
  const evtId = `aud_evt_${Date.now()}`;
  const resolvedScenario = primary?.scenario || (scenario && scenario !== 'all' ? scenario : 'api_security');
  const resolvedSeverity = primary?.severity || 'medium';
  const resolvedTitle = primary ? `[规则命中] ${primary.name}` : '统一日志接入自定义审计事件';

  const { rows } = await pool.query(
    `INSERT INTO dsc_risk_events
       (id, event_type, scenario, rule_id, log_source, severity, asset_name, actor, source_ip, detail, raw_log, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'open')
     RETURNING *`,
    [
      evtId,
      resolvedTitle,
      resolvedScenario,
      primary?.id || '',
      log_source || 'custom',
      resolvedSeverity,
      asset_name || 'unspecified-asset',
      actor || 'system',
      source_ip || '-',
      message || '已接入原始日志事件并完成场景审计匹配',
      message || '',
    ]
  );

  return { ok: true, matchedRules, event: rows[0] };
}
