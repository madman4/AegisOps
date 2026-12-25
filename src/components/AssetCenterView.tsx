import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Box,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  Copy,
  Database,
  Download,
  FileCode2,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Play,
  Plug,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Siren,
  SlidersHorizontal,
  Sparkles,
  Tag,
  Terminal,
  Trash2,
  Upload,
  Wrench,
  X,
} from 'lucide-react';
import {
  batchIngestPlatformHosts,
  batchTagPlatformAssets,
  createAssetIntegration,
  createEdrConnector,
  createPlatformDatabase,
  createPlatformHost,
  createPlatformWebsite,
  deleteAssetIntegration,
  deleteEdrConnector,
  deleteEdrHost,
  deletePlatformDatabase,
  deletePlatformHost,
  deletePlatformWebsite,
  discoverRootDomain,
  fetchAssetBusinessProfiles,
  fetchAssetIntegrations,
  fetchEdrConnectors,
  fetchEdrExposures,
  fetchEdrHostDetail,
  fetchEdrHosts,
  fetchEdrOverview,
  fetchEdrSoftware,
  fetchOrgAssetTree,
  fetchPlatformDatabases,
  fetchPlatformHosts,
  fetchPlatformWebsites,
  getHostScriptDownloadUrl,
  ingestOpenAgentHeartbeat,
  previewAutoMapHosts,
  runEdrConnector,
  scanAssetTarget,
  scanPlatformDatabase,
  scanPlatformWebsite,
  syncAssetIntegration,
  testEdrConnector,
  updatePlatformDatabase,
  updatePlatformHost,
  updatePlatformWebsite,
  uploadEdrSnapshot,
  upsertAssetBusinessProfile,
  type AssetBusinessProfile,
  type AssetCriticality,
  type AssetEnvironment,
  type AssetIntegration,
  type AssetScanResult,
  type AssetSensitivity,
  type HostApiPreviewResult,
  type PlatformDatabase,
  type PlatformHost,
  type PlatformWebsite,
} from '../api';
import {
  buildProfileLookup,
  CRITICALITY_META,
  ENVIRONMENT_META,
  resolveAssetBusinessProfile,
} from '../utils/exposureScoring';
import { AssetInventory } from './AssetInventory';
import { OrgAssetTreeView } from './OrgAssetTreeView';
import { TagTreePicker } from './TagTreePicker';
import { UnifiedAssetFabricPanel } from './UnifiedAssetFabricPanel';

interface AssetCenterViewProps {
  onHandleRisk: (number: string, archived: boolean) => void;
  onLaunchSoar: (cveId: string, title: string, severity?: 'critical' | 'high') => Promise<void> | void;
  onJumpToExposure?: () => void;
  onJumpToOpsCenter?: () => void;
  initialSearchQuery?: string;
  initialSearchNonce?: number;
  initialSystemName?: string;
}

type AssetTab = 'org_tree' | 'hosts' | 'databases' | 'containers' | 'websites' | 'ingest' | 'unified';
type HostChannel = 'all' | 'api' | 'edr' | 'script' | 'ansible' | 'manual';
type HostOnboardMode = 'api' | 'edr' | 'script' | 'ansible' | 'manual';
type IngestSubTab = 'api' | 'edr' | 'script' | 'ansible';
type ScriptKind = 'linux_sh' | 'python_205' | 'windows_ps1';
type OpenAgentType = 'osquery' | 'telegraf' | 'node_exporter' | 'wazuh' | 'zabbix' | 'salt_minion';
type GroupByField = 'none' | 'criticality' | 'business_system' | 'business_unit' | 'environment' | 'data_sensitivity';

const API_SAMPLE_PRESETS: Record<'aliyun' | 'jumpserver' | 'zh_cmdb', { label: string; json: string }> = {
  aliyun: {
    label: '阿里云 ECS 原始响应',
    json: JSON.stringify(
      {
        Instances: {
          Instance: [
            {
              InstanceName: 'ali-pay-gateway-01',
              InnerIpAddress: { IpAddress: ['10.20.1.18'] },
              PublicIpAddress: { IpAddress: ['47.100.12.88'] },
              OSName: 'Alibaba Cloud Linux 3',
              RegionId: 'cn-hangzhou',
              Tags: {
                Tag: [
                  { TagKey: 'business_system', TagValue: '核心支付网关' },
                  { TagKey: 'business_unit', TagValue: '金融科技事业部' },
                  { TagKey: 'criticality', TagValue: '核心' },
                  { TagKey: 'env', TagValue: '生产' },
                  { TagKey: 'data_sensitivity', TagValue: 'L4' },
                  { TagKey: 'owner', TagValue: '王伟' },
                ],
              },
            },
          ],
        },
      },
      null,
      2
    ),
  },
  jumpserver: {
    label: 'JumpServer 堡垒机报文',
    json: JSON.stringify(
      {
        count: 1,
        results: [
          {
            hostname: 'js-order-api-02',
            address: '10.20.2.45',
            platform: { name: 'Rocky Linux 9' },
            nodes_display: '订单中心业务线',
            labels: { system: '订单交易系统', importance: 'important', env: 'staging', owner: '李明' },
            open_ports: [22, 8080],
          },
        ],
      },
      null,
      2
    ),
  },
  zh_cmdb: {
    label: '中文 CMDB 资产报文',
    json: JSON.stringify(
      [
        {
          主机名: 'cmdb-user-db-01',
          内网IP: '10.20.5.12',
          操作系统: 'CentOS 7.9',
          厂商: '自建IDC',
          业务线: '会员中心',
          业务系统: '统一账号平台',
          重要程度: '核心',
          部署环境: '生产',
          数据密级: '绝密',
          负责人: '陈刚',
          开放端口: '22,5432',
        },
      ],
      null,
      2
    ),
  },
};

const DB_KEYWORDS = ['postgres', 'mysql', 'mariadb', 'redis', 'mongo', 'clickhouse', 'elastic', 'oracle', 'mssql', 'sqlite'];
const WEB_KEYWORDS = ['nginx', 'apache', 'tomcat', 'httpd', 'iis', 'caddy', 'node', 'next', 'spring', 'jetty', 'gunicorn', 'uvicorn', 'fastapi', 'express'];
const CONTAINER_KEYWORDS = ['docker', 'containerd', 'kube', 'podman', 'runc'];

const OPEN_AGENT_TEMPLATES: Record<OpenAgentType, { label: string; desc: string; port: string }> = {
  osquery: { label: 'osquery / FleetDM Agent', desc: '通过 osqueryd 定时上报主机 OS、进程、监听端口与已安装软件包', port: '22,80,443' },
  telegraf: { label: 'InfluxData Telegraf Agent', desc: '轻量级指标与主机指纹采集 Agent，支持 HTTP Webhook 直报', port: '9100,8086' },
  node_exporter: { label: 'Prometheus Node Exporter', desc: '开源主机硬件、操作系统与容器节点指标暴露与纳管', port: '9100' },
  wazuh: { label: 'Wazuh / OSSEC HIDS Agent', desc: '开源主机安全 Agent 上报 FIM、软件包清单与运行时进程', port: '1514,1515' },
  zabbix: { label: 'Zabbix Agent 2', desc: '企业广泛部署的开源监控 Agent，联动同步主机清单与端口状态', port: '10050' },
  salt_minion: { label: 'SaltStack Minion / Ansible Pull', desc: '开源自动化运维与配置管理节点，周期性推送资产 Grains 快照', port: '4505,4506' },
};

const DB_DEFAULT_PORTS: Record<string, number> = {
  PostgreSQL: 5432,
  MySQL: 3306,
  Redis: 6379,
  MongoDB: 27017,
  ClickHouse: 8123,
  Oracle: 1521,
  'SQL Server': 1433,
};

function inferVendor(publisher: string | undefined, name: string | undefined): string {
  if (publisher && publisher.trim() && publisher !== '-') return publisher.trim();
  const low = (name || '').toLowerCase();
  if (low.includes('postgres')) return 'PostgreSQL Global Dev Group';
  if (low.includes('redis')) return 'Redis Ltd.';
  if (low.includes('nginx')) return 'F5 / NGINX';
  if (low.includes('tomcat') || low.includes('apache')) return 'Apache Software Foundation';
  if (low.includes('node')) return 'OpenJS Foundation';
  if (low.includes('python')) return 'Python Software Foundation';
  if (low.includes('docker')) return 'Docker Inc.';
  if (low.includes('mysql')) return 'Oracle / MySQL';
  if (low.includes('openssl')) return 'OpenSSL Project';
  if (low.includes('glibc') || low.includes('gnu')) return 'GNU Project';
  if (low.includes('debian')) return 'Debian Project';
  if (low.includes('alpine')) return 'Alpine Linux';
  return '开源 / 系统组件';
}

function classifyHostChannel(src?: string): Exclude<HostChannel, 'all'> {
  const s = String(src || '').toLowerCase();
  if (s === 'api' || s === 'cloud_api' || s === 'pam_bastion') return 'api';
  if (s === 'script') return 'script';
  if (s === 'ansible') return 'ansible';
  if (s === 'manual') return 'manual';
  return 'edr';
}

function sourceBadgeMeta(src?: string): { label: string; cls: string } {
  switch (src) {
    case 'api':
      return { label: 'API 接入', cls: 'bg-sky-50 text-sky-700 border-sky-200' };
    case 'cloud_api':
      return { label: '云平台 API', cls: 'bg-sky-50 text-sky-700 border-sky-200' };
    case 'pam_bastion':
      return { label: 'PAM / 堡垒机', cls: 'bg-purple-50 text-purple-700 border-purple-200' };
    case 'edr_client':
    case 'edr_fingerprint':
      return { label: 'EDR 客户端', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' };
    case 'open_agent':
      return { label: '开源 Agent', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' };
    case 'script':
      return { label: '脚本采集', cls: 'bg-teal-50 text-teal-700 border-teal-200' };
    case 'ansible':
      return { label: 'Ansible 批采', cls: 'bg-orange-50 text-orange-700 border-orange-200' };
    case 'manual':
      return { label: '手工录入', cls: 'bg-amber-50 text-amber-700 border-amber-200' };
    default:
      return { label: 'EDR 客户端', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' };
  }
}

export const AssetCenterView: React.FC<AssetCenterViewProps> = ({
  onLaunchSoar,
  onHandleRisk,
  onJumpToOpsCenter,
  initialSearchQuery,
  initialSearchNonce,
  initialSystemName,
}) => {
  const [tab, setTab] = useState<AssetTab>(initialSearchQuery && !initialSystemName ? 'hosts' : 'org_tree');
  const [inventory, setInventory] = useState(initialSearchNonce === undefined);
  const ledgerKind = tab === 'hosts' || tab === 'databases' || tab === 'websites' ? tab : null;
  const [hosts, setHosts] = useState<Array<Record<string, any>>>([]);
  const [platformHosts, setPlatformHosts] = useState<PlatformHost[]>([]);
  const [platformDbs, setPlatformDbs] = useState<PlatformDatabase[]>([]);
  const [platformWebs, setPlatformWebs] = useState<PlatformWebsite[]>([]);
  const [orgCounts, setOrgCounts] = useState<{ deptCount: number; sysCount: number }>({ deptCount: 0, sysCount: 0 });
  const [integrations, setIntegrations] = useState<AssetIntegration[]>([]);
  const [businessProfiles, setBusinessProfiles] = useState<AssetBusinessProfile[]>([]);
  const [criticalityFilter, setCriticalityFilter] = useState<'all' | AssetCriticality>('all');
  const [editingProfile, setEditingProfile] = useState<{
    kind: 'host' | 'database' | 'website';
    id?: string;
    asset_key: string;
    hostname: string;
    ip_address: string;
    business_unit: string;
    business_system: string;
    criticality: AssetCriticality;
    environment: AssetEnvironment;
    data_sensitivity: AssetSensitivity;
    owner: string;
    business_owner: string;
    tags: string[];
  } | null>(null);

  // Batch multi-tag selection state across Host / Database / Website tabs
  const [selectedAssetMap, setSelectedAssetMap] = useState<
    Record<
      string,
      {
        kind: 'host' | 'database' | 'website';
        id?: string;
        asset_key: string;
        hostname: string;
        ip_address: string;
        business_unit: string;
        business_system: string;
        criticality: AssetCriticality;
        environment: AssetEnvironment;
        data_sensitivity: AssetSensitivity;
        owner: string;
        existing_tags: string[];
      }
    >
  >({});
  const [batchTagModalOpen, setBatchTagModalOpen] = useState(false);
  const [batchTagMode, setBatchTagMode] = useState<'append' | 'replace'>('append');
  const [batchTagSelected, setBatchTagSelected] = useState<string[]>([]);
  const [batchTagOverride, setBatchTagOverride] = useState<{
    criticality: '' | AssetCriticality;
    environment: '' | AssetEnvironment;
    data_sensitivity: '' | AssetSensitivity;
    business_system: string;
  }>({ criticality: '', environment: '', data_sensitivity: '', business_system: '' });

  const [hostDetailsMap, setHostDetailsMap] = useState<Record<string, Record<string, any>>>({});
  const [software, setSoftware] = useState<Array<Record<string, any>>>([]);
  const [exposures, setExposures] = useState<Array<Record<string, any>>>([]);
  const [connectors, setConnectors] = useState<Array<Record<string, any>>>([]);
  const [overview, setOverview] = useState<Record<string, any> | null>(null);
  const [selectedHostDetail, setSelectedHostDetail] = useState<Record<string, any> | null>(null);

  const [dbSubView, setDbSubView] = useState<'managed' | 'discovered'>('managed');
  const [webSubView, setWebSubView] = useState<'managed' | 'discovered'>('managed');
  const [hostSourceFilter, setHostSourceFilter] = useState<HostChannel>('all');
  const [hostOnboardMode, setHostOnboardMode] = useState<HostOnboardMode>('api');
  const [ingestSubTab, setIngestSubTab] = useState<IngestSubTab>('api');
  const [scriptKind, setScriptKind] = useState<ScriptKind>('linux_sh');
  const [edrClientKind, setEdrClientKind] = useState<'aegis_edr' | 'wazuh' | 'osquery'>('aegis_edr');
  const [groupBy, setGroupBy] = useState<GroupByField>('none');
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [openActionMenuId, setOpenActionMenuId] = useState<string | null>(null);
  const [apiRawJson, setApiRawJson] = useState<string>(API_SAMPLE_PRESETS.aliyun.json);
  const [apiPreview, setApiPreview] = useState<HostApiPreviewResult | null>(null);
  const [apiPreviewError, setApiPreviewError] = useState<string | null>(null);
  const [drawerSearch, setDrawerSearch] = useState('');
  const [query, setQuery] = useState(initialSearchQuery || '');

  useEffect(() => {
    if (initialSearchNonce !== undefined) {
      setTab('hosts');
      setQuery(initialSearchQuery || '');
    }
  }, [initialSearchNonce, initialSearchQuery]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedOpenAgent, setCopiedOpenAgent] = useState(false);

  // Edit Host Modal (Basic Info)
  const [editingHost, setEditingHost] = useState<{
    _kind: 'edr' | 'platform';
    id: string;
    hostname: string;
    ip_address: string;
    public_ip: string;
    os_name: string;
    vendor: string;
    region: string;
    ports: string;
    business_unit: string;
    business_system: string;
    criticality: AssetCriticality;
    environment: AssetEnvironment;
    data_sensitivity: AssetSensitivity;
    owner: string;
    business_owner: string;
    tags: string[];
  } | null>(null);

  // Targeted Asset Detection Modal (EDR + Vuln Scanner Tool API)
  const [scanTarget, setScanTarget] = useState<{
    asset_type: 'host' | 'database' | 'container' | 'web';
    host_id?: string;
    hostname: string;
    ip_address: string;
  } | null>(null);
  const [scanMode, setScanMode] = useState<'edr' | 'scanner_api' | 'both'>('both');
  const [selectedScannerId, setSelectedScannerId] = useState('');
  const [scanRunning, setScanRunning] = useState(false);
  const [scanResult, setScanResult] = useState<AssetScanResult | null>(null);
  const [showAddScanner, setShowAddScanner] = useState(false);
  const [scannerForm, setScannerForm] = useState({
    name: '',
    provider: 'nuclei',
    endpoint: '',
    auth_secret: '',
  });

  // Manual Host Form
  const [hostFormOpen, setHostFormOpen] = useState(false);
  const [hostForm, setHostForm] = useState({
    hostname: '',
    ip_address: '',
    public_ip: '',
    os_name: 'Ubuntu 22.04 LTS',
    vendor: '自建 / IDC',
    region: 'cn-east-1',
    business_unit: '核心业务线',
    business_system: '默认业务系统',
    criticality: 'important' as AssetCriticality,
    environment: 'prod' as AssetEnvironment,
    data_sensitivity: 'L2' as AssetSensitivity,
    owner: '于灏',
    ports: '22,80,443',
  });

  // Manual / API Database Form
  const [dbFormOpen, setDbFormOpen] = useState(false);
  const [dbForm, setDbForm] = useState({
    name: '',
    engine: 'PostgreSQL',
    version: '16',
    host: '',
    port: 5432,
    business_unit: '数据中心',
    business_system: '核心数据服务',
    criticality: 'core' as AssetCriticality,
    environment: 'prod' as AssetEnvironment,
    data_sensitivity: 'L3' as AssetSensitivity,
    owner: 'DBA团队',
  });

  // Website Discovery & Manual Domain/IP Form
  const [rootDomainInput, setRootDomainInput] = useState('');
  const [customSubdomains, setCustomSubdomains] = useState('');
  const [webFormOpen, setWebFormOpen] = useState(false);
  const [webForm, setWebForm] = useState({
    target: '',
    protocol: 'https',
    port: 443,
    business_unit: 'Web业务线',
    business_system: '门户与Web应用',
    criticality: 'important' as AssetCriticality,
    environment: 'prod' as AssetEnvironment,
    data_sensitivity: 'L2' as AssetSensitivity,
    owner: '安全运营',
  });

  // Open-Source Agent Onboarding
  const [openAgentType, setOpenAgentType] = useState<OpenAgentType>('osquery');

  // Ansible / EDR Connector Form
  const [connForm, setConnForm] = useState({
    name: '',
    kind: 'ansible_ssh',
    hosts: '',
    ssh_user: 'root',
    ssh_port: 22,
    ssh_password: '',
    api_url: '',
  });

  // Cloud / PAM / DB API Integration Form
  const [intForm, setIntForm] = useState({
    name: '',
    category: 'cloud_api' as 'cloud_api' | 'pam_bastion' | 'db_api',
    provider: 'aliyun_ecs',
    endpoint: '',
    region: 'cn-hangzhou',
    auth_key: '',
    auth_secret: '',
  });

  const showToast = (msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 5000);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, hs, sw, ex, cn, pHosts, pDbs, pWebs, ints, profs, orgTree] = await Promise.all([
        fetchEdrOverview().catch(() => null),
        fetchEdrHosts().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrSoftware().catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrExposures('').catch(() => ({ items: [] } as Record<string, any>)),
        fetchEdrConnectors().catch(() => ({ items: [] } as Record<string, any>)),
        fetchPlatformHosts().catch(() => ({ items: [] as PlatformHost[] })),
        fetchPlatformDatabases().catch(() => ({ items: [] as PlatformDatabase[] })),
        fetchPlatformWebsites().catch(() => ({ items: [] as PlatformWebsite[] })),
        fetchAssetIntegrations().catch(() => ({ items: [] as AssetIntegration[] })),
        fetchAssetBusinessProfiles().catch(() => ({ items: [] as AssetBusinessProfile[] })),
        fetchOrgAssetTree().catch(() => null),
      ]);
      const hostList = hs?.items || hs?.hosts || (Array.isArray(hs) ? hs : []);
      setOverview(ov);
      setHosts(hostList);
      setSoftware(sw?.items || sw?.software || (Array.isArray(sw) ? sw : []));
      setExposures(ex?.items || ex?.exposures || (Array.isArray(ex) ? ex : []));
      setConnectors(cn?.items || cn?.connectors || (Array.isArray(cn) ? cn : []));
      setPlatformHosts(pHosts?.items || []);
      setPlatformDbs(pDbs?.items || []);
      setPlatformWebs(pWebs?.items || []);
      setIntegrations(ints?.items || []);
      setBusinessProfiles(profs?.items || []);
      if (orgTree) {
        const deptCount = (orgTree.organizations || []).reduce((acc, o) => acc + (o.departments?.length || 0), 0);
        const sysCount = orgTree.systems?.length || orgTree.compliance_summary?.total_systems || 0;
        setOrgCounts({ deptCount, sysCount });
      }

      const detailEntries = await Promise.all(
        hostList.slice(0, 40).map(async (h: Record<string, any>) => {
          const hid = String(h.id || h.host_id || h.hostname);
          const d = await fetchEdrHostDetail(hid).catch(() => null);
          return [hid, d] as const;
        })
      );
      const map: Record<string, Record<string, any>> = {};
      for (const [hid, d] of detailEntries) {
        if (d) map[hid] = d;
      }
      setHostDetailsMap(map);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (openActionMenuId) setOpenActionMenuId(null);
      else if (editingHost) setEditingHost(null);
      else if (editingProfile) setEditingProfile(null);
      else if (hostFormOpen) setHostFormOpen(false);
      else if (dbFormOpen) setDbFormOpen(false);
      else if (webFormOpen) setWebFormOpen(false);
      else if (selectedHostDetail) setSelectedHostDetail(null);
    };
    const onDocClick = () => setOpenActionMenuId(null);
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('click', onDocClick);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('click', onDocClick);
    };
  }, [openActionMenuId, editingHost, editingProfile, hostFormOpen, dbFormOpen, webFormOpen, selectedHostDetail]);

  const exposedHostIds = useMemo(() => {
    const s = new Set<string>();
    for (const e of exposures) {
      if (e.host_id) s.add(String(e.host_id));
      if (e.hostname) s.add(String(e.hostname));
    }
    return s;
  }, [exposures]);

  const componentAssets = useMemo(() => {
    const rows: Array<{
      id: string;
      hostId: string;
      hostname: string;
      ip: string;
      osName: string;
      hostKind: string;
      vendor: string;
      name: string;
      version: string;
      category: string;
      ports: string;
      pid: number | null;
      running: boolean;
      risk: boolean;
      installPath: string;
      isExposed: boolean;
      kindGroup: 'database' | 'container' | 'web' | 'other';
    }> = [];

    for (const h of hosts) {
      const hid = String(h.id || h.host_id || h.hostname);
      const detail = hostDetailsMap[hid];
      const comps: any[] = detail?.components || detail?.items || [];
      const hostInfo = detail?.host || h;
      const isExposed = exposedHostIds.has(hid) || exposedHostIds.has(String(hostInfo.hostname || ''));
      const hk = String(hostInfo.host_kind || h.host_kind || '');

      for (let i = 0; i < comps.length; i++) {
        const c = comps[i];
        const cname = String(c.name || c.software || '');
        const lowName = cname.toLowerCase();
        const lowCat = String(c.category || '').toLowerCase();
        if (lowCat === '主机' && lowName === 'host') continue;

        let kindGroup: 'database' | 'container' | 'web' | 'other' = 'other';
        if (hk.toLowerCase().includes('docker') || CONTAINER_KEYWORDS.some((k) => lowName.includes(k) || lowCat.includes(k))) {
          kindGroup = 'container';
        } else if (lowCat.includes('数据库') || lowCat.includes('缓存') || DB_KEYWORDS.some((k) => lowName.includes(k))) {
          kindGroup = 'database';
        } else if (lowCat.includes('web') || lowCat.includes('中间件') || WEB_KEYWORDS.some((k) => lowName.includes(k))) {
          kindGroup = 'web';
        }

        rows.push({
          id: `${hid}-${i}-${cname}`,
          hostId: hid,
          hostname: String(hostInfo.hostname || h.hostname || '-'),
          ip: String(hostInfo.ip || h.ip || h.ip_address || '-'),
          osName: String(hostInfo.os_name || h.os || '-'),
          hostKind: hk || 'Host',
          vendor: inferVendor(c.publisher, cname),
          name: cname,
          version: String(c.version || '-'),
          category: String(c.category || '-'),
          ports: String(c.ports || ''),
          pid: c.pid || null,
          running: Boolean(c.running || c.pid),
          risk: Boolean(c.risk),
          installPath: String(c.install_path || c.path || '-'),
          isExposed,
          kindGroup,
        });
      }
    }
    return rows;
  }, [hosts, hostDetailsMap, exposedHostIds]);

  const databaseAssets = useMemo(() => componentAssets.filter((r) => r.kindGroup === 'database'), [componentAssets]);
  const containerWorkloads = useMemo(() => {
    const dockerHosts = hosts.filter((h) => String(h.host_kind || '').toLowerCase().includes('docker'));
    const containerComps = componentAssets.filter((r) => r.kindGroup === 'container');
    return { dockerHosts, containerComps };
  }, [hosts, componentAssets]);
  const websiteAssets = useMemo(() => componentAssets.filter((r) => r.kindGroup === 'web'), [componentAssets]);

  const qLow = query.trim().toLowerCase();
  const profileLookup = useMemo(() => buildProfileLookup(businessProfiles), [businessProfiles]);

  // Merge EDR Hosts + Cloud/PAM/OpenAgent/Manual Hosts with Business Attributes
  const unifiedHosts = useMemo(() => {
    const edrRows = hosts.map((h) => {
      const hid = String(h.id || h.host_id || h.hostname);
      const detail = hostDetailsMap[hid];
      const hostname = String(h.hostname || '-');
      const ip = String(h.ip || h.ip_address || '-');
      const prof = resolveAssetBusinessProfile(hostname, ip, profileLookup);
      return {
        _kind: 'edr' as const,
        id: hid,
        hostname,
        ip,
        public_ip: '',
        os: String(h.os || h.os_name || '-'),
        vendor: h.os_family || inferVendor(undefined, h.os || h.os_name),
        region: h.host_kind || 'Linux Host',
        business_unit: prof.business_unit || 'EDR运行态',
        business_system: prof.business_system || '默认业务系统',
        criticality: prof.criticality,
        environment: prof.environment,
        data_sensitivity: prof.data_sensitivity,
        owner: prof.owner || 'Agent采集',
        business_owner: (prof as any).business_owner || '',
        tags: prof.tags || [],
        source_type: 'edr_fingerprint',
        ports: '',
        components: (detail?.components || detail?.items || []) as Array<Record<string, any>>,
        compCount: h.component_count ?? h.components ?? detail?.components?.length ?? 0,
        riskCount: Number(h.risk_count || 0),
        isExposed: exposedHostIds.has(hid) || exposedHostIds.has(String(h.hostname || '')),
        raw: h,
      };
    });
    const platRows = platformHosts.map((p) => {
      const prof = resolveAssetBusinessProfile(p.hostname, p.ip_address || '', profileLookup, p.business_unit);
      return {
        _kind: 'platform' as const,
        id: p.id,
        hostname: p.hostname,
        ip: p.ip_address || '-',
        public_ip: p.public_ip || '',
        os: p.os_name || '-',
        vendor: p.vendor || '自建 / 云平台',
        region: p.region || 'default',
        business_unit: p.business_unit || prof.business_unit || '核心业务线',
        business_system: p.business_system || prof.business_system || '默认业务系统',
        criticality: (p.criticality || prof.criticality || 'important') as AssetCriticality,
        environment: (p.environment || prof.environment || 'prod') as AssetEnvironment,
        data_sensitivity: (p.data_sensitivity || prof.data_sensitivity || 'L2') as AssetSensitivity,
        owner: p.owner || prof.owner || '于灏',
        business_owner: p.business_owner || (prof as any).business_owner || '',
        tags: Array.isArray(p.tags_json) && p.tags_json.length ? p.tags_json : prof.tags || [],
        source_type: p.source_type || 'manual',
        ports: p.ports || '',
        components: (Array.isArray(p.components_json) ? p.components_json : []) as Array<Record<string, any>>,
        compCount: Array.isArray(p.components_json) ? p.components_json.length : 0,
        riskCount: 0,
        isExposed: Boolean(p.public_ip),
        raw: p,
      };
    });
    const orderRank: Record<AssetCriticality, number> = { core: 0, important: 1, normal: 2, edge: 3 };
    return [...platRows, ...edrRows].sort((a, b) => (orderRank[a.criticality] ?? 9) - (orderRank[b.criticality] ?? 9));
  }, [hosts, platformHosts, hostDetailsMap, exposedHostIds, profileLookup]);

  const hostChannelCounts = useMemo(() => {
    const counts: Record<HostChannel, number> = { all: 0, api: 0, edr: 0, script: 0, ansible: 0, manual: 0 };
    for (const h of unifiedHosts) {
      counts.all += 1;
      counts[classifyHostChannel(h.source_type)] += 1;
    }
    return counts;
  }, [unifiedHosts]);

  const CRIT_SEARCH_TEXT: Record<string, string> = {
    core: 'core 核心 核心级',
    important: 'important 重要 重要级',
    normal: 'normal 一般 一般级',
    edge: 'edge 边缘 边缘级',
  };

  const ENV_SEARCH_TEXT: Record<string, string> = {
    prod: 'prod 生产 生产环境',
    staging: 'staging 预发 预发布',
    test: 'test 测试 测试环境',
    dev: 'dev 开发 开发环境',
  };

  const matchesSearchTokens = (haystack: string, rawQ: string) => {
    const tokens = rawQ.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return true;
    const low = haystack.toLowerCase();
    return tokens.every((tk) => low.includes(tk));
  };

  const allAssetTags = useMemo(() => {
    const tagCounts = new Map<string, number>();
    const addTags = (arr?: string[]) => {
      for (const t of arr || []) {
        const clean = String(t || '').trim();
        if (clean) tagCounts.set(clean, (tagCounts.get(clean) || 0) + 1);
      }
    };
    unifiedHosts.forEach((h) => addTags(h.tags));
    platformDbs.forEach((d) => {
      const prof = resolveAssetBusinessProfile(d.host, d.host, profileLookup, d.business_unit);
      addTags(Array.isArray(d.tags_json) && d.tags_json.length ? d.tags_json : prof.tags);
    });
    platformWebs.forEach((w) => {
      const prof = resolveAssetBusinessProfile(w.target, w.resolved_ip || '', profileLookup, w.business_unit);
      addTags(Array.isArray(w.tags_json) && w.tags_json.length ? w.tags_json : prof.tags);
    });
    return Array.from(tagCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 12);
  }, [unifiedHosts, platformDbs, platformWebs, profileLookup]);

  const filteredUnifiedHosts = useMemo(
    () =>
      unifiedHosts.filter((item) => {
        if (criticalityFilter !== 'all' && item.criticality !== criticalityFilter) return false;
        if (hostSourceFilter !== 'all' && classifyHostChannel(item.source_type) !== hostSourceFilter) return false;
        if (!qLow) return true;
        const compText = (item.components || [])
          .map((c: any) => `${c.name || c.software || ''} ${c.version || ''} ${c.category || ''}`)
          .join(' ');
        const haystack = [
          item.hostname,
          item.ip,
          item.public_ip,
          item.os,
          item.vendor,
          item.region,
          item.business_unit,
          item.business_system,
          item.owner,
          item.business_owner,
          item.source_type,
          item.ports,
          (item as any).status || ((item as any).online ? '在线 online' : '离线 offline'),
          item.data_sensitivity,
          CRIT_SEARCH_TEXT[item.criticality] || item.criticality,
          ENV_SEARCH_TEXT[item.environment] || item.environment,
          (item.tags || []).join(' '),
          compText,
        ]
          .filter(Boolean)
          .join(' ');
        return matchesSearchTokens(haystack, qLow);
      }),
    [unifiedHosts, criticalityFilter, hostSourceFilter, qLow]
  );

  const filteredPlatformDbs = useMemo(
    () =>
      platformDbs.filter((d) => {
        const prof = resolveAssetBusinessProfile(d.host, d.host, profileLookup, d.business_unit);
        const crit = (d.criticality || prof.criticality) as AssetCriticality;
        if (criticalityFilter !== 'all' && crit !== criticalityFilter) return false;
        if (!qLow) return true;
        const tags = Array.isArray(d.tags_json) && d.tags_json.length ? d.tags_json : prof.tags || [];
        const haystack = [
          d.name,
          d.engine,
          d.version,
          d.host,
          d.port,
          d.business_unit || prof.business_unit,
          d.business_system || prof.business_system,
          d.owner || prof.owner,
          d.business_owner || (prof as any).business_owner,
          d.status,
          d.source_type,
          d.data_sensitivity || prof.data_sensitivity,
          CRIT_SEARCH_TEXT[crit] || crit,
          ENV_SEARCH_TEXT[d.environment || prof.environment] || d.environment || prof.environment,
          tags.join(' '),
        ]
          .filter(Boolean)
          .join(' ');
        return matchesSearchTokens(haystack, qLow);
      }),
    [platformDbs, profileLookup, criticalityFilter, qLow]
  );

  const filteredPlatformWebs = useMemo(
    () =>
      platformWebs.filter((w) => {
        const prof = resolveAssetBusinessProfile(w.target, w.resolved_ip || '', profileLookup, w.business_unit);
        const crit = (w.criticality || prof.criticality) as AssetCriticality;
        if (criticalityFilter !== 'all' && crit !== criticalityFilter) return false;
        if (!qLow) return true;
        const tags = Array.isArray(w.tags_json) && w.tags_json.length ? w.tags_json : prof.tags || [];
        const haystack = [
          w.target,
          w.root_domain,
          w.resolved_ip,
          w.title,
          w.server_header,
          w.tech_stack,
          w.http_status,
          w.status,
          w.source_type,
          w.business_unit || prof.business_unit,
          w.business_system || prof.business_system,
          w.owner || prof.owner,
          w.business_owner || (prof as any).business_owner,
          w.data_sensitivity || prof.data_sensitivity,
          CRIT_SEARCH_TEXT[crit] || crit,
          ENV_SEARCH_TEXT[w.environment || prof.environment] || w.environment || prof.environment,
          tags.join(' '),
        ]
          .filter(Boolean)
          .join(' ');
        return matchesSearchTokens(haystack, qLow);
      }),
    [platformWebs, profileLookup, criticalityFilter, qLow]
  );

  const filterComps = (list: typeof componentAssets) =>
    list.filter((r) => {
      if (!qLow) return true;
      const prof = resolveAssetBusinessProfile(r.hostname, r.ip, profileLookup);
      const haystack = [
        r.hostname,
        r.ip,
        r.vendor,
        r.name,
        r.version,
        r.category,
        r.ports,
        prof.business_unit,
        prof.business_system,
        prof.owner,
        (prof as any).business_owner,
        (prof.tags || []).join(' '),
      ]
        .filter(Boolean)
        .join(' ');
      return matchesSearchTokens(haystack, qLow);
    });

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    setBusy(true);
    try {
      const res = await uploadEdrSnapshot(f);
      await loadAll();
      showToast(`已导入资产快照「${f.name}」：新增/更新 ${res?.hosts ?? 1} 台主机指纹`);
    } catch (err: any) {
      showToast(`上传快照失败：${err?.message}`);
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const handleCreateConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!connForm.name.trim()) return;
    setBusy(true);
    try {
      const payload: Record<string, any> = { name: connForm.name.trim(), kind: connForm.kind };
      if (connForm.kind === 'ansible_ssh') {
        payload.config = {
          hosts: connForm.hosts.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
          ssh_user: connForm.ssh_user || 'root',
          ssh_port: Number(connForm.ssh_port || 22),
          ssh_password: connForm.ssh_password || '',
        };
      } else {
        payload.config = { mode: connForm.api_url.trim() ? 'pull' : 'push', url: connForm.api_url.trim() };
      }
      await createEdrConnector(payload);
      setConnForm({ name: '', kind: 'ansible_ssh', hosts: '', ssh_user: 'root', ssh_port: 22, ssh_password: '', api_url: '' });
      await loadAll();
      showToast(`已创建采集连接器「${payload.name}」`);
    } catch (err: any) {
      showToast(`创建连接器失败：${err?.message}`);
    } finally {
      setBusy(false);
    }
  };

  const hostOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080';
  const collectorCmd = `curl -fsSL "${hostOrigin}/api/asset-platform/scripts/collector_py" -o collect_server_info.py && curl -fsSL "${hostOrigin}/api/asset-platform/scripts/rules_yaml" -o services.yaml && python3 collect_server_info.py -r services.yaml --submit ${hostOrigin}/edr/api/ingest`;
  const openAgentCurl = `curl -X POST ${hostOrigin}/api/asset-platform/agents/heartbeat -H 'Content-Type: application/json' -d '{"agent_type":"${openAgentType}","hostname":"node-prod-01","ip_address":"10.18.1.25","os_name":"Ubuntu 22.04","ports":"${OPEN_AGENT_TEMPLATES[openAgentType].port}"}'`;
  const apiBatchCurl = `curl -X POST ${hostOrigin}/api/asset-platform/hosts/batch -H 'Content-Type: application/json' -d '{"source_type":"api","items":[{"hostname":"api-host-01","ip_address":"10.20.1.15","os_name":"Ubuntu 22.04","criticality":"core","business_system":"核心交易系统","ports":"22,80,443"}]}'`;
  const edrOneLiner =
    edrClientKind === 'aegis_edr'
      ? `curl -fsSL "${hostOrigin}/api/asset-platform/scripts/edr_client_sh?origin=${encodeURIComponent(hostOrigin)}" | bash`
      : collectorCmd;
  const scriptOneLiner =
    scriptKind === 'linux_sh'
      ? `curl -fsSL "${hostOrigin}/api/asset-platform/scripts/linux_sh?origin=${encodeURIComponent(hostOrigin)}" | bash`
      : scriptKind === 'windows_ps1'
      ? `irm "${hostOrigin}/api/asset-platform/scripts/windows_ps1?origin=${encodeURIComponent(hostOrigin)}" | iex`
      : collectorCmd;
  const ansibleRunCmd = `curl -fsSL -o aegisops-edr-ansible.yml "${hostOrigin}/api/asset-platform/scripts/ansible_playbook?origin=${encodeURIComponent(hostOrigin)}" && ansible-playbook -i inventory.ini aegisops-edr-ansible.yml`;

  const totalHostCount = hosts.length + platformHosts.length;
  const coreHostCount = useMemo(() => {
    const edrCore = hosts.filter((h) => resolveAssetBusinessProfile(String(h.hostname || ''), String(h.ip || ''), profileLookup).criticality === 'core').length;
    const platCore = platformHosts.filter((p) => (p.criticality || resolveAssetBusinessProfile(p.hostname, p.ip_address || '', profileLookup).criticality) === 'core').length;
    return edrCore + platCore;
  }, [hosts, platformHosts, profileLookup]);
  const onlineDbCount = useMemo(() => platformDbs.filter((d) => d.status === 'online').length, [platformDbs]);

  const buildGroups = <T,>(
    rows: T[],
    getMeta: (r: T) => { criticality: AssetCriticality; environment: AssetEnvironment; data_sensitivity: AssetSensitivity; business_system: string; business_unit: string }
  ): Array<{ key: string; label: string; badgeCls: string; items: T[] }> => {
    if (groupBy === 'none') return [{ key: '__all__', label: '', badgeCls: '', items: rows }];
    const map = new Map<string, { key: string; label: string; badgeCls: string; items: T[] }>();
    for (const r of rows) {
      const m = getMeta(r);
      let key = '';
      let label = '';
      let badgeCls = 'bg-indigo-50 text-indigo-700 border-indigo-200';
      if (groupBy === 'criticality') {
        key = m.criticality || 'important';
        const cm = CRITICALITY_META[m.criticality] || CRITICALITY_META.important;
        label = cm.label;
        badgeCls = cm.badgeCls;
      } else if (groupBy === 'environment') {
        key = m.environment || 'prod';
        const em = ENVIRONMENT_META[m.environment] || ENVIRONMENT_META.prod;
        label = em.label;
        badgeCls = em.cls;
      } else if (groupBy === 'data_sensitivity') {
        key = m.data_sensitivity || 'L2';
        label = `数据密级 ${key}`;
        badgeCls = key === 'L4' ? 'bg-rose-50 text-rose-700 border-rose-200' : key === 'L3' ? 'bg-purple-50 text-purple-700 border-purple-200' : 'bg-slate-100 text-slate-700 border-slate-200';
      } else if (groupBy === 'business_system') {
        key = m.business_system || '默认业务系统';
        label = key;
      } else {
        key = m.business_unit || '未分配业务线';
        label = key;
      }
      if (!map.has(key)) map.set(key, { key, label, badgeCls, items: [] });
      map.get(key)!.items.push(r);
    }
    const list = Array.from(map.values());
    const critOrder: Record<string, number> = { core: 0, important: 1, normal: 2, edge: 3 };
    const envOrder: Record<string, number> = { prod: 0, staging: 1, test: 2, dev: 3 };
    const sensOrder: Record<string, number> = { L4: 0, L3: 1, L2: 2, L1: 3 };
    if (groupBy === 'criticality') list.sort((a, b) => (critOrder[a.key] ?? 9) - (critOrder[b.key] ?? 9));
    else if (groupBy === 'environment') list.sort((a, b) => (envOrder[a.key] ?? 9) - (envOrder[b.key] ?? 9));
    else if (groupBy === 'data_sensitivity') list.sort((a, b) => (sensOrder[a.key] ?? 9) - (sensOrder[b.key] ?? 9));
    else list.sort((a, b) => b.items.length - a.items.length);
    return list;
  };

  const renderApiAutoMapPanel = (closeModalOnIngest: boolean) => {
    const parseJsonInput = (): any | null => {
      try {
        const parsed = JSON.parse(apiRawJson);
        setApiPreviewError(null);
        return parsed;
      } catch (err: any) {
        setApiPreviewError(`JSON 格式错误：${err?.message}`);
        return null;
      }
    };
    return (
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-semibold text-slate-500">示例报文：</span>
            {(Object.keys(API_SAMPLE_PRESETS) as Array<keyof typeof API_SAMPLE_PRESETS>).map((pk) => (
              <button
                key={pk}
                type="button"
                onClick={() => {
                  setApiRawJson(API_SAMPLE_PRESETS[pk].json);
                  setApiPreview(null);
                  setApiPreviewError(null);
                }}
                className="px-2 py-1 rounded-md border border-slate-200 bg-slate-50 hover:bg-indigo-50 hover:border-indigo-300 text-slate-700 text-[11px] font-medium cursor-pointer"
              >
                {API_SAMPLE_PRESETS[pk].label}
              </button>
            ))}
          </div>
          <span className="px-2 py-0.5 rounded bg-sky-50 text-sky-700 font-mono text-[10px] font-bold">
            POST /api/asset-platform/hosts/batch
          </span>
        </div>

        <textarea
          rows={closeModalOnIngest ? 7 : 6}
          value={apiRawJson}
          onChange={(e) => {
            setApiRawJson(e.target.value);
            setApiPreviewError(null);
          }}
          spellCheck={false}
          placeholder="粘贴任意云平台 ECS/CVM/EC2、JumpServer/PAM 或中文 CMDB 返回的原始 JSON..."
          className="w-full p-3 rounded-lg bg-slate-900 text-sky-200 font-mono text-[11px] border border-slate-700 focus:outline-none focus:border-indigo-500"
        />

        {apiPreviewError && (
          <div className="px-3 py-2 rounded-lg bg-rose-50 border border-rose-200 text-rose-700 text-[11px]">
            {apiPreviewError}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={async () => {
                const parsed = parseJsonInput();
                if (!parsed) return;
                setBusy(true);
                try {
                  const res = await previewAutoMapHosts(parsed);
                  setApiPreview(res);
                  showToast(`自动识别格式「${res.detectedSchema}」，匹配 ${res.mappings.length} 个标准字段、共 ${res.totalDetected} 台主机`);
                } catch (err: any) {
                  setApiPreviewError(err?.message || '自动解析失败');
                } finally {
                  setBusy(false);
                }
              }}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-50 border border-indigo-200 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" /> 自动解析并匹配字段
            </button>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText(apiBatchCurl);
                showToast('已复制 REST API 批量推送 Curl 示例');
              }}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 text-slate-700 hover:bg-slate-50 font-semibold cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" /> 复制 Curl
            </button>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={async () => {
              const parsed = parseJsonInput();
              if (!parsed) return;
              setBusy(true);
              try {
                const r = await batchIngestPlatformHosts(parsed);
                if (closeModalOnIngest) setHostFormOpen(false);
                setApiPreview(null);
                await loadAll();
                showToast(`API 自动解析入库成功（${r.detectedSchema || 'REST API'}）：已纳管 ${r.ingested} 台主机`);
              } catch (err: any) {
                setApiPreviewError(err?.message || '批量入库失败');
              } finally {
                setBusy(false);
              }
            }}
            className="inline-flex items-center gap-1 px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" /> 确认解析并批量入库
          </button>
        </div>

        {apiPreview && (
          <div className="rounded-xl border border-indigo-200 bg-indigo-50/40 p-3 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <span className="font-bold text-indigo-900">字段自动映射对应表</span>
              <span className="px-2 py-0.5 rounded bg-indigo-600 text-white font-mono text-[10px] font-bold">
                {apiPreview.detectedSchema} · 识别 {apiPreview.totalDetected} 台
              </span>
            </div>
            <div className="overflow-x-auto bg-white rounded-lg border border-indigo-100">
              <table className="w-full text-left text-[11px]">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-1.5 px-2.5">上游原始字段</th>
                    <th className="py-1.5 px-2.5">自动对应标准字段</th>
                    <th className="py-1.5 px-2.5">原始值示例</th>
                    <th className="py-1.5 px-2.5">标准化后入库值</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {apiPreview.mappings.map((m) => (
                    <tr key={`${m.target}-${m.sourceKey}`}>
                      <td className="py-1.5 px-2.5 font-mono text-amber-700 font-semibold">{m.sourceKey}</td>
                      <td className="py-1.5 px-2.5 font-semibold text-indigo-700">
                        {m.targetLabel} <span className="font-mono text-[10px] text-slate-400">({m.target})</span>
                      </td>
                      <td className="py-1.5 px-2.5 font-mono text-slate-500 truncate max-w-[160px]">{m.rawSample}</td>
                      <td className="py-1.5 px-2.5 font-mono font-bold text-emerald-700 truncate max-w-[160px]">{m.mappedValue}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {apiPreview.previewItems.length > 0 && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {apiPreview.previewItems.slice(0, 4).map((pv, idx) => {
                  const cm = CRITICALITY_META[(pv.criticality || 'important') as AssetCriticality] || CRITICALITY_META.important;
                  const em = ENVIRONMENT_META[(pv.environment || 'prod') as AssetEnvironment] || ENVIRONMENT_META.prod;
                  return (
                    <div key={idx} className="p-2 rounded-lg bg-white border border-slate-200/80 text-[11px] space-y-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-bold text-slate-900 truncate">{pv.hostname}</span>
                        <span className="font-mono text-slate-500">{pv.ip_address || '-'}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${cm.badgeCls}`}>{cm.label}</span>
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${em.cls}`}>{em.label}</span>
                        <span className="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 text-[10px] font-mono font-bold">{pv.data_sensitivity || 'L2'}</span>
                        <span className="text-[10px] text-slate-500 truncate">{pv.business_system} · {pv.owner}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-4">
      {notice && (
        <div className="px-4 py-2.5 rounded-xl bg-indigo-50 border border-indigo-200 text-xs text-indigo-800 flex items-center justify-between">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="text-indigo-500 hover:text-indigo-800 font-bold cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {/* Tier 1: Compact Single-Row Asset Category KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 text-xs">
        {(
          [
            {
              id: 'org_tree' as const,
              label: '应用',
              count: orgCounts.sysCount,
              sub: `部门 ${orgCounts.deptCount} / 系统 ${orgCounts.sysCount}`,
              icon: <Globe className="w-3.5 h-3.5" />,
              accent: 'text-emerald-600',
            },
            {
              id: 'hosts' as const,
              label: '主机',
              count: platformHosts.length,
              sub: `EDR ${hosts.length} · 核心 ${coreHostCount} · 暴露 ${exposedHostIds.size}`,
              icon: <Server className="w-3.5 h-3.5" />,
              accent: 'text-indigo-600',
            },
            {
              id: 'databases' as const,
              label: '数据库',
              count: platformDbs.length,
              sub: `在线 ${onlineDbCount} · 发现 ${databaseAssets.length}`,
              icon: <Database className="w-3.5 h-3.5" />,
              accent: 'text-sky-600',
            },
            {
              id: 'containers' as const,
              label: '容器负载',
              count: Math.max(containerWorkloads.dockerHosts.length, containerWorkloads.containerComps.length),
              sub: `节点 ${containerWorkloads.dockerHosts.length}`,
              icon: <Box className="w-3.5 h-3.5" />,
              accent: 'text-purple-600',
            },
            {
              id: 'ingest' as const,
              label: '采集接入',
              count: connectors.length + integrations.length,
              sub: `连接器 ${connectors.length} · 接口 ${integrations.length}`,
              icon: <Plug className="w-3.5 h-3.5" />,
              accent: 'text-amber-600',
            },
            {
              id: 'unified' as const,
              label: '资产治理',
              count: platformHosts.length + platformDbs.length + platformWebs.length,
              sub: 'UUID · 周期 · 关系',
              icon: <Layers className="w-3.5 h-3.5" />,
              accent: 'text-indigo-600',
            },
          ] as const
        ).map((card) => {
          const active = tab === card.id;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => { setTab(card.id); setInventory(true); setQuery(''); }}
              className={`text-left rounded-lg border px-2.5 py-2 transition-all cursor-pointer ${
                active
                  ? 'border-indigo-500 bg-indigo-50/50 ring-1 ring-indigo-500/20'
                  : 'border-slate-200/80 bg-white hover:border-slate-300'
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className={`inline-flex items-center gap-1 font-semibold truncate ${active ? 'text-indigo-700' : 'text-slate-700'}`}>
                  <span className={active ? 'text-indigo-600' : card.accent}>{card.icon}</span>
                  {card.label}
                </span>
                <span className="text-sm font-extrabold font-mono text-slate-900 tabular-nums shrink-0">{card.count}</span>
              </div>
              <div className="mt-0.5 text-[10px] text-slate-400 truncate">{card.sub}</div>
            </button>
          );
        })}
      </div>

      {ledgerKind && <div className="flex flex-wrap items-center gap-3 text-xs">
        <div className="flex rounded-lg bg-slate-100 p-1">
          {['资产台账', '接入与发现'].map((label, i) => <button key={label} onClick={() => setInventory(i === 0)}
            className={`rounded-md px-4 py-1.5 cursor-pointer ${inventory === (i === 0) ? 'bg-white text-indigo-700 font-semibold shadow-sm' : 'text-slate-600'}`}>{label}</button>)}
        </div>
        <span className="text-slate-500">自动发现的组件和 EDR 数据请查看「接入与发现」。</span>
      </div>}
      {tab === 'org_tree' ? (
        <OrgAssetTreeView initialSystemName={initialSystemName} onJumpToOpsCenter={onJumpToOpsCenter} />
      ) : ledgerKind && inventory ? (
        <AssetInventory key={ledgerKind} kind={ledgerKind} reload={loadAll} open={onHandleRisk}
          query={query} setQuery={setQuery} loading={loading}
          assets={ledgerKind === 'hosts' ? platformHosts : ledgerKind === 'databases' ? platformDbs : platformWebs} />
      ) : <>
      {/* Tier 2: Unified Single-Row Filter & Context Action Toolbar */}
      <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {tab !== 'ingest' && (
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索展示字段或标签（主机/IP/业务/负责人/组件/端口/标签，支持空格多条件）..."
                className="pl-8 pr-7 py-1.5 border border-slate-200 rounded-lg text-xs w-72 sm:w-96 focus:outline-none focus:border-blue-500"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          )}
          {(tab === 'hosts' || tab === 'databases' || tab === 'websites') && (
            <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
              {(
                [
                  ['all', '全部'],
                  ['core', '核心级'],
                  ['important', '重要级'],
                  ['normal', '一般级'],
                  ['edge', '边缘'],
                ] as const
              ).map(([ck, clabel]) => (
                <button
                  key={ck}
                  type="button"
                  onClick={() => setCriticalityFilter(ck)}
                  className={`px-2.5 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                    criticalityFilter === ck ? 'bg-indigo-600 text-white shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {clabel}
                </button>
              ))}
            </div>
          )}
          {(tab === 'hosts' || tab === 'databases' || tab === 'websites') && (
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-slate-200 bg-slate-50 text-[11px]">
              <Layers className="w-3.5 h-3.5 text-indigo-600 shrink-0" />
              <select
                value={groupBy}
                onChange={(e) => {
                  setGroupBy(e.target.value as GroupByField);
                  setCollapsedGroups({});
                }}
                aria-label="分组方式"
                className="bg-transparent font-semibold text-slate-700 focus:outline-none cursor-pointer"
              >
                <option value="none">不分组（平铺列表）</option>
                <option value="criticality">按业务重要性分组</option>
                <option value="business_system">按所属业务系统分组</option>
                <option value="business_unit">按所属业务线分组</option>
                <option value="environment">按部署环境分组</option>
                <option value="data_sensitivity">按数据密级分组</option>
              </select>
            </div>
          )}
          {tab === 'ingest' && (
            <span className="text-slate-600">
              统一接入 <b className="text-slate-900">云平台 API · PAM 堡垒机 · 开源公开 Agent · Ansible SSH · 只读采集脚本</b>
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(tab === 'hosts' || tab === 'databases' || tab === 'websites') && (() => {
            const selCount = Object.keys(selectedAssetMap).length;
            return (
              <button
                type="button"
                onClick={() => {
                  if (selCount === 0) {
                    showToast('请先在下方列表勾选一个或多个资产，再点击「批量打标」');
                    return;
                  }
                  setBatchTagSelected([]);
                  setBatchTagMode('append');
                  setBatchTagOverride({ criticality: '', environment: '', data_sensitivity: '', business_system: '' });
                  setBatchTagModalOpen(true);
                }}
                className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border font-semibold cursor-pointer transition-colors ${
                  selCount > 0
                    ? 'bg-emerald-600 hover:bg-emerald-700 text-white border-emerald-600 shadow-2xs'
                    : 'bg-white hover:bg-indigo-50 text-slate-700 border-slate-200 hover:border-indigo-300'
                }`}
              >
                <Tag className="w-3.5 h-3.5" />
                批量打标{selCount > 0 ? ` (${selCount})` : ''}
              </button>
            );
          })()}
          {tab === 'hosts' && (
            <button
              type="button"
              onClick={() => setHostFormOpen(true)}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 接入主机
            </button>
          )}
          {tab === 'databases' && (
            <button
              type="button"
              onClick={() => setDbFormOpen(true)}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 新增数据库
            </button>
          )}
          {tab === 'websites' && (
            <button
              type="button"
              onClick={() => setWebFormOpen(true)}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> 新增网站
            </button>
          )}
          <button
            type="button"
            onClick={loadAll}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> 刷新
          </button>
        </div>
      </div>

      {/* Quick Tag Search Strip (applies across hosts / databases / websites / components) */}
      {tab !== 'ingest' && allAssetTags.length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2 shadow-2xs flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-[11px] font-semibold text-slate-500 mr-1 inline-flex items-center gap-1 shrink-0">
            <Tag className="w-3 h-3 text-blue-700" /> 标签快筛
          </span>
          {allAssetTags.map(([tg, cnt]) => {
            const active = query.trim().toLowerCase().split(/\s+/).includes(tg.toLowerCase());
            return (
              <button
                key={tg}
                type="button"
                onClick={() => {
                  const parts = query.trim().split(/\s+/).filter(Boolean);
                  if (active) {
                    setQuery(parts.filter((p) => p.toLowerCase() !== tg.toLowerCase()).join(' '));
                  } else {
                    setQuery([...parts, tg].join(' '));
                  }
                }}
                className={`px-2 py-0.5 rounded-md border text-[11px] font-medium cursor-pointer transition-colors ${
                  active
                    ? 'bg-blue-700 text-white border-blue-700'
                    : 'bg-slate-50 text-slate-700 border-slate-200 hover:border-blue-400 hover:text-blue-700'
                }`}
              >
                #{tg} <span className="opacity-70 text-[10px]">({cnt})</span>
              </button>
            );
          })}
        </div>
      )}

      {/* TAB 1: HOSTS (Full-width Table + Quick Fingerprint Chips + Slide-Over Detail Drawer) */}
      {tab === 'hosts' && (
        <div className="space-y-3 text-xs">
          {/* Compact Clickable Top Component Fingerprints Filter Bar */}
          {software.length > 0 && (
            <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2 shadow-2xs flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-semibold text-slate-500 mr-1 shrink-0">高频组件指纹</span>
              {software.slice(0, 10).map((sw, idx) => {
                const name = String(sw.name || sw.software || '');
                const active = query.trim().toLowerCase() === name.toLowerCase();
                return (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => setQuery((prev) => (prev.trim().toLowerCase() === name.toLowerCase() ? '' : name))}
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border text-[11px] cursor-pointer transition-colors ${
                      active
                        ? 'border-indigo-500 bg-indigo-600 text-white font-semibold'
                        : 'border-slate-200 bg-slate-50 text-slate-700 hover:border-indigo-300 hover:bg-indigo-50/60'
                    }`}
                  >
                    <span>{name}</span>
                    {sw.version && <span className={`font-mono text-[10px] ${active ? 'text-indigo-100' : 'text-slate-400'}`}>{sw.version}</span>}
                    <span className={`font-mono text-[10px] font-bold ${active ? 'text-white' : 'text-indigo-600'}`}>
                      {sw.hosts ?? sw.host_count ?? 1}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-bold text-slate-900">主机资产台账 ({filteredUnifiedHosts.length})</span>
                <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
                  {(
                    [
                      ['all', '全部来源', hostChannelCounts.all],
                      ['api', 'API', hostChannelCounts.api],
                      ['edr', 'EDR客户端', hostChannelCounts.edr],
                      ['script', '脚本', hostChannelCounts.script],
                      ['ansible', 'Ansible', hostChannelCounts.ansible],
                      ['manual', '手工', hostChannelCounts.manual],
                    ] as const
                  ).map(([ch, label, cnt]) => (
                    <button
                      key={ch}
                      type="button"
                      onClick={() => setHostSourceFilter(ch)}
                      className={`px-2 py-0.5 rounded font-semibold cursor-pointer transition-colors ${
                        hostSourceFilter === ch ? 'bg-slate-900 text-white' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {label} <span className="font-mono opacity-80">{cnt}</span>
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                {(
                  [
                    ['api', 'API 接入'],
                    ['edr', 'EDR 客户端'],
                    ['script', '采集脚本'],
                    ['ansible', 'Ansible'],
                  ] as const
                ).map(([m, label]) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => {
                      setHostOnboardMode(m);
                      setHostFormOpen(true);
                    }}
                    className="px-2 py-1 rounded-md border border-indigo-200 bg-indigo-50/70 hover:bg-indigo-100 text-indigo-700 font-semibold cursor-pointer"
                  >
                    + {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2.5 pl-3 pr-1 w-8">
                      <input
                        type="checkbox"
                        checked={
                          filteredUnifiedHosts.length > 0 &&
                          filteredUnifiedHosts.every((h) => Boolean(selectedAssetMap[`host:${h._kind}:${h.id}`]))
                        }
                        onChange={(e) => {
                          const checked = e.target.checked;
                          setSelectedAssetMap((prev) => {
                            const next = { ...prev };
                            for (const h of filteredUnifiedHosts) {
                              const k = `host:${h._kind}:${h.id}`;
                              if (checked) {
                                next[k] = {
                                  kind: 'host',
                                  id: h._kind === 'platform' ? h.id : undefined,
                                  asset_key: (h.hostname !== '-' ? h.hostname : h.ip).toLowerCase(),
                                  hostname: h.hostname,
                                  ip_address: h.ip === '-' ? '' : h.ip,
                                  business_unit: h.business_unit,
                                  business_system: h.business_system,
                                  criticality: h.criticality,
                                  environment: h.environment,
                                  data_sensitivity: h.data_sensitivity,
                                  owner: h.owner,
                                  existing_tags: h.tags || [],
                                };
                              } else {
                                delete next[k];
                              }
                            }
                            return next;
                          });
                        }}
                      />
                    </th>
                    <th className="py-2.5 px-3">主机名 / IP</th>
                    <th className="py-2.5 px-3">厂商 / 系统版本</th>
                    <th className="py-2.5 px-3">业务属性 / 多标签</th>
                    <th className="py-2.5 px-3">来源与指纹</th>
                    <th className="py-2.5 px-3">风险状态</th>
                    <th className="py-2.5 px-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredUnifiedHosts.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                        当前筛选条件下暂无主机资产，点击上方「接入主机」可通过 API / EDR 客户端 / 脚本 / Ansible / 手工方式接入
                      </td>
                    </tr>
                  ) : (
                    buildGroups(filteredUnifiedHosts, (h) => h).map((grp) => {
                      const isCollapsed = Boolean(collapsedGroups[grp.key]);
                      const grpRisk = grp.items.reduce((acc, x) => acc + x.riskCount, 0);
                      return (
                        <React.Fragment key={grp.key}>
                          {groupBy !== 'none' && (
                            <tr
                              onClick={() => setCollapsedGroups((p) => ({ ...p, [grp.key]: !p[grp.key] }))}
                              className="bg-slate-50/90 hover:bg-indigo-50/50 cursor-pointer select-none"
                            >
                              <td colSpan={7} className="py-2 px-4">
                                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                                  <div className="flex items-center gap-2">
                                    {isCollapsed ? (
                                      <ChevronRight className="w-4 h-4 text-slate-500" />
                                    ) : (
                                      <ChevronDown className="w-4 h-4 text-slate-500" />
                                    )}
                                    <span className={`px-2 py-0.5 rounded border text-[11px] font-bold ${grp.badgeCls}`}>
                                      {grp.label}
                                    </span>
                                    <span className="font-mono font-bold text-slate-700">{grp.items.length} 台</span>
                                  </div>
                                  <div className="flex items-center gap-2 text-[11px] font-mono">
                                    {grpRisk > 0 && <span className="text-rose-600 font-bold">高危风险 {grpRisk}</span>}
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )}
                          {!isCollapsed && grp.items.map((item) => {
                      const srcMeta = sourceBadgeMeta(item.source_type);
                      const critMeta = CRITICALITY_META[item.criticality] || CRITICALITY_META.important;
                      const envMeta = ENVIRONMENT_META[item.environment] || ENVIRONMENT_META.prod;
                      const isSel = selectedHostDetail && String(selectedHostDetail.id || selectedHostDetail.hostname) === item.id;
                      const openDrawer = async () => {
                        setDrawerSearch('');
                        if (item._kind === 'edr') {
                          const d = hostDetailsMap[item.id] || (await fetchEdrHostDetail(item.id).catch(() => item.raw));
                          setSelectedHostDetail({ ...d, id: item.id, hostname: item.hostname, ip: item.ip, _kind: 'edr', _row: item });
                        } else {
                          setSelectedHostDetail({
                            id: item.id,
                            hostname: item.hostname,
                            ip: item.ip,
                            components: (item.raw as PlatformHost).components_json || [],
                            host: item.raw,
                            _kind: 'platform',
                            _row: item,
                          });
                        }
                      };
                      const menuKey = `${item._kind}-${item.id}`;
                      const menuOpen = openActionMenuId === menuKey;
                      const launchHostSoar = () => {
                        onLaunchSoar(
                          '',
                          `主机资产安全处置：${item.hostname} (${item.ip})`,
                          item.isExposed || item.riskCount > 0 ? 'critical' : 'high'
                        );
                      };
                      return (
                        <tr
                          key={menuKey}
                          onClick={openDrawer}
                          className={`cursor-pointer transition-colors ${isSel ? 'bg-indigo-50/70' : 'hover:bg-slate-50/70'}`}
                        >
                          <td
                            className="py-2.5 pl-3 pr-1 w-8"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <input
                              type="checkbox"
                              checked={Boolean(selectedAssetMap[`host:${item._kind}:${item.id}`])}
                              onChange={(e) => {
                                const checked = e.target.checked;
                                const k = `host:${item._kind}:${item.id}`;
                                setSelectedAssetMap((prev) => {
                                  const next = { ...prev };
                                  if (checked) {
                                    next[k] = {
                                      kind: 'host',
                                      id: item._kind === 'platform' ? item.id : undefined,
                                      asset_key: (item.hostname !== '-' ? item.hostname : item.ip).toLowerCase(),
                                      hostname: item.hostname,
                                      ip_address: item.ip === '-' ? '' : item.ip,
                                      business_unit: item.business_unit,
                                      business_system: item.business_system,
                                      criticality: item.criticality,
                                      environment: item.environment,
                                      data_sensitivity: item.data_sensitivity,
                                      owner: item.owner,
                                      existing_tags: item.tags || [],
                                    };
                                  } else {
                                    delete next[k];
                                  }
                                  return next;
                                });
                              }}
                            />
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="font-bold text-slate-900">{item.hostname}</div>
                            <div className="font-mono text-[11px] text-slate-500">
                              {item.ip}
                              {item.public_ip && <span className="text-amber-700 ml-1">· 公网 {item.public_ip}</span>}
                            </div>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="font-semibold text-slate-800">{item.vendor}</div>
                            <div className="text-[11px] text-slate-500 font-mono">{item.os}</div>
                          </td>
                          <td className="py-2.5 px-3 space-y-1">
                            <div className="flex flex-wrap items-center gap-1">
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${critMeta.badgeCls}`}>
                                {critMeta.label}
                              </span>
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${envMeta.cls}`}>
                                {envMeta.label}
                              </span>
                              <span className="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200/70 text-[10px] font-mono font-bold">
                                {item.data_sensitivity}
                              </span>
                            </div>
                            <div className="text-[11px] text-slate-600 truncate max-w-[240px]" title={`${item.business_unit} · ${item.business_system} · 运维:${item.owner}${item.business_owner ? ` · 业务负责人:${item.business_owner}` : ''}`}>
                              {item.business_system} · 运维:{item.owner}
                              {item.business_owner && <span className="text-indigo-700 font-semibold ml-1">· 业务:{item.business_owner}</span>}
                            </div>
                            {Array.isArray(item.tags) && item.tags.length > 0 && (
                              <div className="flex flex-wrap gap-1 pt-0.5">
                                {item.tags.slice(0, 3).map((tag) => (
                                  <span
                                    key={tag}
                                    className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200/70 text-[9px] font-semibold"
                                  >
                                    <Tag className="w-2 h-2" />
                                    {tag}
                                  </span>
                                ))}
                                {item.tags.length > 3 && (
                                  <span className="text-[9px] font-mono text-slate-400">+{item.tags.length - 3}</span>
                                )}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-3 space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className={`inline-block px-2 py-0.5 rounded border text-[10px] font-semibold ${srcMeta.cls}`}>
                                {srcMeta.label}
                              </span>
                              {item.ports && (
                                <span className="font-mono text-[10px] text-amber-700 bg-amber-50 px-1.5 py-0.5 rounded">
                                  :{item.ports}
                                </span>
                              )}
                            </div>
                            <div className="flex flex-wrap items-center gap-1">
                              {item.components.slice(0, 3).map((c, idx) => (
                                <span
                                  key={idx}
                                  className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[10px] font-mono"
                                  title={`${c.name || c.software} ${c.version || ''}`}
                                >
                                  {c.name || c.software}
                                  {c.version ? <span className="text-indigo-600">{String(c.version).slice(0, 8)}</span> : null}
                                </span>
                              ))}
                              {item.compCount > 3 && (
                                <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-mono font-bold">
                                  +{item.compCount - 3}
                                </span>
                              )}
                              {item.compCount === 0 && !item.ports && (
                                <span className="text-[10px] text-slate-400">{item.business_unit}</span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex flex-wrap gap-1">
                              {item.riskCount > 0 ? (
                                <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-bold">高危 {item.riskCount}</span>
                              ) : (
                                <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">正常在线</span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1 relative">
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  openDrawer();
                                }}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 bg-white hover:border-indigo-300 hover:bg-indigo-50 text-slate-700 text-[11px] font-semibold cursor-pointer"
                              >
                                <Server className="w-3 h-3" /> 详情
                              </button>
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setOpenActionMenuId((prev) => (prev === menuKey ? null : menuKey));
                                }}
                                className="inline-flex items-center gap-0.5 px-2 py-1 rounded border border-slate-200 bg-white hover:border-indigo-300 hover:bg-indigo-50 text-slate-700 text-[11px] font-semibold cursor-pointer"
                              >
                                更多 <ChevronDown className="w-3 h-3" />
                              </button>
                              {menuOpen && (
                                <div
                                  onClick={(e) => e.stopPropagation()}
                                  className="absolute right-0 top-full mt-1 z-30 w-36 rounded-xl border border-slate-200 bg-white shadow-xl py-1 text-left text-[11px]"
                                >
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setOpenActionMenuId(null);
                                      openDrawer();
                                    }}
                                    className="w-full px-3 py-1.5 hover:bg-slate-50 text-slate-700 font-medium flex items-center gap-2 cursor-pointer"
                                  >
                                    <Server className="w-3.5 h-3.5" /> 查看详情
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setOpenActionMenuId(null);
                                      setEditingHost({
                                        _kind: item._kind,
                                        id: item.id,
                                        hostname: item.hostname === '-' ? '' : item.hostname,
                                        ip_address: item.ip === '-' ? '' : item.ip,
                                        public_ip: item.public_ip || '',
                                        os_name: item.os === '-' ? 'Linux' : item.os,
                                        vendor: item.vendor === '-' ? '' : item.vendor,
                                        region: (item.raw as any)?.region || 'local',
                                        ports: item.ports || '',
                                        business_unit: item.business_unit,
                                        business_system: item.business_system,
                                        criticality: item.criticality,
                                        environment: item.environment,
                                        data_sensitivity: item.data_sensitivity,
                                        owner: item.owner,
                                        business_owner: item.business_owner || '',
                                        tags: Array.isArray(item.tags) ? item.tags : [],
                                      });
                                    }}
                                    className="w-full px-3 py-1.5 hover:bg-slate-50 text-slate-700 font-medium flex items-center gap-2 cursor-pointer"
                                  >
                                    <Wrench className="w-3.5 h-3.5" /> 编辑
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setOpenActionMenuId(null);
                                      setScanResult(null);
                                      setShowAddScanner(false);
                                      setScanTarget({
                                        asset_type: 'host',
                                        host_id: item._kind === 'platform' ? item.id : undefined,
                                        hostname: item.hostname === '-' ? '' : item.hostname,
                                        ip_address: item.ip === '-' ? '' : item.ip,
                                      });
                                    }}
                                    className="w-full px-3 py-1.5 hover:bg-sky-50 text-sky-700 font-semibold flex items-center gap-2 cursor-pointer"
                                  >
                                    <Radar className="w-3.5 h-3.5" /> 检测
                                  </button>
                                  <div className="my-1 border-t border-slate-100" />
                                  <button
                                    type="button"
                                    onClick={async () => {
                                      setOpenActionMenuId(null);
                                      if (item._kind === 'edr') {
                                        await deleteEdrHost(item.id);
                                      } else {
                                        const delRes = await deletePlatformHost(item.id) as any;
                                        if (delRes?.acl_audit_alert?.affected_rule_count > 0) {
                                          showToast(`资产异动已触发防火墙 ACL 自动审计：发现 ${delRes.acl_audit_alert.affected_rule_count} 条策略受影响，请前往「攻击面治理 → ACL审计」核查`);
                                        }
                                      }
                                      if (selectedHostDetail?.id === item.id) setSelectedHostDetail(null);
                                      await loadAll();
                                    }}
                                    className="w-full px-3 py-1.5 hover:bg-rose-50 text-rose-600 font-medium flex items-center gap-2 cursor-pointer"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" /> 删除
                                  </button>
                                </div>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                        </React.Fragment>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: DATABASES (Sub-view switcher: Managed DBs vs Discovered Runtime DBs) */}
      {tab === 'databases' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5">
              <button
                type="button"
                onClick={() => setDbSubView('managed')}
                className={`px-3 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                  dbSubView === 'managed' ? 'bg-indigo-600 text-white shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                纳管数据库实例 ({filteredPlatformDbs.length})
              </button>
              <button
                type="button"
                onClick={() => setDbSubView('discovered')}
                className={`px-3 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                  dbSubView === 'discovered' ? 'bg-indigo-600 text-white shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                主机进程自动发现 ({filterComps(databaseAssets).length})
              </button>
            </div>
            <button
              type="button"
              onClick={() => setTab('ingest')}
              className="inline-flex items-center gap-1 text-[11px] text-indigo-600 font-semibold hover:underline cursor-pointer"
            >
              <Plug className="w-3.5 h-3.5" /> RDS / API 自动同步 →
            </button>
          </div>

          {dbSubView === 'managed' ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2.5 pl-3 pr-1 w-8">
                      <input
                        type="checkbox"
                        checked={filteredPlatformDbs.length > 0 && filteredPlatformDbs.every((d) => Boolean(selectedAssetMap[`db:${d.id}`]))}
                        onChange={(e) => {
                          const checked = e.target.checked;
                          setSelectedAssetMap((prev) => {
                            const next = { ...prev };
                            for (const d of filteredPlatformDbs) {
                              const k = `db:${d.id}`;
                              if (checked) {
                                next[k] = {
                                  kind: 'database',
                                  id: d.id,
                                  asset_key: d.host.toLowerCase(),
                                  hostname: d.name,
                                  ip_address: d.host,
                                  business_unit: d.business_unit,
                                  business_system: d.business_system || '核心数据服务',
                                  criticality: (d.criticality || 'important') as AssetCriticality,
                                  environment: (d.environment || 'prod') as AssetEnvironment,
                                  data_sensitivity: (d.data_sensitivity || 'L3') as AssetSensitivity,
                                  owner: d.owner,
                                  existing_tags: Array.isArray(d.tags_json) ? d.tags_json : [],
                                };
                              } else delete next[k];
                            }
                            return next;
                          });
                        }}
                      />
                    </th>
                    <th className="py-2.5 px-3">实例名称</th>
                    <th className="py-2.5 px-3">引擎 / 版本</th>
                    <th className="py-2.5 px-3">连接端点</th>
                    <th className="py-2.5 px-3">连通与协议探针结果</th>
                    <th className="py-2.5 px-3">业务属性 / 多标签</th>
                    <th className="py-2.5 px-4 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredPlatformDbs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                        暂无匹配的数据库实例，可点击右上角「新增数据库」添加
                      </td>
                    </tr>
                  ) : (
                    buildGroups(filteredPlatformDbs, (d) => ({
                      criticality: (d.criticality || 'important') as AssetCriticality,
                      environment: (d.environment || 'prod') as AssetEnvironment,
                      data_sensitivity: (d.data_sensitivity || 'L3') as AssetSensitivity,
                      business_system: d.business_system || '核心数据服务',
                      business_unit: d.business_unit || '数据中心',
                    })).map((grp) => {
                      const isCollapsed = Boolean(collapsedGroups[`db-${grp.key}`]);
                      return (
                        <React.Fragment key={`db-${grp.key}`}>
                          {groupBy !== 'none' && (
                            <tr
                              onClick={() => setCollapsedGroups((p) => ({ ...p, [`db-${grp.key}`]: !p[`db-${grp.key}`] }))}
                              className="bg-slate-50/90 hover:bg-indigo-50/50 cursor-pointer select-none"
                            >
                              <td colSpan={7} className="py-2 px-4">
                                <div className="flex items-center gap-2 text-xs">
                                  {isCollapsed ? <ChevronRight className="w-4 h-4 text-slate-500" /> : <ChevronDown className="w-4 h-4 text-slate-500" />}
                                  <span className={`px-2 py-0.5 rounded border text-[11px] font-bold ${grp.badgeCls}`}>{grp.label}</span>
                                  <span className="font-mono font-bold text-slate-700">{grp.items.length} 个实例</span>
                                </div>
                              </td>
                            </tr>
                          )}
                          {!isCollapsed && grp.items.map((db) => {
                      const dbCrit = (db.criticality || 'important') as AssetCriticality;
                      const dbCritMeta = CRITICALITY_META[dbCrit] || CRITICALITY_META.important;
                      const dbEnvMeta = ENVIRONMENT_META[(db.environment || 'prod') as AssetEnvironment] || ENVIRONMENT_META.prod;
                      return (
                        <tr key={db.id} className="hover:bg-slate-50/70">
                          <td className="py-2.5 pl-3 pr-1 w-8">
                            <input
                              type="checkbox"
                              checked={Boolean(selectedAssetMap[`db:${db.id}`])}
                              onChange={(e) => {
                                const checked = e.target.checked;
                                const k = `db:${db.id}`;
                                setSelectedAssetMap((prev) => {
                                  const next = { ...prev };
                                  if (checked) {
                                    next[k] = {
                                      kind: 'database',
                                      id: db.id,
                                      asset_key: db.host.toLowerCase(),
                                      hostname: db.name,
                                      ip_address: db.host,
                                      business_unit: db.business_unit,
                                      business_system: db.business_system || '核心数据服务',
                                      criticality: dbCrit,
                                      environment: (db.environment || 'prod') as AssetEnvironment,
                                      data_sensitivity: (db.data_sensitivity || 'L3') as AssetSensitivity,
                                      owner: db.owner,
                                      existing_tags: Array.isArray(db.tags_json) ? db.tags_json : [],
                                    };
                                  } else delete next[k];
                                  return next;
                                });
                              }}
                            />
                          </td>
                          <td className="py-2.5 px-3 font-bold text-slate-900">{db.name}</td>
                          <td className="py-2.5 px-3">
                            <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-semibold">{db.engine}</span>
                            {db.version && <span className="font-mono text-slate-500 ml-1.5">v{db.version}</span>}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-700">
                            {db.host}:{db.port}
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  db.status === 'online'
                                    ? 'bg-emerald-50 text-emerald-700'
                                    : db.status === 'offline'
                                    ? 'bg-rose-50 text-rose-700'
                                    : 'bg-slate-100 text-slate-600'
                                }`}
                              >
                                {db.status === 'online' ? '在线可达' : db.status === 'offline' ? '连接失败' : '待扫描'}
                              </span>
                              {db.latency_ms !== null && <span className="font-mono text-[10px] text-slate-500">{db.latency_ms}ms</span>}
                            </div>
                            {db.detected_banner && (
                              <div className="font-mono text-[10px] text-slate-500 mt-0.5 truncate max-w-xs">{db.detected_banner}</div>
                            )}
                          </td>
                          <td className="py-2.5 px-3 space-y-1">
                            <div className="flex flex-wrap items-center gap-1">
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${dbCritMeta.badgeCls}`}>
                                {dbCritMeta.label}
                              </span>
                              <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold ${dbEnvMeta.cls}`}>
                                {dbEnvMeta.label}
                              </span>
                              <span className="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200/70 text-[10px] font-mono font-bold">
                                {db.data_sensitivity || 'L3'}
                              </span>
                            </div>
                            <div className="text-[11px] text-slate-600">
                              {db.business_system || db.business_unit} · {db.owner}
                            </div>
                            {Array.isArray(db.tags_json) && db.tags_json.length > 0 && (
                              <div className="flex flex-wrap gap-1 pt-0.5">
                                {db.tags_json.slice(0, 3).map((tag) => (
                                  <span key={tag} className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200/70 text-[9px] font-semibold">
                                    <Tag className="w-2 h-2" />{tag}
                                  </span>
                                ))}
                                {db.tags_json.length > 3 && <span className="text-[9px] font-mono text-slate-400">+{db.tags_json.length - 3}</span>}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                            <button
                              type="button"
                              onClick={() =>
                                setEditingProfile({
                                  kind: 'database',
                                  id: db.id,
                                  asset_key: db.host.toLowerCase(),
                                  hostname: db.name,
                                  ip_address: db.host,
                                  business_unit: db.business_unit,
                                  business_system: db.business_system || '核心数据服务',
                                  criticality: dbCrit,
                                  environment: (db.environment || 'prod') as AssetEnvironment,
                                  data_sensitivity: (db.data_sensitivity || 'L3') as AssetSensitivity,
                                  owner: db.owner,
                                  business_owner: db.business_owner || '',
                                  tags: Array.isArray(db.tags_json) ? db.tags_json : [],
                                })
                              }
                              className="inline-flex items-center gap-0.5 px-2 py-1 rounded border border-slate-200 hover:border-indigo-300 hover:bg-indigo-50 text-indigo-700 font-semibold cursor-pointer"
                            >
                              <SlidersHorizontal className="w-3 h-3" /> 属性
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  const r = await scanPlatformDatabase(db.id);
                                  await loadAll();
                                  showToast(`数据库「${db.name}」扫描完成：${r.database.status} (${r.database.detected_banner})`);
                                } finally {
                                  setBusy(false);
                                }
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
                            >
                              <Radar className="w-3 h-3" /> 检测
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                const delRes = await deletePlatformDatabase(db.id) as any;
                                await loadAll();
                                if (delRes?.acl_audit_alert?.affected_rule_count > 0) {
                                  showToast(`数据库删除已触发 ACL 自动审计：发现 ${delRes.acl_audit_alert.affected_rule_count} 条策略受影响`);
                                }
                              }}
                              className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer align-middle"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                        </React.Fragment>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                  <tr>
                    <th className="py-2.5 px-4">厂商 (Vendor)</th>
                    <th className="py-2.5 px-3">组件名称</th>
                    <th className="py-2.5 px-3">版本</th>
                    <th className="py-2.5 px-3">所在主机 / IP</th>
                    <th className="py-2.5 px-3">监听端口</th>
                    <th className="py-2.5 px-4 text-right">应急联动</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filterComps(databaseAssets).map((r) => (
                    <tr key={r.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4 font-semibold text-slate-700">{r.vendor}</td>
                      <td className="py-2.5 px-3 font-bold text-slate-900">{r.name}</td>
                      <td className="py-2.5 px-3 font-mono font-bold text-indigo-700">{r.version}</td>
                      <td className="py-2.5 px-3 font-mono">{r.hostname} ({r.ip})</td>
                      <td className="py-2.5 px-3 font-mono text-amber-700 font-semibold">{r.ports || '-'}</td>
                      <td className="py-2.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => onLaunchSoar('', `${r.name} ${r.version} (${r.hostname}) 数据库核查`, r.isExposed ? 'critical' : 'high')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-50 text-rose-700 hover:bg-rose-100 font-semibold cursor-pointer"
                        >
                          <Siren className="w-3 h-3" /> 立案排查
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: CONTAINERS */}
      {tab === 'containers' && (
        <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden text-xs">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold text-slate-900">容器镜像 / 运行时与云原生负载 ({filterComps(containerWorkloads.containerComps).length})</span>
            <span className="text-[11px] text-indigo-600 font-mono">Docker 节点 {containerWorkloads.dockerHosts.length} 台</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                <tr>
                  <th className="py-2.5 px-4">厂商 (Vendor)</th>
                  <th className="py-2.5 px-3">组件名称</th>
                  <th className="py-2.5 px-3">精准版本</th>
                  <th className="py-2.5 px-3">所在主机 / IP</th>
                  <th className="py-2.5 px-3">分类 / 路径</th>
                  <th className="py-2.5 px-3">监听端口</th>
                  <th className="py-2.5 px-3">运行与暴露</th>
                  <th className="py-2.5 px-4 text-right">应急联动</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filterComps(containerWorkloads.containerComps).map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-semibold text-slate-700">{r.vendor}</td>
                    <td className="py-2.5 px-3 font-bold text-slate-900">{r.name}</td>
                    <td className="py-2.5 px-3 font-mono font-bold text-indigo-700">{r.version}</td>
                    <td className="py-2.5 px-3 font-mono">
                      <div className="font-semibold text-slate-800">{r.hostname}</div>
                      <div className="text-[10px] text-slate-400">{r.ip} · {r.hostKind}</div>
                    </td>
                    <td className="py-2.5 px-3 max-w-[240px]">
                      <div className="text-slate-700">{r.category}</div>
                      <div className="text-[10px] font-mono text-slate-400 truncate">{r.installPath}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-amber-700 font-semibold">{r.ports || '-'}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${r.running ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'}`}>
                        {r.running ? (r.pid ? `运行 PID ${r.pid}` : '运行中') : '静态安装'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => onLaunchSoar('', `${r.name} ${r.version} (${r.hostname}) 容器资产核查`, 'high')}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-50 text-rose-700 hover:bg-rose-100 font-semibold cursor-pointer"
                      >
                        <Siren className="w-3 h-3" /> 立案排查
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: WEBSITES (Root-Domain Discovery + Sub-view Switcher: Managed Sites vs Discovered Web Services) */}
      {tab === 'websites' && (
        <div className="space-y-4 text-xs">
          {/* Root Domain Discovery Bar */}
          <div className="bg-white rounded-xl border border-slate-200/80 p-3.5 shadow-2xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-indigo-600" />
                <span className="font-bold text-slate-900">一级域名子域自动探测</span>
                <span className="text-[11px] text-slate-400">输入一级域名批量解析子域与 HTTP/TLS 指纹</span>
              </div>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!rootDomainInput.trim()) return;
                setBusy(true);
                try {
                  const res = await discoverRootDomain({
                    root_domain: rootDomainInput.trim(),
                    custom_subdomains: customSubdomains,
                  });
                  await loadAll();
                  showToast(
                    `一级域名 ${res.root_domain} 探测完成：检测 ${res.checkedCount} 个子域候选，解析命中 ${res.resolvedCount} 个站点`
                  );
                } catch (err: any) {
                  showToast(`域名探测失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="grid grid-cols-1 md:grid-cols-12 gap-2"
            >
              <input
                required
                value={rootDomainInput}
                onChange={(e) => setRootDomainInput(e.target.value)}
                placeholder="输入一级域名 *，例如 example.com"
                className="md:col-span-4 px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <input
                value={customSubdomains}
                onChange={(e) => setCustomSubdomains(e.target.value)}
                placeholder="可选追加子域前缀（逗号分隔，如 vpn,oa,erp）"
                className="md:col-span-5 px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
              />
              <button
                type="submit"
                disabled={busy}
                className="md:col-span-3 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
              >
                <Radar className="w-3.5 h-3.5" />
                {busy ? '正在解析探测...' : '一级域名扫描探测'}
              </button>
            </form>
          </div>

          <div className="bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5">
                <button
                  type="button"
                  onClick={() => setWebSubView('managed')}
                  className={`px-3 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                    webSubView === 'managed' ? 'bg-indigo-600 text-white shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  域名与 IP 站点 ({filteredPlatformWebs.length})
                </button>
                <button
                  type="button"
                  onClick={() => setWebSubView('discovered')}
                  className={`px-3 py-1 rounded-md font-semibold cursor-pointer transition-colors ${
                    webSubView === 'discovered' ? 'bg-indigo-600 text-white shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Web 服务组件指纹 ({filterComps(websiteAssets).length})
                </button>
              </div>
              <span className="text-[11px] text-slate-400">支持 HTTP 状态、页面标题、Server 技术栈与 TLS 证书识别</span>
            </div>

            {webSubView === 'managed' ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                    <tr>
                      <th className="py-2.5 pl-3 pr-1 w-8">
                        <input
                          type="checkbox"
                          checked={filteredPlatformWebs.length > 0 && filteredPlatformWebs.every((w) => Boolean(selectedAssetMap[`web:${w.id}`]))}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            setSelectedAssetMap((prev) => {
                              const next = { ...prev };
                              for (const w of filteredPlatformWebs) {
                                const k = `web:${w.id}`;
                                if (checked) {
                                  next[k] = {
                                    kind: 'website',
                                    id: w.id,
                                    asset_key: w.target.toLowerCase(),
                                    hostname: w.target,
                                    ip_address: w.resolved_ip || '',
                                    business_unit: w.business_unit,
                                    business_system: w.business_system || '门户与Web应用',
                                    criticality: (w.criticality || 'important') as AssetCriticality,
                                    environment: (w.environment || 'prod') as AssetEnvironment,
                                    data_sensitivity: (w.data_sensitivity || 'L2') as AssetSensitivity,
                                    owner: w.owner,
                                    existing_tags: Array.isArray(w.tags_json) ? w.tags_json : [],
                                  };
                                } else delete next[k];
                              }
                              return next;
                            });
                          }}
                        />
                      </th>
                      <th className="py-2.5 px-3">站点地址 (域名 / IP)</th>
                      <th className="py-2.5 px-3">类型 / 解析IP</th>
                      <th className="py-2.5 px-3">HTTP状态 / 标题</th>
                      <th className="py-2.5 px-3">技术栈 / TLS证书</th>
                      <th className="py-2.5 px-3">业务属性 / 多标签</th>
                      <th className="py-2.5 px-4 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredPlatformWebs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                          暂无纳管网站记录，可在上方输入一级域名自动探测或点击「新增网站」录入
                        </td>
                      </tr>
                    ) : (
                      buildGroups(filteredPlatformWebs, (w) => ({
                        criticality: (w.criticality || 'important') as AssetCriticality,
                        environment: (w.environment || 'prod') as AssetEnvironment,
                        data_sensitivity: (w.data_sensitivity || 'L2') as AssetSensitivity,
                        business_system: w.business_system || '门户与Web应用',
                        business_unit: w.business_unit || 'Web业务线',
                      })).map((grp) => {
                        const isCollapsed = Boolean(collapsedGroups[`web-${grp.key}`]);
                        return (
                          <React.Fragment key={`web-${grp.key}`}>
                            {groupBy !== 'none' && (
                              <tr
                                onClick={() => setCollapsedGroups((p) => ({ ...p, [`web-${grp.key}`]: !p[`web-${grp.key}`] }))}
                                className="bg-slate-50/90 hover:bg-indigo-50/50 cursor-pointer select-none"
                              >
                                <td colSpan={7} className="py-2 px-4">
                                  <div className="flex items-center gap-2 text-xs">
                                    {isCollapsed ? <ChevronRight className="w-4 h-4 text-slate-500" /> : <ChevronDown className="w-4 h-4 text-slate-500" />}
                                    <span className={`px-2 py-0.5 rounded border text-[11px] font-bold ${grp.badgeCls}`}>{grp.label}</span>
                                    <span className="font-mono font-bold text-slate-700">{grp.items.length} 个站点</span>
                                  </div>
                                </td>
                              </tr>
                            )}
                            {!isCollapsed && grp.items.map((w) => {
                        const wCrit = (w.criticality || 'important') as AssetCriticality;
                        const wCritMeta = CRITICALITY_META[wCrit] || CRITICALITY_META.important;
                        return (
                          <tr key={w.id} className="hover:bg-slate-50/70">
                            <td className="py-2.5 pl-3 pr-1 w-8">
                              <input
                                type="checkbox"
                                checked={Boolean(selectedAssetMap[`web:${w.id}`])}
                                onChange={(e) => {
                                  const checked = e.target.checked;
                                  const k = `web:${w.id}`;
                                  setSelectedAssetMap((prev) => {
                                    const next = { ...prev };
                                    if (checked) {
                                      next[k] = {
                                        kind: 'website',
                                        id: w.id,
                                        asset_key: w.target.toLowerCase(),
                                        hostname: w.target,
                                        ip_address: w.resolved_ip || '',
                                        business_unit: w.business_unit,
                                        business_system: w.business_system || '门户与Web应用',
                                        criticality: wCrit,
                                        environment: (w.environment || 'prod') as AssetEnvironment,
                                        data_sensitivity: (w.data_sensitivity || 'L2') as AssetSensitivity,
                                        owner: w.owner,
                                        existing_tags: Array.isArray(w.tags_json) ? w.tags_json : [],
                                      };
                                    } else delete next[k];
                                    return next;
                                  });
                                }}
                              />
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="font-mono font-bold text-indigo-700">
                                {w.protocol}://{w.target}:{w.port}
                              </div>
                              {w.root_domain && <div className="text-[10px] text-slate-400">一级域名：{w.root_domain}</div>}
                            </td>
                            <td className="py-2.5 px-3">
                              <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${w.target_type === 'ip' ? 'bg-amber-50 text-amber-700' : 'bg-sky-50 text-sky-700'}`}>
                                {w.target_type === 'ip' ? 'IP站点' : '域名'}
                              </span>
                              <div className="font-mono text-[10px] text-slate-500 mt-0.5">{w.resolved_ip || '-'}</div>
                            </td>
                            <td className="py-2.5 px-3 max-w-xs">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                                  w.http_status && w.http_status < 400
                                    ? 'bg-emerald-50 text-emerald-700'
                                    : w.http_status
                                    ? 'bg-amber-50 text-amber-700'
                                    : 'bg-slate-100 text-slate-500'
                                }`}
                              >
                                {w.http_status ? `HTTP ${w.http_status}` : w.status}
                              </span>
                              <div className="text-slate-700 truncate mt-0.5">{w.title || '-'}</div>
                            </td>
                            <td className="py-2.5 px-3 max-w-xs">
                              <div className="font-mono text-[11px] text-slate-700 truncate">{w.tech_stack || w.server_header || '-'}</div>
                              {w.tls_issuer && <div className="text-[10px] text-emerald-700 truncate">TLS: {w.tls_issuer}</div>}
                            </td>
                            <td className="py-2.5 px-3 space-y-1">
                              <div className="flex flex-wrap items-center gap-1">
                                <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold ${wCritMeta.badgeCls}`}>
                                  {wCritMeta.label}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">
                                  {w.source_type === 'root_domain_discovery' ? '一级域名发现' : '手工添加'}
                                </span>
                              </div>
                              <div className="text-[10px] text-slate-500 truncate max-w-[140px]">
                                {w.business_system || w.business_unit}
                              </div>
                              {Array.isArray(w.tags_json) && w.tags_json.length > 0 && (
                                <div className="flex flex-wrap gap-1 pt-0.5">
                                  {w.tags_json.slice(0, 2).map((tag) => (
                                    <span key={tag} className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200/70 text-[9px] font-semibold">
                                      <Tag className="w-2 h-2" />{tag}
                                    </span>
                                  ))}
                                  {w.tags_json.length > 2 && <span className="text-[9px] font-mono text-slate-400">+{w.tags_json.length - 2}</span>}
                                </div>
                              )}
                            </td>
                            <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1">
                              <button
                                type="button"
                                onClick={() =>
                                  setEditingProfile({
                                    kind: 'website',
                                    id: w.id,
                                    asset_key: w.target.toLowerCase(),
                                    hostname: w.target,
                                    ip_address: w.resolved_ip || '',
                                    business_unit: w.business_unit,
                                    business_system: w.business_system || '门户与Web应用',
                                    criticality: wCrit,
                                    environment: (w.environment || 'prod') as AssetEnvironment,
                                    data_sensitivity: (w.data_sensitivity || 'L2') as AssetSensitivity,
                                    owner: w.owner,
                                    business_owner: w.business_owner || '',
                                    tags: Array.isArray(w.tags_json) ? w.tags_json : [],
                                  })
                                }
                                className="inline-flex items-center gap-0.5 px-2 py-1 rounded border border-slate-200 hover:border-indigo-300 hover:bg-indigo-50 text-indigo-700 font-semibold cursor-pointer"
                              >
                                <SlidersHorizontal className="w-3 h-3" /> 属性
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={async () => {
                                  setBusy(true);
                                  try {
                                    const r = await scanPlatformWebsite(w.id);
                                    await loadAll();
                                    showToast(`站点「${w.target}」探测完成：HTTP ${r.website.http_status || r.website.status}`);
                                  } finally {
                                    setBusy(false);
                                  }
                                }}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
                              >
                                <Radar className="w-3 h-3" /> 检测
                              </button>
                              <button
                                type="button"
                                onClick={async () => {
                                  const delRes = await deletePlatformWebsite(w.id) as any;
                                  await loadAll();
                                  if (delRes?.acl_audit_alert?.affected_rule_count > 0) {
                                    showToast(`网站删除已触发 ACL 自动审计：发现 ${delRes.acl_audit_alert.affected_rule_count} 条策略受影响`);
                                  }
                                }}
                                className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer align-middle"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                          </React.Fragment>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="bg-slate-50 text-slate-500 border-b border-slate-100">
                    <tr>
                      <th className="py-2.5 px-4">厂商 (Vendor)</th>
                      <th className="py-2.5 px-3">组件名称</th>
                      <th className="py-2.5 px-3">版本</th>
                      <th className="py-2.5 px-3">所在主机 / IP</th>
                      <th className="py-2.5 px-3">监听端口</th>
                      <th className="py-2.5 px-4 text-right">应急联动</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filterComps(websiteAssets).map((r) => (
                      <tr key={r.id} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-4 font-semibold text-slate-700">{r.vendor}</td>
                        <td className="py-2.5 px-3 font-bold text-slate-900">{r.name}</td>
                        <td className="py-2.5 px-3 font-mono font-bold text-indigo-700">{r.version}</td>
                        <td className="py-2.5 px-3 font-mono">{r.hostname} ({r.ip})</td>
                        <td className="py-2.5 px-3 font-mono text-amber-700 font-semibold">{r.ports || '-'}</td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => onLaunchSoar('', `${r.name} ${r.version} (${r.hostname}) Web资产核查`, r.isExposed ? 'critical' : 'high')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-50 text-rose-700 hover:bg-rose-100 font-semibold cursor-pointer"
                          >
                            <Siren className="w-3 h-3" /> 立案排查
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 5: STREAMLINED 4-CHANNEL INGESTION HUB (API / EDR Client & Agents / Scripts & Snapshots / Ansible) */}
      </>}
      {tab === 'unified' && <UnifiedAssetFabricPanel />}

      {tab === 'ingest' && (
        <div className="space-y-4 text-xs">
          {/* Sub-navigation across the 4 ingestion channels */}
          <div className="bg-white rounded-xl border border-slate-200/80 px-4 py-2.5 shadow-2xs flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex flex-wrap items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5 gap-0.5">
              {(
                [
                  ['api', 'API 接口对接', integrations.length, <KeyRound className="w-3.5 h-3.5" />],
                  ['edr', 'EDR 客户端 & Agent', hostChannelCounts.edr, <ShieldCheck className="w-3.5 h-3.5" />],
                  ['script', '采集脚本 & 快照', hostChannelCounts.script, <FileCode2 className="w-3.5 h-3.5" />],
                  ['ansible', 'Ansible 无代理批采', connectors.length, <HardDrive className="w-3.5 h-3.5" />],
                ] as const
              ).map(([sid, slabel, scnt, sicon]) => (
                <button
                  key={sid}
                  type="button"
                  onClick={() => setIngestSubTab(sid)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-semibold cursor-pointer transition-colors ${
                    ingestSubTab === sid ? 'bg-indigo-600 text-white shadow-2xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {sicon}
                  <span>{slabel}</span>
                  <span className={`font-mono text-[10px] px-1.5 rounded-full ${ingestSubTab === sid ? 'bg-white/20 text-white' : 'bg-white text-slate-700'}`}>
                    {scnt}
                  </span>
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => {
                setTab('hosts');
                setHostSourceFilter('all');
              }}
              className="text-[11px] font-semibold text-indigo-600 hover:underline cursor-pointer"
            >
              返回主机资产台账 ({totalHostCount}) →
            </button>
          </div>

          {/* Channel 1: API Integrations (Pull Cloud/PAM/CMDB + Batch Push API) */}
          {ingestSubTab === 'api' && (
            <div className="space-y-4">
              <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                    <Cloud className="w-4 h-4 text-sky-600" /> REST API 自动解析字段并批量接入 (Push API)
                  </span>
                  <span className="px-2 py-0.5 rounded bg-sky-50 text-sky-700 font-mono text-[10px] font-bold">支持阿里云 / 腾讯云 / AWS / JumpServer / 中文CMDB</span>
                </div>
                {renderApiAutoMapPanel(false)}
              </div>

              <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setBusy(true);
                    try {
                      await createAssetIntegration(intForm);
                      setIntForm({ name: '', category: 'cloud_api', provider: 'aliyun_ecs', endpoint: '', region: 'cn-hangzhou', auth_key: '', auth_secret: '' });
                      await loadAll();
                      showToast('已加密保存云平台 / PAM / 数据库 API 对接配置');
                    } catch (err: any) {
                      showToast(`保存对接失败：${err?.message}`);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5"
                >
                  <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                    <KeyRound className="w-4 h-4 text-purple-600" /> 云平台 API · PAM 堡垒机 · CMDB 拉取对接
                  </h3>
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={intForm.category}
                      onChange={(e) => setIntForm((p) => ({ ...p, category: e.target.value as any }))}
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
                    >
                      <option value="cloud_api">云平台主机 API</option>
                      <option value="pam_bastion">PAM / 堡垒机接口</option>
                      <option value="db_api">数据库实例 API</option>
                    </select>
                    <select
                      value={intForm.provider}
                      onChange={(e) => setIntForm((p) => ({ ...p, provider: e.target.value }))}
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-slate-50"
                    >
                      <option value="aliyun_ecs">阿里云 ECS / RDS</option>
                      <option value="tencent_cvm">腾讯云 CVM</option>
                      <option value="huawei_ecs">华为云 ECS</option>
                      <option value="aws_ec2">AWS EC2 / RDS</option>
                      <option value="jumpserver">JumpServer 堡垒机</option>
                      <option value="cyberark_pam">PAM / Bastion REST API</option>
                      <option value="custom_api">通用 CMDB / REST API</option>
                    </select>
                  </div>
                  <input
                    required
                    value={intForm.name}
                    onChange={(e) => setIntForm((p) => ({ ...p, name: e.target.value }))}
                    placeholder="对接名称 * (如 阿里云生产ECS / JumpServer堡垒机)"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg"
                  />
                  <input
                    required
                    value={intForm.endpoint}
                    onChange={(e) => setIntForm((p) => ({ ...p, endpoint: e.target.value }))}
                    placeholder="API Endpoint URL * (如 https://pam.corp.local/api/v1/assets/hosts/)"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      value={intForm.region}
                      onChange={(e) => setIntForm((p) => ({ ...p, region: e.target.value }))}
                      placeholder="Region / 租户"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      value={intForm.auth_key}
                      onChange={(e) => setIntForm((p) => ({ ...p, auth_key: e.target.value }))}
                      placeholder="AccessKey / AppID"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      type="password"
                      value={intForm.auth_secret}
                      onChange={(e) => setIntForm((p) => ({ ...p, auth_secret: e.target.value }))}
                      placeholder="Token / Secret (AES加密)"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                  <button
                    disabled={busy}
                    type="submit"
                    className="w-full py-2 rounded-lg bg-purple-600 hover:bg-purple-700 text-white font-bold cursor-pointer"
                  >
                    保存平台接口对接
                  </button>
                </form>

                <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-800">
                    已接入云平台 / PAM 堡垒机 / 数据库接口 ({integrations.length})
                  </div>
                  {integrations.length === 0 ? (
                    <div className="p-8 text-center text-slate-400">
                      暂无外部资产拉取对接，可在左侧配置云平台 API、JumpServer/PAM 堡垒机或 CMDB 接口（凭证 AES-256-GCM 加密存储）
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {integrations.map((it) => (
                        <div key={it.id} className="p-3.5 flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="font-bold text-slate-900 flex flex-wrap items-center gap-1.5">
                              <span>{it.name}</span>
                              <span className="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 text-[10px] font-mono">{it.category}</span>
                              <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-mono">{it.provider}</span>
                            </div>
                            <div className="font-mono text-[10px] text-slate-500 truncate mt-0.5">{it.endpoint}</div>
                            <div className="text-[11px] text-slate-500 mt-0.5">
                              状态：<b>{it.last_status}</b> · {it.last_message || '等待同步'} · 已同步 {it.synced_count} 项
                            </div>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  const r = await syncAssetIntegration(it.id);
                                  await loadAll();
                                  showToast(`接口「${it.name}」同步结果：${r.message}`);
                                } finally {
                                  setBusy(false);
                                }
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                            >
                              <RefreshCw className="w-3 h-3" /> 同步拉取
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                await deleteAssetIntegration(it.id);
                                await loadAll();
                              }}
                              className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Channel 2: EDR Client & Open-Source Agents */}
          {ingestSubTab === 'edr' && (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4 text-indigo-600" /> 原生 EDR 客户端 (edr/client v1.6.12 · 205规则)
                  </h3>
                  <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-bold">POST /edr/api/ingest</span>
                </div>
                <p className="text-[11px] text-slate-500">
                  自动拉取并安装 `edr/client/` 目录下的 `collect_server_info_v1.6.12_20261211.py` 与 205 条 `services.yaml` 规则（默认每 30 分钟定时上报），完整参与漏洞与资产指纹检测：
                </p>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => setEdrClientKind('aegis_edr')}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${edrClientKind === 'aegis_edr' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700'}`}
                  >
                    定时守护安装 (.sh · 205规则)
                  </button>
                  <button
                    type="button"
                    onClick={() => setEdrClientKind('wazuh')}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${edrClientKind === 'wazuh' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700'}`}
                  >
                    单次 Python 205规则直报
                  </button>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 text-indigo-300 font-mono text-[11px] break-all">
                  {edrOneLiner}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(edrOneLiner);
                      showToast('已复制原生 EDR 客户端安装命令');
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-semibold cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" /> 复制命令
                  </button>
                  <a
                    href={getHostScriptDownloadUrl('edr_client_sh', hostOrigin)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                  >
                    <Download className="w-3.5 h-3.5 text-indigo-600" /> 安装脚本 (.sh)
                  </a>
                  <a
                    href={getHostScriptDownloadUrl('collector_py', hostOrigin)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                  >
                    <Download className="w-3.5 h-3.5 text-indigo-600" /> collector_py
                  </a>
                  <a
                    href={getHostScriptDownloadUrl('rules_yaml', hostOrigin)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                  >
                    <Download className="w-3.5 h-3.5 text-indigo-600" /> rules_yaml
                  </a>
                  <a
                    href={getHostScriptDownloadUrl('collector_go', hostOrigin)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                  >
                    <Download className="w-3.5 h-3.5 text-slate-600" /> collector_go
                  </a>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const res = await ingestOpenAgentHeartbeat({
                          agent_type: 'aegis_edr',
                          source_type: 'edr_client',
                          hostname: 'edr-client-node-01',
                          ip_address: '10.18.2.30',
                          os_name: 'Rocky Linux 9.4',
                          ports: '22,80,443,9100',
                        });
                        await loadAll();
                        showToast(`EDR 客户端心跳接入成功：${res.host.hostname}`);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" /> 测试 EDR 上报
                  </button>
                </div>
              </div>

              <div className="xl:col-span-6 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                    <Activity className="w-4 h-4 text-emerald-600" /> 第三方 EDR / 开源 Agent 网关
                  </h3>
                  <span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-bold">POST /api/asset-platform/agents/heartbeat</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(Object.keys(OPEN_AGENT_TEMPLATES) as OpenAgentType[]).map((key) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setOpenAgentType(key)}
                      className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                        openAgentType === key ? 'bg-emerald-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                      }`}
                    >
                      {OPEN_AGENT_TEMPLATES[key].label}
                    </button>
                  ))}
                </div>
                <p className="text-[11px] text-slate-500">{OPEN_AGENT_TEMPLATES[openAgentType].desc}</p>
                <div className="p-2.5 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[11px] break-all">
                  {openAgentCurl}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(openAgentCurl);
                      setCopiedOpenAgent(true);
                      setTimeout(() => setCopiedOpenAgent(false), 2000);
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-semibold cursor-pointer"
                  >
                    {copiedOpenAgent ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedOpenAgent ? '已复制命令' : '复制 Agent 上报命令'}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const res = await ingestOpenAgentHeartbeat({
                          agent_type: openAgentType,
                          hostname: `${openAgentType}-node-01`,
                          ip_address: '10.18.1.25',
                          os_name: 'Ubuntu 22.04 LTS',
                          ports: OPEN_AGENT_TEMPLATES[openAgentType].port,
                        });
                        await loadAll();
                        showToast(`开源 Agent (${openAgentType}) 心跳上报成功：已纳管 ${res.host.hostname}`);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" /> 测试 Agent 心跳
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Channel 3: Collection Scripts (Linux Shell / Python 205 / Windows PowerShell + Offline Snapshot) */}
          {ingestSubTab === 'script' && (
            <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                  <Terminal className="w-4 h-4 text-teal-600" /> 复用原生 `edr/client` 205规则多端采集脚本 & 快照导入
                </h3>
                <span className="px-2 py-0.5 rounded bg-teal-50 text-teal-700 text-[10px] font-bold">统一调用 collect_server_info.py + services.yaml → /edr/api/ingest</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['linux_sh', 'Linux Shell 引导执行 (.sh)'],
                    ['python_205', 'Python 离线/直跑 (205规则)'],
                    ['windows_ps1', 'Windows PowerShell 引导 (.ps1)'],
                  ] as const
                ).map(([sk, slabel]) => (
                  <button
                    key={sk}
                    type="button"
                    onClick={() => setScriptKind(sk)}
                    className={`px-3 py-1.5 rounded-lg font-semibold cursor-pointer ${
                      scriptKind === sk ? 'bg-teal-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                    }`}
                  >
                    {slabel}
                  </button>
                ))}
              </div>
              <div className="p-3 rounded-lg bg-slate-900 text-teal-300 font-mono text-[11px] break-all">
                {scriptOneLiner}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(scriptOneLiner);
                    setCopiedCmd(true);
                    setTimeout(() => setCopiedCmd(false), 2000);
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-semibold cursor-pointer"
                >
                  {copiedCmd ? <CheckCircle2 className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedCmd ? '已复制命令' : '复制采集命令'}
                </button>
                {scriptKind !== 'python_205' && (
                  <a
                    href={getHostScriptDownloadUrl(scriptKind, hostOrigin)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                  >
                    <Download className="w-3.5 h-3.5 text-teal-600" /> 下载引导脚本 ({scriptKind === 'linux_sh' ? '.sh' : '.ps1'})
                  </a>
                )}
                <a
                  href={getHostScriptDownloadUrl('collector_py', hostOrigin)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                >
                  <Download className="w-3.5 h-3.5 text-indigo-600" /> collect_server_info.py
                </a>
                <a
                  href={getHostScriptDownloadUrl('rules_yaml', hostOrigin)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                >
                  <Download className="w-3.5 h-3.5 text-indigo-600" /> services.yaml
                </a>
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await ingestOpenAgentHeartbeat({
                        agent_type: scriptKind === 'windows_ps1' ? 'powershell_script' : 'shell_script',
                        source_type: 'script',
                        hostname: scriptKind === 'windows_ps1' ? 'win-script-01' : 'linux-script-01',
                        ip_address: '10.18.3.42',
                        os_name: scriptKind === 'windows_ps1' ? 'Windows Server 2022' : 'Debian 12',
                        ports: scriptKind === 'windows_ps1' ? '135,445,3389' : '22,80,5432',
                      });
                      await loadAll();
                      showToast(`脚本采集上报测试成功：已纳管 ${res.host.hostname}`);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-teal-600 hover:bg-teal-700 text-white font-semibold cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" /> 测试脚本上报
                </button>
                <label className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer">
                  <Upload className="w-3.5 h-3.5 text-indigo-600" />
                  导入 CSV / JSON 快照
                  <input type="file" accept=".csv,.json" onChange={handleFileUpload} className="hidden" />
                </label>
              </div>
            </div>
          )}

          {/* Channel 4: Ansible SSH Connectors & Playbook */}
          {ingestSubTab === 'ansible' && (
            <div className="space-y-4">
              <div className="bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                    <FileCode2 className="w-4 h-4 text-orange-600" /> 标准 Ansible Playbook（分发并运行 `edr/client` 205 规则采集器）
                  </span>
                  <span className="px-2 py-0.5 rounded bg-orange-50 text-orange-700 font-mono text-[10px] font-bold">aegisops-edr-ansible.yml → /edr/api/ingest</span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 text-amber-300 font-mono text-[11px] break-all">
                  {ansibleRunCmd}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(ansibleRunCmd);
                      showToast('已复制 Ansible Playbook 执行命令');
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-900 text-white font-semibold cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" /> 复制 Playbook 命令
                  </button>
                  <a
                    href={getHostScriptDownloadUrl('ansible_playbook', hostOrigin)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                  >
                    <Download className="w-3.5 h-3.5 text-orange-600" /> 下载 Playbook (aegisops-edr-ansible.yml)
                  </a>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const res = await ingestOpenAgentHeartbeat({
                          agent_type: 'ansible',
                          source_type: 'ansible',
                          hostname: 'ansible-batch-01',
                          ip_address: '10.18.4.55',
                          os_name: 'CentOS Stream 9',
                          ports: '22,8080,9090',
                        });
                        await loadAll();
                        showToast(`Ansible 上报测试成功：已纳管 ${res.host.hostname}`);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-orange-600 hover:bg-orange-700 text-white font-semibold cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" /> 测试 Ansible 上报
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
                <form onSubmit={handleCreateConnector} className="xl:col-span-5 bg-white rounded-xl border border-slate-200/80 p-4 shadow-2xs space-y-2.5">
                  <h3 className="font-bold text-slate-900 text-sm flex items-center gap-1.5">
                    <HardDrive className="w-4 h-4 text-indigo-600" /> 新增 Ansible SSH 无代理采集 / 修复连接器
                  </h3>
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      required
                      value={connForm.name}
                      onChange={(e) => setConnForm({ ...connForm, name: e.target.value })}
                      placeholder="连接器名称 *"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <select
                      value={connForm.kind}
                      onChange={(e) => setConnForm({ ...connForm, kind: e.target.value })}
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                    >
                      <option value="ansible_ssh">Ansible SSH（采集 + 修复）</option>
                      <option value="api">API 连接器（Push / Pull）</option>
                    </select>
                  </div>
                  {connForm.kind === 'ansible_ssh' ? (
                    <>
                      <textarea
                        rows={2}
                        required
                        value={connForm.hosts}
                        onChange={(e) => setConnForm({ ...connForm, hosts: e.target.value })}
                        placeholder="目标主机IP列表（逗号或换行分隔）*"
                        className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                      />
                      <div className="grid grid-cols-3 gap-2">
                        <input
                          value={connForm.ssh_user}
                          onChange={(e) => setConnForm({ ...connForm, ssh_user: e.target.value })}
                          placeholder="SSH 用户名"
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                        />
                        <input
                          type="number"
                          value={connForm.ssh_port}
                          onChange={(e) => setConnForm({ ...connForm, ssh_port: Number(e.target.value) })}
                          placeholder="端口 22"
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                        />
                        <input
                          type="password"
                          value={connForm.ssh_password}
                          onChange={(e) => setConnForm({ ...connForm, ssh_password: e.target.value })}
                          placeholder="SSH 密码（可选）"
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                        />
                      </div>
                    </>
                  ) : (
                    <input
                      value={connForm.api_url}
                      onChange={(e) => setConnForm({ ...connForm, api_url: e.target.value })}
                      placeholder="Pull API URL（留空则启用 Push 模式）"
                      className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  )}
                  <button
                    disabled={busy}
                    type="submit"
                    className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                  >
                    保存 Ansible / API 连接器
                  </button>
                </form>

                <div className="xl:col-span-7 bg-white rounded-xl border border-slate-200/80 shadow-2xs overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-100 font-bold text-slate-800">
                    已配置 Ansible SSH / 运行态采集连接器 ({connectors.length})
                  </div>
                  {connectors.length === 0 ? (
                    <div className="p-8 text-center text-slate-400">暂无 Ansible SSH 连接器，可在左侧新增目标主机 SSH 批采与漏洞修复连接器</div>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {connectors.map((c) => {
                        const cid = String(c.id);
                        return (
                          <div key={cid} className="p-3.5 flex items-center justify-between gap-2">
                            <div>
                              <div className="font-bold text-slate-900 flex items-center gap-2">
                                <span>{c.name}</span>
                                <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-mono">{c.kind}</span>
                              </div>
                              <div className="text-[11px] text-slate-500 mt-0.5">
                                状态：{c.last_status || '待执行'} · 最近采集：{c.last_run_at || '-'}
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5">
                              <button
                                disabled={busy}
                                onClick={async () => {
                                  setBusy(true);
                                  try {
                                    const r = await testEdrConnector(cid);
                                    showToast(`连接器「${c.name}」测通：${JSON.stringify(r).slice(0, 120)}`);
                                  } catch (e: any) {
                                    showToast(`测试失败：${e?.message}`);
                                  } finally {
                                    setBusy(false);
                                  }
                                }}
                                className="px-2.5 py-1 rounded border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer"
                              >
                                测试
                              </button>
                              <button
                                disabled={busy}
                                onClick={async () => {
                                  setBusy(true);
                                  try {
                                    const r = await runEdrConnector(cid);
                                    await loadAll();
                                    showToast(`连接器「${c.name}」执行完成：${JSON.stringify(r).slice(0, 120)}`);
                                  } catch (e: any) {
                                    showToast(`执行失败：${e?.message}`);
                                  } finally {
                                    setBusy(false);
                                  }
                                }}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-semibold cursor-pointer"
                              >
                                <Play className="w-3 h-3" /> 执行采集
                              </button>
                              <button
                                onClick={async () => {
                                  await deleteEdrConnector(cid);
                                  await loadAll();
                                }}
                                className="p-1 text-slate-400 hover:text-rose-600 cursor-pointer"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
      {/* Business Attributes Editor Modal */}
      {editingProfile && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
          <div className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-md overflow-hidden text-xs">
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold flex items-center gap-1.5">
                  <SlidersHorizontal className="w-4 h-4" /> 配置资产业务属性
                </h3>
                <p className="text-[11px] text-slate-300 mt-0.5 font-mono">
                  {editingProfile.hostname} {editingProfile.ip_address ? `(${editingProfile.ip_address})` : ''}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditingProfile(null)}
                className="text-slate-300 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  if (editingProfile.kind === 'host' && editingProfile.id) {
                    await updatePlatformHost(editingProfile.id, { ...editingProfile, tags_json: editingProfile.tags });
                  } else if (editingProfile.kind === 'database' && editingProfile.id) {
                    await updatePlatformDatabase(editingProfile.id, { ...editingProfile, tags_json: editingProfile.tags });
                  } else if (editingProfile.kind === 'website' && editingProfile.id) {
                    await updatePlatformWebsite(editingProfile.id, { ...editingProfile, tags_json: editingProfile.tags });
                  }
                  await upsertAssetBusinessProfile({ ...editingProfile, tags_json: editingProfile.tags });
                  const savedHost = editingProfile.hostname;
                  setEditingProfile(null);
                  await loadAll();
                  showToast(`已更新资产「${savedHost}」业务属性`);
                } catch (err: any) {
                  showToast(`保存业务属性失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="p-5 space-y-3"
            >
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">业务重要性（业务定级）</label>
                  <select
                    value={editingProfile.criticality}
                    onChange={(e) =>
                      setEditingProfile((p) => (p ? { ...p, criticality: e.target.value as AssetCriticality } : p))
                    }
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white font-semibold"
                  >
                    <option value="core">核心级 (Core · 权重1.35x)</option>
                    <option value="important">重要级 (Important · 权重1.0x)</option>
                    <option value="normal">一般级 (Normal · 权重0.72x)</option>
                    <option value="edge">边缘/测试 (Edge · 权重0.45x)</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">部署环境</label>
                  <select
                    value={editingProfile.environment}
                    onChange={(e) =>
                      setEditingProfile((p) => (p ? { ...p, environment: e.target.value as AssetEnvironment } : p))
                    }
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="prod">生产环境 (Prod)</option>
                    <option value="staging">预发环境 (Staging)</option>
                    <option value="test">测试环境 (Test)</option>
                    <option value="dev">开发环境 (Dev)</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">所属业务线</label>
                  <input
                    value={editingProfile.business_unit}
                    onChange={(e) => setEditingProfile((p) => (p ? { ...p, business_unit: e.target.value } : p))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">所属业务系统</label>
                  <input
                    value={editingProfile.business_system}
                    onChange={(e) => setEditingProfile((p) => (p ? { ...p, business_system: e.target.value } : p))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">承载数据密级</label>
                  <select
                    value={editingProfile.data_sensitivity}
                    onChange={(e) =>
                      setEditingProfile((p) => (p ? { ...p, data_sensitivity: e.target.value as AssetSensitivity } : p))
                    }
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="L4">L4 核心绝密数据</option>
                    <option value="L3">L3 高度敏感数据</option>
                    <option value="L2">L2 内部一般数据</option>
                    <option value="L1">L1 公开非敏感</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">运维/技术责任人</label>
                  <input
                    value={editingProfile.owner}
                    onChange={(e) => setEditingProfile((p) => (p ? { ...p, owner: e.target.value } : p))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">业务负责人</label>
                  <input
                    value={editingProfile.business_owner}
                    onChange={(e) => setEditingProfile((p) => (p ? { ...p, business_owner: e.target.value } : p))}
                    placeholder="填写业务侧负责人"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
              </div>
              <div className="space-y-1.5 pt-1">
                <label className="block font-semibold text-slate-700">标准业务与合规标签（支持多选树形标准）</label>
                <TagTreePicker
                  selectedTags={editingProfile.tags || []}
                  onChange={(tags) => setEditingProfile((p) => (p ? { ...p, tags } : p))}
                  maxHeightClass="max-h-44"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setEditingProfile(null)}
                  className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                >
                  {busy ? '保存中...' : '保存并联动风险评估'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Slide-Over Host Detail & Component Fingerprints Drawer */}
      {selectedHostDetail && (() => {
        const hostComps = (selectedHostDetail.components || selectedHostDetail.items || []) as Array<Record<string, any>>;
        const dq = drawerSearch.trim().toLowerCase();
        const filteredDrawerComps = dq
          ? hostComps.filter((c) => `${c.name || c.software || ''} ${c.version || ''} ${c.category || ''} ${c.ports || ''}`.toLowerCase().includes(dq))
          : hostComps;
        const row = selectedHostDetail._row;
        const resolvedProf = row || resolveAssetBusinessProfile(String(selectedHostDetail.hostname || ''), String(selectedHostDetail.ip || ''), profileLookup);
        const crit = (resolvedProf.criticality || 'important') as AssetCriticality;
        const env = (resolvedProf.environment || 'prod') as AssetEnvironment;
        const critMeta = CRITICALITY_META[crit] || CRITICALITY_META.important;
        const envMeta = ENVIRONMENT_META[env] || ENVIRONMENT_META.prod;

        return (
          <div
            className="fixed inset-0 z-40 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
            onClick={() => setSelectedHostDetail(null)}
          >
            <div
              className="w-full max-w-lg bg-white h-full shadow-2xl border-l border-slate-200 flex flex-col text-xs"
              onClick={(e) => e.stopPropagation()}
            >
              {/* Drawer Header */}
              <div className="px-5 py-4 bg-slate-900 text-white flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-indigo-400 shrink-0" />
                    <h3 className="text-sm font-bold truncate">
                      主机详情与组件指纹：{selectedHostDetail.hostname || selectedHostDetail.host?.hostname}
                    </h3>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-300">
                    {selectedHostDetail.ip}
                    {row?.os ? ` · ${row.os}` : ''}
                    {row?.vendor ? ` · ${row.vendor}` : ''}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedHostDetail(null)}
                  className="text-slate-300 hover:text-white cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Drawer Body */}
              <div className="flex-1 overflow-y-auto p-5 space-y-4">
                {/* Business Attributes Summary */}
                <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200/80 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-slate-800">业务属性与重要性</span>
                    <button
                      type="button"
                      onClick={() => {
                        setEditingProfile({
                          kind: 'host',
                          id: selectedHostDetail._kind === 'platform' ? selectedHostDetail.id : undefined,
                          asset_key: String(selectedHostDetail.hostname || selectedHostDetail.ip || '').toLowerCase(),
                          hostname: String(selectedHostDetail.hostname || '-'),
                          ip_address: selectedHostDetail.ip === '-' ? '' : String(selectedHostDetail.ip || ''),
                          business_unit: resolvedProf.business_unit || '核心业务线',
                          business_system: resolvedProf.business_system || '默认业务系统',
                          criticality: crit,
                          environment: env,
                          data_sensitivity: (resolvedProf.data_sensitivity || 'L2') as AssetSensitivity,
                          owner: resolvedProf.owner || '于灏',
                          business_owner: (resolvedProf as any).business_owner || '',
                          tags: Array.isArray(resolvedProf.tags) ? resolvedProf.tags : Array.isArray(resolvedProf.tags_json) ? resolvedProf.tags_json : [],
                        });
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-indigo-200 bg-white hover:bg-indigo-50 text-indigo-700 font-semibold cursor-pointer"
                    >
                      <SlidersHorizontal className="w-3 h-3" /> 编辑业务属性
                    </button>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className={`px-2 py-0.5 rounded border font-bold ${critMeta.badgeCls}`}>{critMeta.label}</span>
                    <span className={`px-2 py-0.5 rounded border font-semibold ${envMeta.cls}`}>{envMeta.label}</span>
                    <span className="px-2 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200 font-mono font-bold">
                      {resolvedProf.data_sensitivity || 'L2'}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 text-[11px] text-slate-600">
                    <div>
                      <div className="text-slate-400">业务系统</div>
                      <div className="font-semibold text-slate-800 truncate">{resolvedProf.business_system || '-'}</div>
                    </div>
                    <div>
                      <div className="text-slate-400">业务线</div>
                      <div className="font-semibold text-slate-800 truncate">{resolvedProf.business_unit || '-'}</div>
                    </div>
                    <div>
                      <div className="text-slate-400">运维责任人</div>
                      <div className="font-semibold text-slate-800 truncate">{resolvedProf.owner || '-'}</div>
                    </div>
                    <div>
                      <div className="text-slate-400">业务负责人</div>
                      <div className="font-semibold text-indigo-700 truncate">{(resolvedProf as any).business_owner || '未指定'}</div>
                    </div>
                  </div>
                </div>

                {/* Quick Actions */}
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      const hn = String(selectedHostDetail.hostname || '');
                      const ip = selectedHostDetail.ip === '-' ? '' : String(selectedHostDetail.ip || '');
                      const hid = selectedHostDetail._kind === 'platform' ? selectedHostDetail.id : undefined;
                      setSelectedHostDetail(null);
                      setScanResult(null);
                      setShowAddScanner(false);
                      setScanTarget({ asset_type: 'host', host_id: hid, hostname: hn, ip_address: ip });
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-sky-200 bg-sky-50 hover:bg-sky-100 text-sky-800 font-semibold cursor-pointer"
                  >
                    <Radar className="w-3.5 h-3.5" /> 安全检测
                  </button>
                </div>

                {/* Runtime Fingerprints */}
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-900">运行态组件指纹 ({hostComps.length})</span>
                    {hostComps.length > 0 && (
                      <div className="relative">
                        <Search className="w-3 h-3 text-slate-400 absolute left-2 top-1/2 -translate-y-1/2" />
                        <input
                          value={drawerSearch}
                          onChange={(e) => setDrawerSearch(e.target.value)}
                          placeholder="过滤组件..."
                          className="pl-6 pr-2 py-1 border border-slate-200 rounded-md text-[11px] w-40 focus:outline-none focus:border-indigo-500"
                        />
                      </div>
                    )}
                  </div>

                  {hostComps.length === 0 ? (
                    <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 text-slate-500 space-y-1.5">
                      <div>主机已通过平台接口或手工方式录入纳管：</div>
                      <div className="font-mono text-[11px] text-slate-700">
                        IP: {selectedHostDetail.ip} · 区域: {selectedHostDetail.host?.region || '-'} · 开放端口: {selectedHostDetail.host?.ports || '-'}
                      </div>
                      <div className="text-[11px]">如需提取进程级组件指纹，可在「采集接入」下发 Ansible SSH 或开源 Agent 任务。</div>
                    </div>
                  ) : filteredDrawerComps.length === 0 ? (
                    <div className="p-6 text-center text-slate-400">未找到匹配「{drawerSearch}」的组件</div>
                  ) : (
                    <div className="space-y-1.5">
                      {filteredDrawerComps.map((c: any, idx: number) => (
                        <div key={idx} className="p-2.5 rounded-lg border border-slate-200/70 bg-white flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-bold text-slate-900">{c.name || c.software}</span>
                              <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 font-mono text-[10px] font-bold">
                                v{c.version || '-'}
                              </span>
                              <span className="text-[10px] text-slate-500">{inferVendor(c.publisher, c.name || c.software)}</span>
                            </div>
                            <div className="text-[10px] text-slate-400 truncate mt-0.5">
                              {c.category || '-'} · {c.path || c.install_path || '-'}
                            </div>
                          </div>
                          <div className="text-right font-mono text-[10px] shrink-0">
                            <div className={c.pid ? 'text-emerald-700 font-bold' : 'text-slate-400'}>
                              {c.pid ? `PID ${c.pid}` : '已安装'}
                            </div>
                            {c.ports && <div className="text-amber-700">:{c.ports}</div>}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Modal: 5-Mode Host Onboarding (API / EDR Client / Script / Ansible / Manual) */}
      {hostFormOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
          onClick={() => setHostFormOpen(false)}
        >
          <div
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-2xl overflow-hidden text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
              <h3 className="text-sm font-bold flex items-center gap-1.5">
                <Server className="w-4 h-4 text-indigo-400" /> 接入主机资产
              </h3>
              <button type="button" onClick={() => setHostFormOpen(false)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* 5-Channel Mode Tabs */}
            <div className="px-5 pt-3 border-b border-slate-100 flex flex-wrap gap-1.5">
              {(
                [
                  ['api', 'API 接入'],
                  ['edr', 'EDR 客户端'],
                  ['script', '采集脚本'],
                  ['ansible', 'Ansible'],
                  ['manual', '手工录入'],
                ] as const
              ).map(([mk, ml]) => (
                <button
                  key={mk}
                  type="button"
                  onClick={() => setHostOnboardMode(mk)}
                  className={`px-3 py-1.5 rounded-t-lg font-semibold border-b-2 cursor-pointer transition-colors ${
                    hostOnboardMode === mk
                      ? 'border-indigo-600 text-indigo-700 bg-indigo-50/50'
                      : 'border-transparent text-slate-500 hover:text-slate-800'
                  }`}
                >
                  {ml}
                </button>
              ))}
            </div>

            {hostOnboardMode === 'api' && (
              <div className="p-5 space-y-3 max-h-[75vh] overflow-y-auto">
                <p className="text-slate-600">
                  粘贴任意外部 API 原始 JSON（阿里云 ECS / 腾讯云 CVM / AWS EC2 / JumpServer / 中文 CMDB），自动识别结构并对应平台标准字段与业务属性：
                </p>
                {renderApiAutoMapPanel(true)}
                <div className="pt-2 border-t border-slate-100 flex justify-start">
                  <button
                    type="button"
                    onClick={() => {
                      setHostFormOpen(false);
                      setTab('ingest');
                      setIngestSubTab('api');
                    }}
                    className="px-3 py-1.5 rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-700 font-semibold hover:bg-indigo-100 cursor-pointer"
                  >
                    配置云平台 / PAM 堡垒机定时 Pull API →
                  </button>
                </div>
              </div>
            )}

            {hostOnboardMode === 'edr' && (
              <div className="p-5 space-y-3">
                <p className="text-slate-600">
                  部署你 `edr/client/` 目录下的原生 v1.6.12 205 规则采集器（`collect_server_info_v1.6.12_20261211.py` + `services.yaml`），采集结果直报 `/edr/api/ingest` 参与漏洞与指纹匹配：
                </p>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => setEdrClientKind('aegis_edr')}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${edrClientKind === 'aegis_edr' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700'}`}
                  >
                    定时守护安装 (.sh · 205规则)
                  </button>
                  <button
                    type="button"
                    onClick={() => setEdrClientKind('wazuh')}
                    className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${edrClientKind === 'wazuh' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700'}`}
                  >
                    单次 Python 205规则直报
                  </button>
                </div>
                <div className="p-3 rounded-lg bg-slate-900 text-indigo-300 font-mono text-[11px] break-all">
                  {edrOneLiner}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <a
                      href={getHostScriptDownloadUrl('edr_client_sh', hostOrigin)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                    >
                      <Download className="w-3.5 h-3.5 text-indigo-600" /> 安装脚本
                    </a>
                    <a
                      href={getHostScriptDownloadUrl('collector_py', hostOrigin)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                    >
                      <Download className="w-3.5 h-3.5 text-indigo-600" /> collector_py
                    </a>
                    <a
                      href={getHostScriptDownloadUrl('rules_yaml', hostOrigin)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                    >
                      <Download className="w-3.5 h-3.5 text-indigo-600" /> services.yaml
                    </a>
                    <a
                      href={getHostScriptDownloadUrl('collector_go', hostOrigin)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                    >
                      <Download className="w-3.5 h-3.5 text-slate-600" /> collector_go
                    </a>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(edrOneLiner);
                        showToast('已复制 EDR 客户端命令');
                      }}
                      className="inline-flex items-center gap-1 px-3 py-2 rounded-lg border border-slate-200 text-slate-700 hover:bg-slate-50 font-semibold cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" /> 复制命令
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={async () => {
                        setBusy(true);
                        try {
                          const r = await ingestOpenAgentHeartbeat({
                            agent_type: 'aegis_edr',
                            source_type: 'edr_client',
                            hostname: 'edr-client-demo',
                            ip_address: '10.18.2.30',
                            os_name: 'Rocky Linux 9.4',
                            ports: '22,80,443',
                          });
                          setHostFormOpen(false);
                          await loadAll();
                          showToast(`EDR 客户端上报完成：${r.host.hostname}`);
                        } finally {
                          setBusy(false);
                        }
                      }}
                      className="inline-flex items-center gap-1 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
                    >
                      <Play className="w-3.5 h-3.5" /> 测试 EDR 上报
                    </button>
                  </div>
                </div>
              </div>
            )}

            {hostOnboardMode === 'script' && (
              <div className="p-5 space-y-3">
                <p className="text-slate-600">
                  Shell / PowerShell / Python 统一自动拉取并执行 `edr/client/` 原生 205 规则采集脚本与 `services.yaml`，将全栈指纹直接上报至 `/edr/api/ingest`：
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['linux_sh', 'Linux Shell 引导 (.sh)'],
                      ['python_205', 'Python 直跑 (205规则)'],
                      ['windows_ps1', 'Windows PowerShell (.ps1)'],
                    ] as const
                  ).map(([sk, slabel]) => (
                    <button
                      key={sk}
                      type="button"
                      onClick={() => setScriptKind(sk)}
                      className={`px-2.5 py-1 rounded-lg font-semibold cursor-pointer ${
                        scriptKind === sk ? 'bg-teal-600 text-white' : 'bg-slate-100 text-slate-700'
                      }`}
                    >
                      {slabel}
                    </button>
                  ))}
                </div>
                <div className="p-3 rounded-lg bg-slate-900 text-teal-300 font-mono text-[11px] break-all">
                  {scriptOneLiner}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {scriptKind !== 'python_205' && (
                      <a
                        href={getHostScriptDownloadUrl(scriptKind, hostOrigin)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                      >
                        <Download className="w-3.5 h-3.5 text-teal-600" /> 引导脚本
                      </a>
                    )}
                    <a
                      href={getHostScriptDownloadUrl('collector_py', hostOrigin)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                    >
                      <Download className="w-3.5 h-3.5 text-indigo-600" /> collector_py
                    </a>
                    <a
                      href={getHostScriptDownloadUrl('rules_yaml', hostOrigin)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                    >
                      <Download className="w-3.5 h-3.5 text-indigo-600" /> services.yaml
                    </a>
                    <label className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold cursor-pointer">
                      <Upload className="w-3.5 h-3.5 text-indigo-600" /> 导入快照
                      <input type="file" accept=".csv,.json" onChange={handleFileUpload} className="hidden" />
                    </label>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(scriptOneLiner);
                        showToast('已复制采集脚本命令');
                      }}
                      className="inline-flex items-center gap-1 px-3 py-2 rounded-lg border border-slate-200 text-slate-700 hover:bg-slate-50 font-semibold cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" /> 复制命令
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={async () => {
                        setBusy(true);
                        try {
                          const r = await ingestOpenAgentHeartbeat({
                            agent_type: scriptKind === 'windows_ps1' ? 'powershell_script' : 'shell_script',
                            source_type: 'script',
                            hostname: scriptKind === 'windows_ps1' ? 'win-script-demo' : 'linux-script-demo',
                            ip_address: '10.18.3.42',
                            os_name: scriptKind === 'windows_ps1' ? 'Windows Server 2022' : 'Debian 12',
                            ports: '22,80,443',
                          });
                          setHostFormOpen(false);
                          await loadAll();
                          showToast(`脚本采集上报完成：${r.host.hostname}`);
                        } finally {
                          setBusy(false);
                        }
                      }}
                      className="inline-flex items-center gap-1 px-4 py-2 rounded-lg bg-teal-600 hover:bg-teal-700 text-white font-bold cursor-pointer"
                    >
                      <Play className="w-3.5 h-3.5" /> 测试脚本上报
                    </button>
                  </div>
                </div>
              </div>
            )}

            {hostOnboardMode === 'ansible' && (
              <div className="p-5 space-y-3">
                <p className="text-slate-600">
                  标准 Ansible Playbook（<code className="font-mono text-orange-700">aegisops-edr-ansible.yml</code>）与内置 Ansible SSH 连接器均统一执行 `edr/client` 205 规则采集器并上报 `/edr/api/ingest`：
                </p>
                <div className="p-2.5 rounded-lg bg-slate-900 text-amber-300 font-mono text-[11px] break-all">
                  {ansibleRunCmd}
                </div>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await createEdrConnector({
                      name: connForm.name || `Ansible-${Date.now().toString().slice(-4)}`,
                      kind: 'ansible_ssh',
                      config: {
                        hosts: connForm.hosts.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
                        ssh_user: connForm.ssh_user || 'root',
                        ssh_port: Number(connForm.ssh_port || 22),
                        ssh_password: connForm.ssh_password || '',
                      },
                    });
                    setConnForm({ name: '', kind: 'ansible_ssh', hosts: '', ssh_user: 'root', ssh_port: 22, ssh_password: '', api_url: '' });
                    setHostFormOpen(false);
                    setTab('ingest');
                    setIngestSubTab('ansible');
                    await loadAll();
                    showToast('已创建 Ansible SSH 连接器，可执行无代理批量采集');
                  }}
                  className="pt-2 border-t border-slate-100 space-y-2.5"
                >
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      required
                      value={connForm.name}
                      onChange={(e) => setConnForm((p) => ({ ...p, name: e.target.value }))}
                      placeholder="连接器名称 * (如 生产集群SSH)"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg"
                    />
                    <input
                      value={connForm.ssh_user}
                      onChange={(e) => setConnForm((p) => ({ ...p, ssh_user: e.target.value }))}
                      placeholder="SSH 用户 (root)"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                    <input
                      type="number"
                      value={connForm.ssh_port}
                      onChange={(e) => setConnForm((p) => ({ ...p, ssh_port: Number(e.target.value) }))}
                      placeholder="端口 22"
                      className="px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </div>
                  <input
                    required
                    value={connForm.hosts}
                    onChange={(e) => setConnForm((p) => ({ ...p, hosts: e.target.value }))}
                    placeholder="目标主机 IP 列表 *（逗号分隔，如 10.18.1.10,10.18.1.11）"
                    className="w-full px-2.5 py-1.5 border border-slate-200 rounded-lg font-mono"
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <a
                      href={getHostScriptDownloadUrl('ansible_playbook', hostOrigin)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 font-semibold"
                    >
                      <Download className="w-3.5 h-3.5 text-orange-600" /> 下载 Playbook
                    </a>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            const r = await ingestOpenAgentHeartbeat({
                              agent_type: 'ansible',
                              source_type: 'ansible',
                              hostname: 'ansible-node-demo',
                              ip_address: '10.18.4.55',
                              os_name: 'CentOS Stream 9',
                              ports: '22,8080',
                            });
                            setHostFormOpen(false);
                            await loadAll();
                            showToast(`Ansible 上报测试完成：${r.host.hostname}`);
                          } finally {
                            setBusy(false);
                          }
                        }}
                        className="px-3 py-1.5 rounded-lg border border-orange-200 bg-orange-50 text-orange-700 hover:bg-orange-100 font-semibold cursor-pointer"
                      >
                        测试 Ansible 上报
                      </button>
                      <button
                        type="submit"
                        disabled={busy}
                        className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer"
                      >
                        保存 SSH 连接器
                      </button>
                    </div>
                  </div>
                </form>
              </div>
            )}

            {hostOnboardMode === 'manual' && (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  await createPlatformHost({ ...hostForm, source_type: 'manual' });
                  setHostForm({ hostname: '', ip_address: '', public_ip: '', os_name: 'Ubuntu 22.04 LTS', vendor: '自建 / IDC', region: 'cn-east-1', business_unit: '核心业务线', business_system: '默认业务系统', criticality: 'important', environment: 'prod', data_sensitivity: 'L2', owner: '于灏', ports: '22,80,443' });
                  setHostFormOpen(false);
                  await loadAll();
                  showToast('已手工补录主机资产并写入台账');
                } catch (err: any) {
                  showToast(`新增主机失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="p-5 space-y-3"
            >
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">主机名 *</label>
                  <input
                    required
                    value={hostForm.hostname}
                    onChange={(e) => setHostForm((p) => ({ ...p, hostname: e.target.value }))}
                    placeholder="如 web-prod-01"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">内网 IP</label>
                  <input
                    value={hostForm.ip_address}
                    onChange={(e) => setHostForm((p) => ({ ...p, ip_address: e.target.value }))}
                    placeholder="如 10.18.1.10"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">公网 IP（可选）</label>
                  <input
                    value={hostForm.public_ip}
                    onChange={(e) => setHostForm((p) => ({ ...p, public_ip: e.target.value }))}
                    placeholder="公网地址"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">开放端口</label>
                  <input
                    value={hostForm.ports}
                    onChange={(e) => setHostForm((p) => ({ ...p, ports: e.target.value }))}
                    placeholder="如 22,80,443"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">操作系统版本</label>
                  <input
                    value={hostForm.os_name}
                    onChange={(e) => setHostForm((p) => ({ ...p, os_name: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">云厂商 / 机房</label>
                  <input
                    value={hostForm.vendor}
                    onChange={(e) => setHostForm((p) => ({ ...p, vendor: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">业务重要性</label>
                  <select
                    value={hostForm.criticality}
                    onChange={(e) => setHostForm((p) => ({ ...p, criticality: e.target.value as AssetCriticality }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white font-semibold"
                  >
                    <option value="core">核心级</option>
                    <option value="important">重要级</option>
                    <option value="normal">一般级</option>
                    <option value="edge">边缘/测试</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">部署环境</label>
                  <select
                    value={hostForm.environment}
                    onChange={(e) => setHostForm((p) => ({ ...p, environment: e.target.value as AssetEnvironment }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="prod">生产环境</option>
                    <option value="staging">预发环境</option>
                    <option value="test">测试环境</option>
                    <option value="dev">开发环境</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">所属业务系统</label>
                  <input
                    value={hostForm.business_system}
                    onChange={(e) => setHostForm((p) => ({ ...p, business_system: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">数据密级</label>
                  <select
                    value={hostForm.data_sensitivity}
                    onChange={(e) => setHostForm((p) => ({ ...p, data_sensitivity: e.target.value as AssetSensitivity }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="L4">L4 绝密</option>
                    <option value="L3">L3 高敏</option>
                    <option value="L2">L2 内部</option>
                    <option value="L1">L1 公开</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">所属业务线</label>
                  <input
                    value={hostForm.business_unit}
                    onChange={(e) => setHostForm((p) => ({ ...p, business_unit: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">责任人</label>
                  <input
                    value={hostForm.owner}
                    onChange={(e) => setHostForm((p) => ({ ...p, owner: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setHostFormOpen(false)}
                  className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                >
                  确认入库
                </button>
              </div>
            </form>
            )}
          </div>
        </div>
      )}

      {/* Modal: Create Database */}
      {dbFormOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
          onClick={() => setDbFormOpen(false)}
        >
          <div
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
              <h3 className="text-sm font-bold flex items-center gap-1.5">
                <Database className="w-4 h-4 text-sky-400" /> 新增数据库资产
              </h3>
              <button type="button" onClick={() => setDbFormOpen(false)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  const res = await createPlatformDatabase({ ...dbForm, source_type: 'manual' });
                  await scanPlatformDatabase(res.database.id).catch(() => null);
                  setDbForm({
                    name: '',
                    engine: 'PostgreSQL',
                    version: '16',
                    host: '',
                    port: 5432,
                    business_unit: '数据中心',
                    business_system: '',
                    criticality: 'important',
                    environment: 'prod',
                    data_sensitivity: 'L3',
                    owner: 'DBA团队',
                  });
                  setDbFormOpen(false);
                  await loadAll();
                  showToast('已添加数据库实例并完成首次连通性与协议探测');
                } catch (err: any) {
                  showToast(`添加数据库失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="p-5 space-y-3"
            >
              <div className="grid grid-cols-2 gap-3">
                <div className="col-span-2">
                  <label className="block font-semibold text-slate-700 mb-1">实例名称 *</label>
                  <input
                    required
                    value={dbForm.name}
                    onChange={(e) => setDbForm((p) => ({ ...p, name: e.target.value }))}
                    placeholder="如 核心交易主库"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">数据库引擎</label>
                  <select
                    value={dbForm.engine}
                    onChange={(e) => {
                      const eng = e.target.value;
                      setDbForm((p) => ({ ...p, engine: eng, port: DB_DEFAULT_PORTS[eng] || p.port }));
                    }}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    {Object.keys(DB_DEFAULT_PORTS).map((eng) => (
                      <option key={eng} value={eng}>
                        {eng}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">版本</label>
                  <input
                    value={dbForm.version}
                    onChange={(e) => setDbForm((p) => ({ ...p, version: e.target.value }))}
                    placeholder="如 16.4"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">主机 IP / 域名 *</label>
                  <input
                    required
                    value={dbForm.host}
                    onChange={(e) => setDbForm((p) => ({ ...p, host: e.target.value }))}
                    placeholder="如 10.18.2.15"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">端口</label>
                  <input
                    type="number"
                    value={dbForm.port}
                    onChange={(e) => setDbForm((p) => ({ ...p, port: Number(e.target.value) }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">业务重要性</label>
                  <select
                    value={dbForm.criticality}
                    onChange={(e) => setDbForm((p) => ({ ...p, criticality: e.target.value as AssetCriticality }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white font-semibold"
                  >
                    <option value="core">核心级</option>
                    <option value="important">重要级</option>
                    <option value="normal">一般级</option>
                    <option value="edge">边缘/测试</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">数据密级</label>
                  <select
                    value={dbForm.data_sensitivity}
                    onChange={(e) => setDbForm((p) => ({ ...p, data_sensitivity: e.target.value as AssetSensitivity }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="L4">L4 绝密</option>
                    <option value="L3">L3 高敏</option>
                    <option value="L2">L2 内部</option>
                    <option value="L1">L1 公开</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">所属业务系统</label>
                  <input
                    value={dbForm.business_system}
                    onChange={(e) => setDbForm((p) => ({ ...p, business_system: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">所属业务域</label>
                  <input
                    value={dbForm.business_unit}
                    onChange={(e) => setDbForm((p) => ({ ...p, business_unit: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setDbFormOpen(false)}
                  className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                >
                  添加并探测
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Create Website */}
      {webFormOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
          onClick={() => setWebFormOpen(false)}
        >
          <div
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-lg overflow-hidden text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
              <h3 className="text-sm font-bold flex items-center gap-1.5">
                <Globe className="w-4 h-4 text-emerald-400" /> 新增网站资产
              </h3>
              <button type="button" onClick={() => setWebFormOpen(false)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  const res = await createPlatformWebsite({ ...webForm, source_type: 'manual' });
                  await scanPlatformWebsite(res.website.id).catch(() => null);
                  setWebForm({ target: '', protocol: 'https', port: 443, business_unit: 'Web业务线', business_system: '门户与Web应用', criticality: 'important', environment: 'prod', data_sensitivity: 'L2', owner: '安全运营' });
                  setWebFormOpen(false);
                  await loadAll();
                  showToast('已添加网站资产并完成 HTTP/TLS 指纹探测');
                } catch (err: any) {
                  showToast(`添加网站失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="p-5 space-y-3"
            >
              <div className="grid grid-cols-2 gap-3">
                <div className="col-span-2">
                  <label className="block font-semibold text-slate-700 mb-1">域名或 IP *</label>
                  <input
                    required
                    value={webForm.target}
                    onChange={(e) => setWebForm((p) => ({ ...p, target: e.target.value }))}
                    placeholder="如 portal.corp.com 或 10.18.0.6"
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">协议</label>
                  <select
                    value={webForm.protocol}
                    onChange={(e) => {
                      const proto = e.target.value;
                      setWebForm((p) => ({ ...p, protocol: proto, port: proto === 'http' ? 80 : 443 }));
                    }}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white"
                  >
                    <option value="https">HTTPS</option>
                    <option value="http">HTTP</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">端口</label>
                  <input
                    type="number"
                    value={webForm.port}
                    onChange={(e) => setWebForm((p) => ({ ...p, port: Number(e.target.value) }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">业务重要性</label>
                  <select
                    value={webForm.criticality}
                    onChange={(e) => setWebForm((p) => ({ ...p, criticality: e.target.value as AssetCriticality }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg bg-white font-semibold"
                  >
                    <option value="core">核心级</option>
                    <option value="important">重要级</option>
                    <option value="normal">一般级</option>
                    <option value="edge">边缘/测试</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">所属业务系统</label>
                  <input
                    value={webForm.business_system}
                    onChange={(e) => setWebForm((p) => ({ ...p, business_system: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
                <div className="col-span-2">
                  <label className="block font-semibold text-slate-700 mb-1">所属业务线</label>
                  <input
                    value={webForm.business_unit}
                    onChange={(e) => setWebForm((p) => ({ ...p, business_unit: e.target.value }))}
                    className="w-full px-3 py-2 border border-slate-200 rounded-lg"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setWebFormOpen(false)}
                  className="px-4 py-2 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                >
                  添加并探测
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Unified Edit Host Basic Info & Business Attributes Modal */}
      {editingHost && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
          onClick={() => setEditingHost(null)}
        >
          <div
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden text-xs max-h-[90vh] flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between shrink-0">
              <h3 className="text-sm font-bold flex items-center gap-1.5">
                <Wrench className="w-4 h-4 text-indigo-400" /> 编辑主机与业务属性
              </h3>
              <button type="button" onClick={() => setEditingHost(null)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  let alertCount = 0;
                  if (editingHost._kind === 'platform') {
                    const updRes = await updatePlatformHost(editingHost.id, {
                      hostname: editingHost.hostname,
                      ip_address: editingHost.ip_address,
                      public_ip: editingHost.public_ip,
                      os_name: editingHost.os_name,
                      vendor: editingHost.vendor,
                      region: editingHost.region,
                      ports: editingHost.ports,
                      business_unit: editingHost.business_unit,
                      business_system: editingHost.business_system,
                      criticality: editingHost.criticality,
                      environment: editingHost.environment,
                      data_sensitivity: editingHost.data_sensitivity,
                      owner: editingHost.owner,
                      business_owner: editingHost.business_owner,
                      tags_json: editingHost.tags || [],
                    }) as any;
                    alertCount = updRes?.acl_audit_alert?.affected_rule_count || 0;
                  } else {
                    await createPlatformHost({
                      hostname: editingHost.hostname,
                      ip_address: editingHost.ip_address,
                      public_ip: editingHost.public_ip,
                      os_name: editingHost.os_name,
                      vendor: editingHost.vendor,
                      region: editingHost.region,
                      ports: editingHost.ports,
                      source_type: 'manual',
                      business_unit: editingHost.business_unit,
                      business_system: editingHost.business_system,
                      criticality: editingHost.criticality,
                      environment: editingHost.environment,
                      data_sensitivity: editingHost.data_sensitivity,
                      owner: editingHost.owner,
                      business_owner: editingHost.business_owner,
                      tags_json: editingHost.tags || [],
                    });
                  }
                  const assetKey = (editingHost.hostname || editingHost.ip_address || '').trim().toLowerCase();
                  if (assetKey) {
                    await upsertAssetBusinessProfile({
                      asset_key: assetKey,
                      hostname: editingHost.hostname,
                      ip_address: editingHost.ip_address,
                      business_unit: editingHost.business_unit,
                      business_system: editingHost.business_system,
                      criticality: editingHost.criticality,
                      environment: editingHost.environment,
                      data_sensitivity: editingHost.data_sensitivity,
                      owner: editingHost.owner,
                      business_owner: editingHost.business_owner,
                      tags_json: editingHost.tags || [],
                    });
                  }
                  const savedName = editingHost.hostname;
                  setEditingHost(null);
                  await loadAll();
                  showToast(
                    alertCount > 0
                      ? `已保存主机「${savedName}」及业务属性，异动已触发 ACL 自动审计：${alertCount} 条策略受影响`
                      : `已保存主机「${savedName}」及业务属性`
                  );
                } catch (err: any) {
                  showToast(`保存主机信息失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="p-5 space-y-4 overflow-y-auto"
            >
              <div className="space-y-3">
                <div className="flex items-center gap-1.5 text-[11px] font-bold text-slate-500 uppercase tracking-wide border-b border-slate-100 pb-1.5">
                  <Server className="w-3.5 h-3.5 text-slate-400" /> 基础信息
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">主机名 *</span>
                    <input
                      required
                      value={editingHost.hostname}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, hostname: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">内网 IP</span>
                    <input
                      value={editingHost.ip_address}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, ip_address: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">公网 IP</span>
                    <input
                      value={editingHost.public_ip}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, public_ip: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">操作系统</span>
                    <input
                      value={editingHost.os_name}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, os_name: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">厂商 / 云平台</span>
                    <input
                      value={editingHost.vendor}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, vendor: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">地域 / 机房</span>
                    <input
                      value={editingHost.region}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, region: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                  <label className="col-span-2 space-y-1">
                    <span className="font-semibold text-slate-700">开放端口</span>
                    <input
                      value={editingHost.ports}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, ports: e.target.value } : p))}
                      placeholder="例如：22,80,443,5432"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg font-mono"
                    />
                  </label>
                </div>
              </div>

              <div className="space-y-3">
                <div className="flex items-center gap-1.5 text-[11px] font-bold text-indigo-600 uppercase tracking-wide border-b border-indigo-100 pb-1.5">
                  <SlidersHorizontal className="w-3.5 h-3.5 text-indigo-500" /> 业务属性与重要性
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">业务重要性（业务定级）</span>
                    <select
                      value={editingHost.criticality}
                      onChange={(e) =>
                        setEditingHost((p) => (p ? { ...p, criticality: e.target.value as AssetCriticality } : p))
                      }
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white font-semibold"
                    >
                      <option value="core">核心级 (Core · 权重1.35x)</option>
                      <option value="important">重要级 (Important · 权重1.0x)</option>
                      <option value="normal">一般级 (Normal · 权重0.72x)</option>
                      <option value="edge">边缘/测试 (Edge · 权重0.45x)</option>
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">部署环境</span>
                    <select
                      value={editingHost.environment}
                      onChange={(e) =>
                        setEditingHost((p) => (p ? { ...p, environment: e.target.value as AssetEnvironment } : p))
                      }
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                    >
                      <option value="prod">生产环境 (Prod)</option>
                      <option value="staging">预发环境 (Staging)</option>
                      <option value="test">测试环境 (Test)</option>
                      <option value="dev">开发环境 (Dev)</option>
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">承载数据密级</span>
                    <select
                      value={editingHost.data_sensitivity}
                      onChange={(e) =>
                        setEditingHost((p) => (p ? { ...p, data_sensitivity: e.target.value as AssetSensitivity } : p))
                      }
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                    >
                      <option value="L4">L4 核心绝密数据</option>
                      <option value="L3">L3 高度敏感数据</option>
                      <option value="L2">L2 内部一般数据</option>
                      <option value="L1">L1 公开非敏感</option>
                    </select>
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">运维/技术责任人</span>
                    <input
                      value={editingHost.owner}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, owner: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">业务负责人</span>
                    <input
                      value={editingHost.business_owner}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, business_owner: e.target.value } : p))}
                      placeholder="填写业务侧负责人"
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">所属业务线</span>
                    <input
                      value={editingHost.business_unit}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, business_unit: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="font-semibold text-slate-700">所属业务系统</span>
                    <input
                      value={editingHost.business_system}
                      onChange={(e) => setEditingHost((p) => (p ? { ...p, business_system: e.target.value } : p))}
                      className="w-full px-3 py-1.5 border border-slate-200 rounded-lg"
                    />
                  </label>
                </div>
                <div className="space-y-1.5 pt-1">
                  <span className="font-semibold text-slate-700 inline-flex items-center gap-1">
                    <Tag className="w-3.5 h-3.5 text-indigo-600" /> 业务与合规多标签（树形标准）
                  </span>
                  <TagTreePicker
                    selectedTags={editingHost.tags || []}
                    onChange={(tags) => setEditingHost((p) => (p ? { ...p, tags } : p))}
                    maxHeightClass="max-h-44"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-slate-100">
                <button type="button" onClick={() => setEditingHost(null)} className="px-4 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer">
                  取消
                </button>
                <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50">
                  {busy ? '保存中...' : '保存并联动评估'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Batch Multi-Tag Modal (Tree Standard) */}
      {batchTagModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
          onClick={() => setBatchTagModalOpen(false)}
        >
          <div
            className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden text-xs max-h-[90vh] flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between shrink-0">
              <div>
                <h3 className="text-sm font-bold flex items-center gap-1.5">
                  <Tag className="w-4 h-4 text-emerald-400" /> 批量打标（树形标准）
                </h3>
                <div className="text-[11px] text-slate-300 mt-0.5">
                  已勾选 {Object.keys(selectedAssetMap).length} 项资产，将统一应用标准标签与可选业务属性
                </div>
              </div>
              <button type="button" onClick={() => setBatchTagModalOpen(false)} className="text-slate-300 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                const targets = Object.values(selectedAssetMap);
                if (!targets.length) return;
                setBusy(true);
                try {
                  const res = await batchTagPlatformAssets({
                    targets,
                    tags: batchTagSelected,
                    mode: batchTagMode,
                    ...(batchTagOverride.criticality ? { criticality: batchTagOverride.criticality } : {}),
                    ...(batchTagOverride.environment ? { environment: batchTagOverride.environment } : {}),
                    ...(batchTagOverride.data_sensitivity ? { data_sensitivity: batchTagOverride.data_sensitivity } : {}),
                    ...(batchTagOverride.business_system.trim() ? { business_system: batchTagOverride.business_system.trim() } : {}),
                  });
                  setBatchTagModalOpen(false);
                  setSelectedAssetMap({});
                  await loadAll();
                  showToast(`批量打标完成：已更新 ${res.updated} 项资产`);
                } catch (err: any) {
                  showToast(`批量打标失败：${err?.message}`);
                } finally {
                  setBusy(false);
                }
              }}
              className="p-5 space-y-4 overflow-y-auto"
            >
              {/* Preview selected assets */}
              <div className="flex flex-wrap gap-1.5 max-h-20 overflow-y-auto p-2 rounded-lg bg-slate-50 border border-slate-200/80">
                {Object.values(selectedAssetMap).map((t) => (
                  <span key={`${t.kind}-${t.asset_key}`} className="px-2 py-0.5 rounded bg-white border border-slate-200 font-mono text-[10px] text-slate-700">
                    {t.hostname}
                  </span>
                ))}
              </div>

              {/* Mode toggle */}
              <div className="flex items-center gap-4 text-[11px]">
                <span className="font-semibold text-slate-700">打标模式：</span>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="radio"
                    name="batchTagMode"
                    checked={batchTagMode === 'append'}
                    onChange={() => setBatchTagMode('append')}
                  />
                  <span>追加标签（保留原有）</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="radio"
                    name="batchTagMode"
                    checked={batchTagMode === 'replace'}
                    onChange={() => setBatchTagMode('replace')}
                  />
                  <span>覆盖原有标签</span>
                </label>
              </div>

              {/* Tree Picker */}
              <TagTreePicker
                selectedTags={batchTagSelected}
                onChange={setBatchTagSelected}
                maxHeightClass="max-h-56"
              />

              {/* Optional Business Attribute Batch Overrides */}
              <div className="space-y-2 pt-2 border-t border-slate-100">
                <div className="text-[11px] font-bold text-slate-600">可选：同步覆盖业务属性（留空则保持各资产原值）</div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  <select
                    value={batchTagOverride.criticality}
                    onChange={(e) => setBatchTagOverride((p) => ({ ...p, criticality: e.target.value as any }))}
                    className="px-2 py-1.5 rounded-lg border border-slate-200 bg-white text-[11px]"
                  >
                    <option value="">重要性(不变)</option>
                    <option value="core">核心级</option>
                    <option value="important">重要级</option>
                    <option value="normal">一般级</option>
                    <option value="edge">边缘/测试</option>
                  </select>
                  <select
                    value={batchTagOverride.environment}
                    onChange={(e) => setBatchTagOverride((p) => ({ ...p, environment: e.target.value as any }))}
                    className="px-2 py-1.5 rounded-lg border border-slate-200 bg-white text-[11px]"
                  >
                    <option value="">环境(不变)</option>
                    <option value="prod">生产</option>
                    <option value="staging">预发</option>
                    <option value="test">测试</option>
                    <option value="dev">开发</option>
                  </select>
                  <select
                    value={batchTagOverride.data_sensitivity}
                    onChange={(e) => setBatchTagOverride((p) => ({ ...p, data_sensitivity: e.target.value as any }))}
                    className="px-2 py-1.5 rounded-lg border border-slate-200 bg-white text-[11px]"
                  >
                    <option value="">密级(不变)</option>
                    <option value="L4">L4</option>
                    <option value="L3">L3</option>
                    <option value="L2">L2</option>
                    <option value="L1">L1</option>
                  </select>
                  <input
                    value={batchTagOverride.business_system}
                    onChange={(e) => setBatchTagOverride((p) => ({ ...p, business_system: e.target.value }))}
                    placeholder="业务系统(可选)"
                    className="px-2 py-1.5 rounded-lg border border-slate-200 text-[11px]"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                <button
                  type="button"
                  onClick={() => setBatchTagModalOpen(false)}
                  className="px-4 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold cursor-pointer disabled:opacity-50"
                >
                  {busy ? '应用中...' : `应用至 ${Object.keys(selectedAssetMap).length} 项资产`}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Asset Vulnerability Detection Modal (EDR + External Scanner Tool API) */}
      {scanTarget && (() => {
        const scannerConnectors = integrations.filter((i) => i.category === 'vuln_scanner');
        const callbackUrl = `${typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8080'}/api/attack-surface/ingest`;
        return (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs"
            onClick={() => setScanTarget(null)}
          >
            <div
              className="bg-white rounded-2xl border border-slate-200 shadow-2xl w-full max-w-xl overflow-hidden text-xs max-h-[90vh] flex flex-col"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="px-5 py-3.5 bg-slate-900 text-white flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-bold flex items-center gap-1.5">
                    <Radar className="w-4 h-4 text-sky-400" /> 资产漏洞检测
                  </h3>
                  <div className="text-[11px] text-slate-300 font-mono mt-0.5">
                    {scanTarget.hostname || '-'} ({scanTarget.ip_address || '-'})
                  </div>
                </div>
                <button type="button" onClick={() => setScanTarget(null)} className="text-slate-300 hover:text-white cursor-pointer">
                  <X className="w-5 h-5" />
                </button>
              </div>

              <div className="p-5 space-y-4 overflow-y-auto">
                {/* Mode selector */}
                <div className="space-y-1.5">
                  <div className="font-bold text-slate-800">选择检测引擎</div>
                  <div className="grid grid-cols-3 gap-2">
                    {(
                      [
                        ['edr', 'EDR 实时检测'],
                        ['scanner_api', '漏洞扫描工具 API'],
                        ['both', 'EDR + 漏扫联合检测'],
                      ] as const
                    ).map(([mk, ml]) => (
                      <button
                        key={mk}
                        type="button"
                        onClick={() => setScanMode(mk)}
                        className={`px-2.5 py-2 rounded-lg border font-semibold cursor-pointer text-center transition-colors ${
                          scanMode === mk
                            ? 'border-indigo-500 bg-indigo-50 text-indigo-700'
                            : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
                        }`}
                      >
                        {ml}
                      </button>
                    ))}
                  </div>
                </div>

                {/* External Vulnerability Scanner Tool API Config */}
                {(scanMode === 'scanner_api' || scanMode === 'both') && (
                  <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200/80 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-800 flex items-center gap-1.5">
                        <Plug className="w-3.5 h-3.5 text-sky-600" /> 漏洞扫描工具 API 对接 ({scannerConnectors.length})
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowAddScanner((v) => !v)}
                        className="text-[11px] font-semibold text-indigo-600 hover:underline cursor-pointer"
                      >
                        {showAddScanner ? '收起' : '+ 配置漏扫工具 API'}
                      </button>
                    </div>

                    {scannerConnectors.length > 0 && (
                      <select
                        value={selectedScannerId || scannerConnectors[0]?.id || ''}
                        onChange={(e) => setSelectedScannerId(e.target.value)}
                        className="w-full px-3 py-1.5 border border-slate-200 rounded-lg bg-white"
                      >
                        {scannerConnectors.map((sc) => (
                          <option key={sc.id} value={sc.id}>
                            {sc.name} ({sc.provider}) · {sc.endpoint}
                          </option>
                        ))}
                      </select>
                    )}

                    {showAddScanner && (
                      <form
                        onSubmit={async (e) => {
                          e.preventDefault();
                          if (!scannerForm.name.trim() || !scannerForm.endpoint.trim()) return;
                          setBusy(true);
                          try {
                            const res = await createAssetIntegration({
                              name: scannerForm.name.trim(),
                              category: 'vuln_scanner',
                              provider: scannerForm.provider,
                              endpoint: scannerForm.endpoint.trim(),
                              auth_secret: scannerForm.auth_secret || undefined,
                            });
                            setScannerForm({ name: '', provider: 'nuclei', endpoint: '', auth_secret: '' });
                            setShowAddScanner(false);
                            setSelectedScannerId(res.integration.id);
                            await loadAll();
                            showToast('已保存漏扫工具 API 连接器');
                          } catch (err: any) {
                            showToast(`保存失败：${err?.message}`);
                          } finally {
                            setBusy(false);
                          }
                        }}
                        className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-200"
                      >
                        <input
                          required
                          value={scannerForm.name}
                          onChange={(e) => setScannerForm((p) => ({ ...p, name: e.target.value }))}
                          placeholder="接口名称（如 Nuclei 扫描集群）"
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                        />
                        <select
                          value={scannerForm.provider}
                          onChange={(e) => setScannerForm((p) => ({ ...p, provider: e.target.value }))}
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                        >
                          <option value="nuclei">Nuclei</option>
                          <option value="openvas">OpenVAS / GVM</option>
                          <option value="awvs">AWVS</option>
                          <option value="rsas">绿盟 RSAS</option>
                          <option value="custom_rest">自定义 REST</option>
                        </select>
                        <input
                          required
                          value={scannerForm.endpoint}
                          onChange={(e) => setScannerForm((p) => ({ ...p, endpoint: e.target.value }))}
                          placeholder="https://scanner.example.com/api/v1/scan"
                          className="col-span-2 px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white font-mono"
                        />
                        <input
                          type="password"
                          value={scannerForm.auth_secret}
                          onChange={(e) => setScannerForm((p) => ({ ...p, auth_secret: e.target.value }))}
                          placeholder="API Key / Bearer Token（选填）"
                          className="px-2.5 py-1.5 border border-slate-200 rounded-lg bg-white"
                        />
                        <button
                          type="submit"
                          disabled={busy}
                          className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white font-semibold cursor-pointer"
                        >
                          保存连接器
                        </button>
                      </form>
                    )}

                    <div className="text-[10px] text-slate-500">
                      异步报告回传接口：<code className="font-mono text-indigo-700">POST {callbackUrl}</code>
                    </div>
                  </div>
                )}

                {/* Scan Result Cards */}
                {scanResult && (
                  <div className="space-y-2">
                    {scanResult.edr && (
                      <div
                        className={`p-3 rounded-xl border ${
                          scanResult.edr.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-900' : 'bg-rose-50 border-rose-200 text-rose-900'
                        }`}
                      >
                        <div className="font-bold flex items-center justify-between">
                          <span>EDR 检测结果</span>
                          {scanResult.edr.latency_ms !== undefined && <span className="font-mono text-[10px]">{scanResult.edr.latency_ms}ms</span>}
                        </div>
                        <div className="mt-1">{scanResult.edr.message}</div>
                      </div>
                    )}
                    {scanResult.scanner && (
                      <div
                        className={`p-3 rounded-xl border ${
                          scanResult.scanner.ok
                            ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                            : !scanResult.scanner.configured
                            ? 'bg-amber-50 border-amber-200 text-amber-900'
                            : 'bg-rose-50 border-rose-200 text-rose-900'
                        }`}
                      >
                        <div className="font-bold flex items-center justify-between">
                          <span>漏洞扫描工具 API 结果</span>
                          {scanResult.scanner.http_status && <span className="font-mono text-[10px]">HTTP {scanResult.scanner.http_status}</span>}
                        </div>
                        <div className="mt-1">{scanResult.scanner.message}</div>
                      </div>
                    )}
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
                  <button
                    type="button"
                    onClick={() => setScanTarget(null)}
                    className="px-4 py-1.5 rounded-lg border border-slate-200 text-slate-600 cursor-pointer"
                  >
                    关闭
                  </button>
                  <button
                    type="button"
                    disabled={scanRunning}
                    onClick={async () => {
                      setScanRunning(true);
                      setScanResult(null);
                      try {
                        const res = await scanAssetTarget({
                          asset_type: scanTarget.asset_type,
                          host_id: scanTarget.host_id,
                          hostname: scanTarget.hostname,
                          ip_address: scanTarget.ip_address,
                          mode: scanMode,
                          scanner_integration_id: selectedScannerId || scannerConnectors[0]?.id || undefined,
                        });
                        setScanResult(res);
                        await loadAll();
                      } catch (err: any) {
                        showToast(`检测失败：${err?.message}`);
                      } finally {
                        setScanRunning(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-bold cursor-pointer disabled:opacity-50"
                  >
                    <Play className="w-3.5 h-3.5" /> {scanRunning ? '检测中...' : '立即执行检测'}
                  </button>
                </div>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
};
