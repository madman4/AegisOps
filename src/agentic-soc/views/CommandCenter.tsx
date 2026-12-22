import { useMemo, useRef, useState } from "react";
import {
  Ban,
  CheckCircle2,
  Clock3,
  Coins,
  Filter,
  FolderOpen,
  ShieldAlert,
  Siren,
  Timer,
} from "lucide-react";
import { AGENTS, DUTY_RANGE_META, type DutyRange } from "../data";
import { catalogSources } from "../catalog";
import { workLabel } from "../engine";
import {
  clockOf,
  eventTimeOf,
  dutyFromNoise,
  noiseVolume,
  priorityOf,
  severityOf,
  stageNoiseFocus,
  useNoiseRun,
} from "../dutyNoise";
import {
  CLOSED_STATUSES,
  dutyFlow,
  formatMedian,
  formatYuan,
  momPct,
  momTone,
  quotaSnapshot,
  tokensToYuan,
  useApp,
} from "../state";
import { replaySshBruteForce } from "../privateCloudApi";
import { caseFromNoiseEvent } from "../noiseCase";
import type { Priority } from "../noiseReduction";
import { SSH_BRUTE_RULE_ID } from "../sshReplay";
import type { CaseDrill } from "../types";
import IncidentTickets from "./IncidentTickets";
import { AssetTop, Btn, FamilyDonut, Kpi, KpiBand, KpiGroup, PageHeader, SEV_BAR, Sev, SevShare, TextLink, VolumeCurve } from "../ui";

const QUEUE_LIMIT = 22;

function Cmp({
  current,
  previous,
  preferDown,
}: {
  current: number;
  previous: number;
  preferDown: boolean;
  prevLabel: string;
}) {
  const m = momPct(current, previous);
  return {
    compare: m.text,
    compareTone: momTone(m.pct, preferDown),
  };
}

export default function CommandCenter() {
  const { state, dispatch } = useApp();
  const [range, setRange] = useState<DutyRange>("day");
  const [query, setQuery] = useState("");
  const [priority, setPriority] = useState<"all" | Priority>("all");
  const [rule, setRule] = useState("全部");
  const [asset, setAsset] = useState("全部");
  const [hour, setHour] = useState<number | null>(null);
  const [replayOpen, setReplayOpen] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [replayError, setReplayError] = useState("");
  const [queuePulse, setQueuePulse] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const queueRef = useRef<HTMLDivElement>(null);
  const pulseTimer = useRef<number | null>(null);
  const noise = useNoiseRun();
  const board = useMemo(() => (noise ? dutyFromNoise(noise) : null), [noise]);
  const feedback = Object.values(state.caseFeedback);
  const falsePositiveCount = feedback.filter((item) => item.falsePositive).length;
  const casesCount = state.cases.length;
  const closedCount = state.cases.filter((item) => CLOSED_STATUSES.includes(item.status)).length;
  const highOpenCount = state.cases.filter((item) => !CLOSED_STATUSES.includes(item.status) && (item.severity === "critical" || item.severity === "high")).length;
  const sourceList = catalogSources(state);
  const connectedCount = sourceList.filter((item) => state.ingest[item.id]?.connection?.state === "connected").length;
  const percentage = (value: number, total: number) => total ? `${Math.round(value / total * 100)}%` : "—";
  const clearQueue = () => {
    setQuery("");
    setPriority("all");
    setRule("全部");
    setAsset("全部");
    setHour(null);
  };
  const focusQueue = (next: { priority?: "all" | Priority; rule?: string; asset?: string; hour?: number | null }) => {
    setQuery("");
    setPriority(next.priority ?? "all");
    setRule(next.rule ?? "全部");
    setAsset(next.asset ?? "全部");
    setHour(next.hour === undefined ? null : next.hour);
  };
  const openDisposition = (id: string) => {
    const event = board?.kept.find((item) => item.id === id);
    if (!event) return;
    dispatch({ type: "open-disposition", case: caseFromNoiseEvent(event) });
  };
  const showOpenQueue = () => {
    clearQueue();
    setQueuePulse(true);
    queueRef.current?.scrollIntoView({ block: "nearest", behavior: "smooth" });
    if (pulseTimer.current) window.clearTimeout(pulseTimer.current);
    pulseTimer.current = window.setTimeout(() => setQueuePulse(false), 1400);
  };
  const filtered = useMemo(() => {
    if (!board) return [];
    const needle = query.trim().toLowerCase();
    return board.kept.filter((event) => {
      if (priority !== "all" && event.priority !== priority) return false;
      if (rule !== "全部" && event.title !== rule) return false;
      if (asset !== "全部" && event.asset !== asset) return false;
      if (hour != null && event.hour !== hour) return false;
      if (!needle) return true;
      return `${event.id} ${event.title} ${event.src} ${event.asset} ${event.account} ${event.route}`
        .toLowerCase()
        .includes(needle);
    });
  }, [board, query, priority, rule, asset, hour]);
  const filtering = query.trim() !== "" || priority !== "all" || rule !== "全部" || asset !== "全部" || hour != null;
  const shown = filtering || showAll ? filtered : filtered.slice(0, QUEUE_LIMIT);
  const meta = DUTY_RANGE_META[range];
  const snap = useMemo(() => dutyFlow(state, range), [state, range]);
  const quota = quotaSnapshot(state, range);
  const tokenLevel = quota.bars.find((b) => b.kind === "token")?.level ?? "ok";
  const prev = meta.prevLabel;
  const cur = snap.current;
  const last = snap.prev;
  const denoise =
    range === "day" && board && board.finalEvents > 0
      ? {
          alerts: board.staticAlerts,
          incidents: board.finalEvents,
          compression: board.compression,
        }
      : null;
  const compression = denoise ?? cur;
  const compressionText =
    compression.compression >= 100
      ? `${compression.compression.toFixed(0)}:1`
      : `${compression.compression.toFixed(1)}:1`;
  const icon = { size: 12, strokeWidth: 1.8 } as const;
  const drill = (next: CaseDrill) => dispatch({ type: "drill-cases", drill: next });
  const volume = useMemo(() => (noise ? noiseVolume(noise, range) : null), [noise, range]);
  const sshReplay = state.ruleHistory[SSH_BRUTE_RULE_ID]?.find((rev) => rev.replay)?.replay;
  const sshBaseline = state.ruleHistory[SSH_BRUTE_RULE_ID]?.find((rev) => rev.replay)?.baseline;
  const sshCase = state.cases.find((rec) => rec.ruleId === SSH_BRUTE_RULE_ID);
  const sshHit = sshReplay?.findings.length ?? 0;
  const sources = catalogSources(state);
  const connectedSources = sources.filter((source) => state.ingest[source.id]?.connection?.state === "connected").length;

  const runSshReplay = async () => {
    if (replaying) return;
    setReplaying(true);
    setReplayError("");
    setReplayOpen(true);
    try {
      const bundle = await replaySshBruteForce();
      dispatch({ type: "record-rule-replay", result: bundle.result, baseline: bundle.baseline });
    } catch (error) {
      setReplayError(error instanceof Error ? error.message : "内网回放失败");
    } finally {
      setReplaying(false);
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col overflow-auto">
      <div className="mb-2 flex flex-wrap items-center justify-end gap-2">
        <div className="flex rounded-full border border-line bg-panel p-0.5">
          {(["day", "week", "month"] as const).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setRange(key)}
              className={`rounded-full px-2.5 py-0.5 text-[12px] ${
                range === key ? "bg-primary text-white" : "text-ink hover:bg-hover"
              }`}
            >
              {DUTY_RANGE_META[key].label}
            </button>
          ))}
        </div>
        <span className="hidden rounded-full bg-panel-2 px-2 py-0.5 text-[11px] text-dim lg:inline">
          {range === "day" ? "今日" : `近 ${meta.days} 日`} · 环比{prev}
        </span>
        <Btn
          tone="primary"
          disabled={!board?.earliest}
          onClick={() => {
            if (board?.earliest) openDisposition(board.earliest.id);
          }}
        >
          处理最早一件
        </Btn>
      </div>

      <div className="mb-2 shrink-0 grid grid-cols-1 gap-2 xl:grid-cols-12">
        <div className="xl:col-span-7">
          <IncidentTickets days={meta.days} />
        </div>
        <section className="xl:col-span-5 card px-2.5 py-2 flex flex-col justify-between">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xs font-semibold">核心指标</h2>
          </div>
          <dl className="mt-1.5 grid grid-cols-2 gap-1.5 sm:grid-cols-4">
            {[
              {label:"高危未闭环", value:String(highOpenCount), note:"高危/严重", action:()=>drill({label:"高危未闭环事件"})},
              {label:"误报率", value:percentage(falsePositiveCount, casesCount), note:`${falsePositiveCount}/${casesCount}`, action:()=>dispatch({type:"goto",page:"cases"})},
              {label:"风险闭环率", value:percentage(closedCount, casesCount), note:`${closedCount}/${casesCount}`, action:()=>drill({label:"已闭环事件",statuses:CLOSED_STATUSES})},
              {label:"数据源连接率", value:percentage(connectedCount, sourceList.length), note:`${connectedCount}/${sourceList.length}`, action:()=>dispatch({type:"goto",page:"data"})},
            ].map(({label,value,note,action}) => (
              <button
                type="button"
                onClick={action}
                key={label}
                title={note}
                className="rounded-lg border border-line bg-panel-2 px-2 py-1 text-left hover:border-primary cursor-pointer"
              >
                <dt className="truncate text-[10px] text-dim">{label}</dt>
                <dd className="text-[15px] font-semibold leading-tight tabular-nums">{value}</dd>
                <div className="truncate text-[10px] text-mute">{note}</div>
              </button>
            ))}
          </dl>
        </section>
      </div>
      <div className="mb-2 shrink-0 space-y-1.5">
        <div className="grid grid-cols-1 gap-2 xl:grid-cols-12">
          <div className="xl:col-span-5">
            <KpiGroup title="需要人处理" accent="rose">
              <KpiBand columns={4}>
                <Kpi
                  nested
                  icon={<Siren {...icon} />}
                  label="严重"
                  value={board ? String(board.critical) : "…"}
                  hint={board ? `钉钉 · 工单 ${board.immediate}` : "加载中"}
                  tone={!board || board.critical > 0 ? "rose" : "plain"}
                  onClick={() => focusQueue({ priority: "严重" })}
                />
                <Kpi
                  nested
                  icon={<ShieldAlert {...icon} />}
                  label="高"
                  value={board ? String(board.high) : "…"}
                  hint={board ? `钉 ${board.ding} · 邮 ${board.mail}` : "加载中"}
                  tone={!board || board.high > 0 ? "rose" : "plain"}
                  onClick={() => focusQueue({ priority: "高" })}
                />
                <Kpi
                  nested
                  icon={<Ban {...icon} />}
                  label="中"
                  value={board ? String(board.medium) : "…"}
                  hint={board ? `只开工单 ${board.ticket}` : "加载中"}
                  onClick={() => focusQueue({ priority: "中" })}
                />
                <Kpi
                  nested
                  icon={<Clock3 {...icon} />}
                  label="最早一件"
                  value={board?.earliest ? clockOf(board.earliest.first) : "…"}
                  hint={board?.earliest ? `${board.earliest.title} · ${board.earliest.id}` : "加载中"}
                  tone="amber"
                  onClick={() => {
                    if (board?.earliest) openDisposition(board.earliest.id);
                  }}
                />
              </KpiBand>
            </KpiGroup>
          </div>
          <div className="xl:col-span-7">
            <KpiGroup title="运行质量" accent="blue">
              <KpiBand columns={5}>
                <Kpi
                  nested
                  icon={<FolderOpen {...icon} />}
                  label="未关闭事件"
                  value={board ? String(board.finalEvents) : "…"}
                  hint={
                    board
                      ? `严重 ${board.critical} · 高 ${board.high} · 中 ${board.medium}`
                      : "加载中"
                  }
                  onClick={showOpenQueue}
                />
                <Kpi
                  nested
                  icon={<Timer {...icon} />}
                  label="中位调查时长"
                  value={formatMedian(cur.medianSec)}
                  hint={
                    cur.medianLive
                      ? `已完成 ${state.durations.length} 次调查`
                      : `MTTA ${formatMedian(cur.ackSec)} · MTTR ${formatMedian(cur.mttrSec)}`
                  }
                  {...Cmp({ current: cur.medianSec, previous: last.medianSec, preferDown: true, prevLabel: prev })}
                />
                <Kpi
                  nested
                  icon={<Filter {...icon} />}
                  label="告警压缩比"
                  value={range === "day" && !denoise ? "…" : compressionText}
                  hint={
                    denoise
                      ? `${denoise.alerts.toLocaleString()} → ${denoise.incidents} 件`
                      : range === "day"
                        ? "加载中"
                        : `${cur.alerts.toLocaleString()} → ${cur.incidents} 件`
                  }
                  onClick={() => (denoise || range === "day" ? dispatch({ type: "goto", page: "noise" }) : undefined)}
                  {...(denoise || range === "day"
                    ? {}
                    : Cmp({ current: cur.compression, previous: last.compression, preferDown: false, prevLabel: prev }))}
                />
                <Kpi
                  nested
                  icon={<CheckCircle2 {...icon} />}
                  label={meta.autoLabel}
                  value={range === "day" ? (board ? String(board.dropped.length) : "…") : String(cur.autoClosed)}
                  hint={
                    range === "day"
                      ? board
                        ? `语义压掉 · 规则挡 ${board.ruleBlocked}`
                        : "加载中"
                      : "历史台账"
                  }
                  tone="mint"
                  onClick={() => {
                    if (range !== "day") {
                      drill({ label: "已关闭 / 遏制已批准", statuses: CLOSED_STATUSES });
                      return;
                    }
                    stageNoiseFocus({ tab: "intents", intentId: "", keep: "压掉" });
                    dispatch({ type: "goto", page: "noise" });
                  }}
                  {...(range === "day"
                    ? {}
                    : Cmp({ current: cur.autoClosed, previous: last.autoClosed, preferDown: false, prevLabel: prev }))}
                />
                <Kpi
                  nested
                  icon={<Coins {...icon} />}
                  label={meta.tokenLabel}
                  value={cur.tokens.toLocaleString()}
                  hint={
                    tokenLevel === "halt"
                      ? `约 ${formatYuan(tokensToYuan(cur.tokens, state.models))} · 配额满`
                      : tokenLevel === "warn"
                        ? `约 ${formatYuan(tokensToYuan(cur.tokens, state.models))} · 近上限`
                        : `约 ${formatYuan(tokensToYuan(cur.tokens, state.models))}`
                  }
                  tone={tokenLevel === "ok" ? undefined : "amber"}
                  onClick={() => dispatch({ type: "goto", page: "tenancy" })}
                  {...Cmp({ current: cur.tokens, previous: last.tokens, preferDown: true, prevLabel: prev })}
                />
              </KpiBand>
            </KpiGroup>
          </div>
        </div>
        <KpiGroup title="态势" accent="mint">
          <div className="grid grid-cols-2 gap-1.5 xl:grid-cols-4">
            <div className="min-w-0 rounded-lg bg-panel-2 px-2 py-1" title={volume?.caption || ""}>
              <div className="mb-0.5 flex items-baseline justify-between gap-2">
                <span className="text-[11px] text-dim">时间量趋势</span>
                <span className="truncate text-[10px] text-mute">
                  {volume
                    ? `峰值 ${volume.peak.tickDate || volume.peak.dateFrom.slice(5)}${volume.peak.tickTime ? ` ${volume.peak.tickTime}` : ""} · ${volume.peak.n} 件`
                    : "正在取降噪结果"}
                </span>
              </div>
              {volume ? (
                <VolumeCurve
                  buckets={volume.buckets}
                  onPick={(b) => {
                    if (b.hourFrom == null) return;
                    focusQueue({ hour: b.hourFrom });
                  }}
                />
              ) : null}
              <div className="mt-0.5 flex items-center justify-between gap-2 border-t border-line pt-0.5">
                <button
                  type="button"
                  className={`min-w-0 truncate text-left text-[10px] ${replayOpen ? "text-primary" : "text-mute hover:text-ink"}`}
                  title="回放 linux-audit"
                  onClick={() => setReplayOpen((open) => !open)}
                >
                  回放
                  {sshReplay
                    ? sshHit > 0
                      ? ` · 命中 ${sshHit}`
                      : " · 空窗"
                    : " · 待验证"}
                  {sshReplay
                    ? ` · ${new Date(sshReplay.executedAt).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false })}`
                    : ""}
                </button>
                <button
                  type="button"
                  className="shrink-0 text-[10px] text-primary disabled:text-dim"
                  disabled={replaying}
                  onClick={runSshReplay}
                >
                  {replaying ? "回放中" : sshReplay ? "再跑" : "执行"}
                </button>
              </div>
              {replayOpen ? (
                <div className="mt-1 space-y-1 rounded-md bg-panel px-1.5 py-1 text-[10px] leading-4 text-mute">
                  {sshReplay ? (
                    <>
                      <p>
                        {sshReplay.sourceId} · {sshReplay.scanned} 行 · {sshReplay.elapsedMs}ms
                      </p>
                      {sshReplay.evidence[0] ? (
                        <p className="text-ink">
                          {sshReplay.evidence[0].src_ip} → {sshReplay.evidence[0].host} · 1m{" "}
                          {sshReplay.evidence[0].attempts_1m ?? sshReplay.evidence[0].failures_15m} 次 · 账号{" "}
                          {sshReplay.evidence[0].distinct_accounts ?? 1} 个
                          {sshReplay.evidence[0].success_after ? " · 随后成功" : " · 未见成功"}
                        </p>
                      ) : null}
                      {sshBaseline ? (
                        <p>
                          {sshBaseline.source === "edr" ? "EDR 基线" : "基线样例"} · MaxAuthTries {sshBaseline.maxAuthTries} · root{" "}
                          {sshBaseline.permitRootLogin ? "允许" : "禁止"}
                        </p>
                      ) : null}
                    </>
                  ) : (
                    <p>查询 linux-audit 时间窗内的 sshd 失败记录。</p>
                  )}
                  {replayError ? <p className="text-crit">{replayError}</p> : null}
                  <div className="flex flex-wrap gap-2">
                    <TextLink onClick={() => dispatch({ type: "open-rule", ruleId: SSH_BRUTE_RULE_ID })}>规则</TextLink>
                    {sshCase ? (
                      <TextLink onClick={() => dispatch({ type: "select", caseId: sshCase.id })}>打开案件</TextLink>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </div>
            <div className="min-w-0 rounded-lg bg-panel-2 px-2 py-1">
              <div className="mb-0.5 text-[11px] text-dim">未关闭风险级别</div>
              <SevShare
                rows={board?.sevRows ?? []}
                onPick={(severity) => focusQueue({ priority: priorityOf(severity) })}
              />
            </div>
            <div className="min-w-0 rounded-lg bg-panel-2 px-2 py-1">
              <div className="mb-0.5 text-[11px] text-dim">未关闭规则</div>
              <FamilyDonut
                rows={board?.families ?? []}
                total={board?.finalEvents ?? 0}
                onPick={(family) => focusQueue({ rule: family })}
              />
            </div>
            <div className="min-w-0 rounded-lg bg-panel-2 px-2 py-1">
              <div className="mb-0.5 text-[11px] text-dim">未关闭资产 TOP</div>
              <AssetTop rows={board?.assets ?? []} onPick={(next) => focusQueue({ asset: next })} />
            </div>
          </div>
        </KpiGroup>
      </div>

      <div className="grid min-h-[420px] flex-1 grid-cols-1 gap-3 overflow-auto xl:grid-cols-[minmax(0,1fr)_200px] xl:overflow-hidden">
        <div
          ref={queueRef}
          className={`flex min-h-0 flex-col rounded-xl xl:h-full ${queuePulse ? "ring-2 ring-primary/50" : ""}`}
        >
          <div className="mb-1.5">
            <h3 className="text-[12px] font-medium">
              降噪演示事件（与上方实际事件分开）
              <span className="ml-1.5 font-normal text-dim">
                {board ? (filtering ? `${filtered.length}/${board.finalEvents}` : board.finalEvents) : "…"}
              </span>
            </h3>
          </div>
          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
            <label className="min-w-[220px] flex-1">
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="编号、规则、源、资产"
                className="w-full rounded-lg border border-line bg-panel px-2 py-1 text-[12px]"
              />
            </label>
            <select
              className="rounded-lg border border-line bg-panel px-2 py-1 text-[12px]"
              value={priority}
              onChange={(e) => setPriority(e.target.value as "all" | Priority)}
              title="等级"
            >
              <option value="all">全部等级</option>
              <option value="严重">严重</option>
              <option value="高">高</option>
              <option value="中">中</option>
              <option value="低">低</option>
            </select>
            <select
              className="rounded-lg border border-line bg-panel px-2 py-1 text-[12px]"
              value={rule}
              onChange={(e) => setRule(e.target.value)}
              title="规则"
            >
              <option value="全部">全部规则</option>
              {(board?.families ?? []).map((row) => (
                <option key={row.family} value={row.family}>
                  {row.family}
                </option>
              ))}
            </select>
            {filtering ? (
              <button type="button" className="text-[12px] text-primary" onClick={clearQueue}>
                清除
              </button>
            ) : null}
          </div>
          <div className="card min-h-0 flex-1 overflow-auto">
            {shown.length === 0 ? (
              <div className="px-3 py-6 text-center text-[12px] text-dim">
                {board ? "没有符合条件的待处理事件" : "正在取降噪结果"}
              </div>
            ) : null}
            {shown.map((event) => (
              <button
                key={event.id}
                onClick={() => openDisposition(event.id)}
                className="flex w-full items-center gap-2 border-b border-line px-2.5 py-1.5 text-left last:border-b-0 hover:bg-hover"
              >
                <span className={`h-6 w-1 shrink-0 rounded-full ${SEV_BAR[severityOf(event.priority)]}`} />
                <span className="w-10 shrink-0">
                  <Sev value={severityOf(event.priority)} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[12px] font-medium">{event.title}</span>
                  <span className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-dim">
                    <span className="mono rounded bg-panel-2 px-1 py-px">{event.id}</span>
                    <span className="rounded-full bg-panel-2 px-1.5 py-px" title="首次发生时间">首次发生 {eventTimeOf(event.first)}</span>
                    <span>
                      {event.src} → {event.asset}
                    </span>
                    <span>聚 {event.alerts}</span>
                  </span>
                  <span className="mt-0.5 block truncate text-[11px] text-mute">{event.suggestion}</span>
                </span>
                <span className="shrink-0 rounded-full bg-chip-info-bg px-2 py-0.5 text-[10px] text-primary">
                  {event.route}
                </span>
              </button>
            ))}
            {!filtering && !showAll && filtered.length > QUEUE_LIMIT ? (
              <button
                type="button"
                className="w-full px-3 py-2 text-left text-[12px] text-primary hover:bg-hover"
                onClick={() => setShowAll(true)}
              >
                其余 {filtered.length - QUEUE_LIMIT} 件
              </button>
            ) : null}
          </div>
        </div>

        <div className="min-h-0 space-y-2 overflow-auto text-[12px] xl:h-full">
          <div className="card px-2.5 py-2">
            <div className="mb-1.5 font-medium">智能体运行</div>
            <ul>
              {AGENTS.map((a) => {
                const rt = state.investigation.agents[a.id];
                const dot =
                  rt.status === "running" ? "bg-primary" : rt.status === "done" ? "bg-ok" : "bg-line";
                return (
                  <li key={a.id} className="flex items-center justify-between gap-2 border-b border-line py-1 last:border-b-0">
                    <span className="flex items-center gap-2">
                      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
                      <span>{a.role}</span>
                    </span>
                    <span
                      className={`truncate text-right ${
                        rt.status === "running" ? "text-link" : rt.status === "done" ? "text-ok" : "text-dim"
                      }`}
                      title={workLabel(rt)}
                    >
                      {workLabel(rt)}
                    </span>
                  </li>
                );
              })}
            </ul>
            <div className="mt-1.5">
              <TextLink onClick={() => dispatch({ type: "goto", page: "agents" })}>
                智能体管理
              </TextLink>
            </div>
          </div>
          <div className="card px-2.5 py-2">
            <div className="mb-0.5 font-medium">数据源</div>
            <p className="text-mute">
              已验证 {connectedSources}/{sources.length}
            </p>
            <div className="mt-1">
              <TextLink onClick={() => dispatch({ type: "goto", page: "data" })}>数据源管理</TextLink>
              <span className="mx-2 text-dim">/</span>
              <TextLink onClick={() => dispatch({ type: "goto", page: "mcp" })}>MCP 配置</TextLink>
            </div>
          </div>
          <div className="card px-2.5 py-2">
            <div className="mb-1 font-medium">没有升成通知</div>
            <ul className="space-y-2">
              {(board?.ruleDrops ?? []).map((row) => (
                <li key={row.reason} className="rounded-lg bg-panel-2 px-2 py-1.5">
                  <div>
                    {row.reason} × {row.count}
                  </div>
                  <div className="text-[11px] text-dim">规则降噪挡下的告警，没有进入事件</div>
                </li>
              ))}
              <li className="rounded-lg bg-panel-2 px-2 py-1.5">
                <div>语义压掉 × {board ? board.dropped.length : "…"}</div>
                <div className="text-[11px] text-dim">已聚成事件，但不通知</div>
              </li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
