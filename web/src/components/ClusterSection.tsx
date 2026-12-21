import { useState } from 'react';
import { CheckCircle2, Cpu, RefreshCw, Server, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { Lang } from '../data/benchmarks';
import { COPY, DOCS_CLUSTER_URL } from '../data/content';
import { CopyButton } from './CopyButton';

interface ClusterSectionProps {
  lang: Lang;
}

const CLUSTER_SQL = `SHOW RUSTSQL CLUSTER;
ALTER CLUSTER ADD NODE 4 '10.0.0.4:6331' DATA;   -- 自动 zstd + SHA-256 快照追平
ALTER CLUSTER TRANSFER LEADER TO 2;              -- 计划维护前平滑切主`;

export function ClusterSection({ lang }: ClusterSectionProps) {
  const [failover, setFailover] = useState(false);
  const t = COPY[lang].cluster;

  return (
    <section id="cluster" className="relative py-20 sm:py-24">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-end">
          <div className="max-w-3xl">
            <p className="font-mono text-xs font-semibold tracking-[0.2em] text-orange-600 uppercase dark:text-orange-400">
              {t.eyebrow}
            </p>
            <h2 className="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white sm:text-4xl">
              {t.title}
            </h2>
            <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-400">
              {t.subtitle}
            </p>
          </div>

          <button
            type="button"
            onClick={() => setFailover((v) => !v)}
            className={`inline-flex shrink-0 items-center gap-2 self-start rounded-xl border px-4 py-2.5 text-xs font-semibold transition lg:self-end ${
              failover
                ? 'border-emerald-500/45 bg-emerald-500/12 text-emerald-800 hover:bg-emerald-500/20 dark:border-emerald-400/50 dark:bg-emerald-500/15 dark:text-emerald-200'
                : 'border-rose-500/45 bg-rose-500/10 text-rose-700 hover:bg-rose-500/18 dark:border-rose-400/45 dark:bg-rose-500/15 dark:text-rose-200'
            }`}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {failover ? t.simulateNormal : t.simulateFailover}
          </button>
        </div>

        {/* Live Quorum Status Banner */}
        <div
          className={`mt-6 flex items-start gap-3 rounded-xl border px-4 py-3 text-xs leading-relaxed sm:text-sm ${
            failover
              ? 'border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100'
              : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-900 dark:text-emerald-100'
          }`}
        >
          {failover ? (
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          ) : (
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
          )}
          <span>{failover ? t.statusFailover : t.statusNormal}</span>
        </div>

        {/* 3-Node 2+1 Topology Cards */}
        <div className="mt-6 grid gap-4 md:grid-cols-3">
          {/* Node 1 */}
          <div
            className={`surface-card rounded-2xl p-5 transition-all duration-300 ${
              failover
                ? 'border-rose-500/45 opacity-60'
                : 'border-orange-500/45 shadow-[0_0_28px_-14px_rgba(255,107,43,0.4)]'
            }`}
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Server className={`h-4 w-4 ${failover ? 'text-rose-500 dark:text-rose-400' : 'text-orange-500 dark:text-orange-400'}`} />
                <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">Node 1 · data</span>
              </div>
              <span
                className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold ${
                  failover
                    ? 'border-rose-500/40 bg-rose-500/12 text-rose-700 dark:bg-rose-500/15 dark:text-rose-300'
                    : 'border-orange-500/40 bg-orange-500/12 text-orange-700 dark:border-orange-400/40 dark:bg-orange-500/15 dark:text-orange-300'
                }`}
              >
                {failover ? 'OFFLINE' : 'LEADER'}
              </span>
            </div>
            <p className="mt-3 text-xs text-slate-600 dark:text-slate-400">
              {lang === 'zh'
                ? '高配物理机 A（多核 + NVMe）：SQLite + 实时列存 + DataFusion OLAP，对外监听 :6330 / :3307'
                : 'Bare-metal Host A (Multi-core + NVMe): SQLite + Columnar + DataFusion OLAP on :6330 / :3307'}
            </p>
            <div className="mt-4 flex items-center justify-between border-t border-slate-200/80 pt-3 font-mono text-[11px] dark:border-slate-800">
              <span className="text-slate-500">10.0.0.1:6330</span>
              <span className={failover ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'}>
                {failover ? 'Heartbeat Lost' : 'Raft Term #12'}
              </span>
            </div>
          </div>

          {/* Node 2 */}
          <div
            className={`surface-card rounded-2xl p-5 transition-all duration-300 ${
              failover
                ? 'border-orange-500/60 shadow-[0_0_32px_-12px_rgba(255,107,43,0.45)]'
                : 'border-sky-500/35'
            }`}
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Server className={`h-4 w-4 ${failover ? 'text-orange-500 dark:text-orange-400' : 'text-sky-600 dark:text-sky-400'}`} />
                <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">Node 2 · data</span>
              </div>
              <span
                className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold ${
                  failover
                    ? 'border-orange-500/45 bg-orange-500/15 text-orange-800 dark:border-orange-400/50 dark:bg-orange-500/20 dark:text-orange-200'
                    : 'border-sky-500/40 bg-sky-500/12 text-sky-700 dark:border-sky-400/40 dark:bg-sky-500/15 dark:text-sky-300'
                }`}
              >
                {failover ? 'NEW LEADER' : 'FOLLOWER · OLAP'}
              </span>
            </div>
            <p className="mt-3 text-xs text-slate-600 dark:text-slate-400">
              {lang === 'zh'
                ? '高配物理机 B（多核 + NVMe）：本地独立维护列存直出 OLAP 查询，写请求透明转发或秒级接管主节点'
                : 'Bare-metal Host B (Multi-core + NVMe): Local OLAP reads + transparent write forwarding / instant promotion'}
            </p>
            <div className="mt-4 flex items-center justify-between border-t border-slate-200/80 pt-3 font-mono text-[11px] dark:border-slate-800">
              <span className="text-slate-500">10.0.0.2:6330</span>
              <span className="text-emerald-600 dark:text-emerald-400">
                {failover ? 'Elected · Term #13 (2/3)' : 'Sync Lag 0 ms'}
              </span>
            </div>
          </div>

          {/* Node 3 (Voter) */}
          <div className="surface-card rounded-2xl p-5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">Node 3 · voter</span>
              </div>
              <span className="rounded-full border border-emerald-500/35 bg-emerald-500/12 px-2.5 py-0.5 font-mono text-[10px] font-bold text-emerald-700 dark:border-emerald-400/35 dark:bg-emerald-500/15 dark:text-emerald-300">
                {failover ? 'QUORUM VOTE (2/3)' : 'ARBITER · 1C1G'}
              </span>
            </div>
            <p className="mt-3 text-xs text-slate-600 dark:text-slate-400">
              {lang === 'zh'
                ? '轻量云主机（1C1G 起）：仅保留 SQLite + Raft 日志参与选主仲裁，自动关闭列存省资源，意外当主自动让位'
                : 'Lightweight VM (1 vCPU / 1 GiB): SQLite + Raft vote only, columnar auto-disabled, auto-yields leadership to Data'}
            </p>
            <div className="mt-4 flex items-center justify-between border-t border-slate-200/80 pt-3 font-mono text-[11px] dark:border-slate-800">
              <span className="text-slate-500">10.0.0.3:6331 (RPC)</span>
              <span className="text-emerald-600 dark:text-emerald-400">Columnar OFF</span>
            </div>
          </div>
        </div>

        {/* SQL Cluster Ops Bar */}
        <div className="mt-5 overflow-hidden rounded-2xl border border-slate-800/90 bg-[#060a14] shadow-lg dark:border-slate-700/70">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 bg-[#080d1a] px-4 py-2.5">
            <div className="flex items-center gap-2 font-mono text-xs text-slate-300">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
              {lang === 'zh' ? '在线 SQL 动态扩缩容与切主（无需重启）' : 'Online SQL Cluster Lifecycle (Zero Restart)'}
            </div>
            <div className="flex items-center gap-2">
              <a
                href={DOCS_CLUSTER_URL}
                target="_blank"
                rel="noreferrer"
                className="font-mono text-[11px] text-sky-400 hover:text-sky-300"
              >
                CLUSTER_DESIGN.md →
              </a>
              <CopyButton
                text={CLUSTER_SQL}
                label={lang === 'zh' ? '复制' : 'Copy'}
                copiedLabel={lang === 'zh' ? '已复制' : 'Copied'}
              />
            </div>
          </div>
          <pre className="overflow-x-auto bg-[#060a14] p-4 font-mono text-xs leading-6 text-slate-200">
            <code>{CLUSTER_SQL}</code>
          </pre>
        </div>
      </div>
    </section>
  );
}
