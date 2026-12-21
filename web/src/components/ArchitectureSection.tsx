import { useState } from 'react';
import { ArrowDown, Cpu, Database, GitBranch, HardDrive, Network, Shield, Zap } from 'lucide-react';
import type { Lang } from '../data/benchmarks';
import { COPY } from '../data/content';

interface ArchitectureSectionProps {
  lang: Lang;
}

type PathMode = 'olap' | 'write' | 'point';

export function ArchitectureSection({ lang }: ArchitectureSectionProps) {
  const [mode, setMode] = useState<PathMode>('olap');
  const t = COPY[lang].arch;
  const currentMode = t.modes.find((m) => m.id === mode) ?? t.modes[0];

  const isOlap = mode === 'olap';
  const isWrite = mode === 'write';
  const isPoint = mode === 'point';

  return (
    <section
      id="architecture"
      className="relative border-y border-slate-200/80 bg-slate-100/70 py-20 dark:border-slate-800/60 dark:bg-[#070c18]/70 sm:py-24"
    >
      <div className="pointer-events-none absolute inset-0 bg-dot-matrix opacity-35 [mask-image:radial-gradient(ellipse_70%_70%_at_50%_50%,#000_40%,transparent_100%)] dark:opacity-25" />
      <div className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-6 xl:flex-row xl:items-end">
          <div className="max-w-xl">
            <p className="font-mono text-xs font-semibold tracking-[0.2em] text-sky-600 uppercase dark:text-sky-400">
              {t.eyebrow}
            </p>
            <h2 className="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white sm:text-4xl">
              {t.title}
            </h2>
            <p className="mt-3 text-base text-slate-600 dark:text-slate-400">{t.subtitle}</p>
          </div>

          {/* Interactive Path Selector */}
          <div
            role="tablist"
            aria-label="Architecture Paths"
            className="inline-flex shrink-0 flex-wrap gap-1.5 rounded-xl border border-slate-200 bg-white/90 p-1.5 shadow-xs dark:border-slate-800 dark:bg-slate-950/80"
          >
            {t.modes.map((m) => {
              const active = m.id === mode;
              const activeCls =
                m.id === 'olap'
                  ? 'border-sky-500/40 bg-sky-500/15 text-sky-800 dark:text-sky-200'
                  : m.id === 'write'
                    ? 'border-orange-500/40 bg-orange-500/15 text-orange-800 dark:text-orange-200'
                    : 'border-amber-500/40 bg-amber-500/15 text-amber-800 dark:text-amber-200';
              return (
                <button
                  key={m.id}
                  role="tab"
                  type="button"
                  aria-selected={active}
                  onClick={() => setMode(m.id)}
                  className={`whitespace-nowrap rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition ${
                    active
                      ? activeCls
                      : 'border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-200'
                  }`}
                >
                  {m.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Active Path Description Pill */}
        <div className="mt-6 rounded-xl border border-slate-200/90 bg-white/90 px-4 py-3 text-sm text-slate-700 shadow-xs dark:border-slate-800/80 dark:bg-slate-900/60 dark:text-slate-300">
          <span
            className={`mr-2 inline-block h-2 w-2 rounded-full ${
              isOlap ? 'bg-sky-500 dark:bg-sky-400' : isWrite ? 'bg-orange-500 dark:bg-orange-400' : 'bg-amber-500 dark:bg-amber-400'
            }`}
          />
          {currentMode.desc}
        </div>

        {/* Interactive Layered Diagram */}
        <div className="surface-card mt-6 overflow-hidden rounded-2xl p-5 sm:p-8">
          {/* Layer 1: Clients */}
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-slate-200/90 bg-slate-50/90 px-4 py-3.5 dark:border-slate-700/70 dark:bg-slate-900/75">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                  <Network className="h-4 w-4 text-orange-500 dark:text-orange-400" />
                  {lang === 'zh' ? '7 语言零依赖原生 SDK' : '7 Zero-Dep Native SDKs'}
                </span>
                <span className="rounded bg-orange-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-orange-700 dark:text-orange-300">
                  rustsql:// :6330
                </span>
              </div>
              <p className="mt-1.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Node.js · Python · Go · Rust · Java JDBC · PHP · C/C++
              </p>
            </div>

            <div className="rounded-xl border border-slate-200/90 bg-slate-50/90 px-4 py-3.5 dark:border-slate-700/70 dark:bg-slate-900/75">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                  <Shield className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                  {lang === 'zh' ? 'MySQL 8 协议管理工具 & BI' : 'MySQL 8 Admin Tools & BI'}
                </span>
                <span className="rounded bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-700 dark:text-sky-300">
                  MySQL v10 :3307
                </span>
              </div>
              <p className="mt-1.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Navicat · DBeaver · DataGrip · mysql 8.0 CLI · Virtual information_schema
              </p>
            </div>
          </div>

          {/* Connector */}
          <div className="my-3 flex justify-center">
            <div className="flex items-center gap-2 rounded-full border border-slate-200 bg-slate-100 px-3 py-1 font-mono text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
              <ArrowDown className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
              tokio + rustls · HMAC-SHA256 Auth · Per-DB RBAC
            </div>
          </div>

          {/* Single Native Process Boundary */}
          <div className="rounded-2xl border border-slate-200 bg-slate-50/80 p-4 dark:border-slate-700/70 dark:bg-[#060a15]/90 sm:p-6">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/90 pb-3 dark:border-slate-800/80">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-gradient-to-r from-orange-500 to-sky-500" />
                <span className="font-mono text-xs font-bold tracking-wide text-slate-800 dark:text-slate-200">
                  ./rustsql — {lang === 'zh' ? '单一原生二进制进程 (Zero JVM)' : 'Single Native Binary Process (Zero JVM)'}
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500">
                {lang === 'zh' ? '同进程零拷贝内存共享' : 'In-process zero-copy memory'}
              </span>
            </div>

            {/* Layer 2: Smart SQL Router */}
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-2xs dark:border-slate-700/80 dark:bg-slate-900/80">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
                  <GitBranch className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                  {lang === 'zh' ? '智能 SQL 路由与改写层' : 'Smart SQL Router & Rewriter'}
                </div>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  sqlparser · LogicalPlan Cache · Dirty-Column Guard · Index Selectivity
                </span>
              </div>
            </div>

            {/* Layer 3: Three Execution Engines */}
            <div className="mt-4 grid gap-3.5 lg:grid-cols-3">
              {/* Write Path */}
              <div
                className={`rounded-xl border p-4 transition-all duration-300 ${
                  isWrite
                    ? 'border-orange-500/60 bg-orange-500/10 shadow-[0_0_28px_-10px_rgba(255,107,43,0.4)] dark:border-orange-400/70 dark:bg-orange-500/12'
                    : 'border-slate-200 bg-white/70 opacity-60 dark:border-slate-800 dark:bg-slate-900/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-sm font-bold text-orange-800 dark:text-orange-200">
                    <Zap className="h-4 w-4 text-orange-500 dark:text-orange-400" />
                    {lang === 'zh' ? 'Writer 组提交引擎' : 'Group Commit Writer'}
                  </span>
                  <span className="font-mono text-[10px] font-semibold text-orange-700 dark:text-orange-300">ACID WAL</span>
                </div>
                <ul className="mt-3 space-y-1.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  <li>• {lang === 'zh' ? '单库专职 Writer + Group Commit' : 'Dedicated Writer + Group Commit'}</li>
                  <li>• {lang === 'zh' ? 'SAVEPOINT 单条错误隔离' : 'Per-stmt SAVEPOINT isolation'}</li>
                  <li>• {lang === 'zh' ? 'preupdate / commit 零拷贝同步' : 'Zero-copy preupdate/commit hooks'}</li>
                </ul>
              </div>

              {/* Point Lookup Path */}
              <div
                className={`rounded-xl border p-4 transition-all duration-300 ${
                  isPoint
                    ? 'border-amber-500/60 bg-amber-500/10 shadow-[0_0_28px_-10px_rgba(245,158,11,0.35)] dark:border-amber-400/70 dark:bg-amber-500/12'
                    : 'border-slate-200 bg-white/70 opacity-60 dark:border-slate-800 dark:bg-slate-900/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-sm font-bold text-amber-800 dark:text-amber-200">
                    <Database className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                    {lang === 'zh' ? 'SQLite WAL 只读池' : 'SQLite WAL Read Pool'}
                  </span>
                  <span className="font-mono text-[10px] font-semibold text-amber-700 dark:text-amber-300">0.5 ms</span>
                </div>
                <ul className="mt-3 space-y-1.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  <li>• {lang === 'zh' ? '主键点查 / 高选择性索引 LIMIT' : 'PK & selective B-Tree + LIMIT'}</li>
                  <li>• {lang === 'zh' ? '脏列与冷门 SQLite 语法 100% 兜底' : '100% fallback for dirty cols & UDFs'}</li>
                  <li>• {lang === 'zh' ? '读写完全并发无阻塞' : 'Non-blocking concurrent WAL reads'}</li>
                </ul>
              </div>

              {/* Columnar OLAP Path */}
              <div
                className={`rounded-xl border p-4 transition-all duration-300 ${
                  isOlap
                    ? 'border-sky-500/65 bg-sky-500/10 shadow-[0_0_32px_-10px_rgba(14,165,233,0.45)] dark:border-sky-400/70 dark:bg-sky-500/12'
                    : isWrite
                      ? 'border-sky-500/40 bg-sky-500/6 dark:bg-sky-500/8'
                      : 'border-slate-200 bg-white/70 opacity-60 dark:border-slate-800 dark:bg-slate-900/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-sm font-bold text-sky-800 dark:text-sky-200">
                    <Cpu className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                    {lang === 'zh' ? 'DataFusion 向量化列存' : 'DataFusion Columnar OLAP'}
                  </span>
                  <span className="font-mono text-[10px] font-semibold text-sky-700 dark:text-sky-300">297.8 ms</span>
                </div>
                <ul className="mt-3 space-y-1.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                  <li>• {lang === 'zh' ? 'Arrow Delta + 64 位 RoaringTreemap' : 'Arrow Delta + 64-bit RoaringTreemap'}</li>
                  <li>• {lang === 'zh' ? 'Clock 热列缓存 + Utf8View + SIMD' : 'Clock column cache + Utf8View + SIMD'}</li>
                  <li>• {lang === 'zh' ? 'Morsel 切片 + Parquet Page Index' : 'Morsel slicing + Parquet Page Index'}</li>
                </ul>
              </div>
            </div>

            {/* Layer 4: Storage Layout */}
            <div className="mt-4 grid gap-3 border-t border-slate-200/90 pt-4 dark:border-slate-800/80 sm:grid-cols-3">
              <div
                className={`flex items-center gap-3 rounded-xl border px-3.5 py-2.5 ${
                  isWrite || isPoint
                    ? 'border-orange-500/45 bg-orange-500/8'
                    : 'border-slate-200 bg-white/70 dark:border-slate-800 dark:bg-slate-900/50'
                }`}
              >
                <HardDrive className="h-4 w-4 shrink-0 text-orange-500 dark:text-orange-400" />
                <div className="min-w-0 font-mono text-[11px]">
                  <div className="font-semibold text-slate-900 dark:text-slate-200">main.db &amp; -wal</div>
                  <div className="truncate text-slate-500 dark:text-slate-400">
                    {lang === 'zh' ? '唯一真相源 · 崩溃安全' : 'Single source of truth'}
                  </div>
                </div>
              </div>

              <div
                className={`flex items-center gap-3 rounded-xl border px-3.5 py-2.5 ${
                  isOlap || isWrite
                    ? 'border-sky-500/45 bg-sky-500/8'
                    : 'border-slate-200 bg-white/70 dark:border-slate-800 dark:bg-slate-900/50'
                }`}
              >
                <HardDrive className="h-4 w-4 shrink-0 text-sky-600 dark:text-sky-400" />
                <div className="min-w-0 font-mono text-[11px]">
                  <div className="font-semibold text-slate-900 dark:text-slate-200">columnar/ (ZSTD Parquet)</div>
                  <div className="truncate text-slate-500 dark:text-slate-400">
                    {lang === 'zh' ? '派生列存 · 缺失自动重建' : 'Derived OLAP · Auto-rebuild'}
                  </div>
                </div>
              </div>

              <div
                className={`flex items-center gap-3 rounded-xl border px-3.5 py-2.5 ${
                  isWrite
                    ? 'border-emerald-500/45 bg-emerald-500/8'
                    : 'border-slate-200 bg-white/70 dark:border-slate-800 dark:bg-slate-900/50'
                }`}
              >
                <HardDrive className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <div className="min-w-0 font-mono text-[11px]">
                  <div className="font-semibold text-slate-900 dark:text-slate-200">cdc/ (.rlog.zst)</div>
                  <div className="truncate text-slate-500 dark:text-slate-400">
                    {lang === 'zh' ? '寻址压缩 Binlog · 零主库放大' : 'Seekable Zstd CDC Binlog'}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
