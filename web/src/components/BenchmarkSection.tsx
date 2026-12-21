import { useState } from 'react';
import { AlertCircle, ArrowUpRight, CheckCircle2, Flame, Snowflake } from 'lucide-react';
import {
  SIX_ENGINES,
  SOAK_24H_METRICS,
  WARM_Q1_Q12,
  type Lang,
} from '../data/benchmarks';
import { COPY, DOCS_BENCH_URL, DOCS_SOAK_URL } from '../data/content';

interface BenchmarkSectionProps {
  lang: Lang;
  version: string;
}

type BenchTab = 'overview' | 'q1q12' | 'matrix' | 'soak';

function calcLogPercent(ms: number, maxMs: number): number {
  const minLog = Math.log10(150);
  const maxLog = Math.log10(maxMs);
  const valLog = Math.log10(Math.max(ms, 150));
  const pct = 14 + ((valLog - minLog) / (maxLog - minLog)) * 86;
  return Math.max(12, Math.min(100, pct));
}

export function BenchmarkSection({ lang, version }: BenchmarkSectionProps) {
  const [tab, setTab] = useState<BenchTab>('overview');
  const [cacheMode, setCacheMode] = useState<'warm' | 'cold'>('warm');
  const t = COPY[lang].bench;

  const engines = SIX_ENGINES.map((e) => (e.id === 'rustsql' ? { ...e, version } : e));
  const sortedEngines = [...engines].sort((a, b) =>
    cacheMode === 'warm' ? a.warmTotalMs - b.warmTotalMs : a.coldTotalMs - b.coldTotalMs,
  );
  const maxMs = Math.max(
    ...sortedEngines.map((e) => (cacheMode === 'warm' ? e.warmTotalMs : e.coldTotalMs)),
  );

  return (
    <section id="benchmarks" className="relative py-20 sm:py-24">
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

          <a
            href={tab === 'soak' ? DOCS_SOAK_URL : DOCS_BENCH_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex shrink-0 items-center gap-1.5 self-start rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 shadow-2xs transition hover:border-sky-500/60 hover:text-slate-950 dark:border-slate-700/80 dark:bg-slate-900/70 dark:text-slate-200 dark:hover:border-sky-400/50 dark:hover:text-white lg:self-end"
          >
            {lang === 'zh' ? '查看完整压测报告' : 'Full Benchmark Report'}
            <ArrowUpRight className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
          </a>
        </div>

        {/* Benchmark Navigation Tabs */}
        <div
          role="tablist"
          aria-label="Benchmark Views"
          className="mt-8 flex flex-wrap gap-2 border-b border-slate-200/80 pb-4 dark:border-slate-800/80"
        >
          {t.tabs.map((item) => {
            const active = item.id === tab;
            return (
              <button
                key={item.id}
                role="tab"
                type="button"
                aria-selected={active}
                onClick={() => setTab(item.id)}
                className={`rounded-xl border px-4 py-2 text-sm font-semibold transition ${
                  active
                    ? 'border-orange-500/45 bg-orange-500/12 text-orange-800 shadow-2xs dark:bg-orange-500/15 dark:text-orange-200'
                    : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:text-slate-900 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400 dark:hover:border-slate-700 dark:hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        {/* TAB 1: 10M OLAP Ranking */}
        {tab === 'overview' && (
          <div className="mt-6 space-y-6">
            <div className="surface-card rounded-2xl p-5 sm:p-7">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                    {lang === 'zh'
                      ? '1,000 万行订单表 Q1–Q12 合计耗时（越低越好，对数比例尺）'
                      : '10M-Row Orders Q1–Q12 Total Latency (Lower is Better · Log Scale)'}
                  </h3>
                  <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
                    AMD Ryzen AI MAX+ 395 · 8 Threads · ~8 GiB Limit · NVMe SSD · 12/12 Checksum Verified
                  </p>
                </div>

                {/* Warm / Cold Toggle */}
                <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1 dark:border-slate-800 dark:bg-slate-950">
                  <button
                    type="button"
                    onClick={() => setCacheMode('warm')}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                      cacheMode === 'warm'
                        ? 'bg-orange-500/15 text-orange-800 dark:bg-orange-500/20 dark:text-orange-200'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                    }`}
                  >
                    <Flame className="h-3.5 w-3.5 text-orange-500 dark:text-orange-400" />
                    {t.warmLabel}
                  </button>
                  <button
                    type="button"
                    onClick={() => setCacheMode('cold')}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                      cacheMode === 'cold'
                        ? 'bg-sky-500/15 text-sky-800 dark:bg-sky-500/20 dark:text-sky-200'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                    }`}
                  >
                    <Snowflake className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    {t.coldLabel}
                  </button>
                </div>
              </div>

              <div className="mt-7 space-y-4">
                {sortedEngines.map((eng) => {
                  const val = cacheMode === 'warm' ? eng.warmTotalMs : eng.coldTotalMs;
                  const pct = calcLogPercent(val, maxMs);
                  const rustVal = cacheMode === 'warm' ? 297.8 : 775.4;
                  const ratio = val / rustVal;

                  return (
                    <div
                      key={eng.id}
                      className={`rounded-xl border p-3.5 transition ${
                        eng.highlight
                          ? 'border-orange-500/45 bg-gradient-to-r from-orange-500/10 via-white to-sky-500/10 dark:from-orange-500/12 dark:via-slate-900/70 dark:to-sky-500/10'
                          : 'border-slate-200/90 bg-slate-50/70 dark:border-slate-800/80 dark:bg-slate-900/40'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`text-sm font-bold ${
                              eng.highlight ? 'text-slate-950 dark:text-white' : 'text-slate-800 dark:text-slate-200'
                            }`}
                          >
                            {eng.name}
                          </span>
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {eng.version}
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                              eng.arch === 'C/S'
                                ? 'bg-slate-200/80 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
                                : 'bg-slate-200/50 text-slate-500 dark:bg-slate-800/60 dark:text-slate-400'
                            }`}
                          >
                            {eng.arch}
                          </span>
                          {eng.highlight && cacheMode === 'warm' && (
                            <span className="rounded-full border border-emerald-500/35 bg-emerald-500/12 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-700 dark:border-emerald-400/35 dark:bg-emerald-500/15 dark:text-emerald-300">
                              {lang === 'zh'
                                ? '领先 ClickHouse 16.9% · 快于 SQLite 244×'
                                : '16.9% faster than ClickHouse · 244× vs SQLite'}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-2.5 font-mono">
                          {!eng.highlight && ratio > 1.05 && (
                            <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
                              {ratio.toFixed(1)}× {lang === 'zh' ? '慢' : 'slower'}
                            </span>
                          )}
                          <span
                            className={`text-sm font-extrabold tabular-nums ${
                              eng.highlight ? 'text-orange-600 dark:text-orange-300' : 'text-slate-800 dark:text-slate-200'
                            }`}
                          >
                            {val.toLocaleString('en-US', {
                              minimumFractionDigits: 1,
                              maximumFractionDigits: 1,
                            })}{' '}
                            ms
                          </span>
                        </div>
                      </div>

                      <div className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800/90">
                        <div
                          className={`h-full rounded-full transition-all duration-500 ${
                            eng.highlight
                              ? 'bg-gradient-to-r from-[#FF9A3C] via-[#FF6B2B] to-[#0EA5E9] dark:to-[#38BDF8]'
                              : eng.id === 'duckdb' || eng.id === 'clickhouse'
                                ? 'bg-sky-500/75 dark:bg-sky-500/65'
                                : 'bg-slate-400 dark:bg-slate-600'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>

                      <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
                        {lang === 'zh' ? eng.noteZh : eng.noteEn}
                      </p>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Key Takeaway Cards */}
            <div className="grid gap-4 md:grid-cols-3">
              <div className="surface-card rounded-2xl p-5">
                <div className="font-mono text-xs font-semibold text-sky-600 dark:text-sky-400">
                  VS CLICKHOUSE 27.1
                </div>
                <div className="mt-2 font-mono text-2xl font-extrabold text-slate-900 dark:text-white">
                  7 / 12 项反超
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {lang === 'zh'
                    ? '热缓存 Q1/Q2/Q7/Q9/Q10/Q11/Q12 共 7 项领先 ClickHouse（Q11 模糊匹配快 2.40×、Q1 快 2.33×、主键点查快 29×）。'
                    : 'Beats ClickHouse on 7 of 12 warm queries (Q11 LIKE 2.40×, Q1 2.33×, plus 29× faster PK lookups).'}
                </p>
              </div>
              <div className="surface-card rounded-2xl p-5">
                <div className="font-mono text-xs font-semibold text-orange-600 dark:text-orange-400">
                  VS SQLITE 3.46.1
                </div>
                <div className="mt-2 font-mono text-2xl font-extrabold text-slate-900 dark:text-white">
                  告别 205 GB WAL 雪崩
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {lang === 'zh'
                    ? '千万行 HTAP 下原生 SQLite 因长查询钉住 WAL 膨胀至 205 GB 并报错；RustSQL 盘占稳守 2.13 GB、并发 OLAP 吞吐高 500×。'
                    : 'Under 10M-row HTAP, SQLite WAL bloats to 205 GB and errors; RustSQL holds 2.13 GB disk & 500× higher concurrent OLAP.'}
                </p>
              </div>
              <div className="surface-card rounded-2xl p-5">
                <div className="font-mono text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                  COPY FROM INGEST
                </div>
                <div className="mt-2 font-mono text-2xl font-extrabold text-slate-900 dark:text-white">
                  13.4 s · 761k rows/s
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {lang === 'zh'
                    ? '原生流式导入 1,022 万行（1.1 GiB CSV）直通列存 Parquet，快于 MySQL（24.1s）且双引擎落盘仅 1,839 MB（不到 PG 一半）。'
                    : 'Native streaming bulk load ingests 10.22M rows in 13.4s, faster than MySQL (24.1s) at less than half of Postgres disk size.'}
                </p>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: Q1-Q12 Detailed Breakdown */}
        {tab === 'q1q12' && (
          <div className="surface-card mt-6 overflow-hidden rounded-2xl">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 px-5 py-4 dark:border-slate-800/80">
              <div>
                <h3 className="text-base font-bold text-slate-900 dark:text-white">
                  {lang === 'zh'
                    ? 'Q1–Q12 热缓存逐条耗时对比（单位 ms，越低越好）'
                    : 'Q1–Q12 Warm Cache Per-Query Latency (ms, Lower is Better)'}
                </h3>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  {lang === 'zh'
                    ? '绿色标注为 RustSQL 反超 ClickHouse 的 7 项查询；12/12 与 PostgreSQL 校验和 100% 一致'
                    : 'Emerald badges mark the 7 queries where RustSQL outperforms ClickHouse (12/12 exact PG checksum parity)'}
                </p>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 font-mono text-[11px] text-slate-500 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-400">
                    <th className="px-4 py-3">ID</th>
                    <th className="px-4 py-3">{lang === 'zh' ? '查询语义 (1,000 万行)' : 'Query Workload (10M rows)'}</th>
                    <th className="px-4 py-3 text-right text-orange-600 dark:text-orange-300">RustSQL</th>
                    <th className="px-4 py-3 text-right">ClickHouse</th>
                    <th className="px-4 py-3 text-right">DuckDB</th>
                    <th className="px-4 py-3 text-right">PostgreSQL</th>
                    <th className="px-4 py-3 text-right">MySQL</th>
                    <th className="px-4 py-3 text-right">SQLite</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 font-mono tabular-nums dark:divide-slate-800/60">
                  {WARM_Q1_Q12.map((q) => (
                    <tr key={q.id} className="transition hover:bg-slate-50 dark:hover:bg-slate-800/35">
                      <td className="px-4 py-3 font-bold text-slate-900 dark:text-white">
                        <span className="mr-1.5">{q.id}</span>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] ${
                            q.route === 'OLAP'
                              ? 'bg-sky-500/15 text-sky-700 dark:text-sky-300'
                              : 'bg-orange-500/15 text-orange-700 dark:text-orange-300'
                          }`}
                        >
                          {q.route === 'OLAP' ? 'O' : 'S'}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-sans text-slate-700 dark:text-slate-300">
                        {lang === 'zh' ? q.labelZh : q.labelEn}
                      </td>
                      <td className="px-4 py-3 text-right font-bold">
                        <span
                          className={
                            q.beatsClickHouse
                              ? 'rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-300'
                              : 'text-orange-600 dark:text-orange-300'
                          }
                        >
                          {q.rustsql.toFixed(1)}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right text-slate-700 dark:text-slate-300">{q.clickhouse.toFixed(1)}</td>
                      <td className="px-4 py-3 text-right text-slate-700 dark:text-slate-300">{q.duckdb.toFixed(1)}</td>
                      <td className="px-4 py-3 text-right text-slate-500 dark:text-slate-400">
                        {q.postgres.toLocaleString('en-US', { minimumFractionDigits: 1 })}
                      </td>
                      <td className="px-4 py-3 text-right text-slate-500 dark:text-slate-400">
                        {q.mysql.toLocaleString('en-US', { minimumFractionDigits: 1 })}
                      </td>
                      <td className="px-4 py-3 text-right text-slate-500 dark:text-slate-400">
                        {q.sqlite.toLocaleString('en-US', { minimumFractionDigits: 1 })}
                      </td>
                    </tr>
                  ))}
                  <tr className="bg-slate-100/90 font-bold text-slate-900 dark:bg-slate-900/90 dark:text-white">
                    <td className="px-4 py-3.5" colSpan={2}>
                      {lang === 'zh' ? '合计 Q1–Q12 热缓存总耗时 (ms)' : 'Total Warm OLAP Q1–Q12 (ms)'}
                    </td>
                    <td className="px-4 py-3.5 text-right text-emerald-700 dark:text-emerald-300">297.8</td>
                    <td className="px-4 py-3.5 text-right text-slate-800 dark:text-slate-200">348.1</td>
                    <td className="px-4 py-3.5 text-right text-sky-700 dark:text-sky-300">248.6</td>
                    <td className="px-4 py-3.5 text-right text-slate-500 dark:text-slate-400">7,222.0</td>
                    <td className="px-4 py-3.5 text-right text-slate-500 dark:text-slate-400">71,898.4</td>
                    <td className="px-4 py-3.5 text-right text-slate-500 dark:text-slate-400">72,675.9</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 3: Full 6-Engine Matrix */}
        {tab === 'matrix' && (
          <div className="mt-6 space-y-4">
            <div className="surface-card overflow-hidden rounded-2xl">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 font-mono text-[11px] text-slate-500 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-400">
                      <th className="px-4 py-3">{lang === 'zh' ? '引擎' : 'Engine'}</th>
                      <th className="px-4 py-3 text-right">{lang === 'zh' ? '导入+索引 (s)' : 'Load+Idx (s)'}</th>
                      <th className="px-4 py-3 text-right">{lang === 'zh' ? '落盘 (MB)' : 'Disk (MB)'}</th>
                      <th className="px-4 py-3 text-right">{lang === 'zh' ? '冷 / 热 OLAP (ms)' : 'Cold / Warm (ms)'}</th>
                      <th className="px-4 py-3">{lang === 'zh' ? '纯 OLTP 点查 / 写' : 'OLTP Read / Write'}</th>
                      <th className="px-4 py-3">{lang === 'zh' ? 'HTAP 混合并发' : 'HTAP Mixed'}</th>
                      <th className="px-4 py-3 text-right">{lang === 'zh' ? '内存稳态 / 峰' : 'RAM Steady / Peak'}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/70 font-mono tabular-nums dark:divide-slate-800/60">
                    {engines.map((e) => (
                      <tr
                        key={e.id}
                        className={
                          e.highlight
                            ? 'bg-orange-500/8 text-slate-900 dark:bg-orange-500/10 dark:text-white'
                            : 'text-slate-700 hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-800/35'
                        }
                      >
                        <td className="px-4 py-3.5 font-sans font-bold">
                          <span className={e.highlight ? 'text-orange-600 dark:text-orange-300' : 'text-slate-900 dark:text-white'}>
                            {e.name}
                          </span>{' '}
                          <span className="font-mono text-[10px] font-normal text-slate-500 dark:text-slate-400">
                            {e.version} ({e.arch})
                          </span>
                        </td>
                        <td className="px-4 py-3.5 text-right">{e.loadSec}</td>
                        <td className="px-4 py-3.5 text-right">{e.diskMb.toLocaleString()}</td>
                        <td className="px-4 py-3.5 text-right font-semibold">
                          {e.coldTotalMs.toLocaleString()} /{' '}
                          <span className={e.highlight ? 'text-emerald-700 dark:text-emerald-300' : ''}>
                            {e.warmTotalMs.toLocaleString()}
                          </span>
                        </td>
                        <td className="px-4 py-3.5">
                          {e.oltpPointQps} / {e.oltpWriteTps}
                        </td>
                        <td className="px-4 py-3.5">{e.htapSummary}</td>
                        <td className="px-4 py-3.5 text-right">{e.memoryGb}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Honest Physical Boundary Box */}
            <div className="flex items-start gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 dark:border-amber-500/30 dark:bg-amber-500/8">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
              <div className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                <span className="font-bold text-amber-800 dark:text-amber-200">{t.honestyTitle}：</span>
                {t.honestyBody}
              </div>
            </div>
          </div>
        )}

        {/* TAB 4: 24h High-Entropy Endurance */}
        {tab === 'soak' && (
          <div className="mt-6 space-y-5">
            <div className="grid gap-4 md:grid-cols-2">
              {SOAK_24H_METRICS.map((m) => (
                <div key={m.labelEn} className="surface-card rounded-2xl p-5">
                  <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                    {lang === 'zh' ? m.labelZh : m.labelEn}
                  </div>
                  <div className="mt-4 flex flex-wrap items-baseline gap-3 font-mono">
                    <span className="text-xs text-slate-400 line-through dark:text-slate-500">{m.before}</span>
                    <span className="text-slate-400 dark:text-slate-600">→</span>
                    <span className="text-xl font-extrabold text-sky-600 dark:text-sky-300">{m.after}</span>
                  </div>
                  <div className="mt-3 inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] font-medium text-emerald-700 dark:border-emerald-500/30 dark:text-emerald-300">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {lang === 'zh' ? m.deltaZh : m.deltaEn}
                  </div>
                </div>
              ))}
            </div>

            <div className="surface-card rounded-2xl p-5 font-mono text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {lang === 'zh'
                ? '8 vCPU / 15 GiB Linux 云主机连续满载 24 小时：承受 5.2+ GiB 不可压缩高熵 JSON & BLOB、268.6 万次短连接建断、4.55 万次事务中断网与 1,337 万次持续写入后，CPU 瞬时回落 0.03%，ESTABLISHED=0，CLOSE_WAIT=0，WAL 峰仅 64.1 MiB，全部表 delta=0 / lag=0。'
                : '24h sustained saturation on 8 vCPU / 15 GiB cloud VM: 5.2+ GiB incompressible JSON & BLOB, 2.68M connection churns, 45.5k mid-tx disconnects, 13.37M writes -> instant cooldown to 0.03% CPU, 0 CLOSE_WAIT, 64.1 MiB peak WAL, 0 delta lag.'}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
