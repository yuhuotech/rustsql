import { useState } from 'react';
import { ArrowRight, BarChart3, Cpu, Terminal, Zap } from 'lucide-react';
import { HERO_TERMINAL_SCENARIOS, type Lang } from '../data/benchmarks';
import { COPY } from '../data/content';

interface HeroSectionProps {
  lang: Lang;
  version: string;
}

export function HeroSection({ lang, version }: HeroSectionProps) {
  const [activeIdx, setActiveIdx] = useState(0);
  const t = COPY[lang].hero;
  const scenario = HERO_TERMINAL_SCENARIOS[activeIdx];
  const isOlap = scenario.engine === 'OLAP';

  return (
    <section className="relative overflow-hidden border-b border-slate-200/80 pt-14 pb-20 dark:border-slate-800/60 sm:pt-20 sm:pb-24 lg:pt-24 lg:pb-28">
      {/* Architectural blueprint backdrop + dual engine ambient glows */}
      <div className="pointer-events-none absolute inset-0 bg-blueprint-grid opacity-80 [mask-image:radial-gradient(ellipse_75%_65%_at_50%_20%,#000_55%,transparent_100%)] dark:opacity-70" />
      <div
        className="pointer-events-none absolute -top-28 left-1/4 h-[420px] w-[560px] -translate-x-1/2 rounded-full opacity-15 blur-[120px] dark:opacity-25"
        style={{ background: 'radial-gradient(circle, #ff6b2b 0%, transparent 70%)' }}
      />
      <div
        className="pointer-events-none absolute top-16 right-0 h-[400px] w-[520px] rounded-full opacity-15 blur-[130px] dark:opacity-20"
        style={{ background: 'radial-gradient(circle, #38bdf8 0%, transparent 70%)' }}
      />

      <div className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="grid items-center gap-12 lg:grid-cols-12 lg:gap-10">
          {/* Left Editorial Column */}
          <div className="min-w-0 lg:col-span-6">
            <div className="inline-flex max-w-full items-center gap-2 rounded-full border border-slate-300/80 bg-white/90 px-3.5 py-1.5 text-xs font-medium text-slate-700 shadow-sm backdrop-blur dark:border-slate-700/80 dark:bg-slate-900/80 dark:text-slate-300">
              <span className="relative flex h-2 w-2 shrink-0">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-orange-400 opacity-75" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-orange-500" />
              </span>
              <span className="truncate font-mono tracking-tight">
                {version} · {t.badge}
              </span>
            </div>

            <h1 className="mt-6 text-[2rem] leading-[1.18] font-extrabold tracking-tight text-slate-950 dark:text-white sm:text-5xl lg:text-[3.35rem] lg:leading-[1.12]">
              <span className="block">{t.titleTop}</span>
              <span className="mt-1 block bg-gradient-to-r from-[#EA4C09] via-[#FF6B2B] to-[#0284C7] bg-clip-text text-transparent dark:from-[#FFB347] dark:via-[#FF6B2B] dark:to-[#38BDF8]">
                {t.titleAccent}
              </span>
            </h1>

            <p className="mt-6 max-w-xl text-base leading-relaxed text-slate-600 dark:text-slate-300/90 sm:text-lg">
              {t.subtitle}
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-3.5">
              <a
                href="#quickstart"
                className="btn-rust inline-flex items-center gap-2 rounded-xl px-6 py-3 text-sm font-semibold text-white"
              >
                <Zap className="h-4 w-4" />
                {t.ctaPrimary}
                <ArrowRight className="h-4 w-4" />
              </a>
              <a
                href="#benchmarks"
                className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white/90 px-5 py-3 text-sm font-semibold text-slate-800 shadow-xs backdrop-blur transition hover:border-sky-500/60 hover:bg-slate-50 hover:text-slate-950 dark:border-slate-700/80 dark:bg-slate-900/70 dark:text-slate-200 dark:hover:border-sky-400/50 dark:hover:bg-slate-800/80 dark:hover:text-white"
              >
                <BarChart3 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                {t.ctaSecondary}
              </a>
            </div>
          </div>

          {/* Right Interactive Live Routing Terminal (intentionally sleek obsidian focal anchor) */}
          <div className="min-w-0 lg:col-span-6">
            <div className="overflow-hidden rounded-2xl border border-slate-800/90 bg-[#060a14] shadow-[0_24px_60px_-20px_rgba(15,23,42,0.45)] dark:border-slate-700/70 dark:shadow-2xl">
              {/* Terminal Chrome */}
              <div className="flex items-center justify-between gap-2 border-b border-slate-800/90 bg-[#080d1a] px-4 py-3">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-rose-500/80" />
                  <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-amber-400/80" />
                  <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-emerald-400/80" />
                  <span className="ml-1.5 flex min-w-0 items-center gap-1.5 font-mono text-xs text-slate-400">
                    <Terminal className="h-3.5 w-3.5 shrink-0 text-orange-400" />
                    <span className="truncate">rustsql-cli · rustsql://127.0.0.1:6330/analytics</span>
                  </span>
                </div>
                <span className="hidden rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-400 sm:inline">
                  10,000,000 rows
                </span>
              </div>

              {/* Scenario Tabs */}
              <div
                role="tablist"
                aria-label="Live SQL Routing Scenarios"
                className="flex gap-1 overflow-x-auto border-b border-slate-800/80 bg-[#070b15] px-3 py-2"
              >
                {HERO_TERMINAL_SCENARIOS.map((item, idx) => {
                  const selected = idx === activeIdx;
                  return (
                    <button
                      key={item.id}
                      role="tab"
                      type="button"
                      aria-selected={selected}
                      onClick={() => setActiveIdx(idx)}
                      className={`shrink-0 rounded-lg px-2.5 py-1.5 font-mono text-[11px] font-medium transition ${
                        selected
                          ? item.engine === 'OLAP'
                            ? 'border border-sky-500/40 bg-sky-500/15 text-sky-200'
                            : 'border border-orange-500/40 bg-orange-500/15 text-orange-200'
                          : 'border border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                      }`}
                    >
                      {lang === 'zh' ? item.tabZh : item.tabEn}
                    </button>
                  );
                })}
              </div>

              {/* Terminal Body */}
              <div className="space-y-4 bg-[#060a14] p-4 sm:p-5">
                {/* SQL prompt */}
                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-slate-500">rustsql(analytics)&gt;</span>
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold sm:text-[11px] ${
                        isOlap
                          ? 'border-sky-400/35 bg-sky-500/15 text-sky-300'
                          : 'border-orange-400/35 bg-orange-500/15 text-orange-300'
                      }`}
                    >
                      <Cpu className="h-3 w-3 shrink-0" />
                      {scenario.badgeText}
                    </span>
                  </div>
                  <pre className="overflow-x-auto rounded-xl border border-slate-800/80 bg-[#0a1020] p-3.5 font-mono text-xs leading-relaxed text-slate-200">
                    <code>{scenario.sql}</code>
                  </pre>
                </div>

                {/* Result Table */}
                <div className="overflow-x-auto rounded-xl border border-slate-800/80 bg-[#090e1c]">
                  <table className="w-full border-collapse text-left font-mono text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900/70 text-[11px] text-slate-400">
                        {scenario.columns.map((c) => (
                          <th key={c} className="px-3 py-2 font-semibold">
                            {c}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {scenario.rows.map((r, rIdx) => (
                        <tr key={rIdx} className="border-b border-slate-800/40 last:border-0">
                          {r.map((cell, cIdx) => (
                            <td
                              key={cIdx}
                              className={`px-3 py-2 tabular-nums ${
                                cIdx === 0 ? 'text-slate-100' : 'text-sky-200/90'
                              }`}
                            >
                              {cell}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Telemetry Footer */}
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800/70 bg-slate-900/50 px-3.5 py-2.5">
                  <div className="flex items-center gap-2.5">
                    <span
                      className={`font-mono text-sm font-bold tabular-nums ${
                        isOlap ? 'text-sky-300' : 'text-orange-300'
                      }`}
                    >
                      {scenario.latencyMs}
                    </span>
                    <span className="text-xs text-slate-300">
                      {lang === 'zh' ? scenario.comparisonZh : scenario.comparisonEn}
                    </span>
                  </div>
                </div>
                <p className="text-[11px] text-slate-400">
                  {lang === 'zh' ? scenario.footerNoteZh : scenario.footerNoteEn}
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom KPI Proof Strip */}
        <div className="mt-14 grid grid-cols-2 gap-3.5 sm:gap-4 lg:mt-16 lg:grid-cols-4">
          {t.kpis.map((kpi, idx) => (
            <div key={kpi.label} className="surface-card rounded-2xl px-5 py-4">
              <div
                className={`font-mono text-2xl font-extrabold tracking-tight tabular-nums sm:text-3xl ${
                  idx % 2 === 0
                    ? 'bg-gradient-to-r from-[#EA4C09] to-[#FF6B2B] bg-clip-text text-transparent dark:from-[#FFB347] dark:to-[#FF6B2B]'
                    : 'bg-gradient-to-r from-sky-600 to-cyan-500 bg-clip-text text-transparent dark:from-sky-200 dark:to-sky-400'
                }`}
              >
                {kpi.value}
              </div>
              <div className="mt-1 text-xs font-semibold text-slate-800 dark:text-slate-200 sm:text-sm">
                {kpi.label}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{kpi.sub}</div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
