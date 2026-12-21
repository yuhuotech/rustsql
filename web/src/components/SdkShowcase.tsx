import { useState } from 'react';
import { Check, Code2 } from 'lucide-react';
import type { Lang } from '../data/benchmarks';
import { COPY } from '../data/content';
import { SDK_ITEMS } from '../data/sdks';
import { CopyButton } from './CopyButton';

interface SdkShowcaseProps {
  lang: Lang;
}

export function SdkShowcase({ lang }: SdkShowcaseProps) {
  const [activeId, setActiveId] = useState(SDK_ITEMS[0].id);
  const t = COPY[lang].sdks;
  const active = SDK_ITEMS.find((s) => s.id === activeId) ?? SDK_ITEMS[0];

  return (
    <section
      id="sdks"
      className="relative border-y border-slate-200/80 bg-slate-100/70 py-20 dark:border-slate-800/60 dark:bg-[#070c18]/70 sm:py-24"
    >
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="max-w-3xl">
          <p className="font-mono text-xs font-semibold tracking-[0.2em] text-sky-600 uppercase dark:text-sky-400">
            {t.eyebrow}
          </p>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white sm:text-4xl">
            {t.title}
          </h2>
          <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-400">
            {t.subtitle}
          </p>
        </div>

        {/* Language Tabs */}
        <div role="tablist" aria-label="Language SDKs" className="mt-8 flex flex-wrap gap-2">
          {SDK_ITEMS.map((sdk) => {
            const selected = sdk.id === active.id;
            return (
              <button
                key={sdk.id}
                role="tab"
                type="button"
                aria-selected={selected}
                onClick={() => setActiveId(sdk.id)}
                className={`rounded-xl border px-3.5 py-2 text-xs font-semibold transition sm:text-sm ${
                  selected
                    ? 'border-sky-500/50 bg-sky-500/12 text-sky-800 shadow-2xs dark:border-sky-400/50 dark:bg-sky-500/15 dark:text-sky-200'
                    : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:text-slate-900 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400 dark:hover:border-slate-700 dark:hover:text-slate-200'
                }`}
              >
                {sdk.name}
              </button>
            );
          })}
        </div>

        {/* Interactive Split Card */}
        <div className="surface-card mt-5 overflow-hidden rounded-2xl">
          <div className="grid lg:grid-cols-12">
            {/* Left Info */}
            <div className="flex min-w-0 flex-col justify-between border-b border-slate-200/80 p-6 dark:border-slate-800/80 lg:col-span-4 lg:border-r lg:border-b-0">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xl font-bold text-slate-900 dark:text-white">{active.name}</span>
                  <span className="rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-orange-700 dark:border-slate-700 dark:bg-slate-900 dark:text-orange-300">
                    {active.pkgPath}
                  </span>
                </div>
                <div className="mt-1 font-mono text-xs text-sky-600 dark:text-sky-400">{active.tag}</div>

                <p className="mt-4 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  {lang === 'zh' ? active.compatZh : active.compatEn}
                </p>

                <ul className="mt-5 space-y-2.5">
                  {(lang === 'zh' ? active.highlightsZh : active.highlightsEn).map((h) => (
                    <li key={h} className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300">
                      <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                      <span>{h}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="mt-6 rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#060a14] dark:text-slate-400">
                <div className="text-[10px] font-semibold text-slate-500 uppercase">
                  {lang === 'zh' ? '统一连接串（支持多节点自动切流）' : 'Unified DSN (Multi-Node Failover)'}
                </div>
                <div className="mt-1 break-all text-sky-700 dark:text-sky-300">
                  rustsql://user:pass@h1:6330,h2:6330/db?tls=require
                </div>
              </div>
            </div>

            {/* Right Code Window (sleek dark syntax canvas) */}
            <div className="flex min-w-0 flex-col bg-[#060a14] lg:col-span-8">
              <div className="flex items-center justify-between border-b border-slate-800/80 bg-[#080d1a] px-4 py-3">
                <span className="flex items-center gap-2 font-mono text-xs text-slate-400">
                  <Code2 className="h-3.5 w-3.5 text-sky-400" />
                  {active.pkgPath}
                </span>
                <CopyButton
                  text={active.code}
                  label={lang === 'zh' ? '复制代码' : 'Copy'}
                  copiedLabel={lang === 'zh' ? '已复制' : 'Copied'}
                />
              </div>
              <pre className="flex-1 overflow-x-auto p-5 font-mono text-xs leading-6 text-slate-200 sm:text-[13px]">
                <code>{active.code}</code>
              </pre>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
