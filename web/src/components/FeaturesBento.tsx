import { Activity, Box, Cable, Layers, ShieldCheck, Zap } from 'lucide-react';
import type { Lang } from '../data/benchmarks';
import { COPY } from '../data/content';
import { SpotlightCard } from './SpotlightCard';

interface FeaturesBentoProps {
  lang: Lang;
}

const ICONS: Record<string, typeof Zap> = {
  htap: Layers,
  compat: ShieldCheck,
  binary: Box,
  writer: Zap,
  'dual-proto': Cable,
  soak: Activity,
};

export function FeaturesBento({ lang }: FeaturesBentoProps) {
  const t = COPY[lang].features;

  return (
    <section id="features" className="relative py-20 sm:py-24">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="max-w-3xl">
          <p className="font-mono text-xs font-semibold tracking-[0.2em] text-orange-400 uppercase">
            {t.eyebrow}
          </p>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-4xl">
            {t.title}
          </h2>
          <p className="mt-4 text-base leading-relaxed text-slate-400">{t.subtitle}</p>
        </div>

        <div className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {t.items.map((item) => {
            const Icon = ICONS[item.id] || Zap;
            const isCyan = item.accent === 'cyan';
            const isFullBanner = item.id === 'soak';
            const isWide = item.span === 'wide' && !isFullBanner;

            return (
              <SpotlightCard
                key={item.id}
                accent={item.accent}
                className={`min-w-0 flex flex-col justify-between p-6 ${
                  isFullBanner ? 'md:col-span-2 lg:col-span-3' : isWide ? 'md:col-span-2' : ''
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-3">
                    <div
                      className={`inline-flex h-10 w-10 items-center justify-center rounded-xl border ${
                        isCyan
                          ? 'border-sky-500/30 bg-sky-500/10 text-sky-300'
                          : 'border-orange-500/30 bg-orange-500/10 text-orange-300'
                      }`}
                    >
                      <Icon className="h-5 w-5" />
                    </div>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${
                        isCyan
                          ? 'border-sky-500/25 bg-sky-500/10 text-sky-300'
                          : 'border-orange-500/25 bg-orange-500/10 text-orange-300'
                      }`}
                    >
                      {item.tag}
                    </span>
                  </div>

                  <h3 className="mt-5 text-lg font-bold tracking-tight text-white sm:text-xl">
                    {item.title}
                  </h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-slate-400">{item.desc}</p>

                  {/* Mini architectural micro-visuals on wide cards */}
                  {item.id === 'htap' && (
                    <div className="mt-5 grid grid-cols-1 gap-2 rounded-xl border border-slate-800/80 bg-[#060a14]/90 p-3 font-mono text-[11px] sm:grid-cols-3">
                      <div className="rounded-lg border border-orange-500/25 bg-orange-500/8 px-3 py-2">
                        <div className="text-[10px] text-orange-300">SOURCE OF TRUTH</div>
                        <div className="mt-0.5 font-semibold text-slate-100">SQLite WAL</div>
                      </div>
                      <div className="flex flex-col items-center justify-center rounded-lg border border-slate-700/60 bg-slate-900/70 px-2 py-2 text-center">
                        <div className="text-[10px] text-sky-300">preupdate_hook</div>
                        <div className="mt-0.5 text-[10px] text-slate-400">0-Copy → Arrow Delta</div>
                      </div>
                      <div className="rounded-lg border border-sky-500/25 bg-sky-500/8 px-3 py-2">
                        <div className="text-[10px] text-sky-300">VECTOR OLAP</div>
                        <div className="mt-0.5 font-semibold text-slate-100">Parquet ZSTD(1)</div>
                      </div>
                    </div>
                  )}

                  {item.id === 'soak' && (
                    <div className="mt-5 grid gap-3 rounded-xl border border-slate-800/80 bg-[#060a14]/90 p-4 font-mono text-xs md:grid-cols-3">
                      <div>
                        <div className="flex items-center justify-between text-[11px] text-slate-400">
                          <span>v0.1.3 Peak Pss_Anon</span>
                          <span className="text-slate-300">10.1 GiB</span>
                        </div>
                        <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                          <div className="h-full w-full rounded-full bg-slate-600" />
                        </div>
                      </div>
                      <div>
                        <div className="flex items-center justify-between text-[11px] text-sky-300">
                          <span>v0.1.5 24h Peak / Idle</span>
                          <span className="font-bold">1.12 GiB / 473 MiB</span>
                        </div>
                        <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                          <div className="h-full w-[11%] rounded-full bg-gradient-to-r from-sky-400 to-emerald-400" />
                        </div>
                      </div>
                      <div className="flex items-center justify-between rounded-lg border border-emerald-500/25 bg-emerald-500/8 px-3 py-2 text-[11px]">
                        <span className="text-slate-300">24h Errors / OOM</span>
                        <span className="font-bold text-emerald-300">0 / 0 · 286/286 OK</span>
                      </div>
                    </div>
                  )}
                </div>

                {item.metric && (
                  <div className="mt-5 flex items-center gap-2 border-t border-slate-800/80 pt-3.5 font-mono text-xs font-semibold text-slate-300">
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${isCyan ? 'bg-sky-400' : 'bg-orange-400'}`}
                    />
                    {item.metric}
                  </div>
                )}
              </SpotlightCard>
            );
          })}
        </div>
      </div>
    </section>
  );
}
