import type { Lang } from '../data/benchmarks';
import {
  COPY,
  DOCS_BENCH_URL,
  DOCS_CLUSTER_URL,
  DOCS_DESIGN_URL,
  DOCS_SOAK_URL,
  GITHUB_URL,
  RELEASES_URL,
} from '../data/content';

interface FooterProps {
  lang: Lang;
  version: string;
}

export function Footer({ lang, version }: FooterProps) {
  const t = COPY[lang].footer;

  return (
    <footer className="border-t border-slate-800/80 bg-[#04070f] py-12">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="grid gap-10 md:grid-cols-12">
          <div className="md:col-span-6">
            <img src="/logo-dark.svg" alt="RustSQL" className="h-11 w-auto" />
            <p className="mt-3 max-w-md text-sm leading-relaxed text-slate-400">{t.tagline}</p>
            <p className="mt-4 font-mono text-xs text-slate-500">{t.license}</p>
          </div>

          <div className="md:col-span-3">
            <h3 className="font-mono text-xs font-semibold tracking-wider text-slate-300 uppercase">
              {t.docs}
            </h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-400">
              <li>
                <a href={DOCS_DESIGN_URL} target="_blank" rel="noreferrer" className="hover:text-white">
                  DESIGN.md
                </a>
              </li>
              <li>
                <a href={DOCS_CLUSTER_URL} target="_blank" rel="noreferrer" className="hover:text-white">
                  CLUSTER_DESIGN.md
                </a>
              </li>
              <li>
                <a href={DOCS_BENCH_URL} target="_blank" rel="noreferrer" className="hover:text-white">
                  BENCHMARK_6ENGINES.md
                </a>
              </li>
              <li>
                <a href={DOCS_SOAK_URL} target="_blank" rel="noreferrer" className="hover:text-white">
                  SOAK_TEST.md
                </a>
              </li>
            </ul>
          </div>

          <div className="md:col-span-3">
            <h3 className="font-mono text-xs font-semibold tracking-wider text-slate-300 uppercase">
              {t.resources}
            </h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-400">
              <li>
                <a href={GITHUB_URL} target="_blank" rel="noreferrer" className="hover:text-white">
                  GitHub Repository
                </a>
              </li>
              <li>
                <a href={`${RELEASES_URL}/tag/${version}`} target="_blank" rel="noreferrer" className="hover:text-white">
                  Releases ({version})
                </a>
              </li>
              <li>
                <a href="#benchmarks" className="hover:text-white">
                  {lang === 'zh' ? '千万行六引擎基准' : '10M-Row Benchmarks'}
                </a>
              </li>
              <li>
                <a href="#sdks" className="hover:text-white">
                  {lang === 'zh' ? '7 语言零依赖 SDK' : '7 Language SDKs'}
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="mt-10 flex flex-wrap items-center justify-between gap-4 border-t border-slate-800/70 pt-6 font-mono text-xs text-slate-500">
          <span>© {new Date().getFullYear()} RustSQL · yuhuotech</span>
          <span>Built with Rust · SQLite · Apache Arrow · DataFusion · OpenRaft</span>
        </div>
      </div>
    </footer>
  );
}
