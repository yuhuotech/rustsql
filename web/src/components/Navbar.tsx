import { useState } from 'react';
import { ArrowUpRight, Globe, Menu, X } from 'lucide-react';
import type { Lang } from '../data/benchmarks';
import { COPY, GITHUB_URL, RELEASES_URL } from '../data/content';

interface NavbarProps {
  lang: Lang;
  version: string;
  onToggleLang: () => void;
}

export function Navbar({ lang, version, onToggleLang }: NavbarProps) {
  const [open, setOpen] = useState(false);
  const t = COPY[lang].nav;

  const links = [
    { href: '#features', label: t.features },
    { href: '#architecture', label: t.architecture },
    { href: '#benchmarks', label: t.benchmarks },
    { href: '#sdks', label: t.sdks },
    { href: '#cluster', label: t.cluster },
    { href: '#quickstart', label: t.quickstart },
  ];

  return (
    <header className="sticky top-0 z-50 border-b border-slate-800/70 bg-[#050811]/80 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <a href="#" className="group flex items-center gap-2.5">
            <img
              src="/icon.svg"
              alt="RustSQL Logo"
              className="h-8 w-8 transition-transform duration-300 group-hover:scale-105"
            />
            <span className="text-lg font-extrabold tracking-tight">
              <span className="bg-gradient-to-r from-[#FFB347] via-[#FF6B2B] to-[#EA4C09] bg-clip-text text-transparent">
                Rust
              </span>
              <span className="text-slate-50">SQL</span>
            </span>
          </a>
          <a
            href={`${RELEASES_URL}/tag/${version}`}
            target="_blank"
            rel="noreferrer"
            className="hidden items-center gap-1 rounded-full border border-orange-500/25 bg-orange-500/10 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-orange-300 transition hover:border-orange-400/50 hover:bg-orange-500/15 sm:inline-flex"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-orange-400" />
            {version}
          </a>
        </div>

        {/* Desktop links */}
        <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
          {links.map((item) => (
            <a
              key={item.href}
              href={item.href}
              className="rounded-lg px-3 py-1.5 text-sm font-medium text-slate-300 transition hover:bg-slate-800/60 hover:text-white"
            >
              {item.label}
            </a>
          ))}
        </nav>

        {/* Actions */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onToggleLang}
            aria-label="Switch language"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white"
          >
            <Globe className="h-3.5 w-3.5 text-sky-400" />
            <span>{lang === 'zh' ? 'EN' : '中文'}</span>
          </button>

          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="hidden items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-slate-600 hover:text-white sm:inline-flex"
          >
            <svg className="h-4 w-4 fill-current" viewBox="0 0 24 24" aria-hidden="true">
              <path
                fillRule="evenodd"
                clipRule="evenodd"
                d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
              />
            </svg>
            GitHub
            <ArrowUpRight className="h-3 w-3 text-slate-400" />
          </a>

          <a
            href="#quickstart"
            className="btn-rust hidden rounded-lg px-3.5 py-1.5 text-xs font-semibold text-white sm:inline-flex"
          >
            {t.getStarted}
          </a>

          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-label="Toggle navigation menu"
            className="inline-flex items-center justify-center rounded-lg border border-slate-800 bg-slate-900/70 p-2 text-slate-300 md:hidden"
          >
            {open ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Mobile menu */}
      {open && (
        <div className="border-t border-slate-800/80 bg-[#070b16]/95 px-4 py-4 backdrop-blur-xl md:hidden">
          <div className="flex flex-col gap-1">
            {links.map((item) => (
              <a
                key={item.href}
                href={item.href}
                onClick={() => setOpen(false)}
                className="rounded-lg px-3 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800/60"
              >
                {item.label}
              </a>
            ))}
            <div className="mt-2 flex gap-2 border-t border-slate-800 pt-3">
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noreferrer"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-900 py-2 text-center text-xs font-semibold text-slate-200"
              >
                GitHub
              </a>
              <a
                href="#quickstart"
                onClick={() => setOpen(false)}
                className="btn-rust flex-1 rounded-lg py-2 text-center text-xs font-semibold text-white"
              >
                {t.getStarted}
              </a>
            </div>
          </div>
        </div>
      )}
    </header>
  );
}
