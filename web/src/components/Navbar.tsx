import { useState } from 'react';
import { ArrowUpRight, Globe, Menu, Monitor, Moon, Sun, X } from 'lucide-react';
import type { Lang } from '../data/benchmarks';
import { COPY, GITHUB_URL, RELEASES_URL } from '../data/content';
import type { ThemeMode } from '../hooks/useTheme';

interface NavbarProps {
  lang: Lang;
  version: string;
  themeMode: ThemeMode;
  onCycleTheme: () => void;
  onToggleLang: () => void;
}

const THEME_LABELS: Record<Lang, Record<ThemeMode, string>> = {
  zh: {
    system: '外观：跟随系统（点击切换深色）',
    dark: '外观：深色模式（点击切换浅色）',
    light: '外观：浅色模式（点击切换自动）',
  },
  en: {
    system: 'Theme: Auto (click for Dark)',
    dark: 'Theme: Dark (click for Light)',
    light: 'Theme: Light (click for Auto)',
  },
};

export function Navbar({ lang, version, themeMode, onCycleTheme, onToggleLang }: NavbarProps) {
  const [open, setOpen] = useState(false);
  const t = COPY[lang].nav;
  const themeTooltip = THEME_LABELS[lang][themeMode];

  const links = [
    { href: '#features', label: t.features },
    { href: '#architecture', label: t.architecture },
    { href: '#benchmarks', label: t.benchmarks },
    { href: '#sdks', label: t.sdks },
    { href: '#cluster', label: t.cluster },
    { href: '#quickstart', label: t.quickstart },
  ];

  return (
    <header className="sticky top-0 z-50 border-b border-slate-200/80 bg-white/80 backdrop-blur-xl transition-colors dark:border-slate-800/70 dark:bg-[#050811]/80">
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
              <span className="bg-gradient-to-r from-[#FF9A3C] via-[#FF6B2B] to-[#EA4C09] bg-clip-text text-transparent">
                Rust
              </span>
              <span className="text-slate-900 dark:text-slate-50">SQL</span>
            </span>
          </a>
          <a
            href={`${RELEASES_URL}/tag/${version}`}
            target="_blank"
            rel="noreferrer"
            className="hidden items-center gap-1 rounded-full border border-orange-500/30 bg-orange-500/10 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-orange-700 transition hover:border-orange-500/50 hover:bg-orange-500/15 dark:border-orange-500/25 dark:text-orange-300 sm:inline-flex"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-orange-500 dark:bg-orange-400" />
            {version}
          </a>
        </div>

        {/* Desktop links */}
        <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
          {links.map((item) => (
            <a
              key={item.href}
              href={item.href}
              className="rounded-lg px-3 py-1.5 text-sm font-medium text-slate-600 transition hover:bg-slate-200/60 hover:text-slate-950 dark:text-slate-300 dark:hover:bg-slate-800/60 dark:hover:text-white"
            >
              {item.label}
            </a>
          ))}
        </nav>

        {/* Actions */}
        <div className="flex items-center gap-2">
          {/* Icon-only 3-state theme switcher: Auto (Monitor) -> Dark (Moon) -> Light (Sun) */}
          <button
            type="button"
            onClick={onCycleTheme}
            title={themeTooltip}
            aria-label={themeTooltip}
            data-theme-mode={themeMode}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200/90 bg-slate-100/80 text-slate-700 transition hover:border-slate-300 hover:bg-slate-200/70 hover:text-slate-950 active:scale-95 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-300 dark:hover:border-slate-600 dark:hover:text-white"
          >
            {themeMode === 'system' && <Monitor className="h-4 w-4 text-sky-600 dark:text-sky-400" />}
            {themeMode === 'dark' && <Moon className="h-4 w-4 text-orange-500 dark:text-orange-400" />}
            {themeMode === 'light' && <Sun className="h-4 w-4 text-amber-500" />}
          </button>

          <button
            type="button"
            onClick={onToggleLang}
            aria-label="Switch language"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/90 bg-slate-100/80 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:border-slate-300 hover:text-slate-950 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-300 dark:hover:border-slate-600 dark:hover:text-white"
          >
            <Globe className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
            <span>{lang === 'zh' ? 'EN' : '中文'}</span>
          </button>

          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="hidden items-center gap-1.5 rounded-lg border border-slate-200/90 bg-slate-100/80 px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:border-slate-300 hover:text-slate-950 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-200 dark:hover:border-slate-600 dark:hover:text-white sm:inline-flex"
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
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-slate-100/80 text-slate-700 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-300 md:hidden"
          >
            {open ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Mobile menu */}
      {open && (
        <div className="border-t border-slate-200 bg-white/95 px-4 py-4 backdrop-blur-xl dark:border-slate-800/80 dark:bg-[#070b16]/95 md:hidden">
          <div className="flex flex-col gap-1">
            {links.map((item) => (
              <a
                key={item.href}
                href={item.href}
                onClick={() => setOpen(false)}
                className="rounded-lg px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800/60"
              >
                {item.label}
              </a>
            ))}
            <div className="mt-2 flex gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noreferrer"
                className="flex-1 rounded-lg border border-slate-300 bg-slate-100 py-2 text-center text-xs font-semibold text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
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
