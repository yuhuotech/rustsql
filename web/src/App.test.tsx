import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import { SIX_ENGINES, WARM_Q1_Q12 } from './data/benchmarks';
import { SDK_ITEMS } from './data/sdks';
import { normalizeVersionTag } from './hooks/useLatestVersion';
import { nextThemeMode } from './hooks/useTheme';

describe('RustSQL Official Website', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
    document.documentElement.classList.remove('dark');
    // Prevent real outbound network calls during unit tests unless a test configures fetch
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    window.sessionStorage.clear();
    window.localStorage.clear();
  });
  it('maintains exact benchmark dataset parity with README & BENCHMARK_6ENGINES', () => {
    expect(SIX_ENGINES).toHaveLength(6);
    expect(WARM_Q1_Q12).toHaveLength(12);

    const rustSum = WARM_Q1_Q12.reduce((acc, q) => acc + q.rustsql, 0);
    const chSum = WARM_Q1_Q12.reduce((acc, q) => acc + q.clickhouse, 0);
    // Per-query 1-decimal rounding differs by <= 0.1ms from unrounded sum (297.8ms)
    expect(Math.abs(rustSum - 297.8)).toBeLessThanOrEqual(0.15);
    expect(Math.abs(chSum - 348.1)).toBeLessThanOrEqual(0.15);

    const beatsChCount = WARM_Q1_Q12.filter((q) => q.beatsClickHouse).length;
    expect(beatsChCount).toBe(7);
  });

  it('renders full page in Chinese and switches cleanly to English', () => {
    render(<App />);
    expect(document.documentElement.lang).toBe('zh-CN');
    expect(screen.getByText(/超越 ClickHouse 的分析速度/)).toBeInTheDocument();

    const langBtn = screen.getByRole('button', { name: 'Switch language' });
    fireEvent.click(langBtn);
    expect(document.documentElement.lang).toBe('en');
    expect(screen.getByText(/Faster than ClickHouse\./)).toBeInTheDocument();

    // Switch back to Chinese
    fireEvent.click(langBtn);
    expect(document.documentElement.lang).toBe('zh-CN');
  });

  it('toggles mobile navigation drawer cleanly', () => {
    render(<App />);
    const menuBtn = screen.getByRole('button', { name: 'Toggle navigation menu' });
    fireEvent.click(menuBtn);
    const mobileLinks = screen.getAllByText('核心特性');
    expect(mobileLinks.length).toBeGreaterThanOrEqual(2);
    fireEvent.click(mobileLinks[mobileLinks.length - 1]);
  });

  it('switches live SQL routing terminal scenarios in HeroSection', () => {
    render(<App />);
    const tablist = screen.getByRole('tablist', { name: 'Live SQL Routing Scenarios' });
    const tabs = within(tablist).getAllByRole('tab');
    expect(tabs).toHaveLength(4);

    // Default Q1
    expect(screen.getByText('[OLAP · DataFusion SIMD]')).toBeInTheDocument();

    // Click Q11 SIMD LIKE
    fireEvent.click(tabs[1]);
    expect(screen.getByText('[OLAP · memchr SIMD]')).toBeInTheDocument();
    expect(screen.getByText('46.8 ms')).toBeInTheDocument();

    // Click Q10 Index Routing
    fireEvent.click(tabs[2]);
    expect(screen.getByText('[SQLITE · WAL Read Pool]')).toBeInTheDocument();
    expect(screen.getAllByText('0.5 ms').length).toBeGreaterThanOrEqual(1);

    // Click Group Commit
    fireEvent.click(tabs[3]);
    expect(screen.getByText('[SQLITE · Group Commit + 0-Copy Delta]')).toBeInTheDocument();
  });

  it('updates SpotlightCard cursor coordinates on mousemove', () => {
    const { container } = render(<App />);
    const card = container.querySelector('.spotlight-card') as HTMLElement;
    expect(card).toBeTruthy();
    fireEvent.mouseMove(card, { clientX: 120, clientY: 80 });
    expect(card.style.getPropertyValue('--mx')).not.toBe('');
    expect(card.style.getPropertyValue('--my')).not.toBe('');
  });

  it('switches Architecture path modes cleanly', () => {
    render(<App />);
    const tablist = screen.getByRole('tablist', { name: 'Architecture Paths' });
    const tabs = within(tablist).getAllByRole('tab');
    expect(tabs).toHaveLength(3);

    fireEvent.click(tabs[1]);
    expect(tabs[1]).toHaveAttribute('aria-selected', 'true');
    fireEvent.click(tabs[2]);
    expect(tabs[2]).toHaveAttribute('aria-selected', 'true');
    fireEvent.click(tabs[0]);
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true');
  });

  it('navigates all 4 Benchmark views and toggles Warm/Cold cache', () => {
    render(<App />);
    const tablist = screen.getByRole('tablist', { name: 'Benchmark Views' });
    const tabs = within(tablist).getAllByRole('tab');
    expect(tabs).toHaveLength(4);

    // Toggle cold cache in Overview
    fireEvent.click(screen.getByRole('button', { name: /冷缓存/ }));
    expect(screen.getAllByText(/775\.4 ms/).length).toBeGreaterThanOrEqual(2);
    fireEvent.click(screen.getByRole('button', { name: /热缓存/ }));

    // Tab 2: Q1-Q12 breakdown
    fireEvent.click(tabs[1]);
    expect(screen.getByText('Q11')).toBeInTheDocument();
    expect(screen.getByText('Q12')).toBeInTheDocument();

    // Tab 3: Full 6-Engine Matrix & honest boundary notice
    fireEvent.click(tabs[2]);
    expect(screen.getByText(/客观工程边界说明/)).toBeInTheDocument();
    expect(screen.getByText('PostgreSQL')).toBeInTheDocument();

    // Tab 4: 24h soak stability
    fireEvent.click(tabs[3]);
    expect(screen.getAllByText(/1\.12 GiB \/ 473 MiB/).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/1\.11 亿次 \/ 286\/286 通过/)).toBeInTheDocument();
  });

  it('renders English copy across benchmark, architecture, SDK, cluster, and quickstart views', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Switch language' }));

    const benchTabs = within(screen.getByRole('tablist', { name: 'Benchmark Views' })).getAllByRole('tab');
    fireEvent.click(benchTabs[1]);
    expect(screen.getByText(/Total Warm OLAP Q1–Q12/)).toBeInTheDocument();
    fireEvent.click(benchTabs[2]);
    expect(screen.getByText(/Honest Architectural Boundary/)).toBeInTheDocument();
    fireEvent.click(benchTabs[3]);
    expect(screen.getByText(/24h sustained saturation/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Simulate Node 1 Outage/ }));
    expect(screen.getByText(/Elected · Term #13/)).toBeInTheDocument();
  });

  it('switches across all 8 SDK tabs and supports clipboard copy + fallback', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    render(<App />);
    const tablist = screen.getByRole('tablist', { name: 'Language SDKs' });
    const tabs = within(tablist).getAllByRole('tab');
    expect(tabs).toHaveLength(SDK_ITEMS.length);

    for (const tab of tabs) {
      fireEvent.click(tab);
      expect(tab).toHaveAttribute('aria-selected', 'true');
    }

    const copyBtn = screen.getByRole('button', { name: '复制代码' });
    fireEvent.click(copyBtn);
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByText('已复制')).toBeInTheDocument());

    // Verify clipboard rejection fallback path
    writeText.mockRejectedValueOnce(new Error('denied'));
    const execMock = vi.fn().mockReturnValue(true);
    document.execCommand = execMock;
    const opsCopyBtn = screen.getByRole('button', { name: '复制命令' });
    fireEvent.click(opsCopyBtn);
    await waitFor(() => expect(execMock).toHaveBeenCalledWith('copy'));
  });

  it('simulates 2+1 OpenRaft cluster failover and recovery', () => {
    render(<App />);
    expect(screen.getByText('LEADER')).toBeInTheDocument();

    const simBtn = screen.getByRole('button', { name: /模拟 Node 1 宕机演练/ });
    fireEvent.click(simBtn);
    expect(screen.getByText('OFFLINE')).toBeInTheDocument();
    expect(screen.getByText('NEW LEADER')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /正常运行状态/ }));
    expect(screen.getByText('LEADER')).toBeInTheDocument();
  });

  it('switches QuickStart tabs cleanly', () => {
    render(<App />);
    const tablist = screen.getByRole('tablist', { name: 'Quick Start Modes' });
    const tabs = within(tablist).getAllByRole('tab');
    expect(tabs).toHaveLength(3);

    fireEvent.click(tabs[1]);
    expect(screen.getByText(/cargo build --release/)).toBeInTheDocument();

    fireEvent.click(tabs[2]);
    expect(screen.getByText(/SHOW RUSTSQL STATUS/)).toBeInTheDocument();
  });

  it('dynamically updates version from GitHub Releases and caches in sessionStorage', async () => {
    expect(normalizeVersionTag('0.1.15')).toBe('v0.1.15');
    expect(normalizeVersionTag('v0.2.0')).toBe('v0.2.0');
    expect(normalizeVersionTag('   ')).toBe('v0.1.0');

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ tag_name: 'v0.1.99' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    const { unmount } = render(<App />);
    // Build-time Cargo.toml version renders immediately before fetch resolves
    expect(screen.getAllByText(/v0\.1\.15/).length).toBeGreaterThanOrEqual(1);

    // After GitHub Releases response, navbar, hero, benchmark, quickstart, and footer all sync
    await waitFor(() => expect(screen.getAllByText('v0.1.99').length).toBeGreaterThanOrEqual(2));
    expect(screen.getByText(/Releases \(v0\.1\.99\)/)).toBeInTheDocument();
    expect(screen.getByText(/rustsql-v0\.1\.99-linux-x86_64\.tar\.gz/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    unmount();

    // Subsequent render hits sessionStorage cache without calling fetch again
    render(<App />);
    expect(screen.getAllByText('v0.1.99').length).toBeGreaterThanOrEqual(2);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('keeps Cargo.toml build-time version when GitHub API fails or returns invalid tag', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
    const { unmount } = render(<App />);
    await waitFor(() => expect(screen.getAllByText(/v0\.1\.15/).length).toBeGreaterThanOrEqual(1));
    unmount();

    window.sessionStorage.clear();
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ tag_name: 'not-a-semver' }),
      }),
    );
    render(<App />);
    await waitFor(() => expect(screen.getAllByText(/v0\.1\.15/).length).toBeGreaterThanOrEqual(1));
    expect(screen.queryByText('not-a-semver')).not.toBeInTheDocument();
  });

  it('cycles icon-only theme button through system -> dark -> light -> system and reacts to OS preference', () => {
    expect(nextThemeMode('system')).toBe('dark');
    expect(nextThemeMode('dark')).toBe('light');
    expect(nextThemeMode('light')).toBe('system');

    let listener: ((e: MediaQueryListEvent) => void) | null = null;
    const matchMediaMock = vi.fn().mockImplementation(() => ({
      matches: true,
      addEventListener: (_evt: string, cb: (e: MediaQueryListEvent) => void) => {
        listener = cb;
      },
      removeEventListener: vi.fn(),
    }));
    vi.stubGlobal('matchMedia', matchMediaMock);

    const { unmount } = render(<App />);
    const themeBtn = screen.getByRole('button', { name: /外观：跟随系统/ });
    // Strictly icon-only button (no visible text label)
    expect(themeBtn.textContent).toBe('');
    expect(themeBtn).toHaveAttribute('data-theme-mode', 'system');
    expect(document.documentElement.classList.contains('dark')).toBe(true);
    expect(screen.getByAltText('RustSQL')).toHaveAttribute('src', '/logo-dark.svg');

    // Simulate OS switching to light while in 'system' mode
    act(() => {
      if (listener) {
        const cb = listener as (e: MediaQueryListEvent) => void;
        cb({ matches: false } as MediaQueryListEvent);
      }
    });
    expect(document.documentElement.classList.contains('dark')).toBe(false);

    // Cycle: system -> dark
    fireEvent.click(themeBtn);
    expect(themeBtn).toHaveAttribute('data-theme-mode', 'dark');
    expect(window.localStorage.getItem('rustsql_theme_mode')).toBe('dark');
    expect(document.documentElement.classList.contains('dark')).toBe(true);
    expect(screen.getByAltText('RustSQL')).toHaveAttribute('src', '/logo-dark.svg');

    // Cycle: dark -> light
    fireEvent.click(themeBtn);
    expect(themeBtn).toHaveAttribute('data-theme-mode', 'light');
    expect(window.localStorage.getItem('rustsql_theme_mode')).toBe('light');
    expect(document.documentElement.classList.contains('dark')).toBe(false);
    expect(screen.getByAltText('RustSQL')).toHaveAttribute('src', '/logo.svg');

    // Cycle: light -> system
    fireEvent.click(themeBtn);
    expect(themeBtn).toHaveAttribute('data-theme-mode', 'system');
    expect(window.localStorage.getItem('rustsql_theme_mode')).toBe('system');

    unmount();

    // Verify stored 'light' mode restores cleanly on next mount
    window.localStorage.setItem('rustsql_theme_mode', 'light');
    render(<App />);
    expect(document.documentElement.classList.contains('dark')).toBe(false);
    expect(screen.getByAltText('RustSQL')).toHaveAttribute('src', '/logo.svg');
  });
});
