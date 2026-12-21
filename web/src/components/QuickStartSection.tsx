import { useState } from 'react';
import { Download, Terminal } from 'lucide-react';
import type { Lang } from '../data/benchmarks';
import { COPY, RELEASES_URL } from '../data/content';
import { CopyButton } from './CopyButton';

interface QuickStartSectionProps {
  lang: Lang;
  version: string;
}

type StartTab = 'binary' | 'source' | 'ops';

function buildCommands(version: string): Record<StartTab, { titleZh: string; titleEn: string; code: string }> {
  return {
    binary: {
      titleZh: '下载静态预编译二进制并启动服务（Linux x86_64 示例）',
      titleEn: 'Download pre-built static binary & start server (Linux x86_64)',
      code: `# 1. 下载最新 Release (${version}) 并解压
curl -fsSLO https://github.com/yuhuotech/rustsql/releases/download/${version}/rustsql-${version}-linux-x86_64.tar.gz
tar -xzf rustsql-${version}-linux-x86_64.tar.gz && cd rustsql-${version}-linux-x86_64

# 2. 复制配置并生成安全密码哈希（同时兼容原生协议与 MySQL 8 认证）
cp config/rustsql.example.toml rustsql.toml
./rustsql hash-password 'your-strong-password'

# 3. 启动单二进制服务（监听原生 :6330 与 MySQL 协议 :3307）
./rustsql -c rustsql.toml`,
    },
    source: {
      titleZh: '从源码编译 Release 优化版本（Rust 1.95+ / Edition 2024）',
      titleEn: 'Build optimized Release binaries from source (Rust 1.95+)',
      code: `git clone https://github.com/yuhuotech/rustsql.git
cd rustsql
cargo build --release --bin rustsql --bin rustsql-cli

# 运行百万行订单表 OLAP 基准测试（一键复现 42x ~ 78x 提速）
cargo run --release -p rustsql-engine --example bench_olap -- 1000000`,
    },
    ops: {
      titleZh: '命令行连接、批量流式导入与内置引擎路由 Hint',
      titleEn: 'CLI connection, streaming COPY FROM & engine routing hints',
      code: `# 使用原生 CLI 连接（自动回显 [OLAP]/[SQLITE] 路由与毫秒耗时）
./rustsql-cli rustsql://root:root@127.0.0.1:6330/default

# 使用 MySQL 8 客户端 / Navicat / DBeaver 直连管理
mysql -h 127.0.0.1 -P 3307 -u root -p -D default

# 内置运维与调优 SQL（双协议通用）：
SHOW RUSTSQL STATUS;
SHOW RUSTSQL TABLES;
COPY orders FROM '/data/orders.csv' WITH (FORMAT csv, HEADER true);
OPTIMIZE TABLE orders ORDER BY (dt, region_id);
/*+ ENGINE(OLAP) */ SELECT region, SUM(pay_cents) FROM orders GROUP BY region;`,
    },
  };
}

export function QuickStartSection({ lang, version }: QuickStartSectionProps) {
  const [tab, setTab] = useState<StartTab>('binary');
  const t = COPY[lang].quickstart;
  const active = buildCommands(version)[tab];

  return (
    <section
      id="quickstart"
      className="relative border-t border-slate-200/80 bg-slate-100/70 py-20 dark:border-slate-800/60 dark:bg-[#070c18]/75 sm:py-24"
    >
      <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
        <div className="text-center">
          <p className="font-mono text-xs font-semibold tracking-[0.2em] text-orange-600 uppercase dark:text-orange-400">
            {t.eyebrow}
          </p>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-slate-950 dark:text-white sm:text-4xl">
            {t.title}
          </h2>
          <p className="mx-auto mt-3 max-w-2xl text-base text-slate-600 dark:text-slate-400">
            {t.subtitle}
          </p>
        </div>

        <div className="mt-8 flex flex-wrap justify-center gap-2" role="tablist" aria-label="Quick Start Modes">
          {t.tabs.map((item) => {
            const selected = item.id === tab;
            return (
              <button
                key={item.id}
                role="tab"
                type="button"
                aria-selected={selected}
                onClick={() => setTab(item.id)}
                className={`rounded-xl border px-4 py-2 text-xs font-semibold transition sm:text-sm ${
                  selected
                    ? 'border-orange-500/45 bg-orange-500/12 text-orange-800 dark:bg-orange-500/15 dark:text-orange-200'
                    : 'border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:text-slate-900 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400 dark:hover:border-slate-700 dark:hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        <div className="mt-5 overflow-hidden rounded-2xl border border-slate-800/90 bg-[#060a14] shadow-xl dark:border-slate-700/70">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 bg-[#080d1a] px-4 py-3">
            <span className="flex items-center gap-2 font-mono text-xs text-slate-300">
              <Terminal className="h-3.5 w-3.5 text-orange-400" />
              {lang === 'zh' ? active.titleZh : active.titleEn}
            </span>
            <CopyButton
              text={active.code}
              label={lang === 'zh' ? '复制命令' : 'Copy'}
              copiedLabel={lang === 'zh' ? '已复制' : 'Copied'}
            />
          </div>
          <pre className="overflow-x-auto bg-[#060a14] p-5 font-mono text-xs leading-6 text-slate-200 sm:text-[13px]">
            <code>{active.code}</code>
          </pre>
        </div>

        <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
          <a
            href={RELEASES_URL}
            target="_blank"
            rel="noreferrer"
            className="btn-rust inline-flex items-center gap-2 rounded-xl px-6 py-3 text-sm font-semibold text-white"
          >
            <Download className="h-4 w-4" />
            {lang === 'zh' ? '前往 GitHub Releases 下载全平台版本' : 'Download All Platforms on GitHub Releases'}
          </a>
        </div>
      </div>
    </section>
  );
}
