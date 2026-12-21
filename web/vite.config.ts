import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const __dirname = dirname(fileURLToPath(import.meta.url));

function resolveWorkspaceVersion(): string {
  try {
    const cargoToml = readFileSync(resolve(__dirname, '../Cargo.toml'), 'utf-8');
    const wsBlock = cargoToml.match(/\[workspace\.package\][\s\S]*?(?=\n\[|$)/);
    const verMatch = wsBlock?.[0].match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (verMatch?.[1]) {
      return verMatch[1].startsWith('v') ? verMatch[1] : `v${verMatch[1]}`;
    }
  } catch {
    // Fallback to web/package.json when built outside the Rust workspace root
  }
  try {
    const pkg = JSON.parse(readFileSync(resolve(__dirname, './package.json'), 'utf-8')) as {
      version?: string;
    };
    if (pkg.version) {
      return pkg.version.startsWith('v') ? pkg.version : `v${pkg.version}`;
    }
  } catch {
    // Final safety fallback
  }
  return 'v0.1.0';
}

export default defineConfig({
  plugins: [react(), tailwindcss()],
  define: {
    __RUSTSQL_VERSION__: JSON.stringify(resolveWorkspaceVersion()),
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    target: 'es2022',
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      include: ['src/**/*.{ts,tsx}'],
      exclude: ['src/main.tsx', 'src/vite-env.d.ts', 'src/test/**', 'src/**/*.test.{ts,tsx}'],
    },
  },
});
