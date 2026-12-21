import { useEffect, useState } from 'react';

const GITHUB_LATEST_API = 'https://api.github.com/repos/yuhuotech/rustsql/releases/latest';
const CACHE_KEY = 'rustsql_latest_release_v1';
const CACHE_TTL_MS = 10 * 60 * 1000;
const SEMVER_TAG_RE = /^v\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?$/;

interface CachedRelease {
  tag: string;
  ts: number;
}

export function normalizeVersionTag(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return 'v0.1.0';
  return trimmed.startsWith('v') ? trimmed : `v${trimmed}`;
}

function readCachedTag(): string | null {
  try {
    const raw = window.sessionStorage.getItem(CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<CachedRelease>;
    if (
      typeof parsed.tag === 'string' &&
      SEMVER_TAG_RE.test(parsed.tag) &&
      typeof parsed.ts === 'number' &&
      Date.now() - parsed.ts < CACHE_TTL_MS
    ) {
      return parsed.tag;
    }
  } catch {
    // Ignore storage access errors in restricted privacy modes
  }
  return null;
}

function writeCachedTag(tag: string): void {
  try {
    const payload: CachedRelease = { tag, ts: Date.now() };
    window.sessionStorage.setItem(CACHE_KEY, JSON.stringify(payload));
  } catch {
    // Ignore storage quota/privacy errors
  }
}

/**
 * Returns the build-time Cargo.toml version immediately (zero flicker),
 * then silently syncs with the latest published GitHub Release tag (10-min session cache).
 */
export function useLatestVersion(): string {
  const buildVersion = normalizeVersionTag(__RUSTSQL_VERSION__);
  const [version, setVersion] = useState<string>(() => readCachedTag() ?? buildVersion);

  useEffect(() => {
    if (readCachedTag()) {
      return;
    }

    const controller = new AbortController();
    let active = true;

    (async () => {
      try {
        const res = await fetch(GITHUB_LATEST_API, {
          headers: { Accept: 'application/vnd.github+json' },
          signal: controller.signal,
        });
        if (!res.ok) return;
        const data = (await res.json()) as { tag_name?: unknown };
        if (typeof data.tag_name === 'string' && SEMVER_TAG_RE.test(data.tag_name)) {
          writeCachedTag(data.tag_name);
          if (active) {
            setVersion(data.tag_name);
          }
        }
      } catch {
        // Keep build-time fallback silently on offline / rate-limit / abort
      }
    })();

    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  return version;
}
