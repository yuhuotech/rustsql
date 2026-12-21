import { useEffect, useState } from 'react';
import { ArchitectureSection } from './components/ArchitectureSection';
import { BenchmarkSection } from './components/BenchmarkSection';
import { ClusterSection } from './components/ClusterSection';
import { FeaturesBento } from './components/FeaturesBento';
import { Footer } from './components/Footer';
import { HeroSection } from './components/HeroSection';
import { Navbar } from './components/Navbar';
import { QuickStartSection } from './components/QuickStartSection';
import { SdkShowcase } from './components/SdkShowcase';
import type { Lang } from './data/benchmarks';
import { useLatestVersion } from './hooks/useLatestVersion';

export function App() {
  const [lang, setLang] = useState<Lang>('zh');
  const version = useLatestVersion();

  useEffect(() => {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  }, [lang]);

  return (
    <div className="min-h-screen overflow-x-clip bg-[#050811] text-slate-100">
      <Navbar
        lang={lang}
        version={version}
        onToggleLang={() => setLang((prev) => (prev === 'zh' ? 'en' : 'zh'))}
      />
      <main>
        <HeroSection lang={lang} version={version} />
        <FeaturesBento lang={lang} />
        <ArchitectureSection lang={lang} />
        <BenchmarkSection lang={lang} version={version} />
        <SdkShowcase lang={lang} />
        <ClusterSection lang={lang} />
        <QuickStartSection lang={lang} version={version} />
      </main>
      <Footer lang={lang} version={version} />
    </div>
  );
}

export default App;
