import React, { useRef } from 'react';

interface SpotlightCardProps {
  children: React.ReactNode;
  className?: string;
  accent?: 'rust' | 'cyan';
}

export function SpotlightCard({ children, className = '', accent = 'rust' }: SpotlightCardProps) {
  const ref = useRef<HTMLDivElement>(null);

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty('--mx', `${e.clientX - rect.left}px`);
    el.style.setProperty('--my', `${e.clientY - rect.top}px`);
  };

  const spotColor =
    accent === 'cyan' ? 'rgba(56, 189, 248, 0.13)' : 'rgba(255, 107, 43, 0.13)';

  return (
    <div
      ref={ref}
      onMouseMove={handleMouseMove}
      style={{ '--spot-color': spotColor } as React.CSSProperties}
      className={`surface-card spotlight-card rounded-2xl ${className}`}
    >
      {children}
    </div>
  );
}
