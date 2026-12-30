import React, { useEffect, useRef, useState } from 'react';

export const InteractiveCompass: React.FC = () => {
  const anchorRef = useRef<HTMLDivElement | null>(null);
  const [angle, setAngle] = useState<number>(-18);
  const [isHovered, setIsHovered] = useState<boolean>(false);

  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      if (!anchorRef.current) return;
      const rect = anchorRef.current.getBoundingClientRect();
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      const rad = Math.atan2(e.clientY - cy, e.clientX - cx);
      const deg = (rad * 180) / Math.PI + 90;
      setAngle(deg);
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    return () => window.removeEventListener('mousemove', handleMouseMove);
  }, []);

  return (
    <div
      ref={anchorRef}
      className="compass-anchor"
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
      title="Interactive Mariner's Compass"
      aria-label="Interactive Mariner's Compass"
    >
      <svg
        viewBox="0 0 200 200"
        width="100%"
        height="100%"
        style={{
          transform: `rotate(${angle}deg) scale(${isHovered ? 1.06 : 1})`,
          transition: 'transform 0.32s cubic-bezier(0.22, 1, 0.36, 1)',
          willChange: 'transform',
        }}
      >
        <defs>
          <radialGradient id="compassBrass" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#e8d4ad" />
            <stop offset="72%" stopColor="#c69b48" />
            <stop offset="100%" stopColor="#74531b" />
          </radialGradient>
        </defs>
        {/* Outer brass bezel */}
        <circle cx="100" cy="100" r="94" fill="url(#compassBrass)" stroke="#3b2815" strokeWidth="3" />
        <circle cx="100" cy="100" r="82" fill="#f3e6cc" stroke="#74531b" strokeWidth="2" />
        <circle cx="100" cy="100" r="68" fill="none" stroke="#a87e34" strokeWidth="1" strokeDasharray="3 4" />

        {/* Degree ticks */}
        {Array.from({ length: 16 }).map((_, i) => {
          const rot = i * 22.5;
          return (
            <line
              key={i}
              x1="100"
              y1="20"
              x2="100"
              y2={i % 2 === 0 ? '30' : '25'}
              stroke="#4c3928"
              strokeWidth={i % 4 === 0 ? '2' : '1'}
              transform={`rotate(${rot} 100 100)`}
            />
          );
        })}

        {/* Compass rose star */}
        <polygon points="100,26 112,88 100,100" fill="#7f2920" />
        <polygon points="100,26 88,88 100,100" fill="#b34132" />
        <polygon points="100,174 112,112 100,100" fill="#2d5c58" />
        <polygon points="100,174 88,112 100,100" fill="#3f7c76" />
        <polygon points="174,100 112,112 100,100" fill="#74531b" />
        <polygon points="174,100 112,88 100,100" fill="#a87e34" />
        <polygon points="26,100 88,112 100,100" fill="#4c3928" />
        <polygon points="26,100 88,88 100,100" fill="#8a6730" />

        {/* Center cap */}
        <circle cx="100" cy="100" r="10" fill="#c69b48" stroke="#22170f" strokeWidth="2" />
        <circle cx="100" cy="100" r="4" fill="#22170f" />
      </svg>
    </div>
  );
};
