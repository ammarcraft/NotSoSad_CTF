import React, { useEffect, useRef } from 'react';

interface Ripple {
  x: number;
  age: number;
  strength: number;
}

export const HeaderOcean: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const headerEl = canvas.parentElement;
    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    const mobileQuery = window.matchMedia?.('(max-width: 768px)');
    const coarseQuery = window.matchMedia?.('(hover: none) and (pointer: coarse)');
    let isMobile = Boolean(mobileQuery?.matches || coarseQuery?.matches);

    let width = 0;
    let height = 0;
    let dpr = 1;
    let rafId = 0;
    let time = 0;
    let shipX = 140;
    let lastPointerX: number | null = null;
    let isVisible = true;
    let isIntersecting = true;
    const ripples: Ripple[] = [];

    const resize = () => {
      if (!headerEl) return;
      isMobile = Boolean(mobileQuery?.matches || coarseQuery?.matches);
      const rect = headerEl.getBoundingClientRect();
      width = Math.max(300, Math.floor(rect.width));
      height = Math.max(54, Math.floor(rect.height));
      dpr = Math.min(window.devicePixelRatio || 1, isMobile ? 1.25 : 1.5);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const onPointerMove = (e: MouseEvent) => {
      if (!headerEl || reducedMotion) return;
      const rect = headerEl.getBoundingClientRect();
      const x = e.clientX - rect.left;
      if (x < 0 || x > width) return;
      const speed = lastPointerX === null ? 6 : Math.min(18, Math.abs(x - lastPointerX));
      lastPointerX = x;
      if (speed > 2.2) {
        const maxRipples = isMobile ? 6 : 24;
        ripples.push({ x, age: 0, strength: Math.min(9.5, 2.5 + speed * 0.4) });
        if (ripples.length > maxRipples) ripples.shift();
      }
    };

    const onPointerLeave = () => {
      lastPointerX = null;
    };

    const waveY = (x: number, t: number, layer: number): number => {
      const base = height - (layer === 0 ? 18 : layer === 1 ? 13 : 8);
      const amp = layer === 0 ? 3.2 : layer === 1 ? 2.6 : 2.1;
      const freq = layer === 0 ? 0.014 : layer === 1 ? 0.021 : 0.029;
      const phase = layer === 0 ? 0.85 : layer === 1 ? -1.25 : 1.75;
      const y =
        base +
        Math.sin(x * freq + t * phase) * amp +
        (isMobile ? 0 : Math.cos(x * freq * 1.7 - t * phase * 0.65) * (amp * 0.45));
      let outY = y;

      for (const r of ripples) {
        const dist = Math.abs(x - r.x);
        const radius = r.age * 115;
        const delta = dist - radius;
        const envelope = Math.exp(-r.age * 1.45) * Math.exp(-(delta * delta) / 1400);
        outY -= Math.sin(delta * 0.14) * r.strength * envelope * (layer === 1 ? 1 : 0.65);
      }
      return outY;
    };

    const drawShip = (x: number, t: number) => {
      const hullHalf = 22;
      const yL = waveY(x - hullHalf, t, 1);
      const yR = waveY(x + hullHalf, t, 1);
      const yC = (yL + yR) * 0.5;
      const pitch = Math.atan2(yR - yL, hullHalf * 2);

      // Soft edge fade for seamless left-right wrap
      let alpha = 1;
      if (x < 65) alpha = Math.max(0, x / 65);
      else if (x > width - 65) alpha = Math.max(0, (width - x) / 65);

      ctx.save();
      ctx.translate(x, yC - 1.5);
      ctx.rotate(pitch);
      ctx.globalAlpha = 0.44 * alpha;

      // Water shadow beneath hull
      ctx.fillStyle = 'rgba(43, 24, 14, 0.35)';
      ctx.beginPath();
      ctx.ellipse(0, 3, 26, 3.5, 0, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = '#2b180e';
      ctx.strokeStyle = '#2b180e';

      // Curved hull + bowsprit (sailing left to right)
      ctx.beginPath();
      ctx.moveTo(-22, -2);
      ctx.lineTo(-18, 4.5);
      ctx.lineTo(17, 4.5);
      ctx.lineTo(25, -4.5);
      ctx.lineTo(16, -2.5);
      ctx.lineTo(-15, -2.5);
      ctx.lineTo(-22, -6);
      ctx.closePath();
      ctx.fill();

      // Bowsprit spar
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.moveTo(21, -3);
      ctx.lineTo(31, -8);
      ctx.stroke();

      // Aft mast
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.moveTo(-10, -2);
      ctx.lineTo(-10, -24);
      ctx.stroke();

      // Main mast
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(1, -2);
      ctx.lineTo(1, -32);
      ctx.stroke();

      // Fore mast
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.moveTo(12, -2);
      ctx.lineTo(12, -25);
      ctx.stroke();

      // Billowing sails (filled slightly forward to right)
      // Main lower sail
      ctx.beginPath();
      ctx.moveTo(-4, -22);
      ctx.quadraticCurveTo(9, -17, 6, -7);
      ctx.lineTo(-4, -9);
      ctx.closePath();
      ctx.fill();

      // Main top sail
      ctx.beginPath();
      ctx.moveTo(-2.5, -30);
      ctx.quadraticCurveTo(6.5, -26, 5, -20);
      ctx.lineTo(-2.5, -21);
      ctx.closePath();
      ctx.fill();

      // Fore sail
      ctx.beginPath();
      ctx.moveTo(8, -21);
      ctx.quadraticCurveTo(18.5, -16.5, 16, -8);
      ctx.lineTo(8, -9.5);
      ctx.closePath();
      ctx.fill();

      // Jib sail
      ctx.beginPath();
      ctx.moveTo(14, -20);
      ctx.quadraticCurveTo(25, -12, 29, -7.5);
      ctx.lineTo(17, -6);
      ctx.closePath();
      ctx.fill();

      // Aft sail
      ctx.beginPath();
      ctx.moveTo(-15, -20);
      ctx.quadraticCurveTo(-5.5, -15, -7, -7);
      ctx.lineTo(-15, -8.5);
      ctx.closePath();
      ctx.fill();

      // Trailing pennant flag
      ctx.beginPath();
      ctx.moveTo(1, -32);
      ctx.lineTo(-7, -30.5 + Math.sin(t * 5) * 1.1);
      ctx.lineTo(1, -28.5);
      ctx.closePath();
      ctx.fill();

      ctx.restore();
    };

    const drawLayer = (layer: number, fill: string) => {
      const step = isMobile ? 14 : 6;
      ctx.beginPath();
      ctx.moveTo(0, height);
      for (let x = 0; x <= width; x += step) {
        ctx.lineTo(x, waveY(x, time, layer));
      }
      ctx.lineTo(width, height);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };

    const renderFrame = (dt: number) => {
      time += dt;
      for (let i = ripples.length - 1; i >= 0; i--) {
        ripples[i].age += dt;
        if (ripples[i].age > 2.4) ripples.splice(i, 1);
      }

      if (!reducedMotion) {
        shipX += 26 * dt;
        if (shipX > width + 48) shipX = -48;
      }

      ctx.clearRect(0, 0, width, height);
      drawLayer(0, 'rgba(122, 82, 48, 0.16)');
      drawShip(shipX, time);
      drawLayer(1, 'rgba(90, 57, 33, 0.21)');
      drawLayer(2, 'rgba(62, 37, 22, 0.26)');
    };

    resize();
    renderFrame(0);

    let lastTs = performance.now();
    const tick = (ts: number) => {
      if (!isVisible || !isIntersecting || reducedMotion) {
        rafId = 0;
        return;
      }
      const dt = Math.min(0.05, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;
      renderFrame(dt);
      rafId = window.requestAnimationFrame(tick);
    };

    const startLoop = () => {
      if (!rafId && isVisible && isIntersecting && !reducedMotion) {
        lastTs = performance.now();
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const stopLoop = () => {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    const onVisibilityChange = () => {
      isVisible = !document.hidden;
      if (isVisible) startLoop();
      else stopLoop();
    };

    let observer: IntersectionObserver | null = null;
    if (headerEl && typeof IntersectionObserver !== 'undefined') {
      observer = new IntersectionObserver(
        (entries) => {
          isIntersecting = entries.some((e) => e.isIntersecting);
          if (isIntersecting) startLoop();
          else stopLoop();
        },
        { threshold: 0 }
      );
      observer.observe(headerEl);
    }

    startLoop();

    window.addEventListener('resize', resize);
    document.addEventListener('visibilitychange', onVisibilityChange);
    headerEl?.addEventListener('mousemove', onPointerMove, { passive: true });
    headerEl?.addEventListener('mouseleave', onPointerLeave, { passive: true });

    return () => {
      stopLoop();
      observer?.disconnect();
      window.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      headerEl?.removeEventListener('mousemove', onPointerMove);
      headerEl?.removeEventListener('mouseleave', onPointerLeave);
    };
  }, []);

  return <canvas ref={canvasRef} className="header-ocean-canvas" aria-hidden="true" />;
};
