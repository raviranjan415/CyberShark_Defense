import React, { useEffect, useRef } from 'react';

interface InteractiveCyberBackgroundProps {
  className?: string;
}

export const InteractiveCyberBackground: React.FC<InteractiveCyberBackgroundProps> = ({
  className = '',
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const spotlightRef = useRef<HTMLDivElement>(null);
  const orb1Ref = useRef<HTMLDivElement>(null);
  const orb2Ref = useRef<HTMLDivElement>(null);
  const orb3Ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    // Current and target positions for smooth interpolation (lerping)
    const mouse = {
      targetX: window.innerWidth / 2,
      targetY: window.innerHeight / 2,
      currentX: window.innerWidth / 2,
      currentY: window.innerHeight / 2,
      // Inverted / Parallax secondary coordinates
      orb2CurrentX: window.innerWidth * 0.7,
      orb2CurrentY: window.innerHeight * 0.7,
      // Orbital secondary
      orb3CurrentX: window.innerWidth * 0.3,
      orb3CurrentY: window.innerHeight * 0.8,
    };

    let animationFrameId: number;

    const handleMouseMove = (e: MouseEvent) => {
      mouse.targetX = e.clientX;
      mouse.targetY = e.clientY;
    };

    const handleTouchMove = (e: TouchEvent) => {
      if (e.touches.length > 0) {
        mouse.targetX = e.touches[0].clientX;
        mouse.targetY = e.touches[0].clientY;
      }
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    window.addEventListener('touchmove', handleTouchMove, { passive: true });

    // Canvas particle constellation setup
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext('2d');
    let width = window.innerWidth;
    let height = window.innerHeight;
    if (canvas) {
      canvas.width = width;
      canvas.height = height;
    }

    const handleResize = () => {
      if (canvas) {
        width = canvas.width = window.innerWidth;
        height = canvas.height = window.innerHeight;
      }
    };
    window.addEventListener('resize', handleResize);

    // Generate cyber nodes
    const particleCount = Math.min(Math.floor((width * height) / 28000), 45);
    const particles: Array<{
      x: number;
      y: number;
      vx: number;
      vy: number;
      radius: number;
      color: string;
      alpha: number;
    }> = [];

    const colors = [
      'rgba(6, 182, 212,',  // cyan
      'rgba(99, 102, 241,', // indigo
      'rgba(45, 212, 191,', // teal
      'rgba(168, 85, 247,', // purple
    ];

    for (let i = 0; i < particleCount; i++) {
      particles.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.45,
        vy: (Math.random() - 0.5) * 0.45,
        radius: Math.random() * 1.8 + 0.8,
        color: colors[Math.floor(Math.random() * colors.length)],
        alpha: Math.random() * 0.5 + 0.2,
      });
    }

    // Animation render loop (60+ FPS lerped movement)
    const render = () => {
      // Smooth lerping for primary cursor spotlight
      mouse.currentX += (mouse.targetX - mouse.currentX) * 0.12;
      mouse.currentY += (mouse.targetY - mouse.currentY) * 0.12;

      // Smooth delayed lerping for Orb 1 (Cyan/Blue)
      const orb1X = mouse.currentX;
      const orb1Y = mouse.currentY;

      // Inverse Parallax for Orb 2 (Violet/Indigo)
      const targetOrb2X = width - mouse.targetX * 0.75;
      const targetOrb2Y = height - mouse.targetY * 0.75;
      mouse.orb2CurrentX += (targetOrb2X - mouse.orb2CurrentX) * 0.05;
      mouse.orb2CurrentY += (targetOrb2Y - mouse.orb2CurrentY) * 0.05;

      // Complementary floating offset for Orb 3 (Teal/Emerald)
      const targetOrb3X = mouse.targetX * 0.5 + width * 0.25;
      const targetOrb3Y = height - mouse.targetY * 0.5;
      mouse.orb3CurrentX += (targetOrb3X - mouse.orb3CurrentX) * 0.04;
      mouse.orb3CurrentY += (targetOrb3Y - mouse.orb3CurrentY) * 0.04;

      // Update DOM elements directly via transforms for peak performance
      if (spotlightRef.current) {
        spotlightRef.current.style.transform = `translate3d(${mouse.currentX}px, ${mouse.currentY}px, 0)`;
      }

      if (orb1Ref.current) {
        orb1Ref.current.style.transform = `translate3d(${orb1X - 300}px, ${orb1Y - 300}px, 0)`;
      }

      if (orb2Ref.current) {
        orb2Ref.current.style.transform = `translate3d(${mouse.orb2CurrentX - 350}px, ${mouse.orb2CurrentY - 350}px, 0)`;
      }

      if (orb3Ref.current) {
        orb3Ref.current.style.transform = `translate3d(${mouse.orb3CurrentX - 250}px, ${mouse.orb3CurrentY - 250}px, 0)`;
      }

      // Update background radial gradient tilt on container
      if (containerRef.current) {
        const xPercent = (mouse.currentX / (width || 1)) * 100;
        const yPercent = (mouse.currentY / (height || 1)) * 100;
        containerRef.current.style.setProperty('--mouse-x', `${xPercent.toFixed(1)}%`);
        containerRef.current.style.setProperty('--mouse-y', `${yPercent.toFixed(1)}%`);
      }

      // Render Canvas Particles & Interactive Links
      if (ctx && canvas) {
        ctx.clearRect(0, 0, width, height);

        for (let i = 0; i < particles.length; i++) {
          const p = particles[i];

          // Particle movement
          p.x += p.vx;
          p.y += p.vy;

          if (p.x < 0) p.x = width;
          else if (p.x > width) p.x = 0;
          if (p.y < 0) p.y = height;
          else if (p.y > height) p.y = 0;

          // Mouse proximity reaction (gentle magnetic attraction/glow)
          const dxMouse = mouse.currentX - p.x;
          const dyMouse = mouse.currentY - p.y;
          const distMouse = Math.sqrt(dxMouse * dxMouse + dyMouse * dyMouse);

          if (distMouse < 180) {
            // Draw interactive connector to cursor
            const mouseAlpha = (1 - distMouse / 180) * 0.35;
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(mouse.currentX, mouse.currentY);
            ctx.strokeStyle = `rgba(6, 182, 212, ${mouseAlpha})`;
            ctx.lineWidth = 0.8;
            ctx.stroke();
          }

          // Draw node
          ctx.beginPath();
          ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
          ctx.fillStyle = `${p.color} ${p.alpha})`;
          ctx.shadowColor = '#06b6d4';
          ctx.shadowBlur = distMouse < 180 ? 8 : 2;
          ctx.fill();
          ctx.shadowBlur = 0;

          // Connect adjacent nodes
          for (let j = i + 1; j < particles.length; j++) {
            const p2 = particles[j];
            const dx = p.x - p2.x;
            const dy = p.y - p2.y;
            const dist = Math.sqrt(dx * dx + dy * dy);

            if (dist < 110) {
              const lineAlpha = (1 - dist / 110) * 0.18;
              ctx.beginPath();
              ctx.moveTo(p.x, p.y);
              ctx.lineTo(p2.x, p2.y);
              ctx.strokeStyle = `rgba(99, 102, 241, ${lineAlpha})`;
              ctx.lineWidth = 0.6;
              ctx.stroke();
            }
          }
        }
      }

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('touchmove', handleTouchMove);
      window.removeEventListener('resize', handleResize);
    };
  }, []);

  return (
    <div
      ref={containerRef}
      className={`fixed inset-0 overflow-hidden pointer-events-none transition-colors duration-700 ${className}`}
      style={{
        backgroundColor: '#040711',
        backgroundImage: `
          radial-gradient(circle 1200px at var(--mouse-x, 50%) var(--mouse-y, 50%), rgba(10, 25, 47, 0.8) 0%, rgba(4, 7, 17, 0.95) 100%),
          linear-gradient(to bottom, #03050c 0%, #060a16 50%, #030712 100%)
        `,
      }}
      aria-hidden="true"
    >
      {/* Tactical Cyber Grid Pattern */}
      <div 
        className="absolute inset-0 bg-grid-pattern opacity-60" 
        style={{
          maskImage: 'radial-gradient(circle at var(--mouse-x, 50%) var(--mouse-y, 50%), rgba(0,0,0,1) 0%, rgba(0,0,0,0.3) 70%, rgba(0,0,0,0.15) 100%)',
          WebkitMaskImage: 'radial-gradient(circle at var(--mouse-x, 50%) var(--mouse-y, 50%), rgba(0,0,0,1) 0%, rgba(0,0,0,0.3) 70%, rgba(0,0,0,0.15) 100%)',
        }}
      />

      {/* Primary Floating Glowing Color Orb (Electric Cyan / Aqua) */}
      <div
        ref={orb1Ref}
        className="absolute top-0 left-0 w-[600px] h-[600px] rounded-full blur-[110px] will-change-transform opacity-75"
        style={{
          background: 'radial-gradient(circle, rgba(6, 182, 212, 0.45) 0%, rgba(14, 165, 233, 0.25) 40%, rgba(99, 102, 241, 0.1) 70%, transparent 85%)',
        }}
      />

      {/* Secondary Floating Orb (Parallax Neon Violet / Indigo) */}
      <div
        ref={orb2Ref}
        className="absolute top-0 left-0 w-[700px] h-[700px] rounded-full blur-[130px] will-change-transform opacity-65"
        style={{
          background: 'radial-gradient(circle, rgba(99, 102, 241, 0.4) 0%, rgba(139, 92, 246, 0.25) 45%, rgba(236, 72, 153, 0.08) 75%, transparent 90%)',
        }}
      />

      {/* Tertiary Ambient Orb (Teal / Emerald Glow) */}
      <div
        ref={orb3Ref}
        className="absolute top-0 left-0 w-[500px] h-[500px] rounded-full blur-[100px] will-change-transform opacity-50"
        style={{
          background: 'radial-gradient(circle, rgba(20, 184, 166, 0.35) 0%, rgba(6, 182, 212, 0.18) 50%, transparent 80%)',
        }}
      />

      {/* Direct Cursor Spotlight Beam (Pinpoint High-Tech illumination) */}
      <div
        ref={spotlightRef}
        className="absolute top-0 left-0 -translate-x-1/2 -translate-y-1/2 w-[750px] h-[750px] rounded-full blur-2xl will-change-transform pointer-events-none"
        style={{
          background: 'radial-gradient(circle, rgba(34, 211, 238, 0.20) 0%, rgba(99, 102, 241, 0.12) 35%, rgba(6, 182, 212, 0.03) 65%, transparent 75%)',
        }}
      />

      {/* Canvas Layer for Cyber Particles & Dynamic Cursor Nodes */}
      <canvas
        ref={canvasRef}
        className="absolute inset-0 w-full h-full pointer-events-none opacity-85"
      />

      {/* Subtle Vignette border for cinematic depth */}
      <div 
        className="absolute inset-0 pointer-events-none" 
        style={{
          boxShadow: 'inset 0 0 150px rgba(2, 4, 10, 0.85)',
        }}
      />
    </div>
  );
};
