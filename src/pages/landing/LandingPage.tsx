import React, { useEffect, useRef, useState, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
  Shield,
  Activity,
  Cpu,
  Network,
  Sparkles,
  Layers,
  Eye,
  AlertTriangle,
  BarChart3,
  Lock,
  Globe,
  Zap,
  ChevronDown,
  ArrowRight,
  ShieldCheck,
  Server,
  Radar,
} from 'lucide-react';

interface Particle { x: number; y: number; vx: number; vy: number; radius: number; alpha: number; color: string; }
interface StatItem { label: string; value: string; suffix: string; icon: React.FC<{ className?: string }>; color: string; }
interface FeatureItem { icon: React.FC<{ className?: string }>; title: string; desc: string; accent: string; glow: string; }
interface ThreatItem { label: string; origin: string; severity: 'CRITICAL' | 'HIGH' | 'MEDIUM'; }

const STATS: StatItem[] = [
  { label: 'Threats Neutralized', value: '2.4', suffix: 'M+', icon: Shield, color: 'text-cyan-400' },
  { label: 'Live Events / Second', value: '142', suffix: 'K', icon: Activity, color: 'text-emerald-400' },
  { label: 'AI Detection Accuracy', value: '99.97', suffix: '%', icon: Sparkles, color: 'text-indigo-400' },
  { label: 'Global SOC Nodes', value: '38', suffix: '', icon: Globe, color: 'text-violet-400' },
];

const FEATURES: FeatureItem[] = [
  { icon: Eye, title: 'Real-Time SIEM', desc: 'Sub-second event ingestion across endpoints, cloud, IAM, and network fabric with live correlation rules.', accent: 'border-cyan-500/40', glow: 'shadow-cyan-500/20' },
  { icon: Sparkles, title: 'AI Threat Hunting', desc: "Deep-reasoning AI copilot auto-maps adversary TTPs to MITRE ATT&CK and proposes countermeasures.", accent: 'border-indigo-500/40', glow: 'shadow-indigo-500/20' },
  { icon: Network, title: 'Evidence Graph', desc: 'Cryptographically chained blast-radius graph showing the full attack path with forensic provenance.', accent: 'border-violet-500/40', glow: 'shadow-violet-500/20' },
  { icon: Layers, title: 'Autonomous SOAR', desc: 'Multi-tier automated response with approval gates, playbook orchestration and dual-custody workflows.', accent: 'border-emerald-500/40', glow: 'shadow-emerald-500/20' },
  { icon: BarChart3, title: 'Risk Analytics', desc: 'Predictive ML models score asset exposure, vulnerability exploitability and supply-chain risk in real time.', accent: 'border-amber-500/40', glow: 'shadow-amber-500/20' },
  { icon: Server, title: 'Policy Lab', desc: 'Codify compliance rules, simulate policy impact, and auto-generate audit-ready evidence packages.', accent: 'border-rose-500/40', glow: 'shadow-rose-500/20' },
];

const CAPABILITY_SCENARIOS: ThreatItem[] = [
  { label: 'Lateral Movement Detection Scenario', origin: 'Sample Capability', severity: 'CRITICAL' },
  { label: 'Ransomware C2 Beacon Detection', origin: 'Sample Capability', severity: 'HIGH' },
  { label: 'Credential Spray Correlation', origin: 'Sample Capability', severity: 'MEDIUM' },
  { label: 'Supply Chain Anomaly Detection', origin: 'Sample Capability', severity: 'CRITICAL' },
];

const SEVERITY_MAP = {
  CRITICAL: { bg: 'bg-red-950/60', badge: 'bg-red-500/20 text-red-300 border border-red-500/40', dot: 'bg-red-500' },
  HIGH:     { bg: 'bg-orange-950/50', badge: 'bg-orange-500/20 text-orange-300 border border-orange-500/40', dot: 'bg-orange-400' },
  MEDIUM:   { bg: 'bg-yellow-950/40', badge: 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/40', dot: 'bg-yellow-400' },
};

function useCounter(targetStr: string, duration = 1800) {
  const target = parseFloat(targetStr);
  const decimals = targetStr.includes('.') ? targetStr.split('.')[1].length : 0;
  const [val, setVal] = useState(0);
  const ref = useRef<HTMLSpanElement>(null);
  const fired = useRef(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const obs = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting && !fired.current) {
        fired.current = true;
        const start = performance.now();
        const tick = (now: number) => {
          const t = Math.min((now - start) / duration, 1);
          setVal((1 - Math.pow(1 - t, 3)) * target);
          if (t < 1) requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
      }
    }, { threshold: 0.5 });
    obs.observe(el);
    return () => obs.disconnect();
  }, [target, duration]);
  return { ref, display: val.toFixed(decimals) };
}

function StatCard({ s, i }: { s: StatItem; i: number }) {
  const { ref, display } = useCounter(s.value, 1600 + i * 150);
  return (
    <div className="relative group p-6 rounded-2xl bg-[#0c121e]/80 border border-[#1f2d47] hover:border-cyan-500/40 transition-all duration-500 backdrop-blur-sm overflow-hidden">
      <div className="absolute -top-8 -right-8 w-28 h-28 rounded-full blur-3xl opacity-0 group-hover:opacity-100 transition-opacity duration-700 bg-cyan-500/10 pointer-events-none" />
      <div className="inline-flex p-2.5 rounded-xl mb-4 bg-[#07090f] border border-[#1f2d47]">
        <s.icon className={`w-5 h-5 ${s.color}`} />
      </div>
      <div className="flex items-end gap-1">
        <span ref={ref} className="text-3xl font-extrabold text-slate-100 tabular-nums font-mono">{display}</span>
        {s.suffix && <span className={`text-xl font-bold mb-0.5 ${s.color}`}>{s.suffix}</span>}
      </div>
      <p className="text-xs text-slate-400 mt-1">{s.label}</p>
    </div>
  );
}

function FeatureCard({ f, i }: { f: FeatureItem; i: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const onMove = useCallback((e: React.MouseEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const rx = ((e.clientY - r.top - r.height / 2) / (r.height / 2)) * -9;
    const ry = ((e.clientX - r.left - r.width / 2) / (r.width / 2)) * 9;
    el.style.transform = `perspective(700px) rotateX(${rx}deg) rotateY(${ry}deg) translateZ(8px)`;
  }, []);
  const onLeave = useCallback(() => {
    if (ref.current) ref.current.style.transform = 'perspective(700px) rotateX(0deg) rotateY(0deg) translateZ(0)';
  }, []);
  return (
    <div ref={ref} onMouseMove={onMove} onMouseLeave={onLeave}
      className={`relative group p-5 rounded-2xl bg-[#0a0e1a]/90 border ${f.accent} hover:shadow-xl ${f.glow} overflow-hidden cursor-default`}
      style={{ transition: 'transform 0.15s ease, box-shadow 0.3s ease', willChange: 'transform' }}>
      <div className="absolute inset-0 opacity-0 group-hover:opacity-100 transition-opacity duration-500 pointer-events-none"
        style={{ background: 'linear-gradient(135deg,rgba(255,255,255,0.03) 0%,transparent 60%)' }} />
      <div className="inline-flex p-2 rounded-lg mb-3 bg-[#070b14]/80 border border-[#1f2d47]">
        <f.icon className="w-4 h-4 text-slate-300" />
      </div>
      <h3 className="text-sm font-bold text-slate-100 mb-2 font-mono tracking-wide">{f.title}</h3>
      <p className="text-xs text-slate-400 leading-relaxed">{f.desc}</p>
      <div className="absolute bottom-0 left-0 right-0 h-px opacity-0 group-hover:opacity-100 transition-opacity duration-500"
        style={{ background: 'linear-gradient(to right,transparent,rgba(6,182,212,0.5),transparent)' }} />
    </div>
  );
}

function HeroOrb() {
  const orbRef = useRef<HTMLDivElement>(null);
  const r1 = useRef<HTMLDivElement>(null);
  const r2 = useRef<HTMLDivElement>(null);
  const r3 = useRef<HTMLDivElement>(null);
  useEffect(() => {
    let raf: number; let t = 0;
    const tick = () => {
      t += 0.004;
      if (orbRef.current) orbRef.current.style.transform = `translateY(${Math.sin(t) * 12}px) rotateX(${Math.sin(t * 0.6) * 4}deg) rotateY(${Math.sin(t * 0.4) * 6}deg)`;
      if (r1.current) r1.current.style.transform = `rotateZ(${t * 45}deg) rotateX(68deg)`;
      if (r2.current) r2.current.style.transform = `rotateZ(${-t * 32}deg) rotateX(52deg)`;
      if (r3.current) r3.current.style.transform = `rotateZ(${t * 20}deg) rotateX(78deg)`;
      raf = requestAnimationFrame(tick);
    };
    tick();
    return () => cancelAnimationFrame(raf);
  }, []);

  return (
    <div className="relative flex items-center justify-center w-[400px] h-[400px] mx-auto select-none" style={{ perspective: '900px' }}>
      {[1, 2, 3].map(n => (
        <div key={n} className="absolute rounded-full border border-cyan-500/10 animate-ping"
          style={{ width: `${210 + n * 55}px`, height: `${210 + n * 55}px`, animationDuration: `${2 + n * 0.8}s`, animationDelay: `${n * 0.35}s`, opacity: 0.5 - n * 0.1 }} />
      ))}
      <div ref={r1} className="absolute w-64 h-64 rounded-full border border-cyan-400/25" style={{ boxShadow: '0 0 18px rgba(6,182,212,0.18)', willChange: 'transform' }} />
      <div ref={r2} className="absolute w-52 h-52 rounded-full border border-indigo-400/20" style={{ boxShadow: '0 0 14px rgba(99,102,241,0.12)', willChange: 'transform' }} />
      <div ref={r3} className="absolute w-80 h-80 rounded-full border border-violet-400/10" style={{ willChange: 'transform' }} />

      <div ref={orbRef} className="relative z-10" style={{ willChange: 'transform' }}>
        <div className="w-40 h-40 rounded-full flex items-center justify-center relative"
          style={{
            background: 'radial-gradient(circle at 33% 28%,rgba(6,182,212,0.7) 0%,rgba(14,116,144,0.45) 35%,rgba(7,11,20,0.96) 72%)',
            boxShadow: '0 0 55px rgba(6,182,212,0.55),0 0 110px rgba(6,182,212,0.22),inset 0 0 35px rgba(6,182,212,0.18)',
            border: '1px solid rgba(6,182,212,0.45)',
          }}>
          <div className="absolute top-4 left-5 w-12 h-7 rounded-full opacity-25 blur-sm"
            style={{ background: 'radial-gradient(circle,white 0%,transparent 80%)' }} />
          <Shield className="w-14 h-14 text-cyan-200 drop-shadow-[0_0_18px_rgba(6,182,212,0.95)]" strokeWidth={1.5} />
        </div>
        {[0, 72, 144, 216, 288].map((deg, idx) => (
          <div key={idx} className="absolute w-2.5 h-2.5 rounded-full"
            style={{
              top: '50%', left: '50%', marginTop: '-5px', marginLeft: '-5px',
              background: idx % 2 === 0 ? '#06b6d4' : '#6366f1',
              boxShadow: `0 0 8px ${idx % 2 === 0 ? '#06b6d4' : '#6366f1'}`,
              transform: `rotate(${deg}deg) translateX(88px)`,
              animation: 'orbitSpin 9s linear infinite',
              animationDelay: `${idx * -1.8}s`,
            }} />
        ))}
      </div>

      <div className="absolute top-4 right-2 bg-[#0c121e]/90 border border-cyan-500/40 rounded-xl px-3 py-2 text-center backdrop-blur-md animate-bounce" style={{ animationDuration: '3.2s' }}>
        <div className="text-xs font-mono font-bold text-cyan-400">99.97%</div>
        <div className="text-[9px] text-slate-400">AI Accuracy</div>
      </div>
      <div className="absolute bottom-12 left-0 bg-[#0c121e]/90 border border-emerald-500/40 rounded-xl px-3 py-2 text-center backdrop-blur-md animate-bounce" style={{ animationDuration: '3.6s', animationDelay: '0.5s' }}>
        <div className="text-xs font-mono font-bold text-emerald-400">&lt;40ms</div>
        <div className="text-[9px] text-slate-400">Response</div>
      </div>
      <div className="absolute top-16 left-0 bg-[#0c121e]/90 border border-indigo-500/40 rounded-xl px-3 py-2 text-center backdrop-blur-md animate-bounce" style={{ animationDuration: '4s', animationDelay: '1s' }}>
        <div className="text-xs font-mono font-bold text-indigo-400">NIST 2.0</div>
        <div className="text-[9px] text-slate-400">Compliant</div>
      </div>
    </div>
  );
}

function LiveThreatFeed() {
  const [active, setActive] = useState(0);
  const [blink, setBlink] = useState(true);
  useEffect(() => {
    const t = setInterval(() => setActive(a => (a + 1) % CAPABILITY_SCENARIOS.length), 2600);
    const b = setInterval(() => setBlink(v => !v), 650);
    return () => { clearInterval(t); clearInterval(b); };
  }, []);
  return (
    <div className="rounded-2xl bg-[#060c18]/90 border border-[#182035] overflow-hidden backdrop-blur-md">
      <div className="flex items-center gap-2.5 px-4 py-3 border-b border-[#182035] bg-[#040910]">
        <span className="relative flex h-2.5 w-2.5">
          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75" />
          <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-red-500" />
        </span>
        <span className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider">Detection Capability Preview</span>
        <span className="ml-auto text-[10px] font-mono text-slate-500">SAMPLE CATALOG</span>
      </div>
      <div className="divide-y divide-[#182035]">
        {CAPABILITY_SCENARIOS.map((threat, i) => {
          const c = SEVERITY_MAP[threat.severity];
          return (
            <div key={i} className={`flex items-center gap-3 px-4 py-3 transition-all duration-500 ${i === active ? c.bg : 'hover:bg-[#0a1220]'}`}>
              <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold ${c.badge} whitespace-nowrap`}>{threat.severity}</span>
              <div className="flex-1 min-w-0">
                <p className="text-xs font-mono text-slate-200 truncate">{threat.label}</p>
                <p className="text-[10px] text-slate-500">{threat.origin}</p>
              </div>
              {i === active && <span className={`h-1.5 w-1.5 rounded-full transition-colors duration-200 ${blink ? c.dot : 'bg-transparent'}`} />}
            </div>
          );
        })}
      </div>
      <div className="px-4 py-2.5 bg-[#040910] border-t border-[#182035] flex items-center gap-2 text-[10px] font-mono text-slate-500">
        <Radar className="w-3 h-3 text-cyan-500" />
        <span>Illustrative scenarios — sign in to view live tenant telemetry</span>
      </div>
    </div>
  );
}

function ThreatStrip() {
  const alerts = [
    '🔴 APT-41 — Active lateral movement in APAC region',
    '🟠 CVE-2025-4821 — Critical zero-day in OpenSSL exploited in the wild',
    '🟡 RansomHub targeting healthcare and critical infrastructure',
    '🔴 Supply chain attack on npm "webpack-core-utils" — 1.2M downloads affected',
    '🟠 Scattered Spider resurfaces with new phishing infrastructure',
  ].join('     ·     ');
  return (
    <div className="w-full overflow-hidden bg-[#04070e]/95 border-b border-[#182035] py-2" style={{ zIndex: 20 }}>
      <div style={{ animation: 'marquee 50s linear infinite', display: 'flex', whiteSpace: 'nowrap' }}>
        <span className="text-[11px] font-mono text-slate-400 pr-16">{alerts}</span>
        <span className="text-[11px] font-mono text-slate-400 pr-16" aria-hidden="true">{alerts}</span>
      </div>
    </div>
  );
}

function LandingBackground() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const o1 = useRef<HTMLDivElement>(null);
  const o2 = useRef<HTMLDivElement>(null);
  const mouse = useRef({ x: window.innerWidth / 2, y: window.innerHeight / 2, tx: window.innerWidth / 2, ty: window.innerHeight / 2 });

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    let w = (canvas.width = window.innerWidth);
    let h = (canvas.height = window.innerHeight);
    const onResize = () => { w = canvas.width = window.innerWidth; h = canvas.height = window.innerHeight; };
    const onMouse = (e: MouseEvent) => { mouse.current.tx = e.clientX; mouse.current.ty = e.clientY; };
    window.addEventListener('resize', onResize);
    window.addEventListener('mousemove', onMouse, { passive: true });
    const count = Math.min(55, Math.floor((w * h) / 22000));
    const ps: Particle[] = Array.from({ length: count }, () => ({
      x: Math.random() * w, y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.35, vy: (Math.random() - 0.5) * 0.35,
      radius: Math.random() * 1.6 + 0.6,
      alpha: Math.random() * 0.45 + 0.15,
      color: ['rgba(6,182,212,', 'rgba(99,102,241,', 'rgba(45,212,191,', 'rgba(168,85,247,'][Math.floor(Math.random() * 4)],
    }));
    let raf: number;
    const render = () => {
      mouse.current.x += (mouse.current.tx - mouse.current.x) * 0.08;
      mouse.current.y += (mouse.current.ty - mouse.current.y) * 0.08;
      if (o1.current) o1.current.style.transform = `translate3d(${mouse.current.x - 350}px,${mouse.current.y - 350}px,0)`;
      if (o2.current) o2.current.style.transform = `translate3d(${w - mouse.current.x - 300}px,${h - mouse.current.y - 300}px,0)`;
      ctx.clearRect(0, 0, w, h);
      ps.forEach((p, i) => {
        p.x = (p.x + p.vx + w) % w; p.y = (p.y + p.vy + h) % h;
        const dm = Math.hypot(mouse.current.x - p.x, mouse.current.y - p.y);
        if (dm < 160) { ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(mouse.current.x, mouse.current.y); ctx.strokeStyle = `rgba(6,182,212,${(1 - dm / 160) * 0.28})`; ctx.lineWidth = 0.7; ctx.stroke(); }
        ctx.beginPath(); ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
        ctx.fillStyle = `${p.color}${p.alpha})`; ctx.shadowColor = '#06b6d4'; ctx.shadowBlur = dm < 160 ? 8 : 1; ctx.fill(); ctx.shadowBlur = 0;
        for (let j = i + 1; j < ps.length; j++) {
          const q = ps[j]; const d = Math.hypot(p.x - q.x, p.y - q.y);
          if (d < 100) { ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.strokeStyle = `rgba(99,102,241,${(1 - d / 100) * 0.14})`; ctx.lineWidth = 0.5; ctx.stroke(); }
        }
      });
      raf = requestAnimationFrame(render);
    };
    render();
    return () => { cancelAnimationFrame(raf); window.removeEventListener('resize', onResize); window.removeEventListener('mousemove', onMouse); };
  }, []);

  return (
    <div className="fixed inset-0 pointer-events-none overflow-hidden" style={{ backgroundColor: '#030610', zIndex: 0 }}>
      <div ref={o1} className="absolute top-0 left-0 w-[700px] h-[700px] rounded-full blur-[140px] opacity-60 will-change-transform"
        style={{ background: 'radial-gradient(circle,rgba(6,182,212,0.4) 0%,rgba(99,102,241,0.2) 50%,transparent 80%)' }} />
      <div ref={o2} className="absolute top-0 left-0 w-[600px] h-[600px] rounded-full blur-[120px] opacity-50 will-change-transform"
        style={{ background: 'radial-gradient(circle,rgba(139,92,246,0.35) 0%,rgba(236,72,153,0.1) 55%,transparent 80%)' }} />
      <div className="absolute inset-0 bg-grid-pattern opacity-50" />
      <canvas ref={canvasRef} className="absolute inset-0 w-full h-full" />
      <div className="absolute inset-0" style={{ boxShadow: 'inset 0 0 200px rgba(3,6,16,0.9)' }} />
    </div>
  );
}

export const LandingPage: React.FC = () => {
  const [scrollY, setScrollY] = useState(0);
  useEffect(() => {
    const fn = () => setScrollY(window.scrollY);
    window.addEventListener('scroll', fn, { passive: true });
    return () => window.removeEventListener('scroll', fn);
  }, []);
  const heroOpacity = Math.max(0, 1 - scrollY / 550);
  const heroParallax = scrollY * 0.3;

  return (
    <div className="min-h-screen text-slate-200 overflow-x-hidden selection:bg-cyan-500/30 selection:text-cyan-200 relative">
      <LandingBackground />

      {/* Navbar */}
      <nav className="fixed top-0 left-0 right-0 z-50 flex items-center justify-between px-6 md:px-12 py-4"
        style={{ background: scrollY > 60 ? 'rgba(3,6,16,0.92)' : 'transparent', backdropFilter: scrollY > 60 ? 'blur(20px)' : 'none', borderBottom: scrollY > 60 ? '1px solid rgba(24,32,53,0.8)' : 'none', transition: 'all 0.3s ease' }}>
        <div className="flex items-center gap-3">
          <div className="p-2 bg-gradient-to-br from-cyan-500 to-indigo-600 rounded-xl shadow-lg shadow-cyan-950/50 ring-1 ring-cyan-400/30">
            <Shield className="w-5 h-5 text-white" />
          </div>
          <div>
            <span className="font-extrabold font-mono text-sm tracking-widest text-slate-100 block">CYBERSHARK DEFENSE</span>
            <span className="text-[9px] font-mono text-slate-500 hidden sm:block">AI-POWERED SOC PLATFORM v2.4-ENTERPRISE</span>
          </div>
        </div>
        <div className="hidden md:flex items-center gap-6 text-xs font-mono text-slate-400">
          {['Platform', 'Capabilities', 'Compliance'].map(l => (
            <a key={l} href={`#${l.toLowerCase()}`} className="hover:text-cyan-400 transition-colors">{l}</a>
          ))}
        </div>
        <div className="flex items-center gap-3">
          <Link to="/login" className="text-xs font-mono text-slate-300 hover:text-cyan-400 transition-colors hidden sm:block">Sign In</Link>
          <Link to="/login" className="flex items-center gap-1.5 px-4 py-2 bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 rounded-xl text-xs font-mono font-bold text-white shadow-lg shadow-cyan-900/40 transition-all duration-300 hover:scale-105 active:scale-100">
            <Lock className="w-3.5 h-3.5" />Enter SOC
          </Link>
        </div>
      </nav>

      {/* Threat strip */}
      <div className="relative z-40" style={{ marginTop: '73px' }}><ThreatStrip /></div>

      {/* Hero */}
      <section id="platform" className="relative z-10 min-h-[calc(100vh-73px)] flex flex-col items-center justify-center px-6 md:px-12 pt-8 pb-20">
        <div className="w-full max-w-7xl mx-auto grid grid-cols-1 lg:grid-cols-2 gap-12 items-center"
          style={{ transform: `translateY(${heroParallax}px)`, opacity: heroOpacity }}>
          <div className="space-y-7 order-2 lg:order-1">
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-cyan-950/50 border border-cyan-700/50 text-cyan-300 text-xs font-mono">
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
              </span>
              Zero-Trust · NIST CSF 2.0 · OWASP Top 10 2025
            </div>
            <div className="space-y-3">
              <h1 className="text-4xl sm:text-5xl xl:text-6xl font-extrabold text-slate-100 tracking-tight leading-[1.08]" style={{ textShadow: '0 0 80px rgba(6,182,212,0.18)' }}>
                Defend the Future<br />
                <span className="bg-gradient-to-r from-cyan-400 via-indigo-400 to-violet-400 bg-clip-text text-transparent">with AI-Driven SOC</span>
              </h1>
              <p className="text-slate-400 text-base sm:text-lg leading-relaxed max-w-xl">
                CyberShark Defense unifies real-time SIEM telemetry, autonomous SOAR playbooks, AI threat hunting,
                and cryptographic evidence chains into one command center — built for elite enterprise SOC teams.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-4">
              <Link to="/login" className="group relative flex items-center gap-2 px-7 py-3.5 bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 rounded-2xl text-sm font-bold font-mono text-white shadow-2xl shadow-cyan-900/50 transition-all duration-300 hover:scale-105 active:scale-100 overflow-hidden">
                <div className="absolute inset-0 bg-gradient-to-r from-white/0 via-white/10 to-white/0 -translate-x-full group-hover:translate-x-full transition-transform duration-700" />
                <Lock className="w-4 h-4" />Launch SOC Console<ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
              </Link>
              <a href="#capabilities" className="flex items-center gap-2 px-6 py-3.5 rounded-2xl text-sm font-mono font-medium text-slate-300 bg-[#0c121e]/80 border border-[#1f2d47] hover:border-cyan-500/40 hover:text-slate-100 transition-all duration-300 backdrop-blur-sm">
                <Zap className="w-4 h-4 text-cyan-400" />Explore Platform
              </a>
            </div>
            <div className="flex flex-wrap items-center gap-3 pt-2 text-[10px] font-mono text-slate-500">
              {[{ icon: Server, t: 'SOC 2 Type II' }, { icon: ShieldCheck, t: 'ISO 27001' }, { icon: Cpu, t: 'FedRAMP Ready' }, { icon: Lock, t: 'FIPS 140-3' }].map(({ icon: Icon, t }) => (
                <span key={t} className="flex items-center gap-1.5 bg-[#0a1020]/70 border border-[#1a2540] px-2.5 py-1 rounded-lg">
                  <Icon className="w-3 h-3 text-cyan-500" />{t}
                </span>
              ))}
            </div>
          </div>
          <div className="order-1 lg:order-2 space-y-6">
            <HeroOrb />
            <LiveThreatFeed />
          </div>
        </div>
        <div className="absolute bottom-8 left-1/2 -translate-x-1/2 flex flex-col items-center gap-1.5 text-slate-600 animate-bounce">
          <span className="text-[10px] font-mono uppercase tracking-widest">Scroll</span>
          <ChevronDown className="w-4 h-4" />
        </div>
      </section>

      {/* Stats */}
      <section className="relative z-10 px-6 md:px-12 py-20 border-t border-[#0f1a2e]">
        <div className="max-w-7xl mx-auto">
          <div className="text-center mb-12">
            <p className="text-xs font-mono text-cyan-400 uppercase tracking-[0.3em] mb-3">Operational Metrics</p>
            <h2 className="text-3xl font-extrabold text-slate-100">Platform at Scale</h2>
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {STATS.map((s, i) => <StatCard key={s.label} s={s} i={i} />)}
          </div>
        </div>
      </section>

      {/* Features */}
      <section id="capabilities" className="relative z-10 px-6 md:px-12 py-20 border-t border-[#0f1a2e]">
        <div className="max-w-7xl mx-auto">
          <div className="text-center mb-14">
            <p className="text-xs font-mono text-indigo-400 uppercase tracking-[0.3em] mb-3">Core Capabilities</p>
            <h2 className="text-3xl font-extrabold text-slate-100 mb-3">The Complete SOC Arsenal</h2>
            <p className="text-slate-400 text-sm max-w-xl mx-auto leading-relaxed">Every module is purpose-built for adversary-grade threats — from alert triage to autonomous playbook execution.</p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {FEATURES.map((f, i) => <FeatureCard key={f.title} f={f} i={i} />)}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section id="compliance" className="relative z-10 px-6 md:px-12 py-28 border-t border-[#0f1a2e]">
        <div className="max-w-4xl mx-auto text-center relative space-y-8">
          <div className="absolute inset-0 flex items-center justify-center pointer-events-none overflow-hidden">
            <div className="w-[600px] h-[300px] rounded-full blur-[100px] opacity-30" style={{ background: 'radial-gradient(ellipse,rgba(6,182,212,0.5) 0%,rgba(99,102,241,0.3) 50%,transparent 80%)' }} />
          </div>
          <div className="relative">
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-indigo-950/60 border border-indigo-700/50 text-indigo-300 text-xs font-mono mb-6">
              <AlertTriangle className="w-3.5 h-3.5" />Your adversaries don't wait — neither should you
            </div>
            <h2 className="text-4xl sm:text-5xl font-extrabold text-slate-100 mb-4 leading-tight">
              Activate Your<br />
              <span className="bg-gradient-to-r from-cyan-400 to-violet-400 bg-clip-text text-transparent">Cyber Defense Today</span>
            </h2>
            <p className="text-slate-400 text-base max-w-lg mx-auto leading-relaxed mb-8">
              Join elite security teams detecting, investigating, and responding to advanced persistent threats — in real time.
            </p>
            <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
              <Link to="/login" className="group relative flex items-center gap-2.5 px-10 py-4 bg-gradient-to-r from-cyan-600 via-indigo-600 to-violet-600 hover:from-cyan-500 hover:via-indigo-500 hover:to-violet-500 rounded-2xl text-sm font-bold font-mono text-white shadow-2xl shadow-indigo-900/60 transition-all duration-300 hover:scale-105 active:scale-100 overflow-hidden">
                <div className="absolute inset-0 bg-gradient-to-r from-white/0 via-white/10 to-white/0 -translate-x-full group-hover:translate-x-full transition-transform duration-700" />
                <Lock className="w-4 h-4" />Access SOC Console<ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
              </Link>
              <div className="text-xs font-mono text-slate-500 flex items-center gap-2">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />Enterprise SSO · MFA · Zero-Trust
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="relative z-10 px-6 md:px-12 py-8 border-t border-[#0f1a2e]">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-4 text-[11px] font-mono text-slate-500">
          <div className="flex items-center gap-3">
            <Shield className="w-4 h-4 text-cyan-500" />
            <span>© {new Date().getFullYear()} CyberShark Defense Platform. All rights reserved.</span>
          </div>
          <div className="flex items-center gap-4">
            <span>OWASP 2025 Validated</span>
            <span className="text-slate-700">·</span>
            <span>TLS 1.3 / AES-256-GCM</span>
            <span className="text-slate-700">·</span>
            <Link to="/login" className="text-cyan-500 hover:text-cyan-400 transition-colors">Sign In →</Link>
          </div>
        </div>
      </footer>

      <style>{`
        @keyframes orbitSpin { from { } to { transform: rotate(360deg) translateX(88px); } }
        @keyframes marquee { 0% { transform: translateX(0); } 100% { transform: translateX(-50%); } }
      `}</style>
    </div>
  );
};
