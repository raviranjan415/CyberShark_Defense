import React from 'react';
import { Link } from 'react-router-dom';
import { Button } from '../../components/ui/Button';
import {
  Shield,
  Lock,
  ArrowLeft,
  KeyRound,
  CheckCircle2,
  ShieldAlert,
  UserCheck,
  Server,
  FileText,
} from 'lucide-react';

export const RegisterPage: React.FC = () => {
  return (
    <div className="min-h-screen w-full bg-[#070b14] text-slate-200 flex flex-col justify-between p-4 md:p-8 bg-grid-pattern relative overflow-x-hidden">
      {/* Ambient cyber glow */}
      <div 
        className="absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[550px] h-[550px] bg-gradient-to-br from-amber-600/10 via-red-600/5 to-transparent rounded-full blur-3xl pointer-events-none" 
        aria-hidden="true"
      />

      {/* Top Navbar */}
      <header className="w-full max-w-7xl mx-auto flex items-center justify-between py-2 z-10">
        <Link to="/login" className="flex items-center gap-3 focus:outline-none">
          <div className="p-2 bg-gradient-to-br from-cyan-500 to-indigo-600 rounded-lg text-white shadow-lg shadow-cyan-950/40 ring-1 ring-cyan-400/30">
            <Shield className="w-5 h-5 text-cyan-100" />
          </div>
          <div>
            <span className="font-extrabold font-mono text-sm tracking-wider text-slate-100">
              CYBERSHARK DEFENSE
            </span>
            <p className="text-[11px] text-slate-400 font-sans hidden sm:block">
              Enterprise Access Control & Provisioning Policy
            </p>
          </div>
        </Link>
      </header>

      {/* Center Card */}
      <main className="w-full max-w-xl mx-auto my-auto py-8 z-10">
        <div className="bg-[#0c121e]/95 backdrop-blur-xl border border-[#1f2d47] rounded-2xl shadow-2xl shadow-black/60 overflow-hidden relative">
          
          {/* Card Header */}
          <div className="p-6 border-b border-[#182235] bg-[#090e18]/90 text-center">
            <div className="w-12 h-12 mx-auto mb-3 bg-gradient-to-br from-amber-950/80 to-red-950/80 border border-amber-800/80 rounded-xl flex items-center justify-center text-amber-400 shadow-lg shadow-amber-950/50">
              <Lock className="w-6 h-6" />
            </div>
            <h1 className="text-base font-bold font-mono tracking-wider text-slate-100 uppercase">
              Identity Provisioning Policy
            </h1>
            <p className="text-xs text-slate-400 mt-1 font-mono">
              OWASP Top 10 (2025) & NIST CSF 2.0 Zero-Trust Standard
            </p>
          </div>

          {/* Body Content */}
          <div className="p-6 space-y-4">
            
            {/* Self-Registration Restriction Notice */}
            <div className="p-4 bg-amber-950/40 border border-amber-800/80 rounded-xl space-y-2 font-sans">
              <div className="flex items-center gap-2 text-amber-300 font-bold text-xs font-mono">
                <ShieldAlert className="w-4 h-4 text-amber-400 flex-shrink-0" />
                <span>PUBLIC SELF-REGISTRATION RESTRICTED</span>
              </div>
              <p className="text-slate-300 text-xs leading-relaxed">
                To prevent unauthorized boundary access and privilege escalation attacks (OWASP A01: Broken Access Control & A04: Insecure Design), self-signup is restricted on all operational SOC nodes.
              </p>
            </div>

            {/* Governance Workflow List */}
            <div className="bg-[#080d17] p-4 rounded-xl border border-[#182235] space-y-3 font-mono text-xs">
              <h2 className="text-cyan-400 font-bold text-[11px] uppercase tracking-wider flex items-center gap-2">
                <KeyRound className="w-3.5 h-3.5" />
                Administrative Provisioning Workflow
              </h2>
              <ul className="space-y-2.5 text-[11px] text-slate-300 font-sans">
                <li className="flex items-start gap-2.5">
                  <UserCheck className="w-4 h-4 text-cyan-400 flex-shrink-0 mt-0.5" />
                  <span>
                    <strong>Authoritative Provisioning:</strong> Accounts are provisioned exclusively by authorized Security Administrators through verified enterprise identity governance.
                  </span>
                </li>
                <li className="flex items-start gap-2.5">
                  <Server className="w-4 h-4 text-cyan-400 flex-shrink-0 mt-0.5" />
                  <span>
                    <strong>Least Privilege RBAC:</strong> Analyst roles (L1, L2, L3, Auditor, Employee) receive tightly scoped permissions based on verified organizational clearance.
                  </span>
                </li>
                <li className="flex items-start gap-2.5">
                  <FileText className="w-4 h-4 text-cyan-400 flex-shrink-0 mt-0.5" />
                  <span>
                    <strong>Cryptographic Audit Trails:</strong> All credential issuances, rotations, and permission revisions are committed to the immutable SHA-256 audit ledger.
                  </span>
                </li>
              </ul>
            </div>

            {/* Return Button */}
            <div className="pt-2">
              <Link to="/login" className="block">
                <Button
                  type="button"
                  variant="primary"
                  size="md"
                  leftIcon={<ArrowLeft className="w-4 h-4" />}
                  className="w-full font-mono text-xs uppercase tracking-wider py-2.5 bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 border-none shadow-lg shadow-cyan-950/50"
                >
                  Return to SOC Login Console
                </Button>
              </Link>
            </div>
          </div>

          {/* Footer */}
          <div className="px-6 py-3.5 bg-[#080d17]/95 border-t border-[#182235] flex items-center justify-between text-xs font-mono text-slate-400">
            <span>
              Root Authority: <strong className="text-slate-200">Enterprise KMS / Zero-Trust Authority</strong>
            </span>
            <span className="flex items-center gap-1 text-emerald-400 text-[11px]">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Zero-Trust Active</span>
            </span>
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="w-full max-w-7xl mx-auto py-3 border-t border-[#182235]/60 flex flex-col sm:flex-row items-center justify-between text-xs font-mono text-slate-400 gap-2 z-10">
        <span>© {new Date().getFullYear()} CyberShark Defense Platform</span>
        <div className="flex items-center gap-3 text-[11px]">
          <Link to="/forgot-password" className="hover:text-slate-200 transition-colors">
            Password Recovery
          </Link>
          <span className="text-slate-600">•</span>
          <Link to="/login" className="hover:text-slate-200 transition-colors">
            Login
          </Link>
        </div>
      </footer>
    </div>
  );
};
