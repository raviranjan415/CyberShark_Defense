import React from 'react';
import { Link } from 'react-router-dom';
import { Button } from '../../components/ui/Button';
import { Shield, Lock, ArrowLeft, KeyRound, CheckCircle2 } from 'lucide-react';

export const RegisterPage: React.FC = () => {
  return (
    <div className="min-h-screen w-screen bg-[#070b14] flex flex-col justify-center items-center p-4 bg-grid-pattern relative select-none">
      <div className="absolute w-96 h-96 bg-cyan-600/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-lg bg-[#0c121e]/95 backdrop-blur-md border border-[#1f2d47] rounded-2xl shadow-2xl overflow-hidden z-10">
        <div className="p-6 border-b border-[#182235] bg-[#090e18]/80 flex flex-col items-center text-center">
          <div className="p-3 bg-gradient-to-br from-amber-500 to-red-600 rounded-xl text-white shadow-lg mb-3">
            <Lock className="w-7 h-7 text-amber-100" />
          </div>
          <h1 className="text-base font-bold font-mono tracking-wider text-slate-100 uppercase">
            IDENTITY PROVISIONING POLICY
          </h1>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            OWASP Top 10 (2025) Zero-Trust Access Architecture
          </p>
        </div>

        <div className="p-6 space-y-4">
          <div className="p-4 bg-amber-950/40 border border-amber-800/80 rounded-xl space-y-2.5 font-mono text-xs">
            <div className="flex items-center gap-2 text-amber-300 font-bold">
              <Shield className="w-4 h-4 text-amber-400 flex-shrink-0" />
              <span>SELF-REGISTRATION RESTRICTED</span>
            </div>
            <p className="text-slate-300 leading-relaxed font-sans text-xs">
              To prevent unauthorized account creation and privilege escalation (OWASP A01: Broken Access Control & A04: Insecure Design), self-signup is disabled on this platform.
            </p>
          </div>

          <div className="bg-[#080d17] p-4 rounded-xl border border-[#182235] space-y-3 font-mono text-xs">
            <h4 className="text-cyan-400 font-bold text-[11px] uppercase tracking-wider flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5" />
              ADMINISTRATIVE PROVISIONING WORKFLOW
            </h4>
            <ul className="space-y-2 text-[11px] text-slate-400 font-sans">
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 flex-shrink-0 mt-0.5" />
                <span>Accounts must be created directly by the Super Administrator (<code className="text-slate-200 font-mono">CSDS-ADMIN1011</code>).</span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 flex-shrink-0 mt-0.5" />
                <span>Credential rotation and password resets can only be performed by the Super Administrator.</span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 flex-shrink-0 mt-0.5" />
                <span>Role privileges (L1, L2, L3 Analyst, Auditor, Employee) are assigned with least privilege.</span>
              </li>
            </ul>
          </div>

          <Link to="/login" className="block pt-2">
            <Button
              type="button"
              variant="primary"
              size="md"
              leftIcon={<ArrowLeft className="w-4 h-4" />}
              className="w-full font-mono text-xs uppercase tracking-wider"
            >
              Return to SOC Login
            </Button>
          </Link>
        </div>

        <div className="px-6 py-3.5 bg-[#080d17] border-t border-[#182235] flex items-center justify-between text-xs text-slate-400 font-mono">
          <span>Root Admin: <strong className="text-slate-200">CSDS-ADMIN1011</strong></span>
          <span className="text-emerald-400 text-[10px]">Zero Trust Active</span>
        </div>
      </div>
    </div>
  );
};
