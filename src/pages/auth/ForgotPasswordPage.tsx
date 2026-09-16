import React, { useState } from 'react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import * as z from 'zod';
import { Link } from 'react-router-dom';
import { authApi } from '../../services/api/auth';
import { Button } from '../../components/ui/Button';
import {
  Shield,
  KeyRound,
  ArrowLeft,
  CheckCircle2,
  AlertTriangle,
  Mail,
  ShieldCheck,
} from 'lucide-react';

const forgotSchema = z.object({
  email: z.string().min(3, 'Email or Analyst ID is required').email('Valid security operations email required'),
});

type ForgotFormValues = z.infer<typeof forgotSchema>;

export const ForgotPasswordPage: React.FC = () => {
  const [submittedMessage, setSubmittedMessage] = useState<string | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<ForgotFormValues>({
    resolver: zodResolver(forgotSchema),
  });

  const onSubmit = async (data: ForgotFormValues) => {
    setLoading(true);
    setServerError(null);
    try {
      const res = await authApi.requestPasswordReset(data.email);
      setSubmittedMessage(res.message);
    } catch (err) {
      setServerError(err instanceof Error ? err.message : 'Failed to dispatch password reset token.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full bg-[#070b14] text-slate-200 flex flex-col justify-between p-4 md:p-8 bg-grid-pattern relative overflow-x-hidden">
      {/* Dynamic ambient cyber glow */}
      <div 
        className="absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[550px] h-[550px] bg-gradient-to-br from-cyan-600/10 via-indigo-600/5 to-transparent rounded-full blur-3xl pointer-events-none" 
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
              AI-Powered Security Operations Console
            </p>
          </div>
        </Link>
      </header>

      {/* Center Card */}
      <main className="w-full max-w-md mx-auto my-auto py-8 z-10">
        <div className="bg-[#0c121e]/95 backdrop-blur-xl border border-[#1f2d47] rounded-2xl shadow-2xl shadow-black/60 overflow-hidden relative">
          {/* Header */}
          <div className="p-6 border-b border-[#182235] bg-[#090e18]/90 text-center">
            <div className="w-12 h-12 mx-auto mb-3 bg-gradient-to-br from-cyan-950/80 to-indigo-950/80 border border-cyan-800/80 rounded-xl flex items-center justify-center text-cyan-400 shadow-lg shadow-cyan-950/50">
              <KeyRound className="w-6 h-6" />
            </div>
            <h1 className="text-base font-bold font-mono tracking-wider text-slate-100 uppercase">
              Reset Security Credentials
            </h1>
            <p className="text-xs text-slate-400 mt-1 font-sans">
              Dispatch cryptographic verification token to registered security identity
            </p>
          </div>

          {/* Form Body */}
          <div className="p-6 space-y-4">
            {serverError && (
              <div 
                role="alert" 
                aria-live="polite"
                className="p-3.5 bg-red-950/50 border border-red-800/80 rounded-xl text-xs text-red-300 flex items-start gap-2.5 font-mono"
              >
                <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
                <div className="flex-1 text-[11px] leading-relaxed">
                  <strong className="block text-red-200 uppercase">Request Rejected:</strong>
                  {serverError}
                </div>
              </div>
            )}

            {submittedMessage ? (
              <div className="p-5 bg-emerald-950/40 border border-emerald-800/80 rounded-xl text-center space-y-3 font-sans">
                <div className="w-10 h-10 mx-auto bg-emerald-900/50 border border-emerald-600/40 rounded-full flex items-center justify-center text-emerald-400">
                  <CheckCircle2 className="w-6 h-6" />
                </div>
                <div>
                  <h2 className="text-xs font-bold text-emerald-300 uppercase tracking-wider font-mono">
                    Token Dispatch Confirmed
                  </h2>
                  <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                    {submittedMessage}
                  </p>
                </div>
                <div className="pt-2">
                  <Link to="/login">
                    <Button variant="primary" size="md" className="w-full text-xs font-mono uppercase">
                      Return to SOC Login
                    </Button>
                  </Link>
                </div>
              </div>
            ) : (
              <form onSubmit={handleSubmit(onSubmit)} className="space-y-4" noValidate>
                <div className="space-y-1">
                  <label 
                    htmlFor="reset-email"
                    className="text-xs font-semibold text-slate-300 tracking-wider uppercase font-mono flex items-center gap-1.5"
                  >
                    <Mail className="w-3.5 h-3.5 text-cyan-400" />
                    Registered Analyst Email
                  </label>
                  <div className="relative">
                    <input
                      id="reset-email"
                      type="email"
                      placeholder="analyst@cybershark.defense"
                      autoComplete="email"
                      aria-required="true"
                      aria-invalid={!!errors.email}
                      aria-describedby={errors.email ? "email-error-msg" : undefined}
                      className={`w-full bg-[#0b101d] border ${
                        errors.email
                          ? 'border-red-500/80 focus:border-red-500 focus:ring-red-500/30'
                          : 'border-[#1e2d47] focus:border-cyan-500 focus:ring-cyan-500/30 hover:border-[#2d4166]'
                      } text-slate-100 placeholder-slate-600 text-xs font-mono rounded-lg px-3.5 py-2.5 focus:outline-none focus:ring-2 transition-all`}
                      {...register('email')}
                    />
                  </div>
                  {errors.email && (
                    <div 
                      id="email-error-msg"
                      role="alert"
                      className="flex items-center gap-1.5 text-[11px] text-red-400 font-mono mt-1"
                    >
                      <AlertTriangle className="w-3 h-3 flex-shrink-0" />
                      <span>{errors.email.message}</span>
                    </div>
                  )}
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  isLoading={loading}
                  className="w-full mt-2 py-2.5 text-xs font-mono font-bold tracking-wider uppercase bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 border-none shadow-lg shadow-cyan-950/50"
                >
                  Dispatch Reset Token
                </Button>
              </form>
            )}
          </div>

          {/* Footer */}
          <div className="px-6 py-3.5 bg-[#080d17]/95 border-t border-[#182235] flex items-center justify-between text-xs font-mono text-slate-400">
            <Link
              to="/login"
              className="flex items-center gap-1.5 text-cyan-400 hover:text-cyan-300 font-semibold transition-colors focus:outline-none focus:underline"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to SOC Login</span>
            </Link>
            <span className="flex items-center gap-1 text-[11px]">
              <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
              <span>Zero-Trust Governance</span>
            </span>
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="w-full max-w-7xl mx-auto py-3 border-t border-[#182235]/60 flex flex-col sm:flex-row items-center justify-between text-xs font-mono text-slate-400 gap-2 z-10">
        <span>© {new Date().getFullYear()} CyberShark Defense Platform</span>
        <div className="flex items-center gap-3 text-[11px]">
          <Link to="/register" className="hover:text-slate-200 transition-colors">
            Identity Provisioning Policy
          </Link>
        </div>
      </footer>
    </div>
  );
};
