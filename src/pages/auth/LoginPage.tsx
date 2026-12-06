import React, { useState, useEffect } from 'react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import * as z from 'zod';
import { useNavigate, useLocation, Link } from 'react-router-dom';
import { useAuthStore } from '../../store/authStore';
import { Button } from '../../components/ui/Button';
<<<<<<< HEAD
import { Input } from '../../components/ui/Input';
import { Shield, Eye, EyeOff, ShieldAlert, Lock, KeyRound, AlertTriangle, CheckCircle2 } from 'lucide-react';

const loginSchema = z.object({
  identifier: z.string().min(3, 'User ID or authorized security operations email is required'),
  password: z.string().min(6, 'Password is required (minimum 6 characters)'),
  mfaCode: z.string().optional(),
  rememberDevice: z.boolean().optional(),
});

type LoginFormValues = z.infer<typeof loginSchema>;
=======
import { InteractiveCyberBackground } from '../../components/auth/InteractiveCyberBackground';
import {
  validateUserId,
  validatePassword,
  getAccountLockoutStatus,
} from '../../utils/security';
import {
  Shield,
  Eye,
  EyeOff,
  ShieldAlert,
  ShieldCheck,
  Lock,
  User,
  AlertTriangle,
  Clock,
  Activity,
  Cpu,
  Layers,
  Network,
  Sparkles,
  Server,
  HelpCircle,
} from 'lucide-react';
>>>>>>> d3517d2c2f65826ac35c3242cfc3b5c4d14d2692

export const LoginPage: React.FC = () => {
  const [showPassword, setShowPassword] = useState(false);
  const [showMfaField, setShowMfaField] = useState(false);
  const { login, error: authError, isLoading, clearError } = useAuthStore();
  const navigate = useNavigate();
  const location = useLocation();

  // Check if session was terminated/expired
  const searchParams = new URLSearchParams(location.search);
  const isSessionExpired = searchParams.get('expired') === 'true';

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginFormValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: {
      identifier: '',
      password: '',
      mfaCode: '',
      rememberDevice: true,
    },
  });

  useEffect(() => {
    clearError();
  }, [clearError]);

  const onSubmit = async (data: LoginFormValues) => {
    try {
      clearError();
      await login(data.identifier, data.password, data.mfaCode, data.rememberDevice);
      navigate('/dashboard');
    } catch {
      // Error state managed by authStore
    }
  };

  return (
<<<<<<< HEAD
    <div className="min-h-screen w-screen bg-[#070b14] flex flex-col justify-center items-center p-4 bg-grid-pattern relative">
      {/* Background radial glow */}
      <div className="absolute w-96 h-96 bg-cyan-600/10 rounded-full blur-3xl pointer-events-none" />
=======
    <div className="min-h-screen w-full text-slate-200 flex flex-col justify-between p-4 md:p-8 relative overflow-x-hidden selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* Interactive Cursor-Reactive Cyber Background & Moving Glow Effect */}
      <InteractiveCyberBackground />
>>>>>>> d3517d2c2f65826ac35c3242cfc3b5c4d14d2692

      <div className="w-full max-w-md bg-[#0c121e] border border-[#1f2d47] rounded-xl shadow-2xl overflow-hidden z-10">
        {/* Header Branding */}
        <div className="p-6 border-b border-[#182235] bg-[#090e18] flex flex-col items-center text-center">
          <div className="p-2.5 bg-gradient-to-br from-cyan-500 to-indigo-600 rounded-lg text-white shadow-lg mb-3">
            <Shield className="w-7 h-7 text-cyan-100" />
          </div>
          <h2 className="text-base font-extrabold font-mono tracking-widest text-slate-100">
            CYBERSHARK DEFENSE
          </h2>
          <span className="text-[10px] font-mono tracking-widest text-cyan-400 font-bold mt-1">
            ENTERPRISE SOC / SIEM OPERATIONS CONSOLE
          </span>
        </div>

        {/* Security Notice Banner */}
        <div className="bg-[#0b111e] border-b border-[#182235] px-4 py-2 flex items-center justify-between text-[11px] font-mono text-slate-400">
          <span className="flex items-center gap-1.5 text-cyan-300">
            <Lock className="w-3.5 h-3.5" />
            SECURE ACCESS GATEWAY
          </span>
          <span className="text-[10px] text-slate-500">AUTHORIZED ACCESS ONLY</span>
        </div>

        {/* Form Body */}
        <div className="p-6 space-y-4">
          {/* Session Expired Notice */}
          {isSessionExpired && (
            <div className="p-3 bg-amber-950/60 border border-amber-800/80 rounded-lg text-xs text-amber-200 flex items-start gap-2.5 animate-fadeIn">
              <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <span className="font-semibold block font-mono text-amber-300">Session Expired</span>
                <span className="text-[11px] text-amber-200/90 leading-relaxed block">
                  Your security session was revoked or expired. Please re-authenticate.
                </span>
              </div>
            </div>
          )}

          {/* Authentication Error Banner */}
          {authError && (
            <div className="p-3.5 bg-red-950/60 border border-red-800/80 rounded-lg text-xs text-red-200 flex items-start gap-2.5 animate-fadeIn">
              <ShieldAlert className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              <div className="space-y-1">
                <span className="font-semibold block font-mono text-red-300">Authentication Failed</span>
                <span className="text-[11px] text-red-200/90 leading-relaxed block">{authError}</span>
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
            <Input
              label="User ID or Security Email"
              placeholder="e.g. CSDSADMIN_1011 or admin@cybershark.defense"
              {...register('identifier')}
              error={errors.identifier?.message}
              autoComplete="username"
            />

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-slate-300 tracking-wide uppercase font-mono">
                  Password
                </label>
                <Link
                  to="/forgot-password"
                  className="text-[11px] text-cyan-400 hover:text-cyan-300 transition-colors"
                >
                  Forgot Password?
                </Link>
              </div>

              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  placeholder="••••••••••••"
                  autoComplete="current-password"
                  {...register('password')}
                  className="w-full bg-[#0b101d] border border-[#1e2d47] text-slate-100 placeholder-slate-500 text-xs rounded px-3 py-2 pr-10 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/30"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-2.5 top-2.5 text-slate-400 hover:text-slate-200 focus:outline-none"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
              {errors.password && (
                <span className="text-[11px] text-red-400 mt-0.5 block">
                  {errors.password.message}
                </span>
              )}
            </div>

            {/* Optional MFA Code Toggle */}
            <div>
              <div className="flex items-center justify-between">
                <button
                  type="button"
                  onClick={() => setShowMfaField(!showMfaField)}
                  className="text-[11px] text-slate-400 hover:text-cyan-400 flex items-center gap-1 transition-colors"
                >
                  <KeyRound className="w-3 h-3" />
                  {showMfaField ? 'Hide Hardware MFA Token' : 'Have a Hardware / Authenticator MFA Token?'}
                </button>
              </div>
              {showMfaField && (
                <div className="mt-2 animate-fadeIn">
                  <input
                    type="text"
                    placeholder="6-digit Authenticator Code (e.g. 123456)"
                    maxLength={6}
                    {...register('mfaCode')}
                    className="w-full bg-[#0b101d] border border-[#1e2d47] text-slate-100 placeholder-slate-500 text-xs font-mono rounded px-3 py-2 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/30 tracking-widest text-center"
                  />
                </div>
              )}
            </div>

            {/* Remember Trusted Device Option */}
            <div className="flex items-center gap-2 pt-1">
              <input
                type="checkbox"
                id="rememberDevice"
                {...register('rememberDevice')}
                className="rounded border-[#1f2d47] bg-[#0b101d] text-cyan-500 focus:ring-0 focus:ring-offset-0 cursor-pointer"
              />
              <label htmlFor="rememberDevice" className="text-xs text-slate-400 cursor-pointer select-none">
                Remember this trusted device
              </label>
            </div>

            <Button
              type="submit"
              variant="primary"
              size="md"
              isLoading={isLoading}
              className="w-full mt-2 font-mono tracking-wider font-bold"
            >
              AUTHENTICATE TO CONSOLE
            </Button>
          </form>
        </div>

        {/* Footer */}
        <div className="px-6 py-3.5 bg-[#080d17] border-t border-[#182235] flex items-center justify-between text-xs text-slate-400">
          <span>Enterprise access policy in effect</span>
          <span className="text-[11px] text-slate-500 font-mono">TLS 1.3 / Argon2id</span>
        </div>
      </div>
    </div>
  );
};
