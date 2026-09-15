import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useAuthStore } from '../../store/authStore';
import { Button } from '../../components/ui/Button';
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
  Info,
  Clock,
  CheckCircle2,
} from 'lucide-react';

export const LoginPage: React.FC = () => {
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [rememberDevice, setRememberDevice] = useState(true);
  const [showPassword, setShowPassword] = useState(false);

  // Character Blacklist & Validation State
  const [userError, setUserError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordStrength, setPasswordStrength] = useState<number>(0);

  // Lockout / Rate-Limit State
  const [lockoutInfo, setLockoutInfo] = useState({
    isLocked: false,
    remainingAttempts: 5,
    lockoutRemainingMinutes: 0,
  });

  const { login, error: authError, clearError, isLoading, isAuthenticated } = useAuthStore();
  const navigate = useNavigate();

  // Redirect if already authenticated
  useEffect(() => {
    if (isAuthenticated) {
      navigate('/dashboard', { replace: true });
    }
  }, [isAuthenticated, navigate]);

  // Check lockout on identifier change
  useEffect(() => {
    if (identifier.trim().length > 0) {
      const status = getAccountLockoutStatus(identifier);
      setLockoutInfo({
        isLocked: status.isLocked,
        remainingAttempts: status.remainingAttempts,
        lockoutRemainingMinutes: status.lockoutRemainingMinutes,
      });
    } else {
      setLockoutInfo({
        isLocked: false,
        remainingAttempts: 5,
        lockoutRemainingMinutes: 0,
      });
    }
  }, [identifier]);

  // Live User ID Validation (Blacklist: "?", "--", "#", "<", ">")
  const handleIdentifierChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setIdentifier(val);
    clearError();

    if (!val) {
      setUserError(null);
      return;
    }

    const validation = validateUserId(val);
    if (!validation.valid) {
      setUserError(validation.error || 'Prohibited character in User ID.');
    } else {
      setUserError(null);
    }
  };

  // Live Password Validation (Blacklist: "-", "?", "--", "#", "<", ">")
  const handlePasswordChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setPassword(val);
    clearError();

    if (!val) {
      setPasswordError(null);
      setPasswordStrength(0);
      return;
    }

    const validation = validatePassword(val);
    setPasswordStrength(validation.strengthScore);

    if (!validation.valid) {
      setPasswordError(validation.error || 'Prohibited character or invalid password format.');
    } else {
      setPasswordError(null);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    // Final checks before submitting
    const userVal = validateUserId(identifier);
    if (!userVal.valid) {
      setUserError(userVal.error || 'Invalid User ID format.');
      return;
    }

    const passVal = validatePassword(password);
    if (!passVal.valid) {
      setPasswordError(passVal.error || 'Invalid Password format.');
      return;
    }

    try {
      await login(identifier, password, rememberDevice);
      navigate('/dashboard');
    } catch {
      // Refresh lockout info on failure
      const status = getAccountLockoutStatus(identifier);
      setLockoutInfo({
        isLocked: status.isLocked,
        remainingAttempts: status.remainingAttempts,
        lockoutRemainingMinutes: status.lockoutRemainingMinutes,
      });
    }
  };

  return (
    <div className="min-h-screen w-screen bg-[#070b14] flex flex-col justify-center items-center p-4 bg-grid-pattern relative select-none">
      {/* Dynamic ambient cyber glow */}
      <div className="absolute w-[500px] h-[500px] bg-gradient-to-tr from-cyan-600/15 to-indigo-600/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-md bg-[#0c121e]/95 backdrop-blur-md border border-[#1f2d47] rounded-2xl shadow-2xl overflow-hidden z-10">
        {/* Header Branding */}
        <div className="p-6 border-b border-[#182235] bg-[#090e18]/80 flex flex-col items-center text-center relative">
          <div className="p-3 bg-gradient-to-br from-cyan-500 to-indigo-600 rounded-xl text-white shadow-xl shadow-cyan-950/50 mb-3.5 ring-1 ring-cyan-400/30">
            <Shield className="w-8 h-8 text-cyan-100" />
          </div>
          <h1 className="text-base font-extrabold font-mono tracking-widest text-slate-100">
            CYBERSHARK DEFENSE
          </h1>
          <span className="text-[10px] font-mono tracking-widest text-cyan-400 font-bold mt-1 uppercase">
            AI-Powered Security Operations Console
          </span>

          {/* OWASP 2025 Compliance Pill */}
          <div className="mt-3 flex items-center gap-1.5 px-2.5 py-0.5 bg-[#121c2e] border border-[#233554] rounded-full text-[10px] font-mono text-cyan-300">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            <span>OWASP TOP 10 2025 ZERO-TRUST ENFORCED</span>
          </div>
        </div>

        {/* Security Alert / Account Lockout Banner */}
        {lockoutInfo.isLocked && (
          <div className="bg-red-950/60 border-b border-red-800/80 px-4 py-3 flex items-center gap-3 text-xs text-red-200 animate-pulse">
            <Clock className="w-5 h-5 text-red-400 flex-shrink-0" />
            <div>
              <p className="font-bold font-mono">ACCOUNT LOCKOUT ACTIVE</p>
              <p className="text-[11px] text-red-300">
                Rate limit triggered. Re-authentication locked for {lockoutInfo.lockoutRemainingMinutes} min.
              </p>
            </div>
          </div>
        )}

        {/* Form Body */}
        <div className="p-6 space-y-4">
          {/* Server / Auth Store Error */}
          {authError && (
            <div className="p-3 bg-red-950/50 border border-red-800/80 rounded-lg text-xs text-red-300 flex items-start gap-2.5">
              <ShieldAlert className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              <div className="flex-1 font-mono text-[11px] leading-relaxed">
                <span className="font-bold text-red-200 block">Access Denied:</span>
                {authError}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {/* Analyst Identifier / User ID */}
            <div>
              <label className="text-xs font-semibold text-slate-300 tracking-wider uppercase font-mono flex items-center gap-1.5 mb-1">
                <User className="w-3.5 h-3.5 text-cyan-400" />
                Security ID / Analyst Email
              </label>

              <div className="relative">
                <input
                  type="text"
                  value={identifier}
                  onChange={handleIdentifierChange}
                  disabled={isLoading || lockoutInfo.isLocked}
                  placeholder="e.g. xyz@domain.com or USR-1001"
                  autoComplete="username"
                  className={`w-full bg-[#0b101d] border ${
                    userError ? 'border-red-500/80 focus:border-red-500' : 'border-[#1e2d47] focus:border-cyan-500'
                  } text-slate-100 placeholder-slate-600 text-xs font-mono rounded-lg px-3.5 py-2.5 focus:outline-none focus:ring-1 focus:ring-cyan-500/30 transition-all`}
                />
              </div>

              {userError && (
                <div className="flex items-center gap-1 text-[11px] text-red-400 mt-1 font-mono">
                  <AlertTriangle className="w-3 h-3 flex-shrink-0" />
                  <span>{userError}</span>
                </div>
              )}
            </div>

            {/* Password */}
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-semibold text-slate-300 tracking-wider uppercase font-mono flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-cyan-400" />
                  Access Password
                </label>
                <Link
                  to="/forgot-password"
                  className="text-[11px] text-cyan-400 hover:text-cyan-300 transition-colors font-mono"
                >
                  Forgot Password?
                </Link>
              </div>

              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={handlePasswordChange}
                  disabled={isLoading || lockoutInfo.isLocked}
                  placeholder="••••••••••••"
                  autoComplete="current-password"
                  className={`w-full bg-[#0b101d] border ${
                    passwordError ? 'border-red-500/80 focus:border-red-500' : 'border-[#1e2d47] focus:border-cyan-500'
                  } text-slate-100 placeholder-slate-600 text-xs font-mono rounded-lg px-3.5 py-2.5 pr-10 focus:outline-none focus:ring-1 focus:ring-cyan-500/30 transition-all`}
                />
                <button
                  type="button"
                  tabIndex={-1}
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-2.5 text-slate-400 hover:text-slate-200 transition-colors"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>

              {/* Password Strength Indicator */}
              {passwordError ? (
                <div className="flex items-center gap-1 text-[11px] text-red-400 mt-1 font-mono">
                  <AlertTriangle className="w-3 h-3 flex-shrink-0" />
                  <span>{passwordError}</span>
                </div>
              ) : (
                password.length > 0 && (
                  <div className="mt-1.5 flex items-center gap-2">
                    <div className="flex-1 h-1 bg-[#182235] rounded-full overflow-hidden flex gap-0.5">
                      <div
                        className={`h-full transition-all duration-300 ${
                          passwordStrength <= 2
                            ? 'w-1/3 bg-red-500'
                            : passwordStrength <= 4
                            ? 'w-2/3 bg-amber-500'
                            : 'w-full bg-emerald-500'
                        }`}
                      />
                    </div>
                    <span className="text-[10px] font-mono text-slate-400">
                      {passwordStrength <= 2 ? 'Weak' : passwordStrength <= 4 ? 'Moderate' : 'Strong'}
                    </span>
                  </div>
                )
              )}
            </div>

            {/* Remember Device Token Checkbox */}
            <div className="flex items-center justify-between pt-1">
              <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer font-sans">
                <input
                  type="checkbox"
                  checked={rememberDevice}
                  onChange={(e) => setRememberDevice(e.target.checked)}
                  className="rounded border-[#1f2d47] bg-[#0b101d] text-cyan-500 focus:ring-0 focus:ring-offset-0 cursor-pointer"
                />
                <span>Persist Cryptographic Session Token</span>
              </label>

              {identifier && !lockoutInfo.isLocked && lockoutInfo.remainingAttempts < 5 && (
                <span className="text-[10px] font-mono text-amber-400 bg-amber-950/40 px-2 py-0.5 rounded border border-amber-800/60">
                  {lockoutInfo.remainingAttempts} attempt(s) left
                </span>
              )}
            </div>

            {/* Submit Button */}
            <Button
              type="submit"
              variant="primary"
              size="md"
              isLoading={isLoading}
              disabled={isLoading || lockoutInfo.isLocked || !!userError || !!passwordError || !identifier || !password}
              className="w-full mt-2 py-2.5 text-xs font-mono font-bold tracking-wider uppercase bg-gradient-to-r from-cyan-600 to-indigo-600 hover:from-cyan-500 hover:to-indigo-500 border-none shadow-lg shadow-cyan-900/30"
            >
              Authenticate to SOC Console
            </Button>
          </form>
        </div>

        {/* Footer */}
        <div className="px-6 py-3.5 bg-[#080d17]/90 border-t border-[#182235] flex items-center justify-between text-xs font-mono text-slate-400">
          <span className="flex items-center gap-1 text-[11px]">
            <CheckCircle2 className="w-3 h-3 text-cyan-400" />
            TLS 1.3 & SHA-256 Validated
          </span>
          <Link to="/register" className="text-[11px] text-cyan-400 hover:text-cyan-300 font-semibold">
            Identity Provisioning Policy
          </Link>
        </div>
      </div>
    </div>
  );
};
