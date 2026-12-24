import React, { useState } from 'react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import * as z from 'zod';
import { Link } from 'react-router-dom';
import { authApi } from '../../services/api/auth';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { KeyRound, ArrowLeft, CheckCircle2 } from 'lucide-react';

const forgotSchema = z.object({
  email: z.string().email('Valid security operations email required'),
});

type ForgotFormValues = z.infer<typeof forgotSchema>;

export const ForgotPasswordPage: React.FC = () => {
  const [submittedMessage, setSubmittedMessage] = useState<string | null>(null);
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
    try {
      const res = await authApi.requestPasswordReset(data.email);
      setSubmittedMessage(res.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-screen bg-[#070b14] flex flex-col justify-center items-center p-4 bg-grid-pattern relative">
      <div className="w-full max-w-md bg-[#0c121e] border border-[#1f2d47] rounded-xl shadow-2xl overflow-hidden z-10">
        <div className="p-6 border-b border-[#182235] bg-[#090e18] flex flex-col items-center text-center">
          <div className="p-2.5 bg-cyan-950/60 border border-cyan-800/80 rounded-lg text-cyan-400 mb-3">
            <KeyRound className="w-6 h-6" />
          </div>
          <h2 className="text-base font-bold font-mono tracking-wider text-slate-100">
            RESET SECURITY CREDENTIALS
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Account recovery requires identity verification by an administrator.
          </p>
        </div>

        <div className="p-6">
          {submittedMessage ? (
            <div className="p-4 bg-emerald-950/40 border border-emerald-800/80 rounded text-center space-y-2">
              <CheckCircle2 className="w-7 h-7 text-emerald-400 mx-auto" />
              <h4 className="text-xs font-bold text-emerald-300">ACCOUNT RECOVERY</h4>
              <p className="text-xs text-slate-300">{submittedMessage}</p>
            </div>
          ) : (
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
              <Input
                label="Registered Analyst Email"
                placeholder="analyst@cybershark.defense"
                {...register('email')}
                error={errors.email?.message}
              />
              <Button type="submit" variant="primary" size="md" isLoading={loading} className="w-full">
                Get recovery instructions
              </Button>
            </form>
          )}
        </div>

        <div className="px-6 py-3 bg-[#080d17] border-t border-[#182235] flex items-center justify-between text-xs text-slate-400">
          <Link
            to="/login"
            className="flex items-center gap-1 text-cyan-400 hover:text-cyan-300 font-semibold"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Login</span>
          </Link>
        </div>
      </div>
    </div>
  );
};
