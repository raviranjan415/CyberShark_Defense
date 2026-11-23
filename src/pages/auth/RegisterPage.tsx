import React from 'react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import * as z from 'zod';
import { useNavigate, Link } from 'react-router-dom';
import { authApi } from '../../services/api/auth';
import { useAuthStore } from '../../store/authStore';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { Shield, UserPlus } from 'lucide-react';

const registerSchema = z.object({
  name: z.string().min(2, 'Full name required'),
  email: z.string().email('Valid security operations email required'),
  department: z.string().min(2, 'Department / Team required'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
});

type RegisterFormValues = z.infer<typeof registerSchema>;

export const RegisterPage: React.FC = () => {
  const navigate = useNavigate();
  const { initializeAuth } = useAuthStore();
  const [loading, setLoading] = React.useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<RegisterFormValues>({
    resolver: zodResolver(registerSchema),
    defaultValues: {
      name: '',
      email: '',
      department: 'SOC Operations Tier-1',
      password: '',
    },
  });

  const onSubmit = async (data: RegisterFormValues) => {
    setLoading(true);
    try {
      await authApi.register(data);
      await initializeAuth();
      navigate('/dashboard');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-screen bg-[#070b14] flex flex-col justify-center items-center p-4 bg-grid-pattern relative">
      <div className="w-full max-w-md bg-[#0c121e] border border-[#1f2d47] rounded-xl shadow-2xl overflow-hidden z-10">
        <div className="p-6 border-b border-[#182235] bg-[#090e18] flex flex-col items-center text-center">
          <div className="p-2.5 bg-gradient-to-br from-cyan-500 to-indigo-600 rounded-lg text-white shadow-lg mb-3">
            <Shield className="w-6 h-6 text-cyan-100" />
          </div>
          <h2 className="text-base font-bold font-mono tracking-wider text-slate-100">
            CREATE SOC ANALYST ACCOUNT
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Request credentials for CyberShark Defense Platform
          </p>
        </div>

        <form onSubmit={handleSubmit(onSubmit)} className="p-6 space-y-3.5">
          <Input
            label="Full Name"
            placeholder="Analyst Name"
            {...register('name')}
            error={errors.name?.message}
          />
          <Input
            label="Security Email"
            placeholder="analyst@cybershark.defense"
            {...register('email')}
            error={errors.email?.message}
          />
          <Input
            label="Department / SOC Tier"
            placeholder="e.g. Threat Intelligence / Tier 1"
            {...register('department')}
            error={errors.department?.message}
          />
          <Input
            label="Password"
            type="password"
            placeholder="••••••••••••"
            {...register('password')}
            error={errors.password?.message}
          />

          <Button
            type="submit"
            variant="primary"
            size="md"
            isLoading={loading}
            leftIcon={<UserPlus className="w-4 h-4" />}
            className="w-full mt-3"
          >
            Register SOC Profile
          </Button>
        </form>

        <div className="px-6 py-3 bg-[#080d17] border-t border-[#182235] flex items-center justify-between text-xs text-slate-400">
          <span>Already have an account?</span>
          <Link to="/login" className="text-cyan-400 hover:text-cyan-300 font-semibold">
            Sign In
          </Link>
        </div>
      </div>
    </div>
  );
};
