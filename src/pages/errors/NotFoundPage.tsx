import React from 'react';
import { Link } from 'react-router-dom';
import { Button } from '../../components/ui/Button';
import { AlertOctagon, Home } from 'lucide-react';

export const NotFoundPage: React.FC = () => {
  return (
    <div className="h-full min-h-[60vh] flex flex-col items-center justify-center text-center p-8 font-mono">
      <div className="p-3 bg-red-950/60 border border-red-800/80 rounded-full mb-3 text-red-400">
        <AlertOctagon className="w-8 h-8" />
      </div>
      <h1 className="text-2xl font-bold text-slate-100 mb-1">404 — ENTITY NOT FOUND</h1>
      <p className="text-xs text-slate-400 max-w-sm mb-5 font-sans">
        The requested security route, incident record, or evidence artifact does not exist in the active telemetry registry.
      </p>
      <Link to="/dashboard">
        <Button variant="primary" size="sm" leftIcon={<Home className="w-3.5 h-3.5" />}>
          Return to SOC Dashboard
        </Button>
      </Link>
    </div>
  );
};

export const UnauthorizedPage: React.FC = () => {
  return (
    <div className="h-full min-h-[60vh] flex flex-col items-center justify-center text-center p-8 font-mono">
      <div className="p-3 bg-amber-950/60 border border-amber-800/80 rounded-full mb-3 text-amber-400">
        <AlertOctagon className="w-8 h-8" />
      </div>
      <h1 className="text-2xl font-bold text-slate-100 mb-1">403 — ACCESS RESTRICTED</h1>
      <p className="text-xs text-slate-400 max-w-md mb-5 font-sans">
        Your current SOC role credentials lack sufficient clearance to access this governance route or execute consequential containment actions.
      </p>
      <Link to="/dashboard">
        <Button variant="secondary" size="sm" leftIcon={<Home className="w-3.5 h-3.5" />}>
          Return to Safe Overview
        </Button>
      </Link>
    </div>
  );
};
