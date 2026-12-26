import React from 'react';
import { Navigate } from 'react-router-dom';
import { useAuthStore } from '../store/authStore';
import { Permission, UserRole } from '../types';

export interface RBACRouteProps {
  children: React.ReactNode;
  requiredPermission?: Permission;
  anyPermissions?: Permission[];
  allowedRoles?: UserRole[];
}

export const RBACRoute: React.FC<RBACRouteProps> = ({
  children,
  requiredPermission,
  anyPermissions,
  allowedRoles,
}) => {
  const { user, hasPermission, hasRole } = useAuthStore();

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  if (requiredPermission && !hasPermission(requiredPermission)) {
    return <Navigate to="/unauthorized" replace />;
  }

  if (anyPermissions && anyPermissions.length > 0 && !anyPermissions.some((p) => hasPermission(p))) {
    return <Navigate to="/unauthorized" replace />;
  }

  if (allowedRoles && allowedRoles.length > 0 && !hasRole(allowedRoles)) {
    return <Navigate to="/unauthorized" replace />;
  }

  return <>{children}</>;
};

export interface RequirePermissionProps {
  permission: Permission;
  children: React.ReactNode;
  fallback?: React.ReactNode;
}

export const RequirePermission: React.FC<RequirePermissionProps> = ({
  permission,
  children,
  fallback = null,
}) => {
  const { hasPermission } = useAuthStore();
  if (!hasPermission(permission)) {
    return <>{fallback}</>;
  }
  return <>{children}</>;
};
