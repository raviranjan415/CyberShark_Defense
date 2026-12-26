import React, { lazy, Suspense } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { ProtectedRoute } from './ProtectedRoute';
import { RBACRoute } from './RBACRoute';
import { AppShell } from '../components/layout/AppShell';

// Landing Page
const LandingPage = lazy(() => import('../pages/landing/LandingPage').then((m) => ({ default: m.LandingPage })));

// Auth Pages
import { LoginPage } from '../pages/auth/LoginPage';
const RegisterPage = lazy(() => import('../pages/auth/RegisterPage').then((m) => ({ default: m.RegisterPage })));
const ForgotPasswordPage = lazy(() => import('../pages/auth/ForgotPasswordPage').then((m) => ({ default: m.ForgotPasswordPage })));

// Enterprise SIEM Pages
const SecurityPosturePage = lazy(() => import('../pages/posture/SecurityPosturePage').then((m) => ({ default: m.SecurityPosturePage })));
const SearchAndReportingPage = lazy(() => import('../pages/search/SearchAndReportingPage').then((m) => ({ default: m.SearchAndReportingPage })));
const InvestigationsPage = lazy(() => import('../pages/investigations/InvestigationsPage').then((m) => ({ default: m.InvestigationsPage })));
const CollaborationPage = lazy(() => import('../pages/collaboration/CollaborationPage').then((m) => ({ default: m.CollaborationPage })));
const DetectionEngineeringPage = lazy(() => import('../pages/detection-engineering/DetectionEngineeringPage').then((m) => ({ default: m.DetectionEngineeringPage })));
const DataSourcesPage = lazy(() => import('../pages/data-sources/DataSourcesPage').then((m) => ({ default: m.DataSourcesPage })));
const ForwardersManagementPage = lazy(() => import('../pages/forwarders/ForwardersManagementPage').then((m) => ({ default: m.ForwardersManagementPage })));
const AssetsVulnerabilitiesPage = lazy(() => import('../pages/assets-vulnerabilities/AssetsVulnerabilitiesPage').then((m) => ({ default: m.AssetsVulnerabilitiesPage })));
const ThreatHuntingPage = lazy(() => import('../pages/threat-hunting/ThreatHuntingPage').then((m) => ({ default: m.ThreatHuntingPage })));
const SystemHealthPage = lazy(() => import('../pages/system-health/SystemHealthPage').then((m) => ({ default: m.SystemHealthPage })));

const AccountPage = lazy(()=>import('../pages/auth/AccountPage'));
const TriagePage = lazy(()=>import('../pages/triage/TriagePage'));
// SOC Pages
const LiveMonitorPage = lazy(() => import('../pages/live-monitor/LiveMonitorPage').then((m) => ({ default: m.LiveMonitorPage })));
const LogsExplorerPage = lazy(() => import('../pages/logs/LogsExplorerPage').then((m) => ({ default: m.LogsExplorerPage })));
const DetectionsPage = lazy(() => import('../pages/detections/DetectionsPage').then((m) => ({ default: m.DetectionsPage })));
const IncidentsPage = lazy(() => import('../pages/incidents/IncidentsPage').then((m) => ({ default: m.IncidentsPage })));
const IncidentDetailsPage = lazy(() => import('../pages/incidents/IncidentDetailsPage').then((m) => ({ default: m.IncidentDetailsPage })));

// Security Pages
const AssetsPage = lazy(() => import('../pages/assets/AssetsPage').then((m) => ({ default: m.AssetsPage })));
const AssetDetailsPage = lazy(() => import('../pages/assets/AssetDetailsPage').then((m) => ({ default: m.AssetDetailsPage })));
const VulnerabilitiesPage = lazy(() => import('../pages/vulnerabilities/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage })));
const VulnerabilityDetailsPage = lazy(() => import('../pages/vulnerabilities/VulnerabilityDetailsPage').then((m) => ({ default: m.VulnerabilityDetailsPage })));
const ThreatIntelligencePage = lazy(() => import('../pages/threat-intelligence/ThreatIntelligencePage').then((m) => ({ default: m.ThreatIntelligencePage })));
const ThreatDetailsPage = lazy(() => import('../pages/threat-intelligence/ThreatDetailsPage').then((m) => ({ default: m.ThreatDetailsPage })));

// Intelligence & Evidence Pages
const EvidencePage = lazy(() => import('../pages/evidence/EvidencePage').then((m) => ({ default: m.EvidencePage })));
const EvidenceDetailsPage = lazy(() => import('../pages/evidence/EvidenceDetailsPage').then((m) => ({ default: m.EvidenceDetailsPage })));
const EvidenceGraphPage = lazy(() => import('../pages/evidence-graph/EvidenceGraphPage').then((m) => ({ default: m.EvidenceGraphPage })));
const AISearchPage = lazy(() => import('../pages/ai-search/AISearchPage').then((m) => ({ default: m.AISearchPage })));
const AIAnalystPage = lazy(() => import('../pages/ai-analyst/AIAnalystPage').then((m) => ({ default: m.AIAnalystPage })));

// Response & SOAR Pages
const AISoarPage = lazy(() => import('../pages/ai-soar/AISoarPage').then((m) => ({ default: m.AISoarPage })));
const PlaybooksPage = lazy(() => import('../pages/playbooks/PlaybooksPage').then((m) => ({ default: m.PlaybooksPage })));
const AutomationPage = lazy(() => import('../pages/automation/AutomationPage').then((m) => ({ default: m.AutomationPage })));

// Governance & Settings
const PolicyLabPage = lazy(() => import('../pages/policy-lab/PolicyLabPage').then((m) => ({ default: m.PolicyLabPage })));
const AuditPage = lazy(() => import('../pages/audit/AuditPage').then((m) => ({ default: m.AuditPage })));
const ReportsPage = lazy(() => import('../pages/reports/ReportsPage').then((m) => ({ default: m.ReportsPage })));
const UsersPage = lazy(() => import('../pages/users/UsersPage').then((m) => ({ default: m.UsersPage })));
const SettingsPage = lazy(() => import('../pages/settings/SettingsPage').then((m) => ({ default: m.SettingsPage })));

// Errors
const NotFoundPage = lazy(() => import('../pages/errors/NotFoundPage').then((m) => ({ default: m.NotFoundPage })));
const UnauthorizedPage = lazy(() => import('../pages/errors/NotFoundPage').then((m) => ({ default: m.UnauthorizedPage })));

export const AppRoutes: React.FC = () => {
  return (
    <Suspense fallback={<div className="min-h-screen w-full bg-[#070b14] text-slate-400 flex items-center justify-center text-sm">Loading…</div>}>
    <Routes>
      {/* Public Landing Page */}
      <Route path="/home" element={<LandingPage />} />

      {/* Public Auth Routes */}
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      {/* Root redirect: unauthenticated → landing, authenticated → dashboard */}
      <Route path="/" element={<Navigate to="/home" replace />} />

      <Route
        path="/"
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        <Route index element={<Navigate to="/posture" replace />} />
        <Route path="account" element={<AccountPage/>}/>
        <Route path="triage" element={<RBACRoute requiredPermission="VIEW_ALERTS"><RBACRoute requiredPermission="BASIC_AI_QUERY"><TriagePage /></RBACRoute></RBACRoute>} />
        <Route path="posture" element={<SecurityPosturePage />} />
        <Route path="dashboard" element={<SecurityPosturePage />} />
        <Route path="search" element={<RBACRoute requiredPermission="SEARCH"><SearchAndReportingPage /></RBACRoute>} />
        <Route path="investigations" element={<RBACRoute requiredPermission="INVESTIGATE_INCIDENTS"><InvestigationsPage /></RBACRoute>} />
        <Route path="soc-chat" element={<CollaborationPage />} />
        <Route path="threat-hunting" element={<RBACRoute requiredPermission="THREAT_HUNTING"><ThreatHuntingPage /></RBACRoute>} />
        <Route
          path="detection-engineering"
          element={
            <RBACRoute requiredPermission="VIEW_ALERTS">
              <DetectionEngineeringPage />
            </RBACRoute>
          }
        />
        <Route
          path="data-sources"
          element={
            <RBACRoute requiredPermission="MANAGE_CONNECTORS">
              <DataSourcesPage />
            </RBACRoute>
          }
        />
        <Route
          path="forwarders"
          element={
            <RBACRoute requiredPermission="MANAGE_FORWARDERS">
              <ForwardersManagementPage />
            </RBACRoute>
          }
        />
        <Route path="assets-vulnerabilities" element={<AssetsVulnerabilitiesPage />} />
        <Route path="soar" element={<RBACRoute anyPermissions={['SOAR_EXECUTE_ACTION', 'EXECUTE_PLAYBOOKS']}><AISoarPage /></RBACRoute>} />
        <Route
          path="admin"
          element={
            <RBACRoute requiredPermission="MANAGE_USERS">
              <UsersPage />
            </RBACRoute>
          }
        />
        <Route path="system-health" element={<SystemHealthPage />} />
        <Route path="live-monitor" element={<RBACRoute requiredPermission="VIEW_EVENTS"><LiveMonitorPage /></RBACRoute>} />
        
        <Route
          path="logs"
          element={
            <RBACRoute requiredPermission="VIEW_LOGS">
              <LogsExplorerPage />
            </RBACRoute>
          }
        />
        
        <Route
          path="detections"
          element={
            <RBACRoute requiredPermission="VIEW_ALERTS">
              <DetectionsPage />
            </RBACRoute>
          }
        />

        <Route
          path="incidents"
          element={
            <RBACRoute anyPermissions={['INVESTIGATE_INCIDENTS', 'CREATE_INCIDENTS']}>
              <IncidentsPage />
            </RBACRoute>
          }
        />
        
        <Route
          path="incidents/:id"
          element={
            <RBACRoute anyPermissions={['INVESTIGATE_INCIDENTS', 'CREATE_INCIDENTS']}>
              <IncidentDetailsPage />
            </RBACRoute>
          }
        />

        <Route path="assets" element={<AssetsPage />} />
        <Route path="assets/:id" element={<AssetDetailsPage />} />
        
        <Route path="vulnerabilities" element={<VulnerabilitiesPage />} />
        <Route path="vulnerabilities/:id" element={<VulnerabilityDetailsPage />} />
        
        <Route
          path="threat-intelligence"
          element={
            <RBACRoute requiredPermission="THREAT_HUNTING">
              <ThreatIntelligencePage />
            </RBACRoute>
          }
        />
        <Route
          path="threat-intelligence/:id"
          element={
            <RBACRoute requiredPermission="THREAT_HUNTING">
              <ThreatDetailsPage />
            </RBACRoute>
          }
        />

        <Route
          path="evidence"
          element={
            <RBACRoute anyPermissions={['VIEW_PROVENANCE', 'INVESTIGATE_INCIDENTS']}>
              <EvidencePage />
            </RBACRoute>
          }
        />
        <Route
          path="evidence/:id"
          element={
            <RBACRoute anyPermissions={['VIEW_PROVENANCE', 'INVESTIGATE_INCIDENTS']}>
              <EvidenceDetailsPage />
            </RBACRoute>
          }
        />
        <Route
          path="evidence-graph"
          element={
            <RBACRoute anyPermissions={['VIEW_PROVENANCE', 'INVESTIGATE_INCIDENTS']}>
              <EvidenceGraphPage />
            </RBACRoute>
          }
        />

        <Route
          path="ai-search"
          element={
            <RBACRoute requiredPermission="BASIC_AI_QUERY">
              <AISearchPage />
            </RBACRoute>
          }
        />

        <Route
          path="ai-analyst"
          element={
            <RBACRoute requiredPermission="BASIC_AI_QUERY">
              <AIAnalystPage />
            </RBACRoute>
          }
        />

        <Route path="ai-soar" element={<RBACRoute anyPermissions={['SOAR_EXECUTE_ACTION', 'EXECUTE_PLAYBOOKS']}><AISoarPage /></RBACRoute>} />
        <Route path="playbooks" element={<RBACRoute anyPermissions={['SOAR_EXECUTE_ACTION', 'EXECUTE_PLAYBOOKS']}><PlaybooksPage /></RBACRoute>} />
        <Route path="automation" element={<RBACRoute anyPermissions={['SOAR_EXECUTE_ACTION', 'EXECUTE_PLAYBOOKS']}><AutomationPage /></RBACRoute>} />
        <Route
          path="policy-lab"
          element={
            <RBACRoute requiredPermission="MANAGE_POLICIES">
              <PolicyLabPage />
            </RBACRoute>
          }
        />
        
        <Route
          path="audit"
          element={
            <RBACRoute requiredPermission="VIEW_AUDIT">
              <AuditPage />
            </RBACRoute>
          }
        />
        
        <Route
          path="reports"
          element={
            <RBACRoute requiredPermission="GENERATE_REPORTS">
              <ReportsPage />
            </RBACRoute>
          }
        />

        <Route
          path="users"
          element={
            <RBACRoute requiredPermission="MANAGE_USERS">
              <UsersPage />
            </RBACRoute>
          }
        />

        <Route
          path="settings"
          element={
            <RBACRoute anyPermissions={['MANAGE_SETTINGS', 'MANAGE_USERS']}>
              <SettingsPage />
            </RBACRoute>
          }
        />
        <Route path="unauthorized" element={<UnauthorizedPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
    </Suspense>
  );
};
