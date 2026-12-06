import React from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { ProtectedRoute } from './ProtectedRoute';
import { RBACRoute } from './RBACRoute';
import { AppShell } from '../components/layout/AppShell';

// Landing Page
import { LandingPage } from '../pages/landing/LandingPage';

// Auth Pages
import { LoginPage } from '../pages/auth/LoginPage';
import { RegisterPage } from '../pages/auth/RegisterPage';
import { ForgotPasswordPage } from '../pages/auth/ForgotPasswordPage';

// Enterprise SIEM Pages
import { SecurityPosturePage } from '../pages/posture/SecurityPosturePage';
import { SearchAndReportingPage } from '../pages/search/SearchAndReportingPage';
import { InvestigationsPage } from '../pages/investigations/InvestigationsPage';
import { CollaborationPage } from '../pages/collaboration/CollaborationPage';
import { DetectionEngineeringPage } from '../pages/detection-engineering/DetectionEngineeringPage';
import { DataSourcesPage } from '../pages/data-sources/DataSourcesPage';
import { ForwardersManagementPage } from '../pages/forwarders/ForwardersManagementPage';
import { AssetsVulnerabilitiesPage } from '../pages/assets-vulnerabilities/AssetsVulnerabilitiesPage';
import { ThreatHuntingPage } from '../pages/threat-hunting/ThreatHuntingPage';
import { SystemHealthPage } from '../pages/system-health/SystemHealthPage';

// SOC Pages
import { DashboardPage } from '../pages/dashboard/DashboardPage';
import { LiveMonitorPage } from '../pages/live-monitor/LiveMonitorPage';
import { LogsExplorerPage } from '../pages/logs/LogsExplorerPage';
import { DetectionsPage } from '../pages/detections/DetectionsPage';
import { IncidentsPage } from '../pages/incidents/IncidentsPage';
import { IncidentDetailsPage } from '../pages/incidents/IncidentDetailsPage';

// Security Pages
import { AssetsPage } from '../pages/assets/AssetsPage';
import { AssetDetailsPage } from '../pages/assets/AssetDetailsPage';
import { VulnerabilitiesPage } from '../pages/vulnerabilities/VulnerabilitiesPage';
import { VulnerabilityDetailsPage } from '../pages/vulnerabilities/VulnerabilityDetailsPage';
import { ThreatIntelligencePage } from '../pages/threat-intelligence/ThreatIntelligencePage';
import { ThreatDetailsPage } from '../pages/threat-intelligence/ThreatDetailsPage';

// Intelligence & Evidence Pages
import { EvidencePage } from '../pages/evidence/EvidencePage';
import { EvidenceDetailsPage } from '../pages/evidence/EvidenceDetailsPage';
import { EvidenceGraphPage } from '../pages/evidence-graph/EvidenceGraphPage';
import { AISearchPage } from '../pages/ai-search/AISearchPage';
import { AIAnalystPage } from '../pages/ai-analyst/AIAnalystPage';

// Response & SOAR Pages
import { AISoarPage } from '../pages/ai-soar/AISoarPage';
import { PlaybooksPage } from '../pages/playbooks/PlaybooksPage';
import { AutomationPage } from '../pages/automation/AutomationPage';

// Governance & Settings
import { PolicyLabPage } from '../pages/policy-lab/PolicyLabPage';
import { AuditPage } from '../pages/audit/AuditPage';
import { ReportsPage } from '../pages/reports/ReportsPage';
import { UsersPage } from '../pages/users/UsersPage';
import { SettingsPage } from '../pages/settings/SettingsPage';

// Errors
import { NotFoundPage, UnauthorizedPage } from '../pages/errors/NotFoundPage';

export const AppRoutes: React.FC = () => {
  return (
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
        <Route path="posture" element={<SecurityPosturePage />} />
        <Route path="dashboard" element={<SecurityPosturePage />} />
        <Route path="search" element={<SearchAndReportingPage />} />
        <Route path="investigations" element={<InvestigationsPage />} />
        <Route path="soc-chat" element={<CollaborationPage />} />
        <Route path="threat-hunting" element={<ThreatHuntingPage />} />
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
            <RBACRoute requiredPermission="MANAGE_CONNECTORS">
              <ForwardersManagementPage />
            </RBACRoute>
          }
        />
        <Route path="assets-vulnerabilities" element={<AssetsVulnerabilitiesPage />} />
        <Route path="soar" element={<AISoarPage />} />
        <Route
          path="admin"
          element={
            <RBACRoute requiredPermission="MANAGE_USERS">
              <UsersPage />
            </RBACRoute>
          }
        />
        <Route path="system-health" element={<SystemHealthPage />} />
        <Route path="live-monitor" element={<LiveMonitorPage />} />
        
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
            <RBACRoute requiredPermission="INVESTIGATE_INCIDENTS">
              <IncidentsPage />
            </RBACRoute>
          }
        />
        
        <Route
          path="incidents/:id"
          element={
            <RBACRoute requiredPermission="INVESTIGATE_INCIDENTS">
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

        <Route path="evidence" element={<EvidencePage />} />
        <Route path="evidence/:id" element={<EvidenceDetailsPage />} />
        <Route path="evidence-graph" element={<EvidenceGraphPage />} />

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

        <Route path="ai-soar" element={<AISoarPage />} />
        <Route path="playbooks" element={<PlaybooksPage />} />
        <Route path="automation" element={<AutomationPage />} />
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

        <Route path="settings" element={<SettingsPage />} />
        <Route path="unauthorized" element={<UnauthorizedPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
};
