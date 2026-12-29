import React from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/layout/AppShell';
import { OverviewPage } from './pages/OverviewPage';
import { MissionsPage } from './pages/MissionsPage';
import { MissionFormPage } from './pages/MissionFormPage';
import { ConnectedAssistantsPage } from './pages/ConnectedAssistantsPage';
import { TrustedMerchantsPage } from './pages/TrustedMerchantsPage';
import { DecisionInboxPage } from './pages/DecisionInboxPage';
import { PaymentDecisionPage } from './pages/PaymentDecisionPage';
import { HardBlockPage } from './pages/HardBlockPage';
import { ActivityPage } from './pages/ActivityPage';
import { TransactionDetailPage } from './pages/TransactionDetailPage';
import { ProtectionCenterPage } from './pages/ProtectionCenterPage';
import { SettingsPage } from './pages/SettingsPage';
import { AuthPage } from './pages/AuthPage';

export const AppRoutes: React.FC = () => (
  <Routes>
    {/* Focused task flows without sidebar chrome (per Stitch designs) */}
    <Route path="/auth" element={<AuthPage />} />
    <Route path="/decisions/:txId" element={<PaymentDecisionPage />} />
    <Route path="/security-block/:txId" element={<HardBlockPage />} />

    {/* Standard Editorial Fintech application shell */}
    <Route
      path="/*"
      element={
        <AppShell>
          <Routes>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/missions" element={<MissionsPage />} />
            <Route path="/missions/new" element={<MissionFormPage />} />
            <Route path="/missions/:missionId" element={<MissionsPage />} />
            <Route path="/missions/:missionId/edit" element={<MissionFormPage />} />
            <Route path="/assistants" element={<ConnectedAssistantsPage />} />
            <Route path="/merchants" element={<TrustedMerchantsPage />} />
            <Route path="/decisions" element={<DecisionInboxPage />} />
            <Route path="/activity" element={<ActivityPage />} />
            <Route path="/activity/:txId" element={<TransactionDetailPage />} />
            <Route path="/protection" element={<ProtectionCenterPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AppShell>
      }
    />
  </Routes>
);
