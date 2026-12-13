import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import Layout from './components/Layout';
import ProtectedRoute from './components/ProtectedRoute';
import { AuthProvider } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import ApkAnalyzerPage from './pages/ApkAnalyzerPage';
import CampaignsPage from './pages/CampaignsPage';
import CyberSafetyCenterPage from './pages/CyberSafetyCenterPage';
import DashboardPage from './pages/DashboardPage';
import DocumentIntelPage from './pages/DocumentIntelPage';
import FraudIntelligencePage from './pages/FraudIntelligencePage';
import GeminiInvestigatorPage from './pages/GeminiInvestigatorPage';
import GeoShieldPage from './pages/GeoShieldPage';
import IdentityShieldPage from './pages/IdentityShieldPage';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import ReportsPage from './pages/ReportsPage';
import SecurityCenterPage from './pages/SecurityCenterPage';
import UrlScannerPage from './pages/UrlScannerPage';

function ProtectedPage({ children }) {
  return (
    <ProtectedRoute>
      <Layout>{children}</Layout>
    </ProtectedRoute>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/" element={<ProtectedPage><DashboardPage /></ProtectedPage>} />
            <Route path="/scanner" element={<ProtectedPage><UrlScannerPage /></ProtectedPage>} />
            <Route path="/investigator" element={<ProtectedPage><GeminiInvestigatorPage /></ProtectedPage>} />
            <Route path="/fraud" element={<ProtectedPage><FraudIntelligencePage /></ProtectedPage>} />
            <Route path="/apk" element={<ProtectedPage><ApkAnalyzerPage /></ProtectedPage>} />
            <Route path="/identity" element={<ProtectedPage><IdentityShieldPage /></ProtectedPage>} />
            <Route path="/documents" element={<ProtectedPage><DocumentIntelPage /></ProtectedPage>} />
            <Route path="/campaigns" element={<ProtectedPage><CampaignsPage /></ProtectedPage>} />
            <Route path="/geo-shield" element={<ProtectedPage><GeoShieldPage /></ProtectedPage>} />
            <Route path="/reports" element={<ProtectedPage><ReportsPage /></ProtectedPage>} />
            <Route path="/security-center" element={<ProtectedPage><SecurityCenterPage /></ProtectedPage>} />
            <Route path="/safety-center" element={<ProtectedPage><CyberSafetyCenterPage /></ProtectedPage>} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}
