import { Routes, Route, Navigate } from 'react-router-dom';
import PublicScanPage from './pages/PublicScanPage';
import MarketingPage from './pages/MarketingPage';
import LoginPage from './pages/LoginPage';

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<PublicScanPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/marketing" element={<MarketingPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
