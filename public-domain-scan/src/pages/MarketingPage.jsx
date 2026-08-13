import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { clearAuthSession, getProfile, authFetch, logout } from '../services/auth';
import logo from '../assets/brand-logo.svg';
import './MarketingPage.css';

const escapeCsvValue = (value) => {
  const safeValue = value == null ? '' : String(value);
  return `"${safeValue.replace(/"/g, '""')}"`;
};

export default function MarketingPage() {
  const navigate = useNavigate();
  const [reports, setReports] = useState([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [authEmail, setAuthEmail] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [isExportOpen, setIsExportOpen] = useState(false);

  useEffect(() => {
    const checkSession = async () => {
      try {
        const profile = await getProfile();
        setAuthEmail(profile.email || '');
        await fetchReports();
      } catch (err) {
        setError(err?.message || 'Failed to load session');
        clearAuthSession();
        setTimeout(() => navigate('/login'), 2000);
      }
    };
    checkSession();
  }, [navigate]);

  const fetchReports = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await authFetch('/admin/report-requests');
      if (!res.ok) {
        if (res.status === 401) {
          clearAuthSession();
          navigate('/login');
          return;
        }
        if (res.status === 403) {
          const data = await res.json().catch(() => null);
          const detail = data?.detail || 'Access denied';
          setError(`Access denied: ${detail}. Please log in again.`);
          clearAuthSession();
          setTimeout(() => navigate('/login'), 3000);
          return;
        }
        const data = await res.json().catch(() => null);
        throw new Error(data?.detail || `Error loading reports (${res.status})`);
      }

      const data = await res.json();
      setReports(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err?.message || 'Unable to load marketing reports.');
    } finally {
      setLoading(false);
    }
  };

  const handleLogout = async () => {
    try {
      await logout();
    } catch (err) {
      // Keep going — clear the local session even if the server call fails.
    }
    clearAuthSession();
    navigate('/login');
  };

  const filteredReports = useMemo(() => {
    if (!startDate && !endDate) {
      return reports;
    }

    return reports.filter((report) => {
      if (!report.created_at) {
        return false;
      }

      const reportDate = new Date(report.created_at);
      const fromDate = startDate ? new Date(`${startDate}T00:00:00`) : null;
      const toDate = endDate ? new Date(`${endDate}T23:59:59`) : null;

      if (fromDate && reportDate < fromDate) return false;
      if (toDate && reportDate > toDate) return false;
      return true;
    });
  }, [reports, startDate, endDate]);

  const downloadExcelReport = (rows, fileName) => {
    const headers = ['Domain', 'Name', 'Email', 'Score', 'Severity', 'Saved'];
    const csvRows = [headers, ...rows.map((report) => [
      report.domain || '',
      `${report.first_name || ''} ${report.last_name || ''}`.trim(),
      report.email || '',
      report.score ?? report.report_payload?.score ?? '',
      report.severity ?? report.report_payload?.severity ?? report.report_payload?.grade_label ?? 'Unknown',
      report.created_at ? new Date(report.created_at).toLocaleString() : '',
    ])].map((row) => row.map(escapeCsvValue).join(',')).join('\n');

    const blob = new Blob([csvRows], { type: 'application/vnd.ms-excel;charset=utf-8;' });
    const url = window.URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.URL.revokeObjectURL(url);
  };

  const handleDownloadPdf = async (reportId) => {
    try {
      const res = await authFetch(`/admin/report-requests/${reportId}/pdf`);
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        throw new Error(data?.detail || `Unable to download PDF (${res.status})`);
      }

      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `report-${reportId}.pdf`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(err?.message || 'Unable to download PDF.');
    }
  };

  return (
    <div className="marketing-page">
      <div className="marketing-shell">
        <header className="page-nav marketing-nav">
          <div className="nav-brand">
            <img src={logo} alt="Company logo" className="nav-logo marketing-logo" />
          </div>

          <div className="marketing-heading">
            <h1>Marketing Reports</h1>
          </div>

          <button className="nav-back-button marketing-logout" onClick={handleLogout}>Logout</button>
        </header>

        <section className="marketing-panel">
          <div className="marketing-toolbar">
            <div>
              <h2>Public Scan Reports</h2>
            </div>
            <div className="marketing-export-actions">
              <div className="marketing-export-menu">
                <button type="button" className="marketing-action-button" onClick={() => setIsExportOpen((prev) => !prev)}>
                  Export Excel
                </button>
                {isExportOpen && (
                  <div className="marketing-export-dropdown">
                    <button type="button" className="marketing-dropdown-item" onClick={() => {
                      setIsExportOpen(false);
                      downloadExcelReport(reports, 'all-public-scan-reports.xls');
                    }}>
                      Download all data
                    </button>
                    <div className="marketing-range-picker">
                      <label className="marketing-date-field">
                        <span>From</span>
                        <input type="date" value={startDate} onChange={(e) => setStartDate(e.target.value)} />
                      </label>
                      <label className="marketing-date-field">
                        <span>To</span>
                        <input type="date" value={endDate} onChange={(e) => setEndDate(e.target.value)} />
                      </label>
                      <button
                        type="button"
                        className="marketing-dropdown-item range"
                        onClick={() => {
                          setIsExportOpen(false);
                          if (!startDate && !endDate) {
                            setError('Select a date range to download filtered data.');
                            return;
                          }
                          setError('');
                          downloadExcelReport(filteredReports, 'filtered-public-scan-reports.xls');
                        }}
                      >
                        Download date range
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>

          {loading && <p>Loading reports...</p>}
          {error && <p className="marketing-error">{error}</p>}
          {!loading && !reports.length && <p>No saved public reports found yet.</p>}
          {reports.length > 0 && (
            <div className="marketing-table-wrap">
              <table className="marketing-table">
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Score</th>
                    <th>Severity</th>
                    <th>Saved</th>
                    <th>PDF</th>
                  </tr>
                </thead>
                <tbody>
                  {reports.map((report) => (
                    <tr key={report.id}>
                      <td>{report.domain}</td>
                      <td>{report.first_name} {report.last_name}</td>
                      <td>{report.email}</td>
                      <td>{report.score ?? report.report_payload?.score ?? '--'}</td>
                      <td>{report.severity ?? report.report_payload?.severity ?? report.report_payload?.grade_label ?? 'Unknown'}</td>
                      <td>{new Date(report.created_at).toLocaleString()}</td>
                      <td>
                        <button type="button" className="report-link report-download-button" onClick={() => handleDownloadPdf(report.id)}>
                          Download PDF
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
