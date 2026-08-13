import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { login, sendMarketingOtp, verifyMarketingOtp } from '../services/auth';
import './LoginPage.css';

export default function LoginPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [step, setStep] = useState('credentials'); // 'credentials' or 'otp'
  const [otp, setOtp] = useState('');

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');
    setLoading(true);

    try {
      const res = await login(email, password);
      if (res && res.requires_marketing_email_otp) {
        await sendMarketingOtp(email);
        setStep('otp');
        return;
      }

      navigate('/marketing');
    } catch (err) {
      setError(err?.message || 'Login failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyOtp = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await verifyMarketingOtp(email, otp);
      navigate('/marketing');
    } catch (err) {
      setError(err?.message || 'OTP verification failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-card">
        <h1>Marketing Login</h1>
        <form onSubmit={step === 'credentials' ? handleSubmit : handleVerifyOtp} className="login-form">
          <label>
            Email
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </label>
          {step === 'credentials' ? (
            <>
              <label>
                Password
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </label>
              <button type="submit" disabled={loading}>
                {loading ? 'Signing in…' : 'Sign in'}
              </button>
            </>
          ) : (
            <>
              <label>
                One-time code
                <input
                  type="text"
                  value={otp}
                  onChange={(e) => setOtp(e.target.value)}
                  required
                />
              </label>
              <div style={{ display: 'flex', gap: '8px' }}>
                <button type="submit" disabled={loading}>
                  {loading ? 'Verifying…' : 'Verify code'}
                </button>
                <button type="button" onClick={async () => { setError(''); try { setLoading(true); await sendMarketingOtp(email); } catch (err) { setError(err?.message); } finally { setLoading(false); } }}>
                  Resend code
                </button>
              </div>
            </>
          )}
          {error && <p className="login-error">{error}</p>}
        </form>
      </div>
    </div>
  );
}
