import { useEffect, useState } from 'react';
import {
  ShieldCheck, ScanSearch, LayoutDashboard, History, BrainCircuit,
  Settings, Upload, LogIn, LogOut, AlertTriangle, Activity, FileText,
  Sun, Moon, Globe, Network, MessageSquare, ShieldAlert
} from 'lucide-react';

const API = import.meta.env.VITE_API_URL || 'http://localhost:8000';

type Result = {
  classification: string;
  risk_score: number;
  risk_level: string;
  uncertainty: string;
  signals?: Record<string, number | null>;
  xai?: {
    available: boolean;
    method?: string;
    top_features?: {
      feature: string;
      contribution?: number;
      importance?: number;
    }[];
  };
  evidence: {
    category: string;
    indicator: string;
    detail: string;
    severity: string;
  }[];
  recommendations: string[];
  ai_explanation?: { summary: string };
  methodology?: { calibrated: boolean };
  scan_id?: number;
  components?: { attachments?: any[] };
};

type ModelState = {
  ml: { available: boolean; label_mode?: string };
  deep_learning: { available: boolean };
  llm: { available: boolean };
  threat_feeds: Record<string, boolean>;
};

export default function App() {
  const [page, setPage] = useState('dashboard');
  const [token, setToken] = useState(sessionStorage.getItem('eg_token') || '');
  const [email, setEmail] = useState(sessionStorage.getItem('eg_email') || '');
  const [role, setRole] = useState(sessionStorage.getItem('eg_role') || '');
  const [authOpen, setAuthOpen] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [password, setPassword] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [sender, setSender] = useState('');
  const [replyTo, setReplyTo] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<Result | null>(null);
  const [aiGenerated, setAiGenerated] = useState<any>(null);
  const [aiBusy, setAiBusy] = useState(false);
  const [models, setModels] = useState<ModelState | null>(null);
  const [modelMetrics, setModelMetrics] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [feedback, setFeedback] = useState('');
  const [batchJob, setBatchJob] = useState('');
  const [batchStatus, setBatchStatus] = useState('');
  const [batchResult, setBatchResult] = useState<any>(null);
  const [emailReputationConsent, setEmailReputationConsent] = useState(false);
  const [hashConsent, setHashConsent] = useState(false);
  const [hashResults, setHashResults] = useState<Record<string, any>>({});
  const [urlInput, setUrlInput] = useState('');
  const [urlResult, setUrlResult] = useState<any>(null);
  const [urlBusy, setUrlBusy] = useState(false);
  const [urlConsent, setUrlConsent] = useState(false);
  const [reputationConsent, setReputationConsent] = useState(false);

  const [campaignInput, setCampaignInput] = useState(
    '[{"subject":"Urgent invoice","body":"Please wire funds today"},{"subject":"Account alert","body":"Verify credentials now"}]'
  );

  const [campaignResult, setCampaignResult] = useState<any>(null);
  const [myFeedback, setMyFeedback] = useState<any[]>([]);
  const [feedbackLabel, setFeedbackLabel] = useState('review');
  const [adminFeedback, setAdminFeedback] = useState<any[]>([]);
  const [registry, setRegistry] = useState<any>(null);
  const [candidates, setCandidates] = useState<any>(null);

  const [apiStatus, setApiStatus] = useState<
    'checking' | 'connected' | 'disconnected'
  >('checking');

  const headers = () => ({
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  });

  // Backend and model connection
  async function loadModels() {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);

      try {
        const response = await fetch(`${API}/models`, {
          method: 'GET',
          signal: controller.signal
        });

        if (!response.ok) {
          throw new Error(`Backend returned HTTP ${response.status}`);
        }

        const modelData = await response.json();

        setModels(modelData);
        setApiStatus('connected');

        // Model comparison is optional.
        try {
          const metricsResponse = await fetch(`${API}/models/compare`, {
            signal: controller.signal
          });

          if (metricsResponse.ok) {
            setModelMetrics(await metricsResponse.json());
          } else {
            setModelMetrics(null);
          }
        } catch {
          setModelMetrics(null);
        }
      } finally {
        clearTimeout(timeout);
      }
    } catch (error) {
      console.error('Backend connection failed:', error);
      setApiStatus('disconnected');
      setModels(null);
      setModelMetrics(null);
    }
  }

  async function loadHistory() {
    if (!token) {
      setHistory([]);
      return;
    }

    try {
      const r = await fetch(`${API}/history`, { headers: headers() });
      if (r.ok) setHistory(await r.json());
    } catch {}
  }

  async function loadFeedback() {
    if (!token) return;

    try {
      const r = await fetch(`${API}/feedback`, { headers: headers() });
      if (r.ok) setMyFeedback(await r.json());
    } catch {}
  }

  async function loadAdmin() {
    if (role !== 'admin') return;

    try {
      const [f, m, c] = await Promise.all([
        fetch(`${API}/admin/feedback`, { headers: headers() }),
        fetch(`${API}/admin/models/registry`, { headers: headers() }),
        fetch(`${API}/admin/learning/candidates`, { headers: headers() })
      ]);

      if (f.ok) setAdminFeedback(await f.json());
      if (m.ok) setRegistry(await m.json());
      if (c.ok) setCandidates(await c.json());
    } catch {}
  }

  useEffect(() => {
    loadModels();
    loadHistory();
    loadFeedback();
    loadAdmin();
  }, [token, role]);

  // Batch job polling
  useEffect(() => {
    if (!batchJob || !token) return;

    let active = true;

    const poll = async () => {
      try {
        const r = await fetch(`${API}/jobs/${batchJob}`, {
          headers: headers()
        });

        const d = await r.json();

        if (!active) return;

        setBatchStatus(d.status || 'PENDING');

        if (d.result) {
          setBatchResult(d.result);
          setBatchStatus('SUCCESS');
        }

        if (['FAILURE', 'REVOKED'].includes(d.status)) {
          setBatchStatus(d.status);
        }
      } catch {
        if (active) setBatchStatus('POLLING ERROR');
      }
    };

    poll();

    const timer = setInterval(poll, 3000);

    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [batchJob, token]);

  // Authentication
  async function auth() {
    setBusy(true);
    setError('');

    try {
      const r = await fetch(`${API}/auth/${authMode}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      });

      const d = await r.json();

      if (!r.ok) {
        throw new Error(d.detail || 'Authentication failed');
      }

      sessionStorage.setItem('eg_token', d.access_token);
      sessionStorage.setItem('eg_email', d.user.email);
      sessionStorage.setItem('eg_role', d.user.role);

      setToken(d.access_token);
      setEmail(d.user.email);
      setRole(d.user.role);
      setAuthOpen(false);
      setPassword('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Authentication failed');
    } finally {
      setBusy(false);
    }
  }

  async function deleteScan(id: number) {
    if (!confirm('Delete this investigation and its feedback?')) return;

    try {
      const r = await fetch(`${API}/history/${id}`, {
        method: 'DELETE',
        headers: headers()
      });

      if (!r.ok) throw new Error('Delete failed');

      loadHistory();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Delete failed');
    }
  }

  async function deleteAccount() {
    if (!confirm('Permanently delete your EmailGuardian account and stored records?')) return;

    try {
      const r = await fetch(`${API}/account`, {
        method: 'DELETE',
        headers: headers()
      });

      if (!r.ok) throw new Error('Account deletion failed');

      logout();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Account deletion failed');
    }
  }

  async function downloadReport(id: number) {
    try {
      const r = await fetch(`${API}/reports/${id}?format=json`, {
        headers: headers()
      });

      if (!r.ok) throw new Error('Report download failed');

      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');

      a.href = url;
      a.download = `emailguardian-report-${id}.json`;
      a.click();

      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Download failed');
    }
  }

  async function lookupAttachmentHash(sha256: string) {
    if (!token) {
      setAuthOpen(true);
      return;
    }

    if (!hashConsent) return;

    try {
      const r = await fetch(`${API}/attachments/reputation`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers()
        },
        body: JSON.stringify({
          sha256,
          confirm_external_submission: true
        })
      });

      const d = await r.json();

      if (!r.ok) throw new Error(d.detail || 'Hash lookup failed');

      setHashResults(old => ({ ...old, [sha256]: d }));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Hash lookup failed');
    }
  }

  async function investigateUrl() {
    setUrlBusy(true);
    setError('');
    setUrlResult(null);

    try {
      const r = await fetch(`${API}/urls/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: urlInput })
      });

      const d = await r.json();

      if (!r.ok) throw new Error(d.detail || 'URL analysis failed');

      let reputation = null;

      if (token && reputationConsent) {
        const rr = await fetch(`${API}/urls/reputation`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...headers()
          },
          body: JSON.stringify({
            url: urlInput,
            confirm_external_submission: true
          })
        });

        reputation = await rr.json();
      }

      setUrlResult({ ...d, reputation });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'URL analysis failed');
    } finally {
      setUrlBusy(false);
    }
  }

  async function submitUrlSandbox() {
    if (!urlConsent || !token) return;

    try {
      const r = await fetch(`${API}/urls/sandbox-submit`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers()
        },
        body: JSON.stringify({
          url: urlInput,
          confirm_external_submission: true,
          visibility: 'private'
        })
      });

      const d = await r.json();

      if (!r.ok) throw new Error(d.detail || 'Sandbox submission failed');

      setUrlResult((old: any) => ({ ...old, sandbox: d }));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Sandbox submission failed');
    }
  }

  async function analyzeCampaigns() {
    setError('');

    try {
      const records = JSON.parse(campaignInput);

      const r = await fetch(`${API}/campaigns/cluster`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers()
        },
        body: JSON.stringify({ records })
      });

      const d = await r.json();

      if (!r.ok) throw new Error(d.detail || 'Campaign analysis failed');

      setCampaignResult(d);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Invalid campaign JSON');
    }
  }

  async function submitManualFeedback() {
    if (!token) {
      setAuthOpen(true);
      return;
    }

    try {
      const r = await fetch(`${API}/feedback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers()
        },
        body: JSON.stringify({
          label: feedbackLabel,
          comment: feedback
        })
      });

      const d = await r.json();

      if (!r.ok) throw new Error(d.detail || 'Feedback failed');

      setFeedback('');
      loadFeedback();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Feedback failed');
    }
  }

  async function reviewFeedback(id: number, status: string) {
    try {
      const r = await fetch(`${API}/admin/feedback/${id}/review`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers()
        },
        body: JSON.stringify({ status })
      });

      if (!r.ok) throw new Error('Review action failed');

      loadAdmin();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Review failed');
    }
  }

  function logout() {
    sessionStorage.removeItem('eg_token');
    sessionStorage.removeItem('eg_email');
    sessionStorage.removeItem('eg_role');

    setToken('');
    setEmail('');
    setRole('');
    setEmailReputationConsent(false);
    setHashConsent(false);
    setReputationConsent(false);
    setUrlConsent(false);
    setAiGenerated(null);
    setHashResults({});
    setPage('dashboard');
  }

  // Email investigation
  async function scan() {
    setBusy(true);
    setError('');
    setResult(null);
    setBatchResult(null);
    setBatchJob('');

    try {
      let r: Response;

      if (file) {
        const fd = new FormData();
        fd.append('file', file);

        const ext = file.name.toLowerCase().split('.').pop();

        if (['mbox', 'csv'].includes(ext || '')) {
          if (!token) {
            throw new Error('Sign in before uploading batch files.');
          }

          r = await fetch(`${API}/emails/batch/upload`, {
            method: 'POST',
            headers: headers(),
            body: fd
          });
        } else {
          fd.append(
            'external_url_reputation',
            String(emailReputationConsent)
          );

          r = await fetch(`${API}/emails/upload`, {
            method: 'POST',
            headers: headers(),
            body: fd
          });
        }
      } else {
        r = await fetch(`${API}/emails/analyze`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...headers()
          },
          body: JSON.stringify({
            subject,
            body,
            sender,
            reply_to: replyTo,
            external_url_reputation: emailReputationConsent
          })
        });
      }

      const d = await r.json();

      if (!r.ok) throw new Error(d.detail || 'Analysis failed');

      if (d.job_id) {
        setBatchJob(d.job_id);
        setBatchStatus('QUEUED');
      } else {
        setResult(d);
      }

      loadHistory();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Request failed');
    } finally {
      setBusy(false);
    }
  }

  async function generateAI() {
    if (!token) {
      setAuthOpen(true);
      return;
    }

    if (!result) return;

    setAiBusy(true);

    try {
      const r = await fetch(`${API}/ai/explain`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers()
        },
        body: JSON.stringify({
          classification: result.classification,
          risk_score: result.risk_score,
          risk_level: result.risk_level,
          uncertainty: result.uncertainty,
          evidence: result.evidence,
          signals: result.signals || {},
          recommendations: result.recommendations
        })
      });

      const d = await r.json();

      if (!r.ok) throw new Error(d.detail || 'AI explanation failed');

      setAiGenerated(d);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'AI explanation failed');
    } finally {
      setAiBusy(false);
    }
  }

  async function sendFeedback(label: string) {
    if (!token) {
      setAuthOpen(true);
      return;
    }

    try {
      const r = await fetch(`${API}/feedback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers()
        },
        body: JSON.stringify({
          label,
          scan_id: result?.scan_id,
          comment: feedback
        })
      });

      if (!r.ok) {
        throw new Error((await r.json()).detail || 'Feedback failed');
      }

      setFeedback('');
      alert('Feedback submitted for human review.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Feedback failed');
    }
  }

  // Dashboard calculations
  const highRiskScans = history.filter(
    (x: any) => (x.result?.risk_score ?? 0) >= 60
  );

  const criticalScans = history.filter(
    (x: any) => (x.result?.risk_score ?? 0) >= 80
  );

  const maliciousPredictions = history.filter(
    (x: any) =>
      ['Malicious', 'Spam', 'Phishing', 'Suspicious'].includes(
        x.result?.model_outputs?.ml?.prediction
      )
  ).length;

  const trendDays = Array.from({ length: 7 }, (_, i) => {
    const d = new Date();
    d.setDate(d.getDate() - (6 - i));

    const key = d.toISOString().slice(0, 10);

    return {
      label: d.toLocaleDateString(undefined, { weekday: 'short' }),
      count: history.filter(
        (x: any) => String(x.created_at || '').slice(0, 10) === key
      ).length
    };
  });

  const trendMax = Math.max(1, ...trendDays.map(x => x.count));

  const baseNav = [
    ['dashboard', 'Overview', LayoutDashboard],
    ['scanner', 'Email scanner', ScanSearch],
    ['threats', 'Threat intelligence', Globe],
    ['campaigns', 'Campaign intelligence', Network],
    ['models', 'AI engines', BrainCircuit],
    ['history', 'Investigation history', History],
    ['reports', 'Reports', FileText],
    ['feedback', 'Feedback', MessageSquare],
    ['settings', 'Settings', Settings]
  ] as const;

  const nav =
    role === 'admin'
      ? [...baseNav, ['admin', 'Admin console', ShieldAlert] as const]
      : baseNav;

  return (
    <main className={theme}>

      {/* SIDEBAR */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brandmark">
            <ShieldCheck size={21} />
          </div>
          <div>
            EmailGuardian <span>AI</span>
            <small>THREAT INTELLIGENCE</small>
          </div>
        </div>

        <nav>
          {nav.map(([id, label, Icon]) => (
            <button
              key={id}
              className={page === id ? 'active' : ''}
              onClick={() => setPage(id)}
            >
              <Icon size={17} />
              {label}
            </button>
          ))}
        </nav>

        <div className="sidebottom">
          <div className="userbadge">
            {token ? (
              <>
                <div className="avatar">
                  {email.slice(0, 1).toUpperCase()}
                </div>

                <div className="usertext">
                  {email}
                  <small>Authenticated</small>
                </div>

                <button
                  className="iconbtn"
                  onClick={logout}
                  title="Log out"
                >
                  <LogOut size={16} />
                </button>
              </>
            ) : (
              <button
                className="signin"
                onClick={() => setAuthOpen(true)}
              >
                <LogIn size={16} />
                Sign in
              </button>
            )}
          </div>

          <button
            className="themebtn"
            onClick={() =>
              setTheme(theme === 'dark' ? 'light' : 'dark')
            }
          >
            {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            Switch theme
          </button>
        </div>
      </aside>

      {/* MAIN WORKSPACE - THIS STRUCTURE WAS MISSING */}
      <section className="workspace">

        {/* TOPBAR */}
        <header className="topbar">
          <div>
            <span className="eyebrow">SECURITY OPERATIONS CENTER</span>
            <h1>
              {nav.find(x => x[0] === page)?.[1] || 'EmailGuardian AI'}
            </h1>
          </div>

          <div className="topright">
            <span className={`live api-status ${apiStatus}`}>
              <i />
              {apiStatus === 'checking' && 'Checking backend...'}
              {apiStatus === 'connected' && 'Backend connected'}
              {apiStatus === 'disconnected' && 'Backend unavailable'}
            </span>

            <button
              className="primary smallbtn"
              onClick={() => setPage('scanner')}
            >
              <ScanSearch size={15} />
              New investigation
            </button>
          </div>
        </header>

        {/* DASHBOARD */}
        {page === 'dashboard' && (
          <>
            <div className="welcome">
              <div>
                <span className="eyebrow">BEYOND SPAM DETECTION</span>

                <h2>
                  Investigate threats.
                  <br />
                  <em>Understand the evidence.</em>
                </h2>

                <p>
                  Multi-signal email triage powered by machine learning,
                  cybersecurity indicators and explainable risk assessment.
                </p>

                <button
                  className="primary"
                  onClick={() => setPage('scanner')}
                >
                  Start investigation <span>→</span>
                </button>
              </div>

              <div className="heroorb">
                <ShieldCheck size={74} />
                <div className="orbit o1" />
                <div className="orbit o2" />
              </div>
            </div>

            <div className="stats">
              <div className="stat">
                <span>ML ENGINE</span>
                <b className={models?.ml.available ? 'good' : 'warn'}>
                  {models?.ml.available ? 'READY' : 'NOT READY'}
                </b>
                <small>Traditional classifier</small>
              </div>

              <div className="stat">
                <span>DEEP LEARNING</span>
                <b className={models?.deep_learning.available ? 'good' : 'warn'}>
                  {models?.deep_learning.available ? 'READY' : 'NOT TRAINED'}
                </b>
                <small>LSTM / BiLSTM / Transformer</small>
              </div>

              <div className="stat">
                <span>GENERATIVE AI</span>
                <b className={models?.llm.available ? 'good' : 'warn'}>
                  {models?.llm.available ? 'CONNECTED' : 'NOT CONFIGURED'}
                </b>
                <small>Evidence-grounded analyst</small>
              </div>

              <div className="stat">
                <span>INVESTIGATIONS</span>
                <b>{history.length}</b>
                <small>Saved to your account</small>
              </div>

              <div className="stat">
                <span>HIGH RISK</span>
                <b>{highRiskScans.length}</b>
                <small>Score ≥ 60</small>
              </div>

              <div className="stat">
                <span>CRITICAL</span>
                <b>{criticalScans.length}</b>
                <small>Score ≥ 80</small>
              </div>

              <div className="stat">
                <span>MALICIOUS MODEL FLAGS</span>
                <b>{maliciousPredictions}</b>
                <small>Classifier predictions</small>
              </div>
            </div>

            <div className="trendcard">
              <div>
                <span className="eyebrow">LAST 7 DAYS</span>
                <h3>Investigation activity</h3>
              </div>

              <div className="trendbars">
                {trendDays.map((x, i) => (
                  <div key={i}>
                    <span
                      style={{
                        height: `${Math.max(
                          4,
                          (x.count / trendMax) * 100
                        )}%`
                      }}
                    />
                    <small>{x.label}</small>
                    <b>{x.count}</b>
                  </div>
                ))}
              </div>
            </div>

            <div className="sectiontitle">
              <div>
                <span className="eyebrow">PLATFORM MODULES</span>
                <h3>Security intelligence stack</h3>
              </div>
            </div>

            <div className="modulegrid">
              <div className="module">
                <BrainCircuit />
                <b>ML & DL detection</b>
                <p>
                  Text classification with optional trained sequence and
                  Transformer models.
                </p>
              </div>

              <div className="module">
                <Activity />
                <b>GuardianRisk-X</b>
                <p>
                  Transparent fusion of available indicators, with
                  uncertainty and evidence.
                </p>
              </div>

              <div className="module">
                <AlertTriangle />
                <b>Threat intelligence</b>
                <p>
                  URL, sender, header, attachment and social-engineering triage.
                </p>
              </div>

              <div className="module">
                <FileText />
                <b>AI security analyst</b>
                <p>
                  Evidence-grounded explanations and safe recommended actions.
                </p>
              </div>
            </div>

            <div className="card recentcard">
              <div className="sectiontitle">
                <h3>Recent investigations</h3>
                <button onClick={() => setPage('history')}>
                  View history
                </button>
              </div>

              {history.slice(0, 5).map((x: any) => (
                <div className="historyrow" key={x.id}>
                  <div>
                    <b>#{x.id} · {x.subject || 'Untitled email'}</b>
                    <small>{x.created_at || 'Date unavailable'}</small>
                  </div>

                  <strong>
                    {x.result?.risk_level || 'Unknown'} ·{' '}
                    {x.result?.risk_score ?? '—'}/100
                  </strong>
                </div>
              ))}

              {!history.length && (
                <p className="muted">
                  Sign in and analyze emails to build your investigation dashboard.
                </p>
              )}
            </div>
          </>
        )}

        {/* EMAIL SCANNER */}
        {page === 'scanner' && (
          <div className="scanlayout">
            <div className="card">
              <div className="cardhead">
                <div>
                  <span className="eyebrow">EMAIL FORENSICS</span>
                  <h2>New investigation</h2>
                </div>
                <ScanSearch />
              </div>

              <label>
                Sender address
                <input
                  value={sender}
                  onChange={e => setSender(e.target.value)}
                  placeholder="sender@example.com"
                />
              </label>

              <label>
                Reply-To address
                <input
                  value={replyTo}
                  onChange={e => setReplyTo(e.target.value)}
                  placeholder="optional"
                />
              </label>

              <label>
                Subject
                <input
                  value={subject}
                  onChange={e => setSubject(e.target.value)}
                  placeholder="Email subject"
                />
              </label>

              <label>
                Email body
                <textarea
                  rows={9}
                  value={body}
                  onChange={e => setBody(e.target.value)}
                  placeholder="Paste the plain-text email content here…"
                />
              </label>

              <div className="or">OR UPLOAD AN EMAIL FILE</div>

              <label className="upload">
                <Upload />
                <span>
                  {file ? file.name : 'Choose .eml, .txt, .mbox or .csv'}
                </span>

                <input
                  type="file"
                  accept=".eml,.txt,.mbox,.csv"
                  onChange={e => setFile(e.target.files?.[0] || null)}
                />
              </label>

              {token &&
                (!file ||
                  ['eml', 'txt'].includes(
                    file.name.toLowerCase().split('.').pop() || ''
                  )) && (
                  <label className="checkline">
                    <input
                      type="checkbox"
                      checked={emailReputationConsent}
                      onChange={e =>
                        setEmailReputationConsent(e.target.checked)
                      }
                    />
                    I consent to sharing extracted URLs with configured
                    reputation providers as part of this investigation.
                  </label>
                )}

              <button
                className="primary full"
                disabled={busy || (!body.trim() && !file)}
                onClick={scan}
              >
                {busy ? 'Analyzing evidence…' : 'Run threat investigation →'}
              </button>

              {error && <p className="error">{error}</p>}

              <p className="notice">
                MBOX/CSV batch upload requires sign-in and queues up to 500
                records. Do not submit confidential emails unless you control
                the deployment and its data-retention policy.
              </p>
            </div>

            <div className="card resultcard">
              <span className="eyebrow">INVESTIGATION OUTPUT</span>
              <h2>Threat assessment</h2>

              {batchJob && !result ? (
                <div className="empty">
                  <Activity size={42} />
                  <p>Batch job {batchStatus}</p>
                  <small>Job ID: {batchJob}</small>

                  {batchResult && (
                    <pre className="batchresult">
                      {JSON.stringify(batchResult, null, 2)}
                    </pre>
                  )}
                </div>
              ) : !result ? (
                <div className="empty">
                  <ShieldCheck size={46} />
                  <p>Awaiting email evidence</p>
                  <small>
                    Submit an email to see risk signals and explanations.
                  </small>
                </div>
              ) : (
                <>
                  <div className="scorebox">
                    <strong>{result.risk_score}</strong>
                    <span>/100</span>
                    <b>{result.risk_level} risk</b>
                  </div>

                  <h3>{result.classification}</h3>

                  <p className="muted">
                    Uncertainty: {result.uncertainty}
                  </p>

                  <div className="sectiontitle">
                    <h3>Evidence indicators ({result.evidence.length})</h3>
                  </div>

                  {result.evidence.length ? (
                    result.evidence.map((x, i) => (
                      <div className="evidence" key={i}>
                        <b>{x.indicator.replace(/_/g, ' ')}</b>
                        <small>{x.category} · {x.severity}</small>
                        <p>{x.detail}</p>
                      </div>
                    ))
                  ) : (
                    <p className="muted">
                      No strong indicators detected. This does not establish safety.
                    </p>
                  )}

                  {(result.components?.attachments ?? []).length > 0 && (
                    <>
                      <h3>Attachment static inspection</h3>

                      <p className="muted">
                        Files are not executed or uploaded. Hash lookup shares
                        only the SHA-256 value with VirusTotal.
                      </p>

                      {token && (
                        <label className="checkline">
                          <input
                            type="checkbox"
                            checked={hashConsent}
                            onChange={e => setHashConsent(e.target.checked)}
                          />
                          I consent to external SHA-256 reputation lookup.
                        </label>
                      )}

                      {(result.components?.attachments ?? []).map(
                        (a: any, i: number) => (
                          <div className="evidence" key={i}>
                            <b>{a.filename}</b>
                            <small>{a.detected_type} · {a.risk}</small>

                            {a.sha256 ? (
                              <>
                                <p>SHA-256: {a.sha256}</p>

                                <button
                                  disabled={!token || !hashConsent}
                                  onClick={() => lookupAttachmentHash(a.sha256)}
                                >
                                  Check hash with VirusTotal
                                </button>

                                {hashResults[a.sha256] && (
                                  <pre className="batchresult">
                                    {JSON.stringify(
                                      hashResults[a.sha256],
                                      null,
                                      2
                                    )}
                                  </pre>
                                )}
                              </>
                            ) : (
                              <p>
                                Hash unavailable because static inspection
                                stopped at the size limit.
                              </p>
                            )}

                            <p>
                              {(a.findings || []).join(', ') ||
                                'No static indicator found; this is not a malware scan.'}
                            </p>
                          </div>
                        )
                      )}
                    </>
                  )}

                  <h3>Recommended actions</h3>

                  <ul>
                    {result.recommendations.map((x, i) => (
                      <li key={i}>{x}</li>
                    ))}
                  </ul>

                  <h3>Explainable model features</h3>

                  {result.xai?.available &&
                  result.xai.top_features?.length ? (
                    <div className="featurechips">
                      {result.xai.top_features.map((x, i) => (
                        <span key={i}>
                          {x.feature}{' '}
                          <small>
                            {x.contribution !== undefined
                              ? x.contribution.toFixed(3)
                              : x.importance?.toFixed(3)}
                          </small>
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="muted">
                      No trained model attribution is available for this investigation.
                    </p>
                  )}

                  <h3>AI security analyst</h3>

                  <p>
                    {aiGenerated?.result?.summary ||
                      result.ai_explanation?.summary ||
                      'Evidence-based fallback explanation.'}
                  </p>

                  {aiGenerated?.result?.techniques?.length > 0 && (
                    <ul>
                      {aiGenerated.result.techniques.map(
                        (x: string, i: number) => (
                          <li key={i}>{x}</li>
                        )
                      )}
                    </ul>
                  )}

                  {aiGenerated?.mode === 'deterministic_fallback' && (
                    <p className="notice">
                      LLM is not configured or unavailable; showing deterministic fallback.
                    </p>
                  )}

                  <button onClick={generateAI} disabled={aiBusy || !token}>
                    {aiBusy ? 'Generating…' : 'Generate AI explanation'}
                  </button>

                  <p className="muted">
                    Sends redacted structured findings to the configured LLM;
                    raw email body is not sent by this action.
                  </p>

                  <div className="feedback">
                    <span>Was this assessment useful?</span>

                    <div>
                      <button onClick={() => sendFeedback('phishing')}>
                        Report threat
                      </button>

                      <button onClick={() => sendFeedback('legitimate')}>
                        Mark legitimate
                      </button>

                      <button onClick={() => sendFeedback('review')}>
                        Needs review
                      </button>
                    </div>

                    <input
                      value={feedback}
                      onChange={e => setFeedback(e.target.value)}
                      placeholder="Optional review note"
                    />
                  </div>

                  <p className="notice">
                    {result.methodology?.calibrated === false
                      ? 'GuardianRisk-X is not calibrated.'
                      : 'Review the methodology and limitations.'}{' '}
                    Scores are triage indicators, not probabilities.
                  </p>
                </>
              )}
            </div>
          </div>
        )}

        {/* MODELS */}
        {page === 'models' && (
          <div className="card">
            <span className="eyebrow">MODEL REGISTRY</span>
            <h2>AI engines & integrations</h2>

            <div className="modelrows">
              {[
                [
                  'Machine learning',
                  models?.ml.available ? 'Available' : 'Not available',
                  models?.ml.label_mode || 'Train using an email dataset'
                ],
                [
                  'Deep learning',
                  models?.deep_learning.available ? 'Available' : 'Not trained',
                  'LSTM / BiLSTM / DistilBERT'
                ],
                [
                  'Generative AI',
                  models?.llm.available ? 'Connected' : 'Not configured',
                  'Set LLM_API_KEY, LLM_BASE_URL and LLM_MODEL'
                ],
                [
                  'VirusTotal',
                  models?.threat_feeds.virustotal ? 'Configured' : 'Not configured',
                  'Set VIRUSTOTAL_API_KEY'
                ],
                [
                  'URLhaus',
                  models?.threat_feeds.urlhaus ? 'Configured' : 'Not configured',
                  'Set URLHAUS_AUTH_KEY'
                ],
                [
                  'Google Safe Browsing',
                  models?.threat_feeds.google_safe_browsing ? 'Configured' : 'Not configured',
                  'Non-commercial use only'
                ],
                [
                  'Google Web Risk',
                  models?.threat_feeds.google_webrisk ? 'Configured' : 'Not configured',
                  'Recommended for commercial use'
                ],
                [
                  'urlscan.io sandbox',
                  models?.threat_feeds.urlscan ? 'Configured' : 'Not configured',
                  'Opt-in private remote sandbox; set URLSCAN_API_KEY'
                ]
              ].map(row => (
                <div className="modelrow" key={row[0]}>
                  <div>
                    <b>{row[0]}</b>
                    <small>{row[2]}</small>
                  </div>

                  <span
                    className={
                      row[1].includes('Available') ||
                      row[1] === 'Connected' ||
                      row[1] === 'Configured'
                        ? 'good'
                        : 'warn'
                    }
                  >
                    {row[1]}
                  </span>
                </div>
              ))}
            </div>

            {modelMetrics?.results && (
              <>
                <h3>Held-out model comparison</h3>

                <div className="tablewrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Model</th>
                        <th>Malicious F1</th>
                        <th>PR-AUC</th>
                        <th>FPR</th>
                        <th>Latency ms</th>
                      </tr>
                    </thead>

                    <tbody>
                      {modelMetrics.results.map((m: any) => (
                        <tr key={m.model}>
                          <td>{m.model}</td>
                          <td>{Number(m.malicious_f1).toFixed(3)}</td>
                          <td>{Number(m.pr_auc).toFixed(3)}</td>
                          <td>{Number(m.false_positive_rate).toFixed(3)}</td>
                          <td>
                            {Number(m.avg_inference_ms_per_email).toFixed(2)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <p className="notice">
                  Split: {modelMetrics.split_strategy}. Metrics describe only
                  the dataset and evaluation split recorded in the model report.
                </p>
              </>
            )}

            <p className="notice">
              Configuration status is not a guarantee of provider availability,
              detection quality or model validation.
            </p>
          </div>
        )}

        {/* HISTORY */}
        {page === 'history' && (
          <div className="card">
            <span className="eyebrow">AUDIT TRAIL</span>
            <h2>Previous investigations</h2>

            {!token ? (
              <p className="muted">
                Sign in to view your saved investigation history.
              </p>
            ) : history.length === 0 ? (
              <p className="muted">No saved investigations yet.</p>
            ) : (
              history.map(row => (
                <div className="historyrow" key={row.id}>
                  <div>
                    <b>#{row.id} · {row.subject || 'Untitled email'}</b>
                    <small>{row.created_at || 'Date unavailable'}</small>
                  </div>

                  <strong>
                    {row.result?.risk_level || 'Unknown'} ·{' '}
                    {row.result?.risk_score ?? '—'}/100
                  </strong>

                  <div>
                    <button onClick={() => downloadReport(row.id)}>
                      Download report
                    </button>{' '}
                    <button onClick={() => deleteScan(row.id)}>
                      Delete
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* THREAT INTELLIGENCE */}
        {page === 'threats' && (
          <div className="card">
            <span className="eyebrow">URL REPUTATION & SANDBOX</span>
            <h2>Investigate a suspicious URL</h2>

            <label>
              URL
              <input
                value={urlInput}
                onChange={e => setUrlInput(e.target.value)}
                placeholder="https://example.com/login"
              />
            </label>

            {token && (
              <label className="checkline">
                <input
                  type="checkbox"
                  checked={reputationConsent}
                  onChange={e => setReputationConsent(e.target.checked)}
                />
                I consent to sending this URL to configured reputation providers
                (VirusTotal, Google and URLhaus).
              </label>
            )}

            <button
              className="primary"
              disabled={urlBusy || !urlInput.trim()}
              onClick={investigateUrl}
            >
              {urlBusy ? 'Checking…' : 'Analyze URL'}
            </button>

            {error && <p className="error">{error}</p>}

            {urlResult && (
              <div className="urlresult">
                <h3>Structural analysis</h3>

                <pre>{JSON.stringify(urlResult, null, 2)}</pre>

                <p className="notice">
                  Structural checks run locally. External reputation checks
                  run only when you sign in and select the consent checkbox
                  above; the submitted URL is shared with configured providers.
                </p>

                {token && (
                  <>
                    <label className="checkline">
                      <input
                        type="checkbox"
                        checked={urlConsent}
                        onChange={e => setUrlConsent(e.target.checked)}
                      />
                      I consent to sending this URL to urlscan.io
                      (private visibility).
                    </label>

                    <button
                      onClick={submitUrlSandbox}
                      disabled={!urlConsent}
                    >
                      Submit to private remote sandbox
                    </button>
                  </>
                )}
              </div>
            )}
          </div>
        )}

        {/* CAMPAIGNS */}
        {page === 'campaigns' && (
          <div className="card">
            <span className="eyebrow">CAMPAIGN CORRELATION</span>
            <h2>Group related suspicious messages</h2>

            <p className="muted">
              Paste a JSON array of objects containing subject and body.
              Similarity clustering is exploratory, not proof that messages
              belong to the same attacker.
            </p>

            <textarea
              rows={9}
              value={campaignInput}
              onChange={e => setCampaignInput(e.target.value)}
            />

            <button
              className="primary"
              disabled={!token}
              onClick={analyzeCampaigns}
            >
              Cluster messages
            </button>

            {!token && (
              <p className="notice">
                Sign in to use campaign analysis.
              </p>
            )}

            {campaignResult && (
              <pre className="batchresult">
                {JSON.stringify(campaignResult, null, 2)}
              </pre>
            )}

            {error && <p className="error">{error}</p>}
          </div>
        )}

        {/* REPORTS */}
        {page === 'reports' && (
          <div className="card">
            <span className="eyebrow">INVESTIGATION EXPORTS</span>
            <h2>Reports</h2>

            {!token ? (
              <p className="muted">Sign in to access your reports.</p>
            ) : history.length === 0 ? (
              <p className="muted">No saved reports yet.</p>
            ) : (
              history.map(row => (
                <div className="historyrow" key={row.id}>
                  <div>
                    <b>#{row.id} · {row.subject || 'Untitled email'}</b>
                    <small>{row.created_at || 'Date unavailable'}</small>
                  </div>

                  <div>
                    <button onClick={() => downloadReport(row.id)}>
                      JSON
                    </button>{' '}

                    <button
                      onClick={async () => {
                        const r = await fetch(
                          `${API}/reports/${row.id}?format=csv`,
                          { headers: headers() }
                        );

                        if (r.ok) {
                          const u = URL.createObjectURL(await r.blob());
                          const a = document.createElement('a');

                          a.href = u;
                          a.download = `emailguardian-report-${row.id}.csv`;
                          a.click();

                          URL.revokeObjectURL(u);
                        }
                      }}
                    >
                      CSV
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* FEEDBACK */}
        {page === 'feedback' && (
          <div className="card">
            <span className="eyebrow">HUMAN-IN-THE-LOOP</span>
            <h2>Review and feedback</h2>

            {!token ? (
              <p className="muted">Sign in to submit feedback.</p>
            ) : (
              <>
                <label>
                  Label
                  <select
                    value={feedbackLabel}
                    onChange={e => setFeedbackLabel(e.target.value)}
                  >
                    <option value="review">Needs review</option>
                    <option value="phishing">Phishing</option>
                    <option value="spam">Spam</option>
                    <option value="legitimate">Legitimate</option>
                    <option value="bec">BEC</option>
                    <option value="ham">Ham</option>
                  </select>
                </label>

                <label>
                  Review note
                  <textarea
                    rows={4}
                    value={feedback}
                    onChange={e => setFeedback(e.target.value)}
                    placeholder="Explain why the label should be reviewed…"
                  />
                </label>

                <button
                  className="primary"
                  onClick={submitManualFeedback}
                >
                  Submit for human review
                </button>

                <h3>Your submitted feedback</h3>

                {myFeedback.map(x => (
                  <div className="historyrow" key={x.id}>
                    <div>
                      <b>{x.label}</b>
                      <small>{x.comment || 'No comment'}</small>
                    </div>
                    <span>{x.status}</span>
                  </div>
                ))}
              </>
            )}
          </div>
        )}

        {/* ADMIN */}
        {page === 'admin' && role === 'admin' && (
          <div className="card">
            <span className="eyebrow">ADMINISTRATION</span>
            <h2>Review console</h2>

            <h3>Feedback queue</h3>

            {adminFeedback.map(x => (
              <div className="historyrow" key={x.id}>
                <div>
                  <b>#{x.id} · {x.label}</b>
                  <small>
                    {x.comment || 'No comment'} · {x.status}
                  </small>
                </div>

                <div>
                  <button
                    onClick={() =>
                      reviewFeedback(x.id, 'approved_for_dataset')
                    }
                  >
                    Approve label
                  </button>{' '}

                  <button
                    onClick={() => reviewFeedback(x.id, 'rejected')}
                  >
                    Reject
                  </button>
                </div>
              </div>
            ))}

            <h3>Model registry</h3>

            <pre className="batchresult">
              {JSON.stringify(registry, null, 2)}
            </pre>

            <h3>Active-learning candidates</h3>

            <pre className="batchresult">
              {JSON.stringify(candidates, null, 2)}
            </pre>

            <p className="notice">
              Feedback approval does not retrain or deploy a model.
              Model registration and promotion remain separate,
              explicit admin operations.
            </p>
          </div>
        )}

        {/* SETTINGS */}
        {page === 'settings' && (
          <div className="card">
            <span className="eyebrow">PREFERENCES & SECURITY</span>
            <h2>Settings</h2>

            <div className="settingrow">
              <div>
                <b>Session</b>
                <small>
                  {token
                    ? `Signed in as ${email}`
                    : 'You are using the demo scanner.'}
                </small>
              </div>

              {token ? (
                <button onClick={logout}>Sign out</button>
              ) : (
                <button onClick={() => setAuthOpen(true)}>
                  Sign in / Create account
                </button>
              )}
            </div>

            <div className="settingrow">
              <div>
                <b>Theme</b>
                <small>Choose the interface appearance.</small>
              </div>

              <button
                onClick={() =>
                  setTheme(theme === 'dark' ? 'light' : 'dark')
                }
              >
                Switch to {theme === 'dark' ? 'light' : 'dark'}
              </button>
            </div>

            {token && (
              <div className="settingrow dangerrow">
                <div>
                  <b>Delete account</b>
                  <small>
                    Permanently remove your account and stored investigations.
                  </small>
                </div>

                <button onClick={deleteAccount}>
                  Delete account
                </button>
              </div>
            )}

            <div className="settingrow">
              <div>
                <b>API endpoint</b>
                <small>{API}</small>
              </div>

              <span className="good">Configured</span>
            </div>

            <p className="notice">
              Before public deployment, configure HTTPS, strict CORS,
              persistent storage, retention controls, backups, monitoring
              and production-grade rate limiting.
            </p>
          </div>
        )}

        {/* FOOTER */}
        <footer>
          EMAILGUARDIAN AI · GUARDIANRISK-X · Evidence-based triage,
          not a guarantee of safety.
        </footer>

      </section>

      {/* AUTHENTICATION MODAL */}
      {authOpen && (
        <div className="modalback">
          <div className="modal">
            <button
              className="close"
              onClick={() => setAuthOpen(false)}
            >
              ×
            </button>

            <span className="eyebrow">SECURE ACCOUNT</span>

            <h2>
              {authMode === 'login' ? 'Welcome back' : 'Create account'}
            </h2>

            <label>
              Email address
              <input
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                placeholder="you@example.com"
              />
            </label>

            <label>
              Password (12+ characters)
              <input
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                placeholder="At least 12 characters"
              />
            </label>

            {error && <p className="error">{error}</p>}

            <button
              className="primary full"
              disabled={busy || !email || password.length < 12}
              onClick={auth}
            >
              {busy
                ? 'Please wait…'
                : authMode === 'login'
                  ? 'Sign in'
                  : 'Create account'}
            </button>

            <p className="muted center">
              {authMode === 'login'
                ? 'New to EmailGuardian?'
                : 'Already registered?'}{' '}

              <button
                className="textbtn"
                onClick={() =>
                  setAuthMode(
                    authMode === 'login' ? 'register' : 'login'
                  )
                }
              >
                {authMode === 'login' ? 'Create account' : 'Sign in'}
              </button>
            </p>
          </div>
        </div>
      )}

    </main>
  );
}