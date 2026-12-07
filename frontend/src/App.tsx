
import { useEffect, useState, type FormEvent } from 'react'
import {
  ShieldCheck,
  LayoutDashboard,
  FolderGit2,
  ScanSearch,
  Bug,
  ChartNoAxesCombined,
  ClipboardCheck,
  Settings,
  Bell,
  ChevronDown,
  Search,
  Plus,
  ArrowUpRight,
  Activity,
  CircleHelp,
  RefreshCw,
  X,
  GitBranch,
  CalendarDays,
} from 'lucide-react'

import {
  getRepositories,
  createRepository,
  updateRepositoryRiskContext,
  type Repository,
  type RepositoryRiskContextUpdate,
} from './services/repositories'

import {
  getVulnerabilities,
  getVulnerabilityDetails,
  getVulnerabilitySummary,
  type Vulnerability,
  type VulnerabilityDetails,
  type VulnerabilitySummary,
} from './services/vulnerabilities'

import {
  createScan,
  getRepositoryScans,
  getScanFindings,
  updateFindingExploitability,
  type Scan,
  type Finding,
  type Exploitability,
} from './services/scans'

import './App.css'

const navigation = [
  { name: 'Overview', icon: LayoutDashboard },
  { name: 'Repositories', icon: FolderGit2 },
  { name: 'Scans', icon: ScanSearch },
  { name: 'Findings', icon: Bug },
  { name: 'Vulnerabilities', icon: ShieldCheck },
  { name: 'Risk Analytics', icon: ChartNoAxesCombined },
  { name: 'Remediation', icon: ClipboardCheck },
]

function App() {
  const [activePage, setActivePage] = useState('Overview')

  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([])
  const [vulnerabilitySummary, setVulnerabilitySummary] =
    useState<VulnerabilitySummary | null>(null)
  const [vulnerabilitiesLoading, setVulnerabilitiesLoading] = useState(false)
  const [vulnerabilitiesError, setVulnerabilitiesError] = useState('')
  const [selectedVulnerability, setSelectedVulnerability] =
    useState<VulnerabilityDetails | null>(null)

  const [vulnerabilityDetailsLoading, setVulnerabilityDetailsLoading] =
    useState(false)

  const [vulnerabilityDetailsError, setVulnerabilityDetailsError] =
    useState('')

  // Repository state
  const [repositories, setRepositories] = useState<Repository[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [success, setSuccess] = useState('')

  const [name, setName] = useState('')
  const [localPath, setLocalPath] = useState('')
  const [description, setDescription] = useState('')

  // Repository risk-context state
  const [savingRiskContextId, setSavingRiskContextId] = useState<number | null>(null)
  const [riskContextMessage, setRiskContextMessage] = useState('')
  const [riskContextError, setRiskContextError] = useState('')

  // Scan state
  const [selectedRepositoryId, setSelectedRepositoryId] = useState('')
  const [selectedScanner, setSelectedScanner] = useState<'semgrep' | 'trivy'>('semgrep')
  const selectedRepository = repositories.find(
    (repo) => String(repo.id) === selectedRepositoryId,
  )
  const [scanLoading, setScanLoading] = useState(false)
  const [scanError, setScanError] = useState('')
  const [latestScan, setLatestScan] = useState<Scan | null>(null)
  const [scanFindings, setScanFindings] = useState<Finding[]>([])
  // Scan history state
  const [scanHistory, setScanHistory] = useState<Scan[]>([])
  const [recentScans, setRecentScans] = useState<Scan[]>([])
  const [recentScansLoading, setRecentScansLoading] = useState(false)
  const [recentScansError, setRecentScansError] = useState('')
  const [selectedScanId, setSelectedScanId] = useState('')
  const [historyLoading, setHistoryLoading] = useState(false)

  // Selected finding state
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null)

  // Exploitability assessment state
  const [selectedExploitability, setSelectedExploitability] =
    useState<Exploitability | ''>('')
  const [savingAssessment, setSavingAssessment] = useState(false)
  const [assessmentMessage, setAssessmentMessage] = useState('')
  const [assessmentError, setAssessmentError] = useState('')



  async function loadRepositories() {
    setLoading(true)
    setError('')

    try {
      const data = await getRepositories()
      setRepositories(data)
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load repositories.',
      )
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (
      activePage === 'Overview' ||
      activePage === 'Repositories' ||
      activePage === 'Scans'
    ) {
      void loadRepositories()
    }
  }, [activePage])

  useEffect(() => {
    if (activePage !== 'Vulnerabilities') {
      setVulnerabilities([])
      return
    }

    let cancelled = false

    async function loadVulnerabilities() {
      setVulnerabilitiesLoading(true)
      setVulnerabilitiesError('')

      try {
        const result = await getVulnerabilities()

        if (!cancelled) {
          setVulnerabilities(result)
        }
      } catch (err) {
        if (!cancelled) {
          setVulnerabilitiesError(
            err instanceof Error
              ? err.message
              : 'Unable to load vulnerabilities.'
          )
        }
      } finally {
        if (!cancelled) setVulnerabilitiesLoading(false)
      }
    }

    void loadVulnerabilities()

    return () => {
      cancelled = true
    }
  }, [activePage])
  useEffect(() => {
    if (activePage !== 'Overview') {
      return
    }

    let cancelled = false

    async function loadVulnerabilitySummary() {
      try {
        const result = await getVulnerabilitySummary()

        if (!cancelled) {
          setVulnerabilitySummary(result)
        }
      } catch (err) {
        if (!cancelled) {
          console.error('Unable to load vulnerability summary:', err)
        }
      }
    }

    void loadVulnerabilitySummary()

    return () => {
      cancelled = true
    }
  }, [activePage])

  useEffect(() => {
    if (activePage !== 'Overview') {
      return
    }

    let cancelled = false

    async function loadRecentScans() {
      setRecentScansLoading(true)
      setRecentScansError('')

      try {
        const scanResults = await Promise.all(
          repositories.map((repo) => getRepositoryScans(repo.id))
        )

        if (cancelled) return

        const allScans = scanResults
          .flat()
          .sort(
            (a, b) =>
              new Date(b.started_at).getTime() -
              new Date(a.started_at).getTime()
          )
          .slice(0, 5)

        setRecentScans(allScans)
      } catch (err) {
        if (!cancelled) {
          setRecentScansError(
            err instanceof Error
              ? err.message
              : 'Unable to load recent scans.'
          )
        }
      } finally {
        if (!cancelled) {
          setRecentScansLoading(false)
        }
      }
    }

    void loadRecentScans()

    return () => {
      cancelled = true
    }
  }, [activePage, repositories])


  useEffect(() => {
    if (!selectedRepositoryId || activePage !== 'Scans') {
      setScanHistory([])
      setSelectedScanId('')
      setLatestScan(null)
      setScanFindings([])
      setSelectedFinding(null)
      return
    }

    let cancelled = false

    async function loadScanHistory() {
      setHistoryLoading(true)
      setScanError('')

      try {
        const repositoryId = Number(selectedRepositoryId)
        const scans = await getRepositoryScans(repositoryId)

        if (cancelled) return

        setScanHistory(scans)

        const mostRecentCompletedScan = scans.find(
          (scan) => scan.status === 'COMPLETED',
        )

        if (!mostRecentCompletedScan) {
          setLatestScan(null)
          setSelectedScanId('')
          setScanFindings([])
          return
        }

        setSelectedScanId(String(mostRecentCompletedScan.id))
        setLatestScan(mostRecentCompletedScan)

        const result = await getScanFindings(
          repositoryId,
          mostRecentCompletedScan.id,
        )

        if (cancelled) return
        setScanFindings(result.findings)
      } catch (err) {
        if (!cancelled) {
          setScanError(
            err instanceof Error
              ? err.message
              : 'Unable to load scan history.',
          )
        }
      } finally {
        if (!cancelled) setHistoryLoading(false)
      }
    }

    void loadScanHistory()

    return () => {
      cancelled = true
    }
  }, [selectedRepositoryId, activePage])


  async function handleCreateRepository(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitting(true)
    setError('')
    setSuccess('')

    try {
      const newRepository = await createRepository({
        name: name.trim(),
        local_path: localPath.trim(),
        description: description.trim() || null,
      })

      setRepositories((current) => [...current, newRepository])
      setName('')
      setLocalPath('')
      setDescription('')
      setShowForm(false)
      setSuccess(`"${newRepository.name}" was registered successfully.`)
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to register repository.',
      )
    } finally {
      setSubmitting(false)
    }
  }

  function handleRiskContextChange(
    repositoryId: number,
    field: 'exposure' | 'business_impact',
    value: string,
  ) {
    setRepositories((current) =>
      current.map((repository) =>
        repository.id === repositoryId
          ? {
            ...repository,
            [field]: value || null,
          }
          : repository,
      ),
    )

    setRiskContextMessage('')
    setRiskContextError('')
  }

  async function handleSaveRiskContext(repository: Repository) {
    if (!repository.exposure && !repository.business_impact) {
      setRiskContextError(
        'Please select at least one risk context field before saving.',
      )
      setRiskContextMessage('')
      return
    }

    setSavingRiskContextId(repository.id)
    setRiskContextMessage('')
    setRiskContextError('')

    try {
      const payload: RepositoryRiskContextUpdate = {}
      if (repository.exposure) payload.exposure = repository.exposure
      if (repository.business_impact) {
        payload.business_impact = repository.business_impact
      }

      const updatedRepository = await updateRepositoryRiskContext(
        repository.id,
        payload,
      )

      setRepositories((current) =>
        current.map((item) =>
          item.id === updatedRepository.id ? updatedRepository : item,
        ),
      )

      // Refresh findings if a scan is currently active for this repository
      if (
        selectedRepositoryId &&
        Number(selectedRepositoryId) === updatedRepository.id &&
        selectedScanId
      ) {
        try {
          const findingsResult = await getScanFindings(
            updatedRepository.id,
            Number(selectedScanId),
          )
          setScanFindings(findingsResult.findings)

          if (selectedFinding) {
            const refreshed = findingsResult.findings.find(
              (f) => f.id === selectedFinding.id,
            )
            if (refreshed) {
              setSelectedFinding(refreshed)
            }
          }
        } catch {
          // If findings refresh fails, the repository update itself still succeeded
        }
      }

      setRiskContextMessage(
        `Risk context saved for "${updatedRepository.name}". Recalculated finding risk scores have been refreshed.`,
      )
    } catch (err) {
      setRiskContextError(
        err instanceof Error
          ? err.message
          : 'Unable to save repository risk context.',
      )
    } finally {
      setSavingRiskContextId(null)
    }
  }

  async function handleSelectScan(scanId: string) {
    setSelectedScanId(scanId)
    setSelectedFinding(null)
    setAssessmentMessage('')
    setAssessmentError('')
    setScanError('')

    if (!scanId || !selectedRepositoryId) {
      setLatestScan(null)
      setScanFindings([])
      return
    }

    const scan = scanHistory.find(
      (item) => item.id === Number(scanId),
    )

    if (!scan) {
      setScanError('The selected scan could not be found.')
      return
    }

    setLatestScan(scan)
    setScanFindings([])
    setHistoryLoading(true)

    try {
      const result = await getScanFindings(
        Number(selectedRepositoryId),
        scan.id,
      )
      setScanFindings(result.findings)
    } catch (err) {
      setScanError(
        err instanceof Error
          ? err.message
          : 'Unable to load scan findings.',
      )
    } finally {
      setHistoryLoading(false)
    }
  }

  async function handleStartScan() {
    if (!selectedRepositoryId) {
      setScanError('Please select a repository first.')
      return
    }

    setScanLoading(true)
    setScanError('')
    setLatestScan(null)
    setScanFindings([])
    setSelectedFinding(null)
    setAssessmentMessage('')
    setAssessmentError('')

    try {
      const repositoryId = Number(selectedRepositoryId)

      const scan = await createScan(repositoryId, selectedScanner)

      setLatestScan(scan)
      setScanHistory((current) => [
        scan,
        ...current.filter((item) => item.id !== scan.id),
      ])
      setSelectedScanId(String(scan.id))

      const result = await getScanFindings(repositoryId, scan.id)
      setScanFindings(result.findings)
    } catch (err) {
      setScanError(
        err instanceof Error ? err.message : 'Unable to complete the scan.',
      )
    } finally {
      setScanLoading(false)
    }
  }

  function handleSelectFinding(finding: Finding) {
    setSelectedFinding(finding)
    setSelectedExploitability(finding.exploitability || '')
    setAssessmentMessage('')
    setAssessmentError('')
  }

  async function handleSaveExploitability() {
    if (!selectedFinding) {
      return
    }

    if (!selectedExploitability) {
      setAssessmentError('Please select an exploitability level.')
      setAssessmentMessage('')
      return
    }

    setSavingAssessment(true)
    setAssessmentError('')
    setAssessmentMessage('')

    try {
      const updatedAssessment = await updateFindingExploitability(
        selectedFinding.id,
        selectedExploitability,
      )

      setSelectedFinding((current) =>
        current ? { ...current, ...updatedAssessment } : current,
      )

      setScanFindings((current) =>
        current.map((finding) =>
          finding.id === updatedAssessment.id
            ? { ...finding, ...updatedAssessment }
            : finding,
        ),
      )

      setAssessmentMessage('Exploitability assessment saved successfully.')
    } catch (err) {
      setAssessmentError(
        err instanceof Error
          ? err.message
          : 'Unable to save exploitability assessment.',
      )
    } finally {
      setSavingAssessment(false)
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={23} />
          </div>
          <span>VulnPilot</span>
        </div>

        <div className="workspace-label">WORKSPACE</div>

        <nav className="navigation">
          {navigation.map(({ name, icon: Icon }) => (
            <button
              key={name}
              className={`nav-item ${activePage === name ? 'active' : ''}`}
              onClick={() => {
                setActivePage(name)
                setError('')
                setSuccess('')
                setScanError('')
                setSelectedFinding(null)
                setAssessmentMessage('')
                setAssessmentError('')
                setRiskContextError('')
                setRiskContextMessage('')
              }}
            >
              <Icon size={18} strokeWidth={1.8} />
              <span>{name}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <button
            className={`nav-item ${activePage === 'Settings' ? 'active' : ''}`}
            onClick={() => {
              setActivePage('Settings')
              setSelectedFinding(null)
            }}
          >
            <Settings size={18} />
            <span>Settings</span>
          </button>

          <div className="help-card">
            <CircleHelp size={19} />
            <div>
              <strong>Need help?</strong>
              <p>VulnPilot workspace</p>
            </div>
          </div>

          <div className="profile">
            <div className="avatar">S</div>
            <div className="profile-info">
              <strong>Workspace User</strong>
              <span>Security Analyst</span>
            </div>
            <ChevronDown size={16} />
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            Workspace <span>/</span> <strong>{activePage}</strong>
          </div>

          <div className="topbar-actions">
            <div className="search-box">
              <Search size={16} />
              <span>Search</span>
              <kbd>⌘ K</kbd>
            </div>

            <button className="icon-button" aria-label="Notifications">
              <Bell size={19} />
            </button>

            <div className="top-avatar">S</div>
          </div>
        </header>

        <div className="page-content">
          {/* OVERVIEW PAGE */}

          {activePage === 'Overview' && (
            <>
              <div className="page-heading">
                <div>
                  <div className="eyebrow">SECURITY WORKSPACE</div>
                  <h1>Security Overview</h1>
                  <p>
                    Monitor vulnerabilities, assess risk, and track remediation
                    across your repositories.
                  </p>
                </div>

                <button
                  className="primary-button"
                  onClick={() => setActivePage('Repositories')}
                >
                  <Plus size={17} />
                  Add Repository
                </button>
              </div>

              <div className="connection-banner">
                <div className="connection-icon">
                  <Activity size={19} />
                </div>
                <div>
                  <strong>Backend integration in progress</strong>
                  <p>
                    Repository management and security scanning are connected
                    to your backend.
                  </p>
                </div>
              </div>

              <section className="section">
                <div className="section-heading">
                  <div>
                    <h2>Security posture</h2>
                    <p>Key metrics from your application security workspace</p>
                  </div>
                </div>

                <div className="metric-grid">
                  {[
                    {
                      title: 'Repositories',
                      value: repositories.length,
                      note: 'Registered projects',
                      icon: FolderGit2,
                    },
                    {
                      title: 'Open Vulnerabilities',
                      value: vulnerabilitySummary?.open ?? '—',
                      note: 'Unresolved vulnerabilities',
                      icon: Bug,
                    },
                    {
                      title: 'Critical Findings',
                      value: vulnerabilitySummary?.critical ?? '—',
                      note: 'Require urgent attention',
                      icon: Activity,
                    },
                    {
                      title: 'Verified Fixes',
                      value: vulnerabilitySummary?.verified_resolved ?? '—',
                      note: 'Confirmed through rescanning',
                      icon: ShieldCheck,
                    },
                  ].map(({ title, value, note, icon: Icon }) => (
                    <div className="metric-card" key={title}>
                      <div className="metric-top">
                        <span>{title}</span>
                        <Icon size={19} />
                      </div>
                      <div className="metric-value">{value}</div>
                      <div className="metric-note">{note}</div>
                    </div>
                  ))}
                </div>
              </section>
              <section className="section">
                <div className="section-heading">
                  <div>
                    <h2>Risk Distribution</h2>
                    <p>Breakdown of open vulnerabilities by risk level</p>
                  </div>
                </div>

                <div className="risk-distribution">
                  {[
                    { title: 'Critical', value: vulnerabilitySummary?.critical ?? 0 },
                    { title: 'High', value: vulnerabilitySummary?.high ?? 0 },
                    { title: 'Medium', value: vulnerabilitySummary?.medium ?? 0 },
                    { title: 'Low', value: vulnerabilitySummary?.low ?? 0 },
                  ].map(({ title, value }) => {
                    const total = vulnerabilitySummary?.open ?? 0
                    const percentage = total > 0 ? (value / total) * 100 : 0

                    return (
                      <div className="risk-row" key={title}>
                        <div className="risk-row-heading">
                          <span>{title}</span>
                          <span>{value} ({percentage.toFixed(0)}%)</span>
                        </div>

                        <div className="risk-bar-track">
                          <div
                            className={`risk-bar-fill risk-${title.toLowerCase()}`}
                            style={{ width: `${percentage}%` }}
                          />
                        </div>
                      </div>
                    )
                  })}
                </div>
              </section>
              <section className="section">
                <div className="section-heading">
                  <div>
                    <h2>Recent Scan Activity</h2>
                    <p>Latest security scans across your repositories</p>
                  </div>
                </div>

                {recentScansLoading ? (
                  <p>Loading recent scans...</p>
                ) : recentScansError ? (
                  <p>{recentScansError}</p>
                ) : recentScans.length === 0 ? (
                  <p>No scans available yet. Start a scan to see activity here.</p>
                ) : (
                  <div className="metric-grid">
                    {recentScans.map((scan) => {
                      const repository = repositories.find(
                        (repo) => repo.id === scan.repository_id
                      )

                      return (
                        <div className="metric-card" key={scan.id}>
                          <div className="metric-top">
                            <span>{repository?.name ?? `Repository #${scan.repository_id}`}</span>
                            <ScanSearch size={19} />
                          </div>

                          <div className="metric-value">
                            {scan.findings_count} Findings
                          </div>

                          <div className="metric-note">
                            {scan.scanner_name} · {scan.status}
                          </div>

                          <div className="metric-note">
                            {new Date(scan.started_at).toLocaleString()}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </section>
              <section className="section">
                <div className="section-heading">
                  <div>
                    <h2>Get started</h2>
                    <p>Begin securing your application repositories</p>
                  </div>
                </div>

                <div className="getting-started-card">
                  <div className="getting-started-icon">
                    <FolderGit2 size={23} />
                  </div>
                  <div className="getting-started-content">
                    <h3>Register your first repository</h3>
                    <p>
                      Add an authorised local repository to begin scanning
                      its source code for security vulnerabilities.
                    </p>
                    <button
                      className="text-button"
                      onClick={() => setActivePage('Repositories')}
                    >
                      Go to Repositories
                      <ArrowUpRight size={16} />
                    </button>
                  </div>
                </div>
              </section>
            </>
          )}

          {/* REPOSITORIES PAGE */}

          {activePage === 'Repositories' && (
            <>
              <div className="page-heading">
                <div>
                  <div className="eyebrow">ASSET MANAGEMENT</div>
                  <h1>Repositories</h1>
                  <p>
                    Manage authorised repositories and configure their risk context.
                  </p>
                </div>

                <button
                  className="primary-button"
                  onClick={() => {
                    setShowForm(!showForm)
                    setError('')
                    setSuccess('')
                  }}
                >
                  {showForm ? <X size={17} /> : <Plus size={17} />}
                  {showForm ? 'Close Form' : 'Add Repository'}
                </button>
              </div>

              <div className="repository-summary">
                <div className="summary-icon">
                  <GitBranch size={21} />
                </div>
                <div>
                  <span>Registered repositories</span>
                  <strong>{loading ? '...' : repositories.length}</strong>
                </div>
              </div>

              {success && (
                <div className="success-message">
                  <ShieldCheck size={17} />
                  {success}
                  <button onClick={() => setSuccess('')} aria-label="Dismiss">
                    <X size={15} />
                  </button>
                </div>
              )}

              {error && (
                <div className="error-message">
                  <Activity size={17} />
                  <span>{error}</span>
                  <button onClick={() => setError('')} aria-label="Dismiss">
                    <X size={15} />
                  </button>
                </div>
              )}

              {riskContextMessage && (
                <div className="success-message">
                  <ShieldCheck size={17} />
                  {riskContextMessage}
                  <button
                    onClick={() => setRiskContextMessage('')}
                    aria-label="Dismiss"
                  >
                    <X size={15} />
                  </button>
                </div>
              )}

              {riskContextError && (
                <div className="error-message">
                  <Activity size={17} />
                  <span>{riskContextError}</span>
                  <button
                    onClick={() => setRiskContextError('')}
                    aria-label="Dismiss"
                  >
                    <X size={15} />
                  </button>
                </div>
              )}

              {showForm && (
                <section className="repository-form-card">
                  <div className="form-heading">
                    <div>
                      <h2>Register repository</h2>
                      <p>
                        Enter the details of an authorised local project folder.
                      </p>
                    </div>
                  </div>

                  <form onSubmit={handleCreateRepository}>
                    <label htmlFor="repository-name">Repository name</label>
                    <input
                      id="repository-name"
                      type="text"
                      placeholder="e.g. Payment-Service"
                      value={name}
                      onChange={(event) => setName(event.target.value)}
                      maxLength={255}
                      required
                    />

                    <label htmlFor="repository-path">Local directory path</label>
                    <input
                      id="repository-path"
                      type="text"
                      placeholder="C:\Users\YourName\Documents\Project"
                      value={localPath}
                      onChange={(event) => setLocalPath(event.target.value)}
                      maxLength={1024}
                      required
                    />
                    <p className="input-hint">
                      Enter the absolute path to an existing authorised
                      repository folder.
                    </p>

                    <label htmlFor="repository-description">
                      Description <span>(optional)</span>
                    </label>
                    <textarea
                      id="repository-description"
                      placeholder="Briefly describe this repository..."
                      value={description}
                      onChange={(event) => setDescription(event.target.value)}
                      rows={3}
                    />

                    <div className="form-actions">
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() => setShowForm(false)}
                        disabled={submitting}
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        className="primary-button"
                        disabled={submitting}
                      >
                        <Plus size={16} />
                        {submitting ? 'Registering...' : 'Register Repository'}
                      </button>
                    </div>
                  </form>
                </section>
              )}

              <section className="repository-list-section">
                <div className="repository-list-heading">
                  <div>
                    <h2>All repositories</h2>
                    <p>Repositories registered in your VulnPilot workspace</p>
                  </div>

                  <button
                    className="secondary-button refresh-button"
                    onClick={() => void loadRepositories()}
                    disabled={loading}
                  >
                    <RefreshCw size={15} className={loading ? 'spinning' : ''} />
                    Refresh
                  </button>
                </div>

                {loading ? (
                  <div className="repository-empty">
                    <RefreshCw size={23} className="spinning" />
                    <h3>Loading repositories</h3>
                    <p>Fetching repository records from your backend...</p>
                  </div>
                ) : repositories.length === 0 && !error ? (
                  <div className="repository-empty">
                    <FolderGit2 size={30} />
                    <h3>No repositories registered yet</h3>
                    <p>
                      Register an authorised project folder to start scanning
                      your source code.
                    </p>
                    <button
                      className="primary-button"
                      onClick={() => setShowForm(true)}
                    >
                      <Plus size={16} />
                      Add your first repository
                    </button>
                  </div>
                ) : (
                  <div className="repository-table-wrapper">
                    <table className="repository-table">
                      <thead>
                        <tr>
                          <th>REPOSITORY</th>
                          <th>LOCAL PATH</th>
                          <th>STATUS</th>
                          <th>REGISTERED</th>
                          <th>RISK CONTEXT</th>
                        </tr>
                      </thead>
                      <tbody>
                        {repositories.map((repository) => (
                          <tr
                            key={repository.id}
                            className={
                              selectedRepositoryId === String(repository.id)
                                ? 'selected-row'
                                : ''
                            }
                            onClick={() =>
                              setSelectedRepositoryId(String(repository.id))
                            }
                          >
                            <td>
                              <div className="repository-name-cell">
                                <div className="repository-icon">
                                  <FolderGit2 size={17} />
                                </div>
                                <div>
                                  <strong>{repository.name}</strong>
                                  <span>
                                    {repository.description || 'No description'}
                                  </span>
                                </div>
                              </div>
                            </td>
                            <td className="path-cell">
                              {repository.local_path}
                            </td>
                            <td>
                              <span
                                className={`status-pill ${repository.is_active
                                  ? 'status-active'
                                  : 'status-inactive'
                                  }`}
                              >
                                {repository.is_active ? 'Active' : 'Inactive'}
                              </span>
                            </td>
                            <td className="date-cell">
                              <CalendarDays size={14} />
                              {new Date(repository.created_at).toLocaleDateString()}
                            </td>
                            <td>
                              <div className="risk-context-controls">
                                <label>
                                  <span>Network exposure</span>
                                  <select
                                    className="risk-context-select"
                                    value={repository.exposure || ''}
                                    onChange={(event) =>
                                      handleRiskContextChange(
                                        repository.id,
                                        'exposure',
                                        event.target.value,
                                      )
                                    }
                                    disabled={savingRiskContextId === repository.id}
                                  >
                                    <option value="">Select exposure</option>
                                    <option value="ISOLATED">Isolated</option>
                                    <option value="INTERNAL">Internal</option>
                                    <option value="INTERNET_FACING">
                                      Internet-facing
                                    </option>
                                  </select>
                                </label>

                                <label>
                                  <span>Business impact</span>
                                  <select
                                    className="risk-context-select"
                                    value={repository.business_impact || ''}
                                    onChange={(event) =>
                                      handleRiskContextChange(
                                        repository.id,
                                        'business_impact',
                                        event.target.value,
                                      )
                                    }
                                    disabled={savingRiskContextId === repository.id}
                                  >
                                    <option value="">Select impact</option>
                                    <option value="LOW">Low</option>
                                    <option value="MEDIUM">Medium</option>
                                    <option value="HIGH">High</option>
                                    <option value="CRITICAL">Critical</option>
                                  </select>
                                </label>

                                <button
                                  className="secondary-button risk-context-save"
                                  onClick={() =>
                                    void handleSaveRiskContext(repository)
                                  }
                                  disabled={savingRiskContextId === repository.id}
                                >
                                  {savingRiskContextId === repository.id
                                    ? 'Saving...'
                                    : 'Save risk context'}
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          {/* SCANS PAGE */}

          {activePage === 'Scans' && (
            <>
              <div className="page-heading">
                <div>
                  <div className="eyebrow">SECURITY OPERATIONS</div>
                  <h1>Scans</h1>
                  <p>
                    Run source-code and dependency security scans against your authorised
                    repositories.
                  </p>
                </div>
              </div>

              <section className="scan-control-card">
                <div>
                  <h2>Start a security scan</h2>
                  <p>
                    Choose a repository and scanner. Semgrep checks source code; Trivy checks dependency vulnerabilities.
                  </p>
                </div>

                <div className="scan-controls">
                  <select
                    value={selectedScanner}
                    onChange={(event) =>
                      setSelectedScanner(event.target.value as 'semgrep' | 'trivy')
                    }
                    disabled={scanLoading}
                    aria-label="Select security scanner"
                  >
                    <option value="semgrep">Semgrep — Source code (SAST)</option>
                    <option value="trivy">Trivy — Dependencies (SCA)</option>
                  </select>

                  <select
                    value={selectedRepositoryId}
                    onChange={(event) => {
                      setSelectedRepositoryId(event.target.value)
                      setLatestScan(null)
                      setScanFindings([])
                      setScanHistory([])
                      setSelectedScanId('')
                      setSelectedFinding(null)
                      setScanError('')
                      setRiskContextMessage('')
                      setRiskContextError('')
                    }}


                    disabled={scanLoading}
                    aria-label="Select repository"
                  >
                    <option value="">Select a repository</option>
                    {repositories
                      .filter((repository) => repository.is_active)
                      .map((repository) => (
                        <option key={repository.id} value={repository.id}>
                          {repository.name}
                        </option>
                      ))}
                  </select>

                  <button
                    className="primary-button"
                    onClick={() => void handleStartScan()}
                    disabled={
                      scanLoading ||
                      loading ||
                      repositories.filter((repository) => repository.is_active)
                        .length === 0
                    }
                  >
                    <ScanSearch size={17} />
                    {scanLoading ? 'Scanning...' : 'Start Scan'}
                  </button>
                </div>

                {loading && (
                  <p className="input-hint">
                    Loading registered repositories...
                  </p>
                )}

                {!loading && repositories.length === 0 && (
                  <p className="input-hint">
                    No repositories are registered. Register a repository
                    before starting a scan.
                  </p>
                )}

                {selectedRepository && (
                  <div className="selected-repo-risk-context">
                    <div className="risk-context-info">
                      <strong>
                        Repository Risk Context: {selectedRepository.name}
                      </strong>
                      <p>
                        Configure network exposure and business impact to prioritize findings and recalculate risk scores.
                      </p>
                    </div>

                    <div className="risk-context-controls-inline">
                      <label>
                        <span>Network exposure</span>
                        <select
                          className="risk-context-select"
                          value={selectedRepository.exposure || ''}
                          onChange={(event) =>
                            handleRiskContextChange(
                              selectedRepository.id,
                              'exposure',
                              event.target.value,
                            )
                          }
                          disabled={savingRiskContextId === selectedRepository.id}
                        >
                          <option value="">Select exposure</option>
                          <option value="ISOLATED">Isolated</option>
                          <option value="INTERNAL">Internal</option>
                          <option value="INTERNET_FACING">Internet-facing</option>
                        </select>
                      </label>

                      <label>
                        <span>Business impact</span>
                        <select
                          className="risk-context-select"
                          value={selectedRepository.business_impact || ''}
                          onChange={(event) =>
                            handleRiskContextChange(
                              selectedRepository.id,
                              'business_impact',
                              event.target.value,
                            )
                          }
                          disabled={savingRiskContextId === selectedRepository.id}
                        >
                          <option value="">Select impact</option>
                          <option value="LOW">Low</option>
                          <option value="MEDIUM">Medium</option>
                          <option value="HIGH">High</option>
                          <option value="CRITICAL">Critical</option>
                        </select>
                      </label>

                      <button
                        type="button"
                        className="secondary-button risk-context-save"
                        onClick={() =>
                          void handleSaveRiskContext(selectedRepository)
                        }
                        disabled={savingRiskContextId === selectedRepository.id}
                      >
                        {savingRiskContextId === selectedRepository.id
                          ? 'Saving...'
                          : 'Update Risk Context'}
                      </button>
                    </div>

                    {riskContextMessage && (
                      <div className="success-message inline-message">
                        <ShieldCheck size={16} />
                        <span>{riskContextMessage}</span>
                        <button
                          type="button"
                          onClick={() => setRiskContextMessage('')}
                          aria-label="Dismiss"
                        >
                          <X size={14} />
                        </button>
                      </div>
                    )}

                    {riskContextError && (
                      <div className="error-message inline-message">
                        <Activity size={16} />
                        <span>{riskContextError}</span>
                        <button
                          type="button"
                          onClick={() => setRiskContextError('')}
                          aria-label="Dismiss"
                        >
                          <X size={14} />
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </section>


              <section className="repository-list-section">
                <div className="repository-list-heading">
                  <div>
                    <h2>Scan History</h2>
                    <p>Choose a previous scan to review its findings.</p>
                  </div>
                </div>

                {historyLoading && (
                  <p className="input-hint">Loading scan history...</p>
                )}

                {!historyLoading && !selectedRepositoryId && (
                  <p className="input-hint">
                    Select a repository to view its scan history.
                  </p>
                )}

                {!historyLoading &&
                  selectedRepositoryId &&
                  scanHistory.length === 0 && (
                    <p className="input-hint">
                      No scans found for this repository yet.
                    </p>
                  )}

                {!historyLoading && scanHistory.length > 0 && (
                  <div className="scan-controls">
                    <select
                      value={selectedScanId}
                      onChange={(event) =>
                        void handleSelectScan(event.target.value)
                      }
                      aria-label="Select a previous scan"
                    >
                      {scanHistory.map((scan) => (
                        <option key={scan.id} value={scan.id}>
                          {`Scan #${scan.id} · ${scan.scanner_name} · ${scan.status} · ${scan.findings_count} findings`}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </section>
              {scanError && (
                <div className="error-message">
                  <Activity size={17} />
                  <span>{scanError}</span>
                  <button
                    onClick={() => setScanError('')}
                    aria-label="Dismiss"
                  >
                    <X size={15} />
                  </button>
                </div>
              )}

              {scanLoading && (
                <div className="repository-empty">
                  <RefreshCw size={25} className="spinning" />
                  <h3>Security scan in progress</h3>
                  <p>
                    {selectedScanner === 'semgrep' ? 'Semgrep is analysing source code' : 'Trivy is checking dependencies'} in the selected repository. This may take a little while.
                  </p>
                </div>
              )}

              {latestScan && !scanLoading && (
                <>
                  <div className="scan-summary-grid">
                    <div className="repository-summary">
                      <div className="summary-icon">
                        <ShieldCheck size={21} />
                      </div>
                      <div>
                        <span>Scan status</span>
                        <strong>{latestScan.status}</strong>
                      </div>
                    </div>

                    <div className="repository-summary">
                      <div className="summary-icon">
                        <Bug size={21} />
                      </div>
                      <div>
                        <span>Findings detected</span>
                        <strong>{latestScan.findings_count}</strong>
                      </div>
                    </div>

                    <div className="repository-summary">
                      <div className="summary-icon">
                        <Activity size={21} />
                      </div>
                      <div>
                        <span>Duration</span>
                        <strong>
                          {latestScan.duration_seconds.toFixed(2)}s
                        </strong>
                      </div>
                    </div>
                  </div>

                  <section className="repository-list-section">
                    <div className="repository-list-heading">
                      <div>
                        <h2>Scan findings</h2>
                        <p>
                          Scan #{latestScan.id} · {latestScan.scanner_name} v
                          {latestScan.scanner_version}
                        </p>
                      </div>
                    </div>

                    {scanFindings.length === 0 ? (
                      <div className="repository-empty">
                        <ShieldCheck size={28} />
                        <h3>No findings detected</h3>
                        <p>
                          The scanner did not return any findings. This does
                          not prove the repository is completely secure.
                        </p>
                      </div>
                    ) : (
                      <div className="repository-table-wrapper">
                        <table className="repository-table">
                          <thead>
                            <tr>
                              <th>FINDING</th>
                              <th>SEVERITY</th>
                              <th>RISK LEVEL</th>
                              <th>RISK SCORE</th>
                              <th>LOCATION</th>
                              <th>CWE</th>
                              <th>STATUS</th>
                            </tr>
                          </thead>
                          <tbody>
                            {scanFindings.map((finding) => (
                              <tr key={finding.id}>
                                <td>
                                  <div className="repository-name-cell">
                                    <div className="repository-icon">
                                      <Bug size={17} />
                                    </div>
                                    <div>
                                      <button
                                        className="finding-title-button"
                                        onClick={() =>
                                          handleSelectFinding(finding)
                                        }
                                      >
                                        {finding.title}
                                      </button>
                                      <span>{finding.rule_id}</span>
                                    </div>
                                  </div>
                                </td>
                                <td>
                                  <span
                                    className={`severity-pill severity-${finding.severity.toLowerCase()}`}
                                  >
                                    {finding.severity}
                                  </span>
                                </td>
                                <td>
                                  {finding.risk_level ? (
                                    <span
                                      className={`severity-pill severity-${finding.risk_level.toLowerCase()}`}
                                    >
                                      {finding.risk_level}
                                    </span>
                                  ) : (
                                    <span className="status-pill status-inactive">
                                      {finding.assessment_status || 'Pending'}
                                    </span>
                                  )}
                                </td>
                                <td>
                                  <strong>
                                    {finding.risk_score !== null &&
                                      finding.risk_score !== undefined
                                      ? `${finding.risk_score} / 10`
                                      : '—'}
                                  </strong>
                                </td>
                                <td className="path-cell">
                                  {finding.file_path}:{finding.start_line}
                                </td>
                                <td>{finding.cwe || '—'}</td>
                                <td>
                                  <span className="status-pill status-inactive">
                                    {finding.status}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>

                  {/* FINDING DETAILS */}

                  {selectedFinding && (
                    <section className="finding-details-card">
                      <div className="finding-details-header">
                        <div>
                          <div className="eyebrow">
                            VULNERABILITY DETAILS
                          </div>
                          <h2>{selectedFinding.title}</h2>
                          <p>{selectedFinding.rule_id}</p>
                        </div>

                        <button
                          className="secondary-button"
                          onClick={() => {
                            setSelectedFinding(null)
                            setAssessmentMessage('')
                            setAssessmentError('')
                          }}
                        >
                          <X size={16} />
                          Close
                        </button>
                      </div>

                      <div className="finding-details-grid">
                        <div>
                          <span>Severity</span>
                          <strong>{selectedFinding.severity}</strong>
                        </div>
                        <div>
                          <span>Status</span>
                          <strong>{selectedFinding.status}</strong>
                        </div>
                        <div>
                          <span>CWE</span>
                          <strong>
                            {selectedFinding.cwe || 'Not available'}
                          </strong>
                        </div>
                        <div>
                          <span>OWASP</span>
                          <strong>
                            {selectedFinding.owasp || 'Not available'}
                          </strong>
                        </div>
                        <div>
                          <span>File location</span>
                          <strong>
                            {selectedFinding.file_path}:
                            {selectedFinding.start_line}
                          </strong>
                        </div>
                      </div>

                      <div className="finding-description">
                        <h3>Description</h3>
                        <p>{selectedFinding.message}</p>
                      </div>

                      <div className="finding-code">
                        <h3>Affected code</h3>
                        <pre>
                          <code>
                            {selectedFinding.code_snippet ||
                              'No code snippet available.'}
                          </code>
                        </pre>
                      </div>

                      {/* EXPLOITABILITY ASSESSMENT */}

                      <div className="finding-description">
                        <h3>Risk assessment</h3>
                        <p>
                          Assess exploitability to complete the finding's
                          contextual risk assessment.
                        </p>

                        <div className="risk-assessment-controls">
                          <label htmlFor="exploitability-select">
                            Exploitability
                          </label>

                          <select
                            id="exploitability-select"
                            value={selectedExploitability}
                            onChange={(event) =>
                              setSelectedExploitability(
                                event.target.value as Exploitability | '',
                              )
                            }
                            disabled={savingAssessment}
                          >
                            <option value="">Select exploitability</option>
                            <option value="DIFFICULT">Difficult</option>
                            <option value="MODERATE">Moderate</option>
                            <option value="EASY">Easy</option>
                          </select>

                          <button
                            className="primary-button"
                            onClick={() => void handleSaveExploitability()}
                            disabled={savingAssessment || !selectedExploitability}
                          >
                            {savingAssessment
                              ? 'Saving assessment...'
                              : 'Save Assessment'}
                          </button>
                        </div>

                        {assessmentMessage && (
                          <div className="success-message">
                            <ShieldCheck size={17} />
                            {assessmentMessage}
                          </div>
                        )}

                        {assessmentError && (
                          <div className="error-message">
                            <Activity size={17} />
                            <span>{assessmentError}</span>
                          </div>
                        )}

                        <div className="finding-details-grid risk-results-grid">
                          <div>
                            <span>Exploitability</span>
                            <strong>
                              {selectedFinding.exploitability || 'Not assessed'}
                            </strong>
                          </div>
                          <div>
                            <span>Risk score</span>
                            <strong>
                              {selectedFinding.risk_score !== null &&
                                selectedFinding.risk_score !== undefined
                                ? `${selectedFinding.risk_score} / 10`
                                : 'Pending'}
                            </strong>
                          </div>
                          <div>
                            <span>Risk level</span>
                            <strong>
                              {selectedFinding.risk_level || 'Pending'}
                            </strong>
                          </div>
                          <div>
                            <span>Assessment status</span>
                            <strong>
                              {selectedFinding.assessment_status}
                            </strong>
                          </div>
                        </div>

                        {selectedFinding.missing_factors.length > 0 && (
                          <p className="input-hint">
                            Missing factors:{' '}
                            {selectedFinding.missing_factors.join(', ')}
                          </p>
                        )}

                        {selectedFinding.factor_scores &&
                          Object.keys(selectedFinding.factor_scores).length > 0 && (
                            <div className="risk-factor-list">
                              <h3>Risk factor scores</h3>
                              {Object.entries(selectedFinding.factor_scores).map(
                                ([factor, score]) => (
                                  <div className="risk-factor-row" key={factor}>
                                    <span>
                                      {factor.replaceAll('_', ' ')}
                                    </span>
                                    <strong>{score} / 10</strong>
                                  </div>
                                ),
                              )}
                            </div>
                          )}
                      </div>
                    </section>
                  )}
                </>
              )}
            </>
          )}

          {/* VULNERABILITIES PAGE */}

          {activePage === 'Vulnerabilities' && (
            <>
              <div className="page-heading">
                <div>
                  <div className="eyebrow">SECURITY MANAGEMENT</div>
                  <h1>Vulnerabilities</h1>
                  <p>
                    Track vulnerabilities across scans and monitor their
                    verified remediation status.
                  </p>
                </div>

                <button
                  className="secondary-button"
                  onClick={async () => {
                    setVulnerabilitiesLoading(true)
                    setVulnerabilitiesError('')

                    try {
                      const data = await getVulnerabilities()
                      setVulnerabilities(data)
                    } catch (error) {
                      setVulnerabilitiesError(
                        error instanceof Error
                          ? error.message
                          : 'Failed to load vulnerabilities.'
                      )
                    } finally {
                      setVulnerabilitiesLoading(false)
                    }
                  }}
                >
                  <RefreshCw size={16} />
                  Refresh
                </button>
              </div>

              <section className="repository-list-section">
                <div className="repository-list-heading">
                  <h2>Tracked Vulnerabilities</h2>
                  <span>{vulnerabilities.length} records</span>
                </div>

                {vulnerabilitiesLoading && <p>Loading vulnerabilities...</p>}

                {vulnerabilitiesError && (
                  <p className="error-message">{vulnerabilitiesError}</p>
                )}
                {vulnerabilityDetailsError && (
                  <p className="error-message">{vulnerabilityDetailsError}</p>
                )}

                {!vulnerabilitiesLoading &&
                  !vulnerabilitiesError &&
                  vulnerabilities.length === 0 && (
                    <p>No vulnerabilities found.</p>
                  )}

                {!vulnerabilitiesLoading && vulnerabilities.length > 0 && (
                  <div className="repository-table-wrapper">
                    <table className="repository-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Vulnerability</th>
                          <th>Repository</th>
                          <th>Severity</th>
                          <th>Risk Level</th>
                          <th>Risk Score</th>
                          <th>Assessment</th>
                          <th>Status</th>
                          <th>First Seen</th>
                          <th>Last Seen</th>
                          <th>Last Verified Scan</th>
                        </tr>
                      </thead>

                      <tbody>
                        {vulnerabilities.map((vulnerability) => (
                          <tr key={vulnerability.id}>
                            <td>#{vulnerability.id}</td>

                            <td>
                              <button
                                className="finding-title-button"
                                onClick={async () => {
                                  setVulnerabilityDetailsLoading(true)
                                  setVulnerabilityDetailsError('')
                                  setSelectedVulnerability(null)

                                  try {
                                    const details = await getVulnerabilityDetails(vulnerability.id)
                                    setSelectedVulnerability(details)
                                  } catch (error) {
                                    setVulnerabilityDetailsError(
                                      error instanceof Error
                                        ? error.message
                                        : 'Failed to load vulnerability details.'
                                    )
                                  } finally {
                                    setVulnerabilityDetailsLoading(false)
                                  }
                                }}
                              >
                                {vulnerability.title}
                              </button>
                              <br />
                              <small>{vulnerability.rule_id}</small>
                            </td>





                            <td>#{vulnerability.repository_id}</td>
                            <td>
                              {vulnerability.severity ? (
                                <span
                                  className={`severity-pill severity-${vulnerability.severity.toLowerCase()}`}
                                >
                                  {vulnerability.severity}
                                </span>
                              ) : (
                                '—'
                              )}
                            </td>

                            <td>
                              {vulnerability.risk_level ? (
                                <span
                                  className={`severity-pill severity-${vulnerability.risk_level.toLowerCase()}`}
                                >
                                  {vulnerability.risk_level}
                                </span>
                              ) : (
                                <span className="status-pill status-inactive">
                                  Not assessed
                                </span>
                              )}
                            </td>

                            <td>
                              <strong>
                                {vulnerability.risk_score !== null
                                  ? `${vulnerability.risk_score} / 10`
                                  : '—'}
                              </strong>
                            </td>

                            <td>
                              {vulnerability.assessment_status || 'Not assessed'}
                            </td>

                            <td>
                              <span className="status-pill">
                                {vulnerability.status.replace('_', ' ')}
                              </span>
                            </td>

                            <td>
                              {new Date(
                                vulnerability.first_seen_at
                              ).toLocaleDateString()}
                            </td>

                            <td>
                              {new Date(
                                vulnerability.last_seen_at
                              ).toLocaleDateString()}
                            </td>

                            <td>
                              {vulnerability.last_verified_scan_id
                                ? `Scan #${vulnerability.last_verified_scan_id}`
                                : 'Not verified'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
              {vulnerabilityDetailsLoading && (
                <p>Loading vulnerability details...</p>
              )}

              {selectedVulnerability && (
                <section className="finding-details-card">
                  <div className="finding-details-header">
                    <div>
                      <div className="eyebrow">VULNERABILITY DETAILS</div>
                      <h2>{selectedVulnerability.title}</h2>
                      <p>{selectedVulnerability.rule_id}</p>
                    </div>

                    <button
                      className="secondary-button"
                      onClick={() => setSelectedVulnerability(null)}
                    >
                      <X size={16} />
                      Close
                    </button>
                  </div>

                  <div className="finding-details-grid">
                    <div>
                      <span>Status</span>
                      <strong>{selectedVulnerability.status}</strong>
                    </div>
                    <div>
                      <span>First seen</span>
                      <strong>
                        {new Date(selectedVulnerability.first_seen_at).toLocaleDateString()}
                      </strong>
                    </div>
                    <div>
                      <span>Last seen</span>
                      <strong>
                        {new Date(selectedVulnerability.last_seen_at).toLocaleDateString()}
                      </strong>
                    </div>
                    <div>
                      <span>Last verified scan</span>
                      <strong>
                        {selectedVulnerability.last_verified_scan_id
                          ? `Scan #${selectedVulnerability.last_verified_scan_id}`
                          : 'Not verified'}
                      </strong>
                    </div>
                  </div>

                  <h3>Finding History</h3>

                  {selectedVulnerability.findings.length === 0 ? (
                    <p>No historical findings available.</p>
                  ) : (
                    selectedVulnerability.findings.map((finding) => (
                      <div key={finding.id} className="risk-factor-row">
                        <div>
                          <strong>{finding.file_path}:{finding.start_line}</strong>
                          <p>
                            Scan #{finding.scan_id} · {finding.scanner_name} · {finding.severity}
                          </p>
                          {finding.message && (
                            <p>{finding.message}</p>
                          )}

                          {finding.code_snippet && (
                            <pre className="code-snippet">
                              <code>{finding.code_snippet}</code>
                            </pre>
                          )}

                          <div className="finding-evidence-meta">
                            {finding.cwe && <span>CWE: {finding.cwe}</span>}
                            {finding.owasp && <span>OWASP: {finding.owasp}</span>}
                            {finding.exploitability && (
                              <span>Exploitability: {finding.exploitability}</span>
                            )}
                            {finding.risk_score !== null && (
                              <span>Risk Score: {finding.risk_score}</span>
                            )}
                            {finding.risk_level && (
                              <span>Risk Level: {finding.risk_level}</span>
                            )}
                          </div>
                        </div>
                        <span>{finding.assessment_status}</span>
                      </div>
                    ))
                  )}
                </section>
              )}
            </>
          )}

          {/* OTHER PLACEHOLDER PAGES */}

          {!['Overview', 'Repositories', 'Scans', 'Vulnerabilities'].includes(
            activePage
          ) && (
              <div className="page-heading">
                <div>
                  <div className="eyebrow">VULNPILOT WORKSPACE</div>
                  <h1>{activePage}</h1>
                  <p>
                    This section will be implemented and connected to the
                    backend in the next stages.
                  </p>
                </div>
              </div>
            )
          }
        </div>
      </main>
    </div>
  )
}

export default App
