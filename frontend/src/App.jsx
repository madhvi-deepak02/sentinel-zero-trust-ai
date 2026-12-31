import { useEffect, useMemo, useState } from 'react'
import './App.css'

const NAV_ITEMS = [
  { id: 'overview', icon: '◫', label: 'Overview' },
  { id: 'monitor', icon: '◉', label: 'Security Monitor' },
  { id: 'threats', icon: '⚠', label: 'Threat Detection' },
  { id: 'approvals', icon: '⇧', label: 'Approval Center' },
  { id: 'audit', icon: '▤', label: 'Audit Logs' },
]

function formatTime(timestamp) {
  if (!timestamp) return 'Unknown'

  const date = new Date(timestamp)
  if (Number.isNaN(date.getTime())) return 'Unknown'

  const seconds = Math.floor((Date.now() - date.getTime()) / 1000)

  if (seconds < 60) return 'Just now'
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} hr ago`

  return date.toLocaleString()
}

function riskLevel(score = 0) {
  return score >= 75
    ? 'CRITICAL'
    : score >= 50
      ? 'HIGH'
      : score >= 25
        ? 'MEDIUM'
        : 'LOW'
}

function approvalStatus(item) {
  if (item.approved === true) return 'APPROVED'
  if (item.approved === false) return 'REJECTED'
  if (item.decision === 'STEP_UP') return 'PENDING / UNRECORDED'

  return 'NOT REQUIRED'
}

function ActivityTable({ items, loading, onSelect, selected }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>AGENT</th>
            <th>TOOL</th>
            <th>DECISION</th>
            <th>RISK</th>
            <th>APPROVAL</th>
            <th>TIME</th>
          </tr>
        </thead>

        <tbody>
          {items.map((item, index) => (
            <>
              <tr
                key={`${item.timestamp}-${item.tool}-${index}`}
                className={`activity-row ${
                  selected === item ? 'active-activity-row' : ''
                }`}
                onClick={() =>
                  onSelect?.(selected === item ? null : item)
                }
              >
                <td>{item.agent || 'Unknown'}</td>

                <td className="tool-name">
                  {item.tool || 'Unknown'}
                </td>

                <td>
                  <span
                    className={`badge ${(item.decision || '').toLowerCase()}`}
                  >
                    {item.decision || 'UNKNOWN'}
                  </span>
                </td>

                <td>
                  <div className="risk-cell">
                    <span>{item.risk_score ?? 0}</span>

                    <span
                      className={`risk-level ${riskLevel(
                        item.risk_score
                      ).toLowerCase()}`}
                    >
                      {riskLevel(item.risk_score)}
                    </span>
                  </div>
                </td>

                <td>
                  <span
                    className={`approval-badge ${approvalStatus(item)
                      .toLowerCase()
                      .replaceAll(' ', '-')
                      .replace('/', '')}`}
                  >
                    {approvalStatus(item)}
                  </span>
                </td>

                <td className="time">
                  {formatTime(item.timestamp)}
                </td>
              </tr>

              {selected === item && (
                <tr className="expanded-detail-row">
                  <td colSpan="6">
                    <DecisionInspector
                      item={item}
                      onClose={() => onSelect?.(null)}
                    />
                  </td>
                </tr>
              )}
            </>
          ))}

          {!loading && items.length === 0 && (
            <tr>
              <td colSpan="6">No records found.</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  )
}

function SearchFilters({
  searchTerm,
  setSearchTerm,
  decisionFilter,
  setDecisionFilter,
}) {
  return (
    <div className="search-filters">
      <div className="search-box">
        <span>⌕</span>

        <input
          type="text"
          placeholder="Search agent, tool, decision or risk..."
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
        />
      </div>

      <select
        value={decisionFilter}
        onChange={(e) => setDecisionFilter(e.target.value)}
      >
        <option value="ALL">All Decisions</option>
        <option value="ALLOW">Allowed</option>
        <option value="BLOCK">Blocked</option>
        <option value="MONITOR">Monitored</option>
        <option value="STEP_UP">Step-Up</option>
      </select>
    </div>
  )
}
function App() {
  const [overview, setOverview] = useState(null)
  const [activities, setActivities] = useState([])
  const [approvals, setApprovals] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(false)
  const [selectedActivity, setSelectedActivity] = useState(null)
const [activePage, setActivePage] = useState('overview')
const [showIntro, setShowIntro] = useState(true)

// Search and filter states
const [searchTerm, setSearchTerm] = useState('')
const [decisionFilter, setDecisionFilter] = useState('ALL')

  useEffect(() => {
    const timer = window.setTimeout(
      () => setShowIntro(false),
      3200
    )

    return () => window.clearTimeout(timer)
  }, [])

  useEffect(() => {
    let active = true

    async function fetchDashboard() {
      try {
        const responses = await Promise.all([
          fetch('/api/overview'),
          fetch('/api/activity'),
          fetch('/api/approvals'),
        ])

        if (responses.some((response) => !response.ok)) {
          throw new Error('Dashboard API request failed')
        }

        const [
          overviewData,
          activityData,
          approvalsData,
        ] = await Promise.all(
          responses.map((response) => response.json())
        )

        if (active) {
          setOverview(overviewData)

          setActivities(
            Array.isArray(activityData) ? activityData : []
          )

          setApprovals(
            Array.isArray(approvalsData) ? approvalsData : []
          )

          setError(false)
          setLoading(false)
        }
      } catch {
        if (active) {
          setError(true)
          setLoading(false)
        }
      }
    }

    fetchDashboard()

    const interval = window.setInterval(
      fetchDashboard,
      10000
    )

    return () => {
      active = false
      window.clearInterval(interval)
    }
  }, [])

  const total = overview?.total_requests ?? activities.length

  const percent = (value) =>
    total
      ? `${((value / total) * 100).toFixed(1)}%`
      : '0.0%'

  const threats = useMemo(
    () =>
      activities.filter(
        (item) =>
          item.flag ||
          ['BLOCK', 'MONITOR'].includes(item.decision)
      ),
    [activities]
  )

  const pending = useMemo(
    () =>
      activities.filter(
        (item) =>
          item.decision === 'STEP_UP' &&
          item.approved == null
      ),
    [activities]
  )
  const filteredActivities = useMemo(() => {
  const query = searchTerm.toLowerCase().trim()

  return activities.filter((item) => {
    const matchesSearch =
      !query ||
      [
        item.agent,
        item.tool,
        item.decision,
        item.risk_score,
      ]
        .join(' ')
        .toLowerCase()
        .includes(query)

    const matchesDecision =
      decisionFilter === 'ALL' ||
      item.decision === decisionFilter

    return matchesSearch && matchesDecision
  })
}, [activities, searchTerm, decisionFilter])

const filteredThreats = useMemo(
  () => filteredActivities.filter(
    (item) =>
      item.flag ||
      ['BLOCK', 'MONITOR'].includes(item.decision)
  ),
  [filteredActivities]
)
  const approvedCount = approvals.filter(
    (item) => item.approved === true
  ).length

  const rejectedCount = approvals.filter(
    (item) => item.approved === false
  ).length

  const approvalRate = approvals.length
    ? (
        (approvedCount / approvals.length) *
        100
      ).toFixed(1)
    : '0.0'

  const pageInfo = {
    overview: [
      'Security Overview',
      'WORKSPACE / OVERVIEW',
    ],
    monitor: [
      'Security Monitor',
      'WORKSPACE / SECURITY MONITOR',
    ],
    threats: [
      'Threat Detection',
      'WORKSPACE / THREAT DETECTION',
    ],
    approvals: [
      'Approval Center',
      'WORKSPACE / APPROVAL CENTER',
    ],
    audit: [
      'Audit Logs',
      'WORKSPACE / AUDIT LOGS',
    ],
  }[activePage]

  const stats = [
    [
      'Total Requests',
      loading ? '...' : total.toLocaleString(),
      '↗',
      'Recorded interactions',
    ],
    [
      'Requests Allowed',
      loading
        ? '...'
        : (overview?.allowed ?? 0).toLocaleString(),
      '✓',
      percent(overview?.allowed ?? 0),
    ],
    [
      'Threats Blocked',
      loading
        ? '...'
        : (overview?.blocked ?? 0).toLocaleString(),
      '⊘',
      percent(overview?.blocked ?? 0),
    ],
    [
      'Pending Approvals',
      loading ? '...' : pending.length.toLocaleString(),
      '⌛',
      'Awaiting decision',
    ],
  ]
  const exportAuditCSV = () => {
  const headers = [
    'Agent',
    'Tool',
    'Decision',
    'Risk Score',
    'Timestamp',
  ]

  const rows = activities.map((item) => [
    item.agent || '',
    item.tool || '',
    item.decision || '',
    item.risk_score ?? '',
    item.timestamp || '',
  ])

  const csvContent = [headers, ...rows]
    .map((row) =>
      row
        .map((value) => `"${String(value).replace(/"/g, '""')}"`)
        .join(',')
    )
    .join('\n')

  const blob = new Blob([csvContent], {
    type: 'text/csv;charset=utf-8;',
  })

  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')

  link.href = url
  link.download = 'sentinel-audit-logs.csv'
  link.click()

  URL.revokeObjectURL(url)
}

  return (
    <div className="dashboard">

      {showIntro && (
        <div className="boot-screen">
          <div className="boot-glow" />

          <div className="boot-content">
            <div className="boot-emblem">
              <div className="scanner-ring" />
              <div className="scanner-ring ring-two" />
              <div className="boot-logo">S</div>
            </div>

            <h1 className="boot-title">SENTINEL</h1>

            <p className="boot-subtitle">
              ADAPTIVE ZERO-TRUST SECURITY GATEWAY
            </p>

            <div className="boot-line" />

            <div className="boot-status">
              ◈ &nbsp; SECURITY INTERFACE INITIALIZING
            </div>

            <div className="boot-status">
              ◈ &nbsp; THREAT MONITORING MODULE READY
            </div>

            <div className="boot-status">
              ◈ &nbsp; DASHBOARD ENVIRONMENT LOADING
            </div>

            <div className="boot-progress">
              <div className="boot-progress-fill" />
            </div>

            <small className="boot-footer">
              ZERO TRUST. CONTROL EVERY ACTION.
            </small>
          </div>

          <button
            className="boot-skip"
            onClick={() => setShowIntro(false)}
          >
            SKIP INTRO ↗
          </button>
        </div>
      )}

      <aside className="sidebar">

        <div className="brand">
          <div className="brand-icon">S</div>

          <div>
            <h2>SENTINEL</h2>
            <span>ZERO-TRUST SECURITY</span>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav aria-label="Main navigation">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${
                activePage === item.id ? 'active' : ''
              }`}
              onClick={() => {
                setActivePage(item.id)
                setSelectedActivity(null)
              }}
              aria-current={
                activePage === item.id ? 'page' : undefined
              }
            >
              {item.icon} &nbsp; {item.label}
            </button>
          ))}
        </nav>

        <div className="sidebar-decision-engine">
  <div className="sidebar-engine-heading">
    <h3>Decision Engine</h3>
    <span>◇</span>
  </div>

  <p className="sidebar-engine-subtitle">
    Security policy distribution
  </p>

  {[
    [
      'ALLOW',
      'Authorized operations',
      overview?.allowed ?? 0,
      'allow-dot',
    ],
    [
      'MONITOR',
      'Suspicious activity',
      overview?.monitored ?? 0,
      'monitor-dot',
    ],
    [
      'STEP-UP',
      'Human approval required',
      overview?.step_up ?? 0,
      'step-dot',
    ],
    [
      'BLOCK',
      'Unauthorized operations',
      overview?.blocked ?? 0,
      'block-dot',
    ],
  ].map(([name, desc, count, dot]) => (
    <div className="sidebar-decision-item" key={name}>
      <span className={`decision-dot ${dot}`} />

      <div>
        <strong>{name}</strong>
        <small>{desc}</small>
      </div>

      <b>{percent(count)}</b>
    </div>
  ))}
</div>

        <div className="sidebar-bottom">

          <div className="system-status">
            <span className="green-dot" />
            {error
              ? 'API Connection Error'
              : 'System Operational'}
          </div>

          <div className="profile">
            <div className="avatar">SA</div>

            <div>
              <strong>Security Admin</strong>
              <small>Administrator</small>
            </div>
          </div>

        </div>
      </aside>

      <main className="main-content">

        <header className="topbar">

          <div>
            <span className="breadcrumb">
              {pageInfo[1]}
            </span>

            <h1>{pageInfo[0]}</h1>
          </div>

          <div className="top-actions">

            <span className="live-status">
              <span className="green-dot" />

              {error
                ? 'API DISCONNECTED'
                : 'LIVE MONITORING'}
            </span>

            <div className="top-avatar">SA</div>
          </div>

        </header>

        {error && (
          <div className="security-note">
            Dashboard API unavailable. Check that the
            Uvicorn server is running.
          </div>
        )}

        {/* OVERVIEW PAGE */}

        {activePage === 'overview' && (
          <>
            <section className="welcome">
              <div>
                <span className="eyebrow">
                  SECURITY COMMAND CENTER
                </span>

                <h2>Welcome to Sentinel.</h2>

                <p>
                  Monitor autonomous AI agents, manage
                  security risks, and maintain control
                  over every tool interaction.
                </p>
              </div>

              <div className="shield">⬡</div>
            </section>

            <section className="stats-grid">
              {stats.map(
                ([label, value, icon, change]) => (
                  <div
                    className="stat-card"
                    key={label}
                  >
                    <div className="stat-top">
                      <span>{label}</span>
                      <span className="stat-icon">
                        {icon}
                      </span>
                    </div>

                    <h2>{value}</h2>
                    <span className="stat-change">
                      {change}
                    </span>
                  </div>
                )
              )}
            </section>

            <section className="content-grid">

              <div className="panel activity-panel">

                <div className="panel-heading">
                  <div>
                    <h3>Security Activity</h3>
                    <p>
                      Recent agent tool interactions
                    </p>
                  </div>

                  <span className="sample-tag live-data-tag">
                    <span className="live-indicator" />
                    LIVE DATA
                  </span>
                </div>

                <SearchFilters
  searchTerm={searchTerm}
  setSearchTerm={setSearchTerm}
  decisionFilter={decisionFilter}
  setDecisionFilter={setDecisionFilter}
/>

<ActivityTable
  items={filteredActivities}
  
  loading={loading}
  onSelect={setSelectedActivity}
  selected={selectedActivity}
/>

              </div>

              
            </section>

            <section className="approval-analytics">

              <div className="panel-heading">
                <div>
                  <h3>Approval Analytics</h3>
                  <p>
                    Human authorization performance
                  </p>
                </div>

                <span className="sample-tag">
                  LIVE METRICS
                </span>
              </div>

              <div className="analytics-grid">
                {[
                  ['Total Requests', approvals.length],
                  ['Approved', approvedCount],
                  ['Rejected', rejectedCount],
                  ['Approval Rate', `${approvalRate}%`],
                ].map(([label, value]) => (
                  <div
                    className="analytics-card"
                    key={label}
                  >
                    <span>{label}</span>
                    <h2>{value}</h2>
                  </div>
                ))}
              </div>

            </section>

            {selectedActivity && (
              <DecisionInspector
                item={selectedActivity}
                onClose={() => setSelectedActivity(null)}
              />
            )}
          </>
        )}

        {/* SECURITY MONITOR PAGE */}

        {activePage === 'monitor' && (
          <>
            <PageIntro
              eyebrow="CONTINUOUS OBSERVABILITY"
              title="Agent activity stream"
              description="Recent tool interactions captured by the Sentinel gateway. Data refreshes automatically every 10 seconds."
            />

            <section className="stats-grid">
              {stats.map(
                ([label, value, icon, change]) => (
                  <div
                    className="stat-card"
                    key={label}
                  >
                    <div className="stat-top">
                      <span>{label}</span>
                      <span className="stat-icon">
                        {icon}
                      </span>
                    </div>

                    <h2>{value}</h2>

                    <span className="stat-change">
                      {change}
                    </span>
                  </div>
                )
              )}
            </section>

            <section className="panel">

              <div className="panel-heading">
                <div>
                  <h3>All monitored activity</h3>

                  <p>
                    {activities.length} records currently
                    available from the activity API
                  </p>
                </div>

                <span className="sample-tag live-data-tag">
                  <span className="live-indicator" />
                  LIVE DATA
                </span>
              </div>

              <SearchFilters
  searchTerm={searchTerm}
  setSearchTerm={setSearchTerm}
  decisionFilter={decisionFilter}
  setDecisionFilter={setDecisionFilter}
/>

<ActivityTable
  items={filteredActivities}
  loading={loading}
  onSelect={setSelectedActivity}
  selected={selectedActivity}
/>

            </section>

            {selectedActivity && (
              <DecisionInspector
                item={selectedActivity}
                onClose={() => setSelectedActivity(null)}
              />
            )}
          </>
        )}

        {/* THREAT DETECTION PAGE */}

        {activePage === 'threats' && (
          <>
            <PageIntro
              eyebrow="RISK AND THREAT VISIBILITY"
              title="Suspicious events"
              description="Events marked for monitoring, blocked by policy, or carrying a security inspection flag."
            />

            <section className="stats-grid">

              <div className="stat-card">
                <div className="stat-top">
                  <span>Flagged / Monitored</span>
                  <span className="stat-icon">⚠</span>
                </div>

                <h2>{threats.length}</h2>

                <span className="stat-change">
                  Based on available audit activity
                </span>
              </div>

              <div className="stat-card">
                <div className="stat-top">
                  <span>Blocked</span>
                  <span className="stat-icon">⊘</span>
                </div>

                <h2>
                  {
                    activities.filter(
                      (x) => x.decision === 'BLOCK'
                    ).length
                  }
                </h2>

                <span className="stat-change">
                  Policy denials
                </span>
              </div>

              <div className="stat-card">
                <div className="stat-top">
                  <span>Security Flags</span>
                  <span className="stat-icon">⚑</span>
                </div>

                <h2>
                  {
                    activities.filter(
                      (x) => Boolean(x.flag)
                    ).length
                  }
                </h2>

                <span className="stat-change">
                  Inspection flags recorded
                </span>
              </div>

            </section>

            <section className="panel">

              <div className="panel-heading">
                <div>
                  <h3>Threat review queue</h3>
                  <p>MONITOR, BLOCK and flagged records</p>
                </div>
              </div>

              <ActivityTable
                items={threats}
                loading={loading}
                onSelect={setSelectedActivity}
                selected={selectedActivity}
              />

            </section>

            {selectedActivity && (
              <DecisionInspector
                item={selectedActivity}
                onClose={() => setSelectedActivity(null)}
              />
            )}
          </>
        )}

        {/* APPROVAL CENTER PAGE */}

        {activePage === 'approvals' && (
          <>
            <PageIntro
              eyebrow="HUMAN-IN-THE-LOOP CONTROL"
              title="Approval activity"
              description="Review recorded approval outcomes and identify STEP-UP requests without a recorded outcome."
            />

            <section className="stats-grid">

              {[
                ['Pending / Unrecorded', pending.length],
                ['Approved', approvedCount],
                ['Rejected', rejectedCount],
                ['Approval Rate', `${approvalRate}%`],
              ].map(([label, value]) => (
                <div
                  className="stat-card"
                  key={label}
                >
                  <div className="stat-top">
                    <span>{label}</span>
                  </div>

                  <h2>{value}</h2>

                  <span className="stat-change">
                    From available audit records
                  </span>
                </div>
              ))}

            </section>

            <section className="panel">

              <div className="panel-heading">
                <div>
                  <h3>
                    Pending or unrecorded STEP-UP events
                  </h3>

                  <p>
                    These records do not yet show a final
                    approval result in the dashboard API.
                  </p>
                </div>

                <span className="sample-tag">
                  READ ONLY
                </span>
              </div>

              <ActivityTable
                items={pending}
                loading={loading}
                onSelect={setSelectedActivity}
                selected={selectedActivity}
              />

            </section>

            <section className="panel approval-panel">

              <div className="panel-heading">
                <div>
                  <h3>Approval history</h3>
                  <p>Previously recorded human decisions</p>
                </div>

                <span className="sample-tag">
                  AUDIT DATA
                </span>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>AGENT</th>
                      <th>TOOL</th>
                      <th>REASON</th>
                      <th>STATUS</th>
                      <th>TIME</th>
                    </tr>
                  </thead>

                  <tbody>
                    {approvals.map((item, index) => (
                      <tr
                        key={`${item.timestamp}-${item.tool}-${index}`}
                      >
                        <td>{item.agent || 'Unknown'}</td>

                        <td className="tool-name">
                          {item.tool || 'Unknown'}
                        </td>

                        <td>
                          {item.reason || 'Not specified'}
                        </td>

                        <td>
                          <span
                            className={`approval-badge ${
                              item.approved
                                ? 'approved'
                                : 'rejected'
                            }`}
                          >
                            {item.approved
                              ? 'APPROVED'
                              : 'REJECTED'}
                          </span>
                        </td>

                        <td className="time">
                          {formatTime(item.timestamp)}
                        </td>
                      </tr>
                    ))}

                    {!loading && approvals.length === 0 && (
                      <tr>
                        <td colSpan="5">
                          No approval records found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

            </section>

            {selectedActivity && (
              <DecisionInspector
                item={selectedActivity}
                onClose={() => setSelectedActivity(null)}
              />
            )}
          </>
        )}

        {/* AUDIT LOGS PAGE */}

        {activePage === 'audit' && (
          <>
            <PageIntro
              eyebrow="TRACEABILITY AND ACCOUNTABILITY"
              title="Audit event ledger"
              description="Read-only view of activity records exposed by the Sentinel dashboard API."
            />

            <section className="stats-grid">

              <div className="stat-card">
                <div className="stat-top">
                  <span>Visible Records</span>
                  <span className="stat-icon">▤</span>
                </div>

                <h2>{activities.length}</h2>

                <span className="stat-change">
                  API returns latest 50 events
                </span>
              </div>

              <div className="stat-card">
                <div className="stat-top">
                  <span>Executed</span>
                </div>

                <h2>
                  {
                    activities.filter(
                      (x) => x.executed
                    ).length
                  }
                </h2>

                <span className="stat-change">
                  Marked as executed
                </span>
              </div>

              <div className="stat-card">
                <div className="stat-top">
                  <span>Errors</span>
                </div>

                <h2>
                  {
                    activities.filter(
                      (x) => x.is_error
                    ).length
                  }
                </h2>

                <span className="stat-change">
                  Recorded errors
                </span>
              </div>

            </section>

            <section className="panel">

              <div className="panel-heading">
                <div>
                  <h3>Audit events</h3>
                  <p>
                    Click a row to inspect the recorded
                    decision rationale.
                  </p>
                </div>

                <div className="audit-actions">
  <button
    className="export-btn"
    onClick={exportAuditCSV}
    disabled={activities.length === 0}
  >
    ↓ Export CSV
  </button>

  <span className="sample-tag">
    READ ONLY
  </span>
</div>
                  
                
              </div>

              <ActivityTable
                items={activities}
                loading={loading}
                onSelect={setSelectedActivity}
                selected={selectedActivity}
              />

            </section>

            {selectedActivity && (
              <DecisionInspector
                item={selectedActivity}
                onClose={() => setSelectedActivity(null)}
              />
            )}
          </>
        )}

        <footer>
          SENTINEL SECURITY PLATFORM
          <span>ZERO TRUST. CONTROL EVERY ACTION.</span>
        </footer>

      </main>
    </div>
  )
}

function PageIntro({ eyebrow, title, description }) {
  return (
    <section className="welcome page-welcome">
      <div>
        <span className="eyebrow">{eyebrow}</span>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>

      <div className="shield">⬡</div>
    </section>
  )
}

function DecisionInspector({ item, onClose }) {
  return (
    <section className="panel decision-inspector">

      <div className="panel-heading">
        <div>
          <h3>Decision Intelligence</h3>
          <p>
            Security analysis of the selected interaction
          </p>
        </div>

        <button
          className="inspector-close"
          onClick={onClose}
        >
          ✕ Close
        </button>
      </div>

      <div className="inspector-grid">

        {[
          ['AGENT IDENTITY', item.agent || 'Unknown'],
          ['REQUESTED TOOL', item.tool || 'Unknown'],
          ['RISK SCORE', `${item.risk_score ?? 0}/100`],
          [
  'RISK LEVEL',
  riskLevel(item.risk_score),
],
          ['SENTINEL DECISION', item.decision || 'Unknown'],
          [
            'EXECUTION STATUS',
            item.executed ? 'EXECUTED' : 'NOT EXECUTED',
          ],
          ['HUMAN APPROVAL', approvalStatus(item)],
        ].map(([label, value]) => (
          <div key={label}>
            <span>{label}</span>
            <strong
  className={
    label === 'RISK LEVEL'
      ? `inspector-risk ${String(value).toLowerCase()}`
      : ''
  }
>
  {value}
</strong>
          </div>
        ))}

      </div>

      <div className="inspector-explanation">
        <span>
          WHY DID SENTINEL MAKE THIS DECISION?
        </span>

        <p>
          {item.reason || 'No explanation available.'}
        </p>
      </div>

      {item.flag && (
        <div className="inspector-flag">
          <strong>⚠ SECURITY FLAG DETECTED</strong>
          <p>{item.flag}</p>
        </div>
      )}

    </section>
  )
}

export default App