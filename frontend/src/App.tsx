import './App.css'
import { Link } from 'react-router'
import { AnalysisPage } from './features/analysis/AnalysisPage'
import { SubmissionForm } from './features/analysis/SubmissionForm'
import { AppRoutes } from './routes/AppRoutes'

function DashboardHome() {
  return (
    <section className="home-page" aria-labelledby="home-title">
      <div className="page-heading">
        <h1 id="home-title">Analyze an npm lockfile</h1>
        <p className="lead">
          Submit both project files to build a traceable dependency and advisory
          report.
        </p>
      </div>
      <div className="home-grid">
        <section className="submission-panel" aria-labelledby="upload-title">
          <div className="panel-heading">
            <h2 id="upload-title">Choose project files</h2>
            <p>Both files are required. Resolved versions come from the lockfile.</p>
          </div>
          <SubmissionForm />
        </section>
        <aside className="submission-notes" aria-labelledby="report-inputs-title">
          <h2 id="report-inputs-title">What the analysis uses</h2>
          <dl className="input-facts">
            <div>
              <dt>
                <code>package.json</code>
              </dt>
              <dd>Project name and direct dependency declarations.</dd>
            </div>
            <div>
              <dt>
                <code>package-lock.json</code>
              </dt>
              <dd>Resolved package versions and installation paths.</dd>
            </div>
            <div>
              <dt>Report data</dt>
              <dd>Dependency structure, findings, and OSV advisory results.</dd>
            </div>
          </dl>
          <p className="privacy-note">
            Source files are not included in the saved report. Package identities
            are queried against OSV.
          </p>
        </aside>
      </div>
    </section>
  )
}

function App() {
  return (
    <div className="app-shell">
      <header className="site-header">
        <div className="container header-inner">
          <Link className="brand-link" to="/" aria-label="Dependency Risk Analyzer home">
            <span className="brand-mark" aria-hidden="true">
              DR
            </span>
            <span className="brand-name">Dependency Risk Analyzer</span>
          </Link>
          <Link className="header-action" to="/">
            New analysis
          </Link>
        </div>
      </header>
      <div className="container app-main">
        <AppRoutes
          homeElement={<DashboardHome />}
          analysisElement={<AnalysisPage />}
        />
      </div>
      <footer className="site-footer">
        <div className="container footer-inner">
          <span>Lockfile-based dependency analysis</span>
          <span>Reports include OSV query coverage.</span>
        </div>
      </footer>
    </div>
  )
}

export default App
