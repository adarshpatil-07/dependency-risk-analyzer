import type {
  AdvisoryRecord,
  AnalysisReportResponse,
  AnalysisStatusKind,
  FindingRecord,
  ReportNode,
  SeverityBucket,
} from '../../api/types'

const SEVERITY_ORDER: SeverityBucket[] = [
  'critical',
  'high',
  'medium',
  'low',
  'unknown',
]

function packageLabel(node: ReportNode): string {
  if (node.is_root) return 'Project root'
  if (node.name && node.version) return `${node.name}@${node.version}`
  return node.name ?? node.install_path ?? node.id
}

function severityLabel(bucket: SeverityBucket): string {
  return bucket === 'unknown'
    ? 'Unknown severity'
    : `${bucket[0].toUpperCase()}${bucket.slice(1)}`
}

function isHttpReference(url: string): boolean {
  return /^https?:\/\//i.test(url)
}

function getFindingNodes(
  finding: FindingRecord,
  nodesById: Map<string, ReportNode>,
): ReportNode[] {
  return (finding.package_ids ?? [])
    .map((packageId) => nodesById.get(packageId))
    .filter((node): node is ReportNode => node !== undefined)
}

function AdvisoryList({
  advisories,
  nodes,
  truncated,
}: {
  advisories: AdvisoryRecord[]
  nodes: ReportNode[]
  truncated: boolean
}) {
  const nodesByAdvisory = new Map<string, ReportNode[]>()
  for (const node of nodes) {
    for (const advisoryId of node.advisory_ids ?? []) {
      const related = nodesByAdvisory.get(advisoryId) ?? []
      related.push(node)
      nodesByAdvisory.set(advisoryId, related)
    }
  }

  if (advisories.length === 0) {
    return <p className="empty-report">No advisories are recorded in this report.</p>
  }

  return (
    <ul className="report-list">
      {advisories.map((advisory) => (
        <li className="report-list-item" key={advisory.id}>
          <div className="finding-title-row">
            <h3>{advisory.summary || advisory.id}</h3>
            <span className={`severity-badge severity-${advisory.severity.bucket}`}>
              {severityLabel(advisory.severity.bucket)}
            </span>
          </div>
          <p className="advisory-id">
            Advisory <code>{advisory.id}</code>
          </p>
          {advisory.details_text ? (
            <p className="report-description">{advisory.details_text}</p>
          ) : null}
          <p className="installation-heading">Affected installation paths</p>
          {(nodesByAdvisory.get(advisory.id) ?? []).length > 0 ? (
            <ul className="path-list">
              {(nodesByAdvisory.get(advisory.id) ?? []).map((node) => (
                <li key={node.id}>
                  <strong>{packageLabel(node)}</strong>
                  {node.install_path ? <code>{node.install_path}</code> : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="quiet-note">
              No matching installation path is present in the returned graph
              {truncated ? '; the graph is truncated.' : '.'}
            </p>
          )}
          {advisory.fixed_versions.length > 0 ? (
            <p className="quiet-note">
              Fixed versions: {advisory.fixed_versions.join(', ')}
            </p>
          ) : null}
          {advisory.references.length > 0 ? (
            <ul className="reference-list" aria-label={`References for ${advisory.id}`}>
              {advisory.references.map((reference) => (
                <li key={`${advisory.id}-${reference.url}`}>
                  {isHttpReference(reference.url) ? (
                    <a href={reference.url} target="_blank" rel="noreferrer noopener">
                      {reference.type}
                    </a>
                  ) : (
                    <span>{reference.type} (link unavailable)</span>
                  )}
                </li>
              ))}
            </ul>
          ) : null}
        </li>
      ))}
    </ul>
  )
}

function FindingList({
  findings,
  nodesById,
}: {
  findings: FindingRecord[]
  nodesById: Map<string, ReportNode>
}) {
  if (findings.length === 0) {
    return <p className="empty-report">No findings are recorded in this report.</p>
  }

  return (
    <ul className="report-list">
      {findings.map((finding) => {
        const relatedNodes = getFindingNodes(finding, nodesById)
        const unresolvedIds = (finding.package_ids ?? []).filter(
          (packageId) => !nodesById.has(packageId),
        )
        return (
          <li className="report-list-item" key={finding.id}>
            <div className="finding-title-row">
              <h3>{finding.title}</h3>
              <span className="kind-badge">{finding.kind.replace('_', ' ')}</span>
            </div>
            <p className="report-description">{finding.description}</p>
            <p className="finding-rule">
              Rule <code>{finding.rule_id}</code>
            </p>
            {relatedNodes.length > 0 || unresolvedIds.length > 0 ? (
              <ul className="path-list">
                {relatedNodes.map((node) => (
                  <li key={node.id}>
                    <strong>{packageLabel(node)}</strong>
                    {node.install_path ? <code>{node.install_path}</code> : null}
                  </li>
                ))}
                {unresolvedIds.map((packageId) => (
                  <li key={packageId}>
                    <strong>Installation path not included in returned graph</strong>
                    <code>{packageId}</code>
                  </li>
                ))}
              </ul>
            ) : null}
            {Object.keys(finding.evidence ?? {}).length > 0 ? (
              <details className="evidence-details">
                <summary>Evidence</summary>
                <pre>{JSON.stringify(finding.evidence, null, 2)}</pre>
              </details>
            ) : null}
          </li>
        )
      })}
    </ul>
  )
}

function OsvCoverage({ nodes, uncheckedCount }: { nodes: ReportNode[]; uncheckedCount: number }) {
  const unverifiedNodes = nodes.filter(
    (node) => !node.is_root && node.osv_status !== 'ok',
  )
  if (uncheckedCount === 0 && unverifiedNodes.length === 0) {
    return (
      <p className="coverage-summary">
        No unchecked dependency instances are reported. This describes query
        coverage, not a risk score.
      </p>
    )
  }

  return (
    <>
      <p className="coverage-summary">
        {uncheckedCount} dependency {uncheckedCount === 1 ? 'instance was' : 'instances were'}{' '}
        not fully checked. Unchecked packages are not treated as safe.
      </p>
      {unverifiedNodes.length > 0 ? (
        <ul className="path-list coverage-list">
          {unverifiedNodes.map((node) => (
            <li key={node.id}>
              <strong>{packageLabel(node)}</strong>
              <span className={`osv-status status-${node.osv_status}`}>
                {node.osv_status === 'error'
                  ? 'Check failed'
                  : node.osv_status === 'skipped'
                    ? 'Not checked'
                    : 'Pending'}
              </span>
              {node.install_path ? <code>{node.install_path}</code> : null}
            </li>
          ))}
        </ul>
      ) : null}
      {uncheckedCount > unverifiedNodes.length ? (
        <p className="quiet-note">
          {uncheckedCount - unverifiedNodes.length} unchecked installation
          {uncheckedCount - unverifiedNodes.length === 1 ? ' path is' : ' paths are'} not
          included in the returned graph.
        </p>
      ) : null}
    </>
  )
}

export function ReportView({
  report,
  status,
}: {
  report: AnalysisReportResponse
  status: Extract<AnalysisStatusKind, 'done' | 'partial'>
}) {
  const { summary, nodes, edges, advisories, findings } = report
  const nodesById = new Map(nodes.map((node) => [node.id, node]))
  const truncated = summary.quality.truncated
  const severityCounts = SEVERITY_ORDER.map((bucket) => ({
    bucket,
    count: summary.advisories.by_bucket[bucket] ?? 0,
  }))

  return (
    <div className="report-view">
      {status === 'partial' || summary.quality.partial ? (
        <div className="report-notice notice-warning" role="status">
          <strong>Some analysis results are incomplete.</strong>
          {summary.quality.notes.length > 0 ? (
            <ul>
              {summary.quality.notes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          ) : (
            <p>Review OSV coverage and report limits before drawing conclusions.</p>
          )}
        </div>
      ) : null}

      {truncated ? (
        <div className="report-notice notice-warning" role="status">
          <strong>The returned graph is limited to 1,000 nodes.</strong>
          <p>
            Some installation paths may not be included. The full dependency
            installation count remains available in the summary.
          </p>
          {summary.quality.limits_hit.length > 0 ? (
            <p>Limit recorded: {summary.quality.limits_hit.join(', ')}</p>
          ) : null}
        </div>
      ) : null}

      <section className="report-section" aria-labelledby="overview-title">
        <div className="section-heading">
          <h2 id="overview-title">Report overview</h2>
          <p>
            {summary.target.name ?? 'npm project'}
            {summary.target.version ? `, version ${summary.target.version}` : ''}
          </p>
        </div>
        <dl className="summary-grid">
          <div className="summary-stat">
            <dt>Dependency installations</dt>
            <dd>{summary.counts.nodes.toLocaleString()}</dd>
          </div>
          <div className="summary-stat">
            <dt>Affected package identities</dt>
            <dd>{summary.advisories.packages_affected.toLocaleString()}</dd>
          </div>
          <div className="summary-stat">
            <dt>Advisories</dt>
            <dd>{summary.advisories.total.toLocaleString()}</dd>
          </div>
          <div className="summary-stat">
            <dt>Unchecked OSV instances</dt>
            <dd>{summary.quality.osv_unchecked.toLocaleString()}</dd>
          </div>
        </dl>
        <div className="summary-detail-grid">
          <div>
            <h3>Severity breakdown</h3>
            <ul className="severity-list">
              {severityCounts.map(({ bucket, count }) => (
                <li key={bucket}>
                  <span className={`severity-badge severity-${bucket}`}>
                    {severityLabel(bucket)}
                  </span>
                  <strong>{count.toLocaleString()}</strong>
                </li>
              ))}
            </ul>
          </div>
          <dl className="structure-metrics">
            <div>
              <dt>Direct dependencies</dt>
              <dd>{summary.counts.direct.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Transitive dependencies</dt>
              <dd>{summary.counts.transitive.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Longest dependency chain</dt>
              <dd>{summary.depth.longest_chain.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Duplicate package names</dt>
              <dd>{summary.structural.duplicate_names.toLocaleString()}</dd>
            </div>
          </dl>
        </div>
      </section>

      <section className="report-section" aria-labelledby="coverage-title">
        <div className="section-heading">
          <h2 id="coverage-title">Vulnerability scan coverage</h2>
          <p>Query results stay distinct from packages that were skipped or unavailable.</p>
        </div>
        <OsvCoverage nodes={nodes} uncheckedCount={summary.quality.osv_unchecked} />
      </section>

      <section className="report-section" aria-labelledby="advisories-title">
        <div className="section-heading">
          <h2 id="advisories-title">Advisories</h2>
          <p>{summary.advisories.total.toLocaleString()} advisory records in this report.</p>
        </div>
        <AdvisoryList
          advisories={advisories}
          nodes={nodes}
          truncated={truncated}
        />
      </section>

      <section className="report-section" aria-labelledby="findings-title">
        <div className="section-heading">
          <h2 id="findings-title">Findings</h2>
          <p>{findings.length.toLocaleString()} explainable findings.</p>
        </div>
        <FindingList findings={findings} nodesById={nodesById} />
      </section>

      <section className="report-section" aria-labelledby="graph-title">
        <div className="section-heading">
          <h2 id="graph-title">Dependency graph</h2>
        </div>
        <div className="graph-placeholder">
          <p>
            Interactive graph exploration is planned for a later stage. This
            report contains {nodes.length.toLocaleString()} nodes, including the
            project root, and {edges.length.toLocaleString()} directed
            relationships.
          </p>
          {truncated ? (
            <p className="notice-warning">
              The returned graph is truncated. It is not a complete view of all
              dependency installations.
            </p>
          ) : (
            <p className="quiet-note">
              Relationship direction follows the report API: dependent to dependency.
            </p>
          )}
        </div>
      </section>
    </div>
  )
}
