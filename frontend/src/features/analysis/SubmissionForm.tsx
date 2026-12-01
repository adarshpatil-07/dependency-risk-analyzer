import { useMutation } from '@tanstack/react-query'
import {
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from 'react'
import { useNavigate } from 'react-router'

import { ApiClientError, apiClient } from '../../api/client'
import type { AnalysisSubmissionRequest } from '../../api/types'

type FileKind = 'packageJson' | 'packageLockJson'
type FileSelection = Record<FileKind, File | null>
type FileErrors = Partial<Record<FileKind, string>>

const MAX_PACKAGE_JSON_BYTES = 256 * 1024
const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024

const FILE_DETAILS: Record<
  FileKind,
  { inputId: string; expectedName: string; label: string; maxBytes: number }
> = {
  packageJson: {
    inputId: 'package-json-file',
    expectedName: 'package.json',
    label: 'Package manifest',
    maxBytes: MAX_PACKAGE_JSON_BYTES,
  },
  packageLockJson: {
    inputId: 'package-lock-file',
    expectedName: 'package-lock.json',
    label: 'Package lockfile',
    maxBytes: MAX_LOCKFILE_BYTES,
  },
}

const EMPTY_FILES: FileSelection = {
  packageJson: null,
  packageLockJson: null,
}

function validateFile(file: File, kind: FileKind): string | null {
  const { expectedName, maxBytes } = FILE_DETAILS[kind]
  if (file.name !== expectedName || !file.name.endsWith('.json')) {
    return `Choose a JSON file named ${expectedName}.`
  }
  if (file.size > maxBytes) {
    return `${expectedName} exceeds the ${formatBytes(maxBytes)} limit.`
  }
  return null
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toLocaleString(undefined, { maximumFractionDigits: 1 })} MiB`
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} KiB`
  }
  return `${bytes} bytes`
}

async function readJsonObject(file: File, expectedName: string): Promise<string> {
  let contents: string
  try {
    const bytes = await file.arrayBuffer()
    contents = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    throw new Error(`${expectedName} must be readable UTF-8 text.`)
  }

  try {
    const parsed: unknown = JSON.parse(contents.replace(/^\uFEFF/, ''))
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('not an object')
    }
  } catch {
    throw new Error(`${expectedName} must contain a valid JSON object.`)
  }
  return contents
}

function submissionErrorMessage(error: Error): string {
  if (!(error instanceof ApiClientError)) {
    return 'The analysis could not be submitted. Try again.'
  }
  if (error.code === 'network_error') {
    return 'Could not reach the analysis API. Check the service and try again.'
  }
  if (error.code === 'busy') {
    return 'The analysis queue is full. Try again shortly.'
  }
  return error.message
}

export function SubmissionForm() {
  const navigate = useNavigate()
  const packageInputRef = useRef<HTMLInputElement>(null)
  const lockfileInputRef = useRef<HTMLInputElement>(null)
  const submissionLock = useRef(false)
  const [files, setFiles] = useState<FileSelection>(EMPTY_FILES)
  const [fieldErrors, setFieldErrors] = useState<FileErrors>({})
  const [submissionError, setSubmissionError] = useState<string | null>(null)
  const [readingFiles, setReadingFiles] = useState(false)
  const [includeDev, setIncludeDev] = useState(true)
  const [includeOptional, setIncludeOptional] = useState(true)
  const [dragging, setDragging] = useState<FileKind | null>(null)

  const submission = useMutation({
    mutationFn: (payload: AnalysisSubmissionRequest) =>
      apiClient.submitAnalysis(payload),
  })
  const isBusy = readingFiles || submission.isPending

  function chooseFile(kind: FileKind, file: File | undefined) {
    if (!file || isBusy) return
    const validationError = validateFile(file, kind)
    setSubmissionError(null)
    submission.reset()
    setFieldErrors((current) => ({ ...current, [kind]: validationError ?? undefined }))
    setFiles((current) => ({ ...current, [kind]: validationError ? null : file }))
  }

  function handleFileChange(kind: FileKind, event: ChangeEvent<HTMLInputElement>) {
    chooseFile(kind, event.currentTarget.files?.[0])
    event.currentTarget.value = ''
  }

  function handleDrop(kind: FileKind, event: DragEvent<HTMLLabelElement>) {
    event.preventDefault()
    setDragging(null)
    chooseFile(kind, event.dataTransfer.files[0])
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (submissionLock.current || isBusy) return

    const nextErrors: FileErrors = {}
    if (!files.packageJson) {
      nextErrors.packageJson = 'Choose package.json to continue.'
    }
    if (!files.packageLockJson) {
      nextErrors.packageLockJson = 'Choose package-lock.json to continue.'
    }
    setFieldErrors(nextErrors)
    setSubmissionError(null)

    if (Object.keys(nextErrors).length > 0) {
      if (nextErrors.packageJson) packageInputRef.current?.focus()
      else lockfileInputRef.current?.focus()
      return
    }

    const packageFile = files.packageJson
    const lockfile = files.packageLockJson
    if (!packageFile || !lockfile) return

    submissionLock.current = true
    setReadingFiles(true)
    submission.reset()
    try {
      const [packageJson, packageLockJson] = await Promise.all([
        readJsonObject(packageFile, FILE_DETAILS.packageJson.expectedName),
        readJsonObject(lockfile, FILE_DETAILS.packageLockJson.expectedName),
      ])
      setReadingFiles(false)
      submission.mutate(
        {
          package_json: packageJson,
          package_lock_json: packageLockJson,
          include_dev: includeDev,
          include_optional: includeOptional,
        },
        {
          onSuccess: (accepted) => {
            const reused = accepted.reused ? '?reused=1' : ''
            navigate(
              `/analysis/${encodeURIComponent(accepted.analysis_id)}${reused}`,
            )
          },
          onSettled: () => {
            submissionLock.current = false
          },
        },
      )
    } catch (error) {
      setReadingFiles(false)
      submissionLock.current = false
      setSubmissionError(
        error instanceof Error
          ? error.message
          : 'The selected files could not be read. Select them again.',
      )
    }
  }

  function renderFileField(kind: FileKind) {
    const details = FILE_DETAILS[kind]
    const file = files[kind]
    const error = fieldErrors[kind]
    const inputRef = kind === 'packageJson' ? packageInputRef : lockfileInputRef

    return (
      <div className="upload-field">
        <div className="field-label" id={`${details.inputId}-label`}>
          {details.label} <span>Required</span>
        </div>
        <input
          ref={inputRef}
          id={details.inputId}
          className="file-input visually-hidden"
          type="file"
          accept=".json,application/json"
          aria-labelledby={`${details.inputId}-label`}
          aria-describedby={[
            `${details.inputId}-info`,
            error ? `${details.inputId}-error` : '',
          ]
            .filter(Boolean)
            .join(' ')}
          aria-invalid={Boolean(error)}
          disabled={isBusy}
          onChange={(event) => handleFileChange(kind, event)}
        />
        <label
          className={`file-drop${dragging === kind ? ' is-dragging' : ''}${error ? ' has-error' : ''}`}
          htmlFor={details.inputId}
          onDragEnter={(event) => {
            event.preventDefault()
            setDragging(kind)
          }}
          onDragOver={(event) => event.preventDefault()}
          onDragLeave={() => setDragging(null)}
          onDrop={(event) => handleDrop(kind, event)}
        >
          <span className="file-type" aria-hidden="true">
            JSON
          </span>
          <span className="file-drop-copy">
            <strong>{file ? file.name : `Select ${details.expectedName}`}</strong>
            <span id={`${details.inputId}-info`}>
              {file
                ? formatBytes(file.size)
                : `Drop here or browse, up to ${formatBytes(details.maxBytes)}`}
            </span>
          </span>
        </label>
        <p
          className={`field-message${error ? ' is-error' : ''}`}
          id={`${details.inputId}-error`}
          role={error ? 'alert' : undefined}
        >
          {error ?? ' '}
        </p>
      </div>
    )
  }

  return (
    <form className="submission-form" onSubmit={handleSubmit} noValidate>
      <div className="upload-grid">
        {renderFileField('packageJson')}
        {renderFileField('packageLockJson')}
      </div>
      <fieldset className="analysis-options" disabled={isBusy}>
        <legend>Include in the dependency graph</legend>
        <label className="check-option">
          <input
            type="checkbox"
            checked={includeDev}
            onChange={(event) => setIncludeDev(event.currentTarget.checked)}
          />
          <span>Development dependencies</span>
        </label>
        <label className="check-option">
          <input
            type="checkbox"
            checked={includeOptional}
            onChange={(event) => setIncludeOptional(event.currentTarget.checked)}
          />
          <span>Optional dependencies</span>
        </label>
      </fieldset>
      {submissionError ? (
        <p className="form-alert" role="alert">
          {submissionError}
        </p>
      ) : null}
      {submission.error ? (
        <p className="form-alert" role="alert">
          {submissionErrorMessage(submission.error)}
        </p>
      ) : null}
      <div className="submit-row">
        <button
          className="button button-primary"
          type="submit"
          disabled={isBusy}
          aria-busy={isBusy}
        >
          {readingFiles
            ? 'Reading files…'
            : submission.isPending
              ? 'Submitting…'
              : 'Analyze project'}
        </button>
        <span className="submit-note" aria-live="polite">
          {isBusy ? 'Keep this page open while the request is sent.' : 'No source files are saved in the report.'}
        </span>
      </div>
    </form>
  )
}
