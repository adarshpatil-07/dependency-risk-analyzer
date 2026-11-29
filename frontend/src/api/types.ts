import type { components } from './generated/schema'

export type Schemas = components['schemas']

export type HealthResponse = Schemas['HealthResponse']
export type ErrorDetail = Schemas['ErrorDetail']
export type ErrorResponse = Schemas['ErrorResponse']
export type AnalysisSubmissionRequest = Schemas['AnalysisSubmissionRequest']
export type AnalysisAcceptedResponse = Schemas['AnalysisAcceptedResponse']
export type AnalysisStatusResponse = Schemas['AnalysisStatusResponse']
export type AnalysisReportResponse = Schemas['AnalysisReportResponse']
