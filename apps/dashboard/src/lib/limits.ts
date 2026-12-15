// shortcut: no API endpoint exposes these, so they copy the backend defaults in
// backend/tervon/core/config.py (Settings.max_upload_bytes, Settings.hourly_analysis_limit).
// Keep them in sync by hand; serve them from the API if a deployment changes them.
export const MAX_UPLOAD_BYTES = 10_000_000;
export const HOURLY_ANALYSIS_LIMIT = 20;

export const MAX_UPLOAD_LABEL = `${MAX_UPLOAD_BYTES / 1_000_000} MB`;
