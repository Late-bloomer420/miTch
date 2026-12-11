/** Phase-0 event times are numeric milliseconds. Never coerce an unknown time to the epoch. */
export function auditTimestampOrNull(value: unknown): number | null {
    return typeof value === 'number' && Number.isFinite(new Date(value).getTime()) ? value : null;
}
