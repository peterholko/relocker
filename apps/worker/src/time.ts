export function nowIso(): string {
  return new Date(Date.now()).toISOString();
}

export function addMinutes(iso: string, minutes: number): string {
  return new Date(Date.parse(iso) + minutes * 60_000).toISOString();
}

export function addHours(iso: string, hours: number): string {
  return addMinutes(iso, hours * 60);
}

export function addDays(iso: string, days: number): string {
  return addMinutes(iso, days * 24 * 60);
}

export function secondsUntil(iso: string, from: string): number {
  return Math.max(0, Math.ceil((Date.parse(iso) - Date.parse(from)) / 1000));
}
