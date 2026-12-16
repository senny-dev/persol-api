import { HttpError } from './http';

export function asObject(v: unknown): Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) {
    throw new HttpError(400, 'invalid_body');
  }
  return v as Record<string, unknown>;
}

export function str(v: unknown, field: string, min: number, max: number): string {
  if (typeof v !== 'string') throw new HttpError(400, `invalid_${field}`);
  const t = v.trim();
  if (t.length < min || t.length > max) throw new HttpError(400, `invalid_${field}`);
  return t;
}

export function optStr(v: unknown, field: string, max: number): string | null {
  if (v === undefined || v === null || v === '') return null;
  return str(v, field, 1, max);
}

export function optEpoch(v: unknown, field: string): number | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'number' || !Number.isInteger(v) || v <= 0) {
    throw new HttpError(400, `invalid_${field}`);
  }
  return v;
}

export function bool(v: unknown, field: string): boolean {
  if (typeof v !== 'boolean') throw new HttpError(400, `invalid_${field}`);
  return v;
}

/** 4桁の数字の PIN */
export function pin(v: unknown, field: string): string {
  if (typeof v !== 'string' || !/^\d{4}$/.test(v)) throw new HttpError(400, `invalid_${field}`);
  return v;
}
