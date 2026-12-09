// Security rule validation suite covering the Dirty Dozen payloads from security_spec.md.
// Mirrors the exact schema and transition invariants enforced in firestore.rules.

interface AuthContext {
  uid: string;
  emailVerified: boolean;
}

interface LostItemPayload {
  itemName?: unknown;
  category?: unknown;
  foundLocation?: unknown;
  status?: unknown;
  ownerId?: unknown;
  createdAt?: unknown;
  updatedAt?: unknown;
  [extraKey: string]: unknown;
}

const VALID_ID_RE = /^[a-zA-Z0-9_-]+$/;
const ALLOWED_KEYS = ['itemName', 'category', 'foundLocation', 'status', 'ownerId', 'createdAt', 'updatedAt'];

function isValidLostItemShape(data: LostItemPayload): boolean {
  const keys = Object.keys(data);
  if (!ALLOWED_KEYS.every((k) => keys.includes(k))) return false;
  if (!keys.every((k) => ALLOWED_KEYS.includes(k))) return false;
  if (typeof data.itemName !== 'string' || data.itemName.length < 1 || data.itemName.length > 100) return false;
  if (typeof data.category !== 'string' || data.category.length < 1 || data.category.length > 50) return false;
  if (typeof data.foundLocation !== 'string' || data.foundLocation.length < 1 || data.foundLocation.length > 120) return false;
  if (data.status !== '보관중' && data.status !== '반환 완료') return false;
  if (typeof data.ownerId !== 'string' || data.ownerId.length < 1 || data.ownerId.length > 128 || !VALID_ID_RE.test(data.ownerId)) return false;
  return true;
}

export function simulateCreate(auth: AuthContext | null, itemId: string, data: LostItemPayload, serverTime: number): 'ALLOW' | 'PERMISSION_DENIED' {
  if (!auth || !auth.emailVerified) return 'PERMISSION_DENIED';
  if (!itemId || itemId.length > 128 || !VALID_ID_RE.test(itemId)) return 'PERMISSION_DENIED';
  if (!isValidLostItemShape(data)) return 'PERMISSION_DENIED';
  if (data.ownerId !== auth.uid) return 'PERMISSION_DENIED';
  if (data.status !== '보관중') return 'PERMISSION_DENIED';
  if (data.createdAt !== serverTime || data.updatedAt !== serverTime) return 'PERMISSION_DENIED';
  return 'ALLOW';
}

export function simulateUpdate(
  auth: AuthContext | null,
  itemId: string,
  existing: LostItemPayload,
  incoming: LostItemPayload,
  serverTime: number
): 'ALLOW' | 'PERMISSION_DENIED' {
  if (!auth || !auth.emailVerified) return 'PERMISSION_DENIED';
  if (!itemId || itemId.length > 128 || !VALID_ID_RE.test(itemId)) return 'PERMISSION_DENIED';
  if (!isValidLostItemShape(incoming)) return 'PERMISSION_DENIED';
  if (existing.ownerId !== auth.uid) return 'PERMISSION_DENIED';
  if (incoming.ownerId !== existing.ownerId || incoming.createdAt !== existing.createdAt) return 'PERMISSION_DENIED';
  if (incoming.updatedAt !== serverTime) return 'PERMISSION_DENIED';
  if (existing.status !== '보관중' || incoming.status !== '반환 완료') return 'PERMISSION_DENIED';
  const changedKeys = Object.keys(incoming).filter((k) => incoming[k] !== existing[k]);
  if (!changedKeys.every((k) => k === 'status' || k === 'updatedAt')) return 'PERMISSION_DENIED';
  return 'ALLOW';
}
