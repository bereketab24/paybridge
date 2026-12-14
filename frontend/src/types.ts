export type Role = "PLATFORM_ADMIN" | "MERCHANT_OWNER" | "MERCHANT_OPERATOR" | "AUDITOR";

export type Me = { id: string; email: string; role: Role; merchantId: string | null };

export type Payment = {
  id: string;
  amount: number;
  currency: string;
  description: string;
  status: string;
  refundedAmount: number;
  checkoutUrl: string | null;
  createdBy: string;
  createdAt: string;
  paidAt: string | null;
};

export type Refund = {
  id: string;
  paymentId: string;
  amount: number;
  status: string;
  requestedBy: string;
  requestedByLabel: string;
  decidedBy: string | null;
  sentToStripe: boolean;
  createdAt: string;
};

export type ApiKey = {
  id: string;
  keyId: string;
  prefix: string;
  label: string;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
};

export type CreatedKey = { id: string; keyId: string; prefix: string; label: string; key: string };

export type UserSummary = { id: string; email: string; role: Role; active: boolean; locked: boolean };

export type Merchant = {
  id: string;
  name: string;
  status: string;
  refundApprovalThreshold: number;
  stripeConnected: boolean;
  payoutLast4: string | null;
  createdAt: string;
};

export type Summary = {
  merchantId: string;
  merchantName: string;
  currency: string;
  payments: number;
  paidPayments: number;
  paidAmount: number;
};

export type AuditEntry = {
  seq: number;
  occurredAt: string;
  actor: string;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  details: string;
  hash: string;
};

export type Enrolment = { otpauthUri: string; secret: string };

export const ROLE_LABELS: Record<Role, string> = {
  PLATFORM_ADMIN: "Platform admin",
  MERCHANT_OWNER: "Owner",
  MERCHANT_OPERATOR: "Operator",
  AUDITOR: "Auditor",
};

export function money(minorUnits: number, currency: string): string {
  return `${(minorUnits / 100).toFixed(2)} ${currency.toUpperCase()}`;
}

export function when(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "-";
}

/** Reads a single-use token from the URL fragment (#token=...), which browsers never send to servers. */
export function tokenFromFragment(): string {
  return new URLSearchParams(window.location.hash.slice(1)).get("token") ?? "";
}
