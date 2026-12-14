import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiError } from "../api/client";
import { useStepUp } from "../stepup";
import { money, type Me, type Merchant } from "../types";

/** The merchant profile and, for owners, payout changes (F7): step-up, then Stripe's hosted pages. */
export function Settings({ me }: { me: Me }) {
  const stepUp = useStepUp();
  const merchant = useQuery({ queryKey: ["merchant"], queryFn: () => api.get<Merchant>("/api/merchant") });
  const [error, setError] = useState("");
  const payout = useMutation({
    mutationFn: () => stepUp(() => api.post<{ url: string }>("/api/merchant/payout-link")),
    onSuccess: ({ url }) => window.location.assign(url),
    onError: (e) => setError(e instanceof ApiError ? e.detail : e instanceof Error ? e.message : "Failed"),
  });
  const m = merchant.data;
  return (
    <section>
      <h2>Merchant</h2>
      {m && (
        <dl className="card">
          <dt>Name</dt><dd>{m.name}</dd>
          <dt>Status</dt><dd>{m.status}</dd>
          <dt>Stripe account</dt><dd>{m.stripeConnected ? "Connected" : "Not connected"}</dd>
          <dt>Refund approval threshold</dt><dd>{money(m.refundApprovalThreshold, "")} (per payment currency)</dd>
          <dt>Payout account</dt><dd>{m.payoutLast4 ? `****${m.payoutLast4}` : "Not set"}</dd>
        </dl>
      )}
      {me.role === "MERCHANT_OWNER" && (
        <>
          <p className="muted">Bank details are entered on Stripe's pages and never pass through PayBridge. Every owner is notified of a change.</p>
          <button onClick={() => payout.mutate()} disabled={payout.isPending}>Set up or change payout account</button>
        </>
      )}
      {error && <p className="error">{error}</p>}
    </section>
  );
}
