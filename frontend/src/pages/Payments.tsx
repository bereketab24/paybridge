import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { money, when, type Me, type Payment, type Refund } from "../types";

const CAN_CREATE = new Set(["MERCHANT_OWNER", "MERCHANT_OPERATOR"]);

export function Payments({ me }: { me: Me }) {
  const client = useQueryClient();
  const payments = useQuery({ queryKey: ["payments"], queryFn: () => api.get<Payment[]>("/api/payments") });
  const [amount, setAmount] = useState("");
  const [currency, setCurrency] = useState("EUR");
  const [description, setDescription] = useState("");
  const [created, setCreated] = useState<Payment | null>(null);
  const [error, setError] = useState("");
  const [refunding, setRefunding] = useState<Payment | null>(null);

  const create = useMutation({
    mutationFn: () => api.post<Payment>("/api/payments", {
      amount: Math.round(Number(amount) * 100), currency, description,
    }),
    onSuccess: (payment) => {
      setCreated(payment);
      setAmount("");
      setDescription("");
      setError("");
      void client.invalidateQueries({ queryKey: ["payments"] });
    },
    onError: (e) => setError(e instanceof ApiError ? e.detail : "Could not create the payment"),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    create.mutate();
  };

  return (
    <section>
      <h2>Payments</h2>
      {CAN_CREATE.has(me.role) && (
        <form className="card inline" onSubmit={submit}>
          <label>Amount<input type="number" min="0.5" max="10000" step="0.01" required value={amount} onChange={(e) => setAmount(e.target.value)} /></label>
          <label>Currency
            <select value={currency} onChange={(e) => setCurrency(e.target.value)}>
              <option>EUR</option><option>PLN</option><option>USD</option>
            </select>
          </label>
          <label className="grow">Description<input required maxLength={200} value={description} onChange={(e) => setDescription(e.target.value)} /></label>
          <button type="submit" disabled={create.isPending}>Create payment link</button>
        </form>
      )}
      {error && <p className="error">{error}</p>}
      {created?.checkoutUrl && (
        <p className="notice">Payment created. Send the customer to <a href={created.checkoutUrl} target="_blank" rel="noreferrer">Stripe Checkout</a>.</p>
      )}
      {(me.role === "MERCHANT_OWNER" || me.role === "AUDITOR") && <p><a href="/api/payments/export">Export CSV</a></p>}
      <table>
        <thead><tr><th>Created</th><th>Description</th><th>Amount</th><th>Refunded</th><th>Status</th><th /></tr></thead>
        <tbody>
          {payments.data?.map((p) => (
            <tr key={p.id}>
              <td>{when(p.createdAt)}</td>
              <td>{p.description}</td>
              <td>{money(p.amount, p.currency)}</td>
              <td>{p.refundedAmount ? money(p.refundedAmount, p.currency) : ""}</td>
              <td><span className={`badge ${p.status.toLowerCase()}`}>{p.status}</span></td>
              <td>
                {p.checkoutUrl && <a href={p.checkoutUrl} target="_blank" rel="noreferrer">Checkout link</a>}
                {CAN_CREATE.has(me.role) && (p.status === "PAID" || p.status === "PARTIALLY_REFUNDED") && (
                  <button className="link" onClick={() => setRefunding(p)}>Refund</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {refunding && <RefundDialog payment={refunding} onClose={() => setRefunding(null)} />}
    </section>
  );
}

function RefundDialog({ payment, onClose }: { payment: Payment; onClose: () => void }) {
  const client = useQueryClient();
  const remaining = payment.amount - payment.refundedAmount;
  const [amount, setAmount] = useState((remaining / 100).toFixed(2));
  // One key per dialog: a double click or a retry sends the same key, so only one refund is created (SR-08).
  const [idempotencyKey] = useState(() => crypto.randomUUID());
  const [error, setError] = useState("");
  const request = useMutation({
    mutationFn: () => api.post<Refund>(`/api/payments/${payment.id}/refunds`,
      { amount: Math.round(Number(amount) * 100) }, { "Idempotency-Key": idempotencyKey }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["payments"] });
      void client.invalidateQueries({ queryKey: ["refunds"] });
      onClose();
    },
    onError: (e) => setError(e instanceof ApiError ? e.detail : "Refund failed"),
  });
  return (
    <div className="overlay">
      <form className="dialog" onSubmit={(e) => { e.preventDefault(); request.mutate(); }}>
        <h2>Refund {payment.description}</h2>
        <p className="muted">Up to {money(remaining, payment.currency)}. Refunds above the approval threshold wait for a second owner.</p>
        <label>Amount ({payment.currency.toUpperCase()})<input type="number" min="0.01" step="0.01" required value={amount} onChange={(e) => setAmount(e.target.value)} /></label>
        {error && <p className="error">{error}</p>}
        <div className="row">
          <button type="submit" disabled={request.isPending}>Request refund</button>
          <button type="button" className="secondary" onClick={onClose}>Cancel</button>
        </div>
      </form>
    </div>
  );
}
