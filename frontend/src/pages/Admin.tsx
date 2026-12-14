import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { money, when, type Merchant, type Summary } from "../types";

/** Platform admin (F1, F8): onboard and suspend merchants; payment totals only, never payments (SR-06). */
export function Admin() {
  const client = useQueryClient();
  const merchants = useQuery({ queryKey: ["admin-merchants"], queryFn: () => api.get<Merchant[]>("/api/admin/merchants") });
  const summaries = useQuery({ queryKey: ["admin-summary"], queryFn: () => api.get<Summary[]>("/api/admin/merchants/summary") });
  const [name, setName] = useState("");
  const [ownerEmail, setOwnerEmail] = useState("");
  const [message, setMessage] = useState("");
  const refresh = () => void client.invalidateQueries({ queryKey: ["admin-merchants"] });
  const fail = (e: unknown) => setMessage(e instanceof ApiError ? e.detail : "Failed");

  const onboard = useMutation({
    mutationFn: () => api.post<Merchant>("/api/admin/merchants", { name, ownerEmail }),
    onSuccess: (m) => { setMessage(`${m.name} onboarded; invitation sent to ${ownerEmail}.`); setName(""); setOwnerEmail(""); refresh(); },
    onError: fail,
  });
  const setStatus = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "suspend" | "reactivate" }) => api.post(`/api/admin/merchants/${id}/${action}`),
    onSuccess: refresh,
    onError: fail,
  });

  return (
    <section>
      <h2>Merchants</h2>
      <form className="card inline" onSubmit={(e: FormEvent) => { e.preventDefault(); onboard.mutate(); }}>
        <label className="grow">Merchant name<input required minLength={2} maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label className="grow">Owner email<input type="email" required value={ownerEmail} onChange={(e) => setOwnerEmail(e.target.value)} /></label>
        <button type="submit" disabled={onboard.isPending}>Onboard merchant</button>
      </form>
      {message && <p className="notice">{message}</p>}
      <table>
        <thead><tr><th>Name</th><th>Status</th><th>Stripe</th><th>Created</th><th /></tr></thead>
        <tbody>
          {merchants.data?.map((m) => (
            <tr key={m.id}>
              <td>{m.name}</td>
              <td>{m.status}</td>
              <td>{m.stripeConnected ? "Connected" : "-"}</td>
              <td>{when(m.createdAt)}</td>
              <td>
                <button className={m.status === "ACTIVE" ? "link danger" : "link"}
                        onClick={() => setStatus.mutate({ id: m.id, action: m.status === "ACTIVE" ? "suspend" : "reactivate" })}>
                  {m.status === "ACTIVE" ? "Suspend" : "Reactivate"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <h2>Payment totals</h2>
      <table>
        <thead><tr><th>Merchant</th><th>Currency</th><th>Payments</th><th>Paid</th><th>Paid amount</th></tr></thead>
        <tbody>
          {summaries.data?.map((s) => (
            <tr key={`${s.merchantId}-${s.currency}`}>
              <td>{s.merchantName}</td><td>{s.currency.toUpperCase()}</td><td>{s.payments}</td><td>{s.paidPayments}</td>
              <td>{money(s.paidAmount, s.currency)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
