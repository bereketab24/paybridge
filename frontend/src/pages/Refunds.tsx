import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiError } from "../api/client";
import { when, type Me, type Refund } from "../types";

/** Maker-checker (SR-07): owners approve or reject refunds that other people requested. */
export function Refunds({ me }: { me: Me }) {
  const client = useQueryClient();
  const refunds = useQuery({ queryKey: ["refunds"], queryFn: () => api.get<Refund[]>("/api/refunds") });
  const [error, setError] = useState("");
  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approve" | "reject" }) => api.post(`/api/refunds/${id}/${decision}`),
    onSuccess: () => {
      setError("");
      void client.invalidateQueries({ queryKey: ["refunds"] });
      void client.invalidateQueries({ queryKey: ["payments"] });
    },
    onError: (e) => setError(e instanceof ApiError ? (e.status === 403 ? "You cannot decide a refund you requested." : e.detail) : "Failed"),
  });
  return (
    <section>
      <h2>Refunds</h2>
      {error && <p className="error">{error}</p>}
      <table>
        <thead><tr><th>Requested</th><th>Payment</th><th>Amount</th><th>Requested by</th><th>Status</th><th /></tr></thead>
        <tbody>
          {refunds.data?.map((r) => (
            <tr key={r.id}>
              <td>{when(r.createdAt)}</td>
              <td className="mono">{r.paymentId.slice(0, 8)}</td>
              <td>{(r.amount / 100).toFixed(2)}</td>
              <td>{r.requestedByLabel}</td>
              <td><span className={`badge ${r.status.toLowerCase()}`}>{r.status}</span></td>
              <td>
                {me.role === "MERCHANT_OWNER" && r.status === "PENDING_APPROVAL" && r.requestedBy !== me.id && (
                  <>
                    <button className="link" onClick={() => decide.mutate({ id: r.id, decision: "approve" })}>Approve</button>
                    <button className="link danger" onClick={() => decide.mutate({ id: r.id, decision: "reject" })}>Reject</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
