import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { useStepUp } from "../stepup";
import { when, type ApiKey, type CreatedKey } from "../types";

/** API keys (F3, SR-12). A new key is shown exactly once; creating and rotating need step-up. */
export function ApiKeys() {
  const client = useQueryClient();
  const stepUp = useStepUp();
  const keys = useQuery({ queryKey: ["api-keys"], queryFn: () => api.get<ApiKey[]>("/api/api-keys") });
  const [label, setLabel] = useState("");
  const [shown, setShown] = useState<CreatedKey | null>(null);
  const [error, setError] = useState("");
  const refresh = () => void client.invalidateQueries({ queryKey: ["api-keys"] });
  const fail = (e: unknown) => setError(e instanceof ApiError ? e.detail : e instanceof Error ? e.message : "Failed");

  const create = useMutation({
    mutationFn: () => stepUp(() => api.post<CreatedKey>("/api/api-keys", { label })),
    onSuccess: (key) => { setShown(key); setLabel(""); setError(""); refresh(); },
    onError: fail,
  });
  const rotate = useMutation({
    mutationFn: (id: string) => stepUp(() => api.post<CreatedKey>(`/api/api-keys/${id}/rotate`)),
    onSuccess: (key) => { setShown(key); refresh(); },
    onError: fail,
  });
  const revoke = useMutation({ mutationFn: (id: string) => api.del(`/api/api-keys/${id}`), onSuccess: refresh, onError: fail });

  return (
    <section>
      <h2>API keys</h2>
      <form className="card inline" onSubmit={(e: FormEvent) => { e.preventDefault(); create.mutate(); }}>
        <label className="grow">Label<input required maxLength={80} value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Shop backend" /></label>
        <button type="submit">Create key</button>
      </form>
      {error && <p className="error">{error}</p>}
      {shown && (
        <div className="notice">
          <p>Copy this key now. PayBridge stores only its hash and cannot show it again.</p>
          <code className="secret">{shown.key}</code>
          <button className="secondary" onClick={() => setShown(null)}>I have stored it</button>
        </div>
      )}
      <table>
        <thead><tr><th>Key</th><th>Label</th><th>Created</th><th>Last used</th><th>Status</th><th /></tr></thead>
        <tbody>
          {keys.data?.map((k) => (
            <tr key={k.id}>
              <td className="mono">{k.prefix}_…</td>
              <td>{k.label}</td>
              <td>{when(k.createdAt)}</td>
              <td>{when(k.lastUsedAt)}</td>
              <td>{k.revokedAt ? "Revoked" : "Active"}</td>
              <td>
                {!k.revokedAt && (
                  <>
                    <button className="link" onClick={() => rotate.mutate(k.id)}>Rotate</button>
                    <button className="link danger" onClick={() => revoke.mutate(k.id)}>Revoke</button>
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
