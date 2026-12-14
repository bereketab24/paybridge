import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { useStepUp } from "../stepup";
import { ROLE_LABELS, type Me, type Role, type UserSummary } from "../types";

const MERCHANT_ROLES: Role[] = ["MERCHANT_OWNER", "MERCHANT_OPERATOR", "AUDITOR"];

/** An owner's users (F2): invite, change role (step-up), remove, reset MFA. */
export function Users({ me }: { me: Me }) {
  const client = useQueryClient();
  const stepUp = useStepUp();
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<UserSummary[]>("/api/users") });
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("MERCHANT_OPERATOR");
  const [message, setMessage] = useState("");
  const done = (text: string) => { setMessage(text); void client.invalidateQueries({ queryKey: ["users"] }); };
  const fail = (e: unknown) => setMessage(e instanceof ApiError ? e.detail || `Refused (${e.status})` : "Failed");

  const invite = useMutation({
    mutationFn: () => api.post("/api/users/invitations", { email, role }),
    onSuccess: () => { done(`Invitation sent to ${email}.`); setEmail(""); },
    onError: fail,
  });
  const changeRole = useMutation({
    mutationFn: ({ id, newRole }: { id: string; newRole: Role }) => stepUp(() => api.put(`/api/users/${id}/role`, { role: newRole })),
    onSuccess: () => done("Role changed. The user's sessions have ended."),
    onError: fail,
  });
  const remove = useMutation({ mutationFn: (id: string) => api.del(`/api/users/${id}`), onSuccess: () => done("User removed."), onError: fail });
  const resetMfa = useMutation({
    mutationFn: (id: string) => api.post(`/api/users/${id}/mfa-reset`),
    onSuccess: () => done("Authenticator reset. The user received a link to set up a new one."),
    onError: fail,
  });

  return (
    <section>
      <h2>Users</h2>
      <form className="card inline" onSubmit={(e: FormEvent) => { e.preventDefault(); invite.mutate(); }}>
        <label className="grow">Email<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label>Role
          <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {MERCHANT_ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
          </select>
        </label>
        <button type="submit">Invite</button>
      </form>
      {message && <p className="notice">{message}</p>}
      <table>
        <thead><tr><th>Email</th><th>Role</th><th>Status</th><th /></tr></thead>
        <tbody>
          {users.data?.map((u) => (
            <tr key={u.id}>
              <td>{u.email}</td>
              <td>
                {u.id === me.id || !u.active ? ROLE_LABELS[u.role] : (
                  <select value={u.role} onChange={(e) => changeRole.mutate({ id: u.id, newRole: e.target.value as Role })}>
                    {MERCHANT_ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
                  </select>
                )}
              </td>
              <td>{!u.active ? "Removed" : u.locked ? "Locked" : "Active"}</td>
              <td>
                {u.id !== me.id && u.active && (
                  <>
                    {u.role !== "MERCHANT_OWNER" && <button className="link" onClick={() => resetMfa.mutate(u.id)}>Reset MFA</button>}
                    <button className="link danger" onClick={() => remove.mutate(u.id)}>Remove</button>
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
