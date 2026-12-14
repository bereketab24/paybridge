import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { when, type AuditEntry, type Me } from "../types";

/** The hash-chained audit log (SR-17): merchant events for owners and auditors, platform events for admins. */
export function Audit({ me }: { me: Me }) {
  const entries = useQuery({ queryKey: ["audit"], queryFn: () => api.get<AuditEntry[]>("/api/audit") });
  const verify = useQuery({
    queryKey: ["audit-verify"],
    queryFn: () => api.get<{ intact: boolean; firstBrokenSeq?: number }>("/api/audit/verify"),
    enabled: me.role === "PLATFORM_ADMIN",
  });
  return (
    <section>
      <h2>Audit log</h2>
      {verify.data && (
        <p className={verify.data.intact ? "notice" : "error"}>
          {verify.data.intact ? "Hash chain verified: no entry has been changed or removed." : `Chain broken at entry ${verify.data.firstBrokenSeq}.`}
        </p>
      )}
      <table>
        <thead><tr><th>#</th><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th><th>Hash</th></tr></thead>
        <tbody>
          {entries.data?.map((a) => (
            <tr key={a.seq}>
              <td>{a.seq}</td>
              <td>{when(a.occurredAt)}</td>
              <td>{a.actorRole}</td>
              <td>{a.action}</td>
              <td className="mono">{a.targetType}:{a.targetId.slice(0, 13)}</td>
              <td className="mono small">{a.details}</td>
              <td className="mono small">{a.hash.slice(0, 12)}…</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
