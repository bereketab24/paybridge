import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "./api/client";

type Health = { status: string };

export function App() {
  const health = useQuery({
    queryKey: ["health"],
    queryFn: () => apiFetch<Health>("/actuator/health"),
  });

  return (
    <main>
      <h1>PayBridge</h1>
      <p>Service status: {health.isPending ? "checking" : health.isError ? "unreachable" : health.data.status}</p>
    </main>
  );
}
