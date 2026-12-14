import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiError, primeCsrf } from "./api/client";
import { Admin } from "./pages/Admin";
import { ApiKeys } from "./pages/ApiKeys";
import { Audit } from "./pages/Audit";
import { Login } from "./pages/Login";
import { Payments } from "./pages/Payments";
import { Refunds } from "./pages/Refunds";
import { Settings } from "./pages/Settings";
import { CheckoutResult, Enrol, ForgotPassword, ResetPassword } from "./pages/TokenPages";
import { Users } from "./pages/Users";
import { StepUpProvider } from "./stepup";
import { ROLE_LABELS, type Me, type Role } from "./types";

type Tab = "payments" | "refunds" | "keys" | "users" | "settings" | "audit" | "merchants";

/** The navigation mirrors the permission matrix; the API enforces it regardless (SR-05). */
const TABS: Record<Role, Tab[]> = {
  PLATFORM_ADMIN: ["merchants", "audit"],
  MERCHANT_OWNER: ["payments", "refunds", "keys", "users", "settings", "audit"],
  MERCHANT_OPERATOR: ["payments", "refunds", "settings"],
  AUDITOR: ["payments", "refunds", "settings", "audit"],
};

const TAB_LABELS: Record<Tab, string> = {
  payments: "Payments", refunds: "Refunds", keys: "API keys", users: "Users",
  settings: "Merchant", audit: "Audit log", merchants: "Merchants",
};

export function App() {
  switch (window.location.pathname) {
    case "/invite": return <Enrol kind="invitation" />;
    case "/mfa-reset": return <Enrol kind="mfa-reset" />;
    case "/forgot-password": return <ForgotPassword />;
    case "/reset-password": return <ResetPassword />;
    case "/checkout/complete": return <CheckoutResult success />;
    case "/checkout/cancelled": return <CheckoutResult success={false} />;
    default: return <Dashboard />;
  }
}

function Dashboard() {
  const client = useQueryClient();
  const me = useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      await primeCsrf();
      try {
        return await api.get<Me>("/api/auth/me");
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) {
          return null;
        }
        throw e;
      }
    },
    retry: false,
  });

  if (me.isPending) {
    return <p className="center">Loading…</p>;
  }
  if (me.isError) {
    return <p className="center error">PayBridge is unreachable.</p>;
  }
  if (!me.data) {
    return <Login onLoggedIn={(user) => client.setQueryData(["me"], user)} />;
  }
  return (
    <StepUpProvider>
      <Shell me={me.data} onLogout={async () => {
        await api.post("/api/auth/logout").catch(() => undefined);
        // Nothing from the session stays in memory after logout.
        client.clear();
        window.location.assign("/");
      }} />
    </StepUpProvider>
  );
}

function Shell({ me, onLogout }: { me: Me; onLogout: () => void }) {
  const tabs = TABS[me.role];
  const [tab, setTab] = useState<Tab>(tabs[0] ?? "payments");
  return (
    <div className="layout">
      <header>
        <strong>PayBridge</strong>
        <nav>
          {tabs.map((t) => (
            <button key={t} className={t === tab ? "tab active" : "tab"} onClick={() => setTab(t)}>{TAB_LABELS[t]}</button>
          ))}
        </nav>
        <span className="muted">{me.email} · {ROLE_LABELS[me.role]}</span>
        <button className="secondary" onClick={onLogout}>Log out</button>
      </header>
      <main>
        {tab === "payments" && <Payments me={me} />}
        {tab === "refunds" && <Refunds me={me} />}
        {tab === "keys" && <ApiKeys />}
        {tab === "users" && <Users me={me} />}
        {tab === "settings" && <Settings me={me} />}
        {tab === "audit" && <Audit me={me} />}
        {tab === "merchants" && <Admin />}
      </main>
    </div>
  );
}
