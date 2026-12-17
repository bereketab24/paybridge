import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { tokenFromFragment, type Enrolment } from "../types";
import { QrCode } from "../QrCode";

function errorText(e: unknown): string {
  return e instanceof ApiError && e.detail ? e.detail : "Something went wrong. Try again.";
}

/**
 * Accepting an invitation or completing an MFA reset: set or prove the password, then scan the
 * secret into an authenticator app and confirm with its first code. The token comes from the URL
 * fragment, which the browser never sends to a server or logs.
 */
export function Enrol({ kind }: { kind: "invitation" | "mfa-reset" }) {
  const token = tokenFromFragment();
  const base = kind === "invitation" ? "/api/invitations" : "/api/mfa-reset";
  const [password, setPassword] = useState("");
  const [enrolment, setEnrolment] = useState<Enrolment | null>(null);
  const [code, setCode] = useState("");
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");

  const accept = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    try {
      setEnrolment(await api.post<Enrolment>(`${base}/accept`, { token, password }));
      setPassword("");
    } catch (e) {
      setError(errorText(e));
    }
  };

  const confirm = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    try {
      await api.post(`${base}/confirm`, { token, code });
      window.history.replaceState(null, "", window.location.pathname);
      setDone(true);
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <div className="center">
      <div className="card narrow">
        <h1>{kind === "invitation" ? "Set up your PayBridge account" : "Set up your authenticator again"}</h1>
        {done ? (
          <p>Done. <a href="/">Log in</a> with your password and a code from your authenticator.</p>
        ) : !enrolment ? (
          <form onSubmit={accept}>
            <label>
              {kind === "invitation" ? "Choose a password (12 to 128 characters)" : "Your password"}
              <input type="password" autoComplete={kind === "invitation" ? "new-password" : "current-password"} required minLength={kind === "invitation" ? 12 : 1} value={password} onChange={(e) => setPassword(e.target.value)} />
            </label>
            <button type="submit">Continue</button>
          </form>
        ) : (
          <form onSubmit={confirm}>
            <p>Scan this code with your authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Aegis):</p>
            <QrCode value={enrolment.otpauthUri} />
            <p className="muted">Can't scan it? Enter this key manually:</p>
            <code className="secret">{enrolment.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
            <label>First code from the app<input inputMode="numeric" pattern="\d{6}" maxLength={6} required value={code} onChange={(e) => setCode(e.target.value)} /></label>
            <button type="submit">Confirm</button>
          </form>
        )}
        {error && <p className="error">{error}</p>}
      </div>
    </div>
  );
}

export function ForgotPassword() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    await api.post("/api/password-reset/request", { email }).catch(() => undefined);
    setSent(true);
  };
  return (
    <div className="center">
      <div className="card narrow">
        <h1>Reset your password</h1>
        {sent ? <p>If that address has an account, a reset link is on its way. It works once, for 30 minutes.</p> : (
          <form onSubmit={submit}>
            <label>Email<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
            <button type="submit">Send reset link</button>
          </form>
        )}
      </div>
    </div>
  );
}

export function ResetPassword() {
  const token = tokenFromFragment();
  const [password, setPassword] = useState("");
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      await api.post("/api/password-reset/complete", { token, newPassword: password });
      window.history.replaceState(null, "", window.location.pathname);
      setDone(true);
    } catch (e) {
      setError(errorText(e));
    }
  };
  return (
    <div className="center">
      <div className="card narrow">
        <h1>Choose a new password</h1>
        {done ? <p>Password changed and every session ended. <a href="/">Log in</a>.</p> : (
          <form onSubmit={submit}>
            <label>New password (12 to 128 characters)<input type="password" autoComplete="new-password" minLength={12} required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
            <button type="submit">Change password</button>
          </form>
        )}
        {error && <p className="error">{error}</p>}
      </div>
    </div>
  );
}

export function CheckoutResult({ success }: { success: boolean }) {
  return (
    <div className="center">
      <div className="card narrow">
        <h1>{success ? "Thank you" : "Payment cancelled"}</h1>
        <p>{success ? "Your payment was received. The merchant sees it as soon as Stripe confirms it." : "No money was taken. You can close this page."}</p>
      </div>
    </div>
  );
}
