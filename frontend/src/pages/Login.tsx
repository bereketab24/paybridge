import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import type { Me } from "../types";

/** Two steps (SR-02): the password, then a code from the authenticator app. */
export function Login({ onLoggedIn }: { onLoggedIn: (me: Me) => void }) {
  const [step, setStep] = useState<"password" | "code">("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");

  const submitPassword = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    try {
      await api.post("/api/auth/login", { email, password });
      setPassword("");
      setStep("code");
    } catch (e) {
      setError(e instanceof ApiError && e.status === 429 ? "Too many attempts. Wait a minute." : "Invalid credentials");
    }
  };

  const submitCode = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    try {
      onLoggedIn(await api.post<Me>("/api/auth/mfa", { code }));
    } catch {
      setError("Invalid code. Log in again if this keeps happening.");
    }
  };

  return (
    <div className="center">
      <div className="card narrow">
        <h1>PayBridge</h1>
        {step === "password" ? (
          <form onSubmit={submitPassword}>
            <label>Email<input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
            <label>Password<input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
            <button type="submit">Continue</button>
            <a href="/forgot-password">Forgot your password?</a>
          </form>
        ) : (
          <form onSubmit={submitCode}>
            <label>Authenticator code<input inputMode="numeric" pattern="\d{6}" maxLength={6} autoComplete="one-time-code" autoFocus required value={code} onChange={(e) => setCode(e.target.value)} /></label>
            <button type="submit">Log in</button>
          </form>
        )}
        {error && <p className="error">{error}</p>}
      </div>
    </div>
  );
}
