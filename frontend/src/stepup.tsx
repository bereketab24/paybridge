import { createContext, useCallback, useContext, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError } from "./api/client";

type Run = <T>(action: () => Promise<T>) => Promise<T>;

const StepUpContext = createContext<Run>((action) => action());

/**
 * SR-13: payout changes, API keys and role changes need a fresh authenticator code. When the API
 * answers "step-up required", this asks for a code, sends it, and retries the action once.
 */
export function StepUpProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const pending = useRef<{ resolve: () => void; reject: (e: unknown) => void } | null>(null);

  const askForCode = () =>
    new Promise<void>((resolve, reject) => {
      pending.current = { resolve, reject };
      setCode("");
      setError("");
      setOpen(true);
    });

  const run: Run = useCallback(async (action) => {
    try {
      return await action();
    } catch (e) {
      if (e instanceof ApiError && e.stepUpRequired) {
        await askForCode();
        return action();
      }
      throw e;
    }
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      await api.post("/api/auth/step-up", { code });
      setOpen(false);
      pending.current?.resolve();
    } catch {
      setError("That code was not accepted. Wait for the next code and try again.");
    }
  };

  const cancel = () => {
    setOpen(false);
    pending.current?.reject(new Error("Confirmation cancelled"));
  };

  return (
    <StepUpContext.Provider value={run}>
      {children}
      {open && (
        <div className="overlay">
          <form className="dialog" onSubmit={submit}>
            <h2>Confirm with your authenticator</h2>
            <p>This action needs a fresh code from your authenticator app.</p>
            <input inputMode="numeric" pattern="\d{6}" maxLength={6} autoFocus value={code}
                   onChange={(e) => setCode(e.target.value)} placeholder="123456" aria-label="Authenticator code" />
            {error && <p className="error">{error}</p>}
            <div className="row">
              <button type="submit">Confirm</button>
              <button type="button" className="secondary" onClick={cancel}>Cancel</button>
            </div>
          </form>
        </div>
      )}
    </StepUpContext.Provider>
  );
}

export function useStepUp(): Run {
  return useContext(StepUpContext);
}
