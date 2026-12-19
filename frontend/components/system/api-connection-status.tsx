"use client";

import { useEffect, useState } from "react";

export function ApiConnectionStatus() {
  const [reconnecting, setReconnecting] = useState(false);

  useEffect(() => {
    const onRetry = () => setReconnecting(true);
    const onRetryEnded = () => setReconnecting(false);
    window.addEventListener("surfacewatch:api-retrying", onRetry);
    window.addEventListener("surfacewatch:api-retry-ended", onRetryEnded);
    return () => {
      window.removeEventListener("surfacewatch:api-retrying", onRetry);
      window.removeEventListener("surfacewatch:api-retry-ended", onRetryEnded);
    };
  }, []);

  if (!reconnecting) return null;

  return (
    <div
      className="fixed inset-x-0 top-0 z-[100] flex items-center justify-center gap-2 border-b border-amber-200/20 bg-surface-950/95 px-4 py-3 text-sm text-amber-100 shadow-lg backdrop-blur"
      role="status"
      aria-live="polite"
    >
      <span className="h-2 w-2 animate-pulse rounded-full bg-amber-300" />
      Reconnecting to the API. The service may be waking from inactivity.
    </div>
  );
}
