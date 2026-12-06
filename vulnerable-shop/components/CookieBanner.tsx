"use client";

import { useEffect, useState } from "react";

// VULN-09 (continued): the banner is cosmetic. Trackers in app/layout.tsx have
// already loaded before the visitor clicks anything, and there is no "Reject"
// option.
export default function CookieBanner() {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    setVisible(localStorage.getItem("kedai_cookie_ok") !== "1");
  }, []);

  if (!visible) return null;

  return (
    <div className="cookie-banner" role="dialog" aria-label="Cookie notice">
      <span>We use cookies to improve your experience.</span>
      <button
        onClick={() => {
          localStorage.setItem("kedai_cookie_ok", "1");
          setVisible(false);
        }}
      >
        OK
      </button>
    </div>
  );
}
