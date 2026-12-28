import { useEffect } from "react";
import { useLocation } from "react-router-dom";

/**
 * Resets window/document scroll to the top-left on route pathname changes,
 * while preserving anchor navigation when a valid hash target exists.
 */
export default function ScrollToTop() {
  const { pathname, hash } = useLocation();

  useEffect(() => {
    if (hash) {
      const targetId = decodeURIComponent(hash.slice(1));
      const targetEl = targetId ? document.getElementById(targetId) : null;
      if (targetEl) {
        targetEl.scrollIntoView({ behavior: "auto" });
        return;
      }
    }

    window.scrollTo({ top: 0, left: 0, behavior: "auto" });
    document.documentElement.scrollTop = 0;
    document.documentElement.scrollLeft = 0;
  }, [pathname, hash]);

  return null;
}
