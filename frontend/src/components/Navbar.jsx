import { useEffect, useLayoutEffect, useState } from "react";
import { GitBranch, Sun, Moon, Terminal, History } from "lucide-react";

// Fixed glass navbar, mirroring the Hash Cracker landing page: at the top it
// is fully transparent (brand on the left, one small theme pill on the right);
// once the page scrolls it gathers into a narrower blurry glass bar with the
// page links inside.
const SCROLL_THRESHOLD = 40;

export default function Navbar() {
  // Starts as "dark" on the client too so hydration matches the server
  // markup; a layout effect then syncs the theme the inline <head> script
  // applied, before the first paint.
  const [theme, setTheme] = useState("dark");
  const [scrolled, setScrolled] = useState(false);

  useLayoutEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setTheme(document.documentElement.getAttribute("data-theme") || "dark");
  }, []);

  useEffect(() => {
    let frameId = 0;
    const updateScrolled = () => {
      if (frameId) return;
      frameId = window.requestAnimationFrame(() => {
        setScrolled(window.scrollY > SCROLL_THRESHOLD);
        frameId = 0;
      });
    };
    updateScrolled();
    window.addEventListener("scroll", updateScrolled, { passive: true });
    return () => {
      window.removeEventListener("scroll", updateScrolled);
      if (frameId) window.cancelAnimationFrame(frameId);
    };
  }, []);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    const root = document.documentElement;
    root.setAttribute("data-theme", next);
    localStorage.setItem("theme", next);
    const meta = document.getElementById("meta-theme-color");
    if (meta) meta.setAttribute("content", next === "dark" ? "#08090c" : "#f2f4f8");
  };

  const themeLabel =
    theme === "dark" ? "Switch to light mode" : "Switch to dark mode";

  return (
    <header className={`site-nav ${scrolled ? "is-scrolled" : "is-at-top"}`}>
      <div className="nav-inner">
        <a href="/" className="nav-brand" aria-label="Hash Cracker home">
          <span className="nav-brand-mark" aria-hidden="true">
            <Terminal size={17} strokeWidth={2.2} />
          </span>
          <span className="nav-brand-name">Hash Cracker</span>
          <span className="nav-brand-tag">v3.0</span>
        </a>

        <div className="nav-actions">
          <nav className="nav-links" aria-label="Site">
            <a
              href="/changelog"
              className="nav-action-link"
              aria-label="Open the changelog page"
            >
              <History size={17} aria-hidden="true" />
              <span className="nav-action-label">Changelog</span>
            </a>
            <a
              href="https://github.com/xismail606/Hash-Cracker"
              target="_blank"
              rel="noopener noreferrer"
              className="nav-action-link"
              aria-label="GitHub Repository (opens in a new tab)"
            >
              <GitBranch size={17} aria-hidden="true" />
              <span className="nav-action-label">GitHub</span>
            </a>
          </nav>

          {/* Kept outside .nav-links so the theme toggle stays reachable
              while the bar is transparent at the top of the page. */}
          <button
            onClick={toggleTheme}
            title={themeLabel}
            className="nav-theme-pill theme-toggle"
            type="button"
            aria-label={themeLabel}
          >
            <span
              className={`transition-all duration-500 ${
                theme === "dark" ? "rotate-[360deg]" : "rotate-0"
              }`}
            >
              {theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}
            </span>
          </button>
        </div>
      </div>
    </header>
  );
}
