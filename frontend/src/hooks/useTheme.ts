import { useEffect, useState } from "react";

export function useTheme() {
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    if (typeof window !== "undefined") {
      const saved =
        window.localStorage.getItem("zerogate-theme") ||
        window.localStorage.getItem("avahi-ui-theme");
      if (saved === "light" || saved === "dark") return saved;
    }
    return "dark";
  });

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
    window.localStorage.setItem("zerogate-theme", theme);
  }, [theme]);

  return {
    theme,
    toggle: () => setTheme((prev) => (prev === "dark" ? "light" : "dark")),
  };
}
