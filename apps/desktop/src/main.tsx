import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./index.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import { isMac, isWindows } from "./lib/platform";

// These draw the window's frame themselves (see index.css).
document.documentElement.classList.toggle("framed", isMac || isWindows);

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
