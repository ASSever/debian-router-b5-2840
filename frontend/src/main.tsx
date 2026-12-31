import React from "react";
import ReactDOM from "react-dom/client";

import App from "./App";
import "./styles.css";
import "./touch.css";
import "./responsive.css";
import "./workstation.css";
import "./session.css";
import "./workbench.css";
import "./pocket.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
