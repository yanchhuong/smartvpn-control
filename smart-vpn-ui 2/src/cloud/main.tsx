import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { HashRouter } from "react-router-dom";
import "../shared/index.css";
import { SampleBar } from "../sample/SampleBar";
import { WorldProvider } from "../sample/world";
import { CloudApp } from "./App";

createRoot(document.getElementById("root")!).render(<StrictMode><WorldProvider><SampleBar surface="cloud" /><HashRouter><CloudApp /></HashRouter></WorldProvider></StrictMode>);
