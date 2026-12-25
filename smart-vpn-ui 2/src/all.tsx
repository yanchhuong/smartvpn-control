import { StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import "./shared/index.css";
import { SampleBar, type Surface } from "./sample/SampleBar";
import { WorldProvider } from "./sample/world";
import { CloudApp } from "./cloud/App";
import { ServerApp } from "./server/App";
import { ClientApp } from "./client/App";

const APPS = { cloud: CloudApp, server: ServerApp, client: ClientApp };
/** All three interfaces on one set of sample data, so an action in one shows up in the others. */
function All() {
  const [surface, setSurface] = useState<Surface>("cloud"), App = APPS[surface];
  return <><SampleBar surface={surface} onPick={(s) => { setSurface(s); scrollTo(0, 0); }} /><MemoryRouter key={surface}><App /></MemoryRouter></>;
}
createRoot(document.getElementById("root")!).render(<StrictMode><WorldProvider><All /></WorldProvider></StrictMode>);
