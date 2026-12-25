type Host = { use?: (name: string) => Promise<{ save(f: { filename: string; data: string }): Promise<unknown> } | null> };

/** Saves a text file. Returns false if the browser or host refused. */
export async function saveFile(filename: string, data: string): Promise<boolean> {
  const host = (window as unknown as { claude?: Host }).claude;
  try {
    if (host?.use) { // the hosted preview blocks normal downloads and offers its own
      const downloads = await host.use("downloads");
      if (!downloads) return false;
      await downloads.save({ filename, data });
      return true;
    }
    const url = URL.createObjectURL(new Blob([data], { type: "text/plain;charset=utf-8" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: filename });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return true;
  } catch { return false; }
}

/** Builds CSV text. Cells that a spreadsheet would run as a formula are prefixed with an apostrophe. */
export const toCsv = (rows: (string | number)[][]) =>
  rows.map((r) => r.map((c) => { const s = String(c); return `"${(/^[=+\-@\t\r]/.test(s) && s !== "-" ? "'" + s : s).replaceAll('"', '""')}"`; }).join(",")).join("\r\n");
