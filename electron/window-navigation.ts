import path from "node:path";
import { fileURLToPath } from "node:url";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

export interface WindowNavigationGuardOptions {
  devServerUrl: URL | null;
  rendererEntryFile: string;
  openExternal?: (url: string) => unknown;
}

export interface GuardableWebContents {
  on(event: "will-navigate", listener: (event: { preventDefault(): void }, url: string) => void): unknown;
  setWindowOpenHandler(handler: (details: { url: string }) => { action: "deny" }): void;
}

/**
 * Resolve the optional Vite dev-server URL.
 * Packaged builds always return null so the local bundled renderer is loaded.
 * Unpackaged builds only permit http(s) loopback origins.
 */
export function resolveDevServerUrl(rawUrl: string | undefined, isPackaged: boolean): URL | null {
  if (isPackaged) return null;
  const trimmed = rawUrl?.trim();
  if (!trimmed) return null;
  try {
    const candidate = new URL(trimmed);
    if (candidate.protocol !== "http:" && candidate.protocol !== "https:") return null;
    if (!LOOPBACK_HOSTS.has(candidate.hostname)) return null;
    return candidate;
  } catch {
    return null;
  }
}

function normalizePathForComparison(filePath: string): string {
  const resolved = path.resolve(filePath);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function isExternalHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function isAllowedRendererNavigation(
  targetUrl: string,
  options: Pick<WindowNavigationGuardOptions, "devServerUrl" | "rendererEntryFile">
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return false;
  }

  if (options.devServerUrl) {
    return parsed.origin === options.devServerUrl.origin;
  }

  if (parsed.protocol !== "file:") return false;
  try {
    const targetPath = fileURLToPath(parsed);
    return normalizePathForComparison(targetPath) === normalizePathForComparison(options.rendererEntryFile);
  } catch {
    return false;
  }
}

export function registerWindowNavigationGuards(
  webContents: GuardableWebContents,
  options: WindowNavigationGuardOptions
): void {
  webContents.on("will-navigate", (event, url) => {
    if (isAllowedRendererNavigation(url, options)) return;
    event.preventDefault();
    if (isExternalHttpUrl(url) && options.openExternal) {
      void options.openExternal(url);
    }
  });

  webContents.setWindowOpenHandler(({ url }) => {
    if (isExternalHttpUrl(url) && options.openExternal) {
      void options.openExternal(url);
    }
    return { action: "deny" };
  });
}
