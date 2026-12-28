// @vitest-environment node
import path from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  isAllowedRendererNavigation,
  registerWindowNavigationGuards,
  resolveDevServerUrl,
  type GuardableWebContents
} from "./window-navigation";

describe("resolveDevServerUrl", () => {
  it("ignores OPENMIND_DEV_SERVER_URL when app is packaged", () => {
    expect(resolveDevServerUrl("http://127.0.0.1:5173", true)).toBeNull();
    expect(resolveDevServerUrl("http://localhost:5173", true)).toBeNull();
    expect(resolveDevServerUrl("http://[::1]:5173", true)).toBeNull();
  });

  it("allows loopback http/https dev server URLs when unpackaged", () => {
    expect(resolveDevServerUrl("http://127.0.0.1:5173", false)?.toString()).toBe("http://127.0.0.1:5173/");
    expect(resolveDevServerUrl("https://localhost:5173/app", false)?.toString()).toBe("https://localhost:5173/app");
    expect(resolveDevServerUrl("http://[::1]:5173", false)?.toString()).toBe("http://[::1]:5173/");
  });

  it("rejects non-loopback hosts, invalid schemes, and malformed URLs when unpackaged", () => {
    const rejected = [
      undefined,
      "",
      "   ",
      "not-a-url",
      "http://example.com:5173",
      "https://evil.example.com",
      "http://0.0.0.0:5173",
      "http://localhost.evil.com:5173",
      "http://127.0.0.1.evil.com:5173",
      "http://127.0.0.1@evil.com:5173",
      "file:///tmp/index.html",
      "javascript:alert(1)"
    ];
    for (const candidate of rejected) {
      expect(resolveDevServerUrl(candidate, false)).toBeNull();
    }
  });
});

describe("isAllowedRendererNavigation & registerWindowNavigationGuards", () => {
  const rendererEntryFile = path.resolve("/app/openmind-app/.build/renderer/index.html");
  const entryFileUrl = pathToFileURL(rendererEntryFile).toString();

  function createMockWebContents() {
    let willNavigateListener: ((event: { preventDefault(): void }, url: string) => void) | null = null;
    let windowOpenHandler: ((details: { url: string }) => { action: "deny" }) | null = null;
    const webContents: GuardableWebContents = {
      on(event, listener) {
        if (event === "will-navigate") willNavigateListener = listener;
      },
      setWindowOpenHandler(handler) {
        windowOpenHandler = handler;
      }
    };
    return {
      webContents,
      emitWillNavigate(url: string) {
        const event = { preventDefault: vi.fn() };
        willNavigateListener?.(event, url);
        return event;
      },
      invokeWindowOpen(url: string) {
        return windowOpenHandler?.({ url });
      }
    };
  }

  it("allows only the packaged renderer entry file (including hash/query) when devServerUrl is null", () => {
    expect(isAllowedRendererNavigation(entryFileUrl, { devServerUrl: null, rendererEntryFile })).toBe(true);
    expect(isAllowedRendererNavigation(`${entryFileUrl}#settings`, { devServerUrl: null, rendererEntryFile })).toBe(true);
    expect(isAllowedRendererNavigation(`${entryFileUrl}?tab=chat`, { devServerUrl: null, rendererEntryFile })).toBe(true);

    expect(isAllowedRendererNavigation("https://example.com", { devServerUrl: null, rendererEntryFile })).toBe(false);
    expect(isAllowedRendererNavigation("http://127.0.0.1:5173/", { devServerUrl: null, rendererEntryFile })).toBe(false);
    expect(isAllowedRendererNavigation("file:///etc/passwd", { devServerUrl: null, rendererEntryFile })).toBe(false);
    expect(isAllowedRendererNavigation("javascript:alert(1)", { devServerUrl: null, rendererEntryFile })).toBe(false);
    expect(isAllowedRendererNavigation("not-a-valid-url", { devServerUrl: null, rendererEntryFile })).toBe(false);
  });

  it("allows only matching dev server origin when devServerUrl is set", () => {
    const devServerUrl = new URL("http://127.0.0.1:5173/");
    expect(isAllowedRendererNavigation("http://127.0.0.1:5173/index.html#chat", { devServerUrl, rendererEntryFile })).toBe(true);
    expect(isAllowedRendererNavigation("http://127.0.0.1:8080/", { devServerUrl, rendererEntryFile })).toBe(false);
    expect(isAllowedRendererNavigation("https://example.com/", { devServerUrl, rendererEntryFile })).toBe(false);
    expect(isAllowedRendererNavigation(entryFileUrl, { devServerUrl, rendererEntryFile })).toBe(false);
  });

  it("blocks external top-level navigation via will-navigate and opens only http(s) externally", () => {
    const mock = createMockWebContents();
    const openExternal = vi.fn();
    registerWindowNavigationGuards(mock.webContents, {
      devServerUrl: null,
      rendererEntryFile,
      openExternal
    });

    const allowed = mock.emitWillNavigate(`${entryFileUrl}#home`);
    expect(allowed.preventDefault).not.toHaveBeenCalled();
    expect(openExternal).not.toHaveBeenCalled();

    const blockedHttps = mock.emitWillNavigate("https://example.com/docs");
    expect(blockedHttps.preventDefault).toHaveBeenCalledOnce();
    expect(openExternal).toHaveBeenCalledWith("https://example.com/docs");

    openExternal.mockClear();
    const blockedFile = mock.emitWillNavigate("file:///etc/passwd");
    expect(blockedFile.preventDefault).toHaveBeenCalledOnce();
    expect(openExternal).not.toHaveBeenCalled();

    const blockedJs = mock.emitWillNavigate("javascript:alert(1)");
    expect(blockedJs.preventDefault).toHaveBeenCalledOnce();
    expect(openExternal).not.toHaveBeenCalled();
  });

  it("denies window.open popups and only forwards http(s) URLs to openExternal", () => {
    const mock = createMockWebContents();
    const openExternal = vi.fn();
    registerWindowNavigationGuards(mock.webContents, {
      devServerUrl: null,
      rendererEntryFile,
      openExternal
    });

    expect(mock.invokeWindowOpen("https://example.com")).toEqual({ action: "deny" });
    expect(openExternal).toHaveBeenCalledWith("https://example.com");

    openExternal.mockClear();
    expect(mock.invokeWindowOpen("file:///etc/passwd")).toEqual({ action: "deny" });
    expect(openExternal).not.toHaveBeenCalled();
  });
});
