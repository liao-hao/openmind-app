// @vitest-environment node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

interface CapturedIpcContext {
  ensureProductService(): unknown;
  ensureOpenmindFileSearch(): unknown;
  restartAiWorker(): void;
}

const tempDirs: string[] = [];
const originalDevServerUrl = process.env.OPENMIND_DEV_SERVER_URL;
const originalResourcesPath = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath;

afterEach(() => {
  vi.resetModules();
  vi.clearAllMocks();
  if (originalDevServerUrl === undefined) {
    delete process.env.OPENMIND_DEV_SERVER_URL;
  } else {
    process.env.OPENMIND_DEV_SERVER_URL = originalDevServerUrl;
  }
  if (originalResourcesPath === undefined) {
    delete (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath;
  } else {
    (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath = originalResourcesPath;
  }
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

async function loadMainHarness(options: { isPackaged: boolean; devServerUrl?: string }) {
  vi.resetModules();

  if (options.devServerUrl === undefined) {
    delete process.env.OPENMIND_DEV_SERVER_URL;
  } else {
    process.env.OPENMIND_DEV_SERVER_URL = options.devServerUrl;
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "openmind-main-test-"));
  tempDirs.push(root);
  (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath = path.join(root, "resources");
  const userDataDir = path.join(root, "user-data");
  const openmindRoot = path.join(root, "openmind");
  fs.mkdirSync(userDataDir, { recursive: true });
  fs.mkdirSync(openmindRoot, { recursive: true });

  const webContentsListeners = new Map<string, Array<(...args: unknown[]) => void>>();
  let windowOpenHandler: ((details: { url: string }) => { action: "deny" }) | null = null;
  const loadURL = vi.fn();
  const loadFile = vi.fn();
  const openExternal = vi.fn();

  class MockBrowserWindow {
    static getAllWindows = vi.fn(() => []);
    webContents = {
      session: {},
      isDestroyed: () => false,
      send: vi.fn(),
      on: vi.fn((event: string, listener: (...args: unknown[]) => void) => {
        const list = webContentsListeners.get(event) ?? [];
        list.push(listener);
        webContentsListeners.set(event, list);
      }),
      once: vi.fn(),
      setWindowOpenHandler: vi.fn((handler: (details: { url: string }) => { action: "deny" }) => {
        windowOpenHandler = handler;
      })
    };
    loadURL = loadURL;
    loadFile = loadFile;
    on = vi.fn();
    once = vi.fn();
    setMenuBarVisibility = vi.fn();
    setAutoHideMenuBar = vi.fn();
    setTitleBarOverlay = vi.fn();
    isDestroyed = () => false;
    getNormalBounds = () => ({ x: 0, y: 0, width: 1200, height: 800 });
    isMaximized = () => false;
    maximize = vi.fn();
    show = vi.fn();
  }

  let resolveReady!: () => void;
  const readyPromise = new Promise<void>((resolve) => {
    resolveReady = resolve;
  });

  const mockApp = {
    isPackaged: options.isPackaged,
    getPath: vi.fn(() => userDataDir),
    setPath: vi.fn(),
    whenReady: vi.fn(() => readyPromise),
    on: vi.fn(),
    quit: vi.fn(),
    exit: vi.fn(),
    commandLine: { appendSwitch: vi.fn() }
  };

  const workerInstances: Array<{ kill: ReturnType<typeof vi.fn>; on: ReturnType<typeof vi.fn>; postMessage: ReturnType<typeof vi.fn> }> = [];
  const productInstances: Array<{ dispose: ReturnType<typeof vi.fn> }> = [];
  const fileSearchInstances: Array<{ dispose: ReturnType<typeof vi.fn> }> = [];
  let capturedIpcCtx: CapturedIpcContext | null = null;

  vi.doMock("electron", () => ({
    app: mockApp,
    BrowserWindow: MockBrowserWindow,
    Menu: { setApplicationMenu: vi.fn() },
    clipboard: { write: vi.fn() },
    ipcMain: { handle: vi.fn() },
    nativeTheme: { themeSource: "system", shouldUseDarkColors: false, on: vi.fn(), removeListener: vi.fn() },
    protocol: { registerSchemesAsPrivileged: vi.fn(), handle: vi.fn() },
    safeStorage: {},
    screen: {
      getPrimaryDisplay: () => ({ id: 1, workArea: { x: 0, y: 0, width: 1920, height: 1080 } }),
      getAllDisplays: () => [{ id: 1, workArea: { x: 0, y: 0, width: 1920, height: 1080 } }]
    },
    shell: { openExternal },
    utilityProcess: {
      fork: vi.fn(() => {
        const instance = { on: vi.fn(), postMessage: vi.fn(), kill: vi.fn() };
        workerInstances.push(instance);
        return instance;
      })
    }
  }));

  vi.doMock("./product/product-service", () => ({
    ProductService: vi.fn().mockImplementation(() => {
      const instance = { dispose: vi.fn(), recordSkillEvent: vi.fn() };
      productInstances.push(instance);
      return instance;
    })
  }));

  vi.doMock("./openmind-file-search", () => ({
    OpenmindFileSearch: vi.fn().mockImplementation(() => {
      const instance = { dispose: vi.fn() };
      fileSearchInstances.push(instance);
      return instance;
    })
  }));

  vi.doMock("./ipc-handlers", () => ({
    registerIpcHandlers: vi.fn((ctx: CapturedIpcContext) => {
      capturedIpcCtx = ctx;
    }),
    resolveMediaPreviewFile: vi.fn()
  }));

  vi.doMock("./lib/settings", () => ({
    resolveOpenmindRoot: vi.fn(() => openmindRoot),
    isValidOpenmindRoot: vi.fn(() => true),
    getOpenmindRootSnapshot: vi.fn(() => ({ rootGeneration: 1 })),
    getPreferences: vi.fn(() => ({ themeMode: "light", uiLanguage: "zh-CN", youtubeBrowser: "chrome" }))
  }));

  vi.doMock("./window-preload", () => ({
    prepareWindowPreload: vi.fn((source: string) => ({ path: source, dispose: vi.fn() }))
  }));

  vi.doMock("./paths/user-data-bootstrap", () => ({
    configureUserDataPath: vi.fn()
  }));

  vi.doMock("./project/youtube-embed-request", () => ({
    registerYoutubeEmbedRequestPolicy: vi.fn()
  }));

  vi.doMock("./backup/app-state-backup", () => ({
    AppStateBackupService: vi.fn()
  }));

  vi.doMock("./browser-skill", () => ({
    browserSkillStatus: vi.fn(),
    resolveBrowserSkillExecutable: vi.fn(() => null),
    installBrowserSkillPackage: vi.fn()
  }));

  vi.doMock("./skills/skill-library-catalog", () => ({
    resolveSkillLibraryBundleRoot: vi.fn(() => path.join(root, "skill-library"))
  }));

  await import("./main");
  resolveReady();
  await new Promise((resolve) => setImmediate(resolve));

  return {
    loadURL,
    loadFile,
    openExternal,
    webContentsListeners,
    getWindowOpenHandler: () => windowOpenHandler,
    getIpcCtx: () => {
      if (!capturedIpcCtx) throw new Error("IPC context was not registered");
      return capturedIpcCtx;
    },
    productInstances,
    fileSearchInstances,
    workerInstances
  };
}

describe("electron/main hardening and worker lifecycle", () => {
  it("ignores OPENMIND_DEV_SERVER_URL in packaged builds and loads the local renderer file", async () => {
    const harness = await loadMainHarness({
      isPackaged: true,
      devServerUrl: "http://127.0.0.1:5173"
    });

    expect(harness.loadURL).not.toHaveBeenCalled();
    expect(harness.loadFile).toHaveBeenCalledOnce();
    expect(harness.loadFile.mock.calls[0][0]).toMatch(/\.build[/\\]renderer[/\\]index\.html$/);
  });

  it("rejects non-loopback OPENMIND_DEV_SERVER_URL even when unpackaged", async () => {
    const harness = await loadMainHarness({
      isPackaged: false,
      devServerUrl: "https://evil.example.com"
    });

    expect(harness.loadURL).not.toHaveBeenCalled();
    expect(harness.loadFile).toHaveBeenCalledOnce();
  });

  it("loads loopback OPENMIND_DEV_SERVER_URL when unpackaged", async () => {
    const harness = await loadMainHarness({
      isPackaged: false,
      devServerUrl: "http://127.0.0.1:5173"
    });

    expect(harness.loadURL).toHaveBeenCalledWith("http://127.0.0.1:5173/");
    expect(harness.loadFile).not.toHaveBeenCalled();
  });

  it("blocks external top-level navigation via will-navigate on the main BrowserWindow", async () => {
    const harness = await loadMainHarness({ isPackaged: true });
    const listeners = harness.webContentsListeners.get("will-navigate") ?? [];
    expect(listeners).toHaveLength(1);

    const event = { preventDefault: vi.fn() };
    listeners[0](event, "https://evil.example.com/phish");

    expect(event.preventDefault).toHaveBeenCalledOnce();
    expect(harness.openExternal).toHaveBeenCalledWith("https://evil.example.com/phish");
  });

  it("disposes productService and openmindFileSearch before nulling them in restartAiWorker()", async () => {
    const harness = await loadMainHarness({ isPackaged: true });
    const ctx = harness.getIpcCtx();

    const firstProduct = ctx.ensureProductService();
    const firstFileSearch = ctx.ensureOpenmindFileSearch();
    expect(harness.productInstances).toHaveLength(1);
    expect(harness.fileSearchInstances).toHaveLength(1);

    ctx.restartAiWorker();

    expect(harness.productInstances[0].dispose).toHaveBeenCalledOnce();
    expect(harness.fileSearchInstances[0].dispose).toHaveBeenCalledOnce();

    // Subsequent calls must construct fresh instances, proving the references were cleared.
    const nextProduct = ctx.ensureProductService();
    const nextFileSearch = ctx.ensureOpenmindFileSearch();
    expect(nextProduct).not.toBe(firstProduct);
    expect(nextFileSearch).not.toBe(firstFileSearch);
    expect(harness.productInstances).toHaveLength(2);
    expect(harness.fileSearchInstances).toHaveLength(2);
  });
});
