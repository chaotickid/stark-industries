const { app, BrowserWindow, ipcMain, dialog, Menu, screen } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { execFile } = require('child_process');
const store = require('./store');

// ==================== HARDWARE MAC AUTHORIZATION ====================
// Authorized device MAC address (checked fresh on EVERY sign-in attempt)
const AUTHORIZED_MAC = normalizeMac('74-13-EA-36-1A-50');
const SESSION_CHECK_TTL_MS = 2500;

let mainWin = null;
let currentSession = null; // { id, username, role, verifiedAt, companyId }
let lastSessionMacCheck = { ts: 0, authorized: false };

function normalizeMac(mac) {
  return String(mac || '')
    .toUpperCase()
    .replace(/[^0-9A-F]/g, '');
}

function isValidMac(norm) {
  return norm.length === 12 && norm !== '000000000000' && norm !== 'FFFFFFFFFFFF';
}

function formatMac(norm) {
  return isValidMac(norm) ? norm.match(/.{2}/g).join('-') : norm;
}

function extractMacsFromText(text) {
  const matches = String(text || '').match(/\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g) || [];
  const valid = [];
  for (const m of matches) {
    const norm = normalizeMac(m);
    if (isValidMac(norm)) valid.push(norm);
  }
  return valid;
}

function getMacsFromNodeInterfaces() {
  const macs = new Set();
  const nets = os.networkInterfaces();
  for (const list of Object.values(nets)) {
    if (!Array.isArray(list)) continue;
    for (const iface of list) {
      if (!iface || iface.internal) continue;
      const norm = normalizeMac(iface.mac);
      if (isValidMac(norm)) macs.add(norm);
    }
  }
  return macs;
}

function execFileAsync(cmd, args, timeout = 3500) {
  return new Promise((resolve) => {
    execFile(
      cmd,
      args,
      { timeout, windowsHide: true, maxBuffer: 1024 * 1024 },
      (err, stdout) => {
        if (err) return resolve('');
        resolve(String(stdout || ''));
      }
    );
  });
}

async function getAllDeviceMacs() {
  // 1. Instant check of active OS network interfaces
  const macs = getMacsFromNodeInterfaces();
  if (macs.has(AUTHORIZED_MAC)) {
    return Array.from(macs);
  }

  // 2. Windows fallback: include disconnected or disabled physical adapters
  if (process.platform === 'win32') {
    const getmacOut = await execFileAsync('getmac', ['/nh', '/fo', 'csv'], 3000);
    for (const m of extractMacsFromText(getmacOut)) {
      macs.add(m);
    }
    if (!macs.has(AUTHORIZED_MAC)) {
      const psOut = await execFileAsync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', 'Get-NetAdapter | Select-Object -ExpandProperty MacAddress'],
        4500
      );
      for (const m of extractMacsFromText(psOut)) {
        macs.add(m);
      }
    }
  }

  return Array.from(macs);
}

// Uncached live MAC check — always returns fresh hardware state
// (Never sends the expected AUTHORIZED_MAC to the renderer)
async function evaluateDeviceMac() {
  const detected = await getAllDeviceMacs();
  const authorized = detected.includes(AUTHORIZED_MAC);
  lastSessionMacCheck = { ts: Date.now(), authorized };
  return {
    authorized,
    detectedMacs: detected.map(formatMac),
    checkedAt: new Date().toISOString()
  };
}

function makeError(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

// Verifies active session, MAC authorization, optional admin role, and optional active company
async function requireAuth({ adminOnly = false, requireCompany = false } = {}) {
  if (!currentSession) {
    throw makeError('Unauthorized: Please sign in first.', 'AUTH_REQUIRED');
  }
  if (adminOnly && currentSession.role !== 'admin') {
    throw makeError('Forbidden: Admin access is required.', 'FORBIDDEN');
  }

  // Fast path: check active interfaces synchronously (~0.05ms)
  if (getMacsFromNodeInterfaces().has(AUTHORIZED_MAC)) {
    lastSessionMacCheck = { ts: Date.now(), authorized: true };
  } else {
    // Fallback for disconnected adapters (short TTL avoids spawning subprocesses per row during Excel import)
    const now = Date.now();
    const authorized = (now - lastSessionMacCheck.ts < SESSION_CHECK_TTL_MS)
      ? lastSessionMacCheck.authorized
      : (await evaluateDeviceMac()).authorized;

    if (!authorized) {
      currentSession = null;
      throw makeError('Access revoked: Authorized MAC address not detected on this device.', 'MAC_DENIED');
    }
  }

  if (requireCompany && !currentSession.companyId) {
    throw makeError('Please select a company workspace first.', 'COMPANY_REQUIRED');
  }

  return currentSession;
}

let isEnforcingFullSize = false;

function getFullWorkArea() {
  const display = screen.getPrimaryDisplay();
  return display && display.workArea ? display.workArea : { x: 0, y: 0, width: 1280, height: 720 };
}

function enforceFullSize() {
  if (isEnforcingFullSize || !mainWin || mainWin.isDestroyed() || mainWin.isMinimized()) return;
  isEnforcingFullSize = true;
  try {
    const wa = getFullWorkArea();
    mainWin.setMinimumSize(wa.width, wa.height);
    mainWin.setMaximumSize(wa.width, wa.height);
    const cur = mainWin.getBounds();
    if (cur.x !== wa.x || cur.y !== wa.y || cur.width !== wa.width || cur.height !== wa.height) {
      mainWin.setBounds({ x: wa.x, y: wa.y, width: wa.width, height: wa.height }, false);
    }
  } finally {
    isEnforcingFullSize = false;
  }
}

function createWindow() {
  Menu.setApplicationMenu(null);

  const wa = getFullWorkArea();

  mainWin = new BrowserWindow({
    title: 'Stark Industries',
    x: wa.x,
    y: wa.y,
    width: wa.width,
    height: wa.height,
    minWidth: wa.width,
    minHeight: wa.height,
    maxWidth: wa.width,
    maxHeight: wa.height,
    backgroundColor: '#000000',
    show: false,
    frame: false,            // Removes OS title bar & middle maximize/restore button
    resizable: false,        // Prevents dragging window borders to reduce size
    movable: false,          // Prevents dragging window away from full screen area
    maximizable: false,      // Prevents unmaximize/restore toggle
    minimizable: true,       // Allows Minimize (-) button to taskbar
    fullscreenable: false,   // Prevents accidental F11 layout switches
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  mainWin.setMenuBarVisibility(false);

  mainWin.on('page-title-updated', (event) => {
    event.preventDefault();
    mainWin.setTitle('Stark Industries');
  });

  // Always snap back to full screen area if OS/shortcuts ever try to resize, move, or unmaximize
  mainWin.on('unmaximize', () => setImmediate(enforceFullSize));
  mainWin.on('resize', enforceFullSize);
  mainWin.on('move', enforceFullSize);
  mainWin.on('restore', () => setImmediate(enforceFullSize));

  const onMetricsChanged = () => enforceFullSize();
  screen.on('display-metrics-changed', onMetricsChanged);

  mainWin.loadFile('index.html');

  mainWin.once('ready-to-show', () => {
    enforceFullSize();
    mainWin.show();
  });

  mainWin.on('closed', () => {
    screen.removeListener('display-metrics-changed', onMetricsChanged);
    mainWin = null;
  });
}

function handle(channel, fn) {
  ipcMain.handle(channel, async (_event, ...args) => {
    try {
      const data = await fn(...args);
      return { ok: true, data };
    } catch (err) {
      return { ok: false, error: err.message, code: err.code || null };
    }
  });
}

app.whenReady().then(() => {
  store.initStore();

  // Custom title bar controls (ONLY Minimize & Close — NO middle button)
  ipcMain.on('win:minimize', () => {
    if (mainWin && !mainWin.isDestroyed()) mainWin.minimize();
  });
  ipcMain.on('win:close', () => {
    if (mainWin && !mainWin.isDestroyed()) mainWin.close();
  });

  // Fresh hardware MAC status check for login screen
  handle('auth:checkDevice', async () => {
    return evaluateDeviceMac();
  });

  // Sign-in: ALWAYS evaluate MAC address FRESH + username + password
  handle('auth:login', async (u, p) => {
    currentSession = null;
    const device = await evaluateDeviceMac();
    if (!device.authorized) {
      throw makeError(
        'Access denied: This device is not authorized to sign in (MAC address mismatch).',
        'MAC_DENIED'
      );
    }
    const user = store.login(u, p);
    currentSession = {
      id: user.id,
      username: user.username,
      role: user.role,
      companyId: null,
      verifiedAt: device.checkedAt
    };
    return {
      id: user.id,
      username: user.username,
      role: user.role,
      verifiedAt: device.checkedAt
    };
  });

  handle('auth:logout', () => {
    currentSession = null;
    lastSessionMacCheck = { ts: 0, authorized: false };
    return true;
  });

  // --- COMPANIES (multi-company isolation inside data.json) ---
  handle('companies:list', async () => {
    await requireAuth();
    return {
      companies: store.listCompanies(),
      dataFilePath: store.getDataFilePath()
    };
  });

  handle('companies:create', async (payload) => {
    await requireAuth();
    return store.createCompany(payload);
  });

  handle('companies:update', async (companyId, payload) => {
    await requireAuth();
    return store.updateCompany(companyId, payload);
  });

  handle('companies:delete', async (companyId) => {
    const session = await requireAuth({ adminOnly: true });
    store.deleteCompany(companyId);
    if (session.companyId === companyId) {
      session.companyId = null;
    }
    return true;
  });

  handle('companies:select', async (companyId) => {
    const session = await requireAuth();
    const company = store.getCompany(companyId);
    session.companyId = company.id;
    return company;
  });

  handle('companies:clear', async () => {
    const session = await requireAuth();
    session.companyId = null;
    return true;
  });

  handle('companies:bumpInvoice', async (usedInvoiceNo) => {
    const session = await requireAuth({ requireCompany: true });
    return store.bumpCompanyInvoiceCounter(session.companyId, usedInvoiceNo);
  });

  // --- PROTECTED COMPANY-SCOPED DATA ROUTES ---
  handle('clients:list', async (q) => {
    const session = await requireAuth({ requireCompany: true });
    return store.getClients(session.companyId, q);
  });
  handle('clients:add', async (payload) => {
    const session = await requireAuth({ requireCompany: true });
    return store.addClient(session.companyId, payload);
  });
  handle('clients:update', async (id, payload) => {
    const session = await requireAuth({ requireCompany: true });
    return store.updateClient(session.companyId, id, payload);
  });
  handle('clients:delete', async (id) => {
    const session = await requireAuth({ requireCompany: true });
    return store.deleteClient(session.companyId, id);
  });

  handle('items:list', async () => {
    const session = await requireAuth({ requireCompany: true });
    return store.getItems(session.companyId);
  });
  handle('items:add', async (payload) => {
    const session = await requireAuth({ requireCompany: true });
    return store.addItem(session.companyId, payload);
  });
  handle('items:update', async (id, payload) => {
    const session = await requireAuth({ requireCompany: true });
    return store.updateItem(session.companyId, id, payload);
  });
  handle('items:delete', async (id) => {
    const session = await requireAuth({ requireCompany: true });
    return store.deleteItem(session.companyId, id);
  });

  handle('txns:byClient', async (clientId) => {
    const session = await requireAuth({ requireCompany: true });
    return store.getClientTransactions(session.companyId, clientId);
  });
  handle('txns:add', async (payload) => {
    const session = await requireAuth({ requireCompany: true });
    return store.addTransaction(session.companyId, payload);
  });
  handle('txns:updateMeta', async (txnId, payload) => {
    const session = await requireAuth({ requireCompany: true });
    return store.updateTransactionMeta(session.companyId, txnId, payload);
  });
  handle('txns:delete', async (txnId) => {
    const session = await requireAuth({ requireCompany: true });
    return store.deleteTransaction(session.companyId, txnId);
  });

  // Bill-wise history metadata & atomic bill deletion
  handle('bills:metaByClient', async (clientId) => {
    const session = await requireAuth({ requireCompany: true });
    return store.getClientBillsMeta(session.companyId, clientId);
  });
  handle('bills:saveMeta', async (payload) => {
    const session = await requireAuth({ requireCompany: true });
    return store.saveBillMeta(session.companyId, payload);
  });
  handle('bills:delete', async (txnIds, billId) => {
    const session = await requireAuth({ requireCompany: true });
    return store.deleteBill(session.companyId, txnIds, billId);
  });

  // --- PROTECTED ADMIN ROUTES ---
  handle('admin:stats', async () => {
    const session = await requireAuth({ adminOnly: true, requireCompany: true });
    return store.getStats(session.companyId);
  });
  handle('admin:users', async () => {
    await requireAuth({ adminOnly: true });
    return store.getUsers();
  });
  handle('admin:addUser', async (payload) => {
    await requireAuth({ adminOnly: true });
    return store.addUser(payload);
  });
  handle('admin:deleteUser', async (id) => {
    await requireAuth({ adminOnly: true });
    return store.deleteUser(id);
  });

  handle('admin:backup', async () => {
    await requireAuth({ adminOnly: true });
    const { canceled, filePath } = await dialog.showSaveDialog({
      title: 'Backup All Companies Vault (Stark Industries)',
      defaultPath: 'stark-industries-backup.json',
      filters: [{ name: 'JSON Files', extensions: ['json'] }]
    });
    if (canceled || !filePath) return null;
    fs.copyFileSync(store.getDataFilePath(), filePath);
    return filePath;
  });

  handle('admin:restore', async () => {
    const session = await requireAuth({ adminOnly: true });
    const { canceled, filePaths } = await dialog.showOpenDialog({
      title: 'Restore Vault Data (Stark Industries)',
      filters: [{ name: 'JSON Files', extensions: ['json'] }],
      properties: ['openFile']
    });
    if (canceled || !filePaths.length) return null;
    const raw = JSON.parse(fs.readFileSync(filePaths[0], 'utf-8'));
    const result = store.restoreFromObject(raw);
    session.companyId = null;
    return result;
  });

  createWindow();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});