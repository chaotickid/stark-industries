const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
let bcrypt = null;
try {
  bcrypt = require('bcryptjs');
} catch (_e1) {
  try {
    bcrypt = require('bcrypt');
  } catch (_e2) {
    bcrypt = null;
  }
}

function hashPassword(password) {
  const pw = String(password || '');
  if (bcrypt) return bcrypt.hashSync(pw, 10);
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(pw, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, user) {
  const pw = String(password || '');
  const stored = String(user.passwordHash || '');
  if (!stored) return false;

  if (/^\$2[aby]\$/.test(stored)) {
    if (!bcrypt) {
      throw new Error('Missing bcryptjs package needed to verify existing password hash (run: npm install bcryptjs)');
    }
    return bcrypt.compareSync(pw, stored);
  }
  if (stored.startsWith('scrypt$')) {
    const [, salt, hex] = stored.split('$');
    if (!salt || !hex) return false;
    const derived = crypto.scryptSync(pw, salt, 64);
    const expected = Buffer.from(hex, 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  }
  // Support common Node crypto salt:hash format from older store.js versions
  if (stored.includes(':') && stored.split(':').length === 2) {
    const [salt, hex] = stored.split(':');
    if (/^[0-9a-f]+$/i.test(hex)) {
      const derived = crypto.scryptSync(pw, salt, hex.length / 2);
      const expected = Buffer.from(hex, 'hex');
      if (derived.length === expected.length && crypto.timingSafeEqual(derived, expected)) return true;
    }
  }
  return false;
}
const { app } = require('electron');

const DATA_FILE = path.join(app.getPath('userData'), 'data.json');
const TEMP_FILE = DATA_FILE + '.tmp';
const V1_BACKUP_FILE = path.join(app.getPath('userData'), 'data.v1-backup.json');

const ALLOWED_ACCENTS = new Set(['cyan', 'emerald', 'teal', 'amber', 'violet', 'rose']);

const DEFAULT_COMPANY_SEED = {
  brandTop: 'SUPER FARMER',
  name: 'Super Farmer DRIP IRRIGATION',
  address: 'NH4 Highway, Nerle, Walwa, Sangli, Maharashtra',
  phone: '9657875005',
  email: 'superfarmerirrigation@gmail.com',
  state: '27-Maharashtra',
  gstin: '',
  terms: 'Thank you for doing business with us.',
  accent: 'teal',
  invoiceCounter: 818
};

function getDataFilePath() {
  return DATA_FILE;
}

function saveData(data) {
  fs.writeFileSync(TEMP_FILE, JSON.stringify(data, null, 2), 'utf-8');
  fs.renameSync(TEMP_FILE, DATA_FILE);
}

function sanitizeAccent(accent) {
  const a = String(accent || 'cyan').trim().toLowerCase();
  return ALLOWED_ACCENTS.has(a) ? a : 'cyan';
}

function sanitizeCounter(val, fallback = 1) {
  const n = parseInt(val, 10);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

function makeCompanyObject(overrides = {}, legacyData = null) {
  const now = new Date().toISOString();
  const isDefaultSeed = Boolean(overrides._isDefaultSeed);
  const name = String(overrides.name || '').trim() || DEFAULT_COMPANY_SEED.name;
  return {
    id: overrides.id || crypto.randomUUID(),
    name,
    brandTop: String(overrides.brandTop ?? (isDefaultSeed ? DEFAULT_COMPANY_SEED.brandTop : '')).trim(),
    address: String(overrides.address ?? (isDefaultSeed ? DEFAULT_COMPANY_SEED.address : '')).trim(),
    phone: String(overrides.phone ?? (isDefaultSeed ? DEFAULT_COMPANY_SEED.phone : '')).trim(),
    email: String(overrides.email ?? (isDefaultSeed ? DEFAULT_COMPANY_SEED.email : '')).trim(),
    state: String(overrides.state ?? (isDefaultSeed ? DEFAULT_COMPANY_SEED.state : '')).trim(),
    gstin: String(overrides.gstin ?? '').trim(),
    logoDataUrl: String(overrides.logoDataUrl ?? '').trim(),
    terms: String(overrides.terms ?? 'Thank you for doing business with us.').trim(),
    accent: sanitizeAccent(overrides.accent || (isDefaultSeed ? DEFAULT_COMPANY_SEED.accent : 'cyan')),
    invoiceCounter: sanitizeCounter(overrides.invoiceCounter, isDefaultSeed ? DEFAULT_COMPANY_SEED.invoiceCounter : 1),
    createdAt: overrides.createdAt || now,
    updatedAt: overrides.updatedAt || now,
    clients: Array.isArray(legacyData?.clients) ? legacyData.clients : (Array.isArray(overrides.clients) ? overrides.clients : []),
    items: Array.isArray(legacyData?.items) ? legacyData.items : (Array.isArray(overrides.items) ? overrides.items : []),
    transactions: Array.isArray(legacyData?.transactions) ? legacyData.transactions : (Array.isArray(overrides.transactions) ? overrides.transactions : []),
    bills: Array.isArray(overrides.bills) ? overrides.bills : []
  };
}

// Automatically migrates v1 single-company data ({ users, clients, items, transactions })
// into v2 multi-company schema ({ version: 2, users, companies: [...] })
function normalizeStoreData(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid store file format');
  }
  const users = Array.isArray(raw.users) ? raw.users : [];
  if (!users.length) {
    throw new Error('Store file must contain at least one user account');
  }

  let migrated = false;
  let companies;

  if (Array.isArray(raw.companies)) {
    companies = raw.companies.map((c) => makeCompanyObject(c));
    if (raw.version !== 2) migrated = true;
  } else if (Array.isArray(raw.clients) && Array.isArray(raw.items) && Array.isArray(raw.transactions)) {
    // Legacy v1 format — wrap all existing records cleanly into the starter company
    companies = [
      makeCompanyObject({ ...DEFAULT_COMPANY_SEED, _isDefaultSeed: true }, {
        clients: raw.clients,
        items: raw.items,
        transactions: raw.transactions
      })
    ];
    migrated = true;
  } else {
    throw new Error('Invalid backup file format');
  }

  const emailSettings = (raw.emailSettings && typeof raw.emailSettings === 'object')
    ? {
        toEmail: String(raw.emailSettings.toEmail || '').trim(),
        fromEmail: String(raw.emailSettings.fromEmail || '').trim(),
        smtpHost: String(raw.emailSettings.smtpHost || 'smtp.gmail.com').trim(),
        smtpPort: parseInt(raw.emailSettings.smtpPort, 10) || 465,
        smtpSecure: raw.emailSettings.smtpSecure !== false,
        appPassword: String(raw.emailSettings.appPassword || '').trim()
      }
    : {
        toEmail: '',
        fromEmail: '',
        smtpHost: 'smtp.gmail.com',
        smtpPort: 465,
        smtpSecure: true,
        appPassword: ''
      };

  return {
    data: {
      version: 2,
      users,
      companies,
      emailSettings
    },
    migrated
  };
}

function readData() {
  const raw = JSON.parse(fs.readFileSync(DATA_FILE, 'utf-8'));
  const { data, migrated } = normalizeStoreData(raw);
  if (migrated) {
    if (!fs.existsSync(V1_BACKUP_FILE) && !Array.isArray(raw.companies)) {
      try {
        fs.writeFileSync(V1_BACKUP_FILE, JSON.stringify(raw, null, 2), 'utf-8');
      } catch (_e) {}
    }
    saveData(data);
  }
  return data;
}

function initStore() {
  if (!fs.existsSync(DATA_FILE)) {
    const initial = {
      version: 2,
      users: [
        {
          id: crypto.randomUUID(),
          username: 'admin',
          passwordHash: hashPassword('admin123'),
          role: 'admin',
          createdAt: new Date().toISOString()
        }
      ],
      companies: [
        makeCompanyObject({ ...DEFAULT_COMPANY_SEED, _isDefaultSeed: true })
      ]
    };
    saveData(initial);
  } else {
    // Triggers one-time automatic migration if existing data.json is still v1
    readData();
  }
}

function requireCompany(data, companyId) {
  if (!companyId) throw new Error('Please select a company first');
  const company = data.companies.find(c => c.id === companyId);
  if (!company) throw new Error('Selected company not found');
  return company;
}

function summarizeCompany(c) {
  const clientCount = c.clients.length;
  const itemCount = c.items.length;
  const stockUnits = c.items.reduce((sum, i) => sum + (Number(i.stock) || 0), 0);
  const transactionCount = c.transactions.length;
  const totalRevenue = c.transactions.reduce((sum, t) => sum + (Number(t.total) || 0), 0);
  const totalProfit = c.transactions.reduce((sum, t) => {
    const p = t.profit ?? ((Number(t.unitSalePrice) - Number(t.unitPurchasePrice || 0)) * Number(t.quantity || 0));
    return sum + p;
  }, 0);
  const inventoryValue = c.items.reduce((sum, i) => sum + ((Number(i.purchasePrice) || 0) * (Number(i.stock) || 0)), 0);

  return {
    id: c.id,
    name: c.name,
    brandTop: c.brandTop || '',
    address: c.address || '',
    phone: c.phone || '',
    email: c.email || '',
    state: c.state || '',
    gstin: c.gstin || '',
    logoDataUrl: c.logoDataUrl || '',
    terms: c.terms || '',
    accent: sanitizeAccent(c.accent),
    invoiceCounter: sanitizeCounter(c.invoiceCounter, 1),
    createdAt: c.createdAt,
    updatedAt: c.updatedAt || c.createdAt,
    clientCount,
    itemCount,
    stockUnits,
    transactionCount,
    totalRevenue,
    totalProfit,
    inventoryValue
  };
}

// --- AUTH (shared user accounts across all companies) ---
function login(username, password) {
  const data = readData();
  const user = data.users.find(u => u.username.toLowerCase() === String(username || '').trim().toLowerCase());
  if (!user || !verifyPassword(password, user)) {
    throw new Error('Invalid username or password');
  }
  return { id: user.id, username: user.username, role: user.role };
}

// --- ADMIN: USERS ---
function getUsers() {
  return readData().users.map(({ id, username, role, createdAt }) => ({ id, username, role, createdAt }));
}

function addUser({ username, password, role }) {
  const cleanUser = String(username || '').trim();
  if (!cleanUser || !password) throw new Error('Username and password are required');
  const data = readData();
  if (data.users.some(u => u.username.toLowerCase() === cleanUser.toLowerCase())) {
    throw new Error('Username already exists');
  }
  const newUser = {
    id: crypto.randomUUID(),
    username: cleanUser,
    passwordHash: hashPassword(password),
    role: role === 'admin' ? 'admin' : 'staff',
    createdAt: new Date().toISOString()
  };
  data.users.push(newUser);
  saveData(data);
  return { id: newUser.id, username: newUser.username, role: newUser.role };
}

function deleteUser(userId) {
  const data = readData();
  const target = data.users.find(u => u.id === userId);
  if (!target) throw new Error('User not found');
  const adminCount = data.users.filter(u => u.role === 'admin').length;
  if (target.role === 'admin' && adminCount <= 1) {
    throw new Error('Cannot delete the last admin account');
  }
  data.users = data.users.filter(u => u.id !== userId);
  saveData(data);
  return true;
}

// --- COMPANIES (isolated data containers inside data.json) ---
function listCompanies() {
  const data = readData();
  return data.companies.map(summarizeCompany);
}

function getCompany(companyId) {
  const data = readData();
  return summarizeCompany(requireCompany(data, companyId));
}

function createCompany(payload = {}) {
  const name = String(payload.name || '').trim();
  if (!name) throw new Error('Company name is required');

  const data = readData();
  if (data.companies.some(c => c.name.toLowerCase() === name.toLowerCase())) {
    throw new Error('A company with this name already exists');
  }

  const company = makeCompanyObject({
    name,
    brandTop: payload.brandTop || '',
    address: payload.address || '',
    phone: payload.phone || '',
    email: payload.email || '',
    state: payload.state || '',
    gstin: payload.gstin || '',
    logoDataUrl: String(payload.logoDataUrl || '').trim(),
    terms: payload.terms ?? 'Thank you for doing business with us.',
    accent: payload.accent || 'cyan',
    invoiceCounter: sanitizeCounter(payload.invoiceCounter, 1),
    clients: [],
    items: [],
    transactions: []
  });

  data.companies.push(company);
  saveData(data);
  return summarizeCompany(company);
}

function updateCompany(companyId, payload = {}) {
  const data = readData();
  const company = requireCompany(data, companyId);

  if (payload.name !== undefined) {
    const cleanName = String(payload.name || '').trim();
    if (!cleanName) throw new Error('Company name is required');
    if (data.companies.some(c => c.id !== companyId && c.name.toLowerCase() === cleanName.toLowerCase())) {
      throw new Error('Another company with this name already exists');
    }
    company.name = cleanName;
  }
  if (payload.brandTop !== undefined) company.brandTop = String(payload.brandTop).trim();
  if (payload.address !== undefined) company.address = String(payload.address).trim();
  if (payload.phone !== undefined) company.phone = String(payload.phone).trim();
  if (payload.email !== undefined) company.email = String(payload.email).trim();
  if (payload.state !== undefined) company.state = String(payload.state).trim();
  if (payload.gstin !== undefined) company.gstin = String(payload.gstin).trim();
  if (payload.logoDataUrl !== undefined) company.logoDataUrl = String(payload.logoDataUrl || '').trim();
  if (payload.terms !== undefined) company.terms = String(payload.terms).trim();
  if (payload.accent !== undefined) company.accent = sanitizeAccent(payload.accent);
  if (payload.invoiceCounter !== undefined) {
    company.invoiceCounter = sanitizeCounter(payload.invoiceCounter, company.invoiceCounter);
  }

  company.updatedAt = new Date().toISOString();
  saveData(data);
  return summarizeCompany(company);
}

function bumpCompanyInvoiceCounter(companyId, usedInvoiceNo) {
  const data = readData();
  const company = requireCompany(data, companyId);
  const used = parseInt(usedInvoiceNo, 10);
  const cur = sanitizeCounter(company.invoiceCounter, 1);
  if (Number.isInteger(used) && used >= cur) {
    company.invoiceCounter = used + 1;
    company.updatedAt = new Date().toISOString();
    saveData(data);
  }
  return company.invoiceCounter;
}

function deleteCompany(companyId) {
  const data = readData();
  const exists = data.companies.some(c => c.id === companyId);
  if (!exists) throw new Error('Company not found');
  data.companies = data.companies.filter(c => c.id !== companyId);
  saveData(data);
  return true;
}

// --- CLIENTS (scoped strictly to companyId) ---
function getClients(companyId, search = '') {
  const data = readData();
  const company = requireCompany(data, companyId);
  const q = String(search || '').trim().toLowerCase();
  if (!q) return company.clients;
  return company.clients.filter(c =>
    c.name.toLowerCase().includes(q) ||
    (c.phone && c.phone.toLowerCase().includes(q))
  );
}

function addClient(companyId, { name, phone = '', email = '' }) {
  if (!name || !String(name).trim()) throw new Error('Client name is required');
  const data = readData();
  const company = requireCompany(data, companyId);
  const now = new Date().toISOString();
  const client = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    phone: String(phone || '').trim(),
    email: String(email || '').trim(),
    createdAt: now
  };
  company.clients.push(client);
  company.updatedAt = now;
  saveData(data);
  return client;
}

function updateClient(companyId, id, { name, phone = '', email = '' }) {
  if (!name || !String(name).trim()) throw new Error('Client name is required');
  const data = readData();
  const company = requireCompany(data, companyId);
  const client = company.clients.find(c => c.id === id);
  if (!client) throw new Error('Client not found');
  client.name = String(name).trim();
  client.phone = String(phone || '').trim();
  client.email = String(email || '').trim();
  company.updatedAt = new Date().toISOString();
  saveData(data);
  return client;
}

function deleteClient(companyId, id) {
  const data = readData();
  const company = requireCompany(data, companyId);
  company.clients = company.clients.filter(c => c.id !== id);
  company.transactions = company.transactions.filter(t => t.clientId !== id);
  if (Array.isArray(company.bills)) {
    company.bills = company.bills.filter(b => b.clientId !== id);
  }
  company.updatedAt = new Date().toISOString();
  saveData(data);
  return true;
}

// --- ITEMS (scoped strictly to companyId) ---
function getItems(companyId) {
  const data = readData();
  const company = requireCompany(data, companyId);
  return company.items;
}

function addItem(companyId, { name, purchasePrice, salePrice, stock }) {
  if (!name || !String(name).trim()) throw new Error('Item name is required');
  const pPrice = Number(purchasePrice);
  const sPrice = Number(salePrice);
  const intStock = parseInt(stock, 10);

  if (isNaN(pPrice) || pPrice < 0) throw new Error('Invalid purchase price');
  if (isNaN(sPrice) || sPrice < 0) throw new Error('Invalid sale price');
  if (!Number.isInteger(intStock) || intStock < 0) throw new Error('Stock must be a non-negative integer');

  const data = readData();
  const company = requireCompany(data, companyId);
  const now = new Date().toISOString();
  const item = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    purchasePrice: pPrice,
    salePrice: sPrice,
    stock: intStock,
    createdAt: now
  };
  company.items.push(item);
  company.updatedAt = now;
  saveData(data);
  return item;
}

function updateItem(companyId, id, { name, purchasePrice, salePrice, stock }) {
  if (!name || !String(name).trim()) throw new Error('Item name is required');
  const pPrice = Number(purchasePrice);
  const sPrice = Number(salePrice);
  const intStock = parseInt(stock, 10);

  if (isNaN(pPrice) || pPrice < 0) throw new Error('Invalid purchase price');
  if (isNaN(sPrice) || sPrice < 0) throw new Error('Invalid sale price');
  if (!Number.isInteger(intStock) || intStock < 0) throw new Error('Stock must be a non-negative integer');

  const data = readData();
  const company = requireCompany(data, companyId);
  const item = company.items.find(i => i.id === id);
  if (!item) throw new Error('Item not found');

  item.name = String(name).trim();
  item.purchasePrice = pPrice;
  item.salePrice = sPrice;
  item.stock = intStock;
  company.updatedAt = new Date().toISOString();
  saveData(data);
  return item;
}

function deleteItem(companyId, id) {
  const data = readData();
  const company = requireCompany(data, companyId);
  const used = company.transactions.some(t => t.itemId === id);
  if (used) throw new Error('Cannot delete item: it is used in existing client transactions');
  company.items = company.items.filter(i => i.id !== id);
  company.updatedAt = new Date().toISOString();
  saveData(data);
  return true;
}

// --- TRANSACTIONS & BILLS (scoped strictly to companyId; atomic stock deduction & restoration) ---
function ensureBillsArray(company) {
  if (!Array.isArray(company.bills)) company.bills = [];
  return company.bills;
}

function getClientTransactions(companyId, clientId) {
  const data = readData();
  const company = requireCompany(data, companyId);
  return company.transactions
    .filter(t => t.clientId === clientId)
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
}

function getClientBillsMeta(companyId, clientId) {
  const data = readData();
  const company = requireCompany(data, companyId);
  return ensureBillsArray(company).filter(b => b.clientId === clientId);
}

function addTransaction(companyId, { clientId, itemId, quantity, billId = '', invoiceNo = '', invoiceDate = '', hsn = '', unit = 'Pcs' }) {
  const qty = parseInt(quantity, 10);
  if (!Number.isInteger(qty) || qty <= 0) throw new Error('Quantity must be a positive integer');

  const data = readData();
  const company = requireCompany(data, companyId);
  const client = company.clients.find(c => c.id === clientId);
  const item = company.items.find(i => i.id === itemId);

  if (!client) throw new Error('Client not found');
  if (!item) throw new Error('Item not found');
  if (item.stock < qty) throw new Error(`Insufficient stock. Available: ${item.stock}`);

  item.stock -= qty;

  const now = new Date().toISOString();
  const cleanBillId = String(billId || '').trim();
  const cleanInvNo = String(invoiceNo || '').trim();
  const cleanInvDate = String(invoiceDate || '').trim();
  const cleanHsn = String(hsn || '').trim();
  const cleanUnit = String(unit || 'Pcs').trim() || 'Pcs';

  const txn = {
    id: crypto.randomUUID(),
    clientId,
    itemId,
    itemName: item.name,
    quantity: qty,
    unitPurchasePrice: item.purchasePrice,
    unitSalePrice: item.salePrice,
    total: item.salePrice * qty,
    profit: (item.salePrice - item.purchasePrice) * qty,
    hsn: cleanHsn,
    unit: cleanUnit,
    createdAt: now
  };
  if (cleanBillId) txn.billId = cleanBillId;
  if (cleanInvNo) txn.invoiceNo = cleanInvNo;
  if (cleanInvDate) txn.invoiceDate = cleanInvDate;

  company.transactions.push(txn);

  // Create or update bill-level metadata record when billId is provided
  if (cleanBillId) {
    const bills = ensureBillsArray(company);
    let bill = bills.find(b => b.id === cleanBillId);
    if (!bill) {
      bill = {
        id: cleanBillId,
        clientId,
        invoiceNo: cleanInvNo,
        invoiceDate: cleanInvDate,
        receivedAmount: null,
        createdAt: now,
        updatedAt: now
      };
      bills.push(bill);
      // Reserve/advance invoice counter immediately when the first item of a new bill is saved
      const invInt = parseInt(cleanInvNo, 10);
      const curCounter = sanitizeCounter(company.invoiceCounter, 1);
      if (Number.isInteger(invInt) && invInt >= curCounter) {
        company.invoiceCounter = invInt + 1;
      }
    } else {
      if (cleanInvNo) bill.invoiceNo = cleanInvNo;
      if (cleanInvDate) bill.invoiceDate = cleanInvDate;
      bill.updatedAt = now;
    }
  }

  company.updatedAt = now;
  saveData(data);
  return { ...txn, nextInvoiceCounter: sanitizeCounter(company.invoiceCounter, 1) };
}

function updateTransactionMeta(companyId, txnId, { hsn, unit } = {}) {
  const data = readData();
  const company = requireCompany(data, companyId);
  const txn = company.transactions.find(t => t.id === txnId);
  if (!txn) throw new Error('Transaction not found');
  if (hsn !== undefined) txn.hsn = String(hsn || '').trim();
  if (unit !== undefined) txn.unit = String(unit || 'Pcs').trim() || 'Pcs';
  company.updatedAt = new Date().toISOString();
  saveData(data);
  return txn;
}

function saveBillMeta(companyId, { billId, clientId, invoiceNo, invoiceDate, receivedAmount, txnIds = [] } = {}) {
  const cleanBillId = String(billId || '').trim();
  if (!cleanBillId) throw new Error('Bill ID is required');

  const data = readData();
  const company = requireCompany(data, companyId);
  const bills = ensureBillsArray(company);
  const now = new Date().toISOString();

  // If upgrading legacy transactions (no billId yet), bind them to this billId
  if (Array.isArray(txnIds) && txnIds.length) {
    const idSet = new Set(txnIds.map(String));
    company.transactions.forEach(t => {
      if (idSet.has(t.id)) {
        t.billId = cleanBillId;
      }
    });
  }

  let bill = bills.find(b => b.id === cleanBillId);
  if (!bill) {
    if (!clientId) throw new Error('Client ID is required');
    bill = {
      id: cleanBillId,
      clientId,
      invoiceNo: '',
      invoiceDate: '',
      receivedAmount: null,
      createdAt: now,
      updatedAt: now
    };
    bills.push(bill);
  }

  if (invoiceNo !== undefined) {
    const cleanInv = String(invoiceNo || '').trim();
    bill.invoiceNo = cleanInv;
    company.transactions.forEach(t => {
      if (t.billId === cleanBillId) t.invoiceNo = cleanInv;
    });
    const invInt = parseInt(cleanInv, 10);
    const curCounter = sanitizeCounter(company.invoiceCounter, 1);
    if (Number.isInteger(invInt) && invInt >= curCounter) {
      company.invoiceCounter = invInt + 1;
    }
  }
  if (invoiceDate !== undefined) {
    const cleanDate = String(invoiceDate || '').trim();
    bill.invoiceDate = cleanDate;
    company.transactions.forEach(t => {
      if (t.billId === cleanBillId) t.invoiceDate = cleanDate;
    });
  }
  if (receivedAmount !== undefined) {
    if (receivedAmount === null || receivedAmount === '') {
      bill.receivedAmount = null;
    } else {
      const r = Number(receivedAmount);
      if (isNaN(r) || r < 0) throw new Error('Invalid received amount');
      bill.receivedAmount = Math.round(r * 100) / 100;
    }
  }

  bill.updatedAt = now;
  company.updatedAt = now;
  saveData(data);
  return { bill, nextInvoiceCounter: sanitizeCounter(company.invoiceCounter, 1) };
}

function deleteTransaction(companyId, txnId) {
  const data = readData();
  const company = requireCompany(data, companyId);
  const txn = company.transactions.find(t => t.id === txnId);
  if (!txn) throw new Error('Transaction not found');

  const item = company.items.find(i => i.id === txn.itemId);
  if (item) {
    item.stock += txn.quantity;
  }

  const removedBillId = txn.billId || '';
  company.transactions = company.transactions.filter(t => t.id !== txnId);

  if (removedBillId && Array.isArray(company.bills)) {
    const hasMore = company.transactions.some(t => t.billId === removedBillId);
    if (!hasMore) {
      company.bills = company.bills.filter(b => b.id !== removedBillId);
    }
  }

  company.updatedAt = new Date().toISOString();
  saveData(data);
  return true;
}

function deleteBill(companyId, txnIds = [], billId = '') {
  const data = readData();
  const company = requireCompany(data, companyId);
  const idSet = new Set(Array.isArray(txnIds) ? txnIds : []);
  const cleanBillId = String(billId || '').trim();

  const targets = company.transactions.filter(t =>
    (cleanBillId && t.billId === cleanBillId) || idSet.has(t.id)
  );
  if (!targets.length) throw new Error('No transactions found for this bill');

  const targetIds = new Set(targets.map(t => t.id));
  for (const txn of targets) {
    const item = company.items.find(i => i.id === txn.itemId);
    if (item) item.stock += txn.quantity;
  }

  company.transactions = company.transactions.filter(t => !targetIds.has(t.id));
  if (cleanBillId && Array.isArray(company.bills)) {
    company.bills = company.bills.filter(b => b.id !== cleanBillId);
  }
  company.updatedAt = new Date().toISOString();
  saveData(data);
  return { deletedCount: targets.length };
}

// --- ADMIN: STATS (active company + global vault summary) ---
function getStats(companyId) {
  const data = readData();
  const company = requireCompany(data, companyId);
  const s = summarizeCompany(company);
  return {
    ...s,
    companyCount: data.companies.length,
    dataFilePath: DATA_FILE
  };
}

// --- EMAIL BACKUP SETTINGS (global across companies in data.json) ---
function getEmailSettings({ maskPassword = false } = {}) {
  const data = readData();
  const s = data.emailSettings || {
    toEmail: '',
    fromEmail: '',
    smtpHost: 'smtp.gmail.com',
    smtpPort: 465,
    smtpSecure: true,
    appPassword: ''
  };
  if (maskPassword) {
    return {
      toEmail: s.toEmail,
      fromEmail: s.fromEmail,
      smtpHost: s.smtpHost,
      smtpPort: s.smtpPort,
      smtpSecure: s.smtpSecure,
      hasPassword: Boolean(s.appPassword)
    };
  }
  return { ...s };
}

function saveEmailSettings(payload = {}) {
  const data = readData();
  const prev = data.emailSettings || {
    toEmail: '',
    fromEmail: '',
    smtpHost: 'smtp.gmail.com',
    smtpPort: 465,
    smtpSecure: true,
    appPassword: ''
  };
  const next = {
    toEmail: payload.toEmail !== undefined ? String(payload.toEmail || '').trim() : prev.toEmail,
    fromEmail: payload.fromEmail !== undefined ? String(payload.fromEmail || '').trim() : prev.fromEmail,
    smtpHost: payload.smtpHost !== undefined ? (String(payload.smtpHost || '').trim() || 'smtp.gmail.com') : prev.smtpHost,
    smtpPort: payload.smtpPort !== undefined ? (parseInt(payload.smtpPort, 10) || 465) : prev.smtpPort,
    smtpSecure: payload.smtpSecure !== undefined ? Boolean(payload.smtpSecure) : prev.smtpSecure,
    appPassword: (payload.appPassword !== undefined && String(payload.appPassword || '').trim() !== '')
      ? String(payload.appPassword).replace(/\s+/g, '')
      : prev.appPassword
  };
  data.emailSettings = next;
  saveData(data);
  return {
    toEmail: next.toEmail,
    fromEmail: next.fromEmail,
    smtpHost: next.smtpHost,
    smtpPort: next.smtpPort,
    smtpSecure: next.smtpSecure,
    hasPassword: Boolean(next.appPassword)
  };
}

function markBillEmailed(companyId, { billId, clientId, invoiceNo, invoiceDate, receivedAmount, txnIds = [], emailedTo = '' } = {}) {
  const cleanBillId = String(billId || '').trim();
  if (!cleanBillId) throw new Error('Bill ID is required');
  const data = readData();
  const company = requireCompany(data, companyId);
  const bills = ensureBillsArray(company);
  const now = new Date().toISOString();

  if (Array.isArray(txnIds) && txnIds.length) {
    const idSet = new Set(txnIds.map(String));
    company.transactions.forEach(t => {
      if (idSet.has(t.id)) t.billId = cleanBillId;
    });
  }

  let bill = bills.find(b => b.id === cleanBillId);
  if (!bill) {
    bill = {
      id: cleanBillId,
      clientId: clientId || '',
      invoiceNo: String(invoiceNo || '').trim(),
      invoiceDate: String(invoiceDate || '').trim(),
      receivedAmount: (receivedAmount !== undefined && receivedAmount !== null && receivedAmount !== '') ? Number(receivedAmount) : null,
      createdAt: now,
      updatedAt: now
    };
    bills.push(bill);
  }
  bill.emailedAt = now;
  bill.emailedTo = String(emailedTo || '').trim();
  bill.updatedAt = now;
  company.updatedAt = now;
  saveData(data);
  return bill;
}

// --- BACKUP RESTORE (accepts both v2 multi-company and legacy v1 single-company JSON) ---
function restoreFromObject(raw) {
  const { data } = normalizeStoreData(raw);
  saveData(data);
  return {
    companyCount: data.companies.length,
    userCount: data.users.length
  };
}

module.exports = {
  initStore, getDataFilePath, login,
  getUsers, addUser, deleteUser,
  listCompanies, getCompany, createCompany, updateCompany, bumpCompanyInvoiceCounter, deleteCompany,
  getClients, addClient, updateClient, deleteClient,
  getItems, addItem, updateItem, deleteItem,
  getClientTransactions, getClientBillsMeta, addTransaction, updateTransactionMeta, saveBillMeta, markBillEmailed, deleteTransaction, deleteBill,
  getEmailSettings, saveEmailSettings,
  getStats, restoreFromObject
};