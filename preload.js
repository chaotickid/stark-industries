const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  // Custom frameless title bar controls (Minimize & Close only)
  minimizeWindow: () => ipcRenderer.send('win:minimize'),
  closeWindow: () => ipcRenderer.send('win:close'),

  // Hardware MAC verification + session auth
  checkDeviceAuth: () => ipcRenderer.invoke('auth:checkDevice'),
  login: (username, password) => ipcRenderer.invoke('auth:login', username, password),
  logout: () => ipcRenderer.invoke('auth:logout'),

  // Multi-company vault management (isolated data per company inside data.json)
  listCompanies: () => ipcRenderer.invoke('companies:list'),
  createCompany: (data) => ipcRenderer.invoke('companies:create', data),
  updateCompany: (id, data) => ipcRenderer.invoke('companies:update', id, data),
  deleteCompany: (id) => ipcRenderer.invoke('companies:delete', id),
  selectCompany: (id) => ipcRenderer.invoke('companies:select', id),
  clearActiveCompany: () => ipcRenderer.invoke('companies:clear'),
  bumpCompanyInvoice: (usedInvoiceNo) => ipcRenderer.invoke('companies:bumpInvoice', usedInvoiceNo),

  // Company-scoped data operations (uses active company selected in Main process)
  getClients: (search) => ipcRenderer.invoke('clients:list', search),
  addClient: (data) => ipcRenderer.invoke('clients:add', data),
  updateClient: (id, data) => ipcRenderer.invoke('clients:update', id, data),
  deleteClient: (id) => ipcRenderer.invoke('clients:delete', id),

  getItems: () => ipcRenderer.invoke('items:list'),
  addItem: (data) => ipcRenderer.invoke('items:add', data),
  updateItem: (id, data) => ipcRenderer.invoke('items:update', id, data),
  deleteItem: (id) => ipcRenderer.invoke('items:delete', id),

  getClientTransactions: (clientId) => ipcRenderer.invoke('txns:byClient', clientId),
  addTransaction: (data) => ipcRenderer.invoke('txns:add', data),
  updateTransactionMeta: (txnId, data) => ipcRenderer.invoke('txns:updateMeta', txnId, data),
  deleteTransaction: (txnId) => ipcRenderer.invoke('txns:delete', txnId),

  getClientBillsMeta: (clientId) => ipcRenderer.invoke('bills:metaByClient', clientId),
  saveBillMeta: (data) => ipcRenderer.invoke('bills:saveMeta', data),
  deleteBill: (txnIds, billId) => ipcRenderer.invoke('bills:delete', txnIds, billId),
  emailBillPdf: (payload) => ipcRenderer.invoke('bills:emailPdf', payload),

  // Email backup settings (global in data.json)
  getEmailSettings: () => ipcRenderer.invoke('email:getSettings'),
  saveEmailSettings: (data) => ipcRenderer.invoke('email:saveSettings', data),

  // Admin routes
  getStats: () => ipcRenderer.invoke('admin:stats'),
  getUsers: () => ipcRenderer.invoke('admin:users'),
  addUser: (data) => ipcRenderer.invoke('admin:addUser', data),
  deleteUser: (id) => ipcRenderer.invoke('admin:deleteUser', id),
  backupData: () => ipcRenderer.invoke('admin:backup'),
  restoreData: () => ipcRenderer.invoke('admin:restore')
});