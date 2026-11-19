const { app, BrowserWindow, Tray, Menu, nativeImage, session, shell, ipcMain, screen } = require('electron');
const path = require('path');
const fs = require('fs');

/* 自动更新：try/catch 包装防止开发模式崩 */
let autoUpdater = null;
try { autoUpdater = require('electron-updater').autoUpdater; } catch (_) { autoUpdater = null; }

let mainWindow = null;
let petWindow = null;
let tray = null;
let isQuitting = false;
const startHidden = process.argv.includes('--hidden');

const gotTheLock = app.requestSingleInstanceLock();
if (!gotTheLock) {
  app.quit();
}

/* ============ 小精灵窗口状态 ============ */
const petStatePath = () => path.join(app.getPath('userData'), 'pet-state.json');
let petState = { x: null, y: null, muted: false, visible: true };

function loadPetState() {
  try {
    const raw = fs.readFileSync(petStatePath(), 'utf8');
    const data = JSON.parse(raw);
    if (data && typeof data === 'object') {
      petState = {
        x: Number.isFinite(data.x) ? data.x : null,
        y: Number.isFinite(data.y) ? data.y : null,
        muted: !!data.muted,
        visible: data.visible !== false
      };
    }
  } catch (err) {
    /* 首次启动没有状态文件 */
  }
}

function savePetState() {
  try {
    if (petWindow && !petWindow.isDestroyed()) {
      const [x, y] = petWindow.getPosition();
      petState.x = x;
      petState.y = y;
    }
    fs.writeFileSync(petStatePath(), JSON.stringify(petState));
  } catch (err) {
    /* 状态保存失败不影响提醒 */
  }
}

/* ============ 应用图标 ============ */
const ICON_KEYS = ['warm', 'green', 'black', 'clay'];
const iconStatePath = () => path.join(app.getPath('userData'), 'icon-state.json');
let iconPreference = 'auto';
let currentIconKey = 'warm';
let iconTimer = null;

function normalizeIconPreference(value) {
  return value === 'auto' || ICON_KEYS.includes(value) ? value : 'auto';
}

function resolveIconKey() {
  if (iconPreference !== 'auto') return iconPreference;
  const hour = new Date().getHours();
  return hour >= 6 && hour < 18 ? 'warm' : 'green';
}

function loadIconState() {
  try {
    const data = JSON.parse(fs.readFileSync(iconStatePath(), 'utf8'));
    iconPreference = normalizeIconPreference(data && data.preference);
  } catch (err) {
    iconPreference = 'auto';
  }
  currentIconKey = resolveIconKey();
}

function saveIconState() {
  try {
    fs.writeFileSync(iconStatePath(), JSON.stringify({ preference: iconPreference }));
  } catch (err) {
    /* 图标状态保存失败不影响主程序 */
  }
}

function iconAsset(key, size) {
  return path.join(__dirname, '..', 'icons', `app-${key}-${size}.png`);
}

function iconSnapshot() {
  return { preference: iconPreference, key: currentIconKey };
}

function applyAppIcon(force) {
  const next = resolveIconKey();
  if (!force && next === currentIconKey) return;
  currentIconKey = next;

  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.setIcon(nativeImage.createFromPath(iconAsset(next, 256)));
    mainWindow.webContents.send('icon:changed', iconSnapshot());
  }
  if (tray && !tray.isDestroyed()) {
    tray.setImage(nativeImage.createFromPath(iconAsset(next, 32)));
  }
}

function updateIconPreference(value) {
  iconPreference = normalizeIconPreference(value);
  saveIconState();
  applyAppIcon(true);
  return iconSnapshot();
}

function bindIconIpc() {
  ipcMain.handle('icon:get-preference', () => {
    applyAppIcon(false);
    return iconSnapshot();
  });
  ipcMain.handle('icon:set-preference', (_e, value) => updateIconPreference(value));
}

/* ============ 自动更新 ============ */
function bindUpdateIpc() {
  if (!autoUpdater) {
    ipcMain.handle('update:check', () => ({ available: false, error: 'updater-unavailable' }));
    ipcMain.handle('update:install', () => {});
    return;
  }
  // 开发模式不查更新（没有 GitHub Release 对应版本）
  if (!app.isPackaged) {
    ipcMain.handle('update:check', () => ({ available: false, error: 'dev-mode' }));
    ipcMain.handle('update:install', () => {});
    return;
  }

  autoUpdater.autoDownload = true;
  autoUpdater.autoInstallOnAppQuit = true;

  const sendUpdate = (channel, data) => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    mainWindow.webContents.send('update:status', { channel, data });
  };

  autoUpdater.on('checking-for-update', () => sendUpdate('checking'));
  autoUpdater.on('update-available', (info) => sendUpdate('available', info));
  autoUpdater.on('update-not-available', (info) => sendUpdate('not-available', info));
  autoUpdater.on('download-progress', (p) => sendUpdate('progress', p));
  autoUpdater.on('update-downloaded', (info) => sendUpdate('downloaded', info));
  autoUpdater.on('error', (err) => sendUpdate('error', { message: String(err && err.message || err) }));

  ipcMain.handle('update:check', async () => {
    try {
      const info = await autoUpdater.checkForUpdates();
      return { available: !!(info && info.updateInfo && info.updateInfo.version), info };
    } catch (e) {
      return { available: false, error: String(e && e.message || e) };
    }
  });
  ipcMain.handle('update:install', async () => {
    try { await autoUpdater.quitAndInstall(false, true); } catch (_) {}
  });

  // 启动时自动检查一次更新（延迟 15 秒避免影响首屏）
  setTimeout(() => {
    autoUpdater.checkForUpdates().catch(() => {});
  }, 15000);
}

/* ============ 主窗口 ============ */
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1000,
    height: 780,
    minWidth: 760,
    minHeight: 560,
    show: false,
    backgroundColor: '#ffffff',
    title: '时简',
    icon: iconAsset(currentIconKey, 256),
    autoHideMenuBar: true, // 隐藏默认菜单栏，减少菜单注入攻击面
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false, // preload 用了 require + process.argv，暂不能开
      webSecurity: true, // 只允许加载同源资源
      allowRunningInsecureContent: false, // 拒绝 http 脚本/样式在 https 页面加载
      backgroundThrottling: false, // 窗口隐藏到托盘时仍保持计时器精度，提醒才不会延迟
      enableWebSQL: false, // 没用到，关掉减少攻击面
      spellcheck: false // 减少远程请求
    }
  });

  mainWindow.loadFile(path.join(__dirname, '..', 'index.html'));

  mainWindow.once('ready-to-show', () => {
    if (startHidden) return;
    mainWindow.show();
  });

  // 点击关闭按钮 -> 收到托盘继续在后台提醒
  mainWindow.on('close', (event) => {
    if (!isQuitting) {
      event.preventDefault();
      mainWindow.hide();
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });

  // 安全加固：拦截所有非 file:// / https:// 请求，拒绝 http://
  mainWindow.webContents.session.webRequest.onBeforeRequest((details, callback) => {
    const url = String(details.url || '');
    if (url.startsWith('http://') || url.startsWith('ftp://')) {
      return callback({ cancel: true });
    }
    callback({ cancel: false });
  });

  // 安全加固：拒绝所有权限请求（摄像头/麦克风/定位等，本应用不用）
  mainWindow.webContents.session.setPermissionRequestHandler(
    (_webContents, _permission, callback) => callback(false)
  );
}

function showWindow() {
  if (!mainWindow) {
    createWindow();
    return;
  }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

/* ============ 桌面小精灵 ============ */
function createPetWindow() {
  if (petWindow && !petWindow.isDestroyed()) return;

  const area = screen.getPrimaryDisplay().workArea;
  const width = 300;
  const height = 260;
  const x = petState.x != null ? petState.x : area.x + area.width - width - 24;
  const y = petState.y != null ? petState.y : area.y + area.height - height - 12;

  petWindow = new BrowserWindow({
    width,
    height,
    x,
    y,
    frame: false,
    transparent: true,
    resizable: false,
    maximizable: false,
    minimizable: false,
    fullscreenable: false,
    skipTaskbar: true,
    alwaysOnTop: true,
    hasShadow: false,
    show: false,
    title: '时简小精灵',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      backgroundThrottling: false,
      additionalArguments: ['--pet-window']
    }
  });

  petWindow.setAlwaysOnTop(true, 'screen-saver');
  petWindow.loadFile(path.join(__dirname, '..', 'pet.html'));

  petWindow.once('ready-to-show', () => {
    if (petState.visible) petWindow.showInactive();
  });

  let moveTimer = null;
  petWindow.on('moved', () => {
    clearTimeout(moveTimer);
    moveTimer = setTimeout(savePetState, 400);
  });

  petWindow.on('closed', () => {
    clearTimeout(moveTimer);
    petWindow = null;
  });
}

function setPetVisible(visible) {
  petState.visible = !!visible;
  savePetState();
  if (petMenuItem) petMenuItem.checked = petState.visible;
  if (!petWindow || petWindow.isDestroyed()) return;
  if (petState.visible) petWindow.showInactive();
  else petWindow.hide();
}

function setPetMuted(muted) {
  petState.muted = !!muted;
  savePetState();
  if (muteMenuItem) muteMenuItem.checked = !petState.muted;
  if (petWindow && !petWindow.isDestroyed()) {
    petWindow.webContents.send('pet:muted', petState.muted);
  }
}

let petMenuItem = null;
let muteMenuItem = null;

/* ============ 托盘 ============ */
function createTray() {
  const icon = nativeImage.createFromPath(iconAsset(currentIconKey, 32));
  tray = new Tray(icon);
  tray.setToolTip('时简 · 时间为简，重要为先');

  petMenuItem = {
    label: '显示小精灵',
    type: 'checkbox',
    checked: petState.visible,
    click: (item) => setPetVisible(item.checked)
  };
  muteMenuItem = {
    label: '语音播报',
    type: 'checkbox',
    checked: !petState.muted,
    click: (item) => setPetMuted(!item.checked)
  };

  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: '打开时简', click: showWindow },
      {
        label: '快速新建待办',
        accelerator: 'CommandOrControl+N',
        click: () => {
          showWindow();
          if (mainWindow && !mainWindow.isDestroyed()) {
            mainWindow.webContents.send('shortcut:new-task');
          }
        }
      },
      { type: 'separator' },
      petMenuItem,
      muteMenuItem,
      {
        label: '开机自启（后台静默）',
        type: 'checkbox',
        checked: app.getLoginItemSettings().openAtLogin,
        click: (item) => {
          app.setLoginItemSettings({
            openAtLogin: item.checked,
            args: ['--hidden']
          });
        }
      },
      { type: 'separator' },
      {
        label: '退出',
        click: () => {
          isQuitting = true;
          app.quit();
        }
      }
    ])
  );
  tray.on('click', showWindow);
  tray.on('double-click', showWindow);
}

/* ============ 提醒与拖动通信 ============ */
function bindPetIpc() {
  ipcMain.on('pet:say', (_e, text) => {
    if (!petWindow || petWindow.isDestroyed()) return;
    if (!petState.visible) return;
    petWindow.webContents.send('pet:say', String(text || ''));
  });

  ipcMain.on('pet:open-main', showWindow);
  ipcMain.on('pet:hide', () => setPetVisible(false));

  ipcMain.handle('pet:get-settings', () => ({ muted: petState.muted }));

  ipcMain.on('pet:set-muted', (_e, muted) => setPetMuted(muted));

  let drag = null;
  ipcMain.on('pet:drag-start', (_e, { x, y }) => {
    if (!petWindow || petWindow.isDestroyed()) return;
    const [wx, wy] = petWindow.getPosition();
    drag = { ox: x - wx, oy: y - wy };
  });
  ipcMain.on('pet:drag-move', (_e, { x, y }) => {
    if (!drag || !petWindow || petWindow.isDestroyed()) return;
    petWindow.setPosition(Math.round(x - drag.ox), Math.round(y - drag.oy));
  });
  ipcMain.on('pet:drag-end', () => {
    drag = null;
    savePetState();
  });
}

app.on('second-instance', showWindow);

app.whenReady().then(() => {
  app.setAppUserModelId('com.shijian.app');

  // 允许应用内申请系统通知权限
  session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
    callback(permission === 'notifications');
  });

  Menu.setApplicationMenu(null);

  loadPetState();
  loadIconState();
  bindPetIpc();
  bindIconIpc();
  bindUpdateIpc();
  createWindow();
  createTray();
  createPetWindow();
  applyAppIcon(true);
  iconTimer = setInterval(() => applyAppIcon(false), 30000);

  app.on('activate', showWindow);
});

// 常驻托盘：窗口全部关闭也不退出
app.on('window-all-closed', () => {});

app.on('before-quit', () => {
  isQuitting = true;
  clearInterval(iconTimer);
  savePetState();
});
