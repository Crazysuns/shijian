const { contextBridge, ipcRenderer } = require('electron');

// 小精灵窗口通过 additionalArguments 标记，便于前端区分
const isPet = process.argv.includes('--pet-window');

contextBridge.exposeInMainWorld('shijianPet', {
  isPet,
  // 主窗口调用：让小精灵开口
  say: (text) => ipcRenderer.send('pet:say', String(text == null ? '' : text)),
  // 小精灵调用：显示主窗口 / 隐藏自己
  openMain: () => ipcRenderer.send('pet:open-main'),
  hidePet: () => ipcRenderer.send('pet:hide'),
  // 小精灵窗口监听主进程下发的提醒
  onSay: (cb) => ipcRenderer.on('pet:say', (_e, text) => cb(text)),
  onMuted: (cb) => ipcRenderer.on('pet:muted', (_e, muted) => cb(!!muted)),
  getSettings: () => ipcRenderer.invoke('pet:get-settings'),
  setMuted: (muted) => ipcRenderer.send('pet:set-muted', !!muted),
  // 拖动小精灵
  dragStart: (x, y) => ipcRenderer.send('pet:drag-start', { x, y }),
  dragMove: (x, y) => ipcRenderer.send('pet:drag-move', { x, y }),
  dragEnd: () => ipcRenderer.send('pet:drag-end')
});

contextBridge.exposeInMainWorld('shijianIcon', {
  getPreference: () => ipcRenderer.invoke('icon:get-preference'),
  setPreference: (preference) => ipcRenderer.invoke('icon:set-preference', String(preference)),
  onChange: (cb) => ipcRenderer.on('icon:changed', (_e, data) => cb(data))
});

// 托盘菜单：快速新建待办
ipcRenderer.on('shortcut:new-task', () => {
  window.dispatchEvent(new CustomEvent('app:new-task-shortcut'));
});

// 自动更新 API
contextBridge.exposeInMainWorld('shijianUpdater', {
  check: () => ipcRenderer.invoke('update:check'),
  install: () => ipcRenderer.invoke('update:install'),
  onStatus: (cb) => ipcRenderer.on('update:status', (_e, data) => cb(data))
});
