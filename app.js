'use strict';

/* ============ 基础工具 ============ */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const STORE_KEY = 'shijian.v1';
const STORE_META = 'shijian.meta'; // 加密元数据标记
const WEEK = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];

/* ============ 本地数据加密（可选） ============
 * 用户设置解锁密码后，localStorage 中的待办/日历/心流数据将用 AES-GCM 加密。
 * 密钥仅保存在内存，窗口关闭后下次启动需要重新输入密码解锁。
 * 未设置密码时，所有数据保持明文，行为与之前一致。
 */
let sessionCryptoKey = null; // 内存中保活的派生密钥
let cryptoSalt = null;       // 固定盐，首次加密时生成

const cryptoUtils = {
  isEncrypted() {
    const meta = localStorage.getItem(STORE_META);
    if (!meta) return false;
    try { return JSON.parse(meta).encrypted === true; } catch (_) { return false; }
  },
  setEncrypted(saltB64) {
    localStorage.setItem(STORE_META, JSON.stringify({ encrypted: true, salt: saltB64 }));
  },
  clearEncrypted() {
    localStorage.removeItem(STORE_META);
  },
  async deriveKey(password, saltB64) {
    const salt = Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0));
    const baseKey = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password), { name: 'PBKDF2' }, false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      baseKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  },
  async encrypt(plainStr, key) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv }, key, new TextEncoder().encode(plainStr)
    );
    const b64 = (arr) => btoa(String.fromCharCode(...new Uint8Array(arr)));
    return b64(iv) + '.' + b64(ct);
  },
  async decrypt(payload, key) {
    try {
      const [ivB64, ctB64] = payload.split('.');
      if (!ivB64 || !ctB64) return null;
      const iv = Uint8Array.from(atob(ivB64), (c) => c.charCodeAt(0));
      const ct = Uint8Array.from(atob(ctB64), (c) => c.charCodeAt(0));
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
      return new TextDecoder().decode(pt);
    } catch (e) {
      return null;
    }
  },
  generateSalt() {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    return btoa(String.fromCharCode(...salt));
  }
};

const pad = (n) => String(n).padStart(2, '0');
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const startOfDay = (d) => {
  const x = new Date(d);
  x.setHours(0, 0, 0, 0);
  return x;
};
const isToday = (d) => startOfDay(d).getTime() === startOfDay(new Date()).getTime();

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text != null) node.textContent = text;
  return node;
}

/* ============ 数据层 ============ */
const DEFAULT_TAGS = ['工作', '学习', '阅读', '娱乐'];

let state = null;

/* ============ 加密解锁（如果已加密） ============ */
async function unlockAndLoad() {
  const empty = {
    tasks: [], countdowns: [], pomo: { date: '', count: 0, logs: [] },
    tagOptions: DEFAULT_TAGS.slice()
  };
  const metaRaw = localStorage.getItem(STORE_META);
  const isEncrypted = metaRaw && (() => { try { return JSON.parse(metaRaw).encrypted === true; } catch (_) { return false; } })();

  if (isEncrypted && !sessionCryptoKey) {
    const ok = await showUnlockModal();
    if (!ok) {
      // 用户放弃解锁：数据不可用，但应用仍能打开（只是空的）
      state = empty;
      toast('未解锁，本次不加载本地数据');
      return;
    }
  }

  try {
    let raw = localStorage.getItem(STORE_KEY);
    if (!raw) { state = empty; return; }
    if (isEncrypted && sessionCryptoKey) {
      const parsed = JSON.parse(metaRaw);
      const decrypted = await cryptoUtils.decrypt(raw, sessionCryptoKey);
      if (!decrypted) {
        state = empty;
        toast('密码错误或数据损坏');
        return;
      }
      raw = decrypted;
    }
    const data = JSON.parse(raw);
    const tagOptions = Array.isArray(data.tagOptions) && data.tagOptions.length
      ? data.tagOptions : DEFAULT_TAGS.slice();
    const pomoData = data.pomo && typeof data.pomo === 'object' ? data.pomo : empty.pomo;
    if (!Array.isArray(pomoData.logs)) pomoData.logs = [];
    state = {
      tasks: (Array.isArray(data.tasks) ? data.tasks : []).map((t) => ({
        ...t,
        subtasks: Array.isArray(t.subtasks) ? t.subtasks : [],
        tags: Array.isArray(t.tags) ? t.tags.slice(0, 1) : [],
        repeat: t.repeat || 'none'
      })),
      countdowns: Array.isArray(data.countdowns) ? data.countdowns : [],
      pomo: pomoData,
      tagOptions
    };
  } catch (err) {
    state = empty;
  }
}

function loadState() { /* 已废弃，统一用 unlockAndLoad() */ }

let encryptedSaveChain = Promise.resolve();
let saveBlockedWarned = false;

function saveState() {
  try {
    // 专注记录最多保留最近 20 条
    if (state.pomo && Array.isArray(state.pomo.logs) && state.pomo.logs.length > 20) {
      state.pomo.logs = state.pomo.logs.slice(-20);
    }
    const plain = JSON.stringify(state);
    const meta = localStorage.getItem(STORE_META);
    if (meta) {
      let parsed = null;
      try { parsed = JSON.parse(meta); } catch (_) { parsed = null; }
      if (parsed && parsed.encrypted) {
        // 未解锁时绝不能写入，否则会用明文覆盖密文导致数据不可恢复
        if (!sessionCryptoKey) {
          if (!saveBlockedWarned) {
            saveBlockedWarned = true;
            toast('数据已加密，解锁后才能保存');
          }
          return;
        }
        const key = sessionCryptoKey;
        // 串行写入，避免快速连续保存时后写的旧数据覆盖新数据
        encryptedSaveChain = encryptedSaveChain
          .then(() => cryptoUtils.encrypt(plain, key))
          .then((enc) => localStorage.setItem(STORE_KEY, enc))
          .catch(() => toast('加密存储写入失败'));
        return;
      }
    }
    localStorage.setItem(STORE_KEY, plain);
  } catch (err) {
    toast('本地存储写入失败，可能是空间已满');
  }
}

/* ============ 轻提示 ============ */
let toastTimer = null;
function toast(msg, duration = 2400) {
  const node = $('#toast');
  node.textContent = msg;
  node.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove('show'), duration);
}

/* ============ 提示音 ============ */
let audioCtx = null;
function beep(times = 2) {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    audioCtx = audioCtx || new Ctx();
    if (audioCtx.state === 'suspended') audioCtx.resume();
    for (let i = 0; i < times; i++) {
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      const t0 = audioCtx.currentTime + i * 0.36;
      osc.type = 'sine';
      osc.frequency.value = 880;
      gain.gain.setValueAtTime(0.0001, t0);
      gain.gain.exponentialRampToValueAtTime(0.22, t0 + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.3);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(t0);
      osc.stop(t0 + 0.32);
    }
  } catch (err) {
    /* 静默失败，不影响主流程 */
  }
}

/* ============ 视图切换 ============ */
const VIEW_META = {
  tasks: { title: '待办事项', sub: '把时间留给重要的事' },
  today: { title: '今日概览', sub: '集中看清今天和本周要做的事' },
  calendar: { title: '日历视图', sub: '按天查看任务分布' },
  countdown: { title: '此间限定', sub: '记住重要的日子' },
  focus: { title: '心流状态', sub: '一次只做一件事' },
  settings: { title: '设置', sub: '' }
};

let currentView = 'tasks';

function switchView(view) {
  currentView = view;
  $$('.nav-item').forEach((btn) => btn.classList.toggle('active', btn.dataset.view === view));
  ['tasks', 'today', 'calendar', 'countdown', 'focus', 'settings'].forEach((name) => {
    $('#view-' + name).classList.toggle('hidden', name !== view);
  });
  $('#view-title').textContent = VIEW_META[view].title;
  $('#view-sub').textContent = VIEW_META[view].sub;
  if (view === 'tasks') {
    currentFilter = 'today';
    syncFilters();
    renderTasks();
  }
  if (view === 'today') renderToday();
  if (view === 'calendar') renderCalendar();
  if (view === 'settings') refreshCryptoStatus();
  if (view !== 'focus') {
    document.title = '时简 · 时间为简，重要为先';
  } else {
    paintPomo();
    renderHeatmap();
  }
}

/* ============ 待办：展示 ============ */
let currentFilter = 'today';
let currentTag = null;
const expanded = new Set();
const collapsed = new Set();
let focusAfter = null;

// 有子任务的任务默认展开；用户手动收起后记入 collapsed
function isTaskExpanded(task) {
  const hasSubs = (task.subtasks || []).length > 0;
  return hasSubs ? !collapsed.has(task.id) : expanded.has(task.id);
}

const PRIORITY_WEIGHT = { high: 0, mid: 1, low: 2 };
const PRIORITY_TEXT = { high: '紧急', mid: '重要', low: '一般' };

const CHECK_SVG =
  '<svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">' +
  '<path d="M1.5 5.2 L3.9 7.5 L8.5 2.5" fill="none" stroke="#fff" stroke-width="1.6" ' +
  'stroke-linecap="round" stroke-linejoin="round"/></svg>';

const CHEV_SVG =
  '<svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">' +
  '<path d="M3.5 2 L7 5 L3.5 8" fill="none" stroke="currentColor" stroke-width="1.4" ' +
  'stroke-linecap="round" stroke-linejoin="round"/></svg>';

function fmtDueFull(dueStr) {
  const d = new Date(dueStr);
  if (isNaN(d.getTime())) return '';
  return (
    d.getFullYear() + '年' + (d.getMonth() + 1) + '月' + d.getDate() + '日 ' +
    pad(d.getHours()) + ':' + pad(d.getMinutes())
  );
}

function fmtMinute(ts) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return '';
  return (
    d.getFullYear() + '年' + (d.getMonth() + 1) + '月' + d.getDate() + '日 ' +
    pad(d.getHours()) + ':' + pad(d.getMinutes())
  );
}

// 统一配色：>12 小时蓝、3~12 小时橙、≤3 小时（含逾期）红
function toneOf(task) {
  if (task.done) return 'muted';
  if (!task.due) return 'blue';
  const diff = new Date(task.due).getTime() - Date.now();
  if (diff <= 3 * 3600000) return 'red';
  if (diff <= 12 * 3600000) return 'orange';
  return 'blue';
}

function allTags() {
  const map = new Map();
  state.tasks.forEach((task) => {
    (task.tags || []).forEach((tag) => {
      map.set(tag, (map.get(tag) || 0) + 1);
    });
  });
  return Array.from(map.entries()).sort(
    (a, b) => b[1] - a[1] || a[0].localeCompare(b[0], 'zh')
  );
}

function visibleTasks() {
  let list = state.tasks.slice();
  if (currentFilter === 'active') list = list.filter((t) => !t.done);
  if (currentFilter === 'done') list = list.filter((t) => t.done);
  if (currentFilter === 'today') {
    list = list.filter((t) => t.due && isToday(new Date(t.due)));
  }
  if (currentTag) {
    list = list.filter((t) => (t.tags || []).includes(currentTag));
  }

  list.sort((a, b) => {
    if (a.done !== b.done) return a.done ? 1 : -1;
    if (!!a.due !== !!b.due) return a.due ? -1 : 1;
    if (a.due && b.due && a.due !== b.due) return a.due < b.due ? -1 : 1;
    const pa = PRIORITY_WEIGHT[a.priority] ?? 1;
    const pb = PRIORITY_WEIGHT[b.priority] ?? 1;
    if (pa !== pb) return pa - pb;
    return (b.createdAt || 0) - (a.createdAt || 0);
  });

  return list;
}

/* 标签配色：按名称固定取色，同一标签在任何位置颜色一致 */
const TAG_COLORS = [
  { bg: '#eaf1fd', fg: '#3a63c4' },
  { bg: '#e9f5ee', fg: '#2f7a52' },
  { bg: '#fdf2e7', fg: '#a4652b' },
  { bg: '#f4ecfa', fg: '#7a4a9e' },
  { bg: '#fdedef', fg: '#b1485e' },
  { bg: '#e9f4f6', fg: '#2f6b7a' },
  { bg: '#f5f2e6', fg: '#7d6b33' },
  { bg: '#eef0f2', fg: '#5c6169' }
];

function tagColor(tag) {
  let hash = 0;
  for (let i = 0; i < tag.length; i++) {
    hash = (hash * 31 + tag.charCodeAt(i)) >>> 0;
  }
  return TAG_COLORS[hash % TAG_COLORS.length];
}

function paintTagChip(chip) {
  // 标签颜色统一为紫色
  chip.style.setProperty('--tag-bg', '#f2ecf9');
  chip.style.setProperty('--tag-fg', '#7b4bb8');
}

function renderTagBar() {
  const bar = $('#tag-bar');
  if (!bar) return;
  bar.textContent = '';

  const tags = allTags();
  if (currentTag && !tags.some(([tag]) => tag === currentTag)) currentTag = null;

  tags.forEach(([tag, count]) => {
    const chip = el('button', 'tag-chip tag-filter' + (tag === currentTag ? ' active' : ''), '#' + tag);
    chip.type = 'button';
    chip.dataset.tag = tag;
    chip.title = count + ' 件事项';
    paintTagChip(chip, tag);
    bar.appendChild(chip);
  });
}

function renderTasks() {
  const box = $('#task-list');
  box.textContent = '';

  const list = visibleTasks();
  const total = state.tasks.length;
  const done = state.tasks.filter((t) => t.done).length;
  const doneToday = state.tasks.filter(
    (t) => t.done && t.doneAt && isToday(new Date(t.doneAt))
  ).length;
  $('#task-stat').textContent =
    total === 0 ? '' : `待完成 ${total - done} · 今日完成 ${doneToday}`;

  renderTagBar();

  if (list.length === 0) {
    const tips = {
      all: '还没有待办，从上面添加第一件事吧',
      active: '没有未完成的事项',
      today: '今天没有安排',
      done: '还没有完成的事项'
    };
    const text = currentTag ? `没有「#${currentTag}」标签下的事项` : tips[currentFilter];
    box.appendChild(el('div', 'empty', text));
    return;
  }

  list.forEach((task) => {
    box.appendChild(buildTaskItem(task));
  });

  if (focusAfter) {
    const wrap = box.querySelector(`.task-wrap[data-id="${focusAfter.id}"]`);
    const input = wrap ? wrap.querySelector(focusAfter.sel) : null;
    if (input) input.focus();
    focusAfter = null;
  }

  if (currentView === 'calendar') renderCalendar();

  // 批量模式状态
  const btn = $('#batch-enter-btn');
  if (btn) btn.classList.toggle('active', batchMode);
  updateBatchBar();
}

function buildTaskItem(task, opts = {}) {
  const compact = !!opts.compact;
  const wrap = el('div', 'task-wrap');
  wrap.dataset.id = task.id;
  if (batchMode && !compact) { wrap.setAttribute('draggable', 'true'); }

  const row = el('div', 'task' + (task.done ? ' done' : ''));

  // 批量模式 checkbox
  if (batchMode && !compact) {
    const cb = el('button', 'batch-cb' + (batchSelected.has(task.id) ? ' on' : ''));
    cb.type = 'button';
    cb.setAttribute('aria-label', batchSelected.has(task.id) ? '取消选择' : '选择');
    cb.dataset.act = 'batch-cb';
    cb.innerHTML = CHECK_SVG;
    cb.addEventListener('click', (e) => {
      e.stopPropagation();
      toggleTaskCheck(task.id);
    });
    row.appendChild(cb);
  }

  const check = el('button', 'check');
  check.type = 'button';
  check.setAttribute('aria-label', task.done ? '标记为未完成' : '标记为完成');
  check.innerHTML = CHECK_SVG;

  const body = el('div', 'task-body');

  const titleLine = el('div', 'task-line');
  titleLine.appendChild(el('span', 'task-title', task.title));

  const priority = task.priority || 'mid';
  const tone = toneOf(task);
  titleLine.appendChild(el('span', 'task-prio ' + priority + ' tone-' + tone, PRIORITY_TEXT[priority]));

  // 逾期：未完成且已过截止时间；或逾期后才完成（保留标记）
  const overdue =
    task.due &&
    (task.done
      ? task.doneAt && task.doneAt > new Date(task.due).getTime()
      : new Date(task.due).getTime() < Date.now());

  if (overdue) {
    titleLine.appendChild(el('span', 'task-flag overdue', '已逾期'));
  }
  if (!task.done && (task.subtasks || []).some((s) => s.done)) {
    titleLine.appendChild(el('span', 'task-flag progressing', '进行中'));
  }

  // 标签：紧跟在「重要程度 / 逾期 / 进行中」标记之后
  (task.tags || []).forEach((tag) => {
    const chip = el('button', 'tag-chip task-tag', '#' + tag);
    chip.type = 'button';
    chip.dataset.tag = tag;
    paintTagChip(chip, tag);
    titleLine.appendChild(chip);
  });

  body.appendChild(titleLine);

  const meta = el('div', 'task-meta');

  const subs = task.subtasks || [];
  if (subs.length > 0) {
    const finished = subs.filter((s) => s.done).length;
    meta.appendChild(el('span', 'badge', `子任务 ${finished}/${subs.length}`));
  }

  if (task.repeat && task.repeat !== 'none') {
    meta.appendChild(el('span', 'badge repeat', REPEAT_TEXT[task.repeat] || ''));
  }

  body.appendChild(meta);

  // 截止时间与完成时间：固定列宽，保证各行上下对齐
  const times = el('div', 'task-times');
  const dueEl = el('span', 'task-due tone-' + tone, task.due ? fmtDueFull(task.due) : '');
  if (!task.due) dueEl.classList.add('blank');
  times.appendChild(dueEl);

  const doneEl = el(
    'span',
    'task-done-at',
    task.done && task.doneAt ? fmtMinute(task.doneAt) : ''
  );
  doneEl.title = task.done && task.doneAt ? '完成时间' : '';
  times.appendChild(doneEl);

  const isOpen = isTaskExpanded(task);
  const chev = el('button', 'chev' + (isOpen ? ' open' : ''));
  chev.type = 'button';
  chev.innerHTML = CHEV_SVG;
  chev.setAttribute('aria-label', isOpen ? '收起子任务' : '展开子任务');

  const del = el('button', 'del', '×');
  del.type = 'button';
  del.setAttribute('aria-label', '删除');

  const tail = el('div', 'task-tail');
  tail.append(del, chev);

  row.append(check, body);
  row.appendChild(times);
  row.appendChild(tail);
  wrap.appendChild(row);

  if (isOpen) wrap.appendChild(buildSubPanel(task));
  return wrap;
}

function buildSubPanel(task) {
  const panel = el('div', 'sub-panel');

  const list = el('div', 'sub-list');
  (task.subtasks || [])
    .slice()
    .sort((a, b) => {
      if (a.done !== b.done) return a.done ? 1 : -1;
      return (a.createdAt || 0) - (b.createdAt || 0);
    })
    .forEach((sub) => {
    const item = el('div', 'sub-item' + (sub.done ? ' done' : ''));
    item.dataset.sid = sub.id;

    const check = el('button', 'check');
    check.type = 'button';
    check.setAttribute('aria-label', sub.done ? '标记为未完成' : '标记为完成');
    check.innerHTML = CHECK_SVG;

    const del = el('button', 'sub-del', '×');
    del.type = 'button';
    del.setAttribute('aria-label', '删除子任务');

    item.append(check, el('span', 'sub-text', sub.title), del);
    list.appendChild(item);
  });
  panel.appendChild(list);

  const subInput = el('input', 'sub-input');
  subInput.type = 'text';
  subInput.maxLength = 120;
  subInput.placeholder = '添加子任务，回车确认';
  panel.appendChild(subInput);

  const tagRow = el('div', 'tag-edit');
  tagRow.appendChild(el('span', 'tag-edit-label', '标签'));

  const currentTags = task.tags || [];
  currentTags.forEach((tag) => {
    const chip = el('span', 'tag-edit-chip', '#' + tag);
    const x = el('button', 'tag-x', '×');
    x.type = 'button';
    x.dataset.tag = tag;
    x.setAttribute('aria-label', '移除标签');
    chip.appendChild(x);
    paintTagChip(chip, tag);
    tagRow.appendChild(chip);
  });

  // 一个任务只保留一个标签：已有标签时不再显示「添加标签」，先 × 掉才能换
  if (currentTags.length === 0) {
    const tagSelect = el('select', 'select tag-edit-select');
    const tagPlaceholder = el('option', '', '＋ 添加标签');
    tagPlaceholder.value = '';
    tagSelect.appendChild(tagPlaceholder);
    state.tagOptions.forEach((t) => {
      const opt = el('option', '', t);
      opt.value = t;
      tagSelect.appendChild(opt);
    });
    tagRow.appendChild(tagSelect);
  }

  panel.appendChild(tagRow);
  return panel;
}

/* ============ 待办：操作 ============ */
function parseTags(raw) {
  return Array.from(
    new Set(
      raw
        .split(/[,，、;；\s]+/)
        .map((s) => s.replace(/^#+/, '').trim().slice(0, 12))
        .filter(Boolean)
    )
  ).slice(0, 5);
}

function addTask() {
  const input = $('#task-input');
  const title = input.value.trim();
  if (!title) {
    input.focus();
    return;
  }

  const due = isoOf($('#task-due'));
  if (due && new Date(due).getTime() < Date.now() - 60000) {
    setIso($('#task-due'), defaultDueValue());
    toast('提醒时间已重置为当前时间');
    $('#task-due').focus();
    return;
  }
  state.tasks.unshift({
    id: uid(),
    title,
    due,
    priority: $('#task-priority').value,
    tags: pendingTags.slice(),
    repeat: $('#task-repeat').value,
    subtasks: [],
    done: false,
    doneAt: 0,
    notified: false,
    createdAt: Date.now()
  });

  input.value = '';
  setIso($('#task-due'), '');
  pendingTags = [];
  renderPendingTags();
  saveState();
  if (currentFilter === 'done') currentFilter = 'all';
  syncFilters();
  renderTasks();
  refreshDateLimits(true);
  input.focus();
}

/* ============ 标签选项 ============ */
let pendingTags = [];

function fillTagDropdown() {
  const panel = $('#tag-dd-panel');
  if (!panel) return;
  panel.textContent = '';

  state.tagOptions.forEach((tag) => {
    const row = el('div', 'tag-opt');
    const pick = el('button', 'tag-opt-main', tag);
    pick.type = 'button';
    pick.dataset.tag = tag;
    row.appendChild(pick);

    if (!DEFAULT_TAGS.includes(tag)) {
      const del = el('button', 'tag-opt-del', '×');
      del.type = 'button';
      del.dataset.delTag = tag;
      del.title = '删除标签';
      row.appendChild(del);
    }
    panel.appendChild(row);
  });

  const add = el('button', 'tag-opt-add', '＋ 新建标签');
  add.type = 'button';
  add.id = 'tag-opt-add';
  panel.appendChild(add);
}

function setTagDropdownLabel(tag) {
  const label = $('#tag-dd-label');
  if (label) label.textContent = tag || '学习';
}

function closeTagDropdown() {
  const panel = $('#tag-dd-panel');
  if (panel) panel.classList.add('hidden');
}

let pendingDeleteTag = null;

function openModal(id) {
  const modal = $('#' + id);
  if (modal) modal.classList.remove('hidden');
}

function closeModal(id) {
  const modal = $('#' + id);
  if (modal) modal.classList.add('hidden');
}

function openNewTagModal() {
  closeTagDropdown();
  const input = $('#tag-new-name');
  input.value = '';
  openModal('tag-new-modal');
  requestAnimationFrame(() => input.focus());
}

function saveNewTag() {
  const input = $('#tag-new-name');
  const name = input.value.replace(/^#+/, '').trim().slice(0, 12);
  if (!name) {
    toast('标签名不能为空');
    input.focus();
    return;
  }
  if (!state.tagOptions.includes(name)) {
    state.tagOptions.push(name);
    saveState();
    fillTagDropdown();
  }
  setTagDropdownLabel(name);
  closeModal('tag-new-modal');
}

function openTagDelete(tag) {
  pendingDeleteTag = tag;
  const text = $('#tag-del-text');
  if (text) text.textContent = '删除标签「' + tag + '」？该标签会从所有任务上移除，此操作不可撤销。';
  closeTagDropdown();
  openModal('tag-del-modal');
}

function confirmDeleteTag() {
  if (!pendingDeleteTag) return;
  const tag = pendingDeleteTag;
  state.tagOptions = state.tagOptions.filter((t) => t !== tag);
  state.tasks.forEach((t) => {
    t.tags = (t.tags || []).filter((x) => x !== tag);
  });
  if (currentTag === tag) currentTag = null;
  pendingTags = pendingTags.filter((t) => t !== tag);
  pendingDeleteTag = null;
  saveState();
  fillTagDropdown();
  renderPendingTags();
  renderTasks();
  closeModal('tag-del-modal');
  if ($('#tag-dd-label').textContent === tag) setTagDropdownLabel(state.tagOptions[0] || '学习');
}

function renderPendingTags() {
  const box = $('#pending-tags');
  if (!box) return;
  box.textContent = '';
  pendingTags.forEach((tag) => {
    const chip = el('span', 'tag-chip pending', '#' + tag);
    const x = el('button', 'tag-x', '×');
    x.type = 'button';
    x.dataset.tag = tag;
    chip.appendChild(x);
    paintTagChip(chip, tag);
    box.appendChild(chip);
  });
}

const REPEAT_TEXT = { daily: '每天', weekly: '每周', monthly: '每月', yearly: '每年' };

function addPeriod(date, repeat) {
  const d = new Date(date.getTime());
  if (repeat === 'daily') {
    d.setDate(d.getDate() + 1);
  } else if (repeat === 'weekly') {
    d.setDate(d.getDate() + 7);
  } else if (repeat === 'monthly') {
    const day = d.getDate();
    d.setDate(1);
    d.setMonth(d.getMonth() + 1);
    d.setDate(Math.min(day, new Date(d.getFullYear(), d.getMonth() + 1, 0).getDate()));
  } else if (repeat === 'yearly') {
    const month = d.getMonth();
    const day = d.getDate();
    d.setDate(1);
    d.setFullYear(d.getFullYear() + 1);
    d.setMonth(month);
    d.setDate(Math.min(day, new Date(d.getFullYear(), month + 1, 0).getDate()));
  }
  return d;
}

// 重复任务完成后自动生成下一次
function spawnNext(task) {
  if (!task.repeat || task.repeat === 'none') return;
  const base = task.due ? new Date(task.due) : new Date();
  let next = addPeriod(base, task.repeat);
  let guard = 0;
  while (next.getTime() <= Date.now() && guard++ < 500) next = addPeriod(next, task.repeat);

  const copy = {
    ...task,
    id: uid(),
    due: toDateTimeValue(next),
    done: false,
    doneAt: 0,
    notified: false,
    createdAt: Date.now(),
    spawnedFrom: task.id,
    subtasks: (task.subtasks || []).map((s) => ({ ...s, id: uid(), done: false }))
  };
  delete copy.autoDone;
  delete copy.spawnedId;
  state.tasks.push(copy);
  task.spawnedId = copy.id;
}

function toggleTask(id) {
  const task = state.tasks.find((t) => t.id === id);
  if (!task) return;

  if (!task.done) {
    task.done = true;
    task.doneAt = Date.now();
    spawnNext(task);
  } else {
    task.done = false;
    task.doneAt = 0;
    // 撤销完成时，回收刚生成且仍未处理的下一次任务
    if (task.spawnedId) {
      state.tasks = state.tasks.filter((t) => t.id !== task.spawnedId || t.done);
      task.spawnedId = null;
    }
  }
  saveState();
  renderTasks();
}

function removeTask(id) {
  state.tasks = state.tasks.filter((t) => t.id !== id);
  expanded.delete(id);
  collapsed.delete(id);
  saveState();
  renderTasks();
}

function toggleExpand(id) {
  const task = state.tasks.find((t) => t.id === id);
  const hasSubs = task && (task.subtasks || []).length > 0;
  if (hasSubs) {
    if (collapsed.has(id)) collapsed.delete(id);
    else collapsed.add(id);
  } else {
    if (expanded.has(id)) expanded.delete(id);
    else expanded.add(id);
  }
  renderTasks();
}

function addSubtask(taskId, raw) {
  const task = state.tasks.find((t) => t.id === taskId);
  const title = raw.trim();
  if (!task || !title) return;
  task.subtasks = task.subtasks || [];
  task.subtasks.push({ id: uid(), title, done: false, createdAt: Date.now() });
  syncBySubtasks(task);
  saveState();
  focusAfter = { id: taskId, sel: '.sub-input' };
  renderTasks();
}

function toggleSubtask(taskId, subId) {
  const task = state.tasks.find((t) => t.id === taskId);
  if (!task) return;
  const sub = (task.subtasks || []).find((s) => s.id === subId);
  if (!sub) return;
  sub.done = !sub.done;
  syncBySubtasks(task);
  saveState();
  renderTasks();
}

function removeSubtask(taskId, subId) {
  const task = state.tasks.find((t) => t.id === taskId);
  if (!task) return;
  task.subtasks = (task.subtasks || []).filter((s) => s.id !== subId);
  syncBySubtasks(task);
  saveState();
  renderTasks();
}

/**
 * 子任务全部完成 -> 父事项自动完成；
 * 之后只要有子任务被取消完成 -> 撤销这次自动完成（不影响手动完成的事项）
 */
function syncBySubtasks(task) {
  const subs = task.subtasks || [];
  if (subs.length === 0) return;
  const allDone = subs.every((s) => s.done);

  if (allDone && !task.done) {
    task.done = true;
    task.doneAt = Date.now();
    task.autoDone = true;
  } else if (!allDone && task.done && task.autoDone) {
    task.done = false;
    task.doneAt = 0;
    task.autoDone = false;
  }
}

function addTagsToTask(taskId, raw) {
  const task = state.tasks.find((t) => t.id === taskId);
  if (!task) return;
  const tag = parseTags(raw)[0];
  if (!tag) return;
  // 一个任务只保留一个标签，已有标签时需先移除才能更换
  if ((task.tags || []).length > 0) return;
  task.tags = [tag];
  saveState();
  renderTasks();
}

function removeTagFromTask(taskId, tag) {
  const task = state.tasks.find((t) => t.id === taskId);
  if (!task) return;
  task.tags = (task.tags || []).filter((t) => t !== tag);
  saveState();
  renderTasks();
}

function toggleTagFilter(tag) {
  currentTag = currentTag === tag ? null : tag;
  renderTasks();
}

function syncFilters() {
  $$('#task-filters .filter').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.filter === currentFilter);
  });
}

/* ============ 倒计时 ============ */
const CD_TYPES = {
  birthday: {
    label: '生日',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12h16v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/><path d="M4 16h16"/><path d="M12 12V8"/><path d="M12 6.2c.9-.6.9-1.9 0-2.4-.9.5-.9 1.8 0 2.4z"/></svg>'
  },
  anniversary: {
    label: '纪念日',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="9" r="2.2"/><circle cx="12" cy="4.8" r="1.8"/><circle cx="15.8" cy="9" r="1.8"/><circle cx="14.4" cy="12.6" r="1.8"/><circle cx="9.6" cy="12.6" r="1.8"/><circle cx="8.2" cy="9" r="1.8"/><path d="M12 15v5"/><path d="M9.5 18.5h5"/></svg>'
  },
  exam: {
    label: '考试',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 5.5h7.5A3.5 3.5 0 0 1 16 9v10H8.5A3.5 3.5 0 0 1 5 15.5z"/><path d="M16 9h3v10h-3"/><path d="M8 9.5h5M8 12.5h5"/></svg>'
  },
  travel: {
    label: '旅行',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 11.5 21 4l-7 17-3.2-6.6z"/><path d="M10.8 14.4 21 4"/></svg>'
  },
  festival: {
    label: '节日',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="12" rx="6" ry="7"/><path d="M9.5 5.5h5M9.5 18.5h5"/><path d="M12 2.5v3M12 18.5v3"/></svg>'
  },
  project: {
    label: '项目',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3v18"/><path d="M6 4h11l-2.2 4L17 12H6"/></svg>'
  },
  other: {
    label: '其他',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.5 14 9l5.5 2L14 13l-2 5.5L10 13l-5.5-2L10 9z"/><path d="M18.5 16.5 19.4 19l2.6.9-2.6.9-.9 2.5"/></svg>'
  }
};

function cdTypeOf(item) {
  return CD_TYPES[item && item.type] ? item.type : 'other';
}

function cdTargetDate(item) {
  const raw = (item && item.date) || '';
  const d = new Date(raw.length <= 10 ? raw + 'T00:00:00' : raw);
  return isNaN(d.getTime()) ? null : d;
}

function calcCountdown(item) {
  // 兼容旧数据（只有日期，默认当天 00:00）与新的日期时间
  const raw = item.date || '';
  const target = new Date(raw.length <= 10 ? raw + 'T00:00:00' : raw);
  const now = new Date();
  if (isNaN(target.getTime())) {
    return { prefix: '', num: '--', unit: '天', sub: '' };
  }

  const hasTime = raw.length > 10;
  const dateText =
    target.getFullYear() + '.' + pad(target.getMonth() + 1) + '.' + pad(target.getDate()) +
    ' ' + WEEK[target.getDay()] +
    (hasTime ? ' ' + pad(target.getHours()) + ':' + pad(target.getMinutes()) : '');

  const diff = target.getTime() - now.getTime();

  if (item.mode === 'up' || diff < 0) {
    const days = Math.max(
      0,
      Math.floor((startOfDay(now) - startOfDay(target)) / 86400000)
    );
    return { prefix: '已经', num: days, unit: '天', sub: dateText };
  }

  const days = Math.floor(diff / 86400000);
  const rest = diff % 86400000;
  const h = Math.floor(rest / 3600000);
  const m = Math.floor((rest % 3600000) / 60000);
  const s = Math.floor((rest % 60000) / 1000);
  return {
    prefix: '还有',
    num: days,
    unit: '天',
    sub: pad(h) + ':' + pad(m) + ':' + pad(s) + ' · ' + dateText
  };
}

function countdownTs(item) {
  const raw = item.date || '';
  const d = new Date(raw.length <= 10 ? raw + 'T00:00:00' : raw);
  return isNaN(d.getTime()) ? Number.MAX_SAFE_INTEGER : d.getTime();
}

// 未到期的按时间升序在前，已过去的按时间降序在后
function sortedCountdowns() {
  const now = Date.now();
  return state.countdowns.slice().sort((a, b) => {
    const ta = countdownTs(a);
    const tb = countdownTs(b);
    const fa = ta >= now;
    const fb = tb >= now;
    if (fa !== fb) return fa ? -1 : 1;
    return fa ? ta - tb : tb - ta;
  });
}

function renderCountdowns() {
  const box = $('#cd-list');
  box.textContent = '';

  if (state.countdowns.length === 0) {
    box.appendChild(el('div', 'empty', '还没有记录，添加一个重要的日子吧'));
    return;
  }

  sortedCountdowns().forEach((item) => {
    const info = calcCountdown(item);
    const type = cdTypeOf(item);
    const target = cdTargetDate(item);
    const now = new Date();
    const isPast = target ? target.getTime() < now.getTime() : false;
    const isToday = target ? (!isPast && sameDay(target, now)) : false;
    const daysLeft = target
      ? Math.ceil((startOfDay(target) - startOfDay(now)) / 86400000)
      : 999;

    const card = el('div', 'cd-card cd-type-' + type);
    card.dataset.id = item.id;
    if (isToday) card.classList.add('is-today');
    if (isPast) card.classList.add('is-past');
    if (!isPast && !isToday && daysLeft >= 0 && daysLeft <= 7) card.classList.add('is-soon');

    const top = el('div', 'cd-top');
    const icon = el('span', 'cd-icon');
    icon.innerHTML = CD_TYPES[type].icon;
    top.appendChild(icon);
    top.appendChild(el('span', 'cd-name', item.title));
    card.appendChild(top);

    const main = el('div', 'cd-main');
    if (isToday) {
      main.appendChild(el('span', 'cd-days-num', '今天'));
    } else {
      main.appendChild(el('span', 'cd-prefix', info.prefix));
      main.appendChild(el('span', 'cd-days-num', String(info.num)));
      main.appendChild(el('span', 'cd-unit', info.unit));
    }
    card.appendChild(main);

    card.appendChild(el('div', 'cd-sub', info.sub));
    if (isToday) {
      card.appendChild(el('span', 'cd-today-badge', CD_TYPES[type].label + ' · 就是今天'));
      if (type === 'birthday') {
        ['a', 'b', 'c', 'd'].forEach((k) => card.appendChild(el('span', 'cd-dot ' + k)));
      }
    }

    const del = el('button', 'del', '×');
    del.type = 'button';
    del.dataset.act = 'del-cd';
    del.setAttribute('aria-label', '删除');
    card.appendChild(del);

    box.appendChild(card);
  });
}

let cdDayStamp = new Date().toDateString();

function tickCountdowns() {
  const stamp = new Date().toDateString();
  if (stamp !== cdDayStamp) {
    cdDayStamp = stamp;
    renderCountdowns();
    return;
  }
  $$('.cd-card').forEach((card) => {
    if (card.classList.contains('is-today')) return; // 当天卡片显示"今天"，不参与数字倒计时
    const item = state.countdowns.find((c) => c.id === card.dataset.id);
    if (!item) return;
    const info = calcCountdown(item);
    const num = card.querySelector('.cd-days-num');
    const prefix = card.querySelector('.cd-prefix');
    const unit = card.querySelector('.cd-unit');
    const sub = card.querySelector('.cd-sub');
    if (num && num.textContent !== String(info.num)) num.textContent = String(info.num);
    if (prefix && prefix.textContent !== info.prefix) prefix.textContent = info.prefix;
    if (unit) unit.textContent = info.unit;
    if (sub && sub.textContent !== info.sub) sub.textContent = info.sub;
  });
}

function addCountdown() {
  const titleInput = $('#cd-title');
  const dateInput = $('#cd-date');
  const title = titleInput.value.trim();

  if (!title) {
    toast('请填写名称');
    titleInput.focus();
    return;
  }
  const cdValue = isoOf(dateInput);
  if (!cdValue) {
    toast('请选择日期');
    dateInput.focus();
    return;
  }

  if (cdValue < toDateTimeValue(new Date())) {
    toast('限定日不能早于此刻');
    dateInput.focus();
    return;
  }

  state.countdowns.unshift({
    id: uid(),
    title,
    type: $('#cd-type') ? $('#cd-type').value : 'other',
    date: cdValue,
    mode: 'down',
    createdAt: Date.now()
  });

  titleInput.value = '';
  setIso(dateInput, defaultDueValue());
  saveState();
  renderCountdowns();
  titleInput.focus();
}

function removeCountdown(id) {
  state.countdowns = state.countdowns.filter((c) => c.id !== id);
  saveState();
  renderCountdowns();
}

/* ============ 倒计时编辑 ============ */
let editingCdId = null;

function ensureCdEditor() {
  if ($('#cd-editor')) return;

  const wrap = el('div', 'cd-editor hidden');
  wrap.id = 'cd-editor';
  wrap.innerHTML =
    '<div class="cd-editor-box">' +
      '<div class="cd-editor-head">编辑倒计时</div>' +
      '<label class="cd-field"><span>名称</span>' +
        '<input id="cd-edit-title" class="text-input" type="text" maxlength="40"></label>' +
      '<label class="cd-field"><span>类型</span>' +
        '<select id="cd-edit-type" class="select">' +
          '<option value="" hidden>选择类型</option>' +
          '<option value="birthday">生日</option>' +
          '<option value="anniversary">纪念日</option>' +
          '<option value="exam">考试</option>' +
          '<option value="travel">旅行</option>' +
          '<option value="festival">节日</option>' +
          '<option value="project">项目</option>' +
          '<option value="other">其他</option>' +
        '</select></label>' +
      '<label class="cd-field"><span>日期</span>' +
        '<input id="cd-edit-date" class="select due-input" type="text" readonly ' +
        'autocomplete="off" placeholder="选择时间"></label>' +
      '<div class="cd-editor-foot">' +
        '<button type="button" class="dp-btn danger" data-act="delete">删除</button>' +
        '<button type="button" class="dp-btn" data-act="cancel">取消</button>' +
        '<button type="button" class="dp-btn primary" data-act="save">保存</button>' +
      '</div>' +
    '</div>';

  document.body.appendChild(wrap);

  const dateInput = $('#cd-edit-date');
  dateInput.addEventListener('click', () => {
    const item = state.countdowns.find((c) => c.id === editingCdId);
    openPicker(dateInput, item && item.mode === 'down' ? { min: new Date() } : {});
  });

  wrap.addEventListener('click', (e) => {
    if (e.target === wrap) {
      closeCdEditor();
      return;
    }
    const btn = e.target.closest('[data-act]');
    if (!btn) return;

    if (btn.dataset.act === 'cancel') closeCdEditor();
    if (btn.dataset.act === 'delete') {
      removeCountdown(editingCdId);
      closeCdEditor();
      toast('已删除');
    }
    if (btn.dataset.act === 'save') saveCdEditor();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || DP.open) return;
    const editor = $('#cd-editor');
    if (editor && !editor.classList.contains('hidden')) closeCdEditor();
  });
}

function openCdEditor(id) {
  const item = state.countdowns.find((c) => c.id === id);
  if (!item) return;
  editingCdId = id;
  ensureCdEditor();
  $('#cd-edit-title').value = item.title;
  const typeSel = $('#cd-edit-type');
  if (typeSel) typeSel.value = item.type || '';
  setIso($('#cd-edit-date'), item.date || defaultDueValue());
  $('#cd-editor').classList.remove('hidden');
  requestAnimationFrame(() => $('#cd-edit-title').focus());
}

function closeCdEditor() {
  const editor = $('#cd-editor');
  if (!editor) return;
  editor.classList.add('hidden');
  editingCdId = null;
}

function saveCdEditor() {
  const item = state.countdowns.find((c) => c.id === editingCdId);
  if (!item) return;
  const title = $('#cd-edit-title').value.trim();
  if (!title) {
    toast('请填写名称');
    $('#cd-edit-title').focus();
    return;
  }
  const iso = isoOf($('#cd-edit-date')) || defaultDueValue();
  item.title = title;
  item.type = ($('#cd-edit-type') && $('#cd-edit-type').value) || 'other';
  item.date = iso;
  saveState();
  renderCountdowns();
  closeCdEditor();
  toast('已保存');
}


/* ============ 番茄专注 ============ */
const POMO_PRESET = {
  flow: { seconds: 45 * 60, label: '心流中' },
  focus: { seconds: 25 * 60, label: '专注中' },
  short: { seconds: 5 * 60, label: '短休息' },
  long: { seconds: 15 * 60, label: '长休息' }
};

const RING_LENGTH = 2 * Math.PI * 110;

const pomo = {
  mode: 'focus',
  total: POMO_PRESET.focus.seconds,
  remain: POMO_PRESET.focus.seconds,
  running: false,
  endAt: 0,
  timer: null,
  startedAt: 0
};

function setPomoMode(mode, silent) {
  clearInterval(pomo.timer);
  pomo.timer = null;
  pomo.mode = mode;
  pomo.total = POMO_PRESET[mode].seconds;
  pomo.remain = pomo.total;
  pomo.running = false;
  pomo.startedAt = 0;
  $('#btn-pomo-start').textContent = '开始';
  $$('#pomo-tabs .filter').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mode === mode);
  });
  paintPomo();
  if (!silent) toast(POMO_PRESET[mode].label + ' · ' + Math.round(pomo.total / 60) + ' 分钟');
}

function paintPomo() {
  const minutes = Math.floor(pomo.remain / 60);
  const seconds = pomo.remain % 60;
  const text = pad(minutes) + ':' + pad(seconds);

  $('#pomo-time').textContent = text;
  $('#pomo-label').textContent = pomo.running
    ? POMO_PRESET[pomo.mode].label
    : pomo.remain === pomo.total
      ? '准备开始'
      : '已暂停';

  const progress = pomo.total === 0 ? 0 : 1 - pomo.remain / pomo.total;
  const ring = $('#ring-fg');
  ring.style.strokeDasharray = String(RING_LENGTH);
  ring.style.strokeDashoffset = String(RING_LENGTH * (1 - progress));

  const today = todayKey();
  if (!state.pomo || state.pomo.date !== today) {
    state.pomo = { date: today, count: 0, logs: (state.pomo && state.pomo.logs) || [] };
  }
  if (!Array.isArray(state.pomo.logs)) state.pomo.logs = [];
  $('#pomo-stat').textContent = '今日已完成 ' + state.pomo.count + ' 次专注';

  renderPomoLogs();

  document.title = pomo.running ? text + ' · 时简' : '时简 · 时间为简，重要为先';
}

function todayKey() {
  const d = new Date();
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}

const POMO_LOG_TEXT = {
  flow: '心流 45 分钟',
  focus: '专注 25 分钟',
  short: '短休息 5 分钟',
  long: '长休息 15 分钟'
};

function renderPomoLogs() {
  const box = $('#pomo-log-list');
  if (!box) return;
  const logs = state.pomo && Array.isArray(state.pomo.logs)
    ? state.pomo.logs.slice(-20)
    : [];
  box.textContent = '';

  if (logs.length === 0) {
    box.appendChild(el('div', 'pomo-log-empty', '还没有专注记录'));
    return;
  }

  logs
    .slice()
    .reverse()
    .forEach((log) => {
      const row = el('div', 'pomo-log-item');
      row.appendChild(el('span', 'pomo-log-mode', POMO_LOG_TEXT[log.mode] || log.mode));
      const d = new Date(log.at);
      row.appendChild(
        el(
          'span',
          'pomo-log-time',
          d.getFullYear() + '年' + (d.getMonth() + 1) + '月' + d.getDate() + '日 ' +
            pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds())
        )
      );
      box.appendChild(row);
    });
}

function togglePomo() {
  if (pomo.running) {
    clearInterval(pomo.timer);
    pomo.timer = null;
    pomo.running = false;
    $('#btn-pomo-start').textContent = '继续';
    paintPomo();
    return;
  }

  if (pomo.remain <= 0) pomo.remain = pomo.total;
  pomo.running = true;
  pomo.endAt = Date.now() + pomo.remain * 1000;
  if (!pomo.startedAt) pomo.startedAt = Date.now();
  $('#btn-pomo-start').textContent = '暂停';

  pomo.timer = setInterval(() => {
    const left = Math.max(0, Math.round((pomo.endAt - Date.now()) / 1000));
    pomo.remain = left;
    paintPomo();
    if (left <= 0) completePomo();
  }, 250);

  paintPomo();
}

function completePomo() {
  clearInterval(pomo.timer);
  pomo.timer = null;
  pomo.running = false;

  const finishedMode = pomo.mode;
  const isFocus = finishedMode === 'focus' || finishedMode === 'flow';
  const doneText = finishedMode === 'flow' ? '心流状态结束，休息一下吧' : '专注完成，休息一下吧';
  const petText = finishedMode === 'flow' ? '心流状态结束，起来活动一下' : '专注完成，起来活动一下';

  if (!state.pomo) state.pomo = { date: todayKey(), count: 0, logs: [] };
  if (!Array.isArray(state.pomo.logs)) state.pomo.logs = [];
  state.pomo.logs.push({ mode: finishedMode, at: pomo.startedAt || Date.now() });
  if (state.pomo.logs.length > 20) state.pomo.logs = state.pomo.logs.slice(-20);

  if (isFocus) {
    const today = todayKey();
    if (!state.pomo || state.pomo.date !== today) {
      state.pomo = { date: today, count: 0, logs: state.pomo.logs || [] };
    }
    state.pomo.count += 1;
  }
  pomo.startedAt = 0;
  saveState();
  renderPomoLogs();

  beep(isFocus ? 3 : 2);
  toast(isFocus ? doneText : '休息结束，继续加油');
  petSay(isFocus ? petText : '休息结束，继续加油');

  if ('Notification' in window && Notification.permission === 'granted') {
    try {
      new Notification('时简 · ' + (isFocus ? (finishedMode === 'flow' ? '心流状态结束' : '专注完成') : '休息结束'), {
        body: isFocus ? '这一轮已完成，起身活动一下' : '准备好开始下一轮了吗'
      });
    } catch (err) {
      /* 部分环境不支持构造 Notification */
    }
  }

  pomo.remain = pomo.total;
  $('#btn-pomo-start').textContent = '开始';
  paintPomo();
}

function resetPomo() {
  setPomoMode(pomo.mode, true);
  toast('已重置');
}

/* ============ 定时提醒 ============ */
function checkReminders() {
  const now = Date.now();
  let changed = false;

  state.tasks.forEach((task) => {
    if (task.done || !task.due || task.notified) return;
    const ts = new Date(task.due).getTime();
    if (isNaN(ts)) return;
    // 仅提醒"创建时设定在未来、且刚刚到点"的事项，避免打开页面时轰炸历史事项
    if (ts > (task.createdAt || 0) && ts <= now && now - ts < 10 * 60000) {
      task.notified = true;
      changed = true;
      fireReminder(task);
    }
  });

  if (changed) saveState();
}

function fireReminder(task) {
  beep(2);
  toast('提醒：' + task.title, 4000);
  if ('Notification' in window && Notification.permission === 'granted') {
    try {
      new Notification('时简 · 事项提醒', { body: task.title + (task.due ? '\n' + fmtDueFull(task.due) : '') });
    } catch (err) {
      /* 忽略 */
    }
  }
  if (currentView === 'tasks') renderTasks();
}

function initNotifyButton() {
  const btn = $('#btn-notify');
  const supported = 'Notification' in window;

  const paint = () => {
    if (!supported) {
      btn.textContent = '浏览器不支持提醒';
      btn.disabled = true;
      return;
    }
    const permission = Notification.permission;
    btn.textContent =
      permission === 'granted' ? '提醒已开启' : permission === 'denied' ? '提醒被阻止' : '开启提醒';
    btn.classList.toggle('on', permission === 'granted');
    btn.title =
      permission === 'granted'
        ? '事项到点会弹出系统通知（需保持页面打开）'
        : '允许浏览器通知后，事项到点会弹出提醒';
  };

  btn.addEventListener('click', async () => {
    if (!supported) return;
    if (Notification.permission === 'denied') {
      toast('浏览器已阻止通知，请在地址栏的站点设置中手动允许');
      return;
    }
    try {
      const permission = await Notification.requestPermission();
      paint();
      if (permission === 'granted') {
        toast('提醒已开启，保持页面打开即可收到通知');
        beep(1);
      } else {
        toast('未获得通知权限，页面内仍会有提示');
      }
    } catch (err) {
      toast('无法申请通知权限');
    }
  });

  paint();
}

/* ============ 应用图标 ============ */
const iconBridge = window.shijianIcon || null;
const ICON_STORE_KEY = 'shijian.icon.preference';
const ICON_LABELS = { warm: '暖纸', green: '深墨绿', black: '纯黑', clay: '陶土' };
let iconPreference = 'auto';
let activeIconKey = 'warm';

function normalizeIconPreference(value) {
  return value === 'auto' || Object.prototype.hasOwnProperty.call(ICON_LABELS, value) ? value : 'auto';
}

function resolveIconKey() {
  if (iconPreference !== 'auto') return iconPreference;
  const hour = new Date().getHours();
  return hour >= 6 && hour < 18 ? 'warm' : 'green';
}

function paintIconSettings() {
  const isAuto = iconPreference === 'auto';
  const toggle = $('#icon-auto-toggle');
  if (toggle) toggle.setAttribute('aria-checked', String(isAuto));

  $$('[data-icon-choice]').forEach((btn) => {
    const selected = !isAuto && btn.dataset.iconChoice === iconPreference;
    btn.classList.toggle('selected', selected);
    btn.setAttribute('aria-pressed', String(selected));
  });

  const current = $('#icon-current');
  if (!current) return;
  const label = ICON_LABELS[activeIconKey];
  current.textContent = isAuto
    ? '自动切换中 · 当前使用' + label + (activeIconKey === 'warm' ? '（白天）' : '（夜间）')
    : '已固定为' + label + ' · 重新开启自动可恢复昼夜切换';
}

function applyIconKey(key) {
  if (!Object.prototype.hasOwnProperty.call(ICON_LABELS, key)) return;
  activeIconKey = key;
  const favicon = $('#app-favicon');
  if (favicon) favicon.href = 'icons/app-' + key + '-192.png';
  paintIconSettings();
  applyThemeTint(); // 图标色变化立即联动界面主题色
}

function syncIconPreference() {
  applyIconKey(resolveIconKey());
}

async function selectIconPreference(value) {
  const next = normalizeIconPreference(value);
  const previous = iconPreference;
  iconPreference = next;
  syncIconPreference();

  try {
    if (iconBridge) {
      const result = await iconBridge.setPreference(next);
      iconPreference = normalizeIconPreference(result && result.preference);
      if (result && result.key) applyIconKey(result.key);
    } else {
      localStorage.setItem(ICON_STORE_KEY, next);
    }
  } catch (err) {
    iconPreference = previous;
    syncIconPreference();
    toast('图标设置保存失败');
    return;
  }

  syncIconPreference();
  toast(next === 'auto' ? '已开启昼夜自动切换' : '已固定为' + ICON_LABELS[next] + '图标');
}

async function initIconSettings() {
  let saved = 'auto';
  try {
    saved = localStorage.getItem(ICON_STORE_KEY) || 'auto';
  } catch (err) {
    /* 使用默认自动切换 */
  }
  iconPreference = normalizeIconPreference(saved);
  syncIconPreference();

  if (iconBridge) {
    try {
      const result = await iconBridge.getPreference();
      iconPreference = normalizeIconPreference(result && result.preference);
      if (result && result.key) applyIconKey(result.key);
      else syncIconPreference();
    } catch (err) {
      /* 桌面状态不可用时保留本地设置 */
    }

    iconBridge.onChange((data) => {
      if (!data) return;
      iconPreference = normalizeIconPreference(data.preference);
      if (data.key) applyIconKey(data.key);
      else syncIconPreference();
    });
  }

  setInterval(syncIconPreference, 30000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) syncIconPreference();
  });
}

/* ============ 备份 ============ */
function exportData() {
  try {
    const blob = new Blob([JSON.stringify(state, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const d = new Date();
    a.href = url;
    a.download = '时简备份-' + d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + '.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    toast('已导出备份');
  } catch (err) {
    toast('导出失败');
  }
}

function importData(file) {
  const reader = new FileReader();
  reader.onload = () => {
    let data;
    try {
      data = JSON.parse(String(reader.result));
    } catch (err) {
      toast('导入失败：不是有效的 JSON 文件');
      return;
    }
    if (!data || !Array.isArray(data.tasks)) {
      toast('导入失败：文件格式不正确');
      return;
    }
    if (!window.confirm('导入将覆盖当前所有数据，确定继续？')) return;

    state = {
      tasks: data.tasks.map((t) => ({
        ...t,
        subtasks: Array.isArray(t.subtasks) ? t.subtasks : [],
        tags: Array.isArray(t.tags) ? t.tags.slice(0, 1) : [],
        repeat: t.repeat || 'none'
      })),
      countdowns: Array.isArray(data.countdowns) ? data.countdowns : [],
      pomo: data.pomo && typeof data.pomo === 'object' ? data.pomo : { date: '', count: 0 },
      tagOptions: Array.isArray(data.tagOptions) && data.tagOptions.length
        ? data.tagOptions
        : DEFAULT_TAGS.slice()
    };
    currentTag = null;
    expanded.clear();
    collapsed.clear();
    saveState();
    renderTasks();
    renderCountdowns();
    paintPomo();
    toast('导入成功');
  };
  reader.onerror = () => toast('读取文件失败');
  reader.readAsText(file);
}

/* ============ 事件绑定 ============ */
function bindEvents() {
  // 视图切换
  $('#nav').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-item');
    if (!btn || !btn.dataset.view) return;
    switchView(btn.dataset.view);
  });

  // 待办
  $('#btn-add-task').addEventListener('click', addTask);
  $('#task-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') addTask();
  });
  $('#task-due').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') addTask();
  });
  $('#tag-dd-btn').addEventListener('click', (e) => {
    e.stopPropagation();
    $('#tag-dd-panel').classList.toggle('hidden');
  });

  $('#tag-dd-panel').addEventListener('click', (e) => {
    const del = e.target.closest('.tag-opt-del');
    if (del) {
      openTagDelete(del.dataset.delTag);
      return;
    }
    const pick = e.target.closest('.tag-opt-main');
    if (pick) {
      const tag = pick.dataset.tag;
      // 每个任务只保留一个标签，重复选择即视为替换
      pendingTags = [tag];
      renderPendingTags();
      setTagDropdownLabel(tag);
      closeTagDropdown();
      return;
    }
    if (e.target.closest('#tag-opt-add')) openNewTagModal();
  });

  document.addEventListener('click', (e) => {
    if (!e.target.closest('#tag-dd')) closeTagDropdown();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    closeTagDropdown();
    closeModal('tag-new-modal');
    closeModal('tag-del-modal');
  });

  $('#tag-new-name').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') saveNewTag();
  });

  $('#tag-new-modal').addEventListener('click', (e) => {
    if (e.target.id === 'tag-new-modal') {
      closeModal('tag-new-modal');
      return;
    }
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    if (btn.dataset.act === 'back') closeModal('tag-new-modal');
    if (btn.dataset.act === 'save') saveNewTag();
  });

  $('#tag-del-modal').addEventListener('click', (e) => {
    if (e.target.id === 'tag-del-modal') {
      closeModal('tag-del-modal');
      return;
    }
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    if (btn.dataset.act === 'cancel') closeModal('tag-del-modal');
    if (btn.dataset.act === 'confirm') confirmDeleteTag();
  });

  const pendingBox = $('#pending-tags');
  if (pendingBox) pendingBox.addEventListener('click', (e) => {
    const x = e.target.closest('.tag-x');
    if (!x) return;
    pendingTags = pendingTags.filter((t) => t !== x.dataset.tag);
    renderPendingTags();
  });

  $('#task-filters').addEventListener('click', (e) => {
    const btn = e.target.closest('.filter');
    if (!btn) return;
    currentFilter = btn.dataset.filter;
    syncFilters();
    renderTasks();
  });

  $('#task-list').addEventListener('click', (e) => {
    const wrap = e.target.closest('.task-wrap');
    if (!wrap) return;
    const id = wrap.dataset.id;

    const subItem = e.target.closest('.sub-item');

    if (e.target.closest('.check')) {
      if (subItem) toggleSubtask(id, subItem.dataset.sid);
      else toggleTask(id);
      return;
    }
    if (e.target.closest('.sub-del')) {
      if (subItem) removeSubtask(id, subItem.dataset.sid);
      return;
    }
    if (e.target.closest('.tag-x')) {
      removeTagFromTask(id, e.target.closest('.tag-x').dataset.tag);
      return;
    }
    if (e.target.closest('.del')) {
      removeTask(id);
      return;
    }
    if (e.target.closest('.tag-chip')) {
      toggleTagFilter(e.target.closest('.tag-chip').dataset.tag);
      return;
    }
    if (e.target.closest('.tag-edit')) return;
    if (e.target.closest('.sub-panel')) return;

    // 整行任意位置都可以展开 / 收起该任务
    if (e.target.closest('.task')) toggleExpand(id);
  });

  $('#task-list').addEventListener('change', (e) => {
    if (!e.target.classList.contains('tag-edit-select')) return;
    const wrap = e.target.closest('.task-wrap');
    if (!wrap || !e.target.value) return;
    addTagsToTask(wrap.dataset.id, e.target.value);
  });

  $('#task-list').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    const wrap = e.target.closest('.task-wrap');
    if (!wrap) return;
    const id = wrap.dataset.id;

    if (e.target.classList.contains('sub-input')) {
      addSubtask(id, e.target.value);
    }
  });

  const tagBar = $('#tag-bar');
  if (tagBar) tagBar.addEventListener('click', (e) => {
    const chip = e.target.closest('.tag-filter');
    if (chip) toggleTagFilter(chip.dataset.tag);
  });

  // 日历
  $('#cal-prev').addEventListener('click', () => {
    calState.view = new Date(calState.view.getFullYear(), calState.view.getMonth() - 1, 1);
    calState.selected = null;
    renderCalendar();
  });
  $('#cal-next').addEventListener('click', () => {
    calState.view = new Date(calState.view.getFullYear(), calState.view.getMonth() + 1, 1);
    calState.selected = null;
    renderCalendar();
  });
  $('#cal-today').addEventListener('click', () => {
    const now = new Date();
    calState.view = new Date(now.getFullYear(), now.getMonth(), 1);
    calState.selected = now.getDate();
    renderCalendar();
  });
  $('#cal-grid').addEventListener('click', (e) => {
    const cell = e.target.closest('.cal-day');
    if (!cell) return;
    calState.selected = Number(cell.dataset.day);
    renderCalendar();
  });
  $('#cal-grid').addEventListener('dblclick', (e) => {
    const cell = e.target.closest('.cal-day');
    if (!cell) return;
    const d = Number(cell.dataset.day);
    openCalQuickModal(d);
  });

  // 倒计时
  $('#btn-add-cd').addEventListener('click', addCountdown);
  $('#cd-date').addEventListener('click', () => {
    openPicker($('#cd-date'), { min: new Date() });
  });
  $('#task-due').addEventListener('click', () => {
    openPicker($('#task-due'), { min: new Date() });
  });
  $('#cd-title').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') addCountdown();
  });
  $('#cd-date').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') addCountdown();
  });

  $('#cd-list').addEventListener('click', (e) => {
    const del = e.target.closest('[data-act="del-cd"]');
    if (del) {
      const card = del.closest('.cd-card');
      if (card) removeCountdown(card.dataset.id);
      return;
    }
    const card = e.target.closest('.cd-card');
    if (card) openCdEditor(card.dataset.id);
  });

  // 专注
  $('#pomo-tabs').addEventListener('click', (e) => {
    const btn = e.target.closest('.filter');
    if (btn) setPomoMode(btn.dataset.mode);
  });
  $('#btn-pomo-start').addEventListener('click', togglePomo);
  $('#btn-pomo-reset').addEventListener('click', resetPomo);

  // 备份
  $('#btn-export').addEventListener('click', exportData);
  $('#btn-import').addEventListener('click', () => $('#file-import').click());

  // 设置：图标选择立即生效；加密入口；账户与安全板块暂时预留
  $('#view-settings').addEventListener('click', (e) => {
    const choice = e.target.closest('[data-icon-choice]');
    if (choice) {
      selectIconPreference(choice.dataset.iconChoice);
      return;
    }
    if (e.target.closest('#icon-auto-toggle')) {
      selectIconPreference(iconPreference === 'auto' ? activeIconKey : 'auto');
      return;
    }
    if (e.target.closest('#btn-open-crypto')) {
      if (cryptoUtils.isEncrypted()) {
        if (sessionCryptoKey) disableEncryption();
        else toast('请先重新启动并输入解锁口令');
      } else {
        showSetPasswordModal();
      }
      return;
    }
    if (e.target.closest('[data-soon]')) toast('功能开发中，敬请期待');
  });
  $('#file-import').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) importData(file);
    e.target.value = '';
  });

  // 搜索
  $('#head-search-btn').addEventListener('click', toggleSearch);
  $('#search-input').addEventListener('input', (e) => filterSearch(e.target.value));
  $('#search-float').addEventListener('click', (e) => {
    if (e.target.id === 'search-float') closeSearch();
  });

  // 批量操作栏
  $('#batch-enter-btn').addEventListener('click', () => {
    batchMode = !batchMode;
    if (batchMode) toast('进入批量/拖拽排序模式 · 再次点击退出');
    else exitBatchMode();
    renderTasks();
    updateBatchBar();
  });
  $('#batch-select-all').addEventListener('click', () => toggleBatchAll());
  $('#batch-do-done').addEventListener('click', () => batchComplete(true));
  $('#batch-do-del').addEventListener('click', () => batchComplete(false));
  $('#batch-cancel').addEventListener('click', exitBatchMode);

  // 日历快速添加弹窗
  $('#cal-quick-cancel').addEventListener('click', () => closeModal('cal-quick-modal'));
  $('#cal-quick-ok').addEventListener('click', addCalQuickTask);
  $('#cal-quick-title').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') addCalQuickTask();
  });

  // 拖拽排序（HTML5 Drag API）
  $('#task-list').addEventListener('dragstart', onTaskDragStart);
  $('#task-list').addEventListener('dragover', onTaskDragOver);
  $('#task-list').addEventListener('drop', onTaskDrop);
  $('#task-list').addEventListener('dragend', onTaskDragEnd);

  // 图标切换 -> 主题色联动由 applyIconKey 内部处理，不额外注册 onChange
  // initIconSettings 已在 L1442 注册 iconBridge.onChange 并会调用 applyIconKey → applyThemeTint

  // 快捷键：数字 1/2/3 切换视图（输入框内不触发）
  document.addEventListener('keydown', (e) => {
    const tag = (e.target.tagName || '').toLowerCase();
    const inInput = tag === 'input' || tag === 'select' || tag === 'textarea';
    // Esc：关闭搜索浮层
    if (e.key === 'Escape') {
      closeSearch();
      closeModal('cal-quick-modal');
      return;
    }
    if (e.metaKey || e.ctrlKey) {
      if (e.key.toLowerCase() === 'k') {
        e.preventDefault();
        toggleSearch();
        return;
      }
      if (e.key.toLowerCase() === 'n') {
        e.preventDefault();
        newTaskShortcut();
        return;
      }
      if (e.key.toLowerCase() === 'f' && e.shiftKey) {
        e.preventDefault();
        switchView('focus');
        return;
      }
      return;
    }
    if (inInput) return;
    if (e.key === '1') switchView('tasks');
    if (e.key === '2') switchView('calendar');
    if (e.key === '3') switchView('focus');
    if (e.key === '4') switchView('today');
  });

  // 渲染进程接收托盘 Ctrl+N 发送的事件（Electron 环境）
  if (window.shijianIcon && typeof window.shijianIcon === 'object') {
    // 托盘菜单"快速新建待办"触发（mainWindow.webContents.send 发送）
    try {
      // 兼容 preload 没暴露事件监听的情况：监听 DOM 自定义事件
    } catch (_) {
      /* 忽略 */
    }
  }
}

/* ============ 日期输入约束 ============ */
function toDateTimeValue(d) {
  return (
    d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
    'T' + pad(d.getHours()) + ':' + pad(d.getMinutes())
  );
}

function toDateValue(d) {
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}

// 默认提醒时间：当前时间之后的第一个整点
function defaultDueDate() {
  const d = new Date();
  d.setSeconds(0, 0);
  return d;
}

// 时间不可为空，保底使用当前时间（分钟级）
function defaultDueValue() {
  return toDateTimeValue(defaultDueDate());
}

/**
 * 刷新时间输入的可选范围：
 * 待办提醒时间不能早于此刻；倒计时「倒数」不能早于此刻，「纪念」不限
 */
function refreshDateLimits(applyDefault) {
  const due = $('#task-due');
  const nowValue = toDateTimeValue(new Date());
  const dueValue = isoOf(due);
  if (dueValue && dueValue < nowValue) setIso(due, defaultDueValue());
  else if (!dueValue && applyDefault) setIso(due, defaultDueValue());

  const cdDate = $('#cd-date');
  const cdValue = isoOf(cdDate);
  if (cdValue && cdValue < nowValue) setIso(cdDate, defaultDueValue());
  else if (!cdValue) setIso(cdDate, defaultDueValue());
}

/* ============ 日期时间选择器 ============ */
// 2026 年放假安排（国办发明电〔2025〕7 号）
const HOLIDAYS = {
  '2026-1-1': '元旦', '2026-1-2': '元旦', '2026-1-3': '元旦',
  '2026-2-15': '春节', '2026-2-16': '春节', '2026-2-17': '春节', '2026-2-18': '春节',
  '2026-2-19': '春节', '2026-2-20': '春节', '2026-2-21': '春节', '2026-2-22': '春节',
  '2026-2-23': '春节',
  '2026-4-4': '清明', '2026-4-5': '清明', '2026-4-6': '清明',
  '2026-5-1': '劳动节', '2026-5-2': '劳动节', '2026-5-3': '劳动节',
  '2026-5-4': '劳动节', '2026-5-5': '劳动节',
  '2026-6-19': '端午', '2026-6-20': '端午', '2026-6-21': '端午',
  '2026-9-25': '中秋', '2026-9-26': '中秋', '2026-9-27': '中秋',
  '2026-10-1': '国庆', '2026-10-2': '国庆', '2026-10-3': '国庆', '2026-10-4': '国庆',
  '2026-10-5': '国庆', '2026-10-6': '国庆', '2026-10-7': '国庆'
};

// 调休上班日
const WORKDAYS = {
  '2026-1-4': 1, '2026-2-14': 1, '2026-2-28': 1,
  '2026-5-9': 1, '2026-9-20': 1, '2026-10-10': 1
};

const DP = {
  panel: null,
  input: null,
  view: new Date(),
  sel: new Date(),
  hour: 9,
  minute: 0,
  mode: 'day',
  minDate: null,
  open: false
};

function dayKey(y, m, d) {
  return y + '-' + (m + 1) + '-' + d;
}

function sameDay(a, b) {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}

// 输入框显示「年月日时分」，真实值放在 dataset.value
function setIso(input, iso) {
  input.dataset.value = iso || '';
  input.value = iso ? fmtDueFull(iso) : '';
}

function isoOf(input) {
  return input.dataset.value || input.value || '';
}

function ensureDpPanel() {
  if (DP.panel) return DP.panel;

  const panel = el('div', 'dp-panel hidden');
  panel.innerHTML =
    '<div class="dp-head">' +
      '<button type="button" class="dp-nav" data-step="-1" aria-label="上一月">‹</button>' +
      '<div class="dp-title">' +
        '<button type="button" class="dp-ym" data-mode="year">2026年</button>' +
        '<button type="button" class="dp-ym" data-mode="month">11月</button>' +
      '</div>' +
      '<button type="button" class="dp-nav" data-step="1" aria-label="下一月">›</button>' +
    '</div>' +
    '<div class="dp-body"></div>' +
    '<div class="dp-time">' +
      '<div class="dp-wheel" data-unit="hour"></div>' +
      '<span class="dp-colon">:</span>' +
      '<div class="dp-wheel" data-unit="minute"></div>' +
      '<span class="dp-unit-label">时&nbsp;&nbsp;分</span>' +
    '</div>' +
    '<div class="dp-foot">' +
      '<button type="button" class="dp-btn" data-act="reset">重置</button>' +
      '<button type="button" class="dp-btn primary" data-act="ok">确定</button>' +
    '</div>';

  document.body.appendChild(panel);
  DP.panel = panel;

  buildWheel('hour', 23);
  buildWheel('minute', 59);

  panel.addEventListener('click', (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;

    if (btn.classList.contains('dp-nav')) {
      shiftView(Number(btn.dataset.step));
      return;
    }
    if (btn.classList.contains('dp-ym')) {
      DP.mode = btn.dataset.mode;
      renderDp();
      return;
    }
    if (btn.classList.contains('dp-day')) {
      if (btn.classList.contains('disabled')) return;
      const d = Number(btn.dataset.day);
      DP.sel = new Date(DP.view.getFullYear(), DP.view.getMonth(), d);
      renderDp();
      return;
    }
    if (btn.classList.contains('dp-month')) {
      DP.view = new Date(DP.view.getFullYear(), Number(btn.dataset.m), 1);
      clampSelDay();
      DP.mode = 'day';
      renderDp();
      return;
    }
    if (btn.classList.contains('dp-year')) {
      DP.view = new Date(Number(btn.dataset.y), DP.view.getMonth(), 1);
      clampSelDay();
      DP.mode = 'month';
      renderDp();
      return;
    }
    if (btn.dataset.act === 'ok') confirmDp();
    if (btn.dataset.act === 'reset') {
      const now = new Date();
      now.setSeconds(0, 0);
      setIso(DP.input, toDateTimeValue(now));
      DP.input.dispatchEvent(new Event('change', { bubbles: true }));
      closePicker();
    }
  });

  document.addEventListener('mousedown', (e) => {
    if (!DP.open) return;
    if (DP.panel.contains(e.target) || (DP.input && DP.input.contains(e.target))) return;
    closePicker();
  });

  document.addEventListener('keydown', (e) => {
    if (DP.open && e.key === 'Escape') closePicker();
  });

  window.addEventListener('resize', () => { if (DP.open) closePicker(); });
  return panel;
}

function shiftView(step) {
  if (DP.mode === 'year') {
    DP.view = new Date(DP.view.getFullYear() + step * 12, DP.view.getMonth(), 1);
  } else if (DP.mode === 'month') {
    DP.view = new Date(DP.view.getFullYear() + step, DP.view.getMonth(), 1);
  } else {
    DP.view = new Date(DP.view.getFullYear(), DP.view.getMonth() + step, 1);
    clampSelDay();
  }
  renderDp();
}

function clampSelDay() {
  const y = DP.view.getFullYear();
  const m = DP.view.getMonth();
  const days = new Date(y, m + 1, 0).getDate();
  DP.sel = new Date(y, m, Math.min(DP.sel.getDate(), days));
}

function buildWheel(unit, max) {
  const wrap = DP.panel.querySelector('.dp-wheel[data-unit="' + unit + '"]');
  const col = el('div', 'dp-col');
  for (let i = 0; i <= max; i++) {
    const item = el('button', 'dp-item', pad(i));
    item.type = 'button';
    item.dataset.v = i;
    col.appendChild(item);
  }
  wrap.appendChild(col);
  wrap.dataset.max = max;

  let target = 0;
  let raf = null;

  const apply = (idx) => {
    idx = Math.max(0, Math.min(max, idx));
    wrap.querySelectorAll('.dp-item').forEach((n) => {
      n.classList.toggle('active', Number(n.dataset.v) === idx);
    });
    if (unit === 'hour') DP.hour = idx;
    else DP.minute = idx;
  };

  const goTo = (idx, smooth) => {
    idx = Math.max(0, Math.min(max, idx));
    target = idx;
    apply(idx);
    wrap.scrollTo({ top: idx * 34, behavior: smooth ? 'smooth' : 'auto' });
  };

  wrap._goTo = goTo;

  wrap.addEventListener('wheel', (e) => {
    e.preventDefault();
    if (raf === null) target = Math.round(wrap.scrollTop / 34);
    target += e.deltaY > 0 ? 1 : -1;
    if (raf === null) {
      raf = requestAnimationFrame(() => {
        raf = null;
        goTo(target, true);
      });
    }
  }, { passive: false });

  wrap.addEventListener('scroll', () => {
    if (raf !== null) return;
    clearTimeout(wrap._t);
    wrap._t = setTimeout(() => {
      goTo(Math.round(wrap.scrollTop / 34), true);
    }, 120);
  });

  col.querySelectorAll('.dp-item').forEach((n) => {
    n.addEventListener('click', () => goTo(Number(n.dataset.v), true));
  });
}

function renderDp() {
  const panel = DP.panel;
  panel.querySelector('.dp-ym[data-mode="year"]').textContent = DP.view.getFullYear() + '年';
  panel.querySelector('.dp-ym[data-mode="month"]').textContent = (DP.view.getMonth() + 1) + '月';

  const body = panel.querySelector('.dp-body');
  body.textContent = '';
  if (DP.mode === 'year') body.appendChild(buildYearGrid());
  else if (DP.mode === 'month') body.appendChild(buildMonthGrid());
  else body.appendChild(buildDayGrid());
}

function buildDayGrid() {
  const grid = el('div', 'dp-grid');
  ['一', '二', '三', '四', '五', '六', '日'].forEach((w) => {
    grid.appendChild(el('div', 'dp-wd', w));
  });

  const y = DP.view.getFullYear();
  const m = DP.view.getMonth();
  const offset = (new Date(y, m, 1).getDay() + 6) % 7;
  for (let i = 0; i < offset; i++) grid.appendChild(el('div', 'dp-blank'));

  const total = new Date(y, m + 1, 0).getDate();
  const today = new Date();

  for (let d = 1; d <= total; d++) {
    const cell = el('button', 'dp-day', String(d));
    cell.type = 'button';
    cell.dataset.day = d;

    const date = new Date(y, m, d);
    const key = dayKey(y, m, d);
    if (HOLIDAYS[key]) {
      cell.classList.add('off');
      cell.title = HOLIDAYS[key];
    } else if (WORKDAYS[key]) {
      cell.classList.add('work');
      cell.title = '调休上班';
    } else if (date.getDay() === 0 || date.getDay() === 6) {
      cell.classList.add('weekend');
    }

    if (DP.minDate && date < startOfDay(DP.minDate)) cell.classList.add('disabled');
    if (sameDay(date, today)) cell.classList.add('today');
    if (sameDay(date, DP.sel)) cell.classList.add('sel');
    grid.appendChild(cell);
  }
  return grid;
}

function buildMonthGrid() {
  const grid = el('div', 'dp-grid three');
  for (let i = 0; i < 12; i++) {
    const cell = el('button', 'dp-month', i + 1 + '月');
    cell.type = 'button';
    cell.dataset.m = i;
    if (i === DP.sel.getMonth() && DP.view.getFullYear() === DP.sel.getFullYear()) {
      cell.classList.add('sel');
    }
    grid.appendChild(cell);
  }
  return grid;
}

function buildYearGrid() {
  const grid = el('div', 'dp-grid three');
  const base = DP.view.getFullYear() - (DP.view.getFullYear() % 12);
  for (let i = 0; i < 12; i++) {
    const y = base + i;
    const cell = el('button', 'dp-year', y + '年');
    cell.type = 'button';
    cell.dataset.y = y;
    if (y === DP.sel.getFullYear()) cell.classList.add('sel');
    grid.appendChild(cell);
  }
  return grid;
}

function positionDp() {
  const rect = DP.input.getBoundingClientRect();
  const panel = DP.panel;
  const w = panel.offsetWidth || 296;
  const h = panel.offsetHeight || 380;
  let left = Math.min(rect.left, window.innerWidth - w - 12);
  left = Math.max(12, left);
  let top = rect.bottom + 8;
  if (top + h > window.innerHeight - 12) top = Math.max(12, rect.top - h - 8);
  panel.style.left = left + 'px';
  panel.style.top = top + 'px';
}

function openPicker(input, opts) {
  const panel = ensureDpPanel();
  DP.input = input;
  DP.open = true;
  DP.mode = 'day';
  DP.minDate = opts && opts.min ? opts.min : null;

  const parsed = isoOf(input) ? new Date(isoOf(input)) : null;
  const base = parsed && !isNaN(parsed.getTime()) ? parsed : defaultDueDate();
  DP.sel = new Date(base.getFullYear(), base.getMonth(), base.getDate());
  DP.hour = base.getHours();
  DP.minute = base.getMinutes();
  DP.view = new Date(base.getFullYear(), base.getMonth(), 1);

  renderDp();
  panel.classList.remove('hidden');
  positionDp();

  panel.querySelector('.dp-wheel[data-unit="hour"]')._goTo(DP.hour, false);
  panel.querySelector('.dp-wheel[data-unit="minute"]')._goTo(DP.minute, false);
  panel.classList.add('show');
}

function closePicker() {
  if (!DP.panel) return;
  DP.open = false;
  DP.panel.classList.remove('show');
  DP.panel.classList.add('hidden');
  DP.input = null;
}

function confirmDp() {
  if (!DP.input) return;
  const d = new Date(
    DP.view.getFullYear(), DP.view.getMonth(), DP.sel.getDate(), DP.hour, DP.minute
  );
  if (DP.minDate && d.getTime() < DP.minDate.getTime()) {
    toast('时间不能早于此刻');
    return;
  }
  setIso(DP.input, toDateTimeValue(d));
  DP.input.dispatchEvent(new Event('change', { bubbles: true }));
  closePicker();
}

/* ============ 日历视图 ============ */
const calState = { view: new Date(), selected: new Date().getDate() };
const CAL_TINTS = ['#eaf6ec', '#e9f1fb', '#f7ecf5', '#f3f0e8', '#eaf5f5', '#f2eefb'];

function renderCalendar() {
  const title = $('#cal-title');
  if (!title) return;
  const y = calState.view.getFullYear();
  const m = calState.view.getMonth();
  title.textContent = y + '年' + (m + 1) + '月';

  const view = $('#view-calendar');
  if (view) {
    // 以 11 月为起点轮换，当前月为淡绿，往后每月换一种淡色
    view.style.background = CAL_TINTS[((m + 1) - 11 + 12) % CAL_TINTS.length];
  }

  const grid = $('#cal-grid');
  grid.textContent = '';

  const offset = (new Date(y, m, 1).getDay() + 6) % 7;
  for (let i = 0; i < offset; i++) grid.appendChild(el('div', 'cal-blank'));

  const total = new Date(y, m + 1, 0).getDate();
  const today = new Date();

  for (let d = 1; d <= total; d++) {
    const date = new Date(y, m, d);
    const cell = el('button', 'cal-day');
    cell.type = 'button';
    cell.dataset.day = d;
    if (sameDay(date, today)) cell.classList.add('today');
    if (calState.selected === d) cell.classList.add('sel');

    const dayTasks = state.tasks.filter((t) => t.due && sameDay(new Date(t.due), date));
    if (dayTasks.length) {
      cell.classList.add('has');
      cell.title = dayTasks.length + ' 个任务';
    }

    cell.appendChild(el('span', 'cal-num', String(d)));

    if (dayTasks.length) {
      const dots = el('div', 'cal-dots');
      dayTasks.slice(0, 3).forEach((t) => dots.appendChild(el('span', 'cal-dot ' + toneOf(t))));
      if (dayTasks.length > 3) dots.appendChild(el('span', 'cal-more', '+' + (dayTasks.length - 3)));
      cell.appendChild(dots);
    }
    grid.appendChild(cell);
  }

  renderCalTasks();
}

function renderCalTasks() {
  const box = $('#cal-tasks');
  if (!box) return;
  box.textContent = '';
  if (!calState.selected) return;

  const y = calState.view.getFullYear();
  const m = calState.view.getMonth();
  const date = new Date(y, m, calState.selected);
  const list = state.tasks
    .filter((t) => t.due && sameDay(new Date(t.due), date))
    .sort((a, b) => new Date(a.due).getTime() - new Date(b.due).getTime());

  box.appendChild(
    el(
      'div',
      'cal-tasks-head',
      m + 1 + '月' + calState.selected + '日 · ' + (list.length ? list.length + ' 个任务' : '没有任务')
    )
  );

  list.forEach((t) => {
    const d = new Date(t.due);
    const row = el('div', 'cal-task' + (t.done ? ' done' : ''));
    row.appendChild(el('span', 'cal-task-time', pad(d.getHours()) + ':' + pad(d.getMinutes())));
    row.appendChild(el('span', 'cal-task-title', t.title));
    row.appendChild(
      el(
        'span',
        'task-prio ' + (t.priority || 'mid') + ' tone-' + toneOf(t),
        PRIORITY_TEXT[t.priority || 'mid']
      )
    );
    box.appendChild(row);
  });
}

/* ============ 桌面小精灵提醒 ============ */
const petBridge = window.shijianPet || null;
let petLastScan = Date.now();

function petSay(text) {
  if (petBridge && text) petBridge.say(text);
}

// 每 15 秒扫描一次：仅在两次扫描之间「到点」的事项才提醒，避免重启后重播旧提醒
function scanPetReminders() {
  const now = Date.now();

  state.tasks.forEach((t) => {
    if (!t.due || t.done) return;
    const at = new Date(t.due).getTime();
    if (!isNaN(at) && at > petLastScan && at <= now) {
      petSay('「' + t.title + '」到点啦，记得处理');
    }
  });

  state.countdowns.forEach((c) => {
    const at = new Date(c.date).getTime();
    if (!isNaN(at) && at > petLastScan && at <= now) {
      petSay('「' + c.title + '」到日啦');
    }
  });

  petLastScan = now;
}

/* ============ 启动 ============ */
async function init() {
  await unlockAndLoad(); // 加密数据需要先解锁才能读
  bindEvents();
  initIconSettings();
  applyThemeTint();
  initNotifyButton();
  fillTagDropdown();
  setTagDropdownLabel('学习');
  renderPendingTags();
  renderTasks();
  renderCountdowns();
  paintPomo();
  renderHeatmap();
  switchView('tasks');
  refreshDateLimits(true);

  // 托盘菜单"快速新建待办"（Electron preload 转发的事件）
  window.addEventListener('app:new-task-shortcut', newTaskShortcut);

  setInterval(tickCountdowns, 1000);
  setInterval(checkReminders, 5000);
  checkReminders();

  // 跨天刷新：视图渲染 + 主题色校正
  setInterval(() => {
    const typing = document.activeElement && document.activeElement.tagName === 'INPUT';
    if (currentView === 'tasks' && !typing) renderTasks();
    if (currentView === 'today' && !typing) renderToday();
    if (currentView === 'focus') { paintPomo(); renderHeatmap(); }
    refreshDateLimits(false);
    applyThemeTint();
  }, 60000);

  // 桌面小精灵：到点提醒
  petLastScan = Date.now();
  setInterval(scanPetReminders, 15000);

  // 自动更新：桌面端接入 electron-updater（开发模式显示"仅桌面端支持"）
  setupAutoUpdate();
}

/* ============ 加密 UI：解锁弹窗 + 设置密码 ============ */

/** 设置页显示加密状态文本 */
function refreshCryptoStatus() {
  const el = $('#crypto-status');
  if (!el) return;
  if (cryptoUtils.isEncrypted()) {
    el.textContent = sessionCryptoKey ? '已加密 · 已解锁（可关闭）' : '已加密 · 需重新解锁';
  } else {
    el.textContent = '未启用';
  }
}

/* ============ 自动更新（Electron 环境） ============ */
function setupAutoUpdate() {
  const btn = $('#btn-check-update');
  const statusEl = $('#update-status-text');
  const versionEl = $('#about-version');
  if (versionEl) versionEl.textContent = 'v1.2.1';
  if (!btn || !window.shijianUpdater) {
    if (statusEl) statusEl.textContent = '仅桌面端支持';
    return;
  }

  window.shijianUpdater.onStatus(({ channel, data }) => {
    if (!statusEl) return;
    switch (channel) {
      case 'checking': statusEl.textContent = '检查中…'; break;
      case 'available': statusEl.textContent = '发现新版本'; break;
      case 'not-available': statusEl.textContent = '已是最新'; break;
      case 'progress': statusEl.textContent = `下载中 ${Math.round((data.percent || 0))}%`; break;
      case 'downloaded':
        statusEl.textContent = '下载完成，点击重启安装';
        btn.onclick = () => window.shijianUpdater.install();
        break;
      case 'error':
        statusEl.textContent = data && data.message ? data.message : '更新失败';
        break;
    }
  });

  btn.addEventListener('click', async () => {
    statusEl.textContent = '检查中…';
    const result = await window.shijianUpdater.check();
    if (result && result.error === 'dev-mode') statusEl.textContent = '开发模式不支持自动更新';
    else if (result && result.error) statusEl.textContent = '更新服务未配置';
  });
}

/** 弹出解锁口令输入框，返回 Promise<bool>。成功解锁后 sessionCryptoKey 会被设置。 */
function showUnlockModal() {
  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal hidden';
    overlay.id = 'unlock-modal';
    overlay.innerHTML = `
      <div class="modal-box">
        <div class="modal-head">数据已加密</div>
        <p class="modal-desc">请输入解锁口令以加载本地数据。口令仅保存在当前会话，关闭窗口后需要重新输入。</p>
        <input id="unlock-pwd" class="text-input" type="password" autocomplete="current-password" placeholder="解锁口令">
        <div class="modal-foot">
          <button class="ghost-btn" id="unlock-cancel" type="button">放弃</button>
          <button class="primary-btn" id="unlock-ok" type="button">解锁</button>
        </div>
      </div>`;
    document.body.appendChild(overlay);
    overlay.classList.remove('hidden');
    const input = $('#unlock-pwd', overlay);
    setTimeout(() => input.focus(), 0);

    const meta = JSON.parse(localStorage.getItem(STORE_META));
    const done = (ok) => {
      overlay.remove();
      resolve(ok);
    };
    const tryUnlock = async () => {
      const pwd = input.value.trim();
      if (!pwd) { input.focus(); return; }
      try {
        const key = await cryptoUtils.deriveKey(pwd, meta.salt);
        // 试解密：用 session 里的密文 + 派生密钥解一次，成功即口令对
        const raw = localStorage.getItem(STORE_KEY);
        const dec = await cryptoUtils.decrypt(raw, key);
        if (dec === null) { toast('口令错误，请重试'); input.select(); return; }
        sessionCryptoKey = key;
        cryptoSalt = meta.salt;
        done(true);
      } catch (e) { toast('解锁失败'); done(false); }
    };
    $('#unlock-ok', overlay).addEventListener('click', tryUnlock);
    $('#unlock-cancel', overlay).addEventListener('click', () => done(false));
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') tryUnlock(); });
  });
}

/** 弹出"设置解锁口令"对话框（设置页触发） */
async function showSetPasswordModal() {
  if (cryptoUtils.isEncrypted() && sessionCryptoKey) {
    toast('当前已解锁，可直接使用');
    return;
  }
  const overlay = document.createElement('div');
  overlay.className = 'modal hidden';
  overlay.id = 'setpwd-modal';
  overlay.innerHTML = `
    <div class="modal-box">
      <div class="modal-head">设置解锁口令</div>
      <p class="modal-desc">设置后本地数据将用 AES-GCM 加密。口令丢失无法找回，需清除数据重新开始。</p>
      <input id="setpwd-p1" class="text-input" type="password" autocomplete="new-password" placeholder="设置口令（至少 6 位）">
      <input id="setpwd-p2" class="text-input" type="password" autocomplete="new-password" placeholder="再次输入确认">
      <div class="modal-foot">
        <button class="ghost-btn" id="setpwd-cancel" type="button">取消</button>
        <button class="primary-btn" id="setpwd-ok" type="button">确认加密</button>
      </div>
    </div>`;
  document.body.appendChild(overlay);
  overlay.classList.remove('hidden');
  const p1 = $('#setpwd-p1', overlay);
  const p2 = $('#setpwd-p2', overlay);
  setTimeout(() => p1.focus(), 0);

  const cleanup = () => overlay.remove();
  const confirmSet = async () => {
    const a = p1.value.trim();
    const b = p2.value.trim();
    if (a.length < 6) { toast('口令至少 6 位'); p1.focus(); return; }
    if (a !== b) { toast('两次输入不一致'); p2.select(); return; }
    try {
      const plain = localStorage.getItem(STORE_KEY) || 'null';
      const salt = cryptoUtils.generateSalt();
      const key = await cryptoUtils.deriveKey(a, salt);
      const enc = await cryptoUtils.encrypt(plain, key);
      cryptoUtils.setEncrypted(salt);
      localStorage.setItem(STORE_KEY, enc);
      sessionCryptoKey = key;
      cryptoSalt = salt;
      toast('已启用本地加密');
      cleanup();
    } catch (e) { toast('加密失败'); cleanup(); }
  };
  $('#setpwd-ok', overlay).addEventListener('click', confirmSet);
  $('#setpwd-cancel', overlay).addEventListener('click', cleanup);
  p2.addEventListener('keydown', (e) => { if (e.key === 'Enter') confirmSet(); });
}

/** 清除加密，恢复明文 */
function disableEncryption() {
  if (!cryptoUtils.isEncrypted()) { toast('当前未加密'); return; }
  if (!sessionCryptoKey) { toast('请先输入解锁口令'); return; }
  if (!confirm('确认清除本地加密？数据将恢复为明文存储（仍在本机）。')) return;
  // 解密一次写回明文
  const meta = JSON.parse(localStorage.getItem(STORE_META));
  cryptoUtils.decrypt(localStorage.getItem(STORE_KEY), sessionCryptoKey).then((dec) => {
    if (dec) {
      localStorage.setItem(STORE_KEY, dec);
      cryptoUtils.clearEncrypted();
      sessionCryptoKey = null;
      cryptoSalt = null;
      toast('已恢复明文存储');
    } else {
      toast('解密失败');
    }
  });
}

document.addEventListener('DOMContentLoaded', init);

/* ============ 主题色联动 ============ */
const THEME_TINTS = {
  warm:  { accent: '#c88c3a', accentSoft: '#fdf3e4',  bg: '#fff9f1' },
  green: { accent: '#2f7a52', accentSoft: '#e3f0ea',  bg: '#f0f7f3' },
  black: { accent: '#20242b', accentSoft: '#eef0f2',  bg: '#f7f8fa' },
  clay:  { accent: '#c06a3e', accentSoft: '#fce9df',  bg: '#fdf4ef' }
};

function applyThemeTint() {
  let key = 'warm';
  try {
    key = typeof activeIconKey !== 'undefined' ? activeIconKey : 'warm';
  } catch (_) {}
  const tint = THEME_TINTS[key] || THEME_TINTS.warm;
  const root = document.documentElement;
  root.style.setProperty('--accent', tint.accent);
  root.style.setProperty('--accent-soft', tint.accentSoft);
  root.style.setProperty('--theme-bg', tint.bg);
}

/* ============ 应用内快捷键处理 ============ */
function newTaskShortcut() {
  switchView('tasks');
  const input = $('#task-input');
  if (input) { input.focus(); input.select(); }
}

/* ============ 搜索浮层 ============ */
function toggleSearch() {
  const panel = $('#search-float');
  if (!panel) return;
  if (panel.classList.contains('hidden')) {
    panel.classList.remove('hidden');
    const input = $('#search-input');
    input.value = '';
    input.focus();
    renderSearchResults([]);
  } else {
    closeSearch();
  }
}
function closeSearch() {
  const panel = $('#search-float');
  if (panel && !panel.classList.contains('hidden')) {
    panel.classList.add('hidden');
    $('#search-input').value = '';
  }
}
function filterSearch(q) {
  q = (q || '').trim().toLowerCase();
  if (!q) { renderSearchResults([]); return; }
  const list = state.tasks.filter((t) => {
    if (t.title.toLowerCase().includes(q)) return true;
    if ((t.tags || []).some((x) => x.toLowerCase().includes(q))) return true;
    if (t.due && fmtDueFull(t.due).toLowerCase().includes(q)) return true;
    return false;
  }).slice(0, 30);
  renderSearchResults(list);
}
function renderSearchResults(list) {
  const box = $('#search-results');
  box.textContent = '';
  if (!box.parentElement.classList.contains('hidden')) {
    // 保持
  }
  if (list.length === 0) {
    box.appendChild(el('div', 'search-empty', '没有找到匹配的事项'));
    return;
  }
  list.forEach((t) => {
    const row = el('button', 'search-item');
    row.type = 'button';
    row.dataset.id = t.id;
    const tone = toneOf(t);
    row.appendChild(el('span', 'search-title' + (t.done ? ' done' : ''), t.title));
    row.appendChild(el('span', 'search-time', t.due ? fmtDueFull(t.due) : '无截止'));
    row.appendChild(el('span', 'search-prio tone-' + tone, PRIORITY_TEXT[t.priority || 'mid']));
    row.addEventListener('click', () => {
      closeSearch();
      switchView('tasks');
      currentFilter = 'all';
      syncFilters();
      renderTasks();
      toast('已定位到事项');
    });
    box.appendChild(row);
  });
}

/* ============ 批量操作 ============ */
let batchMode = false;
const batchSelected = new Set();

function toggleBatchAll() {
  if (state.tasks.length === 0) return;
  batchSelected.clear();
  state.tasks.forEach((t) => { if (!t.done) batchSelected.add(t.id); });
  renderTasks();
  updateBatchBar();
}
function exitBatchMode() {
  batchMode = false;
  batchSelected.clear();
  renderTasks();
  updateBatchBar();
}
function updateBatchBar() {
  const bar = $('#batch-bar');
  if (!bar) return;
  const count = batchSelected.size;
  $('#batch-count-num').textContent = String(count);
  bar.classList.toggle('hidden', !batchMode || count === 0);
}
function toggleTaskCheck(id) {
  if (!batchMode) return;
  if (batchSelected.has(id)) batchSelected.delete(id);
  else batchSelected.add(id);
  updateBatchBar();
  renderTasks();
}
function batchComplete(markDone) {
  if (batchSelected.size === 0) { toast('请先选择事项'); return; }
  const ids = Array.from(batchSelected);
  if (markDone) {
    state.tasks.forEach((t) => {
      if (ids.includes(t.id) && !t.done) {
        t.done = true;
        t.doneAt = Date.now();
      }
    });
    toast('已完成 ' + ids.length + ' 项');
  } else {
    state.tasks = state.tasks.filter((t) => !ids.includes(t.id));
    toast('已删除 ' + ids.length + ' 项');
  }
  batchSelected.clear();
  saveState();
  batchMode = false;
  renderTasks();
  updateBatchBar();
}

/* ============ 拖拽排序 ============ */
let dragId = null;
function onTaskDragStart(e) {
  const wrap = e.target.closest('.task-wrap');
  if (!wrap || !batchMode) { e.preventDefault(); return; }
  dragId = wrap.dataset.id;
  wrap.classList.add('dragging');
  e.dataTransfer.effectAllowed = 'move';
  e.dataTransfer.setData('text/plain', dragId);
}
function onTaskDragOver(e) {
  if (!dragId) return;
  e.preventDefault();
  e.dataTransfer.dropEffect = 'move';
  const wrap = e.target.closest('.task-wrap');
  if (!wrap || wrap.dataset.id === dragId) return;
  const rect = wrap.getBoundingClientRect();
  const before = e.clientY < rect.top + rect.height / 2;
  const list = document.getElementById('task-list');
  if (before) list.insertBefore(wrap, list.querySelector('.task-wrap.dragging'));
  else list.insertBefore(wrap, list.querySelector('.task-wrap.dragging').nextSibling);
}
function onTaskDrop(e) {
  e.preventDefault();
  const wrap = e.target.closest('.task-wrap');
  if (!wrap || !dragId || wrap.dataset.id === dragId) { dragId = null; return; }
  // 重建 DOM 顺序反映到 state.tasks
  const list = document.getElementById('task-list');
  const newOrder = Array.from(list.querySelectorAll('.task-wrap'))
    .map((w) => state.tasks.find((t) => t.id === w.dataset.id))
    .filter(Boolean);
  state.tasks = newOrder;
  dragId = null;
  saveState();
}
function onTaskDragEnd() {
  dragId = null;
  document.querySelectorAll('.task-wrap.dragging').forEach((n) => n.classList.remove('dragging'));
}

/* ============ 日历快速添加 ============ */
let calQuickDay = null;
function openCalQuickModal(day) {
  calQuickDay = day;
  const y = calState.view.getFullYear();
  const m = calState.view.getMonth();
  $('#cal-quick-date').textContent = y + '年' + (m + 1) + '月' + day + '日';
  $('#cal-quick-title').value = '';
  openModal('cal-quick-modal');
  setTimeout(() => $('#cal-quick-title').focus(), 0);
}
function addCalQuickTask() {
  const input = $('#cal-quick-title');
  const title = (input.value || '').trim();
  if (!title) { input.focus(); return; }
  const y = calState.view.getFullYear();
  const m = calState.view.getMonth();
  const today = new Date();
  const due = new Date(y, m, calQuickDay || 1, today.getHours(), Math.max(0, today.getMinutes()));
  state.tasks.unshift({
    id: uid(), title, due: toDateTimeValue(due),
    priority: 'mid', tags: [], repeat: 'none', subtasks: [],
    done: false, doneAt: 0, notified: false, createdAt: Date.now()
  });
  saveState();
  closeModal('cal-quick-modal');
  renderCalendar();
  renderCalTasks();
  renderTasks();
  toast('已添加到日历');
}

/* ============ 心流热力图 ============ */
function renderHeatmap() {
  const box = $('#heatmap-grid');
  if (!box) return;
  box.textContent = '';

  // 近 28 天每天 focus 模式的完成次数
  const counts = {};
  const logs = state.pomo && Array.isArray(state.pomo.logs) ? state.pomo.logs : [];
  logs.forEach((log) => {
    if (log.mode !== 'focus' && log.mode !== 'flow') return;
    const d = new Date(log.at || Date.now());
    const key = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
    counts[key] = (counts[key] || 0) + 1;
  });

  const days = [];
  for (let i = 27; i >= 0; i--) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const key = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
    days.push({ key, label: pad(d.getMonth() + 1) + '/' + pad(d.getDate()), count: counts[key] || 0 });
  }

  const maxCount = Math.max(1, ...days.map((d) => d.count));
  days.forEach((d) => {
    let level = 0;
    if (d.count >= maxCount * 0.75) level = 3;
    else if (d.count >= maxCount * 0.4) level = 2;
    else if (d.count > 0) level = 1;
    const cell = el('div', 'heatmap-cell level-' + level, d.count ? String(d.count) : '');
    cell.title = d.label + ' · 专注 ' + d.count + ' 次';
    box.appendChild(cell);
  });
}

/* ============ 今日概览视图 ============ */
function renderToday() {
  const today = new Date();
  const dueToday = state.tasks.filter((t) => t.due && !t.done && sameDay(new Date(t.due), today))
    .sort((a, b) => new Date(a.due).getTime() - new Date(b.due).getTime());

  // 本周到期：今天起 7 天内
  const weekEnd = new Date();
  weekEnd.setDate(weekEnd.getDate() + 7);
  const dueWeek = state.tasks.filter((t) => {
    if (!t.due || t.done) return false;
    const at = new Date(t.due);
    return at > today && at <= weekEnd;
  }).sort((a, b) => new Date(a.due).getTime() - new Date(b.due).getTime());

  $('#today-due-count').textContent = String(dueToday.length);
  $('#week-due-count').textContent = String(dueWeek.length);

  const totalDone = state.tasks.filter((t) => t.done).length;
  const totalFocus = state.pomo && state.pomo.date === todayKey() ? state.pomo.count : 0;
  const totalRemaining = state.tasks.filter((t) => !t.done).length;

  $('#today-summary').textContent =
    '今天 ' + pad(today.getMonth() + 1) + '月' + pad(today.getDate()) + '日 · ' +
    '本周还剩 ' + totalRemaining + ' 件事，今日已专注 ' + totalFocus + ' 次';

  const statBox = $('#stat-cards');
  statBox.textContent = '';
  statBox.appendChild(buildStatCard('已完成', String(totalDone), '#2f7a52'));
  statBox.appendChild(buildStatCard('今日专注', String(totalFocus), '#c06a3e'));
  statBox.appendChild(buildStatCard('待处理', String(totalRemaining), '#20242b'));
  statBox.appendChild(buildStatCard('本周到期', String(dueWeek.length), '#c88c3a'));

  renderTaskListInBox('#today-due-list', dueToday);
  renderTaskListInBox('#week-due-list', dueWeek);
}

function buildStatCard(label, value, color) {
  const card = el('div', 'stat-card');
  card.appendChild(el('div', 'stat-value', value));
  card.appendChild(el('div', 'stat-label', label));
  card.style.setProperty('--card-color', color);
  return card;
}

function renderTaskListInBox(selector, list) {
  const box = document.querySelector(selector);
  if (!box) return;
  box.textContent = '';
  if (list.length === 0) {
    box.appendChild(el('div', 'empty', '暂无事'));
    return;
  }
  list.forEach((t) => box.appendChild(buildTaskItem(t, { compact: true })));
}

/* ============ Service Worker ============ */
// PWA：仅在 http(s) 下注册 Service Worker（Electron 的 file:// 无需注册）
if ('serviceWorker' in navigator && location.protocol.indexOf('http') === 0) {
  // 新版本 Service Worker 接管后自动刷新一次，避免继续显示旧页面
  const hadController = !!navigator.serviceWorker.controller;
  let refreshed = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!hadController || refreshed) return;
    refreshed = true;
    location.reload();
  });

  window.addEventListener('load', () => {
    navigator.serviceWorker
      .register('sw.js', { updateViaCache: 'none' })
      .then((reg) => reg.update().catch(() => {}))
      .catch(() => {});
  });
}
