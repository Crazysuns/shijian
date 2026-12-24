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
    const salt = b64ToBytes(saltB64);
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
    return bytesToB64(iv) + '.' + bytesToB64(new Uint8Array(ct));
  },
  async decrypt(payload, key) {
    try {
      const [ivB64, ctB64] = payload.split('.');
      if (!ivB64 || !ctB64) return null;
      const iv = b64ToBytes(ivB64);
      const ct = b64ToBytes(ctB64);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
      return new TextDecoder().decode(pt);
    } catch (e) {
      return null;
    }
  },
  generateSalt() {
    return bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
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

// 分块转换，避免大数组展开导致栈溢出（加密后的数据可能超过 1MB）
function bytesToB64(bytes) {
  let bin = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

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
    tagOptions: DEFAULT_TAGS.slice(),
    taskOrderManual: false,
    home: null,
    recall: { items: [], folders: [], activeFolderId: 'all' }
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
      tagOptions,
      taskOrderManual: data.taskOrderManual === true,
      home: normalizeHome(data.home),
      recall: normalizeRecallStore(data.recall)
    };
  } catch (err) {
    state = empty;
  }
}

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
  home: { title: '首页', sub: '时间为简，重要为先' },
  tasks: { title: '待办事项', sub: '把时间留给重要的事' },
  quadrant: { title: '神奇象限', sub: '要事第一：重点经营重要不紧急的第二象限' },
  today: { title: '今日概览', sub: '集中看清今天和本周要做的事' },
  recall: { title: '难忘今消', sub: '按艾宾浩斯曲线记住每一个知识点' },
  calendar: { title: '日历视图', sub: '按天查看任务分布' },
  countdown: { title: '此间限定', sub: '记住重要的日子' },
  focus: { title: '心流状态', sub: '一次只做一件事' },
  settings: { title: '设置', sub: '' }
};

let currentView = 'home';

function switchView(view) {
  currentView = view;
  // 首页使用奶油纸底色
  document.body.classList.toggle('home-bg', view === 'home');
  // 日历视图：锁定视口高度，改为内容区内部滚动
  document.body.classList.toggle('cal-active', view === 'calendar');
  $$('.nav-item').forEach((btn) => btn.classList.toggle('active', btn.dataset.view === view));
  const views = ['home', 'tasks', 'quadrant', 'today', 'recall', 'calendar', 'countdown', 'focus', 'settings'];
  // 旧缓存页面可能缺少新板块：直接重载，避免全部隐藏后白屏
  if (!$('#view-' + view)) {
    location.reload();
    return;
  }
  views.forEach((name) => {
    const section = $('#view-' + name);
    if (section) section.classList.toggle('hidden', name !== view);
  });
  const meta = VIEW_META[view] || { title: '时简', sub: '' };
  $('#view-title').textContent = meta.title;
  $('#view-sub').textContent = meta.sub;
  if (view === 'home') renderHome();
  if (view === 'tasks') {
    currentFilter = 'today';
    syncFilters();
    renderTasks();
  }
  if (view === 'today') renderToday();
  if (view === 'quadrant') renderQuadrant();
  if (view === 'recall') renderRecall();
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

/* ============ 日历配色：按标签哈希分配马卡龙五色 ============
 * 对齐滴答清单「按清单/分类着色」的视觉语言：同一标签恒定同色。
 * 与 toneOf（按紧迫度着色，服务于待办列表）互不干扰。
 * 完成任务保留分类色（删除线表达完成态），无标签时退回标题哈希，
 * 避免所有任务挤成同一种颜色。
 */
const CAL_TONES = ['blue', 'pink', 'green', 'yellow', 'purple'];
function calToneOf(task) {
  if (!task) return 'blue';
  const seed = (task.tags && task.tags[0]) || task.title || '';
  if (!seed) return 'blue';
  let h = 0;
  for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  return CAL_TONES[h % CAL_TONES.length];
}

/* ============ 阅读进度 ============
 * 任务可选 pageGoal（页数目标）/ pageRead（已读页数）。
 * 旧数据没有这两个字段时视为不追踪阅读进度，保持原有展示。
 */
function pageStats(task) {
  const goal = Math.floor(Number(task && task.pageGoal));
  if (!(goal > 0)) return null;
  const read = Math.max(0, Math.min(goal, Math.floor(Number(task.pageRead)) || 0));
  return { goal, read, pct: Math.round((read / goal) * 100) };
}

const READING_TAG = '阅读';

// 只有编了「阅读」标签（或已经设过页数目标）的任务才需要页数设置
function isReadingTask(task) {
  if (!task) return false;
  if ((task.tags || []).includes(READING_TAG)) return true;
  return !!pageStats(task);
}

// 倒计时卡片上的进度文案：「还剩 4 天 · 已读 29%」
function cdPageText(item, pct) {
  const target = cdTargetDate(item);
  const days = target
    ? Math.ceil((startOfDay(target) - startOfDay(new Date())) / 86400000)
    : 0;
  const dayText = days > 0 ? '还剩 ' + days + ' 天'
    : days === 0 ? '就是今天'
    : '已过 ' + Math.abs(days) + ' 天';
  return dayText + ' · 已读 ' + pct + '%';
}

// 就地更新所有进度条（任务行 / 今日概览 / 倒计时卡片），避免整列表重渲染
function paintPageProgress(taskId) {
  const task = state.tasks.find((t) => t.id === taskId);
  const stats = task ? pageStats(task) : null;
  if (!stats) return;
  $$('[data-page-progress="' + taskId + '"]').forEach((node) => {
    const fill = node.querySelector('.page-bar-fill');
    if (fill) fill.style.width = stats.pct + '%';
    const text = node.querySelector('.page-bar-text');
    if (!text) return;
    if (node.classList.contains('cd-progress')) {
      const cd = state.countdowns.find((c) => c.id === node.dataset.cdId);
      text.textContent = cdPageText(cd || {}, stats.pct);
    } else {
      text.textContent = stats.read + ' / ' + stats.goal + ' 页 · ' + stats.pct + '%';
    }
  });
}

function buildPageBar(task) {
  const stats = pageStats(task);
  if (!stats) return null;
  const bar = el('span', 'page-bar');
  const fill = el('span', 'page-bar-fill');
  fill.style.width = stats.pct + '%';
  bar.appendChild(fill);

  const row = el('button', 'task-progress');
  row.type = 'button';
  row.dataset.pageProgress = task.id;
  row.title = '点击记录阅读进度';
  row.append(bar, el('span', 'page-bar-text',
    stats.read + ' / ' + stats.goal + ' 页 · ' + stats.pct + '%'));
  return row;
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

  // 用户手动拖拽排序过：完全尊重其顺序，不再自动排序
  if (state.taskOrderManual) return list;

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

  // 阅读进度：仅设置了页数目标的任务显示
  const pageBar = buildPageBar(task);
  if (pageBar) body.appendChild(pageBar);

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

  // 阅读进度：仅「阅读」标签的任务才显示总页数设置
  if (isReadingTask(task)) {
    const stats = pageStats(task);
    const pageRow = el('div', 'page-edit');
    pageRow.appendChild(el('span', 'tag-edit-label', '阅读：总页数'));

    const goalInput = el('input', 'page-goal-input');
    goalInput.type = 'text';
    goalInput.inputMode = 'numeric';
    goalInput.maxLength = 6;
    goalInput.value = stats ? String(stats.goal) : '';
    goalInput.placeholder = '不设置';
    goalInput.setAttribute('aria-label', '阅读总页数');
    pageRow.appendChild(goalInput);

    pageRow.appendChild(el('span', 'tag-edit-label', '页'));
    if (stats) pageRow.appendChild(el('span', 'page-edit-hint', '已读 ' + stats.read + ' 页'));
    panel.appendChild(pageRow);
  }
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

  let due = isoOf($('#task-due'));
  if (due && new Date(due).getTime() < Date.now() - 60000) {
    setIso($('#task-due'), defaultDueValue());
    toast('提醒时间已重置为当前时间');
    $('#task-due').focus();
    return;
  }

  // 指定日期重复：至少要选一天；未设截止时间时用第一个选定日期
  const repeat = $('#task-repeat').value;
  let repeatDates = [];
  if (repeat === 'custom') {
    repeatDates = pendingRepeatDates.slice().sort();
    if (!repeatDates.length) {
      toast('请先在「重复日期」里选几天');
      renderRepeatDates();
      return;
    }
    // 截止日不在所选日期内时，用第一个选定日期（沿用输入框里的时分）
    const baseTime = due ? new Date(due) : null;
    const dueKey = baseTime && !isNaN(baseTime.getTime()) ? rdKey(baseTime) : '';
    if (!dueKey || !repeatDates.includes(dueKey)) {
      const hh = baseTime && !isNaN(baseTime.getTime())
        ? pad(baseTime.getHours()) + ':' + pad(baseTime.getMinutes())
        : '09:00';
      due = repeatDates[0] + 'T' + hh;
    }
  }

  const task = {
    id: uid(),
    title,
    due,
    priority: $('#task-priority').value,
    tags: pendingTags.slice(),
    repeat,
    subtasks: [],
    done: false,
    doneAt: 0,
    notified: false,
    createdAt: Date.now()
  };
  if (repeat === 'custom') task.repeatDates = repeatDates;
  state.tasks.unshift(task);

  input.value = '';
  setIso($('#task-due'), '');
  pendingTags = [];
  renderPendingTags();
  if (repeat === 'custom') {
    resetRepeatDates();
    $('#task-repeat').value = 'none';
    toggleRepeatDatesRow();
  }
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

const REPEAT_TEXT = {
  daily: '每天', weekly: '每周', monthly: '每月', yearly: '每年', custom: '指定日期'
};

/* ============ 指定日期重复 ============ */
let pendingRepeatDates = [];
const rdState = { view: null };

function rdKey(d) {
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}

function rdKeyToDate(key) {
  const parts = key.split('-').map(Number);
  return new Date(parts[0], parts[1] - 1, parts[2]);
}

function renderRepeatDates() {
  const grid = $('#rd-grid');
  if (!grid) return;
  if (!rdState.view) {
    const now = new Date();
    rdState.view = new Date(now.getFullYear(), now.getMonth(), 1);
  }
  const y = rdState.view.getFullYear();
  const m = rdState.view.getMonth();
  $('#rd-month').textContent = y + '年' + (m + 1) + '月';
  $('#rd-count').textContent = '已选 ' + pendingRepeatDates.length + ' 天';

  grid.textContent = '';
  const first = new Date(y, m, 1);
  const offset = (first.getDay() + 6) % 7;
  for (let i = 0; i < offset; i++) grid.appendChild(el('div', 'rd-blank'));

  const days = new Date(y, m + 1, 0).getDate();
  const today = new Date();
  for (let d = 1; d <= days; d++) {
    const date = new Date(y, m, d);
    const key = rdKey(date);
    const cell = el('button', 'rd-day', String(d));
    cell.type = 'button';
    cell.dataset.key = key;
    if (date.getDay() === 0 || date.getDay() === 6) cell.classList.add('weekend');
    if (startOfDay(date).getTime() === startOfDay(today).getTime()) cell.classList.add('today');
    if (startOfDay(date).getTime() < startOfDay(today).getTime()) cell.classList.add('past');
    if (pendingRepeatDates.includes(key)) cell.classList.add('sel');
    grid.appendChild(cell);
  }
}

function resetRepeatDates() {
  pendingRepeatDates = [];
  rdState.view = null;
  renderRepeatDates();
}

// 只有频率选「指定日期」时才展开多选日历
function toggleRepeatDatesRow() {
  const row = $('#repeat-dates-row');
  const select = $('#task-repeat');
  if (!row || !select) return;
  const on = select.value === 'custom';
  row.classList.toggle('hidden', !on);
  if (on) {
    if (!rdState.view) rdState.view = new Date();
    renderRepeatDates();
  }
}

// 指定日期重复：找到当前截止日之后的下一个选定日期
function nextCustomDue(task) {
  const dates = (task.repeatDates || []).slice().sort();
  if (!dates.length) return null;
  const base = task.due ? new Date(task.due) : new Date();
  if (isNaN(base.getTime())) return null;
  const baseKey = rdKey(base);
  const nextKey = dates.find((k) => k > baseKey);
  if (!nextKey) return null;
  const d = rdKeyToDate(nextKey);
  d.setHours(base.getHours(), base.getMinutes(), 0, 0);
  return d;
}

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
  let next;
  if (task.repeat === 'custom') {
    next = nextCustomDue(task);
    // 选定的日期已用完：不再生成
    if (!next) return;
  } else {
    const base = task.due ? new Date(task.due) : new Date();
    next = addPeriod(base, task.repeat);
    let guard = 0;
    while (next.getTime() <= Date.now() && guard++ < 500) next = addPeriod(next, task.repeat);
  }
  const copy = {
    ...task,
    id: uid(),
    due: toDateTimeValue(next),
    done: false,
    doneAt: 0,
    notified: false,
    createdAt: Date.now(),
    spawnedFrom: task.id,
    pageRead: 0,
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
    // 难忘今消：完成复习待办即视为完成一次复习，安排下一节点
    if (task.recallId) recallAdvanceFromTask(task);
  } else {
    task.done = false;
    task.doneAt = 0;
    // 撤销完成时，回收刚生成且仍未处理的下一次任务
    if (task.spawnedId) {
      state.tasks = state.tasks.filter((t) => t.id !== task.spawnedId || t.done);
      task.spawnedId = null;
    }
    if (task.recallId) recallUndoTask(task);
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

/* ============ 阅读进度弹层 ============ */
let pagePopTaskId = null;

function ensurePagePop() {
  if ($('#page-pop')) return;

  const pop = el('div', 'page-pop hidden');
  pop.id = 'page-pop';
  pop.innerHTML =
    '<div class="page-pop-head">阅读进度</div>' +
    '<div class="page-pop-line">读到第' +
      '<input id="page-pop-input" class="page-pop-input" type="text" inputmode="numeric" ' +
      'maxlength="6" autocomplete="off" aria-label="读到第几页">页</div>' +
    '<div class="page-pop-quick">' +
      '<button type="button" data-step="10">+10</button>' +
      '<button type="button" data-step="30">+30</button>' +
      '<button type="button" data-step="50">+50</button>' +
    '</div>' +
    '<div class="page-pop-foot">' +
      '<span id="page-pop-hint"></span>' +
      '<button type="button" class="page-pop-ok" data-act="close">完成</button>' +
    '</div>';
  document.body.appendChild(pop);

  pop.addEventListener('click', (e) => {
    const task = state.tasks.find((t) => t.id === pagePopTaskId);
    if (!task) return;

    const quick = e.target.closest('[data-step]');
    if (quick) {
      const stats = pageStats(task);
      if (!stats) return;
      // 累加并卡在总页数，超过即 100%
      const next = Math.min(stats.goal, stats.read + Number(quick.dataset.step));
      setPageRead(task.id, next);
      $('#page-pop-input').value = String(next);
      return;
    }
    if (e.target.closest('[data-act="close"]')) closePagePop();
  });

  const input = $('#page-pop-input');
  input.addEventListener('input', () => {
    const task = state.tasks.find((t) => t.id === pagePopTaskId);
    if (!task) return;
    const digits = input.value.replace(/\D/g, '').slice(0, 6);
    if (digits !== input.value) input.value = digits;
    if (!digits) return; // 清空时保留原值，避免中途输入被重置
    setPageRead(task.id, Number(digits));
  });
  // 回车 / 失焦时回写实际值（超出总数会被卡在最后页）
  input.addEventListener('change', () => {
    const task = state.tasks.find((t) => t.id === pagePopTaskId);
    const stats = pageStats(task);
    if (stats) input.value = String(stats.read);
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') input.blur();
  });

  // 点击弹层外关闭
  document.addEventListener('click', (e) => {
    if (pop.classList.contains('hidden')) return;
    if (e.target.closest('#page-pop') || e.target.closest('.task-progress')) return;
    closePagePop();
  });
  window.addEventListener('resize', closePagePop);
}

function setPageRead(taskId, value) {
  const task = state.tasks.find((t) => t.id === taskId);
  const stats = pageStats(task);
  if (!stats) return;
  const next = Math.max(0, Math.min(stats.goal, Math.floor(Number(value) || 0)));
  if (task.pageRead === next) return;
  task.pageRead = next;
  saveState();
  paintPageProgress(task.id);
}

// 设置总页数；清空后删除字段，任务恢复为不追踪阅读
function setPageGoal(taskId, raw) {
  const task = state.tasks.find((t) => t.id === taskId);
  if (!task) return;
  const goal = Math.max(0, parseInt(raw, 10) || 0);

  if (!goal) {
    delete task.pageGoal;
    delete task.pageRead;
    saveState();
    renderTasks();
    return;
  }

  task.pageGoal = goal;
  task.pageRead = Math.max(
    0,
    Math.min(goal, Math.floor(Number(task.pageRead)) || 0)
  );
  saveState();
  renderTasks();
}

function openPagePop(taskId, anchor) {
  const task = state.tasks.find((t) => t.id === taskId);
  const stats = pageStats(task);
  if (!stats || !anchor) return;

  ensurePagePop();
  pagePopTaskId = taskId;
  const pop = $('#page-pop');
  const input = $('#page-pop-input');
  input.value = String(stats.read);
  $('#page-pop-hint').textContent = '共 ' + stats.goal + ' 页';
  pop.classList.remove('hidden');

  const rect = anchor.getBoundingClientRect();
  const pw = pop.offsetWidth;
  const ph = pop.offsetHeight;
  const left = Math.min(Math.max(8, rect.left), window.innerWidth - pw - 8);
  let top = rect.bottom + 8;
  if (top + ph > window.innerHeight - 8) top = Math.max(8, rect.top - ph - 8);
  pop.style.left = left + 'px';
  pop.style.top = top + 'px';

  requestAnimationFrame(() => {
    input.focus();
    input.select();
  });
}

function closePagePop() {
  const pop = $('#page-pop');
  if (pop) pop.classList.add('hidden');
  pagePopTaskId = null;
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

    // 关联阅读任务后，卡片底部显示同一条细进度条
    const linked = item.taskId ? state.tasks.find((t) => t.id === item.taskId) : null;
    const linkedStats = linked ? pageStats(linked) : null;
    if (linkedStats) {
      const prog = el('div', 'cd-progress');
      prog.dataset.pageProgress = linked.id;
      prog.dataset.cdId = item.id;
      const bar = el('span', 'page-bar');
      const fill = el('span', 'page-bar-fill');
      fill.style.width = linkedStats.pct + '%';
      bar.appendChild(fill);
      prog.append(bar, el('span', 'page-bar-text', cdPageText(item, linkedStats.pct)));
      card.appendChild(prog);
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
  // 只在倒计时视图可见时逐秒更新，切回来时 renderCountdowns 会整体重建
  if (currentView !== 'countdown') return;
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
      '<label class="cd-field"><span>关联</span>' +
        '<select id="cd-edit-task" class="select" aria-label="关联阅读任务"></select></label>' +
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
  fillCdTaskOptions(item.taskId);
  $('#cd-editor').classList.remove('hidden');
  requestAnimationFrame(() => $('#cd-edit-title').focus());
}

// 只列出带页数目标的任务，关联后卡片才能显示进度
function fillCdTaskOptions(selectedId) {
  const sel = $('#cd-edit-task');
  if (!sel) return;
  sel.textContent = '';
  const blank = el('option', '', '不关联');
  blank.value = '';
  sel.appendChild(blank);

  const list = state.tasks.filter((t) => pageStats(t));
  list.forEach((t) => {
    const opt = el('option', '', t.title);
    opt.value = t.id;
    sel.appendChild(opt);
  });
  sel.value = selectedId && list.some((t) => t.id === selectedId) ? selectedId : '';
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
  item.taskId = ($('#cd-edit-task') && $('#cd-edit-task').value) || '';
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

// 调整专注时长（滴答风格：±1 分钟），运行中同步推迟结束时刻
function adjustPomo(deltaSeconds) {
  const min = 60;
  const nextRemain = pomo.remain + deltaSeconds;
  if (nextRemain < min) return;
  pomo.remain = nextRemain;
  pomo.total = Math.max(pomo.total + deltaSeconds, min);
  if (pomo.running) pomo.endAt += deltaSeconds * 1000;
  paintPomo();
}

function fmtClock(ts) {
  const d = new Date(ts);
  return pad(d.getHours()) + ':' + pad(d.getMinutes());
}

function paintPomo() {
  const minutes = Math.floor(pomo.remain / 60);
  const seconds = pomo.remain % 60;
  const text = pad(minutes) + ':' + pad(seconds);

  $('#pomo-time').textContent = text;

  // 时间段：开始时刻 → 按当前剩余推算的结束时刻
  const startTs = pomo.startedAt || (pomo.running ? pomo.endAt - pomo.remain * 1000 : Date.now());
  const endTs = pomo.running ? pomo.endAt : Date.now() + pomo.remain * 1000;
  $('#pomo-range').textContent = fmtClock(startTs) + ' - ' + fmtClock(endTs);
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
        : DEFAULT_TAGS.slice(),
      home: normalizeHome(data.home),
      recall: normalizeRecallStore(data.recall)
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

  // 首页：撕历模式切换 + 照片墙操作
  $('#tear-mode').addEventListener('click', (e) => {
    const btn = e.target.closest('.tear-mode-btn');
    if (!btn || !state.home) return;
    const home = state.home;
    if (home.mode === btn.dataset.mode) return;
    home.mode = btn.dataset.mode;
    saveState();
    syncTearModeUI();
    if (home.mode === 'auto') homeDayTick();
    toast(home.mode === 'auto' ? '已切换为自动撕历，每日零点自动撕去旧页' : '已切换为手撕日历');
  });
  $('#home-wall').addEventListener('click', (e) => {
    if (suppressWallClick) { suppressWallClick = false; return; }
    const del = e.target.closest('.card-del');
    if (del) { deleteWallCard(del.dataset.id); return; }
    const slot = e.target.closest('.wall-photo-slot');
    if (slot) {
      wallPhotoTarget = null;
      wallPhotoSlotSeed = slot.dataset.seed || '';
      wallPhotoSlotEl = slot;
      $('#wall-photo-input').click();
      return;
    }
    const photoCard = e.target.closest('.wall-photo-card');
    if (photoCard && photoCard.dataset.id) {
      wallPhotoTarget = photoCard.dataset.id;
      wallPhotoSlotSeed = null;
      wallPhotoSlotEl = null;
      $('#wall-photo-input').click();
      return;
    }
    const taskCard = e.target.closest('.mini-cal');
    if (taskCard) { switchView('tasks'); return; }
    const add = e.target.closest('.wall-add-card');
    if (add) openWallCardModal();
  });

  // 阻止浏览器对图片的原生拖拽，否则会抢走指针事件导致卡片拖不动
  $('#home-wall').addEventListener('dragstart', (e) => e.preventDefault());

  // 首页小卡片：按住拖动到任意位置，位置随卡片保存
  $('#home-wall').addEventListener('pointerdown', (e) => {
    if (e.button !== 0 && e.pointerType === 'mouse') return;
    const cardEl = e.target.closest('.wall-card');
    if (!cardEl) return;
    if (cardEl.classList.contains('wall-photo-slot') || cardEl.classList.contains('mini-cal')) return;
    if (e.target.closest('.card-del')) return;
    const id = cardEl.dataset.id;
    if (!id || !state.home) return;
    const card = state.home.cards.find((c) => c.id === id);
    if (!card) return;

    // 量出无偏移时的自然位置，拖动时用于边界约束
    const savedTranslate = cardEl.style.translate;
    cardEl.style.translate = '';
    const natural = cardEl.getBoundingClientRect();
    cardEl.style.translate = savedTranslate;

    // 自由摆放的卡片延续当前 translate；其它卡片使用已保存的微调偏移
    let baseX = Number(card.dx) || 0;
    let baseY = Number(card.dy) || 0;
    if (card.free) {
      const m = /(-?[\d.]+)px\s+(-?[\d.]+)px/.exec(savedTranslate || '');
      baseX = m ? parseFloat(m[1]) : 0;
      baseY = m ? parseFloat(m[2]) : 0;
    }

    wallCardDrag = {
      card,
      el: cardEl,
      startX: e.clientX,
      startY: e.clientY,
      baseX,
      baseY,
      curX: Number(card.dx) || 0,
      curY: Number(card.dy) || 0,
      natural,
      moved: false
    };
    cardEl.classList.add('wall-dragging');
    if (cardEl.setPointerCapture) cardEl.setPointerCapture(e.pointerId);
  });

  document.addEventListener('pointermove', (e) => {
    const drag = wallCardDrag;
    if (!drag) return;
    const dx = e.clientX - drag.startX;
    const dy = e.clientY - drag.startY;
    if (!drag.moved && Math.hypot(dx, dy) < 5) return;
    drag.moved = true;

    const wall = $('#home-wall');
    if (!wall) return;
    const wr = wall.getBoundingClientRect();
    let x = drag.baseX + dx;
    let y = drag.baseY + dy;
    x = Math.max(wr.left + 8 - drag.natural.left, Math.min(x, wr.right - 8 - (drag.natural.left + drag.natural.width)));
    y = Math.max(wr.top + 8 - drag.natural.top, Math.min(y, wr.bottom - 8 - (drag.natural.top + drag.natural.height)));
    drag.curX = x;
    drag.curY = y;
    drag.el.style.translate = Math.round(x) + 'px ' + Math.round(y) + 'px';
  });

  const endWallDrag = () => {
    const drag = wallCardDrag;
    if (!drag) return;
    wallCardDrag = null;
    drag.el.classList.remove('wall-dragging');
    if (!drag.moved) return;

    const wall = $('#home-wall');
    if (wall) {
      const wr = wall.getBoundingClientRect();
      // 量位置时临时去掉倾斜/随机位移，避免把装饰偏移写进保存坐标
      const savedTf = drag.el.style.transform;
      drag.el.style.transform = 'none';
      const r = drag.el.getBoundingClientRect();
      drag.el.style.transform = savedTf;
      // 拖动过就改为自由摆放，记下相对墙面的绝对坐标
      drag.card.free = true;
      drag.card.fx = Math.round(r.left - wr.left);
      drag.card.fy = Math.round(r.top - wr.top);
      delete drag.card.dx;
      delete drag.card.dy;
      saveState();
    }
    suppressWallClick = true;
    setTimeout(() => { suppressWallClick = false; }, 80);
  };
  document.addEventListener('pointerup', endWallDrag);
  document.addEventListener('pointercancel', endWallDrag);

  $('#btn-wall-add').addEventListener('click', openWallCardModal);  $('#btn-wall-shuffle').addEventListener('click', reshuffleWall);
  $('#wall-card-cancel').addEventListener('click', closeWallCardModal);
  $('#btn-wall-photo').addEventListener('click', () => {
    // 直接打开选图：贴上即成为照片卡
    wallPhotoTarget = null;
    wallPhotoSlotSeed = null;
    wallPhotoSlotEl = null;
    closeModal('wall-card-modal');
    $('#wall-photo-input').click();
  });
  $('#btn-wall-note').addEventListener('click', () => {
    $('#wall-note-text').classList.remove('hidden');
    $('#wall-note-text').focus();
  });
  $('#wall-photo-input').addEventListener('change', onWallPhotoPick);
  $('#wall-card-ok').addEventListener('click', confirmWallCard);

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
    closePagePop();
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

    // 点击页数进度条：打开阅读进度弹层（不触发展开/收起）
    const progress = e.target.closest('.task-progress');
    if (progress) {
      openPagePop(id, progress);
      return;
    }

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
    if (e.target.classList.contains('page-goal-input')) {
      const wrap = e.target.closest('.task-wrap');
      if (wrap) setPageGoal(wrap.dataset.id, e.target.value);
      return;
    }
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
      return;
    }
    if (e.target.classList.contains('page-goal-input')) {
      e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
      e.target.blur();
    }
  });

  // 神奇象限：顶部输入区添加任务
  const quadAdd = () => {
    const input = $('#quad-input');
    if (!input) return;
    addQuadTask(Number($('#quad-zone').value), input.value);
    input.value = '';
    input.focus();
  };
  $('#quad-add').addEventListener('click', quadAdd);
  $('#quad-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') quadAdd();
  });

  const tagBar = $('#tag-bar');
  if (tagBar) tagBar.addEventListener('click', (e) => {
    const chip = e.target.closest('.tag-filter');
    if (chip) toggleTagFilter(chip.dataset.tag);
  });

  // 日历
  $('#cal-prev').addEventListener('click', () => calShift(-1));
  $('#cal-next').addEventListener('click', () => calShift(1));
  $('#cal-today').addEventListener('click', calGotoToday);

  // 视图切换：底部胶囊栏 + 顶部下拉菜单，统一走 setCalMode
  $('#cal-modes').addEventListener('click', (e) => {
    const btn = e.target.closest('.cal-mode');
    if (btn) setCalMode(btn.dataset.mode);
  });

  const modeMenu = $('#cal-mode-menu');
  if (modeMenu) {
    modeMenu.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-cal-mode]');
      if (!btn) return;
      setCalMode(btn.dataset.calMode);
      modeMenu.classList.add('hidden');
    });
    const toggle = $('#cal-mode-toggle');
    toggle.addEventListener('click', (e) => {
      e.stopPropagation();
      modeMenu.classList.toggle('hidden');
    });
    document.addEventListener('click', (e) => {
      if (!modeMenu.classList.contains('hidden') && !modeMenu.contains(e.target) && e.target !== toggle) {
        modeMenu.classList.add('hidden');
      }
    });
  }

  const calAdd = $('#cal-add');
  if (calAdd) calAdd.addEventListener('click', () => openCalQuickModal(calAnchorDate()));
  const calVbAdd = $('#cal-vb-add');
  if (calVbAdd) calVbAdd.addEventListener('click', () => openCalQuickModal(calAnchorDate()));
  const calMore = $('#cal-more');
  if (calMore) calMore.addEventListener('click', () => {
    if (modeMenu) modeMenu.classList.toggle('hidden');
  });

  $('#cal-zoom-in').addEventListener('click', () => calZoom(12));
  $('#cal-zoom-out').addEventListener('click', () => calZoom(-12));

  const calBody = $('#cal-body');
  calBody.addEventListener('click', (e) => {
    const yearDay = e.target.closest('.cy-day');
    if (yearDay && yearDay.dataset.date) {
      const d = parseDateKey(yearDay.dataset.date);
      calState.mode = 'day';
      calState.cursor = d;
      calState.view = new Date(d.getFullYear(), d.getMonth(), 1);
      calState.selected = d.getDate();
      renderCalendar();
      return;
    }
    const check = e.target.closest('.cal-chip-check');
    if (check) {
      const chip = check.closest('.cal-chip');
      if (chip) {
        toggleTask(chip.dataset.id);
        renderCalendar();
      }
      return;
    }

    const chip = e.target.closest('.cal-chip');
    if (chip) {
      openTaskFromCalendar(chip.dataset.id);
      return;
    }

    const more = e.target.closest('.cal-more');
    if (more) {
      const d = parseDateKey(more.dataset.date);
      calState.mode = 'day';
      calState.cursor = d;
      calState.view = new Date(d.getFullYear(), d.getMonth(), 1);
      calState.selected = d.getDate();
      renderCalendar();
      return;
    }

    const dayhead = e.target.closest('.cal-tv-dayhead');
    if (dayhead) {
      const d = parseDateKey(dayhead.dataset.date);
      calState.mode = 'day';
      calState.cursor = d;
      calState.view = new Date(d.getFullYear(), d.getMonth(), 1);
      calState.selected = d.getDate();
      renderCalendar();
      return;
    }

    const cell = e.target.closest('.cal-day');
    if (cell) {
      // 只更新选中态，不重建网格，否则双击的第二下会落在新节点上而失效
      calState.selected = Number(cell.dataset.day);
      document.querySelectorAll('#cal-grid .cal-day.sel').forEach((n) => n.classList.remove('sel'));
      cell.classList.add('sel');
      renderCalTasks();
      return;
    }

    const slot = e.target.closest('.cal-slot');
    if (slot) {
      openCalQuickModal(parseDateKey(slot.dataset.date), slot.dataset.time);
    }
  });

  calBody.addEventListener('dblclick', (e) => {
    const cell = e.target.closest('.cal-day');
    if (!cell) return;
    openCalQuickModal(parseDateKey(cell.dataset.date));
  });

  // 拖拽任务条改期：拖到日期格 / 日期列头 / 时间格
  calBody.addEventListener('dragstart', (e) => {
    const chip = e.target.closest('.cal-chip');
    if (!chip) return;
    calDragTaskId = chip.dataset.id;
    chip.classList.add('dragging');
    try {
      e.dataTransfer.setData('text/plain', chip.dataset.id);
      e.dataTransfer.effectAllowed = 'move';
    } catch (err) { /* 忽略 */ }
  });
  calBody.addEventListener('dragend', () => {
    calDragTaskId = null;
    document.querySelectorAll('.cal-chip.dragging').forEach((n) => n.classList.remove('dragging'));
    document.querySelectorAll('.cal-drop-on').forEach((n) => n.classList.remove('cal-drop-on'));
  });
  calBody.addEventListener('dragover', (e) => {
    const target = e.target.closest('.cal-day, .cal-slot, .cal-tv-dayhead');
    if (!target || !calDragTaskId) return;
    e.preventDefault();
    document.querySelectorAll('.cal-drop-on').forEach((n) => { if (n !== target) n.classList.remove('cal-drop-on'); });
    target.classList.add('cal-drop-on');
  });
  calBody.addEventListener('drop', (e) => {
    const target = e.target.closest('.cal-day, .cal-slot, .cal-tv-dayhead');
    if (!target) return;
    e.preventDefault();
    const id = calDragTaskId || (e.dataTransfer ? e.dataTransfer.getData('text/plain') : '');
    target.classList.remove('cal-drop-on');
    calDragTaskId = null;
    if (!id) return;
    moveCalTask(id, parseDateKey(target.dataset.date), target.dataset.time || null);
  });

  // 底部当天任务列表：勾选 / 查看详情
  const handleCalTaskClick = (e) => {
    const row = e.target.closest('.cal-task');
    if (!row) return;
    if (e.target.closest('.cal-task-check')) {
      toggleTask(row.dataset.id);
      renderCalendar();
      return;
    }
    openTaskFromCalendar(row.dataset.id);
  };
  $('#cal-tasks').addEventListener('click', handleCalTaskClick);
  // 日程视图的任务行渲染在 #cal-body 内
  const calBodyForTask = $('#cal-body');
  if (calBodyForTask) calBodyForTask.addEventListener('click', (e) => {
    if (!e.target.closest('.ag-task')) return;
    handleCalTaskClick(e);
  });

  // 倒计时
  $('#btn-add-cd').addEventListener('click', addCountdown);
  $('#cd-date').addEventListener('click', () => {
    openPicker($('#cd-date'), { min: new Date() });
  });
  $('#task-due').addEventListener('click', () => {
    openPicker($('#task-due'), { min: new Date() });
  });

  // 指定日期重复：切换下拉时显示 / 隐藏多选日历
  $('#task-repeat').addEventListener('change', toggleRepeatDatesRow);
  $('#rd-prev').addEventListener('click', () => {
    const v = rdState.view || new Date();
    rdState.view = new Date(v.getFullYear(), v.getMonth() - 1, 1);
    renderRepeatDates();
  });
  $('#rd-next').addEventListener('click', () => {
    const v = rdState.view || new Date();
    rdState.view = new Date(v.getFullYear(), v.getMonth() + 1, 1);
    renderRepeatDates();
  });
  $('#rd-clear').addEventListener('click', resetRepeatDates);
  $('#rd-grid').addEventListener('click', (e) => {
    const cell = e.target.closest('.rd-day');
    if (!cell || cell.classList.contains('past')) return;
    const key = cell.dataset.key;
    if (pendingRepeatDates.includes(key)) {
      pendingRepeatDates = pendingRepeatDates.filter((k) => k !== key);
    } else {
      pendingRepeatDates.push(key);
    }
    cell.classList.toggle('sel');
    $('#rd-count').textContent = '已选 ' + pendingRepeatDates.length + ' 天';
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
  $('#pomo-minus').addEventListener('click', () => adjustPomo(-60));
  $('#pomo-plus').addEventListener('click', () => adjustPomo(60));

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

  bindRecallEvents();
}

/* ============ 日期输入约束 ============ */
function toDateTimeValue(d) {
  return (
    d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
    'T' + pad(d.getHours()) + ':' + pad(d.getMinutes())
  );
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

/* ============ 日历视图（月 / 周 / 日） ============ */
const calState = {
  mode: 'month',        // year | month | week | day | agenda | multi-day | multi-week
  view: new Date(),     // 月视图所在月份
  selected: new Date().getDate(),
  cursor: new Date()    // 周 / 日 / 日程 / 多日 / 多周视图锚点日期
};
const CAL_MODE_LABEL = {
  year: '年', month: '月', week: '周', day: '日',
  agenda: '日程', 'multi-day': '多日', 'multi-week': '多周'
};
// 时间轴类视图每个的显示天数
const CAL_MODE_DAYS = { week: 7, day: 1, 'multi-day': 3, 'multi-week': 14 };
const CAL_WEEK_TEXT = ['一', '二', '三', '四', '五', '六', '日'];
let calHourH = 54;        // 时间视图每小时高度（可缩放）
const CAL_HOUR_MIN = 32;  // 最小缩放
const CAL_HOUR_MAX = 132; // 最大缩放
const CAL_MIN_BLOCK_H = 20;
let calKeepScroll = null; // 缩放后恢复滚动位置
let calDragTaskId = null;

function calHM(d) { return pad(d.getHours()) + ':' + pad(d.getMinutes()); }

function toDateKey(d) {
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}

function parseDateKey(key) {
  const p = String(key || '').split('-').map(Number);
  return new Date(p[0], (p[1] || 1) - 1, p[2] || 1);
}

function calWeekStart(d) {
  const s = new Date(d.getFullYear(), d.getMonth(), d.getDate());
  s.setDate(s.getDate() - ((s.getDay() + 6) % 7));
  return s;
}

// 月视图选中的那一天
function calAnchorDate() {
  const y = calState.view.getFullYear();
  const m = calState.view.getMonth();
  return new Date(y, m, calState.selected || 1);
}

// 周 / 日视图的锚点日期
function calCursor() {
  const c = calState.cursor;
  if (!(c instanceof Date) || isNaN(c.getTime())) calState.cursor = calAnchorDate();
  return calState.cursor;
}

function calTasksOn(date) {
  return state.tasks
    .filter((t) => t.due && sameDay(new Date(t.due), date))
    .sort((a, b) => {
      const ta = new Date(a.due).getTime();
      const tb = new Date(b.due).getTime();
      if (ta !== tb) return ta - tb;
      if (!!a.done !== !!b.done) return a.done ? 1 : -1;
      return 0;
    });
}

function calTitleText() {
  const y = calState.view.getFullYear();
  const m = calState.view.getMonth();
  if (calState.mode === 'year') return y + '年';
  if (calState.mode === 'month') return y + '年' + (m + 1) + '月';

  const c = calCursor();
  if (calState.mode === 'day' || calState.mode === 'agenda') {
    return (c.getMonth() + 1) + '月' + c.getDate() + '日 周' + CAL_WEEK_TEXT[(c.getDay() + 6) % 7];
  }

  // 多日：从锚点日起 N 天
  if (calState.mode === 'multi-day') {
    const end = new Date(c.getFullYear(), c.getMonth(), c.getDate() + 2);
    return (c.getMonth() + 1) + '月' + c.getDate() + '日 - ' +
      (c.getMonth() === end.getMonth() ? '' : (end.getMonth() + 1) + '月') + end.getDate() + '日';
  }

  // 周 / 多周：按周一起止
  const start = calWeekStart(c);
  const spanDays = calState.mode === 'multi-week' ? 13 : 6;
  const end = new Date(start);
  end.setDate(end.getDate() + spanDays);
  const sameMonth = start.getMonth() === end.getMonth();
  return (start.getMonth() + 1) + '月' + start.getDate() + '日 - ' +
    (sameMonth ? '' : (end.getMonth() + 1) + '月') + end.getDate() + '日';
}

/* 统一视图切换：底部胶囊 / 顶部下拉共用 */
function setCalMode(mode) {
  if (!CAL_MODE_LABEL[mode]) return;
  calState.mode = mode;
  if (mode === 'year') {
    const c = calCursor();
    calState.view = new Date(c.getFullYear(), 0, 1);
  } else if (mode === 'month') {
    const c = calCursor();
    calState.view = new Date(c.getFullYear(), c.getMonth(), 1);
    calState.selected = c.getDate();
  } else {
    calState.cursor = calAnchorDate();
  }
  renderCalendar();
}

/* ---------- 日程视图：接下来 14 天按日分组的清单 ---------- */
function buildCalAgenda() {
  const wrap = el('div', 'cal-agenda');
  const start = calCursor();
  const todayKey = toDateKey(new Date());
  let groups = 0;

  for (let i = 0; i < 14; i++) {
    const d = new Date(start.getFullYear(), start.getMonth(), start.getDate() + i);
    const list = calTasksOn(d);
    if (!list.length) continue;
    groups++;
    const key = toDateKey(d);
    const group = el('div', 'ag-group');
    if (key === todayKey) group.classList.add('today');

    const head = el('div', 'ag-head');
    head.appendChild(el('span', 'ag-day', String(d.getDate())));
    const meta = el('div', 'ag-meta');
    meta.appendChild(el('span', 'ag-month', (d.getMonth() + 1) + '月 · 周' + CAL_WEEK_TEXT[(d.getDay() + 6) % 7]));
    meta.appendChild(el('span', 'ag-count', list.length + ' 项'));
    head.appendChild(meta);
    group.appendChild(head);

    list.forEach((t) => {
      const row = el('div', 'cal-task ag-task t-' + calToneOf(t) + (t.done ? ' done' : ''));
      row.dataset.id = t.id;
      const check = el('button', 'cal-task-check');
      check.type = 'button';
      check.dataset.act = 'cal-task-check';
      check.setAttribute('aria-label', t.done ? '标记为未完成' : '标记为完成');
      if (t.done) check.innerHTML = CHECK_SVG;
      row.appendChild(check);
      row.appendChild(el('span', 'cal-task-time', calHM(new Date(t.due))));
      row.appendChild(el('span', 'cal-task-title', t.title));
      group.appendChild(row);
    });
    wrap.appendChild(group);
  }

  if (!groups) wrap.appendChild(el('div', 'empty', '接下来两周暂无安排'));
  return wrap;
}

function renderCalendar() {
  const title = $('#cal-title');
  if (!title) return;

  calCursor();
  title.textContent = calTitleText();

  const body = $('#cal-body');
  if (body) {
    body.textContent = '';
    if (calState.mode === 'year') body.appendChild(buildCalYear());
    else if (calState.mode === 'month') body.appendChild(buildCalMonth());
    else if (calState.mode === 'agenda') body.appendChild(buildCalAgenda());
    else body.appendChild(buildCalTimeView(calState.mode));
  }
  document.querySelectorAll('#cal-modes .cal-mode').forEach((b) => {
    b.classList.toggle('on', b.dataset.mode === calState.mode);
  });
  const modeLabel = $('#cal-mode-label');
  if (modeLabel) modeLabel.textContent = CAL_MODE_LABEL[calState.mode] || '月';

  // 缩放按钮只在时间轴类视图出现
  const zoomBar = $('#cal-zoom');
  if (zoomBar) {
    zoomBar.classList.toggle('hidden', !CAL_MODE_DAYS[calState.mode]);
    const zin = $('#cal-zoom-in');
    const zout = $('#cal-zoom-out');
    if (zin) zin.disabled = calHourH >= CAL_HOUR_MAX;
    if (zout) zout.disabled = calHourH <= CAL_HOUR_MIN;
  }

  renderCalTasks();
}

/* ---------- 月视图 ---------- */
/* ---------- 年视图：12 个月小网格 ---------- */
function buildCalYear() {
  const wrap = el('div', 'cal-year');
  const year = calState.view.getFullYear();
  const today = new Date();
  const todayKey = toDateKey(today);

  // 预计算每天的任务数，用于圆点标记
  const taskDays = new Set();
  state.tasks.forEach((t) => {
    if (t.due) taskDays.add(toDateKey(new Date(t.due)));
  });

  for (let m = 0; m < 12; m++) {
    const box = el('div', 'cy-month');
    box.appendChild(el('div', 'cy-title', (m + 1) + '月'));
    const head = el('div', 'cy-week');
    CAL_WEEK_TEXT.forEach((w) => head.appendChild(el('span', '', w)));
    box.appendChild(head);

    const grid = el('div', 'cy-grid');
    const first = new Date(year, m, 1);
    const offset = (first.getDay() + 6) % 7;
    for (let i = 0; i < offset; i++) grid.appendChild(el('span', 'cy-blank'));
    const total = new Date(year, m + 1, 0).getDate();
    for (let d = 1; d <= total; d++) {
      const date = new Date(year, m, d);
      const key = toDateKey(date);
      const cell = el('span', 'cy-day');
      cell.textContent = String(d);
      cell.dataset.date = key;
      cell.dataset.act = 'cal-year-day';
      if (key === todayKey) cell.classList.add('today');
      if (taskDays.has(key)) cell.classList.add('has-task');
      grid.appendChild(cell);
    }
    box.appendChild(grid);
    wrap.appendChild(box);
  }
  return wrap;
}

function buildCalMonth() {
  const wrap = el('div', 'cal-month');

  const week = el('div', 'cal-week');
  CAL_WEEK_TEXT.forEach((w) => week.appendChild(el('span', '', w)));
  wrap.appendChild(week);

  const grid = el('div', 'cal-grid');
  grid.id = 'cal-grid';

  const y = calState.view.getFullYear();
  const m = calState.view.getMonth();
  const offset = (new Date(y, m, 1).getDay() + 6) % 7;
  for (let i = 0; i < offset; i++) grid.appendChild(el('div', 'cal-blank'));

  const total = new Date(y, m + 1, 0).getDate();
  const today = new Date();

  for (let d = 1; d <= total; d++) {
    const date = new Date(y, m, d);
    const cell = el('div', 'cal-day');
    cell.dataset.day = String(d);
    cell.dataset.date = toDateKey(date);
    if (sameDay(date, today)) cell.classList.add('today');
    if (calState.selected === d) cell.classList.add('sel');

    cell.appendChild(el('span', 'cal-num', String(d)));

    const dayTasks = calTasksOn(date);
    if (dayTasks.length) {
      const chips = el('div', 'cal-chips');
      dayTasks.slice(0, 3).forEach((t) => chips.appendChild(buildCalChip(t)));
      cell.appendChild(chips);
      if (dayTasks.length > 3) {
        const more = el('span', 'cal-more', '+' + (dayTasks.length - 3));
        more.dataset.act = 'cal-more';
        more.dataset.date = toDateKey(date);
        cell.appendChild(more);
      }
    }
    grid.appendChild(cell);
  }

  wrap.appendChild(grid);
  return wrap;
}

/* ---------- 任务条 ---------- */
// 任务时长（分钟），未设置按 1 小时算
function calDuration(task) {
  const d = Number(task && task.duration);
  return d >= 15 ? Math.min(d, 12 * 60) : 60;
}

// 起止时间文本：09:00 - 10:00
function calRangeText(task) {
  if (!task.due) return '';
  const s = new Date(task.due);
  if (isNaN(s.getTime())) return '';
  const e = new Date(s.getTime() + calDuration(task) * 60000);
  return calHM(s) + ' - ' + calHM(e);
}

function buildCalChip(task, extraCls) {
  const tone = calToneOf(task);
  const chip = el('div', 'cal-chip t-' + tone + (task.done ? ' done' : '') + (extraCls ? ' ' + extraCls : ''));
  chip.dataset.id = task.id;
  chip.draggable = true;

  const check = el('button', 'cal-chip-check');
  check.type = 'button';
  check.dataset.act = 'chip-check';
  check.setAttribute('aria-label', task.done ? '标记为未完成' : '标记为完成');
  if (task.done) check.innerHTML = CHECK_SVG;
  chip.appendChild(check);

  if (task.due) chip.appendChild(el('span', 'cal-chip-time', calHM(new Date(task.due))));
  chip.appendChild(el('span', 'cal-chip-title', task.title));

  // 日历块里：鼠标悬浮才显示起止时间段
  const range = el('span', 'cal-chip-range', calRangeText(task));
  chip.appendChild(range);

  chip.title = (calRangeText(task) || '') + '｜' + task.title;
  return chip;
}

/* ---------- 周 / 日视图 ---------- */
function layoutCalBlocks(tasks) {
  const laneEnds = [];
  const blocks = tasks.map((task) => {
    const d = new Date(task.due);
    const minutes = d.getHours() * 60 + d.getMinutes();
    const height = Math.max(CAL_MIN_BLOCK_H, (calDuration(task) / 60) * calHourH - 1);
    const top = Math.min(24 * calHourH - height, (minutes / 60) * calHourH);
    let lane = laneEnds.findIndex((end) => end <= top);
    if (lane === -1) { lane = laneEnds.length; laneEnds.push(0); }
    laneEnds[lane] = top + height + 2;
    return { task, top, lane, height };
  });
  const lanes = Math.max(1, laneEnds.length);
  return blocks.map((b) => Object.assign({}, b, {
    lanes,
    width: 'calc(' + (100 / lanes) + '% - 4px)',
    left: 'calc(' + (b.lane * 100 / lanes) + '% + 2px)'
  }));
}

function buildCalTimeView(mode) {
  const cursor = calCursor();
  const days = CAL_MODE_DAYS[mode] || 1;
  // 周 / 多周按周一起始；日 / 多日按锚点日起始
  const startByWeek = mode === 'week' || mode === 'multi-week';
  const start = startByWeek
    ? calWeekStart(cursor)
    : new Date(cursor.getFullYear(), cursor.getMonth(), cursor.getDate());
  const todayKey = toDateKey(new Date());

  const wrap = el('div', 'cal-tv cal-tv-' + mode);
  wrap.style.setProperty('--cal-hour-h', calHourH + 'px');
  wrap.style.setProperty('--cal-cols', String(days));

  const head = el('div', 'cal-tv-head');
  head.appendChild(el('div', 'cal-tv-gutter'));
  const headDays = [];
  for (let i = 0; i < days; i++) {
    const d = new Date(start);
    d.setDate(d.getDate() + i);
    headDays.push(d);
    const h = el('div', 'cal-tv-dayhead' + (toDateKey(d) === todayKey ? ' today' : ''));
    h.dataset.date = toDateKey(d);
    h.dataset.act = 'cal-dayhead';
    h.appendChild(el('span', 'cal-tv-wd', '周' + CAL_WEEK_TEXT[(d.getDay() + 6) % 7]));
    h.appendChild(el('span', 'cal-tv-dn', String(d.getDate())));
    head.appendChild(h);
  }
  wrap.appendChild(head);

  const body = el('div', 'cal-tv-body');

  const hours = el('div', 'cal-tv-hours');
  for (let hh = 0; hh < 24; hh++) {
    hours.appendChild(el('div', 'cal-tv-hour', pad(hh) + ':00'));
  }
  body.appendChild(hours);

  const grid = el('div', 'cal-tv-grid');
  headDays.forEach((d) => {
    const col = el('div', 'cal-tv-col');
    col.dataset.date = toDateKey(d);

    for (let k = 0; k < 48; k++) {
      const slot = el('div', 'cal-slot' + (k % 2 === 0 ? ' hour' : ''));
      slot.dataset.date = toDateKey(d);
      slot.dataset.time = pad(Math.floor(k / 2)) + ':' + (k % 2 ? '30' : '00');
      col.appendChild(slot);
    }

    layoutCalBlocks(calTasksOn(d)).forEach((b) => {
      const block = buildCalChip(b.task, 'cal-block');
      block.style.top = b.top + 'px';
      block.style.height = b.height + 'px';
      block.style.left = b.left;
      block.style.width = b.width;
      col.appendChild(block);
    });

    grid.appendChild(col);
  });

  body.appendChild(grid);
  wrap.appendChild(body);

  setTimeout(() => {
    // 让日期列头与时间列对齐：给列头补上滚动条宽度
    const sbw = body.offsetWidth - body.clientWidth - 2;
    if (sbw > 0) head.style.paddingRight = sbw + 'px';

    if (calKeepScroll != null) {
      body.scrollTop = calKeepScroll;
      calKeepScroll = null;
    } else if (!body.dataset.scrolled) {
      body.dataset.scrolled = '1';
      body.scrollTop = Math.max(0, 7.5 * calHourH);
    }
  }, 0);

  return wrap;
}

/* ---------- 日历里的操作 ---------- */
function moveCalTask(id, date, time) {
  const task = state.tasks.find((t) => t.id === id);
  if (!task) return;
  const old = task.due ? new Date(task.due) : null;
  const d = new Date(date.getFullYear(), date.getMonth(), date.getDate());
  if (time) {
    const [hh, mm] = String(time).split(':').map(Number);
    d.setHours(hh || 0, mm || 0, 0, 0);
  } else if (old && !isNaN(old.getTime())) {
    d.setHours(old.getHours(), old.getMinutes(), 0, 0);
  } else {
    d.setHours(9, 0, 0, 0);
  }
  task.due = toDateTimeValue(d);
  task.notified = false;
  saveState();
  renderTasks();
  if (currentView === 'calendar') renderCalendar();
  toast('已改到 ' + (d.getMonth() + 1) + '月' + d.getDate() + '日 ' + calHM(d));
}

function openTaskFromCalendar(id) {
  const task = state.tasks.find((t) => t.id === id);
  if (!task) return;
  switchView('tasks');
  if ((task.subtasks || []).length) collapsed.delete(id);
  else expanded.add(id);
  renderTasks();
  const wrap = document.querySelector('.task-wrap[data-id="' + id + '"]');
  if (wrap && wrap.scrollIntoView) wrap.scrollIntoView({ block: 'center', behavior: 'smooth' });
}

function calShift(step) {
  if (calState.mode === 'year') {
    calState.view = new Date(calState.view.getFullYear() + step, 0, 1);
    calState.cursor = new Date(calState.view.getFullYear(), calState.cursor.getMonth(), calState.cursor.getDate());
  } else if (calState.mode === 'month') {
    calState.view = new Date(calState.view.getFullYear(), calState.view.getMonth() + step, 1);
    calState.selected = null;
  } else {
    const c = new Date(calCursor());
    if (calState.mode === 'week' || calState.mode === 'multi-week') c.setDate(c.getDate() + step * 7);
    else if (calState.mode === 'multi-day') c.setDate(c.getDate() + step * 3);
    else c.setDate(c.getDate() + step);
    calState.cursor = c;
    calState.view = new Date(c.getFullYear(), c.getMonth(), 1);
    calState.selected = c.getDate();
  }
  renderCalendar();
}

function calGotoToday() {
  const now = new Date();
  calState.view = new Date(now.getFullYear(), now.getMonth(), 1);
  calState.selected = now.getDate();
  calState.cursor = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  renderCalendar();
}

// 时间轴缩放：+ 放大、- 缩小（同时保持当前滚动位置）
function calZoom(step) {
  const body = $('.cal-tv-body');
  if (body) calKeepScroll = body.scrollTop;
  calHourH = Math.min(CAL_HOUR_MAX, Math.max(CAL_HOUR_MIN, calHourH + step));
  renderCalendar();
}

function renderCalTasks() {
  const box = $('#cal-tasks');
  if (!box) return;
  box.textContent = '';

  const date = calState.mode === 'month' ? calAnchorDate() : calCursor();
  const list = calTasksOn(date);

  box.appendChild(
    el(
      'div',
      'cal-tasks-head',
      (date.getMonth() + 1) + '月' + date.getDate() + '日 周' +
        CAL_WEEK_TEXT[(date.getDay() + 6) % 7] + ' · ' +
        (list.length ? list.length + ' 个任务' : '没有任务')
    )
  );

  list.forEach((t) => {
    const d = new Date(t.due);
    const row = el('div', 'cal-task t-' + calToneOf(t) + (t.done ? ' done' : ''));
    row.dataset.id = t.id;

    const check = el('button', 'cal-task-check');
    check.type = 'button';
    check.dataset.act = 'cal-task-check';
    check.setAttribute('aria-label', t.done ? '标记为未完成' : '标记为完成');
    if (t.done) check.innerHTML = CHECK_SVG;
    row.appendChild(check);

    row.appendChild(el('span', 'cal-task-time', calHM(d)));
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
  switchView('home');
  refreshDateLimits(true);

  // 托盘菜单"快速新建待办"（Electron preload 转发的事件）
  window.addEventListener('app:new-task-shortcut', newTaskShortcut);

  setInterval(tickCountdowns, 1000);
  setInterval(checkReminders, 5000);
  checkReminders();

  // 首页撕历：每 30 秒检查一次（自动模式零点撕页 / 跨天刷新）
  setInterval(homeDayTick, 30000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) homeDayTick(); });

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
        if (t.recallId) recallAdvanceFromTask(t);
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
  const list = document.getElementById('task-list');
  const dragging = list && list.querySelector('.task-wrap.dragging');
  const wrap = e.target.closest('.task-wrap');
  if (!dragging || !wrap || wrap === dragging) return;
  const rect = wrap.getBoundingClientRect();
  const before = e.clientY < rect.top + rect.height / 2;
  if (before) list.insertBefore(dragging, wrap);
  else list.insertBefore(dragging, wrap.nextSibling);
}
function onTaskDrop(e) {
  if (!dragId) return;
  e.preventDefault();
  const list = document.getElementById('task-list');
  if (!list) { dragId = null; return; }

  // 按当前 DOM 顺序取出可见任务，仅重排这些，过滤掉的任务保持原位
  const visible = Array.from(list.querySelectorAll('.task-wrap'))
    .map((w) => state.tasks.find((t) => t.id === w.dataset.id))
    .filter(Boolean);
  if (visible.length) {
    const visibleIds = {};
    visible.forEach((t) => { visibleIds[t.id] = true; });
    let cursor = 0;
    state.tasks = state.tasks.map((t) => (visibleIds[t.id] ? visible[cursor++] : t));
  }

  dragId = null;
  document.querySelectorAll('.task-wrap.dragging').forEach((n) => n.classList.remove('dragging'));
  state.taskOrderManual = true;
  saveState();
  renderTasks();
  toast('排序已保存');
}
function onTaskDragEnd() {
  dragId = null;
  document.querySelectorAll('.task-wrap.dragging').forEach((n) => n.classList.remove('dragging'));
}

/* ============ 日历快速添加 ============ */
let calQuickDate = null;
function openCalQuickModal(date, time) {
  calQuickDate = date instanceof Date ? date : new Date();
  const now = new Date();
  const t = time || (sameDay(calQuickDate, now) ? calHM(now) : '09:00');
  const wd = '周' + CAL_WEEK_TEXT[(calQuickDate.getDay() + 6) % 7];
  $('#cal-quick-date').textContent =
    calQuickDate.getFullYear() + '年' + (calQuickDate.getMonth() + 1) + '月' +
    calQuickDate.getDate() + '日 ' + wd;
  $('#cal-quick-title').value = '';
  $('#cal-quick-time').value = t;
  $('#cal-quick-duration').value = '60';
  openModal('cal-quick-modal');
  setTimeout(() => $('#cal-quick-title').focus(), 0);
}
function addCalQuickTask() {
  const input = $('#cal-quick-title');
  const title = (input.value || '').trim();
  if (!title) { input.focus(); return; }
  const base = calQuickDate || calAnchorDate();
  const [hh, mm] = ($('#cal-quick-time').value || '09:00').split(':').map(Number);
  const due = new Date(base.getFullYear(), base.getMonth(), base.getDate(), hh || 0, mm || 0);
  const duration = Number($('#cal-quick-duration').value) || 60;
  state.tasks.unshift({
    id: uid(), title, due: toDateTimeValue(due), duration,
    priority: 'mid', tags: [], repeat: 'none', subtasks: [],
    done: false, doneAt: 0, notified: false, createdAt: Date.now()
  });
  saveState();
  closeModal('cal-quick-modal');
  renderCalendar();
  renderTasks();
  toast('已添加到 ' + (due.getMonth() + 1) + '月' + due.getDate() + '日 ' + calHM(due));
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

/* ============ 神奇象限（《高效能人士的七个习惯》四象限） ============ */
const QUAD_META = [
  { id: 1, name: '重要且紧急', action: '立即去做' },
  { id: 2, name: '重要不紧急', action: '计划去做' },
  { id: 3, name: '紧急不重要', action: '委托去做' },
  { id: 4, name: '不紧急不重要', action: '尽量不做' }
];

/* 四象限归属：优先用显式 quad；旧任务按重要程度兜底 */
function quadOf(task) {
  const quad = Number(task.quad);
  if (quad >= 1 && quad <= 4) return quad;
  if (task.priority === 'high') return 1;
  if (task.priority === 'low') return 4;
  return 2;
}

function quadDueText(dueStr) {
  const d = new Date(dueStr);
  if (isNaN(d.getTime())) return '';
  const diff = Math.round((startOfDay(d) - startOfDay(new Date())) / 86400000);
  const hm = pad(d.getHours()) + ':' + pad(d.getMinutes());
  if (diff === 0) return '今天 ' + hm;
  if (diff === 1) return '明天 ' + hm;
  if (diff === -1) return '昨天 ' + hm;
  return d.getMonth() + 1 + '月' + d.getDate() + '日 ' + hm;
}

/* 每个象限在坐标面上的落点区域（百分比），四角留白，不贴边 */
const QUAD_ZONE = {
  1: { x0: 54, x1: 90, y0: 10, y1: 44 },
  2: { x0: 10, x1: 46, y0: 10, y1: 44 },
  3: { x0: 54, x1: 90, y0: 56, y1: 90 },
  4: { x0: 10, x1: 46, y0: 56, y1: 90 }
};

const QUAD_ORB_SIZE = { 1: 76, 2: 72, 3: 64, 4: 58 };

function orbPosition(task, index, total) {
  if (typeof task.orbX === 'number' && typeof task.orbY === 'number') {
    return { x: task.orbX, y: task.orbY };
  }
  const zone = QUAD_ZONE[quadOf(task)];
  const rand = seededRand(strSeed(task.id || String(index)));
  const cols = Math.max(1, Math.ceil(Math.sqrt(total)));
  const rows = Math.max(1, Math.ceil(total / cols));
  const col = index % cols;
  const row = Math.floor(index / cols);
  const cw = (zone.x1 - zone.x0) / cols;
  const ch = (zone.y1 - zone.y0) / rows;
  return {
    x: zone.x0 + cw * (col + 0.5) + (rand() * 2 - 1) * cw * 0.16,
    y: zone.y0 + ch * (row + 0.5) + (rand() * 2 - 1) * ch * 0.16
  };
}

function buildQuadOrb(task, pos, size) {
  const quad = quadOf(task);
  const seed = strSeed(task.id || task.title);
  const orb = el('div', 'quad-orb orb-q' + quad + (task.done ? ' done' : ''));
  orb.dataset.id = task.id;
  orb.style.left = pos.x.toFixed(2) + '%';
  orb.style.top = pos.y.toFixed(2) + '%';
  orb.style.width = size + 'px';
  orb.style.setProperty('--float-delay', ((seed % 40) / 10).toFixed(1) + 's');
  orb.style.setProperty('--float-dur', (5 + (seed % 30) / 10).toFixed(1) + 's');

  const ball = el('div', 'orb-ball');
  ball.appendChild(el('span', 'orb-title', task.title));
  orb.appendChild(ball);

  const due = task.due ? quadDueText(task.due) : '';
  orb.appendChild(el('div', 'orb-sub', due || QUAD_META[quad - 1].name));

  const del = el('button', 'orb-del', '×');
  del.type = 'button';
  del.setAttribute('aria-label', '删除');
  del.addEventListener('click', (e) => {
    e.stopPropagation();
    removeTask(task.id);
    renderQuadrant();
  });
  orb.appendChild(del);

  orb.title = task.title + (due ? '\n截止 ' + due : '') + '\n点击标记完成，拖动可换象限';
  bindOrbDrag(orb, task, size);
  return orb;
}

/* 球体：点一下标记完成，按住拖动可自由落在坐标面任意位置 */
function bindOrbDrag(orb, task, size) {
  orb.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (e.target.closest('.orb-del')) return;
    const plane = $('#quad-plane');
    if (!plane) return;
    const rect = plane.getBoundingClientRect();
    const startX = e.clientX;
    const startY = e.clientY;
    // 让球心最多贴到边缘内，避免拖出坐标面后被裁掉
    const padX = Math.min(45, (size / 2 / rect.width) * 100);
    const padY = Math.min(45, (size / 2 / rect.height) * 100);
    let moved = false;
    try { orb.setPointerCapture(e.pointerId); } catch (err) { /* 忽略 */ }

    const move = (ev) => {
      if (!moved && Math.hypot(ev.clientX - startX, ev.clientY - startY) < 5) return;
      moved = true;
      orb.classList.add('dragging');
      const x = Math.min(100 - padX, Math.max(padX, ((ev.clientX - rect.left) / rect.width) * 100));
      const y = Math.min(100 - padY, Math.max(padY, ((ev.clientY - rect.top) / rect.height) * 100));
      orb.style.left = x.toFixed(2) + '%';
      orb.style.top = y.toFixed(2) + '%';
    };
    const end = () => {
      orb.removeEventListener('pointermove', move);
      orb.removeEventListener('pointerup', end);
      orb.removeEventListener('pointercancel', end);
      orb.classList.remove('dragging');
      if (!moved) {
        toggleTask(task.id);
        renderQuadrant();
        return;
      }
      const x = Math.min(100 - padX, Math.max(padX, parseFloat(orb.style.left)));
      const y = Math.min(100 - padY, Math.max(padY, parseFloat(orb.style.top)));
      task.orbX = x;
      task.orbY = y;
      // 按落点判定象限：右侧=紧急，上半=重要
      task.quad = y < 50 ? (x > 50 ? 1 : 2) : (x > 50 ? 3 : 4);
      saveState();
      renderQuadrant();
      if (currentView === 'tasks') renderTasks();
    };
    orb.addEventListener('pointermove', move);
    orb.addEventListener('pointerup', end);
    orb.addEventListener('pointercancel', end);
    e.preventDefault();
  });
}

function renderQuadrant() {
  const box = $('#quad-orbs');
  if (!box) return;
  box.textContent = '';

  const buckets = { 1: [], 2: [], 3: [], 4: [] };
  state.tasks.forEach((task) => buckets[quadOf(task)].push(task));

  // 窄屏时球体等比例缩小，避免贴边被裁
  const plane = $('#quad-plane');
  const planeW = plane ? plane.getBoundingClientRect().width : 760;
  const scale = Math.max(0.72, Math.min(1, planeW / 760));

  // 四角象限名 + 行动建议 + 数量
  QUAD_META.forEach((meta) => {
    const tag = el('div', 'quad-zone-tag tag-q' + meta.id);
    tag.appendChild(el('span', 'zone-name', meta.name));
    tag.appendChild(el('span', 'zone-action', meta.action));
    tag.appendChild(el('span', 'zone-count', String(buckets[meta.id].length)));
    box.appendChild(tag);
  });

  Object.keys(buckets).forEach((key) => {
    const quad = Number(key);
    const list = buckets[quad].slice().sort((a, b) => {
      if (a.done !== b.done) return a.done ? 1 : -1;
      if (!!a.due !== !!b.due) return a.due ? -1 : 1;
      if (a.due && b.due && a.due !== b.due) return a.due < b.due ? -1 : 1;
      return (b.createdAt || 0) - (a.createdAt || 0);
    });
    const base = QUAD_ORB_SIZE[quad];
    // 球多时缩小，保持“光晕云团”而不是互相盖住
    const raw = list.length > 9 ? 42 : list.length > 6 ? 50 : list.length > 4 ? base - 8 : base;
    const size = Math.round(raw * scale);
    list.forEach((task, i) => {
      box.appendChild(buildQuadOrb(task, orbPosition(task, i, list.length), size));
    });
  });
}

function addQuadTask(quad, title) {
  const text = (title || '').trim();
  if (!text) return;
  state.tasks.unshift({
    id: uid(),
    title: text,
    due: '',
    priority: quad === 1 ? 'high' : quad === 2 ? 'mid' : 'low',
    quad,
    tags: [],
    repeat: 'none',
    subtasks: [],
    done: false,
    doneAt: 0,
    notified: false,
    createdAt: Date.now()
  });
  saveState();
  renderQuadrant();
  if (currentView === 'tasks') renderTasks();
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

/* ============ 首页：手撕日历 + 照片墙 ============ */
/* 撕历规则：
 * - 手撕：页面日期只靠撕页推进，不撕就一直停留（还原真实撕历）
 * - 自动：每日零点自动撕去旧页（应用打开时检测补撕）
 * - 每撕一页留下一条撕痕，最多保留 8 条
 */
const HOME_TRACE_MAX = 8;
const HOME_PHOTO_MAX = 12;
const ZHI_KEYS = '子丑寅卯辰巳午未申酉戌亥';
const JIANCHU = ['建', '除', '满', '平', '定', '执', '破', '危', '成', '收', '开', '闭'];
const WEEK_EN = ['SUNDAY', 'MONDAY', 'TUESDAY', 'WEDNESDAY', 'THURSDAY', 'FRIDAY', 'SATURDAY'];
const CN_MONTH = ['一', '二', '三', '四', '五', '六', '七', '八', '九', '十', '十一', '十二'];
/* 建除十二神传统宜忌（黄历常用义项） */
const YIJI_MAP = {
  建: ['出行、会友、上书、见工', '动土、开仓、嫁娶'],
  除: ['沐浴、清洁、治病、除灾', '出行、嫁娶、求官'],
  满: ['祭祀、祈福、结亲、开市', '诉讼、服药、上任'],
  平: ['修造、修饰、安床、平整', '开市、嫁娶、远行'],
  定: ['订盟、纳采、嫁娶、签约', '诉讼、出行、搬迁'],
  执: ['祈福、祭祀、纳畜、捕捉', '搬迁、出行、开市'],
  破: ['求医、拆除、破屋', '嫁娶、签约、开市、出行'],
  危: ['祭祀、安床、收养', '登高、冒险、出行、嫁娶'],
  成: ['开市、签约、嫁娶、入学', '诉讼、争执'],
  收: ['纳财、买入、收获、纳畜', '下葬、开市、出行'],
  开: ['开业、开工、搬迁、求医', '安葬、破土'],
  闭: ['安葬、祭祀、修坟、收殓', '开市、出行、动土']
};

let homeDayCache = '';
let wallPhotoTarget = null; // 照片上传目标卡 id；null 表示新贴一张
let wallPhotoSlotSeed = null; // 从空白相框上传时，记录该相框的布局种子
let wallPhotoSlotEl = null; // 触发上传的空白相框节点
let wallCardDrag = null; // 首页小卡片拖动状态
let suppressWallClick = false; // 拖动结束后抑制一次点击

function homeKey(d) {
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}
function parseHomeKey(key) {
  const parts = key.split('-').map(Number);
  return new Date(parts[0], parts[1] - 1, parts[2]);
}
function nextHomeKey(key) {
  const d = parseHomeKey(key);
  d.setDate(d.getDate() + 1);
  return homeKey(d);
}
function canTearToday() {
  return !!state.home && state.home.page < homeKey(new Date());
}

function seededRand(seed) {
  let s = seed % 2147483647;
  if (s <= 0) s += 2147483646;
  return () => (s = (s * 16807) % 2147483647) / 2147483647;
}
function strSeed(str) {
  let h = 0;
  for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) >>> 0;
  return h || 1;
}

/* 首页配置迁移：任何来源（本地/导入/旧版本）的数据都归一化 */
function normalizeHome(raw) {
  const home = raw && typeof raw === 'object' ? raw : {};
  const mode = home.mode === 'auto' ? 'auto' : 'manual';
  const today = homeKey(new Date());
  let page = typeof home.page === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(home.page)
    ? home.page : today;
  // 页面日期不能超前于今天（系统时间被改动时自动纠正）
  if (parseHomeKey(page).getTime() > parseHomeKey(today).getTime()) page = today;
  const traces = Array.isArray(home.traces)
    ? home.traces.filter((k) => /^\d{4}-\d{2}-\d{2}$/.test(k)).slice(-HOME_TRACE_MAX)
    : [];
  const cards = Array.isArray(home.cards)
    ? home.cards
        .filter((c) => c && (c.type === 'photo' || c.type === 'note'))
        .slice(0, HOME_PHOTO_MAX)
    : [];
  return {
    mode,
    page,
    traces,
    cards,
    slotSeed: Number(home.slotSeed) || 1
  };
}

/* 下一个节气（solarlunar.getTerm(年, 1~24) 返回该节气在当月的日期） */
function nextTermInfo(d) {
  try {
    const sl = window.solarlunar;
    if (!sl || !sl.getTerm || !sl.lunarTerm) return null;
    const t0 = startOfDay(d).getTime();
    for (let off = 0; off <= 1; off++) {
      const y = d.getFullYear() + off;
      for (let n = 1; n <= 24; n++) {
        const day = sl.getTerm(y, n);
        if (!(day > 0)) continue;
        const dt = startOfDay(new Date(y, Math.floor((n - 1) / 2), day)).getTime();
        if (dt === t0) return { name: sl.lunarTerm[n - 1], days: 0 };
        if (dt > t0) {
          return {
            name: sl.lunarTerm[n - 1],
            days: Math.round((dt - t0) / 86400000)
          };
        }
      }
    }
  } catch (err) {
    /* 历法库不可用时忽略 */
  }
  return null;
}

/* 公历 → 农历 + 干支 + 宜忌（建除十二神：日月支差定值） */
const almanacCache = new Map();
function almanacOf(y, m1, d) {
  const key = y + '-' + m1 + '-' + d;
  if (almanacCache.has(key)) return almanacCache.get(key);
  let info = null;
  try {
    info = window.solarlunar && window.solarlunar.solar2lunar(y, m1, d);
  } catch (err) {
    info = null;
  }
  if (!info || !info.gzDay) return null;
  const dayZhi = ZHI_KEYS.indexOf(info.gzDay.slice(1));
  const monthZhi = (info.lMonth + 1) % 12; // 正月建寅
  const idx = ((dayZhi - monthZhi) % 12 + 12) % 12;
  const name = JIANCHU[idx];
  const pair = YIJI_MAP[name] || ['祭祀、祈福', '出行、动土'];
  const result = { lunar: info, jianchu: name, yi: pair[0], ji: pair[1] };
  if (almanacCache.size > 60) almanacCache.clear();
  almanacCache.set(key, result);
  return result;
}

function syncTearModeUI() {
  const home = state.home;
  if (!home) return;
  $$('#tear-mode .tear-mode-btn').forEach((btn) => {
    const active = btn.dataset.mode === home.mode;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
}

function renderHome() {
  if (!state.home) state.home = normalizeHome(null);
  syncTearModeUI();
  renderWall();
}

/* 撕痕边缘：按日期生成固定的、不规则的撕裂形状，重载后不变 */
function traceClipPath(dateKey) {
  const rand = seededRand(strSeed(dateKey));
  const pts = [];
  const n = 32;
  // 顶部锯齿：深浅交替的撕裂起伏（模拟手撕纤维）
  pts.push('0% 0%');
  pts.push('0% ' + (3 + rand() * 5).toFixed(1) + '%');
  for (let i = 0; i <= n; i++) {
    const x = (i / n * 100).toFixed(2);
    // 主锯齿：5-24% 深度随机；叠加一层 1-4% 纤维感小起伏
    const big = 6 + rand() * 22;
    const small = (rand() * 3 - 1.5);
    const y = (big + small).toFixed(1);
    pts.push(x + '% ' + y + '%');
  }
  pts.push('100% ' + (3 + rand() * 5).toFixed(1) + '%');
  pts.push('100% 0%');
  return 'polygon(' + pts.join(',') + ')';
}

/* 底部撕痕：顶部撕痕的镜像，用于残留的小纸片底边 */
function traceClipPathBottom(dateKey) {
  const rand = seededRand(strSeed(dateKey) + 9973);
  const pts = [];
  const n = 20;
  pts.push('0% 100%');
  pts.push('0% ' + (97 - rand() * 5).toFixed(1) + '%');
  for (let i = 0; i <= n; i++) {
    const x = (i / n * 100).toFixed(2);
    const big = 72 + rand() * 22;
    const small = rand() * 3 - 1.5;
    pts.push(x + '% ' + (big + small).toFixed(1) + '%');
  }
  pts.push('100% ' + (97 - rand() * 5).toFixed(1) + '%');
  pts.push('100% 100%');
  return 'polygon(' + pts.join(',') + ')';
}

function buildTearPage(key, top) {
  const d = parseHomeKey(key);
  const al = almanacOf(d.getFullYear(), d.getMonth() + 1, d.getDate());
  const page = el('div', 'tear-page' + (top ? ' top' : ' under'));
  page.dataset.date = key;

  // 页首：公历月年 + 农历胶囊
  const head = el('div', 'tear-head');
  head.appendChild(el('span', 'cal-month',
    CN_MONTH[d.getMonth()] + '月 ' + d.getFullYear()));
  if (al) {
    head.appendChild(el('span', 'cal-lunar-pill',
      '农历' + al.lunar.monthCn + al.lunar.dayCn));
  }
  page.appendChild(head);

  const main = el('div', 'cal-main');
  main.appendChild(el('div', 'cal-day-num', String(d.getDate())));
  main.appendChild(el('div', 'cal-week-cn', WEEK[d.getDay()].replace('周', '星期')));
  main.appendChild(el('div', 'cal-week-en', WEEK_EN[d.getDay()]));
  const term = nextTermInfo(d);
  let termText = '';
  if (term) termText = term.days === 0 ? '今日' + term.name : '距' + term.name + ' ' + term.days + ' 天';
  const gz = el('div', 'cal-gz',
    al ? al.lunar.gzYear + al.lunar.animal + '年' + (termText ? ' · ' + termText : '') : '');
  main.appendChild(gz);
  page.appendChild(main);

  // 宜忌：方字签 + 义项
  const yiji = el('div', 'cal-yiji');
  const mkRow = (cls, label, text) => {
    const row = el('div', 'yiji-row');
    row.appendChild(el('span', 'yiji-tag ' + cls, label));
    const box = el('span', 'yiji-chips');
    (text || '').split('、').filter(Boolean).forEach((w) => {
      box.appendChild(el('i', 'yiji-chip', w));
    });
    row.appendChild(box);
    return row;
  };
  yiji.appendChild(mkRow('yi', '宜', al ? al.yi : '随缘'));
  yiji.appendChild(mkRow('ji', '忌', al ? al.ji : ''));
  page.appendChild(yiji);

  // 页脚 + 印章 + 右下角折角（拖拽把手）
  const foot = el('div', 'cal-foot');
  foot.appendChild(el('span', 'cal-brand', '时简 · 每日一页'));
  foot.appendChild(el('span', 'cal-page-note', al ? al.jianchu + '日' : ''));
  page.appendChild(foot);
  page.appendChild(el('span', 'cal-stamp', '时简'));
  page.appendChild(el('span', 'cal-fold'));
  return page;
}

/* 被撕掉页面在本上留下的残条：贴在 under 页顶部，双面撕痕 */
function buildTraceStrip(key, opts) {
  const o = opts || {};
  const strip = el('div', 'tear-trace');
  strip.dataset.date = key;
  strip.style.clipPath = traceClipPath(key);
  // 残留的小纸片底边（只在最新一条显示，模拟挂在本上的半片纸）
  if (o.remnant) {
    const flap = el('div', 'tear-remnant');
    flap.style.clipPath = traceClipPathBottom(key);
    flap.style.transform = 'rotate(' + ((strSeed(key) % 13 - 6) * 0.15).toFixed(2) + 'deg)';
    flap.style.setProperty('--remnant-bg',
      'linear-gradient(180deg, #efe1c2 0%, #e6d6b3 100%)');
    strip.appendChild(flap);
  }
  strip.style.transform = 'rotate(' + ((strSeed(key) % 17 - 8) * 0.1).toFixed(2) + 'deg)';
  strip.appendChild(el('span', 'trace-day', parseHomeKey(key).getDate() + ''));
  strip.title = parseHomeKey(key).getFullYear() + '年' +
    (parseHomeKey(key).getMonth() + 1) + '月' + parseHomeKey(key).getDate() + '日 · 已撕';
  return strip;
}

/* 给非顶层纸页加一条撕痕顶边（模拟本上被撕过后露出的裂口） */
function appendPageTearEdge(page, key) {
  if (!page || !key) return;
  const edge = el('div', 'page-tear-edge');
  edge.style.clipPath = traceClipPath(key);
  edge.dataset.date = key;
  page.appendChild(edge);
}

/* 手撕：按住日历纸面，从左下往右上滑动，超过阈值触发撕页 */
function bindTearDrag(pageEl) {
  pageEl.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (pageEl.classList.contains('tear-disabled')) return;
    const home = state.home;
    if (!home || home.mode !== 'manual' || !canTearToday()) return;
    e.preventDefault();
    const startX = e.clientX;
    const startY = e.clientY;
    let dx = 0;
    let dy = 0;
    let torn = false;
    try { pageEl.setPointerCapture(e.pointerId); } catch (err) { /* 忽略 */ }
    pageEl.classList.add('dragging');
    const move = (ev) => {
      dx = Math.min(180, Math.max(-20, ev.clientX - startX));
      dy = Math.min(16, Math.max(-140, ev.clientY - startY));
      const rot = -Math.min(9, Math.max(0, dx) * 0.055);
      pageEl.style.transform =
        'translate(' + (dx * 0.45).toFixed(1) + 'px,' + (dy * 0.45).toFixed(1) + 'px) ' +
        'rotate(' + rot.toFixed(2) + 'deg)';
    };
    const finish = () => {
      pageEl.removeEventListener('pointermove', move);
      pageEl.removeEventListener('pointerup', finish);
      pageEl.removeEventListener('pointercancel', finish);
      pageEl.classList.remove('dragging');
      if (torn) return;
      if (dx > 55 && dy < -35 && Math.hypot(dx, dy) > 90) {
        torn = true;
        doTear(pageEl);
      } else {
        pageEl.style.transform = '';
      }
    };
    pageEl.addEventListener('pointermove', move);
    pageEl.addEventListener('pointerup', finish);
    pageEl.addEventListener('pointercancel', finish);
  });
}

/* 碎纸屑特效：沿撕口（左下→右上）撒出纸片，先上扬再落下 */
function paperScraps(pageEl) {
  if (!pageEl || !pageEl.getBoundingClientRect) return;
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const rect = pageEl.getBoundingClientRect();
  if (!rect.width || !rect.height) return;

  const layer = document.createElement('div');
  layer.className = 'tear-scraps';
  const colors = ['#f8f2e2', '#efe4c9', '#fffdf6', '#e8dcc0', '#f3ead6'];

  for (let i = 0; i < 30; i++) {
    const t = Math.random();
    const x = rect.left + rect.width * (0.08 + t * 0.84) + (Math.random() * 2 - 1) * 26;
    const y = rect.bottom - rect.height * (0.08 + t * 0.78) + (Math.random() * 2 - 1) * 26;

    const scrap = document.createElement('span');
    scrap.className = 'paper-scrap';
    scrap.style.left = x.toFixed(1) + 'px';
    scrap.style.top = y.toFixed(1) + 'px';
    scrap.style.width = (3 + Math.random() * 7).toFixed(1) + 'px';
    scrap.style.height = (2 + Math.random() * 5).toFixed(1) + 'px';
    scrap.style.background = colors[i % colors.length];
    scrap.style.setProperty('--dx', ((0.3 + Math.random() * 0.7) * (Math.random() < 0.85 ? 1 : -1) * 150).toFixed(0) + 'px');
    scrap.style.setProperty('--dy', (80 + Math.random() * 170).toFixed(0) + 'px');
    scrap.style.setProperty('--rot', ((Math.random() * 2 - 1) * 320).toFixed(0) + 'deg');
    scrap.style.setProperty('--dur', (0.9 + Math.random() * 0.6).toFixed(2) + 's');
    scrap.style.setProperty('--delay', (Math.random() * 0.16).toFixed(2) + 's');
    layer.appendChild(scrap);
  }

  document.body.appendChild(layer);
  setTimeout(() => layer.remove(), 2200);
}

function advanceTearPage() {
  const home = state.home;
  home.traces.push(home.page);
  if (home.traces.length > HOME_TRACE_MAX) home.traces = home.traces.slice(-HOME_TRACE_MAX);
  home.page = nextHomeKey(home.page);
  saveState();
}

function doTear(pageEl) {
  if (pageEl.classList.contains('tearing')) return;
  pageEl.classList.add('tearing');
  paperScraps(pageEl);
  tearSound();
  let done = false;
  const finish = () => {
    if (done) return;
    done = true;
    advanceTearPage();
    if (currentView === 'home') renderWall();
  };
  pageEl.addEventListener('transitionend', finish);
  setTimeout(finish, 780);
}

/* 自动模式：补撕落后页（应用刚打开 / 切换模式 / 跨天） */
function catchUpTear() {
  const home = state.home;
  if (!home || home.mode !== 'auto') return;
  const today = homeKey(new Date());
  let n = 0;
  while (home.page < today && n < 3660) {
    home.traces.push(home.page);
    home.page = nextHomeKey(home.page);
    n++;
  }
  if (n === 0) return;
  if (home.traces.length > HOME_TRACE_MAX) home.traces = home.traces.slice(-HOME_TRACE_MAX);
  saveState();
  if (currentView === 'home') renderWall();
  toast('已自动撕去 ' + n + ' 页');
}

/* 每 30 秒 / 回到前台时检查：自动撕页 + 跨天刷新 */
function homeDayTick() {
  if (!state || !state.home) return;
  const home = state.home;
  const today = homeKey(new Date());
  if (home.mode === 'auto' && home.page < today) {
    // 打开首页且只差一天：播一段撕页动画更有仪式感
    if (currentView === 'home' && !document.hidden &&
        nextHomeKey(home.page) === today) {
      const page = $('#view-home .tear-page.top');
      if (page && !page.classList.contains('tearing')) {
        page.classList.add('tearing');
        paperScraps(page);
        tearSound();
        setTimeout(() => { advanceTearPage(); if (currentView === 'home') renderWall(); }, 700);
        return;
      }
    }
    catchUpTear();
    return;
  }
  if (homeDayCache !== today) {
    homeDayCache = today;
    if (currentView === 'home') renderHome();
  }
}

/* 照片墙：从当日及未来的待办里随机挑一事一卡（最多 8 张，按日期排列） */
function buildAutoCards(seed) {
  const today = startOfDay(new Date());
  const pool = state.tasks.filter((t) => {
    if (!t.due || t.done) return false;
    const d = new Date(t.due);
    if (isNaN(d.getTime())) return false;
    return startOfDay(d).getTime() >= today.getTime();
  });
  const rand = seededRand(strSeed(seed + '|tasks'));
  for (let i = pool.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  return pool.slice(0, 8).sort((a, b) => (a.due < b.due ? -1 : 1));
}

/* 和纸胶带装饰：按种子固定形状/颜色/位置 */
function addTape(node, seedKey) {
  const rand = seededRand(strSeed(seedKey + '|tape'));
  const kinds = ['a', 'b', 'c'];
  node.classList.add('has-tape', 'tape-' + kinds[Math.floor(rand() * kinds.length)]);
  node.style.setProperty('--tape-rot', (rand() * 10 - 5).toFixed(1) + 'deg');
  node.style.setProperty('--tape-x', Math.round(rand() * 52 - 6) + 'px');
}

/* 待办小卡：小日历版式（月/星期 + 大日期 + 事项 + 标签时间） */
function buildMiniCard(task) {
  const d = new Date(task.due);
  const allDay = typeof task.due === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(task.due);
  const isToday = startOfDay(d).getTime() === startOfDay(new Date()).getTime();
  const card = el('button', 'wall-card mini-cal' + (task.done ? ' done' : ''));
  card.type = 'button';
  card.dataset.id = task.id;
  card.title = task.title;

  const top = el('span', 'mini-cal-top');
  top.appendChild(el('span', 'mini-cal-date',
    (d.getMonth() + 1) + '月 · ' + (isToday ? '今天' : WEEK[d.getDay()])));
  top.appendChild(el('span', 'mini-cal-pin p-' + (task.priority || 'mid')));
  card.appendChild(top);

  card.appendChild(el('span', 'mini-cal-day', String(d.getDate())));
  card.appendChild(el('span', 'mini-cal-title', task.title));

  const foot = el('span', 'mini-cal-foot');
  const tags = task.tags || [];
  foot.appendChild(el('span', 'mini-cal-tag', tags.length ? tags[0] : '待办'));
  foot.appendChild(el('span', 'mini-cal-time',
    allDay ? '全天' : pad(d.getHours()) + ':' + pad(d.getMinutes())));
  card.appendChild(foot);

  addTape(card, 'task-' + task.id);
  return card;
}

function buildDelBtn(cardId) {
  const btn = el('button', 'card-del', '×');
  btn.type = 'button';
  btn.dataset.id = cardId;
  btn.title = '移除卡片';
  return btn;
}

function buildPhotoCard(card) {
  const box = el('div', 'wall-card is-photo wall-photo-card');
  box.dataset.id = card.id;
  box.title = '点击更换照片';
  const img = document.createElement('img');
  img.className = 'wall-photo';
  img.src = card.img;
  img.alt = '照片卡片';
  img.draggable = false;
  img.setAttribute('draggable', 'false');
  box.appendChild(img);
  const bar = el('div', 'photo-bar');
  bar.appendChild(el('span', null, '相册'));
  bar.appendChild(el('span', null, '点击更换'));
  box.appendChild(bar);
  box.appendChild(buildDelBtn(card.id));
  addTape(box, 'photo-' + card.id);
  return box;
}

/* 空白相框：引导上传照片（不入存储，贴上后才生成卡片） */
function buildPhotoSlot(seed) {
  const card = el('button', 'wall-card wall-photo-slot');
  card.type = 'button';
  card.dataset.seed = seed;
  const frame = el('span', 'photo-frame');
  frame.appendChild(el('span', 'photo-plus', '+'));
  frame.appendChild(el('span', 'photo-hint', '点击贴一张照片'));
  card.appendChild(frame);
  const foot = el('span', 'photo-foot');
  foot.appendChild(el('span', null, '相册'));
  foot.appendChild(el('span', null, '点击上传'));
  card.appendChild(foot);
  addTape(card, 'slot-' + seed);
  return card;
}

function buildNoteCard(card) {
  const box = el('div', 'wall-card wall-note');
  box.dataset.id = card.id;
  box.appendChild(el('div', 'note-text', card.text));
  const foot = el('div', 'note-foot');
  foot.appendChild(el('span', null, '自定义便签'));
  foot.appendChild(el('span', null,
    card.createdAt > 1000 ? new Date(card.createdAt).toLocaleDateString('zh-CN') : ''));
  box.appendChild(foot);
  box.appendChild(buildDelBtn(card.id));
  addTape(box, 'note-' + card.id);
  return box;
}

function applyCardJitter(node, seedKey, opts) {
  const rand = seededRand(strSeed(seedKey));
  const o = opts || {};
  const rot = (rand() * 2 - 1) * (o.strip ? 4 : 6);
  const tx = (rand() * 2 - 1) * (o.strip ? 18 : 12);
  const ty = (rand() * 2 - 1) * 3;
  const w = o.strip ? 138 + Math.round(rand() * 58) : 150 + Math.round(rand() * 60);
  node.style.width = 'min(100%, ' + w + 'px)';
  node.style.transform =
    'rotate(' + rot.toFixed(2) + 'deg) translate(' + tx.toFixed(1) + 'px,' + ty.toFixed(1) + 'px)';
  if (o.strip) {
    node.style.marginTop = Math.round(rand() * 14) + 'px';
  } else if (o.rail) {
    node.style.marginTop = Math.round(rand() * 20) - 6 + 'px';
    const align = rand();
    node.style.alignSelf = align < 0.34 ? 'flex-start' : align < 0.68 ? 'flex-end' : 'center';
  }
}

function applySavedOffset(node, card) {
  const x = Number(card.dx) || 0;
  const y = Number(card.dy) || 0;
  if (x || y) node.style.translate = x + 'px ' + y + 'px';
}

function renderWall() {
  const wall = $('#home-wall');
  if (!wall) return;
  const home = state.home;
  wall.textContent = '';
  homeDayCache = homeKey(new Date());
  const todayKey = homeKey(new Date());
  const seedKey = todayKey + '|' + (home.slotSeed || 1);

  // 主撕历：底层页 + 中层页(带撕痕) + 最新残留纸片 + 顶层当前页
  const cal = el('div', 'tear-cal');
  const body = el('div', 'tear-cal-body');

  const top = buildTearPage(home.page, true);
  if (!canTearToday() || home.mode === 'auto') top.classList.add('tear-disabled');
  bindTearDrag(top);

  const underKey = nextHomeKey(home.page);
  const under2Key = nextHomeKey(underKey);
  const under = buildTearPage(underKey, false);
  const under2 = buildTearPage(under2Key, false);
  under2.classList.add('under2');

  // 给非顶层纸页贴撕痕顶边：traces 里存的是"已经被撕掉的日期"
  // 最新一条 trace（traces[last]）= 刚被撕掉的那页，对应露出的 under 页的顶边
  // 次新一条（traces[last-1]）= 更早被撕掉的，对应 under2 的顶边
  const traces = home.traces || [];
  if (traces.length >= 1) appendPageTearEdge(under, traces[traces.length - 1]);
  if (traces.length >= 2) appendPageTearEdge(under2, traces[traces.length - 2]);

  // 残留纸片：最新一次撕页留下的半片纸，叠在 under 之上、top 之下
  const traceStack = el('div', 'tear-trace-stack');
  if (traces.length >= 1) {
    // 最新一条：带残留底边的完整残条
    traceStack.appendChild(buildTraceStrip(traces[traces.length - 1], { remnant: true }));
  }
  if (traces.length >= 2) {
    // 次新一条：小尺寸残条，叠在下方
    const older = buildTraceStrip(traces[traces.length - 2]);
    older.classList.add('trace-faded');
    traceStack.appendChild(older);
  }

  body.appendChild(under2);
  body.appendChild(under);
  if (traceStack.childElementCount) body.appendChild(traceStack);
  body.appendChild(top);
  cal.appendChild(body);

  const hint = el('div', 'tear-hint');
  if (home.mode === 'auto') hint.textContent = '自动模式 · 每日零点自动撕去旧页';
  else if (canTearToday()) {
    hint.textContent = '按住日历左下角，向右上轻撕 · 还差 ' +
      Math.round((parseHomeKey(todayKey) - parseHomeKey(home.page)) / 86400000) +
      ' 天追上今天';
  } else hint.textContent = '已撕到今天 · 明天再来';
  cal.appendChild(hint);

  // 小卡片：按种子洗牌后随机散落到主日历的上、下、左、右
  // 被用户拖到自由位置的卡片不参与排版，单独用绝对定位渲染
  const freeCards = home.cards.filter((c) => c.free);
  const items = [];
  home.cards.forEach((c) => { if (!c.free) items.push({ kind: 'card', card: c }); });
  buildAutoCards(seedKey).forEach((t) => items.push({ kind: 'task', task: t }));
  const rand = seededRand(strSeed(seedKey));
  for (let i = items.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [items[i], items[j]] = [items[j], items[i]];
  }

  const buildNode = (item) => {
    if (item.kind === 'task') return { node: buildMiniCard(item.task), seed: 'task-' + item.task.id };
    if (item.card.type === 'photo') return { node: buildPhotoCard(item.card), seed: item.card.seed || item.card.id };
    return { node: buildNoteCard(item.card), seed: item.card.id };
  };

  // 卡片只分布在左右两侧和底部：顶部保持空白，保证日历位置永远不变
  const stripCount = items.length >= 8 ? 2 : items.length >= 4 ? 1 : 0;
  const bottomItems = items.splice(0, stripCount);

  const stripBottom = el('div', 'wall-strip strip-bottom');
  const railLeft = el('div', 'wall-rail rail-left');
  const railRight = el('div', 'wall-rail rail-right');
  const mid = el('div', 'wall-mid');

  bottomItems.forEach((item) => {
    const { node, seed } = buildNode(item);
    applyCardJitter(node, seed, { strip: true });
    if (item.kind === 'card') applySavedOffset(node, item.card);
    stripBottom.appendChild(node);
  });

  items.forEach((item, i) => {
    const { node, seed } = buildNode(item);
    applyCardJitter(node, seed, { rail: true });
    if (item.kind === 'card') applySavedOffset(node, item.card);
    (i % 2 === 0 ? railLeft : railRight).appendChild(node);
  });

  // 照片位不足两个时补空白相框，引导上传（放到卡片较少的一侧）
  const photoCount = home.cards.filter((c) => c.type === 'photo').length;
  for (let i = photoCount; i < 2; i++) {
    const slot = buildPhotoSlot(todayKey + '-' + i + '-' + (home.slotSeed || 1));
    applyCardJitter(slot, 'slot-' + i + '-' + (home.slotSeed || 1), { rail: true });
    const side = railLeft.childElementCount <= railRight.childElementCount ? railLeft : railRight;
    side.appendChild(slot);
  }

  // 末尾加一张“添卡片”占位，也放在较少的一侧
  const addCard = el('button', 'wall-add-card', '＋ 加一张卡片');
  addCard.type = 'button';
  (railRight.childElementCount <= railLeft.childElementCount ? railRight : railLeft).appendChild(addCard);

  mid.appendChild(railLeft);
  mid.appendChild(cal);
  mid.appendChild(railRight);
  wall.appendChild(mid);
  if (bottomItems.length) wall.appendChild(stripBottom);

  // 自由摆放的卡片：绝对定位，不影响其他卡片
  if (freeCards.length) {
    const layer = el('div', 'wall-free-layer');
    freeCards.forEach((card) => {
      const node = card.type === 'photo' ? buildPhotoCard(card) : buildNoteCard(card);
      applyCardJitter(node, card.seed || card.id, {});
      node.style.position = 'absolute';
      node.style.left = Math.max(0, Number(card.fx) || 0) + 'px';
      node.style.top = Math.max(0, Number(card.fy) || 0) + 'px';
      layer.appendChild(node);
    });
    wall.appendChild(layer);
  }

  // 副标题：今天的日子 + 建除
  const t = new Date();
  const al = almanacOf(t.getFullYear(), t.getMonth() + 1, t.getDate());
  if (al) {
    $('#view-sub').textContent =
      '今天是农历' + al.lunar.monthCn + al.lunar.dayCn + ' · ' + al.jianchu + '日 · 宜' +
      (al.yi || '祭祀').split('、')[0];
  }
}

/* 新卡片放到墙上的空白处：绝对定位，不推动其他卡片 */
function placeFreeCard(card) {
  const wall = $('#home-wall');
  if (!wall) return;
  const wr = wall.getBoundingClientRect();
  const node = card.type === 'photo' ? buildPhotoCard(card) : buildNoteCard(card);
  applyCardJitter(node, card.seed || card.id, {});
  node.style.position = 'absolute';
  node.style.left = '0px';
  node.style.top = '0px';

  let layer = wall.querySelector('.wall-free-layer');
  if (!layer) {
    layer = el('div', 'wall-free-layer');
    wall.appendChild(layer);
  }
  layer.appendChild(node);

  const nr = node.getBoundingClientRect();
  const w = nr.width || 150;
  const h = nr.height || 160;
  const occupied = Array.from(wall.querySelectorAll('.wall-card, .tear-cal, .wall-add-card, .wall-photo-slot'))
    .filter((n) => n !== node)
    .map((n) => n.getBoundingClientRect());

  const stepX = Math.max(40, Math.round(w * 0.4));
  const stepY = Math.max(40, Math.round(h * 0.4));
  let spot = null;
  for (let y = 10; y <= wr.height - h - 10 && !spot; y += stepY) {
    for (let x = 10; x <= wr.width - w - 10; x += stepX) {
      const left = wr.left + x;
      const top = wr.top + y;
      const hit = occupied.some((o) =>
        !(left + w < o.left - 6 || left > o.right + 6 || top + h < o.top - 6 || top > o.bottom + 6)
      );
      if (!hit) { spot = { x, y }; break; }
    }
  }
  if (!spot) spot = { x: Math.max(10, wr.width - w - 16), y: Math.max(10, wr.height - h - 16) };

  card.free = true;
  card.fx = Math.round(spot.x);
  card.fy = Math.round(spot.y);
  node.style.left = card.fx + 'px';
  node.style.top = card.fy + 'px';
  saveState();
}

/* 照片压缩：最长边 680px、JPEG，控制 localStorage 占用 */
function compressImage(file) {
  return new Promise((resolve, reject) => {
    if (!/^image\//.test(file.type || '')) {
      reject(new Error('请选择图片文件'));
      return;
    }
    if (file.size > 12 * 1024 * 1024) {
      reject(new Error('图片太大，请选择 12MB 以内的照片'));
      return;
    }
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      try {
        const max = 680;
        let w = img.naturalWidth;
        let h = img.naturalHeight;
        const scale = Math.min(1, max / Math.max(w, h));
        w = Math.max(1, Math.round(w * scale));
        h = Math.max(1, Math.round(h * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        canvas.getContext('2d').drawImage(img, 0, 0, w, h);
        let out = canvas.toDataURL('image/jpeg', 0.82);
        if (out.length > 260000) out = canvas.toDataURL('image/jpeg', 0.6);
        URL.revokeObjectURL(url);
        resolve(out);
      } catch (err) {
        URL.revokeObjectURL(url);
        reject(err);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('图片读取失败，请换一张 JPG/PNG 图片（HEIC 格式需先转换）'));
    };
    img.src = url;
  });
}

/* 撕纸音效：白噪声 + 带通滤波合成，无外部资源 */
function tearSound() {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    audioCtx = audioCtx || new Ctx();
    if (audioCtx.state === 'suspended') audioCtx.resume();
    const dur = 0.32;
    const buf = audioCtx.createBuffer(1, Math.ceil(audioCtx.sampleRate * dur), audioCtx.sampleRate);
    const data = buf.getChannelData(0);
    for (let i = 0; i < data.length; i++) {
      const t = i / data.length;
      const env = Math.sin(Math.PI * Math.min(1, t * 1.15));
      data[i] = (Math.random() * 2 - 1) * env * (0.45 + 0.55 * Math.sin(t * Math.PI * 3));
    }
    const src = audioCtx.createBufferSource();
    src.buffer = buf;
    const bp = audioCtx.createBiquadFilter();
    bp.type = 'bandpass';
    bp.frequency.value = 2600;
    bp.Q.value = 0.7;
    const gain = audioCtx.createGain();
    gain.gain.value = 0.18;
    src.connect(bp);
    bp.connect(gain);
    gain.connect(audioCtx.destination);
    src.start();
  } catch (err) {
    /* 静默失败 */
  }
}

/* ---------- 照片墙卡片弹窗 ---------- */
function openWallCardModal() {
  wallPhotoTarget = null;
  wallPhotoSlotSeed = null;
  wallPhotoSlotEl = null;
  $('#wall-note-text').value = '';
  $('#wall-note-text').classList.add('hidden');
  $('#wall-photo-input').value = '';
  openModal('wall-card-modal');
}
function closeWallCardModal() {
  closeModal('wall-card-modal');
}
function onWallPhotoPick(e) {
  const file = e.target.files && e.target.files[0];
  e.target.value = '';
  if (!file) return;
  const targetId = wallPhotoTarget;
  const slotSeed = wallPhotoSlotSeed;
  const slotEl = wallPhotoSlotEl;
  wallPhotoTarget = null;
  wallPhotoSlotSeed = null;
  wallPhotoSlotEl = null;

  compressImage(file)
    .then((img) => {
      const home = state.home;
      if (targetId) {
        const card = home.cards.find((c) => c.id === targetId && c.type === 'photo');
        if (card) {
          card.img = img;
          saveState();
          if (currentView === 'home') {
            // 原地换图，不整墙重绘，避免位置跳动
            const imgEl = document.querySelector('.wall-photo-card[data-id="' + card.id + '"] img');
            if (imgEl) imgEl.src = img;
            else renderWall();
          }
          toast('已更换照片');
          return;
        }
      }
      if (home.cards.length >= HOME_PHOTO_MAX) {
        toast('照片墙最多 ' + HOME_PHOTO_MAX + ' 张自定义卡片');
        return;
      }
      const card = { id: uid(), type: 'photo', img, createdAt: Date.now() };
      if (slotSeed) card.seed = slotSeed;
      home.cards.push(card);
      saveState();
      if (currentView === 'home') {
        // 从空白相框上传：贴回原来那个位置，不重排整面墙
        if (slotEl && slotEl.parentNode && slotSeed) {
          const node = buildPhotoCard(card);
          applyCardJitter(node, slotSeed, { rail: true });
          slotEl.parentNode.replaceChild(node, slotEl);
          toast('照片已贴上');
          return;
        }
        // 从「加一张卡片」上传：放到空白处，其他卡片不动
        placeFreeCard(card);
        toast('照片已贴上照片墙');
        return;
      }
      toast('照片已贴上照片墙');
    })
    .catch((err) => toast(err && err.message ? err.message : '照片处理失败'));
}
function confirmWallCard() {
  const home = state.home;
  if (!home) return;
  const text = ($('#wall-note-text').value || '').trim();
  if (!text) {
    toast('先上传照片或输入便签内容');
    return;
  }
  if (home.cards.length >= HOME_PHOTO_MAX) {
    toast('照片墙最多 ' + HOME_PHOTO_MAX + ' 张自定义卡片');
    return;
  }
  home.cards.push({ id: uid(), type: 'note', text, createdAt: Date.now() });
  saveState();
  closeWallCardModal();
  if (currentView === 'home') placeFreeCard(home.cards[home.cards.length - 1]);
  toast('便签已贴上照片墙');
}
function deleteWallCard(id) {
  const home = state.home;
  if (!home) return;
  const before = home.cards.length;
  home.cards = home.cards.filter((c) => c.id !== id);
  if (home.cards.length !== before) {
    saveState();
    if (currentView === 'home') renderWall();
    toast('已移除卡片');
  }
}
function reshuffleWall() {
  const home = state.home;
  if (!home) return;
  home.slotSeed = (home.slotSeed || 1) + 1;
  saveState();
  if (currentView === 'home') renderWall();
  toast('已重新布置照片墙');
}

/* ============ 难忘今消：艾宾浩斯学习计划 ============ */
const RECALL_STAGES = [1, 2, 4, 7, 15, 30];
const RECALL_RETENTION = [42, 58, 70, 79, 86, 92];
const RECALL_TAG = '学习';

let recallPane = 'curve';
let reviewPage = 1;
let reviewPageSize = 10;
let reviewOrder = null;

function normalizeRecallStore(rec) {
  const src = rec && typeof rec === 'object' ? rec : {};
  const folders = (Array.isArray(src.folders) ? src.folders : [])
    .filter((f) => f && typeof f.name === 'string' && f.name.trim())
    .map((f) => ({
      id: f.id || uid(),
      name: f.name.trim().slice(0, 40),
      createdAt: Number(f.createdAt) || Date.now()
    }));
  const folderIds = {};
  folders.forEach((f) => { folderIds[f.id] = true; });

  const items = (Array.isArray(src.items) ? src.items : [])
    .filter((it) => it && typeof it.q === 'string' && it.q.trim())
    .map((it) => ({
      id: it.id || uid(),
      q: it.q.trim(),
      a: typeof it.a === 'string' ? it.a : '',
      folderId: folderIds[it.folderId] ? it.folderId : '',
      createdAt: Number(it.createdAt) || Date.now(),
      stage: Math.max(0, Math.min(RECALL_STAGES.length, Math.floor(Number(it.stage)) || 0)),
      learnedCount: Math.max(0, Math.floor(Number(it.learnedCount)) || 0),
      mastered: it.mastered === true,
      isNew: it.isNew === true,
      lastReviewAt: Number(it.lastReviewAt) || 0
    }));

  let active = typeof src.activeFolderId === 'string' ? src.activeFolderId : 'all';
  if (active !== 'all' && active !== '' && !folderIds[active]) active = 'all';

  return { folders, items, activeFolderId: active };
}

function recallStore() {
  if (!state.recall || typeof state.recall !== 'object') {
    state.recall = { items: [], folders: [], activeFolderId: 'all' };
  }
  if (!Array.isArray(state.recall.items)) state.recall.items = [];
  if (!Array.isArray(state.recall.folders)) state.recall.folders = [];
  if (typeof state.recall.activeFolderId !== 'string') state.recall.activeFolderId = 'all';
  return state.recall;
}

function recallItems() {
  return recallStore().items;
}

function recallItemById(id) {
  return recallItems().find((it) => it.id === id) || null;
}

function makeRecallItem(q, a, folderId) {
  return {
    id: uid(),
    q,
    a,
    folderId: folderId || '',
    createdAt: Date.now(),
    stage: 0,
    learnedCount: 0,
    mastered: false,
    isNew: true,
    lastReviewAt: 0
  };
}

/* ---------- 文件夹 ---------- */
function recallFolders() {
  return recallStore().folders;
}

function findRecallFolder(id) {
  return recallFolders().find((f) => f.id === id) || null;
}

function createRecallFolder(name) {
  const clean = String(name || '').trim().slice(0, 40);
  if (!clean) return null;
  const exist = recallFolders().find((f) => f.name === clean);
  if (exist) return exist;
  const folder = { id: uid(), name: clean, createdAt: Date.now() };
  recallFolders().push(folder);
  return folder;
}

// 复习页当前文件夹；'all' 表示全部，'' 表示未分类
function activeReviewFolder() {
  const store = recallStore();
  const id = store.activeFolderId;
  if (id === 'all' || id === '') return id;
  return findRecallFolder(id) ? id : 'all';
}

function folderItemCount(folderId) {
  return recallItems().filter((it) => (it.folderId || '') === folderId).length;
}

/* ---------- 与待办事项互通 ---------- */
function recallPendingTask(item) {
  return state.tasks.find((t) => t.recallId === item.id && !t.done) || null;
}

// 按当前阶段生成下一次复习待办（第 1/2/4/7/15/30 天 9:00）
function ensureRecallTask(item) {
  if (!item || item.mastered) return null;
  const idx = Math.max(0, Math.min(RECALL_STAGES.length, item.stage || 0));
  if (idx >= RECALL_STAGES.length) return null;
  if (recallPendingTask(item)) return null;
  if (state.tagOptions.indexOf(RECALL_TAG) < 0) state.tagOptions.push(RECALL_TAG);
  const d = startOfDay(new Date());
  d.setDate(d.getDate() + RECALL_STAGES[idx]);
  d.setHours(9, 0, 0, 0);
  const task = {
    id: uid(),
    title: '复习：' + item.q,
    due: toDateTimeValue(d),
    priority: 'mid',
    tags: [RECALL_TAG],
    repeat: 'none',
    subtasks: [],
    done: false,
    doneAt: 0,
    notified: false,
    createdAt: Date.now(),
    recallId: item.id
  };
  state.tasks.unshift(task);
  return task;
}

// 在「待办事项」里完成复习待办：推进到下一节点
function recallAdvanceFromTask(task) {
  const item = recallItemById(task.recallId);
  if (!item || item.mastered) return;
  item.stage = Math.min(RECALL_STAGES.length, (item.stage || 0) + 1);
  item.lastReviewAt = Date.now();
  ensureRecallTask(item);
}

// 撤销完成：回退一个节点并重建待办
function recallUndoTask(task) {
  const item = recallItemById(task.recallId);
  if (!item || item.mastered) return;
  item.stage = Math.max(0, (item.stage || 0) - 1);
  state.tasks = state.tasks.filter((t) => !(t.recallId === item.id && !t.done));
  ensureRecallTask(item);
}

/* ---------- 面板切换与渲染 ---------- */
function switchRecallPane(pane) {
  recallPane = pane;
  $$('.recall-tab').forEach((b) => b.classList.toggle('active', b.dataset.pane === pane));
  ['curve', 'register', 'review'].forEach((p) => {
    $('#recall-pane-' + p).classList.toggle('hidden', p !== pane);
  });
  if (pane === 'curve') { renderEbbinghaus(); renderRecallStats(); }
  if (pane === 'review') renderReviewList();
  if (pane === 'register') renderRegisterFolders();
}

function renderRecall() {
  switchRecallPane(recallPane);
}

function renderEbbinghaus() {
  const box = $('#eb-chart');
  if (!box) return;
  const W = 640, H = 250, padL = 40, padR = 16, padT = 28, padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const x = (d) => padL + Math.sqrt(Math.max(0, d) / 30) * plotW;
  const y = (v) => padT + (1 - v / 100) * plotH;

  let s = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="艾宾浩斯记忆曲线">';
  s += '<line x1="' + padL + '" y1="' + (H - padB) + '" x2="' + (W - padR) + '" y2="' + (H - padB) +
    '" stroke="#e6e6e6" stroke-width="1"/>';
  [0, 25, 50, 75, 100].forEach((v) => {
    const yy = y(v).toFixed(1);
    s += '<line x1="' + padL + '" y1="' + yy + '" x2="' + (W - padR) + '" y2="' + yy +
      '" stroke="#f2f2f2" stroke-width="1"/>';
    s += '<text x="' + (padL - 8) + '" y="' + (y(v) + 3).toFixed(1) +
      '" text-anchor="end" font-size="9" fill="#b7bac0">' + v + '%</text>';
  });

  let prevDay = 0;
  RECALL_STAGES.forEach((day, i) => {
    const ret = RECALL_RETENTION[i];
    const x0 = x(prevDay), x1 = x(day);
    const c1 = x0 + (x1 - x0) * 0.5;
    const c2 = x1 - (x1 - x0) * 0.12;
    s += '<path d="M ' + x0.toFixed(1) + ' ' + y(100).toFixed(1) +
      ' C ' + c1.toFixed(1) + ' ' + y(100).toFixed(1) +
      ' ' + c2.toFixed(1) + ' ' + y(ret).toFixed(1) +
      ' ' + x1.toFixed(1) + ' ' + y(ret).toFixed(1) +
      '" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" opacity="0.85"/>';
    s += '<line x1="' + x1.toFixed(1) + '" y1="' + y(ret).toFixed(1) + '" x2="' + x1.toFixed(1) +
      '" y2="' + y(100).toFixed(1) + '" stroke="#9fbaf2" stroke-width="1.2" stroke-dasharray="3 3"/>';
    s += '<circle cx="' + x1.toFixed(1) + '" cy="' + y(100).toFixed(1) +
      '" r="3.4" fill="#fff" stroke="var(--accent)" stroke-width="1.8"/>';
    s += '<text x="' + x1.toFixed(1) + '" y="' + (H - padB + 16) +
      '" text-anchor="middle" font-size="9.5" fill="#8f939b">' + day + '天</text>';
    prevDay = day;
  });
  s += '<text x="' + padL + '" y="' + (padT - 10) + '" font-size="9" fill="#b7bac0">记忆留存</text>';
  s += '</svg>';
  box.innerHTML = s;
}

function renderRecallStats() {
  const box = $('#recall-stats');
  if (!box) return;
  const items = recallItems();
  const mastered = items.filter((it) => it.mastered).length;
  const end = startOfDay(new Date());
  end.setHours(23, 59, 59, 999);
  const dueToday = state.tasks.filter(
    (t) => t.recallId && !t.done && t.due && new Date(t.due).getTime() <= end.getTime()
  ).length;

  box.textContent = '';
  const rows = [
    { n: items.length, label: '知识点总数' },
    { n: mastered, label: '已掌握' },
    { n: dueToday, label: '今日待复习' }
  ];
  rows.forEach((r) => {
    const card = el('div', 'recall-stat');
    card.appendChild(el('b', '', String(r.n)));
    card.appendChild(el('span', '', r.label));
    box.appendChild(card);
  });
}

/* ---------- 复习列表 ---------- */
function orderedReviewItems() {
  const active = activeReviewFolder();
  const items = recallItems().filter((it) => (active === 'all' ? true : (it.folderId || '') === active));
  const ids = items.map((it) => it.id);
  if (!reviewOrder) {
    reviewOrder = ids.slice();
  } else {
    reviewOrder = reviewOrder.filter((id) => ids.indexOf(id) >= 0);
    ids.forEach((id) => { if (reviewOrder.indexOf(id) < 0) reviewOrder.unshift(id); });
  }
  const map = {};
  items.forEach((it) => { map[it.id] = it; });
  return reviewOrder.map((id) => map[id]).filter(Boolean);
}

function buildReviewItem(it) {
  const row = el('div', 'rc-item' + (it.mastered ? ' mastered' : ''));
  row.dataset.id = it.id;

  const checkWrap = el('label', 'rc-check');
  const cb = document.createElement('input');
  cb.type = 'checkbox';
  cb.checked = it.mastered;
  cb.setAttribute('aria-label', '已掌握');
  checkWrap.appendChild(cb);
  row.appendChild(checkWrap);

  const main = el('div', 'rc-main');
  const qBtn = el('button', 'rc-q', it.q);
  qBtn.type = 'button';
  main.appendChild(qBtn);
  const ans = el('div', 'rc-a hidden', it.a || '（暂无答案）');
  main.appendChild(ans);
  row.appendChild(main);

  const meta = el('div', 'rc-meta');
  if (it.isNew && !it.mastered) meta.appendChild(el('span', 'rc-new', '新问题'));
  if (it.learnedCount > 0) {
    meta.appendChild(el('span', 'rc-learned', '已学习 ' + it.learnedCount + ' 遍'));
  }
  const del = el('button', 'rc-del', '×');
  del.type = 'button';
  del.title = '删除';
  meta.appendChild(del);
  row.appendChild(meta);

  return row;
}

function renderReviewList() {
  const list = $('#review-list');
  if (!list) return;
  renderReviewFolders();
  const all = orderedReviewItems();
  // 勾选“已掌握”只是隐藏，不删除；可点右上角「一键复活」恢复显示
  const visible = all.filter((it) => !it.mastered);
  const mastered = all.length - visible.length;
  const stats = $('#review-stats');
  if (stats) {
    stats.textContent = '共 ' + all.length + ' 条 · 已掌握 ' + mastered + ' 条' +
      (mastered ? '（已隐藏）' : '');
  }

  list.textContent = '';
  if (!visible.length) {
    const active = activeReviewFolder();
    const tip = all.length
      ? '勾选的问答对已隐藏，点右上角「一键复活」即可恢复显示'
      : active === 'all'
        ? '还没有问答对，先去「登记」上传文件吧'
        : active === '' ? '「未分类」里还没有问答对' : '这个文件夹里还没有问答对';
    list.appendChild(el('div', 'recall-empty', tip));
    renderReviewPager(0);
    return;
  }

  const pages = Math.max(1, Math.ceil(visible.length / reviewPageSize));
  if (reviewPage > pages) reviewPage = pages;
  if (reviewPage < 1) reviewPage = 1;
  const start = (reviewPage - 1) * reviewPageSize;
  visible.slice(start, start + reviewPageSize).forEach((it) => list.appendChild(buildReviewItem(it)));
  renderReviewPager(pages);
}

function renderReviewPager(pages) {
  const pager = $('#review-pager');
  if (!pager) return;
  pager.textContent = '';
  if (!pages || pages <= 1) return;

  const mkBtn = (label, page, disabled, active) => {
    const b = el('button', 'pager-btn' + (active ? ' active' : ''), label);
    b.type = 'button';
    if (disabled) b.disabled = true;
    if (!disabled && !active) {
      b.addEventListener('click', () => { reviewPage = page; renderReviewList(); });
    }
    return b;
  };

  pager.appendChild(mkBtn('‹', reviewPage - 1, reviewPage <= 1, false));

  let from = Math.max(1, reviewPage - 2);
  let to = Math.min(pages, from + 4);
  from = Math.max(1, to - 4);
  if (from > 1) {
    pager.appendChild(mkBtn('1', 1, false, reviewPage === 1));
    if (from > 2) pager.appendChild(el('span', 'pager-info', '…'));
  }
  for (let i = from; i <= to; i++) {
    pager.appendChild(mkBtn(String(i), i, false, i === reviewPage));
  }
  if (to < pages) {
    if (to < pages - 1) pager.appendChild(el('span', 'pager-info', '…'));
    pager.appendChild(mkBtn(String(pages), pages, false, reviewPage === pages));
  }

  pager.appendChild(mkBtn('›', reviewPage + 1, reviewPage >= pages, false));
}

function crumbleRow(row, done) {
  // 破碎成纸屑：碎片向外飞散，整行随之消散
  const n = 18;
  for (let i = 0; i < n; i++) {
    const strip = i % 3 === 0;
    const shard = el('span', 'rc-shard' + (strip ? ' strip' : ''));
    const w = strip ? 10 + Math.random() * 16 : 4 + Math.random() * 6;
    const h = strip ? 2 + Math.random() * 1.6 : w;
    shard.style.left = (6 + Math.random() * 88).toFixed(1) + '%';
    shard.style.top = (10 + Math.random() * 70).toFixed(1) + '%';
    shard.style.width = w.toFixed(1) + 'px';
    shard.style.height = h.toFixed(1) + 'px';
    shard.style.setProperty('--sx', ((Math.random() * 2 - 1) * 95).toFixed(0) + 'px');
    shard.style.setProperty('--sy', ((Math.random() * 1.6 - 0.55) * 90).toFixed(0) + 'px');
    shard.style.setProperty('--sr', (Math.random() * 420 - 210).toFixed(0) + 'deg');
    shard.style.background = i % 3 === 0 ? '#e8e2d3' : i % 3 === 1 ? '#cfd6e6' : '#f0ebe0';
    shard.style.animationDelay = (Math.random() * 90).toFixed(0) + 'ms';
    row.appendChild(shard);
    setTimeout(() => shard.remove(), 900);
  }
  row.classList.add('crumbling');
  setTimeout(() => {
    row.classList.remove('crumbling');
    if (done) done();
  }, 620);
}

function setRecallMastered(id, checked) {
  const item = recallItemById(id);
  if (!item) return;
  if (checked) {
    item.learnedCount = (item.learnedCount || 0) + 1;
    item.mastered = true;
    item.isNew = false;
    item.lastReviewAt = Date.now();
    // 已掌握：把还没完成的复习待办一并完成
    state.tasks.forEach((t) => {
      if (t.recallId === id && !t.done) {
        t.done = true;
        t.doneAt = Date.now();
      }
    });
  } else {
    item.learnedCount = Math.max(0, (item.learnedCount || 0) - 1);
    item.mastered = false;
    ensureRecallTask(item);
  }
  saveState();
  renderReviewList();
  renderRecallStats();
  if (currentView === 'tasks') renderTasks();
}

// 一键复活：把所有被勾选隐藏的问答对恢复为正常显示
function reviveRecallItems() {
  const hidden = recallItems().filter((it) => it.mastered);
  if (!hidden.length) {
    toast('没有已勾选隐藏的问答对');
    return;
  }
  hidden.forEach((it) => {
    it.mastered = false;
    it.isNew = false;
    it.learnedCount = Math.max(0, (it.learnedCount || 0) - 1);
    ensureRecallTask(it);
  });
  saveState();
  renderReviewList();
  renderRecallStats();
  if (currentView === 'tasks') renderTasks();
  toast('已复活 ' + hidden.length + ' 条问答对');
}

function shuffleReview() {
  const ids = orderedReviewItems().map((it) => it.id);
  for (let i = ids.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    const tmp = ids[i];
    ids[i] = ids[j];
    ids[j] = tmp;
  }
  reviewOrder = ids;
  reviewPage = 1;
  renderReviewList();
  toast('已随机打乱');
}

/* ---------- 登记 ---------- */
function saveRecallPair() {
  const q = ($('#recall-q').value || '').trim();
  const a = ($('#recall-a').value || '').trim();
  if (!q) { toast('先写下问题'); $('#recall-q').focus(); return; }
  if (recallItems().some((it) => it.q === q)) { toast('这个问题已经登记过了'); return; }

  const sel = $('#recall-folder-select');
  const folderId = sel && findRecallFolder(sel.value) ? sel.value : '';
  const item = makeRecallItem(q, a, folderId);
  recallItems().unshift(item);
  ensureRecallTask(item);
  reviewOrder = null;
  reviewPage = 1;

  $('#recall-q').value = '';
  $('#recall-a').value = '';
  saveState();
  toast('已登记，明天开始复习');
  renderRecallStats();
  renderRegisterFolders();
  if (recallPane === 'review') renderReviewList();
  if (currentView === 'tasks') renderTasks();
  $('#recall-q').focus();
}

/* ---------- 文件导入 ---------- */
function readFileBuffer(file) {
  return new Promise((resolve) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => resolve(null);
    reader.readAsArrayBuffer(file);
  });
}

function readFileText(file) {
  return readFileBuffer(file).then((buf) => {
    if (!buf) return '';
    let text = '';
    try {
      text = new TextDecoder('utf-8', { fatal: false }).decode(buf);
      // 中文 txt 常见 GBK 编码：出现替换字符时再试一次
      if (text.indexOf('\uFFFD') >= 0) {
        try { text = new TextDecoder('gbk').decode(buf); } catch (_) { /* 保持 utf-8 结果 */ }
      }
    } catch (_) {
      text = '';
    }
    return text;
  });
}

// 文本：支持「问题 | 答案」「问：…/答：…」以及制表符分隔
function parsePairsFromText(text) {
  const lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
  const pairs = [];
  let cur = null;
  const flush = () => {
    if (cur && cur.q && cur.q.trim()) {
      pairs.push({ q: cur.q.trim(), a: (cur.a || '').trim() });
    }
    cur = null;
  };

  lines.forEach((raw) => {
    const line = raw.trim();
    if (!line || line.charAt(0) === '#') return;

    const qMatch = line.match(/^(?:问|问题|Q)\s*[:：]\s*(.*)$/);
    if (qMatch) { flush(); cur = { q: qMatch[1], a: '' }; return; }

    const aMatch = line.match(/^(?:答|答案|A)\s*[:：]\s*(.*)$/);
    if (aMatch) {
      if (cur) cur.a = cur.a ? cur.a + '\n' + aMatch[1] : aMatch[1];
      return;
    }

    if (cur) {
      cur.a = cur.a ? cur.a + '\n' + line : line;
      return;
    }

    const parts = line.split(/\s*\|\|\s*|\t|\s*\|\s*/);
    if (parts.length >= 2) {
      const q = parts.shift().trim();
      const a = parts.join(' | ').trim();
      if (q) pairs.push({ q, a });
    }
  });
  flush();
  return pairs;
}

// 极简 CSV 解析（支持引号包裹与转义）
function parseCSVRows(text) {
  const src = String(text || '').replace(/\r\n?/g, '\n');
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;
  for (let i = 0; i < src.length; i++) {
    const c = src.charAt(i);
    if (inQuotes) {
      if (c === '"') {
        if (src.charAt(i + 1) === '"') { cell += '"'; i++; } else { inQuotes = false; }
      } else {
        cell += c;
      }
      continue;
    }
    if (c === '"') { inQuotes = true; continue; }
    if (c === ',') { row.push(cell); cell = ''; continue; }
    if (c === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; continue; }
    cell += c;
  }
  row.push(cell);
  if (row.length > 1 || row[0] !== '') rows.push(row);
  return rows;
}

function parsePairsFromCSV(text) {
  const rows = parseCSVRows(text);
  const pairs = [];
  rows.forEach((row, i) => {
    const q = String(row[0] || '').trim();
    const a = String(row[1] || '').trim();
    if (!q) return;
    if (i === 0 && /^(问题|题目|question|q)$/i.test(q)) return;
    pairs.push({ q, a });
  });
  return pairs;
}

// Excel：用 SheetJS 读取，取每个工作表的第 1、2 列（问题、答案）
function parsePairsFromWorkbook(buf) {
  if (typeof XLSX === 'undefined' || !buf) return [];
  let wb;
  try {
    wb = XLSX.read(new Uint8Array(buf), { type: 'array' });
  } catch (_) {
    return [];
  }
  const pairs = [];
  wb.SheetNames.forEach((name) => {
    const sheet = wb.Sheets[name];
    if (!sheet) return;
    const rows = XLSX.utils.sheet_to_json(sheet, { header: 1, blankrows: false, defval: '' });
    rows.forEach((row, i) => {
      const q = String(row[0] == null ? '' : row[0]).trim();
      const a = String(row[1] == null ? '' : row[1]).trim();
      if (!q) return;
      if (i === 0 && /^(问题|题目|question|q)$/i.test(q)) return;
      pairs.push({ q, a });
    });
  });
  return pairs;
}

function handleRecallFiles(files) {
  const list = Array.prototype.slice.call(files || []);
  if (!list.length) return;
  const jobs = list.map((file) => {
    const ext = (file.name.split('.').pop() || '').toLowerCase();
    if (ext === 'xlsx' || ext === 'xls') {
      if (typeof XLSX === 'undefined') {
        toast('Excel 解析库未加载，请把表格另存为 CSV 后导入');
        return Promise.resolve({ name: file.name, pairs: [] });
      }
      return readFileBuffer(file).then((buf) => ({ name: file.name, pairs: parsePairsFromWorkbook(buf) }));
    }
    return readFileText(file).then((text) => ({
      name: file.name,
      pairs: ext === 'csv' ? parsePairsFromCSV(text) : parsePairsFromText(text)
    }));
  });

  Promise.all(jobs).then((results) => {
    const modeEl = document.querySelector('input[name="recall-import-mode"]:checked');
    const mode = modeEl ? modeEl.value : 'replace';
    const targetEl = document.querySelector('input[name="recall-import-target"]:checked');
    const perFile = !targetEl || targetEl.value !== 'current';

    let imported = 0;
    let folderCount = 0;
    let canceled = 0;
    results.forEach((group) => {
      if (!group.pairs.length) return;
      let folderId = '';
      if (perFile) {
        // 默认名取文件名，但去掉浏览器重复下载自动加的「 (1)」「 - 副本」等后缀
        const base = group.name
          .replace(/\.[^.]+$/, '')
          .replace(/\s*\(\d+\)$/, '')
          .replace(/\s*[-_]\s*副本$/, '')
          .trim() || '未命名';
        const input = window.prompt(
          '给这批问答命名（作为文件夹名）：\n' + group.name + '（' + group.pairs.length + ' 条）',
          base
        );
        if (input === null) { canceled++; return; }
        const name = String(input).trim();
        if (!name) { toast('文件夹名不能为空'); canceled++; return; }
        const folder = createRecallFolder(name);
        folderId = folder ? folder.id : '';
        folderCount++;
      } else {
        const sel = $('#recall-folder-select');
        folderId = sel && findRecallFolder(sel.value) ? sel.value : '';
        folderCount = 1;
      }
      const n = importRecallPairs(group.pairs, mode, folderId);
      if (n > 0) {
        imported += n;
        recallStore().activeFolderId = folderId;
      }
    });

    if (!imported) {
      if (!canceled) toast('文件里没有识别到问答对');
      return;
    }
    saveState();
    renderRegisterFolders();
    renderReviewList();
    renderRecallStats();
    if (currentView === 'tasks') renderTasks();
    toast('已导入 ' + imported + ' 条' + (perFile ? '，共 ' + folderCount + ' 个文件夹' : ''));
  });
}

function importRecallPairs(pairs, mode, folderId) {
  const store = recallStore();
  const target = folderId || '';
  const clean = [];
  const seen = {};
  pairs.forEach((p) => {
    const q = String(p.q || '').trim().slice(0, 200);
    if (!q || seen[q]) return;
    seen[q] = true;
    clean.push({ q, a: String(p.a || '').trim().slice(0, 2000) });
  });
  if (!clean.length) return 0;

  if (mode === 'replace') {
    // 只替换目标文件夹内的问答，其他文件夹不受影响
    const oldMap = {};
    store.items.forEach((it) => { if ((it.folderId || '') === target) oldMap[it.q] = it; });
    const next = clean.map((p) => {
      const old = oldMap[p.q];
      if (old) {
        if (p.a) old.a = p.a;
        old.isNew = false;
        return old;
      }
      return makeRecallItem(p.q, p.a, target);
    });
    const alive = {};
    next.forEach((it) => { alive[it.id] = true; });
    const removed = {};
    store.items.forEach((it) => {
      if ((it.folderId || '') === target && !alive[it.id]) removed[it.id] = true;
    });
    // 清掉被替换掉的问答对应的未完成复习待办
    state.tasks = state.tasks.filter((t) => !(t.recallId && removed[t.recallId] && !t.done));
    store.items = store.items.filter((it) => (it.folderId || '') !== target).concat(next);
  } else {
    const exists = {};
    store.items.forEach((it) => { if ((it.folderId || '') === target) exists[it.q] = true; });
    clean.forEach((p) => {
      if (exists[p.q]) return;
      exists[p.q] = true;
      store.items.unshift(makeRecallItem(p.q, p.a, target));
    });
  }

  store.items.forEach((it) => ensureRecallTask(it));
  reviewOrder = null;
  reviewPage = 1;
  saveState();
  renderRecallStats();
  if (recallPane === 'review') renderReviewList();
  if (currentView === 'tasks') renderTasks();
  return clean.length;
}

/* ---------- 文件夹渲染与管理 ---------- */
function renderRegisterFolders() {
  const sel = $('#recall-folder-select');
  if (!sel) return;
  const store = recallStore();
  const prev = sel.value;
  sel.textContent = '';

  const none = document.createElement('option');
  none.value = '';
  none.textContent = '未分类';
  sel.appendChild(none);

  store.folders.forEach((f) => {
    const opt = document.createElement('option');
    opt.value = f.id;
    opt.textContent = f.name + ' · ' + folderItemCount(f.id) + ' 条';
    sel.appendChild(opt);
  });

  const values = Array.prototype.map.call(sel.options, (o) => o.value);
  if (prev && values.indexOf(prev) >= 0) {
    sel.value = prev;
  } else if (store.activeFolderId !== 'all' && values.indexOf(store.activeFolderId) >= 0) {
    sel.value = store.activeFolderId;
  } else {
    sel.value = '';
  }
}

function renderReviewFolders() {
  const box = $('#review-folders');
  if (!box) return;
  const store = recallStore();
  const active = activeReviewFolder();
  const items = store.items;
  const unclassified = items.filter((it) => !it.folderId).length;
  const show = store.folders.length > 0 || unclassified > 0;

  box.classList.toggle('hidden', !show);
  box.textContent = '';
  if (!show) return;

  const mk = (id, label, count) => {
    const chip = el('button', 'folder-chip' + (active === id ? ' active' : ''), label + ' ' + count);
    chip.type = 'button';
    if (active !== id) {
      chip.addEventListener('click', () => {
        store.activeFolderId = id;
        reviewOrder = null;
        reviewPage = 1;
        saveState();
        renderReviewList();
      });
    }
    box.appendChild(chip);
  };

  mk('all', '全部', items.length);
  store.folders.forEach((f) => {
    mk(f.id, f.name, items.filter((it) => it.folderId === f.id).length);
  });
  if (unclassified) mk('', '未分类', unclassified);
}

function deleteRecallFolder(id) {
  const store = recallStore();
  const folder = store.folders.find((f) => f.id === id);
  if (!folder) return;
  const owned = store.items.filter((it) => it.folderId === id);
  const msg = '删除文件夹「' + folder.name + '」？\n其中 ' + owned.length + ' 条问答对和未完成的复习待办会一起删除。';
  if (!window.confirm(msg)) return;

  const ownedIds = {};
  owned.forEach((it) => { ownedIds[it.id] = true; });
  store.items = store.items.filter((it) => it.folderId !== id);
  state.tasks = state.tasks.filter((t) => !(t.recallId && ownedIds[t.recallId] && !t.done));
  store.folders = store.folders.filter((f) => f.id !== id);
  if (store.activeFolderId === id) store.activeFolderId = 'all';

  reviewOrder = null;
  reviewPage = 1;
  saveState();
  renderRegisterFolders();
  renderReviewList();
  renderRecallStats();
  if (currentView === 'tasks') renderTasks();
  toast('已删除文件夹');
}

/* ---------- 事件绑定 ---------- */
function bindRecallEvents() {
  const tabs = $('#recall-tabs');
  if (!tabs) return;

  tabs.addEventListener('click', (e) => {
    const tab = e.target.closest('.recall-tab');
    if (tab) switchRecallPane(tab.dataset.pane);
  });

  // 文件夹管理
  $('#recall-folder-new').addEventListener('click', () => {
    const name = window.prompt('新建文件夹名称（建议用文档名，例如：大模型笔记）');
    if (name === null) return;
    const folder = createRecallFolder(name);
    if (!folder) { toast('名称不能为空'); return; }
    saveState();
    renderRegisterFolders();
    const sel = $('#recall-folder-select');
    if (sel) sel.value = folder.id;
    toast('已创建文件夹「' + folder.name + '」');
  });

  $('#recall-folder-rename').addEventListener('click', () => {
    const folder = findRecallFolder($('#recall-folder-select').value);
    if (!folder) { toast('先选择一个文件夹'); return; }
    const name = window.prompt('重命名文件夹', folder.name);
    if (name === null) return;
    const clean = String(name).trim().slice(0, 40);
    if (!clean) { toast('名称不能为空'); return; }
    folder.name = clean;
    saveState();
    renderRegisterFolders();
    renderReviewList();
  });

  $('#recall-folder-del').addEventListener('click', () => {
    const folder = findRecallFolder($('#recall-folder-select').value);
    if (!folder) { toast('先选择一个文件夹'); return; }
    deleteRecallFolder(folder.id);
  });

  $('#recall-save').addEventListener('click', saveRecallPair);
  $('#recall-q').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); $('#recall-a').focus(); }
  });

  // 拖拽与文件选择：点击整个区域都能打开文件选择
  const drop = $('#recall-drop');
  const fileInput = $('#recall-file');
  drop.addEventListener('click', (e) => {
    if (e.target === fileInput) return;
    fileInput.click();
  });
  fileInput.addEventListener('change', () => {
    handleRecallFiles(fileInput.files);
    fileInput.value = '';
  });
  ['dragenter', 'dragover'].forEach((ev) => {
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('dragover'); });
  });
  drop.addEventListener('dragleave', (e) => {
    e.preventDefault();
    if (e.relatedTarget && drop.contains(e.relatedTarget)) return;
    drop.classList.remove('dragover');
  });
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    drop.classList.remove('dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
      handleRecallFiles(e.dataTransfer.files);
    }
  });

  // 复习列表：勾选掌握 / 展开答案 / 删除
  $('#review-list').addEventListener('change', (e) => {    const cb = e.target.closest('input[type="checkbox"]');
    if (!cb) return;
    const row = cb.closest('.rc-item');
    if (!row) return;
    const id = row.dataset.id;
    if (cb.checked) crumbleRow(row, () => setRecallMastered(id, true));
    else setRecallMastered(id, false);
  });
  $('#review-list').addEventListener('click', (e) => {
    const q = e.target.closest('.rc-q');
    if (q) {
      const ans = q.parentElement.querySelector('.rc-a');
      if (ans) ans.classList.toggle('hidden');
      return;
    }
    const del = e.target.closest('.rc-del');
    if (del) {
      const row = del.closest('.rc-item');
      const id = row && row.dataset.id;
      const item = recallItemById(id);
      if (!item) return;
      if (!window.confirm('删除这个问答对？已生成的复习待办也会移除。')) return;
      deleteRecallItem(id);
      toast('已删除');
    }
  });

  $('#recall-shuffle').addEventListener('click', shuffleReview);
  $('#recall-revive').addEventListener('click', reviveRecallItems);
  $('#recall-page-size').addEventListener('change', (e) => {
    reviewPageSize = Number(e.target.value) || 10;
    reviewPage = 1;
    renderReviewList();
  });
}

function deleteRecallItem(id) {
  const store = recallStore();
  store.items = store.items.filter((it) => it.id !== id);
  state.tasks = state.tasks.filter((t) => !(t.recallId === id && !t.done));
  reviewOrder = null;
  saveState();
  renderReviewList();
  renderRecallStats();
  renderRegisterFolders();
  if (currentView === 'tasks') renderTasks();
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
