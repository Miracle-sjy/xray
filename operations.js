const $ops = (selector) => document.querySelector(selector);
const opsState = {
  analysis: null,
  credentials: [],
  historyCursor: 0,
  historyNextCursor: 0,
  historyBackStack: [],
  historyLoaded: false,
};

function opsText(tag, value, className = '') {
  const node = document.createElement(tag);
  node.textContent = value == null || value === '' ? '无' : String(value);
  if (className) node.className = className;
  return node;
}

function opsFormatTime(value) {
  if (!value) return '无';
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return String(value);
  const pad = (part) => String(part).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

async function opsJSON(path, options = {}) {
  const response = await fetch(path, {cache: 'no-store', ...options});
  const data = await response.json();
  if (response.status === 401) {
    location.replace('/login');
    throw new Error('登录已失效');
  }
  if (!response.ok || data.ok === false) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function opsEmpty(parent, columns, message) {
  const row = document.createElement('tr');
  const cell = opsText('td', message, 'muted');
  cell.colSpan = columns;
  row.append(cell);
  parent.append(row);
}

function renderOpsMetrics(metrics = {}) {
  const root = $ops('#ops-metrics');
  const frag = document.createDocumentFragment();
  const specs = [
    ['accepted', '已接受连接'],
    ['unique_clients', '来源 IP'],
    ['failures', '失败记录'],
    ['restarts', '服务启动'],
    ['last_activity', '最后活动'],
  ];
  for (const [key, label] of specs) {
    const card = document.createElement('article');
    card.className = 'card metric-card';
    card.append(opsText('span', label, 'metric-label'));
    const rawVal = key === 'last_activity'
      ? opsFormatTime(metrics[key])
      : Number(metrics[key] ?? 0).toLocaleString('zh-CN');
    const valNode = opsText('strong', rawVal, 'metric-value');
    if (key === 'last_activity') valNode.style.fontSize = '15px';
    card.append(valNode);
    frag.append(card);
  }
  root.replaceChildren(frag);
}

function renderOpsClients(items = []) {
  const root = $ops('#ops-clients');
  const frag = document.createDocumentFragment();
  if (!items.length) {
    opsEmpty(frag, 5, '所选时间范围内没有来源记录');
    root.replaceChildren(frag);
    return;
  }
  items.forEach((item, index) => {
    const row = document.createElement('tr');
    const ipCell = document.createElement('td');
    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'ops-link-button';
    toggle.textContent = item.ip || '未知';
    toggle.setAttribute('aria-expanded', 'false');
    const detailId = `ops-client-detail-${index}`;
    toggle.setAttribute('aria-controls', detailId);
    ipCell.append(toggle);

    const geo = item.geo || {};
    const geoCell = document.createElement('td');
    geoCell.append(opsText('div', geo.label || '位置暂不可用'));
    const network = [geo.isp, geo.asn].filter(Boolean).join(' · ');
    if (network) geoCell.append(opsText('div', network, 'muted small-text'));

    const shareCell = document.createElement('td');
    const bar = document.createElement('span');
    bar.className = 'share-bar-mini';
    const fill = document.createElement('span');
    fill.style.width = `${Math.min(100, Number(item.share || 0))}%`;
    bar.append(fill);
    shareCell.append(bar, opsText('span', `${item.share || 0}%`, 'tabular'));

    row.append(
      ipCell,
      geoCell,
      opsText('td', Number(item.count || 0).toLocaleString('zh-CN'), 'tabular'),
      shareCell,
      opsText('td', opsFormatTime(item.last_seen), 'mono small-text'),
    );
    frag.append(row);

    const detailRow = document.createElement('tr');
    detailRow.id = detailId;
    detailRow.hidden = true;
    const detailCell = document.createElement('td');
    detailCell.colSpan = 5;
    const detail = document.createElement('div');
    detail.className = 'ops-inline-detail';
    detail.append(opsText('strong', `${item.ip || '未知'} 访问目标（展示前 ${(item.targets || []).length} / 共 ${item.target_count || 0} 个）`));
    for (const target of item.targets || []) {
      const targetRow = document.createElement('div');
      targetRow.className = 'ops-detail-row';
      targetRow.append(opsText('span', target.target, 'mono'), opsText('span', `${target.count} 次 · ${target.share}%`, 'muted tabular'));
      detail.append(targetRow);
    }
    if (!(item.targets || []).length) detail.append(opsText('p', '没有目标记录', 'muted'));
    detailCell.append(detail);
    detailRow.append(detailCell);
    frag.append(detailRow);

    toggle.addEventListener('click', () => {
      const expanded = toggle.getAttribute('aria-expanded') === 'true';
      toggle.setAttribute('aria-expanded', String(!expanded));
      detailRow.hidden = expanded;
    });
  });
  root.replaceChildren(frag);
}

function renderOpsTargets(items = []) {
  const root = $ops('#ops-targets');
  const frag = document.createDocumentFragment();
  if (!items.length) {
    frag.append(opsText('p', '所选时间范围内没有目标记录', 'muted'));
    root.replaceChildren(frag);
    return;
  }
  for (const item of items) {
    const card = document.createElement('details');
    card.className = 'ops-target-card';
    const summary = document.createElement('summary');
    summary.append(
      opsText('strong', item.target || '未知目标'),
      opsText('span', `${Number(item.count || 0).toLocaleString('zh-CN')} 次 · ${item.share || 0}%`, 'muted small-text tabular'),
    );
    card.append(summary);
    const detail = document.createElement('div');
    detail.className = 'ops-target-detail';
    detail.append(opsText('p', `${item.source_count || (item.sources || []).length} 个来源 IP`, 'muted small-text'));
    for (const source of item.sources || []) {
      const sourceRow = document.createElement('div');
      sourceRow.className = 'ops-detail-row';
      const geo = source.geo || {};
      sourceRow.append(
        opsText('span', `${source.ip} · ${geo.label || '位置暂不可用'}`, 'mono small-text'),
        opsText('span', `${source.count} 次`, 'muted tabular'),
      );
      detail.append(sourceRow);
    }
    card.append(detail);
    frag.append(card);
  }
  root.replaceChildren(frag);
}

function renderOpsIssues(items = []) {
  const root = $ops('#ops-issues');
  const frag = document.createDocumentFragment();
  if (!items.length) {
    frag.append(opsText('p', '没有诊断结论', 'muted'));
    root.replaceChildren(frag);
    return;
  }
  const labels = {success: '正常', info: '说明', warning: '需关注', critical: '严重'};
  const chipClasses = {success: 'good', info: 'info', warning: 'warn', critical: 'bad'};
  for (const item of items) {
    const card = document.createElement('article');
    card.className = `ops-issue ${item.severity || 'info'}`;
    const header = document.createElement('div');
    header.className = 'ops-issue-head';
    header.append(
      opsText('span', labels[item.severity] || '信息', `status-chip ${chipClasses[item.severity] || 'info'}`),
      opsText('strong', item.title || '诊断项'),
    );
    card.append(header, opsText('p', item.finding), opsText('p', item.interpretation), opsText('p', item.action, 'ops-action'));
    frag.append(card);
  }
  root.replaceChildren(frag);
}

function mergeOpsDevices(credentials, devices) {
  const observed = new Map((devices || []).map((item) => [item.id, item]));
  const merged = credentials.map((item) => ({
    count: 0, source_count: 0, target_count: 0, sources: [], targets: [], last_seen: '',
    ...observed.get(item.id), ...item,
  }));
  const known = new Set(credentials.map((item) => item.id));
  for (const item of devices || []) {
    if (!known.has(item.id)) merged.push({...item, name: item.name || item.id, unmanaged: true, configured: false});
  }
  return merged;
}

function renderOpsDevices(items = []) {
  const root = $ops('#ops-devices');
  const frag = document.createDocumentFragment();
  if (!items.length) {
    frag.append(opsText('p', '服务器尚未登记凭据', 'muted'));
    root.replaceChildren(frag);
    return;
  }
  for (const item of items) {
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'ops-device-card';
    card.setAttribute('aria-label', `查看 ${item.name || item.id} 的活动详情`);
    const top = document.createElement('div');
    top.className = 'ops-device-top';
    const identity = document.createElement('div');
    identity.style.minWidth = '0';
    identity.append(opsText('strong', item.name || item.id), opsText('div', item.id, 'muted small-text mono'));
    top.append(identity, opsText('span', item.count ? '活跃' : '空闲', `status-chip ${item.count ? 'good' : 'warn'}`));
    const stats = document.createElement('div');
    stats.className = 'ops-device-stats';
    stats.append(
      opsText('span', `连接 ${Number(item.count || 0).toLocaleString('zh-CN')} 次`),
      opsText('span', `来源 ${item.source_count || 0} 个`),
      opsText('span', `目标 ${item.target_count || 0} 个`),
      opsText('span', `最近 ${opsFormatTime(item.last_seen)}`),
    );
    card.append(top, stats);
    if (item.egress?.tag) {
      const egressPill = opsText(
        'span',
        `${item.egress.tag}${item.egress.address ? ` · ${item.egress.address}` : ''}`,
        `pill ${item.egress.dedicated ? 'cyan' : ''}`,
      );
      egressPill.style.width = 'fit-content';
      card.append(egressPill);
    }
    frag.append(card);
    card.addEventListener('click', () => openOpsCredential(item));
  }
  root.replaceChildren(frag);
}

function renderOpsAnalysis(data) {
  const analysis = data.analysis || {};
  $ops('#ops-headline').textContent = analysis.headline || '没有分析结果';
  $ops('#ops-scope').textContent = analysis.scope || '无时间范围';
  const level = analysis.level || (data.active ? 'healthy' : 'critical');
  const levelText = {healthy: '正常', warning: '需关注', critical: '严重'}[level] || level;
  const levelNode = $ops('#ops-level');
  levelNode.textContent = data.active ? `服务在线 · ${levelText}` : `服务离线 · ${levelText}`;
  levelNode.className = `status-chip ${data.active && level === 'healthy' ? 'good pulse' : level === 'critical' || !data.active ? 'bad' : 'warn'}`;
  renderOpsMetrics(analysis.metrics);
  renderOpsClients(analysis.top_clients);
  renderOpsTargets(analysis.top_targets);
  renderOpsIssues(analysis.issues);
  renderOpsDevices(mergeOpsDevices(opsState.credentials, analysis.devices));
}

async function loadOpsAnalysis(force = false) {
  const button = $ops('#ops-refresh');
  if (button) button.disabled = true;
  try {
    const since = $ops('#ops-since').value;
    const query = `/api/analysis?since=${encodeURIComponent(since)}${force ? '&refresh=1' : ''}`;
    const [analysis, credentials] = await Promise.all([opsJSON(query), opsJSON('/api/credentials')]);
    opsState.credentials = credentials.credentials || [];
    opsState.analysis = analysis;
    renderOpsAnalysis(analysis);
    $ops('#ops-feedback').textContent = analysis.cached
      ? `命中 ${analysis.cache_seconds} 秒服务端缓存`
      : '已完成最新日志分析';
  } catch (error) {
    $ops('#ops-feedback').textContent = `分析失败：${error.message || error}`;
  } finally {
    if (button) button.disabled = false;
  }
}

function opsDateValue(selector) {
  const value = $ops(selector).value;
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) throw new Error('请输入有效的时间');
  return date.toISOString();
}

function syncOpsDatePlaceholder(input) {
  input.closest('.ops-date-control')?.classList.toggle('is-empty', !input.value);
}

function renderOpsHistory(events) {
  const root = $ops('#history-results');
  const frag = document.createDocumentFragment();
  if (!events.length) {
    frag.append(opsText('p', '没有符合条件的访问记录，请调整筛选条件后重试。', 'empty-box'));
    root.replaceChildren(frag);
    return;
  }
  for (const item of events) {
    const card = document.createElement('article');
    card.className = 'ops-history-event';
    const geo = item.geo || {};
    const cells = [
      ['时间', opsFormatTime(item.timestamp), 'mono'],
      ['凭据', item.device_name || item.device_id, ''],
      ['来源 IP', `${item.source_ip || '未知'} · ${geo.label || '位置暂不可用'}`, 'mono'],
      ['目标地址', `${item.target || '未知'}:${item.target_port || ''}`, 'mono'],
      ['协议 / 出口', `${String(item.transport || '').toUpperCase()} · ${item.route || '未标注'}`, 'mono'],
    ];
    for (const [label, value, extraCls] of cells) {
      const cell = document.createElement('div');
      cell.append(
        opsText('span', label, 'ops-history-label'),
        opsText('strong', value, `ops-history-value ${extraCls}`.trim()),
      );
      card.append(cell);
    }
    frag.append(card);
  }
  root.replaceChildren(frag);
}

function updateOpsDeviceOptions() {
  const list = $ops('#history-device-options');
  if (!list) return;
  const frag = document.createDocumentFragment();
  for (const item of opsState.credentials) {
    const option = document.createElement('option');
    option.value = item.id;
    option.label = item.name || item.id;
    frag.append(option);
  }
  list.replaceChildren(frag);
}

async function loadOpsHistory(reset = false) {
  if (reset) {
    opsState.historyCursor = 0;
    opsState.historyNextCursor = 0;
    opsState.historyBackStack = [];
  }
  const submit = $ops('#history-submit');
  const refresh = $ops('#history-refresh');
  submit.disabled = true;
  refresh.disabled = true;
  $ops('#history-feedback').textContent = '正在高速检索 SQLite 档案…';
  const started = performance.now();
  try {
    const from = opsDateValue('#history-from');
    const to = opsDateValue('#history-to');
    if (from && to && new Date(from) > new Date(to)) throw new Error('开始时间不能晚于结束时间');
    const params = new URLSearchParams({
      device: $ops('#history-device').value.trim(),
      source: $ops('#history-source').value.trim(),
      target: $ops('#history-target').value.trim(),
      from,
      to,
      before: String(opsState.historyCursor),
      limit: '25',
    });
    const data = await opsJSON(`/api/access-events?${params}`);
    const elapsed = Math.round(performance.now() - started);
    renderOpsHistory(data.events || []);
    $ops('#history-total').textContent = Number(data.archive?.total || 0).toLocaleString('zh-CN');
    $ops('#history-first').textContent = opsFormatTime(data.archive?.first_seen);
    $ops('#history-last').textContent = opsFormatTime(data.archive?.last_seen);
    opsState.historyNextCursor = data.next_cursor || 0;
    $ops('#history-previous').disabled = opsState.historyBackStack.length === 0;
    $ops('#history-next').disabled = !data.has_more;
    $ops('#history-page-number').textContent = `第 ${opsState.historyBackStack.length + 1} 页`;
    $ops('#history-feedback').textContent = data.collector?.syncing
      ? `正在回填日志 · 本页 ${(data.events || []).length} 条 · ${elapsed}ms`
      : `档案已同步 · 本页 ${(data.events || []).length} 条 · ${elapsed}ms`;
    opsState.historyLoaded = true;
  } catch (error) {
    $ops('#history-feedback').textContent = `搜索失败：${error.message || error}`;
    renderOpsHistory([]);
  } finally {
    submit.disabled = false;
    refresh.disabled = false;
  }
}

function opsSection(title, children) {
  const section = document.createElement('section');
  section.className = 'ops-dialog-section';
  section.append(opsText('h3', title));
  if (!children.length) section.append(opsText('p', '暂无记录', 'muted small-text'));
  children.forEach((child) => section.append(child));
  return section;
}

async function openOpsCredential(item) {
  $ops('#ops-credential-title').textContent = item.name || item.id;
  $ops('#ops-credential-id').textContent = item.id;
  const content = $ops('#ops-credential-content');
  content.replaceChildren();
  content.append(opsText(
    'p',
    `连接 ${Number(item.count || 0).toLocaleString('zh-CN')} 次 · 来源 ${item.source_count || 0} 个 · 目标 ${item.target_count || 0} 个`,
    'muted small-text',
  ));
  if (item.configured && !item.unmanaged) {
    const qrRow = document.createElement('div');
    qrRow.style.display = 'flex';
    qrRow.style.gap = '8px';
    qrRow.style.flexWrap = 'wrap';
    const openQrBtn = document.createElement('button');
    openQrBtn.type = 'button';
    openQrBtn.className = 'button primary sm';
    openQrBtn.textContent = '查看自动二维码';
    openQrBtn.addEventListener('click', () => {
      $ops('#ops-credential-dialog').close();
      if (typeof window.__openCredentialQr === 'function') {
        window.__openCredentialQr(item);
      }
    });
    qrRow.append(openQrBtn);
    content.append(qrRow);

    try {
      const data = await opsJSON(`/api/credentials/reveal?id=${encodeURIComponent(item.id)}`);
      const input = document.createElement('input');
      input.readOnly = true;
      input.value = data.uri || '';
      input.setAttribute('aria-label', 'VLESS 导入链接');
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'button sm';
      copy.textContent = '复制链接';
      copy.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(input.value);
          copy.textContent = '已复制';
          setTimeout(() => { copy.textContent = '复制链接'; }, 1500);
        } catch (_) {
          copy.textContent = '请手动复制';
        }
      });
      const box = document.createElement('div');
      box.className = 'ops-secret-row';
      box.append(input, copy);
      content.append(opsSection('VLESS 导入链接', [box]));
    } catch (error) {
      content.append(opsText('p', `链接读取失败：${error.message || error}`, 'feedback'));
    }
  }
  const sources = (item.sources || []).map((source) =>
    opsText('div', `${source.ip} · ${source.geo?.label || '位置暂不可用'} · ${source.count} 次`, 'ops-detail-row mono')
  );
  const targets = (item.targets || []).map((target) =>
    opsText('div', `${target.target} · ${target.count} 次 · ${target.share || 0}%`, 'ops-detail-row mono')
  );
  content.append(opsSection('来源 IP', sources), opsSection('目标地址（Top）', targets));
  $ops('#ops-credential-dialog').showModal();
}

function opsPageChanged() {
  const page = location.hash.slice(1) || 'dashboard';
  if (page === 'diagnostics') loadOpsAnalysis(false);
  if (page === 'history') {
    if (!opsState.credentials.length) {
      opsJSON('/api/credentials').then((d) => {
        opsState.credentials = d.credentials || [];
        updateOpsDeviceOptions();
      }).catch(() => {});
    } else {
      updateOpsDeviceOptions();
    }
    if (!opsState.historyLoaded) loadOpsHistory(true);
  }
}

$ops('#ops-refresh').addEventListener('click', () => loadOpsAnalysis(true));
$ops('#ops-since').addEventListener('change', () => loadOpsAnalysis(true));
$ops('#history-search').addEventListener('submit', (event) => { event.preventDefault(); loadOpsHistory(true); });
$ops('#history-refresh').addEventListener('click', () => loadOpsHistory(true));
$ops('#history-reset').addEventListener('click', () => {
  ['#history-device', '#history-source', '#history-target', '#history-from', '#history-to'].forEach((selector) => {
    const input = $ops(selector);
    input.value = '';
    if (input.type === 'datetime-local') syncOpsDatePlaceholder(input);
  });
  loadOpsHistory(true);
});
$ops('#history-previous').addEventListener('click', () => {
  if (!opsState.historyBackStack.length) return;
  opsState.historyCursor = opsState.historyBackStack.pop() || 0;
  loadOpsHistory(false);
});
$ops('#history-next').addEventListener('click', () => {
  if (!opsState.historyNextCursor) return;
  opsState.historyBackStack.push(opsState.historyCursor);
  opsState.historyCursor = opsState.historyNextCursor;
  loadOpsHistory(false);
});
window.addEventListener('hashchange', opsPageChanged);
setInterval(() => {
  if ($ops('#ops-auto')?.checked && location.hash.slice(1) === 'diagnostics') loadOpsAnalysis(false);
}, 60000);
document.querySelectorAll('.ops-date-control input').forEach((input) => {
  syncOpsDatePlaceholder(input);
  input.addEventListener('input', () => syncOpsDatePlaceholder(input));
  input.addEventListener('change', () => syncOpsDatePlaceholder(input));
});
opsPageChanged();
