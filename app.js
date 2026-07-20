/* ============================================
   SubnetCalc Pro - Application Logic
   ============================================ */

// ============================================
// IP Address Utility Functions
// ============================================

/**
 * Parse an IPv4 address string to a 32-bit unsigned integer
 */
function parseIPv4(str) {
  const parts = str.trim().split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (let i = 0; i < 4; i++) {
    const n = parseInt(parts[i], 10);
    if (isNaN(n) || n < 0 || n > 255 || parts[i] !== String(n)) return null;
    result = (result * 256 + n) >>> 0;
  }
  return result;
}

/**
 * Convert a 32-bit unsigned integer to an IPv4 address string
 */
function ipToString(ip) {
  return [
    (ip >>> 24) & 0xFF,
    (ip >>> 16) & 0xFF,
    (ip >>> 8) & 0xFF,
    ip & 0xFF
  ].join('.');
}

/**
 * Parse CIDR notation (e.g., "192.168.1.0/24")
 * Returns { ip: number, prefix: number } or null
 */
function parseCIDR(str) {
  const parts = str.trim().split('/');
  if (parts.length !== 2) return null;
  const ip = parseIPv4(parts[0]);
  if (ip === null) return null;
  const prefix = parseInt(parts[1], 10);
  if (isNaN(prefix) || prefix < 0 || prefix > 32) return null;
  return { ip, prefix };
}

/**
 * Create a subnet mask from a prefix length
 */
function prefixToMask(prefix) {
  if (prefix === 0) return 0;
  return (~0 << (32 - prefix)) >>> 0;
}

/**
 * Create a wildcard mask from a prefix length
 */
function prefixToWildcard(prefix) {
  return (~prefixToMask(prefix)) >>> 0;
}

/**
 * Get the network address for an IP and prefix
 */
function getNetworkAddress(ip, prefix) {
  return (ip & prefixToMask(prefix)) >>> 0;
}

/**
 * Get the broadcast address for an IP and prefix
 */
function getBroadcastAddress(ip, prefix) {
  return (getNetworkAddress(ip, prefix) | prefixToWildcard(prefix)) >>> 0;
}

/**
 * Calculate number of usable hosts for a given prefix
 */
function getHostCount(prefix) {
  if (prefix >= 31) return prefix === 31 ? 2 : 1;
  return Math.pow(2, 32 - prefix) - 2;
}

/**
 * Get total addresses (including network and broadcast)
 */
function getTotalAddresses(prefix) {
  return Math.pow(2, 32 - prefix);
}

/**
 * Determine IP class
 */
function getIPClass(ip) {
  const firstOctet = (ip >>> 24) & 0xFF;
  if (firstOctet < 128) return 'A';
  if (firstOctet < 192) return 'B';
  if (firstOctet < 224) return 'C';
  if (firstOctet < 240) return 'D';
  return 'E';
}

/**
 * Determine if an IP is private
 */
function isPrivateIP(ip) {
  const first = (ip >>> 24) & 0xFF;
  const second = (ip >>> 16) & 0xFF;
  // 10.0.0.0/8
  if (first === 10) return true;
  // 172.16.0.0/12
  if (first === 172 && second >= 16 && second <= 31) return true;
  // 192.168.0.0/16
  if (first === 192 && second === 168) return true;
  // 127.0.0.0/8
  if (first === 127) return true;
  return false;
}

/**
 * Convert IP to 32-bit binary string
 */
function ipToBinary(ip) {
  return ip.toString(2).padStart(32, '0');
}

/**
 * Convert binary string to dotted binary notation
 */
function binaryToDotted(binStr) {
  return [
    binStr.substring(0, 8),
    binStr.substring(8, 16),
    binStr.substring(16, 24),
    binStr.substring(24, 32)
  ].join('.');
}

/**
 * Calculate all subnet info from CIDR
 */
function calculateSubnetInfo(ip, prefix) {
  const mask = prefixToMask(prefix);
  const wildcard = prefixToWildcard(prefix);
  const network = getNetworkAddress(ip, prefix);
  const broadcast = getBroadcastAddress(ip, prefix);
  const hostCount = getHostCount(prefix);
  const totalAddresses = getTotalAddresses(prefix);
  const firstHost = prefix < 31 ? (network + 1) >>> 0 : network;
  const lastHost = prefix < 31 ? (broadcast - 1) >>> 0 : broadcast;
  const ipClass = getIPClass(ip);
  const isPrivate = isPrivateIP(ip);

  return {
    ip,
    prefix,
    mask,
    wildcard,
    network,
    broadcast,
    firstHost,
    lastHost,
    hostCount,
    totalAddresses,
    ipClass,
    isPrivate,
    ipStr: ipToString(ip),
    maskStr: ipToString(mask),
    wildcardStr: ipToString(wildcard),
    networkStr: ipToString(network),
    broadcastStr: ipToString(broadcast),
    firstHostStr: ipToString(firstHost),
    lastHostStr: ipToString(lastHost),
    maskBinary: binaryToDotted(ipToBinary(mask)),
    ipBinary: ipToBinary(ip),
  };
}


// ============================================
// IPv6 Utility Functions
// ============================================

/**
 * Expand an IPv6 address to full form
 */
function expandIPv6(str) {
  str = str.trim().toLowerCase();

  // Handle IPv4-mapped IPv6 (::ffff:192.168.1.1)
  const ipv4Mapped = str.match(/^(.*?)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (ipv4Mapped) {
    const ipv4Parts = ipv4Mapped[2].split('.').map(Number);
    if (ipv4Parts.some(p => p > 255)) return null;
    const hex1 = ((ipv4Parts[0] << 8) | ipv4Parts[1]).toString(16).padStart(4, '0');
    const hex2 = ((ipv4Parts[2] << 8) | ipv4Parts[3]).toString(16).padStart(4, '0');
    str = ipv4Mapped[1] + hex1 + ':' + hex2;
  }

  // Split on ::
  const sides = str.split('::');
  if (sides.length > 2) return null;

  let groups = [];
  if (sides.length === 2) {
    const left = sides[0] ? sides[0].split(':') : [];
    const right = sides[1] ? sides[1].split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 0) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = str.split(':');
  }

  if (groups.length !== 8) return null;

  // Validate and pad each group
  const expanded = groups.map(g => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    return g.padStart(4, '0');
  });

  if (expanded.some(g => g === null)) return null;
  return expanded.join(':');
}

/**
 * Compress an IPv6 address to shortest form
 */
function compressIPv6(str) {
  const expanded = expandIPv6(str);
  if (!expanded) return null;

  const groups = expanded.split(':').map(g => g.replace(/^0+/, '') || '0');

  // Find longest run of consecutive 0 groups
  let bestStart = -1, bestLen = 0;
  let curStart = -1, curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) curStart = i;
      curLen++;
    } else {
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
      curStart = -1;
      curLen = 0;
    }
  }
  if (curLen > bestLen) {
    bestStart = curStart;
    bestLen = curLen;
  }

  if (bestLen >= 2) {
    const left = groups.slice(0, bestStart).join(':');
    const right = groups.slice(bestStart + bestLen).join(':');
    return (left ? left : '') + '::' + (right ? right : '');
  }

  return groups.join(':');
}

/**
 * Convert IPv4 to IPv6 mapped address
 */
function ipv4ToIPv6Mapped(ipv4Str) {
  const ip = parseIPv4(ipv4Str);
  if (ip === null) return null;
  const hex1 = ((ip >>> 16) & 0xFFFF).toString(16).padStart(4, '0');
  const hex2 = (ip & 0xFFFF).toString(16).padStart(4, '0');
  return `::ffff:${hex1}:${hex2}`;
}


// ============================================
// VLSM Algorithm
// ============================================

/**
 * Find the minimum prefix length that can accommodate the given host count
 */
function minPrefixForHosts(hostsNeeded) {
  for (let prefix = 30; prefix >= 0; prefix--) {
    if (getHostCount(prefix) >= hostsNeeded) {
      return prefix;
    }
  }
  return 0;
}

/**
 * VLSM allocation: sort by hosts desc, then allocate sequentially
 * Returns array of { name, hostsNeeded, network, prefix, ...info } or error string
 */
function vlsmAllocate(baseIP, basePrefix, requirements) {
  // Sort requirements by hosts needed (descending)
  const sorted = requirements
    .map((r, i) => ({ ...r, originalIndex: i }))
    .sort((a, b) => b.hostsNeeded - a.hostsNeeded);

  const baseNetwork = getNetworkAddress(baseIP, basePrefix);
  const baseBroadcast = getBroadcastAddress(baseIP, basePrefix);
  const totalAvailable = getTotalAddresses(basePrefix);

  let currentAddress = baseNetwork;
  const results = [];
  let totalUsed = 0;

  for (const req of sorted) {
    const subnetPrefix = minPrefixForHosts(req.hostsNeeded);
    if (subnetPrefix < basePrefix) {
      return { error: `「${req.name}」に必要なホスト数 (${req.hostsNeeded}) がベースネットワークの容量を超えています` };
    }

    const subnetSize = getTotalAddresses(subnetPrefix);

    // Align to subnet boundary
    const alignment = subnetSize;
    if (currentAddress % alignment !== 0) {
      currentAddress = (Math.ceil(currentAddress / alignment) * alignment) >>> 0;
    }

    const subnetBroadcast = (currentAddress + subnetSize - 1) >>> 0;
    if (subnetBroadcast > baseBroadcast) {
      return { error: `アドレス空間が不足しています。「${req.name}」を割り当てできません。` };
    }

    const info = calculateSubnetInfo(currentAddress, subnetPrefix);
    results.push({
      ...req,
      ...info,
      allocatedHosts: getHostCount(subnetPrefix),
    });

    totalUsed += subnetSize;
    currentAddress = (subnetBroadcast + 1) >>> 0;
  }

  // Sort back to original order
  results.sort((a, b) => a.originalIndex - b.originalIndex);

  return {
    results,
    totalAvailable,
    totalUsed,
    usagePercent: ((totalUsed / totalAvailable) * 100).toFixed(1),
  };
}


// ============================================
// UI Management
// ============================================

document.addEventListener('DOMContentLoaded', () => {

  // --- Tab Navigation ---
  const tabButtons = document.querySelectorAll('.tab-btn');
  const tabPanels = document.querySelectorAll('.tab-panel');

  tabButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      const tabId = btn.dataset.tab;

      tabButtons.forEach(b => {
        b.classList.remove('active');
        b.setAttribute('aria-selected', 'false');
      });
      tabPanels.forEach(p => p.classList.remove('active'));

      btn.classList.add('active');
      btn.setAttribute('aria-selected', 'true');
      document.getElementById(`panel-${tabId}`).classList.add('active');
    });
  });

  // --- Toast Notification ---
  function showToast(message, duration = 2500) {
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), duration);
  }

  // --- Copy to Clipboard ---
  document.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const targetId = btn.dataset.target;
      const el = document.getElementById(targetId);
      // Get text content excluding the copy button
      const text = Array.from(el.childNodes)
        .filter(n => n.nodeType === Node.TEXT_NODE)
        .map(n => n.textContent.trim())
        .join('');
      navigator.clipboard.writeText(text).then(() => {
        showToast('📋 コピーしました');
      }).catch(() => {
        showToast('⚠ コピーに失敗しました');
      });
    });
  });


  // ============================================
  // Tab 1: IP Calculator
  // ============================================

  const calcInput = document.getElementById('calc-ip-input');
  const calcBtn = document.getElementById('calc-btn');
  const calcError = document.getElementById('calc-error');
  const calcResults = document.getElementById('calc-results');
  const calcResultsCIDR = document.getElementById('calc-results-cidr');
  const calcResultsGrid = document.getElementById('calc-results-grid');
  const calcBitViz = document.getElementById('calc-bit-viz');

  function runCalculation() {
    const parsed = parseCIDR(calcInput.value);
    if (!parsed) {
      calcInput.classList.add('error');
      calcResults.classList.add('hidden');
      return;
    }
    calcInput.classList.remove('error');

    const info = calculateSubnetInfo(parsed.ip, parsed.prefix);
    calcResultsCIDR.textContent = `${info.networkStr}/${info.prefix}`;

    // Build results grid
    const items = [
      { label: 'ネットワークアドレス', value: info.networkStr, cls: 'accent', extra: `/${info.prefix}` },
      { label: 'ブロードキャストアドレス', value: info.broadcastStr, cls: 'accent' },
      { label: 'サブネットマスク', value: info.maskStr, cls: '', extra: info.maskBinary },
      { label: 'ワイルドカードマスク', value: info.wildcardStr },
      { label: '最初の使用可能ホスト', value: info.firstHostStr, cls: 'cyan' },
      { label: '最後の使用可能ホスト', value: info.lastHostStr, cls: 'cyan' },
      { label: '使用可能ホスト数', value: info.hostCount.toLocaleString(), cls: 'accent', highlight: true },
      { label: '総アドレス数', value: info.totalAddresses.toLocaleString() },
      { label: 'IPクラス', value: `クラス ${info.ipClass}` },
      { label: 'IPタイプ', value: info.isPrivate ? 'プライベート' : 'パブリック',
        badge: info.isPrivate ? 'badge-purple' : 'badge-cyan' },
    ];

    calcResultsGrid.innerHTML = items.map(item => `
      <div class="result-item${item.highlight ? ' highlight' : ''}">
        <div class="result-label">${item.label}</div>
        <div class="result-value${item.cls ? ' ' + item.cls : ''}">${item.value}${item.badge ? ` <span class="badge ${item.badge}">${item.value}</span>` : ''}</div>
        ${item.extra ? `<div class="result-extra">${item.extra}</div>` : ''}
      </div>
    `).join('');

    // Build bit visualizer
    const binary = info.ipBinary;
    let bitHtml = '<div class="bit-row">';
    for (let i = 0; i < 32; i++) {
      if (i > 0 && i % 8 === 0) {
        bitHtml += '<div class="bit-octet-sep">.</div>';
      }
      const type = i < info.prefix ? 'network' : 'host';
      bitHtml += `<div class="bit-cell ${type}" style="animation-delay: ${i * 20}ms">${binary[i]}</div>`;
    }
    bitHtml += '</div>';
    calcBitViz.innerHTML = bitHtml;

    calcResults.classList.remove('hidden');
  }

  calcBtn.addEventListener('click', runCalculation);
  calcInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') runCalculation();
  });

  // Quick examples
  document.querySelectorAll('.quick-example').forEach(btn => {
    btn.addEventListener('click', () => {
      calcInput.value = btn.dataset.value;
      runCalculation();
    });
  });


  // ============================================
  // Tab 2: Subnet Division (Range-based)
  // ============================================

  const divideInput = document.getElementById('divide-ip-input');
  const dividePrefixFrom = document.getElementById('divide-prefix-from');
  const dividePrefixTo = document.getElementById('divide-prefix-to');
  const divideBtn = document.getElementById('divide-btn');
  const divideResults = document.getElementById('divide-results');
  const divideResultsDesc = document.getElementById('divide-results-desc');
  const dividePatternTbody = document.getElementById('divide-pattern-tbody');
  const divideDetail = document.getElementById('divide-detail');
  const divideDetailTitle = document.getElementById('divide-detail-title');
  const divideDetailDesc = document.getElementById('divide-detail-desc');
  const divideSubnetsGrid = document.getElementById('divide-subnets-grid');

  function runDivision() {
    const parsed = parseCIDR(divideInput.value);
    if (!parsed) {
      divideInput.classList.add('error');
      divideResults.classList.add('hidden');
      divideDetail.classList.add('hidden');
      return;
    }
    divideInput.classList.remove('error');

    const basePrefix = parsed.prefix;
    let fromPrefix = parseInt(dividePrefixFrom.value, 10);
    let toPrefix = parseInt(dividePrefixTo.value, 10);

    // Validate range
    if (isNaN(fromPrefix) || isNaN(toPrefix)) {
      showToast('⚠ プレフィックス範囲を正しく入力してください');
      return;
    }

    // Ensure from <= to
    if (fromPrefix > toPrefix) {
      [fromPrefix, toPrefix] = [toPrefix, fromPrefix];
      dividePrefixFrom.value = fromPrefix;
      dividePrefixTo.value = toPrefix;
    }

    // Clamp to valid range
    fromPrefix = Math.max(fromPrefix, basePrefix + 1);
    toPrefix = Math.min(toPrefix, 32);

    if (fromPrefix > 32 || fromPrefix > toPrefix) {
      showToast('⚠ ベースネットワークより大きいプレフィックスを指定してください');
      return;
    }

    dividePrefixFrom.value = fromPrefix;
    dividePrefixTo.value = toPrefix;

    const network = getNetworkAddress(parsed.ip, basePrefix);
    const networkStr = ipToString(network);

    divideResultsDesc.textContent = `${networkStr}/${basePrefix} を /${fromPrefix} 〜 /${toPrefix} で分割`;

    // Build pattern comparison table
    let html = '';
    for (let p = fromPrefix; p <= toPrefix; p++) {
      const subnetCount = Math.pow(2, p - basePrefix);
      const hostsPerSubnet = getHostCount(p);
      const totalHosts = subnetCount * hostsPerSubnet;
      const mask = prefixToMask(p);

      html += `
        <tr class="clickable-row divide-pattern-row" data-prefix="${p}" data-network="${network}" data-base-prefix="${basePrefix}">
          <td style="font-family: var(--font-ui); font-size: 1rem; text-align: center; width: 40px; cursor: pointer;">▶</td>
          <td><span class="text-accent" style="font-weight: 700; font-size: 1rem;">/${p}</span></td>
          <td>${ipToString(mask)}</td>
          <td><span class="badge badge-green">${subnetCount.toLocaleString()}</span></td>
          <td><span class="badge badge-cyan">${hostsPerSubnet.toLocaleString()}</span></td>
          <td>${totalHosts.toLocaleString()}</td>
        </tr>
      `;
    }
    dividePatternTbody.innerHTML = html;

    divideResults.classList.remove('hidden');
    divideDetail.classList.add('hidden');

    // Attach click handlers for expanding detail
    dividePatternTbody.querySelectorAll('.divide-pattern-row').forEach(row => {
      row.addEventListener('click', () => {
        expandDivideDetail(
          parseInt(row.dataset.prefix),
          parseInt(row.dataset.network) >>> 0,
          parseInt(row.dataset.basePrefix)
        );

        // Highlight selected row
        dividePatternTbody.querySelectorAll('.divide-pattern-row').forEach(r => {
          r.style.background = '';
          r.querySelector('td').textContent = '▶';
        });
        row.style.background = 'var(--accent-green-dim)';
        row.querySelector('td').textContent = '▼';
      });
    });
  }

  function expandDivideDetail(newPrefix, network, basePrefix) {
    const subnetSize = getTotalAddresses(newPrefix);
    const subnetCount = Math.pow(2, newPrefix - basePrefix);
    const hostsPerSubnet = getHostCount(newPrefix);

    divideDetailTitle.textContent = `/${newPrefix} 分割詳細`;
    divideDetailDesc.textContent = `${ipToString(network)}/${basePrefix} → ${subnetCount} サブネット × ${hostsPerSubnet.toLocaleString()} ホスト`;

    // Limit display
    const displayCount = Math.min(subnetCount, 256);

    let html = '';
    for (let i = 0; i < displayCount; i++) {
      const subnetStart = (network + i * subnetSize) >>> 0;
      const info = calculateSubnetInfo(subnetStart, newPrefix);

      html += `
        <div class="subnet-card" style="animation-delay: ${i * 30}ms">
          <div class="subnet-card-header">
            <span class="subnet-card-index">#${i + 1}</span>
            <span class="subnet-card-hosts">${info.hostCount.toLocaleString()} ホスト</span>
          </div>
          <div class="subnet-card-range">${info.networkStr}/${newPrefix}</div>
          <div class="subnet-card-detail">
            範囲: ${info.firstHostStr} - ${info.lastHostStr}
          </div>
          <div class="subnet-card-detail">
            BC: ${info.broadcastStr}
          </div>
        </div>
      `;
    }

    if (subnetCount > 256) {
      html += `
        <div class="subnet-card" style="text-align: center;">
          <div class="text-muted" style="padding: var(--space-lg);">
            ... 他 ${(subnetCount - 256).toLocaleString()} サブネット
          </div>
        </div>
      `;
    }

    divideSubnetsGrid.innerHTML = html;
    divideDetail.classList.remove('hidden');
    divideDetail.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  divideBtn.addEventListener('click', runDivision);
  divideInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runDivision(); });
  dividePrefixFrom.addEventListener('keydown', (e) => { if (e.key === 'Enter') runDivision(); });
  dividePrefixTo.addEventListener('keydown', (e) => { if (e.key === 'Enter') runDivision(); });


  // ============================================
  // Tab 3: VLSM Design
  // ============================================

  const vlsmRequirements = document.getElementById('vlsm-requirements');
  const vlsmAddRow = document.getElementById('vlsm-add-row');
  const vlsmCalcBtn = document.getElementById('vlsm-calc-btn');
  const vlsmBaseInput = document.getElementById('vlsm-base-input');
  const vlsmResults = document.getElementById('vlsm-results');
  const vlsmResultsDesc = document.getElementById('vlsm-results-desc');
  const vlsmResultsTbody = document.getElementById('vlsm-results-tbody');
  const vlsmUsagePercent = document.getElementById('vlsm-usage-percent');
  const vlsmUsageBar = document.getElementById('vlsm-usage-bar');

  let vlsmRowCount = 0;

  function addVlsmRow(name = '', hosts = '') {
    vlsmRowCount++;
    const row = document.createElement('div');
    row.className = 'vlsm-input-row';
    row.dataset.rowId = vlsmRowCount;
    row.innerHTML = `
      <div class="input-wrapper">
        <label class="input-label">セグメント名</label>
        <input type="text" class="input-field vlsm-name" placeholder="例: 営業部LAN" value="${name}">
      </div>
      <div class="input-wrapper">
        <label class="input-label">必要ホスト数</label>
        <input type="number" class="input-field vlsm-hosts" placeholder="50" min="1" value="${hosts}">
      </div>
      <div style="display: flex; align-items: flex-end;">
        <button class="btn btn-danger btn-sm vlsm-remove-row" type="button">✕</button>
      </div>
    `;
    vlsmRequirements.appendChild(row);

    row.querySelector('.vlsm-remove-row').addEventListener('click', () => {
      if (vlsmRequirements.children.length > 1) {
        row.remove();
      } else {
        showToast('⚠ 最低1行必要です');
      }
    });
  }

  // Initialize with sample rows
  addVlsmRow('営業部', '50');
  addVlsmRow('開発部', '100');
  addVlsmRow('サーバー室', '10');
  addVlsmRow('管理部', '25');

  vlsmAddRow.addEventListener('click', () => addVlsmRow());

  vlsmCalcBtn.addEventListener('click', () => {
    const parsed = parseCIDR(vlsmBaseInput.value);
    if (!parsed) {
      vlsmBaseInput.classList.add('error');
      vlsmResults.classList.add('hidden');
      return;
    }
    vlsmBaseInput.classList.remove('error');

    const rows = vlsmRequirements.querySelectorAll('.vlsm-input-row');
    const requirements = [];
    let hasError = false;

    rows.forEach(row => {
      const name = row.querySelector('.vlsm-name').value.trim() || `セグメント${requirements.length + 1}`;
      const hosts = parseInt(row.querySelector('.vlsm-hosts').value, 10);
      if (isNaN(hosts) || hosts < 1) {
        row.querySelector('.vlsm-hosts').classList.add('error');
        hasError = true;
      } else {
        row.querySelector('.vlsm-hosts').classList.remove('error');
        requirements.push({ name, hostsNeeded: hosts });
      }
    });

    if (hasError || requirements.length === 0) {
      showToast('⚠ 必要ホスト数を正しく入力してください');
      return;
    }

    const result = vlsmAllocate(parsed.ip, parsed.prefix, requirements);

    if (result.error) {
      showToast(`⚠ ${result.error}`);
      vlsmResults.classList.add('hidden');
      return;
    }

    vlsmResultsDesc.textContent = `${result.results.length} セグメントを割り当て済み`;

    vlsmResultsTbody.innerHTML = result.results.map(r => `
      <tr>
        <td style="font-family: var(--font-ui); font-weight: 500;">${r.name}</td>
        <td>${r.hostsNeeded}</td>
        <td><span class="text-accent">${r.networkStr}/${r.prefix}</span></td>
        <td>${r.firstHostStr} - ${r.lastHostStr}</td>
        <td>${r.broadcastStr}</td>
        <td>
          ${r.allocatedHosts}
          <span class="badge badge-green" style="margin-left: 4px; font-size: 0.65rem;">
            ${r.hostsNeeded <= r.allocatedHosts ? '✓' : '✕'}
          </span>
        </td>
      </tr>
    `).join('');

    vlsmUsagePercent.textContent = `${result.usagePercent}%`;
    vlsmUsageBar.style.width = `${result.usagePercent}%`;

    vlsmResults.classList.remove('hidden');
  });


  // ============================================
  // Tab 4: IPv4/IPv6 Conversion
  // ============================================

  const convertIPv4Input = document.getElementById('convert-ipv4-input');
  const convertIPv4Btn = document.getElementById('convert-ipv4-btn');
  const convertIPv4Result = document.getElementById('convert-ipv4-result');
  const convertIPv4Output = document.getElementById('convert-ipv4-output');
  const convertIPv4Error = document.getElementById('convert-ipv4-error');

  convertIPv4Btn.addEventListener('click', () => {
    const ip = parseIPv4(convertIPv4Input.value);
    if (ip === null) {
      convertIPv4Input.classList.add('error');
      convertIPv4Result.classList.add('hidden');
      return;
    }
    convertIPv4Input.classList.remove('error');

    const mapped = ipv4ToIPv6Mapped(convertIPv4Input.value.trim());
    const expanded = expandIPv6(mapped);
    const compressed = compressIPv6(mapped);

    // Set text content preserving the copy button
    const copyBtn = convertIPv4Output.querySelector('.copy-btn');
    convertIPv4Output.textContent = '';
    convertIPv4Output.appendChild(document.createTextNode(expanded));
    convertIPv4Output.appendChild(document.createElement('br'));
    const compressedNode = document.createElement('span');
    compressedNode.style.fontSize = '0.85rem';
    compressedNode.style.color = 'var(--text-secondary)';
    compressedNode.textContent = `短縮: ${compressed}`;
    convertIPv4Output.appendChild(compressedNode);
    convertIPv4Output.appendChild(copyBtn);

    convertIPv4Result.classList.remove('hidden');
  });

  convertIPv4Input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') convertIPv4Btn.click();
  });

  const convertIPv6Input = document.getElementById('convert-ipv6-input');
  const convertIPv6Btn = document.getElementById('convert-ipv6-btn');
  const convertIPv6Result = document.getElementById('convert-ipv6-result');
  const convertIPv6Expanded = document.getElementById('convert-ipv6-expanded');
  const convertIPv6Compressed = document.getElementById('convert-ipv6-compressed');
  const convertIPv6Error = document.getElementById('convert-ipv6-error');

  convertIPv6Btn.addEventListener('click', () => {
    const input = convertIPv6Input.value.trim();
    const expanded = expandIPv6(input);
    if (!expanded) {
      convertIPv6Input.classList.add('error');
      convertIPv6Result.classList.add('hidden');
      return;
    }
    convertIPv6Input.classList.remove('error');

    const compressed = compressIPv6(input);

    // Set expanded
    const expandedCopyBtn = convertIPv6Expanded.querySelector('.copy-btn');
    convertIPv6Expanded.textContent = '';
    convertIPv6Expanded.appendChild(document.createTextNode(expanded));
    convertIPv6Expanded.appendChild(expandedCopyBtn);

    // Set compressed
    const compressedCopyBtn = convertIPv6Compressed.querySelector('.copy-btn');
    convertIPv6Compressed.textContent = '';
    convertIPv6Compressed.appendChild(document.createTextNode(compressed));
    convertIPv6Compressed.appendChild(compressedCopyBtn);

    convertIPv6Result.classList.remove('hidden');
  });

  convertIPv6Input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') convertIPv6Btn.click();
  });


  // ============================================
  // Tab 5: Reference Table
  // ============================================

  const refTableBody = document.getElementById('ref-table-body');

  const usageExamples = {
    8: 'クラスA (大規模ネットワーク)',
    9: '大規模ISP',
    10: '大規模ISP',
    11: '大規模ISP',
    12: '172.16.0.0/12 プライベート',
    13: '大規模企業',
    14: '大規模企業',
    15: '大規模企業',
    16: '192.168.0.0/16 プライベート',
    17: '中規模企業',
    18: '中規模企業',
    19: '中規模企業',
    20: '中規模ネットワーク',
    21: '小〜中規模ネットワーク',
    22: '小〜中規模ネットワーク',
    23: '小規模ネットワーク (510ホスト)',
    24: '一般的なLAN (254ホスト)',
    25: '半分のCクラス (126ホスト)',
    26: '小規模LAN (62ホスト)',
    27: '小規模LAN (30ホスト)',
    28: 'サーバーセグメント (14ホスト)',
    29: '小セグメント (6ホスト)',
    30: 'ポイントツーポイント (2ホスト)',
    31: 'P2Pリンク (RFC 3021)',
    32: 'ホストルート (単一ホスト)',
  };

  let refHtml = '';
  for (let prefix = 8; prefix <= 32; prefix++) {
    const mask = prefixToMask(prefix);
    const wildcard = prefixToWildcard(prefix);
    const hosts = getHostCount(prefix);
    const highlight = [24, 16, 8].includes(prefix);

    refHtml += `
      <tr class="clickable-row" data-prefix="${prefix}" ${highlight ? 'style="background: var(--accent-green-dim);"' : ''}>
        <td><span class="text-accent">/${prefix}</span></td>
        <td>${ipToString(mask)}</td>
        <td>${ipToString(wildcard)}</td>
        <td>${hosts.toLocaleString()}</td>
        <td style="font-family: var(--font-ui); font-size: 0.75rem; color: var(--text-secondary);">${usageExamples[prefix] || ''}</td>
      </tr>
    `;
  }
  refTableBody.innerHTML = refHtml;

  // Click to populate IP calculator
  refTableBody.addEventListener('click', (e) => {
    const row = e.target.closest('.clickable-row');
    if (!row) return;
    const prefix = row.dataset.prefix;

    // Switch to calc tab
    tabButtons.forEach(b => {
      b.classList.remove('active');
      b.setAttribute('aria-selected', 'false');
    });
    tabPanels.forEach(p => p.classList.remove('active'));

    document.getElementById('tab-calc').classList.add('active');
    document.getElementById('tab-calc').setAttribute('aria-selected', 'true');
    document.getElementById('panel-calc').classList.add('active');

    calcInput.value = `192.168.1.0/${prefix}`;
    runCalculation();
    showToast(`📡 /${prefix} で計算しました`);
  });


  // ============================================
  // Keyboard shortcuts
  // ============================================

  document.addEventListener('keydown', (e) => {
    // Alt+1-5 for tab switching
    if (e.altKey && e.key >= '1' && e.key <= '5') {
      e.preventDefault();
      const tabs = ['calc', 'divide', 'vlsm', 'convert', 'ref'];
      const idx = parseInt(e.key) - 1;
      document.getElementById(`tab-${tabs[idx]}`).click();
    }
  });

});
