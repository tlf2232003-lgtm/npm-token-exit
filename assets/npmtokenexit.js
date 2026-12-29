(function () {
  'use strict';

  const STATE = {
    isPro: (typeof window !== "undefined" && !!window.NPM_TOKEN_EXIT_CONFIG && window.NPM_TOKEN_EXIT_CONFIG.offlinePro === true),
    proPriceUsd: 19,
    checkoutUrl: '',
    unlockPrefix: 'NPMEXIT-PRO-',
    filesLoaded: [],
    lastScan: null
  };

  const SAMPLES = {
    legacyGha: {
      name: '.github/workflows/release.yml',
      text: [
        'name: Release Package (example.invalid)',
        'on:',
        '  push:',
        '    tags: ["v*"]',
        'jobs:',
        '  publish:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: actions/setup-node@v4',
        '        with:',
        '          node-version: 22',
        '          registry-url: https://registry.npmjs.org',
        '      - run: npm ci && npm test',
        '      - run: npm publish --access public',
        '        env:',
        '          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}'
      ].join('\n')
    },
    npmrcPublish: {
      name: '.npmrc',
      text: [
        '# Synthetic .npmrc sample for @acme-example/pkg (example.invalid)',
        'registry=https://registry.npmjs.org/',
        '//registry.npmjs.org/:_authToken=${NPM_TOKEN}',
        'always-auth=true'
      ].join('\n')
    },
    oidcReady: {
      name: '.github/workflows/publish-oidc.yml',
      text: [
        'name: Trusted Publishing OIDC (example.invalid)',
        'on:',
        '  release:',
        '    types: [published]',
        'permissions:',
        '  contents: read',
        '  id-token: write',
        'jobs:',
        '  publish:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - uses: actions/setup-node@v4',
        '        with:',
        '          node-version: 22',
        '          registry-url: https://registry.npmjs.org',
        '      - run: npm ci',
        '      - run: npm publish --provenance --access public'
      ].join('\n')
    }
  };

  function classifyMigration(publishMode, tokenType, targetPath) {
    let risk = 'medium';
    let headline = '';
    let detail = '';
    let nextStep = '';

    if (tokenType === 'bypass_2fa_direct_gat') {
      risk = 'high';
      headline = 'IMPACTED — Targeting Feb 28, 2027: Direct-publish bypass-2FA GATs stop working and are auto-invalidated';
      detail = 'Per GitHub\'s 2026-12-14 changelog, npm is targeting February 28, 2027 (updated from earlier July/Sept 2026 notices that estimated Jan 2027) to disable direct publishing via bypass-2FA granular access tokens (GATs) and automatically revoke all bypass-2FA GATs that hold direct publish permissions.';
    } else if (tokenType === 'unknown_npm_token') {
      risk = 'medium';
      headline = 'VERIFY TOKEN SCOPE — Do not assume every NPM_TOKEN expires automatically';
      detail = 'Only Granular Access Tokens (GATs) that BOTH bypass 2FA AND have direct publish permissions are targeted for automatic invalidation on Feb 28, 2027. Inspect your npmjs.com Access Tokens page to confirm whether this secret is a bypass-2FA direct-publish GAT, a read-only token, or a non-publishing token.';
    } else if (tokenType === 'read_only_token') {
      risk = 'low';
      headline = 'NOT IN DIRECT-PUBLISH RETIREMENT SCOPE — Read-only / install tokens are unaffected';
      detail = 'The Feb 28, 2027 target specifically revokes bypass-2FA granular access tokens with direct publish permissions. Read-only / private-package install tokens are not direct-publish GATs.';
    } else {
      risk = 'low';
      headline = 'READY — Already using OIDC Trusted Publishing or Manual 2FA';
      detail = 'CI Trusted Publishing (OIDC) and interactive maintainer publishing with 2FA are the supported paths beyond the Feb 28, 2027 target.';
    }

    if (targetPath === 'oidc_trusted') {
      nextStep = 'Recommended CI path: Configure Trusted Publisher on npmjs.com for your repo + workflow filename, add permissions: id-token: write, and remove NODE_AUTH_TOKEN / NPM_TOKEN from your publish step.';
    } else if (targetPath === 'staged_new_gat') {
      nextStep = 'Staged Publishing path: Generate a NEW bypass-2FA GAT specifically scoped for staged publishing, and have a maintainer approve each staged release with 2FA. CRITICAL: Do NOT expect an old revoked direct-publish GAT to keep working for staging.';
    } else {
      nextStep = 'Manual 2FA path: Remove CI publish tokens and run npm publish interactively with maintainer 2FA enabled.';
    }

    return { risk, headline, detail, nextStep, publishMode };
  }

  function scanWorkflowFiles(files) {
    const findings = [];
    const fileSummaries = [];

    files.forEach((file) => {
      const text = file.text || '';
      const lines = text.split(/\r?\n/);
      const hasIdTokenWrite = /id-token\s*:\s*write/i.test(text);
      const hasPublishCmd = /\b(npm|pnpm|yarn)\s+publish\b|changeset\s+publish|semantic-release/i.test(text);
      const hasTokenEnv = /(NODE_AUTH_TOKEN|NPM_TOKEN|_authToken)/i.test(text);
      let fileHits = 0;

      lines.forEach((line, idx) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) return;

        if (/NODE_AUTH_TOKEN\s*:\s*.*NPM_TOKEN|secrets\.NPM_TOKEN/i.test(line)) {
          fileHits += 1;
          findings.push({
            file: file.name,
            line: idx + 1,
            category: 'Verify Token Type (Potential Bypass-2FA Direct-Publish GAT)',
            severity: hasPublishCmd ? 'high' : 'medium',
            recommendation: 'Check npmjs.com Access Tokens: if this is a bypass-2FA direct-publish GAT, migrate to OIDC Trusted Publishing or a NEW staged-publishing GAT before Feb 28, 2027. Do not assume every NPM_TOKEN expires if it is read-only.',
            snippet: trimmed.slice(0, 140)
          });
        } else if (/_authToken\s*=\s*/i.test(line)) {
          fileHits += 1;
          findings.push({
            file: file.name,
            line: idx + 1,
            category: '.npmrc Static _authToken Reference',
            severity: 'medium',
            recommendation: 'Verify whether this _authToken is a bypass-2FA direct-publish GAT (targeted for revocation Feb 28, 2027) or an install-only/read-only token. Remove static publish tokens when moving to OIDC Trusted Publishing.',
            snippet: trimmed.slice(0, 140)
          });
        }

        if (/\b(npm|pnpm|yarn)\s+publish\b|changeset\s+publish|semantic-release/i.test(line) && !hasIdTokenWrite) {
          fileHits += 1;
          findings.push({
            file: file.name,
            line: idx + 1,
            category: 'CI Publish Step Missing OIDC (id-token: write)',
            severity: hasTokenEnv ? 'high' : 'medium',
            recommendation: 'Add permissions: { id-token: write, contents: read } and configure Trusted Publisher on npmjs.com, OR switch to a NEW staged-publishing GAT with maintainer 2FA approval.',
            snippet: trimmed.slice(0, 140)
          });
        }
      });

      let status = 'Needs Review';
      if (hasPublishCmd && hasIdTokenWrite && !hasTokenEnv) {
        status = 'OIDC Ready';
      } else if (hasPublishCmd && hasTokenEnv) {
        status = 'Verify GAT / Migrate to OIDC';
      } else if (hasTokenEnv && !hasPublishCmd) {
        status = 'Verify Token Scope (May Be Read-Only)';
      } else {
        status = 'No Publish Token Found';
      }

      fileSummaries.push({
        name: file.name,
        hasPublishCmd,
        hasIdTokenWrite,
        hasTokenEnv,
        hits: fileHits,
        status
      });
    });

    return { findings, fileSummaries };
  }

  function generateOidcSnippet(pkgName, repoSlug, workflowFile) {
    const pkg = (pkgName || '@your-scope/your-package').trim();
    const repo = (repoSlug || 'your-org/your-repo').trim();
    const wf = (workflowFile || 'release.yml').trim();
    return [
      '# 1) On npmjs.com -> Package Settings -> Trusted Publisher -> GitHub Actions:',
      '#    Package: ' + pkg,
      '#    Repository: ' + repo,
      '#    Workflow filename: ' + wf,
      '#',
      '# 2) Update .github/workflows/' + wf + ' (remove NODE_AUTH_TOKEN / NPM_TOKEN from publish step):',
      'permissions:',
      '  contents: read',
      '  id-token: write',
      '',
      'jobs:',
      '  publish:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - uses: actions/setup-node@v4',
      '        with:',
      '          node-version: 22',
      '          registry-url: https://registry.npmjs.org',
      '      - run: npm ci',
      '      - run: npm publish --provenance --access public'
    ].join('\n');
  }

  function generateIcs() {
    return [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//NPMTokenExit//npm Feb 28 2027 Target//EN',
      'BEGIN:VEVENT',
      'UID:npmtokenexit-20270228-target@npmtokenexit.local',
      'DTSTAMP:20261226T140000Z',
      'DTSTART;VALUE=DATE:20270228',
      'DTEND;VALUE=DATE:20270301',
      'SUMMARY:npm Target Date: Bypass-2FA Direct-Publish GATs Disabled & Revoked',
      'DESCRIPTION:GitHub 2026-12-14 changelog targets Feb 28 2027 to stop direct publishing with bypass-2FA granular access tokens (GATs) and auto-invalidate them. Verify NPM_TOKEN scopes, migrate CI to OIDC Trusted Publishing, or issue a NEW staged-publishing GAT with maintainer 2FA approval.',
      'BEGIN:VALARM',
      'TRIGGER:-P21D',
      'ACTION:DISPLAY',
      'DESCRIPTION:21 days before npm Feb 28 2027 bypass-2FA GAT target date',
      'END:VALARM',
      'BEGIN:VALARM',
      'TRIGGER:-P7D',
      'ACTION:DISPLAY',
      'DESCRIPTION:7 days before npm Feb 28 2027 bypass-2FA GAT target date',
      'END:VALARM',
      'END:VEVENT',
      'END:VCALENDAR'
    ].join('\r\n');
  }

  function escapeCsv(val) {
    const s = String(val == null ? '' : val);
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function el(id) { return document.getElementById(id); }

  function renderClassifier() {
    if (typeof document === 'undefined') return;
    const res = classifyMigration(el('publishMode').value, el('tokenType').value, el('targetPath').value);
    const box = el('classifierAlert');
    box.className = 'alert ' + (res.risk === 'high' ? 'danger' : res.risk === 'medium' ? 'warn' : 'ok');
    el('clsHeadline').textContent = res.headline;
    el('clsDetail').textContent = res.detail;
    el('clsNextStep').textContent = res.nextStep;
    el('oidcSnippet').textContent = generateOidcSnippet(el('pkgName').value, el('repoSlug').value, el('workflowFile').value);
  }

  function runScan() {
    const pasted = el('pasteCode').value.trim();
    const files = STATE.filesLoaded.slice();
    if (pasted) {
      files.push({ name: 'pasted-workflow.yml', text: pasted });
    }
    if (!files.length) {
      el('scanSummary').innerHTML = '<div class="alert warn">Load a sample or upload/paste a GitHub Actions YAML or .npmrc file first.</div>';
      el('scanTableBody').innerHTML = '';
      el('fileStatusBody').innerHTML = '';
      return;
    }

    const effectiveFiles = STATE.isPro ? files : files.slice(0, 1);
    const res = scanWorkflowFiles(effectiveFiles);
    STATE.lastScan = res;

    let msg = 'Scanned <strong>' + effectiveFiles.length + '</strong> local file(s) — found <strong>' + res.findings.length + '</strong> item(s) to verify or migrate.';
    if (!STATE.isPro && files.length > 1) {
      msg += ' (Free mode scans 1 file at a time; unlock Pro for multi-file monorepo scanning.)';
    }
    el('scanSummary').innerHTML = '<div class="alert ' + (res.findings.length ? 'warn' : 'ok') + '">' + msg + '</div>';

    const fsBody = el('fileStatusBody');
    fsBody.innerHTML = '';
    res.fileSummaries.forEach((fs) => {
      const badgeCls = fs.status === 'OIDC Ready' ? 'ok' : fs.status.includes('Migrate') ? 'danger' : 'warn';
      const tr = document.createElement('tr');
      tr.innerHTML =
        '<td><code>' + fs.name + '</code></td>' +
        '<td>' + (fs.hasPublishCmd ? 'Yes' : 'No') + '</td>' +
        '<td>' + (fs.hasIdTokenWrite ? '<span class="badge ok">id-token: write</span>' : '<span class="badge warn">Missing</span>') + '</td>' +
        '<td>' + (fs.hasTokenEnv ? 'Present (Verify Scope)' : 'None') + '</td>' +
        '<td><span class="badge ' + badgeCls + '">' + fs.status + '</span></td>';
      fsBody.appendChild(tr);
    });

    const tbody = el('scanTableBody');
    tbody.innerHTML = '';
    res.findings.forEach((f) => {
      const tr = document.createElement('tr');
      tr.innerHTML =
        '<td><code>' + f.file + ':' + f.line + '</code></td>' +
        '<td><span class="badge ' + (f.severity === 'high' ? 'danger' : 'warn') + '">' + f.category + '</span></td>' +
        '<td>' + f.recommendation + '</td>' +
        '<td><code>' + f.snippet.replace(/</g, '&lt;') + '</code></td>';
      tbody.appendChild(tr);
    });
  }


  function initDom() {
    if (typeof document === 'undefined') return;

    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        el(btn.dataset.tab).classList.add('active');
      });
    });

    ['publishMode', 'tokenType', 'targetPath', 'pkgName', 'repoSlug', 'workflowFile'].forEach((id) => {
      el(id).addEventListener('input', renderClassifier);
      el(id).addEventListener('change', renderClassifier);
    });

    el('fileInput').addEventListener('change', (ev) => {
      const list = Array.from(ev.target.files || []);
      STATE.filesLoaded = [];
      Promise.all(list.map((file) => file.text().then((text) => ({ name: file.name, text })))).then((loaded) => {
        STATE.filesLoaded = loaded;
        el('fileCountNote').textContent = loaded.length + ' local file(s) staged (zero upload).';
        runScan();
      });
    });

    el('btnScan').addEventListener('click', runScan);
    el('btnSampleGha').addEventListener('click', () => {
      STATE.filesLoaded = [];
      el('pasteCode').value = SAMPLES.legacyGha.text;
      runScan();
    });
    el('btnSampleNpmrc').addEventListener('click', () => {
      STATE.filesLoaded = [];
      el('pasteCode').value = SAMPLES.npmrcPublish.text;
      runScan();
    });
    el('btnSampleOidc').addEventListener('click', () => {
      STATE.filesLoaded = [];
      el('pasteCode').value = SAMPLES.oidcReady.text;
      runScan();
    });

    el('btnExportCsv').addEventListener('click', () => {
      if (!STATE.lastScan) runScan();
      if (!STATE.lastScan) return;
      const rows = STATE.isPro ? STATE.lastScan.findings : STATE.lastScan.findings.slice(0, 5);
      const header = ['file', 'line', 'category', 'severity', 'recommendation', 'snippet'];
      const lines = [header.join(',')].concat(rows.map((r) => [r.file, r.line, r.category, r.severity, r.recommendation, r.snippet].map(escapeCsv).join(',')));
      downloadBlob('npmtokenexit-audit.csv', lines.join('\n'), 'text/csv;charset=utf-8');
    });

    el('btnExportRunbook').addEventListener('click', () => {
      if (!STATE.isPro) {
        alert('Unlock NPMTokenExit Pro (offline package) to export the Release Engineering Markdown runbook.');
        return;
      }
      const cls = classifyMigration(el('publishMode').value, el('tokenType').value, el('targetPath').value);
      const md = [
        '# npm Bypass-2FA Direct-Publish GAT Migration Runbook (Target: Feb 28, 2027)',
        '',
        '- **Status**: ' + cls.headline,
        '- **Scope Note**: Per GitHub\'s 2026-12-14 changelog, npm is targeting Feb 28, 2027 to stop direct publishing via bypass-2FA granular access tokens (GATs) and auto-invalidate them. Read-only / non-bypass-2FA tokens are not in this revocation scope.',
        '- **Recommended Action**: ' + cls.nextStep,
        '',
        '## OIDC Trusted Publishing YAML Template',
        '```yaml',
        generateOidcSnippet(el('pkgName').value, el('repoSlug').value, el('workflowFile').value),
        '```',
        '',
        '## Staged Publishing Reminder',
        '- If choosing staged publishing instead of OIDC, create a **NEW** bypass-2FA GAT scoped for staged publishing and approve each publish with maintainer 2FA. Do not assume an old revoked direct-publish GAT can still stage releases.'
      ].join('\n');
      downloadBlob('npmtokenexit-migration-runbook.md', md, 'text/markdown;charset=utf-8');
    });

    el('btnExportIcs').addEventListener('click', () => {
      if (!STATE.isPro) {
        alert('Unlock NPMTokenExit Pro (offline package) to export the Feb 28, 2027 .ics calendar reminder.');
        return;
      }
      downloadBlob('npm-gat-feb28-2027-target.ics', generateIcs(), 'text/calendar;charset=utf-8');
    });



    renderClassifier();
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { SAMPLES, classifyMigration, scanWorkflowFiles, generateOidcSnippet, generateIcs,  STATE };
  } else {
    window.addEventListener('DOMContentLoaded', initDom);
  }
})();

;(function () {
  function renderProPurchase() {
    var cfg = window.NPM_TOKEN_EXIT_CONFIG || {};
    var box = document.getElementById("pro-purchase");
    if (!box) return;
    var price = cfg.proPriceLabel || ("$" + (cfg.proPriceUsd || cfg.priceUsd));
    if (!/one[ -]?time/i.test(price)) price += " one-time";
    document.getElementById("pro-purchase-price").textContent = price;
    var target = document.getElementById("pro-checkout");
    target.textContent = "";
    var url = typeof cfg.checkoutUrl === "string" ? cfg.checkoutUrl.trim() : "";
    if (url && /^https:\/\//i.test(url)) {
      var link = document.createElement("a");
      link.id = "pro-get-link";
      link.className = "btn";
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Get Pro";
      target.appendChild(link);
    } else {
      target.textContent = "Coming soon on SellApp";
    }
    if (cfg.offlinePro === true) {
      target.textContent = "You are using the Pro offline package.";
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderProPurchase);
  else renderProPurchase();
})();
