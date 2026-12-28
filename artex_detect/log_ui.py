"""Localhost-only HTML for the log analyzer. No external assets."""

from __future__ import annotations

from artex_detect.log_intake import limits_payload
from artex_detect.log_sources import LOG_SOURCES, UNAVAILABLE_WITHOUT_REMOVED_LOGS, instructions_payload
from artex_detect.token_store import token_instructions


def render_analyze_page(csrf_token: str = "") -> str:
    source_cards = []
    for source in LOG_SOURCES:
        where = "".join(f"<li>{item}</li>" for item in source["where"])
        source_cards.append(
            f"""
            <article class="card">
              <h3>{source['name']}</h3>
              <p>{source['why']}</p>
              <p><strong>Supported formats:</strong> {', '.join(source['formats'])}</p>
              <p><strong>Exact format:</strong> {source['exact_format']}</p>
              <p><strong>Recommended time range:</strong> {source['time_range']}</p>
              <p><strong>Detections this log type enables:</strong> {', '.join(source['enables'])}</p>
              <p><strong>Where to find or export:</strong></p>
              <ul>{where}</ul>
              <p>{source['export']}</p>
            </article>
            """
        )
    cards = "\n".join(source_cards)
    unavailable = "".join(
        f"<li><strong>{item['rule_id']}</strong>: {item['reason']}</li>"
        for item in UNAVAILABLE_WITHOUT_REMOVED_LOGS
    )
    limits = limits_payload()
    limits_note = instructions_payload()["limits_note"]
    steps = "".join(f"<li>{step}</li>" for step in token_instructions()["steps"])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="csrf-token" content="{csrf_token}">
  <title>ARTEX local log analyzer</title>
  <style>
    :root {{ font-family: Georgia, serif; color: #1b1b1b; background: #f4f1ea; }}
    body {{ margin: 0 auto; max-width: 980px; padding: 24px; }}
    h1, h2, h3 {{ font-family: "Trebuchet MS", sans-serif; }}
    .banner {{ background: #1f3d2b; color: #f4f1ea; padding: 16px 18px; }}
    .card {{ background: white; border: 1px solid #d7d0c3; padding: 12px 14px; margin: 12px 0; }}
    label {{ display: block; margin: 8px 0; }}
    button {{ background: #1f3d2b; color: white; border: 0; padding: 10px 16px; cursor: pointer; }}
    .muted {{ color: #555; }}
    .warn {{ background: #fff4d6; padding: 10px; }}
    pre {{ white-space: pre-wrap; background: #f7f7f7; padding: 10px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    td, th {{ border: 1px solid #ddd; padding: 6px; text-align: left; vertical-align: top; }}
    td.source {{ word-break: break-all; }}
    button:disabled {{ opacity: 0.5; cursor: default; }}
  </style>
</head>
<body>
  <div class="banner">
    <h1>ARTEX local log analyzer</h1>
    <p>Upload logs from this computer. Analysis stays on localhost. Nothing is sent to an external service.</p>
  </div>

  <section class="card">
    <h2>Update public catalogs with your GitHub token</h2>
    <p>Log analysis works offline and does not need a token. A token is only used when you ask this page to refresh public GitHub data.</p>
    <p>One update fetches fingerprints and IOCs from the community collection at <a href="https://github.com/dale-sapalonah/artex-threat-intel">https://github.com/dale-sapalonah/artex-threat-intel</a>, downloads offensive.agency console lists and Sigma rules from <a href="https://www.offensive.agency/api">https://www.offensive.agency/api</a>, scans public GitHub repositories and forks for ARTEX versions and fingerprints, then merges and deduplicates the results with attribution.</p>
    <p>Imported community rule files are packaged for you to load in your own tools. This analyzer does not execute those rule files. It matches the imported indicators.</p>
    <p>offensive.agency Sigma rules are executed locally. Console IP and domain lists are matched locally as context only. Log addresses are never sent to a lookup service. Credit: offensive.agency, data by ONYPHE. License: CC BY 4.0.</p>
    <p id="freshness" class="muted">Checking catalog freshness.</p>
    <p>
      <button type="button" id="enable-daily">Enable daily update</button>
      <button type="button" id="disable-daily">Disable daily update</button>
    </p>
    <p class="muted">Daily updates stay off until you enable them. They use your saved GitHub token and refresh community intelligence and GitHub versions on this computer.</p>
    <p>Create a short-lived fine-grained token limited to public repositories, read-only, with no additional permissions:</p>
    <ol>{steps}</ol>
    <p>The token is sent from this computer only to GitHub over HTTPS. It is not written into reports, exports, or shared alerts. Leave persistence unchecked to keep the token in this analyzer session only.</p>
    <form id="token-form">
      <label>GitHub token
        <input type="password" id="github-token" name="token" autocomplete="off" spellcheck="false">
      </label>
      <label><input type="checkbox" id="persist-token"> Save this token on this computer after this session</label>
      <label><input type="checkbox" id="use-gh"> Use my existing GitHub CLI login instead</label>
      <button type="submit">Save token for this session</button>
      <button type="button" id="remove-token">Remove saved token</button>
      <button type="button" id="run-update">Run unified update</button>
    </form>
    <p id="token-status" class="muted">Checking token status.</p>
    <pre id="update-progress" hidden></pre>
  </section>

  <section class="card">
    <h2>Search the version catalog</h2>
    <p>The catalog is incomplete. Search stays on this computer and reads <code>data/versions.json</code>. Results are paginated because the full list is too large to browse as one page.</p>
    <form id="version-search">
      <label>Repository, version, kind, or commit
        <input type="search" id="version-query" name="q" placeholder="BaaRai/ARTEX or vulnhub">
      </label>
      <button type="submit">Search versions</button>
    </form>
    <p id="version-status" class="muted">Enter a search, or leave the box empty to page through the catalog.</p>
    <div id="version-results"></div>
    <p>
      <button type="button" id="version-prev">Previous page</button>
      <button type="button" id="version-next">Next page</button>
    </p>
  </section>

  <section class="card">
    <h2>What to upload</h2>
    <p>Collect at least 24 hours of logs around the suspected activity. Seven days is better. Use the upload area below to send several log files together, or one ZIP that contains them. The analyzer merges the events into one timeline and keeps the source filename on each event.</p>
    <p>This tool accepts only the three log types listed below. The browser and the local server check the file content, not just the extension. JSON, JSONL, IIS W3C, Docker, file-access, cloud identity, EVTX, empty, and binary files are rejected.</p>
    <p>{limits_note}</p>
    <p>Try the labeled sample logs in <code>samples/logs/</code> before using production logs. Internal JSONL fixtures used by tests are not supported user uploads.</p>
    <p>If a community collection indicator matches, the result lists it under Community collection findings, with the original source link and license. Source: <a href="https://github.com/dale-sapalonah/artex-threat-intel">https://github.com/dale-sapalonah/artex-threat-intel</a>.</p>
  </section>

  {cards}

  <section class="card">
    <h2>Detections that need removed log types</h2>
    <p>These checks stay in the pack. They cannot run fully without log types that this upload page no longer accepts.</p>
    <ul>{unavailable}</ul>
  </section>

  <section class="card">
    <h2>Investigations</h2>
    <p>Uploaded logs are stored on this computer in one local investigation database. Each investigation stays separate. You can add files later, rerun analysis, or delete the stored logs and results.</p>
    <p>
      <button type="button" id="refresh-investigations">Refresh investigations</button>
    </p>
    <div id="investigation-list" class="muted">No investigations loaded yet.</div>
  </section>

  <section class="card">
    <h2>Upload</h2>
    <form id="analyze-form">
      <label>Investigation name
        <input type="text" id="investigation" name="investigation" placeholder="case-1">
      </label>
      <label>Choose several log files, or one ZIP
        <input type="file" id="files" name="files" multiple>
      </label>
      <label><input type="checkbox" id="trust-forwarded"> Trust a trailing or forwarded client address. Leave this off unless the proxy is configured to record the real client IP.</label>
      <button type="submit">Store and analyze locally</button>
    </form>
    <p class="muted">The browser checks size and count on this machine, then posts the original files only to this local server. The server splits each file into bounded chunks on complete lines and stores them in the selected investigation. Limits: {limits['max_files']} files per upload, {limits['max_file_bytes'] // (1024 * 1024)} MB each, {limits['max_total_bytes'] // (1024 * 1024)} MB per investigation. A batch over the file limit is analyzed only up to that limit, and every excluded file is named.</p>
    <p id="upload-error" class="warn" hidden></p>
  </section>

  <section id="result" class="card" hidden></section>

  <script>
    const csrf = document.querySelector('meta[name="csrf-token"]').content;
    function csrfHeaders() {{
      return {{ 'Content-Type': 'application/json', 'X-ARTEX-CSRF': csrf }};
    }}
    const tokenStatus = document.getElementById('token-status');
    const updateProgress = document.getElementById('update-progress');
    async function refreshTokenStatus() {{
      const response = await fetch('/api/token/status');
      const data = await response.json();
      tokenStatus.textContent = data.configured
        ? ('Token configured from ' + data.source + '. The value is not shown.')
        : 'No token configured. Offline log analysis still works. Updates will use the unauthenticated GitHub quota.';
    }}
    refreshTokenStatus();
    let versionPage = 1;
    function escapeHtml(value) {{
      return String(value ?? '').replace(/[&<>"']/g, ch => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[ch]));
    }}
    async function loadVersions(page) {{
      versionPage = page;
      const query = document.getElementById('version-query').value;
      const response = await fetch('/api/versions?q=' + encodeURIComponent(query) + '&page=' + page + '&page_size=25');
      const data = await response.json();
      const rows = (data.results || []).map(row => {{
        const source = row.source_link ? '<a href="' + escapeHtml(row.source_link) + '">' + escapeHtml(row.source_link) + '</a>' : '';
        return '<tr><td>' + escapeHtml(row.repository) + '</td><td>' + escapeHtml(row.version) + '</td><td>' + escapeHtml(row.kind) + '</td><td>' + escapeHtml(row.release_date || '') + '</td><td class="source">' + source + '</td></tr>';
      }}).join('');
      document.getElementById('version-status').textContent = 'Page ' + data.page + ' of ' + data.pages + '. ' + data.total + ' matching rows. Catalog complete: ' + (data.complete ? 'yes' : 'no') + '.';
      document.getElementById('version-results').innerHTML = '<table><thead><tr><th>Repository</th><th>Version</th><th>Kind</th><th>Date</th><th>Source</th></tr></thead><tbody>' + rows + '</tbody></table>';
      document.getElementById('version-prev').disabled = data.page <= 1;
      document.getElementById('version-next').disabled = data.page >= data.pages;
    }}
    document.getElementById('version-search').addEventListener('submit', event => {{
      event.preventDefault();
      loadVersions(1);
    }});
    document.getElementById('version-prev').addEventListener('click', () => loadVersions(Math.max(1, versionPage - 1)));
    document.getElementById('version-next').addEventListener('click', () => loadVersions(versionPage + 1));
    loadVersions(1);
    document.getElementById('token-form').addEventListener('submit', async (event) => {{
      event.preventDefault();
      const response = await fetch('/api/token', {{
        method: 'POST',
        headers: csrfHeaders(),
        body: JSON.stringify({{
          token: document.getElementById('github-token').value,
          persist: document.getElementById('persist-token').checked,
          use_gh: document.getElementById('use-gh').checked
        }})
      }});
      const data = await response.json();
      document.getElementById('github-token').value = '';
      if (data.ok) {{
        tokenStatus.textContent = data.note;
        refreshTokenStatus();
      }} else {{
        tokenStatus.textContent = data.error || 'Token was not saved.';
      }}
    }});
    document.getElementById('remove-token').addEventListener('click', async () => {{
      const response = await fetch('/api/token/remove', {{ method: 'POST', headers: csrfHeaders(), body: '{{}}' }});
      const data = await response.json();
      tokenStatus.textContent = data.note || 'Token removed.';
    }});
    document.getElementById('run-update').addEventListener('click', async () => {{
      updateProgress.hidden = false;
      updateProgress.textContent = 'Starting update.';
      const start = await fetch('/api/update', {{
        method: 'POST',
        headers: csrfHeaders(),
        body: JSON.stringify({{ token: document.getElementById('github-token').value }})
      }});
      document.getElementById('github-token').value = '';
      const started = await start.json();
      if (!start.ok) {{
        updateProgress.textContent = started.error || 'Update did not start.';
        return;
      }}
      const timer = setInterval(async () => {{
        const response = await fetch('/api/update/status');
        const data = await response.json();
        const lines = (data.events || []).map(event => {{
          const quota = (event.rate_remaining != null && event.rate_limit != null)
            ? (' rate ' + event.rate_remaining + '/' + event.rate_limit)
            : '';
          return '[' + event.stage + '] ' + event.message + quota;
        }});
        if (data.error) {{
          lines.push(data.error.error || 'Update failed. Last good data was kept.');
          if (data.error.rate_remaining != null) lines.push('Rate remaining: ' + data.error.rate_remaining);
        }}
        if (data.result) {{
          lines.push('Update finished. Community indicators: ' + ((data.result.community || {{}}).indicator_count || 0));
        }}
        updateProgress.textContent = lines.join('\\n') || 'Update running.';
        if (!data.running) clearInterval(timer);
      }}, 500);
    }});

    const form = document.getElementById('analyze-form');
    const result = document.getElementById('result');
    const uploadError = document.getElementById('upload-error');
    const MAX_FILES = {limits['max_files']};
    const MAX_FILE_BYTES = {limits['max_file_bytes']};
    const MAX_TOTAL_BYTES = {limits['max_total_bytes']};
    const MAX_ZIP_ENTRIES = {limits['max_zip_entries']};
    const UPLOAD_INSTEAD = {instructions_payload()['upload_instead']!r};
    form.addEventListener('submit', async (event) => {{
      event.preventDefault();
      uploadError.hidden = true;
      const files = Array.from(document.getElementById('files').files || []);
      if (!files.length) {{
        showUploadError('Choose several log files, or one ZIP that contains them.');
        return;
      }}
      const zipFiles = files.filter(file => file.name.toLowerCase().endsWith('.zip'));
      if (zipFiles.length && files.length > 1) {{
        showUploadError('Upload several log files, or one ZIP of those files, not both.');
        return;
      }}
      if (zipFiles.length > 1) {{
        showUploadError('Upload one ZIP at a time.');
        return;
      }}
      if (!zipFiles.length && files.length > MAX_FILES) {{
        const excluded = files.slice(MAX_FILES).map(file => file.name).join(', ');
        uploadError.hidden = false;
        uploadError.textContent = 'This batch has ' + files.length + ' files. Upload at most ' + MAX_FILES + ' log files. Excluded files: ' + excluded + '.';
      }}
      let total = 0;
      const clientRejects = [];
      const body = new FormData();
      body.append('investigation', document.getElementById('investigation').value || '');
      body.append('trust_forwarded_client', document.getElementById('trust-forwarded').checked ? 'true' : 'false');
      for (const file of files) {{
        if (file.size > MAX_FILE_BYTES) {{
          showUploadError(file.name + ' is larger than ' + (MAX_FILE_BYTES / (1024 * 1024)) + ' MB. ' + UPLOAD_INSTEAD);
          return;
        }}
        total += file.size;
        if (total > MAX_TOTAL_BYTES) {{
          showUploadError('The combined upload is larger than ' + (MAX_TOTAL_BYTES / (1024 * 1024)) + ' MB.');
          return;
        }}
        if (file.size <= 2 * 1024 * 1024) {{
          const buffer = await file.arrayBuffer();
          const bytes = new Uint8Array(buffer);
          if (zipFiles.length) {{
            const zipProblem = inspectZip(file.name, bytes);
            if (zipProblem) {{
              showUploadError(zipProblem);
              return;
            }}
          }} else {{
            const problem = inspectLogBytes(file.name, bytes);
            if (problem) clientRejects.push(problem);
          }}
        }}
        body.append('files', file, file.name);
      }}
      if (clientRejects.length) {{
        uploadError.hidden = false;
        uploadError.textContent = clientRejects.join(' ');
      }}
      const response = await fetch('/api/investigations', {{
        method: 'POST',
        headers: {{ 'X-ARTEX-CSRF': csrf }},
        body
      }});
      const data = await response.json();
      result.hidden = false;
      if (!response.ok) {{
        result.innerHTML = '<p class="warn">' + esc(data.error || 'The upload was rejected.') + '</p>';
        return;
      }}
      result.innerHTML = renderResult(data);
    }});

    function showUploadError(message) {{
      uploadError.hidden = false;
      uploadError.textContent = message;
      result.hidden = false;
      result.innerHTML = '<p class="warn">' + esc(message) + '</p>';
    }}

    function bytesToBase64(bytes) {{
      let binary = '';
      const chunk = 0x8000;
      for (let i = 0; i < bytes.length; i += chunk) {{
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
      }}
      return btoa(binary);
    }}

    function inspectLogBytes(name, bytes) {{
      if (!bytes.length) return name + ' is empty. ' + UPLOAD_INSTEAD;
      if (bytes[0] === 0x50 && bytes[1] === 0x4b) return name + ' looks like a ZIP. Upload one ZIP by itself.';
      for (let i = 0; i < Math.min(bytes.length, 8192); i++) {{
        if (bytes[i] === 0) return name + ' is binary or an EVTX file. ' + UPLOAD_INSTEAD;
      }}
      let text;
      try {{
        text = new TextDecoder('utf-8', {{ fatal: true }}).decode(bytes);
      }} catch (err) {{
        return name + ' is not UTF-8 text. ' + UPLOAD_INSTEAD;
      }}
      const stripped = text.replace(/^\\uFEFF/, '').trimStart();
      if (looksLikeJson(stripped)) {{
        return name + ' is JSON or JSONL, which this analyzer does not accept as a user upload. ' + UPLOAD_INSTEAD;
      }}
      if (looksLikeApacheError(text)) {{
        return name + ' is an Apache error log, not an access log. ' + UPLOAD_INSTEAD;
      }}
      if (stripped.startsWith('#Fields:') || stripped.startsWith('#Software:') || stripped.startsWith('#Version:')) {{
        return name + ' is an IIS W3C log, which this analyzer does not accept as a user upload. ' + UPLOAD_INSTEAD;
      }}
      if (!looksSupported(text)) {{
        return name + ' is not a supported web, authentication, or process log. ' + UPLOAD_INSTEAD;
      }}
      return '';
    }}

    function looksSupported(text) {{
      const lines = text.split(/\\r?\\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));
      if (!lines.length) return false;
      const header = lines[0].toLowerCase().replace(/[^a-z0-9,]/g, '');
      if (header.includes('timecreated') && header.includes('eventid') && header.includes('targetusername') && header.includes('ipaddress')) return true;
      if (header.includes('eventid') && header.includes('image') && header.includes('commandline') && header.includes('parentimage')) return true;
      if (header.includes('timecreated') && header.includes('eventid') && header.includes('newprocessname') && header.includes('commandline') && header.includes('parentprocessname')) return true;
      const access = /^\\S+ \\S+ \\S+ \\[[^\\]]+\\] "\\S+ \\S+(?: \\S+)?" \\d{{3}} \\S+/;
      const accessHits = lines.filter(line => access.test(line)).length;
      if (accessHits && accessHits >= Math.max(1, Math.ceil(lines.length / 2))) return true;
      if (text.includes('type=EXECVE')) return true;
      return lines.some(line => /sshd(?:-session)?\\[|sshd\\(pam_unix\\)|sudo:|login\\[|sshd:|Invalid user|SSH-2\\.0-/.test(line));
    }}

    function looksLikeJson(stripped) {{
      if (stripped.startsWith('{{')) return true;
      if (!stripped.startsWith('[')) return false;
      const rest = stripped.slice(1).trimStart();
      if (!rest) return true;
      return '{{["]-0123456789'.includes(rest[0]) || rest.startsWith('true') || rest.startsWith('false') || rest.startsWith('null') || rest.startsWith(']');
    }}

    function looksLikeApacheError(text) {{
      const lines = text.split(/\\r?\\n/).map(line => line.trim()).filter(Boolean);
      if (!lines.length) return false;
      const apacheError = /^\\[[A-Z][a-z]{{2}} [A-Z][a-z]{{2}} [ \\d]\\d \\d{{2}}:\\d{{2}}:\\d{{2}}(?:\\.\\d+)? \\d{{4}}\\] \\[[^\\]]+\\]/;
      const hits = lines.filter(line => apacheError.test(line)).length;
      return hits >= Math.max(1, Math.ceil(lines.length / 2));
    }}

    function inspectZip(name, bytes) {{
      if (bytes.length < 4 || bytes[0] !== 0x50 || bytes[1] !== 0x4b) {{
        return name + ' is not a readable ZIP archive. ' + UPLOAD_INSTEAD;
      }}
      let offset = 0;
      let entries = 0;
      let uncompressed = 0;
      while (offset + 30 <= bytes.length) {{
        if (!(bytes[offset] === 0x50 && bytes[offset + 1] === 0x4b && bytes[offset + 2] === 0x03 && bytes[offset + 3] === 0x04)) break;
        const flags = bytes[offset + 6] | (bytes[offset + 7] << 8);
        const method = bytes[offset + 8] | (bytes[offset + 9] << 8);
        const comp = bytes[offset + 18] | (bytes[offset + 19] << 8) | (bytes[offset + 20] << 16) | (bytes[offset + 21] << 24);
        const uncomp = bytes[offset + 22] | (bytes[offset + 23] << 8) | (bytes[offset + 24] << 16) | (bytes[offset + 25] << 24);
        const nameLen = bytes[offset + 26] | (bytes[offset + 27] << 8);
        const extraLen = bytes[offset + 28] | (bytes[offset + 29] << 8);
        const nameBytes = bytes.subarray(offset + 30, offset + 30 + nameLen);
        const member = new TextDecoder('utf-8').decode(nameBytes);
        entries += 1;
        if (entries > MAX_ZIP_ENTRIES) return name + ' contains more than ' + MAX_ZIP_ENTRIES + ' entries.';
        if (flags & 1) return member + ' is encrypted. Upload an unencrypted ZIP of supported log files.';
        if (member.includes('..') || member.startsWith('/') || member.startsWith('\\\\') || /^[A-Za-z]:/.test(member)) {{
          return member + ' was rejected because the ZIP path is unsafe.';
        }}
        if (member.toLowerCase().endsWith('.zip')) return member + ' is a nested ZIP. Upload one ZIP of log files.';
        if (!member.endsWith('/')) {{
          if (uncomp > MAX_FILE_BYTES) return member + ' is larger than ' + (MAX_FILE_BYTES / (1024 * 1024)) + ' MB.';
          uncompressed += uncomp;
          if (uncompressed > MAX_TOTAL_BYTES) return name + ' expands past ' + (MAX_TOTAL_BYTES / (1024 * 1024)) + ' MB.';
        }}
        offset += 30 + nameLen + extraLen + (comp >>> 0);
        if (method !== 0 && method !== 8) {{
          return name + ' uses an unsupported ZIP compression method.';
        }}
      }}
      if (!entries) return name + ' contains no log files. ' + UPLOAD_INSTEAD;
      return '';
    }}

    function esc(value) {{
      return String(value ?? '').replace(/[&<>"']/g, ch => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[ch]));
    }}

    function link(url) {{
      const safe = String(url || '');
      if (!/^https:\\/\\/(github\\.com|raw\\.githubusercontent\\.com)\\//.test(safe)) return esc(safe);
      return '<a href="' + esc(safe) + '" target="_blank" rel="noopener noreferrer">' + esc(safe) + '</a>';
    }}

    async function refreshFreshness() {{
      const response = await fetch('/api/freshness');
      const data = await response.json();
      const last = data.last_success_at || 'never';
      const daily = data.daily_update_enabled ? 'enabled' : 'off';
      const warning = data.warning ? (' ' + data.warning) : '';
      document.getElementById('freshness').textContent = 'Last successful update: ' + last + '. Daily update: ' + daily + '.' + warning;
    }}
    refreshFreshness();
    document.getElementById('enable-daily').addEventListener('click', async () => {{
      const response = await fetch('/api/schedule/enable', {{ method: 'POST', headers: csrfHeaders(), body: '{{}}' }});
      const data = await response.json();
      document.getElementById('freshness').textContent = data.enabled ? 'Daily update enabled.' : (data.error || 'Daily update was not enabled.');
      refreshFreshness();
    }});
    document.getElementById('disable-daily').addEventListener('click', async () => {{
      await fetch('/api/schedule/disable', {{ method: 'POST', headers: csrfHeaders(), body: '{{}}' }});
      refreshFreshness();
    }});

    async function refreshInvestigations() {{
      const response = await fetch('/api/investigations');
      const data = await response.json();
      const rows = data.investigations || [];
      if (!rows.length) {{
        document.getElementById('investigation-list').textContent = 'No stored investigations.';
        return;
      }}
      document.getElementById('investigation-list').innerHTML = rows.map(row => {{
        return '<p><strong>' + esc(row.id) + '</strong> · ' + esc(row.file_count) + ' files · ' + esc(row.stored_bytes) + ' bytes ' +
          '<button type="button" data-analyze="' + esc(row.id) + '">Rerun</button> ' +
          '<button type="button" data-delete="' + esc(row.id) + '">Delete</button></p>';
      }}).join('');
    }}
    document.getElementById('refresh-investigations').addEventListener('click', refreshInvestigations);
    document.getElementById('investigation-list').addEventListener('click', async (event) => {{
      const analyzeId = event.target.getAttribute('data-analyze');
      const deleteId = event.target.getAttribute('data-delete');
      if (analyzeId) {{
        document.getElementById('investigation').value = analyzeId;
        const response = await fetch('/api/investigations/analyze', {{
          method: 'POST',
          headers: csrfHeaders(),
          body: JSON.stringify({{ investigation: analyzeId, trust_forwarded_client: document.getElementById('trust-forwarded').checked }})
        }});
        const data = await response.json();
        result.hidden = false;
        result.innerHTML = response.ok ? renderResult(data) : ('<p class="warn">' + esc(data.error || 'Analysis failed.') + '</p>');
      }}
      if (deleteId) {{
        await fetch('/api/investigations/delete', {{
          method: 'POST',
          headers: csrfHeaders(),
          body: JSON.stringify({{ investigation: deleteId }})
        }});
        refreshInvestigations();
      }}
    }});
    refreshInvestigations();

    function renderResult(data) {{
      const alerts = (data.alerts || []).map(a => `<tr><td>${{esc(a.rule_id)}}</td><td>${{esc(a.severity)}}</td><td>${{esc(a.title)}}</td><td>${{esc((a.evidence || []).join('; '))}}</td></tr>`).join('');
      const contain = (data.contain_first || []).map(c => `<li><strong>${{esc(c.rule_id)}}</strong>: ${{esc((c.first_actions || []).join(' '))}}</li>`).join('');
      const missing = (data.checks_not_run || []).map(c => `<li><strong>${{esc(c.rule_id)}}</strong> ${{esc(c.check)}}: ${{esc(c.reason)}} Upload: ${{esc((c.upload_these || []).join('; '))}}</li>`).join('') || '<li>Every check had at least the log types it needs. Extra log types can still add evidence.</li>';
      const extra = (data.additional_logs_that_would_help || []).map(c => `<li><strong>${{esc(c.log_source)}}</strong>: ${{esc(c.why)}} Enables ${{esc(c.enables)}}.</li>`).join('') || '<li>Every supported log type was represented in this upload.</li>';
      const unparsed = (data.unparsed_files || []).map(f => `<li><strong>${{esc(f.filename)}}</strong> (${{esc(f.detected_format || 'unknown')}}): ${{esc(f.reason || '')}}</li>`).join('') || ((data.files || []).length ? '<li>Every accepted file produced events.</li>' : '<li>No files were accepted.</li>');
      const rejected = (data.rejected_files || []).map(f => `<li><strong>${{esc(f.filename)}}</strong>: ${{esc(f.reason || '')}}</li>`).join('') || '<li>No files were rejected.</li>';
      const fileCounts = (data.files || []).map(f => `<li><strong>${{esc(f.filename)}}</strong>: parsed lines ${{esc(f.parsed_lines ?? f.event_count ?? 0)}}, events ${{esc(f.event_count ?? 0)}}, skipped irrelevant ${{esc(f.skipped_irrelevant ?? 0)}}, unrecognized ${{esc(f.skipped_unrecognized ?? 0)}}.</li>`).join('') || '<li>No accepted files.</li>';
      const timeline = (data.timeline || []).slice(0, 200).map(row => `<tr><td>${{esc(row.ts || '')}}</td><td>${{esc(row.source_file || '')}}</td><td>${{esc(row.event_type || '')}}</td><td>${{esc(row.summary || '')}}</td></tr>`).join('') || '<tr><td colspan="4">No events were placed on the timeline.</td></tr>';
      const partialNote = data.partial ? '<p class="warn">This combined result is partial or incomplete because one or more files were rejected, produced no events, or contained lines that could not be parsed.</p>' : '';
      const skippedLines = (data.unparsed_lines || []).map(item => `<li><strong>${{esc(item.filename)}}</strong> line ${{esc(item.line)}}: ${{esc(item.reason || '')}}</li>`).join('') || '<li>No lines failed to parse.</li>';
      const correlationNotes = ((data.correlation || {{}}).notes || []).map(n => `<li>${{esc(n)}}</li>`).join('') || '<li>Correlation details were not recorded.</li>';
      const versions = (data.version_matches || []).map(v => {{
        const repo = v.repository || 'No repository match';
        const versionText = v.version || (v.catalogued_versions && v.catalogued_versions.length ? 'Family match. Exact build unknown. Catalogued versions include: ' + v.catalogued_versions.slice(0, 6).join(', ') : 'No version match');
        const source = v.community_collection ? 'Community collection' : 'Pack catalog';
        const repoCell = v.repository ? link('https://github.com/' + v.repository) : esc(repo);
        return `<tr><td>${{repoCell}}</td><td>${{esc(versionText)}}</td><td>${{esc(v.confidence || '')}}</td><td>${{esc((v.matched_markers || []).join(', ') || (v.reason || ''))}}</td><td>${{esc((v.limitations || []).join(' '))}}</td><td>${{esc(source)}}</td></tr>`;
      }}).join('');
      const community = (data.community_findings || []).map(f => `<tr><td>${{esc(f.value)}}</td><td>${{esc(f.type)}}</td><td>${{esc(f.confidence)}}</td><td>${{esc(f.context || '')}}</td><td>${{esc(f.duplicate_of_pack ? 'Also in pack fingerprints' : 'Community collection only')}}</td><td>${{link(f.source_link || '')}}</td></tr>`).join('') || '<tr><td colspan="6">No community collection indicators matched these logs.</td></tr>';
      const infra = ((data.infrastructure_enrichment || {{}}).findings || []).map(f => `<tr><td>${{esc(f.headline || '')}}</td><td>${{esc(f.match_type || '')}}</td><td>${{esc(f.value || '')}}</td><td>${{esc(f.framework || '')}}</td><td>${{esc(f.confidence || '')}}</td><td>${{esc(f.first_seen || '')}}</td><td>${{esc(f.last_seen || '')}}</td><td>${{esc(f.time_note || '')}}</td><td>${{esc(f.caveat || '')}}</td></tr>`).join('') || '<tr><td colspan="9">No offensive.agency console IP or domain matched these logs.</td></tr>';
      const sigmaArtex = ((data.sigma_execution || {{}}).artex_findings || []).map(f => `<tr><td>${{esc(f.rule_file || '')}}</td><td>${{esc(f.framework || '')}}</td><td>${{esc(f.level || '')}}</td><td>${{esc(f.match_count || 0)}}</td><td>${{esc(f.title || '')}}</td></tr>`).join('') || '<tr><td colspan="5">No ARTEX-family offensive.agency Sigma rule matched.</td></tr>';
      const sigmaOther = ((data.sigma_execution || {{}}).other_framework_findings || []).map(f => `<tr><td>${{esc(f.rule_file || '')}}</td><td>${{esc(f.framework || '')}}</td><td>${{esc(f.level || '')}}</td><td>${{esc(f.match_count || 0)}}</td><td>${{esc(f.title || '')}}</td></tr>`).join('') || '<tr><td colspan="5">No other-framework offensive.agency Sigma rule matched.</td></tr>';
      const sigmaUnsupported = ((data.sigma_execution || {{}}).unsupported_rules || []).map(f => `<li><strong>${{esc(f.file || '')}}</strong>: ${{esc(f.reason || '')}}</li>`).join('') || '<li>Every imported Sigma rule was either executable, adjusted, or disabled.</li>';
      const sigmaDisabled = ((data.sigma_execution || {{}}).disabled_rules || []).map(f => `<li><strong>${{esc(f.file || '')}}</strong>: ${{esc(f.reason || '')}}</li>`).join('') || '<li>No imported Sigma rule was disabled.</li>';
      const sigmaAdjusted = ((data.sigma_execution || {{}}).adjusted_rules || []).map(f => `<li><strong>${{esc(f.file || '')}}</strong>: ${{esc(f.reason || '')}}</li>`).join('') || '<li>No imported Sigma rule was adjusted.</li>';
      return `
        <h2>Combined result</h2>
        <p>${{esc(data.privacy || '')}}</p>
        ${{data.investigation && data.investigation.id ? `<p>Investigation: <strong>${{esc(data.investigation.id)}}</strong></p>` : ''}}
        ${{partialNote}}
        <p><strong>ARTEX involvement:</strong> ${{esc(data.artex_likely_label || data.artex_likely)}} (confidence ${{esc((data.likelihood || {{}}).confidence || '')}})</p>
        <p>${{esc((data.likelihood || {{}}).caveat || '')}}</p>
        <p>Events parsed: ${{esc(data.event_count)}}. Log types present: ${{esc((data.event_types_present || []).join(', ') || 'none')}}.</p>
        <h3>Rejected files</h3>
        <ul>${{rejected}}</ul>
        <h3>Per-file parse counts</h3>
        <ul>${{fileCounts}}</ul>
        <h3>Unparsed files</h3>
        <ul>${{unparsed}}</ul>
        <h3>Lines that could not be parsed</h3>
        <ul>${{skippedLines}}</ul>
        <h3>Combined timeline</h3>
        <table><thead><tr><th>Time</th><th>Source file</th><th>Type</th><th>Summary</th></tr></thead><tbody>${{timeline}}</tbody></table>
        <h3>Correlation across log types</h3>
        <ul>${{correlationNotes}}</ul>
        <h3>Contain first</h3>
        <ol>${{contain || '<li>No containment actions from this upload.</li>'}}</ol>
        <h3>Version matches</h3>
        <table><thead><tr><th>Repository</th><th>Version</th><th>Confidence</th><th>Markers</th><th>Limitations</th><th>Source</th></tr></thead><tbody>${{versions}}</tbody></table>
        <h3>Community collection findings</h3>
        <p>${{esc((data.community_collection || {{}}).note || 'Community collection findings are listed separately.')}} Source: ${{link((data.community_collection || {{}}).source_url || '')}}. License: ${{esc((data.community_collection || {{}}).license || '')}}.</p>
        <table><thead><tr><th>Indicator</th><th>Type</th><th>Confidence</th><th>Context</th><th>Dedup</th><th>Source link</th></tr></thead><tbody>${{community}}</tbody></table>
        <h3>offensive.agency infrastructure context</h3>
        <p>${{esc((data.infrastructure_enrichment || {{}}).note || 'Console matches are context only.')}} Credit: ${{esc((data.infrastructure_enrichment || {{}}).attribution || 'offensive.agency, data by ONYPHE')}}. An IP or domain match does not raise the ARTEX verdict.</p>
        <table><thead><tr><th>Finding</th><th>Type</th><th>Value</th><th>Framework</th><th>Confidence</th><th>First seen</th><th>Last seen</th><th>Log time</th><th>Caveat</th></tr></thead><tbody>${{infra}}</tbody></table>
        <h3>ARTEX-family Sigma findings</h3>
        <p>${{esc((data.sigma_execution || {{}}).note || '')}} Imported ${{esc((data.sigma_execution || {{}}).imported || 0)}}. Executable ${{esc((data.sigma_execution || {{}}).executable || 0)}}.</p>
        <table><thead><tr><th>Rule</th><th>Framework</th><th>Level</th><th>Matches</th><th>Title</th></tr></thead><tbody>${{sigmaArtex}}</tbody></table>
        <h3>Other AI attack framework Sigma findings</h3>
        <p>These matches are not attributed to ARTEX.</p>
        <table><thead><tr><th>Rule</th><th>Framework</th><th>Level</th><th>Matches</th><th>Title</th></tr></thead><tbody>${{sigmaOther}}</tbody></table>
        <h3>Sigma rules that could not be supported</h3>
        <ul>${{sigmaUnsupported}}</ul>
        <h3>Disabled Sigma rules</h3>
        <ul>${{sigmaDisabled}}</ul>
        <h3>Adjusted Sigma rules</h3>
        <ul>${{sigmaAdjusted}}</ul>
        <h3>Alerts and evidence</h3>
        <table><thead><tr><th>Rule</th><th>Severity</th><th>Title</th><th>Evidence</th></tr></thead><tbody>${{alerts || '<tr><td colspan="4">No alerts from the checks that ran.</td></tr>'}}</tbody></table>
        <h3>Checks that could not run</h3>
        <ul>${{missing}}</ul>
        <h3>Additional logs that would help</h3>
        <ul>${{extra}}</ul>
        <h3>Limitations</h3>
        <ul>${{(data.limitations || []).map(x => `<li>${{esc(x)}}</li>`).join('')}}</ul>
      `;
    }}
  </script>
</body>
</html>
"""
