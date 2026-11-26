/**
 * CYBERSHIELD – Phishing Detection Module Controller
 */

document.addEventListener('DOMContentLoaded', () => {
  const scanForm = document.getElementById('phishing-scan-form');
  const contentInput = document.getElementById('scan-content');
  const typeSelect = document.getElementById('scan-type');
  const resultCard = document.getElementById('scan-result-card');
  const historyTableBody = document.getElementById('scan-history-tbody');

  // Load existing history
  loadHistory();

  // Tab switching if tabs exist
  const tabs = document.querySelectorAll('.phishing-tab');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      tabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      const selectedType = tab.getAttribute('data-type');
      if (typeSelect) typeSelect.value = selectedType;
      if (contentInput) {
        if (selectedType === 'url') {
          contentInput.placeholder = 'Enter website URL (e.g. https://secure-login.paypal.account-verify.com)';
        } else if (selectedType === 'email') {
          contentInput.placeholder = 'Paste email headers and body text for phishing analysis...';
        } else {
          contentInput.placeholder = 'Paste SMS or instant message content...';
        }
      }
    });
  });

  // Handle Form Submission
  if (scanForm) {
    scanForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const content = contentInput.value.trim();
      const type = typeSelect ? typeSelect.value : 'url';
      const scanBtn = scanForm.querySelector('button[type="submit"]');

      if (!content) {
        CyberShieldApp.showToast('Please enter content to inspect.', 'error');
        return;
      }

      scanBtn.disabled = true;
      scanBtn.textContent = 'Analyzing Threat Vectors...';

      try {
        const result = await CyberShieldApp.apiFetch('/api/phishing/analyze', {
          method: 'POST',
          body: JSON.stringify({ content, type })
        });

        renderResult(result);
        loadHistory();
        CyberShieldApp.showToast('Threat analysis completed.', 'success');
      } catch (err) {
        CyberShieldApp.showToast(err.message || 'Scan failed.', 'error');
      } finally {
        scanBtn.disabled = false;
        scanBtn.textContent = 'Analyze Content';
      }
    });
  }

  function renderResult(res) {
    if (!resultCard) return;
    resultCard.style.display = 'block';

    const scoreEl = document.getElementById('result-score');
    const classBadgeEl = document.getElementById('result-badge');
    const targetEl = document.getElementById('result-target');
    const warningsList = document.getElementById('result-warnings');
    const recommendationsList = document.getElementById('result-recommendations');
    const disclaimerEl = document.getElementById('result-disclaimer');

    if (scoreEl) {
      scoreEl.textContent = res.risk_score;
      if (res.risk_score >= 71) scoreEl.style.color = 'var(--accent-danger)';
      else if (res.risk_score >= 31) scoreEl.style.color = 'var(--accent-warning)';
      else scoreEl.style.color = 'var(--accent-safe)';
    }

    if (classBadgeEl) {
      classBadgeEl.className = 'badge';
      if (res.classification === 'high_risk') {
        classBadgeEl.classList.add('badge-high-risk');
        classBadgeEl.textContent = 'HIGH RISK THREAT';
      } else if (res.classification === 'suspicious') {
        classBadgeEl.classList.add('badge-suspicious');
        classBadgeEl.textContent = 'SUSPICIOUS ANOMALY';
      } else {
        classBadgeEl.classList.add('badge-safe');
        classBadgeEl.textContent = 'SAFE HEURISTIC';
      }
    }

    if (targetEl) targetEl.textContent = res.submitted_content;
    if (disclaimerEl) disclaimerEl.textContent = res.educational_disclaimer;

    if (warningsList) {
      warningsList.innerHTML = '';
      if (!res.warning_indicators || res.warning_indicators.length === 0) {
        warningsList.innerHTML = '<li>No prominent security warning indicators triggered.</li>';
      } else {
        res.warning_indicators.forEach(w => {
          const li = document.createElement('li');
          li.textContent = w;
          warningsList.appendChild(li);
        });
      }
    }

    if (recommendationsList) {
      recommendationsList.innerHTML = '';
      if (res.security_recommendations) {
        res.security_recommendations.forEach(r => {
          const li = document.createElement('li');
          li.textContent = r;
          recommendationsList.appendChild(li);
        });
      }
    }

    resultCard.scrollIntoView({ behavior: 'smooth' });
  }

  async function loadHistory() {
    if (!historyTableBody) return;
    try {
      const data = await CyberShieldApp.apiFetch('/api/phishing/history');
      renderHistoryTable(data.scans || []);
    } catch (err) {
      console.warn('Failed to load scan history:', err);
    }
  }

  function renderHistoryTable(scans) {
    historyTableBody.innerHTML = '';
    if (scans.length === 0) {
      historyTableBody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding: 1.5rem; color: var(--text-muted);">No scan logs found.</td></tr>';
      return;
    }

    scans.forEach(s => {
      const tr = document.createElement('tr');
      let badgeClass = s.classification === 'high_risk' ? 'badge-high-risk' : (s.classification === 'suspicious' ? 'badge-suspicious' : 'badge-safe');
      
      tr.innerHTML = `
        <td>#${s.scan_id}</td>
        <td><span class="badge badge-cyan">${s.submitted_content_type.toUpperCase()}</span></td>
        <td style="max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${CyberShieldApp.escapeHtml(s.submitted_content)}">
          ${CyberShieldApp.escapeHtml(s.submitted_content)}
        </td>
        <td><strong>${s.risk_score}</strong>/100</td>
        <td><span class="badge ${badgeClass}">${s.classification.replace('_', ' ').toUpperCase()}</span></td>
        <td>
          <button class="btn btn-secondary btn-sm delete-scan-btn" data-id="${s.scan_id}">Delete</button>
        </td>
      `;
      historyTableBody.appendChild(tr);
    });

    document.querySelectorAll('.delete-scan-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        const id = e.target.getAttribute('data-id');
        if (confirm('Delete this scan entry from audit history?')) {
          try {
            await CyberShieldApp.apiFetch(`/api/phishing/history/${id}`, { method: 'DELETE' });
            CyberShieldApp.showToast('Scan history deleted.', 'info');
            loadHistory();
          } catch (err) {
            CyberShieldApp.showToast('Failed to delete scan.', 'error');
          }
        }
      });
    });
  }
});
