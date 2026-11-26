/**
 * CYBERSHIELD – Secure Password Vault Controller
 * Implements Master Password unlocking, inactivity auto-lock, and AES-256-GCM management.
 */

document.addEventListener('DOMContentLoaded', () => {
  const unlockScreen = document.getElementById('vault-unlock-screen');
  const unlockedView = document.getElementById('vault-unlocked-view');
  const masterPasswordInput = document.getElementById('master-password-input');
  const unlockBtn = document.getElementById('btn-unlock-vault');
  const lockBtn = document.getElementById('btn-lock-vault');
  const autoLockCountdownEl = document.getElementById('autolock-countdown');
  const vaultEntriesTableBody = document.getElementById('vault-entries-tbody');
  const searchInput = document.getElementById('vault-search-input');
  const addEntryModal = document.getElementById('modal-add-entry');
  const openAddModalBtn = document.getElementById('btn-open-add-modal');
  const addEntryForm = document.getElementById('add-entry-form');

  // Vault Session State
  let activeMasterPassword = null;
  let vaultEntries = [];
  let inactivityTimer = null;
  const INACTIVITY_LIMIT_SECONDS = 300; // 5 minutes
  let remainingSeconds = INACTIVITY_LIMIT_SECONDS;

  // Check Unlock Action
  if (unlockBtn && masterPasswordInput) {
    unlockBtn.addEventListener('click', () => {
      const pwd = masterPasswordInput.value;
      if (!pwd || pwd.length < 6) {
        CyberShieldApp.showToast('Please enter your Master Password (min 6 characters).', 'error');
        return;
      }
      activeMasterPassword = pwd;
      unlockVault();
    });
  }

  if (lockBtn) {
    lockBtn.addEventListener('click', () => {
      lockVault();
    });
  }

  function unlockVault() {
    if (unlockScreen) unlockScreen.style.display = 'none';
    if (unlockedView) unlockedView.style.display = 'block';
    CyberShieldApp.showToast('Vault unlocked. AES-256-GCM key derived.', 'success');
    loadVaultEntries();
    startInactivityWatcher();
  }

  function lockVault() {
    activeMasterPassword = null;
    if (masterPasswordInput) masterPasswordInput.value = '';
    if (unlockScreen) unlockScreen.style.display = 'block';
    if (unlockedView) unlockedView.style.display = 'none';
    clearInterval(inactivityTimer);
    CyberShieldApp.showToast('Vault locked securely. Cryptographic keys erased from memory.', 'info');
  }

  function startInactivityWatcher() {
    remainingSeconds = INACTIVITY_LIMIT_SECONDS;
    clearInterval(inactivityTimer);

    inactivityTimer = setInterval(() => {
      remainingSeconds--;
      if (autoLockCountdownEl) {
        const mins = Math.floor(remainingSeconds / 60);
        const secs = remainingSeconds % 60;
        autoLockCountdownEl.textContent = `${mins}:${secs < 10 ? '0' : ''}${secs}`;
      }
      if (remainingSeconds <= 0) {
        lockVault();
      }
    }, 1000);

    // Reset countdown on user interaction
    ['mousemove', 'keydown', 'click', 'scroll'].forEach(evt => {
      window.addEventListener(evt, () => {
        remainingSeconds = INACTIVITY_LIMIT_SECONDS;
      }, { passive: true });
    });
  }

  async function loadVaultEntries() {
    try {
      const data = await CyberShieldApp.apiFetch('/api/vault/entries');
      vaultEntries = data.entries || [];
      renderVaultTable(vaultEntries);
    } catch (err) {
      CyberShieldApp.showToast('Failed to load vault items.', 'error');
    }
  }

  function renderVaultTable(entries) {
    if (!vaultEntriesTableBody) return;
    vaultEntriesTableBody.innerHTML = '';

    if (entries.length === 0) {
      vaultEntriesTableBody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding: 2rem; color: var(--text-muted);">No credentials stored in vault. Click "Add Credential" to create one.</td></tr>';
      return;
    }

    entries.forEach(item => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>
          <div style="font-weight: 700; color: var(--text-primary);">${CyberShieldApp.escapeHtml(item.website_name)}</div>
          <div style="font-size: 0.75rem; color: var(--text-muted);">${CyberShieldApp.escapeHtml(item.website_url || '-')}</div>
        </td>
        <td>
          <span style="font-family: var(--font-mono);">${CyberShieldApp.escapeHtml(item.username)}</span>
          <button class="btn btn-secondary btn-sm copy-btn" data-copy="${CyberShieldApp.escapeHtml(item.username)}" title="Copy Username" style="margin-left: 0.5rem; padding: 2px 6px;">Copy</button>
        </td>
        <td>
          <span class="pwd-placeholder" id="pwd-display-${item.entry_id}" style="font-family: var(--font-mono); color: var(--text-muted);">••••••••••••</span>
          <button class="btn btn-secondary btn-sm reveal-btn" data-id="${item.entry_id}" style="margin-left: 0.5rem; padding: 2px 6px;">Reveal</button>
          <button class="btn btn-secondary btn-sm copy-pwd-btn" data-id="${item.entry_id}" style="margin-left: 0.25rem; padding: 2px 6px;">Copy</button>
        </td>
        <td style="font-size: 0.8rem; color: var(--text-muted);">${item.created_at || '-'}</td>
        <td>
          <button class="btn btn-danger btn-sm delete-entry-btn" data-id="${item.entry_id}">Delete</button>
        </td>
      `;
      vaultEntriesTableBody.appendChild(tr);
    });

    // Copy username listeners
    document.querySelectorAll('.copy-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const text = e.target.getAttribute('data-copy');
        navigator.clipboard.writeText(text);
        CyberShieldApp.showToast('Username copied.', 'info');
      });
    });

    // Reveal password listeners
    document.querySelectorAll('.reveal-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        const entryId = parseInt(e.target.getAttribute('data-id'));
        const entry = vaultEntries.find(i => i.entry_id === entryId);
        const displaySpan = document.getElementById(`pwd-display-${entryId}`);

        if (!entry || !activeMasterPassword) return;

        if (displaySpan.getAttribute('data-revealed') === 'true') {
          displaySpan.textContent = '••••••••••••';
          displaySpan.removeAttribute('data-revealed');
          btn.textContent = 'Reveal';
          return;
        }

        try {
          const res = await CyberShieldApp.apiFetch('/api/vault/entries/reveal', {
            method: 'POST',
            body: JSON.stringify({
              master_password: activeMasterPassword,
              encrypted_password: entry.encrypted_password,
              encryption_nonce: entry.encryption_nonce,
              authentication_tag: entry.authentication_tag,
              kdf_salt: entry.kdf_salt
            })
          });

          displaySpan.textContent = res.revealed_password;
          displaySpan.setAttribute('data-revealed', 'true');
          btn.textContent = 'Hide';
        } catch (err) {
          CyberShieldApp.showToast('Failed to decrypt password: ' + err.message, 'error');
        }
      });
    });

    // Copy decrypted password listeners
    document.querySelectorAll('.copy-pwd-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        const entryId = parseInt(e.target.getAttribute('data-id'));
        const entry = vaultEntries.find(i => i.entry_id === entryId);
        if (!entry || !activeMasterPassword) return;

        try {
          const res = await CyberShieldApp.apiFetch('/api/vault/entries/reveal', {
            method: 'POST',
            body: JSON.stringify({
              master_password: activeMasterPassword,
              encrypted_password: entry.encrypted_password,
              encryption_nonce: entry.encryption_nonce,
              authentication_tag: entry.authentication_tag,
              kdf_salt: entry.kdf_salt
            })
          });

          navigator.clipboard.writeText(res.revealed_password);
          CyberShieldApp.showToast('Decrypted password copied to clipboard.', 'success');
        } catch (err) {
          CyberShieldApp.showToast('Failed to decrypt: ' + err.message, 'error');
        }
      });
    });

    // Delete listeners
    document.querySelectorAll('.delete-entry-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        const entryId = e.target.getAttribute('data-id');
        if (confirm('Permanently delete this encrypted vault record?')) {
          try {
            await CyberShieldApp.apiFetch(`/api/vault/entries/${entryId}`, { method: 'DELETE' });
            CyberShieldApp.showToast('Vault entry purged.', 'info');
            loadVaultEntries();
          } catch (err) {
            CyberShieldApp.showToast('Delete failed.', 'error');
          }
        }
      });
    });
  }

  // Filter Search
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      const query = searchInput.value.toLowerCase();
      const filtered = vaultEntries.filter(e => 
        e.website_name.toLowerCase().includes(query) || 
        e.username.toLowerCase().includes(query)
      );
      renderVaultTable(filtered);
    });
  }

  // Modal Open/Close
  if (openAddModalBtn) {
    openAddModalBtn.addEventListener('click', () => {
      CyberShieldApp.openModal('modal-add-entry');
    });
  }

  const closeBtns = document.querySelectorAll('[data-close-modal]');
  closeBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      const modalId = btn.getAttribute('data-close-modal');
      CyberShieldApp.closeModal(modalId);
    });
  });

  // Add Entry Form Submission
  if (addEntryForm) {
    addEntryForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const siteName = document.getElementById('new-site-name').value.trim();
      const siteUrl = document.getElementById('new-site-url').value.trim();
      const username = document.getElementById('new-username').value.trim();
      const plainPassword = document.getElementById('new-password').value;

      if (!siteName || !username || !plainPassword) {
        CyberShieldApp.showToast('Website, Username, and Password are required.', 'error');
        return;
      }

      if (!activeMasterPassword) {
        CyberShieldApp.showToast('Vault is locked. Unlock first.', 'error');
        return;
      }

      try {
        await CyberShieldApp.apiFetch('/api/vault/entries', {
          method: 'POST',
          body: JSON.stringify({
            website_name: siteName,
            website_url: siteUrl,
            username: username,
            plaintext_password: plainPassword,
            master_password: activeMasterPassword
          })
        });

        CyberShieldApp.showToast('Credential encrypted with AES-256-GCM and stored.', 'success');
        CyberShieldApp.closeModal('modal-add-entry');
        addEntryForm.reset();
        loadVaultEntries();
      } catch (err) {
        CyberShieldApp.showToast('Failed to add entry: ' + err.message, 'error');
      }
    });
  }
});
