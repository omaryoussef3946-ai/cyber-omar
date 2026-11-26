/**
 * CYBERSHIELD – Core Application & Client Orchestration Library
 */

const CyberShieldApp = (() => {
  const API_BASE = window.location.origin.includes('http') ? window.location.origin : 'http://localhost:8080';
  const TOKEN_KEY = 'cybershield_auth_token';
  const USER_KEY = 'cybershield_auth_user';

  // State
  let currentUser = null;
  let authToken = null;

  function init() {
    loadAuth();
    setupSidebar();
    setupToasts();
    renderUserBadge();
  }

  function loadAuth() {
    authToken = localStorage.getItem(TOKEN_KEY);
    const userJson = localStorage.getItem(USER_KEY);
    if (userJson) {
      try {
        currentUser = JSON.parse(userJson);
      } catch (e) {
        currentUser = null;
      }
    }
  }

  function setAuth(token, user) {
    authToken = token;
    currentUser = user;
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
    if (user) localStorage.setItem(USER_KEY, JSON.stringify(user));
    else localStorage.removeItem(USER_KEY);
    renderUserBadge();
  }

  function isAuthenticated() {
    return !!authToken;
  }

  function logout() {
    if (authToken) {
      apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    }
    setAuth(null, null);
    window.location.href = 'login.html';
  }

  function checkAuthProtection(isPublicPage = false) {
    if (!isAuthenticated() && !isPublicPage) {
      window.location.href = 'login.html';
    } else if (isAuthenticated() && isPublicPage) {
      window.location.href = 'index.html';
    }
  }

  async function apiFetch(endpoint, options = {}) {
    const url = endpoint.startsWith('http') ? endpoint : `${API_BASE}${endpoint}`;
    const headers = options.headers || {};
    if (!headers['Content-Type'] && !(options.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
    }
    if (authToken) {
      headers['Authorization'] = `Bearer ${authToken}`;
    }

    const config = {
      ...options,
      headers
    };

    try {
      const response = await fetch(url, config);
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || `HTTP error ${response.status}`);
      }
      return data;
    } catch (err) {
      console.warn(`[CyberShield API Error] ${endpoint}:`, err);
      throw err;
    }
  }

  function showToast(message, type = 'info', duration = 4000) {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    
    let iconSvg = '';
    if (type === 'success') {
      iconSvg = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>';
    } else if (type === 'error') {
      iconSvg = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>';
    } else {
      iconSvg = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00f2fe" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>';
    }

    toast.innerHTML = `${iconSvg}<span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(10px)';
      toast.style.transition = 'all 0.3s ease';
      setTimeout(() => toast.remove(), 300);
    }, duration);
  }

  function setupToasts() {
    if (!document.getElementById('toast-container')) {
      const el = document.createElement('div');
      el.id = 'toast-container';
      el.className = 'toast-container';
      document.body.appendChild(el);
    }
  }

  function setupSidebar() {
    // Highlight active link based on current page
    const currentPage = window.location.pathname.split('/').pop() || 'index.html';
    document.querySelectorAll('.nav-item').forEach(item => {
      const href = item.getAttribute('href');
      if (href && (href === currentPage || (currentPage === '' && href === 'index.html'))) {
        item.classList.add('active');
      } else {
        item.classList.remove('active');
      }
    });

    // Mobile toggle support
    const mobileBtn = document.querySelector('.mobile-menu-btn');
    const sidebar = document.querySelector('.sidebar');
    if (mobileBtn && sidebar) {
      mobileBtn.addEventListener('click', () => {
        sidebar.classList.toggle('open');
      });
    }
  }

  function renderUserBadge() {
    const nameEl = document.querySelector('.user-name');
    const avatarEl = document.querySelector('.user-avatar');
    const roleEl = document.querySelector('.user-role');
    const logoutBtn = document.querySelector('.btn-logout');

    if (nameEl) {
      nameEl.textContent = currentUser ? currentUser.full_name : 'Guest User';
    }
    if (roleEl) {
      roleEl.textContent = currentUser ? currentUser.role.toUpperCase() : 'DEMO';
    }
    if (avatarEl) {
      const initials = currentUser && currentUser.full_name ? 
        currentUser.full_name.split(' ').map(n => n[0]).join('').substring(0, 2).toUpperCase() : 'CS';
      avatarEl.textContent = initials;
    }
    if (logoutBtn) {
      logoutBtn.onclick = (e) => {
        e.preventDefault();
        logout();
      };
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/[&<>'"]/g, 
      tag => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[tag] || tag));
  }

  function openModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.add('active');
  }

  function closeModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.remove('active');
  }

  return {
    init,
    apiFetch,
    showToast,
    openModal,
    closeModal,
    setAuth,
    isAuthenticated,
    logout,
    checkAuthProtection,
    getUser: () => currentUser,
    escapeHtml
  };
})();

document.addEventListener('DOMContentLoaded', () => {
  CyberShieldApp.init();
});
