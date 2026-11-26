/**
 * CYBERSHIELD – Authentication & Session Controller
 */

document.addEventListener('DOMContentLoaded', () => {
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');
  const demoAdminBtn = document.getElementById('btn-demo-admin');
  const demoAnalystBtn = document.getElementById('btn-demo-analyst');

  // Check page context
  const isLoginPage = !!loginForm;
  const isRegisterPage = !!registerForm;

  if (isLoginPage || isRegisterPage) {
    // If already logged in, redirect to dashboard
    if (CyberShieldApp.isAuthenticated()) {
      window.location.href = 'index.html';
      return;
    }
  }

  // Quick Demo Autofills
  if (demoAdminBtn) {
    demoAdminBtn.addEventListener('click', () => {
      document.getElementById('email').value = 'admin@cybershield.local';
      document.getElementById('password').value = 'CyberShield@2026!';
      CyberShieldApp.showToast('Admin demo credentials populated.', 'info');
    });
  }

  if (demoAnalystBtn) {
    demoAnalystBtn.addEventListener('click', () => {
      document.getElementById('email').value = 'analyst@cybershield.local';
      document.getElementById('password').value = 'CyberShield@2026!';
      CyberShieldApp.showToast('Analyst demo credentials populated.', 'info');
    });
  }

  // Handle Login
  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = document.getElementById('email').value.trim();
      const password = document.getElementById('password').value;
      const submitBtn = loginForm.querySelector('button[type="submit"]');

      if (!email || !password) {
        CyberShieldApp.showToast('Please enter both email and password.', 'error');
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Authenticating...';

      try {
        const data = await CyberShieldApp.apiFetch('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email, password })
        });

        CyberShieldApp.setAuth(data.token, data.user);
        CyberShieldApp.showToast('Access Granted. Welcome to CyberShield.', 'success');
        setTimeout(() => {
          window.location.href = 'index.html';
        }, 600);
      } catch (err) {
        CyberShieldApp.showToast(err.message || 'Login failed.', 'error');
        submitBtn.disabled = false;
        submitBtn.textContent = 'Sign In';
      }
    });
  }

  // Handle Register
  if (registerForm) {
    registerForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const full_name = document.getElementById('full_name').value.trim();
      const email = document.getElementById('email').value.trim();
      const password = document.getElementById('password').value;
      const confirm_password = document.getElementById('confirm_password').value;
      const submitBtn = registerForm.querySelector('button[type="submit"]');

      if (password !== confirm_password) {
        CyberShieldApp.showToast('Passwords do not match.', 'error');
        return;
      }

      if (password.length < 8) {
        CyberShieldApp.showToast('Password must be at least 8 characters long.', 'error');
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Registering Account...';

      try {
        const data = await CyberShieldApp.apiFetch('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ full_name, email, password })
        });

        CyberShieldApp.setAuth(data.token, data.user);
        CyberShieldApp.showToast('Account successfully created. Redirecting...', 'success');
        setTimeout(() => {
          window.location.href = 'index.html';
        }, 800);
      } catch (err) {
        CyberShieldApp.showToast(err.message || 'Registration failed.', 'error');
        submitBtn.disabled = false;
        submitBtn.textContent = 'Create Account';
      }
    });
  }
});
