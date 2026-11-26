/**
 * CYBERSHIELD – Password Security Analyzer Controller
 */

document.addEventListener('DOMContentLoaded', () => {
  const pwdInput = document.getElementById('pwd-input');
  const toggleVisibilityBtn = document.getElementById('btn-toggle-pwd');
  const meterFill = document.getElementById('strength-meter-fill');
  const scoreText = document.getElementById('strength-score-text');
  const levelText = document.getElementById('strength-level-text');
  const entropyText = document.getElementById('entropy-bits-text');

  // Indicators
  const indLength = document.getElementById('ind-length');
  const indUpper = document.getElementById('ind-upper');
  const indLower = document.getElementById('ind-lower');
  const indNumber = document.getElementById('ind-number');
  const indSpecial = document.getElementById('ind-special');
  const indDictionary = document.getElementById('ind-dictionary');

  // Generator Controls
  const genBtn = document.getElementById('btn-generate-pwd');
  const genLengthInput = document.getElementById('gen-length');
  const genLengthVal = document.getElementById('gen-length-val');
  const genSymbolsCheck = document.getElementById('gen-symbols');
  const genResultInput = document.getElementById('gen-result');
  const genCopyBtn = document.getElementById('btn-copy-generated');

  // Toggle visibility
  if (toggleVisibilityBtn && pwdInput) {
    toggleVisibilityBtn.addEventListener('click', () => {
      if (pwdInput.type === 'password') {
        pwdInput.type = 'text';
        toggleVisibilityBtn.textContent = 'Hide';
      } else {
        pwdInput.type = 'password';
        toggleVisibilityBtn.textContent = 'Show';
      }
    });
  }

  // Real-time Client-Side Password Evaluation
  if (pwdInput) {
    pwdInput.addEventListener('input', () => {
      const val = pwdInput.value;
      analyzeLocally(val);
    });
  }

  // Common Passwords Dictionary
  const commonDictionary = new Set([
    '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234',
    '111111', '1234567', 'dragon', 'welcome', 'admin', 'admin123', 'root',
    'iloveyou', 'trustno1', 'football', 'master', 'sunshine', 'monkey'
  ]);

  function analyzeLocally(password) {
    if (!password) {
      if (meterFill) meterFill.style.width = '0%';
      if (scoreText) scoreText.textContent = '0/100';
      if (levelText) levelText.textContent = 'Awaiting Input';
      if (entropyText) entropyText.textContent = '0 bits';
      resetIndicators();
      return;
    }

    const len = password.length;
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasNumber = /[0-9]/.test(password);
    const hasSpecial = /[^A-Za-z0-9]/.test(password);
    const isCommon = commonDictionary.has(password.toLowerCase());

    // Pool size for Shannon entropy
    let pool = 0;
    if (hasUpper) pool += 26;
    if (hasLower) pool += 26;
    if (hasNumber) pool += 10;
    if (hasSpecial) pool += 32;

    const entropy = pool > 0 ? (len * Math.log2(pool)).toFixed(1) : 0;
    if (entropyText) entropyText.textContent = `${entropy} bits`;

    // Scoring logic
    let score = 0;
    if (len >= 16) score += 35;
    else if (len >= 12) score += 25;
    else if (len >= 8) score += 15;
    else score += 5;

    const variety = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasNumber ? 1 : 0) + (hasSpecial ? 1 : 0);
    score += variety * 12;

    if (isCommon) score = Math.min(score, 10);
    score = Math.max(5, Math.min(100, score));

    // Update Meter
    if (meterFill) {
      meterFill.style.width = `${score}%`;
      if (score >= 80) meterFill.style.background = 'var(--accent-safe)';
      else if (score >= 60) meterFill.style.background = 'var(--accent-cyan)';
      else if (score >= 40) meterFill.style.background = 'var(--accent-warning)';
      else meterFill.style.background = 'var(--accent-danger)';
    }

    let level = 'Very Weak';
    if (score >= 85) level = 'Very Strong';
    else if (score >= 70) level = 'Strong';
    else if (score >= 50) level = 'Moderate';
    else if (score >= 30) level = 'Weak';

    if (scoreText) scoreText.textContent = `${score}/100`;
    if (levelText) levelText.textContent = level;

    // Update Checklist Badges
    updateBadge(indLength, len >= 12, `${len} chars`);
    updateBadge(indUpper, hasUpper);
    updateBadge(indLower, hasLower);
    updateBadge(indNumber, hasNumber);
    updateBadge(indSpecial, hasSpecial);
    updateBadge(indDictionary, !isCommon, isCommon ? 'Dictionary Match!' : 'Safe');
  }

  function updateBadge(el, pass, customText) {
    if (!el) return;
    if (pass) {
      el.className = 'badge badge-safe';
      el.textContent = customText || 'Passed';
    } else {
      el.className = 'badge badge-high-risk';
      el.textContent = customText || 'Missing';
    }
  }

  function resetIndicators() {
    [indLength, indUpper, indLower, indNumber, indSpecial, indDictionary].forEach(el => {
      if (el) {
        el.className = 'badge';
        el.textContent = '-';
      }
    });
  }

  // Password Generator
  if (genLengthInput && genLengthVal) {
    genLengthInput.addEventListener('input', () => {
      genLengthVal.textContent = genLengthInput.value;
    });
  }

  if (genBtn && genResultInput) {
    genBtn.addEventListener('click', () => {
      const len = parseInt(genLengthInput ? genLengthInput.value : 16);
      const useSymbols = genSymbolsCheck ? genSymbolsCheck.checked : true;
      const pwd = generateSecurePassword(len, useSymbols);
      genResultInput.value = pwd;
      CyberShieldApp.showToast('Cryptographically secure password generated.', 'info');
    });
  }

  if (genCopyBtn && genResultInput) {
    genCopyBtn.addEventListener('click', () => {
      if (!genResultInput.value) return;
      navigator.clipboard.writeText(genResultInput.value);
      CyberShieldApp.showToast('Password copied to clipboard.', 'success');
    });
  }

  function generateSecurePassword(length, useSymbols) {
    const uppercase = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lowercase = "abcdefghijkmnopqrstuvwxyz";
    const numbers = "23456789";
    const symbols = "!@#$%^&*-_=+";

    let charset = uppercase + lowercase + numbers;
    if (useSymbols) charset += symbols;

    let res = "";
    const randomVals = new Uint32Array(length);
    window.crypto.getRandomValues(randomVals);

    // Ensure at least one from each required pool
    res += uppercase[randomVals[0] % uppercase.length];
    res += lowercase[randomVals[1] % lowercase.length];
    res += numbers[randomVals[2] % numbers.length];
    if (useSymbols) res += symbols[randomVals[3] % symbols.length];

    for (let i = res.length; i < length; i++) {
      res += charset[randomVals[i] % charset.length];
    }
    return res.split('').sort(() => 0.5 - Math.random()).join('');
  }
});
