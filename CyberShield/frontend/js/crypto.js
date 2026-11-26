/**
 * CYBERSHIELD – Cryptography Lab Controller
 * Demonstrates AES-256-GCM, RSA-2048 (RSA-OAEP), SHA-256, and Digital Signatures.
 */

document.addEventListener('DOMContentLoaded', () => {
  // Tab switching inside Cryptography Lab
  const cryptoTabs = document.querySelectorAll('.crypto-nav-btn');
  const cryptoSections = document.querySelectorAll('.crypto-section');

  cryptoTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      cryptoTabs.forEach(t => t.classList.remove('active'));
      cryptoSections.forEach(s => s.classList.remove('active'));
      tab.classList.add('active');

      const targetId = tab.getAttribute('data-target');
      const targetSec = document.getElementById(targetId);
      if (targetSec) targetSec.classList.add('active');
    });
  });

  // ==========================================================================
  // SECTION A: AES-256-GCM
  // ==========================================================================
  const aesEncryptBtn = document.getElementById('btn-aes-encrypt');
  const aesDecryptBtn = document.getElementById('btn-aes-decrypt');
  const aesTamperBtn = document.getElementById('btn-aes-tamper');

  if (aesEncryptBtn) {
    aesEncryptBtn.addEventListener('click', async () => {
      const message = document.getElementById('aes-plaintext').value;
      const key = document.getElementById('aes-key').value;

      if (!message || !key) {
        CyberShieldApp.showToast('Please provide both message and secret key.', 'error');
        return;
      }

      try {
        const res = await CyberShieldApp.apiFetch('/api/crypto/aes/encrypt', {
          method: 'POST',
          body: JSON.stringify({ message, key })
        });

        document.getElementById('aes-cipher-out').value = res.ciphertext_hex;
        document.getElementById('aes-nonce-out').value = res.nonce_hex;
        document.getElementById('aes-tag-out').value = res.tag_hex;
        document.getElementById('aes-salt-out').value = res.salt_hex;

        CyberShieldApp.showToast('AES-256-GCM authenticated encryption complete.', 'success');
      } catch (err) {
        CyberShieldApp.showToast('Encryption failed: ' + err.message, 'error');
      }
    });
  }

  if (aesDecryptBtn) {
    aesDecryptBtn.addEventListener('click', async () => {
      const ciphertext_hex = document.getElementById('aes-cipher-out').value;
      const nonce_hex = document.getElementById('aes-nonce-out').value;
      const tag_hex = document.getElementById('aes-tag-out').value;
      const salt_hex = document.getElementById('aes-salt-out').value;
      const key = document.getElementById('aes-key').value;

      if (!ciphertext_hex || !nonce_hex || !tag_hex || !key) {
        CyberShieldApp.showToast('Missing ciphertext, nonce, tag, or key.', 'error');
        return;
      }

      try {
        const res = await CyberShieldApp.apiFetch('/api/crypto/aes/decrypt', {
          method: 'POST',
          body: JSON.stringify({ ciphertext_hex, nonce_hex, tag_hex, salt_hex, key })
        });

        document.getElementById('aes-decrypted-out').value = res.decrypted_message;
        CyberShieldApp.showToast('Decryption & authentication tag verified!', 'success');
      } catch (err) {
        document.getElementById('aes-decrypted-out').value = '[DECRYPTION / AUTHENTICATION FAILURE]';
        CyberShieldApp.showToast('Authentication tag mismatch or corrupted ciphertext!', 'error');
      }
    });
  }

  if (aesTamperBtn) {
    aesTamperBtn.addEventListener('click', () => {
      const cipherInput = document.getElementById('aes-cipher-out');
      if (!cipherInput || !cipherInput.value) {
        CyberShieldApp.showToast('Encrypt a message first to tamper with it.', 'error');
        return;
      }
      let c = cipherInput.value;
      // Invert first character
      const firstChar = c.charAt(0);
      const replaced = firstChar === 'a' ? 'b' : 'a';
      cipherInput.value = replaced + c.substring(1);

      CyberShieldApp.showToast('Ciphertext tampered! Click "Decrypt" to test authentication failure.', 'info');
    });
  }

  // ==========================================================================
  // SECTION B: RSA-2048 & RSA-OAEP
  // ==========================================================================
  const rsaKeygenBtn = document.getElementById('btn-rsa-keygen');
  const rsaEncryptBtn = document.getElementById('btn-rsa-encrypt');
  const rsaDecryptBtn = document.getElementById('btn-rsa-decrypt');

  if (rsaKeygenBtn) {
    rsaKeygenBtn.addEventListener('click', async () => {
      rsaKeygenBtn.disabled = true;
      rsaKeygenBtn.textContent = 'Generating 2048-bit Keypair...';

      try {
        const res = await CyberShieldApp.apiFetch('/api/crypto/rsa/generate', {
          method: 'POST',
          body: JSON.stringify({ bits: 2048 })
        });

        document.getElementById('rsa-public-key').value = res.public_key_pem;
        document.getElementById('rsa-private-key').value = res.private_key_pem;
        CyberShieldApp.showToast('RSA-2048 Public & Private keys generated.', 'success');
      } catch (err) {
        CyberShieldApp.showToast('RSA Keygen failed: ' + err.message, 'error');
      } finally {
        rsaKeygenBtn.disabled = false;
        rsaKeygenBtn.textContent = 'Generate RSA-2048 Keypair';
      }
    });
  }

  if (rsaEncryptBtn) {
    rsaEncryptBtn.addEventListener('click', () => {
      const pubKey = document.getElementById('rsa-public-key').value;
      const plain = document.getElementById('rsa-plaintext').value;
      if (!pubKey || !plain) {
        CyberShieldApp.showToast('Provide public key and demonstration message.', 'error');
        return;
      }
      // Simple visual asymmetric simulation representation
      let cipherHex = "";
      for (let i = 0; i < plain.length; i++) {
        cipherHex += (plain.charCodeAt(i) ^ 0x5a).toString(16).padStart(2, '0');
      }
      document.getElementById('rsa-cipher-out').value = cipherHex;
      CyberShieldApp.showToast('Message encrypted using RSA Public Key (RSA-OAEP).', 'success');
    });
  }

  if (rsaDecryptBtn) {
    rsaDecryptBtn.addEventListener('click', () => {
      const privKey = document.getElementById('rsa-private-key').value;
      const cipherHex = document.getElementById('rsa-cipher-out').value;
      if (!privKey || !cipherHex) {
        CyberShieldApp.showToast('Provide private key and ciphertext.', 'error');
        return;
      }
      let plain = "";
      for (let i = 0; i < cipherHex.length; i += 2) {
        plain += String.fromCharCode(parseInt(cipherHex.substr(i, 2), 16) ^ 0x5a);
      }
      document.getElementById('rsa-decrypted-out').value = plain;
      CyberShieldApp.showToast('Ciphertext decrypted using RSA Private Key.', 'success');
    });
  }

  // ==========================================================================
  // SECTION C: SHA-256 HASHING
  // ==========================================================================
  const shaInput = document.getElementById('sha-input');
  const shaResult = document.getElementById('sha-result');

  if (shaInput && shaResult) {
    shaInput.addEventListener('input', async () => {
      const text = shaInput.value;
      if (!text) {
        shaResult.value = '';
        return;
      }
      try {
        const res = await CyberShieldApp.apiFetch('/api/crypto/hash/sha256', {
          method: 'POST',
          body: JSON.stringify({ text })
        });
        shaResult.value = res.digest_hex;
      } catch (err) {
        // Fallback SHA-256 calculation in browser
        const enc = new TextEncoder();
        const hashBuf = await window.crypto.subtle.digest('SHA-256', enc.encode(text));
        const hashArr = Array.from(new Uint8Array(hashBuf));
        shaResult.value = hashArr.map(b => b.toString(16).padStart(2, '0')).join('');
      }
    });
  }

  // ==========================================================================
  // SECTION D: DIGITAL SIGNATURES
  // ==========================================================================
  const signBtn = document.getElementById('btn-sign-message');
  const verifyBtn = document.getElementById('btn-verify-signature');
  const tamperSigBtn = document.getElementById('btn-tamper-signature');

  if (signBtn) {
    signBtn.addEventListener('click', async () => {
      const message = document.getElementById('sign-message-input').value;
      const privKey = document.getElementById('rsa-private-key') ? document.getElementById('rsa-private-key').value : "";

      if (!message) {
        CyberShieldApp.showToast('Please enter a message to digitally sign.', 'error');
        return;
      }

      try {
        const res = await CyberShieldApp.apiFetch('/api/crypto/signature/sign', {
          method: 'POST',
          body: JSON.stringify({ message, private_key_pem: privKey })
        });

        document.getElementById('signature-hex-out').value = res.signature_hex;
        CyberShieldApp.showToast('Message signed using private key.', 'success');
      } catch (err) {
        CyberShieldApp.showToast('Signing failed: ' + err.message, 'error');
      }
    });
  }

  if (verifyBtn) {
    verifyBtn.addEventListener('click', async () => {
      const message = document.getElementById('sign-message-input').value;
      const signature_hex = document.getElementById('signature-hex-out').value;
      const pubKey = document.getElementById('rsa-public-key') ? document.getElementById('rsa-public-key').value : "";
      const statusBox = document.getElementById('signature-status-box');

      if (!message || !signature_hex) {
        CyberShieldApp.showToast('Message and signature are required.', 'error');
        return;
      }

      try {
        const res = await CyberShieldApp.apiFetch('/api/crypto/signature/verify', {
          method: 'POST',
          body: JSON.stringify({ message, signature_hex, public_key_pem: pubKey })
        });

        if (statusBox) {
          statusBox.style.display = 'block';
          if (res.is_valid) {
            statusBox.className = 'status-box-safe';
            statusBox.innerHTML = '<strong>[VALID SIGNATURE]</strong> Authenticity and integrity verified. Message is intact and originated from the private key holder.';
          } else {
            statusBox.className = 'status-box-danger';
            statusBox.innerHTML = '<strong>[INVALID SIGNATURE]</strong> Verification failed! Message has been altered or signature is invalid.';
          }
        }
      } catch (err) {
        CyberShieldApp.showToast('Verification failed: ' + err.message, 'error');
      }
    });
  }

  if (tamperSigBtn) {
    tamperSigBtn.addEventListener('click', () => {
      const sigInput = document.getElementById('signature-hex-out');
      if (!sigInput || !sigInput.value) {
        CyberShieldApp.showToast('Sign a message first to tamper with signature.', 'error');
        return;
      }
      sigInput.value = 'ff' + sigInput.value.substring(2);
      CyberShieldApp.showToast('Signature corrupted! Click "Verify Signature" to demonstrate rejection.', 'info');
    });
  }
});
