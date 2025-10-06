(() => {
    const $ = (sel, root = document) => root.querySelector(sel);

    function getEls() {
        return {
            btnEncrypt: $('.btn-primary'),
            inputPlain: $('#plaintext'),
            outAES: $('#aes-output'),
            outRC4: $('#rc4-output'),
            outCaesar: $('#caesar-output'),
            outColumnar: $('#columnar-output'),
        };
    }

    const enc = new TextEncoder();

    const toBase64 = (bytes) =>
        btoa(String.fromCharCode(...new Uint8Array(bytes)));

    async function sha256(bytes) {
        const buf = await crypto.subtle.digest('SHA-256', bytes);
        return new Uint8Array(buf);
    }

    const AES = {
        passphrase: 'CryptoSimDemoKey',
        salt: enc.encode('CryptoSimSalt'),

        async deriveKey() {
            const baseKey = await crypto.subtle.importKey(
                'raw',
                enc.encode(this.passphrase),
                'PBKDF2',
                false,
                ['deriveKey']
            );
            return crypto.subtle.deriveKey(
                {
                    name: 'PBKDF2',
                    salt: this.salt,
                    iterations: 100_000,
                    hash: 'SHA-256',
                },
                baseKey,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
        },

        async encryptDeterministic(plaintext) {
            const key = await this.deriveKey();
            const ptBytes = enc.encode(plaintext);
            const h = await sha256(ptBytes); // 32 bytes
            const iv = h.slice(0, 12);       // 12-byte IV for AES-GCM

            const ctBuf = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv },
                key,
                ptBytes
            );

            return {
                iv: toBase64(iv),
                ciphertext: toBase64(new Uint8Array(ctBuf)),
                algo: 'AES-256-GCM',
                note: 'Demo only (deterministic IV from SHA-256 of plaintext)',
            };
        }
    };

    // --------- RC4 (Classic) ----------
    function rc4Encrypt(plaintext, key = 'CryptoSimRC4Key') {
        // KSA
        const S = Array.from({ length: 256 }, (_, i) => i);
        const K = Array.from({ length: 256 }, (_, i) => key.charCodeAt(i % key.length));
        let j = 0;
        for (let i = 0; i < 256; i++) {
            j = (j + S[i] + K[i]) & 255;
            [S[i], S[j]] = [S[j], S[i]];
        }
        // PRGA
        let i = 0; j = 0;
        const pt = enc.encode(plaintext);
        const out = new Uint8Array(pt.length);
        for (let n = 0; n < pt.length; n++) {
            i = (i + 1) & 255;
            j = (j + S[i]) & 255;
            [S[i], S[j]] = [S[j], S[i]];
            const Kt = S[(S[i] + S[j]) & 255];
            out[n] = pt[n] ^ Kt;
        }
        return toBase64(out);
    }

    // --------- Caesar Cipher (shift=3) ----------
    function caesarEncrypt(text, shift = 3) {
        // Preserve case, shift only A-Z/a-z; keep others unchanged
        return text.replace(/[A-Za-z]/g, ch => {
            const base = ch <= 'Z' ? 'A'.charCodeAt(0) : 'a'.charCodeAt(0);
            const code = ch.charCodeAt(0) - base;
            const rotated = (code + shift) % 26;
            return String.fromCharCode(base + rotated);
        });
    }

    // --------- Columnar Transposition ----------
    // Key “CRYPTO”; pad with 'X'. Simple implementation that keeps non-letters too.
    function columnarTransposeEncrypt(text, key = 'CRYPTO') {
        if (!key || key.length === 0) return text;

        const cols = key.length;
        const clean = text; // keep as-is; could strip spaces if preferred
        const rows = Math.ceil(clean.length / cols);
        const padChar = 'X';

        // Build matrix row-wise
        const grid = Array.from({ length: rows }, () => Array(cols).fill(padChar));
        for (let i = 0; i < clean.length; i++) {
            const r = Math.floor(i / cols);
            const c = i % cols;
            grid[r][c] = clean[i];
        }

        // Determine read order by sorting key with stable indices
        const keyed = key.split('').map((ch, idx) => ({ ch, idx }));
        keyed.sort((a, b) => {
            if (a.ch === b.ch) return a.idx - b.idx; // stable for duplicates
            return a.ch < b.ch ? -1 : 1;
        });

        // Read column-wise in sorted order
        let out = '';
        for (const { idx: col } of keyed) {
            for (let r = 0; r < rows; r++) {
                out += grid[r][col];
            }
        }
        return out;
    }

    // --------- UI wiring ----------
    function setOutput(el, value) {
        if (!el) return;
        el.value = value;
    }

    async function handleEncrypt() {
        const { inputPlain, outAES, outRC4, outCaesar, outColumnar } = getEls();
        if (!inputPlain) return;
        const plaintext = inputPlain.value || '';

        // AES-GCM
        try {
            const aes = await AES.encryptDeterministic(plaintext);
            const aesOut =
                `algo: ${aes.algo}\n` +
                `iv:   ${aes.iv}\n` +
                `data: ${aes.ciphertext}\n` +
                `note: ${aes.note}`;
            setOutput(outAES, aesOut);
        } catch (e) {
            setOutput(outAES, `AES error: ${e.message || e}`);
        }

        // RC4 (Base64)
        try {
            const rc4 = rc4Encrypt(plaintext);
            setOutput(outRC4, rc4);
        } catch (e) {
            setOutput(outRC4, `RC4 error: ${e.message || e}`);
        }

        // Caesar (shift 3)
        try {
            const cz = caesarEncrypt(plaintext, 3);
            setOutput(outCaesar, cz);
        } catch (e) {
            setOutput(outCaesar, `Caesar error: ${e.message || e}`);
        }

        // Columnar Transposition (key CRYPTO)
        try {
            const col = columnarTransposeEncrypt(plaintext, 'CRYPTO');
            setOutput(outColumnar, col);
        } catch (e) {
            setOutput(outColumnar, `Columnar error: ${e.message || e}`);
        }
    }

    // Attach
    function init() {
        const { btnEncrypt } = getEls();
        if (!btnEncrypt) return;
        btnEncrypt.addEventListener('click', handleEncrypt);

        // Optional: Ctrl+Enter triggers encrypt inside textarea
        const { inputPlain } = getEls();
        if (inputPlain) {
            inputPlain.addEventListener('keydown', (e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    e.preventDefault();
                    handleEncrypt();
                }
            });
        }
    }

    document.addEventListener('DOMContentLoaded', init);
})();
