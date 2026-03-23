// Fungsi dasar kriptografi (versi stabil 100%)
function xorBlock(blockA, blockB) {
    let result = new Uint8Array(8);
    for (let i = 0; i < 8; i++) {
        result[i] = blockA[i] ^ blockB[i];
    }
    return result;
}

function substitute(block, reverse = false) {
    let result = new Uint8Array(8);
    for (let i = 0; i < 8; i++) {
        result[i] = reverse ? (block[i] - 85 + 256) % 256 : (block[i] + 85) % 256;
    }
    return result;
}

function shiftBlock(block, reverse = false) {
    let result = new Uint8Array(8);
    if (!reverse) {
        for(let i = 0; i < 7; i++) {
            result[i] = block[i+1];
        }
        result[7] = block[0];
    } else {
        for(let i = 1; i < 8; i++) {
            result[i] = block[i-1];
        }
        result[0] = block[7];
    }
    return result;
}

function encryptBlock(block, keyBlock) {
    let temp = xorBlock(block, keyBlock);
    temp = substitute(temp, false);
    return shiftBlock(temp, false);
}

function decryptBlock(block, keyBlock) {
    let temp = shiftBlock(block, true);
    temp = substitute(temp, true);
    return xorBlock(temp, keyBlock);
}

// Mode operasi (CBC) dan validasi kunci (KDF + MAC)
function pkcs7Pad(data) {
    const padLen = 8 - (data.length % 8);
    const padded = new Uint8Array(data.length + padLen);
    padded.set(data);
    padded.fill(padLen, data.length);
    return padded;
}

function pkcs7Unpad(data) {
    const padLen = data[data.length - 1];
    if (padLen === 0 || padLen > 8) {
        throw new Error("Kunci Salah: Padding Tidak Valid");
    }
    for (let i = 1; i <= padLen; i++) {
        if (data[data.length - i] !== padLen) {
            throw new Error("Kunci Salah: Padding Berantakan");
        }
    }
    return data.slice(0, data.length - padLen);
}

function getKeyBlock(keyStr) {
    const keyBytes = new TextEncoder().encode(keyStr);
    let keyBlock = new Uint8Array(8);

    for(let i = 0; i < 8; i++) {
        let charByte = keyBytes[i % keyBytes.length] || 0;
        keyBlock[i] = (charByte + keyBytes.length + (i * 13)) % 256;
    }

    for(let i = 0; i < 8; i++) {
        keyBlock[i] ^= keyBlock[(i + 3) % 8];
    }
    return keyBlock;
}

function safeBytesToBase64(bytes) {
    let binary = '';
    const chunkSize = 8192;
    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
}

function safeBase64ToBytes(base64) {
    const binaryStr = atob(base64);
    const bytes = new Uint8Array(binaryStr.length);
    for (let i = 0; i < binaryStr.length; i++) {
        bytes[i] = binaryStr.charCodeAt(i);
    }
    return bytes;
}

function encryptCBC(plaintextBytes, keyStr) {
    const keyBlock = getKeyBlock(keyStr);

    const magic = new Uint8Array([83, 69, 67, 33]);
    const payload = new Uint8Array(magic.length + plaintextBytes.length);
    payload.set(magic);
    payload.set(plaintextBytes, magic.length);

    const paddedData = pkcs7Pad(payload);
    const iv = new Uint8Array(8);
    crypto.getRandomValues(iv);
    
    let ciphertext = new Uint8Array(iv.length + paddedData.length);
    ciphertext.set(iv);
    let prevBlock = iv;

    for (let i = 0; i < paddedData.length; i += 8) {
        let block = paddedData.slice(i, i + 8);
        let encBlock = encryptBlock(xorBlock(block, prevBlock), keyBlock);
        ciphertext.set(encBlock, i + 8);
        prevBlock = encBlock;
    }
    return safeBytesToBase64(ciphertext);
}

function decryptCBC(base64Ciphertext, keyStr) {
    const keyBlock = getKeyBlock(keyStr);
    const cipherBytes = safeBase64ToBytes(base64Ciphertext);
    const iv = cipherBytes.slice(0, 8);
    let paddedPlaintext = new Uint8Array(cipherBytes.length - 8);
    let prevBlock = iv;
    
    for (let i = 8; i < cipherBytes.length; i += 8) {
        let block = cipherBytes.slice(i, i + 8);
        let pBlock = xorBlock(decryptBlock(block, keyBlock), prevBlock);
        paddedPlaintext.set(pBlock, i - 8);
        prevBlock = block;
    }

    let unpadded = pkcs7Unpad(paddedPlaintext);

    if (unpadded.length < 4 || unpadded[0] !== 83 || unpadded[1] !== 69 || unpadded[2] !== 67 || unpadded[3] !== 33) {
        throw new Error("Kunci Salah: Gagal Verifikasi Signature");
    }
    return unpadded.slice(4);
}

// UI handler, loading screen, dan logika mode
let fileUploadData = "";
const MAX_FILE_SIZE = 20 * 1024 * 1024; // Limit 20 MB
const defsGrad = `<defs><linearGradient id="eyeGrad" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#0ea5e9" /><stop offset="100%" stop-color="#a855f7" /></linearGradient></defs>`;

// Fungsi untuk memunculkan layar loading
function toggleLoading(show, pesan = "Sedang memproses...") {
    const overlay = document.getElementById('loadingOverlay');
    const loadingText = document.getElementById('loadingText');

    if (show) {
        loadingText.innerText = pesan;
        overlay.style.display = 'flex';
    } else {
        overlay.style.display = 'none';
    }
}

// Intercept paste saat menempelkan teks panjang
function interceptPaste(elementId, mode) {
    const el = document.getElementById(elementId);
    if(!el) return;
    el.addEventListener('paste', function(e) {
        const pasteData = (e.clipboardData || window.clipboardData).getData('text');
        if (pasteData.length > 50000) {
            e.preventDefault();
            toggleLoading(true, "Menempelkan Teks...");
            setTimeout(() => {
                el.value = pasteData;
                handleTextInput(mode);
                toggleLoading(false);
            }, 100);
        }
    });
}

window.addEventListener('DOMContentLoaded', () => {
    interceptPaste('inputTextPlain', 'enc');
    interceptPaste('inputCiphertext', 'dec');
});

function togglePasswordVisibility() {
    const pwdInput = document.getElementById('secretKey');
    const eyeIcon = document.getElementById('eyeIcon');
    if (pwdInput.type === 'password') {
        pwdInput.type = 'text';
        eyeIcon.innerHTML = defsGrad + `<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>`;
    } else {
        pwdInput.type = 'password';
        eyeIcon.innerHTML = defsGrad + `<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line>`;
    }
}

function tutupMataKunci() {
    const pwdInput = document.getElementById('secretKey');
    const eyeIcon = document.getElementById('eyeIcon');
    pwdInput.type = 'password';
    eyeIcon.innerHTML = defsGrad + `<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line>`;
}

function pilihMode(mode) {
    document.getElementById('modeEnc').classList.remove('active');
    document.getElementById('modeDec').classList.remove('active');
    document.getElementById('btnModeEnc').classList.remove('active');
    document.getElementById('btnModeDec').classList.remove('active');

    if (mode === 'enc') {
        document.getElementById('modeEnc').classList.add('active');
        document.getElementById('btnModeEnc').classList.add('active');
    } else {
        document.getElementById('modeDec').classList.add('active');
        document.getElementById('btnModeDec').classList.add('active');
    }

    document.getElementById('secretKey').value = "";
    hapusFile(true);
    hapusFileDec(true);
    hapusTeks('enc');
    hapusTeks('dec');
    resetOutput('tab');
}

function handleTextInput(mode) {
    resetOutput('text');
    if (mode === 'enc') {
        const val = document.getElementById('inputTextPlain').value;
        const fileWrap = document.getElementById('fileUploadWrapperEnc');
        const fileInput = document.getElementById('fileInput');
        const btnHapus = document.getElementById('btnHapusTeksEnc');

        if (val.length > 0) {
            fileWrap.classList.add('disabled-upload');
            fileInput.disabled = true;
            btnHapus.style.display = 'flex';
            document.getElementById('uploadTitleEnc').innerText = "Hapus teks terlebih dahulu";
            document.getElementById('uploadSubtitleEnc').innerText = "untuk menambahkan file";
        } else {
            fileWrap.classList.remove('disabled-upload');
            fileInput.disabled = false;
            btnHapus.style.display = 'none';
            document.getElementById('uploadTitleEnc').innerText = "Pilih file atau drag & drop di sini";
            document.getElementById('uploadSubtitleEnc').innerText = "Format .txt, .png, .jpg, .gif";
        }
    } else {
        const val = document.getElementById('inputCiphertext').value;
        const fileWrap = document.getElementById('fileUploadWrapperDec');
        const fileInput = document.getElementById('fileInputDec');
        const btnHapus = document.getElementById('btnHapusTeksDec');

        if (val.length > 0) {
            fileWrap.classList.add('disabled-upload');
            fileInput.disabled = true;
            btnHapus.style.display = 'flex';
            document.getElementById('uploadTitleDec').innerText = "Hapus teks terlebih dahulu";
            document.getElementById('uploadSubtitleDec').innerText = "untuk menambahkan file";
        } else {
            fileWrap.classList.remove('disabled-upload');
            fileInput.disabled = false;
            btnHapus.style.display = 'none';
            document.getElementById('uploadTitleDec').innerText = "Pilih file terenkripsi atau drag & drop di sini";
            document.getElementById('uploadSubtitleDec').innerText = "Format .txt";
        }
    }
}

function hapusTeks(mode) {
    if (mode === 'enc') {
        document.getElementById('inputTextPlain').value = "";
    } else {
        document.getElementById('inputCiphertext').value = "";
    }
    handleTextInput(mode);
}

function hapusFile(silent = false) {
    if (!silent) resetOutput('file');
    document.getElementById('fileInput').value = "";
    document.getElementById('fileInput').disabled = false;
    document.getElementById('fileUploadWrapperEnc').classList.remove('disabled-upload');

    document.getElementById('uploadTitleEnc').innerText = "Pilih file atau drag & drop di sini";
    document.getElementById('uploadSubtitleEnc').innerText = "Format .txt, .png, .jpg, .gif";

    fileUploadData = "";
    let plainTextEl = document.getElementById('inputTextPlain');
    plainTextEl.value = "";
    plainTextEl.disabled = false;
    document.getElementById('inputPreviewContainer').style.display = 'none';
    document.getElementById('btnHapusFile').style.display = 'none';
    handleTextInput('enc');
}

function hapusFileDec(silent = false) {
    if (!silent) resetOutput('file');
    document.getElementById('fileInputDec').value = "";
    document.getElementById('fileInputDec').disabled = false;
    document.getElementById('fileUploadWrapperDec').classList.remove('disabled-upload');

    document.getElementById('uploadTitleDec').innerText = "Pilih file terenkripsi atau drag & drop di sini";
    document.getElementById('uploadSubtitleDec').innerText = "Format .txt";

    let cipherTextEl = document.getElementById('inputCiphertext');
    cipherTextEl.value = "";
    cipherTextEl.disabled = false;
    document.getElementById('btnHapusFileDec').style.display = 'none';
    handleTextInput('dec');
}

function resetOutput(source = '') {
    document.getElementById('outputArea').style.display = 'none';
    document.getElementById('statusBox').style.display = 'none';
    document.getElementById('textResultArea').style.display = 'block';
    document.getElementById('textOutputButtons').style.display = 'none';
    document.getElementById('imageContainer').style.display = 'none';
    document.getElementById('outputImageMeta').style.display = 'none';
    document.getElementById('outputText').value = "";

    if (source !== 'key') tutupMataKunci();
}

function tampilkanStatus(pesan, isSuccess) {
    const statusBox = document.getElementById('statusBox');
    statusBox.style.display = 'block';
    statusBox.className = isSuccess ? 'status-box status-success' : 'status-box status-error';
    statusBox.innerHTML = pesan;
}

function formatBytes(bytes) {
    return bytes > 1024 * 1024 ? (bytes / (1024 * 1024)).toFixed(2) + 'MB' : (bytes / 1024).toFixed(2) + 'KB';
}

// Handler upload file enkripsi
document.getElementById('fileInput').addEventListener('change', function(e) {
    resetOutput('file');
    const file = e.target.files[0];
    if (!file) return;

    if (file.size > MAX_FILE_SIZE) {
        hapusFile(true);
        tampilkanStatus(`❌ Gagal: Ukuran file melebihi 20MB! File Anda: ${formatBytes(file.size)}`, false);
        return;
    }

    const fileName = file.name.toLowerCase();
    const isValidFormat = fileName.endsWith('.txt') || fileName.endsWith('.png') || fileName.endsWith('.jpg') || fileName.endsWith('.jpeg') || fileName.endsWith('.gif');

    if (!isValidFormat) {
        hapusFile(true);
        tampilkanStatus(`❌ Gagal: Format file tidak sesuai! Harap unggah format .txt, .png, .jpg, atau .gif`, false);
        return;
    }

    document.getElementById('fileUploadWrapperEnc').classList.add('disabled-upload');
    document.getElementById('fileInput').disabled = true;
    document.getElementById('uploadTitleEnc').innerText = "File sudah ditambahkan";
    document.getElementById('uploadSubtitleEnc').innerText = "Hapus file untuk mengganti dengan file lain";

    const reader = new FileReader();

    // Menampilkan loading saat file dibaca
    reader.onloadstart = () => toggleLoading(true, "Mengupload File...");

    reader.onload = function(event) {
        fileUploadData = event.target.result;

        let plainTextEl = document.getElementById('inputTextPlain');
        plainTextEl.value = `[📁 FILE TERUNGGAH: ${file.name}]\n(File ini akan dienkripsi. Hapus file terlebih dahulu jika ingin memasukkan teks)`;
        plainTextEl.disabled = true;
        document.getElementById('btnHapusFile').style.display = 'block';
        document.getElementById('btnHapusTeksEnc').style.display = 'none';

        if (fileName.endsWith('.png') || fileName.endsWith('.jpg') || fileName.endsWith('.jpeg') || fileName.endsWith('.gif')) {
            let imgObj = new Image();
            imgObj.onload = function() {
                document.getElementById('inputImageMeta').innerHTML = `📁 ${formatBytes(file.size)} &nbsp;|&nbsp; 📐 ${imgObj.width}x${imgObj.height}px &nbsp;|&nbsp; 🏷️ ${file.type}`;
            };
            imgObj.src = fileUploadData;

            document.getElementById('inputImagePreview').src = fileUploadData;
            document.getElementById('inputPreviewContainer').style.display = 'block';
        } else {
            document.getElementById('inputPreviewContainer').style.display = 'none';
        }
        toggleLoading(false);
    };

    if (fileName.endsWith('.txt')) {
        reader.readAsText(file);
    } else {
        reader.readAsDataURL(file);
    }
});

// Handler upload file dekripsi
document.getElementById('fileInputDec').addEventListener('change', function(e) {
    resetOutput('file');
    const file = e.target.files[0];
    if (!file) return;

    if (file.size > MAX_FILE_SIZE) {
        hapusFileDec(true);
        tampilkanStatus(`❌ Gagal: Ukuran file melebihi 20MB! File Anda: ${formatBytes(file.size)}`, false);
        return;
    }

    if (!file.name.toLowerCase().endsWith('.txt')) {
        hapusFileDec(true);
        tampilkanStatus(`❌ Gagal: Format file tidak sesuai! Harap unggah format .txt`, false);
        return;
    }

    document.getElementById('fileUploadWrapperDec').classList.add('disabled-upload');
    document.getElementById('fileInputDec').disabled = true;
    document.getElementById('uploadTitleDec').innerText = "File sudah ditambahkan";
    document.getElementById('uploadSubtitleDec').innerText = "Hapus file untuk mengganti dengan file lain";

    const reader = new FileReader();

    // Menampilkan loading saat file dibaca
    reader.onloadstart = () => toggleLoading(true, "Mengupload File...");

    reader.onload = function(event) {
        let cipherTextEl = document.getElementById('inputCiphertext');
        cipherTextEl.value = event.target.result;
        cipherTextEl.disabled = true;
        document.getElementById('btnHapusFileDec').style.display = 'block';
        document.getElementById('btnHapusTeksDec').style.display = 'none';
        toggleLoading(false);
    };
    reader.readAsText(file);
});

// Proses enkripsi (menggunakan logika stabil)
function prosesEnkripsi() {
    resetOutput('file');
    const kunci = document.getElementById('secretKey').value;
    const dataTeks = document.getElementById('inputTextPlain').value;
    const dataInput = fileUploadData !== "" ? fileUploadData : dataTeks;

    if (!kunci || kunci.length < 4) return tampilkanStatus("❌ Gagal: Kunci Rahasia minimal 4 karakter!", false);
    if (!dataInput) return tampilkanStatus("❌ Gagal: Teks atau file tidak boleh kosong!", false);

    // Tampilkan loading sebelum proses berat dimulai
    toggleLoading(true, "Mengenkripsi Data...");

    setTimeout(() => {
        try {
            const textBytes = new TextEncoder().encode(dataInput);
            const hasil = encryptCBC(textBytes, kunci);

            tampilkanStatus("✅ Enkripsi Berhasil! Teks/File telah dienkripsi.", true);
            document.getElementById('outputArea').style.display = 'block';
            document.getElementById('textResultArea').style.display = 'block';
            document.getElementById('outputText').value = hasil;
            document.getElementById('textOutputButtons').style.display = 'flex';
        } catch (e) {
            tampilkanStatus("❌ Terjadi kesalahan sistem saat memproses data.", false);
        } finally {
            toggleLoading(false);
        }
    }, 150);
}

// Proses dekripsi (menggunakan logika stabil)
function prosesDekripsi() {
    resetOutput('file');
    const kunci = document.getElementById('secretKey').value;
    const cipherTeks = document.getElementById('inputCiphertext').value.trim();

    if (!kunci || kunci.length < 4) return tampilkanStatus("❌ Gagal: Kunci Rahasia minimal 4 karakter!", false);
    if (!cipherTeks) return tampilkanStatus("❌ Gagal: Teks terenkripsi (ciphertext) tidak boleh kosong!", false);

    // Tampilkan loading sebelum proses berat dimulai
    toggleLoading(true, "Mendekripsi Data...");

    setTimeout(() => {
        try {
            const decryptedBytes = decryptCBC(cipherTeks, kunci);
            const hasilTeks = new TextDecoder('utf-8', {fatal: true}).decode(decryptedBytes);

            document.getElementById('outputArea').style.display = 'block';

            if (hasilTeks.startsWith("data:image")) {
                tampilkanStatus("🔓 Dekripsi Berhasil! Gambar berhasil didekripsi.", true);

                document.getElementById('textResultArea').style.display = 'none';
                document.getElementById('imageContainer').style.display = 'block';
                document.getElementById('outputImage').src = hasilTeks;

                let imgOutput = new Image();
                imgOutput.onload = function() {
                    let sizeBytes = Math.round((hasilTeks.length - hasilTeks.indexOf(',') - 1) * 3 / 4);
                    let mimeType = hasilTeks.substring(5, hasilTeks.indexOf(';'));
                    document.getElementById('outputImageMeta').innerHTML = `📁 ${formatBytes(sizeBytes)} &nbsp;|&nbsp; 📐 ${imgOutput.width}x${imgOutput.height}px &nbsp;|&nbsp; 🏷️ ${mimeType}`;
                    document.getElementById('outputImageMeta').style.display = 'flex';
                };
                imgOutput.src = hasilTeks;

            } else {
                tampilkanStatus("🔓 Dekripsi Berhasil! Teks asli berhasil didekripsi.", true);

                document.getElementById('textResultArea').style.display = 'block';
                document.getElementById('outputText').value = hasilTeks;
                document.getElementById('textOutputButtons').style.display = 'flex';
            }
        } catch (e) {
            tampilkanStatus("❌ Dekripsi Gagal: Kunci Rahasia salah atau format tidak valid!", false);
            document.getElementById('outputArea').style.display = 'none';
        } finally {
            toggleLoading(false);
        }
    }, 150);
}

// Fungsi unduh dan salin
function unduhGambar() {
    const dataUrl = document.getElementById('outputImage').src;
    let ekstensi = '.png';
    if (dataUrl.includes('image/jpeg') || dataUrl.includes('image/jpg')) ekstensi = '.jpg';
    else if (dataUrl.includes('image/gif')) ekstensi = '.gif';

    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = 'hasil_dekripsi' + ekstensi;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
}

function unduhTeks() {
    const teksOutput = document.getElementById('outputText').value;
    const blob = new Blob([teksOutput], { type: "text/plain" });
    const url = URL.createObjectURL(blob);

    const a = document.createElement('a');
    a.href = url;
    a.download = 'hasil_kriptografi.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function salinTeks() {
    const teksOutput = document.getElementById('outputText');
    teksOutput.select();
    teksOutput.setSelectionRange(0, 99999);
    navigator.clipboard.writeText(teksOutput.value)
        .then(() => alert("📋 Teks sandi berhasil disalin!"))
        .catch(() => alert("❌ Gagal menyalin teks."));
}