#define NOMINMAX
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <bcrypt.h>
#include <objidl.h>
#include <gdiplus.h>
#include <d3d11.h>
#include <dxgi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfmediaengine.h>
#include <mferror.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef BCRYPT_CHAINING_MODE_GCM
#define BCRYPT_CHAINING_MODE_GCM L"ChainingModeGCM"
#endif

#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(linker, "/SUBSYSTEM:WINDOWS")

namespace fs = std::filesystem;
using namespace Gdiplus;

namespace {

    static const GUID IID_IReadCountHolder = {
        0xd2d7a518, 0x8e4c, 0x4b2f,{ 0x9a, 0x61, 0x3c, 0x7f, 0x8e, 0x10, 0x29, 0x4b }
    };

    constexpr int IDI_APP_ICON_RES = 101;
    constexpr char kMagic[8] = { 'V', 'A', 'U', 'L', 'T', '0', '0', '1' };
    constexpr char kDeepTxtHeader[] = "DEEPTXT_V1::";
    constexpr size_t kSaltSize = 16;
    constexpr size_t kNonceSize = 12;
    constexpr size_t kTagSize = 16;
    constexpr size_t kKeySize = 32;
    constexpr size_t kChunkSize = 64 * 1024;
    constexpr UINT WM_APP_MEDIA_EVENT = WM_APP + 1;
    constexpr UINT_PTR TIMER_MEDIA_REFRESH = 1;

    enum CtrlId {
        IDC_PASS_EDIT = 101,
        IDC_ADD_FILE = 102,
        IDC_OPEN_SEL = 103,
        IDC_CLEAR_VIEW = 104,
        IDC_FILE_LIST = 105,
        IDC_TEXT_VIEW = 106,
        IDC_CREATE_DEEPTXT = 107,
        IDC_TOGGLE_REVEAL = 108,
        IDC_SAVE_TEXT = 109,
        IDC_UNLOCK_VAULT = 110,
        IDC_LOCK_VAULT = 111,
        IDC_TOGGLE_PAUSE = 112,
        IDC_SEEK_BACK = 113,
        IDC_SEEK_FWD = 114,
        IDC_SEEK_SLIDER = 115,
        IDC_ABOUT_BTN = 116
    };

    enum class ViewMode {
        None,
        Locked,
        Text,
        Image,
        MediaStream,
        DeepTxt
    };

    struct VaultEntry {
        std::string id;
        std::string originalName;
        uint64_t createdAt = 0;
    };

    struct LockedBuffer {
        uint8_t* data = nullptr;
        size_t size = 0;
        bool locked = false;

        void Allocate(size_t n) {
            Release();
            if (n == 0) return;
            data = static_cast<uint8_t*>(VirtualAlloc(nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (data) {
                size = n;
                locked = (VirtualLock(data, n) != FALSE);
            }
        }

        void Release() {
            if (data && size > 0) {
                SecureZeroMemory(data, size);
                if (locked) {
                    VirtualUnlock(data, size);
                    locked = false;
                }
                VirtualFree(data, 0, MEM_RELEASE);
            }
            data = nullptr;
            size = 0;
        }

        ~LockedBuffer() {
            Release();
        }
    };

    uint64_t NowEpochSeconds() {
        using namespace std::chrono;
        return static_cast<uint64_t>(duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
    }

    std::string MakeEntryId(uint64_t ts) {
        return "v_" + std::to_string(ts) + "_" + std::to_string(GetCurrentProcessId());
    }

    void SecureZero(void* ptr, size_t len) {
        if (ptr != nullptr && len > 0) {
            SecureZeroMemory(ptr, len);
        }
    }

    std::string ToLowerExt(const std::string& filename) {
        const auto dot = filename.find_last_of('.');
        if (dot == std::string::npos) return "";
        std::string ext = filename.substr(dot);
        for (char& c : ext) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return ext;
    }

    bool IsImageExt(const std::string& ext) {
        return ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".bmp" || ext == ".gif";
    }

    bool IsMediaExt(const std::string& ext) {
        return ext == ".mp4" || ext == ".mkv" || ext == ".avi" || ext == ".mp3" || ext == ".wav" || ext == ".m4a";
    }

    bool IsTextExt(const std::string& ext) {
        return ext == ".txt" || ext == ".log" || ext == ".json" || ext == ".xml" ||
            ext == ".csv" || ext == ".md" || ext == ".cpp" || ext == ".h" || ext == ".py";
    }

    std::string ToHex(const uint8_t* data, size_t len) {
        static const char kHex[] = "0123456789ABCDEF";
        std::string out;
        out.reserve(len * 2);
        for (size_t i = 0; i < len; ++i) {
            out.push_back(kHex[(data[i] >> 4) & 0x0F]);
            out.push_back(kHex[data[i] & 0x0F]);
        }
        return out;
    }

    bool FromHex(const std::string& hex, std::vector<uint8_t>& out) {
        if (hex.size() % 2 != 0) return false;
        auto hexVal = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            return -1;
            };
        out.clear();
        out.reserve(hex.size() / 2);
        for (size_t i = 0; i < hex.size(); i += 2) {
            int hi = hexVal(hex[i]);
            int lo = hexVal(hex[i + 1]);
            if (hi < 0 || lo < 0) return false;
            out.push_back(static_cast<uint8_t>((hi << 4) | lo));
        }
        return true;
    }

    bool RandomBytes(uint8_t* out, size_t len) {
        return NT_SUCCESS(BCryptGenRandom(
            nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG
        ));
    }

    bool DeriveKey(const std::string& password, const uint8_t* salt, size_t saltLen, uint8_t* outKey, size_t keyLen) {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
            return false;
        }

        NTSTATUS status = BCryptDeriveKeyPBKDF2(
            hAlg,
            reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
            static_cast<ULONG>(password.size()),
            reinterpret_cast<PUCHAR>(const_cast<uint8_t*>(salt)),
            static_cast<ULONG>(saltLen),
            250000,
            outKey,
            static_cast<ULONG>(keyLen),
            0
        );

        BCryptCloseAlgorithmProvider(hAlg, 0);
        return NT_SUCCESS(status);
    }

    void MakeChunkNonce(const uint8_t baseNonce[kNonceSize], uint64_t chunkIndex, uint8_t outNonce[kNonceSize]) {
        std::memcpy(outNonce, baseNonce, kNonceSize);
        for (size_t i = 0; i < sizeof(chunkIndex); ++i) {
            outNonce[kNonceSize - 1 - i] ^= static_cast<uint8_t>((chunkIndex >> (i * 8)) & 0xFF);
        }
    }

    bool EncryptChunk(
        const uint8_t key[kKeySize], const uint8_t nonce[kNonceSize],
        const uint8_t* plain, size_t plainLen,
        std::vector<uint8_t>& cipherOut, uint8_t tagOut[kTagSize]
    ) {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_KEY_HANDLE hKey = nullptr;

        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0))) return false;
        if (!NT_SUCCESS(BCryptSetProperty(
            hAlg,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAINING_MODE_GCM)),
            sizeof(BCRYPT_CHAINING_MODE_GCM),
            0))) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
        if (!NT_SUCCESS(BCryptGenerateSymmetricKey(
            hAlg, &hKey, nullptr, 0, const_cast<PUCHAR>(key), static_cast<ULONG>(kKeySize), 0))) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
        BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
        authInfo.pbNonce = const_cast<PUCHAR>(nonce);
        authInfo.cbNonce = static_cast<ULONG>(kNonceSize);
        authInfo.pbTag = tagOut;
        authInfo.cbTag = static_cast<ULONG>(kTagSize);

        cipherOut.resize(plainLen);
        ULONG cbResult = 0;

        NTSTATUS status = BCryptEncrypt(
            hKey,
            plainLen > 0 ? reinterpret_cast<PUCHAR>(const_cast<uint8_t*>(plain)) : nullptr,
            static_cast<ULONG>(plainLen),
            &authInfo,
            nullptr,
            0,
            plainLen > 0 ? cipherOut.data() : nullptr,
            static_cast<ULONG>(cipherOut.size()),
            &cbResult,
            0
        );

        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return NT_SUCCESS(status);
    }



    bool DecryptChunk(
        const uint8_t key[kKeySize], const uint8_t nonce[kNonceSize],
        const uint8_t* cipher, size_t cipherLen, const uint8_t tag[kTagSize],
        std::vector<uint8_t>& plainOut
    ) {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_KEY_HANDLE hKey = nullptr;

        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0))) return false;
        if (!NT_SUCCESS(BCryptSetProperty(
            hAlg,
            BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAINING_MODE_GCM)),
            sizeof(BCRYPT_CHAINING_MODE_GCM),
            0))) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
        if (!NT_SUCCESS(BCryptGenerateSymmetricKey(
            hAlg, &hKey, nullptr, 0, const_cast<PUCHAR>(key), static_cast<ULONG>(kKeySize), 0))) {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
        BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
        authInfo.pbNonce = const_cast<PUCHAR>(nonce);
        authInfo.cbNonce = static_cast<ULONG>(kNonceSize);
        authInfo.pbTag = const_cast<PUCHAR>(tag);
        authInfo.cbTag = static_cast<ULONG>(kTagSize);

        plainOut.resize(cipherLen);
        ULONG cbResult = 0;

        NTSTATUS status = BCryptDecrypt(
            hKey,
            cipherLen > 0 ? reinterpret_cast<PUCHAR>(const_cast<uint8_t*>(cipher)) : nullptr,
            static_cast<ULONG>(cipherLen),
            &authInfo,
            nullptr,
            0,
            cipherLen > 0 ? plainOut.data() : nullptr,
            static_cast<ULONG>(plainOut.size()),
            &cbResult,
            0
        );

        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);

        if (!NT_SUCCESS(status)) {
            SecureZero(plainOut.data(), plainOut.size());
            plainOut.clear();
            return false;
        }
        plainOut.resize(cbResult);
        return true;
    }

    bool EncryptBytesToVault(const uint8_t* data, size_t dataLen, const fs::path& vaultFilePath, const std::string& password) {
        std::ofstream out(vaultFilePath, std::ios::binary | std::ios::trunc);
        if (!out) return false;

        uint8_t salt[kSaltSize]{};
        uint8_t baseNonce[kNonceSize]{};
        uint8_t key[kKeySize]{};

        if (!RandomBytes(salt, sizeof(salt)) || !RandomBytes(baseNonce, sizeof(baseNonce))) {
            SecureZero(key, sizeof(key));
            return false;
        }
        if (!DeriveKey(password, salt, sizeof(salt), key, sizeof(key))) {
            SecureZero(key, sizeof(key));
            return false;
        }

        const uint64_t origSize = static_cast<uint64_t>(dataLen);
        out.write(kMagic, sizeof(kMagic));
        out.write(reinterpret_cast<const char*>(salt), sizeof(salt));
        out.write(reinterpret_cast<const char*>(baseNonce), sizeof(baseNonce));
        out.write(reinterpret_cast<const char*>(&origSize), sizeof(origSize));

        std::vector<uint8_t> cipherBuf;
        uint8_t nonce[kNonceSize]{};
        uint8_t tag[kTagSize]{};
        uint64_t chunkIndex = 0;
        size_t offset = 0;
        bool ok = true;

        while (offset < dataLen) {
            const size_t curLen = (kChunkSize < (dataLen - offset)) ? kChunkSize : (dataLen - offset);
            MakeChunkNonce(baseNonce, chunkIndex++, nonce);
            if (!EncryptChunk(key, nonce, data + offset, curLen, cipherBuf, tag)) {
                ok = false;
                break;
            }

            const uint32_t cipherLen = static_cast<uint32_t>(cipherBuf.size());
            out.write(reinterpret_cast<const char*>(&cipherLen), sizeof(cipherLen));
            out.write(reinterpret_cast<const char*>(tag), sizeof(tag));
            out.write(reinterpret_cast<const char*>(cipherBuf.data()), static_cast<std::streamsize>(cipherBuf.size()));
            SecureZero(cipherBuf.data(), cipherBuf.size());
            offset += curLen;
        }

        SecureZero(nonce, sizeof(nonce));
        SecureZero(key, sizeof(key));
        return ok && out.good();
    }

    bool EncryptFileToVault(const std::string& inputPath, const fs::path& vaultFilePath, const std::string& password) {
        std::ifstream in(inputPath, std::ios::binary | std::ios::ate);
        if (!in) return false;
        const size_t fileSize = static_cast<size_t>(in.tellg());
        in.seekg(0, std::ios::beg);

        std::vector<uint8_t> buf(fileSize);
        if (fileSize > 0 && !in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(fileSize))) {
            SecureZero(buf.data(), buf.size());
            return false;
        }

        bool ok = EncryptBytesToVault(buf.data(), buf.size(), vaultFilePath, password);
        SecureZero(buf.data(), buf.size());
        return ok;
    }

    bool DecryptVaultToMemory(const fs::path& vaultFilePath, const std::string& password, std::vector<uint8_t>& outMemory) {
        outMemory.clear();
        std::ifstream in(vaultFilePath, std::ios::binary);
        if (!in) return false;

        char magic[sizeof(kMagic)]{};
        uint8_t salt[kSaltSize]{};
        uint8_t baseNonce[kNonceSize]{};
        uint64_t origSize = 0;

        in.read(magic, sizeof(magic));
        if (in.gcount() != sizeof(magic) || std::memcmp(magic, kMagic, sizeof(kMagic)) != 0) return false;

        in.read(reinterpret_cast<char*>(salt), sizeof(salt));
        in.read(reinterpret_cast<char*>(baseNonce), sizeof(baseNonce));
        in.read(reinterpret_cast<char*>(&origSize), sizeof(origSize));
        if (!in) return false;

        uint8_t key[kKeySize]{};
        if (!DeriveKey(password, salt, sizeof(salt), key, sizeof(key))) {
            SecureZero(key, sizeof(key));
            return false;
        }

        outMemory.reserve(static_cast<size_t>(origSize));
        uint32_t cipherLen = 0;
        uint8_t tag[kTagSize]{};
        uint8_t nonce[kNonceSize]{};
        std::vector<uint8_t> cipherBuf;
        std::vector<uint8_t> plainChunk;
        uint64_t chunkIndex = 0;

        while (in.read(reinterpret_cast<char*>(&cipherLen), sizeof(cipherLen))) {
            in.read(reinterpret_cast<char*>(tag), sizeof(tag));
            if (!in) {
                SecureZero(key, sizeof(key));
                SecureZero(outMemory.data(), outMemory.size());
                outMemory.clear();
                return false;
            }

            cipherBuf.resize(cipherLen);
            in.read(reinterpret_cast<char*>(cipherBuf.data()), static_cast<std::streamsize>(cipherLen));
            if (in.gcount() != static_cast<std::streamsize>(cipherLen)) {
                SecureZero(cipherBuf.data(), cipherBuf.size());
                SecureZero(key, sizeof(key));
                SecureZero(outMemory.data(), outMemory.size());
                outMemory.clear();
                return false;
            }

            MakeChunkNonce(baseNonce, chunkIndex++, nonce);
            if (!DecryptChunk(key, nonce, cipherBuf.data(), cipherLen, tag, plainChunk)) {
                SecureZero(cipherBuf.data(), cipherBuf.size());
                SecureZero(key, sizeof(key));
                SecureZero(outMemory.data(), outMemory.size());
                outMemory.clear();
                return false;
            }

            outMemory.insert(outMemory.end(), plainChunk.begin(), plainChunk.end());
            SecureZero(plainChunk.data(), plainChunk.size());
            SecureZero(cipherBuf.data(), cipherBuf.size());
        }

        SecureZero(nonce, sizeof(nonce));
        SecureZero(key, sizeof(key));

        if (outMemory.size() != origSize) {
            SecureZero(outMemory.data(), outMemory.size());
            outMemory.clear();
            return false;
        }
        return true;
    }

    bool CreateOrVerifyMasterLock(const fs::path& lockPath, const std::string& password, bool createIfMissing) {
        const std::string kCheckPlain = "CIPHER_VAULT_MASTER_OK_V1";

        if (!fs::exists(lockPath)) {
            if (!createIfMissing) return false;

            uint8_t salt[kSaltSize]{};
            uint8_t nonce[kNonceSize]{};
            uint8_t tag[kTagSize]{};
            uint8_t key[kKeySize]{};
            std::vector<uint8_t> cipher;

            if (!RandomBytes(salt, sizeof(salt)) || !RandomBytes(nonce, sizeof(nonce))) {
                SecureZero(key, sizeof(key));
                return false;
            }
            if (!DeriveKey(password, salt, sizeof(salt), key, sizeof(key))) {
                SecureZero(key, sizeof(key));
                return false;
            }

            bool ok = EncryptChunk(
                key, nonce,
                reinterpret_cast<const uint8_t*>(kCheckPlain.data()), kCheckPlain.size(),
                cipher, tag
            );
            SecureZero(key, sizeof(key));
            if (!ok) return false;

            std::ofstream out(lockPath, std::ios::binary | std::ios::trunc);
            if (!out) return false;
            out.write(reinterpret_cast<const char*>(salt), sizeof(salt));
            out.write(reinterpret_cast<const char*>(nonce), sizeof(nonce));
            out.write(reinterpret_cast<const char*>(tag), sizeof(tag));
            const uint32_t cLen = static_cast<uint32_t>(cipher.size());
            out.write(reinterpret_cast<const char*>(&cLen), sizeof(cLen));
            out.write(reinterpret_cast<const char*>(cipher.data()), static_cast<std::streamsize>(cipher.size()));
            SecureZero(cipher.data(), cipher.size());
            return out.good();
        }

        std::ifstream in(lockPath, std::ios::binary);
        if (!in) return false;

        uint8_t salt[kSaltSize]{};
        uint8_t nonce[kNonceSize]{};
        uint8_t tag[kTagSize]{};
        uint32_t cLen = 0;

        in.read(reinterpret_cast<char*>(salt), sizeof(salt));
        in.read(reinterpret_cast<char*>(nonce), sizeof(nonce));
        in.read(reinterpret_cast<char*>(tag), sizeof(tag));
        in.read(reinterpret_cast<char*>(&cLen), sizeof(cLen));
        if (!in || cLen == 0 || cLen > 4096) return false;

        std::vector<uint8_t> cipher(cLen);
        in.read(reinterpret_cast<char*>(cipher.data()), static_cast<std::streamsize>(cLen));
        if (in.gcount() != static_cast<std::streamsize>(cLen)) return false;

        uint8_t key[kKeySize]{};
        if (!DeriveKey(password, salt, sizeof(salt), key, sizeof(key))) {
            SecureZero(key, sizeof(key));
            return false;
        }

        std::vector<uint8_t> plain;
        bool ok = DecryptChunk(key, nonce, cipher.data(), cipher.size(), tag, plain);
        SecureZero(key, sizeof(key));
        SecureZero(cipher.data(), cipher.size());

        if (!ok || plain.size() != kCheckPlain.size()) {
            SecureZero(plain.data(), plain.size());
            return false;
        }

        const bool match = (std::memcmp(plain.data(), kCheckPlain.data(), kCheckPlain.size()) == 0);
        SecureZero(plain.data(), plain.size());
        return match;
    }

    bool BuildDeepTxtPayload(const std::string& secretPlain, const std::string& password, std::string& outTxtContent) {
        uint8_t salt[kSaltSize]{};
        uint8_t nonce[kNonceSize]{};
        uint8_t tag[kTagSize]{};
        uint8_t key[kKeySize]{};
        std::vector<uint8_t> cipher;

        if (!RandomBytes(salt, sizeof(salt)) || !RandomBytes(nonce, sizeof(nonce))) {
            SecureZero(key, sizeof(key));
            return false;
        }
        if (!DeriveKey(password, salt, sizeof(salt), key, sizeof(key))) {
            SecureZero(key, sizeof(key));
            return false;
        }

        bool ok = EncryptChunk(
            key, nonce,
            reinterpret_cast<const uint8_t*>(secretPlain.data()), secretPlain.size(),
            cipher, tag
        );
        SecureZero(key, sizeof(key));
        if (!ok) return false;

        std::ostringstream oss;
        oss << "# ColdVault v0.1 Korumali Metin Kaydi\r\n"
            << "# Standart DeepTxt Bicimi\r\n\r\n"
            << kDeepTxtHeader
            << ToHex(salt, sizeof(salt)) << ":"
            << ToHex(nonce, sizeof(nonce)) << ":"
            << ToHex(tag, sizeof(tag)) << ":"
            << ToHex(cipher.data(), cipher.size()) << "\r\n";

        SecureZero(cipher.data(), cipher.size());
        outTxtContent = oss.str();
        return true;
    }

    bool ParseAndDecryptDeepTxt(const std::string& txtContent, const std::string& password, LockedBuffer& outLocked) {
        const auto pos = txtContent.find(kDeepTxtHeader);
        if (pos == std::string::npos) return false;

        std::string payload = txtContent.substr(pos + sizeof(kDeepTxtHeader) - 1);
        while (!payload.empty() && (payload.back() == '\r' || payload.back() == '\n' || payload.back() == ' ')) {
            payload.pop_back();
        }

        std::vector<std::string> parts;
        std::stringstream ss(payload);
        std::string item;
        while (std::getline(ss, item, ':')) {
            parts.push_back(item);
        }
        if (parts.size() != 4) return false;

        std::vector<uint8_t> saltVec, nonceVec, tagVec, cipherVec;
        if (!FromHex(parts[0], saltVec) || saltVec.size() != kSaltSize) return false;
        if (!FromHex(parts[1], nonceVec) || nonceVec.size() != kNonceSize) return false;
        if (!FromHex(parts[2], tagVec) || tagVec.size() != kTagSize) return false;
        if (!FromHex(parts[3], cipherVec)) return false;

        uint8_t key[kKeySize]{};
        if (!DeriveKey(password, saltVec.data(), saltVec.size(), key, sizeof(key))) {
            SecureZero(key, sizeof(key));
            return false;
        }

        std::vector<uint8_t> plain;
        bool ok = DecryptChunk(key, nonceVec.data(), cipherVec.data(), cipherVec.size(), tagVec.data(), plain);
        SecureZero(key, sizeof(key));
        SecureZero(cipherVec.data(), cipherVec.size());

        if (!ok) return false;

        outLocked.Allocate(plain.size() + 1);
        if (!outLocked.data || outLocked.size == 0) {
            SecureZero(plain.data(), plain.size());
            return false;
        }
        if (!plain.empty()) {
            std::memcpy(outLocked.data, plain.data(), plain.size());
            SecureZero(plain.data(), plain.size());
        }
        outLocked.data[outLocked.size - 1] = '\0';
        return true;
    }

    class ReadCountHolder final : public IUnknown {
        volatile LONG refCount_ = 1;
    public:
        ULONG bytesRead = 0;
        explicit ReadCountHolder(ULONG n) : bytesRead(n) {}

        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
            if (!ppv) return E_POINTER;
            if (riid == __uuidof(IUnknown) || riid == IID_IReadCountHolder) {
                *ppv = static_cast<IUnknown*>(this);
                AddRef();
                return S_OK;
            }
            *ppv = nullptr;
            return E_NOINTERFACE;
        }

        IFACEMETHODIMP_(ULONG) AddRef() override {
            return InterlockedIncrement(&refCount_);
        }

        IFACEMETHODIMP_(ULONG) Release() override {
            ULONG r = InterlockedDecrement(&refCount_);
            if (r == 0) delete this;
            return r;
        }
    };

    class MemoryByteStream final : public IMFByteStream {
        volatile LONG refCount_ = 1;
        const std::vector<uint8_t>* buf_ = nullptr;
        QWORD pos_ = 0;

    public:
        explicit MemoryByteStream(const std::vector<uint8_t>* buf) : buf_(buf) {}

        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
            if (!ppv) return E_POINTER;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IMFByteStream)) {
                *ppv = static_cast<IMFByteStream*>(this);
                AddRef();
                return S_OK;
            }
            *ppv = nullptr;
            return E_NOINTERFACE;
        }

        IFACEMETHODIMP_(ULONG) AddRef() override {
            return InterlockedIncrement(&refCount_);
        }

        IFACEMETHODIMP_(ULONG) Release() override {
            ULONG r = InterlockedDecrement(&refCount_);
            if (r == 0) delete this;
            return r;
        }

        IFACEMETHODIMP GetCapabilities(DWORD* pdwCapabilities) override {
            if (!pdwCapabilities) return E_POINTER;
            *pdwCapabilities = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
            return S_OK;
        }

        IFACEMETHODIMP GetLength(QWORD* pqwLength) override {
            if (!pqwLength || !buf_) return E_POINTER;
            *pqwLength = static_cast<QWORD>(buf_->size());
            return S_OK;
        }

        IFACEMETHODIMP SetLength(QWORD) override { return E_NOTIMPL; }

        IFACEMETHODIMP GetCurrentPosition(QWORD* pqwPosition) override {
            if (!pqwPosition) return E_POINTER;
            *pqwPosition = pos_;
            return S_OK;
        }

        IFACEMETHODIMP SetCurrentPosition(QWORD qwPosition) override {
            if (!buf_ || qwPosition > buf_->size()) return E_INVALIDARG;
            pos_ = qwPosition;
            return S_OK;
        }

        IFACEMETHODIMP IsEndOfStream(BOOL* pfEndOfStream) override {
            if (!pfEndOfStream || !buf_) return E_POINTER;
            *pfEndOfStream = (pos_ >= buf_->size()) ? TRUE : FALSE;
            return S_OK;
        }

        IFACEMETHODIMP Read(BYTE* pb, ULONG cb, ULONG* pcbRead) override {
            if (!pb || !buf_) return E_POINTER;
            if (pos_ >= buf_->size()) {
                if (pcbRead) *pcbRead = 0;
                return S_OK;
            }
            const QWORD avail = buf_->size() - pos_;
            const ULONG toRead = (cb < avail) ? cb : static_cast<ULONG>(avail);
            std::memcpy(pb, buf_->data() + pos_, toRead);
            pos_ += toRead;
            if (pcbRead) *pcbRead = toRead;
            return S_OK;
        }

        IFACEMETHODIMP BeginRead(BYTE* pb, ULONG cb, IMFAsyncCallback* pCallback, IUnknown* punkState) override {
            if (!pb || !buf_) return E_POINTER;
            ULONG readBytes = 0;
            HRESULT hr = Read(pb, cb, &readBytes);
            if (pCallback) {
                ReadCountHolder* holder = new ReadCountHolder(readBytes);
                IMFAsyncResult* pResult = nullptr;
                if (SUCCEEDED(MFCreateAsyncResult(holder, pCallback, punkState, &pResult))) {
                    pResult->SetStatus(hr);
                    MFInvokeCallback(pResult);
                    pResult->Release();
                }
                holder->Release();
            }
            return hr;
        }

        IFACEMETHODIMP EndRead(IMFAsyncResult* pResult, ULONG* pcbRead) override {
            if (pcbRead) *pcbRead = 0;
            if (!pResult) return E_POINTER;
            IUnknown* pObj = nullptr;
            if (SUCCEEDED(pResult->GetObject(&pObj)) && pObj) {
                void* pHolderRaw = nullptr;
                if (SUCCEEDED(pObj->QueryInterface(IID_IReadCountHolder, &pHolderRaw)) && pHolderRaw) {
                    ReadCountHolder* holder = static_cast<ReadCountHolder*>(pHolderRaw);
                    if (pcbRead) {
                        *pcbRead = holder->bytesRead;
                    }
                    holder->Release();
                }
                pObj->Release();
            }
            return pResult->GetStatus();
        }

        IFACEMETHODIMP Write(const BYTE*, ULONG, ULONG*) override { return E_NOTIMPL; }
        IFACEMETHODIMP BeginWrite(const BYTE*, ULONG, IMFAsyncCallback*, IUnknown*) override { return E_NOTIMPL; }
        IFACEMETHODIMP EndWrite(IMFAsyncResult*, ULONG*) override { return E_NOTIMPL; }

        IFACEMETHODIMP Seek(MFBYTESTREAM_SEEK_ORIGIN SeekOrigin, LONGLONG llSeekOffset, DWORD, QWORD* pqwCurrentPosition) override {
            if (!buf_) return E_POINTER;
            LONGLONG newPos = 0;
            if (SeekOrigin == msoBegin) {
                newPos = llSeekOffset;
            }
            else if (SeekOrigin == msoCurrent) {
                newPos = static_cast<LONGLONG>(pos_) + llSeekOffset;
            }
            else {
                return E_INVALIDARG;
            }

            if (newPos < 0 || static_cast<QWORD>(newPos) > buf_->size()) return E_INVALIDARG;
            pos_ = static_cast<QWORD>(newPos);
            if (pqwCurrentPosition) *pqwCurrentPosition = pos_;
            return S_OK;
        }

        IFACEMETHODIMP Flush() override { return S_OK; }
        IFACEMETHODIMP Close() override { pos_ = 0; return S_OK; }
    };

    class MediaEngineNotify final : public IMFMediaEngineNotify {
        volatile LONG refCount_ = 1;
        HWND hwnd_ = nullptr;
        IMFMediaEngine* engine_ = nullptr;
        std::string* statusOut_ = nullptr;

    public:
        MediaEngineNotify(HWND hwnd, std::string* statusOut)
            : hwnd_(hwnd), statusOut_(statusOut) {
        }

        void SetEngine(IMFMediaEngine* eng) { engine_ = eng; }

        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
            if (!ppv) return E_POINTER;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IMFMediaEngineNotify)) {
                *ppv = static_cast<IMFMediaEngineNotify*>(this);
                AddRef();
                return S_OK;
            }
            *ppv = nullptr;
            return E_NOINTERFACE;
        }

        IFACEMETHODIMP_(ULONG) AddRef() override {
            return InterlockedIncrement(&refCount_);
        }

        IFACEMETHODIMP_(ULONG) Release() override {
            ULONG r = InterlockedDecrement(&refCount_);
            if (r == 0) delete this;
            return r;
        }

        IFACEMETHODIMP EventNotify(DWORD event, DWORD_PTR param1, DWORD param2) override {
            (void)param1;
            (void)param2;
            if (event == MF_MEDIA_ENGINE_EVENT_CANPLAY) {
                if (engine_) {
                    engine_->SetMuted(FALSE);
                    engine_->SetVolume(1.0);
                    engine_->Play();
                }
                if (statusOut_) *statusOut_ = "RAM medya akisi hazir, oynatiliyor...";
                if (hwnd_) PostMessageA(hwnd_, WM_APP_MEDIA_EVENT, 0, 0);
            }
            else if (event == MF_MEDIA_ENGINE_EVENT_ERROR) {
                DWORD errCode = 0;
                HRESULT hrErr = S_OK;
                IMFMediaError* pErr = nullptr;
                if (engine_ && SUCCEEDED(engine_->GetError(&pErr)) && pErr) {
                    errCode = pErr->GetErrorCode();
                    hrErr = pErr->GetExtendedErrorCode();
                    pErr->Release();
                }
                std::ostringstream oss;
                oss << "Media Engine hata kodu: " << errCode << " (HR: 0x" << std::hex << hrErr << ")";
                if (statusOut_) *statusOut_ = oss.str();
                if (hwnd_) PostMessageA(hwnd_, WM_APP_MEDIA_EVENT, 0, 0);
            }
            else if (event == MF_MEDIA_ENGINE_EVENT_ENDED) {
                if (statusOut_) *statusOut_ = "RAM medya oynatma tamamlandi.";
                if (hwnd_) PostMessageA(hwnd_, WM_APP_MEDIA_EVENT, 0, 0);
            }
            return S_OK;
        }
    };

    struct RamMediaPlayer {
        IMFMediaEngine* engine = nullptr;
        IMFMediaEngineEx* engineEx = nullptr;
        MediaEngineNotify* notify = nullptr;
        IMFByteStream* byteStream = nullptr;

        ID3D11Device* d3dDevice = nullptr;
        ID3D11DeviceContext* d3dContext = nullptr;
        ID3D11Texture2D* videoTex = nullptr;
        ID3D11Texture2D* stagingTex = nullptr;
        UINT texWidth = 0;
        UINT texHeight = 0;
        bool hasRenderedFrame = false;
        std::string lastEventMsg;
        bool frameUpdatedThisTick = false;
        double lastSeekTime = -10.0;

        void ReleaseD3D() {
            if (stagingTex) { stagingTex->Release(); stagingTex = nullptr; }
            if (videoTex) { videoTex->Release(); videoTex = nullptr; }
            if (d3dContext) { d3dContext->Release(); d3dContext = nullptr; }
            if (d3dDevice) { d3dDevice->Release(); d3dDevice = nullptr; }
            texWidth = 0;
            texHeight = 0;
            hasRenderedFrame = false;
        }

        bool EnsureD3D() {
            if (d3dDevice && d3dContext) return true;
            UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
            D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1 };
            D3D_FEATURE_LEVEL obtained = D3D_FEATURE_LEVEL_11_0;
            HRESULT hr = D3D11CreateDevice(
                nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
                levels, ARRAYSIZE(levels), D3D11_SDK_VERSION,
                &d3dDevice, &obtained, &d3dContext
            );
            if (FAILED(hr)) {
                hr = D3D11CreateDevice(
                    nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags,
                    levels, ARRAYSIZE(levels), D3D11_SDK_VERSION,
                    &d3dDevice, &obtained, &d3dContext
                );
            }
            return SUCCEEDED(hr) && d3dDevice && d3dContext;
        }

        bool EnsureFrameTextures(UINT w, UINT h) {
            if (w == 0 || h == 0) return false;
            if (videoTex && stagingTex && texWidth == w && texHeight == h) return true;
            if (stagingTex) { stagingTex->Release(); stagingTex = nullptr; }
            if (videoTex) { videoTex->Release(); videoTex = nullptr; }

            D3D11_TEXTURE2D_DESC desc{};
            desc.Width = w;
            desc.Height = h;
            desc.MipLevels = 1;
            desc.ArraySize = 1;
            desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
            desc.SampleDesc.Count = 1;
            desc.Usage = D3D11_USAGE_DEFAULT;
            desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;

            if (FAILED(d3dDevice->CreateTexture2D(&desc, nullptr, &videoTex))) return false;

            D3D11_TEXTURE2D_DESC stDesc = desc;
            stDesc.Usage = D3D11_USAGE_STAGING;
            stDesc.BindFlags = 0;
            stDesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;

            if (FAILED(d3dDevice->CreateTexture2D(&stDesc, nullptr, &stagingTex))) {
                videoTex->Release();
                videoTex = nullptr;
                return false;
            }

            texWidth = w;
            texHeight = h;
            hasRenderedFrame = false;
            return true;
        }

        void TogglePause() {
            if (!engine) return;
            if (engine->IsPaused()) {
                engine->Play();
            }
            else {
                engine->Pause();
            }
        }

        void SeekRelative(double deltaSeconds) {
            if (!engine) return;
            double cur = engine->GetCurrentTime();
            double dur = engine->GetDuration();
            double target = cur + deltaSeconds;
            if (target < 0.0) target = 0.0;
            if (dur > 0.0 && !std::isnan(dur) && target > dur) target = dur;
            engine->SetCurrentTime(target);
        }

        void SeekToSeconds(double targetSeconds) {
            if (!engine) return;
            if (targetSeconds < 0.0) targetSeconds = 0.0;
            double dur = engine->GetDuration();
            if (dur > 0.0 && !std::isnan(dur) && targetSeconds > dur) targetSeconds = dur;
            engine->SetCurrentTime(targetSeconds);
        }

        double GetCurrentSec() const {
            return engine ? engine->GetCurrentTime() : 0.0;
        }

        double GetDurationSec() const {
            if (!engine) return 0.0;
            double d = engine->GetDuration();
            return (d > 0.0 && !std::isnan(d)) ? d : 0.0;
        }

        void Shutdown() {
            if (notify) {
                notify->SetEngine(nullptr);
            }
            if (engine) {
                engine->Shutdown();
            }
            if (engineEx) {
                engineEx->Release();
                engineEx = nullptr;
            }
            if (engine) {
                engine->Release();
                engine = nullptr;
            }
            if (notify) {
                notify->Release();
                notify = nullptr;
            }
            if (byteStream) {
                byteStream->Close();
                byteStream->Release();
                byteStream = nullptr;
            }
            ReleaseD3D();
            lastEventMsg.clear();
        }

        bool StartFromMemory(HWND hwnd, const std::vector<uint8_t>& buf) {
            Shutdown();
            if (buf.empty()) return false;
            if (!EnsureD3D()) return false;

            byteStream = new MemoryByteStream(&buf);
            if (!byteStream) return false;

            notify = new MediaEngineNotify(hwnd, &lastEventMsg);
            if (!notify) {
                Shutdown();
                return false;
            }

            IMFDXGIDeviceManager* dxgiManager = nullptr;
            UINT resetToken = 0;
            HRESULT hr = MFCreateDXGIDeviceManager(&resetToken, &dxgiManager);
            if (FAILED(hr) || !dxgiManager || FAILED(dxgiManager->ResetDevice(d3dDevice, resetToken))) {
                if (dxgiManager) dxgiManager->Release();
                Shutdown();
                return false;
            }

            IMFAttributes* attrs = nullptr;
            hr = MFCreateAttributes(&attrs, 3);
            if (FAILED(hr) || !attrs) {
                dxgiManager->Release();
                Shutdown();
                return false;
            }

            attrs->SetUnknown(MF_MEDIA_ENGINE_CALLBACK, notify);
            attrs->SetUnknown(MF_MEDIA_ENGINE_DXGI_MANAGER, dxgiManager);
            attrs->SetUINT32(MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM);
            dxgiManager->Release();

            IMFMediaEngineClassFactory* factory = nullptr;
            hr = CoCreateInstance(
                CLSID_MFMediaEngineClassFactory,
                nullptr,
                CLSCTX_INPROC_SERVER,
                IID_PPV_ARGS(&factory)
            );

            if (SUCCEEDED(hr) && factory) {
                hr = factory->CreateInstance(0, attrs, &engine);
                factory->Release();
            }
            attrs->Release();

            if (FAILED(hr) || !engine) {
                Shutdown();
                return false;
            }

            notify->SetEngine(engine);
            engine->QueryInterface(IID_PPV_ARGS(&engineEx));

            hr = E_NOINTERFACE;
            if (engineEx) {
                BSTR dummyUrl = SysAllocString(L"ram://vault_media.mp4");
                hr = engineEx->SetSourceFromByteStream(byteStream, dummyUrl);
                if (dummyUrl) {
                    SysFreeString(dummyUrl);
                }
            }

            if (FAILED(hr)) {
                Shutdown();
                return false;
            }

            return true;
        }

        void RenderFrameToDc(HDC hdc, const RECT& destRect) {
            if (!engine || !engineEx || !d3dDevice || !d3dContext) return;

            const int boxW = (1 > static_cast<int>(destRect.right - destRect.left)) ? 1 : static_cast<int>(destRect.right - destRect.left);
            const int boxH = (1 > static_cast<int>(destRect.bottom - destRect.top)) ? 1 : static_cast<int>(destRect.bottom - destRect.top);

            if (!engine->HasVideo()) {
                HBRUSH hBrush = CreateSolidBrush(RGB(22, 24, 28));
                FillRect(hdc, &destRect, hBrush);
                DeleteObject(hBrush);
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, RGB(220, 225, 230));
                RECT r = destRect;
                r.top += 20;
                r.left += 20;
                DrawTextA(hdc, "ColdVault RAM Medya Akisi Aktif", -1, &r, DT_LEFT | DT_TOP | DT_SINGLELINE);
                return;
            }

            DWORD w = 0, h = 0;
            if (FAILED(engine->GetNativeVideoSize(&w, &h)) || w == 0 || h == 0) return;
            if (!EnsureFrameTextures(w, h)) return;

            bool newFrame = false;
            LONGLONG pts = 0;
            if (engineEx->OnVideoStreamTick(&pts) == S_OK) {
                MFVideoNormalizedRect normSrc{ 0.0f, 0.0f, 1.0f, 1.0f };
                RECT dstRc{ 0, 0, static_cast<LONG>(w), static_cast<LONG>(h) };
                MFARGB bg{ 0, 0, 0, 255 };
                if (SUCCEEDED(engineEx->TransferVideoFrame(videoTex, &normSrc, &dstRc, &bg))) {
                    d3dContext->CopyResource(stagingTex, videoTex);
                    hasRenderedFrame = true;
                    newFrame = true;
                }
            }
            frameUpdatedThisTick = newFrame;

            if (!hasRenderedFrame) return;

            D3D11_MAPPED_SUBRESOURCE mapped{};
            if (FAILED(d3dContext->Map(stagingTex, 0, D3D11_MAP_READ, 0, &mapped))) return;

            const size_t rowBytes = static_cast<size_t>(w) * 4;
            std::vector<uint8_t> tightPixels(rowBytes * static_cast<size_t>(h));
            const uint8_t* srcRow = static_cast<const uint8_t*>(mapped.pData);

            for (UINT y = 0; y < h; ++y) {
                const uint8_t* s = srcRow + static_cast<size_t>(y) * mapped.RowPitch;
                uint8_t* d = tightPixels.data() + static_cast<size_t>(y) * rowBytes;
                for (UINT x = 0; x < w; ++x) {
                    d[x * 4 + 0] = s[x * 4 + 0];
                    d[x * 4 + 1] = s[x * 4 + 1];
                    d[x * 4 + 2] = s[x * 4 + 2];
                    d[x * 4 + 3] = 255;
                }
            }
            d3dContext->Unmap(stagingTex, 0);

            HBRUSH hBg = CreateSolidBrush(RGB(14, 15, 18));
            FillRect(hdc, &destRect, hBg);
            DeleteObject(hBg);

            const double scaleX = static_cast<double>(boxW) / static_cast<double>(w);
            const double scaleY = static_cast<double>(boxH) / static_cast<double>(h);
            const double scale = (scaleX < scaleY) ? scaleX : scaleY;
            const int drawW = (1 > static_cast<int>(w * scale)) ? 1 : static_cast<int>(w * scale);
            const int drawH = (1 > static_cast<int>(h * scale)) ? 1 : static_cast<int>(h * scale);
            const int drawX = (boxW - drawW) / 2;
            const int drawY = (boxH - drawH) / 2;

            HDC memDc = CreateCompatibleDC(hdc);
            HBITMAP memBmp = CreateCompatibleBitmap(hdc, boxW, boxH);
            HGDIOBJ oldBmp = SelectObject(memDc, memBmp);

            HBRUSH hMemBg = CreateSolidBrush(RGB(14, 15, 18));
            RECT memRect{ 0, 0, boxW, boxH };
            FillRect(memDc, &memRect, hMemBg);
            DeleteObject(hMemBg);

            BITMAPINFO bmi{};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = static_cast<LONG>(w);
            bmi.bmiHeader.biHeight = -static_cast<LONG>(h);
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            SetStretchBltMode(memDc, HALFTONE);
            SetBrushOrgEx(memDc, 0, 0, nullptr);

            StretchDIBits(
                memDc,
                drawX, drawY, drawW, drawH,
                0, 0, static_cast<int>(w), static_cast<int>(h),
                tightPixels.data(), &bmi, DIB_RGB_COLORS, SRCCOPY
            );

            BitBlt(hdc, destRect.left, destRect.top, boxW, boxH, memDc, 0, 0, SRCCOPY);

            SelectObject(memDc, oldBmp);
            DeleteObject(memBmp);
            DeleteDC(memDc); 
        }

        ~RamMediaPlayer() {
            Shutdown();
        }
    };

    struct AppState {
        HWND hWnd = nullptr;
        HWND hBrandTitle = nullptr;
        HWND hPassLabel = nullptr;
        HWND hPassEdit = nullptr;
        HWND hBtnUnlock = nullptr;
        HWND hBtnLock = nullptr;
        HWND hBtnAddFile = nullptr;
        HWND hBtnOpenSel = nullptr;
        HWND hBtnCreateDeep = nullptr;
        HWND hBtnToggleReveal = nullptr;
        HWND hBtnSaveText = nullptr;
        HWND hBtnClearView = nullptr;
        HWND hBtnAbout = nullptr;

        HWND hList = nullptr;
        HWND hTextView = nullptr;
        HWND hStatus = nullptr;

        HWND hBtnSeekBack = nullptr;
        HWND hBtnTogglePause = nullptr;
        HWND hBtnSeekFwd = nullptr;
        HWND hSeekSlider = nullptr;
        bool userScrubbing = false;

        fs::path storeDir;
        fs::path indexPath;
        fs::path lockPath;
        std::string activePassword;
        bool isUnlocked = false;
        bool mfStarted = false;
        std::vector<VaultEntry> entries;

        ViewMode viewMode = ViewMode::Locked;
        LockedBuffer deepSecretBuf;
        bool deepRevealed = false;
        
        std::vector<uint8_t> imageBytes;
        std::vector<uint8_t> mediaMemoryBuf;
        IStream* imageStream = nullptr;
        Image* gdiImage = nullptr;
        RamMediaPlayer mediaPlayer;

        ULONG_PTR gdiplusToken = 0;
    };

    AppState g_app;
    
    void SetStatus(const std::string& msg) {
        if (g_app.hStatus) {
            SetWindowTextA(g_app.hStatus, msg.c_str());
        }
    }
    bool ChangeVaultPassword(const std::string& oldPass, const std::string& newPass, std::string& errOut) {
        if (!g_app.isUnlocked) {
            errOut = "Once kasayi acmalisin.";
            return false;
        }
        if (oldPass != g_app.activePassword || !CreateOrVerifyMasterLock(g_app.lockPath, oldPass, false)) {
            errOut = "Mevcut sifre hatali.";
            return false;
        }
        if (newPass.empty()) {
            errOut = "Yeni sifre bos olamaz.";
            return false;
        }

        struct ReencryptedItem {
            fs::path targetPath;
            std::vector<uint8_t> newVaultBytes;
        };
        std::vector<ReencryptedItem> staged;
        staged.reserve(g_app.entries.size());

        for (const auto& entry : g_app.entries) {
            const fs::path vaultFile = g_app.storeDir / (entry.id + ".vault");
            std::vector<uint8_t> plain;
            if (!DecryptVaultToMemory(vaultFile, oldPass, plain)) {
                for (auto& s : staged) SecureZero(s.newVaultBytes.data(), s.newVaultBytes.size());
                errOut = "Kayit cozulemedi: " + entry.originalName;
                return false;
            }

            const std::string ext = ToLowerExt(entry.originalName);
            if (IsTextExt(ext)) {
                std::string txt(reinterpret_cast<const char*>(plain.data()), plain.size());
                SecureZero(plain.data(), plain.size());
                plain.clear();

                if (txt.find(kDeepTxtHeader) != std::string::npos) {
                    LockedBuffer lockedSec;
                    if (ParseAndDecryptDeepTxt(txt, oldPass, lockedSec)) {
                        std::string secretStr(reinterpret_cast<const char*>(lockedSec.data));
                        std::string rebuiltTxt;
                        if (!BuildDeepTxtPayload(secretStr, newPass, rebuiltTxt)) {
                            SecureZero(secretStr.data(), secretStr.size());
                            SecureZero(txt.data(), txt.size());
                            for (auto& s : staged) SecureZero(s.newVaultBytes.data(), s.newVaultBytes.size());
                            errOut = "DeepTxt yeniden sifrelenemedi: " + entry.originalName;
                            return false;
                        }
                        SecureZero(secretStr.data(), secretStr.size());
                        plain.assign(rebuiltTxt.begin(), rebuiltTxt.end());
                        SecureZero(rebuiltTxt.data(), rebuiltTxt.size());
                    }
                    else {
                        plain.assign(txt.begin(), txt.end());
                    }
                }
                else {
                    plain.assign(txt.begin(), txt.end());
                }
                SecureZero(txt.data(), txt.size());
            }

            const fs::path tempOut = g_app.storeDir / (entry.id + ".vault.tmp");
            if (!EncryptBytesToVault(plain.data(), plain.size(), tempOut, newPass)) {
                SecureZero(plain.data(), plain.size());
                for (auto& s : staged) SecureZero(s.newVaultBytes.data(), s.newVaultBytes.size());
                errOut = "Yeni sifreyle yazma hatasi: " + entry.originalName;
                return false;
            }
            SecureZero(plain.data(), plain.size());

            std::ifstream tin(tempOut, std::ios::binary | std::ios::ate);
            const size_t tsz = static_cast<size_t>(tin.tellg());
            tin.seekg(0, std::ios::beg);
            std::vector<uint8_t> blob(tsz);
            if (tsz > 0) tin.read(reinterpret_cast<char*>(blob.data()), static_cast<std::streamsize>(tsz));
            tin.close();
            std::error_code ec;
            fs::remove(tempOut, ec);

            staged.push_back(ReencryptedItem{ vaultFile, std::move(blob) });
        }

        for (auto& item : staged) {
            std::ofstream fout(item.targetPath, std::ios::binary | std::ios::trunc);
            if (!fout || (!item.newVaultBytes.empty() &&
                !fout.write(reinterpret_cast<const char*>(item.newVaultBytes.data()),
                    static_cast<std::streamsize>(item.newVaultBytes.size())))) {
                for (auto& s : staged) SecureZero(s.newVaultBytes.data(), s.newVaultBytes.size());
                errOut = "Kasa dosyasi guncellenemedi.";
                return false;
            }
            SecureZero(item.newVaultBytes.data(), item.newVaultBytes.size());
        }

        std::error_code ec;
        fs::remove(g_app.lockPath, ec);
        if (!CreateOrVerifyMasterLock(g_app.lockPath, newPass, true)) {
            errOut = "vault.lock yeni sifreyle guncellenemedi.";
            return false;
        }

        SecureZero(g_app.activePassword.data(), g_app.activePassword.size());
        g_app.activePassword = newPass;
        if (g_app.hPassEdit) {
            SetWindowTextA(g_app.hPassEdit, newPass.c_str());
        }
        return true;
    }

    namespace {

        enum AboutCtrlId {
            IDC_ABOUT_CHANGE_PASS = 201,
            IDC_ABOUT_CLOSE = 202,
            IDC_CHG_OLD_PASS = 211,
            IDC_CHG_NEW_PASS = 212,
            IDC_CHG_NEW_PASS2 = 213,
            IDC_CHG_APPLY = 214,
            IDC_CHG_CANCEL = 215
        };

        struct ChangePassDlgState {
            HWND hOld = nullptr;
            HWND hNew = nullptr;
            HWND hNew2 = nullptr;
            HWND hErr = nullptr;
            bool done = false;
        };

        LRESULT CALLBACK ChangePassWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
            auto* st = reinterpret_cast<ChangePassDlgState*>(GetWindowLongPtrA(hWnd, GWLP_USERDATA));

            switch (msg) {
            case WM_CREATE: {
                auto* cs = reinterpret_cast<CREATESTRUCTA*>(lParam);
                st = static_cast<ChangePassDlgState*>(cs->lpCreateParams);
                SetWindowLongPtrA(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));

                CreateWindowA("STATIC", "Mevcut Sifre:", WS_CHILD | WS_VISIBLE, 16, 18, 110, 20, hWnd, nullptr, nullptr, nullptr);
                st->hOld = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD,
                    132, 16, 210, 22, hWnd, reinterpret_cast<HMENU>(IDC_CHG_OLD_PASS), nullptr, nullptr);

                CreateWindowA("STATIC", "Yeni Sifre:", WS_CHILD | WS_VISIBLE, 16, 50, 110, 20, hWnd, nullptr, nullptr, nullptr);
                st->hNew = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD,
                    132, 48, 210, 22, hWnd, reinterpret_cast<HMENU>(IDC_CHG_NEW_PASS), nullptr, nullptr);

                CreateWindowA("STATIC", "Yeni Sifre (Tekrar):", WS_CHILD | WS_VISIBLE, 16, 82, 114, 20, hWnd, nullptr, nullptr, nullptr);
                st->hNew2 = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD,
                    132, 80, 210, 22, hWnd, reinterpret_cast<HMENU>(IDC_CHG_NEW_PASS2), nullptr, nullptr);

                st->hErr = CreateWindowA("STATIC", "", WS_CHILD | WS_VISIBLE, 16, 110, 326, 20, hWnd, nullptr, nullptr, nullptr);

                CreateWindowA("BUTTON", "Onayla ve Yeniden Sifrele", WS_CHILD | WS_VISIBLE,
                    86, 138, 165, 28, hWnd, reinterpret_cast<HMENU>(IDC_CHG_APPLY), nullptr, nullptr);
                CreateWindowA("BUTTON", "Iptal", WS_CHILD | WS_VISIBLE,
                    258, 138, 84, 28, hWnd, reinterpret_cast<HMENU>(IDC_CHG_CANCEL), nullptr, nullptr);
                return 0;
            }

            case WM_COMMAND: {
                if (!st) break;
                const int id = LOWORD(wParam);
                if (id == IDC_CHG_CANCEL) {
                    DestroyWindow(hWnd);
                    return 0;
                }
                if (id == IDC_CHG_APPLY) {
                    char bOld[512]{}, bNew[512]{}, bNew2[512]{};
                    GetWindowTextA(st->hOld, bOld, sizeof(bOld));
                    GetWindowTextA(st->hNew, bNew, sizeof(bNew));
                    GetWindowTextA(st->hNew2, bNew2, sizeof(bNew2));

                    std::string oldPass(bOld);
                    std::string newPass(bNew);
                    std::string newPass2(bNew2);
                    SecureZero(bOld, sizeof(bOld));
                    SecureZero(bNew, sizeof(bNew));
                    SecureZero(bNew2, sizeof(bNew2));

                    if (newPass != newPass2) {
                        SetWindowTextA(st->hErr, "Yeni sifreler birbiriyle uyusmuyor.");
                        SecureZero(oldPass.data(), oldPass.size());
                        SecureZero(newPass.data(), newPass.size());
                        SecureZero(newPass2.data(), newPass2.size());
                        return 0;
                    }

                    std::string errMsg;
                    bool ok = ChangeVaultPassword(oldPass, newPass, errMsg);
                    SecureZero(oldPass.data(), oldPass.size());
                    SecureZero(newPass.data(), newPass.size());
                    SecureZero(newPass2.data(), newPass2.size());

                    if (!ok) {
                        SetWindowTextA(st->hErr, errMsg.c_str());
                        return 0;
                    }

                    st->done = true;
                    SetStatus("ColdVault sifresi basariyla degistirildi ve tum kayitlar yeniden sifrelendi.");
                    MessageBoxA(hWnd, "Kasa sifresi ve tum kayitlar yeni sifre ile guncellendi.", "Basarili", MB_OK | MB_ICONINFORMATION);
                    DestroyWindow(hWnd);
                    return 0;
                }
                break;
            }

            case WM_CLOSE:
                DestroyWindow(hWnd);
                return 0;
            }

            return DefWindowProcA(hWnd, msg, wParam, lParam);
        }

        void ShowChangePasswordModal(HWND parent) {
            static bool registered = false;
            HINSTANCE hInst = reinterpret_cast<HINSTANCE>(GetWindowLongPtrA(parent, GWLP_HINSTANCE));
            if (!registered) {
                WNDCLASSA wc{};
                wc.lpfnWndProc = ChangePassWndProc;
                wc.hInstance = hInst;
                wc.lpszClassName = "ColdVaultChangePassClass";
                wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
                wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
                RegisterClassA(&wc);
                registered = true;
            }

            ChangePassDlgState st{};
            EnableWindow(parent, FALSE);

            HWND hDlg = CreateWindowA(
                "ColdVaultChangePassClass",
                "Sifre Degistir (Guvenlik Guncellemesi)",
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                CW_USEDEFAULT, CW_USEDEFAULT, 372, 215,
                parent, nullptr, hInst, &st
            );

            ShowWindow(hDlg, SW_SHOW);
            UpdateWindow(hDlg);

            MSG msg{};
            while (IsWindow(hDlg) && GetMessageA(&msg, nullptr, 0, 0) > 0) {
                TranslateMessage(&msg);
                DispatchMessageA(&msg);
            }

            EnableWindow(parent, TRUE);
            SetForegroundWindow(parent);
        }

        LRESULT CALLBACK AboutWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
            switch (msg) {
            case WM_CREATE: {
                const char* info =
                    "ColdVault v0.1\r\n\r\n"
                    "- ColdVault v0.1\r\n"
                    "- Copyright (c) 2026 ColdVault / Gelistirici. Tum haklari saklidir.\r\n"
                    "Bu yazilim, yerel veri gizliligi ve bellek ici guvenli goruntuleme amaciyla gelistirilmistir.\r\n"
                    "Izinsiz kopyalanamaz, dagitilamaz veya ticari amacla yeniden paketlenemez.";

                CreateWindowA("STATIC", info, WS_CHILD | WS_VISIBLE,
                    18, 16, 410, 218, hWnd, nullptr, nullptr, nullptr);

                if (g_app.isUnlocked) {
                    CreateWindowA("BUTTON", "Sifre Degistir", WS_CHILD | WS_VISIBLE,
                        18, 146, 130, 28, hWnd, reinterpret_cast<HMENU>(IDC_ABOUT_CHANGE_PASS), nullptr, nullptr);
                }
                CreateWindowA("BUTTON", "Kapat", WS_CHILD | WS_VISIBLE,
                    344, 146, 84, 28, hWnd, reinterpret_cast<HMENU>(IDC_ABOUT_CLOSE), nullptr, nullptr);
                return 0;
            }

            case WM_COMMAND: {
                const int id = LOWORD(wParam);
                if (id == IDC_ABOUT_CHANGE_PASS) {
                    ShowChangePasswordModal(hWnd);
                }
                else if (id == IDC_ABOUT_CLOSE) {
                    DestroyWindow(hWnd);
                }
                return 0;
            }

            case WM_CLOSE:
                DestroyWindow(hWnd);
                return 0;
            }

            return DefWindowProcA(hWnd, msg, wParam, lParam);
        }

    } // namespace

    void OnShowAbout() {
        static bool registered = false;
        HINSTANCE hInst = reinterpret_cast<HINSTANCE>(GetWindowLongPtrA(g_app.hWnd, GWLP_HINSTANCE));
        if (!registered) {
            WNDCLASSA wc{};
            wc.lpfnWndProc = AboutWndProc;
            wc.hInstance = hInst;
            wc.lpszClassName = "ColdVaultAboutClass";
            wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
            wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
            RegisterClassA(&wc);
            registered = true;
        }

        EnableWindow(g_app.hWnd, FALSE);

        HWND hAbout = CreateWindowA(
            "ColdVaultAboutClass",
            "ColdVault v0.1 - Hakkinda",
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT, CW_USEDEFAULT, 456, 225,
            g_app.hWnd, nullptr, hInst, nullptr
        );

        ShowWindow(hAbout, SW_SHOW);
        UpdateWindow(hAbout);

        MSG msg{};
        while (IsWindow(hAbout) && GetMessageA(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }

        EnableWindow(g_app.hWnd, TRUE);
        SetForegroundWindow(g_app.hWnd);
    }

    void UpdateVideoControlsVisibility() {
        const bool showVideoCtrls = g_app.isUnlocked && (g_app.viewMode == ViewMode::MediaStream);
        const int cmd = showVideoCtrls ? SW_SHOW : SW_HIDE;
        if (g_app.hBtnSeekBack) ShowWindow(g_app.hBtnSeekBack, cmd);
        if (g_app.hBtnTogglePause) ShowWindow(g_app.hBtnTogglePause, cmd);
        if (g_app.hBtnSeekFwd) ShowWindow(g_app.hBtnSeekFwd, cmd);
        if (g_app.hSeekSlider) ShowWindow(g_app.hSeekSlider, cmd);
    }

    void UpdateVaultControlsVisibility() {
        const int unlockedCmd = g_app.isUnlocked ? SW_SHOW : SW_HIDE;
        const int lockedCmd = g_app.isUnlocked ? SW_HIDE : SW_SHOW;

        if (g_app.hBrandTitle) ShowWindow(g_app.hBrandTitle, lockedCmd);
        if (g_app.hPassLabel) ShowWindow(g_app.hPassLabel, unlockedCmd);
        if (g_app.hBtnLock) ShowWindow(g_app.hBtnLock, unlockedCmd);
        if (g_app.hBtnAddFile) ShowWindow(g_app.hBtnAddFile, unlockedCmd);
        if (g_app.hBtnOpenSel) ShowWindow(g_app.hBtnOpenSel, unlockedCmd);
        if (g_app.hBtnCreateDeep) ShowWindow(g_app.hBtnCreateDeep, unlockedCmd);
        if (g_app.hBtnToggleReveal) ShowWindow(g_app.hBtnToggleReveal, unlockedCmd);
        if (g_app.hBtnSaveText) ShowWindow(g_app.hBtnSaveText, unlockedCmd);
        if (g_app.hBtnClearView) ShowWindow(g_app.hBtnClearView, unlockedCmd);
        if (g_app.hBtnAbout) ShowWindow(g_app.hBtnAbout, unlockedCmd);
        if (g_app.hList) ShowWindow(g_app.hList, unlockedCmd);

        if (g_app.hPassEdit) ShowWindow(g_app.hPassEdit, SW_SHOW);
        if (g_app.hBtnUnlock) ShowWindow(g_app.hBtnUnlock, SW_SHOW);

        if (!g_app.isUnlocked && g_app.hTextView) {
            ShowWindow(g_app.hTextView, SW_HIDE);
        }
        UpdateVideoControlsVisibility();
    }

    RECT GetViewerRect(int clientW, int clientH) {
        const bool showVideoCtrls = g_app.isUnlocked && (g_app.viewMode == ViewMode::MediaStream);
        const int left = 312;
        const int top = 50;
        const int right = (left + 120 < clientW - 14) ? (clientW - 14) : (left + 120);
        const int ctrlReserve = showVideoCtrls ? 62 : 34;
        const int bottom = (top + 100 < clientH - ctrlReserve) ? (clientH - ctrlReserve) : (top + 100);
        return RECT{ left, top, right, bottom };
    }

    void LayoutControls(int clientW, int clientH) {
        if (clientW <= 0 || clientH <= 0) return;

        if (!g_app.isUnlocked) {
            const int centerX = clientW / 2;
            const int centerY = clientH / 2;

            if (g_app.hBrandTitle) {
                SetWindowPos(g_app.hBrandTitle, nullptr, centerX - 130, centerY - 78, 260, 34, SWP_NOZORDER);
            }
            if (g_app.hPassEdit) {
                SetWindowPos(g_app.hPassEdit, nullptr, centerX - 110, centerY - 26, 220, 28, SWP_NOZORDER);
            }
            if (g_app.hBtnUnlock) {
                SetWindowPos(g_app.hBtnUnlock, nullptr, centerX - 65, centerY + 14, 130, 32, SWP_NOZORDER);
            }
            if (g_app.hStatus) {
                SetWindowPos(g_app.hStatus, nullptr, 15, clientH - 28, clientW - 30, 22, SWP_NOZORDER);
            }
            return;
        }

        if (g_app.hPassLabel) SetWindowPos(g_app.hPassLabel, nullptr, 14, 15, 48, 22, SWP_NOZORDER);
        if (g_app.hPassEdit) SetWindowPos(g_app.hPassEdit, nullptr, 64, 14, 135, 24, SWP_NOZORDER);
        if (g_app.hBtnUnlock) SetWindowPos(g_app.hBtnUnlock, nullptr, 205, 13, 76, 26, SWP_NOZORDER);
        if (g_app.hBtnLock) SetWindowPos(g_app.hBtnLock, nullptr, 286, 13, 68, 26, SWP_NOZORDER);
        if (g_app.hBtnAddFile) SetWindowPos(g_app.hBtnAddFile, nullptr, 359, 13, 88, 26, SWP_NOZORDER);
        if (g_app.hBtnOpenSel) SetWindowPos(g_app.hBtnOpenSel, nullptr, 452, 13, 84, 26, SWP_NOZORDER);
        if (g_app.hBtnCreateDeep) SetWindowPos(g_app.hBtnCreateDeep, nullptr, 541, 13, 96, 26, SWP_NOZORDER);
        if (g_app.hBtnToggleReveal) SetWindowPos(g_app.hBtnToggleReveal, nullptr, 642, 13, 92, 26, SWP_NOZORDER);
        if (g_app.hBtnSaveText) SetWindowPos(g_app.hBtnSaveText, nullptr, 739, 13, 68, 26, SWP_NOZORDER);
        if (g_app.hBtnClearView) SetWindowPos(g_app.hBtnClearView, nullptr, 812, 13, 72, 26, SWP_NOZORDER);
        if (g_app.hBtnAbout) SetWindowPos(g_app.hBtnAbout, nullptr, 889, 13, 82, 26, SWP_NOZORDER);

        const int listH = (60 < clientH - 84) ? (clientH - 84) : 60;
        if (g_app.hList) {
            SetWindowPos(g_app.hList, nullptr, 14, 50, 284, listH, SWP_NOZORDER);
        }

        const RECT viewRc = GetViewerRect(clientW, clientH);
        const int viewW = (1 > viewRc.right - viewRc.left) ? 1 : (viewRc.right - viewRc.left);
        const int viewH = (1 > viewRc.bottom - viewRc.top) ? 1 : (viewRc.bottom - viewRc.top);

        if (g_app.hTextView) {
            SetWindowPos(g_app.hTextView, nullptr, viewRc.left, viewRc.top, viewW, viewH, SWP_NOZORDER);
        }

        const int ctrlY = viewRc.bottom + 6;
        if (g_app.hBtnSeekBack) {
            SetWindowPos(g_app.hBtnSeekBack, nullptr, viewRc.left, ctrlY, 68, 24, SWP_NOZORDER);
        }
        if (g_app.hBtnTogglePause) {
            SetWindowPos(g_app.hBtnTogglePause, nullptr, viewRc.left + 74, ctrlY, 106, 24, SWP_NOZORDER);
        }
        if (g_app.hBtnSeekFwd) {
            SetWindowPos(g_app.hBtnSeekFwd, nullptr, viewRc.left + 186, ctrlY, 68, 24, SWP_NOZORDER);
        }
        if (g_app.hSeekSlider) {
            const int sliderX = viewRc.left + 262;
            const int sliderW = (80 < viewRc.right - sliderX) ? (viewRc.right - sliderX) : 80;
            SetWindowPos(g_app.hSeekSlider, nullptr, sliderX, ctrlY - 1, sliderW, 26, SWP_NOZORDER);
        }

        if (g_app.hStatus) {
            SetWindowPos(g_app.hStatus, nullptr, 14, clientH - 28, clientW - 28, 22, SWP_NOZORDER);
        }
    }

    void ClearActiveViewer() {
        g_app.mediaPlayer.Shutdown();
        if (g_app.gdiImage) {
            delete g_app.gdiImage;
            g_app.gdiImage = nullptr;
        }
        if (g_app.imageStream) {
            g_app.imageStream->Release();
            g_app.imageStream = nullptr;
        }
        if (!g_app.imageBytes.empty()) {
            SecureZero(g_app.imageBytes.data(), g_app.imageBytes.size());
            g_app.imageBytes.clear();
        }
        if (!g_app.mediaMemoryBuf.empty()) {
            SecureZero(g_app.mediaMemoryBuf.data(), g_app.mediaMemoryBuf.size());
            g_app.mediaMemoryBuf.clear();
        }
        g_app.deepSecretBuf.Release();
        g_app.deepRevealed = false;
        g_app.viewMode = g_app.isUnlocked ? ViewMode::None : ViewMode::Locked;

        if (g_app.hSeekSlider) {
            SendMessageA(g_app.hSeekSlider, TBM_SETPOS, TRUE, 0);
        }
        if (g_app.hTextView) {
            SetWindowTextA(g_app.hTextView, "");
            ShowWindow(g_app.hTextView, SW_HIDE);
        }
        UpdateVideoControlsVisibility();

        if (g_app.hWnd) {
            RECT cr{};
            GetClientRect(g_app.hWnd, &cr);
            LayoutControls(cr.right - cr.left, cr.bottom - cr.top);
            InvalidateRect(g_app.hWnd, nullptr, TRUE);
        }
    }

    void LoadEntries() {
        g_app.entries.clear();
        if (!g_app.isUnlocked) return;

        std::ifstream in(g_app.indexPath);
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty()) continue;
            std::stringstream ss(line);
            std::string id, tsStr, name;
            if (std::getline(ss, id, '|') && std::getline(ss, tsStr, '|') && std::getline(ss, name)) {
                VaultEntry e;
                e.id = id;
                e.createdAt = static_cast<uint64_t>(std::stoull(tsStr));
                e.originalName = name;
                g_app.entries.push_back(e);
            }
        }
    }

    void SaveEntries() {
        if (!g_app.isUnlocked) return;
        std::ofstream out(g_app.indexPath, std::ios::trunc);
        for (const auto& e : g_app.entries) {
            out << e.id << "|" << e.createdAt << "|" << e.originalName << "\n";
        }
    }

    void RefreshListBox() {
        SendMessageA(g_app.hList, LB_RESETCONTENT, 0, 0);
        if (!g_app.isUnlocked) {
            SendMessageA(g_app.hList, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>("[Kilitli] Dosyalari gormek icin parola gir."));
            return;
        }
        for (const auto& e : g_app.entries) {
            std::string label = e.originalName + " [" + e.id + "]";
            SendMessageA(g_app.hList, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        }
    }

    std::string GetPasswordInput() {
        char buf[512]{};
        GetWindowTextA(g_app.hPassEdit, buf, sizeof(buf));
        return std::string(buf);
    }

    void OnUnlockVault() {
        const std::string pass = GetPasswordInput();
        if (pass.empty()) {
            SetStatus("ColdVault v0.1: Kasayi acmak icin parola gir.");
            return;
        }

        const bool firstTime = !fs::exists(g_app.lockPath);
        if (!CreateOrVerifyMasterLock(g_app.lockPath, pass, true)) {
            SetStatus("Parola hatali. ColdVault kilitli kaldi.");
            return;
        }
        g_app.activePassword = pass;
        g_app.isUnlocked = true;
        g_app.viewMode = ViewMode::None;
        LoadEntries();
        RefreshListBox();
        UpdateVaultControlsVisibility();

        if (g_app.hWnd) {
            RECT cr{};
            GetClientRect(g_app.hWnd, &cr);
            LayoutControls(cr.right - cr.left, cr.bottom - cr.top);
            InvalidateRect(g_app.hWnd, nullptr, TRUE);
        }

        SetStatus(firstTime
            ? "Yeni ana kasa parolasi olusturuldu ve ColdVault acildi."
            : "ColdVault kilidi acildi (" + std::to_string(g_app.entries.size()) + " kayit).");
    }

    void OnLockVault() {
        if (!g_app.activePassword.empty()) {
            SecureZero(g_app.activePassword.data(), g_app.activePassword.size());
            g_app.activePassword.clear();
        }
        g_app.isUnlocked = false;
        g_app.entries.clear();
        ClearActiveViewer();
        g_app.viewMode = ViewMode::Locked;
        RefreshListBox();
        UpdateVaultControlsVisibility();

        if (g_app.hWnd) {
            RECT cr{};
            GetClientRect(g_app.hWnd, &cr);
            LayoutControls(cr.right - cr.left, cr.bottom - cr.top);
            InvalidateRect(g_app.hWnd, nullptr, TRUE);
        }
        SetStatus("ColdVault kilitlendi. Liste ve bellek tamponlari temizlendi.");
    }

    std::string OpenFileDialog() {
        char fileBuf[MAX_PATH]{};
        OPENFILENAMEA ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = g_app.hWnd;
        ofn.lpstrFile = fileBuf;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrFilter = "Tum Dosyalar (*.*)\0*.*\0";
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
        return GetOpenFileNameA(&ofn) ? std::string(fileBuf) : "";
    }

    std::string SaveTxtDialog() {
        char fileBuf[MAX_PATH] = "korumali_not.txt";
        OPENFILENAMEA ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = g_app.hWnd;
        ofn.lpstrFile = fileBuf;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrFilter = "Metin Dosyasi (*.txt)\0*.txt\0";
        ofn.lpstrDefExt = "txt";
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        return GetSaveFileNameA(&ofn) ? std::string(fileBuf) : "";
    }

    bool LoadImageFromMemory(const std::vector<uint8_t>& bytes) {
        if (bytes.empty()) return false;
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes.size());
        if (!hMem) return false;

        void* pMem = GlobalLock(hMem);
        if (!pMem) {
            GlobalFree(hMem);
            return false;
        }
        std::memcpy(pMem, bytes.data(), bytes.size());
        GlobalUnlock(hMem);

        IStream* pStream = nullptr;
        if (FAILED(CreateStreamOnHGlobal(hMem, TRUE, &pStream))) {
            GlobalFree(hMem);
            return false;
        }

        Image* img = Image::FromStream(pStream, FALSE);
        if (!img || img->GetLastStatus() != Ok) {
            if (img) delete img;
            pStream->Release();
            return false;
        }

        g_app.imageStream = pStream;
        g_app.gdiImage = img;
        return true;
    }

    void OnAddFile() {
        if (!g_app.isUnlocked) {
            SetStatus("Once kasayi ac.");
            return;
        }
        const std::string pass = GetPasswordInput();
        if (pass.empty()) {
            SetStatus("Dosya sifreleme icin parola gir.");
            return;
        }
        const std::string filePath = OpenFileDialog();
        if (filePath.empty()) return;

        const std::string ext = ToLowerExt(filePath);
        const uint64_t ts = NowEpochSeconds();
        const std::string id = MakeEntryId(ts);
        const fs::path vaultFile = g_app.storeDir / (id + ".vault");

        bool ok = false;
        if (ext == ".txt") {
            std::ifstream in(filePath, std::ios::binary | std::ios::ate);
            if (in) {
                const size_t sz = static_cast<size_t>(in.tellg());
                in.seekg(0, std::ios::beg);
                std::string raw(sz, '\0');
                if (sz == 0 || in.read(raw.data(), static_cast<std::streamsize>(sz))) {
                    std::string wrapped;
                    if (raw.find(kDeepTxtHeader) != std::string::npos) {
                        wrapped = std::move(raw);
                    }
                    else {
                        BuildDeepTxtPayload(raw, pass, wrapped);
                        SecureZero(raw.data(), raw.size());
                    }
                    ok = EncryptBytesToVault(
                        reinterpret_cast<const uint8_t*>(wrapped.data()),
                        wrapped.size(),
                        vaultFile,
                        pass
                    );
                    SecureZero(wrapped.data(), wrapped.size());
                }
            }
        }
        else {
            ok = EncryptFileToVault(filePath, vaultFile, pass);
        }

        if (ok) {
            VaultEntry e;
            e.id = id;
            e.createdAt = ts;
            e.originalName = fs::path(filePath).filename().string();
            g_app.entries.push_back(e);
            SaveEntries();
            RefreshListBox();
            SetStatus("Kasaya eklendi: " + e.originalName);
        }
        else {
            SetStatus("Sifreleme sirasinda hata olustu.");
        }
    }

    void OnCreateDeepTxt() {
        if (!g_app.isUnlocked) {
            SetStatus("Once kasayi ac.");
            return;
        }
        const std::string pass = GetPasswordInput();
        if (pass.empty()) {
            SetStatus("Korumali TXT olusturmak icin once Parola alanini doldur.");
            return;
        }

        const int len = GetWindowTextLengthA(g_app.hTextView);
        std::string secretPlain;
        if (len > 0) {
            secretPlain.resize(static_cast<size_t>(len));
            GetWindowTextA(g_app.hTextView, secretPlain.data(), len + 1);
        }
        else {
            secretPlain = "Ornek Sifre: Banka=123456 | Mail=gizli_sifre";
        }

        std::string txtPayload;
        if (!BuildDeepTxtPayload(secretPlain, pass, txtPayload)) {
            SecureZero(secretPlain.data(), secretPlain.size());
            SetStatus("Korumali TXT uretilemedi.");
            return;
        }

        SetWindowTextA(g_app.hTextView, "");
        SecureZero(secretPlain.data(), secretPlain.size());

        const std::string savePath = SaveTxtDialog();
        if (!savePath.empty()) {
            std::ofstream out(savePath, std::ios::binary | std::ios::trunc);
            if (out.is_open() && !txtPayload.empty()) {
                out.write(
                    reinterpret_cast<const char*>(txtPayload.data()),
                    static_cast<std::streamsize>(txtPayload.size())
                );
            }
        }

        const uint64_t ts = NowEpochSeconds();
        const std::string id = MakeEntryId(ts);
        const fs::path vaultFile = g_app.storeDir / (id + ".vault");
        if (EncryptBytesToVault(reinterpret_cast<const uint8_t*>(txtPayload.data()), txtPayload.size(), vaultFile, pass)) {
            VaultEntry e;
            e.id = id;
            e.createdAt = ts;
            e.originalName = savePath.empty() ? "korumali_not.txt" : fs::path(savePath).filename().string();
            g_app.entries.push_back(e);
            SaveEntries();
            RefreshListBox();
        }

        SecureZero(txtPayload.data(), txtPayload.size());
        SetStatus("Korumali TXT (.txt) standart DeepTxt biciminde kaydedildi.");
    }

    void OnToggleDeepReveal() {
        if (!g_app.isUnlocked || g_app.viewMode != ViewMode::DeepTxt || !g_app.deepSecretBuf.data) {
            SetStatus("Acik bir korumali TXT kaydi yok.");
            return;
        }
        g_app.deepRevealed = !g_app.deepRevealed;
        ShowWindow(g_app.hTextView, SW_SHOW);
        if (g_app.deepRevealed) {
            SetWindowTextA(g_app.hTextView, reinterpret_cast<const char*>(g_app.deepSecretBuf.data));
            SetStatus("Korumali TXT kilitli RAM tamponundan acildi.");
        }
        else {
            SetWindowTextA(g_app.hTextView, "[GIZLI] Metin ekrandan gizlendi.");
            SetStatus("Korumali TXT ekrandan gizlendi.");
        }
    }

    void OnSaveVaultText() {
        if (!g_app.isUnlocked) {
            SetStatus("Once kasayi ac.");
            return;
        }
        const int sel = static_cast<int>(SendMessageA(g_app.hList, LB_GETCURSEL, 0, 0));
        if (sel < 0 || sel >= static_cast<int>(g_app.entries.size())) {
            SetStatus("Guncellemek icin listeden bir kayit sec.");
            return;
        }
        const std::string pass = GetPasswordInput();
        if (pass.empty()) {
            SetStatus("Kaydetmek icin once Parola alanini gir.");
            return;
        }

        const VaultEntry& entry = g_app.entries[sel];
        const std::string ext = ToLowerExt(entry.originalName);
        if (!IsTextExt(ext)) {
            SetStatus("Sadece metin kayitlari dogrudan duzenlenebilir.");
            return;
        }

        const int len = GetWindowTextLengthA(g_app.hTextView);
        std::string editedText;
        if (len > 0) {
            editedText.resize(static_cast<size_t>(len));
            GetWindowTextA(g_app.hTextView, editedText.data(), len + 1);
        }

        const fs::path vaultFile = g_app.storeDir / (entry.id + ".vault");
        bool ok = false;

        
        std::string deepPayload;
        if (BuildDeepTxtPayload(editedText, pass, deepPayload)) {
            ok = EncryptBytesToVault(
                reinterpret_cast<const uint8_t*>(deepPayload.data()),
                deepPayload.size(),
                vaultFile,
                pass
            );
            SecureZero(deepPayload.data(), deepPayload.size());
        }

        if (ok) {
            g_app.deepSecretBuf.Allocate(editedText.size() + 1);
            if (g_app.deepSecretBuf.data && g_app.deepSecretBuf.size > 0) {
                if (!editedText.empty()) {
                    std::memcpy(g_app.deepSecretBuf.data, editedText.data(), editedText.size());
                }
                g_app.deepSecretBuf.data[g_app.deepSecretBuf.size - 1] = '\0';
            }
            g_app.viewMode = ViewMode::DeepTxt;
        }

        SecureZero(editedText.data(), editedText.size());
        SetStatus(ok ? "Korumali metin kaydi guncellendi: " + entry.originalName : "Kayit guncellenemedi.");
    }

    void OnOpenSelected() {
        if (!g_app.isUnlocked) {
            SetStatus("Kasa kilitli. Once Kilidi Ac butonuna bas.");
            return;
        }
        const int sel = static_cast<int>(SendMessageA(g_app.hList, LB_GETCURSEL, 0, 0));
        if (sel < 0 || sel >= static_cast<int>(g_app.entries.size())) {
            SetStatus("Listeden bir kasa dosyasi sec.");
            return;
        }
        const std::string pass = GetPasswordInput();
        if (pass.empty()) {
            SetStatus("Dosyayi cozmek icin parola gir.");
            return;
        }

        ClearActiveViewer();

        const VaultEntry& entry = g_app.entries[sel];
        const fs::path vaultFile = g_app.storeDir / (entry.id + ".vault");
        std::vector<uint8_t> decrypted;

        if (!DecryptVaultToMemory(vaultFile, pass, decrypted)) {
            SetStatus("Parola yanlis veya dosya bozuk.");
            return;
        }

        const std::string ext = ToLowerExt(entry.originalName);
        if (IsImageExt(ext)) {
            g_app.imageBytes = std::move(decrypted);
            if (LoadImageFromMemory(g_app.imageBytes)) {
                g_app.viewMode = ViewMode::Image;
                UpdateVideoControlsVisibility();
                SetStatus("Gorsel RAM uzerinden acildi: " + entry.originalName);
                InvalidateRect(g_app.hWnd, nullptr, TRUE);
            }
            else {
                ClearActiveViewer();
                SetStatus("Gorsel bellekten cozuldu ancak bicimi okunamadi.");
            }
        }
        else if (IsMediaExt(ext)) {
            g_app.mediaMemoryBuf = std::move(decrypted);
            g_app.viewMode = ViewMode::MediaStream;
            ShowWindow(g_app.hTextView, SW_HIDE);
            UpdateVideoControlsVisibility();

            if (g_app.hWnd) {
                RECT cr{};
                GetClientRect(g_app.hWnd, &cr);
                LayoutControls(cr.right - cr.left, cr.bottom - cr.top);
                InvalidateRect(g_app.hWnd, nullptr, TRUE);
            }

            if (g_app.mediaPlayer.StartFromMemory(g_app.hWnd, g_app.mediaMemoryBuf)) {
                SetStatus("Medya akisi RAM'den baslatiliyor: " + entry.originalName);
            }
            else {
                SetStatus("Medya akisi baslatilamadi (format/codec desteklenmiyor olabilir).");
            }
        }
        else if (IsTextExt(ext)) {
            std::string fullText(reinterpret_cast<const char*>(decrypted.data()), decrypted.size());
            SecureZero(decrypted.data(), decrypted.size());

            bool loadedIntoLockedBuf = false;
            if (fullText.find(kDeepTxtHeader) != std::string::npos) {
                loadedIntoLockedBuf = ParseAndDecryptDeepTxt(fullText, pass, g_app.deepSecretBuf);
            }
            else {
                g_app.deepSecretBuf.Allocate(fullText.size() + 1);
                if (g_app.deepSecretBuf.data && g_app.deepSecretBuf.size > 0) {
                    if (!fullText.empty()) {
                        std::memcpy(g_app.deepSecretBuf.data, fullText.data(), fullText.size());
                    }
                    g_app.deepSecretBuf.data[g_app.deepSecretBuf.size - 1] = '\0';
                    loadedIntoLockedBuf = true;
                }
            }
            SecureZero(fullText.data(), fullText.size());

            if (loadedIntoLockedBuf) {
                g_app.viewMode = ViewMode::DeepTxt;
                g_app.deepRevealed = false;
                UpdateVideoControlsVisibility();
                ShowWindow(g_app.hTextView, SW_SHOW);
                SetWindowTextA(g_app.hTextView, "[Korumali TXT] Kilitli RAM tamponunda hazir. 'Goster/Gizle' ile ac.");
                SetStatus("TXT kaydi kilitli RAM tamponuna alindi: " + entry.originalName);
            }
            else {
                SetStatus("TXT icerigi cozulemedi.");
            }
        }
        else {
            g_app.viewMode = ViewMode::Text;
            UpdateVideoControlsVisibility();
            std::ostringstream oss;
            oss << "Dosya adi: " << entry.originalName << "\r\n"
                << "Cozulen boyut: " << decrypted.size() << " bayt\r\n";
            SecureZero(decrypted.data(), decrypted.size());
            ShowWindow(g_app.hTextView, SW_SHOW);
            SetWindowTextA(g_app.hTextView, oss.str().c_str());
            SetStatus("Dosya RAM'de dogrulandi.");
        }
    }

    

    void DrawImageViewer(HDC hdc, const RECT& area) {
        if (!g_app.gdiImage) return;
        Graphics graphics(hdc);
        graphics.SetInterpolationMode(InterpolationModeHighQualityBicubic);

        const UINT imgW = g_app.gdiImage->GetWidth();
        const UINT imgH = g_app.gdiImage->GetHeight();
        const int boxW = (1 > static_cast<int>(area.right - area.left)) ? 1 : static_cast<int>(area.right - area.left);
        const int boxH = (1 > static_cast<int>(area.bottom - area.top)) ? 1 : static_cast<int>(area.bottom - area.top);
        if (imgW == 0 || imgH == 0) return;

        const double scaleX = static_cast<double>(boxW) / static_cast<double>(imgW);
        const double scaleY = static_cast<double>(boxH) / static_cast<double>(imgH);
        const double scale = (scaleX < scaleY) ? scaleX : scaleY;

        const int drawW = (1 > static_cast<int>(imgW * scale)) ? 1 : static_cast<int>(imgW * scale);
        const int drawH = (1 > static_cast<int>(imgH * scale)) ? 1 : static_cast<int>(imgH * scale);
        const int drawX = area.left + (boxW - drawW) / 2;
        const int drawY = area.top + (boxH - drawH) / 2;

        graphics.DrawImage(g_app.gdiImage, drawX, drawY, drawW, drawH);
    }

    LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        switch (msg) {

        case WM_GETMINMAXINFO: {
            MINMAXINFO* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            mmi->ptMinTrackSize.x = 820;
            mmi->ptMinTrackSize.y = 480;
            return 0;
        }

        case WM_CREATE: {
            InitCommonControls();

            g_app.hBrandTitle = CreateWindowA(
                "STATIC", "ColdVault v0.1",
                WS_CHILD | SS_CENTER,
                0, 0, 260, 34, hWnd, nullptr, nullptr, nullptr
            );
            HFONT hTitleFont = CreateFontA(
                26, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI"
            );
            if (hTitleFont && g_app.hBrandTitle) {
                SendMessageA(g_app.hBrandTitle, WM_SETFONT, reinterpret_cast<WPARAM>(hTitleFont), TRUE);
            }

            g_app.hPassLabel = CreateWindowA("STATIC", "Parola:", WS_CHILD | WS_VISIBLE, 14, 15, 48, 22, hWnd, nullptr, nullptr, nullptr);
            g_app.hPassEdit = CreateWindowA(
                "EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD,
                64, 14, 135, 24, hWnd, reinterpret_cast<HMENU>(IDC_PASS_EDIT), nullptr, nullptr
            );

            g_app.hBtnUnlock = CreateWindowA("BUTTON", "Kilidi Ac", WS_CHILD | WS_VISIBLE, 205, 13, 76, 26, hWnd, reinterpret_cast<HMENU>(IDC_UNLOCK_VAULT), nullptr, nullptr);
            g_app.hBtnLock = CreateWindowA("BUTTON", "Kilitle", WS_CHILD | WS_VISIBLE, 286, 13, 68, 26, hWnd, reinterpret_cast<HMENU>(IDC_LOCK_VAULT), nullptr, nullptr);
            g_app.hBtnAddFile = CreateWindowA("BUTTON", "Dosya Ekle", WS_CHILD | WS_VISIBLE, 359, 13, 88, 26, hWnd, reinterpret_cast<HMENU>(IDC_ADD_FILE), nullptr, nullptr);
            g_app.hBtnOpenSel = CreateWindowA("BUTTON", "Kasada Ac", WS_CHILD | WS_VISIBLE, 452, 13, 84, 26, hWnd, reinterpret_cast<HMENU>(IDC_OPEN_SEL), nullptr, nullptr);
            g_app.hBtnCreateDeep = CreateWindowA("BUTTON", "DeepTxt Yaz", WS_CHILD | WS_VISIBLE, 541, 13, 96, 26, hWnd, reinterpret_cast<HMENU>(IDC_CREATE_DEEPTXT), nullptr, nullptr);
            g_app.hBtnToggleReveal = CreateWindowA("BUTTON", "Goster/Gizle", WS_CHILD | WS_VISIBLE, 642, 13, 92, 26, hWnd, reinterpret_cast<HMENU>(IDC_TOGGLE_REVEAL), nullptr, nullptr);
            g_app.hBtnSaveText = CreateWindowA("BUTTON", "Kaydet", WS_CHILD | WS_VISIBLE, 739, 13, 68, 26, hWnd, reinterpret_cast<HMENU>(IDC_SAVE_TEXT), nullptr, nullptr);
            g_app.hBtnClearView = CreateWindowA("BUTTON", "Temizle", WS_CHILD | WS_VISIBLE, 812, 13, 72, 26, hWnd, reinterpret_cast<HMENU>(IDC_CLEAR_VIEW), nullptr, nullptr);
            g_app.hBtnAbout = CreateWindowA("BUTTON", "Hakkinda", WS_CHILD | WS_VISIBLE, 889, 13, 82, 26, hWnd, reinterpret_cast<HMENU>(IDC_ABOUT_BTN), nullptr, nullptr);

            g_app.hList = CreateWindowA(
                "LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
                14, 50, 284, 420, hWnd, reinterpret_cast<HMENU>(IDC_FILE_LIST), nullptr, nullptr
            );

            g_app.hTextView = CreateWindowA(
                "EDIT", "", WS_CHILD | WS_BORDER | ES_MULTILINE | WS_VSCROLL | ES_AUTOVSCROLL,
                312, 50, 647, 415, hWnd, reinterpret_cast<HMENU>(IDC_TEXT_VIEW), nullptr, nullptr
            );
            ShowWindow(g_app.hTextView, SW_HIDE);

            g_app.hBtnSeekBack = CreateWindowA("BUTTON", "<< 5sn", WS_CHILD, 312, 471, 68, 24, hWnd, reinterpret_cast<HMENU>(IDC_SEEK_BACK), nullptr, nullptr);
            g_app.hBtnTogglePause = CreateWindowA("BUTTON", "Duraklat/Devam", WS_CHILD, 386, 471, 106, 24, hWnd, reinterpret_cast<HMENU>(IDC_TOGGLE_PAUSE), nullptr, nullptr);
            g_app.hBtnSeekFwd = CreateWindowA("BUTTON", "5sn >>", WS_CHILD, 498, 471, 68, 24, hWnd, reinterpret_cast<HMENU>(IDC_SEEK_FWD), nullptr, nullptr);

            g_app.hSeekSlider = CreateWindowA(
                TRACKBAR_CLASSA, "",
                WS_CHILD | TBS_HORZ | TBS_NOTICKS,
                574, 470, 385, 26, hWnd, reinterpret_cast<HMENU>(IDC_SEEK_SLIDER), nullptr, nullptr
            );
            SendMessageA(g_app.hSeekSlider, TBM_SETRANGE, TRUE, MAKELONG(0, 1000));

            g_app.hStatus = CreateWindowA(
                "STATIC", "ColdVault v0.1 Kilitli: Sifre girip kasayi ac.",
                WS_CHILD | WS_VISIBLE, 14, 505, 950, 22, hWnd, nullptr, nullptr, nullptr
            );

            UpdateVaultControlsVisibility();
            RefreshListBox();

            RECT cr{};
            GetClientRect(hWnd, &cr);
            LayoutControls(cr.right - cr.left, cr.bottom - cr.top);

            SetTimer(hWnd, TIMER_MEDIA_REFRESH, 33, nullptr);
            return 0;
        }

        case WM_SIZE: {
            const int w = LOWORD(lParam);
            const int h = HIWORD(lParam);
            LayoutControls(w, h);
            InvalidateRect(hWnd, nullptr, TRUE);
            return 0;
        }

        case WM_HSCROLL: {
            if (reinterpret_cast<HWND>(lParam) == g_app.hSeekSlider &&
                g_app.isUnlocked && g_app.viewMode == ViewMode::MediaStream) {
                const UINT code = LOWORD(wParam);
                const int pos = static_cast<int>(SendMessageA(g_app.hSeekSlider, TBM_GETPOS, 0, 0));
                const double dur = g_app.mediaPlayer.GetDurationSec();

                if (code == TB_THUMBTRACK) {
                    g_app.userScrubbing = true;
                }
                else if (code == TB_THUMBPOSITION || code == TB_ENDTRACK) {
                    g_app.userScrubbing = false;
                    if (dur > 0.0) {
                        const double targetSec = (static_cast<double>(pos) / 1000.0) * dur;
                        g_app.mediaPlayer.SeekToSeconds(targetSec);
                        g_app.mediaPlayer.lastSeekTime = static_cast<double>(GetTickCount64()) / 1000.0;
                        g_app.mediaPlayer.hasRenderedFrame = false;
                    }
                }
            }
            return 0;
        }

        case WM_COMMAND: {
            const int id = LOWORD(wParam);
            if (id == IDC_UNLOCK_VAULT) OnUnlockVault();
            else if (id == IDC_LOCK_VAULT) OnLockVault();
            else if (id == IDC_ADD_FILE) OnAddFile();
            else if (id == IDC_OPEN_SEL) OnOpenSelected();
            else if (id == IDC_CREATE_DEEPTXT) OnCreateDeepTxt();
            else if (id == IDC_TOGGLE_REVEAL) OnToggleDeepReveal();
            else if (id == IDC_SAVE_TEXT) OnSaveVaultText();
            else if (id == IDC_ABOUT_BTN) OnShowAbout();
            else if (id == IDC_CLEAR_VIEW) {
                ClearActiveViewer();
                SetStatus("Bellekteki goruntuleyici temizlendi.");
            }
            else if (id == IDC_TOGGLE_PAUSE) {
                if (g_app.isUnlocked && g_app.viewMode == ViewMode::MediaStream) {
                    g_app.mediaPlayer.TogglePause();
                    SetStatus("Oynatma durumu degistirildi.");
                }
            }
            else if (id == IDC_SEEK_BACK) {
                if (g_app.isUnlocked && g_app.viewMode == ViewMode::MediaStream) {
                    g_app.mediaPlayer.SeekRelative(-5.0);
                    SetStatus("5 saniye geri sarildi.");
                }
            }
            else if (id == IDC_SEEK_FWD) {
                if (g_app.isUnlocked && g_app.viewMode == ViewMode::MediaStream) {
                    g_app.mediaPlayer.SeekRelative(5.0);
                    SetStatus("5 saniye ileri sarildi.");
                }
            }
            return 0;
        }

        case WM_APP_MEDIA_EVENT: {
            if (!g_app.mediaPlayer.lastEventMsg.empty()) {
                SetStatus(g_app.mediaPlayer.lastEventMsg);
            }
            if (g_app.isUnlocked && g_app.viewMode == ViewMode::MediaStream) {
                RECT cr{};
                GetClientRect(hWnd, &cr);
                RECT viewArea = GetViewerRect(cr.right - cr.left, cr.bottom - cr.top);
                InvalidateRect(hWnd, &viewArea, FALSE);
            }
            return 0;
        }

        case WM_TIMER: {
            if (wParam == TIMER_MEDIA_REFRESH && g_app.isUnlocked && g_app.viewMode == ViewMode::MediaStream) {
                RECT cr{};
                GetClientRect(hWnd, &cr);
                RECT viewArea = GetViewerRect(cr.right - cr.left, cr.bottom - cr.top);

                g_app.mediaPlayer.RenderFrameToDc(nullptr, viewArea);
                if (g_app.mediaPlayer.frameUpdatedThisTick) {
                    InvalidateRect(hWnd, &viewArea, FALSE);
                }
            }
            return 0;
        }

        case WM_ACTIVATE: {
            if (LOWORD(wParam) == WA_INACTIVE && g_app.viewMode == ViewMode::DeepTxt && g_app.deepRevealed) {
                g_app.deepRevealed = false;
                SetWindowTextA(g_app.hTextView, "[GIZLI] Pencere arka plana alindigi icin gizlendi.");
                SetStatus("Guvenlik: Pencere arka plana alindigi icin korumali TXT gizlendi.");
            }
            return 0;
        }

        case WM_ERASEBKGND:
            if (g_app.isUnlocked && g_app.viewMode == ViewMode::MediaStream) {
                return TRUE;
            }
            break;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hWnd, &ps);
            RECT cr{};
            GetClientRect(hWnd, &cr);
            if (g_app.isUnlocked) {
                RECT viewArea = GetViewerRect(cr.right - cr.left, cr.bottom - cr.top);
                if (g_app.viewMode == ViewMode::Image) {
                    DrawImageViewer(hdc, viewArea);
                }
                else if (g_app.viewMode == ViewMode::MediaStream) {
                    int savedDc = SaveDC(hdc);
                    IntersectClipRect(hdc, viewArea.left, viewArea.top, viewArea.right, viewArea.bottom);
                    g_app.mediaPlayer.RenderFrameToDc(hdc, viewArea);
                    RestoreDC(hdc, savedDc);
                }
            }
            EndPaint(hWnd, &ps);
            return 0;
        }

        case WM_DESTROY:
            KillTimer(hWnd, TIMER_MEDIA_REFRESH);
            OnLockVault();
            PostQuitMessage(0);
            return 0;
        }

        return DefWindowProcA(hWnd, msg, wParam, lParam);
    }

} // namespace

int WINAPI WinMain(
    _In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE hPrevInstance,
    _In_ LPSTR lpCmdLine,
    _In_ int nShowCmd
) {
    UNREFERENCED_PARAMETER(hPrevInstance);
    UNREFERENCED_PARAMETER(lpCmdLine);

    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {
        return 1;
    }

    g_app.mfStarted = SUCCEEDED(MFStartup(MF_VERSION, MFSTARTUP_LITE));

    GdiplusStartupInput gdiplusStartupInput;
    if (GdiplusStartup(&g_app.gdiplusToken, &gdiplusStartupInput, nullptr) != Ok) {
        if (g_app.mfStarted) MFShutdown();
        CoUninitialize();
        return 1;
    }

    g_app.storeDir = fs::current_path() / "vault_store";
    g_app.indexPath = g_app.storeDir / "vault_files.db";
    g_app.lockPath = g_app.storeDir / "vault.lock";
    std::error_code ec;
    fs::create_directories(g_app.storeDir, ec);

    HICON hIcon = LoadIconA(hInstance, MAKEINTRESOURCEA(IDI_APP_ICON_RES));
    if (!hIcon) {
        hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    }

    WNDCLASSA wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hIcon = hIcon;
    wc.lpszClassName = "ColdVaultGuiClass";
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);

    RegisterClassA(&wc);

    g_app.hWnd = CreateWindowA(
        "ColdVaultGuiClass",
        "ColdVault v0.1",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1005, 580,
        nullptr, nullptr, hInstance, nullptr
    );

    if (hIcon && g_app.hWnd) {
        SendMessageA(g_app.hWnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(hIcon));
        SendMessageA(g_app.hWnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(hIcon));
    }

    ShowWindow(g_app.hWnd, nShowCmd);
    UpdateWindow(g_app.hWnd);

    MSG msg{};
    while (GetMessageA(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    GdiplusShutdown(g_app.gdiplusToken);
    if (g_app.mfStarted) {
        MFShutdown();
    }
    CoUninitialize();
    return static_cast<int>(msg.wParam);
}
