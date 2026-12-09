// Engine/UsbEngine.Security.cs - AES-256 Config Export/Import, Malware Shield, Anti-BadUSB, OTP, Quarantine & Idle Lock
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Daysproject.USBLock
{
    internal sealed partial class UsbEngine
    {
        // ---------------- CONFIG EXPORT / IMPORT (AES-256) & CSV LOG EXPORT ----------------

        private static byte[] GetConfigKeyBytes()
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(Encoding.UTF8.GetBytes(ConfigCipherSecret));
            }
        }

        private static byte[] GetConfigMacKeyBytes()
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(Encoding.UTF8.GetBytes("DPUL3_CFG_MAC_KEY:" + ConfigCipherSecret));
            }
        }

        private static void DerivePassphraseConfigKeys(string passphrase, byte[] salt16, out byte[] encKey32, out byte[] macKey32)
        {
            byte[] master;
            using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(passphrase ?? string.Empty, salt16, 100000))
            {
                master = kdf.GetBytes(64);
            }
            encKey32 = new byte[32];
            macKey32 = new byte[32];
            Buffer.BlockCopy(master, 0, encKey32, 0, 32);
            Buffer.BlockCopy(master, 32, macKey32, 0, 32);
        }

        public static bool IsConfigFilePasswordProtected(string filePath)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return false;
                // V17-M3: Guard UI-thread header probe with reparse check, 8 MB cap, and 64-byte bounded read (never File.ReadAllText!)
                if (NativeWin32.IsPathOrAncestorReparsePoint(filePath, null, true)) return false;
                long len = new FileInfo(filePath).Length;
                if (len <= 0 || len > 8 * 1024 * 1024) return false;
                byte[] buf = new byte[64];
                int n = 0;
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    n = fs.Read(buf, 0, buf.Length);
                }
                if (n <= 0) return false;
                string head = Encoding.ASCII.GetString(buf, 0, n).TrimStart();
                return head.StartsWith("DPUL3:P3:", StringComparison.Ordinal);
            }
            catch { return false; }
        }

        public void ExportConfigFile(string filePath)
        {
            ExportConfigFileCore(filePath, false, null);
        }

        public void ExportConfigFile(string filePath, string passphrase)
        {
            ExportConfigFileCore(filePath, false, passphrase);
        }

        public void ExportAgentConfigFile(string filePath)
        {
            ExportConfigFileCore(filePath, true, null);
        }

        public void ExportAgentConfigFile(string filePath, string passphrase)
        {
            ExportConfigFileCore(filePath, true, passphrase);
        }

        internal static string EncryptBundleJsonForTest(string rawJson)
        {
            byte[] plain = Encoding.UTF8.GetBytes(rawJson);
            byte[] encKey = GetConfigKeyBytes();
            byte[] macKey = GetConfigMacKeyBytes();
            using (AesManaged aes = new AesManaged())
            {
                aes.KeySize = 256;
                aes.Key = encKey;
                aes.GenerateIV();
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                byte[] payloadPart;
                using (MemoryStream ms = new MemoryStream())
                {
                    ms.Write(aes.IV, 0, 16);
                    using (CryptoStream cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        cs.Write(plain, 0, plain.Length);
                        cs.FlushFinalBlock();
                    }
                    payloadPart = ms.ToArray();
                }
                byte[] mac;
                using (HMACSHA256 hmac = new HMACSHA256(macKey)) { mac = hmac.ComputeHash(payloadPart); }
                byte[] combined = new byte[payloadPart.Length + mac.Length];
                Buffer.BlockCopy(payloadPart, 0, combined, 0, payloadPart.Length);
                Buffer.BlockCopy(mac, 0, combined, payloadPart.Length, mac.Length);
                return "DPUL3:M2:" + Convert.ToBase64String(combined);
            }
        }

        private void ExportConfigFileCore(string filePath, bool forFleetAgent, string passphrase)
        {
            if (NativeWin32.IsPathOrAncestorReparsePoint(filePath, null, true))
            {
                throw new InvalidOperationException("Jalur ekspor konfigurasi tidak aman (terdeteksi symlink/junction).");
            }
            _gate.Wait();
            try
            {
                bool secReadErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out secReadErr);
                if (secReadErr)
                {
                    throw new InvalidOperationException("Gagal membaca konfigurasi lokal; ekspor dibatalkan.");
                }
                EnsureNotServerManagedAgentInternal(cfg, forFleetAgent ? "Ekspor Konfigurasi Klien (.usblock)" : "Ekspor Pengaturan (.usblock)");
                cfg["TimedUnlockActive"] = false;
                cfg["TimedUnlockUntilTicks"] = "0";
                cfg["MasterKeyUnlockActive"] = false;
                cfg["MasterKeyArmedOnRemove"] = false;
                cfg["ScheduleLastSlot"] = "";
                cfg["PowerScheduleLastRunKey"] = "";
                cfg["MsgScheduleLastRunKey"] = "";
                cfg["WakeScheduleLastRunKey"] = "";
                List<string> allExportWakeKeys = new List<string>();
                foreach (string wk in cfg.Keys)
                {
                    if (wk != null && wk.StartsWith("WakeScheduleLastRunKey_", StringComparison.OrdinalIgnoreCase))
                    {
                        allExportWakeKeys.Add(wk);
                    }
                }
                for (int wi = 0; wi < allExportWakeKeys.Count; wi++) cfg.Remove(allExportWakeKeys[wi]);
                cfg["PinFailedStreak"] = 0;
                cfg["PinLockoutUntilTicks"] = "0";
                cfg["RecoveryFailedStreak"] = 0;
                cfg["RecoveryLockoutUntilTicks"] = "0";
                cfg["PendingUsbApprovals"] = new List<object>();
                cfg["UsedOtpTokens"] = "";
                cfg["TelegramLastUpdateId"] = "0";
                // Never export this PC's unique hardware identity or enrollment approval to another PC
                cfg["DeviceUniqueId"] = "";
                cfg["DeviceHardwareHash"] = "";
                cfg["EnrollmentStatus"] = "Pending";
                cfg["EnrollmentSeal"] = "";
                cfg["EnrollmentNonce"] = "";
                // V19-M4: Scrub host-specific runtime state from ALL .usblock backups (not only Agent bundles)
                cfg["LastBootSignature"] = "";
                cfg["GuardHeartbeatRunning"] = false;
                cfg["GuardHeartbeatBootSig"] = "";
                cfg["FleetIdentPushPending"] = false;
                cfg["AntiUnplugBaseline"] = new List<object>();

                List<Dictionary<string, object>> exportWl = LoadWhitelistRaw();
                List<Dictionary<string, object>> exportBl = LoadBlacklistRaw();

                if (forFleetAgent)
                {
                    int hubPort = 47821;
                    int.TryParse(GetStr(cfg, "FleetHubPort", "47821"), out hubPort);
                    if (hubPort < 1024 || hubPort > 65535) hubPort = 47821;
                    string key = GetStr(cfg, "FleetSecretKey", "").Trim();
                    if (string.IsNullOrEmpty(key))
                    {
                        key = FleetCrypto.GenerateSecretKey();
                        Dictionary<string, object> liveCfg = LoadSecurityConfig();
                        liveCfg["FleetSecretKey"] = key;
                        SaveSecurityConfig(liveCfg);
                    }

                    Dictionary<string, object> cpSec;
                    List<Dictionary<string, object>> cpWl, cpBl;
                    string cpUpd;
                    Dictionary<string, GroupPolicyRawBundle> cpGrpDummy;
                    bool cpLoadFailed;
                    LoadClientPolicyBundleWithGroupsInternal(out cpSec, out cpWl, out cpBl, out cpUpd, out cpGrpDummy, out cpLoadFailed);
                    if (cpLoadFailed)
                    {
                        throw new InvalidOperationException("File kebijakan klien sedang rusak/tidak dapat dibaca; ekspor dibatalkan.");
                    }

                    for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
                    {
                        string k = SharedPolicySecurityKeys[i];
                        if (cpSec.ContainsKey(k) && cpSec[k] != null)
                        {
                            cfg[k] = cpSec[k];
                        }
                    }
                    exportWl = cpWl;
                    exportBl = cpBl;

                    cfg["FleetRole"] = "Agent";
                    cfg["FleetHubUrl"] = string.Format("http://{0}:{1}", FleetCrypto.DetectPreferredLanIp(), hubPort);
                    cfg["FleetSecretKey"] = key;
                    cfg["PcAlias"] = "";
                    cfg["PcGroupName"] = "";
                    cfg["LocalWakeScheduleEnabled"] = false;
                    cfg["LocalWakeScheduleDays"] = "1,2,3,4,5";
                    cfg["LocalWakeScheduleTime"] = "07:25";
                    cfg["PowerScheduleLastRunKey"] = "";
                    cfg["MsgScheduleLastRunKey"] = "";
                    cfg["WakeScheduleLastRunKey"] = "";
                    List<string> wakeKeysToRemove = new List<string>();
                    foreach (string wk in cfg.Keys)
                    {
                        if (wk != null && wk.StartsWith("WakeScheduleLastRunKey_", StringComparison.OrdinalIgnoreCase))
                        {
                            wakeKeysToRemove.Add(wk);
                        }
                    }
                    for (int wi = 0; wi < wakeKeysToRemove.Count; wi++) cfg.Remove(wakeKeysToRemove[wi]);
                    cfg["TelegramBotToken"] = "";
                    cfg["TelegramChatId"] = "";
                    cfg["TelegramAdminIds"] = "";
                    cfg["WebhookUrl"] = "";
                    cfg["FleetIdentPushPending"] = false;
                    cfg["TelegramRemoteEnabled"] = true;
                    cfg["NotifyEnabled"] = true;
                    // Never export PC Server's physical mouse/keyboard Anti-Unplug baseline, boot sig, live USB lock mode, or stale policy hash to Client PCs
                    cfg["AntiUnplugBaseline"] = new List<object>();
                    cfg["HubPolicyAppliedHash"] = "";
                    cfg["HubPolicySyncedAt"] = "";
                    cfg["HubInitialDefaultModeApplied"] = false;
                    cfg["GuardHeartbeatRunning"] = false;
                    cfg["GuardHeartbeatBootSig"] = "";
                    cfg["AgentBundlePreserveMode"] = true;
                    // V12-H9: Do not leak fleet-wide OtpSecret in static-key DPUL3:M2 Agent deployment files; Approved Agents receive it via authenticated Hub sync
                    if (string.IsNullOrEmpty(passphrase))
                    {
                        cfg["OtpSecret"] = "";
                    }
                }

                Dictionary<string, object> cpSecExpForBundle = null;
                Dictionary<string, object> cpBundleReady = null;
                if (!forFleetAgent && NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Coordinator")
                {
                    List<Dictionary<string, object>> cpWlExp, cpBlExp;
                    string cpUpdExp;
                    Dictionary<string, GroupPolicyRawBundle> cpGroupsExp;
                    bool cpExpLoadFailed;
                    LoadClientPolicyBundleWithGroupsInternal(out cpSecExpForBundle, out cpWlExp, out cpBlExp, out cpUpdExp, out cpGroupsExp, out cpExpLoadFailed);
                    if (cpExpLoadFailed)
                    {
                        throw new InvalidOperationException("File kebijakan klien sedang rusak/tidak dapat dibaca; ekspor cadangan dibatalkan.");
                    }
                    cpBundleReady = new Dictionary<string, object>();
                    cpBundleReady["BootNotifyDefaultMigrated"] = true;
                    cpBundleReady["Security"] = cpSecExpForBundle;
                    cpBundleReady["Whitelist"] = cpWlExp;
                    cpBundleReady["Blacklist"] = cpBlExp;
                    if (cpGroupsExp.Count > 0)
                    {
                        cpBundleReady["Groups"] = SerializeGroupBundlesToRawDict(cpGroupsExp);
                    }
                }

                // TG-H6: Full backup containing secrets MUST be passphrase-encrypted (DPUL3:P3), never static-key DPUL3:M2!
                if (!forFleetAgent && string.IsNullOrEmpty(passphrase))
                {
                    if (ContainsExportableSecrets(cfg, cpSecExpForBundle))
                    {
                        throw new InvalidOperationException("Ekspor cadangan yang berisi Token Bot Telegram, Webhook, Kunci LAN, atau PIN/OTP aktif wajib dilindungi kata sandi.");
                    }
                    // Scrub even unused auto-generated OtpSecret from static-key DPUL3:M2 exports
                    cfg["OtpSecret"] = "";
                    if (cpSecExpForBundle != null) cpSecExpForBundle["OtpSecret"] = "";
                }

                Dictionary<string, object> bundle = new Dictionary<string, object>();
                bundle["Format"] = "DaysprojectUSBLock_v3";
                bundle["ExportedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                bundle["Security"] = cfg;
                bundle["Whitelist"] = exportWl;
                bundle["Blacklist"] = exportBl;
                if (cpBundleReady != null)
                {
                    bundle["ClientPolicy"] = cpBundleReady;
                }

                byte[] plain = Encoding.UTF8.GetBytes(_json.Serialize(bundle));
                bool usePass = !string.IsNullOrEmpty(passphrase);
                byte[] salt16 = null;
                byte[] encKey;
                byte[] macKey;
                if (usePass)
                {
                    salt16 = new byte[16];
                    using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider()) { rng.GetBytes(salt16); }
                    DerivePassphraseConfigKeys(passphrase, salt16, out encKey, out macKey);
                }
                else
                {
                    encKey = GetConfigKeyBytes();
                    macKey = GetConfigMacKeyBytes();
                }

                using (AesManaged aes = new AesManaged())
                {
                    aes.KeySize = 256;
                    aes.Key = encKey;
                    aes.GenerateIV();
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    byte[] payloadPart;
                    using (MemoryStream ms = new MemoryStream())
                    {
                        if (usePass) ms.Write(salt16, 0, 16);
                        ms.Write(aes.IV, 0, 16);
                        using (CryptoStream cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                        {
                            cs.Write(plain, 0, plain.Length);
                            cs.FlushFinalBlock();
                        }
                        payloadPart = ms.ToArray();
                    }
                    // Encrypt-then-MAC: append HMAC-SHA256([Salt ||] IV || Ciphertext) verified before decryption
                    byte[] mac;
                    using (HMACSHA256 hmac = new HMACSHA256(macKey))
                    {
                        mac = hmac.ComputeHash(payloadPart);
                    }
                    byte[] combined = new byte[payloadPart.Length + mac.Length];
                    Buffer.BlockCopy(payloadPart, 0, combined, 0, payloadPart.Length);
                    Buffer.BlockCopy(mac, 0, combined, payloadPart.Length, mac.Length);
                    string encoded = (usePass ? "DPUL3:P3:" : "DPUL3:M2:") + Convert.ToBase64String(combined);
                    // V21-H15: Handle-verified write rejects NTFS hard-link / junction TOCTOU overwrites!
                    string expWriteErr;
                    if (!NativeWin32.SafeWriteAllTextNoReparseOrHardLink(filePath, encoded, Encoding.ASCII, out expWriteErr))
                    {
                        throw new IOException("Gagal menulis file ekspor: " + expWriteErr);
                    }
                }
                WriteLog("CONFIG_EXPORT", (forFleetAgent ? "File konfigurasi Klien (tanpa Token Bot) diekspor ke " : "Konfigurasi diekspor ke ") + Path.GetFileName(filePath));
            }
            finally { _gate.Release(); }
        }

        private static bool ContainsExportableSecrets(Dictionary<string, object> cfg, Dictionary<string, object> cpSec)
        {
            if (cfg != null)
            {
                if (!string.IsNullOrEmpty(NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", "")))) return true;
                if (!string.IsNullOrEmpty(GetStr(cfg, "WebhookUrl", "").Trim())) return true;
                if (!string.IsNullOrEmpty(GetStr(cfg, "FleetSecretKey", "").Trim())) return true;
                if (GetBool(cfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cfg, "OtpSecret", "").Trim())) return true;
            }
            if (cpSec != null)
            {
                if (GetBool(cpSec, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cpSec, "OtpSecret", "").Trim())) return true;
            }
            return false;
        }

        public bool HasExportableSecrets()
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            Dictionary<string, object> cpSec = null;
            if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Coordinator")
            {
                try
                {
                    List<Dictionary<string, object>> dw, db;
                    string du;
                    Dictionary<string, GroupPolicyRawBundle> dg;
                    bool dlf;
                    LoadClientPolicyBundleWithGroupsInternal(out cpSec, out dw, out db, out du, out dg, out dlf);
                }
                catch { }
            }
            return ContainsExportableSecrets(cfg, cpSec);
        }

        public void ImportConfigFile(string filePath)
        {
            ImportConfigFile(filePath, null);
        }

        public void ImportConfigFile(string filePath, string passphrase)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) throw new FileNotFoundException("File konfigurasi tidak ditemukan.", filePath);
            if (NativeWin32.IsPathOrAncestorReparsePoint(filePath, null, true))
            {
                throw new InvalidOperationException("Jalur file konfigurasi tidak aman (terdeteksi symlink/junction).");
            }
            long fileLen = 0;
            try { fileLen = new FileInfo(filePath).Length; } catch { }
            if (fileLen <= 0 || fileLen > 8 * 1024 * 1024)
            {
                throw new InvalidDataException("Ukuran file konfigurasi tidak valid atau melebihi batas 8 MB.");
            }
            string rawText = File.ReadAllText(filePath, Encoding.ASCII).Trim();
            ApplyEncryptedConfigPayload(rawText, passphrase);
            WriteLog("CONFIG_IMPORT", "Konfigurasi diimpor dari " + Path.GetFileName(filePath));
        }

        private void ApplyEncryptedConfigPayload(string rawText)
        {
            ApplyEncryptedConfigPayload(rawText, null);
        }

        private void ApplyEncryptedConfigPayload(string rawText, string passphrase)
        {
            if (_uninstalled) return;
            string tr = (rawText ?? string.Empty).Trim();
            byte[] ivAndCipher;
            byte[] decKey;
            if (tr.StartsWith("DPUL3:P3:", StringComparison.Ordinal))
            {
                if (string.IsNullOrEmpty(passphrase))
                {
                    throw new InvalidDataException("File cadangan ini dilindungi sandi. Masukkan sandi cadangan untuk mengimpor.");
                }
                byte[] combined = Convert.FromBase64String(tr.Substring(9));
                if (combined.Length <= 64) throw new InvalidDataException("File konfigurasi rusak.");
                int dataLen = combined.Length - 32;
                byte[] dataPart = new byte[dataLen];
                Buffer.BlockCopy(combined, 0, dataPart, 0, dataLen);
                byte[] salt16 = new byte[16];
                Buffer.BlockCopy(dataPart, 0, salt16, 0, 16);
                byte[] macKey;
                DerivePassphraseConfigKeys(passphrase, salt16, out decKey, out macKey);
                byte[] expectedMac;
                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    expectedMac = hmac.ComputeHash(dataPart);
                }
                if (!FleetCrypto.ConstantTimeEqualsBytes(combined, dataLen, expectedMac, 0, 32))
                {
                    throw new InvalidDataException("Sandi cadangan salah atau file konfigurasi telah dimodifikasi.");
                }
                ivAndCipher = new byte[dataLen - 16];
                Buffer.BlockCopy(dataPart, 16, ivAndCipher, 0, ivAndCipher.Length);
            }
            else if (tr.StartsWith("DPUL3:M2:", StringComparison.Ordinal))
            {
                // V19-M4: Reject un-passphrased DPUL3:M2 downgrade when caller explicitly supplied a passphrase
                if (!string.IsNullOrEmpty(passphrase))
                {
                    throw new InvalidDataException("File cadangan ini tidak dilindungi sandi (format DPUL3:M2), sedangkan sandi diberikan.");
                }
                byte[] combined = Convert.FromBase64String(tr.Substring(9));
                if (combined.Length <= 48) throw new InvalidDataException("File konfigurasi rusak.");
                int ctLen = combined.Length - 32;
                byte[] dataPart = new byte[ctLen];
                Buffer.BlockCopy(combined, 0, dataPart, 0, ctLen);
                byte[] expectedMac;
                using (HMACSHA256 hmac = new HMACSHA256(GetConfigMacKeyBytes()))
                {
                    expectedMac = hmac.ComputeHash(dataPart);
                }
                if (!FleetCrypto.ConstantTimeEqualsBytes(combined, ctLen, expectedMac, 0, 32))
                {
                    throw new InvalidDataException("Integritas file konfigurasi tidak valid (file rusak atau dimodifikasi).");
                }
                decKey = GetConfigKeyBytes();
                ivAndCipher = dataPart;
            }
            else
            {
                // Reject unauthenticated legacy DPUL3: format unconditionally to prevent tamper/downgrade bypass
                throw new InvalidDataException("Format file konfigurasi tidak dikenali atau sudah usang tanpa tanda tangan integritas.");
            }

            string jsonStr;
            using (AesManaged aes = new AesManaged())
            {
                aes.KeySize = 256;
                aes.Key = decKey;
                byte[] iv = new byte[16];
                Buffer.BlockCopy(ivAndCipher, 0, iv, 0, 16);
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using (MemoryStream ms = new MemoryStream(ivAndCipher, 16, ivAndCipher.Length - 16))
                using (CryptoStream cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
                using (StreamReader sr = new StreamReader(cs, Encoding.UTF8))
                {
                    jsonStr = sr.ReadToEnd();
                }
            }

            Dictionary<string, object> bundle = _json.Deserialize<Dictionary<string, object>>(jsonStr);
            if (bundle == null || GetStr(bundle, "Format", "") != "DaysprojectUSBLock_v3")
            {
                throw new InvalidDataException("Isi file konfigurasi tidak valid.");
            }

            string importedMode = "Open";
            bool preserveLiveUsbMode = false;
            bool prevWasRoOrWp = false;
            bool lockReg = false, lockDev = false, lockTask = false, lockTerm = false, lockDp = false;
            bool shieldOn = false;
            string iSt = "Open", iMtp = "Open", iTet = "Open", iWifi = "Open", iCd = "Open", iPort = "Open";

            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                bool prevReadErr;
                Dictionary<string, object> prevCfg = LoadSecurityConfig(out prevReadErr);
                if (prevReadErr)
                {
                    throw new InvalidOperationException("Gagal membaca konfigurasi lokal; impor dibatalkan.");
                }
                prevWasRoOrWp = string.Equals(GetStr(prevCfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                                (GetRegDword(RegStoragePolPath, "WriteProtect", 0) == 1);
                string prevUsedOtp = GetStr(prevCfg, "UsedOtpTokens", "");
                string prevPowerLastRun = GetStr(prevCfg, "PowerScheduleLastRunKey", "");
                string prevMsgLastRun = GetStr(prevCfg, "MsgScheduleLastRunKey", "");
                string prevLastBootSig = GetStr(prevCfg, "LastBootSignature", "");
                bool prevGuardHbRun = GetBool(prevCfg, "GuardHeartbeatRunning", false);
                string prevGuardHbBootSig = GetStr(prevCfg, "GuardHeartbeatBootSig", "");
                string prevTgLastUpd = GetStr(prevCfg, "TelegramLastUpdateId", "0");
                string prevPcAlias = GetStr(prevCfg, "PcAlias", "");
                string prevDevId = GetLocalDeviceUniqueId();
                string curHw = ComputeLocalHardwareFingerprint();
                string prevEnrollStatus = GetStr(prevCfg, "EnrollmentStatus", "Pending");
                string prevEnrollSeal = GetStr(prevCfg, "EnrollmentSeal", "");
                string prevEnrollNonce = GetStr(prevCfg, "EnrollmentNonce", "");
                string prevRole = NormalizeFleetRole(GetStr(prevCfg, "FleetRole", "Standalone"));
                string prevHubUrl = GetStr(prevCfg, "FleetHubUrl", "");
                string prevFleetKey = GetStr(prevCfg, "FleetSecretKey", "").Trim();
                string prevTok = NormalizeTelegramBotToken(GetStr(prevCfg, "TelegramBotToken", ""));
                bool prevAgentApprovedOrSynced = (prevRole == "Agent") &&
                    (string.Equals(prevEnrollStatus, "Approved", StringComparison.OrdinalIgnoreCase) ||
                     !string.IsNullOrEmpty(GetStr(prevCfg, "HubPolicyAppliedHash", "")));
                List<Dictionary<string, object>> prevAntiUnplugBase = ReadAntiUnplugBaselineInternal(prevCfg);

                Dictionary<string, object> secPreview = bundle.ContainsKey("Security") ? (bundle["Security"] as Dictionary<string, object>) : null;
                string bundleRole = secPreview != null ? NormalizeFleetRole(GetStr(secPreview, "FleetRole", "Standalone")) : "Standalone";
                if (prevRole == "Agent")
                {
                    bool prevPinCfg = GetBool(prevCfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(prevCfg, "PinHash", ""));
                    if (!_portable && !prevPinCfg)
                    {
                        throw new InvalidOperationException("PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengimpor konfigurasi lokal.");
                    }
                    if (bundleRole != "Agent")
                    {
                        EnsureNotServerManagedAgentInternal(prevCfg, "Impor Pengaturan (.usblock)");
                    }
                    string bundleFleetKey = secPreview != null ? GetStr(secPreview, "FleetSecretKey", "").Trim() : string.Empty;
                    if (string.IsNullOrEmpty(prevFleetKey) || !FleetCrypto.ConstantTimeEquals(prevFleetKey, bundleFleetKey))
                    {
                        throw new InvalidOperationException("File konfigurasi tidak cocok dengan Kunci Koneksi Server LAN yang mengelola PC Klien ini.");
                    }
                    // On an already-enrolled Agent, importing an Agent bundle must NEVER unlock existing live USB locks
                    preserveLiveUsbMode = true;
                }

                // V22-H2: Backfill legacy pre-v4.2.0 entries on an already-synced Agent before HubPolicyAppliedHash is cleared below
                if (prevAgentApprovedOrSynced)
                {
                    BackfillLegacyServerSourceOnSyncedAgentLocked(prevCfg);
                }

                // V12-H9 / V22-H2: Approved/synced Agents are governed exclusively by Hub policy sync; fresh Agent .usblock bundles stamp Source="Server"
                string importEntrySource = (bundleRole == "Agent") ? "Server" : "Local";
                if (!prevAgentApprovedOrSynced && bundle.ContainsKey("Whitelist") && bundle["Whitelist"] is IEnumerable)
                {
                    List<Dictionary<string, object>> newWl = new List<Dictionary<string, object>>();
                    foreach (object item in (IEnumerable)bundle["Whitelist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        Dictionary<string, object> cleanWl = SanitizeSyncedUsbPolicyEntry(d, true, true);
                        if (cleanWl != null)
                        {
                            cleanWl["Source"] = importEntrySource;
                            newWl.Add(cleanWl);
                        }
                    }
                    SaveWhitelistRaw(newWl);
                }

                if (!prevAgentApprovedOrSynced && bundle.ContainsKey("Blacklist") && bundle["Blacklist"] is IEnumerable)
                {
                    List<Dictionary<string, object>> newBl = new List<Dictionary<string, object>>();
                    foreach (object item in (IEnumerable)bundle["Blacklist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        Dictionary<string, object> cleanBl = SanitizeSyncedUsbPolicyEntry(d, false, true);
                        if (cleanBl != null)
                        {
                            cleanBl["Source"] = importEntrySource;
                            newBl.Add(cleanBl);
                        }
                    }
                    SaveBlacklistRaw(newBl);
                    SyncBlacklistDenyPoliciesInternal(newBl);
                }

                Dictionary<string, object> sec = bundle.ContainsKey("Security") ? (bundle["Security"] as Dictionary<string, object>) : null;
                if (sec != null)
                {
                    sec["TimedUnlockActive"] = false;
                    sec["TimedUnlockUntilTicks"] = "0";
                    sec["MasterKeyUnlockActive"] = false;
                    sec["MasterKeyArmedOnRemove"] = false;
                    sec["ScheduleLastSlot"] = "";
                    // V18-L6: Scrub legacy WakeScheduleLastRunKey* persisted in pre-v4.1.5 backups so restored Server does not skip today's WOL
                    sec["WakeScheduleLastRunKey"] = "";
                    List<string> impWakeKeys = new List<string>();
                    foreach (string wk in sec.Keys)
                    {
                        if (wk != null && wk.StartsWith("WakeScheduleLastRunKey_", StringComparison.OrdinalIgnoreCase)) impWakeKeys.Add(wk);
                    }
                    for (int wi = 0; wi < impWakeKeys.Count; wi++) sec.Remove(impWakeKeys[wi]);
                    sec["PinFailedStreak"] = 0;
                    sec["PinLockoutUntilTicks"] = "0";
                    sec["RecoveryFailedStreak"] = 0;
                    sec["RecoveryLockoutUntilTicks"] = "0";
                    sec["__LockoutDirty"] = true;
                    sec["PendingUsbApprovals"] = new List<object>();
                    sec["UsedOtpTokens"] = prevUsedOtp;
                    // V19-M4: Always preserve THIS PC's runtime boot/guard/power-run state instead of adopting stale backup values
                    sec["PowerScheduleLastRunKey"] = prevPowerLastRun;
                    sec["MsgScheduleLastRunKey"] = prevMsgLastRun;
                    sec["LastBootSignature"] = prevLastBootSig;
                    sec["GuardHeartbeatRunning"] = prevGuardHbRun;
                    sec["GuardHeartbeatBootSig"] = prevGuardHbBootSig;
                    sec["FleetIdentPushPending"] = false;
                    sec["HubPolicyAppliedHash"] = "";
                    sec["HubPolicySyncedAt"] = "";
                    sec["HubInitialDefaultModeApplied"] = false;
                    // Always preserve THIS PC's unique hardware-bound identity
                    sec["DeviceUniqueId"] = prevDevId;
                    sec["DeviceHardwareHash"] = curHw;
                    if (!string.IsNullOrEmpty(prevPcAlias) && string.IsNullOrEmpty(GetStr(sec, "PcAlias", "")))
                    {
                        sec["PcAlias"] = prevPcAlias;
                    }

                    string impRole = NormalizeFleetRole(GetStr(sec, "FleetRole", "Standalone"));
                    string impTok = NormalizeTelegramBotToken(GetStr(sec, "TelegramBotToken", ""));
                    string impChat = GetStr(sec, "TelegramChatId", "").Trim();
                    string impHubUrl = GetStr(sec, "FleetHubUrl", "").Trim();
                    // TG-L8: Normalize imported Telegram & Group fields consistently
                    sec["PcGroupName"] = NormalizePcGroupName(GetStr(sec, "PcGroupName", ""));
                    sec["TelegramAdminIds"] = NormalizeTelegramAdminIds(GetStr(sec, "TelegramAdminIds", ""));
                    sec["TelegramBotToken"] = impTok;
                    sec["TelegramChatId"] = impChat;
                    sec["WebhookUrl"] = GetStr(sec, "WebhookUrl", "").Trim();
                    if (impRole == "Agent")
                    {
                        // TG-M11: Never carry residual bot tokens or webhooks into Agent role
                        impTok = string.Empty;
                        impChat = string.Empty;
                        sec["TelegramBotToken"] = "";
                        sec["TelegramChatId"] = "";
                        sec["TelegramAdminIds"] = "";
                        sec["WebhookUrl"] = "";
                        sec["TelegramLastUpdateId"] = "0";
                        lock (_tgCacheLock)
                        {
                            _tgLastUpdateIdMem = 0L;
                            _tgLastUpdateIdToken = string.Empty;
                        }
                        ResetTelegramRuntimeHealthState(true);
                    }
                    else if (!string.Equals(impTok, prevTok, StringComparison.Ordinal))
                    {
                        sec["TelegramLastUpdateId"] = "0";
                        lock (_tgCacheLock)
                        {
                            _tgLastUpdateIdMem = 0L;
                            _tgLastUpdateIdToken = impTok;
                        }
                        ResetTelegramRuntimeHealthState(true);
                    }
                    else if (!string.IsNullOrEmpty(impTok))
                    {
                        sec["TelegramLastUpdateId"] = prevTgLastUpd;
                        ResetTelegramRuntimeHealthState(false);
                    }
                    // V19-M4: Re-baseline AntiUnplugBaseline on THIS PC for ALL roles (Standalone, Coordinator, Agent) so another PC's mouse/keyboard IDs never cause immediate false alarms!
                    {
                        bool impAntiUnplug = GetBool(sec, "AntiUnplugEnabled", false);
                        if (impAntiUnplug)
                        {
                            if (prevAntiUnplugBase != null && prevAntiUnplugBase.Count > 0)
                            {
                                sec["AntiUnplugBaseline"] = prevAntiUnplugBase;
                            }
                            else if (!_portable)
                            {
                                sec["AntiUnplugBaseline"] = SnapshotPresentPeripheralsInternal(FastPnp.ScanGraph(true));
                            }
                            else
                            {
                                sec["AntiUnplugBaseline"] = new List<object>();
                            }
                        }
                        else
                        {
                            sec["AntiUnplugBaseline"] = new List<object>();
                        }
                    }
                    if (impRole == "Standalone")
                    {
                        string expectedSeal = ComputeStandaloneEnrollmentSeal(prevDevId, curHw, impTok, impChat);
                        if (string.Equals(prevEnrollStatus, "Approved", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(prevEnrollSeal, expectedSeal, StringComparison.OrdinalIgnoreCase))
                        {
                            sec["EnrollmentStatus"] = "Approved";
                            sec["EnrollmentSeal"] = prevEnrollSeal;
                            sec["EnrollmentNonce"] = "";
                        }
                        else
                        {
                            sec["EnrollmentStatus"] = "Pending";
                            sec["EnrollmentSeal"] = "";
                            sec["EnrollmentNonce"] = !string.IsNullOrEmpty(prevEnrollNonce) ? prevEnrollNonce : FleetCrypto.GenerateNonce6();
                        }
                    }
                    else if (impRole == "Agent")
                    {
                        bool sameHub = prevRole == "Agent" && string.Equals(prevHubUrl, impHubUrl, StringComparison.OrdinalIgnoreCase);
                        sec["EnrollmentStatus"] = (sameHub && prevEnrollStatus == "Approved") ? "Approved" : "Pending";
                        sec["EnrollmentSeal"] = "";
                        sec["EnrollmentNonce"] = "";
                    }
                    else
                    {
                        sec["EnrollmentStatus"] = "Approved";
                    }

                    preserveLiveUsbMode = preserveLiveUsbMode || GetBool(sec, "AgentBundlePreserveMode", false);
                    if (preserveLiveUsbMode)
                    {
                        sec.Remove("AgentBundlePreserveMode");
                        // V9-H9 & V10-H4: Explicitly set HubInitialDefaultModeApplied=true ONLY for an already-synced Agent, and false for brand-new PCs!
                        // Also prevent bundle ClientDefaultMode from silently matching Hub policy before first sync (which would suppress initial enforcement).
                        bool alreadySyncedAgent = (prevRole == "Agent") &&
                            (GetBool(prevCfg, "HubInitialDefaultModeApplied", false) ||
                             !string.IsNullOrEmpty(GetStr(prevCfg, "HubPolicyAppliedHash", "")) ||
                             string.Equals(prevEnrollStatus, "Approved", StringComparison.OrdinalIgnoreCase));
                        sec["HubInitialDefaultModeApplied"] = alreadySyncedAgent;
                        // Preserve Client PC's own live USB lock state (including WifiBtLocked/BlockBluetooth & active Timed/MasterKey relock metadata so temporary unlock is never converted into permanent Open!)
                        string[] modeKeys = new string[] {
                            "CurrentMode", "IntendedStorage", "IntendedMtp", "IntendedTether",
                            "IntendedWifiBt", "IntendedCdRom", "IntendedPortNew",
                            "WifiBtLocked", "BlockBluetooth"
                        };
                        for (int mk = 0; mk < modeKeys.Length; mk++)
                        {
                            string keyNm = modeKeys[mk];
                            if (prevCfg.ContainsKey(keyNm) && prevCfg[keyNm] != null)
                            {
                                sec[keyNm] = prevCfg[keyNm];
                            }
                        }
                        if (alreadySyncedAgent)
                        {
                            string[] defKeys = new string[] {
                                "ClientDefaultMode", "ClientDefaultStorage", "ClientDefaultMtp", "ClientDefaultTether",
                                "ClientDefaultWifiBt", "ClientDefaultCdRom", "ClientDefaultPortNew"
                            };
                            if (prevCfg.ContainsKey("ClientDefaultMode") && prevCfg["ClientDefaultMode"] != null)
                            {
                                for (int dk = 0; dk < defKeys.Length; dk++)
                                {
                                    string dkn = defKeys[dk];
                                    if (prevCfg.ContainsKey(dkn) && prevCfg[dkn] != null) sec[dkn] = prevCfg[dkn];
                                }
                            }
                            else
                            {
                                sec["ClientDefaultMode"] = "";
                            }
                            NormalizeClientDefaultModuleKeysInSec(sec);
                        }
                        else
                        {
                            sec["ClientDefaultMode"] = "";
                            NormalizeClientDefaultModuleKeysInSec(sec);
                        }
                        DateTime prevTimedUntil = ParseTimedUntilUtc(prevCfg);
                        if (GetBool(prevCfg, "TimedUnlockActive", false) && prevTimedUntil > DateTime.UtcNow)
                        {
                            sec["TimedUnlockActive"] = true;
                            sec["TimedUnlockUntilTicks"] = GetStr(prevCfg, "TimedUnlockUntilTicks", "0");
                            sec["TimedRestoreMode"] = GetStr(prevCfg, "TimedRestoreMode", "Safe");
                            if (prevCfg.ContainsKey("TimedCustomSnapshot") && prevCfg["TimedCustomSnapshot"] != null)
                                sec["TimedCustomSnapshot"] = prevCfg["TimedCustomSnapshot"];
                        }
                        if (GetBool(prevCfg, "MasterKeyUnlockActive", false))
                        {
                            sec["MasterKeyUnlockActive"] = true;
                            sec["MasterKeyRestoreMode"] = GetStr(prevCfg, "MasterKeyRestoreMode", "Safe");
                            sec["MasterKeyActiveName"] = GetStr(prevCfg, "MasterKeyActiveName", "");
                            if (prevCfg.ContainsKey("MasterKeyCustomSnapshot") && prevCfg["MasterKeyCustomSnapshot"] != null)
                                sec["MasterKeyCustomSnapshot"] = prevCfg["MasterKeyCustomSnapshot"];
                        }
                        if (GetBool(prevCfg, "MasterKeyArmedOnRemove", false))
                        {
                            sec["MasterKeyArmedOnRemove"] = true;
                        }
                        // V12-H9: Never let an Agent .usblock re-import weaken PIN or overwrite Schedule/MasterKeys/SystemLocks on an Approved/synced Agent
                        if (prevRole == "Agent" && GetBool(prevCfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(prevCfg, "PinHash", "")))
                        {
                            string[] pinKeep = new string[] { "PinEnabled", "PinHash", "Salt", "RecoveryHash", "RecoverySalt", "OtpSecret" };
                            for (int pk = 0; pk < pinKeep.Length; pk++)
                            {
                                if (prevCfg.ContainsKey(pinKeep[pk]) && prevCfg[pinKeep[pk]] != null) sec[pinKeep[pk]] = prevCfg[pinKeep[pk]];
                            }
                        }
                        if (prevAgentApprovedOrSynced)
                        {
                            string[] lockedAgentKeys = new string[] {
                                "ScheduleEnabled", "ScheduleDays", "ScheduleStart", "ScheduleEnd", "ScheduleInsideMode", "ScheduleOutsideMode",
                                "ScheduleLastSlot", "PowerScheduleLastRunKey",
                                "MasterKeyEnabled", "MasterKeys", "MasterKeyName", "MasterKeyHardwareId", "MasterKeySerial", "MasterKeyInstanceId",
                                "LockRegedit", "LockDeviceManager", "LockTaskManager", "LockTerminal", "LockDiskPart",
                                "MalwareShieldEnabled", "AntiUnplugEnabled", "AntiUnplugBaseline",
                                "IdleLockEnabled", "IdleLockMinutes", "IdleLockTargetMode", "AntiBadUsbEnabled", "FileAuditEnabled",
                                "AutoUpdateFromServer", "PowerScheduleEnabled", "PowerScheduleAction", "PowerScheduleDays",
                                "PowerScheduleTime", "PowerScheduleWarnSeconds", "PowerScheduleMessage",
                                "LocalWakeScheduleEnabled", "LocalWakeScheduleDays", "LocalWakeScheduleTime",
                                "MsgScheduleEnabled", "MsgScheduleDays", "MsgScheduleTime", "MsgScheduleText", "MsgScheduleLastRunKey",
                                "ScreenshotOnViolation", "WebcamOnViolation", "BootNotifyEnabled", "NotifyEnabled", "MinimizeToTray"
                            };
                            for (int lk = 0; lk < lockedAgentKeys.Length; lk++)
                            {
                                if (prevCfg.ContainsKey(lockedAgentKeys[lk]) && prevCfg[lockedAgentKeys[lk]] != null)
                                    sec[lockedAgentKeys[lk]] = prevCfg[lockedAgentKeys[lk]];
                            }
                        }
                    }

                    if (!GetBool(sec, "BootNotifyDefaultMigrated", false))
                    {
                        sec["BootNotifyEnabled"] = false;
                        sec["BootNotifyDefaultMigrated"] = true;
                    }
                    SaveSecurityConfig(sec);
                    InvalidateLiveModeCache();
                    SyncWhitelistAndMasterKeyHardwarePolicyInternal(LoadWhitelistRaw(), sec);

                    // Restore Server's Kebijakan Klien bundle (client_policy.json) when importing a Server backup
                    bool importedClientPolicy = false;
                    if (impRole != "Agent" && bundle.ContainsKey("ClientPolicy") && bundle["ClientPolicy"] is Dictionary<string, object>)
                    {
                        Dictionary<string, object> cpBundle = (Dictionary<string, object>)bundle["ClientPolicy"];
                        bool cpMigratedImp = GetBool(cpBundle, "BootNotifyDefaultMigrated", false);
                        Dictionary<string, object> cpSecImp = BuildDefaultClientPolicySec();
                        if (cpBundle.ContainsKey("Security") && cpBundle["Security"] is Dictionary<string, object>)
                        {
                            Dictionary<string, object> rawCpSec = (Dictionary<string, object>)cpBundle["Security"];
                            for (int ci = 0; ci < SharedPolicySecurityKeys.Length; ci++)
                            {
                                string ck = SharedPolicySecurityKeys[ci];
                                if (rawCpSec.ContainsKey(ck) && rawCpSec[ck] != null) cpSecImp[ck] = rawCpSec[ck];
                            }
                        }
                        if (!cpMigratedImp) cpSecImp["BootNotifyEnabled"] = false;
                        List<Dictionary<string, object>> cpWlImp = new List<Dictionary<string, object>>();
                        if (cpBundle.ContainsKey("Whitelist") && cpBundle["Whitelist"] is IEnumerable)
                        {
                            foreach (object wi in (IEnumerable)cpBundle["Whitelist"])
                            {
                                Dictionary<string, object> wd = wi as Dictionary<string, object>;
                                Dictionary<string, object> cleanWd = SanitizeSyncedUsbPolicyEntry(wd, true, true);
                                if (cleanWd != null) cpWlImp.Add(cleanWd);
                            }
                        }
                        List<Dictionary<string, object>> cpBlImp = new List<Dictionary<string, object>>();
                        if (cpBundle.ContainsKey("Blacklist") && cpBundle["Blacklist"] is IEnumerable)
                        {
                            foreach (object bi in (IEnumerable)cpBundle["Blacklist"])
                            {
                                Dictionary<string, object> bd = bi as Dictionary<string, object>;
                                Dictionary<string, object> cleanBd = SanitizeSyncedUsbPolicyEntry(bd, false, true);
                                if (cleanBd != null) cpBlImp.Add(cleanBd);
                            }
                        }
                        Dictionary<string, GroupPolicyRawBundle> cpGroupsImp = ParseGroupBundlesFromContainer(cpBundle, cpSecImp);
                        foreach (GroupPolicyRawBundle gbImp in cpGroupsImp.Values)
                        {
                            if (gbImp == null) continue;
                            if (!cpMigratedImp && gbImp.Security != null) gbImp.Security["BootNotifyEnabled"] = false;
                            List<Dictionary<string, object>> gWl = new List<Dictionary<string, object>>();
                            if (gbImp.Whitelist != null)
                            {
                                for (int gi = 0; gi < gbImp.Whitelist.Count; gi++)
                                {
                                    Dictionary<string, object> cgw = SanitizeSyncedUsbPolicyEntry(gbImp.Whitelist[gi], true, true);
                                    if (cgw != null) gWl.Add(cgw);
                                }
                            }
                            gbImp.Whitelist = gWl;
                            List<Dictionary<string, object>> gBl = new List<Dictionary<string, object>>();
                            if (gbImp.Blacklist != null)
                            {
                                for (int gi = 0; gi < gbImp.Blacklist.Count; gi++)
                                {
                                    Dictionary<string, object> cgb = SanitizeSyncedUsbPolicyEntry(gbImp.Blacklist[gi], false, true);
                                    if (cgb != null) gBl.Add(cgb);
                                }
                            }
                            gbImp.Blacklist = gBl;
                        }
                        SaveClientPolicyBundleWithGroupsInternal(cpSecImp, cpWlImp, cpBlImp, cpGroupsImp, impRole == "Coordinator");
                        importedClientPolicy = true;
                    }
                    if (impRole == "Coordinator")
                    {
                        if (importedClientPolicy)
                        {
                            EnsureCoordinatorUnifiedAccessLocked(sec);
                        }
                        else
                        {
                            if (!File.Exists(_clientPolicyFile)) InitializeCleanClientPolicyFileInternal();
                            sec["UnifiedAccessMigrated"] = true;
                            SaveSecurityConfig(sec);
                            SyncLocalAccessToClientPolicyInternal(sec);
                        }
                    }

                    importedMode = GetStr(sec, "CurrentMode", "Open");
                    lockReg = GetBool(sec, "LockRegedit", false);
                    lockDev = GetBool(sec, "LockDeviceManager", false);
                    lockTask = GetBool(sec, "LockTaskManager", false);
                    lockTerm = GetBool(sec, "LockTerminal", false);
                    lockDp = GetBool(sec, "LockDiskPart", false);
                    shieldOn = GetBool(sec, "MalwareShieldEnabled", false);
                    iSt = GetStr(sec, "IntendedStorage", "Open");
                    iMtp = GetStr(sec, "IntendedMtp", "Open");
                    iTet = GetStr(sec, "IntendedTether", "Open");
                    iWifi = GetStr(sec, "IntendedWifiBt", "Open");
                    iCd = GetStr(sec, "IntendedCdRom", "Open");
                    iPort = GetStr(sec, "IntendedPortNew", "Open");
                }

                ApplySystemLockCore(lockReg, lockDev, lockTask, lockTerm, lockDp);
                ApplyAutorunPolicyCore(shieldOn);
            }
            finally { _gate.Release(); }

            if (_uninstalled || _disposed) return;
            Interlocked.Exchange(ref _fleetAgentNextBeatMs, 0L);
            if (!_portable)
            {
                try
                {
                    Dictionary<string, object> syncedCfg = LoadSecurityConfig();
                    string lwErr;
                    NativeWin32.SyncWindowsLocalWakeTask(
                        GetBool(syncedCfg, "LocalWakeScheduleEnabled", false),
                        GetStr(syncedCfg, "LocalWakeScheduleDays", "1,2,3,4,5"),
                        GetStr(syncedCfg, "LocalWakeScheduleTime", "07:25"),
                        out lwErr);
                    // V14-H1: Sync Hub firewall rule when importing Coordinator/non-Coordinator config
                    string impPostRole = NormalizeFleetRole(GetStr(syncedCfg, "FleetRole", "Standalone"));
                    if (impPostRole == "Coordinator")
                    {
                        int impPort = 47821;
                        int.TryParse(GetStr(syncedCfg, "FleetHubPort", "47821"), out impPort);
                        if (impPort < 1024 || impPort > 65535) impPort = 47821;
                        if (Interlocked.Exchange(ref _lastFirewallEnsuredPort, impPort) != impPort)
                            FleetCrypto.SyncHubFirewallRuleAsync(impPort);
                    }
                    else
                    {
                        Interlocked.Exchange(ref _lastFirewallEnsuredPort, 0);
                        FleetCrypto.SyncHubFirewallRuleAsync(0);
                    }
                }
                catch { }
                try { EnsureFleetHubState(); } catch { }
                if (!preserveLiveUsbMode)
                {
                    if (importedMode == "Full" || importedMode == "Safe" || importedMode == "ReadOnly")
                    {
                        ApplyPreset(importedMode);
                    }
                    else if (importedMode == "Open")
                    {
                        UnlockAllCore(prevWasRoOrWp);
                    }
                    else
                    {
                        // V9-M8 / V21-H11: Unlock PortNew BEFORE other modules; pass prevWasRoOrWp so ReadOnly -> Open cycles USBSTOR parents even after SaveSecurityConfig!
                        if (iPort != "Locked") SetModule("PortNew", iPort);
                        SetModuleCore("Storage", iSt, prevWasRoOrWp);
                        SetModule("Mtp", iMtp);
                        SetModule("Tether", iTet);
                        SetModule("WifiBt", iWifi);
                        SetModule("CdRom", iCd);
                        if (iPort == "Locked") SetModule("PortNew", "Locked");
                    }
                }
            }
        }

        // ---------------- V3.0.10 ADVANCED SECURITY SUITE ----------------
        // 1) USB Malware / Shortcut Worm & Autorun Shield
        // 2) Anti-BadUSB (Rubber Ducky / Keystroke Injection Mitigation)
        // 3) Offline HMAC-SHA256 Emergency OTP & 1-Click Telegram Permission Request
        // 4) Central LAN / URL Policy Synchronization (.usblock)

        public bool IsMalwareShieldEnabled()
        {
            return GetBool(LoadSecurityConfig(), "MalwareShieldEnabled", false);
        }

        public void SetMalwareShieldEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Perisai Virus Flashdisk");
                cfg["MalwareShieldEnabled"] = enabled;
                ApplyAutorunPolicyCore(enabled);
                SaveSecurityConfig(cfg);
                WriteLog("SHIELD_CFG", enabled ? "Perisai Virus Shortcut & Autorun diaktifkan" : "Perisai Virus Shortcut & Autorun dimatikan");
            }
            finally { _gate.Release(); }
        }

        private void ApplyAutorunPolicyCore(bool blockAutorun)
        {
            if (_portable) return;
            try
            {
                // V18-C1 / V18-L2: Enforce Autorun strictly via HKLM (machine-wide for all users) and clean any legacy HKCU/HKU\<SID> values using symlink-proof native helpers
                if (blockAutorun)
                {
                    SetRegDword(RegMachineExplorerPolPath, "NoDriveTypeAutoRun", 255);
                    SetRegDword(RegMachineExplorerPolPath, "NoAutorun", 1);
                }
                else
                {
                    DeleteRegValue(RegMachineExplorerPolPath, "NoDriveTypeAutoRun");
                    DeleteRegValue(RegMachineExplorerPolPath, "NoAutorun");
                    int remAuto;
                    if (!IntrusionCaptureHelper.IsRunningAsLocalSystemOrSession0())
                    {
                        NativeWin32.SafeDeleteUserHiveValuesNoLink(Registry.CurrentUser, RegUserExplorerPolPath, new string[] { "NoDriveTypeAutoRun", "NoAutorun" }, false, out remAuto);
                    }
                    try
                    {
                        foreach (string sid in Registry.Users.GetSubKeyNames())
                        {
                            if (string.IsNullOrEmpty(sid) || !RxUserSid.IsMatch(sid)) continue;
                            try
                            {
                                NativeWin32.SafeWithUserSidHiveNoLink(sid, true, delegate(RegistryKey uRoot)
                                {
                                    int remTmp;
                                    NativeWin32.SafeDeleteUserHiveValuesNoLink(uRoot, RegUserExplorerPolPath, new string[] { "NoDriveTypeAutoRun", "NoAutorun" }, true, out remTmp);
                                });
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static readonly string[] AlwaysDangerousUsbExts = new string[] {
            ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".scr", ".pif", ".jse", ".scf", ".sct"
        };

        private static readonly string[] RootDangerousUsbExts = new string[] {
            ".lnk", ".js", ".jse", ".bat", ".cmd", ".ps1", ".com",
            ".url", ".cpl", ".chm", ".msi", ".msp", ".msc", ".reg",
            ".library-ms", ".searchconnector-ms", ".appref-ms"
        };

        private static bool ContainsBidiControlChar(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if ((c >= '\u202A' && c <= '\u202E') || (c >= '\u2066' && c <= '\u2069')) return true;
            }
            return false;
        }

        private static string StripBidiControlChars(string s)
        {
            if (string.IsNullOrEmpty(s)) return string.Empty;
            StringBuilder sb = new StringBuilder(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if ((c >= '\u202A' && c <= '\u202E') || (c >= '\u2066' && c <= '\u2069')) continue;
                sb.Append(c);
            }
            return sb.ToString();
        }

        private static readonly string[] DisguisedDocPrefixes = new string[] {
            ".pdf.", ".doc.", ".docx.", ".xls.", ".xlsx.", ".ppt.", ".pptx.",
            ".jpg.", ".jpeg.", ".png.", ".txt.", ".mp3.", ".mp4.", ".zip.", ".rar."
        };

        private static readonly string[] DisguisedExecSuffixes = new string[] {
            ".exe", ".lnk", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".com", ".hta", ".ps1",
            ".url", ".scf", ".sct", ".cpl", ".chm", ".msi", ".msp", ".msc", ".reg",
            ".library-ms", ".searchconnector-ms", ".appref-ms"
        };

        public static bool IsDangerousUsbMalwareFile(string fullPath, bool isInDriveRoot)
        {
            if (string.IsNullOrWhiteSpace(fullPath)) return false;
            string name = Path.GetFileName(fullPath);
            if (string.IsNullOrEmpty(name)) return false;

            // V16-H6: Always flag Unicode BiDi override/isolate spoofing (e.g. RTLO U+202E)
            if (ContainsBidiControlChar(name)) return true;

            // V19-H17: Strip NTFS ADS :stream suffix & trailing spaces/dots (Windows Win32 normalizes "evil.vbs." / "autorun.inf."!)
            int adsColon = name.IndexOf(':');
            if (adsColon > 0) name = name.Substring(0, adsColon);

            // V16-H6 / V18-M10 / V19-H17: Strip invisible Unicode format chars (\p{Cf}), non-Cf blank spacers, & trailing dots/spaces
            string cleanName = Regex.Replace(name, @"[\p{Cf}\u2800\u3164\uFFA0\u115F\u1160\u180E]+", "").TrimEnd(' ', '.', '\t');
            if (string.IsNullOrEmpty(cleanName)) return false;

            if (string.Equals(cleanName, "autorun.inf", StringComparison.OrdinalIgnoreCase)) return true;

            string ext = Path.GetExtension(cleanName);
            if (string.IsNullOrEmpty(ext)) return false;

            for (int i = 0; i < AlwaysDangerousUsbExts.Length; i++)
            {
                if (string.Equals(ext, AlwaysDangerousUsbExts[i], StringComparison.OrdinalIgnoreCase)) return true;
            }

            if (isInDriveRoot)
            {
                for (int i = 0; i < RootDangerousUsbExts.Length; i++)
                {
                    if (string.Equals(ext, RootDangerousUsbExts[i], StringComparison.OrdinalIgnoreCase)) return true;
                }
            }

            // V19-H17: Strip invisible Mn combining marks (e.g. U+034F CGJ, U+FE00-FE0F Variation Selectors) + whitespace before dots for double-ext detection
            string noMarks = Regex.Replace(cleanName, @"[\p{Mn}]+", "");
            string lowerName = noMarks.ToLowerInvariant();
            string compactDots = Regex.Replace(lowerName, @"\s+\.", ".");
            for (int s = 0; s < DisguisedExecSuffixes.Length; s++)
            {
                if (compactDots.EndsWith(DisguisedExecSuffixes[s], StringComparison.Ordinal))
                {
                    for (int p = 0; p < DisguisedDocPrefixes.Length; p++)
                    {
                        if (compactDots.IndexOf(DisguisedDocPrefixes[p], StringComparison.Ordinal) > 0)
                        {
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        private const long MaxQuarantineFileBytes = 64L * 1024L * 1024L; // 64 MB cap (blocks multi-GB sparse-file C:\ DoS)
        private readonly Dictionary<string, DateTime> _readOnlyAlertDedup = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        private string GetRestoredAllowStorePath()
        {
            return Path.Combine(_quarantineDir, "restored_allow.json");
        }

        private static string ComputeSmallFileSha256Hex(string filePath)
        {
            try
            {
                FileInfo fi = new FileInfo(filePath);
                if (!fi.Exists || fi.Length > MaxQuarantineFileBytes) return string.Empty;
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] h = sha.ComputeHash(fs);
                    StringBuilder sb = new StringBuilder(64);
                    for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("x2"));
                    return sb.ToString();
                }
            }
            catch { return string.Empty; }
        }

        // V18-M8 / V19-M5: Persist Admin-restored file exemptions across GUI <-> Service (case-insensitive, non-empty SHA-256 required, cross-process mutex)
        private void RecordCrossProcessRestoredExemption(string canonicalPath, string sha256Hex)
        {
            if (string.IsNullOrWhiteSpace(canonicalPath) || string.IsNullOrWhiteSpace(sha256Hex)) return;
            string normKey = canonicalPath.Trim().ToUpperInvariant();
            // V21-M3: Lock _jsonFileLock BEFORE AcquireJsonCrossProcessMutex (strict global order _quarIndexLock -> _jsonFileLock -> JsonMutex, matching WriteFileAtomicWithBackup!)
            lock (_quarIndexLock)
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    if (!IsNonPortableIoPathSafe(_quarantineDir)) return;
                    string store = GetRestoredAllowStorePath();
                    long nowTicks = DateTime.UtcNow.Ticks;
                    Dictionary<string, object> map = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    if (File.Exists(store) && !NativeWin32.IsPathOrAncestorReparsePoint(store, null))
                    {
                        Dictionary<string, object> existing = null;
                        try { existing = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(store)); } catch { }
                        if (existing != null)
                        {
                            foreach (KeyValuePair<string, object> kv in existing)
                            {
                                Dictionary<string, object> d = kv.Value as Dictionary<string, object>;
                                long expT = 0L;
                                if (d != null) long.TryParse(GetStr(d, "ExpiresUtcTicks", "0"), out expT);
                                if (expT > nowTicks && map.Count < 63 && !string.IsNullOrWhiteSpace(kv.Key))
                                {
                                    map[kv.Key.Trim().ToUpperInvariant()] = d;
                                }
                            }
                        }
                    }
                    map[normKey] = new Dictionary<string, object>
                    {
                        { "Sha256", sha256Hex.Trim() },
                        { "ExpiresUtcTicks", DateTime.UtcNow.AddMinutes(15).Ticks.ToString() }
                    };
                    WriteFileAtomicWithBackup(store, _json.Serialize(map));
                }
                catch { }
                finally
                {
                    if (heldMtx && xMtx != null) { try { xMtx.ReleaseMutex(); } catch { } }
                    if (xMtx != null) { try { xMtx.Dispose(); } catch { } }
                }
            }
        }

        private void RemoveCrossProcessRestoredExemption(string canonicalPath)
        {
            if (string.IsNullOrWhiteSpace(canonicalPath)) return;
            string normKey = canonicalPath.Trim().ToUpperInvariant();
            lock (_quarIndexLock)
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    string store = GetRestoredAllowStorePath();
                    if (!File.Exists(store) || NativeWin32.IsPathOrAncestorReparsePoint(store, null)) return;
                    Dictionary<string, object> existing = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(store));
                    if (existing == null) return;
                    Dictionary<string, object> map = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    bool changed = false;
                    foreach (KeyValuePair<string, object> kv in existing)
                    {
                        if (string.Equals(kv.Key != null ? kv.Key.Trim() : string.Empty, normKey, StringComparison.OrdinalIgnoreCase))
                        {
                            changed = true;
                            continue;
                        }
                        map[kv.Key.Trim().ToUpperInvariant()] = kv.Value;
                    }
                    if (changed) WriteFileAtomicWithBackup(store, _json.Serialize(map));
                }
                catch { }
                finally
                {
                    if (heldMtx && xMtx != null) { try { xMtx.ReleaseMutex(); } catch { } }
                    if (xMtx != null) { try { xMtx.Dispose(); } catch { } }
                }
            }
        }

        private bool IsCrossProcessRestoredExempt(string canonicalPath, string fullPath)
        {
            if (string.IsNullOrWhiteSpace(canonicalPath)) return false;
            string normKey = canonicalPath.Trim().ToUpperInvariant();
            lock (_quarIndexLock)
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    string store = GetRestoredAllowStorePath();
                    if (!File.Exists(store) || NativeWin32.IsPathOrAncestorReparsePoint(store, null)) return false;
                    Dictionary<string, object> existing = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(store));
                    if (existing == null) return false;
                    Dictionary<string, object> entry = null;
                    foreach (KeyValuePair<string, object> kv in existing)
                    {
                        if (kv.Key != null && string.Equals(kv.Key.Trim(), normKey, StringComparison.OrdinalIgnoreCase))
                        {
                            entry = kv.Value as Dictionary<string, object>;
                            break;
                        }
                    }
                    if (entry == null) return false;
                    long expTicks = 0L;
                    long.TryParse(GetStr(entry, "ExpiresUtcTicks", "0"), out expTicks);
                    if (expTicks <= DateTime.UtcNow.Ticks) return false;
                    string expSha = GetStr(entry, "Sha256", "");
                    // V19-M5: Fail-closed when stored SHA-256 is empty (never grant content-unverified 15-min exemption!)
                    if (string.IsNullOrEmpty(expSha)) return false;
                    string curSha = ComputeSmallFileSha256Hex(fullPath);
                    return !string.IsNullOrEmpty(curSha) && string.Equals(curSha, expSha, StringComparison.OrdinalIgnoreCase);
                }
                catch { return false; }
                finally
                {
                    if (heldMtx && xMtx != null) { try { xMtx.ReleaseMutex(); } catch { } }
                    if (xMtx != null) { try { xMtx.Dispose(); } catch { } }
                }
            }
        }

        public bool InspectAndQuarantineUsbFile(string fullPath, string driveTag)
        {
            bool dummySharing;
            return InspectAndQuarantineUsbFileCore(fullPath, driveTag, false, out dummySharing);
        }

        public bool InspectAndQuarantineUsbFileDetailed(string fullPath, string driveTag, out bool sharingViolationOut)
        {
            return InspectAndQuarantineUsbFileCore(fullPath, driveTag, false, out sharingViolationOut);
        }

        private bool InspectAndQuarantineUsbFileCore(string fullPath, string driveTag, bool treatAsVolumeRoot, out bool sharingViolationOut)
        {
            return InspectAndQuarantineUsbFileCore(fullPath, driveTag, treatAsVolumeRoot, false, out sharingViolationOut);
        }

        private bool InspectAndQuarantineUsbFileCore(string fullPath, string driveTag, bool treatAsVolumeRoot, bool suppressIndividualAlert, out bool sharingViolationOut)
        {
            bool ignRo;
            return InspectAndQuarantineUsbFileCore(fullPath, driveTag, treatAsVolumeRoot, suppressIndividualAlert, out sharingViolationOut, out ignRo);
        }

        private bool InspectAndQuarantineUsbFileCore(string fullPath, string driveTag, bool treatAsVolumeRoot, bool suppressIndividualAlert, out bool sharingViolationOut, out bool readOnlyThreatOut)
        {
            sharingViolationOut = false;
            readOnlyThreatOut = false;
            if (_uninstalled) return false;
            if (string.IsNullOrWhiteSpace(fullPath)) return false;
            try
            {
                // V21-M8: Strip NTFS ADS :stream suffix (after drive letter) so :Zone.Identifier events inspect the base file and never write malformed ADS quarantine names!
                int adsColonIdx = (fullPath.Length > 2) ? fullPath.IndexOf(':', 2) : -1;
                if (adsColonIdx > 2) fullPath = fullPath.Substring(0, adsColonIdx);
                string extFullPath = NativeWin32.ToExtendedWin32PathIfTrailingDotOrSpace(fullPath);
                string bypassKey = NativeWin32.NormalizeCanonicalPath(fullPath);
                if (string.IsNullOrEmpty(bypassKey)) bypassKey = fullPath;
                lock (_restoredBypassUntil)
                {
                    DateTime bypassExp;
                    if (_restoredBypassUntil.TryGetValue(bypassKey, out bypassExp))
                    {
                        if (DateTime.UtcNow >= bypassExp) _restoredBypassUntil.Remove(bypassKey);
                    }
                }
                if (_hostIsUsbStorage && !_portable && _hostDiskNumber >= 0)
                {
                    string root = Path.GetPathRoot(fullPath);
                    if (!string.IsNullOrEmpty(root) && NativeDiskHelper.GetVolumeDiskNumber(root) == _hostDiskNumber)
                    {
                        return false;
                    }
                }

                string dir = Path.GetDirectoryName(fullPath) ?? string.Empty;
                string rootPath = Path.GetPathRoot(fullPath) ?? string.Empty;
                bool isRoot = treatAsVolumeRoot ||
                              (!string.IsNullOrEmpty(rootPath) &&
                               string.Equals(dir.TrimEnd('\\'), rootPath.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));

                if (!IsDangerousUsbMalwareFile(fullPath, isRoot)) return false;
                // V21-M8: Check extended Win32 attributes so trailing-dot/space names (e.g. evil.vbs.) are not normalized away by File.Exists
                uint preAttrs = NativeWin32.GetFileAttributesW(extFullPath);
                if (preAttrs == NativeWin32.INVALID_FILE_ATTRIBUTES || (preAttrs & NativeWin32.FILE_ATTRIBUTE_DIRECTORY) != 0U) return false;
                // V13-H6: Check ENTIRE path + ancestor chain for NTFS directory junctions/symlinks (not just leaf!)
                if (NativeWin32.IsPathOrAncestorReparsePoint(fullPath, null))
                {
                    WriteLog("WARN", "Melewati symlink/junction mencurigakan di USB: " + Path.GetFileName(fullPath));
                    return false;
                }
                // V19-M5: Check cross-process restored_allow.json ONLY after confirming dangerous filename & safe non-reparse path
                if (IsCrossProcessRestoredExempt(bypassKey, fullPath)) return false;

                EnsureDirs(false);
                if (!IsNonPortableIoPathSafe(_quarantineDir)) return false;

                string origName = Path.GetFileName(fullPath);
                string displayOrigName = StripBidiControlChars(origName ?? "file");
                if (string.IsNullOrWhiteSpace(displayOrigName)) displayOrigName = "file";
                // V21-M8: Strip any illegal colon / trailing dots/spaces from quarantine filename stem so safeDest is always a valid .quar file
                string safeOrigForQuar = displayOrigName.Replace(':', '_').TrimEnd(' ', '.');
                if (string.IsNullOrWhiteSpace(safeOrigForQuar)) safeOrigForQuar = "file";
                if (safeOrigForQuar.Length > 80)
                {
                    string extPart = Path.GetExtension(safeOrigForQuar) ?? string.Empty;
                    if (extPart.Length > 16) extPart = extPart.Substring(0, 16);
                    int stemBudget = Math.Max(16, 80 - extPart.Length);
                    safeOrigForQuar = safeOrigForQuar.Substring(0, Math.Min(stemBudget, safeOrigForQuar.Length)) + extPart;
                }
                string uniqTag = Guid.NewGuid().ToString("N").Substring(0, 6);
                string quarFile = string.Format("{0}_{1}_{2}.quar", DateTime.Now.ToString("yyyyMMdd_HHmmss_fff"), uniqTag, safeOrigForQuar);
                string safeDest = Path.Combine(_quarantineDir, quarFile);

                // V18-C2 / V18-H11: Handle-verified quarantine move (zero junction TOCTOU, 64 MB sparse-file cap, instant write-protect & sharing-violation detection)
                long sizeBytes = 0L;
                bool moved = false;
                bool tooLarge = false;
                bool writeProt = false;
                bool shareViol = false;
                int[] delays = new int[] { 120, 220, 350 };
                for (int attempt = 0; attempt <= delays.Length; attempt++)
                {
                    if (NativeWin32.GetFileAttributesW(extFullPath) == NativeWin32.INVALID_FILE_ATTRIBUTES) return false;
                    moved = NativeWin32.SafeMoveUsbFileToQuarantineNoReparse(
                        fullPath, rootPath, safeDest, MaxQuarantineFileBytes,
                        out sizeBytes, out tooLarge, out writeProt, out shareViol);
                    if (moved || tooLarge || writeProt) break;
                    if (!shareViol || attempt >= delays.Length) break;
                    try { Thread.Sleep(delays[attempt]); } catch { break; }
                }

                if (tooLarge)
                {
                    string lgMsg = string.Format("[{0}] File mencurigakan >64MB dilewati karantina (batas keamanan): {1}", string.IsNullOrEmpty(driveTag) ? "USB" : driveTag, displayOrigName);
                    WriteLog("MALWARE", lgMsg);
                    return false;
                }
                if (writeProt)
                {
                    // V18-H11 / v4.3.8 Anti-Spam: Log threat on Read-Only USB, aggregate during ScanAndCleanUsbRoot (suppressIndividualAlert), and dedup live Telegram alerts per drive (5 min)!
                    readOnlyThreatOut = true;
                    bool shouldLogRo = false;
                    lock (_readOnlyAlertDedup)
                    {
                        DateTime prev;
                        if (!_readOnlyAlertDedup.TryGetValue(bypassKey, out prev) || (DateTime.UtcNow - prev).TotalSeconds >= 300.0)
                        {
                            _readOnlyAlertDedup[bypassKey] = DateTime.UtcNow;
                            if (_readOnlyAlertDedup.Count > 128) _readOnlyAlertDedup.Clear();
                            shouldLogRo = true;
                        }
                    }
                    if (shouldLogRo)
                    {
                        string roMsg = string.Format("[{0}] Ancaman terdeteksi di USB baca-saja (tidak dapat dipindah): {1}", string.IsNullOrEmpty(driveTag) ? "USB" : driveTag, displayOrigName);
                        WriteLog("MALWARE", roMsg);
                        if (!suppressIndividualAlert)
                        {
                            string roDrvKey = "MAL_RO_DRIVE_" + (string.IsNullOrEmpty(driveTag) ? "USB" : driveTag);
                            if (ShouldEmitCooldownAlert(roDrvKey, 300.0))
                            {
                                Dictionary<string, object> cfgRo = LoadSecurityConfig();
                                SendAlertFromConfigAsync(cfgRo, "Ancaman Terdeteksi di USB Baca-Saja", roMsg, true);
                            }
                        }
                    }
                    return false;
                }
                if (!moved)
                {
                    sharingViolationOut = shareViol;
                    return false;
                }

                RecordQuarantineIndexEntryInternal(quarFile, displayOrigName, fullPath, string.IsNullOrEmpty(driveTag) ? "USB" : driveTag, sizeBytes);

                // If a shortcut worm (.lnk) hid a real user folder of the same base name, unhide that folder automatically!
                if (origName.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    string twinDir = Path.Combine(dir, Path.GetFileNameWithoutExtension(origName));
                    if (Directory.Exists(twinDir) && !NativeWin32.IsPathOrAncestorReparsePoint(twinDir, null))
                    {
                        try
                        {
                            DirectoryInfo di = new DirectoryInfo(twinDir);
                            if ((di.Attributes & FileAttributes.ReparsePoint) == 0)
                            {
                                di.Attributes &= ~(FileAttributes.Hidden | FileAttributes.System);
                            }
                        }
                        catch { }
                    }
                }

                string msg = string.Format("[{0}] File berbahaya dikarantina: {1}", string.IsNullOrEmpty(driveTag) ? "USB" : driveTag, displayOrigName);
                WriteLog("MALWARE", msg);
                if (!suppressIndividualAlert)
                {
                    string cdKey = "MAL_DRIVE_" + (string.IsNullOrEmpty(driveTag) ? "USB" : driveTag);
                    if (ShouldEmitCooldownAlert(cdKey, 60.0))
                    {
                        Dictionary<string, object> cfg = LoadSecurityConfig();
                        SendAlertFromConfigAsync(cfg, "Ancaman Flashdisk Dikarantina", msg, true);
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        public int ScanAndCleanUsbRoot(string rootDir, string driveTag)
        {
            return ScanAndCleanUsbRoot(rootDir, driveTag, false, null);
        }

        public int ScanAndCleanUsbRoot(string rootDir, string driveTag, bool includeSubdirs)
        {
            return ScanAndCleanUsbRoot(rootDir, driveTag, includeSubdirs, null);
        }

        public int ScanAndCleanUsbRoot(string rootDir, string driveTag, bool includeSubdirs, Func<bool> isCancelled)
        {
            return ScanAndCleanUsbRoot(rootDir, driveTag, includeSubdirs, isCancelled, null);
        }

        public int ScanAndCleanUsbRoot(string rootDir, string driveTag, bool includeSubdirs, Func<bool> isCancelled, List<string> lockedPathsOut)
        {
            if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir)) return 0;
            if (NativeWin32.IsPathOrAncestorReparsePoint(rootDir, null)) return 0;
            int count = 0;
            int roCount = 0;
            int rootLnkCount = 0;
            List<string> sampleNames = new List<string>();
            List<string> roSamples = new List<string>();
            try
            {
                string[] topFiles = Directory.GetFiles(rootDir);
                for (int i = 0; i < topFiles.Length; i++)
                {
                    if (isCancelled != null && isCancelled()) break;
                    if (!IsDangerousUsbMalwareFile(topFiles[i], true)) continue;
                    bool isTopLnk = topFiles[i].EndsWith(".lnk", StringComparison.OrdinalIgnoreCase);
                    bool topSh, topRo;
                    if (InspectAndQuarantineUsbFileCore(topFiles[i], driveTag, true, true, out topSh, out topRo))
                    {
                        count++;
                        if (sampleNames.Count < 3) sampleNames.Add(Path.GetFileName(topFiles[i]));
                        if (isTopLnk) rootLnkCount++;
                    }
                    else if (topRo)
                    {
                        roCount++;
                        if (roSamples.Count < 3) roSamples.Add(Path.GetFileName(topFiles[i]));
                    }
                    else if (topSh && lockedPathsOut != null && lockedPathsOut.Count < 64)
                    {
                        lockedPathsOut.Add(topFiles[i]);
                    }
                }

                if (includeSubdirs && (isCancelled == null || !isCancelled()))
                {
                    // V19-M9: Lightweight in-memory filename pre-filter across ALL subdir entries (high name ceiling 40,000 + depth 8 + bounded I/O hits) eliminates 400-file hiding & starvation!
                    int namesChecked = 0;
                    int dirsVisited = 0;
                    int ioHits = 0;
                    const int maxNamesGlobal = 40000;
                    const int maxDirsGlobal = 2000;
                    const int maxNamesPerDir = 4000;
                    const int maxIoHits = 500;
                    Queue<KeyValuePair<string, int>> dirs = new Queue<KeyValuePair<string, int>>();
                    dirs.Enqueue(new KeyValuePair<string, int>(rootDir, 0));
                    bool cancelledSub = false;
                    while (!cancelledSub && dirs.Count > 0 && namesChecked < maxNamesGlobal && dirsVisited < maxDirsGlobal && ioHits < maxIoHits)
                    {
                        if (isCancelled != null && isCancelled()) { cancelledSub = true; break; }
                        KeyValuePair<string, int> cur = dirs.Dequeue();
                        // V20-L2: Strict depth 8 ceiling (cur.Value >= 8 skips scanning level-9 subdirs) & 2,000-directory cap against empty-directory floods!
                        if (cur.Value >= 8) continue;
                        string[] subDirs;
                        try { subDirs = Directory.GetDirectories(cur.Key); } catch { continue; }
                        for (int di = 0; !cancelledSub && di < subDirs.Length && namesChecked < maxNamesGlobal && dirsVisited < maxDirsGlobal && ioHits < maxIoHits; di++)
                        {
                            if (isCancelled != null && isCancelled()) { cancelledSub = true; break; }
                            dirsVisited++;
                            string sd = subDirs[di];
                            string dn = Path.GetFileName(sd);
                            // V21-M8: Only skip top-level System Volume Information; DO scan $RECYCLE.BIN on USB drives (common shortcut-worm hiding folder!)
                            if (cur.Value == 0 && string.Equals(dn, "System Volume Information", StringComparison.OrdinalIgnoreCase)) continue;
                            try
                            {
                                if ((File.GetAttributes(sd) & FileAttributes.ReparsePoint) != 0) continue;
                            }
                            catch { continue; }
                            int dirChecked = 0;
                            try
                            {
                                foreach (string sf in Directory.EnumerateFiles(sd))
                                {
                                    if (isCancelled != null && isCancelled()) { cancelledSub = true; break; }
                                    namesChecked++;
                                    dirChecked++;
                                    if (IsDangerousUsbMalwareFile(sf, false))
                                    {
                                        ioHits++;
                                        bool subSh, subRo;
                                        if (InspectAndQuarantineUsbFileCore(sf, driveTag, false, true, out subSh, out subRo))
                                        {
                                            count++;
                                            if (sampleNames.Count < 3) sampleNames.Add(Path.GetFileName(sf));
                                        }
                                        else if (subRo)
                                        {
                                            roCount++;
                                            if (roSamples.Count < 3) roSamples.Add(Path.GetFileName(sf));
                                        }
                                        else if (subSh && lockedPathsOut != null && lockedPathsOut.Count < 64) lockedPathsOut.Add(sf);
                                        if (ioHits >= maxIoHits) break;
                                    }
                                    if (dirChecked >= maxNamesPerDir || namesChecked >= maxNamesGlobal) break;
                                }
                            }
                            catch { }
                            if (!cancelledSub) dirs.Enqueue(new KeyValuePair<string, int>(sd, cur.Value + 1));
                        }
                    }
                }

                // V16-L3: Only restore hidden top-level folders when shortcut (.lnk) worms were actually quarantined in drive root
                if (rootLnkCount > 0)
                {
                    string[] topDirs = Directory.GetDirectories(rootDir);
                    for (int i = 0; i < topDirs.Length; i++)
                    {
                        string dn = Path.GetFileName(topDirs[i]);
                        if (string.Equals(dn, "System Volume Information", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(dn, "$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase) ||
                            dn.StartsWith(".", StringComparison.Ordinal))
                        {
                            continue;
                        }
                        try
                        {
                            DirectoryInfo di = new DirectoryInfo(topDirs[i]);
                            if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                            if ((di.Attributes & FileAttributes.Hidden) != 0)
                            {
                                di.Attributes &= ~(FileAttributes.Hidden | FileAttributes.System);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            // TG-H1: Emit 1 concise summary alert for the entire USB scan instead of 50-500 alerts!
            if (count > 0)
            {
                string tagLbl = string.IsNullOrEmpty(driveTag) ? "USB" : driveTag;
                string samples = sampleNames.Count > 0 ? string.Join(", ", sampleNames.ToArray()) : "file mencurigakan";
                string sumMsg = count == 1
                    ? string.Format("[{0}] File berbahaya dikarantina: {1}", tagLbl, samples)
                    : string.Format("[{0}] {1} file berbahaya dikarantina (contoh: {2}{3})", tagLbl, count, samples, count > sampleNames.Count ? ", ..." : "");
                try
                {
                    Dictionary<string, object> sumCfg = LoadSecurityConfig();
                    SendAlertFromConfigAsync(sumCfg, "Ancaman Flashdisk Dikarantina", sumMsg, true);
                }
                catch { }
            }
            if (roCount > 0)
            {
                string roTagLbl = string.IsNullOrEmpty(driveTag) ? "USB" : driveTag;
                if (ShouldEmitCooldownAlert("MAL_RO_DRIVE_" + roTagLbl, 300.0))
                {
                    string rSamples = roSamples.Count > 0 ? string.Join(", ", roSamples.ToArray()) : "file mencurigakan";
                    string roSumMsg = roCount == 1
                        ? string.Format("[{0}] Ancaman terdeteksi di USB baca-saja (tidak dapat dipindah): {1}", roTagLbl, rSamples)
                        : string.Format("[{0}] {1} ancaman terdeteksi di USB baca-saja (contoh: {2}{3})", roTagLbl, roCount, rSamples, roCount > roSamples.Count ? ", ..." : "");
                    try
                    {
                        Dictionary<string, object> roSumCfg = LoadSecurityConfig();
                        SendAlertFromConfigAsync(roSumCfg, "Ancaman Terdeteksi di USB Baca-Saja", roSumMsg, true);
                    }
                    catch { }
                }
            }
            return count;
        }

        // ---------------- ANTI-BADUSB ENGINE ----------------

        public bool IsAntiBadUsbEnabled()
        {
            return GetBool(LoadSecurityConfig(), "AntiBadUsbEnabled", false);
        }

        public void SetAntiBadUsbEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Proteksi Anti-BadUSB");
                cfg["AntiBadUsbEnabled"] = enabled;
                SaveSecurityConfig(cfg);
                WriteLog("SHIELD_CFG", enabled ? "Proteksi Anti-BadUSB diaktifkan" : "Proteksi Anti-BadUSB dimatikan");
            }
            finally { _gate.Release(); }
        }

        public HashSet<string> GetPresentUsbHidRootIds()
        {
            HashSet<string> roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);
                List<Dictionary<string, object>> wl = null;
                Dictionary<string, object> cfg = null;
                try { wl = LoadWhitelistRaw(false); } catch { }
                try { cfg = LoadSecurityConfig(); } catch { }
                bool mkOn = cfg != null && GetBool(cfg, "MasterKeyEnabled", false);
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    if (string.Equals(n.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(n.Service, "kbdhid", StringComparison.OrdinalIgnoreCase))
                    {
                        string kbRoot = ResolvePhysicalUsbRootInstanceId(n, graph);
                        if (string.IsNullOrEmpty(kbRoot)) continue;
                        if (wl != null && wl.Count > 0 && IsWhitelistedInGraph(kbRoot, wl, graph)) continue;
                        if (mkOn && IsNodeMatchingMasterKey(kbRoot, graph, cfg)) continue;
                        roots.Add(kbRoot);
                    }
                }
            }
            catch { }
            return roots;
        }

        public static HashSet<string> ScanPresentUsbHidRootIdsStatic()
        {
            HashSet<string> roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    if (string.Equals(n.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(n.Service, "kbdhid", StringComparison.OrdinalIgnoreCase))
                    {
                        string kbRoot = ResolvePhysicalUsbRootInstanceId(n, graph);
                        if (!string.IsNullOrEmpty(kbRoot)) roots.Add(kbRoot);
                    }
                }
            }
            catch { }
            return roots;
        }

        public string HandleBadUsbAttackDetected(HashSet<string> trustedBaselineIds)
        {
            Dictionary<string, object> cfgForAlert = null;
            string descOut = "Injeksi ketikan cepat BadUSB ditahan otomatis";
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                cfgForAlert = cfg;
                List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);

                List<string> neutralizedNames = new List<string>();
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    if (!string.Equals(n.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(n.Service, "kbdhid", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string usbRoot = ResolvePhysicalUsbRootInstanceId(n, graph);
                    if (string.IsNullOrEmpty(usbRoot)) continue;
                    if (trustedBaselineIds != null && trustedBaselineIds.Contains(usbRoot)) continue;
                    if (IsNodeMatchingMasterKey(usbRoot, graph, cfg) || IsWhitelistedInGraph(usbRoot, wl, graph)) continue;

                    FastPnp.SetDeviceState(n.InstanceId, false);
                    FastPnp.SetDeviceState(usbRoot, false);

                    PnpNode rNode;
                    string label = graph.TryGetValue(usbRoot, out rNode) ? CleanHardwareName(rNode.DisplayName, 40) : ExtractBaseHardwareId(usbRoot);
                    string item = label + " (" + ExtractBaseHardwareId(usbRoot) + ")";
                    if (!neutralizedNames.Contains(item)) neutralizedNames.Add(item);
                }

                string desc = neutralizedNames.Count > 0
                    ? ("Serangan ketikan cepat BadUSB diputus: " + string.Join(", ", neutralizedNames.ToArray()))
                    : "Injeksi ketikan cepat BadUSB ditahan otomatis";

                WriteLog("BADUSB", desc);
                descOut = desc;
            }
            finally { _gate.Release(); }
            if (cfgForAlert != null && ShouldEmitCooldownAlert("BADUSB_ALERT", 60.0))
            {
                SendAlertFromConfigAsync(cfgForAlert, "Serangan BadUSB Diblokir", descOut, true);
            }
            return descOut;
        }

        // ---------------- OFFLINE EMERGENCY OTP & TELEGRAM REQUEST ----------------

        public static string GetMachineOtpTag(string machineName)
        {
            string norm = string.IsNullOrWhiteSpace(machineName) ? "WINPC" : machineName.Trim().ToUpperInvariant();
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes("DPTAG:" + norm));
                StringBuilder sb = new StringBuilder(4);
                for (int i = 0; i < 4; i++)
                {
                    sb.Append(RecoveryAlphabet[h[i] % RecoveryAlphabet.Length]);
                }
                return sb.ToString();
            }
        }

        public static int GetServerTempPinSlotAndRemainingSeconds(DateTime utcTime, out int remainingSeconds)
        {
            DateTime epoch = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            long totalSecs = (long)(utcTime.ToUniversalTime() - epoch).TotalSeconds;
            if (totalSecs < 0) totalSecs = 0;
            remainingSeconds = 300 - (int)(totalSecs % 300L);
            return (int)((totalSecs / 300L) % 10000L);
        }

        private static int GetOtpWindowSlot(DateTime utcTime)
        {
            int dummyRem;
            return GetServerTempPinSlotAndRemainingSeconds(utcTime, out dummyRem);
        }

        public bool IsTimedUnlockCurrentlyActive()
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            if (!GetBool(cfg, "TimedUnlockActive", false)) return false;
            return DateTime.UtcNow < ParseTimedUntilUtc(cfg);
        }

        public string GetCurrentOtpChallenge()
        {
            string tag = GetMachineOtpTag(Environment.MachineName);
            int slot = GetOtpWindowSlot(DateTime.UtcNow);
            return string.Format("{0}-{1:D4}", tag, slot);
        }

        public static string ComputeOtpForChallengeSecret(string otpSecret, string challengeCode)
        {
            if (string.IsNullOrEmpty(otpSecret) || string.IsNullOrWhiteSpace(challengeCode)) return string.Empty;
            string clean = Regex.Replace(challengeCode, @"[^A-Za-z0-9]", "").ToUpperInvariant();
            if (clean.Length != 8) return string.Empty;

            string pcTag = clean.Substring(0, 4);
            string slot4 = clean.Substring(4, 4);
            int slotCheck;
            if (!int.TryParse(slot4, out slotCheck)) return string.Empty;

            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(otpSecret)))
            {
                byte[] digest = hmac.ComputeHash(Encoding.UTF8.GetBytes("DPOTP15:" + pcTag + ":" + slot4));
                uint codeNum = ((uint)(digest[0] & 0x7F) << 24) |
                               ((uint)digest[1] << 16) |
                               ((uint)digest[2] << 8) |
                               (uint)digest[3];
                int sixDigits = (int)(codeNum % 1000000U);
                string d6 = sixDigits.ToString("D6");
                return d6.Substring(0, 3) + "-" + d6.Substring(3, 3);
            }
        }

        public static string ComputeServerTempPinForSlot(string otpSecret, int slot)
        {
            if (string.IsNullOrEmpty(otpSecret)) return string.Empty;
            int normSlot = ((slot % 10000) + 10000) % 10000;
            string slot4 = normSlot.ToString("D4");
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(otpSecret)))
            {
                byte[] digest = hmac.ComputeHash(Encoding.UTF8.GetBytes("DPTEMPPIN5:" + slot4));
                uint codeNum = ((uint)(digest[0] & 0x7F) << 24) |
                               ((uint)digest[1] << 16) |
                               ((uint)digest[2] << 8) |
                               (uint)digest[3];
                int sixDigits = (int)(codeNum % 1000000U);
                string d6 = sixDigits.ToString("D6");
                return d6.Substring(0, 3) + "-" + d6.Substring(3, 3);
            }
        }

        public string GetCurrentServerTempPin()
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            if (role == "Coordinator")
            {
                Dictionary<string, object> cpSec;
                List<Dictionary<string, object>> cpWl, cpBl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> grpDummy;
                bool lf;
                LoadClientPolicyBundleWithGroupsInternal(out cpSec, out cpWl, out cpBl, out upd, out grpDummy, out lf, false);
                string cpSecret = (!lf && cpSec != null) ? GetStr(cpSec, "OtpSecret", "") : string.Empty;
                if (!string.IsNullOrEmpty(cpSecret))
                {
                    return ComputeServerTempPinForSlot(cpSecret, GetOtpWindowSlot(DateTime.UtcNow));
                }
            }
            string secret = GetStr(cfg, "OtpSecret", "");
            return ComputeServerTempPinForSlot(secret, GetOtpWindowSlot(DateTime.UtcNow));
        }

        public string GenerateAdminOtpForChallenge(string challengeCode)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            if (role == "Coordinator")
            {
                Dictionary<string, object> cpSec;
                List<Dictionary<string, object>> cpWl, cpBl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> grpDummy;
                bool lf;
                LoadClientPolicyBundleWithGroupsInternal(out cpSec, out cpWl, out cpBl, out upd, out grpDummy, out lf, false);
                string cpSecret = (!lf && cpSec != null) ? GetStr(cpSec, "OtpSecret", "") : string.Empty;
                if (!string.IsNullOrEmpty(cpSecret))
                {
                    return ComputeOtpForChallengeSecret(cpSecret, challengeCode);
                }
            }
            string secret = GetStr(cfg, "OtpSecret", "");
            return ComputeOtpForChallengeSecret(secret, challengeCode);
        }

        public bool VerifyAndConsumeEmergencyOtp(string otpInput, int unlockMinutes)
        {
            int dummyLock;
            return VerifyAndConsumeEmergencyOtp(otpInput, unlockMinutes, out dummyLock);
        }

        public bool VerifyAndConsumeEmergencyOtp(string otpInput, int unlockMinutes, out int lockoutSecondsOut)
        {
            lockoutSecondsOut = 0;
            string digits = Regex.Replace(otpInput ?? "", @"[^0-9]", "");
            bool matched = false;
            string matchedSlotKey = string.Empty;
            int failStreakAfter = 0;
            Dictionary<string, object> failCfgSnap = null;

            _gate.Wait();
            bool heldAuthMtx = false;
            Mutex authMtx = AcquireAuthCrossProcessMutex(out heldAuthMtx);
            try
            {
                // V21-M2: Fail closed if cross-process auth mutex could not be acquired (blocks parallel OTP replay!)
                if (!heldAuthMtx) return false;
                bool secReadErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out secReadErr);
                string secret = GetStr(cfg, "OtpSecret", "");
                // Fail-closed when security.json is unreadable because UsedOtpTokens cannot be persisted (prevents OTP replay)
                if (secReadErr) return false;
                bool otpClamp;
                int otpRem = ComputeSafeLockoutRemainingSeconds(GetStr(cfg, "PinLockoutUntilTicks", "0"), out otpClamp);
                if (otpClamp) ReclampLockoutDeadlineInCfgLocked(cfg, "PinLockoutUntilTicks", otpRem);
                if (otpRem > 0)
                {
                    lockoutSecondsOut = otpRem;
                    return false;
                }
                List<string> candidateSecrets = new List<string>();
                if (!string.IsNullOrEmpty(secret)) candidateSecrets.Add(secret);
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Coordinator")
                {
                    Dictionary<string, object> cpSecOtp;
                    List<Dictionary<string, object>> cpWlOtp, cpBlOtp;
                    string cpUpdOtp;
                    LoadClientPolicyBundleInternal(out cpSecOtp, out cpWlOtp, out cpBlOtp, out cpUpdOtp);
                    string cpOtpSec = GetStr(cpSecOtp, "OtpSecret", "");
                    if (!string.IsNullOrEmpty(cpOtpSec) && !string.Equals(cpOtpSec, secret, StringComparison.Ordinal))
                    {
                        candidateSecrets.Add(cpOtpSec);
                    }
                }

                if (digits.Length == 6 && candidateSecrets.Count > 0)
                {
                    string formattedInput = digits.Substring(0, 3) + "-" + digits.Substring(3, 3);
                    List<string> used = new List<string>(
                        GetStr(cfg, "UsedOtpTokens", "").Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries));

                    string myTag = GetMachineOtpTag(Environment.MachineName);
                    int curSlot = GetOtpWindowSlot(DateTime.UtcNow);

                    int[] candidateSlots = new int[] {
                        curSlot,
                        (curSlot + 9999) % 10000,
                        (curSlot + 1) % 10000
                    };

                    // 1) Server-wide 6-digit Temporary PIN (rotates every 5 minutes, synced via Server LAN OtpSecret)
                    for (int sIdx = 0; sIdx < candidateSecrets.Count && !matched; sIdx++)
                    {
                        string secCandidate = candidateSecrets[sIdx];
                        for (int i = 0; i < candidateSlots.Length; i++)
                        {
                            int sl = candidateSlots[i];
                            string expectedSrv = ComputeServerTempPinForSlot(secCandidate, sl);
                            string srvTokenRecord = string.Format("PIN5-{0:D4}={1}", sl, digits);
                            if (FleetCrypto.ConstantTimeEquals(expectedSrv, formattedInput) && !used.Contains(srvTokenRecord))
                            {
                                matched = true;
                                matchedSlotKey = srvTokenRecord;
                                used.Add(srvTokenRecord);
                                while (used.Count > 24) used.RemoveAt(0);
                                cfg["UsedOtpTokens"] = string.Join(",", used.ToArray());
                                cfg["PinFailedStreak"] = 0;
                                cfg["PinLockoutUntilTicks"] = "0";
                                cfg["__LockoutDirty"] = true;
                                SaveSecurityConfig(cfg);
                                break;
                            }
                        }
                    }

                    // 2) Legacy per-PC challenge OTP fallback (kept for backward compatibility)
                    if (!matched && !string.IsNullOrEmpty(secret))
                    {
                        for (int i = 0; i < candidateSlots.Length; i++)
                        {
                            string ch = string.Format("{0}-{1:D4}", myTag, candidateSlots[i]);
                            string expected = ComputeOtpForChallengeSecret(secret, ch);
                            string tokenRecord = ch + "=" + digits;
                            if (FleetCrypto.ConstantTimeEquals(expected, formattedInput) && !used.Contains(tokenRecord))
                            {
                                matched = true;
                                matchedSlotKey = tokenRecord;
                                used.Add(tokenRecord);
                                while (used.Count > 24) used.RemoveAt(0);
                                cfg["UsedOtpTokens"] = string.Join(",", used.ToArray());
                                cfg["PinFailedStreak"] = 0;
                                cfg["PinLockoutUntilTicks"] = "0";
                                cfg["__LockoutDirty"] = true;
                                SaveSecurityConfig(cfg);
                                break;
                            }
                        }
                    }
                }

                if (!matched)
                {
                    int streak = 0;
                    int.TryParse(GetStr(cfg, "PinFailedStreak", "0"), out streak);
                    streak++;
                    failStreakAfter = streak;
                    int lockSecs = CalculatePinLockoutSeconds(streak);
                    cfg["PinFailedStreak"] = streak;
                    if (lockSecs > 0)
                    {
                        cfg["PinLockoutUntilTicks"] = DateTime.UtcNow.AddSeconds(lockSecs).Ticks.ToString();
                        lockoutSecondsOut = lockSecs;
                    }
                    cfg["__LockoutDirty"] = true;
                    SaveSecurityConfig(cfg);
                    failCfgSnap = cfg;
                }
            }
            finally
            {
                if (authMtx != null)
                {
                    if (heldAuthMtx) { try { authMtx.ReleaseMutex(); } catch { } }
                    try { authMtx.Dispose(); } catch { }
                }
                _gate.Release();
            }

            if (!matched)
            {
                WriteLog("AUTH_FAIL", string.Format("PIN Sementara salah atau sudah terpakai (gagal ke-{0})", failStreakAfter));
                if (lockoutSecondsOut > 0 && failCfgSnap != null)
                {
                    WriteLog("AUTH_LOCKOUT", string.Format("Salah PIN Sementara {0}x -> dikunci {1} detik", failStreakAfter, lockoutSecondsOut));
                    SendAlertFromConfigAsync(
                        failCfgSnap,
                        string.Format("PIN Sementara Salah {0}x", failStreakAfter),
                        string.Format("Salah {1}x beruntun. Akses dikunci {0} detik.", lockoutSecondsOut, failStreakAfter),
                        true);
                }
                return false;
            }

            int mins = unlockMinutes > 0 ? unlockMinutes : 15;
            if (!_portable)
            {
                StartTimedUnlock(mins);
            }
            WriteLog("OTP_UNLOCK", string.Format("Akses USB dibuka {0} menit memakai PIN Sementara ({1})", mins, matchedSlotKey.Split('=')[0]));
            return true;
        }

        public bool RequestPermissionViaTelegram(string reasonNote, out string errorMsg)
        {
            errorMsg = string.Empty;
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            string reason = string.IsNullOrWhiteSpace(reasonNote) ? "Perlu akses USB sementara" : reasonNote.Trim();
            string detail = string.Format("Keperluan: {0}", reason);

            if (role == "Agent")
            {
                string hubUrl = GetStr(cfg, "FleetHubUrl", "").Trim();
                string fleetKey = GetStr(cfg, "FleetSecretKey", "").Trim();
                if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(fleetKey))
                {
                    errorMsg = "Alamat Server atau Kunci Koneksi belum diatur pada PC Klien ini.";
                    return false;
                }
                bool sentHub = FleetAgentClient.SendEventDetailed(
                    hubUrl,
                    fleetKey,
                    GetLocalDeviceUniqueId(),
                    "OTP_REQUEST",
                    "Permintaan Izin Buka USB (15 Menit)",
                    detail,
                    GenerateShortApprovalId(),
                    null,
                    null,
                    out errorMsg);
                if (sentHub)
                {
                    WriteLog("OTP_REQ", "Permintaan izin buka USB (15 menit) dikirim via Server LAN");
                }
                else if (string.IsNullOrEmpty(errorMsg))
                {
                    errorMsg = "Gagal menghubungi Server LAN. Periksa koneksi jaringan ke PC Server.";
                }
                return sentHub;
            }

            string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            string chat = GetStr(cfg, "TelegramChatId", "").Trim();
            string adminIds = GetStr(cfg, "TelegramAdminIds", "").Trim();
            string wh = GetStr(cfg, "WebhookUrl", "").Trim();
            List<string> tgTargets = ResolveOutboundTelegramTargetChats(chat, adminIds);
            bool hasTg = !string.IsNullOrEmpty(token) && tgTargets.Count > 0;
            bool hasWh = !string.IsNullOrEmpty(wh);

            if (!hasTg && !hasWh)
            {
                errorMsg = "Bot Telegram belum diatur di PC ini. Minta PIN Sementara 6 digit ke Admin.";
                return false;
            }

            string myDevId = GetLocalDeviceUniqueId();
            string reqMarkup = GetBool(cfg, "TelegramRemoteEnabled", true)
                ? BuildOtpRequestInlineMarkup(myDevId, GenerateShortApprovalId())
                : "NONE";

            bool ok = false;
            string firstErr = string.Empty;
            if (!hasTg)
            {
                string ignR;
                ok = DispatchAlertInstance(string.Empty, string.Empty, wh, "Permintaan Izin Buka USB (15 Menit)", detail, null, null, reqMarkup, false, out ignR, out firstErr);
            }
            else
            {
                for (int ti = 0; ti < tgTargets.Count; ti++)
                {
                    string whForThis = (ti == 0) ? wh : string.Empty;
                    string resolvedChat, tErr;
                    if (DispatchAlertInstance(token, tgTargets[ti], whForThis, "Permintaan Izin Buka USB (15 Menit)", detail, null, null, reqMarkup, false, out resolvedChat, out tErr))
                    {
                        ok = true;
                        if (ti == 0 && !string.IsNullOrEmpty(chat) && !string.IsNullOrEmpty(resolvedChat) && !string.Equals(resolvedChat, chat, StringComparison.OrdinalIgnoreCase))
                        {
                            _gate.Wait();
                            try { PersistUpgradedNumericChatIdLocked(chat, resolvedChat); }
                            catch { }
                            finally { _gate.Release(); }
                        }
                    }
                    else if (string.IsNullOrEmpty(firstErr))
                    {
                        firstErr = tErr;
                    }
                }
            }
            if (ok)
            {
                WriteLog("OTP_REQ", "Permintaan izin buka USB (15 menit) dikirim ke Telegram Admin");
                errorMsg = string.Empty;
            }
            else
            {
                errorMsg = firstErr;
            }
            return ok;
        }


        // ---------------- V3.1.0 SUITE: QUARANTINE MANAGER, FORENSICS, IDLE LOCK, TELEGRAM BOT & SYSTEM INSTALL ----------------

        private static string FormatFileSizeShort(long bytes)
        {
            if (bytes < 1024L) return bytes + " B";
            if (bytes < 1048576L) return string.Format("{0:0.0} KB", bytes / 1024.0);
            return string.Format("{0:0.0} MB", bytes / 1048576.0);
        }

        private List<Dictionary<string, object>> LoadQuarantineIndexRawInternal()
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            bool existed;
            bool readErr;
            object raw = ReadJsonFileWithBackupFallback<object>(_quarantineIndexFile, out existed, out readErr);
            if (raw == null) return list;
            try
            {
                IEnumerable arr = raw as IEnumerable;
                if (arr != null && !(raw is string) && !(raw is IDictionary))
                {
                    foreach (object o in arr)
                    {
                        Dictionary<string, object> d = o as Dictionary<string, object>;
                        if (d != null) list.Add(d);
                    }
                }
            }
            catch { }
            return list;
        }

        private void SaveQuarantineIndexRawInternal(List<Dictionary<string, object>> list)
        {
            try
            {
                EnsureDirs(false);
                WriteFileAtomicWithBackup(_quarantineIndexFile, _json.Serialize(list));
            }
            catch { }
        }

        internal void RecordQuarantineIndexEntryForTest(string quarFile, string origName, string origPath, string driveTag, long sizeBytes)
        {
            RecordQuarantineIndexEntryInternal(quarFile, origName, origPath, driveTag, sizeBytes);
        }

        private void SafeDeleteQuarantineFileLocked(string qFileName)
        {
            if (string.IsNullOrWhiteSpace(qFileName)) return;
            string leaf = Path.GetFileName(qFileName.Trim());
            if (string.IsNullOrEmpty(leaf) || !leaf.EndsWith(".quar", StringComparison.OrdinalIgnoreCase)) return;
            string full = Path.Combine(_quarantineDir, leaf);
            try
            {
                if (!File.Exists(full)) return;
                if (NativeWin32.IsPathOrAncestorReparsePoint(full, _quarantineDir, false)) return;
                try { File.SetAttributes(full, FileAttributes.Normal); } catch { }
                File.Delete(full);
            }
            catch { }
        }

        private void RecordQuarantineIndexEntryInternal(string quarFile, string origName, string origPath, string driveTag, long sizeBytes)
        {
            lock (_quarIndexLock)
            {
                try
                {
                    List<Dictionary<string, object>> idx = LoadQuarantineIndexRawInternal();
                    Dictionary<string, object> item = new Dictionary<string, object>();
                    item["QuarantineFileName"] = quarFile;
                    item["OriginalName"] = origName;
                    item["OriginalPath"] = origPath;
                    item["DriveTag"] = driveTag;
                    item["QuarantinedAt"] = DateTime.Now.ToString("dd/MM HH:mm:ss");
                    item["SizeBytes"] = sizeBytes.ToString();
                    idx.Insert(0, item);
                    if (idx.Count > 200)
                    {
                        for (int ei = 200; ei < idx.Count; ei++)
                        {
                            SafeDeleteQuarantineFileLocked(GetStr(idx[ei], "QuarantineFileName", ""));
                        }
                        idx.RemoveRange(200, idx.Count - 200);
                    }
                    // Also prune oldest orphan/excess .quar files beyond 200 files or 256 MB total disk budget
                    try
                    {
                        if (Directory.Exists(_quarantineDir))
                        {
                            FileInfo[] allQ = new DirectoryInfo(_quarantineDir).GetFiles("*.quar");
                            if (allQ.Length > 200)
                            {
                                Array.Sort(allQ, delegate(FileInfo a, FileInfo b) { return b.CreationTimeUtc.CompareTo(a.CreationTimeUtc); });
                                for (int oi = 200; oi < allQ.Length; oi++) SafeDeleteQuarantineFileLocked(allQ[oi].Name);
                            }
                            allQ = new DirectoryInfo(_quarantineDir).GetFiles("*.quar");
                            long totalBytes = 0L;
                            for (int bi = 0; bi < allQ.Length; bi++) totalBytes += allQ[bi].Length;
                            const long MaxQuarDirBytes = 256L * 1024L * 1024L;
                            if (totalBytes > MaxQuarDirBytes)
                            {
                                Array.Sort(allQ, delegate(FileInfo a, FileInfo b) { return a.CreationTimeUtc.CompareTo(b.CreationTimeUtc); });
                                HashSet<string> prunedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                                for (int bi = 0; bi < allQ.Length && totalBytes > MaxQuarDirBytes; bi++)
                                {
                                    if (string.Equals(allQ[bi].Name, quarFile, StringComparison.OrdinalIgnoreCase)) continue;
                                    totalBytes -= allQ[bi].Length;
                                    prunedNames.Add(allQ[bi].Name);
                                    SafeDeleteQuarantineFileLocked(allQ[bi].Name);
                                }
                                if (prunedNames.Count > 0)
                                {
                                    for (int ii = idx.Count - 1; ii >= 0; ii--)
                                    {
                                        if (prunedNames.Contains(GetStr(idx[ii], "QuarantineFileName", ""))) idx.RemoveAt(ii);
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                    SaveQuarantineIndexRawInternal(idx);
                }
                catch { }
            }
        }

        private List<QuarantineItem> LoadQuarantineItemsInternal()
        {
            List<QuarantineItem> result = new List<QuarantineItem>();
            try
            {
                if (!Directory.Exists(_quarantineDir)) return result;
                List<Dictionary<string, object>> idx = LoadQuarantineIndexRawInternal();
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (Dictionary<string, object> d in idx)
                {
                    string qf = GetStr(d, "QuarantineFileName", "");
                    if (string.IsNullOrEmpty(qf)) continue;
                    string full = Path.Combine(_quarantineDir, qf);
                    if (!File.Exists(full)) continue;
                    seen.Add(qf);

                    long sz = 0;
                    if (!long.TryParse(GetStr(d, "SizeBytes", "0"), out sz) || sz <= 0)
                    {
                        try { sz = new FileInfo(full).Length; } catch { }
                    }
                    result.Add(new QuarantineItem {
                        QuarantineFileName = qf,
                        OriginalName = GetStr(d, "OriginalName", qf),
                        OriginalPath = GetStr(d, "OriginalPath", ""),
                        DriveTag = GetStr(d, "DriveTag", "USB"),
                        QuarantinedAt = GetStr(d, "QuarantinedAt", ""),
                        SizeLabel = FormatFileSizeShort(sz)
                    });
                }

                // Also discover any legacy .quar files from earlier sessions not yet in index
                FileInfo[] extra = new DirectoryInfo(_quarantineDir).GetFiles("*.quar");
                Array.Sort(extra, delegate(FileInfo a, FileInfo b) { return b.CreationTimeUtc.CompareTo(a.CreationTimeUtc); });
                foreach (FileInfo fi in extra)
                {
                    if (seen.Contains(fi.Name)) continue;
                    string rawBase = fi.Name.Substring(0, fi.Name.Length - 5);
                    string origNm = rawBase;
                    if (rawBase.Length > 27 && rawBase[8] == '_' && rawBase[15] == '_' && rawBase[19] == '_' && rawBase[26] == '_')
                    {
                        origNm = rawBase.Substring(27);
                    }
                    else if (rawBase.Length > 20 && rawBase[8] == '_' && rawBase[15] == '_' && rawBase[19] == '_')
                    {
                        origNm = rawBase.Substring(20);
                    }
                    result.Add(new QuarantineItem {
                        QuarantineFileName = fi.Name,
                        OriginalName = origNm,
                        OriginalPath = "",
                        DriveTag = "USB",
                        QuarantinedAt = fi.CreationTime.ToString("dd/MM HH:mm:ss"),
                        SizeLabel = FormatFileSizeShort(fi.Length)
                    });
                }
            }
            catch { }
            return result;
        }

        public bool RestoreQuarantineItem(string quarFileName, string destinationPath, out string errorMsg)
        {
            errorMsg = string.Empty;
            if (string.IsNullOrWhiteSpace(quarFileName) || string.IsNullOrWhiteSpace(destinationPath))
            {
                errorMsg = "Lokasi tujuan pemulihan belum ditentukan.";
                return false;
            }
            _gate.Wait();
            bool bypassAdded = false;
            try
            {
                EnsureNotServerManagedAgentInternal(null, "Karantina File");
                if (!IsNonPortableIoPathSafe(_quarantineDir))
                {
                    errorMsg = "Direktori karantina tidak aman (terdeteksi symlink/junction).";
                    return false;
                }
                string cleanQuarName = Path.GetFileName(quarFileName ?? string.Empty);
                if (string.IsNullOrEmpty(cleanQuarName) || !cleanQuarName.EndsWith(".quar", StringComparison.OrdinalIgnoreCase))
                {
                    errorMsg = "Nama file karantina tidak valid.";
                    return false;
                }
                if (NativeWin32.IsPathOrAncestorReparsePoint(destinationPath, null, true))
                {
                    errorMsg = "Lokasi tujuan pemulihan ditolak karena terdeteksi symlink/junction.";
                    return false;
                }
                string src = Path.Combine(_quarantineDir, cleanQuarName);
                if (!File.Exists(src) || NativeWin32.IsPathOrAncestorReparsePoint(src, null))
                {
                    errorMsg = "File karantina sudah tidak ditemukan.";
                    return false;
                }
                string destDir = Path.GetDirectoryName(destinationPath);
                if (!string.IsNullOrEmpty(destDir) && !Directory.Exists(destDir))
                {
                    Directory.CreateDirectory(destDir);
                }

                string restoreBypassKey = NativeWin32.NormalizeCanonicalPath(destinationPath);
                if (string.IsNullOrEmpty(restoreBypassKey)) restoreBypassKey = destinationPath;
                string restoredSha = ComputeSmallFileSha256Hex(src);
                lock (_restoredBypassUntil)
                {
                    _restoredBypassUntil[restoreBypassKey] = DateTime.UtcNow.AddSeconds(12);
                    bypassAdded = true;
                }
                // V18-M8: Persist cross-process exemption (path + SHA-256) so Windows Service never immediately re-quarantines Admin-restored files
                RecordCrossProcessRestoredExemption(restoreBypassKey, restoredSha);

                // V21-H15: Handle-verified copy (blocks symlink/junction TOCTOU AND NTFS hard-link overwrites!) before removing quarantined copy
                string restoreCopyErr;
                if (!NativeWin32.SafeCopyFileNoReparseOrHardLink(src, destinationPath, out restoreCopyErr))
                {
                    throw new IOException("Pemulihan karantina ditolak demi keamanan: " + restoreCopyErr);
                }
                try { File.SetAttributes(src, FileAttributes.Normal); } catch { }
                try { File.Delete(src); } catch { }

                lock (_quarIndexLock)
                {
                    List<Dictionary<string, object>> idx = LoadQuarantineIndexRawInternal();
                    List<Dictionary<string, object>> kept = new List<Dictionary<string, object>>();
                    foreach (Dictionary<string, object> d in idx)
                    {
                        string qn = GetStr(d, "QuarantineFileName", "");
                        if (!string.Equals(qn, cleanQuarName, StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(qn, quarFileName, StringComparison.OrdinalIgnoreCase))
                            kept.Add(d);
                    }
                    SaveQuarantineIndexRawInternal(kept);
                }

                WriteLog("QUAR_RESTORE", "File karantina dipulihkan ke " + destinationPath);
                return true;
            }
            catch (Exception ex)
            {
                if (bypassAdded)
                {
                    string rbKey = NativeWin32.NormalizeCanonicalPath(destinationPath);
                    if (string.IsNullOrEmpty(rbKey)) rbKey = destinationPath;
                    lock (_restoredBypassUntil) { _restoredBypassUntil.Remove(rbKey); }
                    RemoveCrossProcessRestoredExemption(rbKey);
                }
                errorMsg = ex.Message;
                return false;
            }
            finally { _gate.Release(); }
        }

        public bool DeleteQuarantineItem(string quarFileName)
        {
            if (string.IsNullOrWhiteSpace(quarFileName)) return false;
            _gate.Wait();
            try
            {
                EnsureNotServerManagedAgentInternal(null, "Karantina File");
                if (!IsNonPortableIoPathSafe(_quarantineDir)) return false;
                string cleanQuarName = Path.GetFileName(quarFileName);
                if (string.IsNullOrEmpty(cleanQuarName) || !cleanQuarName.EndsWith(".quar", StringComparison.OrdinalIgnoreCase)) return false;
                string src = Path.Combine(_quarantineDir, cleanQuarName);
                if (File.Exists(src) && !NativeWin32.IsPathOrAncestorReparsePoint(src, null)) File.Delete(src);

                string origName = quarFileName;
                lock (_quarIndexLock)
                {
                    List<Dictionary<string, object>> idx = LoadQuarantineIndexRawInternal();
                    List<Dictionary<string, object>> kept = new List<Dictionary<string, object>>();
                    foreach (Dictionary<string, object> d in idx)
                    {
                        string qn = GetStr(d, "QuarantineFileName", "");
                        if (string.Equals(qn, cleanQuarName, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(qn, quarFileName, StringComparison.OrdinalIgnoreCase))
                            origName = GetStr(d, "OriginalName", cleanQuarName);
                        else
                            kept.Add(d);
                    }
                    SaveQuarantineIndexRawInternal(kept);
                }
                WriteLog("QUAR_DEL", "File karantina dihapus permanen: " + origName);
                return true;
            }
            catch { return false; }
            finally { _gate.Release(); }
        }

        public int ClearAllQuarantine()
        {
            _gate.Wait();
            try
            {
                EnsureNotServerManagedAgentInternal(null, "Karantina File");
                if (!IsNonPortableIoPathSafe(_quarantineDir)) return 0;
                int deleted = 0;
                lock (_quarIndexLock)
                {
                    if (Directory.Exists(_quarantineDir))
                    {
                        foreach (string f in Directory.GetFiles(_quarantineDir, "*.quar"))
                        {
                            try { File.Delete(f); deleted++; } catch { }
                        }
                    }
                    SaveQuarantineIndexRawInternal(new List<Dictionary<string, object>>());
                }
                WriteLog("QUAR_DEL", string.Format("Semua file di karantina dihapus ({0} file)", deleted));
                return deleted;
            }
            finally { _gate.Release(); }
        }

        // ---------------- USB FORENSIC CONNECTION HISTORY ----------------

        private List<Dictionary<string, object>> LoadUsbHistoryRawInternal()
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            bool existed;
            bool readErr;
            object raw = ReadJsonFileWithBackupFallback<object>(_historyFile, out existed, out readErr);
            if (raw == null) return list;
            try
            {
                IEnumerable arr = raw as IEnumerable;
                if (arr != null && !(raw is string) && !(raw is IDictionary))
                {
                    foreach (object o in arr)
                    {
                        Dictionary<string, object> d = o as Dictionary<string, object>;
                        if (d != null) list.Add(d);
                    }
                }
            }
            catch { }
            return list;
        }

        private void SaveUsbHistoryRawInternal(List<Dictionary<string, object>> list)
        {
            try
            {
                EnsureDirs(false);
                if (list.Count > 300) list.RemoveRange(300, list.Count - 300);
                WriteFileAtomicWithBackup(_historyFile, _json.Serialize(list));
            }
            catch { }
        }

        private void SyncUsbHistoryFromConnectedInternal(List<ConnectedUsbItem> connected)
        {
            if (connected == null || _uninstalled) return;
            HashSet<string> nowKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool isInitialSeed;
            lock (_presentHistoryKeys)
            {
                isInitialSeed = !_usbHistoryBaselineSeeded;
            }

            foreach (ConnectedUsbItem ci in connected)
            {
                // Skip wired mouse/keyboard so forensics table stays focused on external storage, phones, dongles, cameras & USB tools
                if (string.Equals(ci.ClassName, "Mouse", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(ci.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(ci.ClassName, "HIDClass", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string key = ci.HardwareId + "|" + (!string.IsNullOrEmpty(ci.SerialNumber) ? ci.SerialNumber : ci.InstanceId);
                nowKeys.Add(key);
                bool newlyPlugged;
                lock (_presentHistoryKeys)
                {
                    newlyPlugged = !_presentHistoryKeys.Contains(key);
                }
                string status = ci.IsMasterKey ? "Kunci Admin" : (ci.Whitelisted ? "Whitelist" : (ci.Active ? "Diizinkan" : "Ditolak"));
                if (newlyPlugged)
                {
                    // On first process scan, seed already-plugged devices without inflating PlugCount on every restart
                    RecordUsbHistoryEntryInternal(ci.Name, ci.ClassName, ci.HardwareId, ci.SerialNumber, ci.InstanceId, status, !isInitialSeed);
                }
            }

            lock (_presentHistoryKeys)
            {
                _presentHistoryKeys.Clear();
                foreach (string k in nowKeys) _presentHistoryKeys.Add(k);
                _usbHistoryBaselineSeeded = true;
            }
        }

        private void RecordUsbHistoryEntryInternal(string name, string className, string hwId, string serial, string instanceId, string status, bool incrementPlug)
        {
            if (string.IsNullOrEmpty(hwId) && string.IsNullOrEmpty(instanceId)) return;
            string key = (hwId ?? "") + "|" + (!string.IsNullOrEmpty(serial) ? serial : (instanceId ?? ""));
            string nowTs = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
            string userStr = Environment.MachineName + "\\" + NativeWin32.GetActiveInteractiveUserName();

            List<Dictionary<string, object>> list = LoadUsbHistoryRawInternal();
            Dictionary<string, object> existing = null;
            int existIdx = -1;
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(GetStr(list[i], "DeviceKey", ""), key, StringComparison.OrdinalIgnoreCase))
                {
                    existing = list[i];
                    existIdx = i;
                    break;
                }
            }

            if (existing != null)
            {
                int plugs = 1;
                int.TryParse(GetStr(existing, "PlugCount", "1"), out plugs);
                if (incrementPlug) plugs++;
                existing["Name"] = string.IsNullOrEmpty(name) ? GetStr(existing, "Name", "Perangkat USB") : name;
                existing["ClassName"] = string.IsNullOrEmpty(className) ? GetStr(existing, "ClassName", "USB") : className;
                existing["LastSeen"] = nowTs;
                existing["LastUser"] = userStr;
                existing["PlugCount"] = plugs;
                existing["LastStatus"] = status;
                if (existIdx > 0)
                {
                    list.RemoveAt(existIdx);
                    list.Insert(0, existing);
                }
            }
            else
            {
                Dictionary<string, object> rec = new Dictionary<string, object>();
                rec["DeviceKey"] = key;
                rec["Name"] = string.IsNullOrEmpty(name) ? "Perangkat USB" : name;
                rec["ClassName"] = string.IsNullOrEmpty(className) ? "USB" : className;
                rec["HardwareId"] = hwId ?? "";
                rec["SerialNumber"] = serial ?? "";
                rec["FirstSeen"] = nowTs;
                rec["LastSeen"] = nowTs;
                rec["LastUser"] = userStr;
                rec["PlugCount"] = 1;
                rec["LastStatus"] = status;
                list.Insert(0, rec);
            }

            SaveUsbHistoryRawInternal(list);
        }

        public void RecordUsbHistoryEventForTest(string name, string className, string hwId, string serial, string status)
        {
            _gate.Wait();
            try
            {
                RecordUsbHistoryEntryInternal(name, className, hwId, serial, hwId + "\\" + serial, status, true);
            }
            finally { _gate.Release(); }
        }

        private List<UsbHistoryItem> LoadUsbHistoryItemsInternal()
        {
            List<UsbHistoryItem> items = new List<UsbHistoryItem>();
            foreach (Dictionary<string, object> d in LoadUsbHistoryRawInternal())
            {
                int plugs = 1;
                int.TryParse(GetStr(d, "PlugCount", "1"), out plugs);
                items.Add(new UsbHistoryItem {
                    DeviceKey = GetStr(d, "DeviceKey", ""),
                    Name = GetStr(d, "Name", ""),
                    ClassName = GetStr(d, "ClassName", ""),
                    HardwareId = GetStr(d, "HardwareId", ""),
                    SerialNumber = GetStr(d, "SerialNumber", ""),
                    FirstSeen = GetStr(d, "FirstSeen", ""),
                    LastSeen = GetStr(d, "LastSeen", ""),
                    LastUser = GetStr(d, "LastUser", ""),
                    PlugCount = plugs,
                    LastStatus = GetStr(d, "LastStatus", "")
                });
            }
            return items;
        }

        public int ExportUsbHistoryCsv(string csvPath)
        {
            if (NativeWin32.IsPathOrAncestorReparsePoint(csvPath, null, true))
            {
                throw new InvalidOperationException("Jalur ekspor riwayat USB tidak aman (terdeteksi symlink/junction).");
            }
            _gate.Wait();
            try
            {
                List<UsbHistoryItem> items = LoadUsbHistoryItemsInternal();
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("Terakhir Dicolok,Pertama Dicolok,Nama Perangkat,Kategori,Hardware ID,Nomor Seri,Akun Pengguna,Jumlah Colok,Status Terakhir");
                foreach (UsbHistoryItem it in items)
                {
                    sb.AppendLine(string.Format("{0},{1},{2},{3},{4},{5},{6},{7},{8}",
                        CsvCell(it.LastSeen),
                        CsvCell(it.FirstSeen),
                        CsvCell(it.Name),
                        CsvCell(it.ClassName),
                        CsvCell(it.HardwareId),
                        CsvCell(string.IsNullOrEmpty(it.SerialNumber) ? "-" : it.SerialNumber),
                        CsvCell(it.LastUser),
                        it.PlugCount,
                        CsvCell(it.LastStatus)));
                }
                // V21-H15: Handle-verified write rejects NTFS hard-link / junction TOCTOU overwrites!
                string histCsvErr;
                if (!NativeWin32.SafeWriteAllTextNoReparseOrHardLink(csvPath, sb.ToString(), new UTF8Encoding(true), out histCsvErr))
                {
                    throw new IOException("Gagal menulis file riwayat CSV: " + histCsvErr);
                }
                WriteLog("LOG_EXPORT", string.Format("Diekspor {0} riwayat perangkat USB ke {1}", items.Count, Path.GetFileName(csvPath)));
                return items.Count;
            }
            finally { _gate.Release(); }
        }

        public void ClearUsbHistory()
        {
            _gate.Wait();
            try
            {
                EnsureNotServerManagedAgentInternal(null, "Riwayat USB");
                SaveUsbHistoryRawInternal(new List<Dictionary<string, object>>());
                lock (_presentHistoryKeys)
                {
                    _presentHistoryKeys.Clear();
                    _usbHistoryBaselineSeeded = false;
                }
                WriteLog("LOG_CLEAR", "Riwayat perangkat USB dibersihkan");
            }
            finally { _gate.Release(); }
        }

        // ---------------- IDLE & SESSION-LOCK (WIN+L) AUTO-LOCK ----------------

        public void GetIdleLockConfigFast(out bool enabledOut, out int minutesOut)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            enabledOut = GetBool(cfg, "IdleLockEnabled", false);
            minutesOut = 0;
            int.TryParse(GetStr(cfg, "IdleLockMinutes", "0"), out minutesOut);
            if (minutesOut < 0) minutesOut = 0;
        }

        public void SaveIdleLockConfig(bool enabled, int idleMinutes, string targetMode)
        {
            if (_uninstalled) return;
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Kunci Otomatis saat Diam / Win+L");
                string normMode = (targetMode == "Safe" || targetMode == "ReadOnly") ? targetMode : "Full";
                int normMins = idleMinutes < 0 ? 0 : idleMinutes;
                cfg["IdleLockEnabled"] = enabled;
                cfg["IdleLockMinutes"] = normMins;
                cfg["IdleLockTargetMode"] = normMode;
                SaveSecurityConfig(cfg);
                string desc = enabled
                    ? string.Format("Kunci otomatis aktif ({0} -> {1})", normMins == 0 ? "Saat Win+L" : (normMins + " menit diam / Win+L"), FormatModeDisplayName(normMode))
                    : "Kunci otomatis saat diam / Win+L dimatikan";
                WriteLog("SHIELD_CFG", desc);
            }
            finally { _gate.Release(); }
        }

        private static int GetPresetStrictnessRank(string mode, Dictionary<string, object> cfg)
        {
            if (string.Equals(mode, "Full", StringComparison.OrdinalIgnoreCase)) return 3;
            if (string.Equals(mode, "Safe", StringComparison.OrdinalIgnoreCase)) return 2;
            if (string.Equals(mode, "ReadOnly", StringComparison.OrdinalIgnoreCase)) return 1;
            if (string.Equals(mode, "Open", StringComparison.OrdinalIgnoreCase)) return 0;
            // Custom mode: inspect Intended* or CustomSnapshot keys (PortNew/Storage/CdRom)
            if (cfg != null)
            {
                bool portLock = string.Equals(GetStr(cfg, "IntendedPortNew", "Open"), "Locked", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(GetStr(cfg, "PortNew", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                bool storLock = string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "Locked", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(GetStr(cfg, "Storage", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                bool storRo = string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(GetStr(cfg, "Storage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase);
                bool cdLock = string.Equals(GetStr(cfg, "IntendedCdRom", "Open"), "Locked", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(GetStr(cfg, "CdRom", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                if (portLock) return 3;
                if (storLock || cdLock) return 2;
                if (storRo) return 1;
            }
            return 0;
        }

        private static Dictionary<string, object> GetCustomSnapshotDict(Dictionary<string, object> cfg, string snapKey)
        {
            if (cfg != null && cfg.ContainsKey(snapKey) && cfg[snapKey] is Dictionary<string, object>)
            {
                return (Dictionary<string, object>)cfg[snapKey];
            }
            return cfg;
        }

        internal static bool IsCurrentStateLooserThanTargetPreset(Dictionary<string, object> cfg, string targetMode)
        {
            if (cfg == null) return true;
            string curMode = GetStr(cfg, "CurrentMode", "Open");
            string iSt, iMtp, iTet, iWifi, iCd, iPort;
            if (string.Equals(curMode, "Full", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(curMode, "Safe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(curMode, "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(curMode, "Open", StringComparison.OrdinalIgnoreCase))
            {
                ResolveClientDefaultModulesForPreset(curMode, out iSt, out iMtp, out iTet, out iWifi, out iCd, out iPort);
            }
            else
            {
                iSt = NormalizeModuleTriState(GetStr(cfg, "IntendedStorage", "Open"));
                iMtp = NormalizeModuleBiState(GetStr(cfg, "IntendedMtp", "Open"));
                iTet = NormalizeModuleBiState(GetStr(cfg, "IntendedTether", "Open"));
                iWifi = NormalizeModuleBiState(GetStr(cfg, "IntendedWifiBt", "Open"));
                iCd = NormalizeModuleBiState(GetStr(cfg, "IntendedCdRom", "Open"));
                iPort = NormalizeModuleBiState(GetStr(cfg, "IntendedPortNew", "Open"));
            }

            if (string.Equals(targetMode, "Full", StringComparison.OrdinalIgnoreCase))
            {
                return iSt != "Locked" || iMtp != "Locked" || iTet != "Locked" || iWifi != "Locked" || iCd != "Locked" || iPort != "Locked";
            }
            if (string.Equals(targetMode, "Safe", StringComparison.OrdinalIgnoreCase))
            {
                return iSt != "Locked" || iMtp != "Locked" || iTet != "Locked" || iWifi != "Locked" || iCd != "Locked";
            }
            if (string.Equals(targetMode, "ReadOnly", StringComparison.OrdinalIgnoreCase))
            {
                return iSt == "Open" || iMtp != "Locked" || iTet != "Locked" || iWifi != "Locked";
            }
            return false;
        }

        public bool TriggerAutoIdleOrSessionLock(string reasonLabel)
        {
            if (_uninstalled) return false;
            string targetMode = "Full";
            bool shouldApply = false;

            _gate.Wait();
            try
            {
                if (_uninstalled || _disposed) return false;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (!GetBool(cfg, "IdleLockEnabled", false)) return false;
                if (GetBool(cfg, "MasterKeyUnlockActive", false)) return false;

                targetMode = GetStr(cfg, "IdleLockTargetMode", "Full");
                if (targetMode != "Full" && targetMode != "Safe" && targetMode != "ReadOnly") targetMode = "Full";

                bool timedActive = GetBool(cfg, "TimedUnlockActive", false);
                string curMode = GetStr(cfg, "CurrentMode", "Open");
                int targetRank = GetPresetStrictnessRank(targetMode, null);

                // If TimedUnlock is active, never downgrade TimedRestoreMode (e.g. Full -> ReadOnly on Win+L)
                if (timedActive)
                {
                    string restoreMode = GetStr(cfg, "TimedRestoreMode", "Full");
                    int restoreRank = GetPresetStrictnessRank(restoreMode, GetCustomSnapshotDict(cfg, "TimedCustomSnapshot"));
                    if (restoreRank > targetRank)
                    {
                        if (restoreRank >= 3) targetMode = "Full";
                        else if (restoreRank == 2) targetMode = "Safe";
                    }
                }

                bool curIsLooser = IsCurrentStateLooserThanTargetPreset(cfg, targetMode);
                // Preserve any already-stricter Custom lock when tightening open modules (never loosen PortNew/Storage/CDROM)
                if (!timedActive && curIsLooser && string.Equals(curMode, "Custom", StringComparison.OrdinalIgnoreCase))
                {
                    bool curPortLock = string.Equals(GetStr(cfg, "IntendedPortNew", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                    bool curStorLock = string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                    bool curCdLock = string.Equals(GetStr(cfg, "IntendedCdRom", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                    if (curPortLock && targetMode != "Full") targetMode = "Full";
                    else if (targetMode == "ReadOnly" && (curStorLock || curCdLock)) targetMode = "Safe";
                }

                // Monotonic upgrade only: never downgrade a stricter mode (e.g. Safe -> ReadOnly)
                if (timedActive || curIsLooser)
                {
                    shouldApply = true;
                    if (!_portable)
                    {
                        ApplyPresetInternal(targetMode, cfg);
                    }
                    else
                    {
                        cfg["TimedUnlockActive"] = false;
                        cfg["TimedUnlockUntilTicks"] = "0";
                        cfg["CurrentMode"] = targetMode;
                        SaveSecurityConfig(cfg);
                    }
                }
            }
            finally { _gate.Release(); }

            if (!shouldApply) return false;

            string logMsg = string.Format("{0} -> USB dikunci otomatis ke {1}", reasonLabel, FormatModeDisplayName(targetMode));
            WriteLog("IDLE_LOCK", logMsg);
            return true;
        }

    }
}
