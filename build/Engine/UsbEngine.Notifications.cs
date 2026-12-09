// Engine/UsbEngine.Notifications.cs - Telegram & Webhook Outbound Notifications, Alert Queue & Intrusion Snapshots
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
        // ---------------- TELEGRAM & WEBHOOK NOTIFICATIONS + INTRUSION SNAPSHOT ----------------

        public static string NormalizeTelegramBotToken(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string s = raw.Trim().Trim('"', '\'');
            string[] apiPrefixes = new string[] {
                "https://api.telegram.org/bot",
                "http://api.telegram.org/bot"
            };
            for (int i = 0; i < apiPrefixes.Length; i++)
            {
                if (s.StartsWith(apiPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    s = s.Substring(apiPrefixes[i].Length);
                    int slashIdx = s.IndexOf('/');
                    if (slashIdx > 0) s = s.Substring(0, slashIdx);
                    break;
                }
            }
            if (Regex.IsMatch(s, @"^bot\d+:", RegexOptions.IgnoreCase))
            {
                s = s.Substring(3);
            }
            return s.Trim();
        }

        public static bool IsNumericTelegramChatId(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return false;
            long dummy;
            return long.TryParse(raw.Trim(), out dummy);
        }

        public static string ExtractTelegramUsernameClean(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string s = raw.Trim().Trim('"', '\'');
            if (IsNumericTelegramChatId(s)) return string.Empty;
            string[] prefixes = new string[] {
                "https://t.me/", "http://t.me/", "t.me/",
                "https://telegram.me/", "http://telegram.me/", "telegram.me/"
            };
            for (int i = 0; i < prefixes.Length; i++)
            {
                if (s.StartsWith(prefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    s = s.Substring(prefixes[i].Length);
                    break;
                }
            }
            s = s.Trim().Trim('/');
            if (s.StartsWith("@", StringComparison.Ordinal)) s = s.Substring(1);
            int qIdx = s.IndexOf('?');
            if (qIdx >= 0) s = s.Substring(0, qIdx);
            return s.Trim();
        }

        public static string NormalizeTelegramAdminIds(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string[] parts = raw.Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            List<string> clean = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < parts.Length; i++)
            {
                string p = parts[i].Trim();
                bool allDigits = p.Length >= 5 && p.Length <= 20;
                for (int c = 0; allDigits && c < p.Length; c++)
                {
                    if (p[c] < '0' || p[c] > '9') allDigits = false;
                }
                if (allDigits && seen.Add(p)) clean.Add(p);
            }
            return string.Join(", ", clean.ToArray());
        }

        public static bool IsTelegramAdminUserAuthorized(string allowedAdminIdsCsv, string senderUserId)
        {
            if (string.IsNullOrWhiteSpace(allowedAdminIdsCsv)) return true; // Truly empty = all members of configured Chat ID allowed
            string normList = NormalizeTelegramAdminIds(allowedAdminIdsCsv);
            if (string.IsNullOrEmpty(normList)) return false; // Fail-closed when non-empty admin IDs input is malformed
            string sid = (senderUserId ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(sid)) return false;
            string[] parts = normList.Split(new char[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                if (string.Equals(parts[i], sid, StringComparison.Ordinal)) return true;
            }
            return false;
        }

        public static bool IsAuthorizedTelegramAdminPrivateChat(
            string allowedAdminIdsCsv,
            string incomingChatId,
            string incomingChatType,
            string senderUserId)
        {
            if (string.IsNullOrWhiteSpace(allowedAdminIdsCsv)) return false;
            if (!string.Equals((incomingChatType ?? string.Empty).Trim(), "private", StringComparison.OrdinalIgnoreCase)) return false;
            string cid = (incomingChatId ?? string.Empty).Trim();
            string sid = (senderUserId ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(cid) || string.IsNullOrEmpty(sid) || !string.Equals(cid, sid, StringComparison.Ordinal)) return false;
            return IsTelegramAdminUserAuthorized(allowedAdminIdsCsv, sid);
        }

        private void ResetTelegramRuntimeHealthState(bool clearBotCaches)
        {
            _tgPollHealthy = false;
            _tgLastSuccessPollUtc = DateTime.MinValue;
            _tgLastPollError = string.Empty;
            _tgLastPollStatusCode = 0;
            _tgMultiInstanceConflict = false;
            _tgConflictStreak = 0;
            _tgCleanPollStreak = 0;
            _tgPollFailStreak = 0;
            Interlocked.Exchange(ref _tgNextAllowedPollMs, 0L);
            if (clearBotCaches)
            {
                lock (_tgCacheLock)
                {
                    _tgCandidateCacheToken = string.Empty;
                    _tgKnownUserToChat.Clear();
                    _tgLastSeenChatId = string.Empty;
                    _tgLastSeenLabel = string.Empty;
                    _tgLastSeenFromId = string.Empty;
                    _tgLastSeenFromLabel = string.Empty;
                    _tgUnauthCbCooldown.Clear();
                    _tgBotUsernameCached = string.Empty;
                    _tgBotUsernameToken = string.Empty;
                    _tgBotUsernameFailUntilMs = 0L;
                    _tgCommandsRegisteredToken = string.Empty;
                    _pendingTgInputs.Clear();
                    _pendingTgPowerConfirms.Clear();
                }
            }
        }

        private void EnsureCandidateCacheBoundToTokenLocked(string normToken)
        {
            string tok = normToken ?? string.Empty;
            if (!string.Equals(_tgCandidateCacheToken, tok, StringComparison.Ordinal))
            {
                _tgCandidateCacheToken = tok;
                _tgKnownUserToChat.Clear();
                _tgLastSeenChatId = string.Empty;
                _tgLastSeenLabel = string.Empty;
                _tgLastSeenFromId = string.Empty;
                _tgLastSeenFromLabel = string.Empty;
            }
        }

        internal void RememberTelegramChatCandidateForToken(string normToken, string chatId, string chatType, string chatUsername, string fromUsername, string label)
        {
            if (string.IsNullOrWhiteSpace(normToken) || string.IsNullOrWhiteSpace(chatId)) return;
            bool isPrivate = string.Equals(chatType, "private", StringComparison.OrdinalIgnoreCase);
            lock (_tgCacheLock)
            {
                EnsureCandidateCacheBoundToTokenLocked(normToken);
                _tgLastSeenChatId = chatId.Trim();
                if (!string.IsNullOrWhiteSpace(label)) _tgLastSeenLabel = label.Trim();
                if (!string.IsNullOrWhiteSpace(chatUsername)) _tgKnownUserToChat[chatUsername.Trim().TrimStart('@')] = chatId.Trim();
                if (isPrivate && !string.IsNullOrWhiteSpace(fromUsername)) _tgKnownUserToChat[fromUsername.Trim().TrimStart('@')] = chatId.Trim();
            }
        }

        internal void RememberTelegramSenderCandidateForToken(string normToken, string fromId, string fromUsername, string label)
        {
            string fid = (fromId ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(normToken) || string.IsNullOrEmpty(fid)) return;
            lock (_tgCacheLock)
            {
                EnsureCandidateCacheBoundToTokenLocked(normToken);
                _tgLastSeenFromId = fid;
                if (!string.IsNullOrWhiteSpace(fromUsername)) _tgLastSeenFromLabel = "@" + fromUsername.Trim().TrimStart('@');
                else if (!string.IsNullOrWhiteSpace(label)) _tgLastSeenFromLabel = label.Trim();
            }
        }

        internal bool TryLookupCachedTelegramCandidateForTest(string rawBotToken, out string chatIdOut, out string fromIdOut)
        {
            chatIdOut = string.Empty;
            fromIdOut = string.Empty;
            string tok = NormalizeTelegramBotToken(rawBotToken);
            lock (_tgCacheLock)
            {
                if (!string.IsNullOrEmpty(tok) && string.Equals(_tgCandidateCacheToken, tok, StringComparison.Ordinal))
                {
                    chatIdOut = _tgLastSeenChatId;
                    fromIdOut = _tgLastSeenFromId;
                    return !string.IsNullOrEmpty(chatIdOut) || !string.IsNullOrEmpty(fromIdOut);
                }
            }
            return false;
        }

        public bool DetectLatestTelegramAdminUserId(string rawBotToken, out string userIdOut, out string labelOut, out string errorMsg)
        {
            userIdOut = string.Empty;
            labelOut = string.Empty;
            errorMsg = string.Empty;
            string token = NormalizeTelegramBotToken(rawBotToken);
            if (string.IsNullOrEmpty(token) || token.IndexOf(':') <= 0)
            {
                errorMsg = "Isi Token Bot dulu.";
                return false;
            }

            List<Dictionary<string, object>> updates;
            int updCode;
            string updErr;
            if (!FetchTelegramUpdatesList(token, "?offset=-15&limit=15&timeout=0", out updates, out updCode, out updErr))
            {
                if (updCode == 401 || updCode == 404)
                {
                    errorMsg = "Token Bot tidak valid. Pastikan salinannya utuh dari @BotFather.";
                }
                else if (updCode == 409)
                {
                    errorMsg = "Konflik Telegram (HTTP 409): Token Bot sedang dipakai proses lain. Coba lagi beberapa detik.";
                }
                else
                {
                    errorMsg = "Gagal menghubungi API Telegram: " + (string.IsNullOrEmpty(updErr) ? "Periksa koneksi internet." : updErr);
                }
                return false;
            }

            for (int i = updates.Count - 1; i >= 0; i--)
            {
                string cId, cType, cUser, fId, fUser, disp, txt, cbId, cbData;
                long msgUnix;
                int cbMsgId;
                bool cbIsPhoto;
                if (!ExtractTelegramUpdateMeta(updates[i], out cId, out cType, out cUser, out fId, out fUser, out disp, out txt, out msgUnix, out cbId, out cbData, out cbMsgId, out cbIsPhoto))
                {
                    continue;
                }
                if (!string.IsNullOrEmpty(fId))
                {
                    RememberTelegramSenderCandidateForToken(token, fId, fUser, disp);
                    userIdOut = fId;
                    labelOut = !string.IsNullOrEmpty(fUser) ? ("@" + fUser) : disp;
                    return true;
                }
            }

            lock (_tgCacheLock)
            {
                if (string.Equals(_tgCandidateCacheToken, token, StringComparison.Ordinal) && !string.IsNullOrEmpty(_tgLastSeenFromId))
                {
                    userIdOut = _tgLastSeenFromId;
                    labelOut = _tgLastSeenFromLabel;
                    return true;
                }
            }

            errorMsg = "Belum ada chat masuk ke bot. Kirim /id atau pesan apa saja ke bot/grup Telegram, lalu klik \"ID Saya\" lagi.";
            return false;
        }

        public void SaveNotificationConfig(bool enabled, string botToken, string chatId, string webhookUrl)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            SaveNotificationConfig(
                enabled,
                GetBool(cfg, "ScreenshotOnViolation", true),
                GetBool(cfg, "WebcamOnViolation", true),
                GetBool(cfg, "TelegramRemoteEnabled", true),
                botToken, chatId, webhookUrl);
        }

        public void SaveNotificationConfig(bool enabled, bool screenshotOnViolation, string botToken, string chatId, string webhookUrl)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            SaveNotificationConfig(
                enabled,
                screenshotOnViolation,
                GetBool(cfg, "WebcamOnViolation", true),
                GetBool(cfg, "TelegramRemoteEnabled", true),
                botToken, chatId, webhookUrl);
        }

        public void SaveNotificationConfig(bool enabled, bool screenshotOnViolation, bool telegramRemoteEnabled, string botToken, string chatId, string webhookUrl)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            SaveNotificationConfig(
                enabled,
                screenshotOnViolation,
                GetBool(cfg, "WebcamOnViolation", true),
                telegramRemoteEnabled,
                botToken, chatId, webhookUrl);
        }

        public static string NormalizePcGroupName(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string s = Regex.Replace(raw.Trim().ToUpperInvariant(), @"[\s/\\]+", "-");
            s = Regex.Replace(s, @"[^A-Z0-9\-_]", "");
            s = Regex.Replace(s, @"-{2,}", "-").Trim('-', '_');
            if (s.Length > 20) s = s.Substring(0, 20).TrimEnd('-', '_');
            if (string.Equals(s, "ALL", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, "SEMUA", StringComparison.OrdinalIgnoreCase))
            {
                return string.Empty;
            }
            return s;
        }

        public static string NormalizePcAlias(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string s = Regex.Replace(raw.Trim(), @"[\s/\\]+", "-");
            s = Regex.Replace(s, @"[^A-Za-z0-9\-_]", "");
            s = Regex.Replace(s, @"-{2,}", "-").Trim('-', '_');
            if (s.Length > 24) s = s.Substring(0, 24).TrimEnd('-', '_');
            return s;
        }

        public static string NormalizeFleetRole(string raw)
        {
            if (string.Equals(raw, "Coordinator", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(raw, "Hub", StringComparison.OrdinalIgnoreCase))
            {
                return "Coordinator";
            }
            if (string.Equals(raw, "Agent", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(raw, "Client", StringComparison.OrdinalIgnoreCase))
            {
                return "Agent";
            }
            return "Standalone";
        }

        public string ComputeLocalHardwareFingerprint()
        {
            if (!string.IsNullOrEmpty(_cachedHwFingerprint)) return _cachedHwFingerprint;
            string guid = string.Empty;
            string board = string.Empty;
            try
            {
                using (RegistryKey rk = OpenHklm64SubKey(@"SOFTWARE\Microsoft\Cryptography", false))
                {
                    if (rk != null) guid = (rk.GetValue("MachineGuid", "") ?? "").ToString();
                }
            }
            catch { }
            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS", false))
                {
                    if (rk != null) board = (rk.GetValue("BaseBoardProduct", "") ?? "").ToString() + "|" + (rk.GetValue("SystemProductName", "") ?? "").ToString();
                }
            }
            catch { }
            string raw = string.Format("{0}|{1}|{2}|{3}|{4}", guid, board, Environment.MachineName, Environment.ProcessorCount, _portable ? _dataDir : "SYS");
            string hex = FleetCrypto.ComputeSha256Hex(Encoding.UTF8.GetBytes(raw));
            _cachedHwFingerprint = hex.Substring(0, 16).ToUpperInvariant();
            return _cachedHwFingerprint;
        }

        private static string ComputeStandaloneEnrollmentSeal(string devId, string hwHash, string botToken, string chatId)
        {
            string raw = string.Format("{0}|{1}|{2}|{3}|{4}", ConfigCipherSecret, devId ?? "", hwHash ?? "", NormalizeTelegramBotToken(botToken), (chatId ?? "").Trim());
            return FleetCrypto.ComputeSha256Hex(Encoding.UTF8.GetBytes(raw)).Substring(0, 32).ToUpperInvariant();
        }

        public string GetLocalDeviceUniqueId()
        {
            if (FleetCrypto.IsValidDeviceId6(_cachedDeviceUniqueId)) return _cachedDeviceUniqueId;
            EnsureLocalDeviceIdentity();
            return _cachedDeviceUniqueId;
        }

        private void EnsureLocalDeviceIdentity()
        {
            string curHw = ComputeLocalHardwareFingerprint();
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string curId = GetStr(cfg, "DeviceUniqueId", "").Trim().ToUpperInvariant();
            string storedHw = GetStr(cfg, "DeviceHardwareHash", "").Trim().ToUpperInvariant();
            Dictionary<string, object> idPatch = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

            if (!FleetCrypto.IsValidDeviceId6(curId) || !string.Equals(storedHw, curHw, StringComparison.OrdinalIgnoreCase))
            {
                // Try recovering this exact PC's ID from local Registry first (survives .usblock policy import on same PC)
                string regId = string.Empty;
                string regHw = string.Empty;
                if (!_portable)
                {
                    try
                    {
                        using (RegistryKey rk = OpenHklm64SubKey(RegAppSecPath, false))
                        {
                            if (rk != null)
                            {
                                regId = (rk.GetValue("DeviceUniqueId", "") ?? "").ToString().Trim().ToUpperInvariant();
                                regHw = (rk.GetValue("DeviceHardwareHash", "") ?? "").ToString().Trim().ToUpperInvariant();
                            }
                        }
                    }
                    catch { }
                }

                if (FleetCrypto.IsValidDeviceId6(regId) && string.Equals(regHw, curHw, StringComparison.OrdinalIgnoreCase))
                {
                    curId = regId;
                }
                else
                {
                    curId = FleetCrypto.GenerateRandomDeviceId6();
                }

                idPatch["DeviceUniqueId"] = curId;
                idPatch["DeviceHardwareHash"] = curHw;
                if (!string.Equals(storedHw, curHw, StringComparison.OrdinalIgnoreCase))
                {
                    // Hardware changed (e.g. cloned config from another PC) -> invalidate foreign approval
                    idPatch["EnrollmentStatus"] = "Pending";
                    idPatch["EnrollmentSeal"] = "";
                    idPatch["EnrollmentNonce"] = FleetCrypto.GenerateNonce6();
                }
            }

            if (!idPatch.ContainsKey("EnrollmentNonce") && string.IsNullOrEmpty(GetStr(cfg, "EnrollmentNonce", "")))
            {
                idPatch["EnrollmentNonce"] = FleetCrypto.GenerateNonce6();
            }

            _cachedDeviceUniqueId = curId;

            if (idPatch.Count > 0)
            {
                try { MergeExplicitFieldsIntoSecurityJson(idPatch); } catch { }
            }

            if (!_portable)
            {
                try
                {
                    HardenSecretRegistryKey(RegAppSecPath);
                    using (RegistryKey rk = CreateHklm64SubKey(RegAppSecPath))
                    {
                        if (rk != null)
                        {
                            rk.SetValue("DeviceUniqueId", curId, RegistryValueKind.String);
                            rk.SetValue("DeviceHardwareHash", curHw, RegistryValueKind.String);
                        }
                    }
                }
                catch { }
            }
        }

        public bool IsStandaloneEnrolled(Dictionary<string, object> cfg)
        {
            if (cfg == null) return false;
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            if (role == "Coordinator") return true;
            if (role == "Agent") return string.Equals(GetStr(cfg, "EnrollmentStatus", "Pending"), "Approved", StringComparison.OrdinalIgnoreCase);

            string st = GetStr(cfg, "EnrollmentStatus", "Pending");
            if (!string.Equals(st, "Approved", StringComparison.OrdinalIgnoreCase)) return false;

            string devId = GetLocalDeviceUniqueId();
            string curHw = ComputeLocalHardwareFingerprint();
            string tok = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            string chat = GetStr(cfg, "TelegramChatId", "").Trim();
            string expectedSeal = ComputeStandaloneEnrollmentSeal(devId, curHw, tok, chat);
            return string.Equals(GetStr(cfg, "EnrollmentSeal", ""), expectedSeal, StringComparison.OrdinalIgnoreCase);
        }

        public bool ApproveStandaloneEnrollmentFromCallback(string providedNonce)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Standalone")
                {
                    return false;
                }
                string expectedNonce = GetStr(cfg, "EnrollmentNonce", "").Trim();
                string cleanProvided = (providedNonce ?? "").Trim();
                if (string.IsNullOrEmpty(expectedNonce) ||
                    string.IsNullOrEmpty(cleanProvided) ||
                    !string.Equals(expectedNonce, cleanProvided, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                string devId = GetLocalDeviceUniqueId();
                string curHw = ComputeLocalHardwareFingerprint();
                string tok = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
                string chat = GetStr(cfg, "TelegramChatId", "").Trim();
                cfg["EnrollmentStatus"] = "Approved";
                cfg["EnrollmentSeal"] = ComputeStandaloneEnrollmentSeal(devId, curHw, tok, chat);
                cfg["EnrollmentNonce"] = "";
                SaveSecurityConfig(cfg);
                WriteLog("ENROLL", string.Format("PC disetujui oleh Admin di Telegram (ID: {0})", devId));
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool RejectOrRevokeStandaloneEnrollment(string providedNonce, bool isRevoke)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Standalone")
                {
                    return false;
                }
                if (!isRevoke)
                {
                    if (string.Equals(GetStr(cfg, "EnrollmentStatus", ""), "Approved", StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                    string expectedNonce = GetStr(cfg, "EnrollmentNonce", "").Trim();
                    string cleanProvided = (providedNonce ?? "").Trim();
                    if (string.IsNullOrEmpty(expectedNonce) ||
                        string.IsNullOrEmpty(cleanProvided) ||
                        !string.Equals(expectedNonce, cleanProvided, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                }
                cfg["EnrollmentStatus"] = "Revoked";
                cfg["EnrollmentSeal"] = "";
                cfg["EnrollmentNonce"] = FleetCrypto.GenerateNonce6();
                cfg["TelegramRemoteEnabled"] = false;
                if (isRevoke)
                {
                    cfg["TelegramBotToken"] = "";
                    lock (_tgCacheLock)
                    {
                        _tgBotUsernameCached = string.Empty;
                        _tgBotUsernameToken = string.Empty;
                        _tgBotUsernameFailUntilMs = 0L;
                    }
                }
                SaveSecurityConfig(cfg);
                WriteLog("REVOKE", isRevoke ? "Akses bot Telegram PC ini dicabut jarak jauh oleh Admin" : "Pendaftaran PC ditolak oleh Admin di Telegram");
                return true;
            }
            finally { _gate.Release(); }
        }

        public void SetStandaloneEnrollmentPendingForTest(out string devIdOut, out string nonceOut)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                devIdOut = GetLocalDeviceUniqueId();
                nonceOut = FleetCrypto.GenerateNonce6();
                cfg["EnrollmentStatus"] = "Pending";
                cfg["EnrollmentSeal"] = "";
                cfg["EnrollmentNonce"] = nonceOut;
                SaveSecurityConfig(cfg);
            }
            finally { _gate.Release(); }
        }

        public bool SendStandaloneEnrollmentCard(string botToken, string chatId, out string errOut)
        {
            errOut = string.Empty;
            string normToken = NormalizeTelegramBotToken(botToken);
            string targetChat = (chatId ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(normToken) || string.IsNullOrEmpty(targetChat))
            {
                errOut = "Token Bot atau Chat ID belum diisi.";
                return false;
            }

            Dictionary<string, object> cfg = LoadSecurityConfig();
            string devId = GetLocalDeviceUniqueId();
            string nonce = GetStr(cfg, "EnrollmentNonce", "").Trim();
            if (string.IsNullOrEmpty(nonce))
            {
                nonce = FleetCrypto.GenerateNonce6();
                _gate.Wait();
                try
                {
                    Dictionary<string, object> latest = LoadSecurityConfig();
                    latest["EnrollmentNonce"] = nonce;
                    SaveSecurityConfig(latest);
                }
                finally { _gate.Release(); }
            }

            string pc = Environment.MachineName;
            string alias = GetStr(cfg, "PcAlias", "");
            string grp = GetStr(cfg, "PcGroupName", "");
            string html = string.Format(
                "<b>PC Baru Menunggu Izin</b> · <code>{0}</code>\n" +
                "<code>{1}</code>{2} · Grup: <code>{3}</code>\n" +
                "IP: <code>{5}</code> · User: <code>{4}</code>",
                EscapeTelegramHtml(devId),
                EscapeTelegramHtml(pc),
                string.IsNullOrEmpty(alias) ? "" : (" (Alias: <code>" + EscapeTelegramHtml(alias) + "</code>)"),
                EscapeTelegramHtml(string.IsNullOrEmpty(grp) ? "-" : grp),
                EscapeTelegramHtml(NativeWin32.GetActiveInteractiveUserName()),
                EscapeTelegramHtml(FleetCrypto.DetectPreferredLanIp()));

            List<string> rows = new List<string>();
            rows.Add(MakeInlineRow(
                MakeInlineBtn("✅ Setujui PC", "EN:" + devId + ":OK:" + nonce),
                MakeInlineBtn("❌ Tolak PC", "EN:" + devId + ":NO:" + nonce)));
            string markup = WrapInlineRows(rows);

            EnsureTelegramCommandsRegistered(normToken);
            int httpCode;
            string respBody;
            if (!SendTelegramHtmlMessageDetailed(normToken, targetChat, html, markup, out httpCode, out respBody, out errOut))
            {
                _standaloneEnrollLastSentUtc = DateTime.UtcNow.AddSeconds(-210);
                errOut = FormatFriendlyTelegramSendError(normToken, targetChat, httpCode, respBody, errOut);
                return false;
            }
            _standaloneEnrollLastSentUtc = DateTime.UtcNow;
            WriteLog("ENROLL", string.Format("Permintaan izin pendaftaran PC ({0}) dikirim ke Telegram", devId));
            return true;
        }

        public bool RequestEnrollmentNow(out string infoOut, out string errOut)
        {
            infoOut = string.Empty;
            errOut = string.Empty;
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            if (role == "Coordinator")
            {
                infoOut = "PC Server otomatis terverifikasi.";
                return true;
            }
            if (role == "Agent")
            {
                long reqStartTicks = DateTime.UtcNow.Ticks;
                _fleetAgentForceReRequest = true;
                Interlocked.Exchange(ref _fleetAgentNextBeatMs, 0L);
                bool hbSent;
                // Wait briefly if a background heartbeat is already running so user click does not spuriously fail
                for (int w = 0; w < 15 && Thread.VolatileRead(ref _fleetAgentBusy) != 0; w++)
                {
                    try { Thread.Sleep(50); } catch { break; }
                }
                PollFleetAgentPassInternal(out hbSent);
                bool attemptSeen = Interlocked.Read(ref _fleetAgentLastHbAttemptTicks) >= reqStartTicks;
                if (!hbSent && !attemptSeen)
                {
                    // A background heartbeat may have won the busy-CAS and consumed our request flag: wait for its real outcome
                    for (int w2 = 0; w2 < 120 && Thread.VolatileRead(ref _fleetAgentBusy) != 0; w2++)
                    {
                        try { Thread.Sleep(50); } catch { break; }
                    }
                    attemptSeen = Interlocked.Read(ref _fleetAgentLastHbAttemptTicks) >= reqStartTicks;
                }
                if (!hbSent && attemptSeen) hbSent = _fleetAgentLastHbOk;
                if (hbSent)
                {
                    string stNow = GetStr(LoadSecurityConfig(), "EnrollmentStatus", "Pending");
                    if (string.Equals(stNow, "Revoked", StringComparison.OrdinalIgnoreCase))
                    {
                        errOut = "PC ini sudah dicabut (Revoked) oleh PC Server, sehingga permintaan tidak diteruskan ke Admin. Minta Admin menyetujui ulang PC " +
                            GetLocalDeviceUniqueId() + " dari Daftar Klien atau dengan /setujui di Telegram.";
                        return false;
                    }
                    infoOut = "Permintaan izin PC (" + GetLocalDeviceUniqueId() + ") dikirim ke PC Server. Setujui dari menu Daftar Klien atau Telegram Admin.";
                    return true;
                }
                string lastHbErr = attemptSeen ? (_fleetAgentLastHbErr ?? string.Empty) : string.Empty;
                if (string.Equals(lastHbErr, "hw_mismatch:staged", StringComparison.OrdinalIgnoreCase))
                {
                    infoOut = "Perubahan hardware PC (" + GetLocalDeviceUniqueId() + ") terdeteksi. Permintaan validasi ulang sudah diterima PC Server; tunggu persetujuan Admin di Daftar Klien atau Telegram.";
                    return true;
                }
                if (string.Equals(lastHbErr, "hw_mismatch", StringComparison.OrdinalIgnoreCase))
                {
                    errOut = "PC Server mendeteksi perubahan hardware PC (" + GetLocalDeviceUniqueId() + "), tetapi permintaan belum masuk antrean persetujuan " +
                        "(ada perubahan lain yang masih menunggu, atau ID yang sama sedang aktif dari IP lain). Hubungi Admin.";
                    return false;
                }
                if (string.Equals(lastHbErr, "pending_limit_reached", StringComparison.OrdinalIgnoreCase))
                {
                    errOut = "PC Server menolak permintaan: antrean PC menunggu izin sudah penuh. Setujui atau tolak PC lain dulu.";
                    return false;
                }
                errOut = "Gagal menghubungi Server LAN. Periksa Alamat Server, Port, dan Kunci Koneksi.";
                return false;
            }

            string tok = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            string chat = GetStr(cfg, "TelegramChatId", "").Trim();
            string admIds = GetStr(cfg, "TelegramAdminIds", "").Trim();
            List<string> enrollTargets = ResolveOutboundTelegramTargetChats(chat, admIds);
            if (string.IsNullOrEmpty(tok) || enrollTargets.Count == 0)
            {
                errOut = "Token Bot serta Chat ID atau ID Admin Bot belum diisi.";
                return false;
            }
            _gate.Wait();
            try
            {
                Dictionary<string, object> latest = LoadSecurityConfig();
                latest["EnrollmentStatus"] = "Pending";
                latest["EnrollmentSeal"] = "";
                latest["EnrollmentNonce"] = FleetCrypto.GenerateNonce6();
                latest["TelegramRemoteEnabled"] = true;
                SaveSecurityConfig(latest);
            }
            finally { _gate.Release(); }

            bool anySent = false;
            string lastErr = string.Empty;
            for (int ti = 0; ti < enrollTargets.Count; ti++)
            {
                string tErr;
                if (SendStandaloneEnrollmentCard(tok, enrollTargets[ti], out tErr)) anySent = true;
                else if (string.IsNullOrEmpty(lastErr)) lastErr = tErr;
            }
            if (anySent)
            {
                infoOut = "Permintaan izin PC (" + GetLocalDeviceUniqueId() + ") dikirim ke Telegram. Ketuk \"Setujui PC\" di Telegram Anda.";
                return true;
            }
            errOut = !string.IsNullOrEmpty(lastErr) ? lastErr : "Gagal mengirim permintaan izin ke Telegram.";
            return false;
        }

        public void SaveNotificationConfig(bool enabled, bool screenshotOnViolation, bool webcamOnViolation, bool telegramRemoteEnabled, string botToken, string chatId, string webhookUrl)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            SaveNotificationConfig(
                enabled,
                screenshotOnViolation,
                webcamOnViolation,
                GetBool(cfg, "BootNotifyEnabled", false),
                telegramRemoteEnabled,
                GetStr(cfg, "PcGroupName", ""),
                botToken, chatId, webhookUrl);
        }

        public void SaveNotificationConfig(bool enabled, bool screenshotOnViolation, bool webcamOnViolation, bool bootNotifyEnabled, bool telegramRemoteEnabled, string pcGroupName, string botToken, string chatId, string webhookUrl)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            int hubPort = 47821;
            int.TryParse(GetStr(cfg, "FleetHubPort", "47821"), out hubPort);
            SaveFleetAndNotifyConfig(
                GetStr(cfg, "FleetRole", "Standalone"),
                GetStr(cfg, "PcAlias", ""),
                pcGroupName,
                hubPort,
                GetStr(cfg, "FleetHubUrl", ""),
                GetStr(cfg, "FleetSecretKey", ""),
                enabled,
                screenshotOnViolation,
                webcamOnViolation,
                bootNotifyEnabled,
                telegramRemoteEnabled,
                botToken,
                chatId,
                webhookUrl);
        }

        public void SaveFleetAndNotifyConfig(
            string fleetRole,
            string pcAlias,
            string pcGroupName,
            int fleetHubPort,
            string fleetHubUrl,
            string fleetSecretKey,
            bool enabled,
            bool screenshotOnViolation,
            bool webcamOnViolation,
            bool bootNotifyEnabled,
            bool telegramRemoteEnabled,
            string botToken,
            string chatId,
            string webhookUrl)
        {
            Dictionary<string, object> cur = LoadSecurityConfig();
            SaveFleetAndNotifyConfig(
                fleetRole, pcAlias, pcGroupName, fleetHubPort, fleetHubUrl, fleetSecretKey,
                enabled, screenshotOnViolation, webcamOnViolation, bootNotifyEnabled, telegramRemoteEnabled,
                botToken, chatId, webhookUrl,
                GetStr(cur, "TelegramAdminIds", ""),
                GetBool(cur, "OfflineAlertEnabled", true));
        }

        public void SaveFleetAndNotifyConfig(
            string fleetRole,
            string pcAlias,
            string pcGroupName,
            int fleetHubPort,
            string fleetHubUrl,
            string fleetSecretKey,
            bool enabled,
            bool screenshotOnViolation,
            bool webcamOnViolation,
            bool bootNotifyEnabled,
            bool telegramRemoteEnabled,
            string botToken,
            string chatId,
            string webhookUrl,
            string telegramAdminIds,
            bool offlineAlertEnabled)
        {
            string normRole = NormalizeFleetRole(fleetRole);
            string normAlias = NormalizePcAlias(pcAlias);
            string normGroup = NormalizePcGroupName(pcGroupName);
            int normPort = (fleetHubPort >= 1024 && fleetHubPort <= 65535) ? fleetHubPort : 47821;
            string normHubUrl = FleetCrypto.NormalizeHubUrl(fleetHubUrl, normPort);
            string normKey = (fleetSecretKey ?? string.Empty).Trim();
            if (normRole == "Coordinator" && string.IsNullOrEmpty(normKey))
            {
                normKey = FleetCrypto.GenerateSecretKey();
            }

            string normToken = NormalizeTelegramBotToken(botToken);
            string normChat = (chatId ?? "").Trim();
            string rawAdminIds = (telegramAdminIds ?? string.Empty).Trim();
            string normAdminIds = NormalizeTelegramAdminIds(rawAdminIds);
            if (!string.IsNullOrEmpty(rawAdminIds) && string.IsNullOrEmpty(normAdminIds))
            {
                throw new ArgumentException("Format ID Admin Bot Telegram tidak valid. Isi angka User ID numerik (minimal 5 digit, pisah koma) atau kosongkan.");
            }
            if (normRole != "Agent" && !_portable && !string.IsNullOrEmpty(normToken) && !string.IsNullOrEmpty(normChat) && !IsNumericTelegramChatId(normChat))
            {
                string resolvedId, matchedLbl, botUser, resErr;
                if (DetectOrResolveTelegramChatId(normToken, normChat, out resolvedId, out matchedLbl, out botUser, out resErr) &&
                    !string.IsNullOrEmpty(resolvedId))
                {
                    normChat = resolvedId;
                }
            }

            bool shouldSendStandaloneEnroll = false;
            if (_uninstalled) return;
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                bool cfgReadErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out cfgReadErr);
                if (cfgReadErr)
                {
                    throw new InvalidOperationException("Gagal membaca konfigurasi keamanan lokal (file sedang dikunci). Coba lagi beberapa saat.");
                }
                bool wasRemote = GetBool(cfg, "TelegramRemoteEnabled", false);
                bool prevNotify = GetBool(cfg, "NotifyEnabled", false);
                string prevToken = GetStr(cfg, "TelegramBotToken", "");
                string prevChat = GetStr(cfg, "TelegramChatId", "");
                string prevWebhook = GetStr(cfg, "WebhookUrl", "").Trim();
                string prevAdminIds = GetStr(cfg, "TelegramAdminIds", "").Trim();
                bool prevOfflineAlert = GetBool(cfg, "OfflineAlertEnabled", true);
                int prevPort = 47821; int.TryParse(GetStr(cfg, "FleetHubPort", "47821"), out prevPort);
                string prevRole = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
                string prevAlias = GetStr(cfg, "PcAlias", "");
                string prevGroup = GetStr(cfg, "PcGroupName", "");
                string prevHubUrl = GetStr(cfg, "FleetHubUrl", "");
                string prevKey = GetStr(cfg, "FleetSecretKey", "").Trim();
                bool hasConfiguredPin = GetBool(cfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cfg, "PinHash", ""));
                if (prevRole == "Agent" && !hasConfiguredPin)
                {
                    if (!_portable && normRole != "Agent")
                    {
                        throw new InvalidOperationException("PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengubah peran ke Mandiri/Server.");
                    }
                    bool serverEndpointChanged =
                        (!string.IsNullOrEmpty(prevHubUrl) && !string.Equals(prevHubUrl, normHubUrl, StringComparison.OrdinalIgnoreCase)) ||
                        (!string.IsNullOrEmpty(prevKey) && !FleetCrypto.ConstantTimeEquals(prevKey, normKey));
                    if (normRole == "Agent" && serverEndpointChanged)
                    {
                        throw new InvalidOperationException("PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengubah Alamat Server atau Kunci Koneksi.");
                    }
                    bool identChanged =
                        !string.Equals(prevGroup, normGroup, StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(prevAlias, normAlias, StringComparison.Ordinal);
                    if (!_portable && normRole == "Agent" && identChanged)
                    {
                        throw new InvalidOperationException("PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengubah Nama/Grup PC.");
                    }
                    // V10-M9: Block PIN-less bound Agents from tampering with Notify/Telegram/Webhook/HubPort settings
                    bool notifyOrPortChanged =
                        prevNotify != enabled ||
                        wasRemote != telegramRemoteEnabled ||
                        !string.Equals(prevToken, normToken, StringComparison.Ordinal) ||
                        !string.Equals(prevChat, normChat, StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(prevWebhook, (webhookUrl ?? string.Empty).Trim(), StringComparison.Ordinal) ||
                        !string.Equals(prevAdminIds, normAdminIds, StringComparison.Ordinal) ||
                        prevOfflineAlert != offlineAlertEnabled ||
                        prevPort != normPort;
                    if (normRole == "Agent" && (!string.IsNullOrEmpty(prevHubUrl) || !string.IsNullOrEmpty(prevKey)) && notifyOrPortChanged)
                    {
                        throw new InvalidOperationException("PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengubah pengaturan Notifikasi, Bot Telegram, Webhook, atau Port.");
                    }
                }

                cfg["FleetRole"] = normRole;
                cfg["PcAlias"] = normAlias;
                cfg["PcGroupName"] = normGroup;
                cfg["FleetHubPort"] = normPort;
                cfg["FleetHubUrl"] = normHubUrl;
                cfg["FleetSecretKey"] = normKey;
                cfg["NotifyEnabled"] = enabled;
                if (normRole != "Agent")
                {
                    cfg["ScreenshotOnViolation"] = screenshotOnViolation;
                    cfg["WebcamOnViolation"] = webcamOnViolation;
                    cfg["BootNotifyEnabled"] = bootNotifyEnabled;
                }
                cfg["TelegramRemoteEnabled"] = telegramRemoteEnabled;
                cfg["TelegramAdminIds"] = normAdminIds;
                cfg["OfflineAlertEnabled"] = offlineAlertEnabled;

                bool roleOrServerChanged =
                    !string.Equals(prevRole, normRole, StringComparison.OrdinalIgnoreCase) ||
                    (normRole == "Agent" && (
                        !string.Equals(prevHubUrl, normHubUrl, StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(prevKey, normKey, StringComparison.Ordinal)));
                if (roleOrServerChanged)
                {
                    string prevPolicyHash = GetStr(cfg, "HubPolicyAppliedHash", "");
                    string prevEnrollStatus = GetStr(cfg, "EnrollmentStatus", "");
                    bool switchedFleetIdentity = !string.Equals(prevRole, normRole, StringComparison.OrdinalIgnoreCase) ||
                        (normRole == "Agent" && !string.Equals(prevKey, normKey, StringComparison.Ordinal));
                    // V22-H2: On same-Server Hub URL change, backfill missing Source="Server" on legacy entries BEFORE clearing HubPolicyAppliedHash!
                    if (!switchedFleetIdentity && normRole == "Agent")
                    {
                        BackfillLegacyServerSourceOnSyncedAgentLocked(cfg);
                    }
                    cfg["HubPolicyAppliedHash"] = "";
                    cfg["HubPolicySyncedAt"] = "";
                    // V10-H4 / V11-M5: Reset initial default-mode marker when changing role or switching to a different Hub secret key;
                    // when ONLY Hub IP changed under the same key on an already-synced/Approved Agent (including pre-v4.0.8 upgrades),
                    // backfill HubInitialDefaultModeApplied=true so clearing HubPolicyAppliedHash does not trigger a spurious firstPolicySync overwrite!
                    if (switchedFleetIdentity)
                    {
                        cfg["HubInitialDefaultModeApplied"] = false;
                        cfg["ClientDefaultMode"] = "";
                        NormalizeClientDefaultModuleKeysInSec(cfg);
                        // V22-H1: Entering Agent from Standalone/Coordinator or switching to a different Server clears prior local WL/BL so pre-enrollment drives never bypass corporate policy;
                        // leaving Agent back to Standalone/Coordinator clears stale "Server" ownership tags.
                        if (normRole == "Agent")
                        {
                            List<Dictionary<string, object>> emptyList = new List<Dictionary<string, object>>();
                            SaveWhitelistRaw(emptyList);
                            SaveBlacklistRaw(emptyList);
                            SyncBlacklistDenyPoliciesInternal(emptyList);
                            SyncWhitelistAndMasterKeyHardwarePolicyInternal(emptyList, cfg);
                        }
                        else if (string.Equals(prevRole, "Agent", StringComparison.OrdinalIgnoreCase))
                        {
                            List<Dictionary<string, object>> curWlSw = LoadWhitelistRaw(false);
                            bool wlSwDirty = false;
                            for (int wi = 0; wi < curWlSw.Count; wi++)
                            {
                                if (curWlSw[wi] != null && string.Equals(GetStr(curWlSw[wi], "Source", ""), "Server", StringComparison.OrdinalIgnoreCase))
                                {
                                    curWlSw[wi]["Source"] = "Local";
                                    wlSwDirty = true;
                                }
                            }
                            if (wlSwDirty) SaveWhitelistRaw(curWlSw);
                            List<Dictionary<string, object>> curBlSw = LoadBlacklistRaw();
                            bool blSwDirty = false;
                            for (int bi = 0; bi < curBlSw.Count; bi++)
                            {
                                if (curBlSw[bi] != null && string.Equals(GetStr(curBlSw[bi], "Source", ""), "Server", StringComparison.OrdinalIgnoreCase))
                                {
                                    curBlSw[bi]["Source"] = "Local";
                                    blSwDirty = true;
                                }
                            }
                            if (blSwDirty) SaveBlacklistRaw(curBlSw);
                        }
                    }
                    else if (normRole == "Agent" &&
                             (!string.IsNullOrEmpty(prevPolicyHash) ||
                              string.Equals(prevEnrollStatus, "Approved", StringComparison.OrdinalIgnoreCase)))
                    {
                        cfg["HubInitialDefaultModeApplied"] = true;
                    }
                    _fleetAgentConnected = false;
                    _fleetServerVersion = string.Empty;
                    _fleetServerSha256 = string.Empty;
                    lock (_selfUpdateLock)
                    {
                        _lastFailedUpdateSha = string.Empty;
                        _lastFailedUpdateCount = 0;
                        _nextUpdateRetryMs = 0L;
                    }
                }
                if (normRole != "Agent")
                {
                    _fleetAgentConnected = false;
                    _fleetServerVersion = string.Empty;
                    _fleetServerSha256 = string.Empty;
                }

                string cleanWhToSave = (webhookUrl ?? "").Trim();
                if (normRole == "Agent")
                {
                    // TG-M11: Purge residual bot token, chat/admin IDs, and webhook when converting a PC into Fleet Agent mode
                    normToken = string.Empty;
                    normChat = string.Empty;
                    normAdminIds = string.Empty;
                    cleanWhToSave = string.Empty;
                    cfg["TelegramAdminIds"] = string.Empty;
                    cfg["TelegramLastUpdateId"] = "0";
                    lock (_tgCacheLock)
                    {
                        _tgLastUpdateIdMem = 0L;
                        _tgLastUpdateIdToken = string.Empty;
                    }
                    ResetTelegramRuntimeHealthState(true);
                }
                else
                {
                    bool tokChanged = !string.Equals(prevToken, normToken, StringComparison.Ordinal);
                    bool chatChanged = !string.Equals(prevChat, normChat, StringComparison.OrdinalIgnoreCase);
                    if ((telegramRemoteEnabled && !wasRemote) || tokChanged)
                    {
                        cfg["TelegramLastUpdateId"] = "0";
                        lock (_tgCacheLock)
                        {
                            _tgLastUpdateIdMem = 0L;
                            _tgLastUpdateIdToken = normToken;
                        }
                        ResetTelegramRuntimeHealthState(tokChanged);
                    }
                    else if (!telegramRemoteEnabled || chatChanged)
                    {
                        ResetTelegramRuntimeHealthState(false);
                    }
                }

                cfg["TelegramBotToken"] = normToken;
                cfg["TelegramChatId"] = normChat;
                cfg["WebhookUrl"] = cleanWhToSave;

                if (normRole == "Coordinator")
                {
                    cfg["EnrollmentStatus"] = "Approved";
                    cfg["EnrollmentSeal"] = ComputeStandaloneEnrollmentSeal(GetLocalDeviceUniqueId(), ComputeLocalHardwareFingerprint(), normToken, normChat);
                    if (prevRole != "Coordinator")
                    {
                        if (!File.Exists(_clientPolicyFile))
                        {
                            // Fresh Server activation: initialize an independent clean Client Policy so PC Server's local rules do not leak to Clients
                            InitializeCleanClientPolicyFileInternal();
                        }
                        cfg["UnifiedAccessMigrated"] = true;
                    }
                }
                else if (normRole == "Standalone")
                {
                    List<string> standTargets = ResolveOutboundTelegramTargetChats(normChat, normAdminIds);
                    bool credsChanged = !string.Equals(prevToken, normToken, StringComparison.Ordinal) ||
                                        !string.Equals(prevChat, normChat, StringComparison.OrdinalIgnoreCase) ||
                                        (string.IsNullOrEmpty(normChat) && !string.Equals(NormalizeTelegramAdminIds(prevAdminIds), normAdminIds, StringComparison.Ordinal));
                    if (credsChanged || prevRole != "Standalone" || !IsStandaloneEnrolled(cfg))
                    {
                        if (!string.IsNullOrEmpty(normToken) && standTargets.Count > 0)
                        {
                            cfg["EnrollmentStatus"] = "Pending";
                            cfg["EnrollmentSeal"] = "";
                            cfg["EnrollmentNonce"] = FleetCrypto.GenerateNonce6();
                            shouldSendStandaloneEnroll = !_portable && telegramRemoteEnabled;
                        }
                    }
                }
                else if (normRole == "Agent")
                {
                    if (prevRole != "Agent" || !string.Equals(prevHubUrl, normHubUrl, StringComparison.OrdinalIgnoreCase))
                    {
                        cfg["EnrollmentStatus"] = "Pending";
                    }
                    if (!string.Equals(prevAlias, normAlias, StringComparison.Ordinal) ||
                        !string.Equals(prevGroup, normGroup, StringComparison.OrdinalIgnoreCase))
                    {
                        cfg["FleetIdentPushPending"] = true;
                    }
                    Interlocked.Exchange(ref _fleetAgentNextBeatMs, 0L);
                }

                SaveSecurityConfig(cfg);
                if (normRole == "Coordinator")
                {
                    if (prevRole != "Coordinator")
                    {
                        // Role transition into Coordinator: push current local Global PIN/OtpSecret/MasterKeys cleanly to client_policy.json (never resurrect stale revoked keys!)
                        SyncLocalAccessToClientPolicyInternal(cfg);
                    }
                    else if (!GetBool(cfg, "UnifiedAccessMigrated", false))
                    {
                        EnsureCoordinatorUnifiedAccessLocked(cfg);
                    }
                }
                WriteLog("NOTIFY_CFG", string.Format("Pengaturan disimpan (Peran={0}, ID={1}{2}{3})",
                    normRole,
                    GetLocalDeviceUniqueId(),
                    string.IsNullOrEmpty(normAlias) ? "" : (", Alias=" + normAlias),
                    string.IsNullOrEmpty(normGroup) ? "" : (", Grup=" + normGroup)));
            }
            finally { _gate.Release(); }

            if (_uninstalled || _disposed) return;

            lock (_fleetLock)
            {
                _hubBindBackoffUntilMs = 0L;
                _hubBindFailStreak = 0;
                _hubBindLastLoggedErr = string.Empty;
            }
            if (!_portable)
            {
                if (normRole == "Coordinator")
                {
                    // V14-H1: Serialized latest-intent firewall sync (profile=any remoteip=localsubnet)
                    if (Interlocked.Exchange(ref _lastFirewallEnsuredPort, normPort) != normPort)
                    {
                        FleetCrypto.SyncHubFirewallRuleAsync(normPort);
                    }
                    EnsureFleetHubState();
                }
                else
                {
                    StopFleetHubServer();
                    Interlocked.Exchange(ref _lastFirewallEnsuredPort, 0);
                    FleetCrypto.SyncHubFirewallRuleAsync(0);
                }

                if (shouldSendStandaloneEnroll)
                {
                    List<string> standTargetsSend = ResolveOutboundTelegramTargetChats(normChat, normAdminIds);
                    for (int sti = 0; sti < standTargetsSend.Count; sti++)
                    {
                        string dummyErr;
                        SendStandaloneEnrollmentCard(normToken, standTargetsSend[sti], out dummyErr);
                    }
                }
                else if (normRole == "Agent")
                {
                    ThreadPool.QueueUserWorkItem(delegate { try { PollFleetAgentPass(); } catch { } });
                }
            }
        }

        private static string EscapeJsonString(string s)
        {
            if (string.IsNullOrEmpty(s)) return string.Empty;
            StringBuilder sb = new StringBuilder(s.Length + 16);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\') sb.Append("\\\\");
                else if (c == '"') sb.Append("\\\"");
                else if (c == '\r') continue;
                else if (c == '\n') sb.Append("\\n");
                else if (c == '\t') sb.Append("\\t");
                else if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c);
                else sb.Append(c);
            }
            return sb.ToString();
        }

        private static void ParseTelegramErrorBody(JavaScriptSerializer json, string rawBody, out int tgCode, out string tgDesc)
        {
            tgCode = 0;
            tgDesc = string.Empty;
            if (string.IsNullOrWhiteSpace(rawBody)) return;
            try
            {
                JavaScriptSerializer ser = json ?? new JavaScriptSerializer();
                Dictionary<string, object> obj = ser.Deserialize<Dictionary<string, object>>(rawBody);
                if (obj != null)
                {
                    int.TryParse(GetStr(obj, "error_code", "0"), out tgCode);
                    tgDesc = GetStr(obj, "description", "");
                }
            }
            catch { }
        }

        private static string ReadStreamUtf8Capped(Stream st, int maxBytes)
        {
            if (st == null || maxBytes <= 0) return string.Empty;
            byte[] buf = new byte[8192];
            using (MemoryStream ms = new MemoryStream())
            {
                int total = 0;
                while (total < maxBytes)
                {
                    int toRead = Math.Min(buf.Length, maxBytes - total);
                    int n = st.Read(buf, 0, toRead);
                    if (n <= 0) break;
                    ms.Write(buf, 0, n);
                    total += n;
                }
                return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
            }
        }

        private static bool GetHttpRaw(string url, int timeoutMs, out int httpStatus, out string respBody, out string netErr)
        {
            httpStatus = 0;
            respBody = string.Empty;
            netErr = string.Empty;
            try
            {
                ConfigureModernTlsProtocol();
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.AllowAutoRedirect = false;
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    httpStatus = (int)resp.StatusCode;
                    using (Stream st = resp.GetResponseStream())
                    {
                        respBody = ReadStreamUtf8Capped(st, 2 * 1024 * 1024);
                    }
                    return httpStatus >= 200 && httpStatus < 300;
                }
            }
            catch (WebException wex)
            {
                using (HttpWebResponse errResp = wex.Response as HttpWebResponse)
                {
                    if (errResp != null)
                    {
                        httpStatus = (int)errResp.StatusCode;
                        try
                        {
                            using (Stream st = errResp.GetResponseStream())
                            {
                                respBody = ReadStreamUtf8Capped(st, 256 * 1024);
                            }
                        }
                        catch { }
                    }
                }
                netErr = wex.Message;
                return false;
            }
            catch (Exception ex)
            {
                netErr = ex.Message;
                return false;
            }
        }

        internal static int ParseTelegramRetryAfterSeconds(string respBody)
        {
            if (string.IsNullOrEmpty(respBody)) return 0;
            try
            {
                Match m = Regex.Match(respBody, "\"retry_after\"\\s*:\\s*(\\d+)");
                if (m.Success)
                {
                    int sec;
                    if (int.TryParse(m.Groups[1].Value, out sec) && sec >= 1)
                    {
                        return Math.Min(sec, 120);
                    }
                }
            }
            catch { }
            return 0;
        }

        internal static void NoteTelegramRateLimit(int httpStatus, string respBody)
        {
            if (httpStatus != 429) return;
            int sec = ParseTelegramRetryAfterSeconds(respBody);
            if (sec < 2) sec = 3;
            long until = NowMonoMs() + ((long)sec * 1000L) + 250L;
            long cur = Interlocked.Read(ref _tgRateLimitUntilMs);
            while (until > cur)
            {
                long prev = Interlocked.CompareExchange(ref _tgRateLimitUntilMs, until, cur);
                if (prev == cur) break;
                cur = prev;
            }
        }

        internal static long GetTelegramRateLimitRemainingMs()
        {
            long rem = Interlocked.Read(ref _tgRateLimitUntilMs) - NowMonoMs();
            return rem > 0L ? rem : 0L;
        }

        internal static void ResetTelegramRateLimitForTest()
        {
            Interlocked.Exchange(ref _tgRateLimitUntilMs, 0L);
        }

        internal static bool IsValidHttpWebhookUrl(string url)
        {
            if (string.IsNullOrWhiteSpace(url)) return false;
            Uri parsed;
            if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out parsed) || parsed == null) return false;
            return string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        }

        private static bool PostJsonHttpDetailed(string url, string jsonBody, out int httpStatus, out string respBody, out string errOut)
        {
            bool ok = PostJsonHttpDetailedOnce(url, jsonBody, out httpStatus, out respBody, out errOut);
            if (!ok && httpStatus == 429)
            {
                bool isTg = !string.IsNullOrEmpty(url) && url.IndexOf("api.telegram.org", StringComparison.OrdinalIgnoreCase) >= 0;
                int sec = ParseTelegramRetryAfterSeconds(respBody);
                if (isTg) NoteTelegramRateLimit(429, respBody);
                // Only retry inline when retry_after is short (<= 6s); longer bans are honored via _tgRateLimitUntilMs without hammering Telegram!
                if (sec <= 6)
                {
                    int waitMs = (sec >= 1 ? sec : 2) * 1000 + 200;
                    try { Thread.Sleep(waitMs); } catch { }
                    ok = PostJsonHttpDetailedOnce(url, jsonBody, out httpStatus, out respBody, out errOut);
                    if (!ok && httpStatus == 429 && isTg) NoteTelegramRateLimit(429, respBody);
                }
            }
            return ok;
        }

        private static bool PostJsonHttpDetailedOnce(string url, string jsonBody, out int httpStatus, out string respBody, out string errOut)
        {
            httpStatus = 0;
            respBody = string.Empty;
            errOut = string.Empty;
            if (!IsValidHttpWebhookUrl(url))
            {
                errOut = "URL tidak valid (harus diawali http:// atau https://).";
                return false;
            }
            try
            {
                ConfigureModernTlsProtocol();
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "POST";
                req.AllowAutoRedirect = false;
                req.ContentType = "application/json; charset=utf-8";
                req.Timeout = 8000;
                req.ReadWriteTimeout = 8000;
                byte[] data = Encoding.UTF8.GetBytes(jsonBody);
                req.ContentLength = data.Length;
                using (Stream st = req.GetRequestStream())
                {
                    st.Write(data, 0, data.Length);
                }
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    httpStatus = (int)resp.StatusCode;
                    using (Stream rst = resp.GetResponseStream())
                    {
                        respBody = ReadStreamUtf8Capped(rst, 256 * 1024);
                    }
                    return httpStatus >= 200 && httpStatus < 300;
                }
            }
            catch (WebException wex)
            {
                using (HttpWebResponse errResp = wex.Response as HttpWebResponse)
                {
                    if (errResp != null)
                    {
                        httpStatus = (int)errResp.StatusCode;
                        try
                        {
                            using (Stream rst = errResp.GetResponseStream())
                            {
                                respBody = ReadStreamUtf8Capped(rst, 256 * 1024);
                            }
                        }
                        catch { }
                    }
                }
                errOut = wex.Message;
                return false;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        private static bool PostJsonHttp(string url, string jsonBody, out string errOut)
        {
            int status;
            string body;
            return PostJsonHttpDetailed(url, jsonBody, out status, out body, out errOut);
        }

        private bool QueryTelegramBotUsername(string normToken, out string botUsername, out int statusCode, out string errDesc)
        {
            botUsername = string.Empty;
            statusCode = 0;
            errDesc = string.Empty;
            if (string.IsNullOrEmpty(normToken)) return false;

            string body;
            string netErr;
            string url = string.Format("https://api.telegram.org/bot{0}/getMe", normToken);
            if (!GetHttpRaw(url, 6000, out statusCode, out body, out netErr))
            {
                int tgCode;
                ParseTelegramErrorBody(_json, body, out tgCode, out errDesc);
                if (string.IsNullOrEmpty(errDesc)) errDesc = netErr;
                return false;
            }

            try
            {
                Dictionary<string, object> root = _json.Deserialize<Dictionary<string, object>>(body);
                if (root != null && GetBool(root, "ok", false) && root.ContainsKey("result"))
                {
                    Dictionary<string, object> me = root["result"] as Dictionary<string, object>;
                    if (me != null)
                    {
                        botUsername = GetStr(me, "username", "");
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        public static string EscapeTelegramHtml(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return string.Empty;
            return raw.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
        }

        // V19-H7: Clamp text AFTER HTML-escaping so &-heavy Agent fields can never overflow Telegram's 960-char caption limit and truncate ID Terikat
        internal static string ClampEscapedTelegramText(string raw, int maxEscapedLen)
        {
            string s = raw ?? string.Empty;
            if (maxEscapedLen <= 0 || s.Length == 0) return string.Empty;
            string esc = EscapeTelegramHtml(s);
            if (esc.Length <= maxEscapedLen) return esc;
            int budget = maxEscapedLen > 3 ? (maxEscapedLen - 3) : 1;
            StringBuilder sb = new StringBuilder(maxEscapedLen);
            for (int i = 0; i < s.Length; i++)
            {
                string piece = EscapeTelegramHtml(s[i].ToString());
                if (sb.Length + piece.Length > budget) break;
                sb.Append(piece);
            }
            sb.Append("...");
            return sb.ToString();
        }

        public static string ComputeShortHash4(string key)
        {
            string norm = (key ?? string.Empty).Trim().ToUpperInvariant();
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes("DP4:" + norm));
                StringBuilder sb = new StringBuilder(4);
                for (int i = 0; i < 4; i++)
                {
                    sb.Append(RecoveryAlphabet[h[i] % RecoveryAlphabet.Length]);
                }
                return sb.ToString();
            }
        }

        private void EnsureTelegramBotUsernameCached(string normToken)
        {
            if (string.IsNullOrEmpty(normToken) || _portable) return;
            long nowMs = NowMonoMs();
            lock (_tgCacheLock)
            {
                if (string.Equals(_tgBotUsernameToken, normToken, StringComparison.Ordinal))
                {
                    if (!string.IsNullOrEmpty(_tgBotUsernameCached)) return;
                    // V19-M2: 60s backoff when getMe transiently fails so polling loop does not stall 6s every 600ms
                    if (_tgBotUsernameFailUntilMs > nowMs) return;
                }
            }
            string u;
            int code;
            string err;
            bool ok = QueryTelegramBotUsername(normToken, out u, out code, out err) && !string.IsNullOrEmpty(u);
            ApplyTelegramBotUsernameQueryOutcome(normToken, ok, u);
        }

        internal void ApplyTelegramBotUsernameQueryOutcome(string normToken, bool queryOk, string queriedUsername)
        {
            if (queryOk && !string.IsNullOrEmpty(queriedUsername))
            {
                lock (_tgCacheLock)
                {
                    _tgBotUsernameToken = normToken ?? string.Empty;
                    _tgBotUsernameCached = queriedUsername.Trim().TrimStart('@');
                    _tgBotUsernameFailUntilMs = 0L;
                }
            }
            else
            {
                // V20-M1: Always clear stale cached bot username when switching tokens fails so old @bot never leaks onto new token!
                lock (_tgCacheLock)
                {
                    _tgBotUsernameToken = normToken ?? string.Empty;
                    _tgBotUsernameCached = string.Empty;
                    _tgBotUsernameFailUntilMs = NowMonoMs() + 60000L;
                }
            }
        }

        internal string GetCachedBotUsernameForTest()
        {
            lock (_tgCacheLock) { return _tgBotUsernameCached ?? string.Empty; }
        }

        private void EnsureTelegramCommandsRegistered(string normToken)
        {
            if (string.IsNullOrEmpty(normToken) || _portable) return;
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            if (role == "Agent") return;

            string regKey = normToken + "|v429|" + role;
            lock (_tgCacheLock)
            {
                if (string.Equals(_tgCommandsRegisteredToken, regKey, StringComparison.Ordinal))
                {
                    return;
                }
            }

            try
            {
                string url = string.Format("https://api.telegram.org/bot{0}/setMyCommands", normToken);
                string payload = (role == "Coordinator")
                    ? "{\"commands\":[" +
                      "{\"command\":\"menu\",\"description\":\"Tampilkan menu tombol cepat\"}," +
                      "{\"command\":\"pc\",\"description\":\"Daftar PC & grup\"}," +
                      "{\"command\":\"kontrol\",\"description\":\"Kontrol massal semua PC / grup\"}," +
                      "{\"command\":\"cari\",\"description\":\"Cari PC via nama atau grup\"}," +
                      "{\"command\":\"pin\",\"description\":\"PIN Sementara (buka 15 menit)\"}," +
                      "{\"command\":\"pesan\",\"description\":\"Kirim pesan ke layar PC\"}," +
                      "{\"command\":\"wake\",\"description\":\"Hidupkan PC (Wake-on-LAN)\"}," +
                      "{\"command\":\"restart\",\"description\":\"Restart PC (jeda 30 detik)\"}," +
                      "{\"command\":\"shutdown\",\"description\":\"Matikan PC (jeda 30 detik)\"}," +
                      "{\"command\":\"bantuan\",\"description\":\"Panduan singkat bot\"}" +
                      "]}"
                    : "{\"commands\":[" +
                      "{\"command\":\"menu\",\"description\":\"Tampilkan menu tombol cepat\"}," +
                      "{\"command\":\"panel\",\"description\":\"Panel kontrol PC ini\"}," +
                      "{\"command\":\"pin\",\"description\":\"PIN Sementara (buka 15 menit)\"}," +
                      "{\"command\":\"ketat\",\"description\":\"Aktifkan Mode Ketat\"}," +
                      "{\"command\":\"kantor\",\"description\":\"Aktifkan Mode Kantor / Ujian\"}," +
                      "{\"command\":\"print\",\"description\":\"Mode Tempat Print (Baca Saja)\"}," +
                      "{\"command\":\"unlock15\",\"description\":\"Buka USB 15 menit\"}," +
                      "{\"command\":\"pesan\",\"description\":\"Tampilkan pesan di layar\"}," +
                      "{\"command\":\"bantuan\",\"description\":\"Panduan singkat bot\"}" +
                      "]}";
                string dummyErr;
                if (PostJsonHttp(url, payload, out dummyErr))
                {
                    lock (_tgCacheLock)
                    {
                        _tgCommandsRegisteredToken = regKey;
                    }
                }
            }
            catch { }
        }

        private int NextTgJitter(int minMs, int maxMs)
        {
            lock (_tgCacheLock)
            {
                return _tgJitterRng.Next(minMs, maxMs);
            }
        }

        private bool FetchTelegramUpdatesList(string normToken, string querySuffix, out List<Dictionary<string, object>> listOut, out int statusCode, out string errDesc)
        {
            listOut = new List<Dictionary<string, object>>();
            statusCode = 0;
            errDesc = string.Empty;
            if (string.IsNullOrEmpty(normToken)) return false;

            string url = string.Format("https://api.telegram.org/bot{0}/getUpdates{1}", normToken, querySuffix ?? "");
            string body;
            string netErr;
            bool ok = GetHttpRaw(url, 6500, out statusCode, out body, out netErr);

            // Auto-recover from HTTP 409: active Webhook OR multiple PCs sharing the same Bot Token
            if (!ok && statusCode == 409)
            {
                if (!string.IsNullOrEmpty(body) && body.IndexOf("webhook", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    int delCode;
                    string delBody, delErr;
                    GetHttpRaw(string.Format("https://api.telegram.org/bot{0}/deleteWebhook?drop_pending_updates=false", normToken), 5000, out delCode, out delBody, out delErr);
                    ok = GetHttpRaw(url, 6500, out statusCode, out body, out netErr);
                }
                else
                {
                    _tgMultiInstanceConflict = true;
                    string fallbackUrl = url.Replace("timeout=2", "timeout=0").Replace("timeout=1", "timeout=0");
                    int[] minWait = new int[] { 240, 520 };
                    int[] maxWait = new int[] { 820, 1380 };
                    for (int attempt = 0; attempt < 2 && !ok && statusCode == 409; attempt++)
                    {
                        try { Thread.Sleep(NextTgJitter(minWait[attempt], maxWait[attempt])); } catch { }
                        ok = GetHttpRaw(fallbackUrl, 5500, out statusCode, out body, out netErr);
                    }
                    if (!ok && statusCode == 409)
                    {
                        _tgCleanPollStreak = 0;
                        _tgConflictStreak = Math.Min(_tgConflictStreak + 1, 5);
                        Interlocked.Exchange(ref _tgNextAllowedPollMs, NowMonoMs() + 1400L + (_tgConflictStreak * 850L) + NextTgJitter(350, 1650));
                    }
                }
            }

            if (ok)
            {
                _tgPollFailStreak = 0;
                if (_tgConflictStreak > 0) _tgConflictStreak = Math.Max(0, _tgConflictStreak - 1);
                if (_tgMultiInstanceConflict)
                {
                    _tgCleanPollStreak++;
                    if (_tgCleanPollStreak >= 10)
                    {
                        _tgMultiInstanceConflict = false;
                        _tgCleanPollStreak = 0;
                    }
                }
            }

            if (!ok)
            {
                if (statusCode == 429)
                {
                    NoteTelegramRateLimit(429, body);
                    long rem429 = GetTelegramRateLimitRemainingMs();
                    Interlocked.Exchange(ref _tgNextAllowedPollMs, NowMonoMs() + Math.Max(rem429, 3000L));
                }
                else if (statusCode != 409)
                {
                    _tgPollFailStreak = Math.Min(_tgPollFailStreak + 1, 6);
                    long backoffMs = (statusCode == 401 || statusCode == 404)
                        ? 30000L
                        : Math.Min(60000L, 2000L * (1L << Math.Min(_tgPollFailStreak, 5)));
                    Interlocked.Exchange(ref _tgNextAllowedPollMs, NowMonoMs() + backoffMs);
                }
                int tgCode;
                ParseTelegramErrorBody(_json, body, out tgCode, out errDesc);
                if (string.IsNullOrEmpty(errDesc)) errDesc = netErr;
                return false;
            }

            try
            {
                Dictionary<string, object> root = _json.Deserialize<Dictionary<string, object>>(body);
                if (root == null || !GetBool(root, "ok", false) || !root.ContainsKey("result")) return false;
                IEnumerable arr = root["result"] as IEnumerable;
                if (arr != null)
                {
                    foreach (object item in arr)
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        if (d != null) listOut.Add(d);
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                errDesc = ex.Message;
                return false;
            }
        }

        private static bool ExtractTelegramUpdateMeta(
            Dictionary<string, object> upd,
            out string chatId,
            out string chatType,
            out string chatUsername,
            out string fromId,
            out string fromUsername,
            out string displayLabel,
            out string textOut,
            out long msgUnixTime)
        {
            string cbId, cbData;
            int msgId;
            bool isPhoto;
            return ExtractTelegramUpdateMeta(
                upd,
                out chatId,
                out chatType,
                out chatUsername,
                out fromId,
                out fromUsername,
                out displayLabel,
                out textOut,
                out msgUnixTime,
                out cbId,
                out cbData,
                out msgId,
                out isPhoto);
        }

        internal static bool ExtractTelegramUpdateMeta(
            Dictionary<string, object> upd,
            out string chatId,
            out string chatType,
            out string chatUsername,
            out string fromId,
            out string fromUsername,
            out string displayLabel,
            out string textOut,
            out long msgUnixTime,
            out string callbackQueryId,
            out string callbackData,
            out int messageIdOut,
            out bool isPhotoMessageOut)
        {
            chatId = string.Empty;
            chatType = string.Empty;
            chatUsername = string.Empty;
            fromId = string.Empty;
            fromUsername = string.Empty;
            displayLabel = string.Empty;
            textOut = string.Empty;
            msgUnixTime = 0;
            callbackQueryId = string.Empty;
            callbackData = string.Empty;
            messageIdOut = 0;
            isPhotoMessageOut = false;

            if (upd == null) return false;

            Dictionary<string, object> container = null;
            string[] keys = new string[] { "message", "edited_message", "channel_post", "edited_channel_post", "my_chat_member" };
            for (int i = 0; i < keys.Length; i++)
            {
                if (upd.ContainsKey(keys[i]) && upd[keys[i]] is Dictionary<string, object>)
                {
                    container = (Dictionary<string, object>)upd[keys[i]];
                    break;
                }
            }
            bool isCallbackQuery = false;
            if (container == null && upd.ContainsKey("callback_query") && upd["callback_query"] is Dictionary<string, object>)
            {
                isCallbackQuery = true;
                Dictionary<string, object> cb = (Dictionary<string, object>)upd["callback_query"];
                callbackQueryId = GetStr(cb, "id", "").Trim();
                callbackData = GetStr(cb, "data", "").Trim();
                if (cb.ContainsKey("from") && cb["from"] is Dictionary<string, object>)
                {
                    Dictionary<string, object> cbFrom = (Dictionary<string, object>)cb["from"];
                    fromId = GetStr(cbFrom, "id", "").Trim();
                    fromUsername = GetStr(cbFrom, "username", "").Trim();
                }
                if (cb.ContainsKey("message") && cb["message"] is Dictionary<string, object>)
                {
                    container = (Dictionary<string, object>)cb["message"];
                }
            }

            if (container == null) return false;

            int.TryParse(GetStr(container, "message_id", "0"), out messageIdOut);
            isPhotoMessageOut = container.ContainsKey("photo") && container["photo"] != null;
            long.TryParse(GetStr(container, "date", "0"), out msgUnixTime);
            textOut = GetStr(container, "text", "");
            if (string.IsNullOrEmpty(textOut)) textOut = GetStr(container, "caption", "");

            Dictionary<string, object> chatObj = container.ContainsKey("chat") ? (container["chat"] as Dictionary<string, object>) : null;
            if (chatObj != null)
            {
                chatId = GetStr(chatObj, "id", "").Trim();
                chatType = GetStr(chatObj, "type", "").Trim();
                chatUsername = GetStr(chatObj, "username", "").Trim();
                string title = GetStr(chatObj, "title", "").Trim();
                string fn = GetStr(chatObj, "first_name", "").Trim();
                string ln = GetStr(chatObj, "last_name", "").Trim();
                string fullName = (fn + " " + ln).Trim();
                if (!string.IsNullOrEmpty(title))
                {
                    displayLabel = !string.IsNullOrEmpty(chatUsername) ? (title + " (@" + chatUsername + ")") : title;
                }
                else if (!string.IsNullOrEmpty(chatUsername))
                {
                    displayLabel = !string.IsNullOrEmpty(fullName) ? ("@" + chatUsername + " (" + fullName + ")") : ("@" + chatUsername);
                }
                else
                {
                    displayLabel = fullName;
                }
            }

            // TG-L1: On callback_query, container["from"] is the BOT itself, never the human sender!
            if (!isCallbackQuery)
            {
                Dictionary<string, object> fromObj = container.ContainsKey("from") ? (container["from"] as Dictionary<string, object>) : null;
                if (fromObj != null)
                {
                    if (string.IsNullOrEmpty(fromId)) fromId = GetStr(fromObj, "id", "").Trim();
                    if (string.IsNullOrEmpty(fromUsername)) fromUsername = GetStr(fromObj, "username", "").Trim();
                    if (string.IsNullOrEmpty(displayLabel))
                    {
                        string ffn = GetStr(fromObj, "first_name", "").Trim();
                        displayLabel = !string.IsNullOrEmpty(fromUsername) ? ("@" + fromUsername + " (" + ffn + ")") : ffn;
                    }
                }
            }

            return !string.IsNullOrEmpty(chatId);
        }

        public bool DetectOrResolveTelegramChatId(
            string rawBotToken,
            string preferredUsernameOrChat,
            out string resolvedChatId,
            out string matchedLabel,
            out string botUsername,
            out string errorMsg)
        {
            resolvedChatId = string.Empty;
            matchedLabel = string.Empty;
            botUsername = string.Empty;
            errorMsg = string.Empty;

            string token = NormalizeTelegramBotToken(rawBotToken);
            if (string.IsNullOrEmpty(token) || token.IndexOf(':') <= 0)
            {
                errorMsg = "Isi Token Bot dari @BotFather dulu (contoh: 123456789:AAH...).";
                return false;
            }

            int meCode;
            string meErr;
            if (!QueryTelegramBotUsername(token, out botUsername, out meCode, out meErr))
            {
                if (meCode == 401 || meCode == 404)
                {
                    errorMsg = "Token Bot tidak valid. Pastikan salinannya utuh dari @BotFather.";
                }
                else
                {
                    errorMsg = "Gagal menghubungi API Telegram (periksa koneksi internet): " + meErr;
                }
                return false;
            }
            if (!string.IsNullOrEmpty(botUsername))
            {
                lock (_tgCacheLock)
                {
                    _tgBotUsernameToken = token;
                    _tgBotUsernameCached = botUsername.Trim().TrimStart('@');
                }
            }

            string botHandle = !string.IsNullOrEmpty(botUsername) ? ("@" + botUsername) : "bot Anda";
            string wantUser = ExtractTelegramUsernameClean(preferredUsernameOrChat);

            List<Dictionary<string, object>> updates;
            int updCode;
            string updErr;
            if (!FetchTelegramUpdatesList(token, BuildTelegramSharedPollQuery(30), out updates, out updCode, out updErr))
            {
                errorMsg = "Gagal memeriksa pesan masuk di " + botHandle + ": " + updErr;
                return false;
            }

            string fallbackId = string.Empty;
            string fallbackLbl = string.Empty;

            for (int i = updates.Count - 1; i >= 0; i--)
            {
                string cId, cType, cUser, fId, fUser, disp, txt;
                long ts;
                if (!ExtractTelegramUpdateMeta(updates[i], out cId, out cType, out cUser, out fId, out fUser, out disp, out txt, out ts))
                {
                    continue;
                }

                RememberTelegramChatCandidateForToken(token, cId, cType, cUser, fUser, disp);

                if (!string.IsNullOrEmpty(wantUser))
                {
                    bool chatMatch = !string.IsNullOrEmpty(cUser) && string.Equals(cUser, wantUser, StringComparison.OrdinalIgnoreCase);
                    bool fromMatch = !string.IsNullOrEmpty(fUser) && string.Equals(fUser, wantUser, StringComparison.OrdinalIgnoreCase);
                    if (chatMatch && string.Equals(cType, "private", StringComparison.OrdinalIgnoreCase))
                    {
                        resolvedChatId = cId;
                        matchedLabel = disp;
                        return true;
                    }
                    if (chatMatch)
                    {
                        resolvedChatId = cId;
                        matchedLabel = disp;
                        return true;
                    }
                    if (fromMatch && string.IsNullOrEmpty(fallbackId))
                    {
                        // In Telegram, a user's personal private chat_id equals their numeric user from.id
                        fallbackId = !string.IsNullOrEmpty(fId) ? fId : cId;
                        fallbackLbl = disp;
                    }
                }
                else
                {
                    resolvedChatId = cId;
                    matchedLabel = disp;
                    return true;
                }
            }

            if (!string.IsNullOrEmpty(fallbackId))
            {
                resolvedChatId = fallbackId;
                matchedLabel = fallbackLbl;
                return true;
            }

            // Check token-bound in-memory cache from background poller in case getUpdates offset already confirmed the message
            lock (_tgCacheLock)
            {
                if (string.Equals(_tgCandidateCacheToken, token, StringComparison.Ordinal))
                {
                    if (!string.IsNullOrEmpty(wantUser))
                    {
                        string cachedId;
                        if (_tgKnownUserToChat.TryGetValue(wantUser, out cachedId) && !string.IsNullOrEmpty(cachedId))
                        {
                            resolvedChatId = cachedId;
                            matchedLabel = "@" + wantUser;
                            return true;
                        }
                    }
                    else if (!string.IsNullOrEmpty(_tgLastSeenChatId))
                    {
                        resolvedChatId = _tgLastSeenChatId;
                        matchedLabel = _tgLastSeenLabel;
                        return true;
                    }
                }
            }

            if (!string.IsNullOrEmpty(wantUser))
            {
                errorMsg = string.Format(
                    "Akun @{0} belum pernah chat dengan {1} (chat pribadi wajib pakai angka Chat ID).\n\n" +
                    "1. Buka {1} di Telegram lalu kirim /start.\n" +
                    "2. Klik \"Ambil ID\" atau \"Tes Kirim\" lagi. Chat ID akan terisi otomatis.",
                    wantUser, botHandle);
            }
            else
            {
                errorMsg = string.Format(
                    "Belum ada pesan masuk di {0}.\n\n" +
                    "1. Buka {0} di Telegram, kirim /start atau pesan apa saja.\n" +
                    "2. Klik \"Ambil ID\" lagi.",
                    botHandle);
            }
            return false;
        }

        private string FormatFriendlyTelegramSendError(string normToken, string chatTarget, int httpCode, string rawRespBody, string fallbackErr)
        {
            int tgCode;
            string tgDesc;
            ParseTelegramErrorBody(_json, rawRespBody, out tgCode, out tgDesc);
            int code = tgCode > 0 ? tgCode : httpCode;

            string botUsername = string.Empty;
            int dummyCode;
            string dummyErr;
            if (code == 400 || code == 403)
            {
                QueryTelegramBotUsername(normToken, out botUsername, out dummyCode, out dummyErr);
            }
            string botHandle = !string.IsNullOrEmpty(botUsername) ? ("@" + botUsername) : "bot Telegram Anda";

            if (code == 401 || code == 404)
            {
                return "Token Bot tidak valid. Pastikan salinannya utuh dari @BotFather.";
            }
            if (code == 400)
            {
                if (!IsNumericTelegramChatId(chatTarget))
                {
                    return string.Format(
                        "Telegram menolak \"{0}\". Chat pribadi wajib pakai angka Chat ID dan sudah kirim /start ke bot.\n\n" +
                        "1. Buka {1} di Telegram lalu kirim /start.\n" +
                        "2. Klik \"Ambil ID\" atau \"Tes Kirim\" lagi. Chat ID akan terisi otomatis.",
                        chatTarget, botHandle);
                }
                return string.Format(
                    "Chat ID \"{0}\" belum dikenal {1}. Buka {1} di Telegram lalu kirim /start dulu.",
                    chatTarget, botHandle);
            }
            if (code == 403)
            {
                return string.Format(
                    "Telegram menolak pesan (bot diblokir atau belum kirim /start). Buka {0} di Telegram lalu kirim /start.",
                    botHandle);
            }
            if (!string.IsNullOrEmpty(tgDesc))
            {
                return "Telegram gagal: " + tgDesc;
            }
            return "Telegram gagal: " + fallbackErr;
        }

        private static bool SendTelegramPhotoSync(string botToken, string chatId, string imagePath, string caption, out string errOut)
        {
            return SendTelegramPhotoSync(botToken, chatId, imagePath, caption, false, null, out errOut);
        }

        private static bool SendTelegramPhotoSync(string botToken, string chatId, string imagePath, string caption, string replyMarkupJson, out string errOut)
        {
            return SendTelegramPhotoSync(botToken, chatId, imagePath, caption, false, replyMarkupJson, out errOut);
        }

        private static bool SendTelegramPhotoSync(string botToken, string chatId, string imagePath, string caption, bool isHtmlCaption, string replyMarkupJson, out string errOut)
        {
            int ignStatus;
            return SendTelegramPhotoSync(botToken, chatId, imagePath, caption, isHtmlCaption, replyMarkupJson, out ignStatus, out errOut);
        }

        private static bool SendTelegramPhotoSync(string botToken, string chatId, string imagePath, string caption, bool isHtmlCaption, string replyMarkupJson, out int httpStatusOut, out string errOut)
        {
            httpStatusOut = 0;
            errOut = string.Empty;
            string normToken = NormalizeTelegramBotToken(botToken);
            if (string.IsNullOrEmpty(normToken) || string.IsNullOrEmpty(chatId) || string.IsNullOrEmpty(imagePath) || !File.Exists(imagePath))
            {
                errOut = "Parameter foto Telegram tidak lengkap.";
                return false;
            }
            try
            {
                ConfigureModernTlsProtocol();
                string boundary = "----DaysprojectBoundary" + Guid.NewGuid().ToString("N");
                string url = string.Format("https://api.telegram.org/bot{0}/sendPhoto", normToken);

                byte[] imgBytes = null;
                long rawLen = 0L;
                try { rawLen = new FileInfo(imagePath).Length; } catch { }
                if (rawLen > 9000000L)
                {
                    imgBytes = IntrusionCaptureHelper.ReadBoundedImageBytesForFleet(imagePath, 9000000);
                }
                if (imgBytes == null || imgBytes.Length == 0)
                {
                    imgBytes = File.ReadAllBytes(imagePath);
                }
                string capSafe = caption ?? string.Empty;
                if (capSafe.Length > 980)
                {
                    capSafe = isHtmlCaption
                        ? SanitizeAgentTelegramHtml(capSafe, 960)
                        : (capSafe.Substring(0, 980) + "...");
                }

                using (MemoryStream ms = new MemoryStream())
                {
                    Action<string> writeText = delegate(string txt)
                    {
                        byte[] b = Encoding.UTF8.GetBytes(txt);
                        ms.Write(b, 0, b.Length);
                    };

                    writeText("--" + boundary + "\r\n");
                    writeText("Content-Disposition: form-data; name=\"chat_id\"\r\n\r\n");
                    writeText(chatId.Trim() + "\r\n");

                    writeText("--" + boundary + "\r\n");
                    writeText("Content-Disposition: form-data; name=\"caption\"\r\n\r\n");
                    writeText(capSafe + "\r\n");

                    if (isHtmlCaption)
                    {
                        writeText("--" + boundary + "\r\n");
                        writeText("Content-Disposition: form-data; name=\"parse_mode\"\r\n\r\n");
                        writeText("HTML\r\n");
                    }

                    if (!string.IsNullOrWhiteSpace(replyMarkupJson))
                    {
                        writeText("--" + boundary + "\r\n");
                        writeText("Content-Disposition: form-data; name=\"reply_markup\"\r\n\r\n");
                        writeText(replyMarkupJson.Trim() + "\r\n");
                    }

                    bool isJpegBytes = (imgBytes != null && imgBytes.Length >= 3 && imgBytes[0] == 0xFF && imgBytes[1] == 0xD8 && imgBytes[2] == 0xFF);
                    bool isPngBytes = (imgBytes != null && imgBytes.Length >= 8 && imgBytes[0] == 0x89 && imgBytes[1] == 0x50 && imgBytes[2] == 0x4E && imgBytes[3] == 0x47);
                    bool isJpegName = imagePath.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) ||
                                      imagePath.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase);
                    bool isJpeg = isJpegBytes || (!isPngBytes && isJpegName);
                    string mimeType = isJpeg ? "image/jpeg" : "image/png";
                    string uploadFileName = Path.GetFileName(imagePath);
                    if (isJpeg && uploadFileName.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
                    {
                        uploadFileName = uploadFileName.Substring(0, uploadFileName.Length - 4) + ".jpg";
                    }
                    else if (!isJpeg && (uploadFileName.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) || uploadFileName.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase)))
                    {
                        uploadFileName = Path.GetFileNameWithoutExtension(uploadFileName) + ".png";
                    }
                    writeText("--" + boundary + "\r\n");
                    writeText(string.Format("Content-Disposition: form-data; name=\"photo\"; filename=\"{0}\"\r\n", uploadFileName));
                    writeText("Content-Type: " + mimeType + "\r\n\r\n");
                    ms.Write(imgBytes, 0, imgBytes.Length);
                    writeText("\r\n--" + boundary + "--\r\n");

                    byte[] body = ms.ToArray();
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.Method = "POST";
                    req.AllowAutoRedirect = false;
                    req.ContentType = "multipart/form-data; boundary=" + boundary;
                    req.Timeout = 14000;
                    req.ReadWriteTimeout = 14000;
                    req.ContentLength = body.Length;

                    using (Stream st = req.GetRequestStream())
                    {
                        st.Write(body, 0, body.Length);
                    }
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        httpStatusOut = (int)resp.StatusCode;
                        return httpStatusOut >= 200 && httpStatusOut < 300;
                    }
                }
            }
            catch (WebException wex)
            {
                string errBody = string.Empty;
                using (HttpWebResponse errResp = wex.Response as HttpWebResponse)
                {
                    if (errResp != null)
                    {
                        httpStatusOut = (int)errResp.StatusCode;
                        try
                        {
                            using (Stream rst = errResp.GetResponseStream())
                            {
                                errBody = ReadStreamUtf8Capped(rst, 64 * 1024);
                            }
                        }
                        catch { }
                    }
                }
                if (httpStatusOut == 429)
                {
                    NoteTelegramRateLimit(429, errBody);
                }
                int tgCode;
                string tgDesc;
                ParseTelegramErrorBody(new JavaScriptSerializer(), errBody, out tgCode, out tgDesc);
                errOut = !string.IsNullOrEmpty(tgDesc) ? tgDesc : wex.Message;
                return false;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        public static string BuildBlockedUsbInlineMarkup(string pcTag, string reqId)
        {
            string tag = string.IsNullOrEmpty(pcTag) ? "PC01" : pcTag.Trim();
            string rid = string.IsNullOrEmpty(reqId) ? "000000" : reqId.Trim();
            return string.Format(
                "{{\"inline_keyboard\":[" +
                "[{{\"text\":\"⏱ Buka 15 Menit\",\"callback_data\":\"U15:{0}:{1}\"}},{{\"text\":\"✅ Masuk Whitelist\",\"callback_data\":\"WL:{0}:{1}\"}}]," +
                "[{{\"text\":\"🚫 Masuk Blacklist\",\"callback_data\":\"BL:{0}:{1}\"}},{{\"text\":\"🔒 Tetap Blokir\",\"callback_data\":\"DENY:{0}:{1}\"}}]," +
                "[{{\"text\":\"🎛 Panel Kontrol\",\"callback_data\":\"PN:{0}:NEW\"}},{{\"text\":\"📸 Foto Layar\",\"callback_data\":\"SCR:{0}:{1}\"}}]" +
                "]}}",
                EscapeJsonString(tag), EscapeJsonString(rid));
        }

        public static string BuildBlacklistAlertInlineMarkup(string pcTag, string hash4)
        {
            string tag = string.IsNullOrEmpty(pcTag) ? "PC01" : pcTag.Trim();
            string h4 = string.IsNullOrEmpty(hash4) ? "0000" : hash4.Trim();
            return string.Format(
                "{{\"inline_keyboard\":[" +
                "[{{\"text\":\"✅ Cabut Blacklist\",\"callback_data\":\"UB:{0}:{1}\"}},{{\"text\":\"📸 Foto Layar\",\"callback_data\":\"PM:{0}:SCR\"}}]," +
                "[{{\"text\":\"🎛 Panel Kontrol\",\"callback_data\":\"PN:{0}:NEW\"}},{{\"text\":\"✖ Tutup\",\"callback_data\":\"CLOSE:{0}\"}}]" +
                "]}}",
                EscapeJsonString(tag), EscapeJsonString(h4));
        }

        public static string BuildOtpRequestInlineMarkup(string pcTag, string reqId)
        {
            string tag = string.IsNullOrEmpty(pcTag) ? "PC01" : pcTag.Trim();
            string rid = string.IsNullOrEmpty(reqId) ? "000000" : reqId.Trim();
            return string.Format(
                "{{\"inline_keyboard\":[" +
                "[{{\"text\":\"⏱ Buka 15 Menit\",\"callback_data\":\"U15:{0}:{1}\"}},{{\"text\":\"❌ Tolak\",\"callback_data\":\"DENY:{0}:{1}\"}}]," +
                "[{{\"text\":\"🔑 PIN Sementara\",\"callback_data\":\"PN:{0}:OTP\"}},{{\"text\":\"📸 Foto Layar\",\"callback_data\":\"SCR:{0}:{1}\"}}]," +
                "[{{\"text\":\"🎛 Panel Kontrol\",\"callback_data\":\"PN:{0}:NEW\"}},{{\"text\":\"✖ Tutup\",\"callback_data\":\"CLOSE:{0}\"}}]" +
                "]}}",
                EscapeJsonString(tag), EscapeJsonString(rid));
        }

        public static string BuildOpenPanelOnlyMarkup(string pcTag, bool isHubMode)
        {
            if (!isHubMode) return BuildOpenPanelOnlyMarkup(pcTag);
            string tag = string.IsNullOrEmpty(pcTag) ? "PC01" : pcTag.Trim();
            return string.Format(
                "{{\"inline_keyboard\":[[{{\"text\":\"🎛 Kontrol PC\",\"callback_data\":\"FD:{0}\"}},{{\"text\":\"✖ Tutup\",\"callback_data\":\"CLOSE:1\"}}]]}}",
                EscapeJsonString(tag));
        }

        public static string BuildOpenPanelOnlyMarkup(string pcTag)
        {
            string tag = string.IsNullOrEmpty(pcTag) ? "PC01" : pcTag.Trim();
            return string.Format(
                "{{\"inline_keyboard\":[[{{\"text\":\"🎛 Panel Kontrol\",\"callback_data\":\"PN:{0}:NEW\"}},{{\"text\":\"📸 Foto Layar\",\"callback_data\":\"PM:{0}:SCR\"}}]]}}",
                EscapeJsonString(tag));
        }

        private static bool SendTelegramHtmlMessageDetailed(
            string normToken,
            string targetChat,
            string htmlText,
            string replyMarkupJson,
            out int httpCodeOut,
            out string respBodyOut,
            out string errOut)
        {
            httpCodeOut = 0;
            respBodyOut = string.Empty;
            errOut = string.Empty;
            if (string.IsNullOrEmpty(normToken) || string.IsNullOrEmpty(targetChat)) return false;
            // V12-M14: Enforce Telegram 4096-char limit without breaking open HTML tags
            if (!string.IsNullOrEmpty(htmlText) && htmlText.Length > 4000)
            {
                htmlText = SanitizeAgentTelegramHtml(htmlText, 3950);
            }

            string tgUrl = string.Format("https://api.telegram.org/bot{0}/sendMessage", normToken);
            string tgPayload = string.IsNullOrWhiteSpace(replyMarkupJson)
                ? string.Format("{{\"chat_id\":\"{0}\",\"text\":\"{1}\",\"parse_mode\":\"HTML\",\"disable_web_page_preview\":true}}",
                    EscapeJsonString(targetChat.Trim()), EscapeJsonString(htmlText))
                : string.Format("{{\"chat_id\":\"{0}\",\"text\":\"{1}\",\"parse_mode\":\"HTML\",\"disable_web_page_preview\":true,\"reply_markup\":{2}}}",
                    EscapeJsonString(targetChat.Trim()), EscapeJsonString(htmlText), replyMarkupJson);
            return PostJsonHttpDetailed(tgUrl, tgPayload, out httpCodeOut, out respBodyOut, out errOut);
        }

        private bool DispatchAlertInstance(string botToken, string chatId, string webhookUrl, string title, string detail, string photoPath, out string resolvedChatIdOut, out string errorMsg)
        {
            return DispatchAlertInstance(botToken, chatId, webhookUrl, title, detail, photoPath, null, null, false, out resolvedChatIdOut, out errorMsg);
        }

        private bool DispatchAlertInstance(
            string botToken,
            string chatId,
            string webhookUrl,
            string title,
            string detail,
            string photoPath,
            string webcamPhotoPath,
            string replyMarkupJson,
            out string resolvedChatIdOut,
            out string errorMsg)
        {
            return DispatchAlertInstance(botToken, chatId, webhookUrl, title, detail, photoPath, webcamPhotoPath, replyMarkupJson, false, out resolvedChatIdOut, out errorMsg);
        }

        private bool DispatchAlertInstance(
            string botToken,
            string chatId,
            string webhookUrl,
            string title,
            string detail,
            string photoPath,
            string webcamPhotoPath,
            string replyMarkupJson,
            bool requireAllChannels,
            out string resolvedChatIdOut,
            out string errorMsg)
        {
            errorMsg = string.Empty;
            resolvedChatIdOut = string.Empty;

            string normToken = NormalizeTelegramBotToken(botToken);
            string targetChat = (chatId ?? "").Trim();
            string cleanWh = (webhookUrl ?? "").Trim();
            string myTag = GetLocalDeviceUniqueId();
            string nowStr = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");

            string activeUserName = NativeWin32.GetActiveInteractiveUserName();
            string plainMsg = string.Format(
                "[{0}]\nPC: {1} ({2})\nWaktu: {3}\nKejadian: {4}\nDetail: {5}",
                BuildVersion.AppTitle,
                Environment.MachineName, activeUserName,
                nowStr,
                title, detail);

            string htmlMsg = string.Format(
                "<b>{0}</b>\n" +
                "<code>{1}</code> (<code>{2}</code>) · {3} · {4}\n\n" +
                "{5}",
                EscapeTelegramHtml(title),
                EscapeTelegramHtml(Environment.MachineName),
                EscapeTelegramHtml(myTag),
                EscapeTelegramHtml(activeUserName),
                DateTime.Now.ToString("HH:mm"),
                EscapeTelegramHtml(detail));

            bool isHubDispatch = string.Equals(NormalizeFleetRole(GetStr(LoadSecurityConfig(), "FleetRole", "Standalone")), "Coordinator", StringComparison.Ordinal);
            string effectiveMarkup = null;
            if (!string.Equals(replyMarkupJson, "NONE", StringComparison.Ordinal))
            {
                effectiveMarkup = !string.IsNullOrWhiteSpace(replyMarkupJson)
                    ? replyMarkupJson
                    : BuildOpenPanelOnlyMarkup(myTag, isHubDispatch);
            }

            bool tgAttempted = false;
            bool tgOk = false;
            string tgErrMsg = string.Empty;

            if (!string.IsNullOrEmpty(normToken))
            {
                if (string.IsNullOrEmpty(targetChat) || !IsNumericTelegramChatId(targetChat))
                {
                    string autoId, autoLbl, autoBot, autoErr;
                    if (DetectOrResolveTelegramChatId(normToken, targetChat, out autoId, out autoLbl, out autoBot, out autoErr) &&
                        !string.IsNullOrEmpty(autoId))
                    {
                        targetChat = autoId;
                        resolvedChatIdOut = autoId;
                    }
                    else if (string.IsNullOrEmpty(targetChat))
                    {
                        tgAttempted = true;
                        tgErrMsg = autoErr;
                    }
                }
            }

            if (!string.IsNullOrEmpty(normToken) && !string.IsNullOrEmpty(targetChat))
            {
                tgAttempted = true;
                EnsureTelegramCommandsRegistered(normToken);

                bool tgSent = false;
                int photoStatus = 0;
                string pErr = string.Empty;
                if (!string.IsNullOrEmpty(photoPath) && File.Exists(photoPath))
                {
                    tgSent = SendTelegramPhotoSync(normToken, targetChat, photoPath, htmlMsg, true, effectiveMarkup, out photoStatus, out pErr);
                }
                if (!tgSent)
                {
                    // TG-H2: Do not double-tap Telegram with a text fallback when photo already hit HTTP 429 rate limit!
                    if (photoStatus == 429)
                    {
                        tgErrMsg = "Telegram membatasi pengiriman (HTTP 429). Tunggu beberapa detik lalu coba lagi.";
                    }
                    else
                    {
                        int httpCode;
                        string respBody;
                        string tgErr;
                        if (SendTelegramHtmlMessageDetailed(normToken, targetChat, htmlMsg, effectiveMarkup, out httpCode, out respBody, out tgErr))
                        {
                            tgSent = true;
                        }
                        else
                        {
                            tgErrMsg = FormatFriendlyTelegramSendError(normToken, targetChat, httpCode, respBody, tgErr);
                        }
                    }
                }

                if (tgSent)
                {
                    if (!string.IsNullOrEmpty(webcamPhotoPath) && File.Exists(webcamPhotoPath))
                    {
                        int wStatus;
                        string wErr;
                        string wHtmlCap = string.Format(
                            "<b>Foto Webcam</b> · <code>{0}</code>\n{1} · {2}",
                            EscapeTelegramHtml(Environment.MachineName),
                            EscapeTelegramHtml(title),
                            DateTime.Now.ToString("HH:mm"));
                        SendTelegramPhotoSync(normToken, targetChat, webcamPhotoPath, wHtmlCap, true, null, out wStatus, out wErr);
                    }
                    if (string.IsNullOrEmpty(resolvedChatIdOut)) resolvedChatIdOut = targetChat;
                    tgOk = true;
                }
            }

            // TG-H4: Always attempt Webhook independently so Telegram failure/block never drops Webhook alerts!
            bool whAttempted = false;
            bool whOk = false;
            string whErrMsg = string.Empty;
            if (!string.IsNullOrEmpty(cleanWh))
            {
                whAttempted = true;
                if (!IsValidHttpWebhookUrl(cleanWh))
                {
                    whErrMsg = "Webhook gagal: URL harus diawali http:// atau https://.";
                }
                else
                {
                    string esc = EscapeJsonString(plainMsg);
                    string whPayload = string.Format("{{\"content\":\"{0}\",\"text\":\"{0}\"}}", esc);
                    string whErr;
                    if (PostJsonHttp(cleanWh, whPayload, out whErr))
                    {
                        whOk = true;
                    }
                    else
                    {
                        whErrMsg = "Webhook gagal: " + whErr;
                    }
                }
            }

            if (!tgAttempted && !whAttempted)
            {
                errorMsg = "Isi Token Bot & Chat ID Telegram atau URL Webhook dulu.";
                return false;
            }

            bool anySent = tgOk || whOk;
            if (requireAllChannels)
            {
                bool allOk = (!tgAttempted || tgOk) && (!whAttempted || whOk);
                if (!allOk)
                {
                    if (tgAttempted && !tgOk && whAttempted && !whOk)
                    {
                        errorMsg = tgErrMsg + "\n\n" + whErrMsg;
                    }
                    else
                    {
                        errorMsg = (tgAttempted && !tgOk) ? tgErrMsg : whErrMsg;
                    }
                    return false;
                }
                return true;
            }

            if (!anySent)
            {
                errorMsg = !string.IsNullOrEmpty(tgErrMsg) ? tgErrMsg : whErrMsg;
                return false;
            }
            return true;
        }

        internal static void ConfigureModernTlsProtocol()
        {
            try
            {
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288;
            }
            catch
            {
                try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; } catch { }
            }
        }

        internal static List<string> ResolveOutboundTelegramTargetChats(string configuredChatId, string allowedAdminIdsCsv)
        {
            List<string> list = new List<string>();
            string primary = (configuredChatId ?? string.Empty).Trim();
            if (!string.IsNullOrEmpty(primary))
            {
                list.Add(primary);
                return list;
            }
            string normAdmins = NormalizeTelegramAdminIds(allowedAdminIdsCsv);
            if (string.IsNullOrEmpty(normAdmins)) return list;
            string[] parts = normAdmins.Split(new char[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < parts.Length && list.Count < 10; i++)
            {
                string id = parts[i].Trim();
                if (!string.IsNullOrEmpty(id) && seen.Add(id)) list.Add(id);
            }
            return list;
        }

        private void PersistUpgradedNumericChatIdLocked(string expectedOldChat, string upgradedNumericChatId)
        {
            if (_disposed || string.IsNullOrEmpty(upgradedNumericChatId)) return;
            Dictionary<string, object> latest = LoadSecurityConfig();
            if (!string.IsNullOrEmpty(expectedOldChat) && !string.Equals(GetStr(latest, "TelegramChatId", ""), expectedOldChat, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            latest["TelegramChatId"] = upgradedNumericChatId;
            // TG-L2: Recompute Standalone EnrollmentSeal when @username auto-upgrades to numeric ChatId so Approved PC stays verified!
            string roleNow = NormalizeFleetRole(GetStr(latest, "FleetRole", "Standalone"));
            if (roleNow == "Standalone" && string.Equals(GetStr(latest, "EnrollmentStatus", ""), "Approved", StringComparison.OrdinalIgnoreCase))
            {
                string latestTok = NormalizeTelegramBotToken(GetStr(latest, "TelegramBotToken", ""));
                latest["EnrollmentSeal"] = ComputeStandaloneEnrollmentSeal(GetLocalDeviceUniqueId(), ComputeLocalHardwareFingerprint(), latestTok, upgradedNumericChatId);
            }
            SaveSecurityConfig(latest);
        }

        internal void PersistUpgradedNumericChatIdForTest(string expectedOldChat, string upgradedNumericChatId)
        {
            _gate.Wait();
            try { PersistUpgradedNumericChatIdLocked(expectedOldChat, upgradedNumericChatId); }
            finally { _gate.Release(); }
        }

        internal bool IsStandaloneEnrolledCurrentForTest()
        {
            return IsStandaloneEnrolled(LoadSecurityConfig());
        }

        private void SendAlertFromConfigAsync(Dictionary<string, object> cfg, string title, string detail)
        {
            SendAlertFromConfigWithMarkupAsync(cfg, title, detail, false, null);
        }

        private void SendAlertFromConfigAsync(Dictionary<string, object> cfg, string title, string detail, bool isViolation)
        {
            SendAlertFromConfigWithMarkupAsync(cfg, title, detail, isViolation, null);
        }

        private void SendAlertFromConfigWithMarkupAsync(Dictionary<string, object> cfg, string title, string detail, bool isViolation, string replyMarkupJson)
        {
            if (_disposed) return;
            QueuedAlertWorkItem item = new QueuedAlertWorkItem
            {
                TakeScreen = isViolation && GetBool(cfg, "ScreenshotOnViolation", true) && !_portable,
                TakeWebcam = isViolation && GetBool(cfg, "WebcamOnViolation", false) && !_portable,
                NotifyOn = GetBool(cfg, "NotifyEnabled", false),
                RemoteOn = GetBool(cfg, "TelegramRemoteEnabled", true),
                Role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")),
                HubUrl = GetStr(cfg, "FleetHubUrl", "").Trim(),
                FleetKey = GetStr(cfg, "FleetSecretKey", "").Trim(),
                Token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", "")),
                Chat = GetStr(cfg, "TelegramChatId", "").Trim(),
                AdminIds = GetStr(cfg, "TelegramAdminIds", "").Trim(),
                Webhook = GetStr(cfg, "WebhookUrl", "").Trim(),
                EnrollStatusSnap = GetStr(cfg, "EnrollmentStatus", "Pending"),
                Title = title ?? string.Empty,
                Detail = detail ?? string.Empty,
                IsViolation = isViolation,
                ReplyMarkupJson = replyMarkupJson
            };

            // TG-H1: Bounded sequential alert queue prevents ThreadPool, --session-capture, and Telegram 429 storms!
            lock (_alertWorkerLock)
            {
                if (_alertWorkerQueue.Count >= 32)
                {
                    _alertWorkerDropped++;
                    return;
                }
                _alertWorkerQueue.Enqueue(item);
            }
            if (Interlocked.CompareExchange(ref _alertWorkerBusy, 1, 0) != 0) return;

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    while (!_disposed)
                    {
                        QueuedAlertWorkItem cur = null;
                        int droppedSnap = 0;
                        lock (_alertWorkerLock)
                        {
                            if (_alertWorkerQueue.Count > 0)
                            {
                                cur = _alertWorkerQueue.Dequeue();
                            }
                            else
                            {
                                droppedSnap = _alertWorkerDropped;
                                _alertWorkerDropped = 0;
                            }
                        }
                        if (cur == null)
                        {
                            if (droppedSnap > 0)
                            {
                                try { WriteLog("ALERT_QUEUE", string.Format("{0} notifikasi berlebih dilewati selama badai insiden.", droppedSnap)); } catch { }
                            }
                            break;
                        }
                        ProcessQueuedAlertWorkItem(cur);
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _alertWorkerBusy, 0);
                    bool morePending = false;
                    lock (_alertWorkerLock) { morePending = !_disposed && _alertWorkerQueue.Count > 0; }
                    if (morePending && Interlocked.CompareExchange(ref _alertWorkerBusy, 1, 0) == 0)
                    {
                        ThreadPool.QueueUserWorkItem(delegate { DrainRemainingAlertQueueSafe(); });
                    }
                }
            });
        }

        private void DrainRemainingAlertQueueSafe()
        {
            try
            {
                while (!_disposed)
                {
                    QueuedAlertWorkItem cur = null;
                    lock (_alertWorkerLock)
                    {
                        if (_alertWorkerQueue.Count > 0) cur = _alertWorkerQueue.Dequeue();
                    }
                    if (cur == null) break;
                    ProcessQueuedAlertWorkItem(cur);
                }
            }
            catch { }
            finally { Interlocked.Exchange(ref _alertWorkerBusy, 0); }
        }

        private void ProcessQueuedAlertWorkItem(QueuedAlertWorkItem item)
        {
            if (item == null || _disposed) return;
            try
            {
                string shotPath = string.Empty;
                if (item.TakeScreen)
                {
                    bool wasLock;
                    string capErr;
                    shotPath = IntrusionCaptureHelper.CaptureDesktopPng(_logDir, item.Title, true, out wasLock, out capErr);
                    if (!string.IsNullOrEmpty(shotPath))
                    {
                        WriteLog("SNAPSHOT", "Bukti layar disimpan: " + Path.GetFileName(shotPath));
                    }
                }
                string camPath = string.Empty;
                if (item.TakeWebcam)
                {
                    bool camBusy;
                    camPath = IntrusionCaptureHelper.CaptureWebcamPng(_logDir, item.Title, out camBusy);
                    if (!string.IsNullOrEmpty(camPath))
                    {
                        WriteLog("WEBCAM", "Foto webcam pelaku disimpan: " + Path.GetFileName(camPath));
                    }
                }

                if (item.Role == "Agent")
                {
                    if (!string.IsNullOrEmpty(item.HubUrl) && !string.IsNullOrEmpty(item.FleetKey) &&
                        string.Equals(item.EnrollStatusSnap, "Approved", StringComparison.OrdinalIgnoreCase))
                    {
                        string reqId = string.Empty;
                        if (!string.IsNullOrEmpty(item.ReplyMarkupJson))
                        {
                            Match m = Regex.Match(item.ReplyMarkupJson, "\"callback_data\":\"(?:WL|BL):[^:\"]+:([A-Za-z0-9]+)\"");
                            if (m.Success) reqId = m.Groups[1].Value;
                        }
                        string evType = !string.IsNullOrEmpty(reqId) ? "USB_BLOCKED" : (item.IsViolation ? "VIOLATION" : "INFO");
                        FleetAgentClient.SendEvent(item.HubUrl, item.FleetKey, GetLocalDeviceUniqueId(), evType, item.Title, item.Detail, reqId, shotPath, camPath);
                    }
                    return;
                }

                if (!item.NotifyOn) return;
                if (item.Role == "Standalone" && string.Equals(item.EnrollStatusSnap, "Revoked", StringComparison.OrdinalIgnoreCase)) return;
                List<string> tgTargets = ResolveOutboundTelegramTargetChats(item.Chat, item.AdminIds);
                bool hasTg = !string.IsNullOrEmpty(item.Token) && tgTargets.Count > 0;
                bool hasWh = !string.IsNullOrEmpty(item.Webhook);
                if (!hasTg && !hasWh) return;

                string markupToSend = item.RemoteOn ? item.ReplyMarkupJson : "NONE";
                if (!hasTg)
                {
                    string r0, e0;
                    DispatchAlertInstance(string.Empty, string.Empty, item.Webhook, item.Title, item.Detail, shotPath, camPath, markupToSend, false, out r0, out e0);
                    return;
                }
                for (int ti = 0; ti < tgTargets.Count; ti++)
                {
                    string whForThis = (ti == 0) ? item.Webhook : string.Empty;
                    string resolvedChat, dummyErr;
                    if (DispatchAlertInstance(item.Token, tgTargets[ti], whForThis, item.Title, item.Detail, shotPath, camPath, markupToSend, false, out resolvedChat, out dummyErr))
                    {
                        // CRITICAL: Only upgrade TelegramChatId when user had a non-empty @username in ChatId (NEVER clobber empty ChatId in Admin DM-only mode!)
                        if (ti == 0 && !string.IsNullOrEmpty(item.Chat) && !string.IsNullOrEmpty(resolvedChat) && !string.Equals(resolvedChat, item.Chat, StringComparison.OrdinalIgnoreCase))
                        {
                            if (_disposed) return;
                            try { _gate.Wait(); }
                            catch (ObjectDisposedException) { return; }
                            try { PersistUpgradedNumericChatIdLocked(item.Chat, resolvedChat); }
                            catch { }
                            finally
                            {
                                try { _gate.Release(); } catch (ObjectDisposedException) { }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        public bool SendTestNotification(string botToken, string chatId, string webhookUrl, out string errorMsg)
        {
            string resolved;
            return SendTestNotification(botToken, chatId, webhookUrl, false, out resolved, out errorMsg);
        }

        public bool SendTestNotification(string botToken, string chatId, string webhookUrl, bool includeScreenshot, out string errorMsg)
        {
            string resolved;
            return SendTestNotification(botToken, chatId, webhookUrl, includeScreenshot, out resolved, out errorMsg);
        }

        public bool SendTestNotification(string botToken, string chatId, string webhookUrl, bool includeScreenshot, out string resolvedChatIdOut, out string errorMsg)
        {
            Dictionary<string, object> cfgSnap = LoadSecurityConfig();
            return SendTestNotification(botToken, chatId, GetStr(cfgSnap, "TelegramAdminIds", ""), webhookUrl, includeScreenshot, out resolvedChatIdOut, out errorMsg);
        }

        public bool SendTestNotification(string botToken, string chatId, string adminIdsCsv, string webhookUrl, bool includeScreenshot, out string resolvedChatIdOut, out string errorMsg)
        {
            resolvedChatIdOut = string.Empty;
            errorMsg = string.Empty;
            string shot = string.Empty;
            if (includeScreenshot)
            {
                shot = IntrusionCaptureHelper.CaptureDesktopPng(_logDir, "TES_NOTIFIKASI");
            }
            Dictionary<string, object> cfg = LoadSecurityConfig();
            bool isServer = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Coordinator";
            bool remoteOn = GetBool(cfg, "TelegramRemoteEnabled", true);
            bool hasShot = includeScreenshot && !string.IsNullOrEmpty(shot);
            string msg = isServer
                ? (hasShot ? "Koneksi bot & foto layar aktif (Server LAN)." : "Koneksi bot aktif (Server LAN).")
                : (hasShot ? "Koneksi bot & foto layar aktif." : "Koneksi bot aktif.");

            string cleanChat = (chatId ?? string.Empty).Trim();
            string cleanTok = NormalizeTelegramBotToken(botToken);
            if (string.IsNullOrEmpty(cleanChat) && !string.IsNullOrEmpty(cleanTok))
            {
                List<string> admTargets = ResolveOutboundTelegramTargetChats(string.Empty, adminIdsCsv);
                if (admTargets.Count > 0)
                {
                    bool anyOk = false;
                    string firstErr = string.Empty;
                    for (int i = 0; i < admTargets.Count; i++)
                    {
                        string ignRes, tErr;
                        string whOne = (i == 0) ? webhookUrl : string.Empty;
                        if (DispatchAlertInstance(cleanTok, admTargets[i], whOne, "Tes Koneksi Berhasil", msg, shot, null, remoteOn ? null : "NONE", true, out ignRes, out tErr))
                        {
                            anyOk = true;
                        }
                        else if (string.IsNullOrEmpty(firstErr))
                        {
                            firstErr = tErr;
                        }
                    }
                    // Keep resolvedChatIdOut empty so UI preserves intentionally empty TelegramChatId in Admin DM-only mode!
                    resolvedChatIdOut = string.Empty;
                    errorMsg = anyOk ? string.Empty : firstErr;
                    return anyOk;
                }
            }

            return DispatchAlertInstance(
                botToken,
                chatId,
                webhookUrl,
                "Tes Koneksi Berhasil",
                msg,
                shot,
                null,
                remoteOn ? null : "NONE",
                true,
                out resolvedChatIdOut,
                out errorMsg);
        }

        public bool SendInteractivePanelToTelegram(string botToken, string chatId, out string resolvedChatIdOut, out string errorMsg)
        {
            resolvedChatIdOut = string.Empty;
            errorMsg = string.Empty;

            string normToken = NormalizeTelegramBotToken(botToken);
            string targetChat = (chatId ?? "").Trim();
            if (string.IsNullOrEmpty(normToken) || normToken.IndexOf(':') <= 0)
            {
                errorMsg = "Isi Token Bot dari @BotFather dulu.";
                return false;
            }

            if (string.IsNullOrEmpty(targetChat) || !IsNumericTelegramChatId(targetChat))
            {
                string autoId, autoLbl, autoBot, autoErr;
                if (DetectOrResolveTelegramChatId(normToken, targetChat, out autoId, out autoLbl, out autoBot, out autoErr) &&
                    !string.IsNullOrEmpty(autoId))
                {
                    targetChat = autoId;
                    resolvedChatIdOut = autoId;
                }
                else if (string.IsNullOrEmpty(targetChat))
                {
                    errorMsg = autoErr;
                    return false;
                }
            }

            EnsureTelegramCommandsRegistered(normToken);

            string panelHtml, panelMarkup;
            FleetHubServer hubPanelRef = null;
            lock (_fleetLock) { hubPanelRef = _fleetHub; }
            if (NormalizeFleetRole(GetStr(LoadSecurityConfig(), "FleetRole", "Standalone")) == "Coordinator" && hubPanelRef != null)
            {
                FleetHubServer.BuildPaginatedFleetDashboard(hubPanelRef.ListNodesSnapshot(), "HOME", "", 1, FleetCrypto.NowUnix(), out panelHtml, out panelMarkup);
            }
            else
            {
                BuildTelegramInteractivePanel("HOME", out panelHtml, out panelMarkup);
            }

            int httpCode;
            string respBody;
            string tgErr;
            if (!SendTelegramHtmlMessageDetailed(normToken, targetChat, panelHtml, panelMarkup, out httpCode, out respBody, out tgErr))
            {
                errorMsg = FormatFriendlyTelegramSendError(normToken, targetChat, httpCode, respBody, tgErr);
                return false;
            }

            if (string.IsNullOrEmpty(resolvedChatIdOut)) resolvedChatIdOut = targetChat;
            return true;
        }

    }
}
