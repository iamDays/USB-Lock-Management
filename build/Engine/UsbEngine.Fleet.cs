// Engine/UsbEngine.Fleet.cs - 100-PC LAN Coordinator (Hub) & Agent Runtime, Desktop Management, WoL, Self-Update & Offline Alerts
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
        // ---------------- 100-PC LAN COORDINATOR (HUB) & AGENT RUNTIME ----------------

        private FleetNodeRecord BuildSelfFleetRecord(Dictionary<string, object> cfg)
        {
            DashboardState ds = GetDashboardData();
            return new FleetNodeRecord
            {
                DeviceId = GetLocalDeviceUniqueId(),
                HardwareHash = ComputeLocalHardwareFingerprint(),
                MachineName = Environment.MachineName,
                Alias = GetStr(cfg, "PcAlias", ""),
                GroupName = NormalizePcGroupName(GetStr(cfg, "PcGroupName", "")),
                Status = "Approved",
                IpAddress = FleetCrypto.DetectPreferredLanIp(),
                MacAddress = GetCachedLanMacAddress(),
                WindowsUser = NativeWin32.GetActiveInteractiveUserName(),
                LiveMode = ds.LiveMode,
                LiveModeLabel = ds.LiveModeLabel,
                BootModeLabel = ds.BootModeLabel,
                Version = BuildVersion.Short,
                WhitelistCount = ds.Whitelist.Count,
                BlacklistCount = ds.Blacklist.Count,
                IsCoordinatorSelf = true,
                LastSeenUnix = FleetCrypto.NowUnix()
            };
        }

        public void EnsureFleetHubState()
        {
            if (_portable) return;
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            if (role != "Coordinator")
            {
                StopFleetHubServer();
                return;
            }

            int port = 47821;
            int.TryParse(GetStr(cfg, "FleetHubPort", "47821"), out port);
            if (port < 1024 || port > 65535) port = 47821;
            string key = GetStr(cfg, "FleetSecretKey", "").Trim();
            if (string.IsNullOrEmpty(key))
            {
                key = FleetCrypto.GenerateSecretKey();
                _gate.Wait();
                try
                {
                    Dictionary<string, object> latest = LoadSecurityConfig();
                    latest["FleetSecretKey"] = key;
                    SaveSecurityConfig(latest);
                }
                finally { _gate.Release(); }
            }

            FleetHubServer activeHub = null;
            FleetHubServer toStopOld = null;
            bool needStartNew = false;
            bool acquiredStartSlot = false;
            long startEpoch = 0L;
            int initialFailStreak = 0;
            bool justStarted = false;
            long nowMono = NowMonoMs();
            lock (_fleetLock)
            {
                if (_hubBindLastPort != port)
                {
                    _hubBindLastPort = port;
                    _hubBindBackoffUntilMs = 0L;
                    _hubBindFailStreak = 0;
                    _hubBindLastLoggedErr = string.Empty;
                }
                if (_fleetHub != null && _fleetHub.IsRunning && _fleetHub.BoundPort == port)
                {
                    _fleetHub.UpdateSecretKey(key);
                    activeHub = _fleetHub;
                    _hubBindBackoffUntilMs = 0L;
                    _hubBindFailStreak = 0;
                    _hubBindLastLoggedErr = string.Empty;
                }
                else
                {
                    toStopOld = _fleetHub;
                    _fleetHub = null;
                    // V13-H1 / V14-H3 / V14-H6: Monotonic retry backoff + single-flight start guard + stop-epoch race protection
                    if (!_uninstalled && !_disposed && nowMono >= _hubBindBackoffUntilMs)
                    {
                        if (Interlocked.CompareExchange(ref _hubStartBusy, 1, 0) == 0)
                        {
                            acquiredStartSlot = true;
                            needStartNew = true;
                            startEpoch = _hubStopEpoch;
                            initialFailStreak = _hubBindFailStreak;
                        }
                    }
                }
            }
            // V10-M5: Always stop previous Hub OUTSIDE _fleetLock so synchronous PolicySyncEntryReceived (_gate -> _fleetLock) never stalls Stop()!
            if (toStopOld != null)
            {
                try { toStopOld.Stop(); } catch { }
            }
            if (needStartNew)
            {
                try
                {
                    FleetHubServer hub = new FleetHubServer(
                        _fleetRegistryFile,
                        port,
                        key,
                        false,
                        OnHubAgentApprovalNeeded,
                        OnHubAgentEventReceived,
                        OnHubAgentCommandResultReceived);
                    hub.PolicySyncEntryValidator = ProcessHubAgentPolicySyncEntryCore;
                    hub.ApprovalResultFailedCleanup = OnHubApprovalResultFailedCleanup;
                    hub.PolicySyncEntryReceived += OnHubAgentPolicySyncEntryReceived;
                    hub.ClockSkewDetected += OnHubClockSkewDetected;
                    string startErr = string.Empty;
                    bool startedOk = false;
                    int maxAttempts = initialFailStreak == 0 ? 5 : 2;
                    for (int attempt = 0; attempt < maxAttempts; attempt++)
                    {
                        long curEpoch;
                        lock (_fleetLock) { curEpoch = _hubStopEpoch; }
                        if (_uninstalled || _disposed || curEpoch != startEpoch) break;
                        if (hub.Start(out startErr))
                        {
                            startedOk = true;
                            break;
                        }
                        if (attempt < maxAttempts - 1)
                        {
                            try { Thread.Sleep(320); } catch { }
                        }
                    }
                    if (startedOk)
                    {
                        // V14-H6: Re-verify role is still Coordinator before publishing newly bound Hub (prevents zombie Hub on concurrent role switch)
                        bool stillCoord = false;
                        try
                        {
                            Dictionary<string, object> liveRoleCfg = LoadSecurityConfig();
                            stillCoord = NormalizeFleetRole(GetStr(liveRoleCfg, "FleetRole", "Standalone")) == "Coordinator";
                        }
                        catch { stillCoord = false; }

                        bool raceDiscard = false;
                        lock (_fleetLock)
                        {
                            if (_uninstalled || _disposed || !stillCoord || _fleetHub != null || _hubStopEpoch != startEpoch)
                            {
                                raceDiscard = true;
                            }
                            else
                            {
                                _fleetHub = hub;
                                activeHub = hub;
                                justStarted = true;
                                _hubBindBackoffUntilMs = 0L;
                                _hubBindFailStreak = 0;
                                _hubBindLastLoggedErr = string.Empty;
                            }
                        }
                        if (raceDiscard)
                        {
                            try { hub.Stop(); } catch { }
                        }
                        else
                        {
                            // V15-H2: Reload persisted pending USB approvals on every Hub bind (GUI <-> Service handover)
                            LoadPendingHubApprovalsFromDisk();
                            // V14-H1: Ensure firewall rule on first successful Hub bind in this process
                            if (!_portable && Interlocked.Exchange(ref _lastFirewallEnsuredPort, hub.BoundPort) != hub.BoundPort)
                            {
                                FleetCrypto.SyncHubFirewallRuleAsync(hub.BoundPort);
                            }
                            WriteLog("HUB", string.Format("Server LAN aktif di http://{0}:{1}", FleetCrypto.DetectPreferredLanIp(), hub.BoundPort));
                        }
                    }
                    else if (!_uninstalled && !_disposed)
                    {
                        bool shouldLog = false;
                        int backoffSec = 5;
                        long failNowMs = NowMonoMs();
                        lock (_fleetLock)
                        {
                            if (_fleetHub == null && _hubStopEpoch == startEpoch)
                            {
                                _hubBindFailStreak++;
                                backoffSec = _hubBindFailStreak == 1 ? 5 : (_hubBindFailStreak == 2 ? 15 : (_hubBindFailStreak == 3 ? 30 : 60));
                                _hubBindBackoffUntilMs = failNowMs + (backoffSec * 1000L);
                                if (!string.Equals(_hubBindLastLoggedErr, startErr ?? string.Empty, StringComparison.Ordinal) ||
                                    _hubBindLastLogMs == 0L || (failNowMs - _hubBindLastLogMs) >= 300000L)
                                {
                                    _hubBindLastLoggedErr = startErr ?? string.Empty;
                                    _hubBindLastLogMs = failNowMs;
                                    shouldLog = true;
                                }
                            }
                        }
                        if (shouldLog)
                        {
                            WriteLog("HUB", "Gagal membuka port Server LAN " + port + ": " + startErr + " (coba ulang otomatis dalam " + backoffSec + "d)");
                        }
                    }
                }
                finally
                {
                    if (acquiredStartSlot) Interlocked.Exchange(ref _hubStartBusy, 0);
                }
            }

            if (activeHub != null)
            {
                // V14-H6: Throttle self-record + shared policy refresh to every 15s (avoid running FastPnp.ScanGraph every 1s!)
                long curUpMs = NowMonoMs();
                long lastUpMs = Interlocked.Read(ref _hubLastSelfUpsertMs);
                if (justStarted || lastUpMs == 0L || (curUpMs - lastUpMs) >= 15000L)
                {
                    Interlocked.Exchange(ref _hubLastSelfUpsertMs, curUpMs);
                    try { activeHub.UpsertCoordinatorSelf(BuildSelfFleetRecord(cfg)); } catch { }
                    RefreshHubSharedPolicySnapshotIfActive();
                }
            }
        }

        public void StopFleetHubServer()
        {
            FleetHubServer toStop = null;
            lock (_fleetLock)
            {
                _hubStopEpoch++;
                toStop = _fleetHub;
                _fleetHub = null;
                _hubBindBackoffUntilMs = 0L;
                _hubBindFailStreak = 0;
                _hubBindLastLoggedErr = string.Empty;
                Interlocked.Exchange(ref _hubLastSelfUpsertMs, 0L);
            }
            if (toStop != null)
            {
                try { toStop.Stop(); } catch { }
            }
        }

        public event Action<DesktopFleetAlertEvent> DesktopFleetAlertReceived;

        private void RaiseDesktopFleetAlert(string kind, FleetNodeRecord node, string title, string message, bool isWarning)
        {
            Action<DesktopFleetAlertEvent> cb = DesktopFleetAlertReceived;
            if (cb == null) return;
            try
            {
                cb(new DesktopFleetAlertEvent
                {
                    Kind = kind ?? string.Empty,
                    DeviceId = node != null ? (node.DeviceId ?? string.Empty) : string.Empty,
                    DisplayLabel = node != null ? (node.DisplayLabel ?? string.Empty) : string.Empty,
                    Title = title ?? BuildVersion.AppTitle,
                    Message = message ?? string.Empty,
                    IsWarning = isWarning
                });
            }
            catch { }
        }

        private void OnHubAgentApprovalNeeded(FleetNodeRecord node, bool hardwareChanged)
        {
            if (node == null) return;
            bool hasPendingIdent = hardwareChanged &&
                (!string.IsNullOrEmpty(node.PendingMachineName) || !string.IsNullOrEmpty(node.PendingIpAddress) || !string.IsNullOrEmpty(node.PendingWindowsUser));
            string cardMachine = (hasPendingIdent && !string.IsNullOrEmpty(node.PendingMachineName)) ? node.PendingMachineName : node.MachineName;
            string cardIp = (hasPendingIdent && !string.IsNullOrEmpty(node.PendingIpAddress)) ? node.PendingIpAddress : node.IpAddress;
            string cardUser = (hasPendingIdent && !string.IsNullOrEmpty(node.PendingWindowsUser)) ? node.PendingWindowsUser : node.WindowsUser;
            string prevIdentLine = hasPendingIdent
                ? string.Format("\nSebelumnya: <code>{0}</code> · IP <code>{1}</code> · User <code>{2}</code>",
                    EscapeTelegramHtml(string.IsNullOrEmpty(node.MachineName) ? "-" : node.MachineName),
                    EscapeTelegramHtml(string.IsNullOrEmpty(node.IpAddress) ? "-" : node.IpAddress),
                    EscapeTelegramHtml(string.IsNullOrEmpty(node.WindowsUser) ? "-" : node.WindowsUser))
                : string.Empty;

            string title = hardwareChanged ? "Perubahan Hardware PC (Validasi Ulang)" : "PC Klien Baru Menunggu Izin";
            WriteLog("ENROLL", string.Format("{0}: {1} ({2}, IP {3})",
                hardwareChanged ? "Perubahan hardware PC menunggu validasi ulang" : "Permintaan izin PC baru",
                node.DeviceId, node.DisplayLabel, cardIp));

            RaiseDesktopFleetAlert(
                "ENROLL",
                node,
                title,
                string.Format("{0} [{1}] ({2}) menunggu persetujuan di menu Daftar Klien.",
                    node.DisplayLabel, node.DeviceId, string.IsNullOrEmpty(cardIp) ? "LAN" : cardIp),
                hardwareChanged);

            Dictionary<string, object> cfg = LoadSecurityConfig();
            string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            string chat = GetStr(cfg, "TelegramChatId", "").Trim();
            string admIds = GetStr(cfg, "TelegramAdminIds", "").Trim();
            List<string> tgTargets = ResolveOutboundTelegramTargetChats(chat, admIds);
            if (string.IsNullOrEmpty(token) || tgTargets.Count == 0) return;

            string tgTitle = hardwareChanged ? "Perubahan Hardware PC" : "PC Klien Baru";
            string html = string.Format(
                "<b>{0}</b> · <code>{1}</code>\n" +
                "<code>{2}</code>{3} · Grup: <code>{4}</code>\n" +
                "IP: <code>{5}</code> · User: <code>{6}</code>{7}",
                EscapeTelegramHtml(tgTitle),
                EscapeTelegramHtml(node.DeviceId),
                EscapeTelegramHtml(string.IsNullOrEmpty(cardMachine) ? "-" : cardMachine),
                string.IsNullOrEmpty(node.Alias) ? "" : (" (Alias: <code>" + EscapeTelegramHtml(node.Alias) + "</code>)"),
                EscapeTelegramHtml(string.IsNullOrEmpty(node.GroupName) ? "-" : node.GroupName),
                EscapeTelegramHtml(string.IsNullOrEmpty(cardIp) ? "-" : cardIp),
                EscapeTelegramHtml(string.IsNullOrEmpty(cardUser) ? "-" : cardUser),
                prevIdentLine);

            List<string> rows = new List<string>();
            rows.Add(MakeInlineRow(
                MakeInlineBtn("✅ Setujui PC", "HA:" + node.DeviceId + ":OK:" + node.ApprovalNonce),
                MakeInlineBtn("❌ Tolak PC", "HA:" + node.DeviceId + ":NO:" + node.ApprovalNonce)));
            string mkApp = WrapInlineRows(rows);
            for (int ti = 0; ti < tgTargets.Count; ti++)
            {
                SendTelegramHtmlSimple(token, tgTargets[ti], html, mkApp);
            }
        }

        internal static bool IsRoutineNormalBootEvent(string evType, string title, string msgBody)
        {
            if (string.Equals(evType, "OTP_REQUEST", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(evType, "USER_REPLY", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(evType, "POWER_CANCEL", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(evType, "USB_BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(evType, "VIOLATION", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            string t = (title ?? string.Empty).Trim();
            if (!string.Equals(t, "PC Dinyalakan", StringComparison.OrdinalIgnoreCase)) return false;
            string b = msgBody ?? string.Empty;
            if (b.IndexOf("Safe Mode", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            return true;
        }

        internal bool IsClientNormalBootNotifyAllowedForGroup(string groupName)
        {
            try
            {
                Dictionary<string, object> cpSec;
                List<Dictionary<string, object>> cpWl, cpBl;
                string cpUpd;
                Dictionary<string, GroupPolicyRawBundle> cpGroups;
                bool cpErr;
                LoadClientPolicyBundleWithGroupsInternal(out cpSec, out cpWl, out cpBl, out cpUpd, out cpGroups, out cpErr, false);
                if (cpErr) return false;
                string gKey = NormalizePolicyGroupKey(groupName);
                if (!string.IsNullOrEmpty(gKey) && cpGroups != null && cpGroups.ContainsKey(gKey) && cpGroups[gKey] != null)
                {
                    return GetBool(cpGroups[gKey].Security, "BootNotifyEnabled", false);
                }
                return GetBool(cpSec, "BootNotifyEnabled", false);
            }
            catch { return false; }
        }

        private void OnHubAgentEventReceived(FleetNodeRecord node, string evType, string title, string msgBody, string reqId, byte[] shotBytes, byte[] camBytes)
        {
            if (node == null) return;

            Dictionary<string, object> cfg = LoadSecurityConfig();
            bool notifyOn = GetBool(cfg, "NotifyEnabled", false);
            string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            string chat = GetStr(cfg, "TelegramChatId", "").Trim();
            string admIds = GetStr(cfg, "TelegramAdminIds", "").Trim();
            List<string> tgTargets = ResolveOutboundTelegramTargetChats(chat, admIds);
            bool isOtpReq = string.Equals(evType, "OTP_REQUEST", StringComparison.OrdinalIgnoreCase);
            bool isUserReply = string.Equals(evType, "USER_REPLY", StringComparison.OrdinalIgnoreCase);
            bool isPowerCancel = string.Equals(evType, "POWER_CANCEL", StringComparison.OrdinalIgnoreCase);
            bool isSecurityAlert = string.Equals(evType, "USB_BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(evType, "VIOLATION", StringComparison.OrdinalIgnoreCase);

            string cleanBody = (msgBody ?? string.Empty).Replace("\r", " ").Replace("\n", " · ").Trim();
            if (cleanBody.Length > 180) cleanBody = cleanBody.Substring(0, 180) + "...";

            if (isUserReply)
            {
                string winUsr = string.IsNullOrEmpty(node.WindowsUser) ? "-" : node.WindowsUser;
                WriteLog("HUB_REPLY", string.Format("Balasan dari {0} [{1}] ({2}): {3}",
                    node.DisplayLabel, node.DeviceId, winUsr, cleanBody));
                RaiseDesktopFleetAlert(
                    "USER_REPLY",
                    node,
                    "Balasan Pesan · " + node.DisplayLabel,
                    string.Format("{0} ({1}): {2}", node.DisplayLabel, winUsr, cleanBody),
                    false);
                bool remOn = GetBool(cfg, "TelegramRemoteEnabled", true);
                string lastChat = (node.LastScreenMsgReplyChatId ?? string.Empty).Trim();
                long ageReply = FleetCrypto.NowUnix() - node.LastScreenMsgReplyUnix;
                bool hasDirectRecentChat = !string.IsNullOrEmpty(lastChat) && ageReply >= -60L && ageReply <= 3600L &&
                                           IsAuthorizedOutboundChatId(chat, admIds, lastChat);
                if (!string.IsNullOrEmpty(token) && (notifyOn || (remOn && hasDirectRecentChat)) && GetTelegramRateLimitRemainingMs() <= 0L)
                {
                    List<string> replyTargets = hasDirectRecentChat ? new List<string> { lastChat } : tgTargets;
                    if (replyTargets.Count > 0)
                    {
                        string grpR = string.IsNullOrEmpty(node.GroupName) ? "-" : node.GroupName;
                        string safeReplyBody = NormalizeBoundedTelegramAgentBody(msgBody, 6, 560);
                        string rHtml = string.Format(
                            "💬 <b>BALASAN PENGGUNA</b>\n" +
                            "<code>{0}</code> (<code>{1}</code>) · {2} · {3}\n" +
                            "────────────────────\n" +
                            "{4}",
                            ClampEscapedTelegramText(node.DisplayLabel, 64),
                            ClampEscapedTelegramText(node.DeviceId, 32),
                            ClampEscapedTelegramText(grpR, 36),
                            ClampEscapedTelegramText(winUsr, 48),
                            EscapeTelegramHtml(safeReplyBody));
                        string rMarkup = remOn
                            ? WrapInlineRows(new List<string> {
                                MakeInlineRow(MakeInlineBtn("💬 Balas Lagi", "FM:MSG:D:" + node.DeviceId), MakeInlineBtn("🎛 Kontrol PC", "FD:" + node.DeviceId)),
                                MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                            })
                            : null;
                        for (int ri = 0; ri < replyTargets.Count; ri++)
                        {
                            if (GetTelegramRateLimitRemainingMs() > 0L) break;
                            SendTelegramHtmlSimple(token, replyTargets[ri], rHtml, rMarkup);
                        }
                    }
                }
                return;
            }

            if (isPowerCancel)
            {
                string winUsrPc = string.IsNullOrEmpty(node.WindowsUser) ? "-" : node.WindowsUser;
                WriteLog("HUB_PWR_CANCEL", string.Format("{0} [{1}] ({2}) membatalkan jadwal daya · {3}",
                    node.DisplayLabel, node.DeviceId, winUsrPc, cleanBody));
                RaiseDesktopFleetAlert(
                    "POWER_CANCEL",
                    node,
                    "Jadwal Daya Dibatalkan · " + node.DisplayLabel,
                    string.Format("{0} ({1}): {2}", node.DisplayLabel, winUsrPc, cleanBody),
                    true);
                if (notifyOn && !string.IsNullOrEmpty(token) && tgTargets.Count > 0 && GetTelegramRateLimitRemainingMs() <= 0L)
                {
                    string grpPc = string.IsNullOrEmpty(node.GroupName) ? "-" : node.GroupName;
                    string safeCancelBody = NormalizeBoundedTelegramAgentBody(msgBody, 6, 420);
                    string pcHtml = string.Format(
                        "✋ <b>JADWAL DAYA DIBATALKAN PENGGUNA</b>\n" +
                        "<code>{0}</code> (<code>{1}</code>) · {2} · {3}\n" +
                        "────────────────────\n" +
                        "{4}",
                        ClampEscapedTelegramText(node.DisplayLabel, 64),
                        ClampEscapedTelegramText(node.DeviceId, 32),
                        ClampEscapedTelegramText(grpPc, 36),
                        ClampEscapedTelegramText(winUsrPc, 48),
                        EscapeTelegramHtml(safeCancelBody));
                    bool remOnPc = GetBool(cfg, "TelegramRemoteEnabled", true);
                    string pcMarkup = remOnPc
                        ? WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("⚡ Kontrol Daya", "FA:" + node.DeviceId + ":PWRMENU"), MakeInlineBtn("💬 Kirim Pesan", "FM:MSG:D:" + node.DeviceId)),
                            MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + node.DeviceId), MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                        })
                        : null;
                    for (int pi = 0; pi < tgTargets.Count; pi++)
                    {
                        if (GetTelegramRateLimitRemainingMs() > 0L) break;
                        SendTelegramHtmlSimple(token, tgTargets[pi], pcHtml, pcMarkup);
                    }
                }
                return;
            }

            if (IsRoutineNormalBootEvent(evType, title, msgBody) && !IsClientNormalBootNotifyAllowedForGroup(node.GroupName))
            {
                // v4.4.6: Respect Kebijakan Klien -> Laporan Boot Normal; suppress routine "PC Dinyalakan" from legacy/un-updated Clients when toggle is OFF
                WriteLog("HUB_BOOT", string.Format("{0} [{1}]: {2}",
                    node.DisplayLabel, node.DeviceId,
                    string.IsNullOrEmpty(cleanBody) ? "PC Dinyalakan (Boot Normal)" : cleanBody));
                return;
            }

            if (isOtpReq)
            {
                WriteLog("HUB_REQ", string.Format("Permintaan buka USB 15 menit dari {0} [{1}] ({2})",
                    node.DisplayLabel, node.DeviceId, string.IsNullOrEmpty(node.WindowsUser) ? "-" : node.WindowsUser));
                RaiseDesktopFleetAlert(
                    "OTP_REQUEST",
                    node,
                    "Permintaan Buka USB 15 Menit",
                    string.Format("{0} [{1}] meminta akses USB 15 menit. Buka Daftar Klien untuk memberi izin atau bagikan PIN Sementara.",
                        node.DisplayLabel, node.DeviceId),
                    false);
            }
            else if (isSecurityAlert)
            {
                WriteLog("HUB_EVT", string.Format("{0} [{1}]: {2}{3}",
                    node.DisplayLabel, node.DeviceId, string.IsNullOrEmpty(title) ? evType : title,
                    string.IsNullOrEmpty(cleanBody) ? "" : (" - " + cleanBody)));
                if (notifyOn || string.IsNullOrEmpty(token) || tgTargets.Count == 0)
                {
                    RaiseDesktopFleetAlert(
                        "EVENT",
                        node,
                        string.IsNullOrEmpty(title) ? "Peringatan PC Klien" : title,
                        string.Format("{0} [{1}]: {2}", node.DisplayLabel, node.DeviceId,
                            string.IsNullOrEmpty(cleanBody) ? "Terdeteksi aktivitas perangkat di PC Klien." : cleanBody),
                        true);
                }
            }

            if (!notifyOn && !isOtpReq) return;
            if (string.IsNullOrEmpty(token) || tgTargets.Count == 0) return;
            if (GetTelegramRateLimitRemainingMs() > 0L) return;

            string safeReqId = (!string.IsNullOrEmpty(reqId) && Regex.IsMatch(reqId.Trim(), @"^[A-Za-z0-9]{1,24}$"))
                ? reqId.Trim()
                : string.Empty;
            string pinnedSummary = string.Empty;
            // V13-H7 / V13-H9 / V16-H1 / V18-H2: Strictly write-once pin BEFORE rendering HTML; suppress HAU buttons if rejected and surface exact pinned ID above Rincian!
            if (!string.IsNullOrEmpty(safeReqId) && !isOtpReq)
            {
                if (!RecordPendingHubApprovalEvent(node.DeviceId, safeReqId, msgBody, out pinnedSummary))
                {
                    WriteLog("WARN", "Menolak penimpaan/isi tidak valid reqId persetujuan dari Agen " + node.DeviceId + " (" + safeReqId + ")");
                    safeReqId = string.Empty;
                    pinnedSummary = string.Empty;
                }
            }

            string grpTxt = string.IsNullOrEmpty(node.GroupName) ? "-" : node.GroupName;
            string pinnedLine = !string.IsNullOrEmpty(pinnedSummary)
                ? ("ID USB: <code>" + EscapeTelegramHtml(pinnedSummary) + "</code>\n")
                : string.Empty;
            // V19-H7: Strictly clamp escaped Agent-controlled header fields so ID USB & body are NEVER pushed past Telegram's 960-char caption limit!
            string html = string.Format(
                "<b>{0}</b>\n" +
                "<code>{1}</code> (<code>{2}</code>) · {3} · {5} · {4}\n{6}\n" +
                "{7}",
                ClampEscapedTelegramText(title, 64),
                ClampEscapedTelegramText(node.DisplayLabel, 64),
                ClampEscapedTelegramText(node.DeviceId, 32),
                ClampEscapedTelegramText(grpTxt, 48),
                ClampEscapedTelegramText(node.IpAddress, 48),
                ClampEscapedTelegramText(node.WindowsUser, 64),
                pinnedLine,
                EscapeTelegramHtml(msgBody));
            bool remoteBtnOn = GetBool(cfg, "TelegramRemoteEnabled", true);
            List<string> rows = new List<string>();
            if (remoteBtnOn)
            {
                if (!string.IsNullOrEmpty(safeReqId))
                {
                    if (string.Equals(evType, "OTP_REQUEST", StringComparison.OrdinalIgnoreCase))
                    {
                        rows.Add(MakeInlineRow(
                            MakeInlineBtn("⏱ Buka 15 Menit", "HAU:" + node.DeviceId + ":U15:" + safeReqId),
                            MakeInlineBtn("❌ Tolak", "HAU:" + node.DeviceId + ":DENY:" + safeReqId)));
                    }
                    else
                    {
                        rows.Add(MakeInlineRow(
                            MakeInlineBtn("⏱ Buka 15 Menit", "HAU:" + node.DeviceId + ":U15:" + safeReqId),
                            MakeInlineBtn("✅ Masuk Whitelist", "HAU:" + node.DeviceId + ":WL:" + safeReqId)));
                        rows.Add(MakeInlineRow(
                            MakeInlineBtn("🚫 Masuk Blacklist", "HAU:" + node.DeviceId + ":BL:" + safeReqId),
                            MakeInlineBtn("❌ Tetap Blokir", "HAU:" + node.DeviceId + ":DENY:" + safeReqId)));
                    }
                }
                rows.Add(MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + node.DeviceId), MakeInlineBtn("📸 Foto Layar", "FA:" + node.DeviceId + ":SCR")));
            }
            string markup = rows.Count > 0 ? WrapInlineRows(rows) : null;

            string tmpShot = WriteTempBytesToLogDir("hub_shot_" + node.DeviceId, ".png", shotBytes);
            string tmpCam = WriteTempBytesToLogDir("hub_cam_" + node.DeviceId, ".jpg", camBytes);
            try
            {
                for (int ti = 0; ti < tgTargets.Count; ti++)
                {
                    string dstChat = tgTargets[ti];
                    int pStatus = 0;
                    string err;
                    if (!string.IsNullOrEmpty(tmpShot) && File.Exists(tmpShot))
                    {
                        // V19-H7: If approval buttons are attached and HTML exceeds 960 chars, send the full card via text message (4096 cap) and send screenshot separately WITHOUT HAU buttons!
                        if (!string.IsNullOrEmpty(safeReqId) && html.Length > 960)
                        {
                            SendTelegramHtmlSimple(token, dstChat, html, markup);
                            string shotCap = string.Format("<b>Foto Layar</b> · <code>{0}</code> (<code>{1}</code>)",
                                ClampEscapedTelegramText(node.DisplayLabel, 64), ClampEscapedTelegramText(node.DeviceId, 32));
                            string shotMarkup = remoteBtnOn ? WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + node.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }) : null;
                            SendTelegramPhotoSync(token, dstChat, tmpShot, shotCap, true, shotMarkup, out pStatus, out err);
                        }
                        else if (!SendTelegramPhotoSync(token, dstChat, tmpShot, html, true, markup, out pStatus, out err))
                        {
                            if (pStatus != 429) SendTelegramHtmlSimple(token, dstChat, html, markup);
                        }
                    }
                    else
                    {
                        SendTelegramHtmlSimple(token, dstChat, html, markup);
                    }

                    if (!string.IsNullOrEmpty(tmpCam) && File.Exists(tmpCam))
                    {
                        string camCap = string.Format("<b>Foto Webcam</b> · <code>{0}</code> (<code>{1}</code>)",
                            EscapeTelegramHtml(node.DisplayLabel), EscapeTelegramHtml(node.DeviceId));
                        string camMarkup = remoteBtnOn ? WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + node.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }) : null;
                        SendTelegramPhotoSync(token, dstChat, tmpCam, camCap, true, camMarkup, out pStatus, out err);
                    }
                }
            }
            finally
            {
                try { if (!string.IsNullOrEmpty(tmpShot) && File.Exists(tmpShot)) File.Delete(tmpShot); } catch { }
                try { if (!string.IsNullOrEmpty(tmpCam) && File.Exists(tmpCam)) File.Delete(tmpCam); } catch { }
            }
        }

        public event Action<DesktopFleetCaptureResult> DesktopFleetCaptureReceived;

        private static readonly Regex RxSpecificVidPid = new Regex(@"VID_[0-9A-F]{4}&PID_[0-9A-F]{4}", RegexOptions.IgnoreCase);
        private static readonly Regex RxSafeUsbVidPidAnchored = new Regex(@"^(?:USB|HID|WPD)\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:$|&|\\)", RegexOptions.IgnoreCase);
        // V12-L3 / V13-H8 / V14-M6: Deterministic validator for Windows USBSTOR\Disk/CdRom InstanceIds & compact PnP HardwareIds.
        // Accepts real trailing-'_' rev-less Windows IDs (DiskSanDisk_Ultra___________) and optical '+' (DVD+RW),
        // while strictly rejecting blank-vendor (Disk________1.00), vendor+rev-only (DiskGeneric_00 / DiskSanDisk_1.00), &VEN_&PROD___, and &VEN_GENERIC\0000!
        private static int CountAsciiAlphaNum(string s)
        {
            int c = 0;
            if (string.IsNullOrEmpty(s)) return 0;
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) c++;
            }
            return c;
        }

        private static bool HasAsciiLetter(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) return true;
            }
            return false;
        }

        private static bool IsSafeSpecificUsbStorId(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            string up = s.ToUpperInvariant();
            string after;
            if (up.StartsWith("USBSTOR\\DISK", StringComparison.Ordinal)) after = s.Substring(12);
            else if (up.StartsWith("USBSTOR\\CDROM", StringComparison.Ordinal)) after = s.Substring(13);
            else return false;
            if (string.IsNullOrEmpty(after)) return false;

            for (int i = 0; i < after.Length; i++)
            {
                char ch = after[i];
                if (ch <= 0x20 || ch == '*' || ch == '?') return false;
            }

            if (after.StartsWith("&VEN_", StringComparison.OrdinalIgnoreCase))
            {
                int slashIdx = after.IndexOf('\\');
                string devPart = slashIdx >= 0 ? after.Substring(0, slashIdx) : after;
                string instPart = slashIdx >= 0 ? after.Substring(slashIdx + 1) : string.Empty;
                if (slashIdx >= 0 && (instPart.Length == 0 || instPart.IndexOf('\\') >= 0)) return false;

                string devUp = devPart.ToUpperInvariant();
                int venEnd = devUp.IndexOf('&', 5);
                string venVal = venEnd >= 0 ? devPart.Substring(5, venEnd - 5) : devPart.Substring(5);
                int prodIdx = devUp.IndexOf("&PROD_", StringComparison.Ordinal);
                if (prodIdx >= 0)
                {
                    int prodStart = prodIdx + 6;
                    int prodEnd = devUp.IndexOf('&', prodStart);
                    string prodVal = prodEnd >= 0 ? devPart.Substring(prodStart, prodEnd - prodStart) : devPart.Substring(prodStart);
                    return CountAsciiAlphaNum(prodVal.Trim('_')) >= 2;
                }
                // &VEN_<ven>\<inst> without &PROD_: require non-generic vendor + real >=4-char non-zero instance segment
                if (instPart.Length < 4) return false;
                string venTrim = venVal.Trim('_').ToUpperInvariant();
                if (CountAsciiAlphaNum(venTrim) < 2 || venTrim == "GENERIC" || venTrim == "USB") return false;
                string instNonZero = instPart.Replace("0", "").Replace("&", "").Trim('_');
                return instNonZero.Length > 0;
            }

            // Compact Windows PnP HardwareID: USBSTOR\Disk<Ven8><Prod...>[ \<inst> ]
            int cSlash = after.IndexOf('\\');
            string body = cSlash >= 0 ? after.Substring(0, cSlash) : after;
            string cInst = cSlash >= 0 ? after.Substring(cSlash + 1) : string.Empty;
            if (cSlash >= 0 && (cInst.Length == 0 || cInst.IndexOf('\\') >= 0)) return false;

            string bodyUp = body.ToUpperInvariant();
            if (bodyUp.StartsWith("GENDISK", StringComparison.Ordinal) ||
                bodyUp.StartsWith("GENCDROM", StringComparison.Ordinal) ||
                bodyUp.StartsWith("GENOPTICAL", StringComparison.Ordinal) ||
                bodyUp.StartsWith("GENSFLOPPY", StringComparison.Ordinal))
            {
                return false;
            }
            if (body.Length < 10) return false;
            for (int i = 0; i < body.Length; i++)
            {
                char ch = body[i];
                bool okCh = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                            ch == '_' || ch == '.' || ch == '-' || ch == '+';
                if (!okCh) return false;
            }
            string ven8 = body.Substring(0, 8);
            if (CountAsciiAlphaNum(ven8) < 2) return false;
            string rest = body.Substring(8);
            string prodTrim = rest.Trim('_');
            if (CountAsciiAlphaNum(prodTrim) < 2) return false;
            // Reject vendor + short revision-only fake IDs (e.g. DiskGeneric_00, DiskSanDisk_1.00, DiskGeneric_1.0_)
            if (prodTrim.Length <= 5 && !HasAsciiLetter(prodTrim)) return false;
            return true;
        }
        private static readonly Regex RxSafeSwdWpdSpecific = new Regex(@"^SWD\\WPDBUSENUM\\(?:_\?\?_)?(?:(?:USBSTOR|SCSI)#(?:DISK|CDROM)&VEN_[^#\\\s\*?]*&PROD_[^#\\\s\*?]{2,}#|USB#VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:&[^#\\\s\*?]+)?#)", RegexOptions.IgnoreCase);
        private static readonly Regex RxSafeStorageVolumeSpecific = new Regex(@"^STORAGE\\VOLUME\\(?:_\?\?_)?(?:USBSTOR|SCSI)#(?:DISK|CDROM)&VEN_[^#\\\s\*?]*&PROD_[^#\\\s\*?]{2,}#[^#\\\s\*?]{4,}", RegexOptions.IgnoreCase);
        private static readonly Regex RxSafeSdSpecific = new Regex(@"^SD\\(?:VID_[0-9A-F]{2}&OID_[0-9A-F]{4}&PID_[^&\\\s\*?]{2,}|DISK&[^&\\\s\*?]{2,}&[^&\\\s\*?]{2,})", RegexOptions.IgnoreCase);
        private static readonly Regex RxSafeBthSpecific = new Regex(@"^BTH(?:ENUM)?\\(?:DEV_[0-9A-F]{12}(?:$|\\)|.*VID&[0-9A-F]{8}_PID&[0-9A-F]{4}(?:$|&|\\))", RegexOptions.IgnoreCase);
        private static readonly Regex RxPnpAutoPortPrefix = new Regex(@"^\d+&", RegexOptions.Compiled);

        // V10-C2 / V10-M7: Strictly anchor per-bus hardware IDs, ban internal SCSI\DISK boot disks & wildcards,
        // use token-boundary denylist (so PROD_CLASS_10_SD is accepted), and permit SWD\WPDBUSENUM\_??_...
        internal static bool IsSafeSpecificUsbPolicyId(string rawId)
        {
            if (string.IsNullOrWhiteSpace(rawId)) return false;
            string s = rawId.Trim();
            if (s.Length < 8 || s.Length > 260) return false;
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] < 0x20) return false;
            }
            string up = s.ToUpperInvariant();
            string wildcardScan = up.StartsWith("SWD\\WPDBUSENUM\\_??_", StringComparison.Ordinal)
                ? up.Substring("SWD\\WPDBUSENUM\\_??_".Length)
                : (up.StartsWith("STORAGE\\VOLUME\\_??_", StringComparison.Ordinal)
                    ? up.Substring("STORAGE\\VOLUME\\_??_".Length)
                    : up);
            if (wildcardScan.IndexOf('*') >= 0 || wildcardScan.IndexOf('?') >= 0) return false;

            if (up.IndexOf("\\CLASS_", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("#CLASS_", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("\\MS_COMP_", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("\\COMPOSITE", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("\\GENDISK", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("#GENDISK", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("\\GENCDROM", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("#GENCDROM", StringComparison.Ordinal) >= 0 ||
                up.IndexOf("\\ROOT_HUB", StringComparison.Ordinal) >= 0 ||
                up == "USBSTOR\\DISK" || up == "USBSTOR\\CDROM" || up == "USB\\UNKNOWN")
            {
                return false;
            }
            if (RxSafeUsbVidPidAnchored.IsMatch(s)) return true;
            if (IsSafeSpecificUsbStorId(s)) return true;
            if (RxSafeSwdWpdSpecific.IsMatch(s)) return true;
            if (RxSafeStorageVolumeSpecific.IsMatch(s)) return true;
            if (RxSafeSdSpecific.IsMatch(s)) return true;
            if (RxSafeBthSpecific.IsMatch(s)) return true;
            return false;
        }

        private static bool IsSafeSyncedSerialNumber(string sn)
        {
            if (string.IsNullOrEmpty(sn) || sn.Length < 4 || sn.Length > 96) return false;
            if (RxPnpAutoPortPrefix.IsMatch(sn)) return false;
            string up = sn.ToUpperInvariant();
            // V12-H7: Reject PnP class/device/bus tokens so 2-segment IDs cannot spoof SerialNumber
            if (up == "DISK" || up == "CDROM" || up == "GENDISK" || up == "GENCDROM" ||
                up.StartsWith("VID_", StringComparison.Ordinal) || up.StartsWith("PID_", StringComparison.Ordinal) ||
                up.StartsWith("VEN_", StringComparison.Ordinal) || up.StartsWith("PROD_", StringComparison.Ordinal) ||
                up.StartsWith("REV_", StringComparison.Ordinal) || up.StartsWith("CLASS_", StringComparison.Ordinal))
            {
                return false;
            }
            for (int i = 0; i < sn.Length; i++)
            {
                char c = sn[i];
                if (c < 0x20 || c == '&' || c == '\\' || c == '#' || c == '*' || c == '?') return false;
            }
            return true;
        }

        private static string GetUsbPolicyBusFamily(string id)
        {
            if (string.IsNullOrEmpty(id)) return string.Empty;
            string up = id.Trim().ToUpperInvariant();
            if (up.StartsWith("SD\\", StringComparison.Ordinal)) return "SD";
            if (up.StartsWith("BTH\\", StringComparison.Ordinal) || up.StartsWith("BTHENUM\\", StringComparison.Ordinal)) return "BTH";
            if (up.StartsWith("USBSTOR\\", StringComparison.Ordinal) ||
                up.StartsWith("SWD\\WPDBUSENUM\\_??_USBSTOR#", StringComparison.Ordinal) ||
                up.StartsWith("SWD\\WPDBUSENUM\\USBSTOR#", StringComparison.Ordinal) ||
                up.StartsWith("SWD\\WPDBUSENUM\\_??_SCSI#", StringComparison.Ordinal) ||
                up.StartsWith("SWD\\WPDBUSENUM\\SCSI#", StringComparison.Ordinal) ||
                up.StartsWith("STORAGE\\VOLUME\\_??_USBSTOR#", StringComparison.Ordinal) ||
                up.StartsWith("STORAGE\\VOLUME\\USBSTOR#", StringComparison.Ordinal) ||
                up.StartsWith("STORAGE\\VOLUME\\_??_SCSI#", StringComparison.Ordinal) ||
                up.StartsWith("STORAGE\\VOLUME\\SCSI#", StringComparison.Ordinal)) return "USBSTOR";
            if (up.StartsWith("USB\\", StringComparison.Ordinal) ||
                up.StartsWith("HID\\", StringComparison.Ordinal) ||
                up.StartsWith("WPD\\", StringComparison.Ordinal) ||
                up.StartsWith("SWD\\WPDBUSENUM\\_??_USB#", StringComparison.Ordinal) ||
                up.StartsWith("SWD\\WPDBUSENUM\\USB#", StringComparison.Ordinal)) return "USB";
            return string.Empty;
        }

        private static bool IsStorageSpecificPolicyId(string id)
        {
            string fam = GetUsbPolicyBusFamily(id);
            return fam == "USBSTOR" || fam == "SD";
        }

        private static bool IsNonStorageUsbPolicyId(string id)
        {
            if (string.IsNullOrWhiteSpace(id)) return false;
            string up = id.Trim().ToUpperInvariant();
            return up.StartsWith("HID\\", StringComparison.Ordinal) ||
                   up.StartsWith("BTH\\", StringComparison.Ordinal) ||
                   up.StartsWith("BTHENUM\\", StringComparison.Ordinal) ||
                   up.StartsWith("WPD\\", StringComparison.Ordinal) ||
                   up.StartsWith("SWD\\WPDBUSENUM\\_??_USB#", StringComparison.Ordinal) ||
                   up.StartsWith("SWD\\WPDBUSENUM\\USB#", StringComparison.Ordinal);
        }

        internal static Dictionary<string, object> SanitizeSyncedUsbPolicyEntry(Dictionary<string, object> rawEntry, bool isWhitelist)
        {
            return SanitizeSyncedUsbPolicyEntry(rawEntry, isWhitelist, false);
        }

        internal static Dictionary<string, object> SanitizeSyncedUsbPolicyEntry(Dictionary<string, object> rawEntry, bool isWhitelist, bool trustStorageHint)
        {
            return SanitizeSyncedUsbPolicyEntry(rawEntry, isWhitelist, trustStorageHint, trustStorageHint);
        }

        internal static Dictionary<string, object> SanitizeSyncedUsbPolicyEntry(Dictionary<string, object> rawEntry, bool isWhitelist, bool trustStorageHint, bool allowModelUsbStorExtras)
        {
            if (rawEntry == null) return null;
            string inst = GetStr(rawEntry, "InstanceId", "").Trim();
            string hw = GetStr(rawEntry, "HardwareId", "").Trim();
            string sn = GetStr(rawEntry, "SerialNumber", "").Trim();

            bool hwOk = !string.IsNullOrEmpty(hw) && IsSafeSpecificUsbPolicyId(hw);
            bool instOk = !string.IsNullOrEmpty(inst) && IsSafeSpecificUsbPolicyId(inst);
            if (!hwOk && !instOk) return null;
            if (!string.IsNullOrEmpty(hw) && !hwOk) return null;
            if (!string.IsNullOrEmpty(inst) && !instOk) return null;

            // V10-C2: Never allow empty HardwareId (would become a fleet-wide wildcard when paired with a bogus SerialNumber)
            if (string.IsNullOrEmpty(hw))
            {
                hw = ExtractBaseHardwareId(inst);
                if (string.IsNullOrEmpty(hw) || !IsSafeSpecificUsbPolicyId(hw)) return null;
            }

            // V10-C2: Validate SerialNumber strictly and bind it to InstanceId
            if (!string.IsNullOrEmpty(sn))
            {
                if (!IsSafeSyncedSerialNumber(sn)) return null;
            }

            if (string.IsNullOrEmpty(inst)) inst = string.IsNullOrEmpty(sn) ? hw : (hw + "\\" + sn);
            if (!IsSafeSpecificUsbPolicyId(inst)) return null;
            if (!string.IsNullOrEmpty(sn) && !IsSerialBoundaryMatch(inst, sn)) return null;

            // V11-H5 / V17-H1: Strictly bind HardwareId <-> InstanceId and forbid >1 VID/PID tokens in primary hw or inst!
            MatchCollection hwVidAll = RxSpecificVidPid.Matches(hw);
            MatchCollection instVidAll = RxSpecificVidPid.Matches(inst);
            if (hwVidAll.Count > 1 || instVidAll.Count > 1) return null;
            Match hwVidPid = hwVidAll.Count == 1 ? hwVidAll[0] : Match.Empty;
            Match instVidPid = instVidAll.Count == 1 ? instVidAll[0] : Match.Empty;
            bool hwInstBound;
            if (hwVidPid.Success && instVidPid.Success)
            {
                hwInstBound = string.Equals(hwVidPid.Value, instVidPid.Value, StringComparison.OrdinalIgnoreCase);
            }
            else if (hwVidPid.Success || instVidPid.Success)
            {
                hwInstBound = false;
            }
            else
            {
                hwInstBound = string.Equals(inst, hw, StringComparison.OrdinalIgnoreCase) ||
                              DoesHardwareIdPrefixMatch(inst, hw) ||
                              DoesSwdWpdMatchUsbStorBase(inst, hw) ||
                              string.Equals(ExtractBaseHardwareId(inst), hw, StringComparison.OrdinalIgnoreCase);
            }
            if (!hwInstBound) return null;

            string label = SanitizeSingleLogField(GetStr(rawEntry, "FriendlyName", ""), 120);
            if (string.IsNullOrEmpty(label)) label = hw;

            string cls = SanitizeSingleLogField(GetStr(rawEntry, "Class", ""), 48);

            string scope = GetStr(rawEntry, "MatchScope", "").Trim();
            if (!string.Equals(scope, "Serial", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(scope, "Model", StringComparison.OrdinalIgnoreCase))
            {
                scope = !string.IsNullOrEmpty(sn) ? "Serial" : "Model";
            }
            // V13-M6 / V19-H16 / V21-H6: Serial-less Serial scope requires a true port-bound 3-segment InstanceId (^\d+&, NEVER a burned-in serial smuggled in segment 3!)
            bool hasPortBound3SegInst = IsPortBoundThreeSegmentInstanceId(inst);
            if (string.Equals(scope, "Serial", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(sn) && !hasPortBound3SegInst)
            {
                scope = "Model";
            }

            // V10-C2 / V11-H5 / V12-H7 / V13-H7 / V13-H9: Strictly bind ExtraHardwareIds by bus family, exact single VID/PID, and Serial/base prefix
            Match primaryVidPid = hwVidPid;
            string primaryBusFam = GetUsbPolicyBusFamily(hw);
            if (string.IsNullOrEmpty(primaryBusFam)) primaryBusFam = GetUsbPolicyBusFamily(inst);
            List<object> safeExtrasPriority = new List<object>();
            List<object> safeExtrasOther = new List<object>();
            HashSet<string> safeExtrasSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (rawEntry.ContainsKey("ExtraHardwareIds") && rawEntry["ExtraHardwareIds"] is IEnumerable && !(rawEntry["ExtraHardwareIds"] is string))
            {
                foreach (object eh in (IEnumerable)rawEntry["ExtraHardwareIds"])
                {
                    string es = (Convert.ToString(eh) ?? string.Empty).Trim();
                    if (!safeExtrasSeen.Add(es)) continue;
                    if (!IsSafeSpecificUsbPolicyId(es)) continue;
                    string esBusFam = GetUsbPolicyBusFamily(es);
                    MatchCollection esVidMatches = RxSpecificVidPid.Matches(es);
                    if (esVidMatches.Count > 1) continue;
                    Match esVidPid = esVidMatches.Count == 1 ? esVidMatches[0] : Match.Empty;

                    if (string.Equals(scope, "Serial", StringComparison.OrdinalIgnoreCase))
                    {
                        if (string.IsNullOrEmpty(sn))
                        {
                            // V19-H16 / V21-H6: Port-bound serial-less Serial entries keep ONLY validated port-bound (^\d+&) 3-segment child InstanceIds (blocks burned-in serial smuggling!)
                            if (!IsPortBoundThreeSegmentInstanceId(es)) continue;
                            if (primaryVidPid.Success)
                            {
                                if (!esVidPid.Success || esBusFam != "USB" || !string.Equals(esVidPid.Value, primaryVidPid.Value, StringComparison.OrdinalIgnoreCase)) continue;
                            }
                            else
                            {
                                if (esVidPid.Success || esBusFam != primaryBusFam) continue;
                                if (!string.Equals(es, hw, StringComparison.OrdinalIgnoreCase) &&
                                    !DoesHardwareIdPrefixMatch(es, hw) &&
                                    !DoesSwdWpdMatchUsbStorBase(es, hw)) continue;
                            }
                            if (esBusFam == "USBSTOR" || esBusFam == "SD") safeExtrasPriority.Add(es);
                            else safeExtrasOther.Add(es);
                            continue;
                        }
                        if (!IsSerialBoundaryMatch(es, sn)) continue;
                        if (primaryVidPid.Success)
                        {
                            if (esVidPid.Success)
                            {
                                if (esBusFam != "USB" || !string.Equals(esVidPid.Value, primaryVidPid.Value, StringComparison.OrdinalIgnoreCase)) continue;
                            }
                            else
                            {
                                // Serial-bound child USBSTOR\...\<SN> is allowed here (bound by IsSerialBoundaryMatch above);
                                // ExtraHardwareIds NEVER elevates IsStorage (hasPrimaryStorageId only) and non-storage Hub events strip USBSTOR extras in ProcessHubAgentPolicySyncEntryCore.
                                if (esBusFam != "USBSTOR") continue;
                            }
                        }
                        else
                        {
                            // Primary lacks VID/PID (USBSTOR/SD/BTH): reject any VID/PID extra and require same bus family + matching base prefix
                            if (esVidPid.Success || esBusFam != primaryBusFam) continue;
                            if (!string.Equals(es, hw, StringComparison.OrdinalIgnoreCase) &&
                                !DoesHardwareIdPrefixMatch(es, hw) &&
                                !DoesSwdWpdMatchUsbStorBase(es, hw))
                            {
                                continue;
                            }
                        }
                    }
                    else
                    {
                        bool matchesPrimaryHw;
                        if (primaryVidPid.Success)
                        {
                            // V13-H9 / V14-H10: Only trusted local/Admin configs (allowModelUsbStorExtras=true) may keep Model-scope USBSTOR extras; untrusted Hub Agent syncs NEVER smuggle arbitrary Model USBSTOR IDs!
                            matchesPrimaryHw =
                                (esBusFam == "USB" && esVidPid.Success &&
                                 string.Equals(esVidPid.Value, primaryVidPid.Value, StringComparison.OrdinalIgnoreCase)) ||
                                (allowModelUsbStorExtras && trustStorageHint && !IsNonStorageUsbPolicyId(hw) && esBusFam == "USBSTOR" && !esVidPid.Success && IsSafeSpecificUsbStorId(es));
                        }
                        else
                        {
                            matchesPrimaryHw = (!esVidPid.Success && esBusFam == primaryBusFam &&
                                (string.Equals(es, hw, StringComparison.OrdinalIgnoreCase) ||
                                 DoesHardwareIdPrefixMatch(es, hw) ||
                                 DoesSwdWpdMatchUsbStorBase(es, hw)));
                        }
                        if (!matchesPrimaryHw) continue;
                    }
                    if (esBusFam == "USBSTOR" || esBusFam == "SD")
                        safeExtrasPriority.Add(es);
                    else
                        safeExtrasOther.Add(es);
                }
            }
            List<object> safeExtras = new List<object>();
            for (int ei = 0; ei < safeExtrasPriority.Count && safeExtras.Count < 8; ei++) safeExtras.Add(safeExtrasPriority[ei]);
            for (int ei = 0; ei < safeExtrasOther.Count && safeExtras.Count < 8; ei++) safeExtras.Add(safeExtrasOther[ei]);

            // V12-M4 / V13-H7 / V13-H9:
            // - Untrusted Agent syncs (trustStorageHint=false) check ONLY primary hw/inst (never fabricated ExtraHardwareIds!) so non-storage approvals cannot weaken kernel storage locks.
            // - Trusted Hub/Admin configs or Hub-verified storage violation approvals (trustStorageHint=true) allow bare USB\VID_xxxx&PID_yyyy parents (UASP SSDs / Mode Ketat drives without USBSTOR child yet), while still denying provably non-storage buses (HID/BTH/WPD).
            bool hasPrimaryStorageId = IsStorageSpecificPolicyId(hw) || IsStorageSpecificPolicyId(inst);
            bool canBeStorage = hasPrimaryStorageId || (trustStorageHint && !IsNonStorageUsbPolicyId(hw) && !IsNonStorageUsbPolicyId(inst));
            bool safeIsStorage = GetBool(rawEntry, "IsStorage", false) && canBeStorage;
            if (!canBeStorage &&
                (string.Equals(cls, "DiskDrive", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(cls, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(cls, "Volume", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(cls, "SCSIAdapter", StringComparison.OrdinalIgnoreCase)))
            {
                cls = "USB";
            }

            // V11-H9: Bound & strip AddedBy to prevent maxJsonLength policy sync DoS
            string safeAddedBy = SanitizeSingleLogField(GetStr(rawEntry, "AddedBy", "Admin"), 48);
            if (string.IsNullOrEmpty(safeAddedBy)) safeAddedBy = "Admin";

            Dictionary<string, object> clean = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            clean["FriendlyName"] = label;
            clean["Class"] = cls;
            clean["InstanceId"] = inst;
            clean["HardwareId"] = hw;
            clean["SerialNumber"] = sn;
            clean["MatchScope"] = scope;
            clean["IsStorage"] = safeIsStorage;
            if (safeExtras.Count > 0) clean["ExtraHardwareIds"] = safeExtras;
            clean["AddedAt"] = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
            clean["AddedBy"] = safeAddedBy;
            if (isWhitelist)
            {
                long expTicks = 0L;
                long.TryParse(GetStr(rawEntry, "ExpiresAtTicks", "0"), out expTicks);
                clean["ExpiresAtTicks"] = (expTicks > 0L ? expTicks : 0L).ToString();
            }
            else
            {
                string safeReason = SanitizeSingleLogField(GetStr(rawEntry, "Reason", ""), 160);
                if (!string.IsNullOrEmpty(safeReason)) clean["Reason"] = safeReason;
            }
            return clean;
        }

        private void PruneConsumedHubApprovalsLocked(DateTime nowUtc)
        {
            List<string> oldCons = new List<string>();
            foreach (KeyValuePair<string, DateTime> kv in _consumedHubApprovals)
            {
                if (kv.Value <= nowUtc) oldCons.Add(kv.Key);
            }
            for (int i = 0; i < oldCons.Count; i++) _consumedHubApprovals.Remove(oldCons[i]);
            if (_consumedHubApprovals.Count > 2048)
            {
                List<KeyValuePair<string, DateTime>> ordered = new List<KeyValuePair<string, DateTime>>(_consumedHubApprovals.Count);
                foreach (KeyValuePair<string, DateTime> kv in _consumedHubApprovals) ordered.Add(kv);
                ordered.Sort(delegate(KeyValuePair<string, DateTime> a, KeyValuePair<string, DateTime> b) { return a.Value.CompareTo(b.Value); });
                int evict = _consumedHubApprovals.Count - 2048;
                for (int i = 0; i < evict && i < ordered.Count; i++) _consumedHubApprovals.Remove(ordered[i].Key);
            }
        }

        private void LoadPendingHubApprovalsFromDisk()
        {
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(DateTime.UtcNow);
            }
        }

        private void LoadPendingHubApprovalsFromDiskLocked(DateTime nowUtc)
        {
            if (string.IsNullOrEmpty(_pendingHubApprovalsFile)) return;
            bool existed, readErr;
            Dictionary<string, object> doc = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_pendingHubApprovalsFile, out existed, out readErr);
            if (!existed || readErr || doc == null) return;

            Dictionary<string, object> cMap = doc.ContainsKey("Consumed") ? (doc["Consumed"] as Dictionary<string, object>) : null;
            if (cMap != null)
            {
                foreach (KeyValuePair<string, object> kv in cMap)
                {
                    long expTicks = 0L;
                    long.TryParse(Convert.ToString(kv.Value) ?? "0", out expTicks);
                    if (expTicks > nowUtc.Ticks)
                    {
                        DateTime dtExp = new DateTime(expTicks, DateTimeKind.Utc);
                        DateTime curExp;
                        if (!_consumedHubApprovals.TryGetValue(kv.Key, out curExp) || dtExp > curExp)
                        {
                            _consumedHubApprovals[kv.Key] = dtExp;
                        }
                        _pendingHubApprovals.Remove(kv.Key);
                    }
                }
            }
            Dictionary<string, object> pMap = doc.ContainsKey("Pending") ? (doc["Pending"] as Dictionary<string, object>) : null;
            if (pMap != null)
            {
                foreach (KeyValuePair<string, object> kv in pMap)
                {
                    DateTime consExp;
                    if (_consumedHubApprovals.TryGetValue(kv.Key, out consExp) && consExp > nowUtc) continue;
                    PendingHubApprovalEvent curPend;
                    if (_pendingHubApprovals.TryGetValue(kv.Key, out curPend) && curPend != null && curPend.ExpiresUtc > nowUtc) continue;
                    Dictionary<string, object> d = kv.Value as Dictionary<string, object>;
                    if (d == null) continue;
                    long expTicks = 0L;
                    long.TryParse(GetStr(d, "ExpiresTicks", "0"), out expTicks);
                    if (expTicks <= nowUtc.Ticks) continue;
                    _pendingHubApprovals[kv.Key] = new PendingHubApprovalEvent
                    {
                        ExpectedVidPid = GetStr(d, "ExpectedVidPid", ""),
                        ExpectedBaseHwId = GetStr(d, "ExpectedBaseHwId", ""),
                        ExpectedSerial = GetStr(d, "ExpectedSerial", ""),
                        ExpectedIsStorage = GetBool(d, "ExpectedIsStorage", false),
                        ExpiresUtc = new DateTime(expTicks, DateTimeKind.Utc)
                    };
                }
            }
            // V21-H8: Hydrate persisted _inFlightHubApprovalReqs so Coordinator restart / GUI<->Service handover never allows duplicate HAU dispatch!
            Dictionary<string, object> fMap = doc.ContainsKey("InFlight") ? (doc["InFlight"] as Dictionary<string, object>) : null;
            if (fMap != null)
            {
                foreach (KeyValuePair<string, object> kv in fMap)
                {
                    DateTime consExp;
                    if (_consumedHubApprovals.TryGetValue(kv.Key, out consExp) && consExp > nowUtc) continue;
                    long expTicks = 0L;
                    long.TryParse(Convert.ToString(kv.Value) ?? "0", out expTicks);
                    if (expTicks > nowUtc.Ticks)
                    {
                        DateTime dtExp = new DateTime(expTicks, DateTimeKind.Utc);
                        DateTime curExp;
                        if (!_inFlightHubApprovalReqs.TryGetValue(kv.Key, out curExp) || dtExp > curExp)
                        {
                            _inFlightHubApprovalReqs[kv.Key] = dtExp;
                        }
                    }
                }
            }
        }

        private void SavePendingHubApprovalsToDiskLocked(DateTime nowUtc)
        {
            if (_uninstalled || _disposed || string.IsNullOrEmpty(_pendingHubApprovalsFile)) return;
            try
            {
                string serializedJson = SerializePendingHubApprovalsLocked(nowUtc);
                if (string.IsNullOrEmpty(serializedJson)) return;
                EnsureDirs(false);
                WriteFileAtomicWithBackup(_pendingHubApprovalsFile, serializedJson);
            }
            catch { }
        }

        private string SerializePendingHubApprovalsLocked(DateTime nowUtc)
        {
            Dictionary<string, object> pOut = new Dictionary<string, object>();
            foreach (KeyValuePair<string, PendingHubApprovalEvent> kv in _pendingHubApprovals)
            {
                if (kv.Value == null || kv.Value.ExpiresUtc <= nowUtc) continue;
                Dictionary<string, object> item = new Dictionary<string, object>();
                item["ExpectedVidPid"] = kv.Value.ExpectedVidPid ?? string.Empty;
                item["ExpectedBaseHwId"] = kv.Value.ExpectedBaseHwId ?? string.Empty;
                item["ExpectedSerial"] = kv.Value.ExpectedSerial ?? string.Empty;
                item["ExpectedIsStorage"] = kv.Value.ExpectedIsStorage;
                item["ExpiresTicks"] = kv.Value.ExpiresUtc.Ticks.ToString();
                pOut[kv.Key] = item;
            }
            Dictionary<string, object> cOut = new Dictionary<string, object>();
            foreach (KeyValuePair<string, DateTime> kv in _consumedHubApprovals)
            {
                if (kv.Value <= nowUtc) continue;
                cOut[kv.Key] = kv.Value.Ticks.ToString();
            }
            Dictionary<string, object> fOut = new Dictionary<string, object>();
            foreach (KeyValuePair<string, DateTime> kv in _inFlightHubApprovalReqs)
            {
                if (kv.Value <= nowUtc) continue;
                fOut[kv.Key] = kv.Value.Ticks.ToString();
            }
            Dictionary<string, object> root = new Dictionary<string, object>();
            root["Pending"] = pOut;
            root["Consumed"] = cOut;
            root["InFlight"] = fOut;
            return _json.Serialize(root);
        }

        internal bool RecordPendingHubApprovalEvent(string deviceId, string reqId, string msgBody)
        {
            string ignoredSummary;
            return RecordPendingHubApprovalEvent(deviceId, reqId, msgBody, out ignoredSummary);
        }

        internal bool RecordPendingHubApprovalEvent(string deviceId, string reqId, string msgBody, out string pinnedSummaryOut)
        {
            pinnedSummaryOut = string.Empty;
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return false;
            string body = msgBody ?? string.Empty;
            // V18-H2: Cap approval body raw & HTML-escaped length so Telegram's 960-char photo caption limit can NEVER truncate the trailing pinned device ID!
            if (body.Length > 420 || EscapeTelegramHtml(body).Length > 520) return false;
            // V14-H11 / V14-M7 / V17-H2: Parse hardware VID/PID (or validated USBSTOR/SD/BTH base ID) & Serial strictly from LAST '(' suffix; fail-closed if no concrete device ID is found!
            int lastOpenParen = body.LastIndexOf('(');
            string parseZone = lastOpenParen >= 0 ? body.Substring(lastOpenParen) : body;
            string expVidPid = string.Empty;
            MatchCollection vmAll = RxSpecificVidPid.Matches(parseZone);
            if (vmAll.Count > 1) return false;
            if (vmAll.Count == 1) expVidPid = vmAll[0].Value.ToUpperInvariant();
            string expBaseHw = string.Empty;
            if (string.IsNullOrEmpty(expVidPid))
            {
                Match bm = Regex.Match(parseZone, @"((?:USBSTOR|SD|BTH|BTHENUM)\\[^\s)\u00b7]+)", RegexOptions.IgnoreCase);
                if (bm.Success)
                {
                    string candBase = bm.Groups[1].Value.Trim();
                    if (IsSafeSpecificUsbPolicyId(candBase)) expBaseHw = candBase;
                }
            }
            if (string.IsNullOrEmpty(expVidPid) && string.IsNullOrEmpty(expBaseHw))
            {
                return false;
            }
            string expSn = string.Empty;
            Match sm = Regex.Match(parseZone, @"(?:^|[\s\u00b7(])SN:([^\s)&\\#*?]{4,96})", RegexOptions.IgnoreCase);
            if (sm.Success) expSn = sm.Groups[1].Value.Trim();
            bool expStor = body.StartsWith("Penyimpanan USB:", StringComparison.OrdinalIgnoreCase) ||
                           body.StartsWith("Drive CD/DVD:", StringComparison.OrdinalIgnoreCase) ||
                           parseZone.IndexOf("USBSTOR\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                           parseZone.IndexOf("SD\\", StringComparison.OrdinalIgnoreCase) >= 0;

            string devPrefix = deviceId.Trim().ToUpperInvariant() + ":";
            string key = devPrefix + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            // V16-H1 / V16-M2 / V18-M4: Strictly write-once, per-DeviceId bounded quota (blocks global eviction replay!), and atomic Load->Mutate->Save
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(nowUtc);
                DateTime consExp;
                if (_consumedHubApprovals.TryGetValue(key, out consExp) && consExp > nowUtc)
                {
                    return false;
                }
                PendingHubApprovalEvent existingPend;
                if (_pendingHubApprovals.TryGetValue(key, out existingPend) && existingPend != null && existingPend.ExpiresUtc > nowUtc)
                {
                    return false;
                }
                int nodePendingCount = 0;
                foreach (KeyValuePair<string, PendingHubApprovalEvent> kv in _pendingHubApprovals)
                {
                    if (kv.Key != null && kv.Key.StartsWith(devPrefix, StringComparison.OrdinalIgnoreCase) &&
                        kv.Value != null && kv.Value.ExpiresUtc > nowUtc)
                    {
                        nodePendingCount++;
                    }
                }
                if (nodePendingCount >= 24)
                {
                    WriteLog("WARN", "Kuota persetujuan tertunda per-PC (24) tercapai untuk Agen " + deviceId.Trim());
                    return false;
                }
                int nodeConsumedCount = 0;
                foreach (KeyValuePair<string, DateTime> kv in _consumedHubApprovals)
                {
                    if (kv.Key != null && kv.Key.StartsWith(devPrefix, StringComparison.OrdinalIgnoreCase) && kv.Value > nowUtc)
                    {
                        nodeConsumedCount++;
                    }
                }
                if (nodeConsumedCount >= 128)
                {
                    WriteLog("WARN", "Kuota harian persetujuan per-PC (128) tercapai untuk Agen " + deviceId.Trim());
                    return false;
                }
                if (_pendingHubApprovals.Count > 512)
                {
                    List<string> expKeys = new List<string>();
                    foreach (KeyValuePair<string, PendingHubApprovalEvent> kv in _pendingHubApprovals)
                    {
                        if (kv.Value == null || kv.Value.ExpiresUtc <= nowUtc) expKeys.Add(kv.Key);
                    }
                    for (int i = 0; i < expKeys.Count; i++) _pendingHubApprovals.Remove(expKeys[i]);
                    if (_pendingHubApprovals.Count > 512)
                    {
                        List<KeyValuePair<string, DateTime>> ordered = new List<KeyValuePair<string, DateTime>>(_pendingHubApprovals.Count);
                        foreach (KeyValuePair<string, PendingHubApprovalEvent> kv in _pendingHubApprovals)
                        {
                            ordered.Add(new KeyValuePair<string, DateTime>(kv.Key, kv.Value != null ? kv.Value.ExpiresUtc : DateTime.MinValue));
                        }
                        ordered.Sort(delegate(KeyValuePair<string, DateTime> a, KeyValuePair<string, DateTime> b) { return a.Value.CompareTo(b.Value); });
                        int evictCount = Math.Max(64, ordered.Count / 4);
                        for (int i = 0; i < evictCount && i < ordered.Count; i++)
                        {
                            string evKey = ordered[i].Key;
                            DateTime evExp = ordered[i].Value > nowUtc ? ordered[i].Value : nowUtc.AddHours(24);
                            _pendingHubApprovals.Remove(evKey);
                            // V17-H2: Mark evicted pending reqIds as consumed so they cannot be re-recorded with different device metadata
                            _consumedHubApprovals[evKey] = evExp;
                        }
                    }
                }
                _pendingHubApprovals[key] = new PendingHubApprovalEvent
                {
                    ExpectedVidPid = expVidPid,
                    ExpectedBaseHwId = expBaseHw,
                    ExpectedSerial = expSn,
                    ExpectedIsStorage = expStor,
                    ExpiresUtc = nowUtc.AddHours(24)
                };
                PruneConsumedHubApprovalsLocked(nowUtc);
                SavePendingHubApprovalsToDiskLocked(nowUtc);
                string idLabel = !string.IsNullOrEmpty(expVidPid) ? expVidPid : expBaseHw;
                string snLabel = !string.IsNullOrEmpty(expSn) ? (" · SN:" + expSn) : " · Port/Unit";
                pinnedSummaryOut = idLabel + snLabel + (expStor ? " · Penyimpanan" : " · Non-Penyimpanan");
                return true;
            }
        }

        // V20-H6: Gate HAU:WL / HAU:BL dispatch so already-denied, consumed, expired, or in-flight approval cards NEVER queue to Agent!
        private bool TryBeginHubApprovalDispatch(string deviceId, string reqId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return false;
            string key = deviceId.Trim().ToUpperInvariant() + ":" + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(nowUtc);
                DateTime consExp;
                if (_consumedHubApprovals.TryGetValue(key, out consExp) && consExp > nowUtc) return false;
                PendingHubApprovalEvent pend;
                if (!_pendingHubApprovals.TryGetValue(key, out pend) || pend == null || pend.ExpiresUtc <= nowUtc) return false;
                DateTime inFlightExp;
                if (_inFlightHubApprovalReqs.TryGetValue(key, out inFlightExp) && inFlightExp > nowUtc) return false;
                _inFlightHubApprovalReqs[key] = nowUtc.AddSeconds(180);
                SavePendingHubApprovalsToDiskLocked(nowUtc);
                return true;
            }
        }

        private bool IsHubApprovalInFlight(string deviceId, string reqId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return false;
            string key = deviceId.Trim().ToUpperInvariant() + ":" + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(nowUtc);
                DateTime inFlightExp;
                return _inFlightHubApprovalReqs.TryGetValue(key, out inFlightExp) && inFlightExp > nowUtc;
            }
        }

        private bool IsHubApprovalAlreadyConsumed(string deviceId, string reqId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return false;
            string key = deviceId.Trim().ToUpperInvariant() + ":" + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(nowUtc);
                DateTime consExp;
                return _consumedHubApprovals.TryGetValue(key, out consExp) && consExp > nowUtc;
            }
        }

        // V21-M1: Unconditionally stamp (deviceId, reqId) into _consumedHubApprovals (even for OTP_REQUEST or Coordinator self cards not in _pendingHubApprovals!)
        internal void MarkHubApprovalConsumed(string deviceId, string reqId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return;
            string key = deviceId.Trim().ToUpperInvariant() + ":" + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(nowUtc);
                _pendingHubApprovals.Remove(key);
                _inFlightHubApprovalReqs.Remove(key);
                _consumedHubApprovals[key] = nowUtc.AddHours(24);
                PruneConsumedHubApprovalsLocked(nowUtc);
                SavePendingHubApprovalsToDiskLocked(nowUtc);
            }
        }

        // V21-M1: Remove local PendingUsbApprovals entry when Admin clicks Tetap Blokir / DENY or U15 on Standalone or Coordinator-self!
        private void RemovePendingLocalApprovalByReqId(string reqId)
        {
            if (string.IsNullOrWhiteSpace(reqId) || _uninstalled || _disposed) return;
            string cleanReq = reqId.Trim();
            _gate.Wait();
            try
            {
                bool readErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out readErr);
                if (readErr) return;
                List<Dictionary<string, object>> pending = ReadPendingApprovalsInternal(cfg);
                bool removed = false;
                for (int i = pending.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(GetStr(pending[i], "ReqId", ""), cleanReq, StringComparison.OrdinalIgnoreCase))
                    {
                        pending.RemoveAt(i);
                        removed = true;
                    }
                }
                if (removed)
                {
                    cfg["PendingUsbApprovals"] = pending;
                    SaveSecurityConfig(cfg);
                }
            }
            catch { }
            finally { _gate.Release(); }
        }

        private void ClearInFlightHubApprovalReq(string deviceId, string reqId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return;
            string key = deviceId.Trim().ToUpperInvariant() + ":" + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            lock (_pendingHubApprovalLock)
            {
                if (_inFlightHubApprovalReqs.Remove(key))
                {
                    SavePendingHubApprovalsToDiskLocked(nowUtc);
                }
            }
        }

        internal bool HasPendingHubApprovalForTest(string deviceId, string reqId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return false;
            string key = deviceId.Trim().ToUpperInvariant() + ":" + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(nowUtc);
                PendingHubApprovalEvent ev;
                return _pendingHubApprovals.TryGetValue(key, out ev) && ev != null && ev.ExpiresUtc > nowUtc;
            }
        }

        private void OnHubApprovalResultFailedCleanup(FleetNodeRecord node, string cmdName, string reqId, string replyChatId, bool suppressTelegramNotice)
        {
            if (node == null || string.IsNullOrWhiteSpace(reqId)) return;
            PendingHubApprovalEvent ignEv;
            bool ignCons;
            bool hadActive = TryConsumePendingHubApprovalEvent(node.DeviceId, reqId, out ignEv, out ignCons);
            if (suppressTelegramNotice || !hadActive || _portable || _disposed) return;
            // TG-M8: Inform Admin when a queued 1-click WL/BL approval expires/evicts on an offline Client PC (routes to ReplyChatId or Admin DM fallback)
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Coordinator") return;
                string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
                List<string> targets = !string.IsNullOrWhiteSpace(replyChatId)
                    ? new List<string> { replyChatId.Trim() }
                    : ResolveOutboundTelegramTargetChats(GetStr(cfg, "TelegramChatId", "").Trim(), GetStr(cfg, "TelegramAdminIds", "").Trim());
                if (string.IsNullOrEmpty(token) || targets.Count == 0) return;
                string actLabel = string.Equals(cmdName, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase)
                    ? "Blacklist"
                    : "Whitelist";
                string noticeHtml = string.Format(
                    "<b>{0} Gagal</b> · <code>{1}</code> (<code>{2}</code>)\n" +
                    "Permintaan kedaluwarsa atau PC Klien sedang offline.",
                    actLabel,
                    EscapeTelegramHtml(node.DisplayLabel),
                    EscapeTelegramHtml(node.DeviceId));
                string markup = GetBool(cfg, "TelegramRemoteEnabled", true)
                    ? WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + node.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) })
                    : null;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    for (int ti = 0; ti < targets.Count; ti++)
                    {
                        try { SendTelegramHtmlSimple(token, targets[ti], noticeHtml, markup); } catch { }
                    }
                });
            }
            catch { }
        }

        private bool TryConsumePendingHubApprovalEvent(string deviceId, string reqId, out PendingHubApprovalEvent evOut, out bool alreadyConsumedOut)
        {
            evOut = null;
            alreadyConsumedOut = false;
            if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(reqId)) return false;
            string key = deviceId.Trim().ToUpperInvariant() + ":" + reqId.Trim().ToUpperInvariant();
            DateTime nowUtc = DateTime.UtcNow;
            bool foundValid = false;
            lock (_pendingHubApprovalLock)
            {
                LoadPendingHubApprovalsFromDiskLocked(nowUtc);
                _inFlightHubApprovalReqs.Remove(key);
                PendingHubApprovalEvent found;
                if (_pendingHubApprovals.TryGetValue(key, out found) && found != null)
                {
                    _pendingHubApprovals.Remove(key);
                    _consumedHubApprovals[key] = nowUtc.AddHours(24);
                    PruneConsumedHubApprovalsLocked(nowUtc);
                    SavePendingHubApprovalsToDiskLocked(nowUtc);
                    if (found.ExpiresUtc > nowUtc)
                    {
                        evOut = found;
                        foundValid = true;
                    }
                    else
                    {
                        alreadyConsumedOut = true;
                    }
                }
                else
                {
                    DateTime consExp;
                    if (_consumedHubApprovals.TryGetValue(key, out consExp) && consExp > nowUtc)
                    {
                        alreadyConsumedOut = true;
                    }
                }
            }
            return foundValid;
        }

        internal bool ProcessHubAgentPolicySyncEntryForTest(FleetNodeRecord node, string cmdName, string syncEntryJson, string reqId)
        {
            return ProcessHubAgentPolicySyncEntryCore(node, cmdName, syncEntryJson, reqId);
        }

        private void OnHubAgentPolicySyncEntryReceived(FleetNodeRecord node, string cmdName, string syncEntryJson, string reqId)
        {
            ProcessHubAgentPolicySyncEntryCore(node, cmdName, syncEntryJson, reqId);
        }

        private bool ProcessHubAgentPolicySyncEntryCore(FleetNodeRecord node, string cmdName, string syncEntryJson, string reqId)
        {
            if (string.IsNullOrWhiteSpace(syncEntryJson) || syncEntryJson.Length > 16384) return false;
            Dictionary<string, object> rawEntry = null;
            try { rawEntry = _json.Deserialize<Dictionary<string, object>>(syncEntryJson); } catch { }
            if (rawEntry == null) return false;

            bool isWl = string.Equals(cmdName, "APPROVE_WL_REQ", StringComparison.OrdinalIgnoreCase);
            bool isBl = string.Equals(cmdName, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase);
            if (!isWl && !isBl) return false;

            PendingHubApprovalEvent pinnedEv = null;
            bool alreadyConsumed = false;
            bool hasPinnedEv = (node != null && !string.IsNullOrEmpty(reqId)) &&
                               TryConsumePendingHubApprovalEvent(node.DeviceId, reqId, out pinnedEv, out alreadyConsumed);
            if (alreadyConsumed)
            {
                WriteLog("WARN", "Menolak sinkronisasi persetujuan duplikat/kedaluwarsa dari Agen " + (node != null ? node.DeviceId : "-"));
                return false;
            }
            // V16-M1: Fail-closed when an Agent policy sync does not match any live pinned Hub violation event
            if (node != null && !hasPinnedEv)
            {
                WriteLog("WARN", "Menolak sinkronisasi persetujuan tanpa event pelanggaran terikat (fail-closed) dari Agen " + node.DeviceId);
                return false;
            }
            bool trustStorageFromHubEvent = hasPinnedEv && pinnedEv.ExpectedIsStorage;

            // V14-H10: NEVER allow untrusted Hub Agent syncs to smuggle arbitrary Model-scope USBSTOR ExtraHardwareIds!
            Dictionary<string, object> entry = SanitizeSyncedUsbPolicyEntry(rawEntry, isWl, trustStorageFromHubEvent, false);
            if (entry != null && hasPinnedEv)
            {
                // V13-H7 / V14-H10 / V14-H11: Bind Agent-returned device strictly to the originally alerted VID/PID, Serial, MatchScope, and Storage class!
                string retHw = GetStr(entry, "HardwareId", "");
                string retInst = GetStr(entry, "InstanceId", "");
                string retSn = GetStr(entry, "SerialNumber", "");
                // V17-H1 / V17-H2: Require a non-empty pinned hardware identity and exact single VID/PID match on BOTH retHw and retInst (no IndexOf fallback!)
                if (string.IsNullOrEmpty(pinnedEv.ExpectedVidPid) && string.IsNullOrEmpty(pinnedEv.ExpectedBaseHwId))
                {
                    WriteLog("WARN", "Menolak persetujuan Telegram tanpa identitas hardware terikat dari Agen " + node.DeviceId);
                    return false;
                }
                if (!string.IsNullOrEmpty(pinnedEv.ExpectedVidPid))
                {
                    Match retHwVm = RxSpecificVidPid.Match(retHw);
                    Match retInstVm = RxSpecificVidPid.Match(retInst);
                    if (!retHwVm.Success || !retInstVm.Success ||
                        !string.Equals(retHwVm.Value, pinnedEv.ExpectedVidPid, StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(retInstVm.Value, pinnedEv.ExpectedVidPid, StringComparison.OrdinalIgnoreCase))
                    {
                        WriteLog("WARN", "Menolak substitusi perangkat USB pada persetujuan Telegram dari Agen " + node.DeviceId + " (VID/PID tidak cocok)");
                        return false;
                    }
                }
                else if (!string.IsNullOrEmpty(pinnedEv.ExpectedBaseHwId))
                {
                    bool hwMatch = string.Equals(retHw, pinnedEv.ExpectedBaseHwId, StringComparison.OrdinalIgnoreCase) ||
                                   DoesHardwareIdPrefixMatch(retHw, pinnedEv.ExpectedBaseHwId);
                    bool instMatch = string.Equals(retInst, pinnedEv.ExpectedBaseHwId, StringComparison.OrdinalIgnoreCase) ||
                                     DoesHardwareIdPrefixMatch(retInst, pinnedEv.ExpectedBaseHwId);
                    if (!hwMatch || !instMatch)
                    {
                        WriteLog("WARN", "Menolak substitusi perangkat USB pada persetujuan Telegram dari Agen " + node.DeviceId + " (HardwareId tidak cocok)");
                        return false;
                    }
                }
                if (!string.IsNullOrEmpty(pinnedEv.ExpectedSerial))
                {
                    if (!string.Equals(retSn, pinnedEv.ExpectedSerial, StringComparison.OrdinalIgnoreCase))
                    {
                        WriteLog("WARN", "Menolak substitusi nomor seri USB pada persetujuan Telegram dari Agen " + node.DeviceId + " (Serial tidak cocok)");
                        return false;
                    }
                    // V14-H10: Force Serial scope whenever the alerted device had a serial number (blocks Model widening!)
                    if (!string.Equals(GetStr(entry, "MatchScope", ""), "Serial", StringComparison.OrdinalIgnoreCase))
                    {
                        entry["MatchScope"] = "Serial";
                        if (entry.ContainsKey("ExtraHardwareIds") && entry["ExtraHardwareIds"] is IEnumerable && !(entry["ExtraHardwareIds"] is string))
                        {
                            List<object> snExtras = new List<object>();
                            foreach (object eh in (IEnumerable)entry["ExtraHardwareIds"])
                            {
                                string es = (Convert.ToString(eh) ?? string.Empty).Trim();
                                if (!string.IsNullOrEmpty(es) && IsSerialBoundaryMatch(es, pinnedEv.ExpectedSerial)) snExtras.Add(es);
                            }
                            if (snExtras.Count > 0) entry["ExtraHardwareIds"] = snExtras;
                            else entry.Remove("ExtraHardwareIds");
                        }
                    }
                }
                else
                {
                    // V18-H3: Serial-less pinned approval MUST NEVER accept an Agent-injected SerialNumber (blocks ReadOnly bypass & USBSTOR smuggling!)
                    if (!string.IsNullOrEmpty(retSn))
                    {
                        WriteLog("WARN", "Menolak injeksi nomor seri pada persetujuan tanpa serial dari Agen " + node.DeviceId);
                        return false;
                    }
                    // V20-H5 / V21-H6 / V21-H7: Serial-less Hub Whitelist AND Blacklist sync MUST remain tightly pinned to a port-bound 3-segment InstanceId (^\d+&, MatchScope="Serial"); reject Model widening & burned-in serial smuggling!
                    if (!string.Equals(GetStr(entry, "MatchScope", ""), "Serial", StringComparison.OrdinalIgnoreCase) ||
                        !IsPortBoundThreeSegmentInstanceId(retInst))
                    {
                        WriteLog("WARN", "Menolak pelebaran " + (isWl ? "Whitelist" : "Blacklist") + " atau injeksi serial pada perangkat tanpa serial dari Agen " + node.DeviceId);
                        return false;
                    }
                    if (entry.ContainsKey("ExtraHardwareIds") && entry["ExtraHardwareIds"] is IEnumerable && !(entry["ExtraHardwareIds"] is string))
                    {
                        List<object> noStorExtras = new List<object>();
                        foreach (object eh in (IEnumerable)entry["ExtraHardwareIds"])
                        {
                            string es = (Convert.ToString(eh) ?? string.Empty).Trim();
                            if (!string.IsNullOrEmpty(es) && !IsStorageSpecificPolicyId(es)) noStorExtras.Add(es);
                        }
                        if (noStorExtras.Count > 0) entry["ExtraHardwareIds"] = noStorExtras;
                        else entry.Remove("ExtraHardwareIds");
                    }
                }
                if (!pinnedEv.ExpectedIsStorage)
                {
                    // V14-H11: Reject primary USBSTOR\ or SD\ hardware/instance IDs on a non-storage event!
                    if (IsStorageSpecificPolicyId(retHw) || IsStorageSpecificPolicyId(retInst))
                    {
                        WriteLog("WARN", "Menolak substitusi kelas penyimpanan USB pada persetujuan non-penyimpanan dari Agen " + node.DeviceId);
                        return false;
                    }
                    entry["IsStorage"] = false;
                    string rCls = GetStr(entry, "Class", "");
                    if (string.Equals(rCls, "DiskDrive", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(rCls, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(rCls, "Volume", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(rCls, "SCSIAdapter", StringComparison.OrdinalIgnoreCase))
                    {
                        entry["Class"] = "USB";
                    }
                    // V13-H7: Also strip any forged USBSTOR/SD ExtraHardwareIds (even serial-matching) on a non-storage violation event
                    if (entry.ContainsKey("ExtraHardwareIds") && entry["ExtraHardwareIds"] is IEnumerable && !(entry["ExtraHardwareIds"] is string))
                    {
                        List<object> nonStorExtras = new List<object>();
                        foreach (object eh in (IEnumerable)entry["ExtraHardwareIds"])
                        {
                            string es = (Convert.ToString(eh) ?? string.Empty).Trim();
                            if (!string.IsNullOrEmpty(es) && !IsStorageSpecificPolicyId(es)) nonStorExtras.Add(es);
                        }
                        if (nonStorExtras.Count > 0) entry["ExtraHardwareIds"] = nonStorExtras;
                        else entry.Remove("ExtraHardwareIds");
                    }
                }
            }
            if (entry == null)
            {
                WriteLog("WARN", "Menolak entri sinkronisasi USB tidak valid/terlalu luas dari Agen " + (node != null ? node.DeviceId : "-"));
                return false;
            }

            string inst = GetStr(entry, "InstanceId", "").Trim();
            string hw = GetStr(entry, "HardwareId", "").Trim();
            string sn = GetStr(entry, "SerialNumber", "").Trim();
            string label = GetStr(entry, "FriendlyName", "");

            string appliedScope = "Default";
            _gate.Wait();
            try
            {
                if (_uninstalled || _disposed) return false;
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;

                List<Dictionary<string, object>> targetWl = wl;
                List<Dictionary<string, object>> targetBl = bl;
                string nodeGroupKey = node != null ? NormalizePolicyGroupKey(node.GroupName) : string.Empty;
                GroupPolicyRawBundle grpBundle;
                if (!string.IsNullOrEmpty(nodeGroupKey) && groups.TryGetValue(nodeGroupKey, out grpBundle) && grpBundle != null)
                {
                    targetWl = grpBundle.Whitelist;
                    targetBl = grpBundle.Blacklist;
                    grpBundle.UpdatedAt = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
                    appliedScope = "Grup " + nodeGroupKey;
                }

                string entryScope = GetStr(entry, "MatchScope", string.IsNullOrEmpty(sn) ? "Model" : "Serial");
                if (isWl)
                {
                    // V18-M6: Scope-aware conflict eviction (Model WL clears Model/Serial BL; Serial WL clears matching Serial BL without destroying corporate Model BL)
                    for (int i = targetBl.Count - 1; i >= 0; i--)
                    {
                        if (DoesUsbPolicyEntryMatchTarget(targetBl[i], inst, hw, sn, entryScope))
                        {
                            targetBl.RemoveAt(i);
                        }
                    }
                    for (int i = targetWl.Count - 1; i >= 0; i--)
                    {
                        string exWSc = GetStr(targetWl[i], "MatchScope", "Model");
                        if (string.Equals(exWSc, entryScope, StringComparison.OrdinalIgnoreCase) &&
                            DoesUsbPolicyEntryMatchTarget(targetWl[i], inst, hw, sn, entryScope))
                        {
                            targetWl.RemoveAt(i);
                        }
                    }
                    if (!entry.ContainsKey("ExpiresAtTicks")) entry["ExpiresAtTicks"] = "0";
                    targetWl.Add(entry);
                    SaveClientPolicyBundleWithGroupsInternal(sec, wl, bl, groups, true);
                }
                else
                {
                    // V18-M6 / V18-H4: Model BL evicts Model & Serial WL; Serial BL evicts only matching Serial WL (preserving corporate Model WL!)
                    for (int i = targetWl.Count - 1; i >= 0; i--)
                    {
                        if (DoesUsbPolicyEntryMatchTarget(targetWl[i], inst, hw, sn, entryScope))
                        {
                            targetWl.RemoveAt(i);
                        }
                    }
                    for (int i = targetBl.Count - 1; i >= 0; i--)
                    {
                        string exBSc = GetStr(targetBl[i], "MatchScope", "Model");
                        if (string.Equals(exBSc, entryScope, StringComparison.OrdinalIgnoreCase) &&
                            DoesUsbPolicyEntryMatchTarget(targetBl[i], inst, hw, sn, entryScope))
                        {
                            targetBl.RemoveAt(i);
                        }
                    }
                    targetBl.Add(entry);
                    SaveClientPolicyBundleWithGroupsInternal(sec, wl, bl, groups, true);
                }
            }
            finally { _gate.Release(); }

            string srcLabel = node != null ? node.DisplayLabel : "Klien";
            WriteLog("CLIENT_POL", string.Format("Kebijakan Klien ({0}): {1} dari persetujuan Telegram ({2}) -> {3}",
                appliedScope, isWl ? "Whitelist" : "Blacklist", srcLabel, label));
            return true;
        }

        public static string SanitizeAgentTelegramHtml(string rawHtml)
        {
            return SanitizeAgentTelegramHtml(rawHtml, 3760);
        }

        public static string SanitizeAgentTelegramHtml(string rawHtml, int maxLen)
        {
            if (string.IsNullOrEmpty(rawHtml)) return string.Empty;
            if (maxLen < 32) maxLen = 32;
            // Tokenize raw HTML without decoding &lt;/&gt; so already-escaped user text is preserved verbatim
            StringBuilder outSb = new StringBuilder(Math.Min(rawHtml.Length + 32, maxLen + 128));
            Stack<string> openTags = new Stack<string>();
            int idx = 0;
            while (idx < rawHtml.Length && outSb.Length < maxLen)
            {
                int lt = rawHtml.IndexOf('<', idx);
                if (lt < 0)
                {
                    AppendSafeTelegramText(outSb, rawHtml.Substring(idx), maxLen);
                    break;
                }
                if (lt > idx)
                {
                    if (!AppendSafeTelegramText(outSb, rawHtml.Substring(idx, lt - idx), maxLen)) break;
                    if (outSb.Length >= maxLen) break;
                }
                int gt = rawHtml.IndexOf('>', lt + 1);
                if (gt < 0)
                {
                    AppendSafeTelegramText(outSb, rawHtml.Substring(lt), maxLen);
                    break;
                }
                string tag = rawHtml.Substring(lt + 1, gt - lt - 1).Trim().ToLowerInvariant();
                if (tag == "b" || tag == "i" || tag == "code")
                {
                    if (openTags.Count < 8 && outSb.Length + tag.Length + 2 <= maxLen)
                    {
                        openTags.Push(tag);
                        outSb.Append('<').Append(tag).Append('>');
                    }
                }
                else if (tag == "/b" || tag == "/i" || tag == "/code")
                {
                    string baseName = tag.Substring(1);
                    if (openTags.Count > 0 && openTags.Peek() == baseName)
                    {
                        openTags.Pop();
                        outSb.Append("</").Append(baseName).Append('>');
                    }
                }
                // Any other tag (such as <a href=...>) is stripped completely
                idx = gt + 1;
            }
            while (openTags.Count > 0)
            {
                outSb.Append("</").Append(openTags.Pop()).Append('>');
            }
            return outSb.ToString();
        }

        private static bool AppendSafeTelegramText(StringBuilder sb, string chunk, int maxLen)
        {
            if (string.IsNullOrEmpty(chunk)) return true;
            for (int i = 0; i < chunk.Length; i++)
            {
                char c = chunk[i];
                if (c == '<')
                {
                    if (sb.Length + 4 > maxLen) return false;
                    sb.Append("&lt;");
                }
                else if (c == '>')
                {
                    if (sb.Length + 4 > maxLen) return false;
                    sb.Append("&gt;");
                }
                else if (c == '&')
                {
                    // Preserve existing valid Telegram entities atomically so truncation never emits broken "&am"
                    string ent = null;
                    if (chunk.Length - i >= 5 && string.Compare(chunk, i, "&amp;", 0, 5, StringComparison.Ordinal) == 0) ent = "&amp;";
                    else if (chunk.Length - i >= 4 && string.Compare(chunk, i, "&lt;", 0, 4, StringComparison.Ordinal) == 0) ent = "&lt;";
                    else if (chunk.Length - i >= 4 && string.Compare(chunk, i, "&gt;", 0, 4, StringComparison.Ordinal) == 0) ent = "&gt;";
                    else if (chunk.Length - i >= 6 && string.Compare(chunk, i, "&quot;", 0, 6, StringComparison.Ordinal) == 0) ent = "&quot;";
                    if (ent != null)
                    {
                        if (sb.Length + ent.Length > maxLen) return false;
                        sb.Append(ent);
                        i += ent.Length - 1;
                    }
                    else
                    {
                        if (sb.Length + 5 > maxLen) return false;
                        sb.Append("&amp;");
                    }
                }
                else
                {
                    if (sb.Length + 1 > maxLen) return false;
                    sb.Append(c);
                }
            }
            return true;
        }

        private void OnHubAgentCommandResultReceived(FleetNodeRecord node, string cmdId, string cmdName, string replyChatId, bool ok, string summaryHtml, byte[] photoBytes, bool isWebcam)
        {
            if (!string.IsNullOrEmpty(replyChatId) && replyChatId.StartsWith("DESKTOP:", StringComparison.Ordinal))
            {
                string savedImg = string.Empty;
                if (photoBytes != null && photoBytes.Length > 0)
                {
                    savedImg = WriteDesktopCaptureToCapturesDir("desk_cap_" + node.DeviceId, isWebcam ? ".jpg" : ".png", photoBytes);
                }
                string rawSum = summaryHtml ?? string.Empty;
                if (rawSum.Length > 8192) rawSum = rawSum.Substring(0, 8192);
                string plainSummary = SanitizeSingleLogField(
                    Regex.Replace(rawSum, "<[^>]+>", "")
                        .Replace("&amp;", "&").Replace("&lt;", "<").Replace("&gt;", ">"),
                    600);
                DesktopFleetCaptureResult capRes = new DesktopFleetCaptureResult
                {
                    RequestKey = replyChatId,
                    DeviceId = node.DeviceId,
                    DisplayLabel = node.DisplayLabel,
                    IsWebcam = isWebcam,
                    Ok = ok && !string.IsNullOrEmpty(savedImg) && File.Exists(savedImg),
                    SummaryText = plainSummary,
                    SavedImagePath = savedImg,
                    ReceivedUtc = DateTime.UtcNow
                };
                Action<DesktopFleetCaptureResult> cb = DesktopFleetCaptureReceived;
                if (cb != null)
                {
                    try { cb(capRes); } catch { }
                }
                return;
            }

            // Desktop-originated commands have empty server-tracked ReplyChatId -> do not spam Telegram
            if (string.IsNullOrWhiteSpace(replyChatId) &&
                (cmdName == "LOCK_WS" || cmdName == "SHUTDOWN_PC" || cmdName == "RESTART_PC" || cmdName == "CANCEL_POWER"))
            {
                return;
            }

            Dictionary<string, object> cfg = LoadSecurityConfig();
            string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            List<string> targets = !string.IsNullOrWhiteSpace(replyChatId)
                ? new List<string> { replyChatId.Trim() }
                : ResolveOutboundTelegramTargetChats(GetStr(cfg, "TelegramChatId", "").Trim(), GetStr(cfg, "TelegramAdminIds", "").Trim());
            if (string.IsNullOrEmpty(token) || targets.Count == 0) return;
            string safeSummaryHtml = SanitizeAgentTelegramHtml(summaryHtml);

            List<string> backRows = new List<string>();
            if ((cmdName == "SHUTDOWN_PC" || cmdName == "RESTART_PC") && ok)
            {
                backRows.Add(MakeInlineRow(MakeInlineBtn("🛑 Batalkan Shutdown/Restart", "FA:" + node.DeviceId + ":CANCELPWR")));
            }
            backRows.Add(MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + node.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")));
            string backMarkup = WrapInlineRows(backRows);

            if (photoBytes != null && photoBytes.Length > 0)
            {
                string tmpFile = WriteTempBytesToLogDir("hub_res_" + node.DeviceId, isWebcam ? ".jpg" : ".png", photoBytes);
                string photoMarkup = BuildCaptureFollowupMarkup(node.DeviceId, isWebcam, true);
                try
                {
                    string cap = !string.IsNullOrEmpty(safeSummaryHtml)
                        ? safeSummaryHtml
                        : string.Format("<b>{0}</b> · <code>{1}</code> (<code>{2}</code>)",
                            isWebcam ? "Foto Webcam" : "Foto Layar",
                            EscapeTelegramHtml(node.DisplayLabel),
                            EscapeTelegramHtml(node.DeviceId));
                    for (int ti = 0; ti < targets.Count; ti++)
                    {
                        int pStatus;
                        string err;
                        if (!SendTelegramPhotoSync(token, targets[ti], tmpFile, cap, true, photoMarkup, out pStatus, out err))
                        {
                            if (pStatus != 429)
                            {
                                SendTelegramHtmlSimple(token, targets[ti], cap + "\n<i>Gagal kirim foto: " + EscapeTelegramHtml(err) + "</i>", photoMarkup);
                            }
                        }
                    }
                }
                finally
                {
                    try { if (!string.IsNullOrEmpty(tmpFile) && File.Exists(tmpFile)) File.Delete(tmpFile); } catch { }
                }
                return;
            }

            if (!string.IsNullOrEmpty(safeSummaryHtml))
            {
                for (int ti = 0; ti < targets.Count; ti++)
                {
                    SendTelegramHtmlSimple(token, targets[ti], safeSummaryHtml, backMarkup);
                }
            }
        }

        private static string SanitizeSafeFilePrefixToken(string prefix)
        {
            if (string.IsNullOrWhiteSpace(prefix)) return "file";
            StringBuilder sb = new StringBuilder(prefix.Length);
            for (int i = 0; i < prefix.Length && sb.Length < 48; i++)
            {
                char c = prefix[i];
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')
                {
                    sb.Append(c);
                }
            }
            return sb.Length > 0 ? sb.ToString() : "file";
        }

        internal static string DetectImageExtensionFromMagic(byte[] data, string fallbackExt)
        {
            if (data != null && data.Length >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
            {
                return ".jpg";
            }
            if (data != null && data.Length >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47)
            {
                return ".png";
            }
            string fb = (fallbackExt ?? ".png").Trim().ToLowerInvariant();
            if (fb == ".jpg" || fb == ".jpeg") return ".jpg";
            return ".png";
        }

        private string WriteTempBytesToLogDir(string prefix, string ext, byte[] data)
        {
            if (data == null || data.Length == 0 || _uninstalled) return string.Empty;
            try
            {
                EnsureDirs(false);
                if (!IsNonPortableIoPathSafe(_logDir)) return string.Empty;
                string safePref = SanitizeSafeFilePrefixToken(prefix);
                string trueExt = DetectImageExtensionFromMagic(data, ext);
                string p = Path.Combine(_logDir, string.Format("{0}_{1}{2}", safePref, FleetCrypto.GenerateNonce6(), trueExt));
                if (!IsNonPortableIoPathSafe(p)) return string.Empty;
                File.WriteAllBytes(p, data);
                return p;
            }
            catch { return string.Empty; }
        }

        internal string WriteDesktopCaptureToCapturesDir(string prefix, string ext, byte[] data)
        {
            if (data == null || data.Length == 0 || _uninstalled) return string.Empty;
            try
            {
                EnsureDirs(false);
                if (!IsNonPortableIoPathSafe(_logDir)) return string.Empty;
                string capDir = Path.Combine(_logDir, "captures");
                if (!Directory.Exists(capDir)) Directory.CreateDirectory(capDir);
                if (!IsNonPortableIoPathSafe(capDir)) return string.Empty;
                string safePref = SanitizeSafeFilePrefixToken(prefix);
                string trueExt = DetectImageExtensionFromMagic(data, ext);
                string p = Path.Combine(capDir, string.Format("{0}_{1}_{2}{3}",
                    safePref, DateTime.Now.ToString("yyyyMMdd_HHmmss_fff"), FleetCrypto.GenerateNonce6(), trueExt));
                if (!IsNonPortableIoPathSafe(p)) return string.Empty;
                File.WriteAllBytes(p, data);
                TrimOldDesktopPreviewCaptures(capDir, 20);
                return p;
            }
            catch { return string.Empty; }
        }

        private static void TrimOldDesktopPreviewCaptures(string capDir, int maxKeep)
        {
            try
            {
                if (maxKeep < 1 || !Directory.Exists(capDir)) return;
                DirectoryInfo di = new DirectoryInfo(capDir);
                FileInfo[] files = di.GetFiles("desk_cap_*.*");
                if (files.Length > maxKeep)
                {
                    Array.Sort(files, delegate(FileInfo a, FileInfo b)
                    {
                        int cmp = a.CreationTimeUtc.CompareTo(b.CreationTimeUtc);
                        return cmp != 0 ? cmp : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
                    });
                    for (int i = 0; i < files.Length - maxKeep; i++)
                    {
                        try { files[i].Delete(); } catch { }
                    }
                }
            }
            catch { }
        }

        // ---------------- SERVER DESKTOP CLIENT MANAGEMENT API (WORKS 100% OFFLINE ON LAN) ----------------

        public void AttachFleetHubForTest(FleetHubServer hub)
        {
            if (hub != null)
            {
                hub.PolicySyncEntryValidator = ProcessHubAgentPolicySyncEntryCore;
                hub.ApprovalResultFailedCleanup = OnHubApprovalResultFailedCleanup;
                hub.PolicySyncEntryReceived -= OnHubAgentPolicySyncEntryReceived;
                hub.PolicySyncEntryReceived += OnHubAgentPolicySyncEntryReceived;
                hub.ClockSkewDetected -= OnHubClockSkewDetected;
                hub.ClockSkewDetected += OnHubClockSkewDetected;
            }
            lock (_fleetLock)
            {
                _fleetHub = hub;
            }
        }

        private void OnHubClockSkewDetected(string remoteIp, string devId, long skewSec)
        {
            long safeAbsSec = (skewSec == long.MinValue) ? long.MaxValue : Math.Abs(skewSec);
            long absMin = Math.Max(1L, safeAbsSec / 60L);
            string dir = skewSec > 0 ? "lebih cepat" : "lebih lambat";
            string target = !string.IsNullOrEmpty(devId) ? (devId + " (" + remoteIp + ")") : (string.IsNullOrEmpty(remoteIp) ? "LAN" : remoteIp);
            WriteLog("WARN", string.Format("Sinyal klien {0} ditolak: jam Windows klien {1} ~{2} menit dari PC Server (sinkronkan jam / perbarui klien)", target, dir, absMin));
        }

        public void NoteCoordinatorPowerResumedOrSuspended()
        {
            PauseAntiUnplugGrace(25);
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub != null) hub.ExtendStartupGrace(45);
        }

        public void WakeAgentHeartbeatImmediately()
        {
            _fleetAgentFailStreak = 0;
            Interlocked.Exchange(ref _fleetAgentNextBeatMs, 0L);
        }

        public void NotifyServerGoingOffline(string reason)
        {
            if (_portable) return;
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Agent") return;
                string hubUrl = GetStr(cfg, "FleetHubUrl", "").Trim();
                string key = GetStr(cfg, "FleetSecretKey", "").Trim();
                if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(key)) return;
                string devId = GetLocalDeviceUniqueId();
                string hwHash = ComputeLocalHardwareFingerprint();
                FleetAgentClient.SendGoingOffline(hubUrl, key, devId, hwHash, reason);
            }
            catch { }
        }

        public bool StartFleetHubForTest(string regFile, string secretKey, out int boundPort, out string errOut)
        {
            boundPort = 0;
            errOut = string.Empty;
            StopFleetHubServer();
            FleetHubServer hub = new FleetHubServer(
                regFile,
                0,
                secretKey,
                true,
                OnHubAgentApprovalNeeded,
                OnHubAgentEventReceived,
                OnHubAgentCommandResultReceived);
            hub.PolicySyncEntryValidator = ProcessHubAgentPolicySyncEntryCore;
            hub.ApprovalResultFailedCleanup = OnHubApprovalResultFailedCleanup;
            hub.PolicySyncEntryReceived += OnHubAgentPolicySyncEntryReceived;
            hub.ClockSkewDetected += OnHubClockSkewDetected;
            if (!hub.Start(out errOut))
            {
                try { hub.Dispose(); } catch { }
                return false;
            }
            lock (_fleetLock)
            {
                _fleetHub = hub;
            }
            try { PushAllPolicySnapshotsToHub(hub, secretKey); } catch { }
            boundPort = hub.BoundPort;
            return true;
        }

        public List<FleetNodeRecord> GetFleetNodesSnapshot(out string sharedPolicyHashOut)
        {
            sharedPolicyHashOut = string.Empty;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null) return new List<FleetNodeRecord>();
            sharedPolicyHashOut = hub.SharedPolicyHash ?? string.Empty;
            return hub.ListNodesSnapshot();
        }

        public bool ApproveFleetNodeFromDesktop(string deviceId, out string labelOut)
        {
            labelOut = string.Empty;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null || string.IsNullOrWhiteSpace(deviceId)) return false;

            FleetNodeRecord approved;
            if (!hub.ApproveNode(deviceId.Trim(), "", out approved) || approved == null) return false;
            labelOut = approved.DisplayLabel;
            WriteLog("HUB_UI", string.Format("PC Klien disetujui dari desktop Server: {0} [{1}]", approved.DisplayLabel, approved.DeviceId));
            return true;
        }

        public bool DismissFleetNodePendingHwFromDesktop(string deviceId, out string labelOut)
        {
            labelOut = string.Empty;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null || string.IsNullOrWhiteSpace(deviceId)) return false;

            FleetNodeRecord kept;
            if (!hub.DismissPendingHardwareChange(deviceId.Trim(), "", out kept) || kept == null) return false;
            labelOut = kept.DisplayLabel;
            WriteLog("HUB_UI", string.Format("Perubahan hardware tertunda ditolak (PC tetap Approved): {0} [{1}]", kept.DisplayLabel, kept.DeviceId));
            return true;
        }

        public bool RejectOrRevokeFleetNodeFromDesktop(string deviceId, out string labelOut)
        {
            return RejectOrRevokeFleetNodeFromDesktop(deviceId, false, out labelOut);
        }

        public bool RejectOrRevokeFleetNodeFromDesktop(string deviceId, bool pendingOnly, out string labelOut)
        {
            labelOut = string.Empty;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null || string.IsNullOrWhiteSpace(deviceId)) return false;

            FleetNodeRecord rev;
            if (!hub.RejectOrRevokeNode(deviceId.Trim(), "", pendingOnly, out rev) || rev == null) return false;
            labelOut = rev.DisplayLabel;
            WriteLog("HUB_UI", string.Format("Akses PC Klien ditolak/dicabut dari desktop Server: {0} [{1}]", rev.DisplayLabel, rev.DeviceId));
            return true;
        }

        public bool UpdateFleetNodeIdentityFromDesktop(string deviceId, string newAlias, string newGroup, out string errOut)
        {
            errOut = string.Empty;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null || string.IsNullOrWhiteSpace(deviceId))
            {
                errOut = "Server LAN belum aktif.";
                return false;
            }

            string cleanAlias = string.IsNullOrWhiteSpace(newAlias) ? "-" : newAlias.Trim();
            string cleanGroup = string.IsNullOrWhiteSpace(newGroup) ? "-" : newGroup.Trim();
            if (cleanGroup != "-")
            {
                string strippedGrp = Regex.Replace(cleanGroup, @"[^A-Za-z0-9]", "");
                if (string.Equals(strippedGrp, "ALL", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(strippedGrp, "SEMUA", StringComparison.OrdinalIgnoreCase))
                {
                    errOut = "Nama grup '" + cleanGroup + "' dicadangkan untuk aksi massal. Gunakan nama grup lain.";
                    return false;
                }
            }
            FleetNodeRecord target;
            if (!hub.SetNodeIdentityByExactDeviceId(deviceId.Trim(), cleanAlias, cleanGroup, out target) || target == null)
            {
                errOut = "PC tidak ditemukan pada daftar Server.";
                return false;
            }
            if (target != null && target.IsCoordinatorSelf)
            {
                _gate.Wait();
                try
                {
                    Dictionary<string, object> lc = LoadSecurityConfig();
                    lc["PcAlias"] = target.Alias;
                    lc["PcGroupName"] = target.GroupName;
                    SaveSecurityConfig(lc);
                }
                finally { _gate.Release(); }
            }
            WriteLog("HUB_UI", string.Format("Identitas PC diperbarui dari Server: {0} -> Nama='{1}', Grup='{2}'",
                deviceId.Trim(),
                target != null ? (target.Alias ?? "") : "",
                target != null ? (target.GroupName ?? "") : ""));
            return true;
        }

        private string GetLocalPcDisplayName()
        {
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                string alias = GetStr(cfg, "PcAlias", "").Trim();
                if (!string.IsNullOrEmpty(alias)) return alias;
            }
            catch { }
            return Environment.MachineName;
        }

        private static bool IsAuthorizedOutboundChatId(string groupChatId, string adminIdsCsv, string candidateChatId)
        {
            string cand = (candidateChatId ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(cand)) return false;
            if (!string.IsNullOrEmpty(groupChatId) && string.Equals(groupChatId.Trim(), cand, StringComparison.Ordinal)) return true;
            if (!string.IsNullOrEmpty(adminIdsCsv))
            {
                string[] parts = adminIdsCsv.Split(new char[] { ',', ';', ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    if (string.Equals(parts[i].Trim(), cand, StringComparison.Ordinal)) return true;
                }
            }
            return false;
        }

        public void ShowAdminBroadcastWithReply(string pcDisp, string msgText, string origReplyChatId, string badgeTag)
        {
            string cleanMsg = NormalizeBroadcastMessage(msgText);
            if (cleanMsg.Length == 0) return;
            string snippet = cleanMsg.Replace("\n", " ");
            if (snippet.Length > 80) snippet = snippet.Substring(0, 80) + "...";
            string safePc = string.IsNullOrEmpty(pcDisp) ? GetLocalPcDisplayName() : pcDisp;
            IntrusionCaptureHelper.ShowAdminBroadcastAsync(
                safePc,
                cleanMsg,
                delegate(string userReply) { return HandleUserBroadcastReply(userReply, snippet, origReplyChatId); },
                badgeTag);
        }

        public bool HandleUserBroadcastReply(string replyText, string origMsgSnippet, string origReplyChatId)
        {
            string cleanReply = NormalizeBroadcastMessage(replyText);
            if (cleanReply.Length == 0) return false;
            string winUser = NativeWin32.GetActiveInteractiveUserName();
            if (string.IsNullOrEmpty(winUser)) winUser = Environment.UserName ?? "-";
            string flatReply = cleanReply.Replace("\n", " ");

            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            string pcDisp = GetLocalPcDisplayName();
            string devId = GetLocalDeviceUniqueId();
            string safeSnippet = (origMsgSnippet ?? string.Empty).Replace("\r", " ").Replace("\n", " ").Trim();
            if (safeSnippet.Length > 90) safeSnippet = safeSnippet.Substring(0, 90) + "...";

            string formattedBody = !string.IsNullOrEmpty(safeSnippet)
                ? string.Format("\"{0}\"\n\n↩ Pesan Admin: \"{1}\"", cleanReply, safeSnippet)
                : string.Format("\"{0}\"", cleanReply);

            if (role == "Agent")
            {
                string hubUrl = GetStr(cfg, "FleetHubUrl", "").Trim();
                string key = GetStr(cfg, "FleetSecretKey", "").Trim();
                if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(key)) return false;
                string sendErr;
                bool sent = FleetAgentClient.SendEventDetailed(
                    hubUrl, key, devId, "USER_REPLY",
                    "Balasan Pesan Pengguna", formattedBody, string.Empty,
                    null, null, out sendErr);
                if (sent)
                {
                    WriteLog("USER_REPLY", string.Format("Balasan pengguna ({0}): {1}", winUser, flatReply));
                }
                return sent;
            }

            Action recordLocalReply = delegate
            {
                WriteLog("USER_REPLY", string.Format("Balasan pengguna ({0}): {1}", winUser, flatReply));
                try
                {
                    FleetNodeRecord selfRec = BuildSelfFleetRecord(cfg);
                    RaiseDesktopFleetAlert(
                        "USER_REPLY",
                        selfRec,
                        "Balasan Pesan · " + pcDisp,
                        string.Format("{0} ({1}): {2}", pcDisp, winUser, flatReply),
                        false);
                }
                catch { }
            };

            bool notifyOn = GetBool(cfg, "NotifyEnabled", false);
            bool remOn = GetBool(cfg, "TelegramRemoteEnabled", true);
            bool standaloneRevoked = (role == "Standalone") && string.Equals(GetStr(cfg, "EnrollmentStatus", "Pending"), "Revoked", StringComparison.OrdinalIgnoreCase);
            string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            string chat = GetStr(cfg, "TelegramChatId", "").Trim();
            string admIds = GetStr(cfg, "TelegramAdminIds", "").Trim();

            string cleanOrig = (origReplyChatId ?? string.Empty).Trim();
            bool fromTelegramCmd = !string.IsNullOrEmpty(cleanOrig) && IsAuthorizedOutboundChatId(chat, admIds, cleanOrig);
            List<string> targets = fromTelegramCmd
                ? new List<string> { cleanOrig }
                : ResolveOutboundTelegramTargetChats(chat, admIds);

            bool canSendTelegram = !standaloneRevoked && !string.IsNullOrEmpty(token) && targets.Count > 0 && (fromTelegramCmd || notifyOn);
            string html = null;
            string markup = null;
            if (canSendTelegram)
            {
                string grp = NormalizePcGroupName(GetStr(cfg, "PcGroupName", ""));
                string grpSeg = string.IsNullOrEmpty(grp) ? "" : (" · " + ClampEscapedTelegramText(grp, 36));
                html = string.Format(
                    "💬 <b>BALASAN PENGGUNA</b>\n" +
                    "<code>{0}</code> (<code>{1}</code>){2} · {3} · {4}\n" +
                    "────────────────────\n" +
                    "{5}",
                    ClampEscapedTelegramText(pcDisp, 64),
                    ClampEscapedTelegramText(devId, 32),
                    grpSeg,
                    ClampEscapedTelegramText(winUser, 48),
                    DateTime.Now.ToString("HH:mm"),
                    EscapeTelegramHtml(formattedBody));

                if (remOn)
                {
                    if (role == "Coordinator")
                    {
                        markup = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("💬 Balas Lagi", "FM:MSG:D:" + devId), MakeInlineBtn("🎛 Kontrol PC", "FD:" + devId)),
                            MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                        });
                    }
                    else
                    {
                        markup = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("💬 Balas Lagi", "PM:" + devId + ":MSGASK"), MakeInlineBtn("✖ Tutup", "CLOSE:" + devId))
                        });
                    }
                }
            }

            if (fromTelegramCmd && canSendTelegram)
            {
                if (GetTelegramRateLimitRemainingMs() > 0L) return false;
                bool anySent = false;
                for (int i = 0; i < targets.Count; i++)
                {
                    if (SendTelegramHtmlSimple(token, targets[i], html, markup)) anySent = true;
                }
                if (!anySent) return false;
                recordLocalReply();
                return true;
            }

            // Desktop UI / Scheduled message (or Telegram not configured): record local log + Desktop alert once, and forward Telegram asynchronously when enabled
            recordLocalReply();
            if (!fromTelegramCmd && canSendTelegram && GetTelegramRateLimitRemainingMs() <= 0L)
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    for (int i = 0; i < targets.Count; i++)
                    {
                        if (GetTelegramRateLimitRemainingMs() > 0L) break;
                        try { SendTelegramHtmlSimple(token, targets[i], html, markup); } catch { }
                    }
                });
            }
            return true;
        }

        private void ExecuteDesktopLocalCommand(string cmd, string arg1, string reqKey)
        {
            string myPc = Environment.MachineName;
            string myDevId = GetLocalDeviceUniqueId();
            if (cmd == "LOCK_FULL") { ApplyPreset("Full"); WriteLog("HUB_UI", "Server Lokal: Mode Ketat diaktifkan"); }
            else if (cmd == "LOCK_SAFE") { ApplyPreset("Safe"); WriteLog("HUB_UI", "Server Lokal: Mode Kantor / Ujian diaktifkan"); }
            else if (cmd == "LOCK_RO") { ApplyPreset("ReadOnly"); WriteLog("HUB_UI", "Server Lokal: Mode Tempat Print diaktifkan"); }
            else if (cmd == "TIMED_UNLOCK")
            {
                int m = 15; int.TryParse(arg1, out m); if (m < 1 || m > 240) m = 15;
                StartTimedUnlock(m);
                WriteLog("HUB_UI", string.Format("Server Lokal: Buka sementara {0} menit", m));
            }
            else if (cmd == "UNLOCK_ALL") { UnlockAll(); WriteLog("HUB_UI", "Server Lokal: Semua kunci USB dibuka"); }
            else if (cmd == "SCREEN_MSG") { ShowAdminBroadcastWithReply(GetLocalPcDisplayName(), arg1, string.Empty, "PENGUMUMAN"); WriteLog("HUB_UI", "Server Lokal: Pesan layar ditampilkan"); }
            else if (cmd == "LOCK_WS")
            {
                try { NativeWin32.LockActiveUserWorkstationSmart(); } catch { }
                WriteLog("HUB_UI", "Server Lokal: Layar Windows dikunci (Win+L)");
            }
            else if (cmd == "SCREENSHOT" || cmd == "WEBCAM")
            {
                bool isCam = (cmd == "WEBCAM");
                ThreadPool.QueueUserWorkItem(delegate
                {
                    string path = isCam
                        ? IntrusionCaptureHelper.CaptureWebcamPng(_logDir, "DESK_CAM")
                        : IntrusionCaptureHelper.CaptureDesktopPng(_logDir, "DESK_SCR");
                    bool okCap = !string.IsNullOrEmpty(path) && File.Exists(path);
                    string sum;
                    if (okCap)
                    {
                        sum = string.Format("{0} · {1} (Server) · {2}",
                            isCam ? "Foto Webcam" : "Foto Layar", myPc, DateTime.Now.ToString("HH:mm:ss"));
                    }
                    else
                    {
                        sum = isCam
                            ? "Webcam tidak terdeteksi atau izin kamera Windows dimatikan."
                            : (!string.IsNullOrEmpty(IntrusionCaptureHelper.LastCaptureError)
                                ? IntrusionCaptureHelper.LastCaptureError
                                : "Layar tidak dapat ditangkap.");
                    }
                    DesktopFleetCaptureResult r = new DesktopFleetCaptureResult
                    {
                        RequestKey = reqKey,
                        DeviceId = myDevId,
                        DisplayLabel = myPc + " (Server)",
                        IsWebcam = isCam,
                        Ok = okCap,
                        SummaryText = sum,
                        SavedImagePath = path ?? string.Empty,
                        ReceivedUtc = DateTime.UtcNow
                    };
                    Action<DesktopFleetCaptureResult> cb = DesktopFleetCaptureReceived;
                    if (cb != null)
                    {
                        try { cb(r); } catch { }
                    }
                });
            }
        }

        public bool SendFleetCommandToSingleFromDesktop(string deviceId, string cmd, string arg1, out string statusMsgOut)
        {
            return SendFleetCommandToSingleFromDesktop(deviceId, cmd, arg1, string.Empty, out statusMsgOut);
        }

        public bool SendFleetCommandToSingleFromDesktop(string deviceId, string cmd, string arg1, string arg2, out string statusMsgOut)
        {
            statusMsgOut = string.Empty;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null || string.IsNullOrWhiteSpace(deviceId))
            {
                statusMsgOut = "Server LAN belum aktif.";
                return false;
            }

            bool isLiveCapture = (cmd == "SCREENSHOT" || cmd == "WEBCAM");
            bool isPowerCmd = (cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC" || cmd == "CANCEL_POWER");
            bool isOnlineInteractive = (cmd == "LOCK_WS" || cmd == "SCREEN_MSG" || cmd == "GET_INFO" || cmd == "GET_OTP");
            if (isLiveCapture || isPowerCmd || isOnlineInteractive)
            {
                FleetNodeRecord preCheck = hub.FindNodeByExactDeviceId(deviceId.Trim());
                if (preCheck != null)
                {
                    if (isPowerCmd && preCheck.IsCoordinatorSelf)
                    {
                        statusMsgOut = "Perintah daya jarak jauh hanya berlaku untuk PC Klien.";
                        return false;
                    }
                    if (!preCheck.IsCoordinatorSelf && !preCheck.IsOnline(FleetCrypto.NowUnix()))
                    {
                        string featureLbl = isPowerCmd
                            ? "Shutdown/Restart"
                            : (isLiveCapture
                                ? "foto layar/webcam"
                                : (cmd == "LOCK_WS" ? "Kunci Layar (Win+L)" : (cmd == "GET_INFO" || cmd == "GET_OTP" ? "permintaan info/OTP langsung" : "kirim pesan layar")));
                        statusMsgOut = string.Format("{0} sedang Offline · {1} hanya tersedia saat PC Online.", preCheck.DisplayLabel, featureLbl);
                        return false;
                    }
                }
            }

            string replyTag = isLiveCapture
                ? ("DESKTOP:" + FleetCrypto.GenerateNonce6())
                : string.Empty;
            FleetNodeRecord matched;
            bool isSelf;
            if (!hub.QueueCommandToExactDeviceId(deviceId.Trim(), cmd, arg1 ?? "", arg2 ?? "", replyTag, out matched, out isSelf) || matched == null)
            {
                statusMsgOut = "PC belum disetujui atau tidak ditemukan.";
                return false;
            }

            if (isSelf)
            {
                ExecuteDesktopLocalCommand(cmd, arg1 ?? "", replyTag);
                try { hub.UpsertCoordinatorSelf(BuildSelfFleetRecord(LoadSecurityConfig())); } catch { }
                statusMsgOut = (cmd == "SCREENSHOT" || cmd == "WEBCAM")
                    ? ("Mengambil " + (cmd == "WEBCAM" ? "webcam" : "foto layar") + " PC Server...")
                    : ("Diterapkan langsung pada PC Server (" + matched.DisplayLabel + ")");
                return true;
            }

            long nowUnix = FleetCrypto.NowUnix();
            bool isOnline = matched.IsOnline(nowUnix);
            if (cmd == "SCREENSHOT" || cmd == "WEBCAM")
            {
                // Command already passed preCheck and was enqueued atomically; never return false after queuing!
                statusMsgOut = string.Format("Meminta {0} dari {1}... (tunggu ~2-4 detik)", cmd == "WEBCAM" ? "foto webcam" : "foto layar", matched.DisplayLabel);
                return true;
            }

            if (isPowerCmd)
            {
                int pSecs = 30;
                int parsedP;
                if (!string.IsNullOrWhiteSpace(arg1) && int.TryParse(arg1.Trim(), out parsedP))
                {
                    pSecs = parsedP;
                }
                string pLbl = cmd == "CANCEL_POWER"
                    ? "Pembatalan daya"
                    : (cmd == "RESTART_PC"
                        ? (pSecs <= 0 ? "Restart segera" : string.Format("Restart (tunda {0} dtk)", pSecs))
                        : (pSecs <= 0 ? "Matikan PC segera" : string.Format("Matikan PC (tunda {0} dtk)", pSecs)));
                statusMsgOut = string.Format("{0} dikirim ke {1}", pLbl, matched.DisplayLabel);
            }
            else
            {
                statusMsgOut = isOnline
                    ? string.Format("Perintah dikirim ke {0} (Online)", matched.DisplayLabel)
                    : string.Format("{0} sedang Offline · perintah diantrekan dan berjalan otomatis saat menyala", matched.DisplayLabel);
            }
            WriteLog("HUB_UI", string.Format("Perintah desktop [{0}] -> {1} [{2}] ({3})", cmd, matched.DisplayLabel, matched.DeviceId, isOnline ? "Online" : "Antrean Offline"));
            return true;
        }

        public int SendFleetBulkCommandFromDesktop(string groupFilter, string cmd, string arg1, out int onlineOut, out int offlineOut)
        {
            return SendFleetBulkCommandFromDesktop(groupFilter, cmd, arg1, string.Empty, out onlineOut, out offlineOut);
        }

        public int SendFleetBulkCommandFromDesktop(string groupFilter, string cmd, string arg1, string arg2, out int onlineOut, out int offlineOut)
        {
            onlineOut = 0;
            offlineOut = 0;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null) return 0;

            string gf = (groupFilter ?? string.Empty).Trim();
            bool groupOnly = !string.IsNullOrEmpty(gf) &&
                             !string.Equals(gf, "all", StringComparison.OrdinalIgnoreCase) &&
                             !string.Equals(gf, "semua", StringComparison.OrdinalIgnoreCase);

            int total;
            if (string.Equals(cmd, "UPDATE_CLIENT", StringComparison.OrdinalIgnoreCase))
            {
                total = hub.QueueUpdateToOutdatedNodes(gf, BuildVersion.Short, groupOnly, out onlineOut, out offlineOut);
            }
            else
            {
                bool incSelf;
                List<FleetNodeRecord> matched;
                total = hub.QueueCommandToTargets(gf, cmd, arg1 ?? "", arg2 ?? "", "", true, groupOnly, out onlineOut, out offlineOut, out incSelf, out matched);
                if (incSelf)
                {
                    ExecuteDesktopLocalCommand(cmd, arg1 ?? "", string.Empty);
                    try { hub.UpsertCoordinatorSelf(BuildSelfFleetRecord(LoadSecurityConfig())); } catch { }
                }
            }
            if (total > 0)
            {
                WriteLog("HUB_UI", string.Format("Aksi massal desktop [{0}] target '{1}' -> {2} Online, {3} Offline",
                    cmd, string.IsNullOrEmpty(gf) ? "Semua PC" : gf, onlineOut, offlineOut));
            }
            return total;
        }

        public bool SendWakeOnLanToSingleFromDesktop(string deviceId, out string statusMsgOut)
        {
            statusMsgOut = string.Empty;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null || string.IsNullOrWhiteSpace(deviceId))
            {
                statusMsgOut = "Server LAN belum aktif.";
                return false;
            }
            FleetNodeRecord node = hub.FindNodeByExactDeviceId(deviceId.Trim());
            if (node == null || node.Status != "Approved")
            {
                statusMsgOut = "PC belum disetujui atau tidak ditemukan.";
                return false;
            }
            if (node.IsCoordinatorSelf)
            {
                statusMsgOut = "Wake-on-LAN hanya berlaku untuk PC Klien.";
                return false;
            }
            if (node.IsOnline(FleetCrypto.NowUnix()))
            {
                statusMsgOut = string.Format("{0} sudah Online.", node.DisplayLabel);
                return false;
            }
            string mac = FleetCrypto.NormalizeMacAddress(node.MacAddress);
            if (string.IsNullOrEmpty(mac))
            {
                statusMsgOut = string.Format("{0} belum punya MAC Address. Nyalakan PC sekali agar MAC tercatat otomatis.", node.DisplayLabel);
                return false;
            }

            if (_portable)
            {
                _lastWolMacForTest = mac;
                WriteLog("POWER_WOL", string.Format("Wake-on-LAN dikirim ke {0} [{1}] ({2})", node.DisplayLabel, node.DeviceId, mac));
                statusMsgOut = string.Format("Paket Wake-on-LAN dikirim ke {0} ({1})", node.DisplayLabel, mac);
                return true;
            }

            string err;
            if (!FleetCrypto.SendWakeOnLanPacket(mac, node.IpAddress, out err))
            {
                statusMsgOut = "Gagal mengirim Wake-on-LAN: " + err;
                return false;
            }
            WriteLog("POWER_WOL", string.Format("Wake-on-LAN dikirim ke {0} [{1}] ({2})", node.DisplayLabel, node.DeviceId, mac));
            statusMsgOut = string.Format("Paket Wake-on-LAN dikirim ke {0} ({1})", node.DisplayLabel, mac);
            return true;
        }

        private int SendWakeOnLanGroupOnlyInternal(string groupName, out int skippedNoMacOut, out int skippedOnlineOut)
        {
            return SendWakeOnLanBulkCore(groupName, null, true, out skippedNoMacOut, out skippedOnlineOut);
        }

        private int SendWakeOnLanBulkExcludingGroupsInternal(HashSet<string> excludedGroups, out int skippedNoMacOut, out int skippedOnlineOut)
        {
            return SendWakeOnLanBulkCore(string.Empty, excludedGroups, false, out skippedNoMacOut, out skippedOnlineOut);
        }

        public int SendWakeOnLanBulkFromDesktop(string groupFilter, out int skippedNoMacOut, out int skippedOnlineOut)
        {
            string gf = (groupFilter ?? string.Empty).Trim();
            bool groupOnly = !string.IsNullOrEmpty(gf) &&
                             !string.Equals(gf, "all", StringComparison.OrdinalIgnoreCase) &&
                             !string.Equals(gf, "semua", StringComparison.OrdinalIgnoreCase);
            return SendWakeOnLanBulkCore(gf, null, groupOnly, out skippedNoMacOut, out skippedOnlineOut);
        }

        private int SendWakeOnLanBulkCore(string groupFilter, HashSet<string> excludedGroups, bool groupOnly, out int skippedNoMacOut, out int skippedOnlineOut)
        {
            skippedNoMacOut = 0;
            skippedOnlineOut = 0;
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub == null) return 0;

            bool origEmpty = string.IsNullOrWhiteSpace(groupFilter);
            string clean = (groupFilter ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (!origEmpty && string.IsNullOrEmpty(clean)) return 0;
            bool matchAll = !groupOnly && (
                            origEmpty ||
                            string.Equals(clean, "all", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(clean, "semua", StringComparison.OrdinalIgnoreCase));
            if (groupOnly && string.IsNullOrEmpty(clean)) return 0;

            List<FleetNodeRecord> snap = hub.ListNodesSnapshot();
            long now = FleetCrypto.NowUnix();
            int sentCount = 0;
            for (int i = 0; i < snap.Count; i++)
            {
                FleetNodeRecord r = snap[i];
                if (r == null || r.Status != "Approved" || r.IsCoordinatorSelf) continue;
                if (excludedGroups != null && !string.IsNullOrEmpty(r.GroupName) && excludedGroups.Contains(r.GroupName.Trim())) continue;
                bool hit = groupOnly
                    ? (!string.IsNullOrEmpty(r.GroupName) && string.Equals(r.GroupName.Trim(), clean, StringComparison.OrdinalIgnoreCase))
                    : (matchAll ||
                       string.Equals(r.DeviceId, clean, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(r.GroupName, clean, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(r.Alias, clean, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(r.MachineName, clean, StringComparison.OrdinalIgnoreCase));
                if (!hit) continue;

                if (r.IsOnline(now))
                {
                    skippedOnlineOut++;
                    continue;
                }
                string mac = FleetCrypto.NormalizeMacAddress(r.MacAddress);
                if (string.IsNullOrEmpty(mac))
                {
                    skippedNoMacOut++;
                    continue;
                }

                if (_portable)
                {
                    _lastWolMacForTest = mac;
                    sentCount++;
                }
                else
                {
                    string err;
                    if (FleetCrypto.SendWakeOnLanPacket(mac, r.IpAddress, out err))
                    {
                        sentCount++;
                    }
                }
            }
            _lastWolBulkCountForTest = sentCount;
            if (sentCount > 0)
            {
                WriteLog("POWER_WOL", string.Format("Wake-on-LAN massal target '{0}' -> dikirim ke {1} PC Offline{2}",
                    matchAll ? "Semua PC Klien" : clean, sentCount,
                    skippedNoMacOut > 0 ? string.Format(" ({0} tanpa MAC)", skippedNoMacOut) : ""));
            }
            return sentCount;
        }

        public bool TestFleetHubConnection(string hubUrl, string fleetKey, out string infoOut, out string errOut)
        {
            return FleetAgentClient.PingHub(hubUrl, fleetKey, GetLocalDeviceUniqueId(), out infoOut, out errOut);
        }

        public bool RefreshServerVersionFromHubNow(out string serverVerOut)
        {
            serverVerOut = _fleetServerVersion ?? string.Empty;
            Dictionary<string, object> cfg = LoadSecurityConfig();
            if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Agent") return false;
            if (!string.Equals(GetStr(cfg, "EnrollmentStatus", "Pending"), "Approved", StringComparison.OrdinalIgnoreCase)) return false;
            string hubUrl = GetStr(cfg, "FleetHubUrl", "").Trim();
            string key = GetStr(cfg, "FleetSecretKey", "").Trim();
            if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(key)) return false;

            string svOut, errOut;
            if (!FleetAgentClient.PingHubVersion(hubUrl, key, GetLocalDeviceUniqueId(), out svOut, out errOut))
            {
                return false;
            }
            _fleetAgentConnected = true;
            if (!string.Equals(_fleetServerVersion, svOut, StringComparison.OrdinalIgnoreCase))
            {
                _fleetServerVersion = svOut;
                _fleetServerSha256 = string.Empty; // verified freshly against X-USBLock-Sha256 header on download
            }
            serverVerOut = _fleetServerVersion;
            return FleetCrypto.IsNewerVersion(_fleetServerVersion, BuildVersion.Short);
        }

        public void SetFleetHubUpdateBinaryForTest(string exePath, string versionOverride)
        {
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub != null) hub.SetUpdateBinaryForTest(exePath, versionOverride);
        }

        public void WriteUpdateCompletedLog(string newVersion)
        {
            WriteLog("UPDATE", "Aplikasi berhasil diperbarui otomatis dari PC Server ke " + (newVersion ?? BuildVersion.Short));
        }

        public static bool ValidateDownloadedUpdateBinary(
            string filePath,
            string expectedSha256,
            string currentVersion,
            out string detectedVersionOut,
            out string errOut)
        {
            detectedVersionOut = string.Empty;
            errOut = string.Empty;
            try
            {
                if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
                {
                    errOut = "File pembaruan tidak ditemukan.";
                    return false;
                }
                FileInfo fi = new FileInfo(filePath);
                if (fi.Length < 65536L || fi.Length > 25L * 1024L * 1024L)
                {
                    errOut = "Ukuran file pembaruan tidak wajar.";
                    return false;
                }
                byte[] magic = new byte[2];
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (fs.Read(magic, 0, 2) != 2 || magic[0] != 0x4D || magic[1] != 0x5A)
                    {
                        errOut = "Header file bukan executable Windows (PE) yang sah.";
                        return false;
                    }
                }
                if (!string.IsNullOrEmpty(expectedSha256))
                {
                    string actualSha = FleetCrypto.ComputeFileSha256Hex(filePath);
                    if (!string.Equals(actualSha, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        errOut = "Hash SHA-256 file pembaruan tidak cocok.";
                        return false;
                    }
                }
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(filePath);
                if (fvi == null ||
                    !string.Equals((fvi.ProductName ?? string.Empty).Trim(), BuildVersion.AppTitle, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals((fvi.CompanyName ?? string.Empty).Trim(), "Daysproject", StringComparison.OrdinalIgnoreCase))
                {
                    errOut = "Identitas aplikasi pada file pembaruan tidak cocok.";
                    return false;
                }
                detectedVersionOut = string.Format("v{0}.{1}.{2}", fvi.FileMajorPart, fvi.FileMinorPart, fvi.FileBuildPart);
                if (!FleetCrypto.IsNewerVersion(detectedVersionOut, currentVersion))
                {
                    errOut = string.Format("Versi file ({0}) tidak lebih baru dari versi saat ini ({1}).", detectedVersionOut, currentVersion);
                    return false;
                }
                string sigErr;
                if (!FleetCrypto.VerifySignedPeOverlay(filePath, BuildVersion.UpdateSigningPublicKeyXml, out sigErr))
                {
                    errOut = "Tanda tangan kriptografi RSA-2048 file pembaruan tidak valid: " + sigErr;
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        public bool DownloadAndStageServerUpdate(out string stagedExePath, out string targetVersionOut, out string errOut)
        {
            bool busyDummy;
            return DownloadAndStageServerUpdate(out stagedExePath, out targetVersionOut, out errOut, out busyDummy);
        }

        public bool DownloadAndStageServerUpdate(out string stagedExePath, out string targetVersionOut, out string errOut, out bool busyInOtherProcessOut)
        {
            stagedExePath = string.Empty;
            targetVersionOut = string.Empty;
            errOut = string.Empty;
            busyInOtherProcessOut = false;

            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            if (role != "Agent")
            {
                errOut = "Pembaruan dari Server LAN hanya berlaku pada mode Klien.";
                return false;
            }
            if (!string.Equals(GetStr(cfg, "EnrollmentStatus", "Pending"), "Approved", StringComparison.OrdinalIgnoreCase))
            {
                errOut = "PC Klien ini belum disetujui di Server LAN.";
                return false;
            }
            string hubUrl = GetStr(cfg, "FleetHubUrl", "").Trim();
            string key = GetStr(cfg, "FleetSecretKey", "").Trim();
            if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(key))
            {
                errOut = "Alamat Server LAN atau Kunci Koneksi belum diatur.";
                return false;
            }

            string expectedVer = _fleetServerVersion ?? string.Empty;
            string expectedSha = _fleetServerSha256 ?? string.Empty;
            if (!string.IsNullOrEmpty(expectedVer) && !FleetCrypto.IsNewerVersion(expectedVer, BuildVersion.Short))
            {
                errOut = string.Format("Aplikasi sudah memakai versi terbaru ({0}, Server: {1}).", BuildVersion.Short, expectedVer);
                return false;
            }

            string updDir = Path.Combine(_dataDir, "updates");
            if (!_portable)
            {
                try
                {
                    // V14-H7: Validate & heal ancestor-by-ancestor BEFORE checking leaf reparse points!
                    string vendorDir = Path.GetDirectoryName(_dataDir);
                    if (!string.IsNullOrEmpty(vendorDir))
                    {
                        string progDataRoot = Path.GetDirectoryName(vendorDir);
                        if (!string.IsNullOrEmpty(progDataRoot) && NativeWin32.IsPathOrAncestorReparsePoint(progDataRoot, null))
                        {
                            errOut = "Direktori ProgramData tidak aman (terdeteksi symlink/reparse point).";
                            return false;
                        }
                        TryRemoveHostileJunctionIfPresent(vendorDir);
                        ApplySelfDefenseDirectoryAcl(vendorDir, false, true);
                        if (NativeWin32.IsPathOrAncestorReparsePoint(vendorDir, null))
                        {
                            errOut = "Direktori induk pembaruan tidak aman (terdeteksi symlink/reparse point).";
                            return false;
                        }
                        if (!Directory.Exists(vendorDir)) Directory.CreateDirectory(vendorDir);
                        ApplySelfDefenseDirectoryAcl(vendorDir, false, true);
                    }
                    TryRemoveHostileJunctionIfPresent(_dataDir);
                    ApplySelfDefenseDirectoryAcl(_dataDir, false, true);
                    if (NativeWin32.IsPathOrAncestorReparsePoint(_dataDir, null))
                    {
                        errOut = "Direktori data tidak aman (terdeteksi symlink/reparse point).";
                        return false;
                    }
                    if (!Directory.Exists(_dataDir)) Directory.CreateDirectory(_dataDir);
                    ApplySelfDefenseDirectoryAcl(_dataDir, false, true);
                    TryRemoveHostileJunctionIfPresent(updDir);
                    ApplySelfDefenseDirectoryAcl(updDir, false, true);
                    if (NativeWin32.IsPathOrAncestorReparsePoint(updDir, null))
                    {
                        errOut = "Direktori pembaruan tidak aman (terdeteksi symlink/reparse point).";
                        return false;
                    }
                    if (!Directory.Exists(updDir)) Directory.CreateDirectory(updDir);
                    ApplySelfDefenseDirectoryAcl(_dataDir, false, true);
                }
                catch { }
                if (NativeWin32.IsPathOrAncestorReparsePoint(updDir, null) || !NativeWin32.IsDirectoryTrustedAdminOwned(updDir))
                {
                    errOut = "Direktori pembaruan tidak memenuhi validasi kepemilikan Administrator/SYSTEM.";
                    return false;
                }
            }
            else
            {
                try { if (!Directory.Exists(updDir)) Directory.CreateDirectory(updDir); } catch { }
            }

            // V12-M8 / V13-H4: Tokenized Admin/SYSTEM-only cross-process staging mutex (eliminates standard-user squatting!)
            Mutex stageMutex = null;
            bool acquiredStageMutex = false;
            if (!_portable)
            {
                bool createdMtx;
                string otaMutexName = @"Global\DaysprojectUSBLockOtaStage_" + NativeWin32.GetOrCreateAdminBootIpcToken();
                stageMutex = CreateWorldAccessibleMutex(otaMutexName, out createdMtx);
                if (stageMutex == null)
                {
                    errOut = "Gagal mengamankan mutex pembaruan sistem (hak akses/kepemilikan tidak valid).";
                    return false;
                }
                if (createdMtx)
                {
                    acquiredStageMutex = true;
                }
                else
                {
                    try { acquiredStageMutex = stageMutex.WaitOne(0); }
                    catch (AbandonedMutexException) { acquiredStageMutex = true; }
                    catch { acquiredStageMutex = false; }
                    if (!acquiredStageMutex)
                    {
                        try { stageMutex.Dispose(); } catch { }
                        busyInOtherProcessOut = true;
                        errOut = "Proses pembaruan lain sedang mengunduh paket pembaruan.";
                        return false;
                    }
                }
            }
            try
            {
                CleanupOldStagedUpdateFiles();
                string stagePath = Path.Combine(updDir, "usblock_update_" + FleetCrypto.GenerateNonce6() + ".exe");

                string srvHdrVer, actualSha;
                if (!FleetAgentClient.DownloadServerUpdateBinary(hubUrl, key, GetLocalDeviceUniqueId(), stagePath, expectedSha, out srvHdrVer, out actualSha, out errOut))
                {
                    return false;
                }

                string detectedVer;
                if (!ValidateDownloadedUpdateBinary(stagePath, actualSha, BuildVersion.Short, out detectedVer, out errOut))
                {
                    try { if (File.Exists(stagePath)) File.Delete(stagePath); } catch { }
                    return false;
                }

                stagedExePath = stagePath;
                targetVersionOut = detectedVer;
                WriteLog("UPDATE", string.Format("Paket pembaruan {0} berhasil diunduh dari Server LAN (SHA-256 terverifikasi)", detectedVer));
                return true;
            }
            finally
            {
                if (stageMutex != null)
                {
                    if (acquiredStageMutex) { try { stageMutex.ReleaseMutex(); } catch { } }
                    try { stageMutex.Dispose(); } catch { }
                }
            }
        }

        public static bool LaunchStagedUpdateHelper(string stagedExePath, bool relaunchGui, out string errOut)
        {
            return LaunchStagedUpdateHelper(stagedExePath, relaunchGui ? 1 : 0, out errOut);
        }

        public static bool LaunchStagedUpdateHelper(string stagedExePath, int relaunchMode, out string errOut)
        {
            Process p;
            bool ok = LaunchStagedUpdateHelperInternal(stagedExePath, relaunchMode, out p, out errOut);
            if (p != null) { try { p.Dispose(); } catch { } }
            return ok;
        }

        private static bool LaunchStagedUpdateHelperInternal(string stagedExePath, int relaunchMode, out Process procOut, out string errOut)
        {
            procOut = null;
            errOut = string.Empty;
            try
            {
                if (string.IsNullOrEmpty(stagedExePath) || !File.Exists(stagedExePath))
                {
                    errOut = "File staging pembaruan tidak ditemukan.";
                    return false;
                }
                // V11-C1: Reject symlinks/untrusted ProgramData folders and re-verify RSA-2048 PE signature right before launch
                if (NativeWin32.IsPathOrAncestorReparsePoint(stagedExePath, null))
                {
                    errOut = "File pembaruan ditolak karena terdeteksi symlink/reparse point.";
                    return false;
                }
                string normStageFile = NativeWin32.NormalizeCanonicalPath(stagedExePath);
                string stageDir = NativeWin32.NormalizeCanonicalPath(Path.GetDirectoryName(normStageFile) ?? string.Empty);
                string progData = NativeWin32.NormalizeCanonicalPath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) ?? string.Empty);
                if (!string.IsNullOrEmpty(progData) && !string.IsNullOrEmpty(stageDir) &&
                    stageDir.StartsWith(progData + "\\", StringComparison.OrdinalIgnoreCase) &&
                    !NativeWin32.IsDirectoryTrustedAdminOwned(stageDir))
                {
                    errOut = "Direktori file pembaruan tidak memenuhi validasi kepemilikan Administrator/SYSTEM.";
                    return false;
                }
                string preLaunchSigErr;
                if (!FleetCrypto.VerifySignedPeOverlay(normStageFile, BuildVersion.UpdateSigningPublicKeyXml, out preLaunchSigErr))
                {
                    errOut = "Verifikasi ulang tanda tangan RSA-2048 sebelum eksekusi gagal: " + preLaunchSigErr;
                    return false;
                }
                // V13-M1: Even outside ProgramData, refuse to execute a staged updater from a non-Admin-owned folder tree
                if (string.IsNullOrEmpty(stageDir) || !NativeWin32.IsDirectoryTrustedAdminOwnedToVolumeRoot(stageDir))
                {
                    errOut = "Direktori file pembaruan di luar jalur tepercaya Administrator/SYSTEM.";
                    return false;
                }
                if (relaunchMode < 0 || relaunchMode > 2) relaunchMode = 0;
                string currentExe = Assembly.GetExecutingAssembly().Location ?? string.Empty;
                int pid = Process.GetCurrentProcess().Id;
                string args = string.Format("--apply-update \"{0}\" {1} {2}", currentExe, pid, relaunchMode);
                // V14-L2: Launch the verified canonical path (normStageFile / stageDir), not raw stagedExePath
                ProcessStartInfo psi = new ProcessStartInfo(normStageFile, args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    WorkingDirectory = stageDir
                };
                Process p = Process.Start(psi);
                if (p == null)
                {
                    errOut = "Gagal memulai proses pembaruan aplikasi.";
                    return false;
                }
                procOut = p;
                return true;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        private void TryRunBackgroundServerSelfUpdate(bool forceEvenIfPolicyOff)
        {
            if (_portable) return;
            string srvVer = _fleetServerVersion ?? string.Empty;
            string srvSha = _fleetServerSha256 ?? string.Empty;
            if (!FleetCrypto.IsNewerVersion(srvVer, BuildVersion.Short)) return;
            if (!forceEvenIfPolicyOff)
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (!GetBool(cfg, "AutoUpdateFromServer", true)) return;
                // V11-M3 / V12-M6: Thread-safe backoff check using effSha
                string effShaCheck = !string.IsNullOrEmpty(srvSha) ? srvSha : (!string.IsNullOrEmpty(srvVer) ? srvVer : "unknown");
                bool skipBackoff;
                lock (_selfUpdateLock)
                {
                    skipBackoff = string.Equals(_lastFailedUpdateSha, effShaCheck, StringComparison.OrdinalIgnoreCase) &&
                                  (_lastFailedUpdateCount >= 3 || NowMonoMs() < _nextUpdateRetryMs);
                }
                if (skipBackoff) return;
            }
            if (Interlocked.CompareExchange(ref _selfUpdateBusy, 1, 0) != 0) return;

            ThreadPool.QueueUserWorkItem(delegate
            {
                bool launched = false;
                string stagedPath = null;
                try
                {
                    string targetVer, err;
                    bool busyOtherProc;
                    if (!DownloadAndStageServerUpdate(out stagedPath, out targetVer, out err, out busyOtherProc))
                    {
                        if (!busyOtherProc)
                        {
                            RecordSelfUpdateFailure(srvSha, null);
                            WriteLog("WARN", "Pembaruan otomatis dari Server ditunda: " + err);
                        }
                        return;
                    }

                    Action<string, string> guiCb = ClientAutoUpdateReady;
                    if (guiCb != null)
                    {
                        launched = true;
                        try { guiCb(stagedPath, targetVer); } catch { launched = false; }
                        if (!launched) RecordSelfUpdateFailure(srvSha, stagedPath);
                        return;
                    }

                    string launchErr;
                    Process helperProc;
                    if (LaunchStagedUpdateHelperInternal(stagedPath, 0, out helperProc, out launchErr))
                    {
                        launched = true;
                        WriteLog("UPDATE", "Menerapkan pembaruan layanan latar belakang ke " + targetVer + "...");
                        // V9-H4 & V10-M1: If updater helper exits early while Service is still alive, record backoff, clean staged file, and release _selfUpdateBusy!
                        Process procRef = helperProc;
                        string stagedRef = stagedPath;
                        string shaRef = srvSha;
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try
                            {
                                if (procRef != null)
                                {
                                    procRef.WaitForExit(180000);
                                }
                            }
                            catch { }
                            finally
                            {
                                if (procRef != null) { try { procRef.Dispose(); } catch { } }
                                if (!_disposed && !_uninstalled)
                                {
                                    RecordSelfUpdateFailure(shaRef, stagedRef);
                                    Interlocked.Exchange(ref _selfUpdateBusy, 0);
                                }
                            }
                        });
                    }
                    else
                    {
                        RecordSelfUpdateFailure(srvSha, stagedPath);
                        WriteLog("WARN", "Gagal menjalankan updater latar belakang: " + launchErr);
                    }
                }
                catch
                {
                    // V12-M8: Never skip backoff on unexpected worker exception
                    if (!launched) RecordSelfUpdateFailure(srvSha, stagedPath);
                }
                finally
                {
                    if (!launched) Interlocked.Exchange(ref _selfUpdateBusy, 0);
                }
            });
        }

        public void ReleaseSelfUpdateBusyFlag()
        {
            Interlocked.Exchange(ref _selfUpdateBusy, 0);
        }

        // V11-M2: Record backoff, delete failed staged binary, and release busy flag when GUI updater launch fails
        public void ReportGuiSelfUpdateFailure(string stagedPathToDelete)
        {
            RecordSelfUpdateFailure(_fleetServerSha256 ?? string.Empty, stagedPathToDelete);
            Interlocked.Exchange(ref _selfUpdateBusy, 0);
        }

        internal bool ShouldSkipBackgroundUpdateForTest(string srvVer, string srvSha)
        {
            string effSha = !string.IsNullOrEmpty(srvSha) ? srvSha : (!string.IsNullOrEmpty(srvVer) ? srvVer : "unknown");
            lock (_selfUpdateLock)
            {
                return string.Equals(_lastFailedUpdateSha, effSha, StringComparison.OrdinalIgnoreCase) &&
                       (_lastFailedUpdateCount >= 3 || NowMonoMs() < _nextUpdateRetryMs);
            }
        }

        private void RecordSelfUpdateFailure(string srvSha, string stagedPathToDelete)
        {
            if (!string.IsNullOrEmpty(stagedPathToDelete))
            {
                try { if (File.Exists(stagedPathToDelete)) File.Delete(stagedPathToDelete); } catch { }
            }
            string effSha = !string.IsNullOrEmpty(srvSha) ? srvSha : (!string.IsNullOrEmpty(_fleetServerVersion) ? _fleetServerVersion : "unknown");
            lock (_selfUpdateLock)
            {
                if (string.Equals(_lastFailedUpdateSha, effSha, StringComparison.OrdinalIgnoreCase)) _lastFailedUpdateCount++;
                else { _lastFailedUpdateSha = effSha; _lastFailedUpdateCount = 1; }
                _nextUpdateRetryMs = NowMonoMs() + 600000L;
            }
        }

        private void CleanupOldStagedUpdateFiles()
        {
            try
            {
                string updDir = Path.Combine(_dataDir, "updates");
                if (!Directory.Exists(updDir) || NativeWin32.IsPathOrAncestorReparsePoint(updDir, null)) return;
                string selfExe = Assembly.GetExecutingAssembly().Location ?? string.Empty;
                string[] files = Directory.GetFiles(updDir, "usblock_update_*.exe");
                // V12-M8 / V13-H4: Keep staged files for 20 min and never follow reparse points when deleting
                DateTime cutoff = DateTime.UtcNow.AddMinutes(-20);
                for (int i = 0; i < files.Length; i++)
                {
                    string f = files[i];
                    if (!string.IsNullOrEmpty(selfExe) && string.Equals(Path.GetFullPath(f), Path.GetFullPath(selfExe), StringComparison.OrdinalIgnoreCase)) continue;
                    try
                    {
                        if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0) continue;
                        if (File.GetLastWriteTimeUtc(f) < cutoff) File.Delete(f);
                    }
                    catch { }
                }
            }
            catch { }
        }

        internal void DeriveLightweightLiveModeForTest(out string liveMode, out string liveModeLabel)
        {
            DeriveLightweightLiveMode(LoadSecurityConfig(), out liveMode, out liveModeLabel);
        }

        private void DeriveLightweightLiveMode(Dictionary<string, object> cfg, out string liveMode, out string liveModeLabel)
        {
            string cachedMode = _cachedLiveMode;
            string cachedLbl = _cachedLiveModeLabel;
            if (!string.IsNullOrEmpty(cachedMode) && !string.IsNullOrEmpty(cachedLbl))
            {
                liveMode = cachedMode;
                liveModeLabel = cachedLbl;
            }
            else
            {
                string st = GetStr(cfg, "IntendedStorage", "Open");
                string mtp = GetStr(cfg, "IntendedMtp", "Open");
                string teth = GetStr(cfg, "IntendedTether", "Open");
                string wifi = GetStr(cfg, "IntendedWifiBt", "Open");
                string cd = GetStr(cfg, "IntendedCdRom", "Open");
                string pn = GetStr(cfg, "IntendedPortNew", "Open");
                if (st == "Open" && mtp == "Open" && teth == "Open" && wifi == "Open" && cd == "Open" && pn == "Open")
                {
                    liveMode = "Open"; liveModeLabel = "TERBUKA (NORMAL)";
                }
                else if (st == "Locked" && mtp == "Locked" && teth == "Locked" && wifi == "Locked" && cd == "Locked" && pn == "Locked")
                {
                    liveMode = "Full"; liveModeLabel = "MODE KETAT (KUNCI TOTAL)";
                }
                else if (st == "Locked" && mtp == "Locked" && teth == "Locked" && wifi == "Locked" && cd == "Locked" && pn == "Open")
                {
                    liveMode = "Safe"; liveModeLabel = "MODE KANTOR / UJIAN";
                }
                else if (st == "ReadOnly" && mtp == "Locked" && teth == "Locked" && wifi == "Locked" && cd == "Open" && pn == "Open")
                {
                    liveMode = "ReadOnly"; liveModeLabel = "MODE TEMPAT PRINT (BACA SAJA)";
                }
                else
                {
                    liveMode = "Custom"; liveModeLabel = "MANUAL (ATUR SENDIRI)";
                }
            }

            DateTime untilUtc = ParseTimedUntilUtc(cfg);
            if (GetBool(cfg, "TimedUnlockActive", false) && untilUtc > DateTime.UtcNow)
            {
                liveModeLabel = "BUKA SEMENTARA";
            }
            if (GetBool(cfg, "MasterKeyEnabled", false) && GetBool(cfg, "MasterKeyUnlockActive", false))
            {
                liveModeLabel = "TERBUKA (USB ADMIN)";
            }
        }

        private Dictionary<string, object> BuildLightweightAgentHeartbeatPayload(Dictionary<string, object> cfg, string devId, bool reqFlag, bool pushIdent)
        {
            string liveMode, liveModeLabel;
            DeriveLightweightLiveMode(cfg, out liveMode, out liveModeLabel);
            if (string.IsNullOrEmpty(_cachedBootModeLabel))
            {
                bool dummySafe;
                _cachedBootModeLabel = GetWindowsBootMode(out dummySafe);
            }
            int wlCount = 0;
            int blCount = 0;
            try { wlCount = LoadWhitelistRaw(false).Count; } catch { }
            try { blCount = LoadBlacklistRaw().Count; } catch { }

            Dictionary<string, object> payload = new Dictionary<string, object>();
            payload["deviceId"] = devId;
            payload["hwHash"] = ComputeLocalHardwareFingerprint();
            payload["machineName"] = Environment.MachineName;
            payload["alias"] = GetStr(cfg, "PcAlias", "");
            payload["group"] = GetStr(cfg, "PcGroupName", "");
            payload["winUser"] = NativeWin32.GetActiveInteractiveUserName();
            payload["mac"] = GetCachedLanMacAddress();
            payload["liveMode"] = liveMode;
            payload["liveModeLabel"] = liveModeLabel;
            payload["bootMode"] = _cachedBootModeLabel;
            payload["version"] = BuildVersion.Short;
            payload["policyHash"] = GetStr(cfg, "HubPolicyAppliedHash", "");
            payload["wlCount"] = wlCount;
            payload["blCount"] = blCount;
            payload["requestApproval"] = reqFlag;
            payload["pushIdent"] = pushIdent;
            return payload;
        }

        private void DispatchAgentBackgroundWork(
            string hubUrl,
            string key,
            string devId,
            bool needPolicySync,
            List<FleetCommandItem> cmds)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool changed = false;
                lock (_agentWorkLock)
                {
                    if (_uninstalled || _disposed) return;
                    if (needPolicySync)
                    {
                        try
                        {
                            string fetchedHash, encPayload, polErr;
                            if (!_uninstalled && !_disposed && FleetAgentClient.FetchSharedPolicy(hubUrl, key, devId, out fetchedHash, out encPayload, out polErr))
                            {
                                bool appliedNew;
                                if (!_uninstalled && !_disposed && ApplyHubSharedPolicyPayload(key, fetchedHash, encPayload, out appliedNew) && appliedNew)
                                {
                                    changed = true;
                                }
                            }
                        }
                        catch { }
                    }

                    if (cmds != null && cmds.Count > 0)
                    {
                        for (int i = 0; i < cmds.Count; i++)
                        {
                            if (_uninstalled || _disposed) break;
                            try
                            {
                                if (ExecuteAgentHubCommand(hubUrl, key, devId, cmds[i]))
                                {
                                    changed = true;
                                }
                            }
                            catch { }
                        }
                    }
                }

                if (changed)
                {
                    WakeAgentHeartbeatImmediately();
                    Action cb = AgentBackgroundStateChanged;
                    if (cb != null)
                    {
                        try { cb(); } catch { }
                    }
                }
            });
        }

        public bool PollFleetAgentPass()
        {
            bool dummyOk;
            return PollFleetAgentPassInternal(out dummyOk);
        }

        private bool PollFleetAgentPassInternal(out bool heartbeatOkOut)
        {
            heartbeatOkOut = false;
            if (_portable || _uninstalled) return false;
            if (!_fleetAgentForceReRequest && NowMonoMs() < Interlocked.Read(ref _fleetAgentNextBeatMs)) return false;
            if (Interlocked.CompareExchange(ref _fleetAgentBusy, 1, 0) != 0) return false;

            bool stateChanged = false;
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
                if (role != "Agent")
                {
                    _fleetAgentConnected = false;
                    return false;
                }

                string hubUrl = GetStr(cfg, "FleetHubUrl", "").Trim();
                string key = GetStr(cfg, "FleetSecretKey", "").Trim();
                if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(key))
                {
                    _fleetAgentConnected = false;
                    return false;
                }

                bool reqFlag = _fleetAgentForceReRequest;
                _fleetAgentForceReRequest = false;
                string curStatus = GetStr(cfg, "EnrollmentStatus", "Pending");
                if (curStatus == "Revoked" && !reqFlag)
                {
                    _fleetAgentConnected = false;
                    Interlocked.Exchange(ref _fleetAgentNextBeatMs, NowMonoMs() + 30000L);
                    return false;
                }

                bool pushIdent = GetBool(cfg, "FleetIdentPushPending", false);
                string devId = GetLocalDeviceUniqueId();
                string localPolicyBefore = GetStr(cfg, "HubPolicyAppliedHash", "");
                Dictionary<string, object> payload = BuildLightweightAgentHeartbeatPayload(cfg, devId, reqFlag, pushIdent);

                string statusOut, syncedGroup, syncedAlias, hubPolicyHash, serverVerOut, serverShaOut, err;
                List<FleetCommandItem> cmds;
                bool prevConn = _fleetAgentConnected;
                if (!FleetAgentClient.SendHeartbeat(hubUrl, key, payload, out statusOut, out syncedGroup, out syncedAlias, out hubPolicyHash, out serverVerOut, out serverShaOut, out cmds, out err))
                {
                    _fleetAgentLastHbOk = false;
                    _fleetAgentLastHbErr = err ?? string.Empty;
                    Interlocked.Exchange(ref _fleetAgentLastHbAttemptTicks, DateTime.UtcNow.Ticks);
                    _fleetAgentConnected = false;
                    int streak = Interlocked.Increment(ref _fleetAgentFailStreak);
                    // Fast retry on first 3 failures so brief LAN hiccups or Server GUI<->Service handovers recover before offline threshold
                    int delayMs = streak <= 3 ? NextTgJitter(2000, 3000) : NextTgJitter(5000, 7500);
                    Interlocked.Exchange(ref _fleetAgentNextBeatMs, NowMonoMs() + delayMs);
                    return prevConn;
                }

                Interlocked.Exchange(ref _fleetAgentFailStreak, 0);
                _fleetAgentLastHbOk = true;
                _fleetAgentLastHbErr = string.Empty;
                Interlocked.Exchange(ref _fleetAgentLastHbAttemptTicks, DateTime.UtcNow.Ticks);
                _fleetAgentConnected = true;
                heartbeatOkOut = true;
                if (!prevConn) stateChanged = true;
                if (!string.Equals(_fleetServerVersion, serverVerOut, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(_fleetServerSha256, serverShaOut, StringComparison.OrdinalIgnoreCase))
                {
                    _fleetServerVersion = serverVerOut ?? string.Empty;
                    _fleetServerSha256 = serverShaOut ?? string.Empty;
                    stateChanged = true;
                }
                Interlocked.Exchange(ref _fleetAgentNextBeatMs, NowMonoMs() + NextTgJitter(3000, 4500));

                bool cfgUpdated = false;
                string localAppliedHash = localPolicyBefore;
                bool needCfgMutation =
                    pushIdent ||
                    !string.Equals(curStatus, statusOut, StringComparison.OrdinalIgnoreCase) ||
                    (statusOut == "Approved" &&
                     (!string.Equals(GetStr(cfg, "PcGroupName", ""), syncedGroup, StringComparison.OrdinalIgnoreCase) ||
                      !string.Equals(GetStr(cfg, "PcAlias", ""), syncedAlias, StringComparison.Ordinal)));

                if (needCfgMutation)
                {
                    _gate.Wait();
                    try
                    {
                        if (_uninstalled || _disposed) return false;
                        bool latErr;
                        Dictionary<string, object> latest = LoadSecurityConfig(out latErr);
                        if (latErr) return false;
                        localAppliedHash = GetStr(latest, "HubPolicyAppliedHash", "");
                        if (pushIdent && GetBool(latest, "FleetIdentPushPending", false))
                        {
                            latest["FleetIdentPushPending"] = false;
                            cfgUpdated = true;
                        }
                        string prevSt = GetStr(latest, "EnrollmentStatus", "Pending");
                        if (!string.Equals(prevSt, statusOut, StringComparison.OrdinalIgnoreCase))
                        {
                            latest["EnrollmentStatus"] = statusOut;
                            cfgUpdated = true;
                            if (statusOut == "Approved") WriteLog("ENROLL", "PC Klien disetujui oleh Admin melalui Server LAN (ID: " + devId + ")");
                            else if (statusOut == "Revoked") WriteLog("REVOKE", "Akses PC Klien ini dicabut jarak jauh oleh Admin");
                        }
                        if (statusOut == "Approved")
                        {
                            if (!string.Equals(GetStr(latest, "PcGroupName", ""), syncedGroup, StringComparison.OrdinalIgnoreCase))
                            {
                                latest["PcGroupName"] = syncedGroup;
                                cfgUpdated = true;
                                WriteLog("GROUP", "Grup PC diperbarui dari Server: " + (string.IsNullOrEmpty(syncedGroup) ? "(tanpa grup)" : syncedGroup));
                            }
                            if (!string.Equals(GetStr(latest, "PcAlias", ""), syncedAlias, StringComparison.Ordinal))
                            {
                                latest["PcAlias"] = syncedAlias;
                                cfgUpdated = true;
                                WriteLog("ALIAS", "Alias PC diperbarui dari Server: " + (string.IsNullOrEmpty(syncedAlias) ? "(tanpa alias)" : syncedAlias));
                            }
                        }
                        if (cfgUpdated) SaveSecurityConfig(latest);
                    }
                    finally { _gate.Release(); }
                }

                if (cfgUpdated) stateChanged = true;

                // Dispatch heavy policy sync & remote commands asynchronously so heartbeats NEVER stall into false Offline!
                bool needPolicySync = statusOut == "Approved" && !string.IsNullOrEmpty(hubPolicyHash) &&
                                      !string.Equals(hubPolicyHash, localAppliedHash, StringComparison.OrdinalIgnoreCase);
                bool hasCmds = statusOut == "Approved" && cmds != null && cmds.Count > 0;
                if (needPolicySync || hasCmds)
                {
                    DispatchAgentBackgroundWork(hubUrl, key, devId, needPolicySync, hasCmds ? cmds : null);
                }

                // Automatic LAN Self-Update when Server runs a strictly higher version & AutoUpdateFromServer is active
                if (statusOut == "Approved" && !_portable && FleetCrypto.IsNewerVersion(_fleetServerVersion, BuildVersion.Short))
                {
                    TryRunBackgroundServerSelfUpdate(false);
                }

                return stateChanged;
            }
            catch { return false; }
            finally { Interlocked.Exchange(ref _fleetAgentBusy, 0); }
        }

        // V13-M8: Prevent a delayed first policy sync (after transient FetchSharedPolicy failure) from clobbering an explicit Admin mode command
        private void MarkHubInitialDefaultModeAppliedInternal()
        {
            _gate.Wait();
            try
            {
                if (_uninstalled || _disposed) return;
                Dictionary<string, object> cur = LoadSecurityConfig();
                if (!GetBool(cur, "HubInitialDefaultModeApplied", false))
                {
                    cur["HubInitialDefaultModeApplied"] = true;
                    SaveSecurityConfig(cur);
                }
            }
            finally { _gate.Release(); }
        }

        public bool ExecuteAgentHubCommandForTest(string hubUrl, string key, string devId, FleetCommandItem item)
        {
            return ExecuteAgentHubCommand(hubUrl, key, devId, item);
        }

        public void UpsertCoordinatorSelfForTest()
        {
            FleetHubServer hub = null;
            lock (_fleetLock) { hub = _fleetHub; }
            if (hub != null) hub.UpsertCoordinatorSelf(BuildSelfFleetRecord(LoadSecurityConfig()));
        }

        private bool ExecuteAgentHubCommand(string hubUrl, string key, string devId, FleetCommandItem item)
        {
            if (_uninstalled || _disposed || item == null || string.IsNullOrEmpty(item.Cmd)) return false;
            string cmd = item.Cmd.Trim().ToUpperInvariant();
            string pcDisp = Environment.MachineName;
            Dictionary<string, object> cfg = LoadSecurityConfig();
            string alias = GetStr(cfg, "PcAlias", "");
            if (!string.IsNullOrEmpty(alias)) pcDisp = alias + " (" + Environment.MachineName + ")";

            if (cmd == "LOCK_FULL")
            {
                ApplyPreset("Full");
                MarkHubInitialDefaultModeAppliedInternal();
                WriteLog("AGENT", "Perintah Hub: Mode Ketat diaktifkan");
                return true;
            }
            if (cmd == "LOCK_SAFE")
            {
                ApplyPreset("Safe");
                MarkHubInitialDefaultModeAppliedInternal();
                WriteLog("AGENT", "Perintah Hub: Mode Kantor / Ujian diaktifkan");
                return true;
            }
            if (cmd == "LOCK_RO")
            {
                ApplyPreset("ReadOnly");
                MarkHubInitialDefaultModeAppliedInternal();
                WriteLog("AGENT", "Perintah Hub: Mode Tempat Print diaktifkan");
                return true;
            }
            if (cmd == "TIMED_UNLOCK")
            {
                int mins = 15;
                int.TryParse(item.Arg1, out mins);
                if (mins < 1 || mins > 240) mins = 15;
                StartTimedUnlock(mins);
                WriteLog("AGENT", string.Format("Perintah Hub: Buka sementara {0} menit", mins));
                return true;
            }
            if (cmd == "UNLOCK_ALL")
            {
                UnlockAll();
                MarkHubInitialDefaultModeAppliedInternal();
                WriteLog("AGENT", "Perintah Hub: Semua kunci USB dibuka");
                return true;
            }
            if (cmd == "SCREEN_MSG")
            {
                ShowAdminBroadcastWithReply(pcDisp, item.Arg1, string.Empty, "PENGUMUMAN");
                WriteLog("TG_MSG", "Pesan Admin (Hub) ditampilkan di layar: " + item.Arg1);
                return true;
            }
            if (cmd == "LOCK_WS")
            {
                bool lockedWs = false;
                try { lockedWs = NativeWin32.LockActiveUserWorkstationSmart(); } catch { }
                WriteLog("AGENT", "Perintah Hub: Layar Windows dikunci (Win+L)");
                if (!string.IsNullOrEmpty(item.ReplyChatId))
                {
                    string html = string.Format("<b>Layar Dikunci (Win+L)</b> · <code>{0}</code> (<code>{1}</code>)",
                        EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId));
                    FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, lockedWs, html, null, false);
                }
                return true;
            }
            if (cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC" || cmd == "CANCEL_POWER")
            {
                string actName = cmd == "CANCEL_POWER" ? "Cancel" : (cmd == "RESTART_PC" ? "Restart" : "Shutdown");
                int delaySecs = 30;
                if (cmd == "CANCEL_POWER")
                {
                    delaySecs = 0;
                }
                else if (!string.IsNullOrWhiteSpace(item.Arg1))
                {
                    int parsedDelay;
                    if (int.TryParse(item.Arg1.Trim(), out parsedDelay))
                    {
                        if (parsedDelay < 0) parsedDelay = 0;
                        if (parsedDelay > 300) parsedDelay = 300;
                        delaySecs = parsedDelay;
                    }
                }
                string pwrErr;
                string pwrCustomMsg = cmd == "CANCEL_POWER" ? string.Empty : (item.Arg2 ?? string.Empty);
                bool immediateShutdown = (cmd != "CANCEL_POWER" && delaySecs <= 4);
                bool pwrOk = ExecuteSystemPowerActionCore(actName, delaySecs, "POWER_CMD", "Perintah Admin Server", pwrCustomMsg, -1, immediateShutdown, out pwrErr);
                if (!string.IsNullOrEmpty(item.ReplyChatId))
                {
                    string titleHtml = cmd == "CANCEL_POWER"
                        ? "Batal Shutdown/Restart"
                        : (cmd == "RESTART_PC" ? "Restart PC" : "Matikan PC");
                    string stLine = pwrOk
                        ? (cmd == "CANCEL_POWER" ? "Berhasil dibatalkan" : (delaySecs <= 0 ? "Langsung dijalankan" : string.Format("Mulai dalam {0} detik", delaySecs)))
                        : ("Gagal: " + (string.IsNullOrEmpty(pwrErr) ? "tidak diketahui" : pwrErr));
                    string html = string.Format("<b>{0}</b> · <code>{1}</code> (<code>{2}</code>)\n{3}",
                        EscapeTelegramHtml(titleHtml), EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId), EscapeTelegramHtml(stLine));
                    FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, pwrOk, html, null, false);
                }
                if (immediateShutdown && pwrOk)
                {
                    try { NotifyServerGoingOffline("shutdown"); } catch { }
                    return false; // Skip WakeAgentHeartbeatImmediately so 'shutdown' offline marker is not erased right before power-off
                }
                return true;
            }
            if (cmd == "SCREENSHOT")
            {
                string shot = IntrusionCaptureHelper.CaptureDesktopPng(_logDir, "HUB_SCREEN");
                string cap;
                if (!string.IsNullOrEmpty(shot))
                {
                    cap = string.Format("<b>Foto Layar</b> · <code>{0}</code> (<code>{1}</code>)\n{2} · {3}",
                        EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId), EscapeTelegramHtml(NativeWin32.GetActiveInteractiveUserName()), DateTime.Now.ToString("HH:mm:ss"));
                }
                else
                {
                    string errReason = IntrusionCaptureHelper.LastCaptureError;
                    if (string.IsNullOrEmpty(errReason)) errReason = "Layar terkunci atau belum login.";
                    WriteLog("CAPTURE_ERR", "Foto layar Klien gagal: " + errReason);
                    cap = string.Format("<b>Layar Tidak Aktif</b> · <code>{0}</code> (<code>{1}</code>)\n{2}",
                        EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId), EscapeTelegramHtml(errReason));
                }
                FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, !string.IsNullOrEmpty(shot), cap, shot, false);
                return false;
            }
            if (cmd == "WEBCAM")
            {
                string cam = IntrusionCaptureHelper.CaptureWebcamPng(_logDir, "HUB_CAM");
                string cap = !string.IsNullOrEmpty(cam)
                    ? string.Format("<b>Foto Webcam</b> · <code>{0}</code> (<code>{1}</code>) · {2}",
                        EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId), DateTime.Now.ToString("HH:mm:ss"))
                    : string.Format("<b>Webcam Tidak Tersedia</b> · <code>{0}</code> (<code>{1}</code>)\nKamera tidak terdeteksi atau izin kamera mati.", EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId));
                FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, !string.IsNullOrEmpty(cam), cap, cam, true);
                return false;
            }
            if (cmd == "GET_OTP")
            {
                string pin6 = GetCurrentServerTempPin();
                int remS;
                GetServerTempPinSlotAndRemainingSeconds(DateTime.UtcNow, out remS);
                string html = string.Format(
                    "<b>PIN Sementara</b> · <code>{0}</code> (<code>{1}</code>)\nKode: <code>{2}</code> · Sisa <code>{3:00}:{4:00}</code>\nSekali pakai · buka USB 15 menit.",
                    EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId), EscapeTelegramHtml(pin6), remS / 60, remS % 60);
                FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, true, html, null, false);
                return false;
            }
            if (cmd == "GET_INFO")
            {
                DashboardState ds = GetDashboardData();
                StringBuilder sb = new StringBuilder();
                sb.AppendFormat("<b>Daftar USB &amp; Log</b> · <code>{0}</code> (<code>{1}</code>)\n\n",
                    EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId));
                sb.AppendFormat("<b>USB ({0})</b>\n", ds.Connected.Count);
                if (ds.Connected.Count == 0)
                {
                    sb.Append("Tidak ada USB terhubung.\n");
                }
                else
                {
                    for (int k = 0; k < Math.Min(6, ds.Connected.Count); k++)
                    {
                        ConnectedUsbItem ci = ds.Connected[k];
                        string stLbl = ci.Blacklisted ? "Blacklist" : (ci.Whitelisted ? "Whitelist" : (ci.Protected ? "Dilindungi" : (ci.Active ? "Aktif" : "Mati")));
                        sb.AppendFormat("{0}. {1} · {2}\n", k + 1, EscapeTelegramHtml(ci.Name), stLbl);
                    }
                }
                sb.Append("\n<b>Log Terbaru</b>\n");
                if (ds.LogEntries.Count == 0)
                {
                    sb.Append("<i>Belum ada log.</i>");
                }
                else
                {
                    for (int k = 0; k < Math.Min(5, ds.LogEntries.Count); k++)
                    {
                        LogEntryItem le = ds.LogEntries[k];
                        string m = (le.Message ?? "").Length > 54 ? (le.Message.Substring(0, 51) + "...") : (le.Message ?? "");
                        sb.AppendFormat("<code>{0}</code> [{1}] {2}\n", EscapeTelegramHtml(le.Time), EscapeTelegramHtml(le.Badge), EscapeTelegramHtml(m));
                    }
                }
                FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, true, sb.ToString().TrimEnd(), null, false);
                return false;
            }
            if (cmd == "APPROVE_WL_REQ")
            {
                string lbl, entryJson;
                if (ApproveWhitelistFromCallback(item.Arg1, out lbl, out entryJson))
                {
                    string html = string.Format("<b>Masuk Whitelist</b> · <code>{0}</code> (<code>{1}</code>)\n<code>{2}</code>",
                        EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId), EscapeTelegramHtml(lbl));
                    bool policyRejected;
                    bool ackOk = FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, true, html, null, false, entryJson, out policyRejected);
                    // V21-H8: If Hub rejected policy sync (or network failed), clear HubPolicyAppliedHash so next heartbeat immediately reconciles back to Hub's authoritative client_policy.json!
                    if (!ackOk || policyRejected)
                    {
                        ResetAgentPolicyHashForReconcileInternal();
                    }
                    return ackOk && !policyRejected;
                }
                string failHtml = string.Format("<b>Whitelist Gagal</b> · <code>{0}</code> (<code>{1}</code>)\nPermintaan kedaluwarsa atau sudah diproses.",
                    EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId));
                FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, false, failHtml, null, false);
                return false;
            }
            if (cmd == "APPROVE_BL_REQ")
            {
                string lbl, entryJson;
                if (ApproveBlacklistFromCallback(item.Arg1, out lbl, out entryJson))
                {
                    string html = string.Format("<b>Masuk Blacklist</b> · <code>{0}</code> (<code>{1}</code>)\n<code>{2}</code>",
                        EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId), EscapeTelegramHtml(lbl));
                    bool policyRejected;
                    bool ackOk = FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, true, html, null, false, entryJson, out policyRejected);
                    if (!ackOk || policyRejected)
                    {
                        ResetAgentPolicyHashForReconcileInternal();
                    }
                    return ackOk && !policyRejected;
                }
                string failHtml = string.Format("<b>Blacklist Gagal</b> · <code>{0}</code> (<code>{1}</code>)\nPermintaan kedaluwarsa atau sudah diproses.",
                    EscapeTelegramHtml(pcDisp), EscapeTelegramHtml(devId));
                FleetAgentClient.SendCommandResult(hubUrl, key, devId, item.CmdId, cmd, item.ReplyChatId, false, failHtml, null, false);
                return false;
            }
            if (cmd == "UPDATE_CLIENT")
            {
                if (FleetCrypto.IsNewerVersion(_fleetServerVersion, BuildVersion.Short))
                {
                    WriteLog("UPDATE", "Perintah pembaruan dari Server diterima -> mengunduh " + _fleetServerVersion);
                    TryRunBackgroundServerSelfUpdate(true);
                    return true;
                }
                WriteLog("UPDATE", "Perintah pembaruan diabaikan: versi PC ini (" + BuildVersion.Short + ") sudah terbaru");
                return false;
            }
            return false;
        }

        private void ResetAgentPolicyHashForReconcileInternal()
        {
            if (_uninstalled || _disposed) return;
            _gate.Wait();
            try
            {
                bool readErr;
                Dictionary<string, object> latest = LoadSecurityConfig(out readErr);
                if (readErr) return;
                BackfillLegacyServerSourceOnSyncedAgentLocked(latest);
                latest["HubPolicyAppliedHash"] = string.Empty;
                SaveSecurityConfig(latest);
            }
            catch { }
            finally { _gate.Release(); }
        }


        public void CheckCoordinatorOfflineAlertsPass()
        {
            if (_portable) return;
            CheckCoordinatorOfflineAlertsCore(FleetCrypto.NowUnix(), 180, false);
        }

        public void CheckCoordinatorOfflineAlertsForTest(long nowUnix, int thresholdSec)
        {
            CheckCoordinatorOfflineAlertsCore(nowUnix, thresholdSec, true);
        }

        private void CheckCoordinatorOfflineAlertsCore(long nowUnix, int thresholdSec, bool bypassThrottle)
        {
            if (Interlocked.CompareExchange(ref _offlineWatchdogBusy, 1, 0) != 0) return;
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Coordinator") return;

                FleetHubServer hub = null;
                lock (_fleetLock) { hub = _fleetHub; }
                if (hub == null) return;

                DateTime nowUtc = DateTime.UtcNow;
                long nowMono = NowMonoMs();
                if (!bypassThrottle)
                {
                    // Detect Server PC sleep/hibernate wake gap (>60s jump between watchdog ticks) and grant 45s grace before declaring clients offline
                    if ((_lastOfflineWatchdogWallUtc != DateTime.MinValue && (nowUtc - _lastOfflineWatchdogWallUtc).TotalSeconds > 60.0) ||
                        (_lastOfflineWatchdogMs > 0L && (nowMono - _lastOfflineWatchdogMs) > 60000L))
                    {
                        hub.ExtendStartupGrace(45);
                    }
                    _lastOfflineWatchdogWallUtc = nowUtc;
                    if (_lastOfflineWatchdogMs > 0L && (nowMono - _lastOfflineWatchdogMs) < 10000L) return;
                    _lastOfflineWatchdogMs = nowMono;
                }

                bool offlineAlertOn = GetBool(cfg, "OfflineAlertEnabled", true);
                bool notifyEnabled = GetBool(cfg, "NotifyEnabled", false);
                string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
                string chatId = GetStr(cfg, "TelegramChatId", "").Trim();
                string admIdsOff = GetStr(cfg, "TelegramAdminIds", "").Trim();
                List<string> offTargets = ResolveOutboundTelegramTargetChats(chatId, admIdsOff);
                bool canTelegram = offlineAlertOn && notifyEnabled && !string.IsNullOrEmpty(token) && offTargets.Count > 0;

                List<FleetNodeRecord> newlyOff;
                List<FleetNodeRecord> newlyRec;
                // V21-H8: Periodically reap expired (>180s) APPROVE_WL_REQ / APPROVE_BL_REQ commands for offline Agents & release their pending Hub slots
            hub.PruneExpiredQueuedApprovalCommands();
            hub.CheckOfflineAndRecoveredAlerts(nowUnix, thresholdSec, out newlyOff, out newlyRec);

                List<KeyValuePair<string, string>> tgOutbound = canTelegram ? new List<KeyValuePair<string, string>>() : null;
                List<FleetNodeRecord> tgUnexpectedOff = tgOutbound != null ? new List<FleetNodeRecord>() : null;

                for (int i = 0; i < newlyOff.Count; i++)
                {
                    FleetNodeRecord n = newlyOff[i];
                    string ipStr = string.IsNullOrEmpty(n.IpAddress) ? "-" : n.IpAddress;
                    bool isCleanPower = IsCleanOfflineReason(n.OfflineReason);
                    string causeText = string.Equals(n.OfflineReason, "shutdown", StringComparison.OrdinalIgnoreCase)
                        ? "PC dimatikan atau di-restart."
                        : (string.Equals(n.OfflineReason, "sleep", StringComparison.OrdinalIgnoreCase)
                            ? "PC masuk mode Sleep."
                            : "Tidak ada respons >3 menit.");
                    string titleShort = string.Equals(n.OfflineReason, "shutdown", StringComparison.OrdinalIgnoreCase)
                        ? "PC Klien Dimatikan"
                        : (string.Equals(n.OfflineReason, "sleep", StringComparison.OrdinalIgnoreCase)
                            ? "PC Klien Mode Sleep"
                            : "PC Klien Terputus");

                    WriteLog(isCleanPower ? "HUB" : "ALERT", string.Format("{0}: {1} [{2}] ({3})", titleShort, n.DisplayLabel, n.DeviceId, ipStr));

                    if (offlineAlertOn && newlyOff.Count <= 3)
                    {
                        RaiseDesktopFleetAlert(
                            "OFFLINE",
                            n,
                            titleShort,
                            string.Format("{0} [{1}] ({2}): {3}", n.DisplayLabel, n.DeviceId, ipStr, causeText),
                            !isCleanPower);
                    }

                    // v4.3.8 Anti-Spam: Never spam Telegram on clean normal Shutdown or Sleep; only unexpected outages alert Telegram!
                    if (tgUnexpectedOff != null && !isCleanPower)
                    {
                        tgUnexpectedOff.Add(n);
                    }
                }
                if (newlyOff.Count > 3 && offlineAlertOn)
                {
                    bool allCleanBatch = true;
                    for (int ck = 0; ck < newlyOff.Count; ck++)
                    {
                        if (!IsCleanOfflineReason(newlyOff[ck].OfflineReason))
                        {
                            allCleanBatch = false;
                            break;
                        }
                    }
                    RaiseDesktopFleetAlert("OFFLINE", newlyOff[0],
                        allCleanBatch ? "Beberapa PC Klien Dimatikan / Tidur" : "Beberapa PC Klien Offline",
                        allCleanBatch
                            ? string.Format("{0} PC Klien dimatikan atau masuk Sleep.", newlyOff.Count)
                            : string.Format("{0} PC Klien terputus bersamaan (cek jaringan/listrik).", newlyOff.Count),
                        !allCleanBatch);
                }

                if (tgOutbound != null && tgUnexpectedOff != null && tgUnexpectedOff.Count > 0)
                {
                    if (tgUnexpectedOff.Count <= 3)
                    {
                        for (int ui = 0; ui < tgUnexpectedOff.Count; ui++)
                        {
                            FleetNodeRecord n = tgUnexpectedOff[ui];
                            string grp = string.IsNullOrEmpty(n.GroupName) ? "-" : n.GroupName;
                            string ipStr = string.IsNullOrEmpty(n.IpAddress) ? "-" : n.IpAddress;
                            string html = string.Format(
                                "<b>PC Terputus dari Server</b> · <code>{0}</code> (<code>{1}</code>)\n" +
                                "Grup: <code>{2}</code> · IP: <code>{3}</code>\n" +
                                "Tidak ada respons >3 menit.",
                                EscapeTelegramHtml(n.DisplayLabel),
                                EscapeTelegramHtml(n.DeviceId),
                                EscapeTelegramHtml(grp),
                                EscapeTelegramHtml(ipStr));
                            string mk = WrapInlineRows(new List<string> {
                                MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + n.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"))
                            });
                            tgOutbound.Add(new KeyValuePair<string, string>(html, mk));
                        }
                    }
                    else
                    {
                        StringBuilder sbOff = new StringBuilder();
                        sbOff.AppendFormat("<b>{0} PC Klien Terputus</b>\n\n", tgUnexpectedOff.Count);
                        int lim = Math.Min(15, tgUnexpectedOff.Count);
                        for (int k = 0; k < lim; k++)
                        {
                            FleetNodeRecord n = tgUnexpectedOff[k];
                            sbOff.AppendFormat("• <code>{0}</code> [<code>{1}</code>] · {2}\n",
                                EscapeTelegramHtml(n.DisplayLabel), EscapeTelegramHtml(n.DeviceId),
                                EscapeTelegramHtml(string.IsNullOrEmpty(n.GroupName) ? "-" : n.GroupName));
                        }
                        if (tgUnexpectedOff.Count > lim) sbOff.AppendFormat("<i>...dan {0} PC lainnya.</i>", tgUnexpectedOff.Count - lim);
                        string mkBatch = WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) });
                        tgOutbound.Add(new KeyValuePair<string, string>(sbOff.ToString().TrimEnd(), mkBatch));
                    }
                }

                // v4.3.8 Anti-Spam: Log & notify Desktop when clients recover online, but NEVER spam Telegram with routine "PC Online" on normal boot/wake!
                // Abnormal boot (Safe Mode / Watchdog) alerts Telegram directly via CheckBootAndMarkGuardHeartbeatRunning.
                for (int i = 0; i < newlyRec.Count; i++)
                {
                    FleetNodeRecord n = newlyRec[i];
                    string ipStr = string.IsNullOrEmpty(n.IpAddress) ? "-" : n.IpAddress;
                    WriteLog("HUB", string.Format("PC Klien kembali online: {0} [{1}] ({2})", n.DisplayLabel, n.DeviceId, ipStr));

                    if (offlineAlertOn && newlyRec.Count <= 3)
                    {
                        RaiseDesktopFleetAlert(
                            "RECOVERED",
                            n,
                            "PC Klien Kembali Online",
                            string.Format("{0} [{1}] ({2}) terhubung kembali ke Server LAN.", n.DisplayLabel, n.DeviceId, ipStr),
                            false);
                    }
                }
                if (newlyRec.Count > 3 && offlineAlertOn)
                {
                    RaiseDesktopFleetAlert("RECOVERED", newlyRec[0], "Beberapa PC Klien Kembali Online",
                        string.Format("{0} PC Klien kembali terhubung ke Server LAN.", newlyRec.Count), false);
                }

                if (tgOutbound != null && tgOutbound.Count > 0)
                {
                    List<KeyValuePair<string, string>> batchRef = tgOutbound;
                    string tokRef = token;
                    List<string> targetsRef = offTargets;
                    if (bypassThrottle)
                    {
                        for (int bi = 0; bi < batchRef.Count; bi++)
                        {
                            for (int ti = 0; ti < targetsRef.Count; ti++)
                            {
                                SendTelegramHtmlSimple(tokRef, targetsRef[ti], batchRef[bi].Key, batchRef[bi].Value);
                            }
                        }
                    }
                    else
                    {
                        // V13-M13 / V14-M13: Serialized single-worker async queue with live token/role/Hub re-check before each Telegram send
                        lock (_offlineAlertQueueLock)
                        {
                            for (int bi = 0; bi < batchRef.Count; bi++)
                            {
                                while (_offlineAlertQueue.Count >= 32) _offlineAlertQueue.Dequeue();
                                _offlineAlertQueue.Enqueue(batchRef[bi]);
                            }
                        }
                        StartOfflineAlertQueueDrainIfIdle();
                    }
                }
            }
            catch { }
            finally { Interlocked.Exchange(ref _offlineWatchdogBusy, 0); }
        }

        internal static bool IsCleanOfflineReason(string offlineReason)
        {
            return string.Equals(offlineReason, "shutdown", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(offlineReason, "sleep", StringComparison.OrdinalIgnoreCase);
        }

        private void StartOfflineAlertQueueDrainIfIdle()
        {
            if (Interlocked.CompareExchange(ref _offlineAlertSenderBusy, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    while (!_disposed && !_uninstalled)
                    {
                        KeyValuePair<string, string> nextMsg;
                        bool hasItem = false;
                        lock (_offlineAlertQueueLock)
                        {
                            if (_offlineAlertQueue.Count > 0)
                            {
                                nextMsg = _offlineAlertQueue.Dequeue();
                                hasItem = true;
                            }
                            else
                            {
                                nextMsg = new KeyValuePair<string, string>(null, null);
                            }
                        }
                        if (!hasItem) break;

                        // Re-verify live Coordinator role, Hub ownership, and current Telegram credentials before sending each queued message
                        FleetHubServer liveHub = null;
                        lock (_fleetLock) { liveHub = _fleetHub; }
                        if (liveHub == null || !liveHub.IsRunning)
                        {
                            lock (_offlineAlertQueueLock) { _offlineAlertQueue.Clear(); }
                            break;
                        }
                        Dictionary<string, object> liveCfg = LoadSecurityConfig();
                        if (NormalizeFleetRole(GetStr(liveCfg, "FleetRole", "Standalone")) != "Coordinator" ||
                            !GetBool(liveCfg, "OfflineAlertEnabled", true) ||
                            !GetBool(liveCfg, "NotifyEnabled", false))
                        {
                            lock (_offlineAlertQueueLock) { _offlineAlertQueue.Clear(); }
                            break;
                        }
                        string liveTok = NormalizeTelegramBotToken(GetStr(liveCfg, "TelegramBotToken", ""));
                        List<string> liveTargets = ResolveOutboundTelegramTargetChats(
                            GetStr(liveCfg, "TelegramChatId", "").Trim(),
                            GetStr(liveCfg, "TelegramAdminIds", "").Trim());
                        if (string.IsNullOrEmpty(liveTok) || liveTargets.Count == 0)
                        {
                            lock (_offlineAlertQueueLock) { _offlineAlertQueue.Clear(); }
                            break;
                        }
                        for (int ti = 0; ti < liveTargets.Count; ti++)
                        {
                            try { SendTelegramHtmlSimple(liveTok, liveTargets[ti], nextMsg.Key, nextMsg.Value); } catch { }
                        }
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _offlineAlertSenderBusy, 0);
                    bool moreQueued = false;
                    lock (_offlineAlertQueueLock) { moreQueued = _offlineAlertQueue.Count > 0; }
                    if (moreQueued && !_disposed && !_uninstalled)
                    {
                        StartOfflineAlertQueueDrainIfIdle();
                    }
                }
            });
        }

    }
}
