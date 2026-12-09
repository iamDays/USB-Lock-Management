// Engine/UsbEngine.Core.cs - UsbEngine Core Fields, Registry/Service, Config/PIN, System Lock & Windows Service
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
    // ========================================================================
    // 2. PURE NATIVE C# USB ENGINE v3.0
    // ========================================================================

    internal sealed partial class UsbEngine : IDisposable
    {
        public const string AppVersion = BuildVersion.Short;
        public const string AppTitleStr = BuildVersion.AppTitle;
        public const string WindowsServiceName = "DaysprojectUSBLockService";
        public const string WindowsServiceDisplayName = "USB Lock Management Service";
        public const string GuardTaskName = "DaysprojectUSBLockGuard";
        public const string GuardStopEventNameLegacy = @"Global\DaysprojectUSBLockGuardStop";
        public const string GuiActiveMutexNameLegacy = @"Global\DaysprojectUSBLockGuiActive";
        public static string GuardStopEventName
        {
            get { return @"Global\DaysprojectUSBLockGuardStop_" + NativeWin32.GetOrCreateAdminBootIpcToken(); }
        }
        public static string GuiActiveMutexName
        {
            get { return @"Global\DaysprojectUSBLockGuiActive_" + NativeWin32.GetOrCreateAdminBootIpcToken(); }
        }
        public static string GuardInstanceMutexName
        {
            get { return @"Global\DaysprojectUSBLockGuardInstance_v4_" + NativeWin32.GetOrCreateAdminBootIpcToken(); }
        }

        private static readonly string[] PcieSdReaderServices = new string[] {
            "RtsPer", "RtsP2Stor", "bhtsddr", "o2sd", "JMCR", "risdpcie"
        };

        private static readonly string[] ManagedServices = new string[] {
            "USBSTOR", "UASPStor", "sdstor", "cdrom",
            "RtsPer", "RtsP2Stor", "bhtsddr", "o2sd", "JMCR", "risdpcie",
            "RNDISMP", "RNDISMP6", "UsbNcm", "usbrndis6", "usb_rndisx", "usb8023", "usb80236",
            "qcusbnet", "qcwwan", "ew_jucdcncm", "zteusbnet",
            "Netaapl", "Netaapl64", "wmbclass", "usb_cdc_eem",
            "rtwlanu", "RtlWlanu", "athurx", "netr28ux",
            "WpdUpFltr", "WPDBusEnum", "BthPan"
        };

        private static readonly Regex RxPhoneVid = new Regex(
            @"^USB\\VID_(2717|04E8|18D1|05AC|22D9|2D95|12D1|2A70|1BBB|2916|0E8D|1004|0FCE|0BB4|04DD|2A45|1782|19D2|17EF|1EBF|2A96|1B8E|05C6|0421|0B05|2340|2C7C|22B8|0489|2AE5|1D6B|0525|1199|1BC7|2CB7|1519)",
            RegexOptions.IgnoreCase);

        private static readonly Regex RxWiredEthDockVid = new Regex(
            @"^USB\\VID_(0BDA|0B95|17E9|0424|045E|413C|03F0|050D|291A|2109|13B1|077B|2001|0557|0846|2357|0FE6)",
            RegexOptions.IgnoreCase);

        // V19-H14: Strict wired-only USB Ethernet chipset/dock VIDs (excludes multi-product MiFi/LTE vendors 2357/2001/0846/045E/2109)
        private static readonly Regex RxPureWiredEthVid = new Regex(
            @"^USB\\VID_(0BDA|0B95|17E9|0424|413C|03F0|050D|291A|13B1|077B|0557|0FE6)",
            RegexOptions.IgnoreCase);

        private static readonly Regex RxPcOemSharedVid = new Regex(
            @"^USB\\VID_(17EF|0B05|05AC|0489)",
            RegexOptions.IgnoreCase);

        private static readonly Regex RxPhoneName = new Regex(
            @"MTP|PTP|ADB|Fastboot|Android|iPhone|iPad|Apple Mobile|Galaxy|Pixel|Xiaomi|OPPO|Vivo|Realme|Huawei|OnePlus|itel|Tecno|Infinix|ZTE|Nubia|Coolpad|Micromax|Lava|Blackview|Umidigi|Cubot|Oukitel|Ulefone|Wiko|Alcatel|Meizu|Honor|Poco|Redmi|iQOO|Nothing|Quectel|Sierra|Telit|Fibocom|Qualcomm|MediaTek|Netchip|QMI|MBIM",
            RegexOptions.IgnoreCase);

        private static readonly Regex RxWifiName = new Regex(
            @"Wireless|Wi-Fi|WiFi|WLAN|802\.11",
            RegexOptions.IgnoreCase);

        private static readonly Regex RxUserSid = new Regex(
            @"^S-1-(?:5-21|12-1)-\d+-\d+-\d+-\d+$",
            RegexOptions.IgnoreCase);

        private const string RegRestrictionsPath       = @"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
        private const string RegStoragePolPath         = @"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";
        private const string RegAppSecPath             = @"SOFTWARE\Daysproject\USBLock";
        private const string RegUserSysPolPath         = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
        private const string RegUserWinSysPolPath      = @"Software\Policies\Microsoft\Windows\System";
        private const string RegUserExplorerPolPath    = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
        private const string RegMachineExplorerPolPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
        private const string RegIfeoDiskPartPath       = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\diskpart.exe";
        private const string RegUninstallPath          = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DaysprojectUSBLock";
        private const string RegMmcDevMgmtPath         = @"Software\Policies\Microsoft\MMC\{74246bfc-4c96-11d0-abef-0020af6b0b7a}";
        internal const string RegMmcDevMgmtExtPath     = @"Software\Policies\Microsoft\MMC\{90087284-d6d6-11d0-8353-00a0c90640bf}";
        private const string ConfigCipherSecret        = "Daysproject.USBLock.v3.ConfigKey!2026";
        private const string RecoveryAlphabet          = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

        private readonly string _exeDir;
        private readonly bool _portable;
        private volatile string _lastPowerActionForTest = string.Empty;
        public string LastPowerActionForTest { get { return _lastPowerActionForTest; } }
        private volatile string _lastPowerMessageForTest = string.Empty;
        public string LastPowerMessageForTest { get { return _lastPowerMessageForTest; } }
        private volatile string _lastWolMacForTest = string.Empty;
        public string LastWolMacForTest { get { return _lastWolMacForTest; } }
        private int _lastWolBulkCountForTest;
        public int LastWolBulkCountForTest { get { return _lastWolBulkCountForTest; } }
        private int _pendingSleepGen;
        private int _hasPendingSleep;
        private readonly object _powerActionLock = new object();
        private readonly HashSet<string> _syncedUserSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly object _jsonFileLock = new object();
        private readonly object _quarIndexLock = new object();
        private long _antiUnplugSuspendUntilUtcTicks;
        private readonly Dictionary<string, int> _antiUnplugMissCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _currentlyMissingPeripherals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, PendingTgPowerConfirm> _pendingTgPowerConfirms = new Dictionary<string, PendingTgPowerConfirm>(StringComparer.OrdinalIgnoreCase);
        private sealed class PendingTgPowerConfirm
        {
            public string Action;
            public string Target;
            public bool IsGroupOnly;
            public bool IsStandaloneLocal;
            public int DelaySecs;
            public string Message;
            public string ChatId;
            public DateTime ExpiresUtc;
        }
        private readonly Dictionary<string, PendingTgInputPrompt> _pendingTgInputs = new Dictionary<string, PendingTgInputPrompt>(StringComparer.OrdinalIgnoreCase);
        private sealed class PendingTgInputPrompt
        {
            public string Mode;
            public string Target;
            public DateTime ExpiresUtc;
        }

        private static string BuildPendingTgInputKey(string chatId, string fromId)
        {
            return (chatId ?? string.Empty).Trim() + ":" + (fromId ?? string.Empty).Trim();
        }

        internal void SetTelegramPendingInput(string chatId, string fromId, string mode, string target, int ttlSeconds)
        {
            string key = BuildPendingTgInputKey(chatId, fromId);
            int ttl = ttlSeconds >= 10 ? ttlSeconds : 120;
            lock (_tgCacheLock)
            {
                List<string> exp = new List<string>();
                foreach (KeyValuePair<string, PendingTgInputPrompt> kv in _pendingTgInputs)
                {
                    if (kv.Value == null || kv.Value.ExpiresUtc <= DateTime.UtcNow) exp.Add(kv.Key);
                }
                for (int i = 0; i < exp.Count; i++) _pendingTgInputs.Remove(exp[i]);
                if (_pendingTgInputs.Count >= 64) _pendingTgInputs.Clear();
                _pendingTgInputs[key] = new PendingTgInputPrompt
                {
                    Mode = (mode ?? string.Empty).Trim().ToUpperInvariant(),
                    Target = (target ?? string.Empty).Trim(),
                    ExpiresUtc = DateTime.UtcNow.AddSeconds(ttl)
                };
            }
        }

        internal bool TryConsumeTelegramPendingInput(string chatId, string fromId, out string modeOut, out string targetOut)
        {
            modeOut = string.Empty;
            targetOut = string.Empty;
            string key = BuildPendingTgInputKey(chatId, fromId);
            lock (_tgCacheLock)
            {
                PendingTgInputPrompt p;
                if (_pendingTgInputs.TryGetValue(key, out p))
                {
                    _pendingTgInputs.Remove(key);
                    if (p != null && p.ExpiresUtc > DateTime.UtcNow)
                    {
                        modeOut = p.Mode ?? string.Empty;
                        targetOut = p.Target ?? string.Empty;
                        return !string.IsNullOrEmpty(modeOut);
                    }
                }
            }
            return false;
        }

        internal bool HasTelegramPendingInput(string chatId, string fromId, out bool isMutatingOut)
        {
            isMutatingOut = false;
            string key = BuildPendingTgInputKey(chatId, fromId);
            lock (_tgCacheLock)
            {
                PendingTgInputPrompt p;
                if (_pendingTgInputs.TryGetValue(key, out p))
                {
                    if (p != null && p.ExpiresUtc > DateTime.UtcNow && !string.IsNullOrEmpty(p.Mode))
                    {
                        isMutatingOut = !string.Equals(p.Mode, "SEARCH", StringComparison.OrdinalIgnoreCase);
                        return true;
                    }
                    _pendingTgInputs.Remove(key);
                }
            }
            return false;
        }

        internal void ClearTelegramPendingInput(string chatId, string fromId)
        {
            string key = BuildPendingTgInputKey(chatId, fromId);
            lock (_tgCacheLock)
            {
                _pendingTgInputs.Remove(key);
            }
        }

        private void ClearPendingStandalonePowerConfirmsForChat(string chatId)
        {
            if (string.IsNullOrEmpty(chatId)) return;
            lock (_tgCacheLock)
            {
                List<string> rm = new List<string>();
                foreach (KeyValuePair<string, PendingTgPowerConfirm> kv in _pendingTgPowerConfirms)
                {
                    if (kv.Value == null || kv.Value.ExpiresUtc <= DateTime.UtcNow ||
                        (kv.Value.IsStandaloneLocal && string.Equals(kv.Value.ChatId, chatId, StringComparison.OrdinalIgnoreCase)))
                    {
                        rm.Add(kv.Key);
                    }
                }
                for (int i = 0; i < rm.Count; i++) _pendingTgPowerConfirms.Remove(rm[i]);
            }
        }
        private string _cachedLanMac = string.Empty;
        private DateTime _cachedLanMacUtc = DateTime.MinValue;
        private volatile bool _wolWinPrepAttempted;
        private readonly string _dataDir;
        private readonly string _configDir;
        private readonly string _logDir;
        private readonly string _quarantineDir;
        private readonly string _quarantineIndexFile;
        private readonly string _historyFile;
        private readonly string _backupFile;
        private readonly string _securityFile;
        private readonly string _whitelistFile;
        private readonly string _blacklistFile;
        private readonly string _policyMapFile;
        private readonly string _fleetRegistryFile;
        private readonly string _clientPolicyFile;
        private readonly string _logFile;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();
        private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
        private readonly Dictionary<string, DateTime> _alertCooldown = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _presentHistoryKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool _usbHistoryBaselineSeeded;
        private readonly Dictionary<string, DateTime> _restoredBypassUntil = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private int _tgPollBusy;
        private long _tgLastUpdateIdMem;
        private string _tgLastUpdateIdToken = string.Empty;
        private volatile bool _tgMultiInstanceConflict;
        private long _tgNextAllowedPollMs;
        private static long _tgRateLimitUntilMs;
        private DateTime _tgLastSuccessPollUtc = DateTime.MinValue;
        private int _tgConflictStreak;
        private int _tgCleanPollStreak;
        private int _tgPollFailStreak;
        private volatile string _tgLastPollError = string.Empty;
        private volatile int _tgLastPollStatusCode;
        private readonly Random _tgJitterRng = new Random(unchecked(Environment.TickCount * 31 + (Environment.MachineName ?? "").GetHashCode()));
        private string _tgCommandsRegisteredToken = string.Empty;
        private readonly object _tgCacheLock = new object();
        private string _tgCandidateCacheToken = string.Empty;
        private readonly Dictionary<string, string> _tgKnownUserToChat = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private string _tgLastSeenChatId = string.Empty;
        private string _tgLastSeenLabel = string.Empty;
        private string _tgLastSeenFromId = string.Empty;
        private string _tgLastSeenFromLabel = string.Empty;
        private readonly Dictionary<string, long> _tgUnauthCbCooldown = new Dictionary<string, long>(StringComparer.Ordinal);
        private string _tgBotUsernameCached = string.Empty;
        private string _tgBotUsernameToken = string.Empty;
        private long _tgBotUsernameFailUntilMs;
        private volatile bool _tgPollHealthy;
        private int _tgLiveScrBusy;
        private long _tgLiveScrLastMs;
        private int _tgLiveCamBusy;
        private long _tgLiveCamLastMs;
        private sealed class QueuedAlertWorkItem
        {
            public bool TakeScreen;
            public bool TakeWebcam;
            public bool NotifyOn;
            public bool RemoteOn;
            public string Role;
            public string HubUrl;
            public string FleetKey;
            public string Token;
            public string Chat;
            public string AdminIds;
            public string Webhook;
            public string EnrollStatusSnap;
            public string Title;
            public string Detail;
            public bool IsViolation;
            public string ReplyMarkupJson;
        }
        private readonly object _alertWorkerLock = new object();
        private readonly Queue<QueuedAlertWorkItem> _alertWorkerQueue = new Queue<QueuedAlertWorkItem>();
        private int _alertWorkerBusy;
        private int _alertWorkerDropped;
        private long _lastOfflineWatchdogMs;
        private DateTime _lastOfflineWatchdogWallUtc = DateTime.MinValue;
        private int _offlineWatchdogBusy;
        private readonly object _offlineAlertQueueLock = new object();
        private readonly Queue<KeyValuePair<string, string>> _offlineAlertQueue = new Queue<KeyValuePair<string, string>>();
        private int _offlineAlertSenderBusy;
        private readonly object _fleetLock = new object();
        private readonly object _logLock = new object();
        private readonly object _agentWorkLock = new object();
        private FleetHubServer _fleetHub;
        private int _hubStartBusy;
        private long _hubStopEpoch;
        private long _hubLastSelfUpsertMs;
        private long _hubBindBackoffUntilMs;
        private int _hubBindFailStreak;
        private int _hubBindLastPort;
        private string _hubBindLastLoggedErr = string.Empty;
        private long _hubBindLastLogMs;
        private sealed class PendingHubApprovalEvent
        {
            public string ExpectedVidPid;
            public string ExpectedBaseHwId;
            public string ExpectedSerial;
            public bool ExpectedIsStorage;
            public DateTime ExpiresUtc;
        }
        private readonly object _pendingHubApprovalLock = new object();
        private readonly Dictionary<string, PendingHubApprovalEvent> _pendingHubApprovals = new Dictionary<string, PendingHubApprovalEvent>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _consumedHubApprovals = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _inFlightHubApprovalReqs = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly string _pendingHubApprovalsFile;

        private static long NowMonoMs()
        {
            return unchecked((long)NativeWin32.GetTickCount64());
        }
        private int _fleetAgentBusy;
        private int _fleetAgentFailStreak;
        private volatile bool _fleetAgentConnected;
        private volatile bool _fleetAgentForceReRequest;
        private long _fleetAgentLastHbAttemptTicks;
        private volatile bool _fleetAgentLastHbOk;
        private volatile string _fleetAgentLastHbErr = string.Empty;
        private volatile bool _uninstalled;
        private volatile bool _disposed;
        private static int _lastFirewallEnsuredPort;

        internal void MarkUninstalledForTest()
        {
            _uninstalled = true;
        }

        private void ThrowIfUninstalledInternal()
        {
            if (_uninstalled)
            {
                throw new InvalidOperationException("Aplikasi sudah dicopot dari sistem. Pasang ulang untuk mengaktifkan kembali kunci USB.");
            }
        }
        private volatile string _fleetServerVersion = string.Empty;
        private volatile string _fleetServerSha256 = string.Empty;
        private volatile string _cachedLiveMode = string.Empty;
        private volatile string _cachedLiveModeLabel = string.Empty;
        private volatile bool _cachedIntendedReadOnly;
        private long _cachedSecurityMtimeUtcTicks;
        private long _cachedSecurityFileLen = -1L;
        private long _cachedSecurityBakMtimeUtcTicks;
        private long _cachedSecurityBakFileLen = -1L;
        private long _cachedSecurityReadTickMs;
        private int _fastRoArrivalBusy;
        private int _fastRoPhase2Busy;
        private readonly object _usbStorCycleLock = new object();
        private readonly Dictionary<string, long> _lastUsbStorCycleMs = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _presentBlockedUsbRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool _blockedUsbBaselineSeeded;
        private string _cachedBootModeLabel = string.Empty;

        private void CaptureSecurityFileFingerprint(out long mt, out long len, out long bakMt, out long bakLen)
        {
            mt = 0L; len = -1L; bakMt = 0L; bakLen = -1L;
            if (string.IsNullOrEmpty(_securityFile)) return;
            try
            {
                FileInfo fi = new FileInfo(_securityFile);
                if (fi.Exists) { mt = fi.LastWriteTimeUtc.Ticks; len = fi.Length; }
            }
            catch { }
            try
            {
                FileInfo bfi = new FileInfo(_securityFile + ".bak");
                if (bfi.Exists) { bakMt = bfi.LastWriteTimeUtc.Ticks; bakLen = bfi.Length; }
            }
            catch { }
        }

        private void CommitSecurityFileFingerprint(long mt, long len, long bakMt, long bakLen, long readTickMs)
        {
            Interlocked.Exchange(ref _cachedSecurityMtimeUtcTicks, mt);
            Interlocked.Exchange(ref _cachedSecurityFileLen, len);
            Interlocked.Exchange(ref _cachedSecurityBakMtimeUtcTicks, bakMt);
            Interlocked.Exchange(ref _cachedSecurityBakFileLen, bakLen);
            Interlocked.Exchange(ref _cachedSecurityReadTickMs, readTickMs);
        }

        private void UpdateCachedIntendedReadOnlyFromConfig(Dictionary<string, object> cfg, bool captureFileMtime)
        {
            if (cfg != null)
            {
                _cachedIntendedReadOnly = string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) &&
                                          !GetBool(cfg, "TimedUnlockActive", false) &&
                                          !GetBool(cfg, "MasterKeyUnlockActive", false);
            }
            if (captureFileMtime && !string.IsNullOrEmpty(_securityFile))
            {
                long mt, len, bakMt, bakLen;
                CaptureSecurityFileFingerprint(out mt, out len, out bakMt, out bakLen);
                CommitSecurityFileFingerprint(mt, len, bakMt, bakLen, (long)NativeWin32.GetTickCount64());
            }
        }

        // V21-H9: Pre-read primary+.bak fingerprint + 500ms monotonic TTL + fail-safe readError check (defeats NTFS 15.6ms mtime granularity & transient sharing-violation poisoning!)
        internal bool RefreshCachedIntendedReadOnlyIfStale()
        {
            try
            {
                long mt, len, bakMt, bakLen;
                CaptureSecurityFileFingerprint(out mt, out len, out bakMt, out bakLen);
                long nowMs = (long)NativeWin32.GetTickCount64();
                long lastReadMs = Interlocked.Read(ref _cachedSecurityReadTickMs);
                bool changed = mt != Interlocked.Read(ref _cachedSecurityMtimeUtcTicks) ||
                               len != Interlocked.Read(ref _cachedSecurityFileLen) ||
                               bakMt != Interlocked.Read(ref _cachedSecurityBakMtimeUtcTicks) ||
                               bakLen != Interlocked.Read(ref _cachedSecurityBakFileLen) ||
                               lastReadMs == 0L ||
                               (nowMs - lastReadMs) >= 500L;
                if (changed)
                {
                    bool readErr;
                    Dictionary<string, object> fresh = LoadSecurityConfig(out readErr);
                    if (!readErr && fresh != null)
                    {
                        UpdateCachedIntendedReadOnlyFromConfig(fresh, false);
                        CommitSecurityFileFingerprint(mt, len, bakMt, bakLen, nowMs);
                    }
                }
            }
            catch { }
            return _cachedIntendedReadOnly;
        }

        internal bool CachedIntendedReadOnlyForTest { get { return _cachedIntendedReadOnly; } }
        private int _selfUpdateBusy;
        public bool IsSelfUpdateInProgress { get { return Thread.VolatileRead(ref _selfUpdateBusy) != 0; } }
        private readonly object _selfUpdateLock = new object();
        private string _lastFailedUpdateSha = string.Empty;
        private int _lastFailedUpdateCount;
        private long _nextUpdateRetryMs;
        private long _fleetAgentNextBeatMs;
        public event Action<string, string> ClientAutoUpdateReady;
        public event Action AgentBackgroundStateChanged;
        private DateTime _standaloneEnrollLastSentUtc = DateTime.MinValue;
        private string _standaloneEnrollAutoSentKey = string.Empty;
        private int _standaloneEnrollAutoFailCount;
        private string _cachedHwFingerprint = string.Empty;
        private string _cachedDeviceUniqueId = string.Empty;

        private readonly int _hostDiskNumber = -1;
        private readonly bool _hostIsUsbStorage;
        private readonly string _hostUsbSerial = string.Empty;

        public UsbEngine(string exeDir, bool portable)
        {
            _exeDir = exeDir;
            _portable = portable;
            _dataDir = portable
                ? exeDir
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Daysproject\USBLock");
            _configDir = Path.Combine(_dataDir, "config");
            _logDir = Path.Combine(_dataDir, "logs");
            _quarantineDir = Path.Combine(_dataDir, "quarantine");
            _quarantineIndexFile = Path.Combine(_quarantineDir, "quarantine_index.json");
            _historyFile = Path.Combine(_configDir, "usb_history.json");
            _backupFile = Path.Combine(_configDir, "state_backup.json");
            _securityFile = Path.Combine(_configDir, "security.json");
            _whitelistFile = Path.Combine(_configDir, "whitelist.json");
            _blacklistFile = Path.Combine(_configDir, "blacklist.json");
            _policyMapFile = Path.Combine(_configDir, "policy_entries.json");
            _fleetRegistryFile = Path.Combine(_configDir, "fleet_registry.json");
            _clientPolicyFile = Path.Combine(_configDir, "client_policy.json");
            _pendingHubApprovalsFile = Path.Combine(_configDir, "pending_hub_approvals.json");
            _logFile = Path.Combine(_logDir, "usb_lock.log");

            try { if (ServicePointManager.DefaultConnectionLimit < 16) ServicePointManager.DefaultConnectionLimit = 16; } catch { }
            EnsureDirs(!portable);
            EnsureLocalDeviceIdentity();
            try
            {
                Dictionary<string, object> bootRoCfg = LoadSecurityConfig();
                UpdateCachedIntendedReadOnlyFromConfig(bootRoCfg, true);
            }
            catch { }
            try { LoadPendingHubApprovalsFromDisk(); } catch { }
            try { EnsureCoordinatorUnifiedAccessOnStartup(); } catch { }
            if (!portable)
            {
                try { FleetAgentClient.LocalHardwareHash = ComputeLocalHardwareFingerprint(); } catch { }
                ThreadPool.QueueUserWorkItem(delegate { CleanupOldStagedUpdateFiles(); });
            }

            // Detect if .exe is running directly from a removable USB/SD drive so it never disconnects itself
            try
            {
                int dn = NativeDiskHelper.GetVolumeDiskNumber(exeDir);
                if (dn >= 0)
                {
                    byte bus;
                    string ser;
                    if (NativeDiskHelper.QueryPhysicalDiskBusAndSerial(dn, out bus, out ser))
                    {
                        if (bus == NativeWin32.BusTypeUsb || bus == NativeWin32.BusTypeSd || bus == NativeWin32.BusTypeMmc)
                        {
                            _hostDiskNumber = dn;
                            _hostIsUsbStorage = true;
                            // V21-M9: Normalize host USB serial consistently with ExtractUsbSerialToken / ReadOnly matching
                            _hostUsbSerial = NativeDiskHelper.NormalizeDiskSerialForMatch(ser ?? string.Empty);
                        }
                    }
                }
            }
            catch { }
        }

        // V13-C1: Refuse non-portable file/config/log I/O whenever _dataDir or target path traverses any NTFS junction/symlink/reparse point
        internal bool IsNonPortableIoPathSafe(string targetPath)
        {
            if (_portable) return true;
            if (string.IsNullOrWhiteSpace(targetPath)) return false;
            if (NativeWin32.IsPathOrAncestorReparsePoint(_dataDir, null)) return false;
            if (NativeWin32.IsPathOrAncestorReparsePoint(targetPath, null)) return false;
            return true;
        }

        internal static void TryRemoveHostileJunctionIfPresent(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath)) return;
            // V21-M4: Handle-based privileged junction unlink first (defeats user-planted DENY DELETE/WRITE_ATTRIBUTES ACEs via SeRestorePrivilege)
            if (NativeWin32.TryRemoveHostileJunctionByHandle(dirPath)) return;
            try
            {
                uint attrs = NativeWin32.GetFileAttributesW(dirPath);
                if (attrs != NativeWin32.INVALID_FILE_ATTRIBUTES && (attrs & NativeWin32.FILE_ATTRIBUTE_REPARSE_POINT) != 0U)
                {
                    bool isDir = (attrs & 0x10U) != 0U;
                    // V14-H7: Clear FILE_ATTRIBUTE_READONLY on the reparse point entry itself (SetFileAttributes does NOT follow junctions)
                    if ((attrs & 0x1U) != 0U)
                    {
                        try { File.SetAttributes(dirPath, (FileAttributes)(attrs & ~0x1U)); } catch { }
                    }
                    // Directory.Delete(path, false) invokes RemoveDirectoryW, which unlinks ONLY the junction itself (never target contents)
                    if (isDir) Directory.Delete(dirPath, false);
                    else File.Delete(dirPath);
                }
            }
            catch { }
        }

        private void EnsureDirs(bool hideRoot)
        {
            try
            {
                string updDir = Path.Combine(_dataDir, "updates");
                string capDir = Path.Combine(_logDir, "captures");
                if (!_portable && hideRoot)
                {
                    // V14-H7 / V22-M5: Validate & heal ancestor-by-ancestor (ProgramData -> Daysproject -> USBLock -> leaves);
                    // apply handle-based SeTakeOwnership/SeRestore ACL healing BEFORE leaf reparse checks so a pre-created user-only DENY DACL cannot DoS healing!
                    string parentVendorDir = Path.GetDirectoryName(_dataDir);
                    if (!string.IsNullOrEmpty(parentVendorDir))
                    {
                        string progDataRoot = Path.GetDirectoryName(parentVendorDir);
                        if (!string.IsNullOrEmpty(progDataRoot) && NativeWin32.IsPathOrAncestorReparsePoint(progDataRoot, null)) return;
                        TryRemoveHostileJunctionIfPresent(parentVendorDir);
                        try { ApplySelfDefenseDirectoryAcl(parentVendorDir, false, true); } catch { }
                        if (NativeWin32.IsPathOrAncestorReparsePoint(parentVendorDir, null)) return;
                        if (!Directory.Exists(parentVendorDir)) Directory.CreateDirectory(parentVendorDir);
                        try { ApplySelfDefenseDirectoryAcl(parentVendorDir, false, true); } catch { }
                    }
                    // Remove any pre-created hostile junction under hardened parentVendorDir before healing & verifying
                    TryRemoveHostileJunctionIfPresent(_dataDir);
                    try { ApplySelfDefenseDirectoryAcl(_dataDir, false, true); } catch { }
                    if (!NativeWin32.IsPathOrAncestorReparsePoint(_dataDir, null))
                    {
                        if (!Directory.Exists(_dataDir)) Directory.CreateDirectory(_dataDir);
                        try { ApplySelfDefenseDirectoryAcl(_dataDir, false, true); } catch { }
                    }
                    TryRemoveHostileJunctionIfPresent(_configDir);
                    TryRemoveHostileJunctionIfPresent(_logDir);
                    TryRemoveHostileJunctionIfPresent(_quarantineDir);
                    TryRemoveHostileJunctionIfPresent(capDir);
                    TryRemoveHostileJunctionIfPresent(updDir);
                }
                // V11-C1 / V12-C2 / V12-C3 / V13-C1 / V13-H3: Re-verify NO reparse point AFTER hardening parent & BEFORE Directory.CreateDirectory!
                if (!_portable && (NativeWin32.IsPathOrAncestorReparsePoint(_dataDir, null) ||
                    NativeWin32.IsPathOrAncestorReparsePoint(_configDir, null) ||
                    NativeWin32.IsPathOrAncestorReparsePoint(_logDir, null) ||
                    NativeWin32.IsPathOrAncestorReparsePoint(_quarantineDir, null) ||
                    NativeWin32.IsPathOrAncestorReparsePoint(capDir, null) ||
                    NativeWin32.IsPathOrAncestorReparsePoint(updDir, null)))
                {
                    return;
                }
                if (!Directory.Exists(_configDir)) Directory.CreateDirectory(_configDir);
                if (!Directory.Exists(_logDir)) Directory.CreateDirectory(_logDir);
                if (!Directory.Exists(_quarantineDir)) Directory.CreateDirectory(_quarantineDir);
                if (hideRoot && Directory.Exists(_dataDir))
                {
                    if (!_portable && NativeWin32.IsPathOrAncestorReparsePoint(_dataDir, null)) return;
                    DirectoryInfo di = new DirectoryInfo(_dataDir);
                    if ((di.Attributes & FileAttributes.Hidden) == 0)
                    {
                        di.Attributes |= FileAttributes.Hidden;
                    }
                    // Harden ProgramData\Daysproject\USBLock NTFS Owner + DACL + child explicit ACEs so standard users cannot tamper or read secrets
                    try { ApplySelfDefenseDirectoryAcl(_dataDir, false, true); } catch { }
                }
            }
            catch { }
        }

        private static string SanitizeSingleLogField(string raw, int maxLen)
        {
            if (string.IsNullOrEmpty(raw)) return string.Empty;
            StringBuilder sb = new StringBuilder(Math.Min(raw.Length, maxLen));
            for (int i = 0; i < raw.Length && sb.Length < maxLen; i++)
            {
                char c = raw[i];
                if (c == '\r' || c == '\n' || c == '\t') { sb.Append(' '); continue; }
                if (c < ' ' || c == '\x7f') continue;
                sb.Append(c);
            }
            return sb.ToString().Trim();
        }

        public const int MaxLogEntries = 200;

        public void WriteLog(string evt, string detail)
        {
            lock (_logLock)
            {
                Mutex logMtx = null;
                bool hasMtx = false;
                try
                {
                    EnsureDirs(false);
                    if (!IsNonPortableIoPathSafe(_logFile)) return;
                    if (!_portable)
                    {
                        bool createdLogMtx;
                        logMtx = CreateWorldAccessibleMutex(GetLogWriteMutexName(), out createdLogMtx);
                        if (logMtx != null)
                        {
                            if (createdLogMtx)
                            {
                                hasMtx = true;
                            }
                            else
                            {
                                try { hasMtx = logMtx.WaitOne(1200); }
                                catch (AbandonedMutexException) { hasMtx = true; }
                            }
                        }
                    }
                    string ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    string user = SanitizeSingleLogField(Environment.MachineName + "\\" + NativeWin32.GetActiveInteractiveUserName(), 80);
                    string safeEvt = SanitizeSingleLogField(evt, 32);
                    string safeDetail = SanitizeSingleLogField(detail, 600);
                    string newLine = string.Format("[{0}] [{1}] [{2}] {3}", ts, user, safeEvt, safeDetail);

                    for (int attempt = 0; attempt < 3; attempt++)
                    {
                        try
                        {
                            List<string> kept = new List<string>();
                            if (File.Exists(_logFile))
                            {
                                string[] existing = File.ReadAllLines(_logFile, Encoding.UTF8);
                                for (int i = 0; i < existing.Length; i++)
                                {
                                    if (!string.IsNullOrWhiteSpace(existing[i])) kept.Add(existing[i]);
                                }
                            }
                            kept.Add(newLine);
                            if (kept.Count > MaxLogEntries)
                            {
                                kept.RemoveRange(0, kept.Count - MaxLogEntries);
                            }
                            string tmpLog = _logFile + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp";
                            try
                            {
                                File.WriteAllLines(tmpLog, kept.ToArray(), Encoding.UTF8);
                                if (File.Exists(_logFile))
                                {
                                    try { File.Replace(tmpLog, _logFile, null, true); }
                                    catch
                                    {
                                        File.Copy(tmpLog, _logFile, true);
                                        try { File.Delete(tmpLog); } catch { }
                                    }
                                }
                                else
                                {
                                    File.Move(tmpLog, _logFile);
                                }
                            }
                            finally
                            {
                                try { if (File.Exists(tmpLog)) File.Delete(tmpLog); } catch { }
                            }
                            break;
                        }
                        catch (IOException)
                        {
                            if (attempt < 2) { try { Thread.Sleep(25); } catch { } }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (hasMtx && logMtx != null) { try { logMtx.ReleaseMutex(); } catch { } }
                    if (logMtx != null) { try { logMtx.Dispose(); } catch { } }
                }
            }
        }

        // ---------------- REGISTRY & SERVICE HELPERS (<1ms) ----------------

        private static int GetRegDword(string subKey, string name, int defaultVal)
        {
            try
            {
                // V21-L6: Explicit 64-bit HKLM view avoids WOW64 redirection under x86 builds
                using (RegistryKey k = OpenHklm64SubKey(subKey, false))
                {
                    if (k == null) return defaultVal;
                    object v = k.GetValue(name);
                    if (v == null) return defaultVal;
                    return Convert.ToInt32(v);
                }
            }
            catch { return defaultVal; }
        }

        private static bool ServiceExists(string svc)
        {
            using (RegistryKey k = OpenHklm64SubKey(@"SYSTEM\CurrentControlSet\Services\" + svc, false))
            {
                return k != null;
            }
        }

        private static int GetServiceStart(string svc)
        {
            return GetRegDword(@"SYSTEM\CurrentControlSet\Services\" + svc, "Start", 3);
        }

        private static void SetServiceStart(string svc, int startVal)
        {
            try
            {
                using (RegistryKey k = OpenHklm64SubKey(@"SYSTEM\CurrentControlSet\Services\" + svc, true))
                {
                    if (k != null) k.SetValue("Start", startVal, RegistryValueKind.DWord);
                }
            }
            catch { }
        }

        private static void SetWin32ServiceMode(string svcName, bool disable)
        {
            SetServiceStart(svcName, disable ? 4 : 3);
            try
            {
                IntPtr scm = NativeWin32.OpenSCManagerW(null, null, NativeWin32.SC_MANAGER_CONNECT);
                if (scm != IntPtr.Zero)
                {
                    try
                    {
                        IntPtr hSvc = NativeWin32.OpenServiceW(scm, svcName, NativeWin32.SERVICE_CHANGE_CONFIG);
                        if (hSvc != IntPtr.Zero)
                        {
                            try
                            {
                                NativeWin32.ChangeServiceConfigW(
                                    hSvc, NativeWin32.SERVICE_NO_CHANGE,
                                    disable ? NativeWin32.SERVICE_DISABLED : NativeWin32.SERVICE_DEMAND_START,
                                    NativeWin32.SERVICE_NO_CHANGE, null, null, IntPtr.Zero, null, null, null, null);
                            }
                            finally { NativeWin32.CloseServiceHandle(hSvc); }
                        }
                    }
                    finally { NativeWin32.CloseServiceHandle(scm); }
                }
            }
            catch { }

            try
            {
                using (ServiceController sc = new ServiceController(svcName))
                {
                    if (disable)
                    {
                        if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
                        {
                            sc.Stop();
                            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(2));
                        }
                    }
                    else
                    {
                        if (sc.Status == ServiceControllerStatus.Stopped)
                        {
                            sc.Start();
                        }
                    }
                }
            }
            catch { }
        }

        private static void SetRegDword(string subKey, string name, int val)
        {
            try
            {
                using (RegistryKey k = CreateHklm64SubKey(subKey))
                {
                    if (k != null) k.SetValue(name, val, RegistryValueKind.DWord);
                }
            }
            catch { }
        }

        private static void DeleteRegValue(string subKey, string name)
        {
            try
            {
                using (RegistryKey k = OpenHklm64SubKey(subKey, true))
                {
                    if (k != null) k.DeleteValue(name, false);
                }
            }
            catch { }
        }

        // V11-M1: Always target the 64-bit HKLM registry view so x86 builds on x64 Windows share the exact hardened hive
        private static RegistryKey OpenHklm64SubKey(string subKey, bool writable)
        {
            RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            try
            {
                RegistryKey sub = baseKey.OpenSubKey(subKey, writable);
                baseKey.Dispose();
                return sub;
            }
            catch
            {
                try { baseKey.Dispose(); } catch { }
                throw;
            }
        }

        private static RegistryKey CreateHklm64SubKey(string subKey)
        {
            RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            try
            {
                RegistryKey sub = baseKey.CreateSubKey(subKey);
                baseKey.Dispose();
                return sub;
            }
            catch
            {
                try { baseKey.Dispose(); } catch { }
                throw;
            }
        }

        private static void DeleteRegTree(string subKey)
        {
            try
            {
                using (RegistryKey base64 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    base64.DeleteSubKeyTree(subKey, false);
                }
            }
            catch { }
            try { Registry.LocalMachine.DeleteSubKeyTree(subKey, false); }
            catch { }
        }

        // ---------------- SECURITY CONFIG, PIN & RECOVERY KEY ----------------

        private string GetJsonCrossProcessMutexName()
        {
            string norm = (_dataDir ?? string.Empty).Trim().ToLowerInvariant();
            string h = ComputeShortHash4(norm) + ComputeShortHash4("J:" + norm);
            return @"Global\DaysprojectUSBLockJson_" + NativeWin32.GetOrCreateAdminBootIpcToken() + "_" + h;
        }

        // V9-H6: Cross-process JSON mutex scoped by per-boot 128-bit Admin/SYSTEM-only HKLM secret
        // (cryptographically unpredictable to standard users, Admin/SYSTEM owner-verified, zero disk I/O overhead).
        private Mutex AcquireJsonCrossProcessMutex(out bool held)
        {
            held = false;
            try
            {
                bool createdNew;
                Mutex m = CreateWorldAccessibleMutex(GetJsonCrossProcessMutexName(), out createdNew);
                if (createdNew && m != null)
                {
                    held = true;
                    return m;
                }
                if (m != null)
                {
                    try { held = m.WaitOne(2500); }
                    catch (AbandonedMutexException) { held = true; }
                    catch { held = false; }
                    return m;
                }
            }
            catch { }
            return null;
        }

        // V20-M2: Cross-process authentication mutex serializes PIN/Recovery/OTP read-modify-write across concurrent GUI/CLI/Service instances (prevents parallel brute-force & OTP replay!)
        internal string GetAuthCrossProcessMutexName()
        {
            return GetJsonCrossProcessMutexName().Replace("USBLockJson_", "USBLockAuth_");
        }

        private Mutex AcquireAuthCrossProcessMutex(out bool held)
        {
            held = false;
            try
            {
                bool createdNew;
                Mutex m = CreateWorldAccessibleMutex(GetAuthCrossProcessMutexName(), out createdNew);
                if (createdNew && m != null)
                {
                    held = true;
                    return m;
                }
                if (m != null)
                {
                    try { held = m.WaitOne(5000); }
                    catch (AbandonedMutexException) { held = true; }
                    catch { held = false; }
                    return m;
                }
            }
            catch { }
            return null;
        }

        // V10-C1: RegistryKey.CreateSubKey(string) lacks WRITE_DAC (RegistryRights.ChangePermissions), causing SetAccessControl to fail 100% silently in .NET 4.x!
        // Open existing keys with explicit ChangePermissions first (preserving volatile keys), or create atomically with RegistrySecurity.
        internal static bool ApplyRegistryKeySecurityWithWriteDac(RegistryKey rootHive, string subKeyPath, RegistrySecurity rs)
        {
            if (rootHive == null || string.IsNullOrEmpty(subKeyPath) || rs == null) return false;
            try
            {
                using (RegistryKey rk = rootHive.OpenSubKey(
                    subKeyPath,
                    RegistryKeyPermissionCheck.ReadWriteSubTree,
                    RegistryRights.ChangePermissions | RegistryRights.ReadKey))
                {
                    if (rk != null)
                    {
                        rk.SetAccessControl(rs);
                        return true;
                    }
                }
                using (RegistryKey created = rootHive.CreateSubKey(
                    subKeyPath,
                    RegistryKeyPermissionCheck.ReadWriteSubTree,
                    rs))
                {
                    return created != null;
                }
            }
            catch
            {
                return false;
            }
        }

        public static void HardenSecretRegistryKey(string subKeyPath)
        {
            if (string.IsNullOrEmpty(subKeyPath)) return;
            try
            {
                RegistrySecurity rs = new RegistrySecurity();
                rs.SetAccessRuleProtection(true, false);
                rs.AddAccessRule(new RegistryAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                rs.AddAccessRule(new RegistryAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    ApplyRegistryKeySecurityWithWriteDac(baseKey, subKeyPath, rs);
                }
            }
            catch { }
        }

        private string GetLogWriteMutexName()
        {
            return @"Global\Daysproject_USBLock_LogWrite_v1_" + NativeWin32.GetOrCreateAdminBootIpcToken();
        }

        private bool WriteFileAtomicWithBackupCore(string targetPath, string content)
        {
            if (string.IsNullOrEmpty(targetPath)) return false;
            if (!IsNonPortableIoPathSafe(targetPath)) return false;
            string tmpPath = targetPath + ".tmp." + Guid.NewGuid().ToString("N").Substring(0, 8);
            string bakPath = targetPath + ".bak";
            if (!IsNonPortableIoPathSafe(bakPath) || !IsNonPortableIoPathSafe(tmpPath)) return false;
            try
            {
                string dir = Path.GetDirectoryName(targetPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                byte[] utf8 = Encoding.UTF8.GetBytes(content ?? string.Empty);
                using (FileStream fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    fs.Write(utf8, 0, utf8.Length);
                    fs.Flush(true);
                }
                if (File.Exists(targetPath))
                {
                    bool replaced = false;
                    for (int attempt = 0; attempt < 5; attempt++)
                    {
                        try
                        {
                            File.Replace(tmpPath, targetPath, bakPath, true);
                            replaced = true;
                            break;
                        }
                        catch (IOException)
                        {
                            if (attempt < 4) { try { Thread.Sleep(30 * (attempt + 1)); } catch { } }
                        }
                        catch
                        {
                            break;
                        }
                    }
                    if (!replaced) return false;
                }
                else
                {
                    File.Move(tmpPath, targetPath);
                }
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            }
        }

        private bool WriteFileAtomicWithBackup(string targetPath, string content)
        {
            if (string.IsNullOrEmpty(targetPath)) return false;
            if (!IsNonPortableIoPathSafe(targetPath)) return false;
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    return WriteFileAtomicWithBackupCore(targetPath, content);
                }
                finally
                {
                    if (xMtx != null)
                    {
                        if (heldMtx) { try { xMtx.ReleaseMutex(); } catch { } }
                        try { xMtx.Dispose(); } catch { }
                    }
                }
            }
        }

        private void MergeExplicitFieldsIntoSecurityJson(Dictionary<string, object> fields)
        {
            if (fields == null || fields.Count == 0 || _uninstalled) return;
            if (!IsNonPortableIoPathSafe(_securityFile)) return;
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    bool diskExisted;
                    bool diskReadErr;
                    Dictionary<string, object> rawDisk = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_securityFile, out diskExisted, out diskReadErr);
                    if (diskReadErr) return;
                    Dictionary<string, object> disk = rawDisk != null
                        ? new Dictionary<string, object>(rawDisk, StringComparer.OrdinalIgnoreCase)
                        : new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    foreach (KeyValuePair<string, object> kv in fields)
                    {
                        disk[kv.Key] = kv.Value;
                    }
                    disk["UpdatedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    EnsureDirs(false);
                    WriteFileAtomicWithBackupCore(_securityFile, _json.Serialize(disk));
                }
                catch { }
                finally
                {
                    if (xMtx != null)
                    {
                        if (heldMtx) { try { xMtx.ReleaseMutex(); } catch { } }
                        try { xMtx.Dispose(); } catch { }
                    }
                }
            }
        }

        private T ReadJsonFileWithBackupFallback<T>(string targetPath, out bool fileExisted, out bool hadError) where T : class
        {
            fileExisted = false;
            hadError = false;
            if (string.IsNullOrEmpty(targetPath)) return null;
            if (!IsNonPortableIoPathSafe(targetPath))
            {
                hadError = true;
                return null;
            }
            string bakPath = targetPath + ".bak";
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    bool hasPrimary = File.Exists(targetPath);
                    bool bakSafe = IsNonPortableIoPathSafe(bakPath);
                    bool hasBak = bakSafe && File.Exists(bakPath);
                    fileExisted = hasPrimary || hasBak;
                    if (!fileExisted) return null;

                    string[] candidates = hasPrimary && hasBak
                        ? new string[] { targetPath, bakPath }
                        : (hasPrimary ? new string[] { targetPath } : new string[] { bakPath });

                    for (int c = 0; c < candidates.Length; c++)
                    {
                        for (int attempt = 0; attempt < 6; attempt++)
                        {
                            try
                            {
                                string raw = File.ReadAllText(candidates[c], Encoding.UTF8);
                                if (!string.IsNullOrWhiteSpace(raw))
                                {
                                    T parsed = _json.Deserialize<T>(raw);
                                    if (parsed != null) return parsed;
                                }
                                break;
                            }
                            catch (IOException)
                            {
                                if (attempt < 5) { try { Thread.Sleep(25 * (attempt + 1)); } catch { } }
                            }
                            catch
                            {
                                break;
                            }
                        }
                    }
                    hadError = true;
                    return null;
                }
                finally
                {
                    if (xMtx != null)
                    {
                        if (heldMtx) { try { xMtx.ReleaseMutex(); } catch { } }
                        try { xMtx.Dispose(); } catch { }
                    }
                }
            }
        }

        private Dictionary<string, object> LoadSecurityConfig()
        {
            bool dummyErr;
            return LoadSecurityConfig(out dummyErr);
        }

        private Dictionary<string, object> LoadSecurityConfig(out bool readErrorOut)
        {
            readErrorOut = false;
            Dictionary<string, object> cfg = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            cfg["PinEnabled"] = false;
            cfg["Salt"] = "";
            cfg["PinHash"] = "";
            cfg["RecoverySalt"] = "";
            cfg["RecoveryHash"] = "";
            cfg["MinimizeToTray"] = true;

            cfg["BlockBluetooth"] = false;
            cfg["WifiBtLocked"] = false;
            cfg["CurrentMode"] = "Open";

            // Intended states for Anti-Tamper enforcement
            cfg["IntendedStorage"] = "Open";
            cfg["IntendedMtp"] = "Open";
            cfg["IntendedTether"] = "Open";
            cfg["IntendedWifiBt"] = "Open";
            cfg["IntendedCdRom"] = "Open";
            cfg["IntendedPortNew"] = "Open";

            // System Lock (Anti-Bypass) & Active Shields
            cfg["MalwareShieldEnabled"] = false;
            cfg["AntiBadUsbEnabled"] = false;
            cfg["AntiUnplugEnabled"] = false;
            cfg["AntiUnplugBaseline"] = new List<object>();
            cfg["LockRegedit"] = false;
            cfg["LockDeviceManager"] = false;
            cfg["LockTaskManager"] = false;
            cfg["LockTerminal"] = false;
            cfg["LockDiskPart"] = false;

            // PIN Brute-Force Protection & Pending Telegram Inline Approvals
            cfg["PinFailedStreak"] = 0;
            cfg["PinLockoutUntilTicks"] = "0";
            cfg["PendingUsbApprovals"] = new List<object>();

            // Offline Emergency OTP & Automatic Hub Policy Sync
            cfg["OtpSecret"] = "";
            cfg["UsedOtpTokens"] = "";
            cfg["HubPolicyAppliedHash"] = "";
            cfg["HubPolicySyncedAt"] = "";

            // Timed Temporary Unlock
            cfg["TimedUnlockActive"] = false;
            cfg["TimedRestoreMode"] = "Safe";
            cfg["TimedUnlockUntilTicks"] = "0";
            cfg["TimedCustomSnapshot"] = new Dictionary<string, object>();

            // Feature 1: USB Hardware Master Key
            cfg["MasterKeyEnabled"] = false;
            cfg["MasterKeyName"] = "";
            cfg["MasterKeyHardwareId"] = "";
            cfg["MasterKeySerial"] = "";
            cfg["MasterKeyInstanceId"] = "";
            cfg["MasterKeys"] = new List<object>();
            cfg["MasterKeyActiveName"] = "";
            cfg["MasterKeyUnlockActive"] = false;
            cfg["MasterKeyArmedOnRemove"] = false;
            cfg["MasterKeyRestoreMode"] = "Safe";
            cfg["MasterKeyCustomSnapshot"] = new Dictionary<string, object>();

            // Feature 2: Auto-Schedule & Idle / Win+L Auto-Lock
            cfg["ScheduleEnabled"] = false;
            cfg["ScheduleDays"] = "1,2,3,4,5";
            cfg["ScheduleStart"] = "08:00";
            cfg["ScheduleEnd"] = "17:00";
            cfg["ScheduleInsideMode"] = "Safe";
            cfg["ScheduleOutsideMode"] = "Full";
            cfg["ScheduleLastSlot"] = "";

            cfg["IdleLockEnabled"] = false;
            cfg["IdleLockMinutes"] = 10;
            cfg["IdleLockTargetMode"] = "Full";
            cfg["PowerScheduleEnabled"] = false;
            cfg["PowerScheduleAction"] = "Shutdown";
            cfg["PowerScheduleDays"] = "1,2,3,4,5";
            cfg["PowerScheduleTime"] = "17:30";
            cfg["PowerScheduleWarnSeconds"] = 60;
            cfg["PowerScheduleMessage"] = "";
            cfg["PowerScheduleLastRunKey"] = "";
            cfg["WakeScheduleLastRunKey"] = "";
            cfg["LocalWakeScheduleEnabled"] = false;
            cfg["LocalWakeScheduleDays"] = "1,2,3,4,5";
            cfg["LocalWakeScheduleTime"] = "07:25";

            cfg["MsgScheduleEnabled"] = false;
            cfg["MsgScheduleDays"] = "1,2,3,4,5";
            cfg["MsgScheduleTime"] = "16:50";
            cfg["MsgScheduleText"] = "";
            cfg["MsgScheduleLastRunKey"] = "";

            // Feature 4: USB File Audit
            cfg["FileAuditEnabled"] = true;

            // Notifications, Two-Way Telegram Bot & 100-PC Fleet Mode
            cfg["NotifyEnabled"] = false;
            cfg["ScreenshotOnViolation"] = true;
            cfg["WebcamOnViolation"] = false;
            cfg["BootNotifyEnabled"] = false;
            cfg["BootNotifyDefaultMigrated"] = true;
            cfg["TelegramRemoteEnabled"] = true;
            cfg["PcGroupName"] = "";
            cfg["PcAlias"] = "";
            cfg["DeviceUniqueId"] = "";
            cfg["DeviceHardwareHash"] = "";
            cfg["EnrollmentStatus"] = "Pending";
            cfg["EnrollmentNonce"] = "";
            cfg["EnrollmentSeal"] = "";
            cfg["FleetRole"] = "Standalone";
            cfg["FleetHubPort"] = 47821;
            cfg["FleetHubUrl"] = "";
            cfg["FleetSecretKey"] = "";
            cfg["LastBootSignature"] = "";
            cfg["GuardHeartbeatBootSig"] = "";
            cfg["GuardHeartbeatRunning"] = false;
            cfg["TelegramLastUpdateId"] = "0";
            cfg["TelegramBotToken"] = "";
            cfg["TelegramChatId"] = "";
            cfg["TelegramAdminIds"] = "";
            cfg["OfflineAlertEnabled"] = true;
            cfg["WebhookUrl"] = "";

            cfg["UpdatedAt"] = "";

            bool existed;
            Dictionary<string, object> raw = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_securityFile, out existed, out readErrorOut);
            if (raw != null)
            {
                foreach (KeyValuePair<string, object> kv in raw)
                {
                    if (kv.Value != null) cfg[kv.Key] = kv.Value;
                }
                if (existed && !readErrorOut && !GetBool(raw, "BootNotifyDefaultMigrated", false))
                {
                    // v4.4.6 1x upgrade migration: reset legacy pre-v4.3.8 BootNotifyEnabled=true to false once while keeping the toggle usable afterwards
                    cfg["BootNotifyEnabled"] = false;
                    cfg["BootNotifyDefaultMigrated"] = true;
                    if (!_uninstalled) TryMigrateLegacyBootNotifyInSecurityJson();
                }
            }

            // Registry PIN, Recovery & Brute-Force Lockout mirror recovery if config file was tampered/deleted
            if (!_portable)
            {
                try
                {
                    using (RegistryKey rk = OpenHklm64SubKey(RegAppSecPath, false))
                    {
                        if (rk != null)
                        {
                            bool pinOn = GetBool(cfg, "PinEnabled", false);
                            string curPinHash = GetStr(cfg, "PinHash", "");
                            int regPin = Convert.ToInt32(rk.GetValue("PinEnabled", 0));
                            string regHash = Convert.ToString(rk.GetValue("PinHash", ""));
                            string regSalt = Convert.ToString(rk.GetValue("Salt", ""));
                            string regRole = NormalizeFleetRole(Convert.ToString(rk.GetValue("FleetRole", "")));
                            // V12-M5 / V13-M7: Restore Agent role & OtpSecret from HKLM mirror even for PIN-less Agents!
                            Dictionary<string, object> mirrorPatch = null;
                            if ((readErrorOut || !existed) && regRole == "Agent")
                            {
                                cfg["FleetRole"] = "Agent";
                                if (mirrorPatch == null) mirrorPatch = new Dictionary<string, object>();
                                mirrorPatch["FleetRole"] = "Agent";
                            }
                            if (string.IsNullOrEmpty(GetStr(cfg, "OtpSecret", "")))
                            {
                                string regOtpAny = Convert.ToString(rk.GetValue("OtpSecret", ""));
                                if (!string.IsNullOrEmpty(regOtpAny))
                                {
                                    cfg["OtpSecret"] = regOtpAny;
                                    if (mirrorPatch == null) mirrorPatch = new Dictionary<string, object>();
                                    mirrorPatch["OtpSecret"] = regOtpAny;
                                }
                            }
                            if ((!pinOn || string.IsNullOrEmpty(curPinHash)) && regPin == 1 && !string.IsNullOrEmpty(regHash))
                            {
                                cfg["PinEnabled"] = true;
                                cfg["Salt"] = regSalt;
                                cfg["PinHash"] = regHash;
                                cfg["RecoverySalt"] = Convert.ToString(rk.GetValue("RecoverySalt", ""));
                                cfg["RecoveryHash"] = Convert.ToString(rk.GetValue("RecoveryHash", ""));
                                if (mirrorPatch == null) mirrorPatch = new Dictionary<string, object>();
                                mirrorPatch["PinEnabled"] = true;
                                mirrorPatch["Salt"] = regSalt;
                                mirrorPatch["PinHash"] = regHash;
                                mirrorPatch["RecoverySalt"] = cfg["RecoverySalt"];
                                mirrorPatch["RecoveryHash"] = cfg["RecoveryHash"];
                            }
                            if (mirrorPatch != null && !readErrorOut && !_uninstalled)
                            {
                                TryMergeMissingFieldsIntoSecurityJson(mirrorPatch);
                            }

                            int regStreak = Convert.ToInt32(rk.GetValue("PinFailedStreak", 0));
                            string regLockTicksStr = Convert.ToString(rk.GetValue("PinLockoutUntilTicks", "0"));
                            long regLockTicks = 0;
                            long.TryParse(regLockTicksStr, out regLockTicks);
                            long curLockTicks = 0;
                            long.TryParse(GetStr(cfg, "PinLockoutUntilTicks", "0"), out curLockTicks);
                            if (regLockTicks > curLockTicks) cfg["PinLockoutUntilTicks"] = regLockTicks.ToString();
                            int curStreak = 0;
                            int.TryParse(GetStr(cfg, "PinFailedStreak", "0"), out curStreak);
                            if (regStreak > curStreak) cfg["PinFailedStreak"] = regStreak;

                            int regRecStreak = Convert.ToInt32(rk.GetValue("RecoveryFailedStreak", 0));
                            long regRecLock = 0;
                            long.TryParse(Convert.ToString(rk.GetValue("RecoveryLockoutUntilTicks", "0")), out regRecLock);
                            long curRecLock = 0;
                            long.TryParse(GetStr(cfg, "RecoveryLockoutUntilTicks", "0"), out curRecLock);
                            if (regRecLock > curRecLock) cfg["RecoveryLockoutUntilTicks"] = regRecLock.ToString();
                            int curRecStreak = 0;
                            int.TryParse(GetStr(cfg, "RecoveryFailedStreak", "0"), out curRecStreak);
                            if (regRecStreak > curRecStreak) cfg["RecoveryFailedStreak"] = regRecStreak;

                            // V21-M2: Union-merge UsedOtpTokens mirrored in HKLM so deleting/corrupting security.json cannot replay spent Emergency OTPs!
                            string regUsedOtp = Convert.ToString(rk.GetValue("UsedOtpTokens", ""));
                            if (!string.IsNullOrEmpty(regUsedOtp))
                            {
                                cfg["UsedOtpTokens"] = MergeUsedOtpTokensCsv(GetStr(cfg, "UsedOtpTokens", ""), regUsedOtp);
                            }
                        }
                    }
                }
                catch { }
            }

            if (readErrorOut)
            {
                cfg["__ReadError"] = true;
            }
            if (string.IsNullOrEmpty(GetStr(cfg, "OtpSecret", "")))
            {
                string genOtp = GenerateRandomRecoveryCode().Replace("-", "") + GenerateRandomRecoveryCode().Replace("-", "");
                cfg["OtpSecret"] = genOtp;
                if (!readErrorOut && !_uninstalled)
                {
                    Dictionary<string, object> otpPatch = new Dictionary<string, object>();
                    otpPatch["OtpSecret"] = genOtp;
                    string persistedOtp = TryMergeMissingFieldsIntoSecurityJson(otpPatch, "OtpSecret");
                    if (!string.IsNullOrEmpty(persistedOtp)) cfg["OtpSecret"] = persistedOtp;
                }
            }
            if (!readErrorOut)
            {
                UpdateCachedIntendedReadOnlyFromConfig(cfg, true);
            }
            return cfg;
        }

        // V13-M7: Lock-safe merge-only patch for read paths (LoadSecurityConfig) so concurrent _gate mutations are NEVER clobbered!
        private string TryMergeMissingFieldsIntoSecurityJson(Dictionary<string, object> fields, string returnKeyIfPresent = null)
        {
            if (fields == null || fields.Count == 0 || _uninstalled) return string.Empty;
            if (!IsNonPortableIoPathSafe(_securityFile)) return string.Empty;
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    bool diskExisted;
                    bool diskReadErr;
                    Dictionary<string, object> rawDisk = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_securityFile, out diskExisted, out diskReadErr);
                    if (diskReadErr) return string.Empty;
                    Dictionary<string, object> disk = rawDisk != null
                        ? new Dictionary<string, object>(rawDisk, StringComparer.OrdinalIgnoreCase)
                        : new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    bool dirty = rawDisk != null && !File.Exists(_securityFile);
                    foreach (KeyValuePair<string, object> kv in fields)
                    {
                        bool missing = !disk.ContainsKey(kv.Key) || disk[kv.Key] == null || string.IsNullOrEmpty(Convert.ToString(disk[kv.Key]));
                        if (kv.Key == "PinEnabled" || kv.Key == "FleetRole")
                        {
                            if (kv.Key == "PinEnabled" && !GetBool(disk, "PinEnabled", false)) missing = true;
                            if (kv.Key == "FleetRole" && NormalizeFleetRole(GetStr(disk, "FleetRole", "Standalone")) != "Agent") missing = true;
                        }
                        if (missing)
                        {
                            disk[kv.Key] = kv.Value;
                            dirty = true;
                        }
                    }
                    if (dirty)
                    {
                        EnsureDirs(false);
                        disk["UpdatedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                        WriteFileAtomicWithBackup(_securityFile, _json.Serialize(disk));
                    }
                    return (!string.IsNullOrEmpty(returnKeyIfPresent) && disk.ContainsKey(returnKeyIfPresent))
                        ? Convert.ToString(disk[returnKeyIfPresent])
                        : string.Empty;
                }
                catch { return string.Empty; }
                finally
                {
                    if (xMtx != null)
                    {
                        if (heldMtx) { try { xMtx.ReleaseMutex(); } catch { } }
                        try { xMtx.Dispose(); } catch { }
                    }
                }
            }
        }

        private void TryMigrateLegacyBootNotifyInSecurityJson()
        {
            if (_uninstalled) return;
            if (!IsNonPortableIoPathSafe(_securityFile)) return;
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    bool diskExisted, diskReadErr;
                    Dictionary<string, object> rawDisk = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_securityFile, out diskExisted, out diskReadErr);
                    if (!diskExisted || diskReadErr || rawDisk == null) return;
                    if (GetBool(rawDisk, "BootNotifyDefaultMigrated", false)) return;
                    Dictionary<string, object> disk = new Dictionary<string, object>(rawDisk, StringComparer.OrdinalIgnoreCase);
                    disk["BootNotifyEnabled"] = false;
                    disk["BootNotifyDefaultMigrated"] = true;
                    disk["UpdatedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    EnsureDirs(false);
                    WriteFileAtomicWithBackupCore(_securityFile, _json.Serialize(disk));
                }
                catch { }
                finally
                {
                    if (xMtx != null)
                    {
                        if (heldMtx) { try { xMtx.ReleaseMutex(); } catch { } }
                        try { xMtx.Dispose(); } catch { }
                    }
                }
            }
        }

        private static bool GetBool(Dictionary<string, object> d, string key, bool defVal)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return defVal;
            try { return Convert.ToBoolean(d[key]); } catch { return defVal; }
        }

        private static string GetStr(Dictionary<string, object> d, string key, string defVal)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return defVal;
            return Convert.ToString(d[key]);
        }

        internal static string MergeUsedOtpTokensCsv(string existingCsv, string incomingCsv)
        {
            List<string> merged = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            string[] sources = new string[] { existingCsv ?? string.Empty, incomingCsv ?? string.Empty };
            for (int si = 0; si < sources.Length; si++)
            {
                if (string.IsNullOrEmpty(sources[si])) continue;
                string[] parts = sources[si].Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                for (int pi = 0; pi < parts.Length; pi++)
                {
                    string tok = parts[pi].Trim();
                    if (!string.IsNullOrEmpty(tok) && seen.Add(tok)) merged.Add(tok);
                }
            }
            while (merged.Count > 24) merged.RemoveAt(0);
            return string.Join(",", merged.ToArray());
        }

        private void PersistLockoutCountersToRegistry(Dictionary<string, object> cfg)
        {
            if (_portable || cfg == null) return;
            try
            {
                HardenSecretRegistryKey(RegAppSecPath);
                using (RegistryKey rk = CreateHklm64SubKey(RegAppSecPath))
                {
                    if (rk != null)
                    {
                        int streakVal = 0;
                        int.TryParse(GetStr(cfg, "PinFailedStreak", "0"), out streakVal);
                        rk.SetValue("PinFailedStreak", streakVal, RegistryValueKind.DWord);
                        rk.SetValue("PinLockoutUntilTicks", GetStr(cfg, "PinLockoutUntilTicks", "0"), RegistryValueKind.String);
                        int recStreakVal = 0;
                        int.TryParse(GetStr(cfg, "RecoveryFailedStreak", "0"), out recStreakVal);
                        rk.SetValue("RecoveryFailedStreak", recStreakVal, RegistryValueKind.DWord);
                        rk.SetValue("RecoveryLockoutUntilTicks", GetStr(cfg, "RecoveryLockoutUntilTicks", "0"), RegistryValueKind.String);
                        string usedOtp = MergeUsedOtpTokensCsv(Convert.ToString(rk.GetValue("UsedOtpTokens", "")), GetStr(cfg, "UsedOtpTokens", ""));
                        if (!string.IsNullOrEmpty(usedOtp)) rk.SetValue("UsedOtpTokens", usedOtp, RegistryValueKind.String);
                    }
                }
            }
            catch { }
        }

        private void SaveSecurityConfig(Dictionary<string, object> cfg)
        {
            if (cfg == null || _uninstalled) return;
            // Never overwrite security.json or its .bak with an in-memory default dictionary from a failed read,
            // BUT still persist brute-force lockout counters to HKLM so unlimited PIN/Recovery/OTP guessing is impossible!
            bool lockoutDirty = GetBool(cfg, "__LockoutDirty", false);
            cfg.Remove("__LockoutDirty");
            if (GetBool(cfg, "__ReadError", false))
            {
                if (lockoutDirty) PersistLockoutCountersToRegistry(cfg);
                return;
            }
            cfg.Remove("__ReadError");

            // V14-H13: Clear HKLM PinEnabled BEFORE writing disk when disabling PIN so concurrent lock-free LoadSecurityConfig never resurrects it
            if (!_portable && !_uninstalled && !GetBool(cfg, "PinEnabled", false))
            {
                try
                {
                    HardenSecretRegistryKey(RegAppSecPath);
                    using (RegistryKey rkPre = CreateHklm64SubKey(RegAppSecPath))
                    {
                        if (rkPre != null)
                        {
                            rkPre.SetValue("PinEnabled", 0, RegistryValueKind.DWord);
                            rkPre.SetValue("PinHash", "", RegistryValueKind.String);
                            rkPre.SetValue("Salt", "", RegistryValueKind.String);
                        }
                    }
                }
                catch { }
            }
            EnsureDirs(false);
            cfg["BootNotifyDefaultMigrated"] = true;
            cfg["UpdatedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            UpdateCachedIntendedReadOnlyFromConfig(cfg, false);

            // V21-M2 / V24-H3 / V4.4.3: Perform lockout, OTP & atomic schedule run-key merge ATOMICALLY inside _jsonFileLock + AcquireJsonCrossProcessMutex right before atomic replace
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    bool dExisted = false, dReadErr = false;
                    Dictionary<string, object> diskNow = null;
                    if (!_uninstalled)
                    {
                        try
                        {
                            diskNow = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_securityFile, out dExisted, out dReadErr);
                        }
                        catch { diskNow = null; dReadErr = true; }
                    }
                    if (!_uninstalled && !dReadErr && diskNow != null)
                    {
                        try
                        {
                            string dMsgKeys = GetStr(diskNow, "MsgScheduleLastRunKey", "");
                            if (!string.IsNullOrEmpty(dMsgKeys))
                            {
                                string mergedMsgKeys = GetStr(cfg, "MsgScheduleLastRunKey", "");
                                string[] dParts = dMsgKeys.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                                for (int mi = 0; mi < dParts.Length; mi++)
                                {
                                    mergedMsgKeys = AppendMsgScheduleRunKey(mergedMsgKeys, dParts[mi].Trim());
                                }
                                cfg["MsgScheduleLastRunKey"] = mergedMsgKeys;
                            }
                            string dPwrKey = GetStr(diskNow, "PowerScheduleLastRunKey", "");
                            if (!string.IsNullOrEmpty(dPwrKey))
                            {
                                string cPwrKey = GetStr(cfg, "PowerScheduleLastRunKey", "");
                                if (string.IsNullOrEmpty(cPwrKey))
                                {
                                    cfg["PowerScheduleLastRunKey"] = dPwrKey;
                                }
                                else
                                {
                                    string dDateHm = dPwrKey.Length >= 16 ? dPwrKey.Substring(0, 16) : dPwrKey;
                                    string cDateHm = cPwrKey.Length >= 16 ? cPwrKey.Substring(0, 16) : cPwrKey;
                                    if (string.CompareOrdinal(dDateHm, cDateHm) >= 0)
                                    {
                                        cfg["PowerScheduleLastRunKey"] = dPwrKey;
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                    if (!lockoutDirty)
                    {
                        try
                        {
                            if (!dReadErr && diskNow != null)
                            {
                                int dPinS = 0, cPinS = 0;
                                int.TryParse(GetStr(diskNow, "PinFailedStreak", "0"), out dPinS);
                                int.TryParse(GetStr(cfg, "PinFailedStreak", "0"), out cPinS);
                                if (dPinS > cPinS) cfg["PinFailedStreak"] = dPinS;
                                long dPinL = 0L, cPinL = 0L;
                                long.TryParse(GetStr(diskNow, "PinLockoutUntilTicks", "0"), out dPinL);
                                long.TryParse(GetStr(cfg, "PinLockoutUntilTicks", "0"), out cPinL);
                                if (dPinL > cPinL) cfg["PinLockoutUntilTicks"] = dPinL.ToString();
                                int dRecS = 0, cRecS = 0;
                                int.TryParse(GetStr(diskNow, "RecoveryFailedStreak", "0"), out dRecS);
                                int.TryParse(GetStr(cfg, "RecoveryFailedStreak", "0"), out cRecS);
                                if (dRecS > cRecS) cfg["RecoveryFailedStreak"] = dRecS;
                                long dRecL = 0L, cRecL = 0L;
                                long.TryParse(GetStr(diskNow, "RecoveryLockoutUntilTicks", "0"), out dRecL);
                                long.TryParse(GetStr(cfg, "RecoveryLockoutUntilTicks", "0"), out cRecL);
                                if (dRecL > cRecL) cfg["RecoveryLockoutUntilTicks"] = dRecL.ToString();
                                string dOtp = GetStr(diskNow, "UsedOtpTokens", "");
                                if (!string.IsNullOrEmpty(dOtp))
                                {
                                    cfg["UsedOtpTokens"] = MergeUsedOtpTokensCsv(dOtp, GetStr(cfg, "UsedOtpTokens", ""));
                                }
                                foreach (KeyValuePair<string, object> dkv in diskNow)
                                {
                                    if (dkv.Key != null &&
                                        (string.Equals(dkv.Key, "WakeScheduleLastRunKey", StringComparison.OrdinalIgnoreCase) ||
                                         dkv.Key.StartsWith("WakeScheduleLastRunKey_", StringComparison.OrdinalIgnoreCase)))
                                    {
                                        string dWake = Convert.ToString(dkv.Value) ?? string.Empty;
                                        if (!string.IsNullOrEmpty(dWake))
                                        {
                                            string cWake = GetStr(cfg, dkv.Key, "");
                                            if (string.IsNullOrEmpty(cWake) || string.CompareOrdinal(dWake, cWake) > 0)
                                            {
                                                cfg[dkv.Key] = dWake;
                                            }
                                        }
                                    }
                                }
                            }
                            if (!_portable)
                            {
                                using (RegistryKey rkCur = OpenHklm64SubKey(RegAppSecPath, false))
                                {
                                    if (rkCur != null)
                                    {
                                        int rPinS = Convert.ToInt32(rkCur.GetValue("PinFailedStreak", 0));
                                        int cPinS = 0; int.TryParse(GetStr(cfg, "PinFailedStreak", "0"), out cPinS);
                                        if (rPinS > cPinS) cfg["PinFailedStreak"] = rPinS;
                                        long rPinL = 0L, cPinL = 0L;
                                        long.TryParse(Convert.ToString(rkCur.GetValue("PinLockoutUntilTicks", "0")), out rPinL);
                                        long.TryParse(GetStr(cfg, "PinLockoutUntilTicks", "0"), out cPinL);
                                        if (rPinL > cPinL) cfg["PinLockoutUntilTicks"] = rPinL.ToString();
                                        int rRecS = Convert.ToInt32(rkCur.GetValue("RecoveryFailedStreak", 0));
                                        int cRecS = 0; int.TryParse(GetStr(cfg, "RecoveryFailedStreak", "0"), out cRecS);
                                        if (rRecS > cRecS) cfg["RecoveryFailedStreak"] = rRecS;
                                        long rRecL = 0L, cRecL = 0L;
                                        long.TryParse(Convert.ToString(rkCur.GetValue("RecoveryLockoutUntilTicks", "0")), out rRecL);
                                        long.TryParse(GetStr(cfg, "RecoveryLockoutUntilTicks", "0"), out cRecL);
                                        if (rRecL > cRecL) cfg["RecoveryLockoutUntilTicks"] = rRecL.ToString();
                                        string rOtp = Convert.ToString(rkCur.GetValue("UsedOtpTokens", ""));
                                        if (!string.IsNullOrEmpty(rOtp))
                                        {
                                            cfg["UsedOtpTokens"] = MergeUsedOtpTokensCsv(rOtp, GetStr(cfg, "UsedOtpTokens", ""));
                                        }
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                    WriteFileAtomicWithBackupCore(_securityFile, _json.Serialize(cfg));
                }
                finally
                {
                    if (xMtx != null)
                    {
                        if (heldMtx) { try { xMtx.ReleaseMutex(); } catch { } }
                        try { xMtx.Dispose(); } catch { }
                    }
                }
            }
            UpdateCachedIntendedReadOnlyFromConfig(cfg, true);

            if (_portable || _uninstalled)
            {
                if (!_uninstalled) RefreshHubSharedPolicySnapshotIfActive();
                return;
            }

            try
            {
                HardenSecretRegistryKey(RegAppSecPath);
                using (RegistryKey rk = CreateHklm64SubKey(RegAppSecPath))
                {
                    if (rk != null)
                    {
                        bool pinOn = GetBool(cfg, "PinEnabled", false);
                        rk.SetValue("PinEnabled", pinOn ? 1 : 0, RegistryValueKind.DWord);
                        rk.SetValue("Salt", GetStr(cfg, "Salt", ""), RegistryValueKind.String);
                        rk.SetValue("PinHash", GetStr(cfg, "PinHash", ""), RegistryValueKind.String);
                        rk.SetValue("RecoverySalt", GetStr(cfg, "RecoverySalt", ""), RegistryValueKind.String);
                        rk.SetValue("RecoveryHash", GetStr(cfg, "RecoveryHash", ""), RegistryValueKind.String);
                        rk.SetValue("OtpSecret", GetStr(cfg, "OtpSecret", ""), RegistryValueKind.String);
                        rk.SetValue("FleetRole", NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")), RegistryValueKind.String);
                        // V21-M2: Mirror union-merged UsedOtpTokens to HKLM AND only overwrite lockout counters in HKLM when lockoutDirty==true!
                        string mergedRegOtp = MergeUsedOtpTokensCsv(Convert.ToString(rk.GetValue("UsedOtpTokens", "")), GetStr(cfg, "UsedOtpTokens", ""));
                        if (!string.IsNullOrEmpty(mergedRegOtp))
                        {
                            rk.SetValue("UsedOtpTokens", mergedRegOtp, RegistryValueKind.String);
                        }
                        if (lockoutDirty)
                        {
                            int streakVal = 0;
                            int.TryParse(GetStr(cfg, "PinFailedStreak", "0"), out streakVal);
                            rk.SetValue("PinFailedStreak", streakVal, RegistryValueKind.DWord);
                            rk.SetValue("PinLockoutUntilTicks", GetStr(cfg, "PinLockoutUntilTicks", "0"), RegistryValueKind.String);
                            int recStreakVal = 0;
                            int.TryParse(GetStr(cfg, "RecoveryFailedStreak", "0"), out recStreakVal);
                            rk.SetValue("RecoveryFailedStreak", recStreakVal, RegistryValueKind.DWord);
                            rk.SetValue("RecoveryLockoutUntilTicks", GetStr(cfg, "RecoveryLockoutUntilTicks", "0"), RegistryValueKind.String);
                        }
                    }
                }
            }
            catch { }

            RefreshHubSharedPolicySnapshotIfActive();
        }

        public static string ComputeSaltedHash(string salt, string secret)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] bytes = Encoding.UTF8.GetBytes(salt + ":" + secret);
                byte[] hash = sha.ComputeHash(bytes);
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        public static string ComputePbkdf2Hash(string salt, string secret, int iterations)
        {
            int iters = iterations < 10000 ? 60000 : iterations;
            byte[] saltBytes = Encoding.UTF8.GetBytes("DPUL3_KDF:" + (salt ?? string.Empty));
            using (Rfc2898DeriveBytes kdf = new Rfc2898DeriveBytes(secret ?? string.Empty, saltBytes, iters))
            {
                byte[] dk = kdf.GetBytes(32);
                return string.Format("pbkdf2${0}${1}", iters, BitConverter.ToString(dk).Replace("-", "").ToLowerInvariant());
            }
        }

        public static bool VerifySaltedHash(string salt, string secret, string storedHash)
        {
            if (string.IsNullOrEmpty(secret) || string.IsNullOrEmpty(storedHash)) return false;
            string s = storedHash.Trim();
            if (s.StartsWith("pbkdf2$", StringComparison.Ordinal))
            {
                string[] parts = s.Split('$');
                if (parts.Length != 3) return false;
                int iters;
                if (!int.TryParse(parts[1], out iters) || iters < 1000 || iters > 500000) return false;
                string computed = ComputePbkdf2Hash(salt, secret, iters);
                return FleetCrypto.ConstantTimeEquals(computed, s.ToLowerInvariant());
            }
            string legacy = ComputeSaltedHash(salt, secret);
            return FleetCrypto.ConstantTimeEquals(legacy, s.ToLowerInvariant());
        }

        public static string NormalizeRecoveryCode(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return string.Empty;
            return Regex.Replace(raw, @"[^A-Za-z0-9]", "").ToUpperInvariant();
        }

        private static string GenerateRandomRecoveryCode()
        {
            byte[] rand = new byte[12];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(rand);
            }
            StringBuilder sb = new StringBuilder(14);
            for (int i = 0; i < 12; i++)
            {
                if (i == 4 || i == 8) sb.Append('-');
                sb.Append(RecoveryAlphabet[rand[i] % RecoveryAlphabet.Length]);
            }
            return sb.ToString();
        }

        public bool IsPinConfigured()
        {
            bool secReadErr;
            Dictionary<string, object> cfg = LoadSecurityConfig(out secReadErr);
            if (secReadErr) return true;
            return GetBool(cfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cfg, "PinHash", ""));
        }

        public bool IsAgentWithoutPin()
        {
            // Distinguishes truly PIN-less Agents from PIN-enabled Agents where Admin's physical USB Master Key is plugged in!
            return IsAgentRoleActive() && !IsPinConfigured() && !IsPinRequired();
        }

        public bool IsPinRequired()
        {
            bool secReadErr;
            Dictionary<string, object> cfg = LoadSecurityConfig(out secReadErr);
            if (secReadErr) return true;
            bool pinSet = GetBool(cfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cfg, "PinHash", ""));
            if (!pinSet) return false;

            // Feature 1: If Admin's physical USB Master Key is plugged in right now, bypass PIN prompt & clear lockout
            if (GetBool(cfg, "MasterKeyEnabled", false) && IsMasterKeyPluggedInInternal(cfg, null))
            {
                if (GetStr(cfg, "PinFailedStreak", "0") != "0" || GetStr(cfg, "PinLockoutUntilTicks", "0") != "0")
                {
                    _gate.Wait();
                    try
                    {
                        bool re;
                        Dictionary<string, object> freshCfg = LoadSecurityConfig(out re);
                        if (!re)
                        {
                            freshCfg["PinFailedStreak"] = 0;
                            freshCfg["PinLockoutUntilTicks"] = "0";
                            freshCfg["__LockoutDirty"] = true;
                            SaveSecurityConfig(freshCfg);
                        }
                    }
                    finally { _gate.Release(); }
                }
                if (ShouldEmitCooldownAlert("MK_PIN_BYPASS"))
                {
                    string bypassedMk = FindPluggedMasterKeyNameInternal(cfg, null);
                    WriteLog("AUTH_OK", "Login otomatis menggunakan USB Kunci Admin (" + bypassedMk + ")");
                }
                return false;
            }
            return true;
        }

        public bool HasRecoveryKey()
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            return GetBool(cfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cfg, "RecoveryHash", ""));
        }

        public static int CalculatePinLockoutSeconds(int failedStreak)
        {
            if (failedStreak < 3 || (failedStreak % 3) != 0) return 0;
            if (failedStreak == 3) return 30;
            if (failedStreak == 6) return 60;
            return 120;
        }

        internal static int ComputeSafeLockoutRemainingSecondsForTest(string rawUntilTicks, out bool needsReclampOut)
        {
            return ComputeSafeLockoutRemainingSeconds(rawUntilTicks, out needsReclampOut);
        }

        private static int ComputeSafeLockoutRemainingSeconds(string rawUntilTicks, out bool needsReclampOut)
        {
            needsReclampOut = false;
            long untilTicks = 0L;
            if (!long.TryParse((rawUntilTicks ?? string.Empty).Trim(), out untilTicks) || untilTicks <= 0L)
            {
                return 0;
            }
            if (untilTicks > DateTime.MaxValue.Ticks)
            {
                needsReclampOut = true;
                return 0;
            }
            double secs = (new DateTime(untilTicks, DateTimeKind.Utc) - DateTime.UtcNow).TotalSeconds;
            if (secs <= 0.1) return 0;
            if (secs > 125.0)
            {
                needsReclampOut = true;
                return 120;
            }
            int ceiled = (int)Math.Ceiling(secs);
            return ceiled > 120 ? 120 : ceiled;
        }

        private void ReclampLockoutDeadlineInCfgLocked(Dictionary<string, object> cfg, string keyName, int clampedSecs)
        {
            if (cfg == null || string.IsNullOrEmpty(keyName)) return;
            cfg[keyName] = clampedSecs > 0 ? DateTime.UtcNow.AddSeconds(clampedSecs).Ticks.ToString() : "0";
            cfg["__LockoutDirty"] = true;
            SaveSecurityConfig(cfg);
        }

        public int GetPinLockoutRemainingSeconds()
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            bool needClamp;
            int rem = ComputeSafeLockoutRemainingSeconds(GetStr(cfg, "PinLockoutUntilTicks", "0"), out needClamp);
            if (needClamp)
            {
                try
                {
                    Dictionary<string, object> patch = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    patch["PinLockoutUntilTicks"] = rem > 0 ? DateTime.UtcNow.AddSeconds(rem).Ticks.ToString() : "0";
                    MergeExplicitFieldsIntoSecurityJson(patch);
                    if (!_portable)
                    {
                        cfg["PinLockoutUntilTicks"] = patch["PinLockoutUntilTicks"];
                        PersistLockoutCountersToRegistry(cfg);
                    }
                }
                catch { }
            }
            return rem;
        }

        public bool VerifyPinAttempt(string pin, out int lockoutSecondsOut, out int triesUntilLockoutOut)
        {
            lockoutSecondsOut = 0;
            triesUntilLockoutOut = 3;

            Dictionary<string, object> alertCfgSnap = null;
            int streakAfter = 0;
            int lockSecsAfter = 0;

            _gate.Wait();
            bool heldAuthMtx = false;
            Mutex authMtx = AcquireAuthCrossProcessMutex(out heldAuthMtx);
            try
            {
                // V21-M2: Fail closed if cross-process auth mutex could not be acquired (blocks parallel brute-force race!)
                if (!heldAuthMtx) return false;
                bool secReadErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out secReadErr);
                if (secReadErr && string.IsNullOrEmpty(GetStr(cfg, "PinHash", ""))) return false;
                bool pinClamp;
                int pinRem = ComputeSafeLockoutRemainingSeconds(GetStr(cfg, "PinLockoutUntilTicks", "0"), out pinClamp);
                if (pinClamp) ReclampLockoutDeadlineInCfgLocked(cfg, "PinLockoutUntilTicks", pinRem);
                if (pinRem > 0)
                {
                    lockoutSecondsOut = pinRem;
                    triesUntilLockoutOut = 0;
                    return false;
                }

                if (!secReadErr && !GetBool(cfg, "PinEnabled", false)) return true;

                string hash = GetStr(cfg, "PinHash", "");
                string salt = GetStr(cfg, "Salt", "");
                int streak = 0;
                int.TryParse(GetStr(cfg, "PinFailedStreak", "0"), out streak);

                if (!string.IsNullOrEmpty(pin) && VerifySaltedHash(salt, pin, hash))
                {
                    if (streak != 0 || GetStr(cfg, "PinLockoutUntilTicks", "0") != "0")
                    {
                        cfg["PinFailedStreak"] = 0;
                        cfg["PinLockoutUntilTicks"] = "0";
                        cfg["__LockoutDirty"] = true;
                        SaveSecurityConfig(cfg);
                    }
                    WriteLog("AUTH_OK", "Login aplikasi berhasil");
                    return true;
                }

                streak++;
                int lockSecs = CalculatePinLockoutSeconds(streak);
                cfg["PinFailedStreak"] = streak;
                if (lockSecs > 0)
                {
                    cfg["PinLockoutUntilTicks"] = DateTime.UtcNow.AddSeconds(lockSecs).Ticks.ToString();
                }
                cfg["__LockoutDirty"] = true;
                SaveSecurityConfig(cfg);
                streakAfter = streak;
                lockSecsAfter = lockSecs;
                alertCfgSnap = cfg;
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

            WriteLog("AUTH_FAIL", string.Format("PIN salah saat membuka aplikasi (gagal ke-{0})", streakAfter));

            if (lockSecsAfter > 0)
            {
                lockoutSecondsOut = lockSecsAfter;
                triesUntilLockoutOut = 0;
                string lockDetail = string.Format("Salah PIN {0}x beruntun. Akses dikunci {1} detik.", streakAfter, lockSecsAfter);
                WriteLog("AUTH_LOCKOUT", string.Format("Salah PIN {0}x -> dikunci {1} detik", streakAfter, lockSecsAfter));
                SendAlertFromConfigAsync(alertCfgSnap, string.Format("PIN Salah {0}x", streakAfter), lockDetail, true);
            }
            else
            {
                triesUntilLockoutOut = 3 - (streakAfter % 3);
            }
            return false;
        }

        public bool VerifyStartupPin(string pin, int attempt)
        {
            int lockSecs, remTries;
            return VerifyPinAttempt(pin, out lockSecs, out remTries);
        }

        public void MarkAuthenticated() { }

        private void EnsureNotServerManagedAgentInternal(Dictionary<string, object> cfg, string settingName)
        {
            bool readErr = false;
            Dictionary<string, object> cur = cfg;
            if (cur == null)
            {
                cur = LoadSecurityConfig(out readErr);
            }
            else
            {
                readErr = GetBool(cur, "__ReadError", false);
            }
            if (readErr || NormalizeFleetRole(GetStr(cur, "FleetRole", "Standalone")) == "Agent")
            {
                throw new InvalidOperationException("Pengaturan '" + settingName + "' dikelola dari PC Server (mode Klien).");
            }
        }

        // V4.2.0: Identify whether a Whitelist/Blacklist entry originated from PC Server (read-only on Agent) or local PC Klien.
        // Pre-v4.2.0 entries on an already-synced Agent without explicit Source default to Server (fail-safe upgrade).
        internal static bool IsPolicyEntryFromServer(Dictionary<string, object> entry, bool isAgentRole, bool hasSyncedPolicy)
        {
            if (entry == null) return false;
            string srcVal = GetStr(entry, "Source", "");
            if (string.Equals(srcVal, "Server", StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(srcVal, "Local", StringComparison.OrdinalIgnoreCase)) return false;
            return isAgentRole && hasSyncedPolicy;
        }

        // V4.2.0: Allow local per-PC Whitelist/Blacklist management on Agent PCs ONLY when PC Server has configured an active Admin PIN (PinEnabled + PinHash).
        private Dictionary<string, object> EnsureCanManageLocalDevicePolicyInternal(Dictionary<string, object> cfg, string settingName, out bool isAgentOut)
        {
            bool readErr = false;
            Dictionary<string, object> cur = cfg;
            if (cur == null)
            {
                cur = LoadSecurityConfig(out readErr);
            }
            else
            {
                readErr = GetBool(cur, "__ReadError", false);
            }
            if (readErr)
            {
                throw new InvalidOperationException("Gagal membaca konfigurasi keamanan lokal.");
            }
            isAgentOut = (NormalizeFleetRole(GetStr(cur, "FleetRole", "Standalone")) == "Agent");
            if (isAgentOut)
            {
                bool hasServerPin = GetBool(cur, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cur, "PinHash", ""));
                if (!hasServerPin)
                {
                    throw new InvalidOperationException("Pengaturan '" + settingName + "' pada mode Klien memerlukan PIN Pengaman aktif dari PC Server.");
                }
            }
            return cur;
        }

        // V22-H2: Backfill missing Source="Server" on legacy pre-v4.2.0 entries BEFORE clearing HubPolicyAppliedHash on a synced/approved Agent
        private void BackfillLegacyServerSourceOnSyncedAgentLocked(Dictionary<string, object> cfg)
        {
            if (cfg == null) return;
            if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Agent") return;
            bool wasSyncedOrApproved =
                !string.IsNullOrEmpty(GetStr(cfg, "HubPolicyAppliedHash", "")) ||
                GetBool(cfg, "HubInitialDefaultModeApplied", false) ||
                string.Equals(GetStr(cfg, "EnrollmentStatus", ""), "Approved", StringComparison.OrdinalIgnoreCase);
            if (!wasSyncedOrApproved) return;

            List<Dictionary<string, object>> wl = LoadWhitelistRaw(false);
            bool wlDirty = false;
            for (int i = 0; i < wl.Count; i++)
            {
                if (wl[i] != null && string.IsNullOrEmpty(GetStr(wl[i], "Source", "")))
                {
                    wl[i]["Source"] = "Server";
                    wlDirty = true;
                }
            }
            if (wlDirty) SaveWhitelistRaw(wl);

            List<Dictionary<string, object>> bl = LoadBlacklistRaw();
            bool blDirty = false;
            for (int i = 0; i < bl.Count; i++)
            {
                if (bl[i] != null && string.IsNullOrEmpty(GetStr(bl[i], "Source", "")))
                {
                    bl[i]["Source"] = "Server";
                    blDirty = true;
                }
            }
            if (blDirty) SaveBlacklistRaw(bl);
        }

        // V22-H3: Determine whether a Blacklist entry (InstanceId / Serial / boundary / Model HardwareId) conflicts with a registered Master Key
        private static bool DoesBlacklistEntryConflictWithMasterKey(string blInst, string blHw, string blSer, string blScope, MasterKeyItem mk)
        {
            if (mk == null) return false;
            string nInst = (blInst ?? string.Empty).Trim();
            string nHw = (blHw ?? string.Empty).Trim();
            string nSer = (blSer ?? string.Empty).Trim();
            bool isModel = string.Equals(blScope, "Model", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(mk.InstanceId) && !string.IsNullOrEmpty(nInst) &&
                string.Equals(mk.InstanceId, nInst, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(mk.Serial))
            {
                bool hwCompat = string.IsNullOrEmpty(mk.HardwareId) || string.IsNullOrEmpty(nHw) ||
                                string.Equals(mk.HardwareId, nHw, StringComparison.OrdinalIgnoreCase);
                if (!string.IsNullOrEmpty(nSer) && hwCompat &&
                    string.Equals(mk.Serial, nSer, StringComparison.OrdinalIgnoreCase)) return true;
                if (!string.IsNullOrEmpty(nInst) && hwCompat &&
                    IsSerialBoundaryMatch(nInst, mk.Serial)) return true;
            }
            if (isModel && !string.IsNullOrEmpty(mk.HardwareId) && !string.IsNullOrEmpty(nHw) &&
                string.Equals(mk.HardwareId, nHw, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool DoesBlacklistDictConflictWithAnyMasterKey(Dictionary<string, object> blEntry, List<MasterKeyItem> mks)
        {
            if (blEntry == null || mks == null || mks.Count == 0) return false;
            string bInst = GetStr(blEntry, "InstanceId", "");
            string bHw = GetStr(blEntry, "HardwareId", "");
            string bSer = GetStr(blEntry, "SerialNumber", "");
            string bSc = GetStr(blEntry, "MatchScope", "Model");
            for (int i = 0; i < mks.Count; i++)
            {
                if (DoesBlacklistEntryConflictWithMasterKey(bInst, bHw, bSer, bSc, mks[i])) return true;
            }
            return false;
        }

        private static long ParseWhitelistExpiryTicks(Dictionary<string, object> entry)
        {
            if (entry == null) return 0L;
            long t;
            if (!long.TryParse(GetStr(entry, "ExpiresAtTicks", "0"), out t) || t < 0L) return 0L;
            return t;
        }

        // V22-M1 / V22.2: Scope- & lifetime-aware Whitelist subsumption check (never drops wider Model or Permanent Local WL when Server only has narrow Serial or Temporary WL!)
        private static bool IsWhitelistEntrySubsumedByList(Dictionary<string, object> candidate, List<Dictionary<string, object>> coveringList, long nowTicks)
        {
            if (candidate == null || coveringList == null || coveringList.Count == 0) return false;
            string cInst = GetStr(candidate, "InstanceId", "").Trim();
            string cHw = GetStr(candidate, "HardwareId", "").Trim();
            string cSer = GetStr(candidate, "SerialNumber", "").Trim();
            string cSc = GetStr(candidate, "MatchScope", "Serial").Trim();
            bool cIsModel = string.Equals(cSc, "Model", StringComparison.OrdinalIgnoreCase);
            long cExp = ParseWhitelistExpiryTicks(candidate);
            for (int i = 0; i < coveringList.Count; i++)
            {
                Dictionary<string, object> cov = coveringList[i];
                if (cov == null) continue;
                long covExp = ParseWhitelistExpiryTicks(cov);
                if (covExp > 0L && nowTicks > 0L && covExp <= nowTicks) continue;
                bool lifetimeCovers = (covExp == 0L) || (cExp > 0L && covExp >= cExp);
                if (!lifetimeCovers) continue;

                string covInst = GetStr(cov, "InstanceId", "").Trim();
                string covHw = GetStr(cov, "HardwareId", "").Trim();
                string covSer = GetStr(cov, "SerialNumber", "").Trim();
                string covSc = GetStr(cov, "MatchScope", "Serial").Trim();
                bool covIsModel = string.Equals(covSc, "Model", StringComparison.OrdinalIgnoreCase);
                if ((!cIsModel || covIsModel) && !string.IsNullOrEmpty(cInst) && !string.IsNullOrEmpty(covInst) &&
                    string.Equals(cInst, covInst, StringComparison.OrdinalIgnoreCase)) return true;
                if (covIsModel && !string.IsNullOrEmpty(covHw) && !string.IsNullOrEmpty(cHw) &&
                    string.Equals(covHw, cHw, StringComparison.OrdinalIgnoreCase)) return true;
                if (!cIsModel && !covIsModel && !string.IsNullOrEmpty(cSer) && !string.IsNullOrEmpty(covSer) &&
                    string.Equals(cSer, covSer, StringComparison.OrdinalIgnoreCase) &&
                    (string.IsNullOrEmpty(cHw) || string.IsNullOrEmpty(covHw) ||
                     string.Equals(cHw, covHw, StringComparison.OrdinalIgnoreCase))) return true;
            }
            return false;
        }

        public string SavePinWithRecovery(string newPin)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "PIN Pengaman");
                byte[] sb = new byte[16];
                byte[] rb = new byte[16];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(sb);
                    rng.GetBytes(rb);
                }
                string salt = Convert.ToBase64String(sb);
                string recSalt = Convert.ToBase64String(rb);
                string recCode = GenerateRandomRecoveryCode();
                string normRec = NormalizeRecoveryCode(recCode);

                cfg["Salt"] = salt;
                cfg["PinHash"] = ComputePbkdf2Hash(salt, newPin, 60000);
                cfg["RecoverySalt"] = recSalt;
                cfg["RecoveryHash"] = ComputePbkdf2Hash(recSalt, "REC:" + normRec, 60000);
                cfg["PinEnabled"] = true;
                cfg["PinFailedStreak"] = 0;
                cfg["PinLockoutUntilTicks"] = "0";
                cfg["__LockoutDirty"] = true;
                SaveSecurityConfig(cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog("PIN_SET", "PIN dipasang/diperbarui beserta Kode Pemulihan");
                return recCode;
            }
            finally { _gate.Release(); }
        }

        public void SavePin(string newPin)
        {
            SavePinWithRecovery(newPin);
        }

        public bool IsAgentRoleActive()
        {
            bool readErr;
            Dictionary<string, object> cfg = LoadSecurityConfig(out readErr);
            if (readErr) return true;
            return NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Agent";
        }

        public static bool IsSystemProtectionActiveOnHost()
        {
            if (IsInstalledInSystem()) return true;
            try
            {
                using (RegistryKey rk = OpenHklm64SubKey(RegAppSecPath, false))
                {
                    if (rk != null)
                    {
                        int regPin = Convert.ToInt32(rk.GetValue("PinEnabled", 0));
                        string regHash = Convert.ToString(rk.GetValue("PinHash", ""));
                        if (regPin == 1 && !string.IsNullOrEmpty(regHash)) return true;
                        string regRole = NormalizeFleetRole(Convert.ToString(rk.GetValue("FleetRole", "")));
                        if (regRole == "Agent") return true;
                    }
                }
            }
            catch { }
            string hostData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Daysproject\USBLock");
            return IsSystemProtectionActiveInDir(hostData);
        }

        public static bool IsSystemProtectionActiveInDir(string dataDir)
        {
            try
            {
                if (string.IsNullOrEmpty(dataDir)) return false;
                string secPath = Path.Combine(dataDir, "config", "security.json");
                string bakPath = secPath + ".bak";
                bool hasMain = File.Exists(secPath);
                bool hasBak = File.Exists(bakPath);
                if (!hasMain && !hasBak) return false;
                JavaScriptSerializer js = new JavaScriptSerializer();
                Dictionary<string, object> cfg = null;
                if (hasMain)
                {
                    try { cfg = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(secPath, Encoding.UTF8)); }
                    catch { cfg = null; }
                }
                if (cfg == null && hasBak)
                {
                    try { cfg = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(bakPath, Encoding.UTF8)); }
                    catch { cfg = null; }
                }
                if (cfg == null) return true;
                bool pinOn = GetBool(cfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cfg, "PinHash", ""));
                string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
                return pinOn || role == "Agent";
            }
            catch
            {
                return true;
            }
        }

        public int GetRecoveryLockoutRemainingSeconds()
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            bool needClamp;
            int rem = ComputeSafeLockoutRemainingSeconds(GetStr(cfg, "RecoveryLockoutUntilTicks", "0"), out needClamp);
            if (needClamp)
            {
                try
                {
                    Dictionary<string, object> patch = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    patch["RecoveryLockoutUntilTicks"] = rem > 0 ? DateTime.UtcNow.AddSeconds(rem).Ticks.ToString() : "0";
                    MergeExplicitFieldsIntoSecurityJson(patch);
                    if (!_portable)
                    {
                        cfg["RecoveryLockoutUntilTicks"] = patch["RecoveryLockoutUntilTicks"];
                        PersistLockoutCountersToRegistry(cfg);
                    }
                }
                catch { }
            }
            return rem;
        }

        public bool ResetPinWithRecoveryKey(string recoveryInput)
        {
            Dictionary<string, object> failCfgSnap = null;
            int failStreakAfter = 0;

            _gate.Wait();
            bool heldAuthMtx = false;
            Mutex authMtx = AcquireAuthCrossProcessMutex(out heldAuthMtx);
            try
            {
                // V21-M2: Fail closed if cross-process auth mutex could not be acquired
                if (!heldAuthMtx) return false;
                bool secReadErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out secReadErr);
                string recHash = GetStr(cfg, "RecoveryHash", "");
                if (secReadErr && string.IsNullOrEmpty(recHash)) return false;

                bool recClamp;
                int recRem = ComputeSafeLockoutRemainingSeconds(GetStr(cfg, "RecoveryLockoutUntilTicks", "0"), out recClamp);
                if (recClamp) ReclampLockoutDeadlineInCfgLocked(cfg, "RecoveryLockoutUntilTicks", recRem);
                if (recRem > 0)
                {
                    WriteLog("RECOVERY_LOCKOUT", "Percobaan Kode Pemulihan ditolak (sedang masa kunci sementara)");
                    return false;
                }
                string recSalt = GetStr(cfg, "RecoverySalt", "");
                string norm = NormalizeRecoveryCode(recoveryInput);
                if (string.IsNullOrEmpty(recHash) || norm.Length < 8 || !VerifySaltedHash(recSalt, "REC:" + norm, recHash))
                {
                    int streak = 0;
                    int.TryParse(GetStr(cfg, "RecoveryFailedStreak", "0"), out streak);
                    streak++;
                    int lockSecs = CalculatePinLockoutSeconds(streak);
                    cfg["RecoveryFailedStreak"] = streak;
                    if (lockSecs > 0)
                    {
                        cfg["RecoveryLockoutUntilTicks"] = DateTime.UtcNow.AddSeconds(lockSecs).Ticks.ToString();
                    }
                    cfg["__LockoutDirty"] = true;
                    SaveSecurityConfig(cfg);
                    failStreakAfter = streak;
                    failCfgSnap = cfg;
                    WriteLog("RECOVERY_FAIL", string.Format("Kode Pemulihan salah ({0}x{1})", streak, lockSecs > 0 ? (", dikunci " + lockSecs + " dtk") : ""));
                    return false;
                }

                cfg["PinFailedStreak"] = 0;
                cfg["PinLockoutUntilTicks"] = "0";
                cfg["RecoveryFailedStreak"] = 0;
                cfg["RecoveryLockoutUntilTicks"] = "0";
                cfg["__LockoutDirty"] = true;
                bool isAgent = secReadErr || NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Agent";
                if (isAgent)
                {
                    // Mode Klien (atau security.json korup): izinkan masuk darurat admin tanpa menghapus PIN atau membuka Kunci Alat Windows
                    SaveSecurityConfig(cfg);
                    WriteLog("PIN_RECOVERY", secReadErr
                        ? "Masuk darurat memakai Kode Pemulihan (mirror HKLM; pengaturan sistem dipertahankan karena security.json rusak)"
                        : "Masuk darurat mode Klien memakai Kode Pemulihan (kebijakan PIN & Pengaturan Sistem Server tetap terjaga)");
                    SendAlertFromConfigAsync(cfg, "Masuk Darurat", "Admin masuk ke PC Klien lewat Kode Pemulihan Server. PIN & Pengaturan Sistem tetap aktif.", true);
                    return true;
                }

                cfg["PinEnabled"] = false;
                cfg["Salt"] = "";
                cfg["PinHash"] = "";
                cfg["RecoverySalt"] = "";
                cfg["RecoveryHash"] = "";
                cfg["LockRegedit"] = false;
                cfg["LockDeviceManager"] = false;
                cfg["LockTaskManager"] = false;
                cfg["LockTerminal"] = false;
                cfg["LockDiskPart"] = false;
                if (!_portable) ApplySystemLockCore(false, false, false, false, false);
                SaveSecurityConfig(cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog("PIN_RECOVERY", "PIN direset menggunakan Kode Pemulihan Darurat");
                SendAlertFromConfigAsync(cfg, "PIN Direset", "PIN dihapus memakai Kode Pemulihan.", true);
                return true;
            }
            finally
            {
                if (authMtx != null)
                {
                    if (heldAuthMtx) { try { authMtx.ReleaseMutex(); } catch { } }
                    try { authMtx.Dispose(); } catch { }
                }
                _gate.Release();
                if (failStreakAfter >= 3 && failCfgSnap != null)
                {
                    SendAlertFromConfigAsync(failCfgSnap, "Kode Pemulihan Salah (" + failStreakAfter + "x)",
                        "Salah kode pemulihan " + failStreakAfter + "x beruntun.", true);
                }
            }
        }

        public void DisablePin()
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "PIN Pengaman");
                cfg["PinEnabled"] = false;
                cfg["Salt"] = "";
                cfg["PinHash"] = "";
                cfg["RecoverySalt"] = "";
                cfg["RecoveryHash"] = "";
                cfg["PinFailedStreak"] = 0;
                cfg["PinLockoutUntilTicks"] = "0";
                cfg["__LockoutDirty"] = true;
                SaveSecurityConfig(cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog("PIN_DISABLE", "PIN dihapus");
            }
            finally { _gate.Release(); }
        }

        public bool SetPinEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "PIN Pengaman");
                if (enabled && string.IsNullOrEmpty(GetStr(cfg, "PinHash", "")))
                {
                    return false;
                }
                cfg["PinEnabled"] = enabled;
                cfg["PinFailedStreak"] = 0;
                cfg["PinLockoutUntilTicks"] = "0";
                cfg["__LockoutDirty"] = true;
                SaveSecurityConfig(cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog(enabled ? "PIN_ENABLE" : "PIN_DISABLE", enabled ? "PIN Pengaman diaktifkan" : "PIN Pengaman dimatikan");
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool VerifyLocalPinExact(string pin)
        {
            bool secReadErr;
            Dictionary<string, object> cfg = LoadSecurityConfig(out secReadErr);
            string hash = GetStr(cfg, "PinHash", "");
            string salt = GetStr(cfg, "Salt", "");
            if (secReadErr && string.IsNullOrEmpty(hash)) return false;
            if (!secReadErr && !GetBool(cfg, "PinEnabled", false)) return true;
            if (string.IsNullOrEmpty(hash)) return false;
            return !string.IsNullOrEmpty(pin) && VerifySaltedHash(salt, pin, hash);
        }

        public string RegenerateLocalTempPin()
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "PIN Sementara");
                int curSlot = GetOtpWindowSlot(DateTime.UtcNow);
                int nextSlot = (curSlot + 1) % 10000;
                string oldSec = GetStr(cfg, "OtpSecret", "");
                string oldPin = ComputeServerTempPinForSlot(oldSec, curSlot);
                string oldNextPin = ComputeServerTempPinForSlot(oldSec, nextSlot);
                string newSecret = "";
                string newPin = oldPin;
                for (int attempt = 0; attempt < 8; attempt++)
                {
                    newSecret = GenerateRandomRecoveryCode().Replace("-", "") + GenerateRandomRecoveryCode().Replace("-", "");
                    newPin = ComputeServerTempPinForSlot(newSecret, curSlot);
                    string newNextPin = ComputeServerTempPinForSlot(newSecret, nextSlot);
                    if (!string.IsNullOrEmpty(newPin) &&
                        !string.Equals(newPin, oldPin, StringComparison.Ordinal) &&
                        !string.Equals(newNextPin, oldPin, StringComparison.Ordinal) &&
                        !string.Equals(newNextPin, oldNextPin, StringComparison.Ordinal)) break;
                }
                cfg["OtpSecret"] = newSecret;
                SaveSecurityConfig(cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog("OTP_REGEN", "PIN Sementara dibuat ulang");
                int postSlot = GetOtpWindowSlot(DateTime.UtcNow);
                if (postSlot != curSlot) newPin = ComputeServerTempPinForSlot(newSecret, postSlot);
                return newPin;
            }
            finally { _gate.Release(); }
        }

        // ---------------- SYSTEM LOCK (ANTI-BYPASS) & TRAY OPTION ----------------

        // V18-C1 / V18-H8: Traverse user hives strictly via REG_OPTION_OPEN_LINK + REG_OPTION_BACKUP_RESTORE (blocks REG_LINK HKLM deletion AND user DENY ACE bypass!)
        private static void ApplyUserHivePolicy(RegistryKey rootHive, bool lockRegedit, bool lockDevMgmt, bool lockTaskMgr, bool lockTerminal, bool lockDiskPart)
        {
            if (rootHive == null) return;
            const bool useBR = true;
            int remDummy;
            try
            {
                if (lockRegedit) NativeWin32.SafeSetUserHiveDwordNoLink(rootHive, RegUserSysPolPath, "DisableRegistryTools", 1U, useBR);
                else NativeWin32.SafeDeleteUserHiveValuesNoLink(rootHive, RegUserSysPolPath, new string[] { "DisableRegistryTools" }, useBR, out remDummy);

                if (lockTaskMgr) NativeWin32.SafeSetUserHiveDwordNoLink(rootHive, RegUserSysPolPath, "DisableTaskMgr", 1U, useBR);
                else NativeWin32.SafeDeleteUserHiveValuesNoLink(rootHive, RegUserSysPolPath, new string[] { "DisableTaskMgr" }, useBR, out remDummy);
            }
            catch { }

            try
            {
                if (lockTerminal) NativeWin32.SafeSetUserHiveDwordNoLink(rootHive, RegUserWinSysPolPath, "DisableCMD", 1U, useBR);
                else NativeWin32.SafeDeleteUserHiveValuesNoLink(rootHive, RegUserWinSysPolPath, new string[] { "DisableCMD" }, useBR, out remDummy);
            }
            catch { }

            try
            {
                string disallowSubKey = RegUserExplorerPolPath + @"\DisallowRun";
                if (lockTerminal || lockDiskPart)
                {
                    if (lockTerminal)
                    {
                        NativeWin32.SafeSetUserHiveStringNoLink(rootHive, disallowSubKey, "USBLock_ps1", "powershell.exe", useBR);
                        NativeWin32.SafeSetUserHiveStringNoLink(rootHive, disallowSubKey, "USBLock_ps2", "powershell_ise.exe", useBR);
                        NativeWin32.SafeSetUserHiveStringNoLink(rootHive, disallowSubKey, "USBLock_ps3", "pwsh.exe", useBR);
                        NativeWin32.SafeSetUserHiveStringNoLink(rootHive, disallowSubKey, "USBLock_wt", "wt.exe", useBR);
                        NativeWin32.SafeSetUserHiveStringNoLink(rootHive, disallowSubKey, "USBLock_wt2", "WindowsTerminal.exe", useBR);
                    }
                    else
                    {
                        NativeWin32.SafeDeleteUserHiveValuesNoLink(rootHive, disallowSubKey, new string[] { "USBLock_ps1", "USBLock_ps2", "USBLock_ps3", "USBLock_wt", "USBLock_wt2" }, useBR, out remDummy);
                    }
                    if (lockDiskPart) NativeWin32.SafeSetUserHiveStringNoLink(rootHive, disallowSubKey, "USBLock_dp", "diskpart.exe", useBR);
                    else NativeWin32.SafeDeleteUserHiveValuesNoLink(rootHive, disallowSubKey, new string[] { "USBLock_dp" }, useBR, out remDummy);
                    NativeWin32.SafeSetUserHiveDwordNoLink(rootHive, RegUserExplorerPolPath, "DisallowRun", 1U, useBR);
                }
                else
                {
                    int remDr;
                    NativeWin32.SafeDeleteUserHiveValuesNoLink(rootHive, disallowSubKey, new string[] { "USBLock_ps1", "USBLock_ps2", "USBLock_ps3", "USBLock_wt", "USBLock_wt2", "USBLock_dp" }, useBR, out remDr);
                    if (remDr == 0)
                    {
                        NativeWin32.SafeDeleteUserHiveValuesNoLink(rootHive, RegUserExplorerPolPath, new string[] { "DisallowRun" }, useBR, out remDummy);
                    }
                }
            }
            catch { }

            try
            {
                if (lockDevMgmt)
                {
                    NativeWin32.SafeSetUserHiveDwordNoLink(rootHive, RegMmcDevMgmtPath, "Restrict_Run", 1U, useBR);
                    NativeWin32.SafeSetUserHiveDwordNoLink(rootHive, RegMmcDevMgmtExtPath, "Restrict_Run", 1U, useBR);
                }
                else
                {
                    NativeWin32.SafeDeleteUserHiveSubKeyTreeNoLink(rootHive, RegMmcDevMgmtPath, useBR);
                    NativeWin32.SafeDeleteUserHiveSubKeyTreeNoLink(rootHive, RegMmcDevMgmtExtPath, useBR);
                }
            }
            catch { }
        }

        private static bool IsRunningAsLocalSystem()
        {
            try
            {
                using (System.Security.Principal.WindowsIdentity wi = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    return wi != null && wi.IsSystem;
                }
            }
            catch { return false; }
        }

        private void ApplySystemLockCore(bool lockRegedit, bool lockDevMgmt, bool lockTaskMgr, bool lockTerminal, bool lockDiskPart)
        {
            if (_portable) return;
            bool isSystem = IsRunningAsLocalSystem();
            if (!isSystem)
            {
                ApplyUserHivePolicy(Registry.CurrentUser, lockRegedit, lockDevMgmt, lockTaskMgr, lockTerminal, lockDiskPart);
            }
            else if (!lockRegedit && !lockDevMgmt && !lockTaskMgr && !lockTerminal && !lockDiskPart)
            {
                // Clean any legacy locks accidentally written to S-1-5-18 in earlier versions
                ApplyUserHivePolicy(Registry.CurrentUser, false, false, false, false, false);
            }
            try
            {
                bool anyToolLockOn = lockRegedit || lockDevMgmt || lockTaskMgr || lockTerminal || lockDiskPart;
                HashSet<string> cleanedSidsNow = anyToolLockOn ? null : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string[] sids = Registry.Users.GetSubKeyNames();
                foreach (string sid in sids)
                {
                    bool isTargetUser = RxUserSid.IsMatch(sid);
                    bool isLegacySystemClean = !anyToolLockOn
                        && (string.Equals(sid, "S-1-5-18", StringComparison.OrdinalIgnoreCase) || string.Equals(sid, ".DEFAULT", StringComparison.OrdinalIgnoreCase));
                    if (!isTargetUser && !isLegacySystemClean) continue;
                    try
                    {
                        string sidCopy = sid;
                        bool legClean = isLegacySystemClean;
                        bool okSid = NativeWin32.SafeWithUserSidHiveNoLink(sidCopy, true, delegate(RegistryKey userRoot)
                        {
                            ApplyUserHivePolicy(userRoot,
                                legClean ? false : lockRegedit,
                                legClean ? false : lockDevMgmt,
                                legClean ? false : lockTaskMgr,
                                legClean ? false : lockTerminal,
                                legClean ? false : lockDiskPart);
                        });
                        if (okSid && isTargetUser && cleanedSidsNow != null) cleanedSidsNow.Add(sid);
                    }
                    catch { }
                }
                // V17-M7: _syncedUserSids strictly tracks currently mounted SIDs verified clean in the all-OFF state
                lock (_syncedUserSids)
                {
                    _syncedUserSids.Clear();
                    if (cleanedSidsNow != null)
                    {
                        foreach (string cs in cleanedSidsNow) _syncedUserSids.Add(cs);
                    }
                }
            }
            catch { }

            // V18-H8: Machine-wide HKLM enforcement for TaskMgr & Regedit (cannot be bypassed by standard-user HKCU DENY ACE)
            try
            {
                if (lockRegedit) SetRegDword(RegUserSysPolPath, "DisableRegistryTools", 1);
                else DeleteRegValue(RegUserSysPolPath, "DisableRegistryTools");
                if (lockTaskMgr) SetRegDword(RegUserSysPolPath, "DisableTaskMgr", 1);
                else DeleteRegValue(RegUserSysPolPath, "DisableTaskMgr");
            }
            catch { }

            // Kernel CreateProcess IFEO block on diskpart.exe and (V18-H8 / V19-H5) PowerShell/WT/WindowsTerminal shells when LockTerminal is active
            ApplyIfeoBlockForExe("diskpart.exe", lockDiskPart);
            ApplyIfeoBlockForExe("powershell.exe", lockTerminal);
            ApplyIfeoBlockForExe("powershell_ise.exe", lockTerminal);
            ApplyIfeoBlockForExe("pwsh.exe", lockTerminal);
            ApplyIfeoBlockForExe("wt.exe", lockTerminal);
            ApplyIfeoBlockForExe("WindowsTerminal.exe", lockTerminal);
        }

        internal static string GetQualifiedIfeoDebuggerPath()
        {
            return Path.Combine(Environment.SystemDirectory, "systray.exe");
        }

        private static void ApplyIfeoBlockForExe(string exeName, bool enableBlock)
        {
            try
            {
                string path = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" + exeName;
                string qualifiedDbg = GetQualifiedIfeoDebuggerPath();
                if (enableBlock)
                {
                    using (RegistryKey ifeo = CreateHklm64SubKey(path))
                    {
                        // V19-H5 / V21-L6: Fully qualified System32\systray.exe in native 64-bit HKLM IFEO view
                        if (ifeo != null) ifeo.SetValue("Debugger", qualifiedDbg, RegistryValueKind.String);
                    }
                }
                else
                {
                    using (RegistryKey ifeo = OpenHklm64SubKey(path, true))
                    {
                        if (ifeo != null)
                        {
                            string dbg = Convert.ToString(ifeo.GetValue("Debugger", ""));
                            if (string.Equals(dbg, qualifiedDbg, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(dbg, "systray.exe", StringComparison.OrdinalIgnoreCase))
                            {
                                ifeo.DeleteValue("Debugger", false);
                            }
                        }
                    }
                }
            }
            catch { }
        }

        public void SyncSystemToolLocksForCurrentUsersPass()
        {
            if (_portable || _uninstalled || _disposed) return;
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                ApplySystemLockCore(
                    GetBool(cfg, "LockRegedit", false),
                    GetBool(cfg, "LockDeviceManager", false),
                    GetBool(cfg, "LockTaskManager", false),
                    GetBool(cfg, "LockTerminal", false),
                    GetBool(cfg, "LockDiskPart", false));
            }
            catch { }
        }

        private void CleanOfflineUserProfilesSystemLocksForUninstall()
        {
            if (_portable) return;
            try
            {
                HashSet<string> mountedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (string s in Registry.Users.GetSubKeyNames())
                    {
                        if (!string.IsNullOrEmpty(s)) mountedSids.Add(s);
                    }
                }
                catch { }

                using (RegistryKey profList = OpenHklm64SubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", false))
                {
                    if (profList == null) return;
                    foreach (string sid in profList.GetSubKeyNames())
                    {
                        if (string.IsNullOrEmpty(sid) || !RxUserSid.IsMatch(sid) || mountedSids.Contains(sid)) continue;
                        try
                        {
                            using (RegistryKey pk = profList.OpenSubKey(sid, false))
                            {
                                if (pk == null) continue;
                                string rawPath = Convert.ToString(pk.GetValue("ProfileImagePath", "")) ?? string.Empty;
                                if (string.IsNullOrWhiteSpace(rawPath)) continue;
                                string profDir = Environment.ExpandEnvironmentVariables(rawPath.Trim());
                                string ntuserDat = Path.Combine(profDir, "NTUSER.DAT");
                                NativeWin32.TryCleanOfflineUserHive(ntuserDat, delegate(RegistryKey offlineRoot)
                                {
                                    ApplyUserHivePolicy(offlineRoot, false, false, false, false, false);
                                    int remAuto;
                                    NativeWin32.SafeDeleteUserHiveValuesNoLink(offlineRoot, RegUserExplorerPolPath, new string[] { "NoDriveTypeAutoRun", "NoAutorun" }, true, out remAuto);
                                });
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        public void SetSystemLockOptions(bool lockRegedit, bool lockDevMgmt, bool lockTaskMgr)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            SetSystemLockOptions(
                lockRegedit,
                lockDevMgmt,
                lockTaskMgr,
                GetBool(cfg, "LockTerminal", false),
                GetBool(cfg, "LockDiskPart", false));
        }

        public void SetSystemLockOptions(bool lockRegedit, bool lockDevMgmt, bool lockTaskMgr, bool lockTerminal, bool lockDiskPart)
        {
            if (_uninstalled) return;
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Kunci Alat Windows");
                cfg["LockRegedit"] = lockRegedit;
                cfg["LockDeviceManager"] = lockDevMgmt;
                cfg["LockTaskManager"] = lockTaskMgr;
                cfg["LockTerminal"] = lockTerminal;
                cfg["LockDiskPart"] = lockDiskPart;
                ApplySystemLockCore(lockRegedit, lockDevMgmt, lockTaskMgr, lockTerminal, lockDiskPart);
                SaveSecurityConfig(cfg);
                WriteLog("SYSTEM_LOCK", string.Format(
                    "Regedit={0}, DevMgmt={1}, TaskMgr={2}, Terminal={3}, DiskPart={4}",
                    lockRegedit, lockDevMgmt, lockTaskMgr, lockTerminal, lockDiskPart));
            }
            finally { _gate.Release(); }
        }

        public void SetMinimizeToTray(bool minimizeToTray)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Tutup ke System Tray");
                cfg["MinimizeToTray"] = minimizeToTray;
                SaveSecurityConfig(cfg);
            }
            finally { _gate.Release(); }
        }

        // ---------------- WINDOWS SERVICE (SYSTEM / BEFORE LOGIN) & AUTO-GUARD ----------------

        public static bool IsWindowsServiceInstalled()
        {
            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + WindowsServiceName, false))
                {
                    if (rk == null) return false;
                    object delFlag = rk.GetValue("DeleteFlag", null);
                    if (delFlag != null)
                    {
                        int df = 1;
                        try { df = Convert.ToInt32(delFlag); } catch { df = 1; }
                        if (df != 0) return false;
                    }
                    return true;
                }
            }
            catch { return false; }
        }

        private static bool RunScExe(string arguments)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Path.Combine(Environment.SystemDirectory, "sc.exe");
                psi.Arguments = arguments;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return false;
                    if (!p.WaitForExit(8000)) return false;
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        public static void StopWindowsServiceWait(int timeoutMs)
        {
            try
            {
                if (!IsWindowsServiceInstalled()) return;
                using (ServiceController sc = new ServiceController(WindowsServiceName))
                {
                    if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
                    {
                        try { sc.Stop(); } catch { RunScExe("stop \"" + WindowsServiceName + "\""); }
                    }
                    try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(Math.Max(500, timeoutMs))); } catch { }
                }
            }
            catch
            {
                try { RunScExe("stop \"" + WindowsServiceName + "\""); } catch { }
            }
        }

        public static bool InstallAndStartWindowsService(string exePath)
        {
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) return false;
            string binArg = "\\\"" + exePath + "\\\" --service";
            bool exists = IsWindowsServiceInstalled();
            bool ok;
            if (!exists)
            {
                ok = RunScExe(string.Format(
                    "create \"{0}\" binPath= \"{1}\" start= auto obj= LocalSystem DisplayName= \"{2}\"",
                    WindowsServiceName, binArg, WindowsServiceDisplayName));
            }
            else
            {
                ok = RunScExe(string.Format(
                    "config \"{0}\" binPath= \"{1}\" start= auto obj= LocalSystem DisplayName= \"{2}\"",
                    WindowsServiceName, binArg, WindowsServiceDisplayName));
            }
            if (!ok) return false;

            RunScExe(string.Format(
                "description \"{0}\" \"Layanan sistem USB Lock Management (berjalan otomatis saat Windows menyala sebelum user login & tetap aktif saat logout).\"",
                WindowsServiceName));
            // Auto-restart in 5 seconds if killed or crashed
            RunScExe(string.Format(
                "failure \"{0}\" reset= 86400 actions= restart/5000/restart/5000/restart/5000",
                WindowsServiceName));
            RunScExe(string.Format("failureflag \"{0}\" 1", WindowsServiceName));

            // Yield any standalone --guard so the Windows Service takes ownership cleanly
            SignalGuardDaemonStop();
            try { Thread.Sleep(250); } catch { }

            bool startedRunning = false;
            try
            {
                using (ServiceController sc = new ServiceController(WindowsServiceName))
                {
                    if (sc.Status == ServiceControllerStatus.StopPending)
                    {
                        try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(6000)); } catch { }
                        sc.Refresh();
                    }
                    if (sc.Status == ServiceControllerStatus.Stopped)
                    {
                        sc.Start();
                        try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(6000)); } catch { }
                        sc.Refresh();
                    }
                    else if (sc.Status == ServiceControllerStatus.StartPending)
                    {
                        try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(6000)); } catch { }
                        sc.Refresh();
                    }
                    if (sc.Status != ServiceControllerStatus.Running)
                    {
                        RunScExe("start \"" + WindowsServiceName + "\"");
                        try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(6000)); } catch { }
                        sc.Refresh();
                    }
                    startedRunning = (sc.Status == ServiceControllerStatus.Running);
                }
            }
            catch
            {
                if (RunScExe("start \"" + WindowsServiceName + "\""))
                {
                    try
                    {
                        using (ServiceController sc2 = new ServiceController(WindowsServiceName))
                        {
                            try { sc2.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(6000)); } catch { }
                            sc2.Refresh();
                            startedRunning = (sc2.Status == ServiceControllerStatus.Running);
                        }
                    }
                    catch { startedRunning = false; }
                }
            }
            return startedRunning;
        }

        public static void RemoveWindowsService()
        {
            if (!IsWindowsServiceInstalled()) return;
            // V13-M5: Give Service OnStop up to 8s to drain & exit before sc delete so OnStop cannot resurrect HKLM mirror post-uninstall
            StopWindowsServiceWait(8000);
            RunScExe("delete \"" + WindowsServiceName + "\"");
        }

        internal static bool IsTrustedSystemServiceExePath(string exePath)
        {
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return false;
            try
            {
                string installDir = Path.GetFullPath(GetSystemInstallDirectory()).TrimEnd('\\');
                string normExe = Path.GetFullPath(exePath);
                if (!normExe.StartsWith(installDir + "\\", StringComparison.OrdinalIgnoreCase)) return false;
                if (NativeWin32.IsPathOrAncestorReparsePoint(normExe, null)) return false;
                string exeDir = Path.GetDirectoryName(normExe);
                if (string.IsNullOrEmpty(exeDir) || !NativeWin32.IsDirectoryTrustedAdminOwned(exeDir)) return false;
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool IsGuardTaskInstalled()
        {
            if (IsWindowsServiceInstalled()) return true;
            try
            {
                string taskFile = Path.Combine(Environment.SystemDirectory, @"Tasks\" + GuardTaskName);
                if (File.Exists(taskFile)) return true;
                using (RegistryKey rk = OpenHklm64SubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\" + GuardTaskName, false))
                {
                    return rk != null;
                }
            }
            catch { return false; }
        }

        internal static bool RunSchtasks(string arguments)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
                psi.Arguments = arguments;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return false;
                    if (!p.WaitForExit(8000)) return false;
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        public static void SignalGuardDaemonStop()
        {
            GuiPresenceBeacon.TrySignalEvent(GuardStopEventName);
            // Best-effort legacy signal when upgrading an older v3.x/v4.0.x --guard daemon (owner still verified Admin/SYSTEM)
            GuiPresenceBeacon.TrySignalEvent(GuardStopEventNameLegacy);
        }

        public static string BuildGuardTaskXml(string exePath)
        {
            string escExe = EscapeTelegramHtml(exePath ?? string.Empty);
            return
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo>\r\n" +
                "    <Author>Daysproject</Author>\r\n" +
                "    <Description>USB Lock Management Auto-Guard Watchdog</Description>\r\n" +
                "  </RegistrationInfo>\r\n" +
                "  <Triggers>\r\n" +
                "    <BootTrigger><Enabled>true</Enabled></BootTrigger>\r\n" +
                "    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>\r\n" +
                "  </Triggers>\r\n" +
                "  <Principals>\r\n" +
                "    <Principal id=\"Author\">\r\n" +
                "      <UserId>S-1-5-18</UserId>\r\n" +
                "      <RunLevel>HighestAvailable</RunLevel>\r\n" +
                "    </Principal>\r\n" +
                "  </Principals>\r\n" +
                "  <Settings>\r\n" +
                "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
                "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
                "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
                "    <AllowHardTerminate>true</AllowHardTerminate>\r\n" +
                "    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
                "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
                "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
                "    <Enabled>true</Enabled>\r\n" +
                "    <Hidden>true</Hidden>\r\n" +
                "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
                "    <Priority>5</Priority>\r\n" +
                "    <RestartOnFailure>\r\n" +
                "      <Interval>PT1M</Interval>\r\n" +
                "      <Count>999</Count>\r\n" +
                "    </RestartOnFailure>\r\n" +
                "  </Settings>\r\n" +
                "  <Actions Context=\"Author\">\r\n" +
                "    <Exec>\r\n" +
                "      <Command>" + escExe + "</Command>\r\n" +
                "      <Arguments>--guard</Arguments>\r\n" +
                "    </Exec>\r\n" +
                "  </Actions>\r\n" +
                "</Task>\r\n";
        }

        private static bool RegisterGuardScheduledTask(string exePath)
        {
            string appDataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Daysproject", "USBLock");
            string safeTmpDir = Path.Combine(appDataRoot, "config");
            bool trustedDir = false;
            try
            {
                // V14-H7 / V22-M5: Validate & heal ancestor-by-ancestor; heal leaf DACL BEFORE leaf reparse check so user-only DENY ACEs cannot DoS healing
                string vendorDir = Path.GetDirectoryName(appDataRoot);
                if (!string.IsNullOrEmpty(vendorDir))
                {
                    string progDataRoot = Path.GetDirectoryName(vendorDir);
                    if (!string.IsNullOrEmpty(progDataRoot) && NativeWin32.IsPathOrAncestorReparsePoint(progDataRoot, null)) throw new IOException("Reparse progData");
                    TryRemoveHostileJunctionIfPresent(vendorDir);
                    ApplySelfDefenseDirectoryAcl(vendorDir, false, true);
                    if (NativeWin32.IsPathOrAncestorReparsePoint(vendorDir, null)) throw new IOException("Reparse vendorDir");
                    if (!Directory.Exists(vendorDir)) Directory.CreateDirectory(vendorDir);
                    ApplySelfDefenseDirectoryAcl(vendorDir, false, true);
                }
                TryRemoveHostileJunctionIfPresent(appDataRoot);
                ApplySelfDefenseDirectoryAcl(appDataRoot, false, true);
                if (NativeWin32.IsPathOrAncestorReparsePoint(appDataRoot, null)) throw new IOException("Reparse appDataRoot");
                if (!Directory.Exists(appDataRoot)) Directory.CreateDirectory(appDataRoot);
                ApplySelfDefenseDirectoryAcl(appDataRoot, false, true);
                TryRemoveHostileJunctionIfPresent(safeTmpDir);
                ApplySelfDefenseDirectoryAcl(safeTmpDir, false, true);
                if (NativeWin32.IsPathOrAncestorReparsePoint(safeTmpDir, null)) throw new IOException("Reparse safeTmpDir");
                if (!Directory.Exists(safeTmpDir)) Directory.CreateDirectory(safeTmpDir);
                ApplySelfDefenseDirectoryAcl(appDataRoot, false, true);
                trustedDir = NativeWin32.IsDirectoryTrustedAdminOwned(safeTmpDir);
            }
            catch { trustedDir = false; }
            // V11-C1: Only use /XML when safeTmpDir is verified Admin/SYSTEM-owned & non-reparse (NEVER fall back to %TEMP%!)
            if (trustedDir)
            {
                string xmlPath = Path.Combine(safeTmpDir, "dpusblock_task_" + Guid.NewGuid().ToString("N") + ".xml");
                try
                {
                    byte[] pre = Encoding.Unicode.GetPreamble();
                    byte[] xmlBytes = Encoding.Unicode.GetBytes(BuildGuardTaskXml(exePath));
                    using (FileStream fs = new FileStream(xmlPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        fs.Write(pre, 0, pre.Length);
                        fs.Write(xmlBytes, 0, xmlBytes.Length);
                        fs.Flush();
                    }
                    if (RunSchtasks(string.Format("/Create /TN \"{0}\" /XML \"{1}\" /F", GuardTaskName, xmlPath)))
                    {
                        return true;
                    }
                }
                catch { }
                finally
                {
                    try { if (File.Exists(xmlPath)) File.Delete(xmlPath); } catch { }
                }
            }

            string tr = "\\\"" + exePath + "\\\" --guard";
            return RunSchtasks(string.Format("/Create /TN \"{0}\" /TR \"{1}\" /SC ONSTART /RU SYSTEM /RL HIGHEST /F", GuardTaskName, tr));
        }

        public static string GetWindowsBootMode(out bool isSafeMode)
        {
            isSafeMode = false;
            try
            {
                int cleanBoot = NativeWin32.GetSystemMetrics(NativeWin32.SM_CLEANBOOT);
                if (cleanBoot == 1) { isSafeMode = true; return "Safe Mode"; }
                if (cleanBoot == 2) { isSafeMode = true; return "Safe Mode (Jaringan)"; }
            }
            catch { }
            return "Normal";
        }

        public static string GetCurrentBootSignature()
        {
            return NativeWin32.GetOrCreateOsBootSignature();
        }

        public void SetGuardHeartbeatState(bool running)
        {
            if (_portable) return;
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                cfg["GuardHeartbeatRunning"] = running;
                cfg["GuardHeartbeatBootSig"] = running ? GetCurrentBootSignature() : "";
                SaveSecurityConfig(cfg);
            }
            catch { }
            finally { _gate.Release(); }
        }

        public void RecordCleanShutdownAndClearGuardHeartbeat()
        {
            if (_portable) return;
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                cfg["GuardHeartbeatRunning"] = false;
                cfg["GuardHeartbeatBootSig"] = "";
                SaveSecurityConfig(cfg);
                WriteLog("SYS_SHUTDOWN", "Windows sedang dimatikan atau di-restart secara normal");
            }
            catch { }
            finally { _gate.Release(); }
        }

        public void CheckBootAndMarkGuardHeartbeatRunning(bool fromGuardDaemon)
        {
            CheckAndReportBootOrSafeModePassCore(fromGuardDaemon, fromGuardDaemon);
        }

        public void CheckAndReportBootOrSafeModePass(bool fromGuardDaemon)
        {
            CheckAndReportBootOrSafeModePassCore(fromGuardDaemon, false);
        }

        private void CheckAndReportBootOrSafeModePassCore(bool fromGuardDaemon, bool markGuardRunningAtomically)
        {
            if (_portable) return;
            bool isSafeMode;
            string bootLabel = GetWindowsBootMode(out isSafeMode);
            string curBootSig = GetCurrentBootSignature();
            bool shouldSendBootAlert = false;
            bool shouldSendSafeModeAlert = false;
            bool shouldSendReviveAlert = false;
            Dictionary<string, object> cfgSnap = null;
            string activeModeLabel = "Terbuka";
            string pcGroup = string.Empty;

            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                string prevBootSig = GetStr(cfg, "LastBootSignature", "");
                bool isNewBoot = !string.Equals(prevBootSig, curBootSig, StringComparison.Ordinal);
                bool bootNotifyOn = GetBool(cfg, "BootNotifyEnabled", false);
                pcGroup = GetStr(cfg, "PcGroupName", "");
                activeModeLabel = FormatModeDisplayName(GetStr(cfg, "CurrentMode", "Open"));

                if (fromGuardDaemon &&
                    !isNewBoot &&
                    GetBool(cfg, "GuardHeartbeatRunning", false) &&
                    string.Equals(GetStr(cfg, "GuardHeartbeatBootSig", ""), curBootSig, StringComparison.Ordinal))
                {
                    if (ShouldEmitCooldownAlert("GUARD_REVIVE", 300.0))
                    {
                        shouldSendReviveAlert = true;
                    }
                    WriteLog("GUARD_REVIVE", "Auto-Guard dipulihkan otomatis (Watchdog) setelah proses sebelumnya dihentikan paksa");
                }

                bool cfgDirty = false;
                if (isNewBoot)
                {
                    cfg["LastBootSignature"] = curBootSig;
                    cfgDirty = true;
                    if (isSafeMode)
                    {
                        if (ShouldEmitCooldownAlert("SAFEMODE_BOOT", 600.0))
                        {
                            shouldSendSafeModeAlert = true;
                        }
                        WriteLog("SAFE_MODE", string.Format("PERINGATAN: Komputer dinyalakan dalam Windows {0}!", bootLabel));
                    }
                    else
                    {
                        WriteLog("SYS_BOOT", string.Format("Komputer dinyalakan (Mode Boot: {0}, Kunci USB: {1})", bootLabel, activeModeLabel));
                        if (bootNotifyOn) shouldSendBootAlert = true;
                    }
                }
                else if (isSafeMode && ShouldEmitCooldownAlert("SAFEMODE_BOOT", 600.0))
                {
                    shouldSendSafeModeAlert = true;
                    WriteLog("SAFE_MODE", string.Format("Windows sedang berjalan dalam {0}", bootLabel));
                }

                if (markGuardRunningAtomically)
                {
                    if (!GetBool(cfg, "GuardHeartbeatRunning", false) ||
                        !string.Equals(GetStr(cfg, "GuardHeartbeatBootSig", ""), curBootSig, StringComparison.Ordinal))
                    {
                        cfg["GuardHeartbeatRunning"] = true;
                        cfg["GuardHeartbeatBootSig"] = curBootSig;
                        cfgDirty = true;
                    }
                }

                if (cfgDirty)
                {
                    SaveSecurityConfig(cfg);
                }

                cfgSnap = cfg;
            }
            catch { }
            finally { _gate.Release(); }

            if (cfgSnap == null) return;
            string grpInfo = string.IsNullOrEmpty(pcGroup) ? "" : (" (Grup: " + pcGroup + ")");
            if (shouldSendSafeModeAlert)
            {
                SendAlertFromConfigAsync(
                    cfgSnap,
                    "Windows Safe Mode Terdeteksi",
                    string.Format("PC masuk ke {0}{1}.", bootLabel, grpInfo),
                    true);
            }
            else if (shouldSendBootAlert)
            {
                SendAlertFromConfigAsync(
                    cfgSnap,
                    "PC Dinyalakan",
                    string.Format("Boot: {0}{1} · Mode: {2} · Guard: {3}",
                        bootLabel, grpInfo, activeModeLabel, IsGuardTaskInstalled() ? "Aktif" : "Mati"),
                    false);
            }

            if (shouldSendReviveAlert)
            {
                SendAlertFromConfigAsync(
                    cfgSnap,
                    "Auto-Guard Dipulihkan",
                    string.Format("Auto-Guard sempat berhenti paksa{0}, dipulihkan otomatis oleh Watchdog.", grpInfo),
                    true);
            }
        }

        private static void StartGuardDaemonAsSystemOrFallback(string exePath)
        {
            // Run via Task Scheduler so --guard runs as NT AUTHORITY\SYSTEM in Session 0
            // and stays alive 24/7 even when the Windows user logs out or switches accounts!
            if (RunSchtasks(string.Format("/Run /TN \"{0}\"", GuardTaskName)))
            {
                return;
            }
            try
            {
                ProcessStartInfo gpsi = new ProcessStartInfo();
                gpsi.FileName = exePath;
                gpsi.Arguments = "--guard";
                gpsi.UseShellExecute = false;
                gpsi.CreateNoWindow = true;
                Process.Start(gpsi);
            }
            catch { }
        }

        public bool SetGuardTaskEnabled(bool enable)
        {
            return SetGuardTaskEnabledInternal(enable, false);
        }

        private bool SetGuardTaskEnabledInternal(bool enable, bool bypassAgentGuard)
        {
            _gate.Wait();
            try
            {
                if (!bypassAgentGuard)
                {
                    EnsureNotServerManagedAgentInternal(null, "Layanan Latar Belakang (Windows Service)");
                }
                if (_portable)
                {
                    if (IsSystemProtectionActiveOnHost())
                    {
                        throw new InvalidOperationException("Mode portable tidak diizinkan mengubah Layanan Sistem pada PC yang terproteksi.");
                    }
                    return false;
                }
                if (enable)
                {
                    // V12-H2: Never register a LocalSystem Service or SYSTEM Task pointing to an uninstalled/user-writable folder
                    if (!IsInstalledInSystem())
                    {
                        throw new InvalidOperationException("Pasang aplikasi ke Program Files dulu (Pasang ke Sistem) sebelum mengaktifkan Layanan Sistem.");
                    }
                    string exePath = GetSystemInstalledExePath();
                    if (!IsTrustedSystemServiceExePath(exePath))
                    {
                        throw new InvalidOperationException("Lokasi biner Layanan Sistem tidak memenuhi validasi integritas folder Program Files.");
                    }
                    bool svcOk = InstallAndStartWindowsService(exePath);
                    bool taskOk = RegisterGuardScheduledTask(exePath);
                    if (!svcOk && taskOk)
                    {
                        StartGuardDaemonAsSystemOrFallback(exePath);
                    }
                    bool ok = svcOk || taskOk;
                    if (ok)
                    {
                        WriteLog("GUARD_ON", svcOk
                            ? "Windows Service sistem (LocalSystem) aktif otomatis sebelum login & saat logout"
                            : "Auto-Guard Watchdog (SYSTEM Session 0) diaktifkan saat Windows menyala");
                    }
                    return ok;
                }
                else
                {
                    SignalGuardDaemonStop();
                    RemoveWindowsService();
                    Dictionary<string, object> cfg = LoadSecurityConfig();
                    cfg["GuardHeartbeatRunning"] = false;
                    cfg["GuardHeartbeatBootSig"] = "";
                    if (!_uninstalled) SaveSecurityConfig(cfg);
                    if (!bypassAgentGuard && !_uninstalled &&
                        !GetBool(cfg, "LockRegedit", false) &&
                        !GetBool(cfg, "LockDeviceManager", false) &&
                        !GetBool(cfg, "LockTaskManager", false) &&
                        !GetBool(cfg, "LockTerminal", false) &&
                        !GetBool(cfg, "LockDiskPart", false))
                    {
                        try { CleanOfflineUserProfilesSystemLocksForUninstall(); } catch { }
                    }
                    RunSchtasks(string.Format("/Delete /TN \"{0}\" /F", GuardTaskName));
                    WriteLog("GUARD_OFF", "Windows Service & Auto-Guard latar belakang dinonaktifkan");
                    return true;
                }
            }
            finally { _gate.Release(); }
        }

    }
}
