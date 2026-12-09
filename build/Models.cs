// Models.cs - Data Transfer & State Models for USB Lock Management
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections.Generic;

namespace Daysproject.USBLock
{
    internal sealed class DriverItem
    {
        public string Name = string.Empty;
        public string Desc = string.Empty;
        public bool Locked;
    }

    internal sealed class PortItem
    {
        public string Name = string.Empty;
        public bool Active;
        public bool Protected;
    }

    internal sealed class ConnectedUsbItem
    {
        public string Name = string.Empty;
        public string ClassName = string.Empty;
        public string HardwareId = string.Empty;
        public string InstanceId = string.Empty;
        public string SerialNumber = string.Empty;
        public bool HasUniqueSerial;
        public bool Active;
        public bool Protected;
        public bool Whitelisted;
        public bool Blacklisted;
        public bool IsMasterKey;

        public override string ToString()
        {
            string tag = IsMasterKey ? " [Kunci Admin]" : (Blacklisted ? " [Blacklist]" : (Whitelisted ? " [Whitelist]" : (Protected ? " [Dilindungi]" : "")));
            return string.Format("{0}  ({1} - {2}){3}", Name, ClassName, HardwareId, tag);
        }
    }

    internal sealed class WhitelistItem
    {
        public string Name = string.Empty;
        public string HardwareId = string.Empty;
        public string InstanceId = string.Empty;
        public string SerialNumber = string.Empty;
        public string MatchScope = "Serial"; // "Serial" or "Model"
        public string AddedAt = string.Empty;
        public string ExpiresLabel = "Permanen";
        public bool IsTemporary;
        public bool IsFromServer;

        public override string ToString()
        {
            return string.Format("{0}  ({1})  -  {2}", Name, HardwareId, ExpiresLabel);
        }
    }

    internal sealed class BlacklistItem
    {
        public string Name = string.Empty;
        public string HardwareId = string.Empty;
        public string InstanceId = string.Empty;
        public string SerialNumber = string.Empty;
        public string MatchScope = "Serial"; // "Serial" or "Model"
        public string AddedAt = string.Empty;
        public string Reason = string.Empty;
        public bool IsFromServer;

        public override string ToString()
        {
            return string.Format("{0}  ({1})  -  Diblokir Permanen", Name, HardwareId);
        }
    }

    internal sealed class LogEntryItem
    {
        public string Time = string.Empty;
        public string Badge = string.Empty;
        public string Level = "Info"; // Danger, Warn, Success, Info
        public string Message = string.Empty;
    }

    internal sealed class QuarantineItem
    {
        public string QuarantineFileName = string.Empty;
        public string OriginalName = string.Empty;
        public string OriginalPath = string.Empty;
        public string DriveTag = string.Empty;
        public string QuarantinedAt = string.Empty;
        public string SizeLabel = string.Empty;
    }

    internal sealed class UsbHistoryItem
    {
        public string DeviceKey = string.Empty;
        public string Name = string.Empty;
        public string ClassName = string.Empty;
        public string HardwareId = string.Empty;
        public string SerialNumber = string.Empty;
        public string FirstSeen = string.Empty;
        public string LastSeen = string.Empty;
        public string LastUser = string.Empty;
        public int PlugCount = 1;
        public string LastStatus = string.Empty;
    }

    internal sealed class EnforcementResult
    {
        public int BlockedDevices;
        public int RestoredDrivers;
        public int UnpluggedPeripherals;
        public bool TimedRelockTriggered;
        public bool MasterKeyUnlocked;
        public bool MasterKeyRelocked;
        public bool ScheduleSwitched;
        public string ScheduleAppliedMode = string.Empty;
        public bool PowerScheduleTriggered;
        public string PowerScheduleAction = string.Empty;
        public bool WakeScheduleTriggered;
        public int WakeScheduleSentCount;
        public bool MsgScheduleTriggered;
        public List<string> AlertMessages = new List<string>();
    }

    internal sealed class DashboardState
    {
        public string Version = BuildVersion.Short;
        public string AppTitle = BuildVersion.AppTitle;
        public string LiveMode = "Open";
        public string LiveModeLabel = "TERBUKA (NORMAL)";

        // Security & Tray
        public bool PinEnabled;
        public bool HasPinHash;
        public bool HasRecoveryKey;
        public string ServerTempPin = string.Empty;
        public bool MinimizeToTray = true;
        public bool GuardTaskInstalled;

        // 6 Hardware Modules
        public string StorageState = "Open";
        public string MtpState = "Open";
        public string TetherState = "Open";
        public string WifiBtState = "Open";
        public string CdRomState = "Open";
        public string PortNewState = "Open";

        // System Lock (Anti-Bypass), System Install & Active Shields
        public bool SystemInstalled;
        public string InstalledExePath = string.Empty;
        public bool MalwareShieldEnabled;
        public bool AntiBadUsbEnabled;
        public bool AntiUnplugEnabled;
        public int AntiUnplugCount;
        public string AntiUnplugSummary = string.Empty;
        public bool LockRegedit;
        public bool LockDeviceManager;
        public bool LockTaskManager;
        public bool LockTerminal;
        public bool LockDiskPart;

        // Automatic Hub Policy Sync (PIN, Whitelist, Blacklist, Schedule, System Locks)
        public string HubPolicyHash = string.Empty;
        public string HubPolicySyncedAt = string.Empty;
        public int FleetHubSyncedCount;

        // Timed Temporary Unlock
        public bool TimedUnlockActive;
        public string TimedRestoreMode = "Safe";
        public DateTime TimedUnlockUntilUtc = DateTime.MinValue;

        // Feature 1: USB Hardware Master Key
        public bool MasterKeyEnabled;
        public string MasterKeyName = string.Empty;
        public string MasterKeyHardwareId = string.Empty;
        public string MasterKeySerial = string.Empty;
        public string MasterKeyInstanceId = string.Empty;
        public List<MasterKeyItem> MasterKeys = new List<MasterKeyItem>();
        public bool MasterKeyPresentNow;
        public bool MasterKeyUnlockActive;

        // Feature 2: Auto-Schedule & Idle / Session-Lock Auto-Lock
        public bool ScheduleEnabled;
        public string ScheduleDays = "1,2,3,4,5";
        public string ScheduleStart = "08:00";
        public string ScheduleEnd = "17:00";
        public string ScheduleInsideMode = "Safe";
        public string ScheduleOutsideMode = "Full";

        public bool IdleLockEnabled;
        public int IdleLockMinutes = 10; // 0 = Win+L / SessionLock only
        public string IdleLockTargetMode = "Full";

        public bool PowerScheduleEnabled;
        public string PowerScheduleAction = "Shutdown";
        public string PowerScheduleDays = "1,2,3,4,5";
        public string PowerScheduleTime = "17:30";
        public int PowerScheduleWarnSeconds = 60;
        public string PowerScheduleMessage = string.Empty;

        public bool LocalWakeScheduleEnabled;
        public string LocalWakeScheduleDays = "1,2,3,4,5";
        public string LocalWakeScheduleTime = "07:25";

        public bool MsgScheduleEnabled;
        public string MsgScheduleDays = "1,2,3,4,5";
        public string MsgScheduleTime = "16:50";
        public string MsgScheduleText = string.Empty;

        // Feature 4: USB File Audit
        public bool FileAuditEnabled = true;

        // Notifications (Telegram / Webhook), Two-Way Bot & Intrusion Snapshot
        public bool NotifyEnabled;
        public bool ScreenshotOnViolation = true;
        public bool WebcamOnViolation = false;
        public bool BootNotifyEnabled = false;
        public bool TelegramRemoteEnabled;
        public string PcGroupName = string.Empty;
        public string PcAlias = string.Empty;
        public string DeviceUniqueId = string.Empty;
        public string EnrollmentStatus = "Pending"; // "Pending", "Approved", "Revoked"
        public string FleetRole = "Standalone";     // "Standalone", "Coordinator", "Agent"
        public int FleetHubPort = 47821;
        public string FleetHubUrl = string.Empty;
        public string FleetHubLanAddress = string.Empty;
        public string FleetSecretKey = string.Empty;
        public bool FleetHubRunning;
        public int FleetHubOnlineCount;
        public int FleetHubTotalCount;
        public int FleetHubPendingCount;
        public bool FleetAgentConnected;
        public bool AutoUpdateFromServer = true;
        public string FleetServerVersion = string.Empty;
        public string FleetServerSha256 = string.Empty;
        public bool ServerUpdateAvailable;
        public string TelegramBotToken = string.Empty;
        public string TelegramChatId = string.Empty;
        public string TelegramAdminIds = string.Empty;
        public bool OfflineAlertEnabled = true;
        public string TelegramBotUsername = string.Empty;
        public bool TelegramPollHealthy;
        public string TelegramLastPollTime = string.Empty;
        public string TelegramLastPollError = string.Empty;
        public int TelegramLastPollStatusCode;
        public bool TelegramConflictActive;
        public string WebhookUrl = string.Empty;
        public bool IsSafeModeBoot;
        public string BootModeLabel = "Normal";

        // Inventory, Forensics, Quarantine & Audit
        public List<DriverItem> Drivers = new List<DriverItem>();
        public List<PortItem> Ports = new List<PortItem>();
        public List<ConnectedUsbItem> Connected = new List<ConnectedUsbItem>();
        public List<WhitelistItem> Whitelist = new List<WhitelistItem>();
        public List<BlacklistItem> Blacklist = new List<BlacklistItem>();
        public List<QuarantineItem> QuarantineItems = new List<QuarantineItem>();
        public List<UsbHistoryItem> UsbHistory = new List<UsbHistoryItem>();
        public List<string> Logs = new List<string>();
        public List<LogEntryItem> LogEntries = new List<LogEntryItem>();
        public string FleetSharedPolicyHash = string.Empty;
        public List<FleetNodeRecord> FleetNodes = new List<FleetNodeRecord>();
        public ClientPolicyState ClientPolicy = new ClientPolicyState();
        public Dictionary<string, ClientPolicyState> GroupClientPolicies = new Dictionary<string, ClientPolicyState>(StringComparer.OrdinalIgnoreCase);
    }

    internal sealed class MasterKeyItem
    {
        public string Name = string.Empty;
        public string HardwareId = string.Empty;
        public string Serial = string.Empty;
        public string InstanceId = string.Empty;
    }

    internal sealed class ClientPolicyState
    {
        public string GroupName = string.Empty;
        public bool IsCustomGroup;
        public string UpdatedAt = string.Empty;
        public string PolicyHash = string.Empty;
        public string ClientDefaultMode = string.Empty; // "", "Full", "Safe", "ReadOnly", "Open", "Custom"
        public string ClientDefaultStorage = "Open";    // "Open", "ReadOnly", "Locked"
        public string ClientDefaultMtp = "Open";        // "Open", "Locked"
        public string ClientDefaultTether = "Open";     // "Open", "Locked"
        public string ClientDefaultWifiBt = "Open";     // "Open", "Locked"
        public string ClientDefaultCdRom = "Open";      // "Open", "Locked"
        public string ClientDefaultPortNew = "Open";    // "Open", "Locked"
        public bool PinEnabled;
        public bool HasPinHash;
        public bool HasRecoveryKey;
        public string TempPin = string.Empty;

        public bool MasterKeyEnabled;
        public string MasterKeyName = string.Empty;
        public string MasterKeyHardwareId = string.Empty;
        public string MasterKeySerial = string.Empty;
        public string MasterKeyInstanceId = string.Empty;
        public List<MasterKeyItem> MasterKeys = new List<MasterKeyItem>();

        public bool ScheduleEnabled;
        public string ScheduleDays = "1,2,3,4,5";
        public string ScheduleStart = "08:00";
        public string ScheduleEnd = "17:00";
        public string ScheduleInsideMode = "Safe";
        public string ScheduleOutsideMode = "Full";

        public bool IdleLockEnabled;
        public int IdleLockMinutes = 10;
        public string IdleLockTargetMode = "Full";

        public bool PowerScheduleEnabled;
        public string PowerScheduleAction = "Shutdown";
        public string PowerScheduleDays = "1,2,3,4,5";
        public string PowerScheduleTime = "17:30";
        public int PowerScheduleWarnSeconds = 60;
        public string PowerScheduleMessage = string.Empty;

        public bool WakeScheduleEnabled;
        public string WakeScheduleDays = "1,2,3,4,5";
        public string WakeScheduleTime = "07:30";

        public bool MsgScheduleEnabled;
        public string MsgScheduleDays = "1,2,3,4,5";
        public string MsgScheduleTime = "16:50";
        public string MsgScheduleText = string.Empty;

        public bool AutoUpdateFromServer = true;
        public bool MinimizeToTray = true;
        public bool AntiUnplugEnabled;
        public bool FileAuditEnabled = true;
        public bool MalwareShieldEnabled;
        public bool AntiBadUsbEnabled;
        public bool ScreenshotOnViolation = true;
        public bool WebcamOnViolation = false;
        public bool BootNotifyEnabled = false;

        public bool LockRegedit;
        public bool LockDeviceManager;
        public bool LockTaskManager;
        public bool LockTerminal;
        public bool LockDiskPart;

        public List<WhitelistItem> Whitelist = new List<WhitelistItem>();
        public List<BlacklistItem> Blacklist = new List<BlacklistItem>();
    }

    internal sealed class DesktopFleetCaptureResult
    {
        public string RequestKey = string.Empty;
        public string DeviceId = string.Empty;
        public string DisplayLabel = string.Empty;
        public bool IsWebcam;
        public bool Ok;
        public string SummaryText = string.Empty;
        public string SavedImagePath = string.Empty;
        public DateTime ReceivedUtc;
    }

    internal sealed class DesktopFleetAlertEvent
    {
        public string Kind = string.Empty; // "ENROLL", "OTP_REQUEST", "EVENT"
        public string DeviceId = string.Empty;
        public string DisplayLabel = string.Empty;
        public string Title = string.Empty;
        public string Message = string.Empty;
        public bool IsWarning;
    }

    internal sealed class FleetCommandItem
    {
        public string CmdId = string.Empty;
        public string Cmd = string.Empty;
        public string Arg1 = string.Empty;
        public string Arg2 = string.Empty;
        public string ReplyChatId = string.Empty;
        public long CreatedUnix;
    }

    internal sealed class FleetNodeRecord
    {
        public string DeviceId = string.Empty;
        public string HardwareHash = string.Empty;
        public string PendingHardwareHash = string.Empty;
        public string PendingIpAddress = string.Empty;
        public string PendingMachineName = string.Empty;
        public string PendingWindowsUser = string.Empty;
        public string DismissedHardwareHash = string.Empty;
        public long DismissedHwAtUnix;
        public string MachineName = string.Empty;
        public string Alias = string.Empty;
        public string GroupName = string.Empty;
        public string Status = "Pending"; // "Pending", "Approved", "Revoked"
        public string ApprovalNonce = string.Empty;
        public string IpAddress = string.Empty;
        public string MacAddress = string.Empty;
        public string WindowsUser = string.Empty;
        public string LiveMode = "Open";
        public string LiveModeLabel = "TERBUKA";
        public string BootModeLabel = "Normal";
        public string Version = string.Empty;
        public string PolicyHash = string.Empty;
        public int WhitelistCount;
        public int BlacklistCount;
        public long FirstSeenUnix;
        public long LastSeenUnix;
        public bool IsCoordinatorSelf;
        public bool WasOnlineBefore;
        public bool OfflineAlertSent;
        public bool ExplicitlyOffline;
        public string OfflineReason = string.Empty; // "", "shutdown", "sleep", "stop"
        public long OfflineSinceUnix;
        public string LastScreenMsgReplyChatId = string.Empty;
        public long LastScreenMsgReplyUnix;
        public List<FleetCommandItem> CommandQueue = new List<FleetCommandItem>();

        public const long OnlineTimeoutSec = 35L;

        public string DisplayLabel
        {
            get
            {
                if (!string.IsNullOrEmpty(Alias)) return Alias;
                return !string.IsNullOrEmpty(MachineName) ? MachineName : DeviceId;
            }
        }

        public bool IsOnline(long nowUnix)
        {
            if (IsCoordinatorSelf) return true;
            if (ExplicitlyOffline) return false;
            if (LastSeenUnix <= 0) return false;
            long delta = nowUnix - LastSeenUnix;
            if (delta < -15L) return false;
            return delta <= OnlineTimeoutSec;
        }

        public static bool IsCommandExpired(FleetCommandItem c, long nowUnix)
        {
            if (c == null || string.IsNullOrEmpty(c.Cmd)) return true;
            long age = nowUnix - c.CreatedUnix;
            if (age < 0) age = 0;
            bool isPower = c.Cmd == "SHUTDOWN_PC" || c.Cmd == "RESTART_PC" || c.Cmd == "CANCEL_POWER";
            bool isCapture = c.Cmd == "SCREENSHOT" || c.Cmd == "WEBCAM" || c.Cmd == "GET_INFO" || c.Cmd == "GET_OTP" || c.Cmd == "LOCK_WS";
            bool isApproval = c.Cmd == "APPROVE_WL_REQ" || c.Cmd == "APPROVE_BL_REQ";
            bool isUpdate = c.Cmd == "UPDATE_CLIENT";
            return (isPower && age > 90L) || ((isCapture || isApproval) && age > 180L) || (!isUpdate && age > 900L) || (isUpdate && age > 86400L);
        }

        public int CountActiveQueuedCommands(long nowUnix)
        {
            if (CommandQueue == null || CommandQueue.Count == 0) return 0;
            int cnt = 0;
            for (int i = 0; i < CommandQueue.Count; i++)
            {
                if (!IsCommandExpired(CommandQueue[i], nowUnix)) cnt++;
            }
            return cnt;
        }

        public string FormatOfflineAgo(long nowUnix, bool compact)
        {
            string prefix = "Offline";
            if (string.Equals(OfflineReason, "shutdown", StringComparison.OrdinalIgnoreCase)) prefix = "Dimatikan";
            else if (string.Equals(OfflineReason, "sleep", StringComparison.OrdinalIgnoreCase)) prefix = "Tidur";

            long refUnix = OfflineSinceUnix > 0 ? OfflineSinceUnix : LastSeenUnix;
            if (refUnix <= 0) return prefix;

            long sec = nowUnix - refUnix;
            if (sec < 0) sec = 0;

            string ago;
            if (sec < 60L)
            {
                ago = compact ? "<1m" : "baru saja";
            }
            else if (sec < 3600L)
            {
                long mins = sec / 60L;
                ago = compact ? string.Format("{0}m", mins) : string.Format("{0} mnt lalu", mins);
            }
            else if (sec < 86400L)
            {
                long hrs = sec / 3600L;
                ago = compact ? string.Format("{0}j", hrs) : string.Format("{0} jam lalu", hrs);
            }
            else
            {
                long days = sec / 86400L;
                ago = compact ? string.Format("{0}h", days) : string.Format("{0} hari lalu", days);
            }

            return compact ? (prefix + " " + ago) : (prefix + " · " + ago);
        }

        public string FormatLastSeenLocal()
        {
            if (LastSeenUnix <= 0) return "-";
            try
            {
                DateTime utc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(LastSeenUnix);
                return utc.ToLocalTime().ToString("dd MMM yyyy HH:mm:ss");
            }
            catch { return "-"; }
        }
    }
}
