// Engine/UsbEngine.SystemInstall.cs - System Install, ACL Self-Defense, Uninstall Guard & CLI Execution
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
        // ---------------- SYSTEM INSTALL & SELF-DEFENSE (ACL + UNINSTALL GUARD) ----------------

        public static string GetSystemInstallDirectory()
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (string.IsNullOrEmpty(pf)) pf = @"C:\Program Files";
            return Path.Combine(pf, "USB Lock Management");
        }

        public static string GetSystemInstalledExePath()
        {
            return Path.Combine(GetSystemInstallDirectory(), "USB Lock Management.exe");
        }

        public static bool IsInstalledInSystem()
        {
            try { return File.Exists(GetSystemInstalledExePath()); }
            catch { return false; }
        }

        internal static bool HasUninstallRegistryEntry()
        {
            try
            {
                using (RegistryKey rk = OpenHklm64SubKey(RegUninstallPath, false))
                {
                    return rk != null;
                }
            }
            catch { return false; }
        }

        internal static bool IsSystemInstallationIntact()
        {
            return IsInstalledInSystem() && HasUninstallRegistryEntry() && (IsWindowsServiceInstalled() || IsGuardTaskInstalled());
        }

        internal static void HardenTrustedAdminDirectoryTree(string dirPath, bool allowUsersReadExecute)
        {
            ApplySelfDefenseDirectoryAcl(dirPath, allowUsersReadExecute, true);
        }

        private static bool ResetChildItemOwnerAndStripExplicitAces(string itemPath, bool isDir)
        {
            try
            {
                // V19-H3: Atomic handle-based owner + empty inherited DACL via FLAG_OPEN_REPARSE_POINT | FLAG_BACKUP_SEMANTICS (bypasses user DENY ACEs & eliminates path TOCTOU!)
                return NativeWin32.TryResetChildHandleOwnerAndStripExplicitAces(itemPath, isDir);
            }
            catch
            {
                return false;
            }
        }

        private static void HardenChildrenNoReparse(string parentDir, int maxDepth)
        {
            if (maxDepth <= 0 || string.IsNullOrEmpty(parentDir) || !Directory.Exists(parentDir)) return;
            try
            {
                if ((File.GetAttributes(parentDir) & FileAttributes.ReparsePoint) != 0) return;
                string[] files = Directory.GetFiles(parentDir);
                for (int fi = 0; fi < files.Length; fi++)
                {
                    ResetChildItemOwnerAndStripExplicitAces(files[fi], false);
                }
                string[] subDirs = Directory.GetDirectories(parentDir);
                for (int i = 0; i < subDirs.Length; i++)
                {
                    // V12-C2 / V22.2: Handle-based ResetChildItemOwnerAndStripExplicitAces verifies non-reparse on the open handle under SeBackup/SeRestore
                    // BEFORE File.GetAttributes so a pre-planted user DENY READ_ATTRIBUTES ACE cannot DoS child healing while junctions are still rejected!
                    ResetChildItemOwnerAndStripExplicitAces(subDirs[i], true);
                    bool isJunction = true;
                    try { isJunction = (File.GetAttributes(subDirs[i]) & FileAttributes.ReparsePoint) != 0; } catch { }
                    if (isJunction) continue;
                    string subName = Path.GetFileName(subDirs[i]) ?? string.Empty;
                    if (string.Equals(subName, "USBLock", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(subName, "config", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(subName, "updates", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(subName, "logs", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(subName, "captures", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(subName, "quarantine", StringComparison.OrdinalIgnoreCase))
                    {
                        HardenChildrenNoReparse(subDirs[i], maxDepth - 1);
                    }
                }
            }
            catch { }
        }

        private static void ApplySelfDefenseDirectoryAcl(string dirPath, bool allowUsersReadExecute, bool harden)
        {
            if (string.IsNullOrEmpty(dirPath)) return;
            // V11-C1 / V12-C2 / V21-M4: When hardening, check ANCESTORS for reparse points (target leaf itself is verified via open handle inside TryApplyProtectedAdminAclByHandle under SeTakeOwnership/SeRestore so a user-planted DENY READ_ATTRIBUTES ACE cannot DoS self-defense healing!)
            if (harden)
            {
                string parentDir = Path.GetDirectoryName(dirPath.TrimEnd('\\', '/'));
                if (!string.IsNullOrEmpty(parentDir) && NativeWin32.IsPathOrAncestorReparsePoint(parentDir, null)) return;
            }
            else
            {
                if (!Directory.Exists(dirPath)) return;
                if (NativeWin32.IsPathOrAncestorReparsePoint(dirPath, null)) return;
            }
            try
            {
                if (harden)
                {
                    // V11-C1 / V12-C1 / V18-H9 / V19-H3 / V21-M4: Strictly handle-based owner + protected canonical DACL (verifies target is non-reparse directory on open handle!)
                    if (!NativeWin32.TryApplyProtectedAdminAclByHandle(dirPath, true, allowUsersReadExecute))
                    {
                        return;
                    }

                    // V12-C2 / V14-H7 / V19-H3: Recursively reset child owner & strip explicit ACEs via handle-based SetSecurityInfo
                    HardenChildrenNoReparse(dirPath, 4);
                }
                else
                {
                    DirectoryInfo di = new DirectoryInfo(dirPath);
                    DirectorySecurity sec = di.GetAccessControl(AccessControlSections.Access);
                    sec.SetAccessRuleProtection(false, true);
                    di.SetAccessControl(sec);
                }
            }
            catch { }
        }

        private static void CreateShellShortcut(string lnkPath, string targetExePath, string description)
        {
            try
            {
                string dir = Path.GetDirectoryName(lnkPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return;
                object shell = Activator.CreateInstance(shellType);
                object sc = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                if (sc == null) return;
                Type scType = sc.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, sc, new object[] { targetExePath });
                scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, sc, new object[] { Path.GetDirectoryName(targetExePath) });
                scType.InvokeMember("Description", BindingFlags.SetProperty, null, sc, new object[] { description });
                scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, sc, new object[] { targetExePath + ",0" });
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, sc, null);
            }
            catch { }
        }

        public string InstallToSystem()
        {
            if (_portable && IsSystemProtectionActiveOnHost())
            {
                throw new InvalidOperationException("Mode portable tidak diizinkan memasang/menimpa sistem pada PC yang terproteksi.");
            }
            // Reinstall in the same GUI session must re-enable enforcement & keep GUI/Service boot IPC token synchronized (V18-H10)
            _uninstalled = false;
            NativeWin32.TryReseedAdminBootIpcTokenToRegistry();
            string currentExe = Assembly.GetExecutingAssembly().Location;
            if (string.IsNullOrEmpty(currentExe) || !File.Exists(currentExe))
            {
                currentExe = Path.Combine(_exeDir, "USB Lock Management.exe");
            }
            if (!File.Exists(currentExe))
            {
                throw new FileNotFoundException("File aplikasi utama tidak ditemukan.", currentExe);
            }

            string targetDir = GetSystemInstallDirectory();
            string targetExe = GetSystemInstalledExePath();
            bool samePath = string.Equals(Path.GetFullPath(currentExe), Path.GetFullPath(targetExe), StringComparison.OrdinalIgnoreCase);

            if (NativeWin32.IsPathOrAncestorReparsePoint(targetDir, null))
            {
                throw new InvalidOperationException("Direktori instalasi Program Files tidak aman (terdeteksi symlink/junction).");
            }
            if (!_portable)
            {
                // V14-H7: Let EnsureDirs(true) heal/unlink hostile pre-created Daysproject/USBLock junctions & user-only DACLs BEFORE reparse verification!
                EnsureDirs(true);
                string postVendorDir = Path.GetDirectoryName(_dataDir);
                if ((!string.IsNullOrEmpty(postVendorDir) && NativeWin32.IsPathOrAncestorReparsePoint(postVendorDir, null)) ||
                    NativeWin32.IsPathOrAncestorReparsePoint(_dataDir, null) ||
                    NativeWin32.IsPathOrAncestorReparsePoint(_configDir, null))
                {
                    throw new InvalidOperationException("Direktori data konfigurasi tidak aman (terdeteksi symlink/junction).");
                }
            }
            SignalGuardDaemonStop();
            StopWindowsServiceWait(4000);
            SessionHelperRunner.SignalStopAllHelpers();
            if (!Directory.Exists(targetDir)) Directory.CreateDirectory(targetDir);

            if (!samePath)
            {
                if (File.Exists(targetExe))
                {
                    // Wait up to 3.5s for --guard daemon to release lock on Program Files binary
                    DateTime deadline = DateTime.UtcNow.AddMilliseconds(3500);
                    while (DateTime.UtcNow < deadline)
                    {
                        try
                        {
                            File.SetAttributes(targetExe, FileAttributes.Normal);
                            using (FileStream fs = File.Open(targetExe, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                            {
                                break;
                            }
                        }
                        catch
                        {
                            try { Thread.Sleep(150); } catch { }
                        }
                    }
                    try { File.SetAttributes(targetExe, FileAttributes.Normal); } catch { }
                }

                string stageExe = targetExe + ".stage";
                string backupExe = targetExe + ".bak";
                Exception lastCopyErr = null;
                for (int attempt = 0; attempt < 6; attempt++)
                {
                    try
                    {
                        try { if (File.Exists(stageExe)) { File.SetAttributes(stageExe, FileAttributes.Normal); File.Delete(stageExe); } } catch { }
                        File.Copy(currentExe, stageExe, true);
                        if (File.Exists(targetExe))
                        {
                            try { File.SetAttributes(targetExe, FileAttributes.Normal); } catch { }
                            try { if (File.Exists(backupExe)) { File.SetAttributes(backupExe, FileAttributes.Normal); File.Delete(backupExe); } } catch { }
                            File.Replace(stageExe, targetExe, backupExe, true);
                            try { if (File.Exists(backupExe)) { File.SetAttributes(backupExe, FileAttributes.Normal); File.Delete(backupExe); } } catch { }
                        }
                        else
                        {
                            File.Move(stageExe, targetExe);
                        }
                        lastCopyErr = null;
                        break;
                    }
                    catch (Exception ex)
                    {
                        lastCopyErr = ex;
                        try { if (File.Exists(stageExe)) File.Delete(stageExe); } catch { }
                        if (!File.Exists(targetExe) && File.Exists(backupExe))
                        {
                            try { File.Move(backupExe, targetExe); } catch { }
                        }
                        if (attempt < 5)
                        {
                            try { Thread.Sleep(250); } catch { }
                        }
                    }
                }
                if (lastCopyErr != null)
                {
                    throw new IOException("Gagal memperbarui file di Program Files karena masih dipakai aplikasi lama. Tutup jendela USB Lock Management lama di System Tray lalu coba lagi.", lastCopyErr);
                }
            }

            try { File.SetAttributes(targetExe, FileAttributes.ReadOnly); } catch { }

            // V12-C3: Harden both parent vendor folder (Program Files\Daysproject / ProgramData\Daysproject) and app dirs
            string targetVendorParent = Path.GetDirectoryName(targetDir);
            if (!string.IsNullOrEmpty(targetVendorParent) &&
                !string.Equals(targetVendorParent.TrimEnd('\\'), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                ApplySelfDefenseDirectoryAcl(targetVendorParent, true, true);
            }
            ApplySelfDefenseDirectoryAcl(targetDir, true, true);
            if (!_portable)
            {
                string dataVendorParent = Path.GetDirectoryName(_dataDir);
                if (!string.IsNullOrEmpty(dataVendorParent)) ApplySelfDefenseDirectoryAcl(dataVendorParent, false, true);
                ApplySelfDefenseDirectoryAcl(_dataDir, false, true);
                if (!NativeWin32.IsDirectoryTrustedAdminOwned(_dataDir))
                {
                    throw new InvalidOperationException("Gagal mengamankan kepemilikan/ACL direktori konfigurasi ProgramData.");
                }
            }

            // Create Start Menu & Public Desktop Shortcuts
            string startMenuLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "USB Lock Management.lnk");
            string pubDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
            CreateShellShortcut(startMenuLnk, targetExe, "USB Lock Management - Pengendali Keamanan Port USB");
            if (!string.IsNullOrEmpty(pubDesktop))
            {
                CreateShellShortcut(Path.Combine(pubDesktop, "USB Lock Management.lnk"), targetExe, "USB Lock Management");
            }

            // Register PIN-Protected Uninstaller in Windows Apps & Features (64-bit view)
            try
            {
                using (RegistryKey uk = CreateHklm64SubKey(RegUninstallPath))
                {
                    if (uk != null)
                    {
                        uk.SetValue("DisplayName", "USB Lock Management", RegistryValueKind.String);
                        uk.SetValue("DisplayVersion", BuildVersion.Short.TrimStart('v'), RegistryValueKind.String);
                        uk.SetValue("Publisher", "Daysproject", RegistryValueKind.String);
                        uk.SetValue("DisplayIcon", targetExe, RegistryValueKind.String);
                        uk.SetValue("InstallLocation", targetDir, RegistryValueKind.String);
                        uk.SetValue("UninstallString", "\"" + targetExe + "\" -Uninstall", RegistryValueKind.String);
                        uk.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        uk.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    }
                }
            }
            catch { }

            // Register & start native Windows Service (LocalSystem, runs automatically at boot BEFORE user login & survives logout)
            bool svcOk = InstallAndStartWindowsService(targetExe);
            RegisterGuardScheduledTask(targetExe);
            if (!svcOk)
            {
                StartGuardDaemonAsSystemOrFallback(targetExe);
            }

            WriteLog("SYS_INSTALL", "Dipasang ke sistem (Windows Service + proteksi ACL): " + targetExe);
            return targetExe;
        }

        private static void TryDeleteFileWithRetry(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    if (!File.Exists(path)) return;
                    try { File.SetAttributes(path, FileAttributes.Normal); } catch { }
                    File.Delete(path);
                    return;
                }
                catch
                {
                    if (i < 4) { try { Thread.Sleep(40 * (i + 1)); } catch { } }
                }
            }
        }

        internal void ScrubSensitiveDataForUninstallLocked()
        {
            // V13-M5 / V14-M4: Mark uninstalled immediately so no concurrent thread resurrects OtpSecret or security.json.bak
            _uninstalled = true;

            // V14-M4: Build a clean minimal dictionary from scratch (never fails on __ReadError and clears ALL secret/state keys without generating a .bak!)
            Dictionary<string, object> cleanCfg = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            cleanCfg["CurrentMode"] = "Open";
            cleanCfg["IntendedStorage"] = "Open";
            cleanCfg["IntendedMtp"] = "Open";
            cleanCfg["IntendedTether"] = "Open";
            cleanCfg["IntendedWifiBt"] = "Open";
            cleanCfg["IntendedCdRom"] = "Open";
            cleanCfg["IntendedPortNew"] = "Open";
            cleanCfg["WifiBtLocked"] = false;
            cleanCfg["BlockBluetooth"] = false;
            cleanCfg["LockRegedit"] = false;
            cleanCfg["LockDeviceManager"] = false;
            cleanCfg["LockTaskManager"] = false;
            cleanCfg["LockTerminal"] = false;
            cleanCfg["LockDiskPart"] = false;
            cleanCfg["LocalWakeScheduleEnabled"] = false;
            cleanCfg["MalwareShieldEnabled"] = false;
            cleanCfg["AntiBadUsbEnabled"] = false;
            cleanCfg["AntiUnplugEnabled"] = false;
            cleanCfg["ScheduleEnabled"] = false;
            cleanCfg["PowerScheduleEnabled"] = false;
            cleanCfg["PowerScheduleMessage"] = "";
            cleanCfg["MsgScheduleEnabled"] = false;
            cleanCfg["MsgScheduleText"] = "";
            cleanCfg["MsgScheduleLastRunKey"] = "";
            cleanCfg["IdleLockEnabled"] = false;
            cleanCfg["FileAuditEnabled"] = false;
            cleanCfg["FleetRole"] = "Standalone";
            cleanCfg["EnrollmentStatus"] = "Pending";
            cleanCfg["EnrollmentSeal"] = "";
            cleanCfg["EnrollmentNonce"] = "";
            cleanCfg["FleetHubUrl"] = "";
            cleanCfg["HubPolicyAppliedHash"] = "";
            cleanCfg["HubPolicySyncedAt"] = "";
            cleanCfg["HubInitialDefaultModeApplied"] = false;
            cleanCfg["ClientDefaultMode"] = "";
            cleanCfg["FleetIdentPushPending"] = false;
            cleanCfg["DeviceUniqueId"] = "";
            cleanCfg["DeviceHardwareHash"] = "";
            cleanCfg["PinEnabled"] = false;
            cleanCfg["PinHash"] = "";
            cleanCfg["Salt"] = "";
            cleanCfg["RecoveryHash"] = "";
            cleanCfg["RecoverySalt"] = "";
            cleanCfg["OtpSecret"] = "";
            cleanCfg["FleetSecretKey"] = "";
            cleanCfg["TelegramBotToken"] = "";
            cleanCfg["TelegramChatId"] = "";
            cleanCfg["TelegramAdminIds"] = "";
            cleanCfg["TelegramLastUpdateId"] = "0";
            cleanCfg["WebhookUrl"] = "";
            cleanCfg["PcAlias"] = "";
            cleanCfg["PcGroupName"] = "";
            cleanCfg["PendingUsbApprovals"] = new List<object>();
            cleanCfg["AntiUnplugBaseline"] = new List<object>();
            cleanCfg["UsedOtpTokens"] = "";
            cleanCfg["PinFailedStreak"] = 0;
            cleanCfg["PinLockoutUntilTicks"] = "0";
            cleanCfg["RecoveryFailedStreak"] = 0;
            cleanCfg["RecoveryLockoutUntilTicks"] = "0";
            cleanCfg["WakeScheduleLastRunKey"] = "";
            cleanCfg["TimedUnlockActive"] = false;
            cleanCfg["TimedUnlockUntilTicks"] = "0";
            cleanCfg["MasterKeyEnabled"] = false;
            cleanCfg["MasterKeyUnlockActive"] = false;
            cleanCfg["MasterKeyArmedOnRemove"] = false;
            cleanCfg["MasterKeyActiveName"] = "";
            WriteMasterKeysToSec(cleanCfg, new List<MasterKeyItem>());
            cleanCfg["UpdatedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");

            // Write clean security.json directly WITHOUT creating a .bak copy of old secrets
            if (IsNonPortableIoPathSafe(_securityFile))
            {
                lock (_jsonFileLock)
                {
                    bool heldMtx;
                    Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                    try
                    {
                        TryDeleteFileWithRetry(_securityFile + ".bak");
                        string scrubTmp = _securityFile + ".scrub." + Guid.NewGuid().ToString("N").Substring(0, 6);
                        try
                        {
                            string dir = Path.GetDirectoryName(_securityFile);
                            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                            byte[] utf8 = Encoding.UTF8.GetBytes(_json.Serialize(cleanCfg));
                            using (FileStream fs = new FileStream(scrubTmp, FileMode.Create, FileAccess.Write, FileShare.None))
                            {
                                fs.Write(utf8, 0, utf8.Length);
                                fs.Flush(true);
                            }
                            if (File.Exists(_securityFile))
                            {
                                try { File.SetAttributes(_securityFile, FileAttributes.Normal); } catch { }
                                File.Copy(scrubTmp, _securityFile, true);
                                TryDeleteFileWithRetry(scrubTmp);
                            }
                            else
                            {
                                File.Move(scrubTmp, _securityFile);
                            }
                        }
                        catch
                        {
                            TryDeleteFileWithRetry(scrubTmp);
                        }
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

            lock (_pendingHubApprovalLock)
            {
                _pendingHubApprovals.Clear();
                _consumedHubApprovals.Clear();
            }

            string[] filesToDelete = new string[]
            {
                _securityFile + ".bak",
                _clientPolicyFile,
                _clientPolicyFile + ".bak",
                _fleetRegistryFile,
                _fleetRegistryFile + ".bak",
                _whitelistFile,
                _whitelistFile + ".bak",
                _blacklistFile,
                _blacklistFile + ".bak",
                _historyFile,
                _historyFile + ".bak",
                _backupFile,
                _backupFile + ".bak",
                _policyMapFile,
                _policyMapFile + ".bak",
                _pendingHubApprovalsFile,
                _pendingHubApprovalsFile + ".bak",
                _quarantineIndexFile,
                _quarantineIndexFile + ".bak"
            };
            for (int i = 0; i < filesToDelete.Length; i++)
            {
                if (!string.IsNullOrEmpty(filesToDelete[i]) && IsNonPortableIoPathSafe(filesToDelete[i]))
                {
                    TryDeleteFileWithRetry(filesToDelete[i]);
                }
            }
            string[] dirsToClear = new string[] { Path.Combine(_logDir, "captures"), Path.Combine(_dataDir, "updates"), _quarantineDir };
            for (int di = 0; di < dirsToClear.Length; di++)
            {
                try
                {
                    if (Directory.Exists(dirsToClear[di]) && !NativeWin32.IsPathOrAncestorReparsePoint(dirsToClear[di], null))
                    {
                        string[] fs = Directory.GetFiles(dirsToClear[di]);
                        for (int fi = 0; fi < fs.Length; fi++) { TryDeleteFileWithRetry(fs[fi]); }
                    }
                }
                catch { }
            }
        }

        public bool UninstallFromSystem(out bool deferredSelfDelete)
        {
            deferredSelfDelete = false;
            if (_portable && IsSystemProtectionActiveOnHost())
            {
                throw new InvalidOperationException("Mode portable tidak diizinkan mencopot aplikasi dari PC yang terproteksi.");
            }
            // V12-H3: Enforce Agent-without-PIN gate inside UninstallFromSystem itself against TOCTOU bypass
            if (!_portable && IsAgentWithoutPin())
            {
                throw new InvalidOperationException("PC Klien dikelola Server LAN tanpa PIN Pengaman. Pencopotan lokal tidak diizinkan.");
            }
            string targetDir = GetSystemInstallDirectory();
            string targetExe = GetSystemInstalledExePath();
            string currentExe = Assembly.GetExecutingAssembly().Location ?? string.Empty;
            string targetDirPrefix = string.Empty;
            string normCurrentExe = string.Empty;
            try
            {
                if (!string.IsNullOrEmpty(targetDir)) targetDirPrefix = Path.GetFullPath(targetDir).TrimEnd('\\') + "\\";
                if (!string.IsNullOrEmpty(currentExe)) normCurrentExe = Path.GetFullPath(currentExe);
            }
            catch { }
            bool runningInside = !string.IsNullOrEmpty(targetDirPrefix) &&
                                 !string.IsNullOrEmpty(normCurrentExe) &&
                                 normCurrentExe.StartsWith(targetDirPrefix, StringComparison.OrdinalIgnoreCase);

            _uninstalled = true;
            // V16-H9: Delete Uninstall registry marker BEFORE stopping Service so Service OnStop sees IsSystemInstallationIntact()==false immediately!
            DeleteRegTree(RegUninstallPath);
            // 1. Stop Fleet Hub, Windows Service/Guard task FIRST, THEN signal any surviving random-token Session helpers, and unlock all restrictions cleanly
            try { StopFleetHubServer(); } catch { }
            SetGuardTaskEnabledInternal(false, true);
            SessionHelperRunner.SignalStopAllHelpers();
            string wakeCleanErr;
            try { NativeWin32.SyncWindowsLocalWakeTask(false, "", "", out wakeCleanErr); } catch { }
            try { ApplySystemLockCore(false, false, false, false, false); } catch { }
            try { CleanOfflineUserProfilesSystemLocksForUninstall(); } catch { }
            try { ApplyAutorunPolicyCore(false); } catch { }
            try { UnlockAllForUninstallInternal(); } catch { }
            try
            {
                _gate.Wait();
                try
                {
                    ScrubSensitiveDataForUninstallLocked();
                }
                finally { _gate.Release(); }
                Interlocked.Exchange(ref _lastFirewallEnsuredPort, 0);
                try { FleetCrypto.SyncHubFirewallRuleAsync(0); } catch { }
                try { FleetHubServer.RemoveHubFirewallRule(); } catch { }
            }
            catch { }

            // 2. Restore Program Files ACL for folder deletion, but KEEP ProgramData _dataDir strictly Admin/SYSTEM-only (V11-H1)
            ApplySelfDefenseDirectoryAcl(targetDir, true, false);
            if (!_portable) ApplySelfDefenseDirectoryAcl(_dataDir, false, true);
            if (File.Exists(targetExe))
            {
                try { File.SetAttributes(targetExe, FileAttributes.Normal); } catch { }
            }

            // 3. Remove Shortcuts, Registry Mirror & Uninstall Registry entry
            try
            {
                string startMenuLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "USB Lock Management.lnk");
                if (File.Exists(startMenuLnk)) File.Delete(startMenuLnk);
                string pubDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                if (!string.IsNullOrEmpty(pubDesktop))
                {
                    string deskLnk = Path.Combine(pubDesktop, "USB Lock Management.lnk");
                    if (File.Exists(deskLnk)) File.Delete(deskLnk);
                }
            }
            catch { }

            DeleteRegTree(RegUninstallPath);
            DeleteRegTree(RegAppSecPath);
            DeleteRegTree(@"SOFTWARE\Daysproject\USBLockState");
            WriteLog("SYS_INSTALL", "Pemasangan sistem dicopot (Uninstall resmi)");

            // 4. Delete Program Files folder (release CWD handle first so Remove-Item / Directory.Delete always succeeds)
            try
            {
                string curWd = (Environment.CurrentDirectory ?? string.Empty).TrimEnd('\\') + "\\";
                if (!string.IsNullOrEmpty(targetDirPrefix) && curWd.StartsWith(targetDirPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    Environment.CurrentDirectory = Environment.SystemDirectory;
                }
            }
            catch { }
            if (Directory.Exists(targetDir))
            {
                if (!runningInside)
                {
                    if (File.Exists(targetExe))
                    {
                        DateTime waitEnd = DateTime.UtcNow.AddMilliseconds(3500);
                        while (DateTime.UtcNow < waitEnd)
                        {
                            try
                            {
                                using (FileStream fs = File.Open(targetExe, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                                {
                                    break;
                                }
                            }
                            catch { }
                            try { Thread.Sleep(150); } catch { break; }
                        }
                    }

                    for (int delTry = 0; delTry < 5; delTry++)
                    {
                        try
                        {
                            if (!Directory.Exists(targetDir)) break;
                            Directory.Delete(targetDir, true);
                            break;
                        }
                        catch
                        {
                            if (delTry < 4)
                            {
                                try { Thread.Sleep(200); } catch { break; }
                            }
                        }
                    }
                }
                else
                {
                    deferredSelfDelete = true;
                    bool psCleanupStarted = false;
                    try
                    {
                        // Wait for THIS process to exit (GUI may show a modal success dialog for a long time) before deleting the locked exe
                        string psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
                        if (File.Exists(psExe))
                        {
                            int myPid = Process.GetCurrentProcess().Id;
                            string psCmd = string.Format(
                                "Wait-Process -Id {0} -Timeout 900 -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 800; " +
                                "Remove-Item -LiteralPath '{1}' -Force -ErrorAction SilentlyContinue; " +
                                "Remove-Item -LiteralPath '{2}' -Recurse -Force -ErrorAction SilentlyContinue",
                                myPid, targetExe.Replace("'", "''"), targetDir.Replace("'", "''"));
                            ProcessStartInfo psiPs = new ProcessStartInfo(psExe,
                                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"" + psCmd + "\"");
                            psiPs.UseShellExecute = false;
                            psiPs.CreateNoWindow = true;
                            psiPs.WorkingDirectory = Environment.SystemDirectory;
                            Process.Start(psiPs);
                            psCleanupStarted = true;
                        }
                    }
                    catch { psCleanupStarted = false; }
                    if (!psCleanupStarted)
                    try
                    {
                        ProcessStartInfo psi = new ProcessStartInfo();
                        psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                        psi.Arguments = string.Format("/c ping 127.0.0.1 -n 4 >nul & del /f /q \"{0}\" >nul 2>&1 & rmdir /s /q \"{1}\" >nul 2>&1", targetExe, targetDir);
                        psi.UseShellExecute = false;
                        psi.CreateNoWindow = true;
                        psi.WorkingDirectory = Environment.SystemDirectory;
                        Process.Start(psi);
                    }
                    catch { }
                }
            }
            return true;
        }

        internal static string CsvCellForTest(string val)
        {
            return CsvCell(val);
        }

        private static string CsvCell(string val)
        {
            if (val == null) return "\"\"";
            string s = val;
            if (s.Length > 0)
            {
                char c0 = s[0];
                bool isFormulaPrefix = (c0 == '=' || c0 == '+' || c0 == '@' || c0 == '\t' || c0 == '\r');
                if (!isFormulaPrefix && c0 == '-' && s != "-")
                {
                    double dummyNum;
                    if (!double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out dummyNum))
                    {
                        isFormulaPrefix = true;
                    }
                }
                if (isFormulaPrefix) s = "'" + s;
            }
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }

        public int ExportLogsCsv(string csvPath)
        {
            _gate.Wait();
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("Waktu,Pengguna,Kode Kejadian,Keterangan");
                if (NativeWin32.IsPathOrAncestorReparsePoint(csvPath, null, true))
                {
                    throw new InvalidOperationException("Jalur ekspor log tidak aman (terdeteksi symlink/junction).");
                }
                int count = 0;
                if (IsNonPortableIoPathSafe(_logFile) && File.Exists(_logFile))
                {
                    string[] lines = File.ReadAllLines(_logFile, Encoding.UTF8);
                    Regex rx = new Regex(@"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s*(.*)$");
                    foreach (string ln in lines)
                    {
                        if (string.IsNullOrWhiteSpace(ln)) continue;
                        Match m = rx.Match(ln);
                        if (m.Success)
                        {
                            sb.AppendLine(string.Format("{0},{1},{2},{3}",
                                CsvCell(m.Groups[1].Value),
                                CsvCell(m.Groups[2].Value),
                                CsvCell(m.Groups[3].Value),
                                CsvCell(m.Groups[4].Value.Trim())));
                        }
                        else
                        {
                            sb.AppendLine(string.Format("\"\",\"\",\"RAW\",{0}", CsvCell(ln.Trim())));
                        }
                        count++;
                    }
                }
                // V21-H15: Handle-verified write rejects NTFS hard-link / junction TOCTOU overwrites!
                string csvWriteErr;
                if (!NativeWin32.SafeWriteAllTextNoReparseOrHardLink(csvPath, sb.ToString(), new UTF8Encoding(true), out csvWriteErr))
                {
                    throw new IOException("Gagal menulis file log CSV: " + csvWriteErr);
                }
                WriteLog("LOG_EXPORT", string.Format("Diekspor {0} baris log ke {1}", count, Path.GetFileName(csvPath)));
                return count;
            }
            finally { _gate.Release(); }
        }

        public void ClearLogs()
        {
            _gate.Wait();
            try
            {
                EnsureNotServerManagedAgentInternal(null, "Log Aktivitas");
                EnsureDirs(false);
                if (!IsNonPortableIoPathSafe(_logFile)) return;
                lock (_logLock)
                {
                    Mutex logMtx = null;
                    bool hasMtx = false;
                    try
                    {
                        if (!_portable)
                        {
                            bool createdLogMtx;
                            logMtx = CreateWorldAccessibleMutex(GetLogWriteMutexName(), out createdLogMtx);
                            if (logMtx != null)
                            {
                                if (createdLogMtx) hasMtx = true;
                                else
                                {
                                    try { hasMtx = logMtx.WaitOne(1200); }
                                    catch (AbandonedMutexException) { hasMtx = true; }
                                }
                            }
                        }
                        WriteFileAtomicWithBackup(_logFile, string.Empty);
                    }
                    finally
                    {
                        if (logMtx != null)
                        {
                            if (hasMtx) { try { logMtx.ReleaseMutex(); } catch { } }
                            try { logMtx.Dispose(); } catch { }
                        }
                    }
                }
                WriteLog("LOG_CLEAR", "Riwayat log dibersihkan");
            }
            finally { _gate.Release(); }
        }

        // ---------------- CLI EXECUTION ----------------

        public int ExecuteCliAction(string action, string mode, string pin, string filePath)
        {
            return ExecuteCliAction(action, mode, pin, filePath, null);
        }

        public int ExecuteCliAction(string action, string mode, string pin, string filePath, string passphrase)
        {
            bool isAgent = IsAgentRoleActive();
            bool pinReq = IsPinRequired();
            bool agentNoPin = IsAgentWithoutPin();

            if (string.Equals(action, "Unlock", StringComparison.OrdinalIgnoreCase))
            {
                if (agentNoPin)
                {
                    Console.WriteLine("[DITOLAK] PC Klien dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk membuka kunci lewat CLI.");
                    return 1;
                }
                if (pinReq && !VerifyStartupPin(pin, 1))
                {
                    Console.WriteLine("[DITOLAK] PIN diperlukan atau PIN salah. Gunakan: Unlock -Pin <kode>");
                    return 1;
                }
                try
                {
                    UnlockAll();
                    Console.WriteLine("[OK] Semua kunci USB berhasil dibuka.");
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[DITOLAK] " + ex.Message);
                    return 1;
                }
            }
            if (string.Equals(action, "Lock", StringComparison.OrdinalIgnoreCase))
            {
                string normMode = CanonicalizePresetMode(mode);
                if (string.IsNullOrEmpty(normMode))
                {
                    Console.WriteLine("[DITOLAK] Mode kunci tidak dikenal: " + (mode ?? "(kosong)") + ". Gunakan: Full, Safe, atau ReadOnly.");
                    return 1;
                }
                if (agentNoPin)
                {
                    Console.WriteLine("[DITOLAK] PC Klien dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengubah mode USB lewat CLI.");
                    return 1;
                }

                DashboardState cur = GetDashboardData();
                Dictionary<string, object> cfgLock = LoadSecurityConfig();
                bool portLocked    = cur.PortNewState == "Locked" || string.Equals(GetStr(cfgLock, "IntendedPortNew", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                bool storageLocked = cur.StorageState == "Locked" || string.Equals(GetStr(cfgLock, "IntendedStorage", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                bool cdRomLocked   = cur.CdRomState == "Locked"   || string.Equals(GetStr(cfgLock, "IntendedCdRom", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                bool timedActive   = GetBool(cfgLock, "TimedUnlockActive", false);
                bool mkActive      = GetBool(cfgLock, "MasterKeyUnlockActive", false);
                int targetRank     = GetPresetStrictnessRank(normMode, null);
                int effectiveRank  = GetPresetStrictnessRank(GetStr(cfgLock, "CurrentMode", "Open"), cfgLock);
                if (timedActive)
                {
                    string tRest = GetStr(cfgLock, "TimedRestoreMode", "Full");
                    effectiveRank = Math.Max(effectiveRank, GetPresetStrictnessRank(tRest, GetCustomSnapshotDict(cfgLock, "TimedCustomSnapshot")));
                }
                if (mkActive)
                {
                    string mRest = GetStr(cfgLock, "MasterKeyRestoreMode", "Full");
                    effectiveRank = Math.Max(effectiveRank, GetPresetStrictnessRank(mRest, GetCustomSnapshotDict(cfgLock, "MasterKeyCustomSnapshot")));
                }

                bool targetIsSafe  = string.Equals(normMode, "Safe", StringComparison.OrdinalIgnoreCase);
                bool targetIsRo    = string.Equals(normMode, "ReadOnly", StringComparison.OrdinalIgnoreCase);
                bool loosening =
                    isAgent ||
                    targetRank < effectiveRank ||
                    ((targetIsSafe || targetIsRo) && portLocked) ||
                    (targetIsRo && (storageLocked || cdRomLocked));
                if (loosening && pinReq && !VerifyStartupPin(pin, 1))
                {
                    Console.WriteLine("[DITOLAK] PIN diperlukan untuk mengubah atau melonggarkan mode kunci.");
                    return 1;
                }
                try
                {
                    ApplyPreset(normMode);
                    Console.WriteLine("[OK] Kunci USB diaktifkan (Mode: " + normMode + ").");
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[DITOLAK] " + ex.Message);
                    return 1;
                }
            }
            if (string.Equals(action, "ImportConfig", StringComparison.OrdinalIgnoreCase))
            {
                if (agentNoPin)
                {
                    Console.WriteLine("[DITOLAK] PC Klien dikelola Server LAN. Impor konfigurasi lokal tidak diizinkan.");
                    return 1;
                }
                if (pinReq && !VerifyStartupPin(pin, 1))
                {
                    Console.WriteLine("[DITOLAK] PIN diperlukan untuk menimpa konfigurasi pada PC ini.");
                    return 1;
                }
                try
                {
                    ImportConfigFile(filePath, passphrase);
                    Console.WriteLine("[OK] Konfigurasi berhasil diimpor: " + filePath);
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[DITOLAK] " + ex.Message);
                    return 1;
                }
            }
            if (string.Equals(action, "ExportConfig", StringComparison.OrdinalIgnoreCase))
            {
                if (pinReq && !VerifyStartupPin(pin, 1))
                {
                    Console.WriteLine("[DITOLAK] PIN diperlukan untuk mengekspor konfigurasi.");
                    return 1;
                }
                try
                {
                    ExportConfigFile(filePath, passphrase);
                    Console.WriteLine("[OK] Konfigurasi berhasil diekspor: " + filePath);
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[DITOLAK] " + ex.Message);
                    return 1;
                }
            }
            if (string.Equals(action, "Status", StringComparison.OrdinalIgnoreCase))
            {
                DashboardState d = GetDashboardData();
                Console.WriteLine("==========================================================================");
                Console.WriteLine("  " + d.AppTitle + "  |  Status: " + d.LiveModeLabel);
                Console.WriteLine("==========================================================================");
                Console.WriteLine(string.Format("  Penyimpanan USB : {0,-10} | Kabel Data HP (MTP) : {1}", d.StorageState, d.MtpState));
                Console.WriteLine(string.Format("  Internet/Tether : {0,-10} | Dongle WiFi & BT    : {1}", d.TetherState, d.WifiBtState));
                Console.WriteLine(string.Format("  Drive CD/DVD    : {0,-10} | Port Kosong/Baru    : {1}", d.CdRomState, d.PortNewState));
                Console.WriteLine("--------------------------------------------------------------------------");
                Console.WriteLine(string.Format("  Windows Service : {0,-10} | PIN Keamanan        : {1}", d.GuardTaskInstalled ? "AKTIF" : "MATI", d.PinEnabled ? "AKTIF" : "MATI"));
                Console.WriteLine(string.Format("  Perisai Aktif   : MalwareShield={0}, AntiBadUSB={1}",
                    d.MalwareShieldEnabled ? "AKTIF" : "MATI",
                    d.AntiBadUsbEnabled ? "AKTIF" : "MATI"));
                Console.WriteLine(string.Format("  Alat Windows    : Regedit={0}, DevMgmt={1}, TaskMgr={2}, CMD/PS={3}, DiskPart={4}",
                    d.LockRegedit ? "TERKUNCI" : "TERBUKA",
                    d.LockDeviceManager ? "TERKUNCI" : "TERBUKA",
                    d.LockTaskManager ? "TERKUNCI" : "TERBUKA",
                    d.LockTerminal ? "TERKUNCI" : "TERBUKA",
                    d.LockDiskPart ? "TERKUNCI" : "TERBUKA"));
                Console.WriteLine("--------------------------------------------------------------------------");
                Console.WriteLine("  Perangkat USB Terhubung (" + d.Connected.Count + "):");
                foreach (ConnectedUsbItem ci in d.Connected)
                {
                    string st = ci.Active ? "[AKTIF] " : "[MATI]  ";
                    string tag = ci.Whitelisted ? " (Whitelist)" : (ci.Protected ? " (Dilindungi)" : "");
                    Console.WriteLine(string.Format("    {0} {1,-10} {2}{3}", st, ci.ClassName, ci.Name, tag));
                }
                Console.WriteLine("==========================================================================");
                return 0;
            }
            Console.WriteLine("[GAGAL] Aksi tidak dikenal: " + (action ?? "(kosong)") + ". Gunakan: Lock, Unlock, Status, ImportConfig, atau ExportConfig.");
            return 1;
        }

        private static readonly bool _isCurrentProcessAdminOrSystem = ComputeIsCurrentProcessAdminOrSystem();

        private static bool ComputeIsCurrentProcessAdminOrSystem()
        {
            try
            {
                using (WindowsIdentity curId = WindowsIdentity.GetCurrent())
                {
                    if (curId == null) return false;
                    if (curId.User != null && curId.User.IsWellKnown(WellKnownSidType.LocalSystemSid)) return true;
                    return new WindowsPrincipal(curId).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        public static Mutex CreateWorldAccessibleMutex(string name, out bool createdNew)
        {
            createdNew = false;
            if (string.IsNullOrEmpty(name)) return null;
            if (!_isCurrentProcessAdminOrSystem)
            {
                try { return new Mutex(true, name, out createdNew); } catch { return null; }
            }
            try
            {
                MutexSecurity sec = new MutexSecurity();
                sec.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), MutexRights.FullControl, AccessControlType.Allow));
                sec.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), MutexRights.FullControl, AccessControlType.Allow));
                try { sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)); } catch { }
                Mutex m = new Mutex(true, name, out createdNew, sec);
                if (!createdNew)
                {
                    SecurityIdentifier owner = null;
                    try { owner = m.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier; } catch { owner = null; }
                    if (owner == null || (!owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && !owner.IsWellKnown(WellKnownSidType.LocalSystemSid)))
                    {
                        try { m.Dispose(); } catch { }
                        return null;
                    }
                }
                return m;
            }
            catch
            {
                // Elevated caller fails closed against a hostile DACL
                return null;
            }
        }

        public void Dispose()
        {
            _disposed = true;
            StopFleetHubServer();
            // Do not dispose _gate directly while detached ThreadPool workers may still be exiting their finally { _gate.Release(); };
            // SemaphoreSlim holds no unmanaged Win32 kernel handle unless AvailableWaitHandle is accessed (never used here).
        }
    }
}
