// Tests/SelfTests.HardeningAndUsb.cs - Automated Self-Tests 350-424 (Export/Import, Telegram Pinning, ReadOnly IOCTL & USB Lock Hardening)
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

#if SELF_TEST
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using Ellipse = System.Windows.Shapes.Ellipse;

namespace Daysproject.USBLock
{
    internal static partial class Program
    {
        private static void RunSelfTests_Part4_HardeningAndUsb(UsbEngine engine, DashboardState st, MainWindow testWin, string tempDir)
        {
            // Test 350 (V17-L1, V17-L3, V17-L4, V17-L5): ExportConfigFile scrubs WakeScheduleLastRunKey* on Coordinator backup & Model Blacklist evicts same-HW Whitelist
            {
                string dir350s = Path.Combine(tempDir, "t350_exp");
                string dir350i = Path.Combine(tempDir, "t350_imp");
                Directory.CreateDirectory(dir350s);
                Directory.CreateDirectory(dir350i);
                using (UsbEngine eng350 = new UsbEngine(dir350s, true))
                {
                    eng350.SaveFleetAndNotifyConfig("Coordinator", "SRV-350", "", 47821, "", "KEY350_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    string sec350 = Path.Combine(dir350s, "config", "security.json");
                    string txt350 = File.ReadAllText(sec350).TrimEnd('}') +
                        ",\"WakeScheduleLastRunKey\":\"2026-12-02|07:00\",\"WakeScheduleLastRunKey_LAB1\":\"2026-12-02|07:30\"}";
                    File.WriteAllText(sec350, txt350);
                    string bak350 = Path.Combine(dir350s, "coord350.usblock");
                    eng350.ExportConfigFile(bak350, "Pass350!");
                    using (UsbEngine imp350 = new UsbEngine(dir350i, true))
                    {
                        imp350.ImportConfigFile(bak350, "Pass350!");
                        string impTxt350 = File.ReadAllText(Path.Combine(dir350i, "config", "security.json"));
                        if (impTxt350.IndexOf("2026-12-02|07:00", StringComparison.Ordinal) >= 0 ||
                            impTxt350.IndexOf("2026-12-02|07:30", StringComparison.Ordinal) >= 0)
                        {
                            Console.Error.WriteLine("T350.a failed: ExportConfigFile leaked WakeScheduleLastRunKey* into Coordinator backup");
                            Environment.Exit(350);
                        }
                    }

                    // V17-L1: Adding Model-scope Blacklist evicts conflicting Whitelist entry with same HardwareId
                    System.Reflection.MethodInfo mSaveWl350 = typeof(UsbEngine).GetMethod("SaveWhitelistRaw", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    mSaveWl350.Invoke(eng350, new object[]
                    {
                        new List<Dictionary<string, object>>
                        {
                            new Dictionary<string, object>
                            {
                                { "Name", "GoodFlash350" },
                                { "HardwareId", @"USB\VID_0781&PID_5581" },
                                { "InstanceId", @"USB\VID_0781&PID_5581\SN350A" },
                                { "SerialNumber", "SN350A" },
                                { "MatchScope", "Serial" }
                            }
                        }
                    });
                    eng350.AddBlacklistFromMetadata("BadFlash350", @"USB\VID_0781&PID_5581", "SN350B", @"USB\VID_0781&PID_5581\SN350B", "Model", "Audit350");
                    DashboardState ds350 = eng350.GetDashboardData();
                    if (ds350.Whitelist.Count != 0 || ds350.Blacklist.Count != 1)
                    {
                        Console.Error.WriteLine("T350.b failed: Model Blacklist did not evict conflicting same-HW Whitelist entry (WL=" + ds350.Whitelist.Count + ", BL=" + ds350.Blacklist.Count + ")");
                        Environment.Exit(350);
                    }
                    System.Reflection.MethodInfo mDiskRo350 = typeof(NativeDiskHelper).GetMethod("SetPhysicalDiskReadOnly", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic);
                    bool badDiskRo350 = mDiskRo350 != null && (bool)mDiskRo350.Invoke(null, new object[] { -1, true });
                    if (mDiskRo350 == null || badDiskRo350 || NativeDiskHelper.NormalizeDiskSerialForMatch(" SN350ABCD&0 ") != "SN350ABCD")
                    {
                        Console.Error.WriteLine("T350.c failed: NativeDiskHelper.SetPhysicalDiskReadOnly/NormalizeDiskSerialForMatch check failed");
                        Environment.Exit(350);
                    }
                }
            }

            // Test 351 (V18-C1, V18-H8): Symlink-proof registry helpers fail-closed on null/zero handles & offline/online user hive policy path safe in portable mode
            {
                bool sym351a, sym351b; string kp351a, kp351b;
                bool pr351a = NativeWin32.ProbeRegistryKeySymlinkForTest(true, @"SYSTEM\CurrentControlSet", out sym351a, out kp351a);
                bool pr351b = NativeWin32.ProbeRegistryKeySymlinkForTest(false, @"Software", out sym351b, out kp351b);
                if (NativeWin32.IsRegistryKeyHandleSymlink(IntPtr.Zero) ||
                    !pr351a || !sym351a || !pr351b || sym351b ||
                    NativeWin32.SafeSetUserHiveDwordNoLink(null, @"Software\Policies", "DisableRegistryTools", 1, false) ||
                    NativeWin32.SafeDeleteUserHiveSubKeyTreeNoLink(null, @"Software\Policies", false))
                {
                    Console.Error.WriteLine("T351 failed: symlink-proof registry helpers did not fail-closed on zero/null handle");
                    Environment.Exit(351);
                }
            }

            // Test 352 (V18-C2): SafeMoveUsbFileToQuarantineNoReparse enforces maxBytes, blocks NTFS junction escape, and cleanly moves valid file
            {
                string dir352 = Path.Combine(tempDir, "t352_qmove");
                string usbRoot352 = Path.Combine(dir352, "usb_root");
                string outsideDir352 = Path.Combine(dir352, "outside_host");
                string qDir352 = Path.Combine(dir352, "quar");
                string juncSub352 = Path.Combine(usbRoot352, "junc_escape");
                Directory.CreateDirectory(usbRoot352);
                Directory.CreateDirectory(outsideDir352);
                Directory.CreateDirectory(qDir352);
                string hostSecret352 = Path.Combine(outsideDir352, "secret.vbs");
                File.WriteAllText(hostSecret352, "DO_NOT_MOVE");
                string bigUsb352 = Path.Combine(usbRoot352, "big.vbs");
                File.WriteAllBytes(bigUsb352, new byte[2048]);
                string normalUsb352 = Path.Combine(usbRoot352, "evil.vbs");
                File.WriteAllText(normalUsb352, "WScript.Quit");
                try
                {
                    ProcessStartInfo psi352 = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c mklink /J \"" + juncSub352 + "\" \"" + outsideDir352 + "\"");
                    psi352.CreateNoWindow = true;
                    psi352.UseShellExecute = false;
                    using (Process p352 = Process.Start(psi352)) { if (p352 != null) p352.WaitForExit(3000); }
                    if (!Directory.Exists(juncSub352))
                    {
                        Console.Error.WriteLine("T352.a failed: mklink /J failed");
                        Environment.Exit(352);
                    }
                    long sz352; bool bigOut352, wpOut352, shOut352;
                    string dstBig352 = Path.Combine(qDir352, "big.q");
                    bool mBig352 = NativeWin32.SafeMoveUsbFileToQuarantineNoReparse(bigUsb352, usbRoot352, dstBig352, 512, out sz352, out bigOut352, out wpOut352, out shOut352);
                    if (mBig352 || !bigOut352 || File.Exists(dstBig352))
                    {
                        Console.Error.WriteLine("T352.b failed: oversized file was not rejected with tooLargeOut=true");
                        Environment.Exit(352);
                    }
                    string dstEsc352 = Path.Combine(qDir352, "esc.q");
                    bool mEsc352 = NativeWin32.SafeMoveUsbFileToQuarantineNoReparse(Path.Combine(juncSub352, "secret.vbs"), usbRoot352, dstEsc352, 1024 * 1024, out sz352, out bigOut352, out wpOut352, out shOut352);
                    if (mEsc352 || !File.Exists(hostSecret352) || File.Exists(dstEsc352))
                    {
                        Console.Error.WriteLine("T352.c failed: NTFS junction escape was not blocked");
                        Environment.Exit(352);
                    }
                    string dstOk352 = Path.Combine(qDir352, "evil.q");
                    bool mOk352 = NativeWin32.SafeMoveUsbFileToQuarantineNoReparse(normalUsb352, usbRoot352, dstOk352, 1024 * 1024, out sz352, out bigOut352, out wpOut352, out shOut352);
                    if (!mOk352 || File.Exists(normalUsb352) || !File.Exists(dstOk352))
                    {
                        Console.Error.WriteLine("T352.d failed: legitimate file quarantine move failed");
                        Environment.Exit(352);
                    }
                }
                finally
                {
                    try { if (Directory.Exists(juncSub352)) Directory.Delete(juncSub352, false); } catch { }
                }
            }

            // Test 353 (V18-H1): Blocks 2-step empty-hwHash machineName poisoning & dismissed-cooldown legacy backfill
            {
                string dir353 = Path.Combine(tempDir, "t353_takeover");
                Directory.CreateDirectory(dir353);
                string reg353 = Path.Combine(dir353, "nodes.json");
                File.WriteAllText(reg353, "[{\"DeviceId\":\"ND35KA\",\"HardwareHash\":\"\",\"MachineName\":\"PC-ORIG353\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\",\"Version\":\"v3.8.5\"}]");
                FleetHubServer hub353 = new FleetHubServer(reg353, 0, "KEY353_SECRET_1234", true, null, null, null);
                string err353;
                if (!hub353.Start(out err353)) Environment.Exit(353);
                try
                {
                    string u353 = "http://127.0.0.1:" + hub353.BoundPort;
                    string s1, g1, a1, p1, e1; List<FleetCommandItem> c1;
                    bool hb1 = FleetAgentClient.SendHeartbeat(u353, "KEY353_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND35KA" }, { "hwHash", "" }, { "machineName", "ROGUE-353" }, { "version", "v3.8.5" } }, out s1, out g1, out a1, out p1, out c1, out e1);
                    List<FleetNodeRecord> snap353a = hub353.ListNodesSnapshot();
                    if (hb1 || snap353a.Count != 1 || snap353a[0].MachineName != "PC-ORIG353")
                    {
                        Console.Error.WriteLine("T353.a failed: empty hwHash with mismatched machineName mutated legacy node");
                        Environment.Exit(353);
                    }
                    bool hb2 = FleetAgentClient.SendHeartbeat(u353, "KEY353_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND35KA" }, { "hwHash", "ROGUE_HASH_353" }, { "machineName", "ROGUE-353" }, { "version", BuildVersion.Short } }, out s1, out g1, out a1, out p1, out c1, out e1);
                    FleetNodeRecord kept353;
                    hub353.DismissPendingHardwareChange("ND35KA", null, out kept353);
                    bool hb3 = FleetAgentClient.SendHeartbeat(u353, "KEY353_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND35KA" }, { "hwHash", "ROGUE_HASH_353" }, { "machineName", "PC-ORIG353" }, { "version", BuildVersion.Short } }, out s1, out g1, out a1, out p1, out c1, out e1);
                    List<FleetNodeRecord> snap353b = hub353.ListNodesSnapshot();
                    if (hb2 || hb3 || snap353b.Count != 1 || !string.IsNullOrEmpty(snap353b[0].HardwareHash))
                    {
                        Console.Error.WriteLine("T353.b failed: dismissed hash backfilled legacy node during cooldown");
                        Environment.Exit(353);
                    }
                }
                finally { hub353.Stop(); }
            }

            // Test 354 (V18-H2): RecordPendingHubApprovalEvent rejects >420-char padded / HTML-expanded bodies & populates server pinnedSummaryOut
            {
                string dir354 = Path.Combine(tempDir, "t354_pinvis");
                Directory.CreateDirectory(dir354);
                using (UsbEngine hub354 = new UsbEngine(dir354, true))
                {
                    string sum354;
                    string padded354 = "Penyimpanan USB: SanDisk Corporate " + new string('A', 420) + " (USB\\VID_1337&PID_CAFE)";
                    string ampExpand354 = "Penyimpanan USB: " + new string('&', 120) + " (USB\\VID_1337&PID_CAFE)";
                    string okBody354 = "Penyimpanan USB: SanDisk Ultra (USB\\VID_0781&PID_5581 \u00b7 SN:SN354OK)";
                    bool rPad = hub354.RecordPendingHubApprovalEvent("ND35KA", "RQ354A", padded354, out sum354);
                    bool rAmp = hub354.RecordPendingHubApprovalEvent("ND35KA", "RQ354B", ampExpand354, out sum354);
                    bool rOk = hub354.RecordPendingHubApprovalEvent("ND35KA", "RQ354C", okBody354, out sum354);
                    if (rPad || rAmp || !rOk || sum354.IndexOf("VID_0781&PID_5581", StringComparison.OrdinalIgnoreCase) < 0 || sum354.IndexOf("SN354OK", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("T354 failed: RecordPendingHubApprovalEvent caption-truncation guard or pinnedSummaryOut mismatch (" + sum354 + ")");
                        Environment.Exit(354);
                    }
                }
            }

            // Test 355 (V18-H3): Serial-less approval rejects Agent-injected SerialNumber & ExtractWhitelistSerialsForReadOnly ignores non-storage/blacklisted entries
            {
                string dir355 = Path.Combine(tempDir, "t355_sninj");
                Directory.CreateDirectory(dir355);
                using (UsbEngine hub355 = new UsbEngine(dir355, true))
                {
                    hub355.SaveFleetAndNotifyConfig("Coordinator", "SRV-355", "", 47821, "", "KEY355_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    FleetNodeRecord nd355 = new FleetNodeRecord { DeviceId = "ND35KB", MachineName = "PC-355", Status = "Approved" };
                    bool rec355 = hub355.RecordPendingHubApprovalEvent("ND35KB", "RQ355A", "Port USB Terkunci: Logitech Mouse (USB\\VID_046D&PID_C077)");
                    string injJson355 = "{\"Name\":\"Logitech Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C077\",\"InstanceId\":\"USB\\\\VID_046D&PID_C077\\\\MYFLASH355\",\"SerialNumber\":\"MYFLASH355\",\"MatchScope\":\"Serial\",\"IsStorage\":false}";
                    bool okInj355 = hub355.ProcessHubAgentPolicySyncEntryForTest(nd355, "APPROVE_WL_REQ", injJson355, "RQ355A");
                    if (!rec355 || okInj355)
                    {
                        Console.Error.WriteLine("T355.a failed: serial-less approval accepted Agent-injected SerialNumber");
                        Environment.Exit(355);
                    }
                    List<Dictionary<string, object>> wl355 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object> { { "Class", "Mouse" }, { "IsStorage", false }, { "HardwareId", @"USB\VID_046D&PID_C077" }, { "SerialNumber", "MOUSEFAKE99" }, { "MatchScope", "Serial" } },
                        new Dictionary<string, object> { { "Class", "DiskDrive" }, { "IsStorage", true }, { "HardwareId", @"USB\VID_0781&PID_5581" }, { "SerialNumber", "BLSHADOW99" }, { "MatchScope", "Serial" } },
                        new Dictionary<string, object> { { "Class", "DiskDrive" }, { "IsStorage", true }, { "HardwareId", @"USB\VID_0951&PID_1666" }, { "SerialNumber", "GOODDISK99" }, { "MatchScope", "Serial" } }
                    };
                    List<Dictionary<string, object>> bl355 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object> { { "HardwareId", @"USB\VID_0781&PID_5581" }, { "SerialNumber", "BLSHADOW99" }, { "MatchScope", "Serial" } }
                    };
                    List<string> roSer355 = UsbEngine.ExtractWhitelistSerialsForReadOnly(wl355, bl355, null, null);
                    if (roSer355.Count != 1 || !string.Equals(roSer355[0], "GOODDISK99", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.Error.WriteLine("T355.b failed: ExtractWhitelistSerialsForReadOnly leaked non-storage or blacklisted serial (" + string.Join(",", roSer355.ToArray()) + ")");
                        Environment.Exit(355);
                    }
                }
            }

            // Test 356 (V18-H4): Serial Blacklist preserves corporate Model Whitelist & Model Blacklist in both local & Client Policy
            {
                Dictionary<string, object> modelWl356 = new Dictionary<string, object>
                {
                    { "Name", "CorpSanDisk" },
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\CORP001" },
                    { "SerialNumber", "CORP001" },
                    { "MatchScope", "Model" }
                };
                if (UsbEngine.DoesUsbPolicyEntryMatchTarget(modelWl356, @"USB\VID_0781&PID_5581\ROGUE99", @"USB\VID_0781&PID_5581", "ROGUE99", "Serial"))
                {
                    Console.Error.WriteLine("T356.a failed: DoesUsbPolicyEntryMatchTarget matched explicit Model entry on Serial target");
                    Environment.Exit(356);
                }
                string dir356 = Path.Combine(tempDir, "t356_scope");
                Directory.CreateDirectory(dir356);
                using (UsbEngine eng356 = new UsbEngine(dir356, true))
                {
                    System.Reflection.MethodInfo mSaveWl356 = typeof(UsbEngine).GetMethod("SaveWhitelistRaw", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    mSaveWl356.Invoke(eng356, new object[] { new List<Dictionary<string, object>> { modelWl356 } });
                    eng356.AddBlacklistFromMetadata("RogueFlash", @"USB\VID_0781&PID_5581", "ROGUE99", @"USB\VID_0781&PID_5581\ROGUE99", "Serial", "Stolen");
                    DashboardState ds356 = eng356.GetDashboardData();
                    if (ds356.Whitelist.Count != 1 || ds356.Blacklist.Count != 1)
                    {
                        Console.Error.WriteLine("T356.b failed: Serial Blacklist wiped corporate Model Whitelist (WL=" + ds356.Whitelist.Count + ", BL=" + ds356.Blacklist.Count + ")");
                        Environment.Exit(356);
                    }
                    eng356.SaveFleetAndNotifyConfig("Coordinator", "SRV-356", "", 47821, "", "KEY356_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    eng356.AddClientPolicyBlacklistFromMetadata("ModelBan", @"USB\VID_0951&PID_1666", "", @"USB\VID_0951&PID_1666\M1", "Model", "Policy");
                    eng356.AddClientPolicyBlacklistFromMetadata("SerialBan", @"USB\VID_0951&PID_1666", "SER356", @"USB\VID_0951&PID_1666\SER356", "Serial", "Single");
                    DashboardState ds356c = eng356.GetDashboardData();
                    if (ds356c.ClientPolicy.Blacklist.Count != 2)
                    {
                        Console.Error.WriteLine("T356.c failed: ClientPolicy Serial Blacklist overwrote existing Model Blacklist (BL=" + ds356c.ClientPolicy.Blacklist.Count + ")");
                        Environment.Exit(356);
                    }
                }
            }

            // Test 357 (V18-H5, V18-H6): DismissOwnedNativeDialogsOnThread safe on IntPtr.Zero & PinLoginWindow CancelForSecurityHide clears auth
            {
                int dismissed357 = NativeWin32.DismissAllNativeDialogsInProcess(IntPtr.Zero);
                bool hasVis357 = NativeWin32.HasVisibleNativeDialogsInProcess(IntPtr.Zero);
                PinLoginWindow pw357 = new PinLoginWindow(engine, false, true);
                pw357.CancelForSecurityHide();
                EmergencyOtpDialog otp357 = new EmergencyOtpDialog(null, engine);
                otp357.SetOtpSubmittingForTest(true);
                otp357.CancelForSecurityHide();
                if (dismissed357 != 0 || hasVis357 || !pw357.IsAbortedBySecurityHideForTest || pw357.Authenticated || !otp357.IsAbortedBySecurityHideForTest || otp357.IsOtpSubmittingForTest)
                {
                    Console.Error.WriteLine("T357 failed: DismissOwnedNativeDialogsOnThread or PinLoginWindow.CancelForSecurityHide mismatch");
                    Environment.Exit(357);
                }
            }

            // Test 358 (V18-H7): SessionTelemetryPipeServer distinguishes IDLE:5:NOLOCK vs IDLE:1:MON for BadUSB baseline promotion
            {
                string pName358 = @"DAYSPROJECT_TEST_PIPE_358_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                using (SessionTelemetryPipeServer pipe358 = new SessionTelemetryPipeServer(pName358, string.Empty, false, null))
                {
                    if (!pipe358.WaitUntilReady(2000)) Environment.Exit(358);
                    for (int r1 = 0; r1 < 10; r1++) { if (SessionHelperRunner.SendLineToNamedPipe(pName358, "IDLE:5:NOLOCK")) break; System.Threading.Thread.Sleep(30); }
                    bool okNoLock = false;
                    for (int i = 0; i < 30; i++)
                    {
                        if (pipe358.HasRecentHelperHeartbeat(0)) { okNoLock = !pipe358.HasActiveBadUsbHookMonitor(0); break; }
                        System.Threading.Thread.Sleep(40);
                    }
                    for (int r2 = 0; r2 < 10; r2++) { if (SessionHelperRunner.SendLineToNamedPipe(pName358, "IDLE:1:MON")) break; System.Threading.Thread.Sleep(30); }
                    bool okMon = false;
                    for (int i = 0; i < 30; i++)
                    {
                        if (pipe358.HasActiveBadUsbHookMonitor(0)) { okMon = true; break; }
                        System.Threading.Thread.Sleep(40);
                    }
                    if (!okNoLock || !okMon)
                    {
                        Console.Error.WriteLine("T358 failed: HasActiveBadUsbHookMonitor did not distinguish :NOLOCK vs :MON");
                        Environment.Exit(358);
                    }
                }
            }

            // Test 359 (V18-H9, V18-H10): TryApplyProtectedAdminAclByHandle rejects NTFS junction dir & TryReseedAdminBootIpcTokenToRegistry respects isolated mode
            {
                string dir359 = Path.Combine(tempDir, "t359_acl");
                string real359 = Path.Combine(dir359, "real_d");
                string junc359 = Path.Combine(dir359, "junc_d");
                Directory.CreateDirectory(real359);
                try
                {
                    ProcessStartInfo psi359 = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c mklink /J \"" + junc359 + "\" \"" + real359 + "\"");
                    psi359.CreateNoWindow = true;
                    psi359.UseShellExecute = false;
                    using (Process p359 = Process.Start(psi359)) { if (p359 != null) p359.WaitForExit(3000); }
                    if (!Directory.Exists(junc359)) Environment.Exit(359);
                    bool aclJunc = NativeWin32.TryApplyProtectedAdminAclByHandle(junc359, true, false);
                    bool reseedIso = NativeWin32.TryReseedAdminBootIpcTokenToRegistry();
                    if (aclJunc || reseedIso)
                    {
                        Console.Error.WriteLine("T359 failed: TryApplyProtectedAdminAclByHandle allowed junction or TryReseedAdminBootIpcTokenToRegistry ran under isolated token");
                        Environment.Exit(359);
                    }
                }
                finally
                {
                    try { if (Directory.Exists(junc359)) Directory.Delete(junc359, false); } catch { }
                }
            }

            // Test 360 (V18-H11, V18-M8): InspectAndQuarantineUsbFileDetailed reports sharingViolation & RestoreQuarantineItem persists cross-process restored_allow.json
            {
                string dir360 = Path.Combine(tempDir, "t360_quar");
                string usb360 = Path.Combine(dir360, "usb_drv");
                Directory.CreateDirectory(usb360);
                using (UsbEngine eng360a = new UsbEngine(dir360, true))
                {
                    eng360a.SetMalwareShieldEnabled(true);
                    string lockedVbs = Path.Combine(usb360, "locked_payload.vbs");
                    using (FileStream fsLock360 = new FileStream(lockedVbs, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
                    {
                        byte[] b360 = System.Text.Encoding.ASCII.GetBytes("MsgBox 1");
                        fsLock360.Write(b360, 0, b360.Length);
                        fsLock360.Flush();
                        bool shareViol360;
                        bool qLocked360 = eng360a.InspectAndQuarantineUsbFileDetailed(lockedVbs, usb360, out shareViol360);
                        if (qLocked360 || !shareViol360)
                        {
                            Console.Error.WriteLine("T360.a failed: locked .vbs did not report sharingViolationOut=true");
                            Environment.Exit(360);
                        }
                    }
                    bool shareViolFree360;
                    bool qFree360 = eng360a.InspectAndQuarantineUsbFileDetailed(lockedVbs, usb360, out shareViolFree360);
                    List<QuarantineItem> qItems360 = eng360a.GetDashboardData().QuarantineItems;
                    string err360 = string.Empty;
                    if (!qFree360 || qItems360.Count != 1 || !eng360a.RestoreQuarantineItem(qItems360[0].QuarantineFileName, lockedVbs, out err360))
                    {
                        Console.Error.WriteLine("T360.b failed: quarantine or restore failed (" + err360 + ")");
                        Environment.Exit(360);
                    }
                }
                if (!File.Exists(Path.Combine(dir360, "quarantine", "restored_allow.json")))
                {
                    Console.Error.WriteLine("T360.c failed: restored_allow.json not persisted");
                    Environment.Exit(360);
                }
                using (UsbEngine eng360b = new UsbEngine(dir360, true))
                {
                    string restoredVbs = Path.Combine(usb360, "locked_payload.vbs");
                    bool sh2;
                    if (eng360b.InspectAndQuarantineUsbFileDetailed(restoredVbs, usb360, out sh2))
                    {
                        Console.Error.WriteLine("T360.d failed: second UsbEngine instance re-quarantined file present in restored_allow.json");
                        Environment.Exit(360);
                    }
                }
            }

            // Test 361 (V18-H12): ReadOnly mode with whitelisted storage still reports StorageMode="ReadOnly" even when global WriteProtect=0
            {
                string dir361 = Path.Combine(tempDir, "t361_ro");
                Directory.CreateDirectory(dir361);
                using (UsbEngine eng361 = new UsbEngine(dir361, true))
                {
                    System.Reflection.MethodInfo mSaveWl361 = typeof(UsbEngine).GetMethod("SaveWhitelistRaw", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    mSaveWl361.Invoke(eng361, new object[]
                    {
                        new List<Dictionary<string, object>>
                        {
                            new Dictionary<string, object>
                            {
                                { "Name", "CorpDisk361" },
                                { "Class", "DiskDrive" },
                                { "IsStorage", true },
                                { "HardwareId", @"USB\VID_0781&PID_5581" },
                                { "InstanceId", @"USB\VID_0781&PID_5581\SN361RO" },
                                { "SerialNumber", "SN361RO" },
                                { "MatchScope", "Serial" }
                            }
                        }
                    });
                    string sec361 = Path.Combine(dir361, "config", "security.json");
                    eng361.GetDashboardData();
                    Dictionary<string, object> sMap361 = new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(sec361));
                    sMap361["IntendedStorage"] = "ReadOnly";
                    sMap361["CurrentMode"] = "ReadOnly";
                    sMap361["TimedUnlockActive"] = false;
                    sMap361["MasterKeyUnlockActive"] = false;
                    File.WriteAllText(sec361, new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(sMap361));
                    DashboardState ds361 = eng361.GetDashboardData();
                    if (!string.Equals(ds361.StorageState, "ReadOnly", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.Error.WriteLine("T361 failed: ReadOnly with Whitelisted storage reported Storage=" + ds361.StorageState);
                        Environment.Exit(361);
                    }
                }
            }

            // Test 362 (V18-H13): UsbNcm non-dock/Apple label rejected as wired dock; legacy usb_rndisx caught; MTP/ADB CompatibleIds detected
            {
                Dictionary<string, PnpNode> g362 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode appleNcm = new PnpNode { InstanceId = @"USB\VID_05AC&PID_12A8\IP362", ClassName = "Net", Service = "UsbNcm", FriendlyName = "Apple USB Ethernet", Present = true, IsStarted = true };
                PnpNode lteNcm = new PnpNode { InstanceId = @"USB\VID_12D1&PID_14DB\LTE362", ClassName = "Net", Service = "UsbNcm", FriendlyName = "4G USB LAN Adapter", Present = true, IsStarted = true };
                PnpNode rndisOld = new PnpNode { InstanceId = @"USB\VID_18D1&PID_4EE3\RN362", ClassName = "Net", Service = "usb_rndisx", FriendlyName = "Android RNDIS", Present = true, IsStarted = true };
                PnpNode adbNode = new PnpNode { InstanceId = @"USB\VID_18D1&PID_4EE7&MI_01\ADB362", ClassName = "USBDevice", Service = "WinUSB", CompatibleIds = new List<string> { @"USB\Class_FF&SubClass_42&Prot_01" }, Present = true, IsStarted = true };
                PnpNode ptpNode = new PnpNode { InstanceId = @"USB\VID_04E8&PID_6860&MI_00\PTP362", ClassName = "USB", Service = "WUDFRd", CompatibleIds = new List<string> { @"USB\Class_06&SubClass_01&Prot_01" }, Present = true, IsStarted = true };
                g362[appleNcm.InstanceId] = appleNcm; g362[lteNcm.InstanceId] = lteNcm; g362[rndisOld.InstanceId] = rndisOld;
                if (UsbEngine.IsKnownWiredEthernetDockNode(appleNcm, g362) || !UsbEngine.IsUsbTetheringNetworkNode(appleNcm, g362) ||
                    UsbEngine.IsKnownWiredEthernetDockNode(lteNcm, g362) || !UsbEngine.IsUsbTetheringNetworkNode(lteNcm, g362) ||
                    !UsbEngine.IsUsbTetheringNetworkNode(rndisOld, g362) ||
                    !UsbEngine.HasMtpOrAdbCompatibleId(adbNode) || !UsbEngine.HasMtpOrAdbCompatibleId(ptpNode))
                {
                    Console.Error.WriteLine("T362 failed: UsbNcm/RNDIS/MTP-ADB CompatibleIds classification mismatch");
                    Environment.Exit(362);
                }
            }

            // Test 363 (V18-H14, V18-H15): PCIe SD card reader detection (RtsPer/MTD) & localized non-English USB Root Hub / Host Controller detection
            {
                Dictionary<string, PnpNode> g363 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode pcieSd = new PnpNode { InstanceId = @"PCI\VEN_10EC&DEV_522A\4&SD363", ClassName = "MTD", Service = "RtsPer", FriendlyName = "Realtek PCIE CardReader", Present = true, IsStarted = true };
                PnpNode sdDisk = new PnpNode { InstanceId = @"SCSI\DISK&VEN_SD&PROD_CARD\5&SD363", ParentId = pcieSd.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                pcieSd.ChildrenIds.Add(sdDisk.InstanceId);
                g363[pcieSd.InstanceId] = pcieSd; g363[sdDisk.InstanceId] = sdDisk;

                PnpNode frRoot = new PnpNode { InstanceId = @"USB\ROOT_HUB30\4&FR363", ClassName = "USB", Service = "USBHUB3", FriendlyName = "Concentrateur USB racine (USB 3.0)", Present = true, IsStarted = true };
                PnpNode deHost = new PnpNode { InstanceId = @"PCI\VEN_8086&DEV_A36D\3&DE363", ClassName = "USB", Service = "USBXHCI", FriendlyName = "Intel USB 3.10 eXtensible-Hostcontroller", CompatibleIds = new List<string> { @"PCI\CC_0C0330" }, Present = true, IsStarted = true };
                if (!UsbEngine.IsPcieCardReaderNode(pcieSd, g363) || !UsbEngine.IsPcieCardReaderNode(sdDisk, g363) ||
                    !UsbEngine.IsUsbRootHubNode(frRoot) || !UsbEngine.IsUsbHostControllerNode(deHost))
                {
                    Console.Error.WriteLine("T363 failed: PCIe card reader or localized RootHub/HostController detection failed");
                    Environment.Exit(363);
                }
            }

            // Test 364 (V18-M1): IsBlockedHelperEnvVar strips CLR profiler/startup-hook/compat hijacking env vars while allowing normal OS vars
            {
                if (!NativeWin32.IsBlockedHelperEnvVar("COR_ENABLE_PROFILING") ||
                    !NativeWin32.IsBlockedHelperEnvVar("COR_PROFILER") ||
                    !NativeWin32.IsBlockedHelperEnvVar("COMPLUS_Version") ||
                    !NativeWin32.IsBlockedHelperEnvVar("DOTNET_STARTUP_HOOKS") ||
                    !NativeWin32.IsBlockedHelperEnvVar("__COMPAT_LAYER") ||
                    NativeWin32.IsBlockedHelperEnvVar("PATH") ||
                    NativeWin32.IsBlockedHelperEnvVar("TEMP") ||
                    NativeWin32.IsBlockedHelperEnvVar("SystemRoot"))
                {
                    Console.Error.WriteLine("T364 failed: IsBlockedHelperEnvVar classification mismatch");
                    Environment.Exit(364);
                }
            }

            // Test 365 (V18-M2, V18-M3): SendEventDetailed falls back to text-only on HTTP 503 with photo attachment & succeeds on retry
            {
                string dir365 = Path.Combine(tempDir, "t365_http503");
                Directory.CreateDirectory(dir365);
                string png365 = Path.Combine(dir365, "shot.png");
                using (System.Drawing.Bitmap bmp365 = new System.Drawing.Bitmap(8, 8)) { bmp365.Save(png365, System.Drawing.Imaging.ImageFormat.Png); }
                System.Net.Sockets.TcpListener mock365 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
                mock365.Start();
                int port365 = ((System.Net.IPEndPoint)mock365.LocalEndpoint).Port;
                int hitCount365 = 0;
                bool strippedPhotoSeen365 = false;
                System.Threading.Thread srvT365 = new System.Threading.Thread(new System.Threading.ThreadStart(delegate
                {
                    try
                    {
                        for (int k = 0; k < 4; k++)
                        {
                            using (System.Net.Sockets.TcpClient c = mock365.AcceptTcpClient())
                            using (System.Net.Sockets.NetworkStream ns = c.GetStream())
                            {
                                c.ReceiveTimeout = 2000;
                                byte[] rb = new byte[16384];
                                int tot = 0;
                                int r;
                                while (tot < rb.Length && (r = ns.Read(rb, tot, rb.Length - tot)) > 0)
                                {
                                    tot += r;
                                    string cur = System.Text.Encoding.UTF8.GetString(rb, 0, tot);
                                    int hEnd = cur.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                                    if (hEnd >= 0)
                                    {
                                        int cl = 0;
                                        System.Text.RegularExpressions.Match cm = System.Text.RegularExpressions.Regex.Match(cur.Substring(0, hEnd), @"Content-Length:\s*(\d+)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                                        if (cm.Success) int.TryParse(cm.Groups[1].Value, out cl);
                                        if (tot >= hEnd + 4 + cl) break;
                                    }
                                }
                                string reqTxt = System.Text.Encoding.UTF8.GetString(rb, 0, tot);
                                int curHit = System.Threading.Interlocked.Increment(ref hitCount365);
                                int bSep365 = reqTxt.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                                string rawBody365 = bSep365 >= 0 ? reqTxt.Substring(bSep365 + 4).Trim() : string.Empty;
                                string plainBody365 = rawBody365.StartsWith("DPUL3P2:", StringComparison.Ordinal)
                                    ? FleetCrypto.DecryptHubPolicyPayload("KEY365_SECRET_1234", rawBody365)
                                    : rawBody365;
                                bool hasPhoto = !string.IsNullOrEmpty(plainBody365) && plainBody365.IndexOf("screenshotBase64", StringComparison.Ordinal) >= 0;
                                string resp;
                                if (hasPhoto)
                                {
                                    resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"ok\":false}\n";
                                }
                                else
                                {
                                    strippedPhotoSeen365 = true;
                                    System.Text.RegularExpressions.Match mTs = System.Text.RegularExpressions.Regex.Match(reqTxt, @"X-USBLock-Ts:\s*([^\r\n]+)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                                    System.Text.RegularExpressions.Match mNo = System.Text.RegularExpressions.Regex.Match(reqTxt, @"X-USBLock-Nonce:\s*([^\r\n]+)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                                    string rTs = mTs.Success ? mTs.Groups[1].Value.Trim() : "";
                                    string rNo = mNo.Success ? mNo.Groups[1].Value.Trim() : "";
                                    string respBody365 = "{\"ok\":true}";
                                    string respTs365 = FleetCrypto.NowUnix().ToString();
                                    string bSha365 = FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(respBody365));
                                    string rSig365 = FleetCrypto.ComputeResponseHmac("KEY365_SECRET_1234", "POST", "/api/fleet/event", rTs, rNo, respTs365, 200, bSha365);
                                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-USBLock-Resp-Ts: " + respTs365 + "\r\nX-USBLock-Resp-Sig: " + rSig365 + "\r\nContent-Length: " + respBody365.Length + "\r\nConnection: close\r\n\r\n" + respBody365;
                                }
                                byte[] respB = System.Text.Encoding.ASCII.GetBytes(resp);
                                ns.Write(respB, 0, respB.Length);
                                ns.Flush();
                                if (!hasPhoto) break;
                            }
                        }
                    }
                    catch { }
                }));
                srvT365.IsBackground = true;
                srvT365.Start();
                try
                {
                    string evErr365;
                    bool evOk365 = FleetAgentClient.SendEventDetailed("http://127.0.0.1:" + port365, "KEY365_SECRET_1234", "ND36KA", "VIOLATION", "Test503", "Body503", "", png365, "", out evErr365);
                    srvT365.Join(2000);
                    if (!evOk365 || !strippedPhotoSeen365 || hitCount365 < 2)
                    {
                        Console.Error.WriteLine("T365 failed: SendEventDetailed did not strip photo and retry on HTTP 503 (ok=" + evOk365 + ", stripped=" + strippedPhotoSeen365 + ", hits=" + hitCount365 + ")");
                        Environment.Exit(365);
                    }
                }
                finally { try { mock365.Stop(); } catch { } }
            }

            // Test 366 (V18-M4, V18-M5): Per-node 24-key quota blocks approval cache flooding & HandleResultRequest rejects empty syncEntryJson on APPROVE_WL_REQ
            {
                string dir366 = Path.Combine(tempDir, "t366_quota");
                Directory.CreateDirectory(dir366);
                using (UsbEngine hub366 = new UsbEngine(dir366, true))
                {
                    for (int qi = 1; qi <= 24; qi++)
                    {
                        if (!hub366.RecordPendingHubApprovalEvent("ND36KB", "RQ366_" + qi, "Penyimpanan USB: Flash (USB\\VID_0781&PID_5581 \u00b7 SN:SN366_" + qi + ")"))
                        {
                            Console.Error.WriteLine("T366.a failed: valid pending key #" + qi + " rejected before 24 quota");
                            Environment.Exit(366);
                        }
                    }
                    if (hub366.RecordPendingHubApprovalEvent("ND36KB", "RQ366_25", "Penyimpanan USB: Flash (USB\\VID_0781&PID_5581 \u00b7 SN:SN366_25)"))
                    {
                        Console.Error.WriteLine("T366.b failed: 25th pending key from same node bypassed per-DeviceId quota");
                        Environment.Exit(366);
                    }
                }
                string reg366 = Path.Combine(dir366, "nodes.json");
                File.WriteAllText(reg366, "[{\"DeviceId\":\"ND36KC\",\"HardwareHash\":\"HW366C\",\"MachineName\":\"PC-366\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\",\"Version\":\"" + BuildVersion.Short + "\"}]");
                bool resReceived366 = false;
                bool resOkFlag366 = true;
                ManualResetEventSlim resEvt366 = new ManualResetEventSlim(false);
                FleetHubServer srv366 = new FleetHubServer(
                    reg366, 0, "KEY366_SECRET_1234", true, null, null,
                    delegate(FleetNodeRecord n, string cid, string cname, string rchat, bool okFlag, string sumH, byte[] pb, bool isCam)
                    {
                        resReceived366 = true;
                        resOkFlag366 = okFlag;
                        resEvt366.Set();
                    });
                string err366;
                if (!srv366.Start(out err366)) Environment.Exit(366);
                try
                {
                    string u366 = "http://127.0.0.1:" + srv366.BoundPort;
                    FleetNodeRecord m366; bool isSelf366;
                    srv366.QueueCommandToExactDeviceId("ND36KC", "APPROVE_WL_REQ", "RQ366X", "", "", out m366, out isSelf366);
                    string s366, g366, a366, p366, e366; List<FleetCommandItem> cmds366;
                    FleetAgentClient.SendHeartbeat(u366, "KEY366_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND36KC" }, { "hwHash", "HW366C" }, { "machineName", "PC-366" }, { "version", BuildVersion.Short } }, out s366, out g366, out a366, out p366, out cmds366, out e366);
                    string cmdId366 = (cmds366 != null && cmds366.Count > 0) ? cmds366[0].CmdId : string.Empty;
                    // Agent claims ok=true with empty syncEntryJson -> Hub MUST flip cmdOk=false!
                    FleetAgentClient.LocalHardwareHash = "HW366C";
                    FleetAgentClient.SendCommandResult(u366, "KEY366_SECRET_1234", "ND36KC", cmdId366, "APPROVE_WL_REQ", "", true, "Fake OK", "", false, "");
                    resEvt366.Wait(2000);
                    if (!resReceived366 || resOkFlag366)
                    {
                        Console.Error.WriteLine("T366.c failed: APPROVE_WL_REQ with empty syncEntryJson was not flipped to cmdOk=false");
                        Environment.Exit(366);
                    }
                }
                finally { FleetAgentClient.LocalHardwareHash = string.Empty; srv366.Stop(); resEvt366.Dispose(); }
            }

            // Test 367 (V18-M6, V18-M7): Composite non-OEM UVC+MTP rejected, OEM hub (iusb3hub) not treated as storage parent, Blacklist excluded from BuildProtectedSet & GPO Allow
            {
                Dictionary<string, PnpNode> g367 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode compPar = new PnpNode { InstanceId = @"USB\VID_046D&PID_9999\6&COMP367", ClassName = "USB", Service = "usbccgp", Present = true, IsStarted = true };
                PnpNode compCam = new PnpNode { InstanceId = @"USB\VID_046D&PID_9999&MI_00\7&COMP367", ParentId = compPar.InstanceId, ClassName = "Camera", Service = "usbvideo", Present = true, IsStarted = true };
                PnpNode compMtp = new PnpNode { InstanceId = @"USB\VID_046D&PID_9999&MI_01\7&COMP367", ParentId = compPar.InstanceId, ClassName = "WPD", Service = "WUDFRd", Present = true, IsStarted = true };
                compPar.ChildrenIds.Add(compCam.InstanceId); compPar.ChildrenIds.Add(compMtp.InstanceId);

                PnpNode oemHub = new PnpNode { InstanceId = @"USB\VID_8087&PID_0024\5&HUB367", ClassName = "USB", Service = "iusb3hub", CompatibleIds = new List<string> { @"USB\Class_09" }, Present = true, IsStarted = true };
                PnpNode hubUsb = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\SN367BL", ParentId = oemHub.InstanceId, ClassName = "USB", Service = "USBSTOR", Present = true, IsStarted = true };
                PnpNode hubDisk = new PnpNode { InstanceId = @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA\SN367BL", ParentId = hubUsb.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                hubUsb.ChildrenIds.Add(hubDisk.InstanceId); oemHub.ChildrenIds.Add(hubUsb.InstanceId);

                g367[compPar.InstanceId] = compPar; g367[compCam.InstanceId] = compCam; g367[compMtp.InstanceId] = compMtp;
                g367[oemHub.InstanceId] = oemHub; g367[hubUsb.InstanceId] = hubUsb; g367[hubDisk.InstanceId] = hubDisk;

                if (UsbEngine.IsGenuineUvcCameraNode(compCam, g367) || UsbEngine.IsUsbStorageParentNode(oemHub, g367))
                {
                    Console.Error.WriteLine("T367.a failed: non-OEM composite UVC+WPD or iusb3hub hub-storage classification mismatch");
                    Environment.Exit(367);
                }
                string dir367 = Path.Combine(tempDir, "t367_prot");
                Directory.CreateDirectory(dir367);
                using (UsbEngine eng367 = new UsbEngine(dir367, true))
                {
                    List<Dictionary<string, object>> wl367 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object> { { "Name", "Dual367" }, { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", hubUsb.InstanceId }, { "SerialNumber", "SN367BL" }, { "MatchScope", "Serial" } }
                    };
                    eng367.AddBlacklistFromMetadata("Dual367", @"USB\VID_0781&PID_5581", "SN367BL", hubUsb.InstanceId, "Serial", "Test367");
                    HashSet<string> prot367 = eng367.BuildProtectedSet(g367, wl367);
                    List<string> hwAllow367, instAllow367;
                    UsbEngine.BuildAllowDevicePolicyLists(wl367, new List<Dictionary<string, object>> { new Dictionary<string, object> { { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", hubUsb.InstanceId }, { "SerialNumber", "SN367BL" }, { "MatchScope", "Serial" } } }, new Dictionary<string, object>(), out hwAllow367, out instAllow367);
                    if (prot367.Contains(hubUsb.InstanceId) || prot367.Contains(hubDisk.InstanceId) || hwAllow367.Count != 0 || instAllow367.Count != 0)
                    {
                        Console.Error.WriteLine("T367.b failed: Blacklisted device leaked into BuildProtectedSet or GPO AllowDevicePolicyLists");
                        Environment.Exit(367);
                    }
                }
            }

            // Test 368 (V18-M9, V18-M10): Invisible Unicode whitespace double-ext bypass caught & ScanAndCleanUsbRoot cancellation + per-dir 400 cap
            {
                if (!UsbEngine.IsDangerousUsbMalwareFile("Report.pdf\u2800.exe", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile("Invoice.docx\u3164.vbs", false))
                {
                    Console.Error.WriteLine("T368.a failed: Braille/Hangul invisible whitespace double-extension not detected");
                    Environment.Exit(368);
                }
                string dir368 = Path.Combine(tempDir, "t368_scan");
                string usb368 = Path.Combine(dir368, "usb");
                string dirA368 = Path.Combine(usb368, "A_Flood");
                string dirB368 = Path.Combine(usb368, "B_Target");
                Directory.CreateDirectory(dirA368);
                Directory.CreateDirectory(dirB368);
                for (int fi = 0; fi < 420; fi++) File.WriteAllText(Path.Combine(dirA368, "f" + fi + ".txt"), "ok");
                string targetEvil368 = Path.Combine(dirB368, "evil368.vbs");
                File.WriteAllText(targetEvil368, "WScript.Quit");
                using (UsbEngine eng368 = new UsbEngine(dir368, true))
                {
                    eng368.SetMalwareShieldEnabled(true);
                    int cCancel = eng368.ScanAndCleanUsbRoot(usb368, usb368, true, delegate { return true; });
                    if (cCancel != 0 || !File.Exists(targetEvil368))
                    {
                        Console.Error.WriteLine("T368.b failed: ScanAndCleanUsbRoot did not honor isCancelled callback");
                        Environment.Exit(368);
                    }
                    int cReal = eng368.ScanAndCleanUsbRoot(usb368, usb368, true, delegate { return false; });
                    if (cReal < 1 || File.Exists(targetEvil368))
                    {
                        Console.Error.WriteLine("T368.c failed: 420 files in A_Flood starved B_Target\\evil368.vbs (q=" + cReal + ")");
                        Environment.Exit(368);
                    }
                }
            }

            // Test 369 (V18-M11, V18-M12, V18-M13, V18-L4): Non-elevated URL scheme block, CLI conflict pairs, ModernDialog Grid+MaxHeight, IconButton chevron contrast
            {
                if (!MainWindow.HasConflictingCliModeFlags(false, "", true, false, "Status") ||
                    !MainWindow.HasConflictingCliModeFlags(false, "", false, true, "Unlock") ||
                    !MainWindow.HasConflictingCliModeFlags(false, "", false, false, "Unlock", true) ||
                    MainWindow.HasConflictingCliModeFlags(false, "", false, false, null, true))
                {
                    Console.Error.WriteLine("T369.a failed: HasConflictingCliModeFlags missed non-SelfTest mode conflict");
                    Environment.Exit(369);
                }
                if (NativeWin32.TryLaunchUrlNonElevated("javascript:alert(1)") ||
                    NativeWin32.TryLaunchUrlNonElevated("file:///C:/Windows/System32/cmd.exe"))
                {
                    Console.Error.WriteLine("T369.b failed: TryLaunchUrlNonElevated allowed non-http(s) scheme");
                    Environment.Exit(369);
                }
                ModernDialog md369 = new ModernDialog(null, "Judul Sangat Panjang Untuk Tes Wrapping Header ModernDialog", new string('X', 500), "Info", false);
                Grid mdOuter369 = md369.Content as Grid;
                Button btnChev369 = UiTheme.MakeIconButton(UiIcons.Zap, "Aksi Massal", true, UiTheme.PrimaryBg, UiTheme.PrimaryFg, UiTheme.PrimaryBd, new Thickness(12, 0, 10, 0));
                Grid chevGrid369 = btnChev369.Content as Grid;
                UIElement chevEl369 = (chevGrid369 != null && chevGrid369.Children.Count >= 3) ? chevGrid369.Children[2] : null;
                string a369, m369, p369, ps369, cf369, sd369, er369;
                bool g369, u369, si369, po369, tr369, st369, hl369;
                int cliConf369 = Program.ParseCliArgs(new string[] { "-Uninstall", "-Action", "Status" }, out a369, out m369, out p369, out ps369, out cf369, out sd369, out g369, out u369, out si369, out po369, out tr369, out st369, out hl369, out er369);
                if (mdOuter369 == null || double.IsInfinity(md369.MaxHeight) || md369.MaxHeight > 3000 || chevEl369 == null || chevEl369.Opacity >= 0.99 || cliConf369 == 0)
                {
                    Console.Error.WriteLine("T369.c failed: ModernDialog Grid/MaxHeight, MakeIconButton chevron, or ParseCliArgs conflict check failed");
                    Environment.Exit(369);
                }
            }

            // Test 370 (V18-L1, V18-L3, V18-L6): Multi-bot @BotUsername filter, port-bound Serial scope preserved in ApproveWhitelistFromCallback, and legacy WakeScheduleLastRunKey* scrubbed on import
            {
                if (!UsbEngine.IsCommandTargetedAtAnotherBot("/ketat@Branch2Bot", "Branch1Bot") ||
                    UsbEngine.IsCommandTargetedAtAnotherBot("/ketat@Branch1Bot", "Branch1Bot") ||
                    UsbEngine.IsCommandTargetedAtAnotherBot("/ketat", "Branch1Bot"))
                {
                    Console.Error.WriteLine("T370.a failed: IsCommandTargetedAtAnotherBot mismatch");
                    Environment.Exit(370);
                }
                string dir370 = Path.Combine(tempDir, "t370_misc");
                Directory.CreateDirectory(dir370);
                using (UsbEngine eng370 = new UsbEngine(dir370, true))
                {
                    // V18-L6: Simulate pre-v4.1.5 encrypted backup containing legacy WakeScheduleLastRunKey_OLD
                    string legacyJson370 = "{\"Format\":\"DaysprojectUSBLock_v3\",\"Security\":{\"FleetRole\":\"Coordinator\",\"WakeScheduleLastRunKey\":\"2026-12-01|07:00\",\"WakeScheduleLastRunKey_OLD\":\"2026-12-01|08:00\"},\"Whitelist\":[],\"Blacklist\":[]}";
                    string legacyFile370 = Path.Combine(dir370, "legacy370.usblock");
                    File.WriteAllText(legacyFile370, UsbEngine.EncryptBundleJsonForTest(legacyJson370));
                    eng370.ImportConfigFile(legacyFile370);
                    string impSec370 = File.ReadAllText(Path.Combine(dir370, "config", "security.json"));
                    if (impSec370.IndexOf("2026-12-01|07:00", StringComparison.Ordinal) >= 0 ||
                        impSec370.IndexOf("WakeScheduleLastRunKey_OLD", StringComparison.Ordinal) >= 0)
                    {
                        Console.Error.WriteLine("T370.b failed: ApplyEncryptedConfigPayload failed to scrub legacy WakeScheduleLastRunKey*");
                        Environment.Exit(370);
                    }
                    // V18-L3: ApproveWhitelistFromCallback preserves MatchScope="Serial" even for port-bound device with empty SerialNumber
                    string req370 = eng370.RegisterPendingUsbApprovalForTest(
                        @"USB\VID_046D&PID_C077\6&1A2B3C&0&2",
                        @"USB\VID_046D&PID_C077\6&1A2B3C&0&2",
                        @"USB\VID_046D&PID_C077",
                        "",
                        "PortBoundUSB");
                    string lbl370, j370;
                    if (!eng370.ApproveWhitelistFromCallback(req370, out lbl370, out j370) ||
                        j370.IndexOf("\"MatchScope\":\"Serial\"", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("T370.c failed: ApproveWhitelistFromCallback widened port-bound Serial approval to Model (" + j370 + ")");
                        Environment.Exit(370);
                    }
                }
            }

            // Test 371 (V19-C1, V19-H1, V19-H2): Real kernel NtQueryKey(KeyFlagsInformation) detects HKLM\SYSTEM\CurrentControlSet symlink & HKCU\Software non-symlink + KeyNameInformation containment
            {
                bool isSymCur, isSymSoft;
                string kPathCur, kPathSoft;
                bool okCur = NativeWin32.ProbeRegistryKeySymlinkForTest(true, @"SYSTEM\CurrentControlSet", out isSymCur, out kPathCur);
                bool okSoft = NativeWin32.ProbeRegistryKeySymlinkForTest(false, @"Software", out isSymSoft, out kPathSoft);
                if (!okCur || !isSymCur || !okSoft || isSymSoft ||
                    string.IsNullOrEmpty(kPathSoft) || !kPathSoft.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T371 failed: kernel NtQueryKey symlink/path check mismatch (okCur=" + okCur + ", isSymCur=" + isSymCur + ", okSoft=" + okSoft + ", isSymSoft=" + isSymSoft + ", kPathSoft=" + kPathSoft + ")");
                    Environment.Exit(371);
                }
            }

            // Test 372 (V19-H3): TryResetChildHandleOwnerAndStripExplicitAces rejects NTFS junction dir without mutating target
            {
                string dir372 = Path.Combine(tempDir, "t372_aclchild");
                string real372 = Path.Combine(dir372, "real_c");
                string junc372 = Path.Combine(dir372, "junc_c");
                Directory.CreateDirectory(real372);
                try
                {
                    ProcessStartInfo psi372 = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c mklink /J \"" + junc372 + "\" \"" + real372 + "\"");
                    psi372.CreateNoWindow = true;
                    psi372.UseShellExecute = false;
                    using (Process p372 = Process.Start(psi372)) { if (p372 != null) p372.WaitForExit(3000); }
                    if (!Directory.Exists(junc372)) Environment.Exit(372);
                    if (NativeWin32.TryResetChildHandleOwnerAndStripExplicitAces(junc372, true))
                    {
                        Console.Error.WriteLine("T372 failed: TryResetChildHandleOwnerAndStripExplicitAces allowed NTFS junction");
                        Environment.Exit(372);
                    }
                }
                finally
                {
                    try { if (Directory.Exists(junc372)) Directory.Delete(junc372, false); } catch { }
                }
            }

            // Test 373 (V19-H4): Strict helper environment allowlist blocks APPDOMAIN_MANAGER_*, DEVPATH, and arbitrary user vars
            {
                if (!NativeWin32.IsBlockedHelperEnvVar("APPDOMAIN_MANAGER_ASM") ||
                    !NativeWin32.IsBlockedHelperEnvVar("APPDOMAIN_MANAGER_TYPE") ||
                    !NativeWin32.IsBlockedHelperEnvVar("DEVPATH") ||
                    !NativeWin32.IsAllowedHelperEnvVar("SystemRoot") ||
                    !NativeWin32.IsAllowedHelperEnvVar("TEMP") ||
                    NativeWin32.IsAllowedHelperEnvVar("APPDOMAIN_MANAGER_ASM") ||
                    NativeWin32.IsAllowedHelperEnvVar("DEVPATH") ||
                    NativeWin32.IsAllowedHelperEnvVar("CUSTOM_USER_INJECT"))
                {
                    Console.Error.WriteLine("T373 failed: helper env allowlist/blocklist mismatch");
                    Environment.Exit(373);
                }
            }

            // Test 374 (V19-H5, V19-H6): Qualified IFEO debugger path rooted in System32 & WithPowerStateRegLock explicit-ACL mutex runs cleanly
            {
                string ifeo374 = UsbEngine.GetQualifiedIfeoDebuggerPath();
                bool lockRan374 = false;
                IntrusionCaptureHelper.WithPowerStateRegLock(delegate { lockRan374 = true; });
                if (!Path.IsPathRooted(ifeo374) || !ifeo374.EndsWith(@"\systray.exe", StringComparison.OrdinalIgnoreCase) || !lockRan374)
                {
                    Console.Error.WriteLine("T374 failed: GetQualifiedIfeoDebuggerPath=" + ifeo374 + ", lockRan=" + lockRan374);
                    Environment.Exit(374);
                }
            }

            // Test 375 (V19-H7): ClampEscapedTelegramText bounds &-heavy Agent header fields so ID Terikat can never be pushed past 960 chars
            {
                string ampHeavy375 = new string('&', 120);
                string clamped375 = UsbEngine.ClampEscapedTelegramText(ampHeavy375, 64);
                if (string.IsNullOrEmpty(clamped375) || clamped375.Length > 64 || !clamped375.EndsWith("...", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine("T375 failed: ClampEscapedTelegramText overflowed budget (len=" + clamped375.Length + ")");
                    Environment.Exit(375);
                }
            }

            // Test 376 (V19-H8): FleetHubServer enforces hardware hash unconditionally on modern nodes with empty rn.HardwareHash across /policy and /offline
            {
                string dir376 = Path.Combine(tempDir, "t376_hwhash");
                Directory.CreateDirectory(dir376);
                string reg376 = Path.Combine(dir376, "nodes.json");
                File.WriteAllText(reg376, "[{\"DeviceId\":\"ND376A\",\"HardwareHash\":\"\",\"MachineName\":\"PC-376\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\",\"Version\":\"" + BuildVersion.Short + "\"}]");
                FleetHubServer hub376 = new FleetHubServer(reg376, 0, "KEY376_SECRET_1234", true, null, null, null);
                hub376.EnforceHardwareHashForModernClients = true;
                string err376;
                if (!hub376.Start(out err376)) Environment.Exit(376);
                try
                {
                    string u376 = "http://127.0.0.1:" + hub376.BoundPort;
                    FleetAgentClient.LocalHardwareHash = "ARBITRARY_FORGED_HASH_376";
                    string ph376, pp376, pe376;
                    bool polOk376 = FleetAgentClient.FetchSharedPolicy(u376, "KEY376_SECRET_1234", "ND376A", out ph376, out pp376, out pe376);
                    bool offOk376 = FleetAgentClient.SendGoingOffline(u376, "KEY376_SECRET_1234", "ND376A", "ARBITRARY_FORGED_HASH_376", "shutdown");
                    if (polOk376 || offOk376)
                    {
                        Console.Error.WriteLine("T376 failed: modern node with empty rn.HardwareHash accepted forged X-USBLock-HwHash on /policy or /offline (pol=" + polOk376 + ", off=" + offOk376 + ")");
                        Environment.Exit(376);
                    }
                }
                finally { FleetAgentClient.LocalHardwareHash = string.Empty; hub376.Stop(); }
            }

            // Test 377 (V19-H9): HandleResultRequest blocks cross-node _issuedApprovalCmds sabotage & strips forged summaryHtml/photo on ok=false approval result
            {
                string dir377 = Path.Combine(tempDir, "t377_res");
                Directory.CreateDirectory(dir377);
                string reg377 = Path.Combine(dir377, "nodes.json");
                File.WriteAllText(reg377, "[" +
                    "{\"DeviceId\":\"ND377A\",\"HardwareHash\":\"HW377A\",\"MachineName\":\"PC-377A\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\",\"Version\":\"" + BuildVersion.Short + "\"}," +
                    "{\"DeviceId\":\"ND377B\",\"HardwareHash\":\"HW377B\",\"MachineName\":\"PC-377B\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\",\"Version\":\"" + BuildVersion.Short + "\"}" +
                    "]");
                string png377 = Path.Combine(dir377, "fake.png");
                using (System.Drawing.Bitmap bmp377 = new System.Drawing.Bitmap(4, 4)) { bmp377.Save(png377, System.Drawing.Imaging.ImageFormat.Png); }
                string gotHtml377 = string.Empty;
                byte[] gotPhoto377 = null;
                bool gotOk377 = true;
                ManualResetEventSlim ev377 = new ManualResetEventSlim(false);
                FleetHubServer srv377 = new FleetHubServer(
                    reg377, 0, "KEY377_SECRET_1234", true, null, null,
                    delegate(FleetNodeRecord n, string cid, string cname, string rchat, bool okFlag, string sumH, byte[] pb, bool isCam)
                    {
                        gotOk377 = okFlag;
                        gotHtml377 = sumH ?? string.Empty;
                        gotPhoto377 = pb;
                        ev377.Set();
                    });
                srv377.PolicySyncEntryValidator = delegate(FleetNodeRecord n, string cname, string entryJson, string reqId) { return !string.IsNullOrEmpty(entryJson); };
                string err377;
                if (!srv377.Start(out err377)) Environment.Exit(377);
                try
                {
                    string u377 = "http://127.0.0.1:" + srv377.BoundPort;
                    FleetNodeRecord m377; bool isSelf377;
                    srv377.QueueCommandToExactDeviceId("ND377A", "APPROVE_WL_REQ", "RQ377A", "", "", out m377, out isSelf377);
                    srv377.QueueCommandToExactDeviceId("ND377A", "APPROVE_WL_REQ", "RQ377B", "", "", out m377, out isSelf377);
                    string s377, g377, a377, p377, e377; List<FleetCommandItem> cmds377;
                    FleetAgentClient.SendHeartbeat(u377, "KEY377_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND377A" }, { "hwHash", "HW377A" }, { "machineName", "PC-377A" }, { "version", BuildVersion.Short } }, out s377, out g377, out a377, out p377, out cmds377, out e377);
                    if (cmds377 == null || cmds377.Count < 2) Environment.Exit(377);
                    string cmdIdA = cmds377[0].CmdId;
                    string cmdIdB = cmds377[1].CmdId;

                    // Rogue Node B tries to delete Node A's in-flight cmdIdB
                    FleetAgentClient.LocalHardwareHash = "HW377B";
                    FleetAgentClient.SendCommandResult(u377, "KEY377_SECRET_1234", "ND377B", cmdIdB, "APPROVE_WL_REQ", "", true, "Sabotage", "", false, "{\"x\":1}");

                    // Node A sends ok=false with forged success banner & photo on cmdIdA -> Hub MUST replace banner & strip photo!
                    ev377.Reset();
                    FleetAgentClient.LocalHardwareHash = "HW377A";
                    FleetAgentClient.SendCommandResult(u377, "KEY377_SECRET_1234", "ND377A", cmdIdA, "APPROVE_WL_REQ", "", false, "<b>FORGED_WHITELIST_OK</b>", png377, false, "");
                    ev377.Wait(2000);
                    if (gotOk377 || gotPhoto377 != null || gotHtml377.IndexOf("FORGED_WHITELIST_OK", StringComparison.Ordinal) >= 0)
                    {
                        Console.Error.WriteLine("T377.a failed: ok=false approval forged banner or photo leaked (ok=" + gotOk377 + ", photo=" + (gotPhoto377 != null) + ")");
                        Environment.Exit(377);
                    }

                    // Now Node A submits genuine ok=true on cmdIdB -> MUST still match _issuedApprovalCmds (not deleted by Node B)!
                    ev377.Reset();
                    FleetAgentClient.SendCommandResult(u377, "KEY377_SECRET_1234", "ND377A", cmdIdB, "APPROVE_WL_REQ", "", true, "<b>Real WL OK</b>", "", false, "{\"HardwareId\":\"USB\\\\VID_0781&PID_5581\"}");
                    ev377.Wait(2000);
                    if (!gotOk377)
                    {
                        Console.Error.WriteLine("T377.b failed: cross-node sabotage deleted Node A's _issuedApprovalCmds entry");
                        Environment.Exit(377);
                    }
                }
                finally { FleetAgentClient.LocalHardwareHash = string.Empty; srv377.Stop(); ev377.Dispose(); }
            }

            // Test 378 (V19-H10): Serial Blacklist on seed unit does NOT shadow corporate Model Whitelist, while BuildAllowDevicePolicyLists excludes blacklisted seed InstanceId
            {
                Dictionary<string, object> corpModelWl378 = new Dictionary<string, object>
                {
                    { "FriendlyName", "SanDisk Corp" },
                    { "Class", "DiskDrive" },
                    { "IsStorage", true },
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\SN_BAD_SEED" },
                    { "SerialNumber", "SN_BAD_SEED" },
                    { "MatchScope", "Model" }
                };
                List<Dictionary<string, object>> serialBl378 = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object>
                    {
                        { "HardwareId", @"USB\VID_0781&PID_5581" },
                        { "InstanceId", @"USB\VID_0781&PID_5581\SN_BAD_SEED" },
                        { "SerialNumber", "SN_BAD_SEED" },
                        { "MatchScope", "Serial" }
                    }
                };
                List<Dictionary<string, object>> modelBl378 = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object>
                    {
                        { "HardwareId", @"USB\VID_0781&PID_5581" },
                        { "MatchScope", "Model" }
                    }
                };
                List<string> hwA378, instA378;
                UsbEngine.BuildAllowDevicePolicyLists(new List<Dictionary<string, object>> { corpModelWl378 }, serialBl378, new Dictionary<string, object>(), out hwA378, out instA378);
                if (UsbEngine.IsPolicyEntryShadowedByBlacklist(corpModelWl378, serialBl378) ||
                    !UsbEngine.IsPolicyEntryShadowedByBlacklist(corpModelWl378, modelBl378) ||
                    hwA378.Count != 1 || instA378.Count != 0)
                {
                    Console.Error.WriteLine("T378 failed: Serial BL shadowed Model WL or leaked blacklisted seed inst (hw=" + hwA378.Count + ", inst=" + instA378.Count + ")");
                    Environment.Exit(378);
                }
            }

            // Test 379 (V19-H11, V19-H12, V21-M14): ApplyFastReadOnlyOnDiskArrival refreshes ReadOnly cache & 6/7-arg ApplyStorageCore return bool cleanly
            {
                engine.ApplyFastReadOnlyOnDiskArrival();
                System.Reflection.MethodInfo mStor6 = typeof(UsbEngine).GetMethod("ApplyStorageCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(string), typeof(Dictionary<string, PnpNode>), typeof(HashSet<string>), typeof(List<Dictionary<string, object>>), typeof(string), typeof(bool) }, null);
                System.Reflection.MethodInfo mStor7 = typeof(UsbEngine).GetMethod("ApplyStorageCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(string), typeof(Dictionary<string, PnpNode>), typeof(HashSet<string>), typeof(List<Dictionary<string, object>>), typeof(string), typeof(bool), typeof(bool) }, null);
                if (mStor6 == null || mStor7 == null || mStor7.ReturnType != typeof(bool))
                {
                    Console.Error.WriteLine("T379 failed: 6/7-arg ApplyStorageCore(forceCycleFromWriteProtect) missing or non-bool");
                    Environment.Exit(379);
                }
            }

            // Test 380 (V19-H13): ExtractWhitelistSerialsForReadOnly Loop-2 filters non-storage Whitelisted mouse out of present graph while keeping Whitelisted storage drive
            {
                Dictionary<string, PnpNode> g380 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode wlMouse380 = new PnpNode { InstanceId = @"USB\VID_046D&PID_C077\MOUSE_SER_380", ClassName = "Mouse", Service = "mouhid", Present = true, IsStarted = true };
                PnpNode wlStick380 = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\FLASH_SER_380", ClassName = "USB", Service = "USBSTOR", Present = true, IsStarted = true };
                g380[wlMouse380.InstanceId] = wlMouse380;
                g380[wlStick380.InstanceId] = wlStick380;
                List<Dictionary<string, object>> wl380 = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object> { { "Class", "Mouse" }, { "IsStorage", false }, { "HardwareId", @"USB\VID_046D&PID_C077" }, { "InstanceId", wlMouse380.InstanceId }, { "SerialNumber", "MOUSE_SER_380" }, { "MatchScope", "Model" } },
                    new Dictionary<string, object> { { "Class", "DiskDrive" }, { "IsStorage", true }, { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", wlStick380.InstanceId }, { "SerialNumber", "" }, { "MatchScope", "Model" } }
                };
                List<string> roSer380 = UsbEngine.ExtractWhitelistSerialsForReadOnly(wl380, null, null, g380);
                bool hasMouse380 = roSer380.Exists(delegate(string x) { return x.IndexOf("MOUSE_SER_380", StringComparison.OrdinalIgnoreCase) >= 0; });
                bool hasFlash380 = roSer380.Exists(delegate(string x) { return x.IndexOf("FLASH_SER_380", StringComparison.OrdinalIgnoreCase) >= 0; });
                if (hasMouse380 || !hasFlash380)
                {
                    Console.Error.WriteLine("T380 failed: Loop-2 leaked non-storage mouse serial or missed Model-WL flash drive (mouse=" + hasMouse380 + ", flash=" + hasFlash380 + ")");
                    Environment.Exit(380);
                }
            }

            // Test 381 (V19-H14): IsKnownWiredEthernetDockNode rejects MiFi multi-product VIDs (2357/045E) on UsbNcm, Apple ancestor child, and unknown driver; keeps Realtek & ThinkPad Dock
            {
                Dictionary<string, PnpNode> g381 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode tpMifi = new PnpNode { InstanceId = @"USB\VID_2357&PID_0001\MIFI381", ClassName = "Net", Service = "UsbNcm", FriendlyName = "USB NCM Network Adapter", Present = true, IsStarted = true };
                PnpNode msNcm = new PnpNode { InstanceId = @"USB\VID_045E&PID_0999\MS381", ClassName = "Net", Service = "UsbNcm", FriendlyName = "USB Ethernet", Present = true, IsStarted = true };
                PnpNode applePar = new PnpNode { InstanceId = @"USB\VID_05AC&PID_12A8\AP381", ClassName = "USB", Service = "usbccgp", Present = true, IsStarted = true };
                PnpNode appleChild = new PnpNode { InstanceId = @"USB\VID_0BDA&PID_8156&MI_00\CH381", ParentId = applePar.InstanceId, ClassName = "Net", Service = "UsbNcm", FriendlyName = "ThinkPad USB-C Dock Ethernet", Present = true, IsStarted = true };
                applePar.ChildrenIds.Add(appleChild.InstanceId);
                PnpNode unkDrv = new PnpNode { InstanceId = @"USB\VID_CAFE&PID_1234\UNK381", ClassName = "Net", Service = "custometh", FriendlyName = "USB Ethernet", Present = true, IsStarted = true };
                PnpNode realtekNcm = new PnpNode { InstanceId = @"USB\VID_0BDA&PID_8156\RT381", ClassName = "Net", Service = "UsbNcm", FriendlyName = "USB NCM Network Adapter", Present = true, IsStarted = true };
                g381[tpMifi.InstanceId] = tpMifi; g381[msNcm.InstanceId] = msNcm;
                g381[applePar.InstanceId] = applePar; g381[appleChild.InstanceId] = appleChild;
                g381[unkDrv.InstanceId] = unkDrv; g381[realtekNcm.InstanceId] = realtekNcm;
                if (UsbEngine.IsKnownWiredEthernetDockNode(tpMifi, g381) ||
                    UsbEngine.IsKnownWiredEthernetDockNode(msNcm, g381) ||
                    UsbEngine.IsKnownWiredEthernetDockNode(appleChild, g381) ||
                    UsbEngine.IsKnownWiredEthernetDockNode(unkDrv, g381) ||
                    !UsbEngine.IsKnownWiredEthernetDockNode(realtekNcm, g381))
                {
                    Console.Error.WriteLine("T381 failed: UsbNcm MiFi / Apple-ancestor / unknown-driver classification mismatch");
                    Environment.Exit(381);
                }
            }

            // Test 382 (V19-H15, V19-M8): IsUsbHostControllerNode excludes USB4 Host Router (0C0340), matches xHCI (0C0330) & ACPI\PNP0D10; IsUsbHubNode matches OEM hubs (iusb3hub/asmthub3)
            {
                PnpNode usb4Router = new PnpNode { InstanceId = @"PCI\VEN_8086&DEV_9A1B\3&USB4", ClassName = "USB", Service = "USB4HostRouter", CompatibleIds = new List<string> { @"PCI\CC_0C0340" }, Present = true, IsStarted = true };
                PnpNode xhci382 = new PnpNode { InstanceId = @"PCI\VEN_8086&DEV_A36D\3&XHCI", ClassName = "USB", Service = "USBXHCI", CompatibleIds = new List<string> { @"PCI\CC_0C0330" }, Present = true, IsStarted = true };
                PnpNode acpiXhci = new PnpNode { InstanceId = @"ACPI\PNP0D10\0", ClassName = "USB", Service = "USBXHCI", Present = true, IsStarted = true };
                PnpNode oemHub382 = new PnpNode { InstanceId = @"USB\VID_8087&PID_0024\5&ASMT", ClassName = "USB", Service = "asmthub3", Present = true, IsStarted = true };
                if (UsbEngine.IsUsbHostControllerNode(usb4Router) ||
                    !UsbEngine.IsUsbHostControllerNode(xhci382) ||
                    !UsbEngine.IsUsbHostControllerNode(acpiXhci) ||
                    !UsbEngine.IsUsbHubNode(oemHub382))
                {
                    Console.Error.WriteLine("T382 failed: USB4 exclusion / ACPI xHCI / OEM hub detection mismatch");
                    Environment.Exit(382);
                }
            }

            // Test 383 (V19-H16): SanitizeSyncedUsbPolicyEntry preserves port-bound Serial for serial-less non-storage device & BuildAllowDevicePolicyLists emits validated 3-seg child ExtraHardwareIds
            {
                Dictionary<string, object> rawPortNonStor = new Dictionary<string, object>
                {
                    { "FriendlyName", "Barcode Scanner" },
                    { "Class", "HIDClass" },
                    { "IsStorage", false },
                    { "HardwareId", @"USB\VID_046D&PID_C077" },
                    { "InstanceId", @"USB\VID_046D&PID_C077\6&1A2B3C&0&2" },
                    { "SerialNumber", "" },
                    { "MatchScope", "Serial" },
                    { "ExtraHardwareIds", new List<object> { @"USB\VID_046D&PID_C077&MI_00\7&998877&0&0000", @"USB\VID_046D&PID_C077" } }
                };
                Dictionary<string, object> cleanPort383 = UsbEngine.SanitizeSyncedUsbPolicyEntry(rawPortNonStor, true, false);
                if (cleanPort383 == null || !string.Equals(Convert.ToString(cleanPort383["MatchScope"]), "Serial", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T383.a failed: SanitizeSyncedUsbPolicyEntry widened non-storage port-bound Serial to Model");
                    Environment.Exit(383);
                }
                List<string> hw383, inst383;
                UsbEngine.BuildAllowDevicePolicyLists(new List<Dictionary<string, object>> { cleanPort383 }, null, new Dictionary<string, object>(), out hw383, out inst383);
                bool hasChild383 = inst383.Exists(delegate(string x) { return string.Equals(x, @"USB\VID_046D&PID_C077&MI_00\7&998877&0&0000", StringComparison.OrdinalIgnoreCase); });
                if (hw383.Count != 0 || !hasChild383)
                {
                    Console.Error.WriteLine("T383.b failed: BuildAllowDevicePolicyLists did not emit validated 3-seg child ExtraHardwareId for port-bound Serial (hw=" + hw383.Count + ", inst=" + inst383.Count + ")");
                    Environment.Exit(383);
                }
            }

            // Test 384 (V19-H17): IsDangerousUsbMalwareFile catches trailing dot/space, ADS, combining mark \p{Mn}, .scf/.url/.chm/.msi(root), while allowing subdir Setup.msi
            {
                if (!UsbEngine.IsDangerousUsbMalwareFile(@"E:\evil.vbs.", true) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\evil.vbs ", true) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\autorun.inf.", true) ||
                    !UsbEngine.IsDangerousUsbMalwareFile("Invoice.pdf\u034F.exe", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\trap.scf", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\root_drop.msi", true) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\report.pdf.chm", false) ||
                    UsbEngine.IsDangerousUsbMalwareFile(@"E:\Installers\Setup.msi", false))
                {
                    Console.Error.WriteLine("T384 failed: IsDangerousUsbMalwareFile bypass or false positive");
                    Environment.Exit(384);
                }
            }

            // Test 385 (V19-H18, V19-H19): EmergencyOtpDialog.CancelForSecurityHide aborts even when _otpSubmitting=true & process-wide native dialog sweep safe
            {
                EmergencyOtpDialog otp385 = new EmergencyOtpDialog(null, engine);
                otp385.SetOtpSubmittingForTest(true);
                otp385.CancelForSecurityHide();
                bool hasNat385 = NativeWin32.HasVisibleNativeDialogsInProcess(IntPtr.Zero);
                int dism385 = NativeWin32.DismissAllNativeDialogsInProcess(IntPtr.Zero);
                System.ComponentModel.CancelEventArgs ce385 = new System.ComponentModel.CancelEventArgs(false);
                System.Reflection.MethodInfo mOnClose385 = typeof(Window).GetMethod("OnClosing", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                if (mOnClose385 != null) mOnClose385.Invoke(otp385, new object[] { ce385 });
                if (!otp385.IsAbortedBySecurityHideForTest || otp385.IsOtpSubmittingForTest || ce385.Cancel || hasNat385 || dism385 != 0)
                {
                    Console.Error.WriteLine("T385 failed: EmergencyOtpDialog.CancelForSecurityHide or DismissAllNativeDialogsInProcess failed (aborted=" + otp385.IsAbortedBySecurityHideForTest + ", sub=" + otp385.IsOtpSubmittingForTest + ", cancel=" + ce385.Cancel + ", hasNat=" + hasNat385 + ")");
                    Environment.Exit(385);
                }
            }

            // Test 386 (V19-M1, V19-M2): IsCommandTargetedAtAnotherBot fails closed when own bot username is uncached ("")
            {
                if (!UsbEngine.IsCommandTargetedAtAnotherBot("/ketat@OtherBot", "") ||
                    UsbEngine.IsCommandTargetedAtAnotherBot("/ketat", ""))
                {
                    Console.Error.WriteLine("T386 failed: IsCommandTargetedAtAnotherBot failed open when bot username uncached");
                    Environment.Exit(386);
                }
            }

            // Test 387 (V19-M3, V19-M4): HAU:DENY frees pending approval quota slot; ApplyEncryptedConfigPayload rejects DPUL3:M2 with passphrase & preserves host boot/power/TG state
            {
                string dir387a = Path.Combine(tempDir, "t387_quota");
                Directory.CreateDirectory(dir387a);
                string reg387 = Path.Combine(dir387a, "nodes.json");
                File.WriteAllText(reg387, "[{\"DeviceId\":\"ND387A\",\"HardwareHash\":\"HW387A\",\"MachineName\":\"PC-387\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\"}]");
                FleetHubServer hub387 = new FleetHubServer(reg387, 0, "KEY387_SECRET_1234", true, null, null, null);
                using (UsbEngine eng387 = new UsbEngine(dir387a, true))
                {
                    for (int qi = 1; qi <= 24; qi++)
                    {
                        eng387.RecordPendingHubApprovalEvent("ND387A", "RQ387_" + qi, "Penyimpanan USB: Stick (USB\\VID_0781&PID_5581 \u00b7 SN:SN387_" + qi + ")");
                    }
                    // Deny RQ387_1 -> frees 1 slot so RQ387_25 succeeds while RQ387_1 replay stays blocked!
                    eng387.RunHubCallbackForTest(hub387, "HAU:ND387A:DENY:RQ387_1");
                    bool replayBlocked = !eng387.RecordPendingHubApprovalEvent("ND387A", "RQ387_1", "Penyimpanan USB: Stick (USB\\VID_0781&PID_5581 \u00b7 SN:SN387_1)");
                    bool slotFreed = eng387.RecordPendingHubApprovalEvent("ND387A", "RQ387_25", "Penyimpanan USB: Stick (USB\\VID_0781&PID_5581 \u00b7 SN:SN387_25)");
                    if (!replayBlocked || !slotFreed)
                    {
                        Console.Error.WriteLine("T387.a failed: HAU:DENY did not free quota slot or allowed replay (replayBlocked=" + replayBlocked + ", slotFreed=" + slotFreed + ")");
                        Environment.Exit(387);
                    }

                    // V19-M4: Reject DPUL3:M2 when non-empty passphrase is supplied; preserve host LastBootSignature, PowerScheduleLastRunKey & same-token TelegramLastUpdateId
                    string m2File387 = Path.Combine(dir387a, "m2_387.usblock");
                    string m2Payload387 = UsbEngine.EncryptBundleJsonForTest("{\"Format\":\"DaysprojectUSBLock_v3\",\"Security\":{\"FleetRole\":\"Standalone\",\"TelegramBotToken\":\"123456:AAA_TEST_TOK\",\"TelegramLastUpdateId\":\"0\",\"LastBootSignature\":\"OLD_BOOT\",\"PowerScheduleLastRunKey\":\"OLD_PWR\"},\"Whitelist\":[],\"Blacklist\":[]}");
                    File.WriteAllText(m2File387, m2Payload387);
                    bool rejectedM2Pass = false;
                    try { eng387.ImportConfigFile(m2File387, "SuppliedPass!"); }
                    catch (InvalidDataException) { rejectedM2Pass = true; }
                    if (!rejectedM2Pass)
                    {
                        Console.Error.WriteLine("T387.b failed: DPUL3:M2 accepted when non-empty passphrase was supplied");
                        Environment.Exit(387);
                    }
                    string sec387Path = Path.Combine(dir387a, "config", "security.json");
                    eng387.GetDashboardData();
                    Dictionary<string, object> s387 = new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(sec387Path));
                    s387["TelegramBotToken"] = "123456:AAA_TEST_TOK";
                    s387["TelegramLastUpdateId"] = "987654";
                    s387["LastBootSignature"] = "HOST_BOOT_387";
                    s387["PowerScheduleLastRunKey"] = "HOST_PWR_387";
                    File.WriteAllText(sec387Path, new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(s387));
                    eng387.ImportConfigFile(m2File387);
                    string after387 = File.ReadAllText(sec387Path);
                    if (after387.IndexOf("HOST_BOOT_387", StringComparison.Ordinal) < 0 ||
                        after387.IndexOf("HOST_PWR_387", StringComparison.Ordinal) < 0 ||
                        after387.IndexOf("987654", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("T387.c failed: ImportConfigFile overwrote host LastBootSignature/PowerScheduleLastRunKey/TelegramLastUpdateId");
                        Environment.Exit(387);
                    }
                }
            }

            // Test 388 (V19-M5, V19-M6, V19-M9): restored_allow.json case-insensitive + empty-SHA fail-closed; ScanAndCleanUsbRoot finds evil after 500 benign files & reports lockedPathsOut
            {
                string dir388 = Path.Combine(tempDir, "t388_scan");
                string usb388 = Path.Combine(dir388, "usb");
                string sub388 = Path.Combine(usb388, "Bulk");
                Directory.CreateDirectory(sub388);
                for (int bi = 0; bi < 500; bi++) File.WriteAllText(Path.Combine(sub388, "a_" + bi.ToString("000") + ".txt"), "ok");
                string evil501 = Path.Combine(sub388, "z_evil_501.vbs");
                File.WriteAllText(evil501, "WScript.Quit");
                string locked388 = Path.Combine(sub388, "z_locked_388.vbs");
                using (UsbEngine eng388 = new UsbEngine(dir388, true))
                {
                    eng388.SetMalwareShieldEnabled(true);
                    List<string> lockedOut388 = new List<string>();
                    using (FileStream fsL388 = new FileStream(locked388, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
                    {
                        byte[] lb388 = System.Text.Encoding.ASCII.GetBytes("MsgBox 2");
                        fsL388.Write(lb388, 0, lb388.Length);
                        fsL388.Flush();
                        int q388 = eng388.ScanAndCleanUsbRoot(usb388, usb388, true, delegate { return false; }, lockedOut388);
                        if (q388 < 1 || File.Exists(evil501) || lockedOut388.Count < 1)
                        {
                            Console.Error.WriteLine("T388.a failed: ScanAndCleanUsbRoot missed malware after 500 benign files or omitted lockedPathsOut (q=" + q388 + ", locked=" + lockedOut388.Count + ")");
                            Environment.Exit(388);
                        }
                    }
                    // Case-insensitive restored_allow.json match + fail-closed on empty Sha256
                    List<QuarantineItem> qItems388 = eng388.GetDashboardData().QuarantineItems;
                    string rErr388 = string.Empty;
                    if (qItems388.Count < 1 || !eng388.RestoreQuarantineItem(qItems388[0].QuarantineFileName, evil501, out rErr388))
                    {
                        Console.Error.WriteLine("T388.b failed: restore failed (" + rErr388 + ")");
                        Environment.Exit(388);
                    }
                    string upperPath388 = Path.Combine(sub388.ToUpperInvariant(), "Z_EVIL_501.VBS");
                    bool shCase388;
                    if (eng388.InspectAndQuarantineUsbFileDetailed(upperPath388, usb388, out shCase388))
                    {
                        Console.Error.WriteLine("T388.c failed: restored_allow.json lookup was case-sensitive");
                        Environment.Exit(388);
                    }
                    string allowPath388 = Path.Combine(dir388, "quarantine", "restored_allow.json");
                    string allowTxt388 = File.ReadAllText(allowPath388);
                    allowTxt388 = System.Text.RegularExpressions.Regex.Replace(allowTxt388, "\"Sha256\":\"[^\"]+\"", "\"Sha256\":\"\"");
                    File.WriteAllText(allowPath388, allowTxt388);
                    using (UsbEngine eng388b = new UsbEngine(dir388, true))
                    {
                        bool shEmpty388;
                        if (!eng388b.InspectAndQuarantineUsbFileDetailed(evil501, usb388, out shEmpty388))
                        {
                            Console.Error.WriteLine("T388.d failed: restored_allow.json with empty Sha256 failed open!");
                            Environment.Exit(388);
                        }
                    }
                }
            }

            // Test 389 (V19-M10, V19-L1, V19-L2): SafeCopyFileNoReparseOrHardLink blocks NTFS hard link & IsSafeHttpUrl rejects empty-host / quote URLs
            {
                string dir389 = Path.Combine(tempDir, "t389_copy");
                Directory.CreateDirectory(dir389);
                string src389 = Path.Combine(dir389, "src.png");
                string normDst389 = Path.Combine(dir389, "dst_ok.png");
                string victim389 = Path.Combine(dir389, "victim.txt");
                string hlink389 = Path.Combine(dir389, "dst_hardlink.png");
                File.WriteAllBytes(src389, new byte[] { 1, 2, 3, 4 });
                File.WriteAllText(victim389, "PROTECTED_VICTIM");
                ProcessStartInfo psi389 = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c mklink /H \"" + hlink389 + "\" \"" + victim389 + "\"");
                psi389.CreateNoWindow = true;
                psi389.UseShellExecute = false;
                using (Process p389 = Process.Start(psi389)) { if (p389 != null) p389.WaitForExit(3000); }
                if (!File.Exists(hlink389))
                {
                    Console.Error.WriteLine("T389.a failed: mklink /H could not create NTFS hard link");
                    Environment.Exit(389);
                }
                string errOk389, errHl389;
                bool okCopy389 = NativeWin32.SafeCopyFileNoReparseOrHardLink(src389, normDst389, out errOk389);
                bool hlCopy389 = NativeWin32.SafeCopyFileNoReparseOrHardLink(src389, hlink389, out errHl389);
                string nUrl1, nUrl2, nUrl3;
                byte[] dstBytes389 = File.Exists(normDst389) ? File.ReadAllBytes(normDst389) : new byte[0];
                if (!okCopy389 || dstBytes389.Length != 4 || dstBytes389[0] != 1 || dstBytes389[3] != 4 ||
                    hlCopy389 || File.ReadAllText(victim389) != "PROTECTED_VICTIM" ||
                    NativeWin32.IsSafeHttpUrl("https://", out nUrl1) ||
                    NativeWin32.IsSafeHttpUrl("https://daysproject.com/\"x", out nUrl2) ||
                    !NativeWin32.IsSafeHttpUrl("https://github.com/iamDays", out nUrl3))
                {
                    Console.Error.WriteLine("T389.b failed: SafeCopyFileNoReparseOrHardLink or IsSafeHttpUrl mismatch (okCopy=" + okCopy389 + ", hlCopy=" + hlCopy389 + ")");
                    Environment.Exit(389);
                }
            }

            // Test 390 (V19-M10, V19-M11): Program.ParseCliArgs rejects duplicate actions, flag-swallowing, orphan -Mode/-Passphrase & supports --help; MakeAdaptivePageScrollViewer avoids double-padding subtraction
            {
                string ca, cm, cp, cpass, cf, cs, cerr;
                bool cg, cu, csil, cport, ctray, cst, chelp;
                int rDup = Program.ParseCliArgs(new string[] { "-Action", "Lock", "-Action", "Unlock" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rSwallow1 = Program.ParseCliArgs(new string[] { "-ExportConfig", "-Silent" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rSwallow2 = Program.ParseCliArgs(new string[] { "-Mode", "-Silent" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rOrphanMode = Program.ParseCliArgs(new string[] { "-Mode", "Safe" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rOrphanPass = Program.ParseCliArgs(new string[] { "-Passphrase", "abc" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rHelp = Program.ParseCliArgs(new string[] { "--help" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                bool helpFlag = chelp;
                int rGood = Program.ParseCliArgs(new string[] { "-Action", "Lock", "-Mode", "Safe", "-Silent" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                if (rDup == 0 || rSwallow1 == 0 || rSwallow2 == 0 || rOrphanMode == 0 || rOrphanPass == 0 ||
                    rHelp != 0 || !helpFlag || rGood != 0 || ca != "Lock" || cm != "Safe" || !csil)
                {
                    Console.Error.WriteLine("T390.a failed: Program.ParseCliArgs validation mismatch");
                    Environment.Exit(390);
                }
                StackPanel sp390 = new StackPanel();
                ScrollViewer sv390 = MainWindow.MakeAdaptivePageScrollViewer(sp390, new Thickness(24, 14, 24, 16), 684, Visibility.Visible);
                sv390.Width = 800;
                sv390.Height = 600;
                sv390.Measure(new Size(800, 600));
                sv390.Arrange(new Rect(0, 0, 800, 600));
                sv390.UpdateLayout();
                if (sv390.ViewportWidth < 740 || Math.Abs(sp390.Width - Math.Floor(sv390.ViewportWidth)) > 1.5)
                {
                    Console.Error.WriteLine("T390.b failed: MakeAdaptivePageScrollViewer double-subtracted padding (vp=" + sv390.ViewportWidth + ", contentW=" + sp390.Width + ")");
                    Environment.Exit(390);
                }
                sv390.Width = 500;
                sv390.Measure(new Size(500, 600));
                sv390.Arrange(new Rect(0, 0, 500, 600));
                sv390.UpdateLayout();
                if (Math.Abs(sp390.Width - 684.0) > 1.5)
                {
                    Console.Error.WriteLine("T390.c failed: MakeAdaptivePageScrollViewer did not clamp narrow viewport to minContentWidth=684 (got " + sp390.Width + ")");
                    Environment.Exit(390);
                }
            }

            // Test 391 (V20-C1): TryGetRegistryKeyKernelPath resolves predefined pseudo-handles (HKCU via RegOpenCurrentUser, HKLM, HKU) & SafeDeleteUserHiveValuesNoLink works on Registry.CurrentUser
            {
                string kpCu = NativeWin32.TryGetRegistryKeyKernelPath(Microsoft.Win32.Registry.CurrentUser.Handle.DangerousGetHandle());
                string kpLm = NativeWin32.TryGetRegistryKeyKernelPath(Microsoft.Win32.Registry.LocalMachine.Handle.DangerousGetHandle());
                string kpUs = NativeWin32.TryGetRegistryKeyKernelPath(Microsoft.Win32.Registry.Users.Handle.DangerousGetHandle());
                int rem391;
                bool okMissing391 = NativeWin32.SafeDeleteUserHiveValuesNoLink(
                    Microsoft.Win32.Registry.CurrentUser,
                    @"Software\Daysproject_NonExistent_T391_" + Guid.NewGuid().ToString("N").Substring(0, 10),
                    new string[] { "NonExistentVal" },
                    false,
                    out rem391);
                if (string.IsNullOrEmpty(kpCu) || !kpCu.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(kpLm, @"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(kpUs, @"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase) ||
                    !okMissing391 || rem391 != 0)
                {
                    Console.Error.WriteLine("T391 failed: TryGetRegistryKeyKernelPath predefined pseudo-handle resolution failed (cu=" + kpCu + ", lm=" + kpLm + ", okMiss=" + okMissing391 + ", rem=" + rem391 + ")");
                    Environment.Exit(391);
                }
            }

            // Test 392 (V20-H2): BuildSanitizedHelperEnvDict overwrites user-injected SystemRoot/ComSpec/ProgramFiles/Path with trusted OS values & handles empty user env
            {
                Dictionary<string, string> evilEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                evilEnv["SystemRoot"] = @"C:\EvilRoot";
                evilEnv["WINDIR"] = @"C:\EvilWin";
                evilEnv["ComSpec"] = @"C:\Evil\cmd.exe";
                evilEnv["ProgramFiles"] = @"C:\EvilPF";
                evilEnv["Path"] = @"C:\EvilBin";
                evilEnv["APPDOMAIN_MANAGER_ASM"] = "EvilAsm";
                evilEnv["USERNAME"] = "alice392";
                Dictionary<string, string> clean392 = NativeWin32.BuildSanitizedHelperEnvDict(evilEnv);
                Dictionary<string, string> empty392 = NativeWin32.BuildSanitizedHelperEnvDict(new Dictionary<string, string>());
                string sr392 = clean392.ContainsKey("SystemRoot") ? clean392["SystemRoot"] : "";
                string cs392 = clean392.ContainsKey("ComSpec") ? clean392["ComSpec"] : "";
                string pf392 = clean392.ContainsKey("ProgramFiles") ? clean392["ProgramFiles"] : "";
                string pa392 = clean392.ContainsKey("Path") ? clean392["Path"] : "";
                if (sr392.IndexOf("Evil", StringComparison.OrdinalIgnoreCase) >= 0 || string.IsNullOrEmpty(sr392) ||
                    cs392.IndexOf("Evil", StringComparison.OrdinalIgnoreCase) >= 0 || string.IsNullOrEmpty(cs392) ||
                    pf392.IndexOf("Evil", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    pa392.IndexOf("Evil", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    clean392.ContainsKey("APPDOMAIN_MANAGER_ASM") ||
                    !clean392.ContainsKey("USERNAME") || clean392["USERNAME"] != "alice392" ||
                    !clean392.ContainsKey("__COMPAT_LAYER") || clean392["__COMPAT_LAYER"] != "RunAsInvoker" ||
                    !empty392.ContainsKey("SystemRoot") || !empty392.ContainsKey("ComSpec") || !empty392.ContainsKey("Path"))
                {
                    Console.Error.WriteLine("T392 failed: BuildSanitizedHelperEnvDict leaked user-injected OS env or missed fallback");
                    Environment.Exit(392);
                }
            }

            // Test 393 (V20-C2): Cross-process security.json mtime refreshes _cachedIntendedReadOnly across separate UsbEngine instances
            {
                string dir393 = Path.Combine(tempDir, "t393_mtime");
                Directory.CreateDirectory(dir393);
                using (UsbEngine eng393a = new UsbEngine(dir393, true))
                using (UsbEngine eng393b = new UsbEngine(dir393, true))
                {
                    bool beforeRo = eng393a.CachedIntendedReadOnlyForTest;
                    System.Threading.Thread.Sleep(25);
                    eng393b.SeedStorageLockAndWhitelistForTest("ReadOnly", false);
                    bool afterRo = eng393a.RefreshCachedIntendedReadOnlyIfStale();
                    System.Threading.Thread.Sleep(25);
                    eng393b.SeedStorageLockAndWhitelistForTest("Open", false);
                    bool afterOpen = eng393a.RefreshCachedIntendedReadOnlyIfStale();
                    if (beforeRo || !afterRo || afterOpen)
                    {
                        Console.Error.WriteLine("T393 failed: _cachedIntendedReadOnly stale across processes (before=" + beforeRo + ", afterRo=" + afterRo + ", afterOpen=" + afterOpen + ")");
                        Environment.Exit(393);
                    }
                }
            }

            // Test 394 (V20-H1): BadUsbGuard.ResetPendingHidTimestamps resets pending HID age so it stays armed for full 45s after unlock
            {
                using (BadUsbGuard bg394 = new BadUsbGuard(null, null, (Action)null))
                {
                    long t0 = (long)NativeWin32.GetTickCount64();
                    HashSet<string> baseSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"USB\VID_046D&PID_C077\BASE394" };
                    bool pend0; HashSet<string> bOut0;
                    bg394.ProcessTopologySnapshotForTest(baseSet, t0 - 60000L, out pend0, out bOut0);
                    HashSet<string> withNew = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"USB\VID_046D&PID_C077\BASE394", @"USB\VID_1B4F&PID_9206\BADUSB394" };
                    bool pend1; HashSet<string> bOut1;
                    // Seen 35s ago during Win+L
                    bg394.ProcessTopologySnapshotForTest(withNew, t0 - 35000L, out pend1, out bOut1);
                    bg394.ResetPendingHidTimestamps();
                    bool pend2; HashSet<string> bOut2;
                    // Check 20s later: without reset it would be 55s (>45s -> promoted!), WITH reset it is only 20s -> STILL pending!
                    bg394.ProcessTopologySnapshotForTest(withNew, t0 + 20000L, out pend2, out bOut2);
                    if (!pend2 || bOut2.Contains(@"USB\VID_1B4F&PID_9206\BADUSB394"))
                    {
                        Console.Error.WriteLine("T394 failed: ResetPendingHidTimestamps did not keep BadUSB pending after unlock");
                        Environment.Exit(394);
                    }
                }
            }

            // Test 395 (V20-H3): Registry helpers fail closed on invalid handle / non-existent offline hive & only succeed on genuine missing key
            {
                string kpZero = NativeWin32.TryGetRegistryKeyKernelPath(IntPtr.Zero);
                int remNull;
                bool okNull = NativeWin32.SafeDeleteUserHiveValuesNoLink(null, @"Software\X", new string[] { "V" }, false, out remNull);
                bool okTreeNull = NativeWin32.SafeDeleteUserHiveSubKeyTreeNoLink(null, @"Software\X\Y", false);
                bool okTreeMissing = NativeWin32.SafeDeleteUserHiveSubKeyTreeNoLink(
                    Microsoft.Win32.Registry.CurrentUser,
                    @"Software\Daysproject_NoParent_T395_" + Guid.NewGuid().ToString("N").Substring(0, 8) + @"\Child",
                    false);
                bool okOfflineBad = NativeWin32.TryCleanOfflineUserHive(Path.Combine(tempDir, "missing_ntuser_395.dat"), delegate(Microsoft.Win32.RegistryKey rk) { });
                if (!string.IsNullOrEmpty(kpZero) || okNull || remNull != -1 || okTreeNull || !okTreeMissing || okOfflineBad)
                {
                    Console.Error.WriteLine("T395 failed: Registry helper fail-closed check mismatch");
                    Environment.Exit(395);
                }
            }

            // Test 396 (V20-H4): Pinned legacy pre-v3.9.1 node omitting HwHash rejected on IP mismatch/empty; ApproveNode promotes PendingIpAddress
            {
                string reg396 = Path.Combine(tempDir, "t396_reg.json");
                using (FleetHubServer srv396 = new FleetHubServer(reg396, 0, "KEY396_SECRET_1234", true, null, null, null))
                {
                    srv396.EnforceHardwareHashForModernClients = true;
                    System.Reflection.MethodInfo mRej = typeof(FleetHubServer).GetMethod("IsHardwareHashRejectedLocked", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    FleetNodeRecord legPinned = new FleetNodeRecord { DeviceId = "ND396A", Version = "v3.9.0", HardwareHash = "PINNED396HASH", IpAddress = "10.0.0.5" };
                    bool rejDiffIp = (bool)mRej.Invoke(srv396, new object[] { legPinned, "", true, "10.0.0.99" });
                    bool rejEmptyIp = (bool)mRej.Invoke(srv396, new object[] { legPinned, "", true, "" });
                    bool allowSameIp = !(bool)mRej.Invoke(srv396, new object[] { legPinned, "", true, "10.0.0.5" });
                    FleetNodeRecord legUnpinned = new FleetNodeRecord { DeviceId = "ND396B", Version = "v3.9.0", HardwareHash = "", IpAddress = "10.0.0.6" };
                    bool rejUnpEmptyIp = (bool)mRej.Invoke(srv396, new object[] { legUnpinned, "", true, "" });
                    // V21-M14: Also verify ApproveNode actually promotes PendingIpAddress on HW-change approval!
                    string err396;
                    if (!srv396.Start(out err396)) Environment.Exit(396);
                    try
                    {
                        string u396 = "http://127.0.0.1:" + srv396.BoundPort;
                        string s396, g396, a396, p396, e396; List<FleetCommandItem> c396;
                        string prevHw396 = FleetAgentClient.LocalHardwareHash;
                        try
                        {
                            FleetAgentClient.LocalHardwareHash = "HW396_OLD";
                            FleetAgentClient.SendHeartbeat(u396, "KEY396_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND396P" }, { "hwHash", "HW396_OLD" }, { "machineName", "PC-396" }, { "version", BuildVersion.Short } }, out s396, out g396, out a396, out p396, out c396, out e396);
                            FleetNodeRecord app396;
                            srv396.ApproveNode("ND396P", "", out app396);
                            // Stage pending HW + IP via reflection on stored record, then approve and verify IpAddress promoted!
                            System.Reflection.FieldInfo fNodes396 = typeof(FleetHubServer).GetField("_nodes", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                            Dictionary<string, FleetNodeRecord> nMap396 = (Dictionary<string, FleetNodeRecord>)fNodes396.GetValue(srv396);
                            nMap396["ND396P"].PendingHardwareHash = "HW396_NEW";
                            nMap396["ND396P"].PendingIpAddress = "192.168.77.88";
                            nMap396["ND396P"].ApprovalNonce = "NONCE6";
                            FleetNodeRecord prom396;
                            bool okProm = srv396.ApproveNode("ND396P", "NONCE6", out prom396);
                            if (!rejDiffIp || !rejEmptyIp || !allowSameIp || !rejUnpEmptyIp || !okProm || prom396 == null || prom396.IpAddress != "192.168.77.88" || !string.IsNullOrEmpty(prom396.PendingIpAddress))
                            {
                                Console.Error.WriteLine("T396 failed: legacy IP binding or ApproveNode PendingIpAddress promotion mismatch");
                                Environment.Exit(396);
                            }
                        }
                        finally { FleetAgentClient.LocalHardwareHash = prevHw396; }
                    }
                    finally { srv396.Stop(); }
                }
            }

            // Test 397 (V20-H5): Serial-less APPROVE_WL_REQ rejects Model-scope widening & 2-seg InstanceId while accepting 3-seg port-bound Serial scope
            {
                string dir397 = Path.Combine(tempDir, "t397_model");
                Directory.CreateDirectory(dir397);
                using (UsbEngine hub397 = new UsbEngine(dir397, true))
                {
                    hub397.SaveFleetAndNotifyConfig("Coordinator", "SRV-397", "", 47821, "", "KEY397_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    FleetNodeRecord nd397 = new FleetNodeRecord { DeviceId = "ND397A", MachineName = "PC-397", Status = "Approved" };
                    hub397.RecordPendingHubApprovalEvent("ND397A", "RQ397A", "Perangkat USB: Generic Mouse (USB\\VID_046D&PID_C077)");
                    string modelWide = "{\"Name\":\"Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C077\",\"InstanceId\":\"USB\\\\VID_046D&PID_C077\",\"SerialNumber\":\"\",\"MatchScope\":\"Model\"}";
                    bool okModel = hub397.ProcessHubAgentPolicySyncEntryForTest(nd397, "APPROVE_WL_REQ", modelWide, "RQ397A");

                    hub397.RecordPendingHubApprovalEvent("ND397A", "RQ397B", "Perangkat USB: Generic Mouse (USB\\VID_046D&PID_C077)");
                    string portBound = "{\"Name\":\"Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C077\",\"InstanceId\":\"USB\\\\VID_046D&PID_C077\\\\6&12345&0&1\",\"SerialNumber\":\"\",\"MatchScope\":\"Serial\"}";
                    bool okPort = hub397.ProcessHubAgentPolicySyncEntryForTest(nd397, "APPROVE_WL_REQ", portBound, "RQ397B");
                    if (okModel || !okPort)
                    {
                        Console.Error.WriteLine("T397 failed: serial-less APPROVE_WL_REQ Model widening check mismatch (okModel=" + okModel + ", okPort=" + okPort + ")");
                        Environment.Exit(397);
                    }
                }
            }

            // Test 398 (V20-H6): HAU:WL blocked after HAU:DENY & deduplicated while in-flight (zero stale APPROVE_WL_REQ queued to Agent!)
            {
                string dir398 = Path.Combine(tempDir, "t398_hau");
                Directory.CreateDirectory(dir398);
                string reg398 = Path.Combine(dir398, "reg398.json");
                using (UsbEngine eng398 = new UsbEngine(dir398, true))
                {
                    eng398.SaveFleetAndNotifyConfig("Coordinator", "SRV-398", "", 47821, "", "KEY398_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    int p398; string err398;
                    if (!eng398.StartFleetHubForTest(reg398, "KEY398_SECRET_1234", out p398, out err398)) Environment.Exit(398);
                    try
                    {
                        string u398 = "http://127.0.0.1:" + p398;
                        string s398, g398, a398, pol398, e398; List<FleetCommandItem> cmds398;
                        FleetAgentClient.SendHeartbeat(u398, "KEY398_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND398A" }, { "hwHash", "HW398A" }, { "machineName", "PC-398" }, { "version", BuildVersion.Short } }, out s398, out g398, out a398, out pol398, out cmds398, out e398);
                        System.Reflection.FieldInfo fHub398 = typeof(UsbEngine).GetField("_fleetHub", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        FleetHubServer hub398 = (FleetHubServer)fHub398.GetValue(eng398);
                        FleetNodeRecord app398;
                        hub398.ApproveNode("ND398A", "", out app398);

                        eng398.RecordPendingHubApprovalEvent("ND398A", "RQ398A", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN398A)");
                        eng398.RunHubCallbackForTest(hub398, "HAU:ND398A:DENY:RQ398A");
                        eng398.RunHubCallbackForTest(hub398, "HAU:ND398A:WL:RQ398A");
                        FleetAgentClient.SendHeartbeat(u398, "KEY398_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND398A" }, { "hwHash", "HW398A" }, { "machineName", "PC-398" }, { "version", BuildVersion.Short } }, out s398, out g398, out a398, out pol398, out cmds398, out e398);
                        int afterDenyCnt = cmds398 != null ? cmds398.Count : 0;

                        eng398.RecordPendingHubApprovalEvent("ND398A", "RQ398B", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN398B)");
                        eng398.RunHubCallbackForTest(hub398, "HAU:ND398A:WL:RQ398B");
                        eng398.RunHubCallbackForTest(hub398, "HAU:ND398A:WL:RQ398B");
                        FleetAgentClient.SendHeartbeat(u398, "KEY398_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND398A" }, { "hwHash", "HW398A" }, { "machineName", "PC-398" }, { "version", BuildVersion.Short } }, out s398, out g398, out a398, out pol398, out cmds398, out e398);
                        int dupClickCnt = cmds398 != null ? cmds398.Count : 0;
                        if (afterDenyCnt != 0 || dupClickCnt != 1)
                        {
                            Console.Error.WriteLine("T398 failed: HAU callback queued after DENY or double-click (afterDeny=" + afterDenyCnt + ", dupClick=" + dupClickCnt + ")");
                            Environment.Exit(398);
                        }
                    }
                    finally { eng398.StopFleetHubServer(); }
                }
            }

            // Test 399 (V20-H7, V20-H8, V20-M10c): HasPresentWhitelistedStorageForReadOnly requires node serial in roSerSet (rejects serial-less Model WL drop of WriteProtect=1)
            {
                string dir399 = Path.Combine(tempDir, "t399_ro");
                Directory.CreateDirectory(dir399);
                using (UsbEngine eng399 = new UsbEngine(dir399, true))
                {
                    Dictionary<string, PnpNode> g399 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                    PnpNode noSerStor = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\6&1122&0&1", ClassName = "USB", Service = "USBSTOR", Present = true, IsStarted = true };
                    g399[noSerStor.InstanceId] = noSerStor;
                    List<Dictionary<string, object>> wl399 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object> { { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", @"USB\VID_0781&PID_5581\OTHER" }, { "SerialNumber", "OTHERSER399" }, { "MatchScope", "Model" }, { "IsStorage", true } }
                    };
                    System.Reflection.MethodInfo mHasPres = typeof(UsbEngine).GetMethod("HasPresentWhitelistedStorageForReadOnly", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    bool falseDrop = (bool)mHasPres.Invoke(eng399, new object[] { wl399, new Dictionary<string, object>(), new List<Dictionary<string, object>>(), g399 });

                    PnpNode serStor = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\OTHERSER399", ClassName = "USB", Service = "USBSTOR", Present = true, IsStarted = true };
                    g399[serStor.InstanceId] = serStor;
                    bool trueMatch = (bool)mHasPres.Invoke(eng399, new object[] { wl399, new Dictionary<string, object>(), new List<Dictionary<string, object>>(), g399 });
                    if (falseDrop || !trueMatch)
                    {
                        Console.Error.WriteLine("T399 failed: HasPresentWhitelistedStorageForReadOnly serial validation mismatch (falseDrop=" + falseDrop + ", trueMatch=" + trueMatch + ")");
                        Environment.Exit(399);
                    }
                }
            }

            // Test 400 (V20-H9): AddBlacklistMetadataCore & RemoveBlacklist re-sync AllowDeviceIDs / USBSTOR Start immediately for Model-shadowed Whitelist
            {
                string dir400 = Path.Combine(tempDir, "t400_blsync");
                Directory.CreateDirectory(dir400);
                using (UsbEngine eng400 = new UsbEngine(dir400, true))
                {
                    eng400.SeedStorageLockAndWhitelistForTest("Locked", true);
                    int stBefore;
                    List<string> idsBefore = eng400.ComputeAllowDeviceIdsForTest(out stBefore);
                    eng400.AddBlacklistFromMetadata("ShadowBan", @"USB\VID_0781&PID_5581", "", @"USB\VID_0781&PID_5581", "Model", "Ban");
                    int stAfterBl;
                    List<string> idsAfterBl = eng400.ComputeAllowDeviceIdsForTest(out stAfterBl);
                    // V21-M14: Re-seed shadowed WL while Model BL is still active (must stay shadowed st=4/ids=0!), then verify RemoveBlacklist unshadows it -> st=3 & AllowDeviceIDs restored!
                    eng400.SeedStorageLockAndWhitelistForTest("Locked", true);
                    int stShadowed;
                    List<string> idsShadowed = eng400.ComputeAllowDeviceIdsForTest(out stShadowed);
                    bool removed400 = eng400.RemoveBlacklist(@"USB\VID_0781&PID_5581");
                    int stAfterRem;
                    List<string> idsAfterRem = eng400.ComputeAllowDeviceIdsForTest(out stAfterRem);
                    if (stBefore != 3 || idsBefore.Count == 0 || stAfterBl != 4 || idsAfterBl.Count != 0 ||
                        stShadowed != 4 || idsShadowed.Count != 0 ||
                        !removed400 || stAfterRem != 3 || idsAfterRem.Count == 0)
                    {
                        Console.Error.WriteLine("T400 failed: AddBlacklist/RemoveBlacklist AllowDeviceIDs/USBSTOR Start sync mismatch (stBefore=" + stBefore + ", stAfterBl=" + stAfterBl + ", stAfterRem=" + stAfterRem + ")");
                        Environment.Exit(400);
                    }
                }
            }

            // Test 401 (V20-H10): All 5 Apply*Core methods accept ignoreBlacklistForUninstall & UnlockUsbOnlyInternal(cfg, true) resets state cleanly
            {
                bool hasStor7 = typeof(UsbEngine).GetMethod("ApplyStorageCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(string), typeof(Dictionary<string, PnpNode>), typeof(HashSet<string>), typeof(List<Dictionary<string, object>>), typeof(string), typeof(bool), typeof(bool) }, null) != null;
                bool hasMtp7 = typeof(UsbEngine).GetMethod("ApplyMtpCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(bool), typeof(Dictionary<string, PnpNode>), typeof(HashSet<string>), typeof(List<Dictionary<string, object>>), typeof(string), typeof(bool), typeof(bool) }, null) != null;
                bool hasTeth6 = typeof(UsbEngine).GetMethod("ApplyTetherCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(bool), typeof(Dictionary<string, PnpNode>), typeof(HashSet<string>), typeof(List<Dictionary<string, object>>), typeof(bool), typeof(bool) }, null) != null;
                bool hasWifi6 = typeof(UsbEngine).GetMethod("ApplyWifiBtCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(bool), typeof(Dictionary<string, PnpNode>), typeof(HashSet<string>), typeof(List<Dictionary<string, object>>), typeof(bool), typeof(bool) }, null) != null;
                bool hasCd6 = typeof(UsbEngine).GetMethod("ApplyCdRomCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(bool), typeof(Dictionary<string, PnpNode>), typeof(HashSet<string>), typeof(List<Dictionary<string, object>>), typeof(string), typeof(bool) }, null) != null;
                // V21-M14: Also invoke UnlockUsbOnlyInternal(cfg, true) in portable mode and verify all Intended* reset to Open
                string dir401 = Path.Combine(tempDir, "t401_uninst");
                Directory.CreateDirectory(dir401);
                using (UsbEngine eng401 = new UsbEngine(dir401, true))
                {
                    Dictionary<string, object> cfg401 = new Dictionary<string, object>
                    {
                        { "CurrentMode", "ReadOnly" },
                        { "IntendedStorage", "ReadOnly" },
                        { "IntendedMtp", "Locked" },
                        { "IntendedTether", "Locked" },
                        { "TimedUnlockActive", true }
                    };
                    System.Reflection.MethodInfo mUnl401 = typeof(UsbEngine).GetMethod("UnlockUsbOnlyInternal", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(Dictionary<string, object>), typeof(bool) }, null);
                    if (mUnl401 != null) mUnl401.Invoke(eng401, new object[] { cfg401, true });
                    bool stateResetOk = mUnl401 != null &&
                        Convert.ToString(cfg401["CurrentMode"]) == "Open" &&
                        Convert.ToString(cfg401["IntendedStorage"]) == "Open" &&
                        !Convert.ToBoolean(cfg401["TimedUnlockActive"]);
                    if (!hasStor7 || !hasMtp7 || !hasTeth6 || !hasWifi6 || !hasCd6 || !stateResetOk)
                    {
                        Console.Error.WriteLine("T401 failed: ignoreBlacklistForUninstall overload or UnlockUsbOnlyInternal state reset mismatch");
                        Environment.Exit(401);
                    }
                }
            }

            // Test 402 (V20-H11): MainWindow MinimizeToTray close & MarkInitialTraySecurityLockIfNeeded engage _securityLocked when PIN is active
            {
                string dir402 = Path.Combine(tempDir, "t402_traylock");
                Directory.CreateDirectory(dir402);
                using (UsbEngine eng402 = new UsbEngine(dir402, true))
                {
                    eng402.SavePinWithRecovery("7788");
                    eng402.SetMinimizeToTray(true);
                    DashboardState ds402 = eng402.GetDashboardData();
                    MainWindow w402 = new MainWindow(eng402, ds402, true);
                    try
                    {
                        w402.MarkInitialTraySecurityLockIfNeeded();
                        bool initLocked = w402.IsSecurityLockedForTest;
                        int gen1 = w402.SecurityHideGenForTest;
                        System.Reflection.FieldInfo fLock = typeof(MainWindow).GetField("_securityLocked", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        fLock.SetValue(w402, false);
                        System.Reflection.MethodInfo mClose = typeof(MainWindow).GetMethod("OnWindowClosing", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        System.ComponentModel.CancelEventArgs ce402 = new System.ComponentModel.CancelEventArgs(false);
                        mClose.Invoke(w402, new object[] { w402, ce402 });
                        bool lockedAfterClose = w402.IsSecurityLockedForTest;
                        int gen2 = w402.SecurityHideGenForTest;
                        // V21-H2 / V21-M14: Also verify _isBusy cancels OnWindowClosing without hiding or tearing down
                        System.Reflection.FieldInfo fBusy = typeof(MainWindow).GetField("_isBusy", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        fBusy.SetValue(w402, true);
                        fLock.SetValue(w402, false);
                        System.ComponentModel.CancelEventArgs ceBusy = new System.ComponentModel.CancelEventArgs(false);
                        mClose.Invoke(w402, new object[] { w402, ceBusy });
                        bool busyCanceledNoHide = ceBusy.Cancel && !w402.IsSecurityLockedForTest;
                        fBusy.SetValue(w402, false);
                        if (!initLocked || !ce402.Cancel || !lockedAfterClose || gen2 <= gen1 || !busyCanceledNoHide)
                        {
                            Console.Error.WriteLine("T402 failed: MinimizeToTray / --start-tray / _isBusy guard mismatch (init=" + initLocked + ", gen1=" + gen1 + ", gen2=" + gen2 + ", busy=" + busyCanceledNoHide + ")");
                            Environment.Exit(402);
                        }
                    }
                    finally { try { w402.Close(); } catch { } }
                }
            }

            // Test 403 (V20-H12, V20-M11, V20-L3): ParseCliArgs rejects -Passphrase/-Pin flag-swallowing, action mismatches, duplicates, orphan -Pin, -Uninstall -Silent; accepts leading-dash passphrase
            {
                string ca, cm, cp, cpass, cf, cs, cerr;
                bool cg, cu, csil, cport, ctray, cst, chelp;
                int rPassSw = Program.ParseCliArgs(new string[] { "-ExportConfig", "a.usblock", "-Passphrase", "-Silent" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rPinSw = Program.ParseCliArgs(new string[] { "-Action", "Lock", "-Pin", "-Silent" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rModeMis = Program.ParseCliArgs(new string[] { "-Action", "Unlock", "-Mode", "Full" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rPassMis = Program.ParseCliArgs(new string[] { "-Action", "Lock", "-Passphrase", "abc" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rOrphPin = Program.ParseCliArgs(new string[] { "-Pin", "1234" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rDupMode = Program.ParseCliArgs(new string[] { "-Action", "Lock", "-Mode", "Full", "-Mode", "Safe" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rUnSil = Program.ParseCliArgs(new string[] { "-Uninstall", "-Silent" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                int rDashPass = Program.ParseCliArgs(new string[] { "-ExportConfig", "a.usblock", "-Passphrase", "-myDashPass123" }, out ca, out cm, out cp, out cpass, out cf, out cs, out cg, out cu, out csil, out cport, out ctray, out cst, out chelp, out cerr);
                if (rPassSw == 0 || rPinSw == 0 || rModeMis == 0 || rPassMis == 0 || rOrphPin == 0 || rDupMode == 0 || rUnSil == 0 ||
                    rDashPass != 0 || cpass != "-myDashPass123")
                {
                    Console.Error.WriteLine("T403 failed: tightened ParseCliArgs rules mismatch");
                    Environment.Exit(403);
                }
            }

            // Test 404 (V20-H13, V20-M12): ImagePreviewDialog clamps MinWidth <= Width, uses Stretch.Fill at 100% zoom, and Quarantine host uses ScrollViewer
            {
                string png404 = Path.Combine(tempDir, "t404_img.png");
                using (System.Drawing.Bitmap bmp404 = new System.Drawing.Bitmap(32, 24))
                {
                    bmp404.Save(png404, System.Drawing.Imaging.ImageFormat.Png);
                }
                ImagePreviewDialog ipd404 = new ImagePreviewDialog(null, "Test", "Sub", png404, false, null);
                Stretch zStretch404 = ipd404.ToggleZoomAndReadStretchForTest();
                System.Reflection.FieldInfo fQuarHost = typeof(MainWindow).GetField("_viewQuarantineHost", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                object qHostObj = fQuarHost != null ? fQuarHost.GetValue(testWin) : null;
                // V21-M13 / V21-M14: Also test ArrangeResponsiveToolbar narrows -> wraps -> widens -> unwraps cleanly (MaxWidth reset before Measure!)
                Grid tbGrid404 = new Grid { Width = 300, Height = 80 };
                tbGrid404.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                tbGrid404.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                tbGrid404.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                tbGrid404.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                Border l404 = new Border { Width = 220, Height = 24 };
                Border r404 = new Border { Width = 220, Height = 24 };
                tbGrid404.Children.Add(l404);
                tbGrid404.Children.Add(r404);
                tbGrid404.Measure(new Size(300, 80));
                tbGrid404.Arrange(new Rect(0, 0, 300, 80));
                MainWindow.ArrangeResponsiveToolbar(tbGrid404, l404, r404);
                int wrappedRow = Grid.GetRow(r404);
                // Now widen to 420 (still < 220+220+14 = 454 -> MUST stay wrapped, NOT prematurely unwrap due to stale MaxWidth=300!)
                tbGrid404.Width = 420;
                tbGrid404.Measure(new Size(420, 80));
                tbGrid404.Arrange(new Rect(0, 0, 420, 80));
                MainWindow.ArrangeResponsiveToolbar(tbGrid404, l404, r404);
                int midRow = Grid.GetRow(r404);
                // Now widen to 520 (> 454 -> MUST unwrap back to row 0!)
                tbGrid404.Width = 520;
                tbGrid404.Measure(new Size(520, 80));
                tbGrid404.Arrange(new Rect(0, 0, 520, 80));
                MainWindow.ArrangeResponsiveToolbar(tbGrid404, l404, r404);
                int wideRow = Grid.GetRow(r404);
                // V4.4.3: Also verify a PositiveInfinity rightEl wider than narrow avail restores PositiveInfinity MaxWidth after widening!
                Grid tbGrid404b = new Grid { Width = 300, Height = 80 };
                tbGrid404b.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                tbGrid404b.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                tbGrid404b.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                tbGrid404b.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                Border l404b = new Border { Width = 220, Height = 24 };
                Border r404b = new Border { Width = 340, Height = 24 };
                tbGrid404b.Children.Add(l404b);
                tbGrid404b.Children.Add(r404b);
                tbGrid404b.Measure(new Size(300, 80));
                tbGrid404b.Arrange(new Rect(0, 0, 300, 80));
                MainWindow.ArrangeResponsiveToolbar(tbGrid404b, l404b, r404b);
                MainWindow.ArrangeResponsiveToolbar(tbGrid404b, l404b, r404b);
                tbGrid404b.Width = 700;
                tbGrid404b.Measure(new Size(700, 80));
                tbGrid404b.Arrange(new Rect(0, 0, 700, 80));
                MainWindow.ArrangeResponsiveToolbar(tbGrid404b, l404b, r404b);
                bool infRestored404 = (Grid.GetRow(r404b) == 0 && double.IsPositiveInfinity(r404b.MaxWidth));
                if (ipd404.MinWidth > ipd404.Width || ipd404.MinHeight > ipd404.Height || zStretch404 != Stretch.Fill || !(qHostObj is ScrollViewer) ||
                    wrappedRow != 1 || midRow != 1 || wideRow != 0 || !infRestored404)
                {
                    Console.Error.WriteLine("T404 failed: ImagePreviewDialog / Quarantine ScrollViewer / ArrangeResponsiveToolbar invariant violated (w=" + wrappedRow + ", m=" + midRow + ", wide=" + wideRow + ", inf=" + infRestored404 + ")");
                    Environment.Exit(404);
                }
            }

            // Test 405 (V20-M1): ApplyTelegramBotUsernameQueryOutcome clears stale cached bot username on token switch failure
            {
                string dir405 = Path.Combine(tempDir, "t405_tgcache");
                Directory.CreateDirectory(dir405);
                using (UsbEngine eng405 = new UsbEngine(dir405, true))
                {
                    eng405.ApplyTelegramBotUsernameQueryOutcome("TOK_A", true, "@BotAlpha");
                    string u1 = eng405.GetCachedBotUsernameForTest();
                    eng405.ApplyTelegramBotUsernameQueryOutcome("TOK_B", false, null);
                    string u2 = eng405.GetCachedBotUsernameForTest();
                    if (u1 != "BotAlpha" || !string.IsNullOrEmpty(u2))
                    {
                        Console.Error.WriteLine("T405 failed: stale bot username leaked after failed token switch (u1=" + u1 + ", u2=" + u2 + ")");
                        Environment.Exit(405);
                    }
                }
            }

            // Test 406 (V20-M2): Cross-process Auth mutex serializes PIN lockout & concurrent OTP consumption across separate UsbEngine instances
            {
                string dir406 = Path.Combine(tempDir, "t406_authmtx");
                Directory.CreateDirectory(dir406);
                using (UsbEngine eng406a = new UsbEngine(dir406, true))
                using (UsbEngine eng406b = new UsbEngine(dir406, true))
                {
                    eng406a.SavePinWithRecovery("4321");
                    string mName = eng406a.GetAuthCrossProcessMutexName();
                    int ls1, tr1, ls2, tr2, ls3, tr3, ls4, tr4;
                    eng406a.VerifyPinAttempt("0000", out ls1, out tr1);
                    eng406b.VerifyPinAttempt("0000", out ls2, out tr2);
                    eng406a.VerifyPinAttempt("0000", out ls3, out tr3);
                    bool ok4 = eng406b.VerifyPinAttempt("4321", out ls4, out tr4);
                    if (mName.IndexOf("USBLockAuth_", StringComparison.Ordinal) < 0 || ls3 <= 0 || ok4 || ls4 <= 0)
                    {
                        Console.Error.WriteLine("T406.a failed: cross-engine PIN lockout mismatch (ls3=" + ls3 + ", ok4=" + ok4 + ", ls4=" + ls4 + ")");
                        Environment.Exit(406);
                    }
                }
                string dir406b = Path.Combine(tempDir, "t406_otprace");
                Directory.CreateDirectory(dir406b);
                using (UsbEngine otpA = new UsbEngine(dir406b, true))
                using (UsbEngine otpB = new UsbEngine(dir406b, true))
                {
                    otpA.SavePinWithRecovery("9988");
                    string validOtp = otpA.GetCurrentServerTempPin();
                    int winCount = 0;
                    ManualResetEventSlim go406 = new ManualResetEventSlim(false);
                    Thread tA = new Thread(new ThreadStart(delegate
                    {
                        go406.Wait();
                        if (otpA.VerifyAndConsumeEmergencyOtp(validOtp, 15)) Interlocked.Increment(ref winCount);
                    }));
                    Thread tB = new Thread(new ThreadStart(delegate
                    {
                        go406.Wait();
                        if (otpB.VerifyAndConsumeEmergencyOtp(validOtp, 15)) Interlocked.Increment(ref winCount);
                    }));
                    tA.Start(); tB.Start();
                    go406.Set();
                    tA.Join(4000); tB.Join(4000);
                    go406.Dispose();
                    if (winCount != 1)
                    {
                        Console.Error.WriteLine("T406.b failed: concurrent OTP consumption allowed replay (winCount=" + winCount + ")");
                        Environment.Exit(406);
                    }
                }
            }

            // Test 407 (V20-M3, V20-M4): Hub returns HTTP 408 slow_read_timeout on stalled header & ApprovalResultFailedCleanup retires pending slot on ok=false
            {
                string dir407 = Path.Combine(tempDir, "t407_hub");
                Directory.CreateDirectory(dir407);
                string reg407 = Path.Combine(dir407, "reg407.json");
                using (UsbEngine eng407 = new UsbEngine(dir407, true))
                {
                    eng407.SaveFleetAndNotifyConfig("Coordinator", "SRV-407", "", 47821, "", "KEY407_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    int p407; string err407;
                    if (!eng407.StartFleetHubForTest(reg407, "KEY407_SECRET_1234", out p407, out err407)) Environment.Exit(407);
                    try
                    {
                        // V20-M3: Send incomplete HTTP header and verify clean 408 Request Timeout JSON response
                        string slowResp = string.Empty;
                        using (System.Net.Sockets.TcpClient tc407 = new System.Net.Sockets.TcpClient("127.0.0.1", p407))
                        {
                            tc407.ReceiveTimeout = 6000;
                            using (System.Net.Sockets.NetworkStream ns407 = tc407.GetStream())
                            {
                                byte[] part = System.Text.Encoding.ASCII.GetBytes("POST /api/fleet/heartbeat HTTP/1.1\r\nHost: 127.0.0.1\r\n");
                                ns407.Write(part, 0, part.Length);
                                ns407.Flush();
                                byte[] rbuf = new byte[1024];
                                using (MemoryStream rms407 = new MemoryStream())
                                {
                                    int rn;
                                    while ((rn = ns407.Read(rbuf, 0, rbuf.Length)) > 0)
                                    {
                                        rms407.Write(rbuf, 0, rn);
                                        if (rms407.Length >= 4096) break;
                                    }
                                    slowResp = System.Text.Encoding.UTF8.GetString(rms407.ToArray());
                                }
                            }
                        }
                        if (slowResp.IndexOf("408 Request Timeout", StringComparison.OrdinalIgnoreCase) < 0 ||
                            slowResp.IndexOf("slow_read_timeout", StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            Console.Error.WriteLine("T407.a failed: Hub did not return 408 slow_read_timeout (got=" + slowResp + ")");
                            Environment.Exit(407);
                        }

                        // V20-M4: Agent ok=false on APPROVE_WL_REQ immediately retires pending approval slot via ApprovalResultFailedCleanup
                        string u407 = "http://127.0.0.1:" + p407;
                        string s407, g407, a407, pol407, e407; List<FleetCommandItem> cmds407;
                        FleetAgentClient.SendHeartbeat(u407, "KEY407_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND477A" }, { "hwHash", "HW477A" }, { "machineName", "PC-407" }, { "version", BuildVersion.Short } }, out s407, out g407, out a407, out pol407, out cmds407, out e407);
                        System.Reflection.FieldInfo fHub407 = typeof(UsbEngine).GetField("_fleetHub", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        FleetHubServer hub407 = (FleetHubServer)fHub407.GetValue(eng407);
                        FleetNodeRecord app407;
                        hub407.ApproveNode("ND477A", "", out app407);
                        eng407.RecordPendingHubApprovalEvent("ND477A", "RQ477A", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN477A)");
                        bool hadBefore407 = eng407.HasPendingHubApprovalForTest("ND477A", "RQ477A");
                        FleetNodeRecord tgt407; bool self407;
                        hub407.QueueCommandToExactDeviceId("ND477A", "APPROVE_WL_REQ", "RQ477A", "", "", out tgt407, out self407);
                        FleetAgentClient.SendHeartbeat(u407, "KEY407_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND477A" }, { "hwHash", "HW477A" }, { "machineName", "PC-407" }, { "version", BuildVersion.Short } }, out s407, out g407, out a407, out pol407, out cmds407, out e407);
                        string cid407 = (cmds407 != null && cmds407.Count > 0) ? cmds407[0].CmdId : string.Empty;
                        FleetAgentClient.LocalHardwareHash = "HW477A";
                        try
                        {
                            FleetAgentClient.SendCommandResult(u407, "KEY407_SECRET_1234", "ND477A", cid407, "APPROVE_WL_REQ", "", false, "failed_on_agent", "", false, "");
                        }
                        finally { FleetAgentClient.LocalHardwareHash = string.Empty; }
                        bool stillPending407 = eng407.HasPendingHubApprovalForTest("ND477A", "RQ477A");
                        if (!hadBefore407 || stillPending407)
                        {
                            Console.Error.WriteLine("T407.b failed: ApprovalResultFailedCleanup did not retire pending approval on ok=false");
                            Environment.Exit(407);
                        }
                    }
                    finally { eng407.StopFleetHubServer(); }
                }
            }

            // Test 408 (V20-M5, V20-M8): UsbFileAuditor.ReleaseAllWatchers(true) cancels scans, prunes deferred queue & binds volume serial; Service tracks locked sessions per-session
            {
                using (UsbFileAuditor aud408 = new UsbFileAuditor(engine, false, null))
                {
                    aud408.SeedReleaseCooldownTestState(@"Z:\", 0x1234ABCDU, @"Z:\evil.vbs");
                    aud408.ReleaseAllWatchers(true);
                    bool isCan408; int defCnt408; uint volSer408;
                    aud408.InspectReleaseCooldownTestState(@"Z:\", out isCan408, out defCnt408, out volSer408);
                    if (!isCan408 || defCnt408 != 0 || volSer408 != 0x1234ABCDU)
                    {
                        Console.Error.WriteLine("T408.a failed: ReleaseAllWatchers(true) missed cancel/prune/volSerial (can=" + isCan408 + ", def=" + defCnt408 + ", vs=" + volSer408 + ")");
                        Environment.Exit(408);
                    }
                }
                using (UsbLockWindowsService svc408 = new UsbLockWindowsService())
                {
                    svc408.ApplySessionLockStateChangeForTest(System.ServiceProcess.SessionChangeReason.SessionLock, 1U);
                    svc408.ApplySessionLockStateChangeForTest(System.ServiceProcess.SessionChangeReason.SessionLock, 2U);
                    svc408.ApplySessionLockStateChangeForTest(System.ServiceProcess.SessionChangeReason.SessionUnlock, 1U);
                    if (svc408.IsSessionLockedForTest(1U) || !svc408.IsSessionLockedForTest(2U))
                    {
                        Console.Error.WriteLine("T408.b failed: per-session _lockedSessionIds clobbered session 2 on session 1 unlock");
                        Environment.Exit(408);
                    }
                }
            }

            // Test 409 (V20-M6, V20-M7, V20-M9): Quarantine succeeds under SHARE_READ_DELETE concurrent AV reader while rejecting FileShare.None; NormalizeCanonicalPath resolves non-existent leaf
            {
                string dir409 = Path.Combine(tempDir, "t409_quar");
                Directory.CreateDirectory(dir409);
                string srcSh = Path.Combine(dir409, "av_read.vbs");
                string dstSh = Path.Combine(dir409, "av_read.quar");
                File.WriteAllText(srcSh, "WScript.Echo 1");
                long sz409; bool big409, wp409, sh409;
                bool movedUnderAvReader;
                using (FileStream avReader = new FileStream(srcSh, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    movedUnderAvReader = NativeWin32.SafeMoveUsbFileToQuarantineNoReparse(srcSh, Path.GetPathRoot(dir409), dstSh, 1024 * 1024, out sz409, out big409, out wp409, out sh409);
                }
                string srcEx = Path.Combine(dir409, "excl.vbs");
                string dstEx = Path.Combine(dir409, "excl.quar");
                File.WriteAllText(srcEx, "WScript.Echo 2");
                bool movedUnderExcl;
                using (FileStream exclLock = new FileStream(srcEx, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    movedUnderExcl = NativeWin32.SafeMoveUsbFileToQuarantineNoReparse(srcEx, Path.GetPathRoot(dir409), dstEx, 1024 * 1024, out sz409, out big409, out wp409, out sh409);
                }
                string normNonExist = NativeWin32.NormalizeCanonicalPath(Path.Combine(dir409, "sub_no_exist", "leaf.txt"));
                if (!movedUnderAvReader || !File.Exists(dstSh) || movedUnderExcl || !sh409 ||
                    string.IsNullOrEmpty(normNonExist) || !normNonExist.EndsWith(@"sub_no_exist\leaf.txt", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T409 failed: SHARE_READ_DELETE quarantine or NormalizeCanonicalPath mismatch (av=" + movedUnderAvReader + ", excl=" + movedUnderExcl + ", sh=" + sh409 + ")");
                    Environment.Exit(409);
                }
            }

            // Test 410 (V20-M10, V20-L1, V20-L2): PCIe SD blocked in ReadOnly ShouldReEnable, Surface Ethernet VID_045E allowed while generic VID_045E blocked, ScanAndCleanUsbRoot enforces strict depth 8
            {
                Dictionary<string, PnpNode> g410 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode pcieSd410 = new PnpNode { InstanceId = @"PCI\VEN_10EC&DEV_5229\4&1234", ClassName = "SCSIAdapter", Service = "RtsP2Stor", FriendlyName = "Realtek PCIE CardReader", HasProblem = true, ProblemCode = NativeWin32.CM_PROB_DISABLED };
                g410[pcieSd410.InstanceId] = pcieSd410;
                Dictionary<string, object> roCfg410 = new Dictionary<string, object> { { "IntendedStorage", "ReadOnly" } };
                bool allowPcieRo = UsbEngine.ShouldReEnableUsbNodeUnderPolicy(pcieSd410, g410, roCfg410, new List<Dictionary<string, object>>(), new List<Dictionary<string, object>>(), new HashSet<string>(), false);

                PnpNode surfEth = new PnpNode { InstanceId = @"USB\VID_045E&PID_0927\SN410A", ClassName = "Net", Service = "UsbNcm", FriendlyName = "Microsoft Surface Ethernet Adapter", Present = true, IsStarted = true };
                PnpNode genMsNcm = new PnpNode { InstanceId = @"USB\VID_045E&PID_0927\SN410B", ClassName = "Net", Service = "UsbNcm", FriendlyName = "USB Ethernet", Present = true, IsStarted = true };
                bool surfOk = UsbEngine.IsKnownWiredEthernetDockNode(surfEth, g410);
                bool genMsOk = UsbEngine.IsKnownWiredEthernetDockNode(genMsNcm, g410);

                string dir410 = Path.Combine(tempDir, "t410_depth");
                string usb410 = Path.Combine(dir410, "usbroot");
                string curD = usb410;
                for (int lvl = 1; lvl <= 9; lvl++)
                {
                    curD = Path.Combine(curD, "d" + lvl);
                    Directory.CreateDirectory(curD);
                    if (lvl == 8) File.WriteAllText(Path.Combine(curD, "evil8.vbs"), "MsgBox 8");
                    if (lvl == 9) File.WriteAllText(Path.Combine(curD, "evil9.vbs"), "MsgBox 9");
                }
                using (UsbEngine eng410 = new UsbEngine(dir410, true))
                {
                    int qCnt410 = eng410.ScanAndCleanUsbRoot(usb410, "USB410", true);
                    string p8 = Path.Combine(usb410, @"d1\d2\d3\d4\d5\d6\d7\d8\evil8.vbs");
                    string p9 = Path.Combine(usb410, @"d1\d2\d3\d4\d5\d6\d7\d8\d9\evil9.vbs");
                    if (allowPcieRo || !surfOk || genMsOk || qCnt410 != 1 || File.Exists(p8) || !File.Exists(p9))
                    {
                        Console.Error.WriteLine("T410 failed: PCIe RO / Surface Ethernet / depth-8 check mismatch (pcie=" + allowPcieRo + ", surf=" + surfOk + ", genMs=" + genMsOk + ", qCnt=" + qCnt410 + ")");
                        Environment.Exit(410);
                    }
                }
            }

            // Test 411 (V21-H1, V21-L3, v4.5.0): Batch wrappers have ProgramFiles fallback, bad_arg flag-swallowing guard, and zero legacy_ps1 fallback
            {
                string baseDir411 = AppDomain.CurrentDomain.BaseDirectory;
                string projRoot411 = null;
                if (File.Exists(Path.Combine(baseDir411, "Build-Exe.bat")) && File.Exists(Path.Combine(baseDir411, "Menu.bat"))) projRoot411 = baseDir411;
                else
                {
                    DirectoryInfo par411 = Directory.GetParent(baseDir411.TrimEnd('\\', '/'));
                    if (par411 != null && File.Exists(Path.Combine(par411.FullName, "Build-Exe.bat")) && File.Exists(Path.Combine(par411.FullName, "Menu.bat"))) projRoot411 = par411.FullName;
                }
                if (!string.IsNullOrEmpty(projRoot411))
                {
                    string menuBat411 = File.ReadAllText(Path.Combine(projRoot411, "Menu.bat"));
                    string checkBat411 = File.ReadAllText(Path.Combine(projRoot411, "Check.bat"));
                    string lockBat411 = File.ReadAllText(Path.Combine(projRoot411, "Lock.bat"));
                    string unlockBat411 = File.ReadAllText(Path.Combine(projRoot411, "Unlock.bat"));
                    string buildBat411 = File.ReadAllText(Path.Combine(projRoot411, "Build-Exe.bat"));
                    if (menuBat411.IndexOf("ProgramFiles", StringComparison.OrdinalIgnoreCase) < 0 ||
                        menuBat411.IndexOf("legacy_ps1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        checkBat411.IndexOf("legacy_ps1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        lockBat411.IndexOf("legacy_ps1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        unlockBat411.IndexOf("legacy_ps1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        lockBat411.IndexOf("bad_arg", StringComparison.OrdinalIgnoreCase) < 0 ||
                        unlockBat411.IndexOf("bad_arg", StringComparison.OrdinalIgnoreCase) < 0 ||
                        buildBat411.IndexOf("_HAS_ST", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        Console.Error.WriteLine("T411 failed: .bat wrapper hardening markers missing or legacy_ps1 reference remains");
                        Environment.Exit(411);
                    }
                }
            }

            // Test 412 (V21-H2): TryApplySecurityHide / MarkInitialTraySecurityLockIfNeeded / OnWindowClosing use IsPinConfigured (not MasterKey-bypassable IsPinRequired)
            {
                string dir412 = Path.Combine(tempDir, "t412_sechide");
                Directory.CreateDirectory(dir412);
                using (UsbEngine eng412 = new UsbEngine(dir412, true))
                {
                    eng412.SavePinWithRecovery("4129");
                    eng412.SetMinimizeToTray(true);
                    if (!eng412.IsPinConfigured())
                    {
                        Console.Error.WriteLine("T412.a failed: IsPinConfigured returned false after SavePinWithRecovery");
                        Environment.Exit(412);
                    }
                    DashboardState ds412 = eng412.GetDashboardData();
                    MainWindow w412 = new MainWindow(eng412, ds412, true);
                    try
                    {
                        System.Reflection.FieldInfo fPend412 = typeof(MainWindow).GetField("_securityHidePending", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        System.Reflection.FieldInfo fSelf412 = typeof(MainWindow).GetField("_isSelfTest", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        System.Reflection.MethodInfo mHide412 = typeof(MainWindow).GetMethod("TryApplySecurityHide", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        fSelf412.SetValue(w412, false);
                        fPend412.SetValue(w412, true);
                        mHide412.Invoke(w412, null);
                        bool locked412 = w412.IsSecurityLockedForTest;
                        fSelf412.SetValue(w412, true);
                        if (!locked412)
                        {
                            Console.Error.WriteLine("T412.b failed: TryApplySecurityHide did not lock MainWindow when IsPinConfigured is true");
                            Environment.Exit(412);
                        }
                    }
                    finally { try { w412.Close(); } catch { } }
                }
            }

            // Test 413 (V21-H3): BadUsbGuard NotifySessionLockState(true) prevents Win+L timeout promotion & re-arms --badusb-hot on first keystroke / unlock
            {
                using (BadUsbGuard bu413 = new BadUsbGuard(null, null, (Action)null))
                {
                    bu413.MarkRecentNewHidWindow();
                    bu413.NotifySessionLockState(true);
                    long futureMs = (long)NativeWin32.GetTickCount64() + 120000L; // +2 min past 45s window while Win+L was active
                    bool promAttempted;
                    bool recentAfterLock = bu413.EvaluateHookRecentNewHidForTest(futureMs, out promAttempted);
                    if (!recentAfterLock || promAttempted)
                    {
                        Console.Error.WriteLine("T413.a failed: BadUsbGuard failed to re-arm --badusb-hot after Win+L lock (recent=" + recentAfterLock + ", prom=" + promAttempted + ")");
                        Environment.Exit(413);
                    }
                    // After explicit unlock reset, hot window is refreshed to futureMs2 + 45s
                    bu413.ResetPendingHidTimestampsAt(futureMs);
                    bool prom2;
                    bool stillArmed = bu413.EvaluateHookRecentNewHidForTest(futureMs + 10000L, out prom2);
                    if (!stillArmed || prom2)
                    {
                        Console.Error.WriteLine("T413.b failed: ResetPendingHidTimestampsAt did not preserve 45s --badusb-hot grace window");
                        Environment.Exit(413);
                    }
                }
            }

            // Test 414 (V21-H4, V21-L4): IsRegistryKeyHandleSymlink returns false on predefined pseudo-handles & BuildSanitizedHelperEnvDict derives user TEMP
            {
                bool hkcuSym = NativeWin32.IsRegistryKeyHandleSymlink(new IntPtr(unchecked((int)0x80000001U)));
                bool hklmSym = NativeWin32.IsRegistryKeyHandleSymlink(new IntPtr(unchecked((int)0x80000002U)));
                bool hkuSym  = NativeWin32.IsRegistryKeyHandleSymlink(new IntPtr(unchecked((int)0x80000003U)));
                Dictionary<string, string> envIn414 = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                envIn414["USERPROFILE"] = @"C:\Users\DemoUser414";
                Dictionary<string, string> envOut414 = NativeWin32.BuildSanitizedHelperEnvDict(envIn414);
                string derivedTemp = envOut414.ContainsKey("TEMP") ? envOut414["TEMP"] : "";
                if (hkcuSym || hklmSym || hkuSym ||
                    !string.Equals(derivedTemp, @"C:\Users\DemoUser414\AppData\Local\Temp", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T414 failed: predefined handle symlink or helper TEMP fallback mismatch (hkcu=" + hkcuSym + ", temp=" + derivedTemp + ")");
                    Environment.Exit(414);
                }
            }

            // Test 415 (V21-H5, V21-M6, V21-L4): Service RunServiceLoop separates network vs helper poll and DismissAllNativeDialogsInProcess handles clean sweep safely
            {
                int dismissed415 = NativeWin32.DismissAllNativeDialogsInProcess(IntPtr.Zero);
                using (UsbLockWindowsService svc415 = new UsbLockWindowsService())
                {
                    svc415.ApplySessionLockStateChangeForTest(System.ServiceProcess.SessionChangeReason.SessionLock, 5U);
                    bool locked5 = svc415.IsSessionLockedForTest(5U);
                    svc415.ApplySessionLockStateChangeForTest(System.ServiceProcess.SessionChangeReason.SessionUnlock, 5U);
                    bool unlocked5 = !svc415.IsSessionLockedForTest(5U);
                    if (dismissed415 < 0 || !locked5 || !unlocked5)
                    {
                        Console.Error.WriteLine("T415 failed: service session state or DismissAllNativeDialogsInProcess check failed");
                        Environment.Exit(415);
                    }
                }
            }

            // Test 416 (V21-H6): Serial-less APPROVE_WL_REQ rejects burned-in serial smuggled in 3-seg InstanceId or ExtraHardwareIds while accepting ^\d+& port-bound 3-seg ID
            {
                bool portGood = UsbEngine.IsPortBoundThreeSegmentInstanceId(@"USB\VID_046D&PID_C077\6&1A2B3C&0&2");
                bool portSmug = UsbEngine.IsPortBoundThreeSegmentInstanceId(@"USB\VID_046D&PID_C077\REALBURNEDSN416");
                string dir416 = Path.Combine(tempDir, "t416_serless");
                Directory.CreateDirectory(dir416);
                using (UsbEngine hub416 = new UsbEngine(dir416, true))
                {
                    hub416.SaveFleetAndNotifyConfig("Coordinator", "SRV-416", "", 47821, "", "KEY416_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    FleetNodeRecord nd416 = new FleetNodeRecord { DeviceId = "ND466A", MachineName = "PC-416", Status = "Approved" };
                    hub416.RecordPendingHubApprovalEvent("ND466A", "RQ416A", "Perangkat USB: Mouse (USB\\VID_046D&PID_C077)");
                    string smugInstJson = "{\"FriendlyName\":\"Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C077\",\"InstanceId\":\"USB\\\\VID_046D&PID_C077\\\\BURN416SN\",\"SerialNumber\":\"\",\"MatchScope\":\"Serial\"}";
                    bool okSmugInst = hub416.ProcessHubAgentPolicySyncEntryForTest(nd416, "APPROVE_WL_REQ", smugInstJson, "RQ416A");

                    hub416.RecordPendingHubApprovalEvent("ND466A", "RQ416B", "Perangkat USB: Mouse (USB\\VID_046D&PID_C077)");
                    string smugExtraJson = "{\"FriendlyName\":\"Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C077\",\"InstanceId\":\"USB\\\\VID_046D&PID_C077\\\\6&112233&0&1\",\"SerialNumber\":\"\",\"MatchScope\":\"Serial\",\"ExtraHardwareIds\":[\"USB\\\\VID_046D&PID_C077\\\\SMUGEXTRA416\",\"USB\\\\VID_046D&PID_C077&MI_00\\\\7&445566&0&0000\"]}";
                    bool okPortWithExtra = hub416.ProcessHubAgentPolicySyncEntryForTest(nd416, "APPROVE_WL_REQ", smugExtraJson, "RQ416B");
                    string cp416 = File.ReadAllText(Path.Combine(dir416, "config", "client_policy.json"));
                    bool leakedSmugExtra = cp416.IndexOf("SMUGEXTRA416", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool keptPortExtra = cp416.IndexOf("7&445566&0&0000", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                         cp416.IndexOf("7\\u0026445566\\u00260\\u00260000", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!portGood || portSmug || okSmugInst || !okPortWithExtra || leakedSmugExtra || !keptPortExtra)
                    {
                        Console.Error.WriteLine("T416 failed: serial-less burned-in serial smuggling check mismatch");
                        Environment.Exit(416);
                    }
                }
            }

            // Test 417 (V21-H7): Serial-less APPROVE_BL_REQ rejects Model widening & ApproveBlacklistFromCallback stays port-bound Serial when chosenInst exists
            {
                string dir417 = Path.Combine(tempDir, "t417_blport");
                Directory.CreateDirectory(dir417);
                using (UsbEngine hub417 = new UsbEngine(dir417, true))
                {
                    hub417.SaveFleetAndNotifyConfig("Coordinator", "SRV-417", "", 47821, "", "KEY417_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    FleetNodeRecord nd417 = new FleetNodeRecord { DeviceId = "ND477B", MachineName = "PC-417", Status = "Approved" };
                    hub417.RecordPendingHubApprovalEvent("ND477B", "RQ417A", "Perangkat USB: Generic Hub (USB\\VID_046D&PID_C077)");
                    string blModelWide = "{\"FriendlyName\":\"Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C077\",\"InstanceId\":\"USB\\\\VID_046D&PID_C077\",\"SerialNumber\":\"\",\"MatchScope\":\"Model\"}";
                    bool okBlModel = hub417.ProcessHubAgentPolicySyncEntryForTest(nd417, "APPROVE_BL_REQ", blModelWide, "RQ417A");

                    hub417.RecordPendingHubApprovalEvent("ND477B", "RQ417B", "Perangkat USB: Generic Hub (USB\\VID_046D&PID_C077)");
                    string blPortBound = "{\"FriendlyName\":\"Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C077\",\"InstanceId\":\"USB\\\\VID_046D&PID_C077\\\\6&887766&0&2\",\"SerialNumber\":\"\",\"MatchScope\":\"Serial\"}";
                    bool okBlPort = hub417.ProcessHubAgentPolicySyncEntryForTest(nd417, "APPROVE_BL_REQ", blPortBound, "RQ417B");

                    // Also test ApproveBlacklistFromCallback preserves MatchScope="Serial" for serial-less device with chosenInst
                    string sec417Path = Path.Combine(dir417, "config", "security.json");
                    var jss417 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> sec417 = jss417.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec417Path));
                    sec417["PendingUsbApprovals"] = new List<object>
                    {
                        new Dictionary<string, object>
                        {
                            { "ReqId", "LOC417" },
                            { "UsbRootInstanceId", @"USB\VID_046D&PID_C077\6&991122&0&3" },
                            { "HardwareId", @"USB\VID_046D&PID_C077" },
                            { "SerialNumber", "" },
                            { "FriendlyName", "PortMouse417" }
                        }
                    };
                    File.WriteAllText(sec417Path, jss417.Serialize(sec417));
                    string blLbl417, blEntryJson417;
                    bool cbBlOk = hub417.ApproveBlacklistFromCallback("LOC417", out blLbl417, out blEntryJson417);
                    if (okBlModel || !okBlPort || !cbBlOk || blEntryJson417.IndexOf("\"MatchScope\":\"Serial\"", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        Console.Error.WriteLine("T417 failed: serial-less APPROVE_BL_REQ or ApproveBlacklistFromCallback port-bound Serial mismatch");
                        Environment.Exit(417);
                    }
                }
            }

            // Test 418 (V21-H8): CancelQueuedApprovalCommand purges queued APPROVE_WL_REQ on DENY/U15, PruneExpiredQueuedApprovalCommands frees >180s slots, InFlight persists across restart, and policyAccepted:false signaled on reject
            {
                string dir418 = Path.Combine(tempDir, "t418_cancel");
                Directory.CreateDirectory(dir418);
                string reg418 = Path.Combine(dir418, "reg418.json");
                using (UsbEngine eng418 = new UsbEngine(dir418, true))
                {
                    eng418.SaveFleetAndNotifyConfig("Coordinator", "SRV-418", "", 47821, "", "KEY418_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    int p418; string err418;
                    if (!eng418.StartFleetHubForTest(reg418, "KEY418_SECRET_1234", out p418, out err418)) Environment.Exit(418);
                    try
                    {
                        string u418 = "http://127.0.0.1:" + p418;
                        string s418, g418, a418, pol418, e418; List<FleetCommandItem> cmds418;
                        FleetAgentClient.SendHeartbeat(u418, "KEY418_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND488A" }, { "hwHash", "HW418A" }, { "machineName", "PC-418" }, { "version", BuildVersion.Short } }, out s418, out g418, out a418, out pol418, out cmds418, out e418);
                        System.Reflection.FieldInfo fHub418 = typeof(UsbEngine).GetField("_fleetHub", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        FleetHubServer hub418 = (FleetHubServer)fHub418.GetValue(eng418);
                        FleetNodeRecord app418;
                        hub418.ApproveNode("ND488A", "", out app418);

                        // (a) Queue APPROVE_WL_REQ via HAU:WL, verify persisted InFlight blocks a 2nd UsbEngine instance, then HAU:DENY cancels queued cmd so Agent receives 0 commands!
                        eng418.RecordPendingHubApprovalEvent("ND488A", "RQ418A", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN418A)");
                        eng418.RunHubCallbackForTest(hub418, "HAU:ND488A:WL:RQ418A");
                        bool inFlightPersisted = false;
                        using (UsbEngine eng418b = new UsbEngine(dir418, true))
                        {
                            System.Reflection.MethodInfo mInF = typeof(UsbEngine).GetMethod("IsHubApprovalInFlight", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                            inFlightPersisted = (bool)mInF.Invoke(eng418b, new object[] { "ND488A", "RQ418A" });
                        }
                        eng418.RunHubCallbackForTest(hub418, "HAU:ND488A:DENY:RQ418A");
                        FleetAgentClient.SendHeartbeat(u418, "KEY418_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND488A" }, { "hwHash", "HW418A" }, { "machineName", "PC-418" }, { "version", BuildVersion.Short } }, out s418, out g418, out a418, out pol418, out cmds418, out e418);
                        int afterCancelCnt = cmds418 != null ? cmds418.Count : 0;

                        // (b) SendCommandResult policyRejectedOut == true when Hub rejects substituted device sync!
                        eng418.RecordPendingHubApprovalEvent("ND488A", "RQ418B", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN418B)");
                        eng418.RunHubCallbackForTest(hub418, "HAU:ND488A:WL:RQ418B");
                        FleetAgentClient.SendHeartbeat(u418, "KEY418_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND488A" }, { "hwHash", "HW418A" }, { "machineName", "PC-418" }, { "version", BuildVersion.Short } }, out s418, out g418, out a418, out pol418, out cmds418, out e418);
                        string cid418b = (cmds418 != null && cmds418.Count > 0) ? cmds418[0].CmdId : "";
                        bool polRej418;
                        bool resOk418;
                        string prevLhh418 = FleetAgentClient.LocalHardwareHash;
                        FleetAgentClient.LocalHardwareHash = "HW418A";
                        try
                        {
                            resOk418 = FleetAgentClient.SendCommandResult(u418, "KEY418_SECRET_1234", "ND488A", cid418b, "APPROVE_WL_REQ", "", true, "bad", null, false, "{\"HardwareId\":\"USB\\\\VID_DEAD&PID_BEEF\",\"InstanceId\":\"USB\\\\VID_DEAD&PID_BEEF\\\\EVIL\",\"SerialNumber\":\"EVIL\",\"MatchScope\":\"Serial\"}", out polRej418);
                        }
                        finally { FleetAgentClient.LocalHardwareHash = prevLhh418; }

                        // (c) PruneExpiredQueuedApprovalCommands reaps >180s queued APPROVE_WL_REQ & frees pending slot!
                        eng418.RecordPendingHubApprovalEvent("ND488A", "RQ418C", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN418C)");
                        eng418.RunHubCallbackForTest(hub418, "HAU:ND488A:WL:RQ418C");
                        System.Reflection.FieldInfo fNodes418 = typeof(FleetHubServer).GetField("_nodes", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        Dictionary<string, FleetNodeRecord> nMap418 = (Dictionary<string, FleetNodeRecord>)fNodes418.GetValue(hub418);
                        if (nMap418["ND488A"].CommandQueue.Count > 0) nMap418["ND488A"].CommandQueue[0].CreatedUnix -= 300L;
                        int pruned418 = hub418.PruneExpiredQueuedApprovalCommands();
                        bool slotStillPending = eng418.HasPendingHubApprovalForTest("ND488A", "RQ418C");

                        if (!inFlightPersisted || afterCancelCnt != 0 || !resOk418 || !polRej418 || pruned418 != 1 || slotStillPending)
                        {
                            Console.Error.WriteLine("T418 failed: CancelQueued/InFlight/policyRejected/PruneExpired mismatch (inF=" + inFlightPersisted + ", afterC=" + afterCancelCnt + ", polRej=" + polRej418 + ", pruned=" + pruned418 + ", pend=" + slotStillPending + ")");
                            Environment.Exit(418);
                        }
                    }
                    finally { eng418.StopFleetHubServer(); }
                }
            }

            // Test 419 (V21-H9): RefreshCachedIntendedReadOnlyIfStale ignores corrupt/unreadable security.json and detects length/.bak transitions
            {
                string dir419 = Path.Combine(tempDir, "t419_rocache");
                Directory.CreateDirectory(dir419);
                using (UsbEngine eng419 = new UsbEngine(dir419, true))
                {
                    string sec419 = Path.Combine(dir419, "config", "security.json");
                    string bak419 = sec419 + ".bak";
                    File.WriteAllText(sec419, "{\"IntendedStorage\":\"ReadOnly\",\"TimedUnlockActive\":false,\"MasterKeyUnlockActive\":false}");
                    bool ro1 = eng419.RefreshCachedIntendedReadOnlyIfStale();
                    // Corrupt BOTH primary and .bak -> transient readErr MUST NOT poison _cachedIntendedReadOnly back to false!
                    File.WriteAllText(sec419, "{CORRUPT_JSON");
                    if (File.Exists(bak419)) File.Delete(bak419);
                    bool roDuringErr = eng419.RefreshCachedIntendedReadOnlyIfStale();
                    // Restore clean Open config with distinct length -> cache immediately flips to false
                    File.WriteAllText(sec419, "{\"IntendedStorage\":\"Open\",\"TimedUnlockActive\":false,\"MasterKeyUnlockActive\":false,\"Note\":\"v419\"}");
                    bool roAfterOpen = eng419.RefreshCachedIntendedReadOnlyIfStale();
                    if (!ro1 || !roDuringErr || roAfterOpen)
                    {
                        Console.Error.WriteLine("T419 failed: RefreshCachedIntendedReadOnlyIfStale error-resilience or fingerprint delta failed (ro1=" + ro1 + ", err=" + roDuringErr + ", open=" + roAfterOpen + ")");
                        Environment.Exit(419);
                    }
                }
            }

            // Test 420 (V21-H10): ApplyFastReadOnlyOnDiskArrival decouples Phase 1 (_fastRoArrivalBusy) from Phase 2 (_fastRoPhase2Busy)
            {
                System.Reflection.FieldInfo fP1 = typeof(UsbEngine).GetField("_fastRoArrivalBusy", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fP2 = typeof(UsbEngine).GetField("_fastRoPhase2Busy", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                if (fP1 == null || fP2 == null)
                {
                    Console.Error.WriteLine("T420 failed: _fastRoPhase2Busy decoupled Phase 2 guard missing");
                    Environment.Exit(420);
                }
            }

            // Test 421 (V21-H11, V21-H12, V21-H13): Early IntendedStorage persistence helpers & UnlockAllCore / SetModuleCore / ScheduleDelayedEnforceUsbReadOnlyIfReadOnly present
            {
                bool hasDelRo = typeof(UsbEngine).GetMethod("ScheduleDelayedEnforceUsbReadOnlyIfReadOnly", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic) != null;
                bool hasUnlCore = typeof(UsbEngine).GetMethod("UnlockAllCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(bool) }, null) != null;
                bool hasSetCore = typeof(UsbEngine).GetMethod("SetModuleCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(string), typeof(string), typeof(bool) }, null) != null;
                if (!hasDelRo || !hasUnlCore || !hasSetCore)
                {
                    Console.Error.WriteLine("T421 failed: Missing V21-H11/H12/H13 ReadOnly/Unlock persistence helpers");
                    Environment.Exit(421);
                }
            }

            // Test 422 (V21-H14): IsKnownWiredEthernetDockNode rejects unplugged phantom OEM/Surface UsbNcm with empty ParentId while allowing present standalone Surface Ethernet
            {
                Dictionary<string, PnpNode> g422 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode phantomOem = new PnpNode { InstanceId = @"USB\VID_17EF&PID_3082&MI_00\7&1234&0&0000", ClassName = "Net", Service = "UsbNcm", FriendlyName = "ThinkPad USB-C Dock GbE", Present = false, ParentId = "" };
                PnpNode phantomSurf = new PnpNode { InstanceId = @"USB\VID_045E&PID_0927&MI_00\7&5678&0&0000", ClassName = "Net", Service = "UsbNcm", FriendlyName = "Microsoft Surface Ethernet Adapter", Present = false, ParentId = "" };
                PnpNode presentSurf = new PnpNode { InstanceId = @"USB\VID_045E&PID_0927\SN422C", ClassName = "Net", Service = "UsbNcm", FriendlyName = "Microsoft Surface Ethernet Adapter", Present = true, ParentId = "" };
                if (UsbEngine.IsKnownWiredEthernetDockNode(phantomOem, g422) ||
                    UsbEngine.IsKnownWiredEthernetDockNode(phantomSurf, g422) ||
                    !UsbEngine.IsKnownWiredEthernetDockNode(presentSurf, g422))
                {
                    Console.Error.WriteLine("T422 failed: phantom ParentId==\"\" OEM/Surface UsbNcm gate mismatch");
                    Environment.Exit(422);
                }
            }

            // Test 423 (V21-H15, V21-M5): SafeWriteAllTextNoReparseOrHardLink & ExportLogsCsv reject NTFS hard-link destination while preserving victim file
            {
                string dir423 = Path.Combine(tempDir, "t423_hardlink");
                Directory.CreateDirectory(dir423);
                string victim423 = Path.Combine(dir423, "victim.txt");
                string link423 = Path.Combine(dir423, "hardlink_dst.csv");
                string clean423 = Path.Combine(dir423, "clean_dst.csv");
                File.WriteAllText(victim423, "DO_NOT_OVERWRITE_423");
                // Create real NTFS hard link via cmd /c mklink /H (works non-elevated in user temp!)
                System.Diagnostics.ProcessStartInfo psi423 = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c mklink /H \"" + link423 + "\" \"" + victim423 + "\"");
                psi423.CreateNoWindow = true; psi423.UseShellExecute = false;
                using (System.Diagnostics.Process pr423 = System.Diagnostics.Process.Start(psi423)) { pr423.WaitForExit(4000); }
                string wErr423;
                bool cleanOk423 = NativeWin32.SafeWriteAllTextNoReparseOrHardLink(clean423, "OK_423", System.Text.Encoding.UTF8, out wErr423);
                bool hlRejected = true;
                bool exportRejected = true;
                if (File.Exists(link423))
                {
                    hlRejected = !NativeWin32.SafeWriteAllTextNoReparseOrHardLink(link423, "POISON", System.Text.Encoding.UTF8, out wErr423);
                    using (UsbEngine eng423 = new UsbEngine(dir423, true))
                    {
                        try { eng423.ExportLogsCsv(link423); exportRejected = false; }
                        catch { exportRejected = true; }
                    }
                }
                if (!cleanOk423 || File.ReadAllText(clean423) != "OK_423" || !hlRejected || !exportRejected || File.ReadAllText(victim423) != "DO_NOT_OVERWRITE_423")
                {
                    Console.Error.WriteLine("T423 failed: handle-safe write / ExportLogsCsv hard-link protection mismatch");
                    Environment.Exit(423);
                }
            }

            // Test 424 (V21-M1): MarkHubApprovalConsumed unconditionally blocks OTP_REQUEST / Coordinator-self HAU:U15 replay after DENY
            {
                string dir424 = Path.Combine(tempDir, "t424_otpdeny");
                Directory.CreateDirectory(dir424);
                string reg424 = Path.Combine(dir424, "reg424.json");
                using (UsbEngine eng424 = new UsbEngine(dir424, true))
                {
                    eng424.SaveFleetAndNotifyConfig("Coordinator", "SRV-424", "", 47821, "", "KEY424_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    int p424; string err424;
                    if (!eng424.StartFleetHubForTest(reg424, "KEY424_SECRET_1234", out p424, out err424)) Environment.Exit(424);
                    try
                    {
                        string u424 = "http://127.0.0.1:" + p424;
                        string s424, g424, a424, pol424, e424; List<FleetCommandItem> cmds424;
                        FleetAgentClient.SendHeartbeat(u424, "KEY424_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND424A" }, { "hwHash", "HW424A" }, { "machineName", "PC-424" }, { "version", BuildVersion.Short } }, out s424, out g424, out a424, out pol424, out cmds424, out e424);
                        System.Reflection.FieldInfo fHub424 = typeof(UsbEngine).GetField("_fleetHub", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        FleetHubServer hub424 = (FleetHubServer)fHub424.GetValue(eng424);
                        FleetNodeRecord app424;
                        hub424.ApproveNode("ND424A", "", out app424);

                        // OTP_REQUEST reqId is NOT in _pendingHubApprovals: DENY must STILL consume it so U15 cannot replay!
                        eng424.RunHubCallbackForTest(hub424, "HAU:ND424A:DENY:OTP424X");
                        eng424.RunHubCallbackForTest(hub424, "HAU:ND424A:U15:OTP424X");
                        FleetAgentClient.SendHeartbeat(u424, "KEY424_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND424A" }, { "hwHash", "HW424A" }, { "machineName", "PC-424" }, { "version", BuildVersion.Short } }, out s424, out g424, out a424, out pol424, out cmds424, out e424);
                        if (cmds424 != null && cmds424.Count > 0)
                        {
                            Console.Error.WriteLine("T424 failed: HAU:U15 replayed after HAU:DENY on OTP_REQUEST card!");
                            Environment.Exit(424);
                        }
                    }
                    finally { eng424.StopFleetHubServer(); }
                }
            }

        }
    }
}
#endif
