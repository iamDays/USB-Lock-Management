// Tests/SelfTestSuite.cs - Automated 465-test self-verification suite (compiled only with /define:SELF_TEST)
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
        private static int RunSelfTestSuite(UsbEngine engine)
        {
            // Isolate mock-node Fleet tests from the host PC's live hardware fingerprint
            FleetAgentClient.LocalHardwareHash = string.Empty;

            Stopwatch sw = Stopwatch.StartNew();
            DashboardState st = engine.GetDashboardData();
            long scanMs = sw.ElapsedMilliseconds;
            MainWindow testWin = new MainWindow(engine, st, true);
            long totalMs = sw.ElapsedMilliseconds;

            if (testWin.Title != "USB Lock Management" || !st.Version.StartsWith("v") || st.Drivers.Count == 0)
            {
                Environment.Exit(2);
            }

            string tempDir = Path.Combine(Path.GetTempPath(), "usblock_v3_ut_" + Guid.NewGuid().ToString("N"));
            EventHandler tempCleanupHandler = delegate { try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { } };
            AppDomain.CurrentDomain.ProcessExit += tempCleanupHandler;
            try
            {
                Directory.CreateDirectory(tempDir);
                using (UsbEngine iso = new UsbEngine(tempDir, true))
                {
                    // Also verify 200-log cap!
                    for (int i = 0; i < 215; i++)
                    {
                        iso.WriteLog("TEST", "Baris " + i);
                    }
                    DashboardState dst = iso.GetDashboardData();
                    if (dst.LogEntries.Count != 200)
                    {
                        Console.Error.WriteLine("SELFTEST FAIL: Expected 200 logs, got " + dst.LogEntries.Count);
                        Environment.Exit(12);
                    }

                    string rec = iso.SavePinWithRecovery("2580");
                    if (string.IsNullOrEmpty(rec) || rec.Length != 14 || !iso.IsPinRequired() || !iso.HasRecoveryKey()) Environment.Exit(5);
                    if (!iso.VerifyStartupPin("2580", 1)) Environment.Exit(6);
                    string cfgOut = Path.Combine(tempDir, "test.usblock");
                    iso.ExportConfigFile(cfgOut, "SelfTestPass#7");
                    if (!File.Exists(cfgOut) || !File.ReadAllText(cfgOut).StartsWith("DPUL3:P3:")) Environment.Exit(7);
                    string csvOut = Path.Combine(tempDir, "logs.csv");
                    if (iso.ExportLogsCsv(csvOut) < 1) Environment.Exit(8);
                    if (iso.ResetPinWithRecoveryKey("WRONG-CODE-9999")) Environment.Exit(9);
                    if (!iso.ResetPinWithRecoveryKey(rec.ToLowerInvariant().Replace("-", " "))) Environment.Exit(10);
                    if (iso.IsPinRequired()) Environment.Exit(11);

                    // Verify Feature 1 & 3: USB Serial Extraction + Strict Serial Whitelist vs Same-Model Rejection + Expiry
                    string sn1 = UsbEngine.ExtractUsbSerialToken(@"USB\VID_0781&PID_5581\4C53000123051811");
                    string snPort = UsbEngine.ExtractUsbSerialToken(@"USB\VID_046D&PID_C52B\6&1A2B3C4D&0&2");
                    if (sn1 != "4C53000123051811" || !string.IsNullOrEmpty(snPort)) Environment.Exit(13);

                    Dictionary<string, object> strictEntry = new Dictionary<string, object>();
                    strictEntry["MatchScope"] = "Serial";
                    strictEntry["HardwareId"] = @"USB\VID_0781&PID_5581";
                    strictEntry["InstanceId"] = @"USB\VID_0781&PID_5581\4C53000123051811";
                    strictEntry["SerialNumber"] = "4C53000123051811";
                    strictEntry["ExpiresAtTicks"] = "0";

                    List<string> officeDriveChain = new List<string> { @"USBSTOR\DISK&VEN_SANDISK\4C53000123051811&0", @"USB\VID_0781&PID_5581\4C53000123051811" };
                    List<string> personalSameModelChain = new List<string> { @"USBSTOR\DISK&VEN_SANDISK\9999888877776666&0", @"USB\VID_0781&PID_5581\9999888877776666" };
                    if (!UsbEngine.DoesWhitelistEntryMatchChain(officeDriveChain, strictEntry)) Environment.Exit(14);
                    if (UsbEngine.DoesWhitelistEntryMatchChain(personalSameModelChain, strictEntry)) Environment.Exit(15);

                    strictEntry["ExpiresAtTicks"] = DateTime.UtcNow.AddMinutes(-5).Ticks.ToString();
                    if (UsbEngine.DoesWhitelistEntryMatchChain(officeDriveChain, strictEntry)) Environment.Exit(16);

                    // Verify Feature 2: Auto-Schedule Slot Evaluation
                    iso.SaveScheduleConfig(true, "1,2,3,4,5", "08:00", "17:00", "Safe", "Full");
                    Dictionary<string, object> scMap = new Dictionary<string, object>();
                    scMap["ScheduleDays"] = "1,2,3,4,5";
                    scMap["ScheduleStart"] = "08:00";
                    scMap["ScheduleEnd"] = "17:00";
                    scMap["ScheduleInsideMode"] = "Safe";
                    scMap["ScheduleOutsideMode"] = "Full";
                    string mWork, mNight, mSun;
                    string slWork = UsbEngine.EvaluateScheduleSlot(scMap, new DateTime(2026, 11, 18, 10, 30, 0), out mWork); // Wednesday 10:30
                    string slNight = UsbEngine.EvaluateScheduleSlot(scMap, new DateTime(2026, 11, 18, 19, 15, 0), out mNight); // Wednesday 19:15
                    string slSun = UsbEngine.EvaluateScheduleSlot(scMap, new DateTime(2026, 11, 22, 10, 30, 0), out mSun); // Sunday 10:30
                    if (slWork != "IN" || mWork != "Safe" || slNight != "OUT" || mNight != "Full" || slSun != "OUT" || mSun != "Full") Environment.Exit(17);

                    // Verify Feature 4: USB File Audit filtering & recording
                    if (!UsbFileAuditor.ShouldAuditPathForTest(@"E:\Tugas\Soal_Ujian.docx")) Environment.Exit(18);
                    if (UsbFileAuditor.ShouldAuditPathForTest(@"E:\$RECYCLE.BIN\S-1-5\desktop.ini")) Environment.Exit(19);
                    if (UsbFileAuditor.ShouldAuditPathForTest(@"E:\Tugas\~$Soal_Ujian.docx")) Environment.Exit(20);
                    iso.SetFileAuditEnabled(true);
                    iso.RecordFileAudit("FILE_ADD", @"[E: FLASH] Dibuat/disalin: Soal_Ujian.docx");
                    DashboardState dstAfterAudit = iso.GetDashboardData();
                    if (dstAfterAudit.LogEntries.Count == 0 || dstAfterAudit.LogEntries[0].Badge != "FILE+") Environment.Exit(21);

                    // Verify v3.0.10 Feature 1: USB Malware / Shortcut Worm Shield + Hidden Folder Restoration
                    if (!UsbEngine.IsDangerousUsbMalwareFile(@"E:\autorun.inf", true)) Environment.Exit(22);
                    if (!UsbEngine.IsDangerousUsbMalwareFile(@"E:\Data_Penting.lnk", true)) Environment.Exit(23);
                    if (!UsbEngine.IsDangerousUsbMalwareFile(@"E:\Folder\Soal_Ujian.pdf.exe", false)) Environment.Exit(24);
                    if (UsbEngine.IsDangerousUsbMalwareFile(@"E:\Folder\Soal_Ujian.pdf", false)) Environment.Exit(25);

                    string fakeUsbRoot = Path.Combine(tempDir, "fake_usb_drive");
                    Directory.CreateDirectory(fakeUsbRoot);
                    string hiddenUserDir = Path.Combine(fakeUsbRoot, "Tugas_Siswa");
                    Directory.CreateDirectory(hiddenUserDir);
                    new DirectoryInfo(hiddenUserDir).Attributes |= FileAttributes.Hidden;
                    File.WriteAllText(Path.Combine(fakeUsbRoot, "autorun.inf"), "[autorun]\r\nopen=worm.vbs");
                    File.WriteAllText(Path.Combine(fakeUsbRoot, "Tugas_Siswa.lnk"), "FAKE_LNK_WORM");
                    File.WriteAllText(Path.Combine(fakeUsbRoot, "Dokumen_Aman.pdf"), "SAFE_PDF");
                    int qCount = iso.ScanAndCleanUsbRoot(fakeUsbRoot, "E: TESTUSB");
                    if (qCount != 2 || File.Exists(Path.Combine(fakeUsbRoot, "autorun.inf")) || !File.Exists(Path.Combine(fakeUsbRoot, "Dokumen_Aman.pdf"))) Environment.Exit(26);
                    if ((new DirectoryInfo(hiddenUserDir).Attributes & FileAttributes.Hidden) != 0) Environment.Exit(27);

                    // Verify v3.0.10 Feature 2: Anti-BadUSB Burst Classifier
                    int[] humanFast = new int[] { 55, 62, 48, 70, 58, 65, 52, 60, 55, 64, 59 };
                    int[] duckyBurst = new int[] { 6, 5, 7, 5, 6, 5, 6, 7, 5, 6, 5, 6 };
                    if (BadUsbGuard.EvaluateBurstForTest(humanFast, true)) Environment.Exit(28);
                    if (!BadUsbGuard.EvaluateBurstForTest(duckyBurst, true)) Environment.Exit(29);

                    // Verify v3.0.10 Feature 3: Offline Emergency OTP Challenge, Generation & Replay Prevention
                    string chCode = iso.GetCurrentOtpChallenge();
                    string otpCode = iso.GenerateAdminOtpForChallenge(chCode);
                    if (string.IsNullOrEmpty(chCode) || string.IsNullOrEmpty(otpCode) || otpCode.Length != 7) Environment.Exit(30);
                    if (iso.VerifyAndConsumeEmergencyOtp("000-000", 15)) Environment.Exit(31);
                    if (!iso.VerifyAndConsumeEmergencyOtp(otpCode, 15)) Environment.Exit(32);
                    // Replay of exact same OTP must be rejected!
                    if (iso.VerifyAndConsumeEmergencyOtp(otpCode, 15)) Environment.Exit(33);

                    // Verify Extended System Lock Flags & .usblock Export/Import (OTP Secret + System Locks)
                    iso.SetSystemLockOptions(true, false, true, true, true);
                    string masterPolicyPath = Path.Combine(tempDir, "master_lab.usblock");
                    iso.ExportConfigFile(masterPolicyPath, "MasterLab#36");

                    string clientDir = Path.Combine(tempDir, "client_pc");
                    Directory.CreateDirectory(clientDir);
                    using (UsbEngine clientEng = new UsbEngine(clientDir, true))
                    {
                        clientEng.ImportConfigFile(masterPolicyPath, "MasterLab#36");
                        DashboardState cst = clientEng.GetDashboardData();
                        if (!cst.LockTerminal || !cst.LockDiskPart || !cst.LockRegedit) Environment.Exit(35);
                        string clientCh = clientEng.GetCurrentOtpChallenge();
                        if (clientEng.GenerateAdminOtpForChallenge(clientCh) != iso.GenerateAdminOtpForChallenge(clientCh)) Environment.Exit(36);
                    }

                    // Verify v3.0.10 Feature 6: Desktop Intrusion Capture Helper
                    string capDirTest = Path.Combine(tempDir, "logs");
                    Directory.CreateDirectory(capDirTest);
                    string shotFile = IntrusionCaptureHelper.CaptureDesktopPngForTest(capDirTest, "UNIT_TEST");
                    if (string.IsNullOrEmpty(shotFile) || !File.Exists(shotFile)) Environment.Exit(37);

                    // Verify v3.1.0 Feature 1: Two-Way Telegram Command Parser & Per-PC Targeting
                    string tgCmd;
                    int tgMins;
                    bool tgOther;
                    if (!UsbEngine.ParseTelegramRemoteCommand("/unlock15@DaysUsbBot", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "TIMED_UNLOCK" || tgMins != 15) Environment.Exit(38);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/unlock 30 LAB-01", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "TIMED_UNLOCK" || tgMins != 30) Environment.Exit(39);
                    if (UsbEngine.ParseTelegramRemoteCommand("/lock LAB-02", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || !tgOther) Environment.Exit(40);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/screen VCFK", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "SCREENSHOT") Environment.Exit(41);

                    // Verify v3.1.0 Feature 2: Idle & Win+L Auto-Lock
                    iso.SaveIdleLockConfig(true, 10, "Safe");
                    if (!iso.TriggerAutoIdleOrSessionLock("Unit Test Win+L")) Environment.Exit(42);
                    // Second consecutive trigger when already in Safe mode should be no-op
                    if (iso.TriggerAutoIdleOrSessionLock("Unit Test Repeat")) Environment.Exit(43);

                    // Verify v3.1.0 Feature 4: Quarantine Manager (Index, Restore & Delete)
                    DashboardState qState = iso.GetDashboardData();
                    if (qState.QuarantineItems.Count < 2) Environment.Exit(44);
                    string restoredPath = Path.Combine(tempDir, "restored_item.bin");
                    string restErr;
                    if (!iso.RestoreQuarantineItem(qState.QuarantineItems[0].QuarantineFileName, restoredPath, out restErr) || !File.Exists(restoredPath)) Environment.Exit(45);
                    iso.ClearAllQuarantine();
                    if (iso.GetDashboardData().QuarantineItems.Count != 0) Environment.Exit(46);

                    // Verify v3.1.0 Feature 5 & 6: USB Forensic Device History + CSV Export + Install Path Helper
                    iso.ClearUsbHistory();
                    iso.RecordUsbHistoryEventForTest("SanDisk Extreme", "DiskDrive", @"USB\VID_0781&PID_5581", "AA11BB22CC33", "Whitelist");
                    iso.RecordUsbHistoryEventForTest("SanDisk Extreme", "DiskDrive", @"USB\VID_0781&PID_5581", "AA11BB22CC33", "Ditolak");
                    DashboardState hState = iso.GetDashboardData();
                    UsbHistoryItem foundSanDisk = null;
                    foreach (UsbHistoryItem it in hState.UsbHistory)
                    {
                        if (it.SerialNumber == "AA11BB22CC33") { foundSanDisk = it; break; }
                    }
                    if (foundSanDisk == null || foundSanDisk.PlugCount != 2 || foundSanDisk.LastStatus != "Ditolak") Environment.Exit(47);
                    string histCsv = Path.Combine(tempDir, "usb_history.csv");
                    if (iso.ExportUsbHistoryCsv(histCsv) < 1 || !File.Exists(histCsv)) Environment.Exit(48);
                    if (string.IsNullOrEmpty(UsbEngine.GetSystemInstalledExePath())) Environment.Exit(49);

                    // Verify v3.1.1 Telegram Bot Token Normalization, @Username Resolution & Sender Authorization
                    if (UsbEngine.NormalizeTelegramBotToken("https://api.telegram.org/bot123456:AAH-xyz/getMe") != "123456:AAH-xyz") Environment.Exit(50);
                    if (UsbEngine.NormalizeTelegramBotToken("bot98765:ZZZ") != "98765:ZZZ") Environment.Exit(50);
                    if (!UsbEngine.IsNumericTelegramChatId("612345678") || !UsbEngine.IsNumericTelegramChatId("-100987654321") || UsbEngine.IsNumericTelegramChatId("@aim_Days")) Environment.Exit(51);
                    if (UsbEngine.ExtractTelegramUsernameClean("@aim_Days") != "aim_Days" || UsbEngine.ExtractTelegramUsernameClean("https://t.me/aim_Days/") != "aim_Days") Environment.Exit(51);
                    bool viaUserMatch;
                    if (!UsbEngine.IsAuthorizedTelegramSender("@aim_Days", "612345678", "aim_Days", "aim_Days", out viaUserMatch) || !viaUserMatch) Environment.Exit(52);
                    if (UsbEngine.IsAuthorizedTelegramSender("@aim_Days", "999999999", "other_person", "other_person", out viaUserMatch)) Environment.Exit(52);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/id", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "CHAT_ID") Environment.Exit(53);

                    // Verify v3.1.2 Feature 1: Telegram Inline Button Markup & Callback Approval -> Whitelist
                    string blkMarkup = UsbEngine.BuildBlockedUsbInlineMarkup("VCFK", "A7F3C2");
                    if (blkMarkup.IndexOf("WL:VCFK:A7F3C2", StringComparison.Ordinal) < 0 || blkMarkup.IndexOf("U15:VCFK:A7F3C2", StringComparison.Ordinal) < 0) Environment.Exit(54);
                    string cbAct, cbReq;
                    bool cbOther;
                    if (!UsbEngine.ParseTelegramCallbackData("WL:VCFK:A7F3C2", "VCFK", out cbAct, out cbReq, out cbOther) || cbAct != "WL" || cbReq != "A7F3C2") Environment.Exit(54);
                    if (UsbEngine.ParseTelegramCallbackData("WL:OTHR:A7F3C2", "VCFK", out cbAct, out cbReq, out cbOther) || !cbOther) Environment.Exit(54);

                    string testReqId = iso.RegisterPendingUsbApprovalForTest(
                        @"USBSTOR\DISK&VEN_KINGSTON\ABCD998877&0",
                        @"USB\VID_0951&PID_1666\ABCD998877",
                        @"USB\VID_0951&PID_1666",
                        "ABCD998877",
                        "Kingston DataTraveler");
                    string approvedLbl;
                    if (!iso.ApproveWhitelistFromCallback(testReqId, out approvedLbl) || approvedLbl.IndexOf("ABCD998877", StringComparison.Ordinal) < 0) Environment.Exit(55);
                    if (iso.GetDashboardData().Whitelist.Count < 1) Environment.Exit(55);

                    // Verify v3.1.2 Feature 4: Anti-Brute-Force PIN Cooldown + Webcam Capture + /cam Command
                    if (UsbEngine.CalculatePinLockoutSeconds(2) != 0 || UsbEngine.CalculatePinLockoutSeconds(3) != 30 ||
                        UsbEngine.CalculatePinLockoutSeconds(6) != 60 || UsbEngine.CalculatePinLockoutSeconds(9) != 120) Environment.Exit(56);
                    string recPin2 = iso.SavePinWithRecovery("9182");
                    int lSec, rTry;
                    if (iso.VerifyPinAttempt("0000", out lSec, out rTry) || lSec != 0 || rTry != 2) Environment.Exit(56);
                    if (iso.VerifyPinAttempt("1111", out lSec, out rTry) || lSec != 0 || rTry != 1) Environment.Exit(56);
                    if (iso.VerifyPinAttempt("2222", out lSec, out rTry) || lSec != 30 || iso.GetPinLockoutRemainingSeconds() <= 0) Environment.Exit(56);
                    // Even the right PIN must be rejected while cooldown is active; Recovery Key clears lockout!
                    if (iso.VerifyPinAttempt("9182", out lSec, out rTry)) Environment.Exit(56);
                    if (!iso.ResetPinWithRecoveryKey(recPin2) || iso.GetPinLockoutRemainingSeconds() != 0) Environment.Exit(56);

                    string camTestFile = IntrusionCaptureHelper.CaptureWebcamPngForTest(capDirTest, "UNIT_CAM");
                    if (string.IsNullOrEmpty(camTestFile) || !File.Exists(camTestFile)) Environment.Exit(57);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/cam", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "WEBCAM") Environment.Exit(58);

                    // Verify v3.1.2 Feature 5: Anti-Unplug Peripheral Watchdog Evaluation
                    List<Dictionary<string, object>> mockBase = new List<Dictionary<string, object>>();
                    Dictionary<string, object> pMouse = new Dictionary<string, object>();
                    pMouse["InstanceId"] = @"USB\VID_046D&PID_C077\5&112233&0&1";
                    pMouse["Category"] = "Mouse";
                    pMouse["FriendlyName"] = "Logitech Optical Mouse";
                    mockBase.Add(pMouse);
                    HashSet<string> mockPresent = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"USB\VID_046D&PID_C077\5&112233&0&1" };
                    if (UsbEngine.EvaluateMissingPeripherals(mockBase, mockPresent).Count != 0) Environment.Exit(59);
                    mockPresent.Clear();
                    List<string> missingPeriphs = UsbEngine.EvaluateMissingPeripherals(mockBase, mockPresent);
                    if (missingPeriphs.Count != 1 || missingPeriphs[0].IndexOf("Logitech Optical Mouse", StringComparison.Ordinal) < 0) Environment.Exit(59);

                    // Verify v3.1.3 Interactive Multi-View Telegram Panel, HTML Escaping & Extended Callbacks
                    if (UsbEngine.EscapeTelegramHtml(@"USB\VID_0781&PID_5581 <Test>") != @"USB\VID_0781&amp;PID_5581 &lt;Test&gt;") Environment.Exit(60);
                    string h4A = UsbEngine.ComputeShortHash4(@"USB\VID_0781&PID_5581\4C530001");
                    string h4B = UsbEngine.ComputeShortHash4(@"usb\vid_0781&pid_5581\4c530001");
                    if (string.IsNullOrEmpty(h4A) || h4A.Length != 4 || h4A != h4B) Environment.Exit(60);

                    string[] panelViews = new string[] { "HOME", "MODS", "SYS", "USB", "WL", "LOGS", "OTP" };
                    System.Text.RegularExpressions.Regex rxCb = new System.Text.RegularExpressions.Regex("\"callback_data\":\"([^\"]+)\"");
                    for (int pv = 0; pv < panelViews.Length; pv++)
                    {
                        string pHtml, pMarkup;
                        iso.BuildTelegramInteractivePanel(panelViews[pv], out pHtml, out pMarkup);
                        if (string.IsNullOrEmpty(pHtml) || pHtml.IndexOf("<b>", StringComparison.Ordinal) < 0) Environment.Exit(61);
                        if (string.IsNullOrEmpty(pMarkup) || pMarkup.IndexOf("inline_keyboard", StringComparison.Ordinal) < 0) Environment.Exit(61);
                        System.Text.RegularExpressions.MatchCollection mList = rxCb.Matches(pMarkup);
                        if (mList.Count < 2) Environment.Exit(61);
                        foreach (System.Text.RegularExpressions.Match m in mList)
                        {
                            if (System.Text.Encoding.UTF8.GetByteCount(m.Groups[1].Value) > 64) Environment.Exit(61);
                        }
                    }

                    if (!UsbEngine.ParseTelegramRemoteCommand("/panel", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "PANEL_HOME") Environment.Exit(62);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/log", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "PANEL_LOGS") Environment.Exit(62);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/sys", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "PANEL_SYS") Environment.Exit(62);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/otp", "LAB-01", "VCFK", out tgCmd, out tgMins, out tgOther) || tgCmd != "PANEL_OTP") Environment.Exit(62);

                    string cbSub1, cbSub2;
                    if (!UsbEngine.ParseTelegramCallbackData("UW:VCFK:A:9F2B", "VCFK", out cbAct, out cbSub1, out cbSub2, out cbOther) ||
                        cbAct != "UW" || cbSub1 != "A" || cbSub2 != "9F2B") Environment.Exit(63);
                    if (!UsbEngine.ParseTelegramCallbackData("SY:VCFK:MAL", "VCFK", out cbAct, out cbSub1, out cbSub2, out cbOther) ||
                        cbAct != "SY" || cbSub1 != "MAL") Environment.Exit(63);

                    // Verifikasi normalisasi stride positif (top-down) dan negatif (bottom-up + padding) untuk frame Media Foundation
                    byte[] mockBgra = new byte[2 * 12]; // 2x2 pixel, stride 12 (8 byte data + 4 byte padding per baris)
                    mockBgra[0] = 0x11; mockBgra[1] = 0x22; mockBgra[2] = 0x33; mockBgra[3] = 0x00;
                    mockBgra[12] = 0xAA; mockBgra[13] = 0xBB; mockBgra[14] = 0xCC; mockBgra[15] = 0x00;
                    byte[] tdNorm = NativeMediaFoundation.NormalizeBgraFrameToTopDown(mockBgra, 2, 2, 12);
                    byte[] buNorm = NativeMediaFoundation.NormalizeBgraFrameToTopDown(mockBgra, 2, 2, -12);
                    if (tdNorm == null || tdNorm.Length != 16 || tdNorm[0] != 0x11 || tdNorm[8] != 0xAA) Environment.Exit(64);
                    if (buNorm == null || buNorm.Length != 16 || buNorm[0] != 0xAA || buNorm[8] != 0x11) Environment.Exit(64);

                    // Verifikasi v3.1.5 Poin 2: Multi-PC Fleet (/pc), targeting grup/ruangan, dan /pesan layar
                    if (UsbEngine.NormalizePcGroupName(" lab 1 / lantai 2 ") != "LAB-1-LANTAI-2") Environment.Exit(65);
                    string tgPayload;
                    if (!UsbEngine.ParseTelegramRemoteCommand("/pc", "PC-01", "VCFK", "LAB-1", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "FLEET_PING") Environment.Exit(65);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/ketat LAB-1", "PC-01", "VCFK", "LAB-1", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "LOCK_FULL") Environment.Exit(65);
                    if (UsbEngine.ParseTelegramRemoteCommand("/ketat KASIR", "PC-01", "VCFK", "LAB-1", out tgCmd, out tgMins, out tgPayload, out tgOther) || !tgOther) Environment.Exit(65);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/pesan @LAB-1 Jangan cabut mouse", "PC-01", "VCFK", "LAB-1", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "SCREEN_MSG" || tgPayload != "Jangan cabut mouse") Environment.Exit(65);
                    if (UsbEngine.ParseTelegramRemoteCommand("/pesan @KASIR Halo kasir", "PC-01", "VCFK", "LAB-1", out tgCmd, out tgMins, out tgPayload, out tgOther) || !tgOther) Environment.Exit(65);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/pesan Halo semua ruangan", "PC-01", "VCFK", "LAB-1", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "SCREEN_MSG" || tgPayload != "Halo semua ruangan") Environment.Exit(65);
                    iso.SaveNotificationConfig(false, true, true, true, false, "LAB-1", "", "", "");
                    string fleetHtml, fleetMarkup;
                    iso.BuildTelegramFleetCard(out fleetHtml, out fleetMarkup);
                    if (string.IsNullOrEmpty(fleetHtml) || fleetHtml.IndexOf("LAB-1", StringComparison.Ordinal) < 0 || string.IsNullOrEmpty(fleetMarkup)) Environment.Exit(65);
                    foreach (System.Text.RegularExpressions.Match fm in rxCb.Matches(fleetMarkup))
                    {
                        if (System.Text.Encoding.UTF8.GetByteCount(fm.Groups[1].Value) > 64) Environment.Exit(65);
                    }

                    // Verifikasi v3.1.5 Poin 4: Blacklist Permanen (Serial vs Model, override Whitelist, callback & .usblock export/import)
                    Dictionary<string, object> blEntrySer = new Dictionary<string, object>();
                    blEntrySer["MatchScope"] = "Serial";
                    blEntrySer["HardwareId"] = @"USB\VID_0951&PID_1666";
                    blEntrySer["InstanceId"] = @"USB\VID_0951&PID_1666\BADSERIAL99";
                    blEntrySer["SerialNumber"] = "BADSERIAL99";
                    List<string> badChain = new List<string> { @"USBSTOR\DISK&VEN_KINGSTON\BADSERIAL99&0", @"USB\VID_0951&PID_1666\BADSERIAL99" };
                    List<string> goodSameModelChain = new List<string> { @"USBSTOR\DISK&VEN_KINGSTON\GOODSERIAL01&0", @"USB\VID_0951&PID_1666\GOODSERIAL01" };
                    if (!UsbEngine.DoesBlacklistEntryMatchChain(badChain, blEntrySer)) Environment.Exit(66);
                    if (UsbEngine.DoesBlacklistEntryMatchChain(goodSameModelChain, blEntrySer)) Environment.Exit(66);
                    blEntrySer["MatchScope"] = "Model";
                    if (!UsbEngine.DoesBlacklistEntryMatchChain(goodSameModelChain, blEntrySer)) Environment.Exit(66);

                    string blReqId = iso.RegisterPendingUsbApprovalForTest(
                        @"USBSTOR\DISK&VEN_KINGSTON\BADSERIAL99&0",
                        @"USB\VID_0951&PID_1666\BADSERIAL99",
                        @"USB\VID_0951&PID_1666",
                        "BADSERIAL99",
                        "Kingston Rogue");
                    string blApprovedLbl;
                    if (!iso.ApproveBlacklistFromCallback(blReqId, out blApprovedLbl) || blApprovedLbl.IndexOf("BADSERIAL99", StringComparison.Ordinal) < 0) Environment.Exit(66);
                    if (iso.GetDashboardData().Blacklist.Count < 1) Environment.Exit(66);

                    string blExportFile = Path.Combine(tempDir, "bl_policy.usblock");
                    iso.ExportConfigFile(blExportFile);
                    string blClientDir = Path.Combine(tempDir, "bl_client");
                    Directory.CreateDirectory(blClientDir);
                    using (UsbEngine blClient = new UsbEngine(blClientDir, true))
                    {
                        blClient.ImportConfigFile(blExportFile);
                        DashboardState blSt = blClient.GetDashboardData();
                        if (blSt.Blacklist.Count < 1 || blSt.PcGroupName != "LAB-1") Environment.Exit(66);
                        if (!blClient.RemoveBlacklist(@"USB\VID_0951&PID_1666\BADSERIAL99")) Environment.Exit(66);
                        if (blClient.GetDashboardData().Blacklist.Count != 0) Environment.Exit(66);
                    }

                    // Verifikasi v3.1.5 Poin 5: Watchdog Auto-Guard Task XML & Deteksi Boot / Safe Mode
                    string guardXml = UsbEngine.BuildGuardTaskXml(@"C:\Program Files\USB Lock Management\USB Lock Management.exe");
                    if (guardXml.IndexOf("<RestartOnFailure>", StringComparison.Ordinal) < 0 ||
                        guardXml.IndexOf("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", StringComparison.Ordinal) < 0 ||
                        guardXml.IndexOf("<BootTrigger>", StringComparison.Ordinal) < 0 ||
                        guardXml.IndexOf("<LogonTrigger>", StringComparison.Ordinal) < 0) Environment.Exit(67);
                    bool testSafeMode;
                    string bootLbl = UsbEngine.GetWindowsBootMode(out testSafeMode);
                    string bootSig = UsbEngine.GetCurrentBootSignature();
                    if (string.IsNullOrEmpty(bootLbl) || string.IsNullOrEmpty(bootSig)) Environment.Exit(67);

                    // Verifikasi v3.1.5 Telegram Panel BL view, /bl command & callback BL / UB
                    string blHtml, blMarkup;
                    iso.BuildTelegramInteractivePanel("BL", out blHtml, out blMarkup);
                    if (string.IsNullOrEmpty(blHtml) || blHtml.IndexOf("Daftar Blacklist", StringComparison.Ordinal) < 0 || string.IsNullOrEmpty(blMarkup)) Environment.Exit(68);
                    foreach (System.Text.RegularExpressions.Match bm in rxCb.Matches(blMarkup))
                    {
                        if (System.Text.Encoding.UTF8.GetByteCount(bm.Groups[1].Value) > 64) Environment.Exit(68);
                    }
                    if (!UsbEngine.ParseTelegramRemoteCommand("/bl", "PC-01", "VCFK", "LAB-1", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "PANEL_BL") Environment.Exit(68);
                    if (!UsbEngine.ParseTelegramCallbackData("BL:VCFK:A7F3C2", "VCFK", out cbAct, out cbSub1, out cbSub2, out cbOther) || cbAct != "BL" || cbSub1 != "A7F3C2") Environment.Exit(68);
                    if (!UsbEngine.ParseTelegramCallbackData("UW:VCFK:UB:9F2B", "VCFK", out cbAct, out cbSub1, out cbSub2, out cbOther) || cbAct != "UW" || cbSub1 != "UB" || cbSub2 != "9F2B") Environment.Exit(68);
                    string vBlkMarkup = UsbEngine.BuildBlockedUsbInlineMarkup("VCFK", "A7F3C2");
                    if (vBlkMarkup.IndexOf("BL:VCFK:A7F3C2", StringComparison.Ordinal) < 0) Environment.Exit(68);

                    // Verifikasi v3.1.6: Mode 1 Bot untuk Banyak PC (non-destructive negative offset sliding window & local cursor dedup)
                    string sharedQuery = UsbEngine.BuildTelegramSharedPollQuery(30);
                    if (sharedQuery.IndexOf("offset=-30", StringComparison.Ordinal) < 0 ||
                        sharedQuery.IndexOf("limit=30", StringComparison.Ordinal) < 0 ||
                        sharedQuery.IndexOf("timeout=0", StringComparison.Ordinal) < 0) Environment.Exit(69);
                    long tNow = 1795000000L;
                    if (UsbEngine.ShouldProcessTelegramUpdate(500L, 500L, false, false, true, tNow, tNow, true)) Environment.Exit(69);
                    if (!UsbEngine.ShouldProcessTelegramUpdate(501L, 500L, false, false, false, tNow - 10L, tNow, true)) Environment.Exit(69);
                    if (UsbEngine.ShouldProcessTelegramUpdate(502L, 500L, false, false, false, tNow - 600L, tNow, true)) Environment.Exit(69);
                    if (!UsbEngine.ShouldProcessTelegramUpdate(503L, 500L, false, true, false, tNow - 7200L, tNow, true)) Environment.Exit(69);
                    if (UsbEngine.ShouldProcessTelegramUpdate(504L, 0L, true, true, false, tNow, tNow, true)) Environment.Exit(69);
                    if (!UsbEngine.ShouldProcessTelegramUpdate(505L, 0L, true, false, true, tNow - 30L, tNow, true)) Environment.Exit(69);
                    if (UsbEngine.ShouldProcessTelegramUpdate(505L, 0L, true, false, false, tNow - 30L, tNow, true)) Environment.Exit(69);

                    // Verifikasi v3.1.7 Test 70: ID Unik 6 karakter terikat hardware & Export Config Klien tanpa Bot Token
                    string devIdIso = iso.GetLocalDeviceUniqueId();
                    if (!FleetCrypto.IsValidDeviceId6(devIdIso)) Environment.Exit(70);
                    iso.SaveFleetAndNotifyConfig("Coordinator", "HUB-UTAMA", "SERVER", 47821, "", "", true, true, true, true, true, "12345:SECRETTOKEN", "999888777", "");
                    string agentCfgPath = Path.Combine(tempDir, "agent_bundle.usblock");
                    iso.ExportAgentConfigFile(agentCfgPath);
                    string agentDir = Path.Combine(tempDir, "agent_pc_ut");
                    Directory.CreateDirectory(agentDir);
                    using (UsbEngine agEng = new UsbEngine(agentDir, true))
                    {
                        agEng.ImportConfigFile(agentCfgPath);
                        DashboardState agSt = agEng.GetDashboardData();
                        if (agSt.FleetRole != "Agent" || !string.IsNullOrEmpty(agSt.TelegramBotToken) || !string.IsNullOrEmpty(agSt.TelegramChatId)) Environment.Exit(70);
                        if (string.IsNullOrEmpty(agSt.FleetHubUrl) || string.IsNullOrEmpty(agSt.FleetSecretKey)) Environment.Exit(70);
                        if (!FleetCrypto.IsValidDeviceId6(agSt.DeviceUniqueId) || agSt.DeviceUniqueId == devIdIso || agSt.EnrollmentStatus != "Pending") Environment.Exit(70);
                    }

                    // Verifikasi v3.1.7 Test 71: Validasi Izin PC Mandiri (Pending -> Approved -> Revoked) & Anti-Nonce Palsu
                    string stDir = Path.Combine(tempDir, "standalone_enroll_ut");
                    Directory.CreateDirectory(stDir);
                    using (UsbEngine stEng = new UsbEngine(stDir, true))
                    {
                        stEng.SaveFleetAndNotifyConfig("Standalone", "MEJA-07", "LAB-2", 47821, "", "", true, true, true, true, true, "12345:TESTBOT", "11223344", "");
                        string sDevId, sNonce;
                        stEng.SetStandaloneEnrollmentPendingForTest(out sDevId, out sNonce);
                        if (stEng.GetDashboardData().EnrollmentStatus != "Pending") Environment.Exit(71);
                        if (stEng.ApproveStandaloneEnrollmentFromCallback("WRONG0")) Environment.Exit(71);
                        if (!stEng.ApproveStandaloneEnrollmentFromCallback(sNonce)) Environment.Exit(71);
                        if (stEng.GetDashboardData().EnrollmentStatus != "Approved") Environment.Exit(71);
                        if (!stEng.RejectOrRevokeStandaloneEnrollment("", true)) Environment.Exit(71);
                        DashboardState revSt = stEng.GetDashboardData();
                        if (revSt.EnrollmentStatus != "Revoked" || !string.IsNullOrEmpty(revSt.TelegramBotToken)) Environment.Exit(71);
                    }

                    // Verifikasi v3.1.7 Test 72: Perintah /grup, /alias, /cabut & targeting ID Unik / Alias
                    if (UsbEngine.NormalizePcAlias(" Meja 04 / Lab ") != "Meja-04-Lab") Environment.Exit(72);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/grup 7K9M2P LAB-2", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "SET_GROUP" || tgPayload != "LAB-2") Environment.Exit(72);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/alias MEJA-04 KASIR-01", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "SET_ALIAS" || tgPayload != "KASIR-01") Environment.Exit(72);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/cabut 7K9M2P", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "REVOKE_PC") Environment.Exit(72);
                    if (UsbEngine.ParseTelegramRemoteCommand("/cabut 9X9X9X", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || !tgOther) Environment.Exit(72);
                    if (!UsbEngine.ParseTelegramCallbackData("EN:7K9M2P:OK:A1B2C3", "7K9M2P", "VCFK", out cbAct, out cbSub1, out cbSub2, out cbOther) || cbAct != "EN" || cbSub1 != "OK" || cbSub2 != "A1B2C3") Environment.Exit(72);
                    if (!UsbEngine.ParseTelegramCallbackData("RV:7K9M2P:YES", "7K9M2P", "VCFK", out cbAct, out cbSub1, out cbSub2, out cbOther) || cbAct != "RV" || cbSub1 != "YES") Environment.Exit(72);

                    // Verifikasi v3.1.7 Test 73: Live Loopback Koordinator LAN (Hub) + HMAC-SHA256 + 25 PC + Paginated /pc
                    string hubRegFile = Path.Combine(tempDir, "hub_ut_registry.json");
                    string hubKey = FleetCrypto.GenerateSecretKey();
                    int approvalEvents = 0;
                    using (FleetHubServer hub = new FleetHubServer(
                        hubRegFile, 0, hubKey, true,
                        delegate(FleetNodeRecord n, bool hwChg) { System.Threading.Interlocked.Increment(ref approvalEvents); },
                        null, null))
                    {
                        string hubStartErr;
                        if (!hub.Start(out hubStartErr) || hub.BoundPort <= 0) Environment.Exit(73);
                        string hubUrl = "http://127.0.0.1:" + hub.BoundPort;

                        // 1) Wrong Fleet Key must be rejected (401)
                        string pingInfo, pingErr;
                        if (FleetAgentClient.PingHub(hubUrl, "WRONG-KEY-123", "7K9M2P", out pingInfo, out pingErr)) Environment.Exit(73);
                        if (!FleetAgentClient.PingHub(hubUrl, hubKey, "7K9M2P", out pingInfo, out pingErr)) Environment.Exit(73);

                        // 2) Register 25 mock PCs across LAB-1 and KASIR via live signed HTTP heartbeat
                        List<string> mockIds = new List<string>();
                        for (int m = 0; m < 25; m++)
                        {
                            string mid = FleetCrypto.GenerateRandomDeviceId6();
                            mockIds.Add(mid);
                            Dictionary<string, object> hb = new Dictionary<string, object>();
                            hb["deviceId"] = mid;
                            hb["hwHash"] = "HW" + m.ToString("00000000000000");
                            hb["machineName"] = "PC-" + (m + 1).ToString("00");
                            hb["alias"] = "MEJA-" + (m + 1).ToString("00");
                            hb["group"] = (m < 15) ? "LAB-1" : "KASIR";
                            hb["liveMode"] = "Full";
                            hb["liveModeLabel"] = "MODE KETAT";
                            string hbSt, hbGrp, hbAl, hbErr;
                            List<FleetCommandItem> hbCmds;
                            if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb, out hbSt, out hbGrp, out hbAl, out hbCmds, out hbErr)) Environment.Exit(73);
                            if (hbSt != "Pending" || hbCmds.Count != 0) Environment.Exit(73);
                        }

                        // Approve all 25 PCs, rename alias & group of PC #0, queue LOCK_SAFE to LAB-1 only
                        for (int m = 0; m < 25; m++)
                        {
                            FleetNodeRecord appN;
                            if (!hub.ApproveNode(mockIds[m], "", out appN)) Environment.Exit(73);
                        }
                        FleetNodeRecord updG, updA;
                        if (!hub.SetNodeGroup(mockIds[0], "LAB-1", out updG) || !hub.SetNodeAlias(mockIds[0], "MEJA-VIP", out updA)) Environment.Exit(73);
                        int onQ, offQ;
                        bool incSelf;
                        List<FleetNodeRecord> qMatched;
                        if (hub.QueueCommandToTargets("LAB-1", "LOCK_SAFE", "", "", "111", out onQ, out offQ, out incSelf, out qMatched) != 15) Environment.Exit(73);

                        // PC #0 (LAB-1) polls -> receives Approved + synced alias + LOCK_SAFE command
                        Dictionary<string, object> hb0 = new Dictionary<string, object>();
                        hb0["deviceId"] = mockIds[0]; hb0["hwHash"] = "HW00000000000000"; hb0["machineName"] = "PC-01";
                        string st0, g0, a0, e0; List<FleetCommandItem> c0;
                        if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb0, out st0, out g0, out a0, out c0, out e0)) Environment.Exit(73);
                        if (st0 != "Approved" || a0 != "MEJA-VIP" || c0.Count != 1 || c0[0].Cmd != "LOCK_SAFE") Environment.Exit(73);

                        // PC #20 (KASIR) polls -> receives Approved + ZERO commands (not in LAB-1)
                        Dictionary<string, object> hb20 = new Dictionary<string, object>();
                        hb20["deviceId"] = mockIds[20]; hb20["hwHash"] = "HW00000000000020"; hb20["machineName"] = "PC-21";
                        string st20, g20, a20, e20; List<FleetCommandItem> c20;
                        if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb20, out st20, out g20, out a20, out c20, out e20)) Environment.Exit(73);
                        if (st20 != "Approved" || c20.Count != 0) Environment.Exit(73);

                        // Revoke PC #20 -> next heartbeat returns Revoked
                        FleetNodeRecord rev20;
                        if (!hub.RejectOrRevokeNode(mockIds[20], "", out rev20)) Environment.Exit(73);
                        if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb20, out st20, out g20, out a20, out c20, out e20) || st20 != "Revoked") Environment.Exit(73);

                        // Verify Paginated /pc Dashboard across 3 pages & callback_data <= 64 bytes
                        string pgHtml, pgMarkup;
                        FleetHubServer.BuildPaginatedFleetDashboard(hub.ListNodesSnapshot(), "ALL", "", 2, FleetCrypto.NowUnix(), out pgHtml, out pgMarkup);
                        if (string.IsNullOrEmpty(pgHtml) || pgHtml.IndexOf("2/3", StringComparison.Ordinal) < 0) Environment.Exit(73);
                        foreach (System.Text.RegularExpressions.Match pm in rxCb.Matches(pgMarkup))
                        {
                            if (System.Text.Encoding.UTF8.GetByteCount(pm.Groups[1].Value) > 64) Environment.Exit(73);
                        }

                        // Verifikasi v3.1.8 Test 74: Sinkronisasi Otomatis via Hub LAN (Kebijakan Klien: PIN, OTP Secret, Blacklist, Jadwal & Kunci Sistem)
                        iso.SaveFleetAndNotifyConfig("Coordinator", "HUB-UT", "SERVER", 47821, "", hubKey, false, true, true, true, false, "", "", "");
                        string hubPinRec = iso.SetClientPolicyPinWithRecovery("8642");
                        iso.SetClientPolicyBoolFlag("LockRegedit", true, "Kunci Regedit Klien");
                        iso.SetClientPolicyBoolFlag("LockDeviceManager", true, "Kunci Device Manager Klien");
                        iso.SetClientPolicyBoolFlag("LockTaskManager", true, "Kunci Task Manager Klien");
                        iso.SetClientPolicyBoolFlag("LockTerminal", true, "Kunci Terminal Klien");
                        iso.SetClientPolicyBoolFlag("LockDiskPart", true, "Kunci DiskPart Klien");
                        iso.SaveClientPolicySchedule(true, "1,2,3,4,5", "07:30", "16:30", "Safe", "Full");
                        iso.AddClientPolicyBlacklistFromMetadata("Rogue Drive Sync", @"USB\VID_1234&PID_5678", "SYNCBLK999", "", "Serial", "Hub Sync Test");

                        string snapHash, snapEnc;
                        iso.BuildHubSharedPolicySnapshot(hubKey, out snapHash, out snapEnc);
                        if (string.IsNullOrEmpty(snapHash) || !snapEnc.StartsWith("DPUL3P2:", StringComparison.Ordinal)) { Console.Error.WriteLine("T74.1 failed"); Environment.Exit(74); }
                        hub.SetPolicySnapshot(snapHash, snapEnc);

                        // Heartbeat from Approved PC #0 must advertise the new Hub policyHash
                        string stPol, gPol, aPol, hPolHash, ePol;
                        List<FleetCommandItem> cPol;
                        if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb0, out stPol, out gPol, out aPol, out hPolHash, out cPol, out ePol)) { Console.Error.WriteLine("T74.2 failed: " + ePol); Environment.Exit(74); }
                        if (hPolHash != snapHash) { Console.Error.WriteLine("T74.3 failed: " + hPolHash + " != " + snapHash); Environment.Exit(74); }

                        // Agent fetches encrypted policy over GET /api/fleet/policy (must reject unapproved/revoked PC #20 with 403!)
                        string rejHash, rejEnc, rejErr;
                        if (FleetAgentClient.FetchSharedPolicy(hubUrl, hubKey, mockIds[20], out rejHash, out rejEnc, out rejErr)) { Console.Error.WriteLine("T74.4 failed"); Environment.Exit(74); }

                        string fHash, fEnc, fErr;
                        if (!FleetAgentClient.FetchSharedPolicy(hubUrl, hubKey, mockIds[0], out fHash, out fEnc, out fErr) || fHash != snapHash) { Console.Error.WriteLine("T74.5 failed: " + fErr); Environment.Exit(74); }

                        // Apply pulled policy onto isolated Agent PC -> PIN "8642", OTP Secret, Blacklist, Schedule & System Locks MUST sync,
                        // while Agent's own DeviceId, Alias, Group & empty BotToken MUST remain untouched!
                        string syncAgDir = Path.Combine(tempDir, "hub_sync_agent_ut");
                        Directory.CreateDirectory(syncAgDir);
                        using (UsbEngine syncAg = new UsbEngine(syncAgDir, true))
                        {
                            syncAg.SaveFleetAndNotifyConfig("Agent", "MEJA-99", "KASIR", 47821, hubUrl, hubKey, true, true, true, true, true, "", "", "");
                            string agOrigId = syncAg.GetLocalDeviceUniqueId();
                            bool appliedNew;
                            if (!syncAg.ApplyHubSharedPolicyPayload(hubKey, fHash, fEnc, out appliedNew) || !appliedNew) { Console.Error.WriteLine("T74.6 failed"); Environment.Exit(74); }
                            if (!syncAg.VerifyStartupPin("8642", 1)) { Console.Error.WriteLine("T74.7 failed"); Environment.Exit(74); }
                            if (syncAg.GetLocalDeviceUniqueId() != agOrigId) { Console.Error.WriteLine("T74.8 failed"); Environment.Exit(74); }
                            DashboardState syncAgSt = syncAg.GetDashboardData();
                            if (syncAgSt.PcAlias != "MEJA-99" || syncAgSt.PcGroupName != "KASIR" || !string.IsNullOrEmpty(syncAgSt.TelegramBotToken)) { Console.Error.WriteLine("T74.9 failed"); Environment.Exit(74); }
                            if (!syncAgSt.PinEnabled || !syncAgSt.LockRegedit || !syncAgSt.LockDeviceManager || !syncAgSt.ScheduleEnabled || syncAgSt.Blacklist.Count < 1) { Console.Error.WriteLine("T74.10 failed: bl=" + syncAgSt.Blacklist.Count); Environment.Exit(74); }
                            string agCh = syncAg.GetCurrentOtpChallenge();
                            if (syncAg.GenerateAdminOtpForChallenge(agCh) != iso.GenerateAdminOtpForChallenge(agCh)) { Console.Error.WriteLine("T74.11 failed"); Environment.Exit(74); }
                            // Applying same hash twice must be idempotent (appliedNew == false)
                            if (!syncAg.ApplyHubSharedPolicyPayload(hubKey, fHash, fEnc, out appliedNew) || appliedNew) { Console.Error.WriteLine("T74.12 failed"); Environment.Exit(74); }
                        }

                        // Report synced policyHash back to Hub & verify /sync status card
                        hb0["policyHash"] = snapHash;
                        if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb0, out stPol, out gPol, out aPol, out hPolHash, out cPol, out ePol)) { Console.Error.WriteLine("T74.13 failed: " + ePol); Environment.Exit(74); }
                        int scOk, scCatch, scOff, scTot;
                        hub.GetPolicySyncSummary(out scOk, out scCatch, out scOff, out scTot);
                        if (scOk < 1 || scTot != 24) { Console.Error.WriteLine("T74.14 failed: scOk=" + scOk + " scTot=" + scTot); Environment.Exit(74); }
                        string syncHtml, syncMarkup;
                        FleetHubServer.BuildTelegramSyncStatusHtmlAndMarkup(snapHash, true, 1, 1, true, scOk, scCatch, scOff, scTot, out syncHtml, out syncMarkup);
                        if (string.IsNullOrEmpty(syncHtml) || syncHtml.IndexOf(snapHash.Substring(0, 8), StringComparison.Ordinal) < 0) { Console.Error.WriteLine("T74.15 failed"); Environment.Exit(74); }
                        if (syncHtml.IndexOf("OTP Secret", StringComparison.OrdinalIgnoreCase) >= 0) { Console.Error.WriteLine("T74.16 failed"); Environment.Exit(74); }
                        if (string.IsNullOrEmpty(hubPinRec)) { Console.Error.WriteLine("T74.17 failed"); Environment.Exit(74); }

                        // Verifikasi v3.2.1 Test 75: Admin User ID Filter untuk Grup Telegram
                        if (UsbEngine.NormalizeTelegramAdminIds("612345678, abc, 987654321; 612345678") != "612345678, 987654321") Environment.Exit(75);
                        if (!UsbEngine.IsTelegramAdminUserAuthorized("", "999999999")) Environment.Exit(75);
                        if (!UsbEngine.IsTelegramAdminUserAuthorized("612345678, 987654321", "987654321")) Environment.Exit(75);
                        if (UsbEngine.IsTelegramAdminUserAuthorized("612345678, 987654321", "555555555")) Environment.Exit(75);

                        // Verifikasi v3.2.1 Test 76: Pencarian Cepat PC (/cari)
                        List<FleetNodeRecord> searchHits = hub.SearchNodes("LAB-1");
                        if (searchHits.Count < 1) Environment.Exit(76);
                        string srHtml, srMarkup;
                        FleetHubServer.BuildSearchResultsHtmlAndMarkup("LAB-1", searchHits, FleetCrypto.NowUnix(), out srHtml, out srMarkup);
                        if (srHtml.IndexOf("Hasil Pencarian PC", StringComparison.Ordinal) < 0 || srMarkup.IndexOf("FD:", StringComparison.Ordinal) < 0) Environment.Exit(76);

                        // Verifikasi Test 77: Pemisahan Panel Daftar PC (/pc -> FC:*) & Panel Kontrol Massal/Grup (BuildFleetBulkControlPanel) + Win+L di Panel PC
                        string dashAllH, dashAllM, dashGrpH, dashGrpM, ctrlAllH, ctrlAllM, ctrlGrpH, ctrlGrpM, bulkConfH, bulkConfM, detH, detM;
                        List<FleetNodeRecord> allNodesSnap = hub.ListNodesSnapshot();
                        long now77 = FleetCrypto.NowUnix();
                        string dashHomeH, dashHomeM;
                        FleetHubServer.BuildPaginatedFleetDashboard(allNodesSnap, "HOME", "", 1, now77, out dashHomeH, out dashHomeM);
                        if (dashHomeM.IndexOf("FP:G:LAB-1:1", StringComparison.Ordinal) < 0 || dashHomeM.IndexOf("FP:ALL:1", StringComparison.Ordinal) < 0 || dashHomeM.IndexOf("FD:", StringComparison.Ordinal) >= 0 || dashHomeM.IndexOf("CLOSE:1", StringComparison.Ordinal) < 0) Environment.Exit(77);
                        FleetHubServer.BuildPaginatedFleetDashboard(allNodesSnap, "ALL", "", 1, now77, out dashAllH, out dashAllM);
                        if (dashAllM.IndexOf("FP:HOME:1", StringComparison.Ordinal) < 0 || dashAllM.IndexOf("CLOSE:1", StringComparison.Ordinal) < 0 || dashAllM.IndexOf("FP:G:LAB-1:1", StringComparison.Ordinal) >= 0 || dashAllM.IndexOf("FS:STAT", StringComparison.Ordinal) >= 0 || dashAllM.IndexOf("FG:*:ASK:FULL", StringComparison.Ordinal) >= 0) Environment.Exit(77);
                        FleetHubServer.BuildPaginatedFleetDashboard(allNodesSnap, "GRP", "LAB-1", 1, now77, out dashGrpH, out dashGrpM);
                        if (dashGrpM.IndexOf("FC:G:LAB-1", StringComparison.Ordinal) < 0 || dashGrpM.IndexOf("FP:HOME:1", StringComparison.Ordinal) < 0 || dashGrpM.IndexOf("FG:LAB-1:FULL", StringComparison.Ordinal) >= 0) Environment.Exit(77);
                        FleetHubServer.BuildFleetBulkControlPanel(allNodesSnap, "", now77, out ctrlAllH, out ctrlAllM);
                        if (ctrlAllM.IndexOf("FG:*:ASK:FULL", StringComparison.Ordinal) < 0 || ctrlAllM.IndexOf("FG:*:ASK:RO", StringComparison.Ordinal) < 0 || ctrlAllM.IndexOf("CLOSE:1", StringComparison.Ordinal) < 0 || ctrlAllM.IndexOf("FP:ALL:1", StringComparison.Ordinal) >= 0) Environment.Exit(77);
                        FleetHubServer.BuildFleetBulkControlPanel(allNodesSnap, "LAB-1", now77, out ctrlGrpH, out ctrlGrpM);
                        if (ctrlGrpM.IndexOf("FG:LAB-1:FULL", StringComparison.Ordinal) < 0 || ctrlGrpM.IndexOf("FG:LAB-1:RO", StringComparison.Ordinal) < 0 || ctrlGrpM.IndexOf("FG:LAB-1:OPEN", StringComparison.Ordinal) < 0 || ctrlGrpM.IndexOf("FP:G:LAB-1:1", StringComparison.Ordinal) < 0) Environment.Exit(77);
                        foreach (System.Text.RegularExpressions.Match cm77 in rxCb.Matches(dashHomeM + ctrlAllM + ctrlGrpM))
                        {
                            if (System.Text.Encoding.UTF8.GetByteCount(cm77.Groups[1].Value) > 64) Environment.Exit(77);
                        }
                        FleetHubServer.BuildFleetBulkConfirmPanel("FULL", 10, 2, out bulkConfH, out bulkConfM);
                        if (bulkConfM.IndexOf("FG:*:DO:FULL", StringComparison.Ordinal) < 0 || bulkConfM.IndexOf("FC:*", StringComparison.Ordinal) < 0) Environment.Exit(77);
                        FleetNodeRecord detNode = hub.FindNodeByTarget(mockIds[0]);
                        FleetHubServer.BuildHubNodeDetailPanel(detNode, FleetCrypto.NowUnix(), false, out detH, out detM);
                        if (detM.IndexOf(":LOCKWS", StringComparison.Ordinal) < 0 || detM.IndexOf(":PWRMENU", StringComparison.Ordinal) < 0 ||
                            detM.IndexOf(":INFO", StringComparison.Ordinal) >= 0 || detM.IndexOf(":RVASK", StringComparison.Ordinal) >= 0 ||
                            detM.IndexOf("OTP Darurat", StringComparison.OrdinalIgnoreCase) >= 0) Environment.Exit(77);
                        string pwrH77, pwrM77;
                        FleetHubServer.BuildHubNodePowerPanel(detNode, FleetCrypto.NowUnix(), out pwrH77, out pwrM77);
                        if (pwrM77.IndexOf(":WAKE", StringComparison.Ordinal) < 0 || pwrM77.IndexOf(":RESTART", StringComparison.Ordinal) < 0 ||
                            pwrM77.IndexOf(":SHUTDOWN", StringComparison.Ordinal) < 0 || pwrM77.IndexOf(":CANCELPWR", StringComparison.Ordinal) < 0 ||
                            pwrM77.IndexOf("CLOSE:1", StringComparison.Ordinal) < 0) Environment.Exit(77);

                        // Verifikasi v3.2.1 Test 78: Peringatan PC Offline (>3 menit) & Pemulihan Online (Anti-Spam)
                        List<FleetNodeRecord> off1, rec1, off2, rec2, off3, rec3;
                        long futureUnix = FleetCrypto.NowUnix() + 240L;
                        hub.CheckOfflineAndRecoveredAlerts(futureUnix, 180, out off1, out rec1);
                        if (off1.Count < 1) Environment.Exit(78);
                        // Calling again without recovery must NOT spam duplicate offline alert
                        hub.CheckOfflineAndRecoveredAlerts(futureUnix + 60L, 180, out off2, out rec2);
                        if (off2.Count != 0) Environment.Exit(78);
                        // Heartbeat resumes -> recovery notice queued once
                        if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb0, out stPol, out gPol, out aPol, out hPolHash, out cPol, out ePol)) Environment.Exit(78);
                        hub.CheckOfflineAndRecoveredAlerts(FleetCrypto.NowUnix(), 180, out off3, out rec3);
                        if (rec3.Count < 1) Environment.Exit(78);

                        // Verifikasi v3.2.1 Test 79: Persistensi TelegramAdminIds & OfflineAlertEnabled
                        iso.SaveFleetAndNotifyConfig("Coordinator", "HUB-UT", "SERVER", 47821, "", hubKey, true, true, true, true, true, "123456:AAH_TEST", "-100123456789", "", "612345678, 987654321", false);
                        DashboardState admSt = iso.GetDashboardData();
                        if (admSt.TelegramAdminIds != "612345678, 987654321" || admSt.OfflineAlertEnabled) Environment.Exit(79);

                        // Verifikasi v3.2.4 Test 80: CLI unknown action harus exit non-zero
                        if (iso.ExecuteCliAction("UnknownBogusAction", "Full", "", "") == 0) Environment.Exit(80);

                        // Verifikasi v3.2.4 Test 81: ExportAgentConfigFile harus menghapus TelegramAdminIds & WebhookUrl
                        string cleanCliBundle = Path.Combine(tempDir, "clean_klien_v324.usblock");
                        iso.SaveFleetAndNotifyConfig("Coordinator", "HUB-UT", "SERVER", 47821, "", hubKey, true, true, true, true, true, "123456:AAH_TEST", "-100123456789", "https://hooks.example.test/abc", "612345678, 987654321", true);
                        iso.ExportAgentConfigFile(cleanCliBundle);
                        string cleanCliDir = Path.Combine(tempDir, "clean_klien_ut");
                        Directory.CreateDirectory(cleanCliDir);
                        using (UsbEngine cleanCli = new UsbEngine(cleanCliDir, true))
                        {
                            cleanCli.ImportConfigFile(cleanCliBundle);
                            DashboardState cSt = cleanCli.GetDashboardData();
                            if (!string.IsNullOrEmpty(cSt.TelegramBotToken) || !string.IsNullOrEmpty(cSt.TelegramChatId) ||
                                !string.IsNullOrEmpty(cSt.TelegramAdminIds) || !string.IsNullOrEmpty(cSt.WebhookUrl))
                            {
                                Environment.Exit(81);
                            }
                        }

                        // Verifikasi v3.2.4 Test 82: Riwayat USB PlugCount tidak naik saat restart engine
                        string histDir = Path.Combine(tempDir, "hist_restart_ut");
                        Directory.CreateDirectory(histDir);
                        int plugsBefore = 0;
                        using (UsbEngine hEng1 = new UsbEngine(histDir, true))
                        {
                            hEng1.ClearUsbHistory();
                            foreach (UsbHistoryItem hi in hEng1.GetDashboardData().UsbHistory) plugsBefore += hi.PlugCount;
                        }
                        int plugsAfter = 0;
                        using (UsbEngine hEng2 = new UsbEngine(histDir, true))
                        {
                            foreach (UsbHistoryItem hi in hEng2.GetDashboardData().UsbHistory) plugsAfter += hi.PlugCount;
                        }
                        if (plugsBefore > 0 && plugsAfter != plugsBefore) Environment.Exit(82);

                        // Verifikasi Test 83 (updated for V9-M15): Approved client pushIdent updates Alias ONLY (cannot self-reassign GroupName to escape policy); Server SetNodeGroup assigns KASIR-UT + CommandQueue survives Hub restart
                        hb0["alias"] = "KASIR-BARU";
                        hb0["group"] = "KASIR-UT";
                        hb0["pushIdent"] = true;
                        if (!FleetAgentClient.SendHeartbeat(hubUrl, hubKey, hb0, out stPol, out gPol, out aPol, out hPolHash, out cPol, out ePol)) Environment.Exit(83);
                        if (aPol != "KASIR-BARU" || gPol == "KASIR-UT") Environment.Exit(83);
                        FleetNodeRecord grpUpd83;
                        if (!hub.SetNodeGroup(Convert.ToString(hb0["deviceId"]), "KASIR-UT", out grpUpd83) || grpUpd83.GroupName != "KASIR-UT") Environment.Exit(83);
                        int qOn83, qOff83; bool qSelf83; List<FleetNodeRecord> qList83;
                        if (hub.QueueCommandToTargets("KASIR-UT", "LOCK_RO", "", "", "111", out qOn83, out qOff83, out qSelf83, out qList83) < 1) Environment.Exit(83);

                        // Verifikasi v3.2.4 Test 84: IsSafeReadOnlyHubCommand guard & Standalone /lockws /kuncilayar
                        if (!UsbEngine.IsSafeReadOnlyHubCommand("/pc", "group") ||
                            !UsbEngine.IsSafeReadOnlyHubCommand("/sync", "group") ||
                            !UsbEngine.IsSafeReadOnlyHubCommand("/cari LAB-1", "group") ||
                            UsbEngine.IsSafeReadOnlyHubCommand("/ketat", "group") ||
                            UsbEngine.IsSafeReadOnlyHubCommand("/buka", "group") ||
                            UsbEngine.IsSafeReadOnlyHubCommand("/pesan Halo", "group") ||
                            UsbEngine.IsSafeReadOnlyHubCommand("/cabut ABC123", "group"))
                        {
                            Environment.Exit(84);
                        }
                        if (!UsbEngine.ParseTelegramRemoteCommand("/lockws", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "LOCK_WS") Environment.Exit(84);
                        if (!UsbEngine.ParseTelegramRemoteCommand("/kuncilayar", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "LOCK_WS") Environment.Exit(84);
                    }

                    // Lanjutan Test 83 & Test 85: Restart FleetHubServer -> CommandQueue tetap hidup + Klien OTP_REQUEST via Server LAN
                    int otpEventsGot = 0;
                    string lastOtpReqBody = string.Empty;
                    using (FleetHubServer hubRestart = new FleetHubServer(
                        hubRegFile, 0, hubKey, true,
                        null,
                        delegate(FleetNodeRecord n, string evType, string t, string b, string rId, byte[] s1, byte[] s2)
                        {
                            if (evType == "OTP_REQUEST")
                            {
                                lastOtpReqBody = b ?? string.Empty;
                                System.Threading.Interlocked.Increment(ref otpEventsGot);
                            }
                        },
                        null))
                    {
                        string hrErr;
                        if (!hubRestart.Start(out hrErr)) Environment.Exit(83);
                        string hrUrl = "http://127.0.0.1:" + hubRestart.BoundPort;
                        List<FleetNodeRecord> snapR = hubRestart.ListNodesSnapshot();
                        FleetNodeRecord kasirNode = null;
                        for (int k = 0; k < snapR.Count; k++)
                        {
                            if (snapR[k].Alias == "KASIR-BARU") { kasirNode = snapR[k]; break; }
                        }
                        if (kasirNode == null) Environment.Exit(83);
                        Dictionary<string, object> hbR = new Dictionary<string, object>();
                        hbR["deviceId"] = kasirNode.DeviceId;
                        hbR["hwHash"] = kasirNode.HardwareHash;
                        hbR["machineName"] = kasirNode.MachineName;
                        string rSt, rG, rA, rPh, rErr; List<FleetCommandItem> rCmds;
                        if (!FleetAgentClient.SendHeartbeat(hrUrl, hubKey, hbR, out rSt, out rG, out rA, out rPh, out rCmds, out rErr)) Environment.Exit(83);
                        if (rCmds == null || rCmds.Count != 1 || rCmds[0].Cmd != "LOCK_RO") Environment.Exit(83);

                        // Test 85 & Test 90: Approved Agent forwards RequestPermissionViaTelegram to Server Hub WITHOUT leaking live PIN
                        string otpAgDir = Path.Combine(tempDir, "otp_ag_ut");
                        Directory.CreateDirectory(otpAgDir);
                        using (UsbEngine otpAg = new UsbEngine(otpAgDir, true))
                        {
                            otpAg.SaveFleetAndNotifyConfig("Agent", "MEJA-OTP", "LAB-OTP", 47821, hrUrl, hubKey, true, true, true, true, true, "", "", "");
                            string agLivePin = otpAg.GetCurrentServerTempPin();
                            string agId = otpAg.GetLocalDeviceUniqueId();
                            Dictionary<string, object> hbOtp = new Dictionary<string, object>();
                            hbOtp["deviceId"] = agId; hbOtp["hwHash"] = "OTP_HW_TEST"; hbOtp["machineName"] = "PC-OTP";
                            if (!FleetAgentClient.SendHeartbeat(hrUrl, hubKey, hbOtp, out rSt, out rG, out rA, out rPh, out rCmds, out rErr)) Environment.Exit(85);
                            FleetNodeRecord appOtp;
                            if (!hubRestart.ApproveNode(agId, "", out appOtp)) Environment.Exit(85);
                            string otpReqErr;
                            if (!otpAg.RequestPermissionViaTelegram("Cetak berkas E2E", out otpReqErr)) Environment.Exit(85);
                            System.Threading.Thread.Sleep(150);
                            if (otpEventsGot < 1) Environment.Exit(85);
                            if (!string.IsNullOrEmpty(agLivePin) && lastOtpReqBody.IndexOf(agLivePin, StringComparison.Ordinal) >= 0) Environment.Exit(90);
                        }
                    }

                    // Verifikasi v3.2.5 Test 86: Overnight schedule (22:00-06:00 Mon-Fri) & start==end guard
                    Dictionary<string, object> ovCfg = new Dictionary<string, object>();
                    ovCfg["ScheduleDays"] = "1,2,3,4,5";
                    ovCfg["ScheduleStart"] = "22:00";
                    ovCfg["ScheduleEnd"] = "06:00";
                    ovCfg["ScheduleInsideMode"] = "Safe";
                    ovCfg["ScheduleOutsideMode"] = "Full";
                    string ovMode;
                    // Mon 2026-11-23 02:00 -> yesterday was Sun (day 7, inactive) -> OUT
                    if (UsbEngine.EvaluateScheduleSlot(ovCfg, new DateTime(2026, 11, 23, 2, 0, 0), out ovMode) != "OUT" || ovMode != "Full") Environment.Exit(86);
                    // Fri 2026-11-27 23:00 -> Fri active, >= 22:00 -> IN
                    if (UsbEngine.EvaluateScheduleSlot(ovCfg, new DateTime(2026, 11, 27, 23, 0, 0), out ovMode) != "IN" || ovMode != "Safe") Environment.Exit(86);
                    // Sat 2026-11-28 02:00 -> yesterday was Fri (active), < 06:00 -> IN
                    if (UsbEngine.EvaluateScheduleSlot(ovCfg, new DateTime(2026, 11, 28, 2, 0, 0), out ovMode) != "IN" || ovMode != "Safe") Environment.Exit(86);
                    // Sat 2026-11-28 07:00 -> Sat inactive, >= 06:00 -> OUT
                    if (UsbEngine.EvaluateScheduleSlot(ovCfg, new DateTime(2026, 11, 28, 7, 0, 0), out ovMode) != "OUT" || ovMode != "Full") Environment.Exit(86);
                    // Equal start & end (08:00-08:00) -> OUT
                    ovCfg["ScheduleStart"] = "08:00";
                    ovCfg["ScheduleEnd"] = "08:00";
                    if (UsbEngine.EvaluateScheduleSlot(ovCfg, new DateTime(2026, 11, 23, 8, 0, 0), out ovMode) != "OUT") Environment.Exit(86);

                    // Verifikasi v3.2.5 Test 87 & Test 88: Server-wide PIN Sementara sync + Policy Sync resets ScheduleLastSlot & PinLockout
                    string srvPinDir = Path.Combine(tempDir, "srv_pin87");
                    string cliPinDir = Path.Combine(tempDir, "cli_pin87");
                    Directory.CreateDirectory(srvPinDir);
                    Directory.CreateDirectory(cliPinDir);
                    using (UsbEngine srvPinEng = new UsbEngine(srvPinDir, true))
                    using (UsbEngine cliPinEng = new UsbEngine(cliPinDir, true))
                    {
                        srvPinEng.SaveFleetAndNotifyConfig("Coordinator", "SRV-87", "LAB-87", 47821, "", hubKey, false, false, false, false, false, "", "", "");
                        cliPinEng.SaveFleetAndNotifyConfig("Agent", "CLI-87", "LAB-87", 47821, "http://127.0.0.1:47821", hubKey, false, false, false, false, false, "", "", "");
                        srvPinEng.SetClientPolicyPinWithRecovery("2468");
                        srvPinEng.SaveClientPolicySchedule(true, "1,2,3,4,5", "08:00", "17:00", "Safe", "Full");

                        string polH87, polEnc87;
                        bool app87;
                        srvPinEng.BuildHubSharedPolicySnapshot(hubKey, out polH87, out polEnc87);
                        if (!cliPinEng.ApplyHubSharedPolicyPayload(hubKey, polH87, polEnc87, out app87) || !app87) Environment.Exit(87);

                        string srvTempPin = srvPinEng.GetCurrentServerTempPin();
                        if (string.IsNullOrEmpty(srvTempPin) || srvTempPin.Length != 7 || srvTempPin[3] != '-') Environment.Exit(87);
                        if (cliPinEng.GetCurrentServerTempPin() != srvTempPin) Environment.Exit(87);
                        if (srvPinEng.GetDashboardData().ServerTempPin != srvTempPin) Environment.Exit(87);
                        if (srvPinEng.GetDashboardData().ClientPolicy.TempPin != srvTempPin) Environment.Exit(87);
                        if (!string.IsNullOrEmpty(cliPinEng.GetDashboardData().ServerTempPin)) Environment.Exit(87);
                        if (!cliPinEng.VerifyAndConsumeEmergencyOtp(srvTempPin, 15)) Environment.Exit(87);
                        if (cliPinEng.VerifyAndConsumeEmergencyOtp(srvTempPin, 15)) Environment.Exit(87); // replay blocked

                        // Test 88: Trigger PIN lockout on Client + mark ScheduleLastSlot, then update PIN & schedule on Server ClientPolicy -> sync clears both!
                        int lk88, tr88;
                        cliPinEng.VerifyPinAttempt("0000", out lk88, out tr88);
                        cliPinEng.VerifyPinAttempt("0000", out lk88, out tr88);
                        cliPinEng.VerifyPinAttempt("0000", out lk88, out tr88);
                        if (cliPinEng.GetPinLockoutRemainingSeconds() <= 0) Environment.Exit(88);

                        // Seed non-empty ScheduleLastSlot in client config\security.json to verify reset on schedule change
                        string cliSecFile = Path.Combine(cliPinDir, "config", "security.json");
                        string secTxt88 = File.ReadAllText(cliSecFile);
                        secTxt88 = secTxt88.Replace("\"ScheduleLastSlot\":\"\"", "\"ScheduleLastSlot\":\"OUT\"");
                        File.WriteAllText(cliSecFile, secTxt88);

                        srvPinEng.SetClientPolicyPinWithRecovery("9753");
                        srvPinEng.SaveClientPolicySchedule(true, "1,2,3,4,5", "09:00", "18:00", "ReadOnly", "Full");
                        string polH88, polEnc88;
                        bool app88;
                        srvPinEng.BuildHubSharedPolicySnapshot(hubKey, out polH88, out polEnc88);
                        if (!cliPinEng.ApplyHubSharedPolicyPayload(hubKey, polH88, polEnc88, out app88) || !app88) Environment.Exit(88);
                        if (cliPinEng.GetPinLockoutRemainingSeconds() != 0) Environment.Exit(88);
                        if (!cliPinEng.VerifyPinAttempt("9753", out lk88, out tr88)) Environment.Exit(88);
                        string secAfter88 = File.ReadAllText(cliSecFile);
                        if (secAfter88.IndexOf("\"ScheduleLastSlot\":\"\"", StringComparison.Ordinal) < 0) Environment.Exit(88);
                    }

                    // Verifikasi v3.2.5 Test 89: /pin & /pinsementara parsing + IsSafeReadOnlyHubCommand
                    if (!UsbEngine.ParseTelegramRemoteCommand("/pin", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "TEMP_PIN") Environment.Exit(89);
                    if (!UsbEngine.ParseTelegramRemoteCommand("/pinsementara", "PC-01", "7K9M2P", "VCFK", "LAB-1", "MEJA-04", out tgCmd, out tgMins, out tgPayload, out tgOther) || tgCmd != "TEMP_PIN") Environment.Exit(89);
                    if (!UsbEngine.IsSafeReadOnlyHubCommand("/pin", "group") || !UsbEngine.IsSafeReadOnlyHubCommand("/pinsementara", "group")) Environment.Exit(89);

                    // Verifikasi v3.2.6 Test 90: Rotasi 5 menit (300 detik) & sisa waktu akurat
                    int r90a, r90b, r90c;
                    int s90a = UsbEngine.GetServerTempPinSlotAndRemainingSeconds(new DateTime(2026, 11, 23, 10, 0, 0, DateTimeKind.Utc), out r90a);
                    int s90b = UsbEngine.GetServerTempPinSlotAndRemainingSeconds(new DateTime(2026, 11, 23, 10, 4, 59, DateTimeKind.Utc), out r90b);
                    int s90c = UsbEngine.GetServerTempPinSlotAndRemainingSeconds(new DateTime(2026, 11, 23, 10, 5, 0, DateTimeKind.Utc), out r90c);
                    if (r90a != 300 || s90a != s90b || r90b != 1 || s90c != ((s90a + 1) % 10000) || r90c != 300) Environment.Exit(90);

                    // Verifikasi v3.2.6 Test 91: Anti brute-force lockout pada PIN Sementara (3x salah -> terkunci)
                    string bfDir = Path.Combine(tempDir, "otp_bf91");
                    Directory.CreateDirectory(bfDir);
                    using (UsbEngine bfEng = new UsbEngine(bfDir, true))
                    {
                        bfEng.SaveFleetAndNotifyConfig("Standalone", "PC-BF91", "LAB-91", 47821, "", "", false, false, false, false, false, "", "", "");
                        bfEng.SavePinWithRecovery("1357");
                        string validPin91 = bfEng.GetCurrentServerTempPin();
                        int lk91;
                        if (bfEng.VerifyAndConsumeEmergencyOtp("111-111", 15, out lk91) || lk91 != 0) Environment.Exit(91);
                        if (bfEng.VerifyAndConsumeEmergencyOtp("222-222", 15, out lk91) || lk91 != 0) Environment.Exit(91);
                        if (bfEng.VerifyAndConsumeEmergencyOtp("333-333", 15, out lk91) || lk91 <= 0) Environment.Exit(91);
                        // While locked out, even the valid PIN Sementara must be blocked
                        if (bfEng.VerifyAndConsumeEmergencyOtp(validPin91, 15, out lk91) || lk91 <= 0) Environment.Exit(91);
                    }

                    // Verifikasi v3.2.7 Test 92: Session-0 Bridge discovery + Win32 BitBlt capture helper (V13-L8: headless-safe)
                    uint actSid92 = NativeWin32.FindActiveInteractiveSessionId();
                    string deskNm92;
                    bool lockedDesk92 = NativeWin32.IsInputDesktopLockedOrNonDefault(out deskNm92);
                    if (actSid92 != 0 && actSid92 != 0xFFFFFFFF && !lockedDesk92)
                    {
                        string testCap92 = Path.Combine(tempDir, "cap92.png");
                        string capErr92;
                        if (!IntrusionCaptureHelper.CaptureDesktopPngToExactFile(testCap92, true, out capErr92) || !File.Exists(testCap92)) Environment.Exit(92);
                    }

                    // Verifikasi v3.2.8 Test 93: Native Windows Service (LocalSystem / before-login) metadata & safe probe
                    using (UsbLockWindowsService svc93 = new UsbLockWindowsService())
                    {
                        if (svc93.ServiceName != UsbEngine.WindowsServiceName ||
                            !svc93.CanStop ||
                            !svc93.CanShutdown ||
                            !svc93.CanHandleSessionChangeEvent)
                        {
                            Environment.Exit(93);
                        }
                    }
                    bool svcProbe93 = UsbEngine.IsWindowsServiceInstalled();
                    if (svcProbe93 && !UsbEngine.IsGuardTaskInstalled()) Environment.Exit(93);

                    // Verifikasi v3.2.9 Test 94: ResolveRelockModeWithSchedule (Buka Sementara / MasterKey selesai mengikuti Jadwal aktif)
                    Dictionary<string, object> relCfg = new Dictionary<string, object>();
                    relCfg["ScheduleEnabled"] = true;
                    relCfg["ScheduleDays"] = "1,2,3,4,5";
                    relCfg["ScheduleStart"] = "08:00";
                    relCfg["ScheduleEnd"] = "17:00";
                    relCfg["ScheduleInsideMode"] = "Safe";
                    relCfg["ScheduleOutsideMode"] = "Full";
                    bool fromSched94;
                    string modeOut94 = UsbEngine.ResolveRelockModeWithSchedule(relCfg, new DateTime(2026, 11, 23, 17, 10, 0), "Safe", out fromSched94);
                    if (!fromSched94 || modeOut94 != "Full" || Convert.ToString(relCfg["ScheduleLastSlot"]) != "OUT") Environment.Exit(94);
                    string modeIn94 = UsbEngine.ResolveRelockModeWithSchedule(relCfg, new DateTime(2026, 11, 23, 10, 30, 0), "Full", out fromSched94);
                    if (!fromSched94 || modeIn94 != "Safe" || Convert.ToString(relCfg["ScheduleLastSlot"]) != "IN") Environment.Exit(94);
                    relCfg["ScheduleEnabled"] = false;
                    string modeNo94 = UsbEngine.ResolveRelockModeWithSchedule(relCfg, new DateTime(2026, 11, 23, 17, 10, 0), "ReadOnly", out fromSched94);
                    if (fromSched94 || modeNo94 != "ReadOnly") Environment.Exit(94);

                    // Verifikasi v3.2.9 Test 95: EnforceActiveLocksPass menjaga TimedUnlockActive aktif sebelum habis (sambil tetap melewati jalur System/Blacklist)
                    string tuDir95 = Path.Combine(tempDir, "tu95");
                    Directory.CreateDirectory(tuDir95);
                    using (UsbEngine tuEng = new UsbEngine(tuDir95, true))
                    {
                        string tuSecFile = Path.Combine(tuDir95, "config", "security.json");
                        tuEng.SaveScheduleConfig(true, "1,2,3,4,5", "08:00", "17:00", "Safe", "Full");
                        string sec95 = File.ReadAllText(tuSecFile);
                        long futureTicks95 = DateTime.UtcNow.AddMinutes(10).Ticks;
                        sec95 = sec95.Replace("\"TimedUnlockActive\":false", "\"TimedUnlockActive\":true");
                        sec95 = sec95.Replace("\"TimedUnlockUntilTicks\":\"0\"", "\"TimedUnlockUntilTicks\":\"" + futureTicks95 + "\"");
                        File.WriteAllText(tuSecFile, sec95);
                        EnforcementResult enf95 = tuEng.EnforceActiveLocksPass();
                        if (enf95.TimedRelockTriggered || enf95.ScheduleSwitched || !tuEng.IsTimedUnlockCurrentlyActive()) Environment.Exit(95);
                    }

                    // Verifikasi v3.3.0 Test 96 & Test 97: Desktop Daftar Klien API (100% offline LAN tanpa Telegram) + Desktop Capture Routing
                    string dHubDir = Path.Combine(tempDir, "desk_hub96");
                    Directory.CreateDirectory(dHubDir);
                    string dRegFile = Path.Combine(dHubDir, "fleet_registry.json");
                    using (UsbEngine dSrv = new UsbEngine(dHubDir, true))
                    {
                        DesktopFleetCaptureResult gotDeskCap = null;
                        dSrv.DesktopFleetCaptureReceived += delegate(DesktopFleetCaptureResult cr) { gotDeskCap = cr; };
                        string dKey = FleetCrypto.GenerateSecretKey();
                        using (FleetHubServer dHub = new FleetHubServer(
                            dRegFile, 0, dKey, true,
                            null, null,
                            delegate(FleetNodeRecord n, string cId, string cNm, string rChat, bool ok, string sum, byte[] ph, bool cam)
                            {
                                // Route through UsbEngine's own OnHubAgentCommandResultReceived via public SendCommandResult test path below
                                if (rChat != null && rChat.StartsWith("DESKTOP:", StringComparison.Ordinal))
                                {
                                    gotDeskCap = new DesktopFleetCaptureResult
                                    {
                                        RequestKey = rChat, DeviceId = n.DeviceId, DisplayLabel = n.DisplayLabel,
                                        IsWebcam = cam, Ok = ok && ph != null && ph.Length > 0, SummaryText = sum
                                    };
                                }
                            }))
                        {
                            string dErr;
                            if (!dHub.Start(out dErr)) Environment.Exit(96);
                            dSrv.AttachFleetHubForTest(dHub);
                            string dUrl = "http://127.0.0.1:" + dHub.BoundPort;

                            // Klien baru daftar (Pending)
                            Dictionary<string, object> hb96 = new Dictionary<string, object>();
                            hb96["deviceId"] = "DK96PC"; hb96["hwHash"] = "HW96"; hb96["machineName"] = "PC-96";
                            string s96, g96, a96, p96, e96; List<FleetCommandItem> c96;
                            if (!FleetAgentClient.SendHeartbeat(dUrl, dKey, hb96, out s96, out g96, out a96, out p96, out c96, out e96) || s96 != "Pending") Environment.Exit(96);

                            // Setujui langsung dari Desktop Server (tanpa Telegram!)
                            string lbl96;
                            if (!dSrv.ApproveFleetNodeFromDesktop("DK96PC", out lbl96)) Environment.Exit(96);
                            string updErr96;
                            if (!dSrv.UpdateFleetNodeIdentityFromDesktop("DK96PC", "LAB-MEJA96", "LAB-UJI", out updErr96)) Environment.Exit(96);

                            // Kirim perintah tunggal & massal dari Desktop Server
                            string stMsg96;
                            if (!dSrv.SendFleetCommandToSingleFromDesktop("DK96PC", "LOCK_FULL", "", out stMsg96)) Environment.Exit(96);
                            int on96, off96;
                            if (dSrv.SendFleetBulkCommandFromDesktop("LAB-UJI", "TIMED_UNLOCK", "15", out on96, out off96) < 1 || on96 < 1) Environment.Exit(96);

                            // Test 97: Desktop SCREENSHOT command queues with DESKTOP: tag & returns photo to Desktop preview
                            if (!dSrv.SendFleetCommandToSingleFromDesktop("DK96PC", "SCREENSHOT", "", out stMsg96)) Environment.Exit(97);
                            if (!FleetAgentClient.SendHeartbeat(dUrl, dKey, hb96, out s96, out g96, out a96, out p96, out c96, out e96)) Environment.Exit(97);
                            FleetCommandItem scrItem97 = null;
                            for (int k = 0; c96 != null && k < c96.Count; k++)
                            {
                                if (c96[k].Cmd == "SCREENSHOT") { scrItem97 = c96[k]; break; }
                            }
                            if (scrItem97 == null || !scrItem97.ReplyChatId.StartsWith("DESKTOP:", StringComparison.Ordinal)) Environment.Exit(97);
                            string fakePng97 = Path.Combine(tempDir, "cap92.png");
                            if (!FleetAgentClient.SendCommandResult(dUrl, dKey, "DK96PC", scrItem97.CmdId, "SCREENSHOT", scrItem97.ReplyChatId, true, "<b>OK</b>", fakePng97, false)) Environment.Exit(97);
                            System.Threading.Thread.Sleep(150);
                            if (gotDeskCap == null || !gotDeskCap.Ok || gotDeskCap.DeviceId != "DK96PC") Environment.Exit(97);

                            // Cabut akses dari Desktop Server
                            if (!dSrv.RejectOrRevokeFleetNodeFromDesktop("DK96PC", out lbl96)) Environment.Exit(96);
                            dSrv.AttachFleetHubForTest(null);
                        }
                    }

                    // Verifikasi v3.3.0 Test 98: Sidebar Daftar Klien hanya muncul pada mode Server (Coordinator)
                    testWin.SwitchFleetRoleForTest("Standalone");
                    if (testWin.IsClientsTabVisibleForTest()) Environment.Exit(98);
                    testWin.SwitchFleetRoleForTest("Agent");
                    if (testWin.IsClientsTabVisibleForTest()) Environment.Exit(98);
                    testWin.SwitchFleetRoleForTest("Coordinator");
                    if (!testWin.IsClientsTabVisibleForTest()) Environment.Exit(98);
                    testWin.SwitchFleetRoleForTest("Standalone");

                    // Verifikasi v3.3.1 Test 99 & Test 100: Notifikasi & log offline LAN (tanpa Telegram), badge log SERVER/KLIEN/KONTROL, serta auto-trim desk_cap_* <= 20 di logs\captures
                    string offHubDir = Path.Combine(tempDir, "off_hub99");
                    Directory.CreateDirectory(offHubDir);
                    string offRegFile = Path.Combine(offHubDir, "fleet_registry.json");
                    using (UsbEngine offSrv = new UsbEngine(offHubDir, true))
                    {
                        List<DesktopFleetAlertEvent> gotAlerts99 = new List<DesktopFleetAlertEvent>();
                        DesktopFleetCaptureResult gotCap100 = null;
                        offSrv.DesktopFleetAlertReceived += delegate(DesktopFleetAlertEvent ae) { lock (gotAlerts99) { gotAlerts99.Add(ae); } };
                        offSrv.DesktopFleetCaptureReceived += delegate(DesktopFleetCaptureResult cr) { gotCap100 = cr; };

                        string offKey = FleetCrypto.GenerateSecretKey();
                        int offPort;
                        string offErr;
                        if (!offSrv.StartFleetHubForTest(offRegFile, offKey, out offPort, out offErr)) Environment.Exit(99);
                        string offUrl = "http://127.0.0.1:" + offPort;

                        // Klien baru daftar saat Telegram kosong -> harus memicu ENROLL alert + tulis log IZIN PC
                        Dictionary<string, object> hb99 = new Dictionary<string, object>();
                        hb99["deviceId"] = "XF99PC"; hb99["hwHash"] = "HW99"; hb99["machineName"] = "PC-OFF99";
                        string s99, g99, a99, p99, e99; List<FleetCommandItem> c99;
                        if (!FleetAgentClient.SendHeartbeat(offUrl, offKey, hb99, out s99, out g99, out a99, out p99, out c99, out e99) || s99 != "Pending")
                        {
                            Console.Error.WriteLine("T99.hb: status=" + s99 + " err=" + e99);
                            Environment.Exit(99);
                        }

                        string lbl99;
                        if (!offSrv.ApproveFleetNodeFromDesktop("XF99PC", out lbl99))
                        {
                            Console.Error.WriteLine("T99.approve failed");
                            Environment.Exit(99);
                        }

                        // Klien kirim OTP_REQUEST (Kirim ke Admin) tanpa Telegram -> harus memicu OTP_REQUEST alert + log IZIN USB
                        string reqErr99;
                        if (!FleetAgentClient.SendEventDetailed(offUrl, offKey, "XF99PC", "OTP_REQUEST", "Permintaan Izin Buka USB", "Butuh akses cetak", "RQ9901", "", "", out reqErr99))
                        {
                            Console.Error.WriteLine("T99.event failed: " + reqErr99);
                            Environment.Exit(99);
                        }

                        bool sawEnroll99 = false, sawOtp99 = false;
                        for (int w = 0; w < 60; w++)
                        {
                            lock (gotAlerts99)
                            {
                                for (int i = 0; i < gotAlerts99.Count; i++)
                                {
                                    if (gotAlerts99[i].Kind == "ENROLL" && gotAlerts99[i].DeviceId == "XF99PC") sawEnroll99 = true;
                                    if (gotAlerts99[i].Kind == "OTP_REQUEST" && gotAlerts99[i].DeviceId == "XF99PC") sawOtp99 = true;
                                }
                            }
                            if (sawEnroll99 && sawOtp99) break;
                            System.Threading.Thread.Sleep(25);
                        }
                        if (!sawEnroll99 || !sawOtp99)
                        {
                            Console.Error.WriteLine("T99.alerts: enroll=" + sawEnroll99 + " otp=" + sawOtp99);
                            Environment.Exit(99);
                        }

                        // Verifikasi pemetaan badge log: IZIN PC, KONTROL, IZIN USB
                        DashboardState offSt99 = offSrv.GetDashboardData();
                        bool bEnroll = false, bKontrol = false, bIzinUsb = false;
                        for (int i = 0; i < offSt99.LogEntries.Count; i++)
                        {
                            string b = offSt99.LogEntries[i].Badge;
                            if (b == "IZIN PC") bEnroll = true;
                            if (b == "KONTROL") bKontrol = true;
                            if (b == "IZIN USB") bIzinUsb = true;
                        }
                        if (!bEnroll || !bKontrol || !bIzinUsb)
                        {
                            Console.Error.WriteLine(string.Format("T99.badges: enroll={0} kontrol={1} izinUsb={2} cnt={3}", bEnroll, bKontrol, bIzinUsb, offSt99.LogEntries.Count));
                            Environment.Exit(99);
                        }

                        // Test 100: Simpan pratinjau desk_cap_* ke logs\captures + auto-trim maksimal 20 file
                        string fakePng100 = Path.Combine(tempDir, "cap92.png");
                        string capDir100 = Path.Combine(offHubDir, "logs", "captures");
                        Directory.CreateDirectory(capDir100);
                        for (int i = 0; i < 23; i++)
                        {
                            File.WriteAllBytes(Path.Combine(capDir100, string.Format("desk_cap_OLD_{0:00}.png", i)), new byte[] { 1, 2, 3, 4 });
                        }
                        string stMsg100;
                        if (!offSrv.SendFleetCommandToSingleFromDesktop("XF99PC", "SCREENSHOT", "", out stMsg100)) Environment.Exit(100);
                        if (!FleetAgentClient.SendHeartbeat(offUrl, offKey, hb99, out s99, out g99, out a99, out p99, out c99, out e99)) Environment.Exit(100);
                        FleetCommandItem scr100 = null;
                        for (int k = 0; c99 != null && k < c99.Count; k++)
                        {
                            if (c99[k].Cmd == "SCREENSHOT") { scr100 = c99[k]; break; }
                        }
                        if (scr100 == null) Environment.Exit(100);
                        if (!FleetAgentClient.SendCommandResult(offUrl, offKey, "XF99PC", scr100.CmdId, "SCREENSHOT", scr100.ReplyChatId, true, "<b>OK100</b>", fakePng100, false)) Environment.Exit(100);
                        for (int w = 0; w < 60 && gotCap100 == null; w++) System.Threading.Thread.Sleep(25);
                        if (gotCap100 == null || !gotCap100.Ok || string.IsNullOrEmpty(gotCap100.SavedImagePath) || !File.Exists(gotCap100.SavedImagePath)) Environment.Exit(100);
                        if (!string.Equals(Path.GetFileName(Path.GetDirectoryName(gotCap100.SavedImagePath)), "captures", StringComparison.OrdinalIgnoreCase)) Environment.Exit(100);
                        string[] leftDeskCaps = Directory.GetFiles(capDir100, "desk_cap_*.*");
                        if (leftDeskCaps.Length > 20 || leftDeskCaps.Length < 1) Environment.Exit(100);

                        offSrv.StopFleetHubServer();
                    }

                    // Verifikasi v3.4.0 Test 101: Pill peran global header, penanda cakupan Server di sidebar, dan mode Read-Only kebijakan pada PC Klien
                    testWin.SwitchFleetRoleForTest("Standalone");
                    if (testWin.GetHeaderRoleTextForTest() != "Mandiri" ||
                        testWin.IsPolicyWriteLockedForClientForTest() ||
                        testWin.IsClientsTabVisibleForTest())
                    {
                        Environment.Exit(101);
                    }
                    testWin.SwitchFleetRoleForTest("Coordinator");
                    if (!testWin.GetHeaderRoleTextForTest().StartsWith("Server", StringComparison.Ordinal) ||
                        testWin.IsPolicyWriteLockedForClientForTest() ||
                        !testWin.IsClientsTabVisibleForTest())
                    {
                        Environment.Exit(101);
                    }
                    testWin.SwitchFleetRoleForTest("Agent");
                    if (!testWin.GetHeaderRoleTextForTest().StartsWith("Klien", StringComparison.Ordinal) ||
                        !testWin.IsPolicyWriteLockedForClientForTest() ||
                        testWin.IsClientsTabVisibleForTest())
                    {
                        Environment.Exit(101);
                    }
                    testWin.SwitchFleetRoleForTest("Standalone");

                    // Verifikasi v3.4.0 Test 102: Halaman awal aplikasi saat mode Server langsung ke Daftar Klien, Mandiri/Klien ke Kontrol USB
                    if (MainWindow.ResolveInitialTabForRole("Coordinator") != MainWindow.TabClients ||
                        MainWindow.ResolveInitialTabForRole("Standalone") != MainWindow.TabControl ||
                        MainWindow.ResolveInitialTabForRole("Agent") != MainWindow.TabControl)
                    {
                        Environment.Exit(102);
                    }
                    DashboardState srvLandingSt = engine.GetDashboardData();
                    srvLandingSt.FleetRole = "Coordinator";
                    MainWindow srvLandingWin = new MainWindow(engine, srvLandingSt, true);
                    if (srvLandingWin.GetActiveTabIndexForTest() != MainWindow.TabClients) Environment.Exit(102);
                    srvLandingWin.Close();

                    // Verifikasi v3.4.1 Test 103-107: Integritas kebijakan & konfigurasi Server <-> Klien
                    string polSrvDir = Path.Combine(tempDir, "pol_srv103");
                    string polCliDir = Path.Combine(tempDir, "pol_cli103");
                    Directory.CreateDirectory(polSrvDir);
                    Directory.CreateDirectory(polCliDir);
                    using (UsbEngine polSrv = new UsbEngine(polSrvDir, true))
                    using (UsbEngine polCli = new UsbEngine(polCliDir, true))
                    {
                        string polKey = FleetCrypto.GenerateSecretKey();
                        polSrv.SaveFleetAndNotifyConfig("Coordinator", "SRV-103", "LAB", 47821, "", polKey, true, true, true, true, true, "", "", "", "", true);
                        polSrv.SeedPolicyTestStateForTest(true, false, false, "Safe", "12345=999999");
                        polSrv.SeedClientPolicyTestStateForTest(true, false);

                        // Test 103: ExportAgentConfigFile tidak boleh membawa Anti-Unplug lokal PC Server & hash lama; status Anti-Unplug ikut Kebijakan Klien dengan baseline lokal Klien tetap terjaga
                        string agCfgFile = Path.Combine(tempDir, "klien103.usblock");
                        polSrv.ExportAgentConfigFile(agCfgFile);
                        polCli.ImportConfigFile(agCfgFile);
                        DashboardState cliSt103 = polCli.GetDashboardData();
                        if (cliSt103.FleetRole != "Agent" || cliSt103.AntiUnplugEnabled || cliSt103.AntiUnplugCount != 0 || !string.IsNullOrEmpty(cliSt103.HubPolicyHash) || !cliSt103.MasterKeyEnabled)
                        {
                            Console.Error.WriteLine("T103.a failed");
                            Environment.Exit(103);
                        }
                        // Saat Server mengaktifkan Anti-Unplug di Kebijakan Klien, Klien menjaga baseline periferal lokalnya sendiri (bukan periferal PC Server)
                        polCli.SeedPolicyTestStateForTest(true, false, false, "Safe", "USED99=111111");
                        polSrv.SetClientPolicyBoolFlag("AntiUnplugEnabled", true, "Anti-Unplug Klien");
                        string agCfgFile2 = Path.Combine(tempDir, "klien103b.usblock");
                        polSrv.ExportAgentConfigFile(agCfgFile2);
                        polCli.ImportConfigFile(agCfgFile2);
                        DashboardState cliSt103b = polCli.GetDashboardData();
                        if (!cliSt103b.AntiUnplugEnabled || cliSt103b.AntiUnplugCount != 1)
                        {
                            Console.Error.WriteLine("T103.b failed");
                            Environment.Exit(103);
                        }
                        // Saat Server mematikan Anti-Unplug di Kebijakan Klien -> Klien wajib mematikan Anti-Unplug & membersihkan baseline
                        polSrv.SetClientPolicyBoolFlag("AntiUnplugEnabled", false, "Anti-Unplug Klien");
                        polCli.ImportConfigFile(agCfgFile);
                        DashboardState cliSt103c = polCli.GetDashboardData();
                        if (cliSt103c.AntiUnplugEnabled || cliSt103c.AntiUnplugCount != 0)
                        {
                            Console.Error.WriteLine("T103.c failed");
                            Environment.Exit(103);
                        }

                        // Test 104: HubPolicyAppliedHash wajib direset saat Klien pindah peran (Agent -> Standalone -> Agent) atau ganti Server
                        string srvHash104, srvEnc104;
                        polSrv.BuildHubSharedPolicySnapshot(polKey, out srvHash104, out srvEnc104);
                        bool appNew104;
                        if (!polCli.ApplyHubSharedPolicyPayload(polKey, srvHash104, srvEnc104, out appNew104) || !appNew104) Environment.Exit(104);
                        if (string.IsNullOrEmpty(polCli.GetDashboardData().HubPolicyHash)) Environment.Exit(104);
                        polCli.SaveFleetAndNotifyConfig("Standalone", "CLI-104", "LAB", 47821, "", "", false, false, false, false, false, "", "", "", "", false);
                        if (!string.IsNullOrEmpty(polCli.GetDashboardData().HubPolicyHash)) Environment.Exit(104);
                        polCli.SaveFleetAndNotifyConfig("Agent", "CLI-104", "LAB", 47821, "http://127.0.0.1:47821", polKey, true, false, false, false, true, "", "", "", "", false);
                        if (!string.IsNullOrEmpty(polCli.GetDashboardData().HubPolicyHash)) Environment.Exit(104);
                        // Sekarang sync ulang dengan hash Server yang SAMA harus berhasil menarik ulang (appliedNew == true)
                        if (!polCli.ApplyHubSharedPolicyPayload(polKey, srvHash104, srvEnc104, out appNew104) || !appNew104) Environment.Exit(104);

                        // Test 105: Jika Server menonaktifkan MasterKey di Kebijakan Klien saat MasterKeyUnlockActive sedang true di Klien -> langsung relock & clear flag
                        polCli.SeedPolicyTestStateForTest(false, true, true, "Safe", "USED99=111111");
                        polSrv.SeedClientPolicyTestStateForTest(false, false);
                        string srvHash105, srvEnc105;
                        polSrv.BuildHubSharedPolicySnapshot(polKey, out srvHash105, out srvEnc105);
                        bool appNew105;
                        if (!polCli.ApplyHubSharedPolicyPayload(polKey, srvHash105, srvEnc105, out appNew105) || !appNew105) Environment.Exit(105);
                        DashboardState cliSt105 = polCli.GetDashboardData();
                        bool rawMkAct105;
                        string curMode105;
                        polCli.GetMasterKeyRawStateForTest(out rawMkAct105, out curMode105);
                        if (cliSt105.MasterKeyEnabled || cliSt105.MasterKeyUnlockActive || rawMkAct105 || curMode105 != "Safe")
                        {
                            Console.Error.WriteLine(string.Format("T105 failed: mkEn={0} mkAct={1} rawAct={2} mode={3}", cliSt105.MasterKeyEnabled, cliSt105.MasterKeyUnlockActive, rawMkAct105, curMode105));
                            Environment.Exit(105);
                        }

                        // Test 106: Simpan Nama PC & Grup di Klien tidak menimpa opsi bukti tersinkron Server (Screenshot/Webcam/BootNotify)
                        polSrv.SetClientPolicyBoolFlag("WebcamOnViolation", true, "Webcam Test 106");
                        polSrv.SetClientPolicyBoolFlag("BootNotifyEnabled", true, "Boot Test 106");
                        string srvHash106, srvEnc106;
                        polSrv.BuildHubSharedPolicySnapshot(polKey, out srvHash106, out srvEnc106);
                        bool appNew106;
                        polCli.ApplyHubSharedPolicyPayload(polKey, srvHash106, srvEnc106, out appNew106);
                        polCli.SaveFleetAndNotifyConfig("Agent", "MEJA-106", "LAB-2", 47821, "http://127.0.0.1:47821", polKey, true, false, false, false, true, "", "", "", "", false);
                        DashboardState cliSt106 = polCli.GetDashboardData();
                        if (!cliSt106.ScreenshotOnViolation || !cliSt106.WebcamOnViolation || !cliSt106.BootNotifyEnabled)
                        {
                            Console.Error.WriteLine("T106 failed: evidence flags overwritten");
                            Environment.Exit(106);
                        }

                        // Test 107: GET /api/fleet/policy menolak Pending (403), mengizinkan Approved, dan sync tetap menjaga UsedOtpTokens lokal Klien
                        string reg107 = Path.Combine(polSrvDir, "fleet_registry.json");
                        int port107;
                        string err107;
                        if (!polSrv.StartFleetHubForTest(reg107, polKey, out port107, out err107)) Environment.Exit(107);
                        // Refresh snapshot on active test hub
                        polSrv.SaveFleetAndNotifyConfig("Coordinator", "SRV-103", "LAB", port107, "", polKey, true, true, true, true, true, "", "", "", "", true);
                        string url107 = "http://127.0.0.1:" + port107;
                        Dictionary<string, object> hb107 = new Dictionary<string, object>();
                        hb107["deviceId"] = "PK77PC"; hb107["hwHash"] = "HW77"; hb107["machineName"] = "PC-77";
                        string s107, g107, a107, p107, e107; List<FleetCommandItem> c107;
                        if (!FleetAgentClient.SendHeartbeat(url107, polKey, hb107, out s107, out g107, out a107, out p107, out c107, out e107) || s107 != "Pending") Environment.Exit(107);
                        string fHash107, fEnc107, fErr107;
                        if (FleetAgentClient.FetchSharedPolicy(url107, polKey, "PK77PC", out fHash107, out fEnc107, out fErr107))
                        {
                            Console.Error.WriteLine("T107 failed: Pending client allowed to fetch policy");
                            Environment.Exit(107);
                        }
                        string lbl107;
                        if (!polSrv.ApproveFleetNodeFromDesktop("PK77PC", out lbl107)) Environment.Exit(107);
                        if (!FleetAgentClient.FetchSharedPolicy(url107, polKey, "PK77PC", out fHash107, out fEnc107, out fErr107))
                        {
                            Console.Error.WriteLine("T107 failed: Approved client blocked from fetching policy: " + fErr107);
                            Environment.Exit(107);
                        }
                        // Pastikan UsedOtpTokens lokal Klien tetap utuh setelah policy sync
                        if (polCli.GetUsedOtpTokensForTest() != "USED99=111111")
                        {
                            Console.Error.WriteLine("T107 failed: UsedOtpTokens overwritten");
                            Environment.Exit(107);
                        }

                        // Test 108: Sync Whitelist & MasterKey dari Kebijakan Klien pada Klien terkunci memperbarui daftar AllowDeviceIDs & target Start USBSTOR (4 <-> 3)
                        polCli.SeedStorageLockAndWhitelistForTest("Locked", false);
                        polSrv.SeedClientPolicyTestStateForTest(false, false);
                        string h108a, e108a; bool n108a;
                        polSrv.BuildHubSharedPolicySnapshot(polKey, out h108a, out e108a);
                        polCli.ApplyHubSharedPolicyPayload(polKey, h108a, e108a, out n108a);
                        int stDrv108;
                        List<string> allow108 = polCli.ComputeAllowDeviceIdsForTest(out stDrv108);
                        if (allow108.Count != 0 || stDrv108 != 4)
                        {
                            Console.Error.WriteLine("T108.a failed: cnt=" + allow108.Count + " drv=" + stDrv108);
                            Environment.Exit(108);
                        }
                        // Server aktifkan MasterKey Klien -> sync ke Klien -> AllowDeviceIDs terisi + USBSTOR wajib jadi 3
                        polSrv.SeedClientPolicyTestStateForTest(true, false);
                        polSrv.BuildHubSharedPolicySnapshot(polKey, out h108a, out e108a);
                        if (!polCli.ApplyHubSharedPolicyPayload(polKey, h108a, e108a, out n108a) || !n108a) Environment.Exit(108);
                        allow108 = polCli.ComputeAllowDeviceIdsForTest(out stDrv108);
                        if (allow108.Count < 1 || stDrv108 != 3)
                        {
                            Console.Error.WriteLine("T108.b failed: cnt=" + allow108.Count + " drv=" + stDrv108);
                            Environment.Exit(108);
                        }
                        // Server hapus MasterKey Klien & tambah Whitelist Serial Klien -> sync ke Klien -> AllowDeviceIDs hanya berisi InstanceId Whitelist + USBSTOR tetap 3
                        polSrv.SeedClientPolicyTestStateForTest(false, true);
                        polSrv.BuildHubSharedPolicySnapshot(polKey, out h108a, out e108a);
                        if (!polCli.ApplyHubSharedPolicyPayload(polKey, h108a, e108a, out n108a) || !n108a) Environment.Exit(108);
                        allow108 = polCli.ComputeAllowDeviceIdsForTest(out stDrv108);
                        if (allow108.Count != 1 || allow108[0] != "USB\\VID_0781&PID_5581\\SNTEST108" || stDrv108 != 3)
                        {
                            Console.Error.WriteLine("T108.c failed: cnt=" + allow108.Count + " drv=" + stDrv108);
                            Environment.Exit(108);
                        }
                        // Server kosongkan Whitelist Klien -> sync ke Klien -> AllowDeviceIDs kosong + USBSTOR kembali ke 4
                        polSrv.SeedClientPolicyTestStateForTest(false, false);
                        polSrv.BuildHubSharedPolicySnapshot(polKey, out h108a, out e108a);
                        if (!polCli.ApplyHubSharedPolicyPayload(polKey, h108a, e108a, out n108a) || !n108a) Environment.Exit(108);
                        allow108 = polCli.ComputeAllowDeviceIdsForTest(out stDrv108);
                        if (allow108.Count != 0 || stDrv108 != 4)
                        {
                            Console.Error.WriteLine("T108.d failed: cnt=" + allow108.Count + " drv=" + stDrv108);
                            Environment.Exit(108);
                        }

                        // Verifikasi v3.5.0 Test 109: Isolasi total aturan lokal PC Server vs Kebijakan Klien (client_policy.json)
                        string isoSrvDir109 = Path.Combine(tempDir, "iso_srv109");
                        string isoCliDir109 = Path.Combine(tempDir, "iso_cli109");
                        Directory.CreateDirectory(isoSrvDir109);
                        Directory.CreateDirectory(isoCliDir109);
                        using (UsbEngine srv109 = new UsbEngine(isoSrvDir109, true))
                        using (UsbEngine cli109 = new UsbEngine(isoCliDir109, true))
                        {
                            string k109 = FleetCrypto.GenerateSecretKey();
                            srv109.SaveFleetAndNotifyConfig("Coordinator", "SRV-109", "LAB-109", 47821, "", k109, false, false, false, false, false, "", "", "");
                            cli109.SaveFleetAndNotifyConfig("Agent", "CLI-109", "LAB-109", 47821, "http://127.0.0.1:47821", k109, false, false, false, false, false, "", "", "");

                            // Ubah PIN (global terpadu) & jadwal lokal PC Server -> PIN sinkron ke ClientPolicy, jadwal lokal tetap terisolasi!
                            srv109.SavePinWithRecovery("1111");
                            srv109.SaveScheduleConfig(true, "1,2,3", "08:00", "12:00", "ReadOnly", "Full");
                            DashboardState st109a = srv109.GetDashboardData();
                            if (!st109a.PinEnabled || !st109a.ClientPolicy.PinEnabled || !st109a.ScheduleEnabled || st109a.ClientPolicy.ScheduleEnabled)
                            {
                                Console.Error.WriteLine("T109.a failed: unified PIN or local schedule isolation mismatch");
                                Environment.Exit(109);
                            }

                            // Ubah PIN terpadu ke 7788 & Kebijakan Klien (LockRegedit, LockTaskManager, MalwareShield) -> PIN ikut terpadu 7788, tetapi Kunci Sistem Klien TIDAK boleh mengunci Server!
                            srv109.SetClientPolicyPinWithRecovery("7788");
                            srv109.SetClientPolicyBoolFlag("LockRegedit", true, "Regedit Klien");
                            srv109.SetClientPolicyBoolFlag("LockTaskManager", true, "TaskMgr Klien");
                            srv109.SetClientPolicyBoolFlag("MalwareShieldEnabled", true, "Perisai Klien");
                            DashboardState st109b = srv109.GetDashboardData();
                            if (!srv109.VerifyStartupPin("7788", 1) || srv109.VerifyStartupPin("1111", 1))
                            {
                                Console.Error.WriteLine("T109.b failed: unified PIN did not stay synchronized on Server");
                                Environment.Exit(109);
                            }
                            if (st109b.LockRegedit || st109b.LockTaskManager || st109b.MalwareShieldEnabled)
                            {
                                Console.Error.WriteLine("T109.c failed: client_policy overwrote server local locks");
                                Environment.Exit(109);
                            }

                            // Sync ke Klien -> Klien menerima PIN 7788 & LockRegedit/TaskMgr/MalwareShield (bukan ScheduleEnabled lokal)
                            string h109, e109; bool a109;
                            srv109.BuildHubSharedPolicySnapshot(k109, out h109, out e109);
                            if (!cli109.ApplyHubSharedPolicyPayload(k109, h109, e109, out a109) || !a109) Environment.Exit(109);
                            if (!cli109.VerifyStartupPin("7788", 1) || cli109.VerifyStartupPin("1111", 1))
                            {
                                Console.Error.WriteLine("T109.d failed: client did not receive unified PIN");
                                Environment.Exit(109);
                            }
                            DashboardState cSt109 = cli109.GetDashboardData();
                            if (!cSt109.LockRegedit || !cSt109.LockTaskManager || !cSt109.MalwareShieldEnabled || cSt109.ScheduleEnabled)
                            {
                                Console.Error.WriteLine("T109.e failed: client policy flags mismatch");
                                Environment.Exit(109);
                            }

                            // Verifikasi Test 110: Unified PIN + PIN Sementara Server & Regenerate + Multi-MasterKey + ExportAgentConfigFile
                            if (!srv109.VerifyClientPolicyPin("7788") || srv109.VerifyClientPolicyPin("1111"))
                            {
                                Console.Error.WriteLine("T110.v failed: VerifyClientPolicyPin mismatch");
                                Environment.Exit(110);
                            }
                            string srvTp110 = srv109.GetCurrentServerTempPin();
                            string cliTp110 = cli109.GetCurrentServerTempPin();
                            if (string.IsNullOrEmpty(srvTp110) || srvTp110 != cliTp110)
                            {
                                srvTp110 = srv109.GetCurrentServerTempPin();
                                cliTp110 = cli109.GetCurrentServerTempPin();
                            }
                            if (string.IsNullOrEmpty(srvTp110) || srvTp110 != cliTp110)
                            {
                                Console.Error.WriteLine("T110.a failed: temp pin mismatch");
                                Environment.Exit(110);
                            }
                            string regenTp110 = srv109.RegenerateClientPolicyTempPin();
                            string curTpAfter110 = srv109.GetCurrentServerTempPin();
                            if (curTpAfter110 != regenTp110)
                            {
                                srvTp110 = curTpAfter110;
                                regenTp110 = srv109.RegenerateClientPolicyTempPin();
                                curTpAfter110 = srv109.GetCurrentServerTempPin();
                            }
                            if (string.IsNullOrEmpty(regenTp110) || regenTp110.Length != 7 || regenTp110[3] != '-' ||
                                regenTp110 == srvTp110 || curTpAfter110 != regenTp110)
                            {
                                Console.Error.WriteLine("T110.r failed: RegenerateClientPolicyTempPin did not produce fresh PIN");
                                Environment.Exit(110);
                            }
                            if (!srv109.SetClientPolicyPinEnabled(false) || srv109.GetDashboardData().ClientPolicy.PinEnabled || srv109.GetDashboardData().PinEnabled || !srv109.GetDashboardData().ClientPolicy.HasPinHash)
                            {
                                Console.Error.WriteLine("T110.t1 failed: SetClientPolicyPinEnabled(false) unified mismatch");
                                Environment.Exit(110);
                            }
                            if (!srv109.SetClientPolicyPinEnabled(true) || !srv109.GetDashboardData().ClientPolicy.PinEnabled || !srv109.GetDashboardData().PinEnabled || !srv109.VerifyClientPolicyPin("7788"))
                            {
                                Console.Error.WriteLine("T110.t2 failed: SetClientPolicyPinEnabled(true) unified mismatch");
                                Environment.Exit(110);
                            }
                            if (!srv109.VerifyLocalPinExact("7788") || srv109.VerifyLocalPinExact("1111"))
                            {
                                Console.Error.WriteLine("T110.lv failed: VerifyLocalPinExact unified mismatch");
                                Environment.Exit(110);
                            }
                            if (!srv109.SetPinEnabled(false) || srv109.GetDashboardData().PinEnabled || srv109.GetDashboardData().ClientPolicy.PinEnabled || !srv109.GetDashboardData().HasPinHash)
                            {
                                Console.Error.WriteLine("T110.lt1 failed: SetPinEnabled(false) unified mismatch");
                                Environment.Exit(110);
                            }
                            if (!srv109.SetPinEnabled(true) || !srv109.GetDashboardData().PinEnabled || !srv109.GetDashboardData().ClientPolicy.PinEnabled || !srv109.VerifyLocalPinExact("7788"))
                            {
                                Console.Error.WriteLine("T110.lt2 failed: SetPinEnabled(true) unified mismatch");
                                Environment.Exit(110);
                            }
                            string regenLoc110 = srv109.RegenerateLocalTempPin();
                            if (string.IsNullOrEmpty(regenLoc110) || regenLoc110.Length != 7 || regenLoc110[3] != '-')
                            {
                                Console.Error.WriteLine("T110.lr failed: RegenerateLocalTempPin invalid format");
                                Environment.Exit(110);
                            }
                            // Multi-MasterKey: 2 keys added -> syncs both to client -> toggle Mati/Aktif preserves both -> remove 1 leaves other
                            srv109.AddClientPolicyMasterKeyRawForTest("Admin Key 1", "USB\\VID_1111&PID_0001", "SERKEY1", "USB\\VID_1111&PID_0001\\SERKEY1");
                            srv109.AddClientPolicyMasterKeyRawForTest("Admin Key 2", "USB\\VID_2222&PID_0002", "SERKEY2", "USB\\VID_2222&PID_0002\\SERKEY2");
                            if (srv109.GetDashboardData().ClientPolicy.MasterKeys.Count != 2)
                            {
                                Console.Error.WriteLine("T110.mk1 failed: expected 2 client policy master keys");
                                Environment.Exit(110);
                            }
                            string mkHash110, mkEnc110;
                            srv109.BuildHubSharedPolicySnapshot(k109, out mkHash110, out mkEnc110);
                            bool mkApplied110;
                            if (!cli109.ApplyHubSharedPolicyPayload(k109, mkHash110, mkEnc110, out mkApplied110) || !mkApplied110)
                            {
                                Console.Error.WriteLine("T110.mk2 failed: client did not apply multi-masterkey policy");
                                Environment.Exit(110);
                            }
                            if (!cli109.IsNodeMatchingMasterKeyForTest("USB\\VID_1111&PID_0001\\SERKEY1") ||
                                !cli109.IsNodeMatchingMasterKeyForTest("USB\\VID_2222&PID_0002\\SERKEY2") ||
                                cli109.IsNodeMatchingMasterKeyForTest("USB\\VID_3333&PID_0003\\OTHER"))
                            {
                                Console.Error.WriteLine("T110.mk3 failed: client did not match both master keys");
                                Environment.Exit(110);
                            }
                            if (!srv109.SetClientPolicyMasterKeyEnabled(false) || srv109.GetDashboardData().ClientPolicy.MasterKeyEnabled || srv109.GetDashboardData().ClientPolicy.MasterKeys.Count != 2)
                            {
                                Console.Error.WriteLine("T110.mk4 failed: SetClientPolicyMasterKeyEnabled(false) lost keys");
                                Environment.Exit(110);
                            }
                            if (!srv109.SetClientPolicyMasterKeyEnabled(true) || !srv109.GetDashboardData().ClientPolicy.MasterKeyEnabled)
                            {
                                Console.Error.WriteLine("T110.mk5 failed: SetClientPolicyMasterKeyEnabled(true) failed");
                                Environment.Exit(110);
                            }
                            if (!srv109.RemoveClientPolicyMasterKey("USB\\VID_1111&PID_0001\\SERKEY1", "USB\\VID_1111&PID_0001", "SERKEY1") ||
                                srv109.GetDashboardData().ClientPolicy.MasterKeys.Count != 1 ||
                                srv109.GetDashboardData().ClientPolicy.MasterKeySerial != "SERKEY2")
                            {
                                Console.Error.WriteLine("T110.mk6 failed: removing key 1 did not leave key 2 intact");
                                Environment.Exit(110);
                            }
                            string exp110 = Path.Combine(tempDir, "klien110.usblock");
                            srv109.ExportAgentConfigFile(exp110);
                            string impDir110 = Path.Combine(tempDir, "imp110");
                            Directory.CreateDirectory(impDir110);
                            using (UsbEngine imp110 = new UsbEngine(impDir110, true))
                            {
                                imp110.ImportConfigFile(exp110);
                                DashboardState impSt110 = imp110.GetDashboardData();
                                if (!imp110.VerifyStartupPin("7788", 1) || imp110.VerifyStartupPin("1111", 1) || !impSt110.LockTaskManager || impSt110.ScheduleEnabled)
                                {
                                    Console.Error.WriteLine("T110.b failed: ExportAgentConfigFile leaked local config instead of client_policy");
                                    Environment.Exit(110);
                                }
                            }
                            srv109.CopyLocalConfigToClientPolicy();
                            DashboardState copiedSt110 = srv109.GetDashboardData();
                            if (!copiedSt110.ClientPolicy.ScheduleEnabled || copiedSt110.ClientPolicy.ScheduleDays != "1,2,3")
                            {
                                Console.Error.WriteLine("T110.c failed: CopyLocalConfigToClientPolicy did not copy schedule");
                                Environment.Exit(110);
                            }
                        }

                        // Verifikasi v3.5.0 Test 111: Menu Kebijakan Klien hanya tampil di mode Server & header sidebar berubah menjadi PC SERVER (LOKAL) vs PROTEKSI
                        testWin.SwitchFleetRoleForTest("Standalone");
                        if (testWin.IsClientPolicyTabVisibleForTest() || testWin.GetProtectionSectionHeaderForTest() != "PROTEKSI")
                        {
                            Console.Error.WriteLine("T111.a failed");
                            Environment.Exit(111);
                        }
                        testWin.SwitchFleetRoleForTest("Agent");
                        if (testWin.IsClientPolicyTabVisibleForTest() || testWin.GetProtectionSectionHeaderForTest() != "PROTEKSI")
                        {
                            Console.Error.WriteLine("T111.b failed");
                            Environment.Exit(111);
                        }
                        testWin.SwitchFleetRoleForTest("Coordinator");
                        if (!testWin.IsClientPolicyTabVisibleForTest() || testWin.GetProtectionSectionHeaderForTest() != "PC SERVER (LOKAL)")
                        {
                            Console.Error.WriteLine("T111.c failed");
                            Environment.Exit(111);
                        }
                        testWin.SwitchTabForTest(MainWindow.TabClientPolicy);
                        testWin.SwitchClientPolicySubTabForTest(2);
                        if (testWin.GetActiveTabIndexForTest() != MainWindow.TabClientPolicy || testWin.GetClientPolicySubTabForTest() != 2)
                        {
                            Console.Error.WriteLine("T111.d failed");
                            Environment.Exit(111);
                        }
                        testWin.SwitchFleetRoleForTest("Standalone");

                        // Verifikasi v3.5.1 Test 112: Penguncian engine-level di mode Klien (Agent) untuk seluruh aturan sistem terikat Server + sync MinimizeToTray & AntiUnplugEnabled
                        string agLockSrvDir = Path.Combine(tempDir, "aglock_srv112");
                        string agLockCliDir = Path.Combine(tempDir, "aglock_cli112");
                        Directory.CreateDirectory(agLockSrvDir);
                        Directory.CreateDirectory(agLockCliDir);
                        using (UsbEngine srv112 = new UsbEngine(agLockSrvDir, true))
                        using (UsbEngine cli112 = new UsbEngine(agLockCliDir, true))
                        {
                            string k112 = FleetCrypto.GenerateSecretKey();
                            srv112.SaveFleetAndNotifyConfig("Coordinator", "SRV-112", "LAB-112", 47821, "", k112, false, false, false, false, false, "", "", "");
                            cli112.SaveFleetAndNotifyConfig("Agent", "CLI-112", "LAB-112", 47821, "http://127.0.0.1:47821", k112, false, false, false, false, false, "", "", "");

                            Action<string, Action> assertAgentLocked = delegate(string tag, Action act)
                            {
                                bool threw = false;
                                try { act(); }
                                catch (InvalidOperationException) { threw = true; }
                                if (!threw)
                                {
                                    Console.Error.WriteLine("T112 failed: Agent allowed local mutation -> " + tag);
                                    Environment.Exit(112);
                                }
                            };

                            assertAgentLocked("SavePinWithRecovery", delegate { cli112.SavePinWithRecovery("4321"); });
                            assertAgentLocked("DisablePin", delegate { cli112.DisablePin(); });
                            assertAgentLocked("SetPinEnabled", delegate { cli112.SetPinEnabled(false); });
                            assertAgentLocked("RegenerateLocalTempPin", delegate { cli112.RegenerateLocalTempPin(); });
                            assertAgentLocked("SetSystemLockOptions", delegate { cli112.SetSystemLockOptions(true, true, true, true, true); });
                            assertAgentLocked("SetMinimizeToTray", delegate { cli112.SetMinimizeToTray(false); });
                            assertAgentLocked("SetAntiUnplugEnabled", delegate { cli112.SetAntiUnplugEnabled(true); });
                            assertAgentLocked("SetMalwareShieldEnabled", delegate { cli112.SetMalwareShieldEnabled(true); });
                            assertAgentLocked("SetAntiBadUsbEnabled", delegate { cli112.SetAntiBadUsbEnabled(true); });
                            assertAgentLocked("SetFileAuditEnabled", delegate { cli112.SetFileAuditEnabled(true); });
                            assertAgentLocked("SetGuardTaskEnabled(false)", delegate { cli112.SetGuardTaskEnabled(false); });
                            assertAgentLocked("SetGuardTaskEnabled(true)", delegate { cli112.SetGuardTaskEnabled(true); });
                            assertAgentLocked("AddBlacklistFromMetadata", delegate { cli112.AddBlacklistFromMetadata("BlokirUji", "USB\\VID_1234&PID_5678", "SN112", "", "Serial", "Uji"); });
                            assertAgentLocked("ClearMasterKey", delegate { cli112.ClearMasterKey(); });
                            assertAgentLocked("SaveScheduleConfig", delegate { cli112.SaveScheduleConfig(true, "1,2,3,4,5", "08:00", "17:00", "Safe", "Full"); });
                            assertAgentLocked("SaveIdleLockConfig", delegate { cli112.SaveIdleLockConfig(true, 10, "Full"); });
                            assertAgentLocked("SavePowerScheduleConfig", delegate { cli112.SavePowerScheduleConfig(true, "Shutdown", "1,2,3,4,5", "17:30", 60); });
                            assertAgentLocked("SaveLocalWakeScheduleConfig", delegate { cli112.SaveLocalWakeScheduleConfig(true, "1,2,3,4,5", "07:25"); });
                            assertAgentLocked("ClearLogs", delegate { cli112.ClearLogs(); });
                            assertAgentLocked("ClearUsbHistory", delegate { cli112.ClearUsbHistory(); });
                            assertAgentLocked("ClearAllQuarantine", delegate { cli112.ClearAllQuarantine(); });

                            // Sync MinimizeToTray=false & AntiUnplugEnabled=true dari Kebijakan Klien Server -> Klien menerima tanpa error
                            srv112.SetClientPolicyBoolFlag("MinimizeToTray", false, "Tutup ke Tray Klien");
                            srv112.SetClientPolicyBoolFlag("AntiUnplugEnabled", true, "Alarm Anti-Cabut Klien");
                            string h112, e112; bool a112;
                            srv112.BuildHubSharedPolicySnapshot(k112, out h112, out e112);
                            if (!cli112.ApplyHubSharedPolicyPayload(k112, h112, e112, out a112) || !a112)
                            {
                                Console.Error.WriteLine("T112.sync failed");
                                Environment.Exit(112);
                            }
                            DashboardState st112 = cli112.GetDashboardData();
                            if (st112.MinimizeToTray || !st112.AntiUnplugEnabled)
                            {
                                Console.Error.WriteLine(string.Format("T112.flags failed: tray={0} unplug={1}", st112.MinimizeToTray, st112.AntiUnplugEnabled));
                                Environment.Exit(112);
                            }

                            // Pindah kembali ke Mandiri -> mutator lokal harus bisa dipakai lagi
                            cli112.SaveFleetAndNotifyConfig("Standalone", "CLI-112", "LAB-112", 47821, "", "", false, false, false, false, false, "", "", "");
                            cli112.SetMinimizeToTray(true);
                            cli112.ClearLogs();
                            if (!cli112.GetDashboardData().MinimizeToTray)
                            {
                                Console.Error.WriteLine("T112.standalone failed");
                                Environment.Exit(112);
                            }
                        }

                        // Verifikasi v3.5.1 Test 113: Seluruh kontrol sistem terikat Server terkunci Read-Only di UI mode Klien dan terbuka di Mandiri/Server
                        testWin.SwitchFleetRoleForTest("Agent");
                        if (!testWin.AreAllClientSystemPoliciesLockedForTest())
                        {
                            Console.Error.WriteLine("T113.a failed: not all client controls locked in Agent mode");
                            Environment.Exit(113);
                        }
                        testWin.SwitchFleetRoleForTest("Standalone");
                        if (!testWin.AreAllClientSystemPoliciesUnlockedForTest())
                        {
                            Console.Error.WriteLine("T113.b failed: controls remained locked in Standalone mode");
                            Environment.Exit(113);
                        }
                        testWin.SwitchFleetRoleForTest("Coordinator");
                        if (!testWin.AreAllClientSystemPoliciesUnlockedForTest())
                        {
                            Console.Error.WriteLine("T113.c failed: controls remained locked in Coordinator mode");
                            Environment.Exit(113);
                        }
                        testWin.SwitchFleetRoleForTest("Standalone");

                        // Verifikasi v3.5.2 Test 114: SemVer comparator + indikator UI pembaruan dari Server di mode Klien
                        if (!FleetCrypto.IsNewerVersion("v3.5.2", "v3.5.1") ||
                            !FleetCrypto.IsNewerVersion("v3.6.0", "v3.5.9") ||
                            !FleetCrypto.IsNewerVersion("4.0.0.0", "v3.9.9") ||
                            FleetCrypto.IsNewerVersion("v3.5.2", "v3.5.2") ||
                            FleetCrypto.IsNewerVersion("v3.5.0", "v3.5.2") ||
                            FleetCrypto.IsNewerVersion("", "v3.5.2"))
                        {
                            Console.Error.WriteLine("T114.semver failed");
                            Environment.Exit(114);
                        }
                        testWin.SwitchFleetRoleForTest("Agent");
                        testWin.SimulateServerUpdateAvailableForTest("v9.9.9");
                        if (testWin.GetInstallButtonTextForTest() != "Perbarui ke v9.9.9")
                        {
                            Console.Error.WriteLine("T114.ui_upd failed: got=" + testWin.GetInstallButtonTextForTest());
                            Environment.Exit(114);
                        }
                        testWin.SimulateServerUpdateAvailableForTest("");
                        testWin.SwitchFleetRoleForTest("Standalone");

                        // Verifikasi v3.5.2 Test 115: Endpoint LAN OTA Update (/api/fleet/update), gating Pending/Approved, verifikasi SHA-256 & anti-downgrade
                        string updSrvDir = Path.Combine(tempDir, "upd_srv115");
                        Directory.CreateDirectory(updSrvDir);
                        string updReg115 = Path.Combine(updSrvDir, "fleet_registry.json");
                        string selfExe115 = System.Reflection.Assembly.GetExecutingAssembly().Location;
                        string selfSha115 = FleetCrypto.ComputeFileSha256Hex(selfExe115);
                        if (string.IsNullOrEmpty(selfSha115) || selfSha115.Length != 64) Environment.Exit(115);

                        using (UsbEngine updSrv = new UsbEngine(updSrvDir, true))
                        {
                            string uKey115 = FleetCrypto.GenerateSecretKey();
                            int uPort115; string uErr115;
                            if (!updSrv.StartFleetHubForTest(updReg115, uKey115, out uPort115, out uErr115)) Environment.Exit(115);
                            updSrv.SetFleetHubUpdateBinaryForTest(selfExe115, BuildVersion.Short);
                            string uUrl115 = "http://127.0.0.1:" + uPort115;

                            // 1) Pending client: heartbeat tidak membocorkan serverSha256 & GET /api/fleet/update ditolak (403)
                            Dictionary<string, object> hb115 = new Dictionary<string, object>();
                            hb115["deviceId"] = "UP25PC"; hb115["hwHash"] = "HW115"; hb115["machineName"] = "PC-UPD115"; hb115["version"] = "v3.5.0";
                            string st115, g115, a115, ph115, sv115, ss115, he115;
                            List<FleetCommandItem> cm115;
                            if (!FleetAgentClient.SendHeartbeat(uUrl115, uKey115, hb115, out st115, out g115, out a115, out ph115, out sv115, out ss115, out cm115, out he115)) Environment.Exit(115);
                            if (st115 != "Pending" || sv115 != BuildVersion.Short || !string.IsNullOrEmpty(ss115))
                            {
                                Console.Error.WriteLine(string.Format("T115.pending_hb failed: st={0} sv={1} ss={2}", st115, sv115, ss115));
                                Environment.Exit(115);
                            }
                            string dlDeniedPath = Path.Combine(tempDir, "upd_denied.exe");
                            string dlVer, dlSha, dlErr;
                            if (FleetAgentClient.DownloadServerUpdateBinary(uUrl115, uKey115, "UP25PC", dlDeniedPath, "", out dlVer, out dlSha, out dlErr) || File.Exists(dlDeniedPath))
                            {
                                Console.Error.WriteLine("T115.pending_dl failed: pending client allowed to download");
                                Environment.Exit(115);
                            }

                            // 2) Approved client: heartbeat membawa serverVersion & serverSha256 + download sukses terverifikasi SHA-256
                            string lbl115;
                            if (!updSrv.ApproveFleetNodeFromDesktop("UP25PC", out lbl115)) Environment.Exit(115);
                            if (!FleetAgentClient.SendHeartbeat(uUrl115, uKey115, hb115, out st115, out g115, out a115, out ph115, out sv115, out ss115, out cm115, out he115)) Environment.Exit(115);
                            if (st115 != "Approved" || sv115 != BuildVersion.Short || ss115 != selfSha115)
                            {
                                Console.Error.WriteLine("T115.approved_hb failed");
                                Environment.Exit(115);
                            }

                            string dlOkPath = Path.Combine(tempDir, "upd_ok115.exe");
                            if (!FleetAgentClient.DownloadServerUpdateBinary(uUrl115, uKey115, "UP25PC", dlOkPath, ss115, out dlVer, out dlSha, out dlErr) || !File.Exists(dlOkPath) || dlSha != selfSha115)
                            {
                                Console.Error.WriteLine("T115.download failed: " + dlErr);
                                Environment.Exit(115);
                            }

                            // 3) Validasi biner: lulus jika versi lokal lebih lama (v3.5.0), ditolak jika versi sama / downgrade / SHA palsu
                            string detVer115, valErr115;
                            if (!UsbEngine.ValidateDownloadedUpdateBinary(dlOkPath, selfSha115, "v3.5.0", out detVer115, out valErr115) || detVer115 != BuildVersion.Short)
                            {
                                Console.Error.WriteLine("T115.val_ok failed: " + valErr115);
                                Environment.Exit(115);
                            }
                            if (UsbEngine.ValidateDownloadedUpdateBinary(dlOkPath, selfSha115, BuildVersion.Short, out detVer115, out valErr115))
                            {
                                Console.Error.WriteLine("T115.val_same failed: accepted equal version");
                                Environment.Exit(115);
                            }
                            if (UsbEngine.ValidateDownloadedUpdateBinary(dlOkPath, selfSha115, "v9.9.9", out detVer115, out valErr115))
                            {
                                Console.Error.WriteLine("T115.val_downgrade failed: accepted downgrade");
                                Environment.Exit(115);
                            }
                            if (UsbEngine.ValidateDownloadedUpdateBinary(dlOkPath, "0000000000000000000000000000000000000000000000000000000000000000", "v3.5.0", out detVer115, out valErr115))
                            {
                                Console.Error.WriteLine("T115.val_sha failed: accepted wrong SHA-256");
                                Environment.Exit(115);
                            }

                            // Verifikasi v3.5.2 Test 116: Kebijakan AutoUpdateFromServer tersinkron + perintah desktop UPDATE_CLIENT terkirim ke Klien
                            string stCmd116;
                            if (!updSrv.SendFleetCommandToSingleFromDesktop("UP25PC", "UPDATE_CLIENT", "", out stCmd116)) Environment.Exit(116);
                            if (!FleetAgentClient.SendHeartbeat(uUrl115, uKey115, hb115, out st115, out g115, out a115, out ph115, out sv115, out ss115, out cm115, out he115)) Environment.Exit(116);
                            if (cm115 == null || cm115.Count != 1 || cm115[0].Cmd != "UPDATE_CLIENT") Environment.Exit(116);

                            updSrv.SetClientPolicyBoolFlag("AutoUpdateFromServer", false, "Pembaruan Otomatis Klien");
                            string h116, e116; bool a116;
                            updSrv.BuildHubSharedPolicySnapshot(uKey115, out h116, out e116);
                            string cli116Dir = Path.Combine(tempDir, "upd_cli116");
                            Directory.CreateDirectory(cli116Dir);
                            using (UsbEngine cli116 = new UsbEngine(cli116Dir, true))
                            {
                                cli116.SaveFleetAndNotifyConfig("Agent", "CLI-116", "LAB-116", 47821, uUrl115, uKey115, false, false, false, false, false, "", "", "");
                                if (!cli116.GetDashboardData().AutoUpdateFromServer) Environment.Exit(116);
                                if (!cli116.ApplyHubSharedPolicyPayload(uKey115, h116, e116, out a116) || !a116) Environment.Exit(116);
                                if (cli116.GetDashboardData().AutoUpdateFromServer) Environment.Exit(116);
                            }

                            updSrv.StopFleetHubServer();
                        }

                        // Verifikasi v3.5.3 Test 117: Anti-Bypass -Portable saat host memiliki PIN atau mode Klien (Agent)
                        string dir117Clean = Path.Combine(tempDir, "host117_clean");
                        string dir117Pin = Path.Combine(tempDir, "host117_pin");
                        string dir117Ag = Path.Combine(tempDir, "host117_ag");
                        Directory.CreateDirectory(dir117Clean);
                        Directory.CreateDirectory(dir117Pin);
                        Directory.CreateDirectory(dir117Ag);
                        if (UsbEngine.IsSystemProtectionActiveInDir(dir117Clean)) Environment.Exit(117);
                        using (UsbEngine e117p = new UsbEngine(dir117Pin, true)) { e117p.SavePinWithRecovery("2468"); }
                        if (!UsbEngine.IsSystemProtectionActiveInDir(dir117Pin)) Environment.Exit(117);
                        using (UsbEngine e117a = new UsbEngine(dir117Ag, true)) { e117a.SaveFleetAndNotifyConfig("Agent", "AG-117", "LAB", 47821, "http://127.0.0.1:47821", "KEY117", false, false, false, false, false, "", "", ""); }
                        if (!UsbEngine.IsSystemProtectionActiveInDir(dir117Ag)) Environment.Exit(117);

                        // Verifikasi v3.5.3 Test 118: CLI -Export diblokir di mode Agent + ExportAgentConfigFile menjaga CurrentMode Klien saat diimpor
                        string dir118Srv = Path.Combine(tempDir, "srv118");
                        string dir118Cli = Path.Combine(tempDir, "cli118");
                        Directory.CreateDirectory(dir118Srv);
                        Directory.CreateDirectory(dir118Cli);
                        using (UsbEngine srv118 = new UsbEngine(dir118Srv, true))
                        using (UsbEngine cli118 = new UsbEngine(dir118Cli, true))
                        {
                            string k118 = FleetCrypto.GenerateSecretKey();
                            srv118.SaveFleetAndNotifyConfig("Coordinator", "SRV-118", "LAB-118", 47821, "", k118, false, false, false, false, false, "", "", "");
                            cli118.SaveFleetAndNotifyConfig("Agent", "CLI-118", "LAB-118", 47821, "http://127.0.0.1:47821", k118, false, false, false, false, false, "", "", "");

                            string illegalExp = Path.Combine(tempDir, "stolen118.usblock");
                            if (cli118.ExecuteCliAction("ExportConfig", "", "", illegalExp) == 0 || File.Exists(illegalExp))
                            {
                                Console.Error.WriteLine("T118.cli_export failed: Agent allowed CLI ExportConfig");
                                Environment.Exit(118);
                            }

                            // Klien terkunci Full; Server dalam mode Open -> impor bundle Agen dari Server TIDAK boleh mengubah CurrentMode Klien menjadi Open
                            string cli118Sec = Path.Combine(dir118Cli, "config", "security.json");
                            File.WriteAllText(cli118Sec, File.ReadAllText(cli118Sec).Replace("\"CurrentMode\":\"Open\"", "\"CurrentMode\":\"Full\""));
                            string agBundle118 = Path.Combine(tempDir, "bundle118.usblock");
                            srv118.ExportAgentConfigFile(agBundle118);
                            cli118.ImportConfigFile(agBundle118);
                            string afterSec118 = File.ReadAllText(cli118Sec);
                            if (afterSec118.IndexOf("\"CurrentMode\":\"Full\"", StringComparison.Ordinal) < 0)
                            {
                                Console.Error.WriteLine("T118.preserve_mode failed: Agent bundle overwrote Client CurrentMode");
                                Environment.Exit(118);
                            }
                        }

                        // Verifikasi v3.5.3 Test 119: ACL IPC Event & Mutex hanya mengizinkan SYSTEM & Administrators (tidak ada WorldSid)
                        System.Security.AccessControl.EventWaitHandleSecurity evSec119 = GuiPresenceBeacon.CreateAdminSystemEventSecurity();
                        System.Security.AccessControl.AuthorizationRuleCollection evRules119 = evSec119.GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier));
                        bool hasWorld119 = false, hasSys119 = false, hasAdm119 = false;
                        foreach (System.Security.AccessControl.EventWaitHandleAccessRule r in evRules119)
                        {
                            System.Security.Principal.SecurityIdentifier sid = r.IdentityReference as System.Security.Principal.SecurityIdentifier;
                            if (sid == null) continue;
                            if (sid.IsWellKnown(System.Security.Principal.WellKnownSidType.WorldSid)) hasWorld119 = true;
                            if (sid.IsWellKnown(System.Security.Principal.WellKnownSidType.LocalSystemSid)) hasSys119 = true;
                            if (sid.IsWellKnown(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid)) hasAdm119 = true;
                        }
                        if (hasWorld119 || !hasSys119 || !hasAdm119)
                        {
                            Console.Error.WriteLine("T119.acl failed");
                            Environment.Exit(119);
                        }

                        // Verifikasi v3.5.3 Test 120: Anti-Clone menolak spoof hwHash kosong pada PC Klien Approved
                        string dir120 = Path.Combine(tempDir, "hub120");
                        Directory.CreateDirectory(dir120);
                        string reg120 = Path.Combine(dir120, "fleet_registry.json");
                        using (UsbEngine srv120 = new UsbEngine(dir120, true))
                        {
                            string k120 = FleetCrypto.GenerateSecretKey();
                            int p120; string e120;
                            if (!srv120.StartFleetHubForTest(reg120, k120, out p120, out e120)) Environment.Exit(120);
                            string u120 = "http://127.0.0.1:" + p120;
                            Dictionary<string, object> hb120 = new Dictionary<string, object>();
                            hb120["deviceId"] = "CL22PC"; hb120["hwHash"] = "REALHW120"; hb120["machineName"] = "PC-120";
                            string st120, g120, a120, ph120, er120; List<FleetCommandItem> c120;
                            if (!FleetAgentClient.SendHeartbeat(u120, k120, hb120, out st120, out g120, out a120, out ph120, out c120, out er120)) Environment.Exit(120);
                            string lbl120;
                            if (!srv120.ApproveFleetNodeFromDesktop("CL22PC", out lbl120)) Environment.Exit(120);
                            // Kirim spoof dengan hwHash kosong -> harus ditolak (hw_mismatch) TANPA menurunkan node Approved ke Pending (anti-DoS R-M6)!
                            hb120["hwHash"] = "";
                            if (FleetAgentClient.SendHeartbeat(u120, k120, hb120, out st120, out g120, out a120, out ph120, out c120, out er120))
                            {
                                Console.Error.WriteLine("T120.empty_hwhash failed: spoofed empty hwHash heartbeat was accepted");
                                Environment.Exit(120);
                            }
                            try
                            {
                                FleetAgentClient.LocalHardwareHash = "SPOOF_WRONG_HW";
                                string fH120, fE120, fErr120;
                                if (FleetAgentClient.FetchSharedPolicy(u120, k120, "CL22PC", out fH120, out fE120, out fErr120)) Environment.Exit(120);
                            }
                            finally { FleetAgentClient.LocalHardwareHash = string.Empty; }
                            // Node asli tetap Approved dan tidak di-DoS oleh spoof
                            hb120["hwHash"] = "REALHW120";
                            if (!FleetAgentClient.SendHeartbeat(u120, k120, hb120, out st120, out g120, out a120, out ph120, out c120, out er120) || st120 != "Approved")
                            {
                                Console.Error.WriteLine("T120.legit_preserved failed: status=" + st120);
                                Environment.Exit(120);
                            }
                            srv120.StopFleetHubServer();
                        }

                        // Verifikasi v3.5.3 Test 121: ResetPinWithRecoveryKey di mode Klien memberi login darurat TANPA menghapus PIN & Kunci Alat Windows Server
                        string dir121Srv = Path.Combine(tempDir, "srv121");
                        string dir121Cli = Path.Combine(tempDir, "cli121");
                        Directory.CreateDirectory(dir121Srv);
                        Directory.CreateDirectory(dir121Cli);
                        using (UsbEngine srv121 = new UsbEngine(dir121Srv, true))
                        using (UsbEngine cli121 = new UsbEngine(dir121Cli, true))
                        {
                            string k121 = FleetCrypto.GenerateSecretKey();
                            srv121.SaveFleetAndNotifyConfig("Coordinator", "SRV-121", "LAB-121", 47821, "", k121, false, false, false, false, false, "", "", "");
                            cli121.SaveFleetAndNotifyConfig("Agent", "CLI-121", "LAB-121", 47821, "http://127.0.0.1:47821", k121, false, false, false, false, false, "", "", "");
                            string srvRec121 = srv121.SetClientPolicyPinWithRecovery("6543");
                            srv121.SetClientPolicyBoolFlag("LockRegedit", true, "Regedit Klien");
                            srv121.SetClientPolicyBoolFlag("LockTaskManager", true, "TaskMgr Klien");
                            string h121, e121; bool a121;
                            srv121.BuildHubSharedPolicySnapshot(k121, out h121, out e121);
                            if (!cli121.ApplyHubSharedPolicyPayload(k121, h121, e121, out a121) || !a121) Environment.Exit(121);
                            // Trigger lockout dulu -> pakai Kode Pemulihan Server -> harus berhasil masuk, lockout nol, TETAPI PIN & LockRegedit/TaskMgr tetap aktif!
                            int l121, t121;
                            cli121.VerifyPinAttempt("0000", out l121, out t121);
                            cli121.VerifyPinAttempt("0000", out l121, out t121);
                            cli121.VerifyPinAttempt("0000", out l121, out t121);
                            if (cli121.GetPinLockoutRemainingSeconds() <= 0) Environment.Exit(121);
                            if (!cli121.ResetPinWithRecoveryKey(srvRec121)) Environment.Exit(121);
                            DashboardState st121 = cli121.GetDashboardData();
                            if (!cli121.IsPinRequired() || cli121.GetPinLockoutRemainingSeconds() != 0 || !st121.LockRegedit || !st121.LockTaskManager)
                            {
                                Console.Error.WriteLine("T121.agent_recovery failed: Server PIN or system locks were wiped!");
                                Environment.Exit(121);
                            }
                            if (!cli121.VerifyPinAttempt("6543", out l121, out t121)) Environment.Exit(121);
                        }

                        // Verifikasi v3.5.3 Test 122: Persistensi antrean UPDATE_CLIENT offline lintas restart FleetHubServer (24 jam)
                        string dir122 = Path.Combine(tempDir, "hub122");
                        Directory.CreateDirectory(dir122);
                        string reg122 = Path.Combine(dir122, "fleet_registry.json");
                        string k122 = FleetCrypto.GenerateSecretKey();
                        using (FleetHubServer h122a = new FleetHubServer(reg122, 0, k122, true, null, null, null))
                        {
                            string e122;
                            if (!h122a.Start(out e122)) Environment.Exit(122);
                            string u122 = "http://127.0.0.1:" + h122a.BoundPort;
                            Dictionary<string, object> hb122 = new Dictionary<string, object>();
                            hb122["deviceId"] = "UP33PC"; hb122["hwHash"] = "HW122"; hb122["machineName"] = "PC-122";
                            string s122, g122, a122, ph122, er122; List<FleetCommandItem> c122;
                            if (!FleetAgentClient.SendHeartbeat(u122, k122, hb122, out s122, out g122, out a122, out ph122, out c122, out er122)) Environment.Exit(122);
                            FleetNodeRecord app122;
                            if (!h122a.ApproveNode("UP33PC", "", out app122)) Environment.Exit(122);
                            FleetNodeRecord m122; bool self122;
                            if (!h122a.QueueCommandToSingleNode("UP33PC", "UPDATE_CLIENT", "", "", "", out m122, out self122)) Environment.Exit(122);
                        }
                        using (FleetHubServer h122b = new FleetHubServer(reg122, 0, k122, true, null, null, null))
                        {
                            string e122;
                            if (!h122b.Start(out e122)) Environment.Exit(122);
                            string u122 = "http://127.0.0.1:" + h122b.BoundPort;
                            Dictionary<string, object> hb122 = new Dictionary<string, object>();
                            hb122["deviceId"] = "UP33PC"; hb122["hwHash"] = "HW122"; hb122["machineName"] = "PC-122";
                            string s122, g122, a122, ph122, er122; List<FleetCommandItem> c122;
                            if (!FleetAgentClient.SendHeartbeat(u122, k122, hb122, out s122, out g122, out a122, out ph122, out c122, out er122)) Environment.Exit(122);
                            if (c122 == null || c122.Count != 1 || c122[0].Cmd != "UPDATE_CLIENT") Environment.Exit(122);
                        }

                        // Verifikasi v3.5.4 Test 123: PIN Sementara dari Kebijakan Klien (/pin) dapat dipakai membuka USB di PC Server (Coordinator) & blokir replay
                        string dir123 = Path.Combine(tempDir, "srv123");
                        Directory.CreateDirectory(dir123);
                        using (UsbEngine srv123 = new UsbEngine(dir123, true))
                        {
                            string k123 = FleetCrypto.GenerateSecretKey();
                            srv123.SaveFleetAndNotifyConfig("Coordinator", "SRV-123", "LAB-123", 47821, "", k123, false, false, false, false, false, "", "", "");
                            srv123.SavePinWithRecovery("1111");
                            srv123.SetClientPolicyPinWithRecovery("2222");
                            string srvPin123 = srv123.GetCurrentServerTempPin();
                            if (string.IsNullOrEmpty(srvPin123) || srvPin123.Length != 7) Environment.Exit(123);
                            if (!srv123.VerifyAndConsumeEmergencyOtp(srvPin123, 15))
                            {
                                Console.Error.WriteLine("T123.coord_temp_pin failed");
                                Environment.Exit(123);
                            }
                            if (srv123.VerifyAndConsumeEmergencyOtp(srvPin123, 15)) Environment.Exit(123); // replay blocked
                        }

                        // Verifikasi v3.5.4 Test 124: Kedaluwarsa Whitelist sementara membersihkan AllowDeviceIDs, mengembalikan target USBSTOR=4, dan menyegarkan hash Hub Server
                        string dir124 = Path.Combine(tempDir, "exp124");
                        Directory.CreateDirectory(dir124);
                        using (UsbEngine e124 = new UsbEngine(dir124, true))
                        {
                            e124.SeedStorageLockAndWhitelistForTest("Locked", false);
                            string wlFile124 = Path.Combine(dir124, "config", "whitelist.json");
                            long pastTicks = DateTime.UtcNow.AddMinutes(-5).Ticks;
                            string expiredWlJson = "[{\"FriendlyName\":\"TempUSB\",\"HardwareId\":\"USB\\\\VID_0781&PID_5581\",\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\EXP124\",\"SerialNumber\":\"EXP124\",\"MatchScope\":\"Serial\",\"IsStorage\":true,\"Class\":\"DiskDrive\",\"ExpiresAtTicks\":\"" + pastTicks + "\"}]";
                            File.WriteAllText(wlFile124, expiredWlJson);
                            int drvStart124;
                            List<string> allow124 = e124.ComputeAllowDeviceIdsForTest(out drvStart124);
                            if (allow124.Count != 0 || drvStart124 != 4)
                            {
                                Console.Error.WriteLine("T124.wl_expire failed: cnt=" + allow124.Count + " drv=" + drvStart124);
                                Environment.Exit(124);
                            }
                        }

                        // Verifikasi v3.5.4 Test 125: Aksi Massal UPDATE_CLIENT hanya mengantrekan ke PC Klien yang versinya lebih lama (bukan PC Server & bukan Klien terbaru)
                        string dir125 = Path.Combine(tempDir, "bulk125");
                        Directory.CreateDirectory(dir125);
                        string reg125 = Path.Combine(dir125, "fleet_registry.json");
                        using (UsbEngine srv125 = new UsbEngine(dir125, true))
                        {
                            string k125 = FleetCrypto.GenerateSecretKey();
                            int p125; string e125;
                            if (!srv125.StartFleetHubForTest(reg125, k125, out p125, out e125)) Environment.Exit(125);
                            string u125 = "http://127.0.0.1:" + p125;
                            string s125, g125, a125, ph125, er125; List<FleetCommandItem> c125;

                            Dictionary<string, object> hbNew = new Dictionary<string, object>();
                            hbNew["deviceId"] = "NW25PC"; hbNew["hwHash"] = "HWNW25"; hbNew["machineName"] = "PC-NEW25"; hbNew["version"] = BuildVersion.Short;
                            FleetAgentClient.SendHeartbeat(u125, k125, hbNew, out s125, out g125, out a125, out ph125, out c125, out er125);
                            Dictionary<string, object> hbOld = new Dictionary<string, object>();
                            hbOld["deviceId"] = "LD25PC"; hbOld["hwHash"] = "HWLD25"; hbOld["machineName"] = "PC-OLD25"; hbOld["version"] = "v3.5.1";
                            FleetAgentClient.SendHeartbeat(u125, k125, hbOld, out s125, out g125, out a125, out ph125, out c125, out er125);
                            string lbl125;
                            srv125.ApproveFleetNodeFromDesktop("NW25PC", out lbl125);
                            srv125.ApproveFleetNodeFromDesktop("LD25PC", out lbl125);

                            int on125, off125;
                            int queued125 = srv125.SendFleetBulkCommandFromDesktop("", "UPDATE_CLIENT", "", out on125, out off125);
                            if (queued125 != 1 || on125 != 1 || off125 != 0)
                            {
                                Console.Error.WriteLine(string.Format("T125.bulk_upd failed: tot={0} on={1} off={2}", queued125, on125, off125));
                                Environment.Exit(125);
                            }
                            // Klien baru tidak dapat perintah UPDATE_CLIENT, klien lama dapat tepat 1 perintah UPDATE_CLIENT
                            FleetAgentClient.SendHeartbeat(u125, k125, hbNew, out s125, out g125, out a125, out ph125, out c125, out er125);
                            if (c125 != null && c125.Count != 0) Environment.Exit(125);
                            FleetAgentClient.SendHeartbeat(u125, k125, hbOld, out s125, out g125, out a125, out ph125, out c125, out er125);
                            if (c125 == null || c125.Count != 1 || c125[0].Cmd != "UPDATE_CLIENT") Environment.Exit(125);

                            // Verifikasi v3.5.4 Test 126: RefreshServerVersionFromHubNow mendeteksi versi Server lebih baru secara read-only tanpa menghapus antrean perintah
                            srv125.SetFleetHubUpdateBinaryForTest(System.Reflection.Assembly.GetExecutingAssembly().Location, "v9.9.9");
                            string cli126Dir = Path.Combine(tempDir, "cli126");
                            Directory.CreateDirectory(cli126Dir);
                            using (UsbEngine cli126 = new UsbEngine(cli126Dir, true))
                            {
                                cli126.SaveFleetAndNotifyConfig("Agent", "CLI-126", "LAB-126", p125, u125, k125, false, false, false, false, false, "", "", "");
                                string cid126 = cli126.GetLocalDeviceUniqueId();
                                Dictionary<string, object> hb126 = new Dictionary<string, object>();
                                hb126["deviceId"] = cid126; hb126["hwHash"] = "HW126"; hb126["machineName"] = "PC-126"; hb126["version"] = BuildVersion.Short;
                                FleetAgentClient.SendHeartbeat(u125, k125, hb126, out s125, out g125, out a125, out ph125, out c125, out er125);
                                srv125.ApproveFleetNodeFromDesktop(cid126, out lbl125);
                                // Tandai lokal Approved lalu antrekan perintah LOCK_SAFE di Hub
                                string sec126 = Path.Combine(cli126Dir, "config", "security.json");
                                File.WriteAllText(sec126, File.ReadAllText(sec126).Replace("\"EnrollmentStatus\":\"Pending\"", "\"EnrollmentStatus\":\"Approved\""));
                                string dummyMsg126;
                                srv125.SendFleetCommandToSingleFromDesktop(cid126, "LOCK_SAFE", "", out dummyMsg126);

                                string liveSrvVer126;
                                if (!cli126.RefreshServerVersionFromHubNow(out liveSrvVer126) || liveSrvVer126 != "v9.9.9" || !cli126.GetDashboardData().ServerUpdateAvailable)
                                {
                                    Console.Error.WriteLine("T126.refresh_ver failed: ver=" + liveSrvVer126);
                                    Environment.Exit(126);
                                }
                                // Pastikan perintah LOCK_SAFE yang sedang antre TIDAK terhapus oleh PingHubVersion!
                                FleetAgentClient.SendHeartbeat(u125, k125, hb126, out s125, out g125, out a125, out ph125, out c125, out er125);
                                if (c125 == null || c125.Count != 1 || c125[0].Cmd != "LOCK_SAFE")
                                {
                                    Console.Error.WriteLine("T126.queue_intact failed");
                                    Environment.Exit(126);
                                }
                            }
                            srv125.StopFleetHubServer();
                        }

                        // Verifikasi v3.5.5 Test 127: Ekspor & Impor .usblock pada PC Server ikut menyimpan dan memulihkan seluruh Kebijakan Klien (client_policy.json)
                        string dir127Src = Path.Combine(tempDir, "srv127_src");
                        string dir127Dst = Path.Combine(tempDir, "srv127_dst");
                        Directory.CreateDirectory(dir127Src);
                        Directory.CreateDirectory(dir127Dst);
                        string bak127 = Path.Combine(tempDir, "server_backup_127.usblock");
                        using (UsbEngine s127 = new UsbEngine(dir127Src, true))
                        {
                            string k127 = FleetCrypto.GenerateSecretKey();
                            s127.SaveFleetAndNotifyConfig("Coordinator", "SRV-127", "LAB-127", 47821, "", k127, false, false, false, false, false, "", "", "");
                            s127.SetClientPolicyPinWithRecovery("7788");
                            s127.SaveClientPolicySchedule(true, "1,2,3,4,5", "08:00", "16:00", "Safe", "Full");
                            s127.SetClientPolicyBoolFlag("LockDiskPart", true, "Kunci DiskPart");
                            s127.SetClientPolicyBoolFlag("AutoUpdateFromServer", true, "Auto-Update Server");
                            s127.AddClientPolicyBlacklistFromMetadata("BadDisk 127", @"USB\VID_DEAD&PID_0127", "SNDEAD127", @"USB\VID_DEAD&PID_0127\SNDEAD127", "Serial", "Backup Test");
                            s127.ExportConfigFile(bak127, "BakPass127!");
                        }
                        using (UsbEngine d127 = new UsbEngine(dir127Dst, true))
                        {
                            d127.ImportConfigFile(bak127, "BakPass127!");
                            DashboardState st127 = d127.GetDashboardData();
                            if (st127.FleetRole != "Coordinator" || st127.ClientPolicy == null ||
                                !st127.ClientPolicy.PinEnabled || !st127.ClientPolicy.ScheduleEnabled ||
                                !st127.ClientPolicy.LockDiskPart || !st127.ClientPolicy.AutoUpdateFromServer ||
                                st127.ClientPolicy.Blacklist.Count != 1 || st127.ClientPolicy.Blacklist[0].SerialNumber != "SNDEAD127")
                            {
                                Console.Error.WriteLine("T127.server_backup_client_policy failed");
                                Environment.Exit(127);
                            }
                        }

                        // Verifikasi v3.5.5 Test 128: Persetujuan Telegram 1-klik (APPROVE_WL_REQ / APPROVE_BL_REQ) di PC Klien otomatis dipromosikan ke Kebijakan Klien Server & bertahan saat sync berikutnya
                        string dir128Srv = Path.Combine(tempDir, "srv128");
                        string dir128Cli = Path.Combine(tempDir, "cli128");
                        Directory.CreateDirectory(dir128Srv);
                        Directory.CreateDirectory(dir128Cli);
                        string reg128 = Path.Combine(dir128Srv, "fleet_registry.json");
                        using (UsbEngine srv128 = new UsbEngine(dir128Srv, true))
                        using (UsbEngine cli128 = new UsbEngine(dir128Cli, true))
                        {
                            string k128 = FleetCrypto.GenerateSecretKey();
                            int p128; string e128;
                            if (!srv128.StartFleetHubForTest(reg128, k128, out p128, out e128)) Environment.Exit(128);
                            string u128 = "http://127.0.0.1:" + p128;
                            srv128.SaveFleetAndNotifyConfig("Coordinator", "SRV-128", "LAB-128", p128, "", k128, false, false, false, false, false, "", "", "");
                            cli128.SaveFleetAndNotifyConfig("Agent", "CLI-128", "LAB-128", p128, u128, k128, false, false, false, false, false, "", "", "");
                            string cid128 = cli128.GetLocalDeviceUniqueId();
                            string s128, g128, a128, ph128, er128; List<FleetCommandItem> c128;
                            Dictionary<string, object> hb128 = new Dictionary<string, object>();
                            hb128["deviceId"] = cid128; hb128["hwHash"] = "HW128"; hb128["machineName"] = "PC-128"; hb128["version"] = BuildVersion.Short;
                            FleetAgentClient.SendHeartbeat(u128, k128, hb128, out s128, out g128, out a128, out ph128, out c128, out er128);
                            string lbl128;
                            srv128.ApproveFleetNodeFromDesktop(cid128, out lbl128);

                            // 1) Approve Whitelist via Server-issued APPROVE_WL_REQ -> syncEntryJson -> Server Kebijakan Klien
                            string reqWl = cli128.RegisterPendingUsbApprovalForTest(@"USBSTOR\DISK&VEN_TEST\SN128WL&0", @"USB\VID_0781&PID_5581\SN128WL", @"USB\VID_0781&PID_5581", "SN128WL", "SanDisk TG 128");
                            srv128.RecordPendingHubApprovalEvent(cid128, reqWl, "Penyimpanan USB: SanDisk TG 128 (USB\\VID_0781&PID_5581 · SN:SN128WL)");
                            string outLblWl, wlEntryJson, qMsg128;
                            if (!srv128.SendFleetCommandToSingleFromDesktop(cid128, "APPROVE_WL_REQ", reqWl, out qMsg128)) Environment.Exit(128);
                            FleetAgentClient.SendHeartbeat(u128, k128, hb128, out s128, out g128, out a128, out ph128, out c128, out er128);
                            if (c128 == null || c128.Count != 1 || c128[0].Cmd != "APPROVE_WL_REQ") Environment.Exit(128);
                            string issuedWlCmdId = c128[0].CmdId;
                            if (!cli128.ApproveWhitelistFromCallback(reqWl, out outLblWl, out wlEntryJson) || string.IsNullOrEmpty(wlEntryJson))
                            {
                                Console.Error.WriteLine("T128.approve_wl failed");
                                Environment.Exit(128);
                            }
                            if (!FleetAgentClient.SendCommandResult(u128, k128, cid128, issuedWlCmdId, "APPROVE_WL_REQ", "", true, "ok", null, false, wlEntryJson))
                            {
                                Console.Error.WriteLine("T128.send_wl_result failed");
                                Environment.Exit(128);
                            }
                            DashboardState srvSt128 = srv128.GetDashboardData();
                            if (srvSt128.ClientPolicy.Whitelist.Count != 1 || srvSt128.ClientPolicy.Whitelist[0].SerialNumber != "SN128WL")
                            {
                                Console.Error.WriteLine("T128.server_wl_promote failed: cnt=" + srvSt128.ClientPolicy.Whitelist.Count);
                                Environment.Exit(128);
                            }
                            // Simulasi sync balik dari Hub -> Whitelist Klien TIDAK hilang!
                            string fHash128, fEnc128, fErr128;
                            if (!FleetAgentClient.FetchSharedPolicy(u128, k128, cid128, out fHash128, out fEnc128, out fErr128)) Environment.Exit(128);
                            bool app128;
                            if (!cli128.ApplyHubSharedPolicyPayload(k128, fHash128, fEnc128, out app128) ||
                                cli128.GetDashboardData().Whitelist.Count != 1 || cli128.GetDashboardData().Whitelist[0].SerialNumber != "SN128WL")
                            {
                                Console.Error.WriteLine("T128.wl_survive_sync failed");
                                Environment.Exit(128);
                            }

                            // 2) Approve Blacklist via Server-issued APPROVE_BL_REQ -> menggantikan Whitelist konflik di Kebijakan Klien Server
                            string reqBl = cli128.RegisterPendingUsbApprovalForTest(@"USBSTOR\DISK&VEN_TEST\SN128WL&0", @"USB\VID_0781&PID_5581\SN128WL", @"USB\VID_0781&PID_5581", "SN128WL", "SanDisk TG 128");
                            srv128.RecordPendingHubApprovalEvent(cid128, reqBl, "Penyimpanan USB: SanDisk TG 128 (USB\\VID_0781&PID_5581 · SN:SN128WL)");
                            string outLblBl, blEntryJson;
                            if (!srv128.SendFleetCommandToSingleFromDesktop(cid128, "APPROVE_BL_REQ", reqBl, out qMsg128)) Environment.Exit(128);
                            FleetAgentClient.SendHeartbeat(u128, k128, hb128, out s128, out g128, out a128, out ph128, out c128, out er128);
                            if (c128 == null || c128.Count != 1 || c128[0].Cmd != "APPROVE_BL_REQ") Environment.Exit(128);
                            string issuedBlCmdId = c128[0].CmdId;
                            if (!cli128.ApproveBlacklistFromCallback(reqBl, out outLblBl, out blEntryJson) || string.IsNullOrEmpty(blEntryJson)) Environment.Exit(128);
                            if (!FleetAgentClient.SendCommandResult(u128, k128, cid128, issuedBlCmdId, "APPROVE_BL_REQ", "", true, "ok", null, false, blEntryJson)) Environment.Exit(128);
                            DashboardState srvSt128Bl = srv128.GetDashboardData();
                            if (srvSt128Bl.ClientPolicy.Whitelist.Count != 0 || srvSt128Bl.ClientPolicy.Blacklist.Count != 1 || srvSt128Bl.ClientPolicy.Blacklist[0].SerialNumber != "SN128WL")
                            {
                                Console.Error.WriteLine("T128.server_bl_promote failed");
                                Environment.Exit(128);
                            }

                            // Verifikasi v3.5.7 Test 134: Klien tidak bisa memalsukan APPROVE_WL_REQ dengan cmdId palsu atau replay cmdId yang sudah dipakai
                            string evilWlJson = "{\"FriendlyName\":\"EvilUSB\",\"HardwareId\":\"USB\\\\VID_BAD0&PID_0001\",\"InstanceId\":\"USB\\\\VID_BAD0&PID_0001\\\\EVIL99\",\"SerialNumber\":\"EVIL99\",\"MatchScope\":\"Serial\",\"IsStorage\":true,\"Class\":\"DiskDrive\",\"ExpiresAtTicks\":\"0\"}";
                            FleetAgentClient.SendCommandResult(u128, k128, cid128, "FORGED", "APPROVE_WL_REQ", "", true, "forged", null, false, evilWlJson);
                            FleetAgentClient.SendCommandResult(u128, k128, cid128, issuedWlCmdId, "APPROVE_WL_REQ", "", true, "replay", null, false, evilWlJson);
                            if (srv128.GetDashboardData().ClientPolicy.Whitelist.Count != 0)
                            {
                                Console.Error.WriteLine("T134.forged_wl_promote_not_blocked failed");
                                Environment.Exit(134);
                            }
                            srv128.StopFleetHubServer();
                        }

                        // Verifikasi v3.5.5 Test 129: GetActiveInteractiveUserName mengembalikan nama pengguna nyata (V13-L8: headless-safe)
                        uint actSid129 = NativeWin32.FindActiveInteractiveSessionId();
                        if (actSid129 != 0 && actSid129 != 0xFFFFFFFF)
                        {
                            string activeUsr129 = NativeWin32.GetActiveInteractiveUserName();
                            if (string.IsNullOrWhiteSpace(activeUsr129) ||
                                string.Equals(activeUsr129, "SYSTEM", StringComparison.OrdinalIgnoreCase) ||
                                activeUsr129.EndsWith("$", StringComparison.Ordinal))
                            {
                                Console.Error.WriteLine("T129.active_user failed: " + activeUsr129);
                                Environment.Exit(129);
                            }
                        }

                        // Verifikasi v3.5.5 Test 130: ReleaseSelfUpdateBusyFlag mereset flag _selfUpdateBusy agar auto-update bisa dicoba ulang bila peluncuran gagal
                        polSrv.ReleaseSelfUpdateBusyFlag();
                        System.Reflection.FieldInfo fiBusy130 = typeof(UsbEngine).GetField("_selfUpdateBusy", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        if (fiBusy130 == null) Environment.Exit(130);
                        fiBusy130.SetValue(polSrv, 1);
                        polSrv.ReleaseSelfUpdateBusyFlag();
                        if ((int)fiBusy130.GetValue(polSrv) != 0)
                        {
                            Console.Error.WriteLine("T130.release_busy failed");
                            Environment.Exit(130);
                        }

                        // Verifikasi v3.5.5 Test 131: Perintah Telegram /update hanya mendorong UPDATE_CLIENT ke PC Klien versi lama (melewati Server & Klien terbaru)
                        string dir131 = Path.Combine(tempDir, "tgupd131");
                        Directory.CreateDirectory(dir131);
                        string reg131 = Path.Combine(dir131, "fleet_registry.json");
                        using (UsbEngine srv131 = new UsbEngine(dir131, true))
                        {
                            string k131 = FleetCrypto.GenerateSecretKey();
                            int p131; string e131;
                            if (!srv131.StartFleetHubForTest(reg131, k131, out p131, out e131)) Environment.Exit(131);
                            string u131 = "http://127.0.0.1:" + p131;
                            string s131, g131, a131, ph131, er131; List<FleetCommandItem> c131;

                            Dictionary<string, object> hbNew131 = new Dictionary<string, object>();
                            hbNew131["deviceId"] = "NW35PC"; hbNew131["hwHash"] = "HWNW35"; hbNew131["machineName"] = "PC-NEW35"; hbNew131["group"] = "LAB1"; hbNew131["version"] = BuildVersion.Short;
                            FleetAgentClient.SendHeartbeat(u131, k131, hbNew131, out s131, out g131, out a131, out ph131, out c131, out er131);
                            Dictionary<string, object> hbOld131 = new Dictionary<string, object>();
                            hbOld131["deviceId"] = "LD35PC"; hbOld131["hwHash"] = "HWLD35"; hbOld131["machineName"] = "PC-OLD35"; hbOld131["group"] = "LAB1"; hbOld131["version"] = "v3.5.0";
                            FleetAgentClient.SendHeartbeat(u131, k131, hbOld131, out s131, out g131, out a131, out ph131, out c131, out er131);
                            string lbl131;
                            srv131.ApproveFleetNodeFromDesktop("NW35PC", out lbl131);
                            srv131.ApproveFleetNodeFromDesktop("LD35PC", out lbl131);

                            // v4.3.5: /update dikelola khusus dari aplikasi PC Server (Telegram mengembalikan handled=true, stateChanged=false)
                            bool chg131Tg;
                            if (!srv131.RunHubTelegramTextCommandForTest("/update LAB1", out chg131Tg) || chg131Tg)
                            {
                                Console.Error.WriteLine("T131.tg_update_desktop_only failed");
                                Environment.Exit(131);
                            }
                            FleetAgentClient.SendHeartbeat(u131, k131, hbOld131, out s131, out g131, out a131, out ph131, out c131, out er131);
                            if (c131 != null && c131.Count != 0)
                            {
                                Console.Error.WriteLine("T131.tg_update_leaked_cmd failed");
                                Environment.Exit(131);
                            }
                            int uOn131, uOff131;
                            if (srv131.SendFleetBulkCommandFromDesktop("LAB1", "UPDATE_CLIENT", "", out uOn131, out uOff131) != 1)
                            {
                                Console.Error.WriteLine("T131.desktop_update_cmd failed");
                                Environment.Exit(131);
                            }
                            FleetAgentClient.SendHeartbeat(u131, k131, hbNew131, out s131, out g131, out a131, out ph131, out c131, out er131);
                            if (c131 != null && c131.Count != 0) Environment.Exit(131);
                            FleetAgentClient.SendHeartbeat(u131, k131, hbOld131, out s131, out g131, out a131, out ph131, out c131, out er131);
                            if (c131 == null || c131.Count != 1 || c131[0].Cmd != "UPDATE_CLIENT") Environment.Exit(131);

                            // Jika semua klien sudah up-to-date, SendFleetBulkCommandFromDesktop UPDATE_CLIENT mengembalikan 0
                            hbOld131["version"] = BuildVersion.Short;
                            FleetAgentClient.SendHeartbeat(u131, k131, hbOld131, out s131, out g131, out a131, out ph131, out c131, out er131);
                            if (srv131.SendFleetBulkCommandFromDesktop("", "UPDATE_CLIENT", "", out uOn131, out uOff131) != 0)
                            {
                                Console.Error.WriteLine("T131.desktop_update_uptodate failed");
                                Environment.Exit(131);
                            }
                            srv131.StopFleetHubServer();
                        }

                        // Verifikasi v3.5.6 Test 132: GET_INFO kedaluwarsa setelah 3 menit (>180d), sedangkan UPDATE_CLIENT bertahan sampai 24 jam
                        string dir132 = Path.Combine(tempDir, "exp132");
                        Directory.CreateDirectory(dir132);
                        string reg132 = Path.Combine(dir132, "fleet_registry.json");
                        string k132 = FleetCrypto.GenerateSecretKey();
                        long staleUnix = FleetCrypto.NowUnix() - 240L;
                        string seedReg132 = "[{\"DeviceId\":\"EX32PC\",\"HardwareHash\":\"HWEX32\",\"MachineName\":\"PC-EX32\",\"Status\":\"Approved\",\"Version\":\"v3.5.1\",\"CommandQueue\":[" +
                            "{\"CmdId\":\"gi1\",\"Cmd\":\"GET_INFO\",\"Arg1\":\"\",\"Arg2\":\"\",\"ReplyChatId\":\"\",\"CreatedUnix\":" + staleUnix + "}," +
                            "{\"CmdId\":\"up1\",\"Cmd\":\"UPDATE_CLIENT\",\"Arg1\":\"\",\"Arg2\":\"\",\"ReplyChatId\":\"\",\"CreatedUnix\":" + staleUnix + "}" +
                            "]}]";
                        File.WriteAllText(reg132, seedReg132, System.Text.Encoding.UTF8);
                        using (FleetHubServer hub132 = new FleetHubServer(reg132, 0, k132, true, null, null, null))
                        {
                            string e132;
                            if (!hub132.Start(out e132)) Environment.Exit(132);
                            string u132 = "http://127.0.0.1:" + hub132.BoundPort;
                            Dictionary<string, object> hb132 = new Dictionary<string, object>();
                            hb132["deviceId"] = "EX32PC"; hb132["hwHash"] = "HWEX32"; hb132["machineName"] = "PC-EX32"; hb132["version"] = "v3.5.1";
                            string s132, g132, a132, ph132, er132; List<FleetCommandItem> c132;
                            if (!FleetAgentClient.SendHeartbeat(u132, k132, hb132, out s132, out g132, out a132, out ph132, out c132, out er132) ||
                                c132 == null || c132.Count != 1 || c132[0].Cmd != "UPDATE_CLIENT")
                            {
                                Console.Error.WriteLine("T132.get_info_expiry failed: cnt=" + (c132 == null ? -1 : c132.Count));
                                Environment.Exit(132);
                            }
                            hub132.Stop();
                        }

                        // Verifikasi v3.5.7 Test 133: HMAC respons Server (anti-MITM LAN RCE) menolak respons tanpa/salah tanda tangan atau nonce tidak cocok
                        string secKey133 = FleetCrypto.GenerateSecretKey();
                        long now133 = FleetCrypto.NowUnix();
                        string bodySha133 = FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes("{\"ok\":true}"));
                        string validRespSig133 = FleetCrypto.ComputeResponseHmac(secKey133, "POST", "/api/fleet/heartbeat", now133.ToString(), "deadbeef01234567", now133.ToString(), 200, bodySha133);
                        if (!FleetCrypto.VerifyResponseHmac(secKey133, "POST", "/api/fleet/heartbeat", now133.ToString(), "deadbeef01234567", now133.ToString(), 200, bodySha133, validRespSig133, now133)) Environment.Exit(133);
                        if (FleetCrypto.VerifyResponseHmac(secKey133, "POST", "/api/fleet/heartbeat", now133.ToString(), "wrongnonce000000", now133.ToString(), 200, bodySha133, validRespSig133, now133)) Environment.Exit(133);
                        if (FleetCrypto.VerifyResponseHmac(secKey133, "POST", "/api/fleet/heartbeat", now133.ToString(), "deadbeef01234567", now133.ToString(), 200, FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes("{\"ok\":true,\"commands\":[{\"cmd\":\"UNLOCK_ALL\"}]}")), validRespSig133, now133)) Environment.Exit(133);
                        if (FleetCrypto.VerifyResponseHmac(secKey133, "POST", "/api/fleet/heartbeat", now133.ToString(), "deadbeef01234567", now133.ToString(), 200, bodySha133, "", now133)) Environment.Exit(133);

                        // Verifikasi v3.5.7 Test 135: Request HMAC V2 (devId + nonce) menolak devId spoofing & replay permintaan HTTP
                        string sigV2_135 = FleetCrypto.ComputeFleetHmacV2(secKey133, "GET", "/api/fleet/policy", "AA22BB", now133.ToString(), "abcd1234ef567890", new byte[0]);
                        if (!FleetCrypto.VerifyFleetHmacV2(secKey133, "GET", "/api/fleet/policy", "AA22BB", now133.ToString(), "abcd1234ef567890", new byte[0], sigV2_135, now133)) Environment.Exit(135);
                        if (FleetCrypto.VerifyFleetHmacV2(secKey133, "GET", "/api/fleet/policy", "CC33DD", now133.ToString(), "abcd1234ef567890", new byte[0], sigV2_135, now133)) Environment.Exit(135);

                        // Verifikasi v3.5.7 Test 136: Encrypt-then-MAC (DPUL3P2: & DPUL3:M2:) menolak ciphertext yang diubah 1 bit pun
                        string encP2 = FleetCrypto.EncryptHubPolicyPayload(secKey133, "{\"Format\":\"Test\"}");
                        if (!encP2.StartsWith("DPUL3P2:", StringComparison.Ordinal)) Environment.Exit(136);
                        if (FleetCrypto.DecryptHubPolicyPayload(secKey133, encP2) != "{\"Format\":\"Test\"}") Environment.Exit(136);
                        byte[] rawP2 = Convert.FromBase64String(encP2.Substring(8));
                        rawP2[20] ^= 0x01;
                        string tamperedP2 = "DPUL3P2:" + Convert.ToBase64String(rawP2);
                        if (!string.IsNullOrEmpty(FleetCrypto.DecryptHubPolicyPayload(secKey133, tamperedP2))) Environment.Exit(136);
                        // v3.9.1 M8: Klien baru menolak payload legacy DPUL3P: tanpa MAC (hanya DPUL3P2: yang diterima)
                        string legP1 = FleetCrypto.DowngradePolicyPayloadToLegacyV1(encP2);
                        if (!legP1.StartsWith("DPUL3P:", StringComparison.Ordinal) || !string.IsNullOrEmpty(FleetCrypto.DecryptHubPolicyPayload(secKey133, legP1))) Environment.Exit(136);
                        // .usblock DPUL3:M2: menolak bit-flip sebelum dekripsi
                        string dir136 = Path.Combine(tempDir, "etm136");
                        Directory.CreateDirectory(dir136);
                        string cfg136 = Path.Combine(dir136, "test.usblock");
                        using (UsbEngine e136 = new UsbEngine(dir136, true))
                        {
                            e136.ExportConfigFile(cfg136);
                            string rawCfg136 = File.ReadAllText(cfg136).Trim();
                            if (!rawCfg136.StartsWith("DPUL3:M2:", StringComparison.Ordinal)) Environment.Exit(136);
                            byte[] rawB136 = Convert.FromBase64String(rawCfg136.Substring(9));
                            rawB136[20] ^= 0x80;
                            string badCfg136 = Path.Combine(dir136, "bad.usblock");
                            File.WriteAllText(badCfg136, "DPUL3:M2:" + Convert.ToBase64String(rawB136));
                            bool threwTamper = false;
                            try { e136.ImportConfigFile(badCfg136); } catch (InvalidDataException) { threwTamper = true; }
                            if (!threwTamper) Environment.Exit(136);
                        }

                        // Verifikasi v3.5.7 Test 137 & 138: PBKDF2 PIN hash + kompatibilitas SHA-256 lama + lockout brute-force pada ResetPinWithRecoveryKey
                        string pbkHash137 = UsbEngine.ComputePbkdf2Hash("SALT137", "4321", 60000);
                        if (!pbkHash137.StartsWith("pbkdf2$60000$", StringComparison.Ordinal) ||
                            !UsbEngine.VerifySaltedHash("SALT137", "4321", pbkHash137) ||
                            UsbEngine.VerifySaltedHash("SALT137", "9999", pbkHash137)) Environment.Exit(137);
                        string legHash137 = UsbEngine.ComputeSaltedHash("SALT137", "4321");
                        if (!UsbEngine.VerifySaltedHash("SALT137", "4321", legHash137)) Environment.Exit(137);

                        string dir138 = Path.Combine(tempDir, "rec138");
                        Directory.CreateDirectory(dir138);
                        using (UsbEngine e138 = new UsbEngine(dir138, true))
                        {
                            string validRec138 = e138.SavePinWithRecovery("5566");
                            string secRaw138 = File.ReadAllText(Path.Combine(dir138, "config", "security.json"));
                            if (secRaw138.IndexOf("pbkdf2$60000$", StringComparison.Ordinal) < 0) Environment.Exit(137);
                            // 3x salah Recovery Key harus memicu lockout Recovery dan memblokir percobaan berikutnya!
                            if (e138.ResetPinWithRecoveryKey("AAAA-BBBB-CCCC")) Environment.Exit(138);
                            if (e138.ResetPinWithRecoveryKey("AAAA-BBBB-CCCD")) Environment.Exit(138);
                            if (e138.ResetPinWithRecoveryKey("AAAA-BBBB-CCCE")) Environment.Exit(138);
                            if (e138.GetRecoveryLockoutRemainingSeconds() <= 0) Environment.Exit(138);
                            if (e138.ResetPinWithRecoveryKey(validRec138)) Environment.Exit(138);
                        }

                        // Verifikasi v3.5.7 Test 139: CLI Lock ReadOnly (dan huruf kecil) ditolak tanpa PIN bila CdRom terkunci
                        string dir139 = Path.Combine(tempDir, "cli139");
                        Directory.CreateDirectory(dir139);
                        using (UsbEngine e139 = new UsbEngine(dir139, true))
                        {
                            e139.SavePinWithRecovery("1234");
                            string sec139 = Path.Combine(dir139, "config", "security.json");
                            string txt139 = File.ReadAllText(sec139);
                            txt139 = txt139.Replace("\"IntendedCdRom\":\"Open\"", "\"IntendedCdRom\":\"Locked\"");
                            File.WriteAllText(sec139, txt139);
                            if (e139.ExecuteCliAction("Lock", "readonly", "", "") == 0)
                            {
                                Console.Error.WriteLine("T139.cli_cdrom_loosening_bypass failed");
                                Environment.Exit(139);
                            }
                        }

                        // Verifikasi v3.5.7 Test 140: IsSafeUsbLockTargetExe menolak file non-USBLock (mencegah --apply-update menimpa file sembarang)
                        string fakeExe140 = Path.Combine(tempDir, "not_usblock.exe");
                        File.WriteAllText(fakeExe140, "MZ_FAKE_BINARY");
                        if (IsSafeUsbLockTargetExe(fakeExe140)) Environment.Exit(140);
                        if (IsSafeUsbLockTargetExe(Path.Combine(tempDir, "readme.txt"))) Environment.Exit(140);

                        // Verifikasi v3.5.8 Test 141: FleetNodeRecord.IsOnline (35d + tolak clock jump mundur + ExplicitlyOffline) & FormatOfflineAgo manusiawi
                        long baseT141 = FleetCrypto.NowUnix();
                        FleetNodeRecord nr141 = new FleetNodeRecord { DeviceId = "AA22BB", Status = "Approved", LastSeenUnix = baseT141 - 30L };
                        if (!nr141.IsOnline(baseT141)) Environment.Exit(141);
                        nr141.LastSeenUnix = baseT141 - 36L;
                        if (nr141.IsOnline(baseT141)) Environment.Exit(141);
                        // Clock jump mundur (>15d di masa depan) tidak boleh dianggap Online palsu
                        nr141.LastSeenUnix = baseT141 + 120L;
                        if (nr141.IsOnline(baseT141)) Environment.Exit(141);
                        // ExplicitlyOffline langsung Offline meski LastSeenUnix baru 1 detik lalu
                        nr141.LastSeenUnix = baseT141 - 1L;
                        nr141.ExplicitlyOffline = true;
                        nr141.OfflineReason = "shutdown";
                        nr141.OfflineSinceUnix = baseT141 - 15L;
                        if (nr141.IsOnline(baseT141)) Environment.Exit(141);
                        if (nr141.FormatOfflineAgo(baseT141, false) != "Dimatikan · baru saja") Environment.Exit(141);
                        nr141.OfflineReason = "sleep";
                        nr141.OfflineSinceUnix = baseT141 - 7200L;
                        if (nr141.FormatOfflineAgo(baseT141, false) != "Tidur · 2 jam lalu" || nr141.FormatOfflineAgo(baseT141, true) != "Tidur 2j") Environment.Exit(141);
                        nr141.OfflineReason = "";
                        nr141.OfflineSinceUnix = baseT141 - (3L * 86400L);
                        if (nr141.FormatOfflineAgo(baseT141, false) != "Offline · 3 hari lalu" || nr141.FormatOfflineAgo(baseT141, true) != "Offline 3h") Environment.Exit(141);
                        FleetNodeRecord nrZero141 = new FleetNodeRecord { DeviceId = "AA22BC", LastSeenUnix = 0 };
                        if (nrZero141.FormatOfflineAgo(baseT141, false) != "Offline") Environment.Exit(141);

                        // Verifikasi v3.5.8 Test 142: Endpoint POST /api/fleet/offline langsung menandai PC Offline (<1d), tolak hwHash palsu, persisten lintas restart, pulih saat heartbeat baru
                        string dir142 = Path.Combine(tempDir, "off142");
                        Directory.CreateDirectory(dir142);
                        string reg142 = Path.Combine(dir142, "fleet_registry.json");
                        string k142 = FleetCrypto.GenerateSecretKey();
                        using (FleetHubServer hub142 = new FleetHubServer(reg142, 0, k142, true, null, null, null))
                        {
                            string e142;
                            if (!hub142.Start(out e142)) Environment.Exit(142);
                            string u142 = "http://127.0.0.1:" + hub142.BoundPort;
                            Dictionary<string, object> hb142 = new Dictionary<string, object>();
                            hb142["deviceId"] = "FF22AA"; hb142["hwHash"] = "HW142REAL"; hb142["machineName"] = "PC-142"; hb142["version"] = BuildVersion.Short;
                            string s142, g142, a142, ph142, er142; List<FleetCommandItem> c142;
                            if (!FleetAgentClient.SendHeartbeat(u142, k142, hb142, out s142, out g142, out a142, out ph142, out c142, out er142)) Environment.Exit(142);
                            FleetNodeRecord app142;
                            if (!hub142.ApproveNode("FF22AA", "", out app142)) Environment.Exit(142);
                            FleetNodeRecord nOn142 = hub142.FindNodeByTarget("FF22AA");
                            if (nOn142 == null || !nOn142.IsOnline(FleetCrypto.NowUnix())) Environment.Exit(142);
                            // hwHash palsu tidak boleh mematikan status PC orang lain
                            int spoofCode142; string spoofBody142, spoofErr142;
                            FleetAgentClient.SendSignedRequest(u142, k142, "FF22AA", "POST", "/api/fleet/offline",
                                "{\"deviceId\":\"FF22AA\",\"hwHash\":\"HW_FAKE_SPOOF\",\"reason\":\"shutdown\"}", 2000, out spoofCode142, out spoofBody142, out spoofErr142);
                            FleetNodeRecord afterSpoof142 = hub142.FindNodeByTarget("FF22AA");
                            if (afterSpoof142 == null || !afterSpoof142.IsOnline(FleetCrypto.NowUnix())) Environment.Exit(142);
                            // Sinyal shutdown sah langsung menandai Offline
                            if (!FleetAgentClient.SendGoingOffline(u142, k142, "FF22AA", "HW142REAL", "shutdown")) Environment.Exit(142);
                            FleetNodeRecord nOff142 = hub142.FindNodeByTarget("FF22AA");
                            if (nOff142 == null || nOff142.IsOnline(FleetCrypto.NowUnix()) || !nOff142.ExplicitlyOffline || nOff142.OfflineReason != "shutdown") Environment.Exit(142);
                            hub142.Stop();
                        }
                        // Persisten setelah Server restart, lalu kembali Online saat heartbeat masuk lagi
                        using (FleetHubServer hub142b = new FleetHubServer(reg142, 0, k142, true, null, null, null))
                        {
                            string e142b;
                            if (!hub142b.Start(out e142b)) Environment.Exit(142);
                            FleetNodeRecord loaded142 = hub142b.FindNodeByTarget("FF22AA");
                            if (loaded142 == null || loaded142.IsOnline(FleetCrypto.NowUnix()) || loaded142.OfflineReason != "shutdown") Environment.Exit(142);
                            string u142b = "http://127.0.0.1:" + hub142b.BoundPort;
                            Dictionary<string, object> hb142b = new Dictionary<string, object>();
                            hb142b["deviceId"] = "FF22AA"; hb142b["hwHash"] = "HW142REAL"; hb142b["machineName"] = "PC-142"; hb142b["version"] = BuildVersion.Short;
                            string s142b, g142b, a142b, ph142b, er142b; List<FleetCommandItem> c142b;
                            if (!FleetAgentClient.SendHeartbeat(u142b, k142, hb142b, out s142b, out g142b, out a142b, out ph142b, out c142b, out er142b)) Environment.Exit(142);
                            FleetNodeRecord back142 = hub142b.FindNodeByTarget("FF22AA");
                            if (back142 == null || !back142.IsOnline(FleetCrypto.NowUnix()) || back142.ExplicitlyOffline || !string.IsNullOrEmpty(back142.OfflineReason)) Environment.Exit(142);
                            hub142b.Stop();
                        }

                        // Verifikasi v3.5.8 Test 143: Pemulihan otomatis selisih jam Windows (>1 jam) lewat 401 clock_skew bertanda tangan HMAC + deteksi ClockSkewDetected di Server
                        string dir143 = Path.Combine(tempDir, "skew143");
                        Directory.CreateDirectory(dir143);
                        string reg143 = Path.Combine(dir143, "fleet_registry.json");
                        string k143 = FleetCrypto.GenerateSecretKey();
                        int skewNotified143 = 0;
                        try
                        {
                            using (FleetHubServer hub143 = new FleetHubServer(reg143, 0, k143, true, null, null, null))
                            {
                                hub143.ClockSkewDetected += delegate(string rip, string rdev, long sk) { Interlocked.Increment(ref skewNotified143); };
                                string e143;
                                if (!hub143.Start(out e143)) Environment.Exit(143);
                                string u143 = "http://127.0.0.1:" + hub143.BoundPort;
                                // Simulasi jam klien melenceng +3600 detik (1 jam di depan Server)
                                FleetAgentClient.SetClockOffsetForTest(3600L);
                                Dictionary<string, object> hb143 = new Dictionary<string, object>();
                                hb143["deviceId"] = "CK33BB"; hb143["hwHash"] = "HW143"; hb143["machineName"] = "PC-SKEW"; hb143["version"] = BuildVersion.Short;
                                string s143, g143, a143, ph143, er143; List<FleetCommandItem> c143;
                                if (!FleetAgentClient.SendHeartbeat(u143, k143, hb143, out s143, out g143, out a143, out ph143, out c143, out er143))
                                {
                                    Console.Error.WriteLine("T143.clock_skew_heal failed: " + er143);
                                    Environment.Exit(143);
                                }
                                if (Math.Abs(FleetAgentClient.ServerClockOffsetSeconds) > 10L) Environment.Exit(143);
                                Thread.Sleep(80);
                                if (skewNotified143 < 1) Environment.Exit(143);
                                hub143.Stop();
                            }
                        }
                        finally { FleetAgentClient.SetClockOffsetForTest(0L); }

                        // Verifikasi v3.5.8 Test 144: Aktivitas /api/fleet/policy & /api/fleet/event menyegarkan LastSeenUnix sehingga klien aktif tidak dianggap Offline
                        string dir144 = Path.Combine(tempDir, "act144");
                        Directory.CreateDirectory(dir144);
                        string reg144 = Path.Combine(dir144, "fleet_registry.json");
                        string k144 = FleetCrypto.GenerateSecretKey();
                        long oldSeen144 = FleetCrypto.NowUnix() - 120L;
                        File.WriteAllText(reg144, "[{\"DeviceId\":\"AC44CC\",\"HardwareHash\":\"HW144\",\"MachineName\":\"PC-144\",\"Status\":\"Approved\",\"LastSeenUnix\":" + oldSeen144 + ",\"WasOnlineBefore\":true}]", System.Text.Encoding.UTF8);
                        using (FleetHubServer hub144 = new FleetHubServer(reg144, 0, k144, true, null, null, null))
                        {
                            string e144;
                            hub144.SetPolicySnapshot("HASH144", FleetCrypto.EncryptHubPolicyPayload(k144, "{\"Ok\":true}"));
                            if (!hub144.Start(out e144)) Environment.Exit(144);
                            FleetNodeRecord before144 = hub144.FindNodeByTarget("AC44CC");
                            if (before144 == null || before144.IsOnline(FleetCrypto.NowUnix())) Environment.Exit(144);
                            string u144 = "http://127.0.0.1:" + hub144.BoundPort;
                            string fh144, fp144, fe144;
                            if (!FleetAgentClient.FetchSharedPolicy(u144, k144, "AC44CC", out fh144, out fp144, out fe144)) Environment.Exit(144);
                            FleetNodeRecord after144 = hub144.FindNodeByTarget("AC44CC");
                            if (after144 == null || !after144.IsOnline(FleetCrypto.NowUnix())) Environment.Exit(144);
                            hub144.Stop();
                        }

                        // Verifikasi v3.5.8 Test 145: Anti-false-alert saat Server baru menyala (stale >180d & grace 45d) + persistensi OfflineAlertSent + peringatan desktop Offline/Recovered tanpa Telegram
                        string dir145 = Path.Combine(tempDir, "wd145");
                        Directory.CreateDirectory(dir145);
                        string reg145 = Path.Combine(dir145, "fleet_registry.json");
                        string k145 = FleetCrypto.GenerateSecretKey();
                        long yesterday145 = FleetCrypto.NowUnix() - 36000L;
                        File.WriteAllText(reg145, "[{\"DeviceId\":\"ST55EE\",\"HardwareHash\":\"HWST55\",\"MachineName\":\"PC-YESTERDAY\",\"Status\":\"Approved\",\"LastSeenUnix\":" + yesterday145 + ",\"WasOnlineBefore\":true,\"OfflineAlertSent\":false}]", System.Text.Encoding.UTF8);
                        using (UsbEngine eng145 = new UsbEngine(dir145, true))
                        {
                            // Mode Coordinator 100% LAN Offline (tanpa Telegram sama sekali!)
                            eng145.SaveFleetAndNotifyConfig("Coordinator", "SRV-145", "SERVER", 47821, "", k145, false, false, false, false, false, "", "", "", "", true);
                            List<DesktopFleetAlertEvent> alerts145 = new List<DesktopFleetAlertEvent>();
                            eng145.DesktopFleetAlertReceived += delegate(DesktopFleetAlertEvent ev145)
                            {
                                if (ev145 != null && (ev145.Kind == "OFFLINE" || ev145.Kind == "RECOVERED"))
                                {
                                    lock (alerts145) { alerts145.Add(ev145); }
                                }
                            };
                            int port145; string err145;
                            if (!eng145.StartFleetHubForTest(reg145, k145, out port145, out err145)) Environment.Exit(145);
                            string u145 = "http://127.0.0.1:" + port145;
                            // 1) PC yang sudah offline sejak kemarin TIDAK boleh memicu badai peringatan palsu saat Server baru nyala
                            eng145.CheckCoordinatorOfflineAlertsForTest(FleetCrypto.NowUnix() + 60L, 180);
                            if (alerts145.Count != 0) Environment.Exit(145);
                            // 2) PC baru online -> lalu putus >3 menit -> harus memicu alert desktop OFFLINE (walau tanpa Telegram!)
                            Dictionary<string, object> hb145 = new Dictionary<string, object>();
                            hb145["deviceId"] = "WD55DD"; hb145["hwHash"] = "HWWD55"; hb145["machineName"] = "PC-WATCH"; hb145["version"] = BuildVersion.Short;
                            string s145, g145, a145, ph145, er145; List<FleetCommandItem> c145;
                            if (!FleetAgentClient.SendHeartbeat(u145, k145, hb145, out s145, out g145, out a145, out ph145, out c145, out er145)) Environment.Exit(145);
                            string appLbl145;
                            if (!eng145.ApproveFleetNodeFromDesktop("WD55DD", out appLbl145)) Environment.Exit(145);
                            if (!FleetAgentClient.SendHeartbeat(u145, k145, hb145, out s145, out g145, out a145, out ph145, out c145, out er145)) Environment.Exit(145);
                            eng145.CheckCoordinatorOfflineAlertsForTest(FleetCrypto.NowUnix() + 240L, 180);
                            if (alerts145.Count != 1 || alerts145[0].Kind != "OFFLINE" || alerts145[0].DeviceId != "WD55DD") Environment.Exit(145);
                            // 3) Restart Hub -> OfflineAlertSent harus persisten di disk sehingga TIDAK mengirim spam OFFLINE ulang!
                            eng145.StopFleetHubServer();
                            if (!eng145.StartFleetHubForTest(reg145, k145, out port145, out err145)) Environment.Exit(145);
                            u145 = "http://127.0.0.1:" + port145;
                            eng145.CheckCoordinatorOfflineAlertsForTest(FleetCrypto.NowUnix() + 300L, 180);
                            if (alerts145.Count != 1) Environment.Exit(145);
                            // 4) PC kembali heartbeat -> harus memicu alert desktop RECOVERED!
                            if (!FleetAgentClient.SendHeartbeat(u145, k145, hb145, out s145, out g145, out a145, out ph145, out c145, out er145)) Environment.Exit(145);
                            eng145.CheckCoordinatorOfflineAlertsForTest(FleetCrypto.NowUnix(), 180);
                            if (alerts145.Count != 2 || alerts145[1].Kind != "RECOVERED" || alerts145[1].DeviceId != "WD55DD") Environment.Exit(145);
                            eng145.StopFleetHubServer();
                        }

                        // Verifikasi v3.5.8 Test 146: CloneNode/ListNodesSnapshot mempertahankan CommandQueue & status ExplicitlyOffline untuk tampilan Daftar Klien
                        string dir146 = Path.Combine(tempDir, "cl146");
                        Directory.CreateDirectory(dir146);
                        string reg146 = Path.Combine(dir146, "fleet_registry.json");
                        string k146 = FleetCrypto.GenerateSecretKey();
                        using (FleetHubServer hub146 = new FleetHubServer(reg146, 0, k146, true, null, null, null))
                        {
                            string e146;
                            if (!hub146.Start(out e146)) Environment.Exit(146);
                            string u146 = "http://127.0.0.1:" + hub146.BoundPort;
                            Dictionary<string, object> hb146 = new Dictionary<string, object>();
                            hb146["deviceId"] = "CL66FF"; hb146["hwHash"] = "HW146"; hb146["machineName"] = "PC-146"; hb146["version"] = BuildVersion.Short;
                            string s146, g146, a146, ph146, er146; List<FleetCommandItem> c146;
                            if (!FleetAgentClient.SendHeartbeat(u146, k146, hb146, out s146, out g146, out a146, out ph146, out c146, out er146)) Environment.Exit(146);
                            FleetNodeRecord app146;
                            if (!hub146.ApproveNode("CL66FF", "", out app146)) Environment.Exit(146);
                            FleetAgentClient.SendGoingOffline(u146, k146, "CL66FF", "HW146", "sleep");
                            FleetNodeRecord m146; bool self146;
                            hub146.QueueCommandToSingleNode("CL66FF", "LOCK_FULL", "", "", "", out m146, out self146);
                            List<FleetNodeRecord> snap146 = hub146.ListNodesSnapshot();
                            FleetNodeRecord found146 = null;
                            for (int i = 0; i < snap146.Count; i++) { if (snap146[i].DeviceId == "CL66FF") { found146 = snap146[i]; break; } }
                            if (found146 == null || !found146.ExplicitlyOffline || found146.OfflineReason != "sleep" || found146.CommandQueue == null || found146.CommandQueue.Count != 1)
                            {
                                Environment.Exit(146);
                            }
                            hub146.Stop();
                        }

                        // Verifikasi v3.8.0 Test 147: Manual Shutdown / Restart / Cancel PC Klien (Online-only, Server excluded, portable dry-run)
                        string dir147Srv = Path.Combine(tempDir, "pwr147_srv");
                        string dir147Cli = Path.Combine(tempDir, "pwr147_cli");
                        Directory.CreateDirectory(dir147Srv);
                        Directory.CreateDirectory(dir147Cli);
                        string k147 = FleetCrypto.GenerateSecretKey();
                        using (UsbEngine srv147 = new UsbEngine(dir147Srv, true))
                        using (UsbEngine cli147 = new UsbEngine(dir147Cli, true))
                        {
                            srv147.SaveFleetAndNotifyConfig("Coordinator", "SRV-147", "LAB", 47821, "", k147, false, false, false, false, false, "", "", "", "", false);
                            int port147; string err147;
                            if (!srv147.StartFleetHubForTest(Path.Combine(dir147Srv, "reg147.json"), k147, out port147, out err147)) Environment.Exit(147);
                            srv147.UpsertCoordinatorSelfForTest();
                            string url147 = "http://127.0.0.1:" + port147;
                            cli147.SaveFleetAndNotifyConfig("Agent", "CLI-147", "LAB", 47821, url147, k147, false, false, false, false, false, "", "", "", "", false);
                            string cid147 = cli147.GetDashboardData().DeviceUniqueId;
                            string sid147 = srv147.GetDashboardData().DeviceUniqueId;
                            string hw147 = cli147.ComputeLocalHardwareFingerprint();

                            Dictionary<string, object> hb147 = new Dictionary<string, object>();
                            hb147["deviceId"] = cid147; hb147["hwHash"] = hw147; hb147["machineName"] = "PC-147"; hb147["alias"] = "CLI-147"; hb147["group"] = "LAB"; hb147["version"] = BuildVersion.Short;
                            string st147, gp147, al147, ps147, er147; List<FleetCommandItem> cmds147;
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147)) Environment.Exit(147);
                            string lbl147;
                            if (!srv147.ApproveFleetNodeFromDesktop(cid147, out lbl147)) Environment.Exit(147);
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147) || st147 != "Approved") Environment.Exit(147);

                            // Server self must NEVER accept single power command
                            string pMsg147;
                            if (srv147.SendFleetCommandToSingleFromDesktop(sid147, "SHUTDOWN_PC", "30", out pMsg147)) Environment.Exit(147);

                            // Online client accepts SHUTDOWN_PC and executes safe portable dry-run
                            if (!srv147.SendFleetCommandToSingleFromDesktop(cid147, "SHUTDOWN_PC", "30", out pMsg147)) Environment.Exit(147);
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147) || cmds147 == null || cmds147.Count != 1) Environment.Exit(147);
                            cli147.ExecuteAgentHubCommandForTest(url147, k147, cid147, cmds147[0]);
                            if (cli147.LastPowerActionForTest != "Shutdown:30:POWER_CMD")
                            {
                                Console.Error.WriteLine("T147.a failed: " + cli147.LastPowerActionForTest);
                                Environment.Exit(147);
                            }

                            // Bulk RESTART_PC targets ONLY online clients (excludes CoordinatorSelf!)
                            int on147, off147;
                            int bulk147 = srv147.SendFleetBulkCommandFromDesktop("", "RESTART_PC", "15", out on147, out off147);
                            if (bulk147 != 1 || on147 != 1 || off147 != 0 || !string.IsNullOrEmpty(srv147.LastPowerActionForTest))
                            {
                                Console.Error.WriteLine("T147.b failed: bulk=" + bulk147 + " srvAct=" + srv147.LastPowerActionForTest);
                                Environment.Exit(147);
                            }
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147) || cmds147 == null || cmds147.Count != 1) Environment.Exit(147);
                            cli147.ExecuteAgentHubCommandForTest(url147, k147, cid147, cmds147[0]);
                            if (cli147.LastPowerActionForTest != "Restart:15:POWER_CMD")
                            {
                                Console.Error.WriteLine("T147.c failed: " + cli147.LastPowerActionForTest);
                                Environment.Exit(147);
                            }

                            // Cancel command
                            if (!srv147.SendFleetCommandToSingleFromDesktop(cid147, "CANCEL_POWER", "0", out pMsg147)) Environment.Exit(147);
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147) || cmds147 == null || cmds147.Count != 1) Environment.Exit(147);
                            cli147.ExecuteAgentHubCommandForTest(url147, k147, cid147, cmds147[0]);
                            if (cli147.LastPowerActionForTest != "Cancel:0:POWER_CMD") Environment.Exit(147);

                            // Offline client must be REJECTED (never queued!) for single & bulk power commands
                            FleetAgentClient.SendGoingOffline(url147, k147, cid147, cli147.ComputeLocalHardwareFingerprint(), "shutdown");
                            if (srv147.SendFleetCommandToSingleFromDesktop(cid147, "SHUTDOWN_PC", "30", out pMsg147))
                            {
                                Console.Error.WriteLine("T147.d failed: offline client accepted SHUTDOWN_PC");
                                Environment.Exit(147);
                            }
                            if (srv147.SendFleetBulkCommandFromDesktop("", "SHUTDOWN_PC", "30", out on147, out off147) != 0)
                            {
                                Console.Error.WriteLine("T147.e failed: offline client queued on bulk SHUTDOWN_PC");
                                Environment.Exit(147);
                            }

                            // Verifikasi v3.8.0 Test 148: Scheduled Client Power Policy Sync + Trigger Window + Boot-Loop Guard
                            srv147.SaveClientPolicyPowerSchedule(true, "Shutdown", "1,2,3,4,5", "17:30", 60);
                            string ph148, enc148;
                            srv147.BuildHubSharedPolicySnapshot(k147, out ph148, out enc148);
                            bool app148;
                            if (!cli147.ApplyHubSharedPolicyPayload(k147, ph148, enc148, out app148) || !app148) Environment.Exit(148);
                            DashboardState ds148 = cli147.GetDashboardData();
                            if (!ds148.PowerScheduleEnabled || ds148.PowerScheduleAction != "Shutdown" || ds148.PowerScheduleTime != "17:30" || ds148.PowerScheduleWarnSeconds != 60)
                            {
                                Console.Error.WriteLine("T148.a failed: power schedule sync mismatch");
                                Environment.Exit(148);
                            }

                            // Deterministic EvaluatePowerScheduleDue tests (2026-11-27 is Friday = ISO day 5; 2026-11-29 is Sunday = ISO day 7)
                            Dictionary<string, object> pcfg = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                            pcfg["PowerScheduleEnabled"] = true;
                            pcfg["PowerScheduleAction"] = "Shutdown";
                            pcfg["PowerScheduleDays"] = "1,2,3,4,5";
                            pcfg["PowerScheduleTime"] = "17:30";
                            pcfg["PowerScheduleWarnSeconds"] = 60;
                            pcfg["PowerScheduleLastRunKey"] = "";
                            string evAct, evKey; int evWarn;
                            if (UsbEngine.EvaluatePowerScheduleDue(pcfg, new DateTime(2026, 11, 27, 17, 29, 0), out evAct, out evKey, out evWarn)) Environment.Exit(148);
                            if (UsbEngine.EvaluatePowerScheduleDue(pcfg, new DateTime(2026, 11, 27, 17, 33, 0), out evAct, out evKey, out evWarn)) Environment.Exit(148);
                            if (UsbEngine.EvaluatePowerScheduleDue(pcfg, new DateTime(2026, 11, 29, 17, 30, 0), out evAct, out evKey, out evWarn)) Environment.Exit(148);
                            if (!UsbEngine.EvaluatePowerScheduleDue(pcfg, new DateTime(2026, 11, 27, 17, 30, 0), out evAct, out evKey, out evWarn) || evAct != "Shutdown" || evWarn != 60 || evKey != "2026-11-27|17:30|Shutdown")
                            {
                                Console.Error.WriteLine("T148.b failed: expected due at 17:30");
                                Environment.Exit(148);
                            }
                            // Boot-loop guard: same runKey must NOT fire again at 17:31
                            pcfg["PowerScheduleLastRunKey"] = evKey;
                            if (UsbEngine.EvaluatePowerScheduleDue(pcfg, new DateTime(2026, 11, 27, 17, 31, 0), out evAct, out evKey, out evWarn))
                            {
                                Console.Error.WriteLine("T148.c failed: boot-loop guard did not block duplicate run");
                                Environment.Exit(148);
                            }
                            // Changing action or time arms a new runKey cleanly
                            pcfg["PowerScheduleAction"] = "Restart";
                            pcfg["PowerScheduleTime"] = "18:00";
                            if (!UsbEngine.EvaluatePowerScheduleDue(pcfg, new DateTime(2026, 11, 27, 18, 1, 0), out evAct, out evKey, out evWarn) || evAct != "Restart" || evKey != "2026-11-27|18:00|Restart")
                            {
                                Console.Error.WriteLine("T148.d failed: updated schedule did not re-arm");
                                Environment.Exit(148);
                            }
                            // End-to-end Guard enforcement trigger in portable dry-run
                            DateTime nowLoc148 = DateTime.Now;
                            string nowHm148 = string.Format("{0:00}:{1:00}", nowLoc148.Hour, nowLoc148.Minute);
                            srv147.SaveClientPolicyPowerSchedule(true, "Restart", "1,2,3,4,5,6,7", nowHm148, 30);
                            srv147.BuildHubSharedPolicySnapshot(k147, out ph148, out enc148);
                            cli147.ApplyHubSharedPolicyPayload(k147, ph148, enc148, out app148);
                            EnforcementResult er148a = cli147.EnforceActiveLocksPass();
                            if (!er148a.PowerScheduleTriggered || er148a.PowerScheduleAction != "Restart" || cli147.LastPowerActionForTest != "Restart:30:POWER_SCHED")
                            {
                                Console.Error.WriteLine("T148.e failed: EnforceActiveLocksPass did not fire power schedule -> " + cli147.LastPowerActionForTest);
                                Environment.Exit(148);
                            }
                            // Immediate 2nd pass must NOT re-fire (boot-loop prevention live test)
                            EnforcementResult er148b = cli147.EnforceActiveLocksPass();
                            if (er148b.PowerScheduleTriggered)
                            {
                                Console.Error.WriteLine("T148.f failed: 2nd Guard pass re-fired power schedule!");
                                Environment.Exit(148);
                            }

                            // Verifikasi v3.8.1 Test 149: MAC normalization + 102-byte WoL Magic Packet + Heartbeat MAC capture + Manual & Bulk WoL
                            if (FleetCrypto.NormalizeMacAddress("aa-bb-cc-dd-ee-ff") != "AA:BB:CC:DD:EE:FF" ||
                                FleetCrypto.NormalizeMacAddress("00:00:00:00:00:00") != "" ||
                                FleetCrypto.NormalizeMacAddress("FF:FF:FF:FF:FF:FF") != "")
                            {
                                Console.Error.WriteLine("T149.a failed: NormalizeMacAddress mismatch");
                                Environment.Exit(149);
                            }
                            byte[] wolPkt149 = FleetCrypto.BuildWolMagicPacket("AA:BB:CC:DD:EE:FF");
                            if (wolPkt149 == null || wolPkt149.Length != 102 || wolPkt149[0] != 0xFF || wolPkt149[5] != 0xFF || wolPkt149[6] != 0xAA || wolPkt149[101] != 0xFF)
                            {
                                Console.Error.WriteLine("T149.b failed: invalid 102-byte WoL magic packet");
                                Environment.Exit(149);
                            }
                            // Send heartbeat with MAC -> should persist on Hub node
                            hb147["mac"] = "10-20-30-40-50-60";
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147)) Environment.Exit(149);
                            // While ONLINE, single WoL must refuse (already Online)
                            string wMsg149;
                            if (srv147.SendWakeOnLanToSingleFromDesktop(cid147, out wMsg149))
                            {
                                Console.Error.WriteLine("T149.c failed: online client should not trigger WoL");
                                Environment.Exit(149);
                            }
                            // Mark client OFFLINE -> single WoL must succeed in portable dry-run with normalized MAC
                            FleetAgentClient.SendGoingOffline(url147, k147, cid147, hw147, "shutdown");
                            if (!srv147.SendWakeOnLanToSingleFromDesktop(cid147, out wMsg149) || srv147.LastWolMacForTest != "10:20:30:40:50:60")
                            {
                                Console.Error.WriteLine("T149.d failed: single WoL failed -> " + wMsg149 + " mac=" + srv147.LastWolMacForTest);
                                Environment.Exit(149);
                            }
                            // Server self must NEVER accept WoL
                            if (srv147.SendWakeOnLanToSingleFromDesktop(sid147, out wMsg149)) Environment.Exit(149);
                            // Bulk WoL wakes 1 offline client with MAC
                            int noMac149, onSkip149;
                            int bulkWol149 = srv147.SendWakeOnLanBulkFromDesktop("", out noMac149, out onSkip149);
                            if (bulkWol149 != 1 || noMac149 != 0 || onSkip149 != 0)
                            {
                                Console.Error.WriteLine("T149.e failed: bulkWol=" + bulkWol149);
                                Environment.Exit(149);
                            }

                            // Verifikasi v3.8.1 Test 150: Scheduled Wake-on-LAN (PC Server runs wake schedule once per day, no duplicate fire)
                            Dictionary<string, object> wPol150 = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                            wPol150["WakeScheduleEnabled"] = true;
                            wPol150["WakeScheduleDays"] = "1,2,3,4,5";
                            wPol150["WakeScheduleTime"] = "07:30";
                            Dictionary<string, object> wSrvCfg150 = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                            wSrvCfg150["WakeScheduleLastRunKey"] = "";
                            string wKey150;
                            if (UsbEngine.EvaluateWakeScheduleDue(wPol150, wSrvCfg150, new DateTime(2026, 11, 27, 7, 29, 0), out wKey150)) Environment.Exit(150);
                            if (UsbEngine.EvaluateWakeScheduleDue(wPol150, wSrvCfg150, new DateTime(2026, 11, 27, 7, 33, 0), out wKey150)) Environment.Exit(150);
                            if (UsbEngine.EvaluateWakeScheduleDue(wPol150, wSrvCfg150, new DateTime(2026, 11, 29, 7, 30, 0), out wKey150)) Environment.Exit(150);
                            if (!UsbEngine.EvaluateWakeScheduleDue(wPol150, wSrvCfg150, new DateTime(2026, 11, 27, 7, 30, 0), out wKey150) || wKey150 != "2026-11-27|07:30|Wake") Environment.Exit(150);
                            wSrvCfg150["WakeScheduleLastRunKey"] = wKey150;
                            if (UsbEngine.EvaluateWakeScheduleDue(wPol150, wSrvCfg150, new DateTime(2026, 11, 27, 7, 31, 0), out wKey150)) Environment.Exit(150);

                            // Live Coordinator EnforceActiveLocksPass wakes offline client once and does NOT re-fire
                            DateTime now150 = DateTime.Now;
                            string nowHm150 = string.Format("{0:00}:{1:00}", now150.Hour, now150.Minute);
                            srv147.SaveClientPolicyWakeSchedule(true, "1,2,3,4,5,6,7", nowHm150);
                            EnforcementResult er150a = srv147.EnforceActiveLocksPass();
                            if (!er150a.WakeScheduleTriggered || er150a.WakeScheduleSentCount != 1)
                            {
                                Console.Error.WriteLine("T150.a failed: WakeScheduleTriggered=" + er150a.WakeScheduleTriggered + " sent=" + er150a.WakeScheduleSentCount);
                                Environment.Exit(150);
                            }
                            EnforcementResult er150b = srv147.EnforceActiveLocksPass();
                            if (er150b.WakeScheduleTriggered)
                            {
                                Console.Error.WriteLine("T150.b failed: 2nd Guard pass re-fired wake schedule!");
                                Environment.Exit(150);
                            }

                            // Verifikasi v3.8.2 Test 151: PC Lokal Tidur (Sleep) + Jadwal Bangun Otomatis (Windows Wake Timer XML)
                            if (UsbEngine.NormalizePowerScheduleAction("Sleep") != "Sleep") Environment.Exit(151);
                            string wakeXml151 = NativeWin32.BuildLocalWakeTaskXml("1,2,3,4,5", "07:25");
                            if (string.IsNullOrEmpty(wakeXml151) ||
                                wakeXml151.IndexOf("<WakeToRun>true</WakeToRun>", StringComparison.Ordinal) < 0 ||
                                wakeXml151.IndexOf("T07:25:00", StringComparison.Ordinal) < 0 ||
                                wakeXml151.IndexOf("<Monday />", StringComparison.Ordinal) < 0 ||
                                wakeXml151.IndexOf("<Friday />", StringComparison.Ordinal) < 0 ||
                                wakeXml151.IndexOf("<Sunday />", StringComparison.Ordinal) >= 0 ||
                                wakeXml151.IndexOf("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", StringComparison.Ordinal) < 0)
                            {
                                Console.Error.WriteLine("T151.a failed: BuildLocalWakeTaskXml invalid");
                                Environment.Exit(151);
                            }
                            srv147.SaveLocalWakeScheduleConfig(true, "1,2,3,4,5", "07:25");
                            DashboardState ds151 = srv147.GetDashboardData();
                            if (!ds151.LocalWakeScheduleEnabled || ds151.LocalWakeScheduleDays != "1,2,3,4,5" || ds151.LocalWakeScheduleTime != "07:25")
                            {
                                Console.Error.WriteLine("T151.b failed: SaveLocalWakeScheduleConfig mismatch");
                                Environment.Exit(151);
                            }
                            DateTime now151 = DateTime.Now;
                            srv147.SavePowerScheduleConfig(true, "Sleep", "1,2,3,4,5,6,7", string.Format("{0:00}:{1:00}", now151.Hour, now151.Minute), 30);
                            EnforcementResult er151a = srv147.EnforceActiveLocksPass();
                            if (!er151a.PowerScheduleTriggered || er151a.PowerScheduleAction != "Sleep" || srv147.LastPowerActionForTest != "Sleep:30:POWER_SCHED")
                            {
                                Console.Error.WriteLine("T151.c failed: local Sleep schedule did not trigger -> " + srv147.LastPowerActionForTest);
                                Environment.Exit(151);
                            }
                            EnforcementResult er151b = srv147.EnforceActiveLocksPass();
                            if (er151b.PowerScheduleTriggered)
                            {
                                Console.Error.WriteLine("T151.d failed: 2nd pass re-fired Sleep schedule");
                                Environment.Exit(151);
                            }

                            // Verifikasi v3.8.3 Test 152: Filter perintah antre kadaluarsa + tolak LOCK_WS / SCREEN_MSG saat PC Klien Offline
                            long now152 = FleetCrypto.NowUnix();
                            FleetNodeRecord rec152 = new FleetNodeRecord();
                            rec152.CommandQueue.Add(new FleetCommandItem { Cmd = "LOCK_FULL", CreatedUnix = now152 - 3600L }); // expired (>15m)
                            rec152.CommandQueue.Add(new FleetCommandItem { Cmd = "SHUTDOWN_PC", CreatedUnix = now152 - 120L }); // expired (>90s)
                            rec152.CommandQueue.Add(new FleetCommandItem { Cmd = "LOCK_WS", CreatedUnix = now152 - 200L }); // expired (>3m)
                            rec152.CommandQueue.Add(new FleetCommandItem { Cmd = "UPDATE_CLIENT", CreatedUnix = now152 - 3600L }); // still valid (<24h)
                            rec152.CommandQueue.Add(new FleetCommandItem { Cmd = "LOCK_SAFE", CreatedUnix = now152 - 10L }); // still valid (<15m)
                            if (rec152.CountActiveQueuedCommands(now152) != 2)
                            {
                                Console.Error.WriteLine("T152.a failed: expected 2 active queued cmds, got " + rec152.CountActiveQueuedCommands(now152));
                                Environment.Exit(152);
                            }
                            string offMsg152;
                            if (srv147.SendFleetCommandToSingleFromDesktop(cid147, "LOCK_WS", "", out offMsg152))
                            {
                                Console.Error.WriteLine("T152.b failed: offline client should reject LOCK_WS");
                                Environment.Exit(152);
                            }
                            if (srv147.SendFleetCommandToSingleFromDesktop(cid147, "SCREEN_MSG", "Halo", out offMsg152))
                            {
                                Console.Error.WriteLine("T152.c failed: offline client should reject SCREEN_MSG");
                                Environment.Exit(152);
                            }

                            // Verifikasi v3.8.4 Test 153: Pesan kustom Timer Restart/Shutdown (Manual, Massal, & Terjadwal)
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147)) Environment.Exit(153);
                            string pMsg153;
                            if (!srv147.SendFleetCommandToSingleFromDesktop(cid147, "SHUTDOWN_PC", "45", "Harap simpan file Excel segera", out pMsg153))
                            {
                                Console.Error.WriteLine("T153.a failed: single timed shutdown with custom msg rejected -> " + pMsg153);
                                Environment.Exit(153);
                            }
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147) || cmds147 == null || cmds147.Count != 1 || cmds147[0].Arg1 != "45" || cmds147[0].Arg2 != "Harap simpan file Excel segera")
                            {
                                Console.Error.WriteLine("T153.b failed: hub did not deliver Arg1/Arg2 for SHUTDOWN_PC");
                                Environment.Exit(153);
                            }
                            cli147.ExecuteAgentHubCommandForTest(url147, k147, cid147, cmds147[0]);
                            if (cli147.LastPowerActionForTest != "Shutdown:45:POWER_CMD" || cli147.LastPowerMessageForTest != "Harap simpan file Excel segera")
                            {
                                Console.Error.WriteLine("T153.c failed: client power action/msg mismatch -> " + cli147.LastPowerActionForTest + " / " + cli147.LastPowerMessageForTest);
                                Environment.Exit(153);
                            }

                            int on153, off153;
                            int bulk153 = srv147.SendFleetBulkCommandFromDesktop("LAB", "RESTART_PC", "60", "Restart rutin jaringan", out on153, out off153);
                            if (bulk153 != 1 || on153 != 1)
                            {
                                Console.Error.WriteLine("T153.d failed: bulk timed restart with msg returned " + bulk153);
                                Environment.Exit(153);
                            }
                            if (!FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147) || cmds147 == null || cmds147.Count != 1 || cmds147[0].Arg2 != "Restart rutin jaringan")
                            {
                                Console.Error.WriteLine("T153.e failed: bulk RESTART_PC Arg2 not delivered");
                                Environment.Exit(153);
                            }

                            DateTime now153 = DateTime.Now;
                            int iso153 = now153.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)now153.DayOfWeek;
                            string hm153 = now153.ToString("HH:mm");
                            srv147.SaveClientPolicyPowerSchedule(true, "Shutdown", iso153.ToString(), hm153, 60, "Simpan kerjaan sebelum jam pulang");
                            DashboardState dsSrv153 = srv147.GetDashboardData();
                            if (dsSrv153.ClientPolicy == null || dsSrv153.ClientPolicy.PowerScheduleMessage != "Simpan kerjaan sebelum jam pulang")
                            {
                                Console.Error.WriteLine("T153.f failed: ClientPolicy PowerScheduleMessage mismatch");
                                Environment.Exit(153);
                            }
                            string ph153, enc153;
                            srv147.BuildHubSharedPolicySnapshot(k147, out ph153, out enc153);
                            bool app153;
                            if (!cli147.ApplyHubSharedPolicyPayload(k147, ph153, enc153, out app153) || !app153)
                            {
                                Console.Error.WriteLine("T153.g failed: client failed to sync PowerScheduleMessage");
                                Environment.Exit(153);
                            }
                            DashboardState dsCli153 = cli147.GetDashboardData();
                            if (dsCli153.PowerScheduleMessage != "Simpan kerjaan sebelum jam pulang")
                            {
                                Console.Error.WriteLine("T153.h failed: synced PowerScheduleMessage mismatch -> " + dsCli153.PowerScheduleMessage);
                                Environment.Exit(153);
                            }
                            srv147.SavePowerScheduleConfig(true, "Restart", iso153.ToString(), hm153, 30, "Server akan restart otomatis");
                            DashboardState dsLoc153 = srv147.GetDashboardData();
                            if (dsLoc153.PowerScheduleMessage != "Server akan restart otomatis")
                            {
                                Console.Error.WriteLine("T153.i failed: Local DashboardState PowerScheduleMessage mismatch");
                                Environment.Exit(153);
                            }

                            // Verifikasi v3.8.5 Test 154: Aksi Massal Daftar Klien tepat sasaran (kecualikan PC Server; LOCK_WS/SCREEN_MSG hanya PC Online) + Subtitle setiap menu
                            int on154, off154;
                            int bulkMode154 = srv147.SendFleetBulkCommandFromDesktop("", "LOCK_SAFE", "", "", out on154, out off154);
                            if (bulkMode154 != 1 || on154 != 1 || off154 != 0)
                            {
                                Console.Error.WriteLine("T154.a failed: bulk LOCK_SAFE should target only 1 client (exclude Coordinator self), got " + bulkMode154);
                                Environment.Exit(154);
                            }
                            FleetAgentClient.SendHeartbeat(url147, k147, hb147, out st147, out gp147, out al147, out ps147, out cmds147, out er147);
                            FleetAgentClient.SendGoingOffline(url147, k147, cid147, cli147.ComputeLocalHardwareFingerprint(), "shutdown");

                            if (srv147.SendFleetBulkCommandFromDesktop("", "LOCK_WS", "", "", out on154, out off154) != 0)
                            {
                                Console.Error.WriteLine("T154.b failed: bulk LOCK_WS must skip offline client & Coordinator self");
                                Environment.Exit(154);
                            }
                            if (srv147.SendFleetBulkCommandFromDesktop("", "SCREEN_MSG", "Halo", "", out on154, out off154) != 0)
                            {
                                Console.Error.WriteLine("T154.c failed: bulk SCREEN_MSG must skip offline client & Coordinator self");
                                Environment.Exit(154);
                            }
                            int bulkOffMode154 = srv147.SendFleetBulkCommandFromDesktop("", "LOCK_FULL", "", "", out on154, out off154);
                            if (bulkOffMode154 != 1 || on154 != 0 || off154 != 1)
                            {
                                Console.Error.WriteLine("T154.d failed: bulk LOCK_FULL should still queue for 1 offline client (exclude self), got tot=" + bulkOffMode154 + " on=" + on154 + " off=" + off154);
                                Environment.Exit(154);
                            }
                            testWin.SwitchFleetRoleForTest("Coordinator");
                            for (int ti154 = 0; ti154 < 12; ti154++)
                            {
                                testWin.SwitchTabForTest(ti154);
                                if (string.IsNullOrWhiteSpace(testWin.GetPageSubtitleForTest()))
                                {
                                    Console.Error.WriteLine("T154.e failed: missing header subtitle on tab " + ti154);
                                    Environment.Exit(154);
                                }
                            }

                            // Verifikasi v3.9.0 Test 155: Kebijakan Klien per Grup (PIN Global + 5 Tab Kustom per Grup + Heartbeat/Policy Resolution + Reset)
                            string dir155Srv = Path.Combine(tempDir, "gp155_srv");
                            string dir155Hrd = Path.Combine(tempDir, "gp155_hrd");
                            string dir155Oth = Path.Combine(tempDir, "gp155_oth");
                            Directory.CreateDirectory(dir155Srv);
                            Directory.CreateDirectory(dir155Hrd);
                            Directory.CreateDirectory(dir155Oth);
                            string k155 = FleetCrypto.GenerateSecretKey();
                            using (UsbEngine srv155 = new UsbEngine(dir155Srv, true))
                            using (UsbEngine cliHrd = new UsbEngine(dir155Hrd, true))
                            using (UsbEngine cliOth = new UsbEngine(dir155Oth, true))
                            {
                                srv155.SaveFleetAndNotifyConfig("Coordinator", "SRV-155", "SERVER", 47821, "", k155, false, false, false, false, false, "", "", "", "", false);
                                srv155.SetClientPolicyPinWithRecovery("7788");
                                srv155.SetClientPolicyBoolFlag("LockRegedit", false, "Regedit Default");
                                srv155.SaveClientPolicySchedule(true, "1,2,3,4,5", "08:00", "17:00", "Safe", "Full");

                                if (!srv155.EnableGroupClientPolicy("HRD") || !srv155.HasCustomGroupClientPolicy("HRD"))
                                {
                                    Console.Error.WriteLine("T155.a failed: EnableGroupClientPolicy(HRD)");
                                    Environment.Exit(155);
                                }
                                srv155.SetClientPolicyBoolFlag("HRD", "LockRegedit", true, "Regedit HRD");
                                srv155.SaveClientPolicySchedule("HRD", true, "1,2,3,4,5", "09:00", "18:00", "ReadOnly", "Full");
                                srv155.SaveClientPolicyPowerSchedule("HRD", true, "Shutdown", "1,2,3,4,5", "18:00", 60, "Pulang HRD");
                                srv155.AddClientPolicyBlacklistFromMetadata("HRD", "HRD-BadDisk", @"USB\VID_9999&PID_0001", "SNHRD9", @"USB\VID_9999&PID_0001\SNHRD9", "Serial", "Blokir HRD");

                                DashboardState ds155 = srv155.GetDashboardData();
                                if (ds155.ClientPolicy.LockRegedit || ds155.ClientPolicy.ScheduleStart != "08:00" || ds155.ClientPolicy.Blacklist.Count != 0)
                                {
                                    Console.Error.WriteLine("T155.b failed: Default policy mutated by HRD override");
                                    Environment.Exit(155);
                                }
                                if (!ds155.GroupClientPolicies.ContainsKey("HRD") || !ds155.GroupClientPolicies["HRD"].LockRegedit ||
                                    ds155.GroupClientPolicies["HRD"].ScheduleStart != "09:00" || ds155.GroupClientPolicies["HRD"].PowerScheduleMessage != "Pulang HRD" ||
                                    ds155.GroupClientPolicies["HRD"].Blacklist.Count != 1 || !ds155.GroupClientPolicies["HRD"].PinEnabled)
                                {
                                    Console.Error.WriteLine("T155.c failed: HRD GroupClientPolicy state mismatch");
                                    Environment.Exit(155);
                                }
                                if (ds155.ClientPolicy.PolicyHash == ds155.GroupClientPolicies["HRD"].PolicyHash)
                                {
                                    Console.Error.WriteLine("T155.d failed: Default and HRD policy hashes must differ");
                                    Environment.Exit(155);
                                }

                                int port155; string err155;
                                if (!srv155.StartFleetHubForTest(Path.Combine(dir155Srv, "reg155.json"), k155, out port155, out err155)) Environment.Exit(155);
                                string url155 = "http://127.0.0.1:" + port155;
                                cliHrd.SaveFleetAndNotifyConfig("Agent", "HRD-01", "HRD", 47821, url155, k155, false, false, false, false, false, "", "", "", "", false);
                                cliOth.SaveFleetAndNotifyConfig("Agent", "OPS-01", "OPS", 47821, url155, k155, false, false, false, false, false, "", "", "", "", false);
                                string idHrd = cliHrd.GetDashboardData().DeviceUniqueId;
                                string idOth = cliOth.GetDashboardData().DeviceUniqueId;

                                Dictionary<string, object> hbHrd = new Dictionary<string, object>();
                                hbHrd["deviceId"] = idHrd; hbHrd["hwHash"] = cliHrd.ComputeLocalHardwareFingerprint(); hbHrd["machineName"] = "PC-HRD"; hbHrd["alias"] = "HRD-01"; hbHrd["group"] = "HRD"; hbHrd["version"] = BuildVersion.Short; hbHrd["mac"] = "AA:BB:CC:11:22:33";
                                Dictionary<string, object> hbOth = new Dictionary<string, object>();
                                hbOth["deviceId"] = idOth; hbOth["hwHash"] = cliOth.ComputeLocalHardwareFingerprint(); hbOth["machineName"] = "PC-OPS"; hbOth["alias"] = "OPS-01"; hbOth["group"] = "OPS"; hbOth["version"] = BuildVersion.Short; hbOth["mac"] = "AA:BB:CC:44:55:66";

                                string stA, gpA, alA, phA, erA; List<FleetCommandItem> cmA;
                                string stB, gpB, alB, phB, erB; List<FleetCommandItem> cmB;
                                FleetAgentClient.SendHeartbeat(url155, k155, hbHrd, out stA, out gpA, out alA, out phA, out cmA, out erA);
                                FleetAgentClient.SendHeartbeat(url155, k155, hbOth, out stB, out gpB, out alB, out phB, out cmB, out erB);
                                string dummyLbl155;
                                srv155.ApproveFleetNodeFromDesktop(idHrd, out dummyLbl155);
                                srv155.ApproveFleetNodeFromDesktop(idOth, out dummyLbl155);

                                FleetAgentClient.SendHeartbeat(url155, k155, hbHrd, out stA, out gpA, out alA, out phA, out cmA, out erA);
                                FleetAgentClient.SendHeartbeat(url155, k155, hbOth, out stB, out gpB, out alB, out phB, out cmB, out erB);
                                if (phA != ds155.GroupClientPolicies["HRD"].PolicyHash || phB != ds155.ClientPolicy.PolicyHash)
                                {
                                    Console.Error.WriteLine("T155.e failed: heartbeat policy hash routing mismatch (hrd=" + phA + ", ops=" + phB + ")");
                                    Environment.Exit(155);
                                }

                                string fHashA = "", fEncA = "", fErrA = "", fHashB = "", fEncB = "", fErrB = "";
                                if (!FleetAgentClient.FetchSharedPolicy(url155, k155, idHrd, out fHashA, out fEncA, out fErrA) ||
                                    !FleetAgentClient.FetchSharedPolicy(url155, k155, idOth, out fHashB, out fEncB, out fErrB))
                                {
                                    Console.Error.WriteLine("T155.f failed: FetchHubPolicy error");
                                    Environment.Exit(155);
                                }
                                bool appA, appB;
                                if (!cliHrd.ApplyHubSharedPolicyPayload(k155, fHashA, fEncA, out appA) || !appA ||
                                    !cliOth.ApplyHubSharedPolicyPayload(k155, fHashB, fEncB, out appB) || !appB)
                                {
                                    Console.Error.WriteLine("T155.g failed: ApplyHubSharedPolicyPayload failed");
                                    Environment.Exit(155);
                                }
                                DashboardState dHrd = cliHrd.GetDashboardData();
                                DashboardState dOth = cliOth.GetDashboardData();
                                if (!dHrd.LockRegedit || dHrd.ScheduleStart != "09:00" || dHrd.PowerScheduleMessage != "Pulang HRD" || dHrd.Blacklist.Count != 1 || !dHrd.PinEnabled)
                                {
                                    Console.Error.WriteLine("T155.h failed: HRD client did not receive HRD group policy");
                                    Environment.Exit(155);
                                }
                                if (dOth.LockRegedit || dOth.ScheduleStart != "08:00" || dOth.Blacklist.Count != 0 || !dOth.PinEnabled)
                                {
                                    Console.Error.WriteLine("T155.i failed: OPS client did not receive Default policy");
                                    Environment.Exit(155);
                                }

                                string prevHrdHash = ds155.GroupClientPolicies["HRD"].PolicyHash;
                                srv155.SetClientPolicyPinWithRecovery("9900");
                                DashboardState ds155Pin = srv155.GetDashboardData();
                                if (ds155Pin.GroupClientPolicies["HRD"].PolicyHash == prevHrdHash)
                                {
                                    Console.Error.WriteLine("T155.j failed: global PIN change did not update HRD group policy hash");
                                    Environment.Exit(155);
                                }

                                // Test 156: Per-Group Wake-on-LAN isolation + .usblock Backup/Restore of Group Policies
                                DateTime now156 = DateTime.Now;
                                string hm156 = now156.ToString("HH:mm");
                                FleetAgentClient.SendGoingOffline(url155, k155, idHrd, cliHrd.ComputeLocalHardwareFingerprint(), "shutdown");
                                FleetAgentClient.SendGoingOffline(url155, k155, idOth, cliOth.ComputeLocalHardwareFingerprint(), "shutdown");

                                srv155.SaveClientPolicyWakeSchedule(string.Empty, true, "1,2,3,4,5,6,7", hm156);
                                srv155.SaveClientPolicyWakeSchedule("HRD", false, "1,2,3,4,5,6,7", hm156);
                                EnforcementResult er156 = srv155.EnforceActiveLocksPass();
                                if (!er156.WakeScheduleTriggered || er156.WakeScheduleSentCount != 1 || srv155.LastWolMacForTest != "AA:BB:CC:44:55:66")
                                {
                                    Console.Error.WriteLine("T156.a failed: Default WoL did not isolate custom group HRD (sent=" + er156.WakeScheduleSentCount + ", mac=" + srv155.LastWolMacForTest + ")");
                                    Environment.Exit(156);
                                }

                                string bak156 = Path.Combine(tempDir, "grp156.usblock");
                                srv155.ExportConfigFile(bak156, "BakPass156!");
                                string dir156Imp = Path.Combine(tempDir, "gp156_imp");
                                Directory.CreateDirectory(dir156Imp);
                                using (UsbEngine imp156 = new UsbEngine(dir156Imp, true))
                                {
                                    imp156.ImportConfigFile(bak156, "BakPass156!");
                                    DashboardState dImp = imp156.GetDashboardData();
                                    if (!dImp.GroupClientPolicies.ContainsKey("HRD") || !dImp.GroupClientPolicies["HRD"].LockRegedit ||
                                        dImp.GroupClientPolicies["HRD"].PowerScheduleMessage != "Pulang HRD" || dImp.GroupClientPolicies["HRD"].Blacklist.Count != 1)
                                    {
                                        Console.Error.WriteLine("T156.b failed: .usblock import did not preserve HRD group policy");
                                        Environment.Exit(156);
                                    }
                                }

                                if (!srv155.ResetGroupClientPolicyToDefault("HRD") || srv155.HasCustomGroupClientPolicy("HRD"))
                                {
                                    Console.Error.WriteLine("T156.c failed: ResetGroupClientPolicyToDefault(HRD)");
                                    Environment.Exit(156);
                                }
                                FleetAgentClient.SendHeartbeat(url155, k155, hbHrd, out stA, out gpA, out alA, out phA, out cmA, out erA);
                                DashboardState dsAfterReset = srv155.GetDashboardData();
                                if (phA != dsAfterReset.ClientPolicy.PolicyHash)
                                {
                                    Console.Error.WriteLine("T156.d failed: after reset HRD client should get Default hash");
                                    Environment.Exit(156);
                                }

                                // Test 157 (C1): RSA-2048 OTA signature verification rejects tampered or unsigned binaries
                                string selfExe157 = System.Reflection.Assembly.GetExecutingAssembly().Location;
                                string sigErr157;
                                if (!FleetCrypto.VerifySignedPeOverlay(selfExe157, BuildVersion.UpdateSigningPublicKeyXml, out sigErr157))
                                {
                                    Console.Error.WriteLine("T157.a failed: self binary RSA-2048 signature invalid: " + sigErr157);
                                    Environment.Exit(157);
                                }
                                string tamExe157 = Path.Combine(tempDir, "tampered_157.exe");
                                byte[] exeBytes157 = File.ReadAllBytes(selfExe157);
                                exeBytes157[128] ^= 0xFF;
                                File.WriteAllBytes(tamExe157, exeBytes157);
                                if (FleetCrypto.VerifySignedPeOverlay(tamExe157, BuildVersion.UpdateSigningPublicKeyXml, out sigErr157))
                                {
                                    Console.Error.WriteLine("T157.b failed: tampered binary passed RSA-2048 verification");
                                    Environment.Exit(157);
                                }
                                string unsigExe157 = Path.Combine(tempDir, "unsigned_157.exe");
                                byte[] unsigBytes157 = new byte[exeBytes157.Length - 266];
                                Buffer.BlockCopy(exeBytes157, 0, unsigBytes157, 0, unsigBytes157.Length);
                                File.WriteAllBytes(unsigExe157, unsigBytes157);
                                if (FleetCrypto.VerifySignedPeOverlay(unsigExe157, BuildVersion.UpdateSigningPublicKeyXml, out sigErr157))
                                {
                                    Console.Error.WriteLine("T157.c failed: unsigned binary passed RSA-2048 verification");
                                    Environment.Exit(157);
                                }

                                // Test 158 (C1): Passphrase-encrypted .usblock (DPUL3:P3: PBKDF2-100k + Encrypt-then-MAC)
                                string p3File158 = Path.Combine(tempDir, "pass158.usblock");
                                srv155.ExportConfigFile(p3File158, "RahasiaAudit#2026");
                                if (!UsbEngine.IsConfigFilePasswordProtected(p3File158))
                                {
                                    Console.Error.WriteLine("T158.a failed: IsConfigFilePasswordProtected false for DPUL3:P3:");
                                    Environment.Exit(158);
                                }
                                string dir158 = Path.Combine(tempDir, "imp158");
                                Directory.CreateDirectory(dir158);
                                using (UsbEngine imp158 = new UsbEngine(dir158, true))
                                {
                                    bool wrongPassBlocked = false;
                                    try { imp158.ImportConfigFile(p3File158, "SalahPassword!"); }
                                    catch { wrongPassBlocked = true; }
                                    if (!wrongPassBlocked)
                                    {
                                        Console.Error.WriteLine("T158.b failed: wrong passphrase accepted");
                                        Environment.Exit(158);
                                    }
                                    imp158.ImportConfigFile(p3File158, "RahasiaAudit#2026");
                                }

                                // Test 159 (C2): Atomic .bak recovery & fail-closed on corrupt security.json / client_policy.json
                                string dir159 = Path.Combine(tempDir, "bak159");
                                Directory.CreateDirectory(dir159);
                                using (UsbEngine eng159 = new UsbEngine(dir159, true))
                                {
                                    eng159.SavePinWithRecovery("7788");
                                    eng159.SetClientPolicyPinWithRecovery("6655");
                                    // Save a second time so .bak exists with valid PIN config
                                    eng159.SaveIdleLockConfig(true, 10, "Full");
                                    string secPath159 = Path.Combine(dir159, @"config\security.json");
                                    string secBak159 = secPath159 + ".bak";
                                    File.WriteAllText(secPath159, "{CORRUPT_JSON");
                                    if (!eng159.IsPinRequired() || !eng159.VerifyLocalPinExact("7788"))
                                    {
                                        Console.Error.WriteLine("T159.a failed: security.json did not recover from .bak");
                                        Environment.Exit(159);
                                    }
                                    // Corrupt BOTH main and .bak -> verify fail-closed & no silent overwrite
                                    File.WriteAllText(secPath159, "{CORRUPT_MAIN");
                                    if (File.Exists(secBak159)) File.WriteAllText(secBak159, "{CORRUPT_BAK");
                                    if (!eng159.IsPinRequired() || eng159.VerifyLocalPinExact("7788"))
                                    {
                                        Console.Error.WriteLine("T159.b failed: double-corrupt security.json did not fail closed");
                                        Environment.Exit(159);
                                    }
                                    if (File.ReadAllText(secPath159) != "{CORRUPT_MAIN")
                                    {
                                        Console.Error.WriteLine("T159.c failed: corrupt security.json was overwritten on read");
                                        Environment.Exit(159);
                                    }
                                    string cpPath159 = Path.Combine(dir159, @"config\client_policy.json");
                                    string cpBak159 = cpPath159 + ".bak";
                                    File.WriteAllText(cpPath159, "{BAD_CP");
                                    if (File.Exists(cpBak159)) File.WriteAllText(cpBak159, "{BAD_CP_BAK");
                                    if (eng159.VerifyClientPolicyPin("6655"))
                                    {
                                        Console.Error.WriteLine("T159.d failed: corrupt client_policy.json did not fail closed");
                                        Environment.Exit(159);
                                    }
                                }

                                // Modularized test groups (Tests 160-465)
                                RunSelfTests_Part1_CoreAndCli(testWin, tempDir, iso, srv155, k155, url155, idHrd);
                                RunSelfTests_Part2_FleetAndPolicy(testWin, tempDir);
                                RunSelfTests_Part3_SecurityAndGuard(engine, testWin, tempDir);
                                RunSelfTests_Part4_HardeningAndUsb(engine, st, testWin, tempDir);
                                RunSelfTests_Part5_RecentReleases(engine, st, tempDir, iso, rxCb);

                                srv155.StopFleetHubServer();
                            }

                            srv147.StopFleetHubServer();
                        }

                        polSrv.StopFleetHubServer();
                    }
                }
            }
            finally
            {
                try { AppDomain.CurrentDomain.ProcessExit -= tempCleanupHandler; } catch { }
                try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
            }

            Console.WriteLine(string.Format(
                "BENCHMARK {0}: Scan={1}ms | WindowReady={2}ms | Drivers={3} | Connected={4} | LogCap200=OK",
                st.Version, scanMs, totalMs, st.Drivers.Count, st.Connected.Count));

            testWin.Close();
            return 0;
        }
    }
}
#endif
