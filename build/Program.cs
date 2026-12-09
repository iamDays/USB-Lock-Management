// Program.cs - Application Entry Point, CLI Argument Parser & Headless Screenshot Runner
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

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
    // ========================================================================
    // ENTRY POINT
    // ========================================================================

    internal static partial class Program
    {
        [DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int dwProcessId);
        private const int ATTACH_PARENT_PROCESS = -1;

        private static readonly HashSet<string> KnownCliSwitches = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "--help", "-h", "-Help", "/?",
            "--guard", "-Guard",
            "-Uninstall", "--uninstall",
            "-Action", "-Import", "-ImportConfig", "-Export", "-ExportConfig",
            "-Mode", "-Pin", "-Passphrase",
            "-Silent", "-Portable",
            "--start-tray", "-StartTray",
            "-SelfTestGui", "-ScreenshotTabs"
        };

        internal static bool IsKnownCliSwitch(string token)
        {
            return !string.IsNullOrEmpty(token) && KnownCliSwitches.Contains(token.Trim());
        }

        // V19-M11 / V20-H12 / V20-M11: Dedicated deterministic CLI parser rejecting duplicate flags, flag-swallowing (including -Pin/-Passphrase),
        // action/flag mismatches, orphan -Mode/-Passphrase/-Pin, and -Uninstall -Silent
        internal static int ParseCliArgs(
            string[] args,
            out string cliAction,
            out string mode,
            out string pin,
            out string passphrase,
            out string configFile,
            out string screenshotDir,
            out bool guardDaemon,
            out bool uninstallFlow,
            out bool silent,
            out bool portable,
            out bool startInTray,
            out bool selfTestGui,
            out bool showHelp,
            out string errMsgOut)
        {
            cliAction = null;
            mode = "Full";
            pin = string.Empty;
            passphrase = string.Empty;
            configFile = string.Empty;
            screenshotDir = string.Empty;
            guardDaemon = false;
            uninstallFlow = false;
            silent = false;
            portable = false;
            startInTray = false;
            selfTestGui = false;
            showHelp = false;
            errMsgOut = string.Empty;

            if (args == null) return 0;

            int cliActionCount = 0;
            int modeCount = 0;
            int passCount = 0;
            int pinCount = 0;
            int screenshotCount = 0;
            bool modeExplicit = false;
            bool passExplicit = false;
            bool pinExplicit = false;
            bool impliedLockFromMode = false;

            for (int i = 0; i < args.Length; i++)
            {
                string a = (args[i] ?? string.Empty).Trim();
                if (string.IsNullOrEmpty(a)) continue;

                if (a.Equals("--help", StringComparison.OrdinalIgnoreCase) ||
                    a.Equals("-h", StringComparison.OrdinalIgnoreCase) ||
                    a.Equals("-Help", StringComparison.OrdinalIgnoreCase) ||
                    a.Equals("/?", StringComparison.OrdinalIgnoreCase))
                {
                    showHelp = true;
                }
                else if (a.Equals("--guard", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("-Guard", StringComparison.OrdinalIgnoreCase))
                {
                    guardDaemon = true;
                }
                else if (a.Equals("-Uninstall", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase))
                {
                    uninstallFlow = true;
                }
                else if (a.Equals("-Action", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) ||
                        args[i + 1].Trim().StartsWith("-", StringComparison.Ordinal) || IsKnownCliSwitch(args[i + 1]))
                    {
                        errMsgOut = "[GAGAL] Nilai untuk flag " + a + " kosong atau tidak valid.";
                        return 1;
                    }
                    string actVal = args[++i].Trim();
                    // V21-L2: Restrict -Action strictly to Lock / Unlock / Status (reject -Action ExportConfig without file!)
                    if (!actVal.Equals("Lock", StringComparison.OrdinalIgnoreCase) &&
                        !actVal.Equals("Unlock", StringComparison.OrdinalIgnoreCase) &&
                        !actVal.Equals("Status", StringComparison.OrdinalIgnoreCase))
                    {
                        errMsgOut = "[GAGAL] Nilai -Action tidak dikenal (gunakan Lock, Unlock, atau Status): " + actVal;
                        return 1;
                    }
                    if (impliedLockFromMode && actVal.Equals("Lock", StringComparison.OrdinalIgnoreCase))
                    {
                        impliedLockFromMode = false;
                        cliAction = actVal;
                    }
                    else
                    {
                        cliAction = actVal;
                        cliActionCount++;
                    }
                }
                else if (a.Equals("Lock", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("Unlock", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("Status", StringComparison.OrdinalIgnoreCase))
                {
                    // V21-L2: Allow symmetric "Safe Lock" alongside "Lock Safe" without double-counting implied Lock
                    if (impliedLockFromMode && a.Equals("Lock", StringComparison.OrdinalIgnoreCase))
                    {
                        impliedLockFromMode = false;
                        cliAction = a;
                    }
                    else
                    {
                        cliAction = a;
                        cliActionCount++;
                    }
                }
                else if (a.Equals("-Import", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("-ImportConfig", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) ||
                        args[i + 1].Trim().StartsWith("-", StringComparison.Ordinal) || IsKnownCliSwitch(args[i + 1]))
                    {
                        errMsgOut = "[GAGAL] Path file untuk flag " + a + " kosong atau tidak valid.";
                        return 1;
                    }
                    cliAction = "ImportConfig";
                    configFile = args[++i];
                    cliActionCount++;
                }
                else if (a.Equals("-Export", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("-ExportConfig", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) ||
                        args[i + 1].Trim().StartsWith("-", StringComparison.Ordinal) || IsKnownCliSwitch(args[i + 1]))
                    {
                        errMsgOut = "[GAGAL] Path file untuk flag " + a + " kosong atau tidak valid.";
                        return 1;
                    }
                    cliAction = "ExportConfig";
                    configFile = args[++i];
                    cliActionCount++;
                }
                else if (a.Equals("-Mode", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) ||
                        args[i + 1].Trim().StartsWith("-", StringComparison.Ordinal) || IsKnownCliSwitch(args[i + 1]))
                    {
                        errMsgOut = "[GAGAL] Mode untuk flag " + a + " kosong atau tidak valid.";
                        return 1;
                    }
                    mode = args[++i];
                    modeExplicit = true;
                    modeCount++;
                }
                else if (a.Equals("Full", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("Safe", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("ReadOnly", StringComparison.OrdinalIgnoreCase))
                {
                    mode = a;
                    modeExplicit = true;
                    modeCount++;
                    if (cliAction == null)
                    {
                        cliAction = "Lock";
                        impliedLockFromMode = true;
                        cliActionCount++;
                    }
                    else if (!string.Equals(cliAction, "Lock", StringComparison.OrdinalIgnoreCase))
                    {
                        errMsgOut = "[DITOLAK] Mode " + a + " tidak cocok dengan aksi " + cliAction + ".";
                        return 1;
                    }
                }
                else if (a.Equals("-Pin", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || IsKnownCliSwitch(args[i + 1]))
                    {
                        errMsgOut = "[GAGAL] PIN untuk flag " + a + " kosong atau tidak valid.";
                        return 1;
                    }
                    pin = args[++i];
                    pinExplicit = true;
                    pinCount++;
                }
                else if (a.Equals("-Passphrase", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || IsKnownCliSwitch(args[i + 1]))
                    {
                        errMsgOut = "[GAGAL] Kata sandi untuk flag " + a + " kosong atau tidak valid.";
                        return 1;
                    }
                    passphrase = args[++i];
                    passExplicit = true;
                    passCount++;
                }
                else if (a.Equals("-Silent", StringComparison.OrdinalIgnoreCase))
                {
                    silent = true;
                }
                else if (a.Equals("-Portable", StringComparison.OrdinalIgnoreCase))
                {
                    portable = true;
                }
                else if (a.Equals("--start-tray", StringComparison.OrdinalIgnoreCase) ||
                         a.Equals("-StartTray", StringComparison.OrdinalIgnoreCase))
                {
                    startInTray = true;
                }
                else if (a.Equals("-SelfTestGui", StringComparison.OrdinalIgnoreCase))
                {
                    selfTestGui = true;
                }
                else if (a.Equals("-ScreenshotTabs", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) ||
                        args[i + 1].Trim().StartsWith("-", StringComparison.Ordinal) || IsKnownCliSwitch(args[i + 1]))
                    {
                        errMsgOut = "[GAGAL] Folder tujuan untuk flag " + a + " kosong atau tidak valid.";
                        return 1;
                    }
                    screenshotDir = args[++i];
                    screenshotCount++;
                }
                else
                {
                    errMsgOut = "[GAGAL] Argumen CLI tidak dikenal: " + a;
                    return 1;
                }
            }

            if (showHelp) return 0;

            if (cliActionCount > 1)
            {
                errMsgOut = "[DITOLAK] Hanya satu aksi CLI yang boleh dijalankan sekaligus.";
                return 1;
            }
            if (modeCount > 1 || passCount > 1 || pinCount > 1 || screenshotCount > 1)
            {
                errMsgOut = "[DITOLAK] Flag -Mode, -Passphrase, -Pin, atau -ScreenshotTabs tidak boleh ditulis lebih dari sekali.";
                return 1;
            }
            if (modeExplicit && !string.Equals(cliAction, "Lock", StringComparison.OrdinalIgnoreCase))
            {
                errMsgOut = "[GAGAL] Flag -Mode hanya berlaku untuk aksi Lock.";
                return 1;
            }
            if (passExplicit &&
                !string.Equals(cliAction, "ImportConfig", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(cliAction, "ExportConfig", StringComparison.OrdinalIgnoreCase))
            {
                errMsgOut = "[GAGAL] Flag -Passphrase hanya berlaku untuk -ImportConfig / -ExportConfig.";
                return 1;
            }
            // V21-L2: Reject -Pin on read-only Status action as well as orphan -Pin
            if (pinExplicit && (string.IsNullOrEmpty(cliAction) || string.Equals(cliAction, "Status", StringComparison.OrdinalIgnoreCase)))
            {
                errMsgOut = "[GAGAL] Flag -Pin hanya berlaku untuk aksi Lock / Unlock / -ImportConfig / -ExportConfig.";
                return 1;
            }
            if (uninstallFlow && silent)
            {
                errMsgOut = "[DITOLAK] -Uninstall butuh konfirmasi interaktif dan tidak bisa digabung dengan -Silent.";
                return 1;
            }
            if (MainWindow.HasConflictingCliModeFlags(selfTestGui, screenshotDir, uninstallFlow, guardDaemon, cliAction, startInTray))
            {
                errMsgOut = "[DITOLAK] Kombinasi flag CLI tidak diizinkan.";
                return 1;
            }
            return 0;
        }

        [STAThread]
        private static int Main(string[] args)
        {
            // Fast isolated Session-0 -> Interactive Desktop bridge helpers (launched by SYSTEM --guard)
            if (args != null && args.Length >= 2 && string.Equals(args[0], "--session-capture", StringComparison.OrdinalIgnoreCase))
            {
                string capErr;
                bool ok = IntrusionCaptureHelper.CaptureDesktopPngToExactFile(args[1], false, out capErr);
                if (ok) return 0;
                string dn;
                return NativeWin32.IsInputDesktopLockedOrNonDefault(out dn) ? 2 : 3;
            }
            if (args != null && args.Length >= 2 && string.Equals(args[0], "--session-webcam", StringComparison.OrdinalIgnoreCase))
            {
                return IntrusionCaptureHelper.CaptureWebcamPngToExactFile(args[1]) ? 0 : 2;
            }
            if (args != null && args.Length >= 1 && string.Equals(args[0], "--service", StringComparison.OrdinalIgnoreCase))
            {
                System.ServiceProcess.ServiceBase.Run(new UsbLockWindowsService());
                return 0;
            }
            if (args != null && args.Length >= 4 && string.Equals(args[0], "--apply-update", StringComparison.OrdinalIgnoreCase))
            {
                return RunApplySelfUpdate(args[1], args[2], args[3]);
            }
            if (args != null && args.Length >= 1 && string.Equals(args[0], "--session-msg", StringComparison.OrdinalIgnoreCase))
            {
                if (args.Length < 3) return 1;
                try
                {
                    try { System.Windows.Forms.Application.EnableVisualStyles(); } catch { }
                    string pcStr = (args[1] == "-") ? string.Empty : System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(args[1]));
                    string msgStr = (args[2] == "-") ? string.Empty : System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(args[2]));
                    string pipeArg = (args.Length >= 4 && args[3] != "-") ? args[3] : string.Empty;
                    string badgeStr = (args.Length >= 5 && args[4] != "-") ? System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(args[4])) : string.Empty;
                    Func<string, bool> replyCallback = null;
                    if (!string.IsNullOrEmpty(pipeArg))
                    {
                        string capPipe = pipeArg;
                        replyCallback = delegate(string replyVal) { return IntrusionCaptureHelper.SendReplyOverOneShotPipe(capPipe, replyVal); };
                    }
                    IntrusionCaptureHelper.ShowAdminBroadcastSync(pcStr, msgStr, replyCallback, badgeStr, null);
                    return 0;
                }
                catch { return 1; }
            }
            if (args != null && args.Length >= 1 && string.Equals(args[0], "--session-power", StringComparison.OrdinalIgnoreCase))
            {
                if (args.Length < 4) return 1;
                try
                {
                    try { System.Windows.Forms.Application.EnableVisualStyles(); } catch { }
                    string pcStr = (args[1] == "-") ? string.Empty : System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(args[1]));
                    string actStr = args[2];
                    int secVal = 30;
                    int parsedSec;
                    if (int.TryParse(args[3], out parsedSec)) secVal = parsedSec;
                    string msgStr = (args.Length >= 5 && args[4] != "-")
                        ? System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(args[4]))
                        : string.Empty;
                    int launchSeq = IntrusionCaptureHelper.ReadPowerPopupCancelSeq();
                    int parsedSeq;
                    if (args.Length >= 6 && int.TryParse(args[5], out parsedSeq)) launchSeq = parsedSeq;
                    string cancelPipeArg = (args.Length >= 7 && args[6] != "-") ? args[6] : string.Empty;
                    Func<string, bool> cancelCb = null;
                    if (!string.IsNullOrEmpty(cancelPipeArg))
                    {
                        string capPipe = cancelPipeArg;
                        cancelCb = delegate(string r) { return IntrusionCaptureHelper.SendPowerCancelOverOneShotPipe(capPipe, r); };
                    }
                    IntrusionCaptureHelper.ShowPowerWarningSync(pcStr, actStr, secVal, msgStr, launchSeq, cancelCb, null);
                    return 0;
                }
                catch { return 1; }
            }
            if (args != null && args.Length >= 1 && string.Equals(args[0], "--session-alarm", StringComparison.OrdinalIgnoreCase))
            {
                IntrusionCaptureHelper.PlayUnplugAlarmLocalSync();
                return 0;
            }
            if (args != null && args.Length >= 1 && string.Equals(args[0], "--session-helper", StringComparison.OrdinalIgnoreCase))
            {
                bool enableBadUsb = false;
                bool hasHotNewHid = false;
                string pipeNameArg = null;
                string stopEventArg = null;
                for (int hi = 1; hi < args.Length; hi++)
                {
                    if (string.Equals(args[hi], "--badusb", StringComparison.OrdinalIgnoreCase)) enableBadUsb = true;
                    else if (string.Equals(args[hi], "--badusb-hot", StringComparison.OrdinalIgnoreCase)) hasHotNewHid = true;
                    else if (string.Equals(args[hi], "--pipe", StringComparison.OrdinalIgnoreCase) && hi + 1 < args.Length) pipeNameArg = args[++hi];
                    else if (string.Equals(args[hi], "--stop", StringComparison.OrdinalIgnoreCase) && hi + 1 < args.Length) stopEventArg = args[++hi];
                }
                return SessionHelperRunner.Run(enableBadUsb, pipeNameArg, stopEventArg, hasHotNewHid);
            }

            string cliAction, mode, pin, passphrase, configFile, screenshotDir, cliErrMsg;
            bool guardDaemon, uninstallFlow, silent, portable, startInTray, selfTestGui, showHelp;
            int parseRc = ParseCliArgs(
                args,
                out cliAction, out mode, out pin, out passphrase, out configFile, out screenshotDir,
                out guardDaemon, out uninstallFlow, out silent, out portable, out startInTray, out selfTestGui, out showHelp, out cliErrMsg);
            if (showHelp)
            {
                if (!silent) { try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { } }
                Console.WriteLine(BuildVersion.AppTitle);
                Console.WriteLine("Penggunaan: \"USB Lock Management.exe\" [opsi]");
                Console.WriteLine("  -Action Lock|Unlock|Status   Kunci, buka, atau cek status USB");
                Console.WriteLine("  -Mode Full|Safe|ReadOnly     Mode kunci untuk -Action Lock");
                Console.WriteLine("  -Pin <pin>                   PIN Pengaman (wajib jika PIN aktif)");
                Console.WriteLine("  -ExportConfig <file>         Ekspor konfigurasi (.usblock)");
                Console.WriteLine("  -ImportConfig <file>         Impor konfigurasi (.usblock)");
                Console.WriteLine("  -Passphrase <sandi>          Kata sandi ekspor/impor .usblock");
                Console.WriteLine("  -Uninstall                   Copot layanan & proteksi sistem");
                Console.WriteLine("  -Portable                    Simpan config/log di folder aplikasi (non-PIN/Mandiri)");
                Console.WriteLine("  --start-tray                 Jalankan langsung di System Tray");
                Console.WriteLine("  -Silent                      Tanpa output konsol/dialog");
                Console.WriteLine("  --help | -h | /?             Tampilkan bantuan ini");
                return 0;
            }
            if (parseRc != 0)
            {
                if (!silent) { try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { } }
                if (!string.IsNullOrEmpty(cliErrMsg)) Console.Error.WriteLine(cliErrMsg);
                return parseRc;
            }

            // Anti-bypass: never let -Portable bypass an installed PC's PIN or Server-managed Client policy
            if (portable && !selfTestGui && string.IsNullOrEmpty(screenshotDir) && UsbEngine.IsSystemProtectionActiveOnHost())
            {
                portable = false;
            }

            Mutex guiSingleMutex = null;
            bool holdsGuiMutex = false;
            string isoTempBaseDir = null;
            EventHandler isoCleanupHandler = null;
            try
            {
                string exeDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
                string engineBaseDir = exeDir;
                if (selfTestGui)
                {
                    portable = true;
                }
                if (selfTestGui || !string.IsNullOrEmpty(screenshotDir))
                {
                    NativeWin32.UseIsolatedProcessIpcToken = true;
                }
                if (portable && (selfTestGui || !string.IsNullOrEmpty(screenshotDir)))
                {
                    isoTempBaseDir = Path.Combine(Path.GetTempPath(), "USBLock_IsoRun_" + Guid.NewGuid().ToString("N"));
                    Directory.CreateDirectory(isoTempBaseDir);
                    engineBaseDir = isoTempBaseDir;
                    string capturedIsoDir = isoTempBaseDir;
                    isoCleanupHandler = delegate { try { if (Directory.Exists(capturedIsoDir)) Directory.Delete(capturedIsoDir, true); } catch { } };
                    AppDomain.CurrentDomain.ProcessExit += isoCleanupHandler;
                }

                using (UsbEngine engine = new UsbEngine(engineBaseDir, portable))
                {
                    if (guardDaemon)
                    {
                        return GuardDaemon.Run(engine);
                    }

                    if (uninstallFlow)
                    {
                        Application uApp = new Application();
                        uApp.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                        if (engine.IsAgentWithoutPin())
                        {
                            ModernDialog.ShowWarn(null, "Akses Ditolak", "PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mencopot aplikasi.");
                            return 1;
                        }
                        bool pinCheckedBefore = false;
                        if (engine.IsPinRequired())
                        {
                            PinLoginWindow pWin = new PinLoginWindow(engine, false, false);
                            pWin.ShowDialog();
                            if (!pWin.Authenticated || engine.IsAgentWithoutPin()) return 1;
                            pinCheckedBefore = true;
                        }
                        // V12-H3 & V13-L7: Track Win+L / session switch atomically across threads and re-verify PIN/Agent state AFTER Confirm!
                        int sessionLockedDuringConfirm = 0;
                        Microsoft.Win32.SessionSwitchEventHandler swHandler = delegate(object ssObj, Microsoft.Win32.SessionSwitchEventArgs ssArgs)
                        {
                            if (ssArgs != null &&
                                (ssArgs.Reason == Microsoft.Win32.SessionSwitchReason.SessionLock ||
                                 ssArgs.Reason == Microsoft.Win32.SessionSwitchReason.ConsoleDisconnect ||
                                 ssArgs.Reason == Microsoft.Win32.SessionSwitchReason.RemoteDisconnect))
                            {
                                Interlocked.Exchange(ref sessionLockedDuringConfirm, 1);
                            }
                        };
                        DateTime confirmStartUtc = DateTime.UtcNow;
                        try { Microsoft.Win32.SystemEvents.SessionSwitch += swHandler; } catch { }
                        bool confirmedUninst;
                        try
                        {
                            confirmedUninst = ModernDialog.Confirm(null, "Copot USB Lock Management", "Copot aplikasi dari sistem, hentikan Windows Service, dan buka seluruh kunci USB?");
                        }
                        finally
                        {
                            try { Microsoft.Win32.SystemEvents.SessionSwitch -= swHandler; } catch { }
                        }
                        if (!confirmedUninst)
                        {
                            return 0;
                        }
                        if (engine.IsAgentWithoutPin())
                        {
                            ModernDialog.ShowWarn(null, "Akses Ditolak", "PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mencopot aplikasi.");
                            return 1;
                        }
                        bool needPostConfirmPin = engine.IsPinRequired() &&
                            (!pinCheckedBefore || Thread.VolatileRead(ref sessionLockedDuringConfirm) != 0 || (DateTime.UtcNow - confirmStartUtc).TotalSeconds > 60.0);
                        if (needPostConfirmPin)
                        {
                            PinLoginWindow pWin2 = new PinLoginWindow(engine, false, false);
                            pWin2.ShowDialog();
                            if (!pWin2.Authenticated || engine.IsAgentWithoutPin()) return 1;
                        }
                        bool sigLegUninst;
                        if (MainWindow.TrySignalUpgradeCloseAll(out sigLegUninst))
                        {
                            MainWindow.WaitForUpgradedGuiExit(sigLegUninst);
                        }
                        bool deferred;
                        engine.UninstallFromSystem(out deferred);
                        ModernDialog.ShowSuccess(null, "Pencopotan Selesai", "USB Lock Management telah dicopot dari sistem.");
                        return 0;
                    }

                    if (!string.IsNullOrEmpty(cliAction))
                    {
                        if (!silent)
                        {
                            try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { }
                        }
                        return engine.ExecuteCliAction(cliAction, mode, pin, configFile, passphrase);
                    }

                    if (!string.IsNullOrEmpty(screenshotDir))
                    {
                        // Strict security gate: -ScreenshotTabs is ONLY allowed in isolated -Portable synthetic mode
                        // without any PIN or Server-managed Agent configuration, preventing unauthorized secret/UI disclosure
                        if (!portable || engine.IsPinRequired() || engine.IsAgentRoleActive())
                        {
                            if (!silent) { try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { } }
                            Console.Error.WriteLine("[DITOLAK] -ScreenshotTabs hanya bisa dipakai di mode -Portable tanpa PIN atau mode Klien.");
                            return 1;
                        }
                        return RenderTabsScreenshots(engine, screenshotDir);
                    }

                    if (selfTestGui)
                    {
#if SELF_TEST
                        return RunSelfTestSuite(engine);
#else
                        if (!silent) { try { AttachConsole(ATTACH_PARENT_PROCESS); } catch { } }
                        Console.Error.WriteLine("[DITOLAK] Mode -SelfTestGui hanya tersedia pada build pengujian (-SelfTest).");
                        return 1;
#endif
                    }

                    if (startInTray)
                    {
                        // If a GUI instance is already active, do NOT pop it open or steal its beacon
                        if (GuiPresenceBeacon.IsGuiActive())
                        {
                            return 0;
                        }
                    }
                    else if (GuiPresenceBeacon.TrySignalEvent(MainWindow.ShowWindowEventName))
                    {
                        return 0;
                    }

                    // Version-scoped & boot-secret single-instance mutex prevents duplicate GUI instances of the SAME version
                    guiSingleMutex = UsbEngine.CreateWorldAccessibleMutex(MainWindow.GuiSingleInstanceMutexName, out holdsGuiMutex);
                    if (guiSingleMutex != null && !holdsGuiMutex)
                    {
                        if (!startInTray)
                        {
                            GuiPresenceBeacon.TrySignalEvent(MainWindow.ShowWindowEventName);
                        }
                        return 0;
                    }

                    if (!startInTray && !engine.IsPinRequired() && !engine.IsAgentWithoutPin())
                    {
                        bool sigLegGui;
                        if (MainWindow.TrySignalUpgradeCloseAll(out sigLegGui))
                        {
                            MainWindow.WaitForUpgradedGuiExit(sigLegGui);
                        }
                    }

                    Application app = new Application();
                    app.ShutdownMode = ShutdownMode.OnExplicitShutdown;

                    if (startInTray)
                    {
                        // Start hidden in System Tray (used after Tray auto-update): PIN is still enforced on RestoreFromTray / protected tray actions
                        DashboardState initialTray = engine.GetDashboardData();
                        MainWindow trayWin = new MainWindow(engine, initialTray, false);
                        trayWin.MarkInitialTraySecurityLockIfNeeded();
                        trayWin.Visibility = Visibility.Hidden;
                        try { new WindowInteropHelper(trayWin).EnsureHandle(); } catch { }
                        app.MainWindow = trayWin;
                        app.ShutdownMode = ShutdownMode.OnMainWindowClose;
                        return app.Run();
                    }

                    if (engine.IsPinRequired())
                    {
                        PinLoginWindow loginWin = new PinLoginWindow(engine, false);
                        loginWin.ShowDialog();
                        if (loginWin.UnlockedUsbOnlyViaOtp)
                        {
                            return 0;
                        }
                        if (!loginWin.Authenticated || engine.IsAgentWithoutPin())
                        {
                            return 1;
                        }
                        // PIN verified: gracefully close any older version in System Tray so port 47821 & Program Files are released cleanly
                        bool sigLegPin;
                        if (MainWindow.TrySignalUpgradeCloseAll(out sigLegPin))
                        {
                            MainWindow.WaitForUpgradedGuiExit(sigLegPin);
                        }
                    }
                    else if (engine.IsAgentWithoutPin())
                    {
                        ModernDialog.ShowWarn(
                            null,
                            "Dikelola Server LAN",
                            "PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk membuka pengaturan lokal.");
                        return 1;
                    }
                    else
                    {
                        engine.MarkAuthenticated();
                    }

                    DashboardState initial = engine.GetDashboardData();
                    MainWindow mainWin = new MainWindow(engine, initial, false);
                    app.MainWindow = mainWin;
                    app.ShutdownMode = ShutdownMode.OnMainWindowClose;
                    mainWin.Show();
                    return app.Run();
                }
            }
            catch (Exception ex)
            {
                if (selfTestGui || silent || guardDaemon || !string.IsNullOrEmpty(screenshotDir) || !string.IsNullOrEmpty(cliAction))
                {
                    Console.Error.WriteLine("FATAL: " + ex.ToString());
                    return 1;
                }
                ModernDialog.ShowError(null, "Gagal Membuka Aplikasi", ex.Message);
                return 1;
            }
            finally
            {
                if (guiSingleMutex != null)
                {
                    if (holdsGuiMutex) { try { guiSingleMutex.ReleaseMutex(); } catch { } }
                    try { guiSingleMutex.Dispose(); } catch { }
                }
                if (isoCleanupHandler != null)
                {
                    try { AppDomain.CurrentDomain.ProcessExit -= isoCleanupHandler; } catch { }
                }
                if (!string.IsNullOrEmpty(isoTempBaseDir))
                {
                    try { if (Directory.Exists(isoTempBaseDir)) Directory.Delete(isoTempBaseDir, true); } catch { }
                }
            }
        }

        private static bool HasReparsePointInPathChain(string fullPath)
        {
            // V13-H3: Delegate to fail-closed Win32 GetFileAttributesW + canonical long-path ancestor check
            return NativeWin32.IsPathOrAncestorReparsePoint(fullPath, null);
        }

        private static bool IsSafeUsbLockTargetExe(string candidatePath)
        {
            if (string.IsNullOrWhiteSpace(candidatePath)) return false;
            try
            {
                if (!candidatePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
                if (!File.Exists(candidatePath)) return false;
                if (HasReparsePointInPathChain(candidatePath)) return false;
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(candidatePath);
                if (fvi == null) return false;
                return string.Equals((fvi.ProductName ?? string.Empty).Trim(), BuildVersion.AppTitle, StringComparison.OrdinalIgnoreCase) &&
                       string.Equals((fvi.CompanyName ?? string.Empty).Trim(), "Daysproject", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        private static bool IsCurrentProcessElevatedOrSystem()
        {
            try
            {
                using (System.Security.Principal.WindowsIdentity wi = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    if (wi == null) return false;
                    if (wi.IsSystem) return true;
                    return new System.Security.Principal.WindowsPrincipal(wi).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        private static int RunApplySelfUpdate(string oldExePath, string callerPidStr, string relaunchFlag)
        {
            // V12-M3: Fail closed if --apply-update is invoked without Administrator/SYSTEM privileges
            if (!IsCurrentProcessElevatedOrSystem()) return 1;
            Mutex updMutex = null;
            bool acquired = false;
            bool serviceStopped = false;
            bool updateSucceeded = false;
            try
            {
                bool createdUpd;
                updMutex = UsbEngine.CreateWorldAccessibleMutex(@"Global\DaysprojectUSBLockSelfUpdater_" + NativeWin32.GetOrCreateAdminBootIpcToken(), out createdUpd);
                if (updMutex == null) return 1;
                if (createdUpd)
                {
                    acquired = true;
                }
                else
                {
                    try { acquired = updMutex.WaitOne(12000); }
                    catch (AbandonedMutexException) { acquired = true; }
                }
                if (!acquired) return 0;

                int callerPid = 0;
                int.TryParse(callerPidStr ?? "", out callerPid);
                int selfPid = Process.GetCurrentProcess().Id;
                string selfExe = System.Reflection.Assembly.GetExecutingAssembly().Location ?? string.Empty;
                string targetExe = UsbEngine.GetSystemInstalledExePath();

                // Security gate: verify this staged binary has a valid RSA-2048 signature and is NOT a downgrade
                string selfSigErr;
                if (string.IsNullOrEmpty(selfExe) ||
                    !FleetCrypto.VerifySignedPeOverlay(selfExe, BuildVersion.UpdateSigningPublicKeyXml, out selfSigErr))
                {
                    return 1;
                }
                string sysInstallDir = UsbEngine.GetSystemInstallDirectory();
                if (HasReparsePointInPathChain(sysInstallDir)) return 1;
                if (!string.IsNullOrEmpty(targetExe) && File.Exists(targetExe))
                {
                    if (HasReparsePointInPathChain(targetExe)) return 1;
                    try
                    {
                        FileVersionInfo existingFvi = FileVersionInfo.GetVersionInfo(targetExe);
                        if (existingFvi == null) return 1;
                        string existingVer = string.Format("v{0}.{1}.{2}", existingFvi.FileMajorPart, existingFvi.FileMinorPart, existingFvi.FileBuildPart);
                        // V12-M3: Require strict upgrade (blocks both downgrades AND equal-version Service-stop/double-install races!)
                        if (!FleetCrypto.IsNewerVersion(BuildVersion.Short, existingVer))
                        {
                            return 0;
                        }
                    }
                    catch
                    {
                        // Fail-closed if existing installed binary version cannot be inspected
                        return 1;
                    }
                }

                string normTarget = !string.IsNullOrEmpty(targetExe) ? NativeWin32.NormalizeCanonicalPath(targetExe) : string.Empty;
                string normSelf = !string.IsNullOrEmpty(selfExe) ? NativeWin32.NormalizeCanonicalPath(selfExe) : string.Empty;
                string normOld = string.Empty;
                if (!string.IsNullOrWhiteSpace(oldExePath))
                {
                    try
                    {
                        string candOld = NativeWin32.NormalizeCanonicalPath(oldExePath);
                        if (IsSafeUsbLockTargetExe(candOld)) normOld = candOld;
                    }
                    catch { }
                }

                MainWindow.TrySignalUpgradeCloseAll();
                UsbEngine.SignalGuardDaemonStop();
                UsbEngine.StopWindowsServiceWait(6000);
                serviceStopped = true;

                if (callerPid > 0 && callerPid != selfPid)
                {
                    try
                    {
                        using (Process cp = Process.GetProcessById(callerPid))
                        {
                            string cpPath = string.Empty;
                            try { cpPath = cp.MainModule != null ? cp.MainModule.FileName : string.Empty; } catch { }
                            if (!string.IsNullOrEmpty(cpPath) && IsSafeUsbLockTargetExe(cpPath))
                            {
                                if (!cp.HasExited && !cp.WaitForExit(3500))
                                {
                                    try { cp.Kill(); cp.WaitForExit(2000); } catch { }
                                }
                            }
                        }
                    }
                    catch { }
                }

                // Ensure any remaining old instance holding Program Files or original launcher binary is closed cleanly before swap
                List<string> procNames = new List<string>();
                procNames.Add("USB Lock Management");
                if (!string.IsNullOrEmpty(normOld))
                {
                    string oldProcName = Path.GetFileNameWithoutExtension(normOld) ?? string.Empty;
                    if (!string.IsNullOrEmpty(oldProcName) &&
                        !string.Equals(oldProcName, "USB Lock Management", StringComparison.OrdinalIgnoreCase))
                    {
                        procNames.Add(oldProcName);
                    }
                }
                for (int pn = 0; pn < procNames.Count; pn++)
                {
                    try
                    {
                        Process[] procs = Process.GetProcessesByName(procNames[pn]);
                        for (int i = 0; i < procs.Length; i++)
                        {
                            Process p = procs[i];
                            try
                            {
                                if (p == null || p.Id == selfPid) continue;
                                string pPath = string.Empty;
                                try { pPath = p.MainModule != null ? p.MainModule.FileName : string.Empty; } catch { }
                                string normPPath = !string.IsNullOrEmpty(pPath) ? NativeWin32.NormalizeCanonicalPath(pPath) : string.Empty;
                                bool matchesTarget = !string.IsNullOrEmpty(normPPath) &&
                                    IsSafeUsbLockTargetExe(normPPath) &&
                                    ((!string.IsNullOrEmpty(normTarget) && string.Equals(normPPath, normTarget, StringComparison.OrdinalIgnoreCase)) ||
                                     (!string.IsNullOrEmpty(normOld) && string.Equals(normPPath, normOld, StringComparison.OrdinalIgnoreCase)));
                                if (matchesTarget && !p.HasExited)
                                {
                                    try { p.Kill(); p.WaitForExit(2500); } catch { }
                                }
                            }
                            catch { }
                            finally { try { if (p != null) p.Dispose(); } catch { } }
                        }
                    }
                    catch { }
                }

                string installedPath = targetExe;
                using (UsbEngine updEng = new UsbEngine(AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'), false))
                {
                    installedPath = updEng.InstallToSystem();
                    if (!string.IsNullOrEmpty(normOld) &&
                        File.Exists(normOld) &&
                        !string.IsNullOrEmpty(normSelf) &&
                        !string.Equals(normOld, normTarget, StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(normOld, normSelf, StringComparison.OrdinalIgnoreCase) &&
                        normOld.IndexOf(@"\updates\", StringComparison.OrdinalIgnoreCase) < 0 &&
                        !normOld.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) &&
                        IsSafeUsbLockTargetExe(normOld))
                    {
                        string oldDir = Path.GetDirectoryName(normOld) ?? string.Empty;
                        string oldStage = normOld + ".stage";
                        string oldSigErr;
                        // V12-M3: Only replace normOld when its directory is trusted Admin/SYSTEM-owned, oldStage is non-reparse, and normOld carries a valid RSA-2048 signature
                        if (!string.IsNullOrEmpty(oldDir) &&
                            NativeWin32.IsDirectoryTrustedAdminOwnedToVolumeRoot(oldDir) &&
                            !HasReparsePointInPathChain(oldStage) &&
                            FleetCrypto.VerifySignedPeOverlay(normOld, BuildVersion.UpdateSigningPublicKeyXml, out oldSigErr))
                        {
                            try
                            {
                                File.Copy(selfExe, oldStage, true);
                                File.SetAttributes(normOld, FileAttributes.Normal);
                                File.Replace(oldStage, normOld, null, true);
                            }
                            catch { }
                            finally
                            {
                                try { if (File.Exists(oldStage)) File.Delete(oldStage); } catch { }
                            }
                        }
                    }
                    updEng.WriteUpdateCompletedLog(BuildVersion.Short);
                }

                updateSucceeded = true;

                if ((string.Equals(relaunchFlag, "1", StringComparison.Ordinal) ||
                     string.Equals(relaunchFlag, "2", StringComparison.Ordinal)) &&
                    !string.IsNullOrEmpty(installedPath) &&
                    File.Exists(installedPath) &&
                    Process.GetCurrentProcess().SessionId != 0)
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo(installedPath, string.Equals(relaunchFlag, "2", StringComparison.Ordinal) ? "--start-tray" : "")
                        {
                            UseShellExecute = true,
                            WorkingDirectory = Path.GetDirectoryName(installedPath) ?? string.Empty
                        });
                    }
                    catch { }
                }
                return 0;
            }
            catch
            {
                return 1;
            }
            finally
            {
                // Fail-safe: if self-update aborted after stopping Windows Service / Guard, wait for Stopped and restart cleanly
                if (serviceStopped && !updateSucceeded)
                {
                    bool restartedSvc = false;
                    try
                    {
                        using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(UsbEngine.WindowsServiceName))
                        {
                            if (sc.Status == System.ServiceProcess.ServiceControllerStatus.StopPending)
                            {
                                try { sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(6)); } catch { }
                                sc.Refresh();
                            }
                            if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped)
                            {
                                sc.Start();
                                restartedSvc = true;
                            }
                            else if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Running ||
                                     sc.Status == System.ServiceProcess.ServiceControllerStatus.StartPending)
                            {
                                restartedSvc = true;
                            }
                        }
                    }
                    catch { }
                    if (!restartedSvc)
                    {
                        try { UsbEngine.RunSchtasks(string.Format("/Run /TN \"{0}\"", UsbEngine.GuardTaskName)); } catch { }
                    }
                }
                if (acquired && updMutex != null)
                {
                    try { updMutex.ReleaseMutex(); } catch { }
                }
                if (updMutex != null)
                {
                    try { updMutex.Dispose(); } catch { }
                }
            }
        }

        private static int RenderTabsScreenshots(UsbEngine engine, string outDir)
        {
            if (!Directory.Exists(outDir)) Directory.CreateDirectory(outDir);
            DashboardState st = engine.GetDashboardData();
            if (st.LogEntries.Count == 0)
            {
                st.LogEntries.Add(new LogEntryItem { Time = "18/11 15:18:42", Badge = "DITOLAK", Level = "Danger", Message = "Penyimpanan USB: Flashdisk Kingston DataTraveler (USB\\VID_0951&PID_1666)" });
                st.LogEntries.Add(new LogEntryItem { Time = "18/11 15:16:10", Badge = "KUNCI",   Level = "Warn",   Message = "Mode Kantor / Ujian diaktifkan" });
                st.LogEntries.Add(new LogEntryItem { Time = "18/11 15:14:05", Badge = "WHITELIST", Level = "Success", Message = "Logitech USB Input Device (USB\\VID_046D&PID_C34B)" });
                st.LogEntries.Add(new LogEntryItem { Time = "18/11 15:12:01", Badge = "LOGIN",   Level = "Success", Message = "Login aplikasi berhasil (percobaan 1)" });
            }
            if (st.UsbHistory.Count == 0)
            {
                st.UsbHistory.Add(new UsbHistoryItem { LastSeen = "19/11/2026 14:12", Name = "SanDisk Ultra USB 3.0", ClassName = "DiskDrive", HardwareId = "USB\\VID_0781&PID_5581", SerialNumber = "4C53000123051811", LastUser = "LABPC01\\Admin", PlugCount = 8, LastStatus = "Whitelist" });
                st.UsbHistory.Add(new UsbHistoryItem { LastSeen = "19/11/2026 13:45", Name = "Kingston DataTraveler", ClassName = "DiskDrive", HardwareId = "USB\\VID_0951&PID_1666", SerialNumber = "E0D55EA573F1", LastUser = "LABPC01\\Siswa_04", PlugCount = 2, LastStatus = "Ditolak" });
                st.UsbHistory.Add(new UsbHistoryItem { LastSeen = "19/11/2026 11:20", Name = "Samsung Galaxy MTP", ClassName = "WPD", HardwareId = "USB\\VID_04E8&PID_6860", SerialNumber = "R58RB29X1K", LastUser = "LABPC01\\Staf", PlugCount = 1, LastStatus = "Ditolak" });
            }
            if (st.QuarantineItems.Count == 0)
            {
                st.QuarantineItems.Add(new QuarantineItem { QuarantinedAt = "19/11 14:10:05", OriginalName = "Tugas_Akhir.pdf.lnk", DriveTag = "E: SANDISK", OriginalPath = "E:\\Tugas_Akhir.pdf.lnk", SizeLabel = "2.4 KB" });
                st.QuarantineItems.Add(new QuarantineItem { QuarantinedAt = "19/11 14:10:04", OriginalName = "autorun.inf", DriveTag = "E: SANDISK", OriginalPath = "E:\\autorun.inf", SizeLabel = "512 B" });
            }
            if (st.Blacklist.Count == 0)
            {
                st.Blacklist.Add(new BlacklistItem { Name = "Kingston DataTraveler", HardwareId = "USB\\VID_0951&PID_1666", InstanceId = "USB\\VID_0951&PID_1666\\E0D55EA573F1", SerialNumber = "E0D55EA573F1", MatchScope = "Serial", AddedAt = "21/11/2026 11:30", Reason = "Diblokir dari Riwayat USB" });
            }
            if (string.IsNullOrEmpty(st.PcGroupName))
            {
                st.PcGroupName = "LAB-1";
            }
            if (string.IsNullOrEmpty(st.PcAlias))
            {
                st.PcAlias = "MEJA-01";
            }
            if (string.IsNullOrEmpty(st.FleetSecretKey))
            {
                st.FleetSecretKey = "HUB-7K9M2P4X8Q3W6R5T9N2B";
            }
            if (string.IsNullOrEmpty(st.FleetHubUrl))
            {
                st.FleetHubUrl = "http://192.168.1.10:47821";
            }
            if (string.IsNullOrEmpty(st.TelegramBotToken))
            {
                st.TelegramBotToken = "9048971387:AAHK5cXtHHsndlRwR24y3LxUDXkqNAfv_DEMO";
                st.TelegramChatId = "-1003591294375";
                st.TelegramAdminIds = "612345678, 987654321";
                st.TelegramBotUsername = "DaysUsbLockBot";
                st.TelegramPollHealthy = true;
                st.TelegramLastPollTime = "16:45:12";
            }
            if (!st.PinEnabled)
            {
                st.PinEnabled = true;
                st.HasPinHash = true;
                st.ServerTempPin = "482-915";
            }
            if (st.ClientPolicy == null) st.ClientPolicy = new ClientPolicyState();
            if (!st.ClientPolicy.PinEnabled)
            {
                st.ClientPolicy.PolicyHash = "A1B2C3D4E5F60708";
                st.ClientPolicy.PinEnabled = true;
                st.ClientPolicy.HasRecoveryKey = true;
                st.ClientPolicy.TempPin = "482-915";
                st.ClientPolicy.MasterKeyEnabled = true;
                st.ClientPolicy.MasterKeyName = "SanDisk Ultra Admin";
                st.ClientPolicy.MasterKeyHardwareId = "USB\\VID_0781&PID_5581";
                st.ClientPolicy.MasterKeySerial = "4C53000123051811";
                st.ClientPolicy.MasterKeys = new List<MasterKeyItem>
                {
                    new MasterKeyItem { Name = "SanDisk Ultra Admin", HardwareId = "USB\\VID_0781&PID_5581", Serial = "4C53000123051811", InstanceId = "USB\\VID_0781&PID_5581\\4C53000123051811" },
                    new MasterKeyItem { Name = "Kingston IT Admin", HardwareId = "USB\\VID_0951&PID_1666", Serial = "001CC0EC34A2F011", InstanceId = "USB\\VID_0951&PID_1666\\001CC0EC34A2F011" }
                };
                st.MasterKeyEnabled = true;
                st.MasterKeys = new List<MasterKeyItem>(st.ClientPolicy.MasterKeys);
                st.ClientPolicy.ScheduleEnabled = true;
                st.ClientPolicy.ScheduleDays = "1,2,3,4,5";
                st.ClientPolicy.ScheduleStart = "07:30";
                st.ClientPolicy.ScheduleEnd = "16:30";
                st.ClientPolicy.ScheduleInsideMode = "Safe";
                st.ClientPolicy.ScheduleOutsideMode = "Full";
                st.ClientPolicy.IdleLockEnabled = true;
                st.ClientPolicy.IdleLockMinutes = 10;
                st.ClientPolicy.IdleLockTargetMode = "Full";
                st.ClientPolicy.PowerScheduleEnabled = true;
                st.ClientPolicy.PowerScheduleAction = "Shutdown";
                st.ClientPolicy.PowerScheduleDays = "1,2,3,4,5";
                st.ClientPolicy.PowerScheduleTime = "17:30";
                st.ClientPolicy.PowerScheduleWarnSeconds = 60;
                st.ClientPolicy.WakeScheduleEnabled = true;
                st.ClientPolicy.WakeScheduleDays = "1,2,3,4,5";
                st.ClientPolicy.WakeScheduleTime = "07:30";
                st.PowerScheduleEnabled = true;
                st.PowerScheduleAction = "Sleep";
                st.PowerScheduleDays = "1,2,3,4,5";
                st.PowerScheduleTime = "22:00";
                st.PowerScheduleWarnSeconds = 60;
                st.LocalWakeScheduleEnabled = true;
                st.LocalWakeScheduleDays = "1,2,3,4,5";
                st.LocalWakeScheduleTime = "07:25";
                st.MsgScheduleEnabled = true;
                st.MsgScheduleDays = "1,2,3,4,5";
                st.MsgScheduleTime = "08:00, 16:50";
                st.MsgScheduleText = "Mohon simpan semua dokumen pekerjaan dan rapikan meja sebelum jam kerja berakhir pukul 17:00.";
                st.ClientPolicy.MsgScheduleEnabled = true;
                st.ClientPolicy.MsgScheduleDays = "1,2,3,4,5";
                st.ClientPolicy.MsgScheduleTime = "08:00, 16:45";
                st.ClientPolicy.MsgScheduleText = "Pengingat otomatis: simpan pekerjaan Anda sebelum PC Klien dimatikan otomatis pukul 17:30.";
                st.ClientPolicy.ClientDefaultMode = "Full";
                st.ClientPolicy.ClientDefaultStorage = "Locked";
                st.ClientPolicy.ClientDefaultMtp = "Locked";
                st.ClientPolicy.ClientDefaultTether = "Locked";
                st.ClientPolicy.ClientDefaultWifiBt = "Locked";
                st.ClientPolicy.ClientDefaultCdRom = "Locked";
                st.ClientPolicy.ClientDefaultPortNew = "Locked";
                st.ClientPolicy.MalwareShieldEnabled = true;
                st.ClientPolicy.AntiBadUsbEnabled = true;
                st.ClientPolicy.FileAuditEnabled = true;
                st.ClientPolicy.AutoUpdateFromServer = true;
                st.ClientPolicy.MinimizeToTray = true;
                st.ClientPolicy.AntiUnplugEnabled = true;
                st.ClientPolicy.ScreenshotOnViolation = true;
                st.ClientPolicy.WebcamOnViolation = true;
                st.ClientPolicy.BootNotifyEnabled = true;
                st.ClientPolicy.LockRegedit = true;
                st.ClientPolicy.LockDeviceManager = true;
                st.ClientPolicy.LockTaskManager = true;
                st.ClientPolicy.LockTerminal = false;
                ClientPolicyState mockKasir = new ClientPolicyState
                {
                    GroupName = "KASIR",
                    IsCustomGroup = true,
                    PolicyHash = "K5A8F19E22C0B104",
                    PinEnabled = true,
                    HasPinHash = true,
                    TempPin = "482-915",
                    PowerScheduleEnabled = true,
                    PowerScheduleAction = "Shutdown",
                    PowerScheduleDays = "1,2,3,4,5,6",
                    PowerScheduleTime = "21:30",
                    PowerScheduleWarnSeconds = 300,
                    PowerScheduleMessage = "Tutup aplikasi kasir sebelum jam pulang",
                    WakeScheduleEnabled = true,
                    WakeScheduleDays = "1,2,3,4,5,6",
                    WakeScheduleTime = "08:00"
                };
                st.GroupClientPolicies["KASIR"] = mockKasir;
                st.ClientPolicy.LockDiskPart = true;
                if (st.ClientPolicy.Whitelist.Count == 0)
                {
                    st.ClientPolicy.Whitelist.Add(new WhitelistItem { Name = "SanDisk Ultra Guru", HardwareId = "USB\\VID_0781&PID_5581", InstanceId = "USB\\VID_0781&PID_5581\\4C53000123051811", SerialNumber = "4C53000123051811", MatchScope = "Serial", ExpiresLabel = "Permanen" });
                }
                if (st.ClientPolicy.Blacklist.Count == 0)
                {
                    st.ClientPolicy.Blacklist.Add(new BlacklistItem { Name = "Kingston DataTraveler", HardwareId = "USB\\VID_0951&PID_1666", InstanceId = "USB\\VID_0951&PID_1666\\E0D55EA573F1", SerialNumber = "E0D55EA573F1", MatchScope = "Serial", AddedAt = "23/11/2026 09:00", Reason = "Kebijakan Blacklist Klien" });
                }
            }
            if (st.FleetNodes.Count == 0)
            {
                long nowU = FleetCrypto.NowUnix();
                st.FleetSharedPolicyHash = "A1B2C3D4E5F60708";
                st.FleetHubPendingCount = 1;
                st.FleetNodes.Add(new FleetNodeRecord
                {
                    DeviceId = "SRV01A", MachineName = "SERVER-LAB", Alias = "SERVER-LAB", GroupName = "LAB-1",
                    Status = "Approved", IpAddress = "192.168.1.10", WindowsUser = "Admin",
                    LiveMode = "Safe", Version = BuildVersion.Short, PolicyHash = st.FleetSharedPolicyHash,
                    LastSeenUnix = nowU, IsCoordinatorSelf = true
                });
                st.FleetNodes.Add(new FleetNodeRecord
                {
                    DeviceId = "7K9M2P", MachineName = "PC-LAB01", Alias = "MEJA-01", GroupName = "LAB-1",
                    Status = "Approved", IpAddress = "192.168.1.21", WindowsUser = "Siswa_01",
                    LiveMode = "Full", Version = BuildVersion.Short, PolicyHash = st.FleetSharedPolicyHash,
                    LastSeenUnix = nowU - 4
                });
                st.FleetNodes.Add(new FleetNodeRecord
                {
                    DeviceId = "9P4X8Q", MachineName = "PC-LAB02", Alias = "MEJA-02", GroupName = "LAB-1",
                    Status = "Pending", IpAddress = "192.168.1.22", WindowsUser = "Siswa_02",
                    LiveMode = "Open", Version = BuildVersion.Short, PolicyHash = "",
                    LastSeenUnix = nowU - 3
                });
                FleetNodeRecord offNode = new FleetNodeRecord
                {
                    DeviceId = "3W6R5T", MachineName = "PC-KASIR03", Alias = "KASIR-03", GroupName = "KASIR",
                    Status = "Approved", IpAddress = "192.168.1.45", MacAddress = "D4:3D:7E:91:2A:B0", WindowsUser = "Kasir",
                    LiveMode = "ReadOnly", Version = "v3.5.1", PolicyHash = "OLDHASH",
                    LastSeenUnix = nowU - 420
                };
                offNode.CommandQueue.Add(new FleetCommandItem { CmdId = "c1", Cmd = "LOCK_FULL" });
                st.FleetNodes.Add(offNode);
            }

            MainWindow win = new MainWindow(engine, st, true);
            FrameworkElement root = (FrameworkElement)win.Content;
            win.Content = null;
            root.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
            root.Width = 1380;
            root.Height = 700;
            Size sz = new Size(1380, 700);

            Action<DependencyObject> invTree = null;
            invTree = delegate(DependencyObject d)
            {
                if (d == null) return;
                UIElement ue = d as UIElement;
                if (ue != null && ue.Visibility != Visibility.Collapsed)
                {
                    ue.InvalidateMeasure();
                    int cc = VisualTreeHelper.GetChildrenCount(d);
                    for (int ci = 0; ci < cc; ci++) invTree(VisualTreeHelper.GetChild(d, ci));
                }
            };
            Action<string> snapRoot = delegate(string fileName)
            {
                // Two-pass full visible-tree layout flush so detached ScrollViewer & role visibility changes settle cleanly
                invTree(root);
                root.Measure(sz);
                root.Arrange(new Rect(sz));
                root.UpdateLayout();
                invTree(root);
                root.Measure(sz);
                root.Arrange(new Rect(sz));
                root.UpdateLayout();
                RenderTargetBitmap rtb = new RenderTargetBitmap(1380, 700, 96, 96, PixelFormats.Pbgra32);
                DrawingVisual dv = new DrawingVisual();
                using (DrawingContext dc = dv.RenderOpen())
                {
                    dc.DrawRectangle(UiTheme.BgMain, null, new Rect(sz));
                    dc.DrawRectangle(new VisualBrush(root), null, new Rect(sz));
                }
                rtb.Render(dv);
                PngBitmapEncoder enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(rtb));
                using (FileStream fs = new FileStream(Path.Combine(outDir, fileName), FileMode.Create))
                {
                    enc.Save(fs);
                }
            };

            for (int t = 0; t < 11; t++)
            {
                if (t == MainWindow.TabClients) win.SwitchFleetRoleForTest("Coordinator");
                else if (t == MainWindow.TabNetwork || t == MainWindow.TabTelegram) win.SwitchFleetRoleForTest("Standalone");
                win.SwitchTabForTest(t);
                if (t == MainWindow.TabWhitelist) win.SwitchWhitelistSubTabForTest(false);
                if (t == MainWindow.TabSystem) win.SwitchSysSubTabForTest(0);
                if (t == MainWindow.TabClients) win.SelectFleetClientForTest("7K9M2P");
                if (t == MainWindow.TabLogs) win.SwitchLogSubViewForTest(0);
                snapRoot("tab_" + t + ".png");
            }

            // Render Tab Daftar Klien with Pending client selected + Kontrol USB / Whitelist / Kebijakan Klien in Server mode
            win.SwitchFleetRoleForTest("Coordinator");
            win.SwitchTabForTest(MainWindow.TabControl);
            snapRoot("tab_0_server.png");
            win.SwitchTabForTest(MainWindow.TabWhitelist);
            win.SwitchWhitelistSubTabForTest(false);
            snapRoot("tab_1_server.png");
            win.SwitchTabForTest(MainWindow.TabAutomation);
            win.SwitchAutoSubTabForTest(1);
            snapRoot("tab_2_power_server.png");
            win.SwitchAutoSubTabForTest(2);
            snapRoot("tab_2_msg_server.png");
            win.SwitchAutoSubTabForTest(0);
            win.SwitchTabForTest(MainWindow.TabPin);
            snapRoot("tab_9_server.png");
            win.SwitchTabForTest(MainWindow.TabClientPolicy);
            win.SwitchClientPolicySubTabForTest(6);
            snapRoot("tab_11_access.png");
            win.SwitchClientPolicySubTabForTest(1);
            snapRoot("tab_11_wl.png");
            win.SwitchClientPolicySubTabForTest(2);
            snapRoot("tab_11_sched.png");
            win.SwitchClientPolicySubTabForTest(5);
            snapRoot("tab_11_power.png");
            win.SwitchClientPolicySubTabForTest(7);
            snapRoot("tab_11_msg.png");
            win.SwitchClientPolicySubTabForTest(5);
            win.SelectClientPolicyGroupForTest("LAB-1");
            snapRoot("tab_11_power_grp_inherit.png");
            win.SelectClientPolicyGroupForTest("KASIR");
            snapRoot("tab_11_power_grp_custom.png");
            win.SelectClientPolicyGroupForTest("");
            win.SwitchClientPolicySubTabForTest(3);
            snapRoot("tab_11_sys.png");
            win.SwitchClientPolicySubTabForTest(4);
            snapRoot("tab_11_tools.png");
            win.SwitchTabForTest(MainWindow.TabClients);
            win.SelectFleetClientForTest("9P4X8Q");
            snapRoot("tab_4_clients_pending.png");
            win.SelectFleetClientForTest("3W6R5T");
            snapRoot("tab_4_clients_offline.png");

            // Render Tab Kunci Alat Windows sub-tab
            win.SwitchTabForTest(MainWindow.TabSystem);
            win.SwitchSysSubTabForTest(1);
            snapRoot("tab_3_tools.png");

            // Render Tab Jaringan LAN & Read-Only policy tabs in Server and Klien modes
            win.SwitchTabForTest(MainWindow.TabNetwork);
            win.SwitchFleetRoleForTest("Coordinator");
            snapRoot("tab_7_server.png");
            win.SwitchFleetRoleForTest("Agent");
            snapRoot("tab_7_klien.png");
            win.SwitchTabForTest(MainWindow.TabWhitelist);
            win.SwitchWhitelistSubTabForTest(false);
            snapRoot("tab_1_klien.png");
            win.SwitchTabForTest(MainWindow.TabAutomation);
            win.SwitchAutoSubTabForTest(0);
            snapRoot("tab_2_klien.png");
            win.SwitchAutoSubTabForTest(1);
            snapRoot("tab_2_power_klien.png");
            win.SwitchAutoSubTabForTest(0);
            win.SwitchTabForTest(MainWindow.TabSystem);
            win.SwitchSysSubTabForTest(0);
            snapRoot("tab_3_klien.png");
            win.SimulateServerUpdateAvailableForTest("v9.9.9");
            snapRoot("tab_3_klien_update.png");
            win.SimulateServerUpdateAvailableForTest("");
            win.SwitchTabForTest(MainWindow.TabLogs);
            win.SwitchLogSubViewForTest(0);
            snapRoot("tab_6_klien.png");
            win.SwitchLogSubViewForTest(2);
            snapRoot("tab_6_quarantine_klien.png");
            win.SwitchTabForTest(MainWindow.TabPin);
            snapRoot("tab_9_klien.png");

            // Render Tab Bot Telegram in Server mode
            win.SwitchFleetRoleForTest("Coordinator");
            win.SwitchTabForTest(MainWindow.TabTelegram);
            snapRoot("tab_8_server.png");
            win.SwitchFleetRoleForTest("Standalone");

            // Render Tab Whitelist -> Blacklist sub-tab
            win.SwitchTabForTest(MainWindow.TabWhitelist);
            win.SwitchWhitelistSubTabForTest(true);
            snapRoot("tab_1_blacklist.png");

            // Render Sub-View 1 (Riwayat USB) and Sub-View 2 (Karantina File) of Log Aktivitas
            win.SwitchTabForTest(MainWindow.TabLogs);
            win.SwitchLogSubViewForTest(1);
            snapRoot("tab_6_history.png");
            win.SwitchLogSubViewForTest(2);
            snapRoot("tab_6_quarantine.png");

            // Also render modal dialog previews for visual verification
            string mitSample =
                "MIT License\r\n" +
                "Copyright (c) 2026 Daysproject (https://github.com/iamDays)\r\n\r\n" +
                "Permission is hereby granted, free of charge, to any person obtaining a copy " +
                "of this software and associated documentation files (the \"Software\"), to deal " +
                "in the Software without restriction, including without limitation the rights " +
                "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell " +
                "copies of the Software, and to permit persons to whom the Software is " +
                "furnished to do so, subject to the following conditions:\r\n\r\n" +
                "The above copyright notice and this permission notice shall be included in all " +
                "copies or substantial portions of the Software.\r\n\r\n" +
                "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR " +
                "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, " +
                "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.";

            ModernDialog dlgLic = new ModernDialog(null, "Lisensi Open Source (MIT License)", mitSample, "Info", false);
            SaveDialogPreviewPng(dlgLic, Path.Combine(outDir, "modal_license.png"));
            dlgLic.Close();

            ModernDialog dlgConf = new ModernDialog(null, "Hapus PIN", "Hapus proteksi PIN dari aplikasi ini?", "Warn", true);
            SaveDialogPreviewPng(dlgConf, Path.Combine(outDir, "modal_confirm.png"));
            dlgConf.Close();

            IntrusionCaptureHelper.ShowAdminBroadcastSync(
                "PC-LAB01",
                "Simpan semua dokumen sebelum jam kerja selesai pukul 17:00.\n\nJika ada kendala perangkat, balas langsung di bawah.",
                delegate(string r) { return true; },
                "JADWAL OTOMATIS",
                Path.Combine(outDir, "popup_admin_msg.png"));

            IntrusionCaptureHelper.ShowPowerWarningSync(
                "PC-LAB01",
                "Shutdown",
                59,
                "Simpan pekerjaan Anda sebelum PC dimatikan sesuai jadwal.",
                0,
                delegate(string r) { return true; },
                Path.Combine(outDir, "popup_power_warn.png"));

            string tmpPinDir = Path.Combine(Path.GetTempPath(), "usblock_pin_prev_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tmpPinDir);
                using (UsbEngine pinEng = new UsbEngine(tmpPinDir, true))
                {
                    string sampleRec = pinEng.SavePinWithRecovery("1234");
                    PinLoginWindow dlgPin = new PinLoginWindow(pinEng, false);
                    SaveDialogPreviewPng(dlgPin, Path.Combine(outDir, "modal_pin.png"));
                    dlgPin.Close();

                    RecoveryCodeDialog dlgRec = new RecoveryCodeDialog(null, sampleRec);
                    SaveDialogPreviewPng(dlgRec, Path.Combine(outDir, "modal_recovery.png"));
                    dlgRec.Close();

                    EmergencyOtpDialog dlgOtp = new EmergencyOtpDialog(null, pinEng);
                    SaveDialogPreviewPng(dlgOtp, Path.Combine(outDir, "modal_otp.png"));
                    dlgOtp.Close();

                    pinEng.SaveFleetAndNotifyConfig("Agent", "MEJA-04", "LAB-1", 47821, "http://192.168.1.10:47821", "HUB-DEMO-KEY-1234", true, true, true, true, true, "", "", "");
                    EmergencyOtpDialog dlgOtpKlien = new EmergencyOtpDialog(null, pinEng);
                    SaveDialogPreviewPng(dlgOtpKlien, Path.Combine(outDir, "modal_otp_klien.png"));
                    dlgOtpKlien.Close();
                }
            }
            finally
            {
                try { if (Directory.Exists(tmpPinDir)) Directory.Delete(tmpPinDir, true); } catch { }
            }

            SystemTrayManager.RenderTrayMenuPreviewPng(Path.Combine(outDir, "tray_menu_preview.png"));

            win.Close();
            return 0;
        }

        private static void SaveDialogPreviewPng(Window dlg, string outFile)
        {
            FrameworkElement content = (FrameworkElement)dlg.Content;
            dlg.Content = null;
            content.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
            double w = dlg.Width;
            content.Width = w;
            content.Measure(new Size(w, 2000));
            double h = Math.Ceiling(content.DesiredSize.Height);
            Size sz = new Size(w, h);
            content.Arrange(new Rect(sz));
            content.UpdateLayout();

            int pw = (int)Math.Ceiling(w);
            int ph = (int)Math.Ceiling(h);
            RenderTargetBitmap rtb = new RenderTargetBitmap(pw, ph, 96, 96, PixelFormats.Pbgra32);
            DrawingVisual dv = new DrawingVisual();
            using (DrawingContext dc = dv.RenderOpen())
            {
                dc.DrawRectangle(dlg.Background, null, new Rect(sz));
                dc.DrawRectangle(new VisualBrush(content), null, new Rect(sz));
            }
            rtb.Render(dv);

            PngBitmapEncoder enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(rtb));
            using (FileStream fs = new FileStream(outFile, FileMode.Create))
            {
                enc.Save(fs);
            }
        }
    }
}
