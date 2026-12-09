// Tests/SelfTests.CoreAndCli.cs - Automated Self-Tests 160-224 (CLI, TimedUnlock, GPO, Telegram & Core Validation)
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
        private static void RunSelfTests_Part1_CoreAndCli(MainWindow testWin, string tempDir, UsbEngine iso, UsbEngine srv155, string k155, string url155, string idHrd)
        {
            // Test 160 (C4, C5, C6): CLI invalid mode rejection, TimedUnlock PIN bypass prevention, Agent no-PIN refusal
            string dir160 = Path.Combine(tempDir, "cli160");
            Directory.CreateDirectory(dir160);
            using (UsbEngine eng160 = new UsbEngine(dir160, true))
            {
                if (eng160.ExecuteCliAction("Lock", "InvalidModeXYZ", "", "") == 0)
                {
                    Console.Error.WriteLine("T160.a failed: invalid CLI Lock mode was accepted");
                    Environment.Exit(160);
                }
                eng160.SavePinWithRecovery("1234");
                string sec160Path = Path.Combine(dir160, @"config\security.json");
                string sec160 = File.ReadAllText(sec160Path);
                long fut160 = DateTime.UtcNow.AddMinutes(15).Ticks;
                sec160 = sec160.Replace("\"CurrentMode\":\"Open\"", "\"CurrentMode\":\"Open\"");
                sec160 = sec160.Replace("\"TimedUnlockActive\":false", "\"TimedUnlockActive\":true");
                sec160 = sec160.Replace("\"TimedRestoreMode\":\"Safe\"", "\"TimedRestoreMode\":\"Full\"");
                sec160 = sec160.Replace("\"TimedUnlockUntilTicks\":\"0\"", "\"TimedUnlockUntilTicks\":\"" + fut160 + "\"");
                File.WriteAllText(sec160Path, sec160);
                if (eng160.ExecuteCliAction("Lock", "ReadOnly", "", "") == 0)
                {
                    Console.Error.WriteLine("T160.b failed: CLI Lock ReadOnly bypassed PIN during TimedUnlock(Full)");
                    Environment.Exit(160);
                }
                // Agent without PIN must reject local CLI Lock & Unlock
                string dir160Ag = Path.Combine(tempDir, "cli160_ag");
                Directory.CreateDirectory(dir160Ag);
                using (UsbEngine ag160 = new UsbEngine(dir160Ag, true))
                {
                    ag160.SaveFleetAndNotifyConfig("Agent", "AG160", "HRD", 47821, "http://127.0.0.1:47821", k155, false, false, false, false, false, "", "", "", "", false);
                    if (ag160.ExecuteCliAction("Unlock", "", "", "") == 0 || ag160.ExecuteCliAction("Lock", "Full", "", "") == 0)
                    {
                        Console.Error.WriteLine("T160.c failed: Agent without PIN allowed local CLI Lock/Unlock");
                        Environment.Exit(160);
                    }
                }
            }

            // Test 161 (H3, H4): Exact serial matching (zero substring/prefix bypass)
            HashSet<string> serSet161 = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            serSet161.Add("1234567890");
            if (NativeDiskHelper.IsExactSerialInList("1234", serSet161) ||
                NativeDiskHelper.IsExactSerialInList("1234567890999", serSet161) ||
                !NativeDiskHelper.IsExactSerialInList("1234567890", serSet161))
            {
                Console.Error.WriteLine("T161.a failed: IsExactSerialInList substring/prefix mismatch");
                Environment.Exit(161);
            }

            // Test 162 (H8): Monotonic Idle Auto-Lock (never downgrades Safe -> ReadOnly, upgrades ReadOnly -> Full)
            string dir162 = Path.Combine(tempDir, "idle162");
            Directory.CreateDirectory(dir162);
            using (UsbEngine eng162 = new UsbEngine(dir162, true))
            {
                eng162.SaveIdleLockConfig(true, 5, "ReadOnly");
                string sec162Path = Path.Combine(dir162, @"config\security.json");
                File.WriteAllText(sec162Path, File.ReadAllText(sec162Path).Replace("\"CurrentMode\":\"Open\"", "\"CurrentMode\":\"Safe\""));
                if (eng162.TriggerAutoIdleOrSessionLock("Test No-Downgrade") || File.ReadAllText(sec162Path).IndexOf("\"CurrentMode\":\"Safe\"", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T162.a failed: Idle Auto-Lock downgraded Safe to ReadOnly");
                    Environment.Exit(162);
                }
                eng162.SaveIdleLockConfig(true, 5, "Full");
                File.WriteAllText(sec162Path, File.ReadAllText(sec162Path).Replace("\"CurrentMode\":\"Safe\"", "\"CurrentMode\":\"ReadOnly\""));
                if (!eng162.TriggerAutoIdleOrSessionLock("Test Upgrade") || File.ReadAllText(sec162Path).IndexOf("\"CurrentMode\":\"Full\"", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T162.b failed: Idle Auto-Lock failed to upgrade ReadOnly to Full");
                    Environment.Exit(162);
                }
            }

            // Test 163 (H9, H11, H15, M10, M12): SanitizeAgentTelegramHtml, reserved ALL/SEMUA groups, group auto-save non-resurrection, Telegram group username rejection
            string san163 = UsbEngine.SanitizeAgentTelegramHtml("<b>OK</b> <a href=\"https://evil.test\">Click</a> <code>ID1</code>");
            if (san163.IndexOf("<a", StringComparison.OrdinalIgnoreCase) >= 0 ||
                san163.IndexOf("<b>OK</b>", StringComparison.Ordinal) < 0 ||
                san163.IndexOf("<code>ID1</code>", StringComparison.Ordinal) < 0)
            {
                Console.Error.WriteLine("T163.a failed: SanitizeAgentTelegramHtml did not strip <a> or broke <b>/<code>: " + san163);
                Environment.Exit(163);
            }
            if (!string.IsNullOrEmpty(UsbEngine.NormalizePcGroupName("ALL")) || !string.IsNullOrEmpty(UsbEngine.NormalizePcGroupName("SEMUA")))
            {
                Console.Error.WriteLine("T163.b failed: ALL/SEMUA not reserved in NormalizePcGroupName");
                Environment.Exit(163);
            }
            srv155.SaveClientPolicySchedule("GHOSTGRP", true, "1,2", "08:00", "17:00", "Safe", "Full", false);
            if (srv155.HasCustomGroupClientPolicy("GHOSTGRP"))
            {
                Console.Error.WriteLine("T163.c failed: createGroupIfMissing=false resurrected GHOSTGRP");
                Environment.Exit(163);
            }
            bool via163;
            if (UsbEngine.IsAuthorizedTelegramSender("@adminuser", "-100999888", "supergroup", "", "adminuser", out via163))
            {
                Console.Error.WriteLine("T163.d failed: username auth accepted in non-private supergroup");
                Environment.Exit(163);
            }
            if (UsbEngine.IsTelegramAdminUserAuthorized("malformed_non_numeric", "123456789"))
            {
                Console.Error.WriteLine("T163.e failed: malformed admin ID list failed open");
                Environment.Exit(163);
            }
            // H15: X-USBLock-HwHash mismatch must be rejected on GET /api/fleet/policy
            try
            {
                FleetAgentClient.LocalHardwareHash = "BADHWHASH9999999";
                string badH163, badE163, badErr163;
                if (FleetAgentClient.FetchSharedPolicy(url155, k155, idHrd, out badH163, out badE163, out badErr163))
                {
                    Console.Error.WriteLine("T163.f failed: mismatched X-USBLock-HwHash was accepted on /api/fleet/policy");
                    Environment.Exit(163);
                }
            }
            finally
            {
                FleetAgentClient.LocalHardwareHash = string.Empty;
            }

            // Test 164 (M9, C1): Non-numeric power delay keeps safe 30s default & BuildLocalWakeTaskXml validates HH:mm
            srv155.ExecuteAgentHubCommandForTest("http://127.0.0.1:1", k155, "TST164", new FleetCommandItem { CmdId = "C164", Cmd = "SHUTDOWN_PC", Arg1 = "invalid_num" });
            if (srv155.LastPowerActionForTest != "Shutdown:30:POWER_CMD")
            {
                Console.Error.WriteLine("T164.a failed: invalid Arg1 clobbered 30s default: " + srv155.LastPowerActionForTest);
                Environment.Exit(164);
            }
            bool badWakeThrew = false;
            try { NativeWin32.BuildLocalWakeTaskXml("1,2", "99:99"); }
            catch (ArgumentException) { badWakeThrew = true; }
            if (!badWakeThrew || NativeWin32.BuildLocalWakeTaskXml("1,2", "07:30").IndexOf("2020-01-01T07:30:00", StringComparison.Ordinal) < 0)
            {
                Console.Error.WriteLine("T164.b failed: BuildLocalWakeTaskXml validation/StartBoundary failed");
                Environment.Exit(164);
            }

            // Test 165 (R-C1): CLI flag mutual-exclusion rejects -SelfTestGui/-ScreenshotTabs combined with -Uninstall/-Action/-Guard
            if (!MainWindow.HasConflictingCliModeFlags(true, "", true, false, null) ||
                !MainWindow.HasConflictingCliModeFlags(false, "C:\\out", false, false, "Unlock") ||
                !MainWindow.HasConflictingCliModeFlags(true, "C:\\out", false, false, null) ||
                MainWindow.HasConflictingCliModeFlags(true, "", false, false, null) ||
                MainWindow.HasConflictingCliModeFlags(false, "C:\\out", false, false, null))
            {
                Console.Error.WriteLine("T165 failed: HasConflictingCliModeFlags mismatch");
                Environment.Exit(165);
            }

            // Test 166 (R-C2): Crafted FleetRole="Agent" .usblock with mismatched FleetSecretKey rejected on enrolled Agent
            string dir166 = Path.Combine(tempDir, "t166_agent_impostor");
            Directory.CreateDirectory(dir166);
            using (UsbEngine ag166 = new UsbEngine(dir166, true))
            using (UsbEngine atk166 = new UsbEngine(Path.Combine(tempDir, "t166_attacker"), true))
            {
                ag166.SavePin("4455");
                ag166.SaveFleetAndNotifyConfig("Agent", "PC-LEGIT", "HRD", 47821, "http://192.168.0.225:47821", "REAL_FLEET_KEY_1234567890", true, false, false, false, true, "", "", "", "", false);
                atk166.SaveFleetAndNotifyConfig("Coordinator", "SRV-EVIL", "", 47821, "http://10.0.0.99:47821", "WRONG_FLEET_KEY_999999999", true, false, false, false, true, "", "", "", "", false);
                string badBundle166 = Path.Combine(tempDir, "t166_evil.usblock");
                atk166.ExportAgentConfigFile(badBundle166, "");
                bool rejected166 = false;
                try { ag166.ImportConfigFile(badBundle166, ""); }
                catch (InvalidOperationException) { rejected166 = true; }
                catch (UnauthorizedAccessException) { rejected166 = true; }
                if (!rejected166)
                {
                    Console.Error.WriteLine("T166.a failed: Agent accepted crafted Agent .usblock with mismatched FleetSecretKey");
                    Environment.Exit(166);
                }
                DashboardState after166 = ag166.GetDashboardData();
                if (!string.Equals(after166.FleetHubUrl, "http://192.168.0.225:47821", StringComparison.OrdinalIgnoreCase) || !after166.PinEnabled)
                {
                    Console.Error.WriteLine("T166.b failed: Rejected impostor .usblock mutated Agent config");
                    Environment.Exit(166);
                }
            }

            // Test 167 (R-H3 & R-M1): BuildProtectedSet does NOT exempt non-HID sibling on composite HID USB; wired USB-C Ethernet docks NOT flagged as tethering
            Dictionary<string, PnpNode> g167 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
            PnpNode comp167 = new PnpNode { InstanceId = @"USB\VID_1234&PID_5678\COMP01", Service = "usbccgp", ClassName = "USB", FriendlyName = "Composite HID+Disk", Present = true, IsStarted = true };
            PnpNode hidIf167 = new PnpNode { InstanceId = @"USB\VID_1234&PID_5678&MI_00\7&AAA&0&0000", ParentId = comp167.InstanceId, Service = "HidUsb", ClassName = "HIDClass", FriendlyName = "USB Input Device", Present = true, IsStarted = true };
            PnpNode kbd167 = new PnpNode { InstanceId = @"HID\VID_1234&PID_5678&MI_00\8&BBB&0&0000", ParentId = hidIf167.InstanceId, Service = "kbdhid", ClassName = "Keyboard", FriendlyName = "HID Keyboard Device", Present = true, IsStarted = true };
            PnpNode storIf167 = new PnpNode { InstanceId = @"USB\VID_1234&PID_5678&MI_01\7&AAA&0&0001", ParentId = comp167.InstanceId, Service = "USBSTOR", ClassName = "USB", FriendlyName = "USB Mass Storage Device", Present = true, IsStarted = true };
            comp167.ChildrenIds.Add(hidIf167.InstanceId);
            comp167.ChildrenIds.Add(storIf167.InstanceId);
            hidIf167.ChildrenIds.Add(kbd167.InstanceId);
            g167[comp167.InstanceId] = comp167;
            g167[hidIf167.InstanceId] = hidIf167;
            g167[kbd167.InstanceId] = kbd167;
            g167[storIf167.InstanceId] = storIf167;
            HashSet<string> prot167 = srv155.BuildProtectedSet(g167, new List<Dictionary<string, object>>());
            if (!prot167.Contains(comp167.InstanceId) ||
                !prot167.Contains(hidIf167.InstanceId) ||
                prot167.Contains(storIf167.InstanceId))
            {
                Console.Error.WriteLine("T167.a failed: BuildProtectedSet falsely exempted non-HID sibling USBSTOR interface");
                Environment.Exit(167);
            }
            PnpNode dockLenovo = new PnpNode { InstanceId = @"USB\VID_17EF&PID_720C\DOCK01", Service = "UsbNcm", ClassName = "Net", FriendlyName = "ThinkPad USB-C Dock Ethernet" };
            PnpNode phoneNcm = new PnpNode { InstanceId = @"USB\VID_04E8&PID_6863\PHONE01", Service = "UsbNcm", ClassName = "Net", FriendlyName = "Samsung Android USB NCM" };
            Dictionary<string, PnpNode> g167Net = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
            g167Net[dockLenovo.InstanceId] = dockLenovo;
            g167Net[phoneNcm.InstanceId] = phoneNcm;
            if (UsbEngine.IsUsbTetheringNetworkNode(dockLenovo, g167Net) || !UsbEngine.IsUsbTetheringNetworkNode(phoneNcm, g167Net))
            {
                Console.Error.WriteLine("T167.b failed: Wired UsbNcm Ethernet dock / Android NCM tethering classification mismatch");
                Environment.Exit(167);
            }

            // Test 168 (R-C4): Named Pipe explicit ClientWriteRights connects cleanly, receives IDLE:42, and slow client times out cleanly without hanging Dispose
            string pipeName168 = "DaysprojectUSBLockTestPipe_" + Guid.NewGuid().ToString("N").Substring(0, 10);
            string selfExe168 = IntrusionCaptureHelper.ResolveSelfExePathForSessionBridge();
            System.IO.Pipes.PipeSecurity ps168 = SessionTelemetryPipeServer.BuildPipeSecurity();
            if (ps168 == null)
            {
                Console.Error.WriteLine("T168.a failed: BuildPipeSecurity returned null");
                Environment.Exit(168);
            }
            using (SessionTelemetryPipeServer pSrv168 = new SessionTelemetryPipeServer(pipeName168, selfExe168, false, null))
            {
                pSrv168.WaitUntilReady(2000);
                bool sent168 = false;
                for (int r168 = 0; r168 < 15; r168++)
                {
                    if (SessionHelperRunner.SendLineToNamedPipe(pipeName168, "IDLE:42")) { sent168 = true; break; }
                    Thread.Sleep(30);
                }
                if (!sent168)
                {
                    Console.Error.WriteLine("T168.b failed: SendLineToNamedPipe could not connect with ClientWriteRights");
                    Environment.Exit(168);
                }
                uint gotIdle168 = 0;
                bool gotOk168 = false;
                for (int w168 = 0; w168 < 15; w168++)
                {
                    if (pSrv168.TryGetRecentUserIdleSeconds(0, out gotIdle168) && gotIdle168 == 42) { gotOk168 = true; break; }
                    Thread.Sleep(50);
                }
                if (!gotOk168)
                {
                    Console.Error.WriteLine("T168.c failed: pipe server did not receive IDLE:42 (got=" + gotIdle168 + ")");
                    Environment.Exit(168);
                }
                // Slowloris / non-newline client held open WITHOUT Dispose must time out (~500ms), reject partial IDLE:99, and allow a 2nd client to deliver IDLE:77!
                using (System.IO.Pipes.NamedPipeClientStream slowCli = new System.IO.Pipes.NamedPipeClientStream(".", pipeName168, SessionTelemetryPipeServer.ClientWriteRights, System.IO.Pipes.PipeOptions.None, System.Security.Principal.TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    slowCli.Connect(500);
                    byte[] partial = System.Text.Encoding.ASCII.GetBytes("IDLE:99");
                    slowCli.Write(partial, 0, partial.Length);
                    slowCli.Flush();
                    // Hold slowCli open past the 500ms server read timeout
                    Thread.Sleep(700);
                    if (!SessionHelperRunner.SendLineToNamedPipe(pipeName168, "IDLE:77"))
                    {
                        Console.Error.WriteLine("T168.d1 failed: 2nd client could not connect after slow client timeout");
                        Environment.Exit(168);
                    }
                    uint gotIdle2 = 0;
                    bool gotOk2 = false;
                    for (int w168b = 0; w168b < 20; w168b++)
                    {
                        if (pSrv168.TryGetRecentUserIdleSeconds(0, out gotIdle2) && gotIdle2 == 77) { gotOk2 = true; break; }
                        Thread.Sleep(40);
                    }
                    if (!gotOk2)
                    {
                        Console.Error.WriteLine("T168.d2 failed: server did not recover from slowloris client to receive IDLE:77 (got=" + gotIdle2 + ")");
                        Environment.Exit(168);
                    }
                }
                Stopwatch sw168 = Stopwatch.StartNew();
                pSrv168.Dispose();
                sw168.Stop();
                if (sw168.ElapsedMilliseconds > 1500)
                {
                    Console.Error.WriteLine("T168.d3 failed: Dispose took " + sw168.ElapsedMilliseconds + "ms");
                    Environment.Exit(168);
                }
            }

            // Test 169 (R-H12, R-H13, R-M6, R-M7, L1): V1 disabled default, HwHash enforced for modern v3.9.1+, unsolicited /result rejected, offline anti-clone preserves Approved & HardwareHash, Revoked heartbeat ignored
            string dir169 = Path.Combine(tempDir, "t169_hub");
            Directory.CreateDirectory(dir169);
            string key169 = "SECRET_T169_KEY_9876543210";
            FleetHubServer hub169 = new FleetHubServer(Path.Combine(dir169, "fleet_nodes.json"), 0, key169, true, null, null, null);
            hub169.EnforceHardwareHashForModernClients = true;
            hub169.SetPolicySnapshot("HASH169", "DPUL3P2:DUMMY");
            string hubErr169;
            if (!hub169.Start(out hubErr169))
            {
                Console.Error.WriteLine("T169.0 failed to start hub: " + hubErr169);
                Environment.Exit(169);
            }
            int port169 = hub169.BoundPort;
            try
            {
                string url169 = "http://127.0.0.1:" + port169;
                // 169.a: V1 HMAC request rejected by default (AllowLegacyV1 == false)
                if (hub169.AllowLegacyV1)
                {
                    Console.Error.WriteLine("T169.a failed: AllowLegacyV1 should default to false");
                    Environment.Exit(169);
                }
                string v1Body = "{\"deviceId\":\"V2ND23\",\"machineName\":\"PC-V1\"}";
                byte[] b1 = System.Text.Encoding.UTF8.GetBytes(v1Body);
                string v1Ts = FleetCrypto.NowUnix().ToString();
                string v1Sig = FleetCrypto.ComputeFleetHmac(key169, "POST", "/api/fleet/heartbeat", v1Ts, b1);
                int v1Status = 0;
                try
                {
                    System.Net.HttpWebRequest reqV1 = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url169 + "/api/fleet/heartbeat");
                    reqV1.Method = "POST";
                    reqV1.Proxy = null;
                    reqV1.Timeout = 5000;
                    reqV1.Headers["X-USBLock-Ts"] = v1Ts;
                    reqV1.Headers["X-USBLock-Sig"] = v1Sig;
                    reqV1.ContentLength = b1.Length;
                    using (Stream rs = reqV1.GetRequestStream()) { rs.Write(b1, 0, b1.Length); }
                    using (System.Net.HttpWebResponse resp = (System.Net.HttpWebResponse)reqV1.GetResponse()) { v1Status = (int)resp.StatusCode; }
                }
                catch (System.Net.WebException wex)
                {
                    using (System.Net.HttpWebResponse er = wex.Response as System.Net.HttpWebResponse) { if (er != null) v1Status = (int)er.StatusCode; }
                }
                if (v1Status != 401)
                {
                    Console.Error.WriteLine("T169.a2 failed: V1 request returned HTTP " + v1Status + " instead of 401");
                    Environment.Exit(169);
                }

                // 169.b: Register legitimate modern Approved node with HwHash, verify missing HwHash is rejected on /policy for modern version, while legacy v3.8.4 still allowed
                string st169, gp169, al169, ps169, hbErr169;
                List<FleetCommandItem> cmds169;
                Dictionary<string, object> hb169 = new Dictionary<string, object>();
                hb169["deviceId"] = "MD269A"; hb169["machineName"] = "PC-MOD"; hb169["group"] = "HRD";
                hb169["version"] = BuildVersion.Short; hb169["hwHash"] = "HW_LEGIT_11111111";
                if (!FleetAgentClient.SendHeartbeat(url169, key169, hb169, out st169, out gp169, out al169, out ps169, out cmds169, out hbErr169))
                {
                    Console.Error.WriteLine("T169.b0 failed: SendHeartbeat MD269A failed: " + hbErr169);
                    Environment.Exit(169);
                }
                FleetNodeRecord appNode169;
                if (!hub169.ApproveNode("MD269A", null, out appNode169))
                {
                    Console.Error.WriteLine("T169.b0b failed: ApproveNode MD269A failed");
                    Environment.Exit(169);
                }
                FleetAgentClient.LocalHardwareHash = string.Empty;
                string polH169, polE169, polErr169;
                if (FleetAgentClient.FetchSharedPolicy(url169, key169, "MD269A", out polH169, out polE169, out polErr169))
                {
                    Console.Error.WriteLine("T169.b failed: modern v3.9.x node without X-USBLock-HwHash was allowed on /policy");
                    Environment.Exit(169);
                }
                // Verify modern node WITH matching X-USBLock-HwHash succeeds!
                FleetAgentClient.LocalHardwareHash = "HW_LEGIT_11111111";
                if (!FleetAgentClient.FetchSharedPolicy(url169, key169, "MD269A", out polH169, out polE169, out polErr169))
                {
                    Console.Error.WriteLine("T169.b1 failed: modern node WITH valid X-USBLock-HwHash was rejected: " + polErr169);
                    Environment.Exit(169);
                }
                FleetAgentClient.LocalHardwareHash = string.Empty;
                // Legacy v3.8.4 node without HwHash remains allowed for live office upgrade compatibility
                Dictionary<string, object> hbOld = new Dictionary<string, object>();
                hbOld["deviceId"] = "LD384A"; hbOld["machineName"] = "PC-OLD"; hbOld["group"] = "HRD";
                hbOld["version"] = "v3.8.4"; hbOld["hwHash"] = "HW_OLD_384";
                if (!FleetAgentClient.SendHeartbeat(url169, key169, hbOld, out st169, out gp169, out al169, out ps169, out cmds169, out hbErr169) ||
                    !hub169.ApproveNode("LD384A", null, out appNode169))
                {
                    Console.Error.WriteLine("T169.b20 failed: register/approve LD384A failed");
                    Environment.Exit(169);
                }
                if (!FleetAgentClient.FetchSharedPolicy(url169, key169, "LD384A", out polH169, out polE169, out polErr169))
                {
                    Console.Error.WriteLine("T169.b2 failed: legacy v3.8.4 node without X-USBLock-HwHash was blocked: " + polErr169);
                    Environment.Exit(169);
                }

                // 169.c (R-M6): Anti-clone heartbeat with mismatched HwHash must NOT overwrite HardwareHash or demote Approved
                Dictionary<string, object> hbClone = new Dictionary<string, object>();
                hbClone["deviceId"] = "MD269A"; hbClone["machineName"] = "PC-EVIL"; hbClone["group"] = "EVIL";
                hbClone["version"] = BuildVersion.Short; hbClone["hwHash"] = "HW_CLONE_99999999";
                FleetAgentClient.SendHeartbeat(url169, key169, hbClone, out st169, out gp169, out al169, out ps169, out cmds169, out hbErr169);
                FleetNodeRecord rec169 = hub169.FindNodeByTarget("MD269A");
                if (rec169 == null ||
                    !string.Equals(rec169.Status, "Approved", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(rec169.HardwareHash, "HW_LEGIT_11111111", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(rec169.PendingHardwareHash, "HW_CLONE_99999999", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T169.c failed: clone heartbeat overwrote Approved node or HardwareHash");
                    Environment.Exit(169);
                }

                // 169.d (R-M7): Unsolicited /result with unknown cmdId must be rejected
                FleetAgentClient.LocalHardwareHash = "HW_LEGIT_11111111";
                if (FleetAgentClient.SendCommandResult(url169, key169, "MD269A", "FAKE_UNISSUED_CMD", "SCREENSHOT", "", true, "spoof", null, false))
                {
                    Console.Error.WriteLine("T169.d failed: unsolicited /result with unknown CmdId was accepted");
                    Environment.Exit(169);
                }
                FleetAgentClient.LocalHardwareHash = string.Empty;

                // 169.e (L1): Revoked node heartbeat must NOT mutate Alias/GroupName
                FleetNodeRecord revOut169;
                hub169.RejectOrRevokeNode("MD269A", null, out revOut169);
                Dictionary<string, object> hbRev = new Dictionary<string, object>();
                hbRev["deviceId"] = "MD269A"; hbRev["machineName"] = "MUTATED-HOST"; hbRev["alias"] = "MUTATED-ALIAS";
                hbRev["group"] = "MUTATED-GRP"; hbRev["version"] = BuildVersion.Short; hbRev["hwHash"] = "HW_LEGIT_11111111";
                FleetAgentClient.SendHeartbeat(url169, key169, hbRev, out st169, out gp169, out al169, out ps169, out cmds169, out hbErr169);
                FleetNodeRecord recRev = hub169.FindNodeByTarget("MD269A");
                if (recRev == null || !string.Equals(recRev.Status, "Revoked", StringComparison.OrdinalIgnoreCase) || !string.Equals(recRev.GroupName, "HRD", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T169.e failed: Revoked node heartbeat mutated GroupName/Status");
                    Environment.Exit(169);
                }
            }
            finally
            {
                FleetAgentClient.LocalHardwareHash = string.Empty;
                hub169.Stop();
            }

            // Test 170 (R-H4, R-H5): Corrupt security.json fails closed for IsAgentRoleActive AND corrupt client_policy.json refuses clobber in mutators
            string dir170 = Path.Combine(tempDir, "t170_corrupt");
            Directory.CreateDirectory(dir170);
            using (UsbEngine eng170 = new UsbEngine(dir170, true))
            {
                string cfg170Dir = Path.Combine(dir170, "config");
                Directory.CreateDirectory(cfg170Dir);
                string sec170 = Path.Combine(cfg170Dir, "security.json");
                string cp170 = Path.Combine(cfg170Dir, "client_policy.json");
                File.WriteAllText(sec170, "{CORRUPT_JSON");
                File.WriteAllText(sec170 + ".bak", "{CORRUPT_BAK");
                if (!eng170.IsAgentRoleActive())
                {
                    Console.Error.WriteLine("T170.a failed: IsAgentRoleActive failed open on double-corrupt security.json");
                    Environment.Exit(170);
                }
                File.WriteAllText(cp170, "{CORRUPT_CP");
                File.WriteAllText(cp170 + ".bak", "{CORRUPT_CP_BAK");
                if (eng170.EnableGroupClientPolicy("HRD") || eng170.AddClientPolicyWhitelist("HRD", "USB\\VID_1&PID_2\\S1", "Model", 0))
                {
                    Console.Error.WriteLine("T170.b failed: client_policy mutator succeeded on double-corrupt client_policy.json");
                    Environment.Exit(170);
                }
                if (File.ReadAllText(cp170) != "{CORRUPT_CP")
                {
                    Console.Error.WriteLine("T170.c failed: corrupt client_policy.json was overwritten by mutator");
                    Environment.Exit(170);
                }
            }

            // Test 171 (R-H10): CLI Lock -Mode ReadOnly without PIN rejected during TimedUnlock when TimedRestoreMode==Custom with PortNew==Locked
            string dir171 = Path.Combine(tempDir, "t171_timed_custom");
            Directory.CreateDirectory(dir171);
            using (UsbEngine eng171 = new UsbEngine(dir171, true))
            {
                eng171.SavePin("1234");
                string sec171 = Path.Combine(dir171, "config", "security.json");
                string raw171 = File.ReadAllText(sec171);
                var jss171 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d171 = jss171.Deserialize<Dictionary<string, object>>(raw171);
                d171["TimedUnlockActive"] = true;
                d171["TimedUnlockUntilTicks"] = DateTime.UtcNow.AddMinutes(10).Ticks.ToString();
                d171["TimedRestoreMode"] = "Custom";
                Dictionary<string, object> snap171 = new Dictionary<string, object>();
                snap171["Storage"] = "Locked";
                snap171["PortNew"] = "Locked";
                d171["TimedCustomSnapshot"] = snap171;
                File.WriteAllText(sec171, jss171.Serialize(d171));
                if (File.Exists(sec171 + ".bak")) File.Delete(sec171 + ".bak");
                int rc171 = eng171.ExecuteCliAction("Lock", "ReadOnly", "", "", "");
                if (rc171 != 1)
                {
                    Console.Error.WriteLine("T171 failed: CLI Lock ReadOnly bypassed PIN over stricter TimedCustomSnapshot (rc=" + rc171 + ")");
                    Environment.Exit(171);
                }
            }

            // Test 172 (R-H13, R-M10): Malformed TelegramAdminIds rejected; SanitizeAgentTelegramHtml preserves escaped text and closes truncated tags
            string dir172 = Path.Combine(tempDir, "t172_tg");
            Directory.CreateDirectory(dir172);
            using (UsbEngine eng172 = new UsbEngine(dir172, true))
            {
                bool badAdminThrew = false;
                try
                {
                    eng172.SaveFleetAndNotifyConfig("Standalone", "PC1", "", 47821, "", "", true, false, false, false, true, "123:tok", "12345", "", "@not_a_number", false);
                }
                catch (ArgumentException) { badAdminThrew = true; }
                if (!badAdminThrew)
                {
                    Console.Error.WriteLine("T172.a failed: SaveFleetAndNotifyConfig accepted malformed non-empty TelegramAdminIds");
                    Environment.Exit(172);
                }
            }
            string san172a = UsbEngine.SanitizeAgentTelegramHtml("<b>USB &lt;Gen2&gt;</b> <script>x</script>");
            if (san172a.IndexOf("&lt;Gen2&gt;", StringComparison.Ordinal) < 0 || san172a.IndexOf("<script", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                Console.Error.WriteLine("T172.b failed: SanitizeAgentTelegramHtml corrupted escaped entities or kept script tag: " + san172a);
                Environment.Exit(172);
            }
            string san172b = UsbEngine.SanitizeAgentTelegramHtml("<b><code>" + new string('A', 4000) + "</code></b>");
            if (!san172b.EndsWith("</code></b>", StringComparison.Ordinal))
            {
                Console.Error.WriteLine("T172.c failed: SanitizeAgentTelegramHtml did not close truncated tags cleanly");
                Environment.Exit(172);
            }

            // Test 173 (R-M14, R-H1): PromptInputDialog preserves whitespace in password mode & version-scoped GUI single-instance mutex name
            if (MainWindow.GuiSingleInstanceMutexName.IndexOf(BuildVersion.Short, StringComparison.Ordinal) < 0)
            {
                Console.Error.WriteLine("T173.a failed: GuiSingleInstanceMutexName missing BuildVersion.Short: " + MainWindow.GuiSingleInstanceMutexName);
                Environment.Exit(173);
            }
            PromptInputDialog pwd173 = new PromptInputDialog(null, "Test", "Sub", "Pass", "  sec ret  ", false, true, null, null, "OK");
            if (pwd173.Value1 != "  sec ret  ")
            {
                Console.Error.WriteLine("T173.b failed: PromptInputDialog trimmed password whitespace: '" + pwd173.Value1 + "'");
                Environment.Exit(173);
            }

            // Test 174 (R-C5, R-M12): PowerPopupCancelSeq uses separate USBLockState registry key & VerifyClientPolicyPin fails closed on empty hash
            int cancelSeq174 = IntrusionCaptureHelper.ReadPowerPopupCancelSeq();
            if (!string.Equals(IntrusionCaptureHelper.PublicStateRegistrySubKey, @"SOFTWARE\Daysproject\USBLockState", StringComparison.OrdinalIgnoreCase) || cancelSeq174 < 0)
            {
                Console.Error.WriteLine("T174.a failed: PublicStateRegistrySubKey/ReadPowerPopupCancelSeq mismatch: " + IntrusionCaptureHelper.PublicStateRegistrySubKey + " seq=" + cancelSeq174);
                Environment.Exit(174);
            }
            string dir174 = Path.Combine(tempDir, "t174_pin");
            Directory.CreateDirectory(dir174);
            using (UsbEngine eng174 = new UsbEngine(dir174, true))
            {
                string cp174Dir = Path.Combine(dir174, "config");
                Directory.CreateDirectory(cp174Dir);
                File.WriteAllText(Path.Combine(cp174Dir, "client_policy.json"), "{\"Security\":{\"PinEnabled\":true,\"PinHash\":\"\",\"Salt\":\"\"}}");
                if (eng174.VerifyClientPolicyPin("anything"))
                {
                    Console.Error.WriteLine("T174.b failed: VerifyClientPolicyPin returned true on empty PinHash");
                    Environment.Exit(174);
                }
            }

            // Test 175 (V3-H1): Official Windows DeviceInstallation.admx GPO registry names
            if (!string.Equals(UsbEngine.GpoAllowInstanceIdsName, "AllowInstanceIDs", StringComparison.Ordinal) ||
                !string.Equals(UsbEngine.GpoDenyInstanceIdsName, "DenyInstanceIDs", StringComparison.Ordinal) ||
                !string.Equals(UsbEngine.GpoDenyInstanceIdsRetroName, "DenyInstanceIDsRetroactive", StringComparison.Ordinal))
            {
                Console.Error.WriteLine("T175 failed: GPO registry value names mismatch");
                Environment.Exit(175);
            }

            // Test 176 (V3-H2, V3-H3): IsPinConfigured / IsAgentWithoutPin, Agent .usblock preserveLiveUsbMode & empty-key fail-closed, PIN-less Agent endpoint hijack guard
            string dir176 = Path.Combine(tempDir, "t176_agent");
            string dir176NoPin = Path.Combine(tempDir, "t176_nopin");
            Directory.CreateDirectory(dir176);
            Directory.CreateDirectory(dir176NoPin);
            using (UsbEngine ag176 = new UsbEngine(dir176, true))
            using (UsbEngine ag176NoPin = new UsbEngine(dir176NoPin, true))
            {
                ag176.SavePin("4455");
                ag176.SaveFleetAndNotifyConfig("Agent", "PC-176", "HRD", 47821, "http://192.168.0.225:47821", "KEY_T176_1234567890", true, false, false, false, true, "", "", "", "", false);
                if (!ag176.IsPinConfigured() || ag176.IsAgentWithoutPin())
                {
                    Console.Error.WriteLine("T176.a failed: PIN-configured Agent reported IsPinConfigured=false or IsAgentWithoutPin=true");
                    Environment.Exit(176);
                }
                // Mark ag176 CurrentMode = Full in config, then import matching-key Agent bundle with CurrentMode=Open and NO AgentBundlePreserveMode
                var jss176 = new System.Web.Script.Serialization.JavaScriptSerializer();
                string sec176Path = Path.Combine(dir176, "config", "security.json");
                Dictionary<string, object> d176 = jss176.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec176Path));
                d176["CurrentMode"] = "Full";
                d176["IntendedStorage"] = "Locked";
                File.WriteAllText(sec176Path, jss176.Serialize(d176));
                if (File.Exists(sec176Path + ".bak")) File.Delete(sec176Path + ".bak");

                string b176Path = Path.Combine(tempDir, "t176_bundle.usblock");
                string raw176Json = "{\"Format\":\"DaysprojectUSBLock_v3\",\"Security\":{\"FleetRole\":\"Agent\",\"FleetHubUrl\":\"http://192.168.0.225:47821\",\"FleetSecretKey\":\"KEY_T176_1234567890\",\"CurrentMode\":\"Open\",\"IntendedStorage\":\"Open\",\"AgentBundlePreserveMode\":false},\"Whitelist\":[],\"Blacklist\":[]}";
                File.WriteAllText(b176Path, UsbEngine.EncryptBundleJsonForTest(raw176Json), System.Text.Encoding.ASCII);
                ag176.ImportConfigFile(b176Path, "");
                Dictionary<string, object> after176 = jss176.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec176Path));
                if (!after176.ContainsKey("CurrentMode") || !string.Equals(Convert.ToString(after176["CurrentMode"]), "Full", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T176.b failed: Agent import overwrote preserved CurrentMode=Full with " + (after176.ContainsKey("CurrentMode") ? Convert.ToString(after176["CurrentMode"]) : "<null>"));
                    Environment.Exit(176);
                }

                // Empty prevFleetKey on Agent must fail closed on import
                after176["FleetSecretKey"] = "";
                File.WriteAllText(sec176Path, jss176.Serialize(after176));
                if (File.Exists(sec176Path + ".bak")) File.Delete(sec176Path + ".bak");
                bool emptyKeyRejected = false;
                try { ag176.ImportConfigFile(b176Path, ""); }
                catch (InvalidOperationException) { emptyKeyRejected = true; }
                catch (UnauthorizedAccessException) { emptyKeyRejected = true; }
                if (!emptyKeyRejected)
                {
                    Console.Error.WriteLine("T176.c failed: Agent with empty FleetSecretKey accepted .usblock import");
                    Environment.Exit(176);
                }

                // PIN-less Agent: IsAgentWithoutPin == true & cannot hijack FleetHubUrl or FleetSecretKey
                ag176NoPin.SaveFleetAndNotifyConfig("Agent", "PC-NP", "HRD", 47821, "http://192.168.0.225:47821", "KEY_NP_1234567890", true, false, false, false, true, "", "", "", "", false);
                if (ag176NoPin.IsPinConfigured() || !ag176NoPin.IsAgentWithoutPin())
                {
                    Console.Error.WriteLine("T176.d failed: PIN-less Agent state mismatch");
                    Environment.Exit(176);
                }
                bool hijackBlocked = false;
                try
                {
                    ag176NoPin.SaveFleetAndNotifyConfig("Agent", "PC-NP", "HRD", 47821, "http://10.99.99.99:47821", "KEY_NP_1234567890", true, false, false, false, true, "", "", "", "", false);
                }
                catch (UnauthorizedAccessException) { hijackBlocked = true; }
                catch (InvalidOperationException) { hijackBlocked = true; }
                if (!hijackBlocked)
                {
                    Console.Error.WriteLine("T176.e failed: PIN-less Agent allowed FleetHubUrl hijack");
                    Environment.Exit(176);
                }
                // V5-C3: PinLoginWindow.SyncLockoutUi on PIN-less Agent must NEVER set Authenticated=true!
                PinLoginWindow pWin176 = new PinLoginWindow(ag176NoPin, false);
                pWin176.SyncLockoutUiForTest();
                if (pWin176.Authenticated)
                {
                    Console.Error.WriteLine("T176.f failed: PinLoginWindow.SyncLockoutUi granted Authenticated=true on PIN-less Agent");
                    Environment.Exit(176);
                }
            }

            // Test 177 (V3-H4, V3-L6): BadUsbGuard per-device 45s promotion does NOT promote newly plugged BadUSB, and Rule #3 threshold is 90ms
            using (BadUsbGuard bg177 = new BadUsbGuard(iso, null))
            {
                bool recPnd177;
                HashSet<string> base177;
                bg177.ProcessTopologySnapshotForTest(new HashSet<string>(new string[] { @"HID\BASE1" }, StringComparer.OrdinalIgnoreCase), 100, out recPnd177, out base177);
                bg177.ProcessTopologySnapshotForTest(new HashSet<string>(new string[] { @"HID\BASE1", @"HID\OLD_KBD" }, StringComparer.OrdinalIgnoreCase), 1000, out recPnd177, out base177);
                bg177.ProcessTopologySnapshotForTest(new HashSet<string>(new string[] { @"HID\BASE1", @"HID\OLD_KBD", @"HID\BADUSB_NEW" }, StringComparer.OrdinalIgnoreCase), 60000, out recPnd177, out base177);
                if (!base177.Contains(@"HID\OLD_KBD") || base177.Contains(@"HID\BADUSB_NEW") || !recPnd177)
                {
                    Console.Error.WriteLine("T177.a failed: BadUsbGuard promoted newly plugged BadUSB or failed to promote aged HID");
                    Environment.Exit(177);
                }
            }
            int[] slow18 = new int[17];
            int[] fast18 = new int[17];
            for (int bi = 0; bi < 17; bi++) { slow18[bi] = 9; fast18[bi] = 5; } // spans: 153ms (>90) vs 85ms (<=90)
            if (BadUsbGuard.EvaluateBurstForTest(slow18, false) || !BadUsbGuard.EvaluateBurstForTest(fast18, false))
            {
                Console.Error.WriteLine("T177.b failed: EvaluateBurstForTest Rule #3 threshold != 90ms");
                Environment.Exit(177);
            }

            // Test 178 (V3-H9, V3-M4, V3-M6): hw_mismatch nonce stability, DismissPendingHardwareChange, Revoke clears PendingHardwareHash, empty groupOnly=0, /result CmdName check
            string dir178 = Path.Combine(tempDir, "t178_hub");
            Directory.CreateDirectory(dir178);
            string key178 = "SECRET_T178_KEY_9876543210";
            FleetHubServer hub178 = new FleetHubServer(Path.Combine(dir178, "fleet_nodes.json"), 0, key178, true, null, null, null);
            hub178.EnforceHardwareHashForModernClients = true;
            string hubErr178;
            if (!hub178.Start(out hubErr178))
            {
                Console.Error.WriteLine("T178.0 failed to start hub: " + hubErr178);
                Environment.Exit(178);
            }
            int port178 = hub178.BoundPort;
            try
            {
                string url178 = "http://127.0.0.1:" + port178;
                string st178, gp178, al178, ps178, err178;
                List<FleetCommandItem> cmds178;
                Dictionary<string, object> hb178 = new Dictionary<string, object>();
                hb178["deviceId"] = "HW278A"; hb178["machineName"] = "PC-HW"; hb178["group"] = "HRD";
                hb178["version"] = BuildVersion.Short; hb178["hwHash"] = "HW_ORIG_1111";
                FleetNodeRecord n178;
                if (!FleetAgentClient.SendHeartbeat(url178, key178, hb178, out st178, out gp178, out al178, out ps178, out cmds178, out err178) ||
                    !hub178.ApproveNode("HW278A", null, out n178))
                {
                    Console.Error.WriteLine("T178.a0 failed to register/approve HW278A");
                    Environment.Exit(178);
                }
                hb178["hwHash"] = "HW_SWAP_2222";
                FleetAgentClient.SendHeartbeat(url178, key178, hb178, out st178, out gp178, out al178, out ps178, out cmds178, out err178);
                string nonce1 = hub178.FindNodeByTarget("HW278A").ApprovalNonce;
                FleetAgentClient.SendHeartbeat(url178, key178, hb178, out st178, out gp178, out al178, out ps178, out cmds178, out err178);
                string nonce2 = hub178.FindNodeByTarget("HW278A").ApprovalNonce;
                if (string.IsNullOrEmpty(nonce1) || !string.Equals(nonce1, nonce2, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine("T178.a failed: repeated hw_mismatch heartbeat rotated ApprovalNonce (" + nonce1 + " -> " + nonce2 + ")");
                    Environment.Exit(178);
                }
                // V5-M4: GetFleetSummary must count Approved node with PendingHardwareHash in pendingCount
                int sumOn178, sumTot178, sumPnd178;
                hub178.GetFleetSummary(out sumOn178, out sumTot178, out sumPnd178);
                if (sumPnd178 < 1)
                {
                    Console.Error.WriteLine("T178.f failed: GetFleetSummary ignored PendingHardwareHash (pending=" + sumPnd178 + ")");
                    Environment.Exit(178);
                }
                // V5-H12: Conflicting 2nd hw_mismatch hash must NOT overwrite 1st PendingHardwareHash or rotate ApprovalNonce
                hb178["hwHash"] = "HW_ROGUE_9999";
                FleetAgentClient.SendHeartbeat(url178, key178, hb178, out st178, out gp178, out al178, out ps178, out cmds178, out err178);
                FleetNodeRecord recAfterRogue178 = hub178.FindNodeByTarget("HW278A");
                if (!string.Equals(recAfterRogue178.PendingHardwareHash, "HW_SWAP_2222", StringComparison.Ordinal) ||
                    !string.Equals(recAfterRogue178.ApprovalNonce, nonce1, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine("T178.g failed: 2nd conflicting hw_mismatch overwrote PendingHardwareHash or rotated nonce");
                    Environment.Exit(178);
                }
                FleetNodeRecord kept178;
                if (!hub178.DismissPendingHardwareChange("HW278A", "", out kept178) ||
                    kept178 == null || !string.Equals(kept178.Status, "Approved", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(kept178.HardwareHash, "HW_ORIG_1111", StringComparison.OrdinalIgnoreCase) ||
                    !string.IsNullOrEmpty(kept178.PendingHardwareHash))
                {
                    Console.Error.WriteLine("T178.b failed: DismissPendingHardwareChange did not preserve Approved/orig HW or clear PendingHardwareHash");
                    Environment.Exit(178);
                }
                hb178["hwHash"] = "HW_SWAP_3333";
                FleetAgentClient.SendHeartbeat(url178, key178, hb178, out st178, out gp178, out al178, out ps178, out cmds178, out err178);
                FleetNodeRecord rev178;
                hub178.RejectOrRevokeNode("HW278A", null, out rev178);
                if (!string.IsNullOrEmpty(hub178.FindNodeByTarget("HW278A").PendingHardwareHash))
                {
                    Console.Error.WriteLine("T178.c failed: RejectOrRevokeNode did not clear PendingHardwareHash");
                    Environment.Exit(178);
                }
                // V5-C4: Stale Telegram HA:OK/HA:NO nonce must be rejected when rec.ApprovalNonce is cleared
                FleetNodeRecord stale178;
                if (hub178.ApproveNode("HW278A", nonce1, out stale178) ||
                    hub178.RejectOrRevokeNode("HW278A", nonce1, out stale178) ||
                    hub178.DismissPendingHardwareChange("HW278A", nonce1, out stale178))
                {
                    Console.Error.WriteLine("T178.h failed: stale nonce bypassed Approve/Reject/Dismiss after ApprovalNonce was cleared");
                    Environment.Exit(178);
                }
                int on178, off178;
                bool self178;
                List<FleetNodeRecord> matched178;
                int qEmptyGrp = hub178.QueueCommandToTargets("@", "LOCK_FULL", "", "", "T178", false, true, out on178, out off178, out self178, out matched178);
                if (qEmptyGrp != 0)
                {
                    Console.Error.WriteLine("T178.d failed: QueueCommandToTargets('@', groupOnly:true) matched " + qEmptyGrp + " nodes");
                    Environment.Exit(178);
                }
                Dictionary<string, object> hbRes178 = new Dictionary<string, object>();
                hbRes178["deviceId"] = "RS278A"; hbRes178["machineName"] = "PC-RES"; hbRes178["group"] = "HRD";
                hbRes178["version"] = BuildVersion.Short; hbRes178["hwHash"] = "HW_RES_4444";
                FleetAgentClient.SendHeartbeat(url178, key178, hbRes178, out st178, out gp178, out al178, out ps178, out cmds178, out err178);
                hub178.ApproveNode("RS278A", null, out n178);
                FleetNodeRecord sn178;
                bool snSelf178;
                hub178.QueueCommandToSingleNode("RS278A", "LOCK_FULL", "", "", "T178", out sn178, out snSelf178);
                FleetAgentClient.LocalHardwareHash = "HW_RES_4444";
                FleetAgentClient.SendHeartbeat(url178, key178, hbRes178, out st178, out gp178, out al178, out ps178, out cmds178, out err178);
                string issuedId178 = (cmds178 != null && cmds178.Count > 0) ? cmds178[0].CmdId : string.Empty;
                if (string.IsNullOrEmpty(issuedId178) ||
                    FleetAgentClient.SendCommandResult(url178, key178, "RS278A", issuedId178, "SCREENSHOT", "", true, "spoofed cmd name", null, false))
                {
                    Console.Error.WriteLine("T178.e failed: /result accepted mismatched CmdName for issued CmdId");
                    Environment.Exit(178);
                }
            }
            finally
            {
                FleetAgentClient.LocalHardwareHash = string.Empty;
                hub178.Stop();
            }

            // Test 179 (V3-H10, V3-M1, V3-M9): RestoreSystemState deletes .bak, HasWiredEthernetDescendant protects USB-C Ethernet dock parent, HTML entity truncation atomic
            string dir179 = Path.Combine(tempDir, "t179_restore");
            Directory.CreateDirectory(dir179);
            using (UsbEngine eng179 = new UsbEngine(dir179, true))
            {
                string cfg179 = Path.Combine(dir179, "config");
                Directory.CreateDirectory(cfg179);
                string pm179 = Path.Combine(cfg179, "policy_entries.json");
                File.WriteAllText(pm179, "{\"A\":1}");
                File.WriteAllText(pm179 + ".bak", "{\"A\":1}");
                eng179.RestoreSystemStateForTest();
                if (File.Exists(pm179) || File.Exists(pm179 + ".bak"))
                {
                    Console.Error.WriteLine("T179.a failed: RestoreSystemState left policy_entries.json or .bak behind");
                    Environment.Exit(179);
                }
            }
            Dictionary<string, PnpNode> g179 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
            PnpNode par179 = new PnpNode { InstanceId = @"USB\VID_17EF&PID_30A9\DOCKPAR", Service = "usbccgp", ClassName = "USB", FriendlyName = "USB Composite Device", Present = true, IsStarted = true };
            PnpNode eth179 = new PnpNode { InstanceId = @"USB\VID_17EF&PID_30A9&MI_00\ETH01", ParentId = par179.InstanceId, Service = "UsbNcm", ClassName = "Net", FriendlyName = "ASUS USB-C2500 2.5G LAN", Present = true, IsStarted = true };
            par179.ChildrenIds.Add(eth179.InstanceId);
            g179[par179.InstanceId] = par179;
            g179[eth179.InstanceId] = eth179;
            if (!UsbEngine.HasWiredEthernetDescendant(par179.InstanceId, g179))
            {
                Console.Error.WriteLine("T179.b failed: HasWiredEthernetDescendant did not detect wired USB-C 2.5G LAN descendant");
                Environment.Exit(179);
            }
            string san179 = UsbEngine.SanitizeAgentTelegramHtml("<b>" + new string('A', 40) + "&amp;Z</b>", 46);
            if (san179.IndexOf("&am<", StringComparison.Ordinal) >= 0 || san179.IndexOf("&a<", StringComparison.Ordinal) >= 0 || !san179.EndsWith("</b>", StringComparison.Ordinal))
            {
                Console.Error.WriteLine("T179.c failed: HTML entity split across truncation boundary: " + san179);
                Environment.Exit(179);
            }

            // Test 180 (V3-H5, V3-H7): HelperStopEvent ACL grants AuthenticatedUserSid Synchronize ONLY (not Modify); PipeSddl & BuildPipeSecurity deny NetworkSid
            System.Security.AccessControl.EventWaitHandleSecurity evSec180 = SessionHelperRunner.BuildHelperStopEventSecurity();
            System.Security.Principal.SecurityIdentifier authSid180 = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.AuthenticatedUserSid, null);
            bool foundAuthSync180 = false, foundAuthMod180 = false;
            foreach (System.Security.AccessControl.EventWaitHandleAccessRule r180 in evSec180.GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier)))
            {
                if (r180.IdentityReference.Equals(authSid180) && r180.AccessControlType == System.Security.AccessControl.AccessControlType.Allow)
                {
                    if ((r180.EventWaitHandleRights & System.Security.AccessControl.EventWaitHandleRights.Synchronize) != 0) foundAuthSync180 = true;
                    if ((r180.EventWaitHandleRights & System.Security.AccessControl.EventWaitHandleRights.Modify) != 0) foundAuthMod180 = true;
                }
            }
            if (!foundAuthSync180 || foundAuthMod180)
            {
                Console.Error.WriteLine("T180.a failed: HelperStopEvent ACL wrong for AuthenticatedUserSid (sync=" + foundAuthSync180 + ", mod=" + foundAuthMod180 + ")");
                Environment.Exit(180);
            }
            System.Security.Principal.SecurityIdentifier netSid180 = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.NetworkSid, null);
            bool foundNetDeny180 = false;
            foreach (System.IO.Pipes.PipeAccessRule pr180 in SessionTelemetryPipeServer.BuildPipeSecurity().GetAccessRules(true, false, typeof(System.Security.Principal.SecurityIdentifier)))
            {
                if (pr180.IdentityReference.Equals(netSid180) && pr180.AccessControlType == System.Security.AccessControl.AccessControlType.Deny)
                {
                    foundNetDeny180 = true;
                }
            }
            if (SessionTelemetryPipeServer.PipeSddl.IndexOf("(D;;FA;;;NU)", StringComparison.Ordinal) < 0 || !foundNetDeny180)
            {
                Console.Error.WriteLine("T180.b failed: PipeSddl/BuildPipeSecurity missing NetworkSid deny rule");
                Environment.Exit(180);
            }

            // Test 181 (V3-M14): UI device list signatures react to Name, Protected, HardwareId & SerialNumber changes
            DashboardState ds181a = new DashboardState();
            DashboardState ds181b = new DashboardState();
            ConnectedUsbItem cu181a = new ConnectedUsbItem { InstanceId = "USB\\VID_1&PID_2\\S1", Name = "Flash A", ClassName = "DiskDrive", HardwareId = "USB\\VID_1&PID_2", SerialNumber = "SN1", Active = true, Protected = false };
            ConnectedUsbItem cu181b = new ConnectedUsbItem { InstanceId = "USB\\VID_1&PID_2\\S1", Name = "Flash B", ClassName = "DiskDrive", HardwareId = "USB\\VID_1&PID_2", SerialNumber = "SN2", Active = true, Protected = true };
            ds181a.Connected.Add(cu181a);
            ds181b.Connected.Add(cu181b);
            string sLocA = MainWindow.BuildLocalDevListsSignature(ds181a, null, false, false);
            string sLocB = MainWindow.BuildLocalDevListsSignature(ds181b, null, false, false);
            string sCpA = MainWindow.BuildCpDevListsSignature(ds181a.Connected, new ClientPolicyState(), new ClientPolicyState(), "", false, false, null);
            string sCpB = MainWindow.BuildCpDevListsSignature(ds181b.Connected, new ClientPolicyState(), new ClientPolicyState(), "", false, false, null);
            string sStA = MainWindow.BuildStatusConnectedSignature(ds181a.Connected);
            string sStB = MainWindow.BuildStatusConnectedSignature(ds181b.Connected);
            if (string.Equals(sLocA, sLocB, StringComparison.Ordinal) ||
                string.Equals(sCpA, sCpB, StringComparison.Ordinal) ||
                string.Equals(sStA, sStB, StringComparison.Ordinal))
            {
                Console.Error.WriteLine("T181 failed: UI device list signature ignored Name/Protected/SerialNumber change");
                Environment.Exit(181);
            }

            // Test 182 (V3-C1, V3-H8): cfgmgr32 CM_Register_Notification works live without HWND (Session-0 safe eject foundation)
            uint cmCr182;
            if (!UsbFileAuditor.TestCmNotificationSupport(out cmCr182) || cmCr182 != 0)
            {
                Console.Error.WriteLine("T182 failed: CM_Register_Notification returned CR=" + cmCr182);
                Environment.Exit(182);
            }

            // Test 183 (v3.9.5 Opsi 2): Safe v3.9.4 -> v3.9.5 upgrade migration (prefers active ClientPolicy PIN/MK), bidirectional unified sync, & Kebijakan Klien defaults to sub-tab 1
            string dir183 = Path.Combine(tempDir, "t183_unified");
            Directory.CreateDirectory(dir183);
            using (UsbEngine seed183 = new UsbEngine(dir183, true))
            {
                seed183.SaveFleetAndNotifyConfig("Coordinator", "SRV-183", "HQ", 47821, "", "KEY183_UNIFIED_99999", false, false, false, false, false, "", "", "", "", false);
                seed183.SetClientPolicyPinWithRecovery("5678");
                seed183.AddClientPolicyMasterKeyRawForTest("Admin USB 183", "USB\\VID_1830&PID_0001", "SN183MIG", "USB\\VID_1830&PID_0001\\SN183MIG");
            }
            // Simulate legacy v3.9.4 Server where local security.json had PinEnabled=false and no local MasterKeys while client_policy.json had active PIN+MK
            string sec183Path = Path.Combine(dir183, "config", "security.json");
            var jss183 = new System.Web.Script.Serialization.JavaScriptSerializer();
            Dictionary<string, object> raw183 = jss183.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec183Path));
            raw183["PinEnabled"] = false;
            raw183["PinHash"] = "";
            raw183["Salt"] = "";
            raw183["MasterKeyEnabled"] = false;
            raw183["MasterKeys"] = new List<object>();
            raw183.Remove("UnifiedAccessMigrated");
            File.WriteAllText(sec183Path, jss183.Serialize(raw183));
            if (File.Exists(sec183Path + ".bak")) File.Delete(sec183Path + ".bak");

            using (UsbEngine mig183 = new UsbEngine(dir183, true))
            {
                DashboardState ds183 = mig183.GetDashboardData();
                if (!ds183.PinEnabled || !mig183.VerifyStartupPin("5678", 1) || !ds183.MasterKeyEnabled || ds183.MasterKeys.Count != 1 || ds183.MasterKeys[0].Serial != "SN183MIG")
                {
                    Console.Error.WriteLine("T183.a failed: v3.9.4 -> v3.9.5 migration did not preserve active ClientPolicy PIN/MasterKey onto Server");
                    Environment.Exit(183);
                }
                mig183.SavePinWithRecovery("4321");
                string tp183 = mig183.RegenerateLocalTempPin();
                DashboardState ds183b = mig183.GetDashboardData();
                if (!mig183.VerifyClientPolicyPin("4321") || !mig183.VerifyStartupPin("4321", 1) ||
                    ds183b.ServerTempPin != tp183 || ds183b.ClientPolicy.TempPin != tp183)
                {
                    Console.Error.WriteLine("T183.b failed: Server SavePinWithRecovery/RegenerateLocalTempPin did not sync to ClientPolicy");
                    Environment.Exit(183);
                }
                mig183.SetPinEnabled(false);
                DashboardState ds183c = mig183.GetDashboardData();
                if (ds183c.PinEnabled || ds183c.ClientPolicy.PinEnabled)
                {
                    Console.Error.WriteLine("T183.c failed: SetPinEnabled(false) did not disable ClientPolicy PIN");
                    Environment.Exit(183);
                }
            }
            testWin.SwitchFleetRoleForTest("Coordinator");
            testWin.SwitchTabForTest(MainWindow.TabClientPolicy);
            testWin.SwitchClientPolicySubTabForTest(0);
            if (testWin.GetClientPolicySubTabForTest() != 1)
            {
                Console.Error.WriteLine("T183.d failed: Kebijakan Klien sub-tab 0 did not map to 1 (Whitelist & Blacklist)");
                Environment.Exit(183);
            }
            testWin.SwitchFleetRoleForTest("Standalone");

            // Test 184 (V5-C2): ReadModuleStates reports StorageState="Locked" when MasterKey/Storage WL is active & IntendedStorage="Locked", and "Open" during TimedUnlock
            string dir184 = Path.Combine(tempDir, "t184_modstate");
            Directory.CreateDirectory(dir184);
            using (UsbEngine eng184 = new UsbEngine(dir184, true))
            {
                eng184.SeedStorageLockAndWhitelistForTest("Locked", false);
                string sec184Path = Path.Combine(dir184, "config", "security.json");
                var jss184 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d184 = jss184.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec184Path));
                d184["MasterKeyEnabled"] = true;
                d184["MasterKeys"] = new List<object> { new Dictionary<string, object> { { "Name", "MK184" }, { "HardwareId", "USB\\VID_1840&PID_0001" }, { "Serial", "SN184" }, { "InstanceId", "USB\\VID_1840&PID_0001\\SN184" } } };
                d184["TimedUnlockActive"] = false;
                d184["MasterKeyUnlockActive"] = false;
                File.WriteAllText(sec184Path, jss184.Serialize(d184));
                if (File.Exists(sec184Path + ".bak")) File.Delete(sec184Path + ".bak");

                DashboardState ds184a = eng184.GetDashboardData();
                if (!string.Equals(ds184a.StorageState, "Locked", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T184.a failed: StorageState was '" + ds184a.StorageState + "' instead of 'Locked' when MasterKeyEnabled=true");
                    Environment.Exit(184);
                }
                d184["TimedUnlockActive"] = true;
                d184["TimedUnlockUntilTicks"] = DateTime.UtcNow.AddMinutes(15).Ticks.ToString();
                File.WriteAllText(sec184Path, jss184.Serialize(d184));
                if (File.Exists(sec184Path + ".bak")) File.Delete(sec184Path + ".bak");
                DashboardState ds184b = eng184.GetDashboardData();
                if (string.Equals(ds184b.StorageState, "Locked", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T184.b failed: StorageState stayed Locked during active TimedUnlock");
                    Environment.Exit(184);
                }
            }

            // Test 185 (V5-H8, V5-H9): Coordinator->Standalone->Coordinator does not resurrect revoked MK/old PIN, and Coordinator .usblock backup import immediately unifies security.json & client_policy.json
            string dir185a = Path.Combine(tempDir, "t185_role");
            string dir185b = Path.Combine(tempDir, "t185_imp");
            Directory.CreateDirectory(dir185a);
            Directory.CreateDirectory(dir185b);
            string exp185Path = Path.Combine(tempDir, "t185_backup.usblock");
            using (UsbEngine e185 = new UsbEngine(dir185a, true))
            {
                e185.SaveFleetAndNotifyConfig("Coordinator", "SRV-185", "HQ", 47821, "", "KEY185_ROLE_99999", false, false, false, false, false, "", "", "", "", false);
                e185.SetClientPolicyPinWithRecovery("1111");
                e185.AddClientPolicyMasterKeyRawForTest("Old MK 185", "USB\\VID_1850&PID_0001", "SN185OLD", "USB\\VID_1850&PID_0001\\SN185OLD");
                // Transition Coordinator -> Standalone -> edit PIN & clear MasterKey -> back to Coordinator
                e185.SaveFleetAndNotifyConfig("Standalone", "SRV-185", "HQ", 47821, "", "KEY185_ROLE_99999", false, false, false, false, false, "", "", "", "", false);
                e185.SavePinWithRecovery("2222");
                e185.ClearMasterKey();
                e185.SaveFleetAndNotifyConfig("Coordinator", "SRV-185", "HQ", 47821, "", "KEY185_ROLE_99999", false, false, false, false, false, "", "", "", "", false);
                DashboardState ds185 = e185.GetDashboardData();
                if (!e185.VerifyClientPolicyPin("2222") || e185.VerifyClientPolicyPin("1111") || ds185.ClientPolicy.MasterKeys.Count != 0 || ds185.MasterKeys.Count != 0)
                {
                    Console.Error.WriteLine("T185.a failed: Coordinator->Standalone->Coordinator resurrected old PIN or revoked MasterKey");
                    Environment.Exit(185);
                }
                // Export Coordinator backup with PIN 7788 + MK SN185IMP
                e185.SetClientPolicyPinWithRecovery("7788");
                e185.AddClientPolicyMasterKeyRawForTest("Imp MK 185", "USB\\VID_1850&PID_0002", "SN185IMP", "USB\\VID_1850&PID_0002\\SN185IMP");
                e185.ExportConfigFile(exp185Path, "pass185");
            }
            using (UsbEngine e185Imp = new UsbEngine(dir185b, true))
            {
                e185Imp.ImportConfigFile(exp185Path, "pass185");
                DashboardState ds185Imp = e185Imp.GetDashboardData();
                if (!e185Imp.VerifyStartupPin("7788", 1) || !e185Imp.VerifyClientPolicyPin("7788") ||
                    !ds185Imp.MasterKeyEnabled || ds185Imp.MasterKeys.Count != 1 || ds185Imp.MasterKeys[0].Serial != "SN185IMP")
                {
                    Console.Error.WriteLine("T185.b failed: Coordinator .usblock backup import did not immediately unify security.json & client_policy.json");
                    Environment.Exit(185);
                }
            }

            // Test 186 (V5-H11): Exclusive cellular/tethering driver wmbclass named "Ethernet" is blocked, while generic inbox "USB NCM Network Adapter" dock is NOT blocked
            Dictionary<string, PnpNode> g186 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
            PnpNode ltePar186 = new PnpNode { InstanceId = @"USB\VID_2C7C&PID_0125\LTE186", Service = "usbccgp", ClassName = "USB", FriendlyName = "Quectel Composite", Present = true, IsStarted = true };
            PnpNode lteNet186 = new PnpNode { InstanceId = @"USB\VID_2C7C&PID_0125&MI_04\LTEETH186", ParentId = ltePar186.InstanceId, Service = "wmbclass", ClassName = "Net", FriendlyName = "Quectel LTE Ethernet Adapter", Present = true, IsStarted = true };
            PnpNode ncmPar186 = new PnpNode { InstanceId = @"USB\VID_0BDA&PID_8156\DOCK186", Service = "usbccgp", ClassName = "USB", FriendlyName = "USB-C Multiport Hub", Present = true, IsStarted = true };
            PnpNode ncmDock186 = new PnpNode { InstanceId = @"USB\VID_0BDA&PID_8156&MI_00\NCM186", ParentId = ncmPar186.InstanceId, Service = "UsbNcm", ClassName = "Net", FriendlyName = "USB NCM Network Adapter", Present = true, IsStarted = true };
            g186[ltePar186.InstanceId] = ltePar186; g186[lteNet186.InstanceId] = lteNet186;
            g186[ncmPar186.InstanceId] = ncmPar186; g186[ncmDock186.InstanceId] = ncmDock186;
            if (!UsbEngine.IsUsbTetheringNetworkNode(lteNet186, g186) || UsbEngine.IsUsbTetheringNetworkNode(ncmDock186, g186))
            {
                Console.Error.WriteLine("T186 failed: IsUsbTetheringNetworkNode misclassified wmbclass LTE Ethernet or generic USB NCM dock");
                Environment.Exit(186);
            }

            // Test 187 (V5-H2, V5-L1): SessionTelemetryPipeServer recovers immediately from abrupt PipeState.Broken disconnect & fails closed on empty expectedExePath when requireActiveSession=true
            string pipe187a = "DaysprojectTestPipe187a_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            string selfExe187 = System.Reflection.Assembly.GetExecutingAssembly().Location;
            using (SessionTelemetryPipeServer srv187a = new SessionTelemetryPipeServer(pipe187a, selfExe187, false, null))
            {
                srv187a.WaitUntilReady(2000);
                using (System.IO.Pipes.NamedPipeClientStream abruptCli = new System.IO.Pipes.NamedPipeClientStream(".", pipe187a, SessionTelemetryPipeServer.ClientWriteRights, System.IO.Pipes.PipeOptions.None, System.Security.Principal.TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    abruptCli.Connect(1000);
                    // Close immediately with 0 bytes -> triggers PipeState.Broken on server
                }
                bool sent187 = false;
                for (int r187 = 0; r187 < 15; r187++)
                {
                    if (SessionHelperRunner.SendLineToNamedPipe(pipe187a, "IDLE:42")) { sent187 = true; break; }
                    System.Threading.Thread.Sleep(30);
                }
                if (!sent187)
                {
                    Console.Error.WriteLine("T187.a failed: pipe server did not recover immediately after abrupt disconnect");
                    Environment.Exit(187);
                }
                uint idle187 = 0;
                bool got187 = false;
                for (int w187 = 0; w187 < 10; w187++)
                {
                    if (srv187a.TryGetRecentUserIdleSeconds(0, out idle187) && idle187 == 42) { got187 = true; break; }
                    System.Threading.Thread.Sleep(25);
                }
                if (!got187)
                {
                    Console.Error.WriteLine("T187.b failed: expected idle=42 after abrupt client close, got " + idle187);
                    Environment.Exit(187);
                }
            }
            string pipe187b = "DaysprojectTestPipe187b_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            using (SessionTelemetryPipeServer srv187b = new SessionTelemetryPipeServer(pipe187b, string.Empty, true, null))
            {
                System.Threading.Thread.Sleep(80);
                SessionHelperRunner.SendLineToNamedPipe(pipe187b, "IDLE:99");
                System.Threading.Thread.Sleep(80);
                uint dummy187;
                if (srv187b.TryGetRecentUserIdleSeconds(0, out dummy187))
                {
                    Console.Error.WriteLine("T187.c failed: pipe server with requireActiveSession=true and empty expectedExePath failed open");
                    Environment.Exit(187);
                }
            }

            // Test 188 (V5-H4): BadUsbGuard never promotes a blocked BadUSB HID to baseline even after >45s
            using (BadUsbGuard bg188 = new BadUsbGuard(iso, null))
            {
                bool rec188;
                HashSet<string> base188;
                bg188.ProcessTopologySnapshotForTest(new HashSet<string>(new string[] { @"HID\BASE188" }, StringComparer.OrdinalIgnoreCase), 100, out rec188, out base188);
                bg188.ProcessTopologySnapshotForTest(new HashSet<string>(new string[] { @"HID\BASE188", @"HID\BAD188" }, StringComparer.OrdinalIgnoreCase), 1000, out rec188, out base188);
                bg188.MarkPendingAsBlockedForTest();
                bg188.ProcessTopologySnapshotForTest(new HashSet<string>(new string[] { @"HID\BASE188", @"HID\BAD188", @"HID\LEGIT188" }, StringComparer.OrdinalIgnoreCase), 2000, out rec188, out base188);
                bg188.ProcessTopologySnapshotForTest(new HashSet<string>(new string[] { @"HID\BASE188", @"HID\BAD188", @"HID\LEGIT188" }, StringComparer.OrdinalIgnoreCase), 60000, out rec188, out base188);
                if (base188.Contains(@"HID\BAD188") || !base188.Contains(@"HID\LEGIT188"))
                {
                    Console.Error.WriteLine("T188 failed: blocked BadUSB HID was promoted to baseline or legitimate HID was not promoted");
                    Environment.Exit(188);
                }
            }

            // Test 189 (V5-C1, V5-H1): UsbFileAuditor.Dispose prevents post-Dispose handle/watcher resurrection
            using (UsbFileAuditor aud189 = new UsbFileAuditor(iso, false, null))
            {
                aud189.Dispose();
                aud189.SyncMountedUsbDrives();
                if (aud189.ActiveWatcherCountForTest != 0)
                {
                    Console.Error.WriteLine("T189 failed: UsbFileAuditor resurrected watchers/handles after Dispose()");
                    Environment.Exit(189);
                }
            }

            // Test 190 (V6-C1): EnforceActiveLocksPass defers ExecuteSystemPowerAction outside _gate (no self-deadlock on Scheduled Shutdown/Restart)
            string dir190 = Path.Combine(tempDir, "t190_pwr");
            Directory.CreateDirectory(dir190);
            using (UsbEngine e190 = new UsbEngine(dir190, true))
            {
                DateTime now190 = DateTime.Now;
                e190.SavePowerScheduleConfig(true, "Shutdown", "1,2,3,4,5,6,7", now190.ToString("HH:mm"), 30, "Test 190");
                EnforcementResult er190 = e190.EnforceActiveLocksPass();
                if (!er190.PowerScheduleTriggered || er190.PowerScheduleAction != "Shutdown")
                {
                    Console.Error.WriteLine("T190.a failed: PowerSchedule did not trigger");
                    Environment.Exit(190);
                }
                // Must acquire _gate cleanly immediately afterward (proves _gate was released cleanly)
                e190.RecordCleanShutdownAndClearGuardHeartbeat();
            }

            // Test 191 (V6-H1, V6-M2, V6-M6): Multi-key MasterKey revocation relocks immediately & invalidates stale _cachedLiveMode so headless heartbeat reflects 'Full'
            string dir191 = Path.Combine(tempDir, "t191_cache");
            Directory.CreateDirectory(dir191);
            using (UsbEngine e191 = new UsbEngine(dir191, true))
            {
                string sec191 = Path.Combine(dir191, "config", "security.json");
                var jss191 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d191 = jss191.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec191));
                d191["MasterKeyEnabled"] = true;
                d191["MasterKeyUnlockActive"] = true;
                d191["MasterKeyRestoreMode"] = "Full";
                d191["MasterKeys"] = new List<object> {
                    new Dictionary<string, object> { { "Name", "MK191A" }, { "HardwareId", "USB\\VID_1910&PID_0001" }, { "Serial", "SN191A" }, { "InstanceId", "USB\\VID_1910&PID_0001\\SN191A" } },
                    new Dictionary<string, object> { { "Name", "MK191B" }, { "HardwareId", "USB\\VID_1910&PID_0002" }, { "Serial", "SN191B" }, { "InstanceId", "USB\\VID_1910&PID_0002\\SN191B" } }
                };
                File.WriteAllText(sec191, jss191.Serialize(d191));
                if (File.Exists(sec191 + ".bak")) File.Delete(sec191 + ".bak");
                // Prime _cachedLiveMode = "Open" via GetDashboardData()
                e191.GetDashboardData();
                // Remove 1 of 2 MasterKeys while MasterKeyUnlockActive=true -> relocks to Full & invalidates _cachedLiveMode
                e191.RemoveMasterKey("USB\\VID_1910&PID_0001\\SN191A", "USB\\VID_1910&PID_0001", "SN191A");
                string lm191, ll191;
                e191.DeriveLightweightLiveModeForTest(out lm191, out ll191);
                if (!string.Equals(lm191, "Full", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T191 failed: DeriveLightweightLiveMode returned stale '" + lm191 + "' instead of 'Full'");
                    Environment.Exit(191);
                }
            }

            // Test 192 (V6-C2): Standalone EN:/RV: fail closed on empty/stale nonce and cannot revoke Coordinator
            string dir192a = Path.Combine(tempDir, "t192_stand");
            string dir192b = Path.Combine(tempDir, "t192_coord");
            Directory.CreateDirectory(dir192a);
            Directory.CreateDirectory(dir192b);
            using (UsbEngine st192 = new UsbEngine(dir192a, true))
            using (UsbEngine co192 = new UsbEngine(dir192b, true))
            {
                string dev192, nonce192;
                st192.SetStandaloneEnrollmentPendingForTest(out dev192, out nonce192);
                if (!st192.ApproveStandaloneEnrollmentFromCallback(nonce192))
                {
                    Console.Error.WriteLine("T192.a failed: valid nonce approval rejected");
                    Environment.Exit(192);
                }
                if (st192.ApproveStandaloneEnrollmentFromCallback(nonce192) ||
                    st192.ApproveStandaloneEnrollmentFromCallback("") ||
                    st192.RejectOrRevokeStandaloneEnrollment(nonce192, false) ||
                    st192.RejectOrRevokeStandaloneEnrollment("", false))
                {
                    Console.Error.WriteLine("T192.b failed: stale/empty nonce bypassed Standalone EN approval/rejection");
                    Environment.Exit(192);
                }
                co192.SaveFleetAndNotifyConfig("Coordinator", "SRV-192", "HQ", 47821, "", "KEY192_COORD_99999", true, false, false, false, true, "123456:ABCDEF", "999999", "", "", false);
                if (co192.RejectOrRevokeStandaloneEnrollment("", true) ||
                    string.IsNullOrEmpty(co192.GetDashboardData().TelegramBotToken))
                {
                    Console.Error.WriteLine("T192.c failed: Standalone RV:YES wiped Coordinator TelegramBotToken");
                    Environment.Exit(192);
                }
            }

            // Test 193 (V6-H7, V6-H8): Punctuation-only target '@' / ':' NEVER broadcasts fleet-wide, and /unlockPC01 is rejected
            string dir193 = Path.Combine(tempDir, "t193_hub");
            Directory.CreateDirectory(dir193);
            FleetHubServer hub193 = new FleetHubServer(Path.Combine(dir193, "nodes.json"), 49393, "KEY193_SECRET_12345", true, null, null, null);
            hub193.UpsertCoordinatorSelf(new FleetNodeRecord { DeviceId = "SRV193", MachineName = "SRV193", GroupName = "HQ", Status = "Approved", IsCoordinatorSelf = true, LastSeenUnix = FleetCrypto.NowUnix() });
            int on193, off193; bool self193; List<FleetNodeRecord> m193;
            if (hub193.QueueCommandToTargets("@", "UNLOCK_ALL", "", "", "T193", false, false, out on193, out off193, out self193, out m193) != 0 ||
                hub193.QueueCommandToTargets(":", "LOCK_FULL", "", "", "T193", false, false, out on193, out off193, out self193, out m193) != 0 ||
                hub193.QueueUpdateToOutdatedNodes("@", "v9.9.9", false, out on193, out off193) != 0)
            {
                Console.Error.WriteLine("T193.a failed: punctuation-only target '@' or ':' matched nodes when groupOnly=false");
                Environment.Exit(193);
            }
            string cmd193, pay193; int dur193; bool oth193;
            if (UsbEngine.ParseTelegramRemoteCommand("/buka @", "PC193", "DEV193", "PC19", "HRD", "PC-193", out cmd193, out dur193, out pay193, out oth193) ||
                UsbEngine.ParseTelegramRemoteCommand("/unlockPC01", "PC193", "DEV193", "PC19", "HRD", "PC-193", out cmd193, out dur193, out pay193, out oth193))
            {
                Console.Error.WriteLine("T193.b failed: '/buka @' or '/unlockPC01' unexpectedly parsed as valid command");
                Environment.Exit(193);
            }

            // Test 194 (V6-H9, V6-M9): Repeated hw_mismatch does not spam notify after 1st staging, and forceReRequest on Pending preserves active ApprovalNonce
            string dir194 = Path.Combine(tempDir, "t194_hub");
            Directory.CreateDirectory(dir194);
            int notifyCount194 = 0;
            string key194 = "SECRET_T194_KEY_1234567890";
            FleetHubServer hub194 = new FleetHubServer(Path.Combine(dir194, "nodes.json"), 0, key194, true, delegate { System.Threading.Interlocked.Increment(ref notifyCount194); }, null, null);
            hub194.EnforceHardwareHashForModernClients = true;
            string hErr194;
            if (!hub194.Start(out hErr194)) { Console.Error.WriteLine("T194.0 failed: " + hErr194); Environment.Exit(194); }
            int port194 = hub194.BoundPort;
            try
            {
                string u194 = "http://127.0.0.1:" + port194;
                string st194, g194, a194, p194, e194; List<FleetCommandItem> c194;
                Dictionary<string, object> hb194 = new Dictionary<string, object>();
                hb194["deviceId"] = "PND294"; hb194["machineName"] = "PC-194"; hb194["group"] = "HRD"; hb194["version"] = BuildVersion.Short; hb194["hwHash"] = "HW194_A";
                if (!FleetAgentClient.SendHeartbeat(u194, key194, hb194, out st194, out g194, out a194, out p194, out c194, out e194))
                {
                    Console.Error.WriteLine("T194.0b failed: initial heartbeat rejected -> " + e194);
                    Environment.Exit(194);
                }
                FleetNodeRecord nodeInit194 = hub194.FindNodeByTarget("PND294");
                string nonceInit194 = nodeInit194 != null ? nodeInit194.ApprovalNonce : "";
                hb194["requestApproval"] = true;
                FleetAgentClient.SendHeartbeat(u194, key194, hb194, out st194, out g194, out a194, out p194, out c194, out e194);
                FleetNodeRecord nodeAfterRe194 = hub194.FindNodeByTarget("PND294");
                string nonceAfterRe194 = nodeAfterRe194 != null ? nodeAfterRe194.ApprovalNonce : "";
                if (string.IsNullOrEmpty(nonceInit194) || !string.Equals(nonceInit194, nonceAfterRe194, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine("T194.a failed: forceReRequest rotated active ApprovalNonce (" + nonceInit194 + " -> " + nonceAfterRe194 + ")");
                    Environment.Exit(194);
                }
                FleetNodeRecord app194;
                if (!hub194.ApproveNode("PND294", nonceInit194, out app194))
                {
                    Console.Error.WriteLine("T194.a2 failed: ApproveNode rejected valid nonce");
                    Environment.Exit(194);
                }
                System.Threading.Thread.Sleep(60);
                System.Threading.Interlocked.Exchange(ref notifyCount194, 0);
                hb194["requestApproval"] = false;
                hb194["hwHash"] = "HW194_SWAP";
                FleetAgentClient.SendHeartbeat(u194, key194, hb194, out st194, out g194, out a194, out p194, out c194, out e194);
                for (int w194 = 0; w194 < 25 && System.Threading.Interlocked.CompareExchange(ref notifyCount194, 0, 0) < 1; w194++)
                {
                    System.Threading.Thread.Sleep(20);
                }
                int countAfterFirst = System.Threading.Interlocked.CompareExchange(ref notifyCount194, 0, 0);
                // Clear 60s throttle explicitly so we directly prove repeated hw_mismatch never re-emits notify (shouldNotifyHw == false)
                hub194.ClearApprovalNotifyCooldownForTest();
                FleetAgentClient.SendHeartbeat(u194, key194, hb194, out st194, out g194, out a194, out p194, out c194, out e194);
                System.Threading.Thread.Sleep(80);
                int countAfterSecond = System.Threading.Interlocked.CompareExchange(ref notifyCount194, 0, 0);
                if (countAfterFirst != 1 || countAfterSecond != 1)
                {
                    Console.Error.WriteLine("T194.b failed: hw_mismatch notify count unexpected (" + countAfterFirst + " -> " + countAfterSecond + ")");
                    Environment.Exit(194);
                }
            }
            finally { hub194.Stop(); }

            // Test 195 (V6-M3, V6-M4): Agent import preserves WifiBtLocked & active TimedUnlock; StartTimedUnlock during MasterKeyUnlockActive preserves Full restore mode
            string dir195 = Path.Combine(tempDir, "t195_mode");
            Directory.CreateDirectory(dir195);
            using (UsbEngine e195 = new UsbEngine(dir195, true))
            {
                e195.SavePin("5566");
                e195.SaveFleetAndNotifyConfig("Agent", "PC-195", "HRD", 47821, "http://192.168.0.225:47821", "KEY_T195_1234567890", true, false, false, false, true, "", "", "", "", false);
                string sec195 = Path.Combine(dir195, "config", "security.json");
                var jss195 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d195 = jss195.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec195));
                d195["CurrentMode"] = "Open";
                d195["WifiBtLocked"] = true;
                d195["TimedUnlockActive"] = true;
                d195["TimedRestoreMode"] = "Full";
                d195["TimedUnlockUntilTicks"] = DateTime.UtcNow.AddMinutes(10).Ticks.ToString();
                File.WriteAllText(sec195, jss195.Serialize(d195));
                if (File.Exists(sec195 + ".bak")) File.Delete(sec195 + ".bak");

                string b195 = Path.Combine(tempDir, "t195.usblock");
                string raw195 = "{\"Format\":\"DaysprojectUSBLock_v3\",\"Security\":{\"FleetRole\":\"Agent\",\"FleetHubUrl\":\"http://192.168.0.225:47821\",\"FleetSecretKey\":\"KEY_T195_1234567890\",\"WifiBtLocked\":false,\"CurrentMode\":\"Open\",\"AgentBundlePreserveMode\":true},\"Whitelist\":[],\"Blacklist\":[]}";
                File.WriteAllText(b195, UsbEngine.EncryptBundleJsonForTest(raw195), System.Text.Encoding.ASCII);
                e195.ImportConfigFile(b195, "");
                Dictionary<string, object> after195 = jss195.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec195));
                if (!Convert.ToBoolean(after195["WifiBtLocked"]) || !Convert.ToBoolean(after195["TimedUnlockActive"]) ||
                    !string.Equals(Convert.ToString(after195["TimedRestoreMode"]), "Full", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T195.a failed: Agent import lost WifiBtLocked or active TimedUnlockActive");
                    Environment.Exit(195);
                }

                // V6-M4: ResolveTimedUnlockRestoreFromConfig while MasterKeyUnlockActive=true preserves Full & Custom snapshot instead of downgrading to Safe
                Dictionary<string, object> cfg195b = new Dictionary<string, object>();
                cfg195b["TimedUnlockActive"] = false;
                cfg195b["MasterKeyUnlockActive"] = true;
                cfg195b["MasterKeyRestoreMode"] = "Full";
                cfg195b["MasterKeyCustomSnapshot"] = new Dictionary<string, object> { { "Storage", "Locked" }, { "PortNew", "Locked" } };
                string resolved195b;
                UsbEngine.ResolveTimedUnlockRestoreFromConfig(cfg195b, "Open", "Open", "Open", "Open", "Open", "Open", "Open", out resolved195b);
                if (!string.Equals(resolved195b, "Full", StringComparison.OrdinalIgnoreCase) ||
                    !cfg195b.ContainsKey("TimedCustomSnapshot"))
                {
                    Console.Error.WriteLine("T195.b failed: StartTimedUnlock during MasterKeyUnlockActive downgraded Full to " + resolved195b);
                    Environment.Exit(195);
                }
            }

            // Test 196 (V6-M4, V6-M7, V13-L8): HasOtherActiveInteractiveSession matches active session probe & ApplyHubSharedPolicyPayload does not abort active TimedUnlock
            uint act196 = NativeWin32.FindActiveInteractiveSessionId();
            bool other196 = NativeWin32.HasOtherActiveInteractiveSession(999999U);
            if (act196 != 0 && act196 != 0xFFFFFFFF && !other196)
            {
                Console.Error.WriteLine("T196.a failed: HasOtherActiveInteractiveSession(999999) returned false despite active session " + act196);
                Environment.Exit(196);
            }
            string dir196s = Path.Combine(tempDir, "t196_srv");
            string dir196c = Path.Combine(tempDir, "t196_cli");
            Directory.CreateDirectory(dir196s); Directory.CreateDirectory(dir196c);
            using (UsbEngine s196 = new UsbEngine(dir196s, true))
            using (UsbEngine c196 = new UsbEngine(dir196c, true))
            {
                string k196 = "KEY196_POLICY_99999";
                s196.SaveFleetAndNotifyConfig("Coordinator", "SRV196", "HQ", 47821, "", k196, false, false, false, false, false, "", "", "", "", false);
                c196.SaveFleetAndNotifyConfig("Agent", "CLI196", "HQ", 47821, "http://127.0.0.1:47821", k196, false, false, false, false, false, "", "", "", "", false);
                string sec196 = Path.Combine(dir196c, "config", "security.json");
                var jss196 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d196 = jss196.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec196));
                d196["CurrentMode"] = "Open";
                d196["TimedUnlockActive"] = true;
                d196["TimedUnlockUntilTicks"] = DateTime.UtcNow.AddMinutes(10).Ticks.ToString();
                d196["MasterKeyUnlockActive"] = true;
                d196["MasterKeyEnabled"] = true;
                d196["MasterKeyRestoreMode"] = "Full";
                File.WriteAllText(sec196, jss196.Serialize(d196));
                if (File.Exists(sec196 + ".bak")) File.Delete(sec196 + ".bak");
                string h196, enc196; bool app196;
                s196.BuildHubSharedPolicySnapshot(k196, out h196, out enc196);
                c196.ApplyHubSharedPolicyPayload(k196, h196, enc196, out app196);
                Dictionary<string, object> after196 = jss196.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec196));
                if (!string.Equals(Convert.ToString(after196["CurrentMode"]), "Open", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T196 failed: ApplyHubSharedPolicyPayload aborted active TimedUnlock when MasterKey changed");
                    Environment.Exit(196);
                }
            }

            // Test 197 (V7-M1, V7-M2): Dismissed hardware change sticks (no re-stage/notify loop) & card stores the NEW machine identity
            string dir197 = Path.Combine(tempDir, "t197_hub");
            Directory.CreateDirectory(dir197);
            int notify197 = 0;
            string key197 = "SECRET_T197_KEY_1234567890";
            FleetHubServer hub197 = new FleetHubServer(Path.Combine(dir197, "nodes.json"), 0, key197, true, delegate { System.Threading.Interlocked.Increment(ref notify197); }, null, null);
            hub197.EnforceHardwareHashForModernClients = true;
            string hErr197;
            if (!hub197.Start(out hErr197)) { Console.Error.WriteLine("T197.0 failed: " + hErr197); Environment.Exit(197); }
            int port197 = hub197.BoundPort;
            try
            {
                string u197 = "http://127.0.0.1:" + port197;
                string st197, g197, a197, p197, e197; List<FleetCommandItem> c197;
                Dictionary<string, object> hb197 = new Dictionary<string, object>();
                hb197["deviceId"] = "DSM297"; hb197["machineName"] = "PC-ASLI"; hb197["group"] = "HRD"; hb197["version"] = BuildVersion.Short; hb197["hwHash"] = "HW197_A";
                FleetAgentClient.SendHeartbeat(u197, key197, hb197, out st197, out g197, out a197, out p197, out c197, out e197);
                FleetNodeRecord n197 = hub197.FindNodeByTarget("DSM297");
                FleetNodeRecord ap197;
                if (n197 == null || !hub197.ApproveNode("DSM297", n197.ApprovalNonce, out ap197))
                {
                    Console.Error.WriteLine("T197.0b failed: initial approval failed");
                    Environment.Exit(197);
                }
                hb197["hwHash"] = "HW197_CLONE"; hb197["machineName"] = "PC-PENIRU";
                FleetAgentClient.SendHeartbeat(u197, key197, hb197, out st197, out g197, out a197, out p197, out c197, out e197);
                FleetNodeRecord stg197 = hub197.FindNodeByTarget("DSM297");
                if (stg197 == null || stg197.PendingHardwareHash != "HW197_CLONE" || stg197.PendingMachineName != "PC-PENIRU" ||
                    stg197.PendingIpAddress != "127.0.0.1" || stg197.MachineName != "PC-ASLI")
                {
                    Console.Error.WriteLine("T197.a failed: pending hardware identity not staged for approval card");
                    Environment.Exit(197);
                }
                FleetNodeRecord kept197;
                if (!hub197.DismissPendingHardwareChange("DSM297", stg197.ApprovalNonce, out kept197))
                {
                    Console.Error.WriteLine("T197.b failed: dismiss rejected");
                    Environment.Exit(197);
                }
                System.Threading.Thread.Sleep(80);
                hub197.ClearApprovalNotifyCooldownForTest();
                int before197 = System.Threading.Interlocked.CompareExchange(ref notify197, 0, 0);
                FleetAgentClient.SendHeartbeat(u197, key197, hb197, out st197, out g197, out a197, out p197, out c197, out e197);
                System.Threading.Thread.Sleep(80);
                FleetNodeRecord aft197 = hub197.FindNodeByTarget("DSM297");
                if (aft197 == null || !string.IsNullOrEmpty(aft197.PendingHardwareHash) ||
                    System.Threading.Interlocked.CompareExchange(ref notify197, 0, 0) != before197)
                {
                    Console.Error.WriteLine("T197.c failed: dismissed hardware was re-staged / re-notified");
                    Environment.Exit(197);
                }
                hb197["requestApproval"] = true;
                FleetAgentClient.SendHeartbeat(u197, key197, hb197, out st197, out g197, out a197, out p197, out c197, out e197);
                FleetNodeRecord re197 = hub197.FindNodeByTarget("DSM297");
                if (re197 == null || re197.PendingHardwareHash != "HW197_CLONE")
                {
                    Console.Error.WriteLine("T197.d failed: explicit re-request could not re-stage dismissed hardware");
                    Environment.Exit(197);
                }
            }
            finally { hub197.Stop(); }

            // Test 198 (V7-M3): Name target prefers Approved + most recently seen record over stale duplicate / revoked record
            string dir198 = Path.Combine(tempDir, "t198_hub");
            Directory.CreateDirectory(dir198);
            long now198 = FleetCrypto.NowUnix();
            File.WriteAllText(Path.Combine(dir198, "nodes.json"),
                "[{\"DeviceId\":\"STL298\",\"MachineName\":\"KASIR-01\",\"Status\":\"Approved\",\"LastSeenUnix\":" + (now198 - 864000L) + "}," +
                "{\"DeviceId\":\"RVK298\",\"MachineName\":\"KASIR-01\",\"Status\":\"Revoked\",\"LastSeenUnix\":" + now198 + "}," +
                "{\"DeviceId\":\"LVE298\",\"MachineName\":\"KASIR-01\",\"Status\":\"Approved\",\"LastSeenUnix\":" + (now198 - 5L) + "}]");
            FleetHubServer hub198 = new FleetHubServer(Path.Combine(dir198, "nodes.json"), 49398, "KEY198_SECRET_12345", true, null, null, null);
            FleetNodeRecord f198 = hub198.FindNodeByTarget("KASIR-01");
            if (f198 == null || f198.DeviceId != "LVE298")
            {
                Console.Error.WriteLine("T198 failed: name target resolved to " + (f198 == null ? "null" : f198.DeviceId) + " instead of live LVE298");
                Environment.Exit(198);
            }

            // Test 199 (V7-M4, V7-M5, V9-H12): Corrupted nodes.json is quarantined & recovered from .bak on Start() post-bind instead of being wiped
            string dir199 = Path.Combine(tempDir, "t199_hub");
            Directory.CreateDirectory(dir199);
            string reg199 = Path.Combine(dir199, "nodes.json");
            File.WriteAllText(reg199, "[{\"DeviceId\":\"TRU");
            File.WriteAllText(reg199 + ".bak", "[{\"DeviceId\":\"BAK299\",\"MachineName\":\"PC-BAK\",\"Status\":\"Approved\"}]");
            using (FleetHubServer hub199 = new FleetHubServer(reg199, 0, "KEY199_SECRET_12345", true, null, null, null))
            {
                string e199;
                if (!hub199.Start(out e199) || hub199.FindNodeByTarget("BAK299") == null || Directory.GetFiles(dir199, "nodes.json.corrupt-*").Length < 1 || !File.Exists(reg199))
                {
                    Console.Error.WriteLine("T199.a failed: corrupted registry not recovered from .bak");
                    Environment.Exit(199);
                }
                hub199.Stop();
            }
            FleetHubServer hub199b = new FleetHubServer(reg199, 0, "KEY199_SECRET_12345", true, null, null, null);
            if (hub199b.FindNodeByTarget("BAK299") == null)
            {
                Console.Error.WriteLine("T199.b failed: recovered registry was not persisted cleanly");
                Environment.Exit(199);
            }

            // Test 200 (V7-M6): '/pesan @LAB' or '/pesan PC01:' without text never broadcasts the target token
            string cmd200, pay200; int dur200; bool oth200;
            if (UsbEngine.ParseTelegramRemoteCommand("/pesan @LAB", "PC200", "DEV200", "PC20", "HRD", "PC-200", out cmd200, out dur200, out pay200, out oth200) ||
                UsbEngine.ParseTelegramRemoteCommand("/pesan PC01:", "PC200", "DEV200", "PC20", "HRD", "PC-200", out cmd200, out dur200, out pay200, out oth200))
            {
                Console.Error.WriteLine("T200.a failed: target-only /pesan parsed as broadcast");
                Environment.Exit(200);
            }
            if (!UsbEngine.ParseTelegramRemoteCommand("/pesan Halo semua", "PC200", "DEV200", "PC20", "HRD", "PC-200", out cmd200, out dur200, out pay200, out oth200) ||
                cmd200 != "SCREEN_MSG" || pay200 != "Halo semua")
            {
                Console.Error.WriteLine("T200.b failed: normal /pesan broadcast broken");
                Environment.Exit(200);
            }

            // Test 201 (V7-H1): After Uninstall flag, guard passes/presets/idle-lock never re-apply locks or power schedule
            string dir201 = Path.Combine(tempDir, "t201_uninst");
            Directory.CreateDirectory(dir201);
            using (UsbEngine e201 = new UsbEngine(dir201, true))
            {
                DateTime now201 = DateTime.Now;
                int dow201 = now201.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)now201.DayOfWeek;
                e201.SavePowerScheduleConfig(true, "Shutdown", dow201.ToString(), now201.ToString("HH:mm"), 30, "Test 201");
                e201.MarkUninstalledForTest();
                EnforcementResult er201 = e201.EnforceActiveLocksPass();
                if (er201.PowerScheduleTriggered)
                {
                    Console.Error.WriteLine("T201.a failed: EnforceActiveLocksPass still ran after uninstall");
                    Environment.Exit(201);
                }
                bool threw201 = false;
                try { e201.ApplyPreset("Full"); }
                catch (InvalidOperationException ex201) { threw201 = ex201.Message.Contains("dicopot"); }
                if (!threw201 || e201.TriggerAutoIdleOrSessionLock("T201"))
                {
                    Console.Error.WriteLine("T201.b failed: ApplyPreset/idle-lock not blocked after uninstall");
                    Environment.Exit(201);
                }
            }

            // Test 202 (V7-M8): Per-session GUI beacon reports no GUI for a foreign/nonexistent session
            if (GuiPresenceBeacon.IsGuiActiveInSession(999999U) || GuiPresenceBeacon.IsGuiActiveInSession(0xFFFFFFFFU))
            {
                Console.Error.WriteLine("T202 failed: per-session GUI beacon false positive");
                Environment.Exit(202);
            }

            // Test 203 (V8-H1): GUI beacon trusted only when owned by Administrators/LocalSystem (standard-user squat ignored)
            string g203 = Guid.NewGuid().ToString("N").Substring(0, 10);
            using (EventWaitHandle ev203a = GuiPresenceBeacon.CreateNamedEvent("Global\\USBLockT203A_" + g203, true, System.Threading.EventResetMode.ManualReset))
            {
                System.Security.AccessControl.EventWaitHandleSecurity sec203 = new System.Security.AccessControl.EventWaitHandleSecurity();
                System.Security.Principal.SecurityIdentifier me203 = System.Security.Principal.WindowsIdentity.GetCurrent().User;
                sec203.AddAccessRule(new System.Security.AccessControl.EventWaitHandleAccessRule(me203, System.Security.AccessControl.EventWaitHandleRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                sec203.AddAccessRule(new System.Security.AccessControl.EventWaitHandleAccessRule(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null), System.Security.AccessControl.EventWaitHandleRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                sec203.SetOwner(me203);
                bool cr203;
                using (EventWaitHandle ev203b = new EventWaitHandle(true, System.Threading.EventResetMode.ManualReset, "Global\\USBLockT203B_" + g203, out cr203, sec203))
                {
                    bool ownerIsAdmin203 = me203.IsWellKnown(System.Security.Principal.WellKnownSidType.LocalSystemSid);
                    bool elev203 = new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                    if ((elev203 && (ev203a == null || !GuiPresenceBeacon.IsTrustedBeaconSignaled("Global\\USBLockT203A_" + g203))) ||
                        (!ownerIsAdmin203 && GuiPresenceBeacon.IsTrustedBeaconSignaled("Global\\USBLockT203B_" + g203)) ||
                        GuiPresenceBeacon.IsTrustedBeaconSignaled("Global\\USBLockT203C_" + g203))
                    {
                        Console.Error.WriteLine("T203 failed: beacon owner trust check incorrect");
                        Environment.Exit(203);
                    }
                }
            }

            // Test 204 (V8-M5) & Test 205 (V8-M4): no-op re-approve keeps DismissedHardwareHash; ambiguous names detected (revoked ignored)
            string dir204 = Path.Combine(tempDir, "t204_hub");
            Directory.CreateDirectory(dir204);
            long now204 = FleetCrypto.NowUnix();
            File.WriteAllText(Path.Combine(dir204, "nodes.json"),
                "[{\"DeviceId\":\"APV294\",\"MachineName\":\"PC-DSM\",\"Status\":\"Approved\",\"HardwareHash\":\"HWA\",\"DismissedHardwareHash\":\"HWX\",\"LastSeenUnix\":" + now204 + "}," +
                "{\"DeviceId\":\"STL295\",\"MachineName\":\"LAB-01\",\"Status\":\"Approved\",\"LastSeenUnix\":" + (now204 - 86400L) + "}," +
                "{\"DeviceId\":\"NEW295\",\"MachineName\":\"LAB-01\",\"Status\":\"Pending\",\"LastSeenUnix\":" + now204 + "}," +
                "{\"DeviceId\":\"RVK295\",\"MachineName\":\"LAB-02\",\"Status\":\"Revoked\",\"LastSeenUnix\":" + now204 + "}," +
                "{\"DeviceId\":\"LVE295\",\"MachineName\":\"LAB-02\",\"Status\":\"Approved\",\"LastSeenUnix\":" + now204 + "}]");
            FleetHubServer hub204 = new FleetHubServer(Path.Combine(dir204, "nodes.json"), 49404, "KEY204_SECRET_12345", true, null, null, null);
            FleetNodeRecord ap204;
            hub204.ApproveNode("APV294", "", out ap204);
            FleetNodeRecord chk204 = hub204.FindNodeByTarget("APV294");
            if (chk204 == null || chk204.DismissedHardwareHash != "HWX")
            {
                Console.Error.WriteLine("T204 failed: no-op ApproveNode cleared DismissedHardwareHash");
                Environment.Exit(204);
            }
            if (hub204.FindAmbiguousNameMatches("LAB-01").Count != 2 ||
                hub204.FindAmbiguousNameMatches("LAB-02").Count != 0 ||
                hub204.FindAmbiguousNameMatches("STL295").Count != 0)
            {
                Console.Error.WriteLine("T205 failed: ambiguous name detection incorrect");
                Environment.Exit(205);
            }

            // Test 206 (V8-M7): A temporarily locked (healthy) registry is never quarantined/overwritten; unstarted hub Stop() never writes
            string dir206 = Path.Combine(tempDir, "t206_hub");
            Directory.CreateDirectory(dir206);
            string reg206 = Path.Combine(dir206, "nodes.json");
            File.WriteAllText(reg206, "[{\"DeviceId\":\"LCK296\",\"MachineName\":\"PC-LCK\",\"Status\":\"Approved\"}]");
            FleetHubServer hub206;
            using (FileStream lock206 = new FileStream(reg206, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                hub206 = new FleetHubServer(reg206, 49406, "KEY206_SECRET_12345", true, null, null, null);
            }
            hub206.Stop();
            string after206 = File.ReadAllText(reg206);
            if (Directory.GetFiles(dir206, "nodes.json.corrupt-*").Length != 0 || !after206.Contains("LCK296"))
            {
                Console.Error.WriteLine("T206 failed: locked registry was quarantined or overwritten");
                Environment.Exit(206);
            }

            // Test 207 (V8-M6): Hub flags staged hw_mismatch (hwStaged) and leaves a conflicting 2nd hash unflagged
            string dir207 = Path.Combine(tempDir, "t207_hub");
            Directory.CreateDirectory(dir207);
            string key207 = "SECRET_T207_KEY_1234567890";
            FleetHubServer hub207 = new FleetHubServer(Path.Combine(dir207, "nodes.json"), 0, key207, true, null, null, null);
            hub207.EnforceHardwareHashForModernClients = true;
            string hErr207;
            if (!hub207.Start(out hErr207)) { Console.Error.WriteLine("T207.0 failed: " + hErr207); Environment.Exit(207); }
            int port207 = hub207.BoundPort;
            try
            {
                string u207 = "http://127.0.0.1:" + port207;
                string st207, g207, a207, p207, e207; List<FleetCommandItem> c207;
                Dictionary<string, object> hb207 = new Dictionary<string, object>();
                hb207["deviceId"] = "HWS297"; hb207["machineName"] = "PC-207"; hb207["group"] = "HRD"; hb207["version"] = BuildVersion.Short; hb207["hwHash"] = "HW207_A";
                FleetAgentClient.SendHeartbeat(u207, key207, hb207, out st207, out g207, out a207, out p207, out c207, out e207);
                FleetNodeRecord n207 = hub207.FindNodeByTarget("HWS297");
                FleetNodeRecord ap207;
                hub207.ApproveNode("HWS297", n207 != null ? n207.ApprovalNonce : "", out ap207);
                hb207["hwHash"] = "HW207_B";
                FleetAgentClient.SendHeartbeat(u207, key207, hb207, out st207, out g207, out a207, out p207, out c207, out e207);
                string staged207 = e207;
                hb207["hwHash"] = "HW207_C";
                FleetAgentClient.SendHeartbeat(u207, key207, hb207, out st207, out g207, out a207, out p207, out c207, out e207);
                if (staged207 != "hw_mismatch:staged" || e207 != "hw_mismatch")
                {
                    Console.Error.WriteLine("T207 failed: hwStaged flag incorrect (" + staged207 + " / " + e207 + ")");
                    Environment.Exit(207);
                }
            }
            finally { hub207.Stop(); }

            // Test 208: ClientDefaultMode policy applies on first sync & mode change, respects Schedule/TimedUnlock, and does not override manual mode on unrelated policy edits
            string dir208s = Path.Combine(tempDir, "t208_srv");
            string dir208c = Path.Combine(tempDir, "t208_cli");
            Directory.CreateDirectory(dir208s); Directory.CreateDirectory(dir208c);
            using (UsbEngine s208 = new UsbEngine(dir208s, true))
            using (UsbEngine c208 = new UsbEngine(dir208c, true))
            {
                string k208 = "KEY208_DEFMODE_9999";
                s208.SaveFleetAndNotifyConfig("Coordinator", "SRV208", "HQ", 47821, "", k208, false, false, false, false, false, "", "", "", "", false);
                c208.SaveFleetAndNotifyConfig("Agent", "CLI208", "HQ", 47821, "http://127.0.0.1:47821", k208, false, false, false, false, false, "", "", "", "", false);
                s208.SaveClientPolicyDefaultMode("Full");
                string h208, e208; bool app208;
                s208.BuildHubSharedPolicySnapshot(k208, out h208, out e208);
                c208.ApplyHubSharedPolicyPayload(k208, h208, e208, out app208);
                string sec208 = Path.Combine(dir208c, "config", "security.json");
                var jss208 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d208a = jss208.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec208));
                if (!app208 || !string.Equals(Convert.ToString(d208a["CurrentMode"]), "Full", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T208.a failed: first sync did not apply ClientDefaultMode=Full");
                    Environment.Exit(208);
                }
                // Simulate manual override to Open, then change an UNRELATED policy flag (FileAuditEnabled) -> manual Open must NOT be clobbered
                d208a["CurrentMode"] = "Open";
                File.WriteAllText(sec208, jss208.Serialize(d208a));
                if (File.Exists(sec208 + ".bak")) File.Delete(sec208 + ".bak");
                s208.SetClientPolicyBoolFlag("FileAuditEnabled", false, "Audit File");
                s208.BuildHubSharedPolicySnapshot(k208, out h208, out e208);
                c208.ApplyHubSharedPolicyPayload(k208, h208, e208, out app208);
                Dictionary<string, object> d208b = jss208.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec208));
                if (!string.Equals(Convert.ToString(d208b["CurrentMode"]), "Open", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T208.b failed: unrelated policy edit clobbered manual Open mode");
                    Environment.Exit(208);
                }
                // Explicit change of ClientDefaultMode (Full -> ReadOnly) MUST apply immediately
                s208.SaveClientPolicyDefaultMode("ReadOnly");
                s208.BuildHubSharedPolicySnapshot(k208, out h208, out e208);
                c208.ApplyHubSharedPolicyPayload(k208, h208, e208, out app208);
                Dictionary<string, object> d208c = jss208.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec208));
                if (!string.Equals(Convert.ToString(d208c["CurrentMode"]), "ReadOnly", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T208.c failed: changing ClientDefaultMode to ReadOnly did not apply");
                    Environment.Exit(208);
                }
                // Active TimedUnlock must NOT be aborted when ClientDefaultMode changes
                d208c["CurrentMode"] = "Open";
                d208c["TimedUnlockActive"] = true;
                d208c["TimedUnlockUntilTicks"] = DateTime.UtcNow.AddMinutes(10).Ticks.ToString();
                File.WriteAllText(sec208, jss208.Serialize(d208c));
                if (File.Exists(sec208 + ".bak")) File.Delete(sec208 + ".bak");
                s208.SaveClientPolicyDefaultMode("Safe");
                s208.BuildHubSharedPolicySnapshot(k208, out h208, out e208);
                c208.ApplyHubSharedPolicyPayload(k208, h208, e208, out app208);
                Dictionary<string, object> d208d = jss208.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec208));
                if (!string.Equals(Convert.ToString(d208d["CurrentMode"]), "Open", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T208.d failed: ClientDefaultMode change aborted active TimedUnlock");
                    Environment.Exit(208);
                }
                // Custom per-device combination (SaveClientPolicyDefaultModule -> Custom) applies exact 6 modules on Client
                d208d["TimedUnlockActive"] = false;
                d208d["TimedUnlockUntilTicks"] = "0";
                File.WriteAllText(sec208, jss208.Serialize(d208d));
                if (File.Exists(sec208 + ".bak")) File.Delete(sec208 + ".bak");
                s208.SaveClientPolicyDefaultMode("Open");
                s208.SaveClientPolicyDefaultModule("", "Storage", "Locked", false);
                s208.SaveClientPolicyDefaultModule("", "PortNew", "Locked", false);
                s208.BuildHubSharedPolicySnapshot(k208, out h208, out e208);
                c208.ApplyHubSharedPolicyPayload(k208, h208, e208, out app208);
                Dictionary<string, object> d208e = jss208.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec208));
                if (!string.Equals(Convert.ToString(d208e["CurrentMode"]), "Custom", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(Convert.ToString(d208e["IntendedStorage"]), "Locked", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(Convert.ToString(d208e["IntendedPortNew"]), "Locked", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(Convert.ToString(d208e["IntendedMtp"]), "Open", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T208.e failed: Custom 6-module ClientDefaultMode did not apply exact per-device states");
                    Environment.Exit(208);
                }
            }

            // Test 209 (E2E Live Hub): Full lifecycle of Kontrol Akses policy (Default + Custom Group) + New PC Join + Aksi Massal + Zero Conflict
            string dir209s = Path.Combine(tempDir, "t209_srv");
            string dir209c1 = Path.Combine(tempDir, "t209_c1");
            string dir209c2 = Path.Combine(tempDir, "t209_c2");
            Directory.CreateDirectory(dir209s); Directory.CreateDirectory(dir209c1); Directory.CreateDirectory(dir209c2);
            int port209;
            string key209 = "KEY209_E2E_ACCESS_999999";
            using (UsbEngine srv209 = new UsbEngine(dir209s, true))
            using (UsbEngine c1_209 = new UsbEngine(dir209c1, true))
            using (UsbEngine c2_209 = new UsbEngine(dir209c2, true))
            {
                srv209.SaveFleetAndNotifyConfig("Coordinator", "SRV-209", "HQ", 47821, "", key209, false, false, false, false, false, "", "", "", "", false);

                // 1) Configure Kebijakan Klien -> Kontrol Akses: Default = Full (Mode Ketat), Custom Group PRINT = Storage ReadOnly + Mtp Locked (Custom)
                srv209.SaveClientPolicyDefaultMode("Full");
                srv209.EnableGroupClientPolicy("PRINT");
                srv209.SaveClientPolicyDefaultMode("PRINT", "Open", false);
                srv209.SaveClientPolicyDefaultModule("PRINT", "Storage", "ReadOnly", false);
                srv209.SaveClientPolicyDefaultModule("PRINT", "Mtp", "Locked", false);

                string hErr209;
                if (!srv209.StartFleetHubForTest(Path.Combine(dir209s, "reg209.json"), key209, out port209, out hErr209))
                {
                    Console.Error.WriteLine("T209.0 failed: hub start -> " + hErr209);
                    Environment.Exit(209);
                }
                string url209 = "http://127.0.0.1:" + port209;
                c1_209.SaveFleetAndNotifyConfig("Agent", "PC-HRD-NEW", "HRD", 47821, url209, key209, false, false, false, false, false, "", "", "", "", false);
                c2_209.SaveFleetAndNotifyConfig("Agent", "PC-PRT-NEW", "PRINT", 47821, url209, key209, false, false, false, false, false, "", "", "", "", false);
                try
                {
                    string id1 = c1_209.GetDashboardData().DeviceUniqueId;
                    string id2 = c2_209.GetDashboardData().DeviceUniqueId;
                    string hw1 = c1_209.ComputeLocalHardwareFingerprint();
                    string hw2 = c2_209.ComputeLocalHardwareFingerprint();
                    var jss209 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    string sec1 = Path.Combine(dir209c1, "config", "security.json");
                    string sec2 = Path.Combine(dir209c2, "config", "security.json");

                    // 2) Brand-new PCs join -> Pending -> Approved -> Auto-sync policy from Server!
                    Dictionary<string, object> hb1 = new Dictionary<string, object> {
                        { "deviceId", id1 }, { "hwHash", hw1 }, { "machineName", "PC-HRD-NEW" }, { "group", "HRD" }, { "version", BuildVersion.Short }, { "liveMode", "Open" }
                    };
                    Dictionary<string, object> hb2 = new Dictionary<string, object> {
                        { "deviceId", id2 }, { "hwHash", hw2 }, { "machineName", "PC-PRT-NEW" }, { "group", "PRINT" }, { "version", BuildVersion.Short }, { "liveMode", "Open" }
                    };
                    string st1, g1, a1, ph1, er1, st2, g2, a2, ph2, er2; List<FleetCommandItem> cm1, cm2;
                    FleetAgentClient.SendHeartbeat(url209, key209, hb1, out st1, out g1, out a1, out ph1, out cm1, out er1);
                    FleetAgentClient.SendHeartbeat(url209, key209, hb2, out st2, out g2, out a2, out ph2, out cm2, out er2);
                    if (st1 != "Pending" || !string.IsNullOrEmpty(ph1) || st2 != "Pending" || !string.IsNullOrEmpty(ph2))
                    {
                        Console.Error.WriteLine("T209.1 failed: pending nodes unexpectedly received policyHash");
                        Environment.Exit(209);
                    }

                    string appMsg209;
                    if (!srv209.ApproveFleetNodeFromDesktop(id1, out appMsg209) || !srv209.ApproveFleetNodeFromDesktop(id2, out appMsg209))
                    {
                        Console.Error.WriteLine("T209.2 failed: approve failed");
                        Environment.Exit(209);
                    }

                    FleetAgentClient.SendHeartbeat(url209, key209, hb1, out st1, out g1, out a1, out ph1, out cm1, out er1);
                    FleetAgentClient.SendHeartbeat(url209, key209, hb2, out st2, out g2, out a2, out ph2, out cm2, out er2);
                    if (st1 != "Approved" || string.IsNullOrEmpty(ph1) || st2 != "Approved" || string.IsNullOrEmpty(ph2) || ph1 == ph2)
                    {
                        Console.Error.WriteLine("T209.3 failed: approved nodes did not get distinct Default vs PRINT policy hashes");
                        Environment.Exit(209);
                    }

                    string fHash1, fEnc1, fErr1, fHash2, fEnc2, fErr2; bool app1, app2;
                    FleetAgentClient.LocalHardwareHash = hw1;
                    bool okF1 = FleetAgentClient.FetchSharedPolicy(url209, key209, id1, out fHash1, out fEnc1, out fErr1);
                    bool okA1 = okF1 && c1_209.ApplyHubSharedPolicyPayload(key209, fHash1, fEnc1, out app1);
                    FleetAgentClient.LocalHardwareHash = hw2;
                    bool okF2 = FleetAgentClient.FetchSharedPolicy(url209, key209, id2, out fHash2, out fEnc2, out fErr2);
                    bool okA2 = okF2 && c2_209.ApplyHubSharedPolicyPayload(key209, fHash2, fEnc2, out app2);
                    string lm1, ll1, lm2, ll2;
                    c1_209.DeriveLightweightLiveModeForTest(out lm1, out ll1);
                    c2_209.DeriveLightweightLiveModeForTest(out lm2, out ll2);
                    Dictionary<string, object> s2d = jss209.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec2));
                    if (!okA1 || !okA2 || lm1 != "Full" || lm2 != "Custom" ||
                        Convert.ToString(s2d["IntendedStorage"]) != "ReadOnly" || Convert.ToString(s2d["IntendedMtp"]) != "Locked" ||
                        Convert.ToString(s2d["IntendedTether"]) != "Open" || s2d.ContainsKey("ClientDefaultCustomSnapshot"))
                    {
                        Console.Error.WriteLine("T209.4 failed: new PCs did not apply Default=Full / PRINT=Custom cleanly (" + lm1 + " / " + lm2 + ")");
                        Environment.Exit(209);
                    }

                    // 3) Aksi Massal from Daftar Klien: (a) All clients UNLOCK_ALL, (b) HRD group only LOCK_SAFE
                    int on209, off209;
                    int bulkAll = srv209.SendFleetBulkCommandFromDesktop("", "UNLOCK_ALL", "", "", out on209, out off209);
                    if (bulkAll != 2 || on209 != 2)
                    {
                        Console.Error.WriteLine("T209.5 failed: bulk UNLOCK_ALL matched " + bulkAll + " instead of 2 clients");
                        Environment.Exit(209);
                    }
                    FleetAgentClient.SendHeartbeat(url209, key209, hb1, out st1, out g1, out a1, out ph1, out cm1, out er1);
                    FleetAgentClient.SendHeartbeat(url209, key209, hb2, out st2, out g2, out a2, out ph2, out cm2, out er2);
                    if (cm1.Count != 1 || cm1[0].Cmd != "UNLOCK_ALL" || cm2.Count != 1 || cm2[0].Cmd != "UNLOCK_ALL")
                    {
                        Console.Error.WriteLine("T209.6 failed: bulk UNLOCK_ALL not delivered to both clients");
                        Environment.Exit(209);
                    }
                    // Group-scoped bulk command (HRD only)
                    int bulkHrd = srv209.SendFleetBulkCommandFromDesktop("HRD", "LOCK_SAFE", "", "", out on209, out off209);
                    FleetAgentClient.SendHeartbeat(url209, key209, hb1, out st1, out g1, out a1, out ph1, out cm1, out er1);
                    FleetAgentClient.SendHeartbeat(url209, key209, hb2, out st2, out g2, out a2, out ph2, out cm2, out er2);
                    if (bulkHrd != 1 || cm1.Count != 1 || cm1[0].Cmd != "LOCK_SAFE" || cm2.Count != 0)
                    {
                        Console.Error.WriteLine("T209.7 failed: group-scoped bulk command leaked to wrong group");
                        Environment.Exit(209);
                    }

                    // 4) Zero conflict: (a) unrelated policy edit does NOT override manual Open on c2, (b) disabling Schedule falls back cleanly to Default=Full on c1
                    s2d["CurrentMode"] = "Open"; s2d["IntendedStorage"] = "Open"; s2d["IntendedMtp"] = "Open";
                    File.WriteAllText(sec2, jss209.Serialize(s2d));
                    if (File.Exists(sec2 + ".bak")) File.Delete(sec2 + ".bak");
                    srv209.SetClientPolicyBoolFlag("PRINT", "FileAuditEnabled", false, "Audit", false);
                    FleetAgentClient.LocalHardwareHash = hw2;
                    FleetAgentClient.FetchSharedPolicy(url209, key209, id2, out fHash2, out fEnc2, out fErr2);
                    c2_209.ApplyHubSharedPolicyPayload(key209, fHash2, fEnc2, out app2);
                    Dictionary<string, object> s2After = jss209.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec2));
                    if (!app2 || Convert.ToString(s2After["CurrentMode"]) != "Open")
                    {
                        Console.Error.WriteLine("T209.8 failed: unrelated PRINT policy edit clobbered manual Open from Aksi Massal");
                        Environment.Exit(209);
                    }

                    // (b) Turning OFF Schedule on Default must fall back to ClientDefaultMode=Full on c1
                    srv209.SaveClientPolicySchedule("", true, "1,2,3,4,5,6,7", "00:00", "23:59", "Safe", "Safe", false);
                    FleetAgentClient.LocalHardwareHash = hw1;
                    FleetAgentClient.FetchSharedPolicy(url209, key209, id1, out fHash1, out fEnc1, out fErr1);
                    c1_209.ApplyHubSharedPolicyPayload(key209, fHash1, fEnc1, out app1);
                    Dictionary<string, object> s1Sched = jss209.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec1));
                    s1Sched["CurrentMode"] = "Safe"; s1Sched["IntendedPortNew"] = "Open";
                    File.WriteAllText(sec1, jss209.Serialize(s1Sched));
                    if (File.Exists(sec1 + ".bak")) File.Delete(sec1 + ".bak");
                    srv209.SaveClientPolicySchedule("", false, "1,2,3,4,5,6,7", "00:00", "23:59", "Safe", "Safe", false);
                    FleetAgentClient.FetchSharedPolicy(url209, key209, id1, out fHash1, out fEnc1, out fErr1);
                    c1_209.ApplyHubSharedPolicyPayload(key209, fHash1, fEnc1, out app1);
                    Dictionary<string, object> s1After = jss209.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec1));
                    if (!app1 || Convert.ToString(s1After["CurrentMode"]) != "Full" || Convert.ToString(s1After["IntendedPortNew"]) != "Locked")
                    {
                        Console.Error.WriteLine("T209.9 failed: disabling Schedule did not fall back to ClientDefaultMode=Full");
                        Environment.Exit(209);
                    }
                }
                finally { FleetAgentClient.LocalHardwareHash = string.Empty; srv209.StopFleetHubServer(); }
            }

            // Test 210 (V9-H1..H6, V9-M1, V9-M4): Per-boot unpredictable IPC names, random pipe/helper-stop tokens, legacy helper rejection, and IsCurrentSessionActive
            string bootTok210 = NativeWin32.GetOrCreateAdminBootIpcToken();
            if (!NativeWin32.IsValidHexToken(bootTok210, 32, 64) ||
                MainWindow.ShowWindowEventName.IndexOf(bootTok210, StringComparison.Ordinal) < 0 ||
                MainWindow.GuiSingleInstanceMutexName.IndexOf(bootTok210, StringComparison.Ordinal) < 0 ||
                MainWindow.UpgradeCloseEventName.IndexOf(bootTok210, StringComparison.Ordinal) < 0 ||
                UsbEngine.GuardStopEventName.IndexOf(bootTok210, StringComparison.Ordinal) < 0 ||
                UsbEngine.GuiActiveMutexName.IndexOf(bootTok210, StringComparison.Ordinal) < 0 ||
                UsbEngine.GuardInstanceMutexName.IndexOf(bootTok210, StringComparison.Ordinal) < 0)
            {
                Console.Error.WriteLine("T210.a failed: IPC kernel object names missing per-boot random token");
                Environment.Exit(210);
            }
            string rp210a = SessionTelemetryPipeServer.CreateRandomPipeName();
            string rp210b = SessionTelemetryPipeServer.CreateRandomPipeName();
            string rs210a = SessionHelperRunner.CreateRandomHelperStopEventName();
            if (rp210a == rp210b || !rp210a.StartsWith(SessionTelemetryPipeServer.PipeNamePrefix, StringComparison.Ordinal) ||
                !rs210a.StartsWith(SessionHelperRunner.HelperStopEventPrefix, StringComparison.Ordinal) ||
                SessionHelperRunner.Run(false, SessionTelemetryPipeServer.PipeName, SessionHelperRunner.HelperStopEventName) != 0)
            {
                Console.Error.WriteLine("T210.b failed: random helper channel names or legacy rejection mismatch");
                Environment.Exit(210);
            }
            bool curSess210 = NativeWin32.IsCurrentSessionActive();
            GC.KeepAlive(curSess210);

            // Test 211 (V9-H7): Legacy v4.0.3/v4.0.4 client_policy.json (ClientDefaultMode=Full without 6 module keys) resolves all 6 modules to Locked,
            // and v3.9.x upgrade (ClientDefaultMode="" without module keys -> "" with Open defaults) does NOT trigger spurious defaultModeChanged!
            string dir211Srv = Path.Combine(tempDir, "t211_srv");
            string dir211Cli = Path.Combine(tempDir, "t211_cli");
            Directory.CreateDirectory(Path.Combine(dir211Srv, "config"));
            Directory.CreateDirectory(Path.Combine(dir211Cli, "config"));
            File.WriteAllText(Path.Combine(dir211Srv, "config", "client_policy.json"),
                "{\"Format\":\"DaysprojectUSBLockClientPolicy_v1\",\"UpdatedAt\":\"01/01/2026\",\"Security\":{\"ClientDefaultMode\":\"Full\"},\"Whitelist\":[],\"Blacklist\":[]}");
            using (UsbEngine srv211 = new UsbEngine(dir211Srv, true))
            {
                DashboardState ds211 = srv211.GetDashboardData();
                if (ds211.ClientPolicy.ClientDefaultMode != "Full" ||
                    ds211.ClientPolicy.ClientDefaultStorage != "Locked" ||
                    ds211.ClientPolicy.ClientDefaultMtp != "Locked" ||
                    ds211.ClientPolicy.ClientDefaultTether != "Locked" ||
                    ds211.ClientPolicy.ClientDefaultWifiBt != "Locked" ||
                    ds211.ClientPolicy.ClientDefaultCdRom != "Locked" ||
                    ds211.ClientPolicy.ClientDefaultPortNew != "Locked")
                {
                    Console.Error.WriteLine("T211.a failed: legacy Full client_policy misread module switches as Open");
                    Environment.Exit(211);
                }
                // Upgrade v3.9.x client locked Full receiving ClientDefaultMode="" with Open defaults must keep Full
                string key211 = FleetCrypto.GenerateSecretKey();
                srv211.SaveClientPolicyDefaultMode("", "", false);
                string h211, enc211;
                srv211.BuildHubSharedPolicySnapshot(key211, out h211, out enc211);
                File.WriteAllText(Path.Combine(dir211Cli, "config", "security.json"),
                    "{\"FleetRole\":\"Agent\",\"CurrentMode\":\"Full\",\"IntendedStorage\":\"Locked\",\"IntendedMtp\":\"Locked\",\"IntendedTether\":\"Locked\",\"IntendedWifiBt\":\"Locked\",\"IntendedCdRom\":\"Locked\",\"IntendedPortNew\":\"Locked\",\"HubPolicyAppliedHash\":\"OLDV399\",\"HubInitialDefaultModeApplied\":true,\"ClientDefaultMode\":\"\"}");
                using (UsbEngine cli211 = new UsbEngine(dir211Cli, true))
                {
                    bool app211;
                    if (!cli211.ApplyHubSharedPolicyPayload(key211, h211, enc211, out app211) || !app211)
                    {
                        Console.Error.WriteLine("T211.b failed: policy sync failed");
                        Environment.Exit(211);
                    }
                    string lm211, ll211;
                    cli211.DeriveLightweightLiveModeForTest(out lm211, out ll211);
                    if (lm211 != "Full")
                    {
                        Console.Error.WriteLine("T211.c failed: v3.9.x upgrade clobbered manual Full lock -> " + lm211);
                        Environment.Exit(211);
                    }
                }
            }

            // Test 212 (V9-H8): ClientDefaultMode update during active TimedUnlock updates TimedRestoreMode,
            // and simultaneous MasterKey revoke + ClientDefaultMode Custom relocks directly to Custom!
            string dir212Srv = Path.Combine(tempDir, "t212_srv");
            string dir212CliA = Path.Combine(tempDir, "t212_cliA");
            string dir212CliB = Path.Combine(tempDir, "t212_cliB");
            Directory.CreateDirectory(dir212Srv);
            Directory.CreateDirectory(Path.Combine(dir212CliA, "config"));
            Directory.CreateDirectory(Path.Combine(dir212CliB, "config"));
            using (UsbEngine srv212 = new UsbEngine(dir212Srv, true))
            {
                string key212 = FleetCrypto.GenerateSecretKey();
                srv212.SaveClientPolicyDefaultMode("", "Full", false);
                string h212a, enc212a;
                srv212.BuildHubSharedPolicySnapshot(key212, out h212a, out enc212a);
                long futureTicks212 = DateTime.UtcNow.AddMinutes(10).Ticks;
                File.WriteAllText(Path.Combine(dir212CliA, "config", "security.json"),
                    "{\"FleetRole\":\"Agent\",\"CurrentMode\":\"Open\",\"TimedUnlockActive\":true,\"TimedUnlockUntilTicks\":\"" + futureTicks212 + "\",\"TimedRestoreMode\":\"Safe\",\"HubPolicyAppliedHash\":\"OLD212\",\"HubInitialDefaultModeApplied\":true,\"ClientDefaultMode\":\"Safe\"}");
                using (UsbEngine cli212a = new UsbEngine(dir212CliA, true))
                {
                    bool app212a;
                    cli212a.ApplyHubSharedPolicyPayload(key212, h212a, enc212a, out app212a);
                    string rawA = File.ReadAllText(Path.Combine(dir212CliA, "config", "security.json"));
                    if (!app212a || rawA.IndexOf("\"TimedRestoreMode\":\"Full\"", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("T212.a failed: TimedRestoreMode not updated to Full during active TimedUnlock");
                        Environment.Exit(212);
                    }
                }
                // Simultaneous MasterKey disable + ClientDefaultMode Custom (ReadOnly storage)
                srv212.SaveClientPolicyDefaultMode("", "Open", false);
                srv212.SaveClientPolicyDefaultModule("", "Storage", "ReadOnly", false);
                srv212.SaveClientPolicyDefaultModule("", "Mtp", "Locked", false);
                string h212b, enc212b;
                srv212.BuildHubSharedPolicySnapshot(key212, out h212b, out enc212b);
                File.WriteAllText(Path.Combine(dir212CliB, "config", "security.json"),
                    "{\"FleetRole\":\"Agent\",\"CurrentMode\":\"Open\",\"MasterKeyEnabled\":true,\"MasterKeyUnlockActive\":true,\"MasterKeyRestoreMode\":\"Safe\",\"HubPolicyAppliedHash\":\"OLD212B\",\"HubInitialDefaultModeApplied\":true,\"ClientDefaultMode\":\"Safe\"}");
                using (UsbEngine cli212b = new UsbEngine(dir212CliB, true))
                {
                    bool app212b;
                    cli212b.ApplyHubSharedPolicyPayload(key212, h212b, enc212b, out app212b);
                    string rawB = File.ReadAllText(Path.Combine(dir212CliB, "config", "security.json"));
                    if (!app212b || rawB.IndexOf("\"CurrentMode\":\"Custom\"", StringComparison.Ordinal) < 0 ||
                        rawB.IndexOf("\"IntendedStorage\":\"ReadOnly\"", StringComparison.Ordinal) < 0 ||
                        rawB.IndexOf("\"IntendedMtp\":\"Locked\"", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("T212.b failed: simultaneous MasterKey relock ignored new Custom ClientDefaultMode");
                        Environment.Exit(212);
                    }
                }
            }

            // Test 213 (V9-H9): Re-importing .usblock on an already-enrolled Agent preserves HubInitialDefaultModeApplied=true so next heartbeat does NOT unlock live Full lock to Open
            string dir213Srv = Path.Combine(tempDir, "t213_srv");
            string dir213Cli = Path.Combine(tempDir, "t213_cli");
            Directory.CreateDirectory(dir213Srv);
            Directory.CreateDirectory(Path.Combine(dir213Cli, "config"));
            using (UsbEngine srv213 = new UsbEngine(dir213Srv, true))
            {
                string key213 = FleetCrypto.GenerateSecretKey();
                srv213.SaveClientPolicyDefaultMode("", "Open", false);
                string h213, enc213;
                srv213.BuildHubSharedPolicySnapshot(key213, out h213, out enc213);
                File.WriteAllText(Path.Combine(dir213Cli, "config", "security.json"),
                    "{\"FleetRole\":\"Agent\",\"EnrollmentStatus\":\"Approved\",\"FleetHubUrl\":\"http://127.0.0.1:47821\",\"FleetSecretKey\":\"" + key213 + "\",\"CurrentMode\":\"Full\",\"IntendedStorage\":\"Locked\",\"IntendedMtp\":\"Locked\",\"IntendedTether\":\"Locked\",\"IntendedWifiBt\":\"Locked\",\"IntendedCdRom\":\"Locked\",\"IntendedPortNew\":\"Locked\",\"HubPolicyAppliedHash\":\"PREV213\",\"HubInitialDefaultModeApplied\":true,\"ClientDefaultMode\":\"Open\"}");
                string bndl213 = Path.Combine(tempDir, "t213_agent.usblock");
                string raw213 = "{\"Format\":\"DaysprojectUSBLock_v3\",\"Security\":{\"FleetRole\":\"Agent\",\"FleetHubUrl\":\"http://127.0.0.1:47821\",\"FleetSecretKey\":\"" + key213 + "\",\"CurrentMode\":\"Open\",\"IntendedStorage\":\"Open\",\"AgentBundlePreserveMode\":true},\"Whitelist\":[],\"Blacklist\":[]}";
                File.WriteAllText(bndl213, UsbEngine.EncryptBundleJsonForTest(raw213), System.Text.Encoding.ASCII);
                using (UsbEngine cli213 = new UsbEngine(dir213Cli, true))
                {
                    cli213.ImportConfigFile(bndl213, "");
                    bool app213;
                    cli213.ApplyHubSharedPolicyPayload(key213, h213, enc213, out app213);
                    string lm213, ll213;
                    cli213.DeriveLightweightLiveModeForTest(out lm213, out ll213);
                    if (!app213 || lm213 != "Full")
                    {
                        Console.Error.WriteLine("T213 failed: re-importing Agent .usblock unlocked live Full lock on next heartbeat -> " + lm213);
                        Environment.Exit(213);
                    }
                }
            }

            // Test 214 (V9-H12): FleetHubServer ctor stays strictly read-only on corrupt main + healthy .bak; Start() post-bind quarantines corrupt, recovers .bak, and clears _registryLoadBlocked
            string dir214 = Path.Combine(tempDir, "t214_hub");
            Directory.CreateDirectory(dir214);
            string reg214 = Path.Combine(dir214, "fleet_registry.json");
            string bak214 = reg214 + ".bak";
            File.WriteAllText(reg214, "{CORRUPT_TRUNCATED");
            File.WriteAllText(bak214, "[{\"DeviceId\":\"BAK214\",\"MachineName\":\"PC-BAK214\",\"Status\":\"Pending\",\"ApprovalNonce\":\"999214\",\"HardwareHash\":\"HW214\",\"LastSeenUnix\":" + FleetCrypto.NowUnix() + "}]");
            using (FleetHubServer hub214 = new FleetHubServer(reg214, 0, "KEY214_SECRET_123456", true, null, null, null))
            {
                // Pre-bind: corrupt file MUST NOT have been moved/quarantined yet!
                if (!File.Exists(reg214) || Directory.GetFiles(dir214, "*.corrupt-*").Length != 0)
                {
                    Console.Error.WriteLine("T214.a failed: FleetHubServer ctor mutated disk before Start()");
                    Environment.Exit(214);
                }
                string startErr214;
                if (!hub214.Start(out startErr214))
                {
                    Console.Error.WriteLine("T214.b failed: hub214.Start failed: " + startErr214);
                    Environment.Exit(214);
                }
                FleetNodeRecord appRec214;
                if (Directory.GetFiles(dir214, "*.corrupt-*").Length < 1 ||
                    !hub214.ApproveNode("BAK214", "", out appRec214) ||
                    appRec214.Status != "Approved")
                {
                    Console.Error.WriteLine("T214.c failed: post-bind recovery or ApproveNode failed");
                    Environment.Exit(214);
                }
                hub214.Stop();
                string persisted214 = File.ReadAllText(reg214);
                if (persisted214.IndexOf("\"Status\":\"Approved\"", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T214.d failed: _registryLoadBlocked prevented saving Approved node after recovery");
                    Environment.Exit(214);
                }
            }

            // Test 215 (V9-M10, V9-M11, V9-M15): New PC push notification carries real IP & WindowsUser, /pc pending shows HW replacement machine identity, and Approved pushIdent cannot change GroupName
            string dir215 = Path.Combine(tempDir, "t215_hub");
            Directory.CreateDirectory(dir215);
            string reg215 = Path.Combine(dir215, "fleet_registry.json");
            FleetNodeRecord capNotify215 = null;
            using (ManualResetEvent ev215 = new ManualResetEvent(false))
            using (FleetHubServer hub215 = new FleetHubServer(
                reg215, 0, "KEY215_SECRET_123456", true,
                delegate(FleetNodeRecord nr, bool isHw) { if (!isHw) { capNotify215 = nr; ev215.Set(); } },
                null, null))
            {
                string e215;
                if (!hub215.Start(out e215)) Environment.Exit(215);
                string u215 = "http://127.0.0.1:" + hub215.BoundPort;
                Dictionary<string, object> hb215 = new Dictionary<string, object>();
                hb215["deviceId"] = "NEW275"; hb215["hwHash"] = "HW215A"; hb215["machineName"] = "PC-NEW275";
                hb215["winUser"] = "Budi"; hb215["group"] = "STRICT-LAB"; hb215["version"] = BuildVersion.Short;
                string s215, g215, a215, ph215, er215; List<FleetCommandItem> c215;
                FleetAgentClient.SendHeartbeat(u215, "KEY215_SECRET_123456", hb215, out s215, out g215, out a215, out ph215, out c215, out er215);
                if (!ev215.WaitOne(2000) || capNotify215 == null || string.IsNullOrEmpty(capNotify215.IpAddress) || capNotify215.WindowsUser != "Budi")
                {
                    Console.Error.WriteLine("T215.a failed: new PC approval card missing IP/WindowsUser");
                    Environment.Exit(215);
                }
                FleetNodeRecord app215;
                hub215.ApproveNode("NEW275", "", out app215);
                // Approved Agent tries to escape STRICT-LAB -> OPEN-GRP via pushIdent
                hb215["group"] = "OPEN-GRP"; hb215["pushIdent"] = true;
                FleetAgentClient.SendHeartbeat(u215, "KEY215_SECRET_123456", hb215, out s215, out g215, out a215, out ph215, out c215, out er215);
                if (g215 != "STRICT-LAB")
                {
                    Console.Error.WriteLine("T215.b failed: Approved Agent escaped group via pushIdent -> " + g215);
                    Environment.Exit(215);
                }
                // Trigger pending HW change and verify /pc pending text includes new machine identity
                hb215["hwHash"] = "HW215_CLONE"; hb215["machineName"] = "ROGUE-PC"; hb215["winUser"] = "Intruder";
                FleetAgentClient.SendHeartbeat(u215, "KEY215_SECRET_123456", hb215, out s215, out g215, out a215, out ph215, out c215, out er215);
                string pndHtml215, pndMk215;
                FleetHubServer.BuildPaginatedFleetDashboard(hub215.ListNodesSnapshot(), "PND", "", 1, FleetCrypto.NowUnix(), out pndHtml215, out pndMk215);
                if (pndHtml215.IndexOf("ROGUE-PC", StringComparison.Ordinal) < 0 || pndHtml215.IndexOf("Intruder", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T215.c failed: /pc pending text list missing PendingMachineName/PendingWindowsUser");
                    Environment.Exit(215);
                }
            }

            // Test 216 (V9-M14): SanitizeSyncedUsbPolicyEntry rejects broad/wildcard/non-USB GPO poisoning IDs and accepts genuine USB entries
            Dictionary<string, object> badCls = new Dictionary<string, object> { { "HardwareId", @"USB\Class_08" }, { "InstanceId", @"USB\Class_08" } };
            Dictionary<string, object> badGen = new Dictionary<string, object> { { "HardwareId", @"USBSTOR\GenDisk" }, { "InstanceId", @"USBSTOR\GenDisk" } };
            Dictionary<string, object> badWild = new Dictionary<string, object> { { "HardwareId", @"USB\VID_*&PID_*" } };
            Dictionary<string, object> badPci = new Dictionary<string, object> { { "HardwareId", @"PCI\VEN_8086&DEV_1234" } };
            Dictionary<string, object> goodUsb = new Dictionary<string, object> { { "FriendlyName", "SanDisk 32GB" }, { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", @"USB\VID_0781&PID_5581\SN216" }, { "SerialNumber", "SN216" } };
            if (UsbEngine.SanitizeSyncedUsbPolicyEntry(badCls, true) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(badGen, true) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(badWild, false) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(badPci, true) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(goodUsb, true) == null)
            {
                Console.Error.WriteLine("T216 failed: SanitizeSyncedUsbPolicyEntry GPO validation mismatch");
                Environment.Exit(216);
            }

            // Test 217 (V9-M7): All-6-Open Custom snapshot normalizes to CurrentMode=Open (never stale Custom)
            // Keep ClientDefaultMode="" so MasterKeyRestoreMode="Custom" actually runs (not V9-H8 ClientDefaultMode="Open")
            string dir217Srv = Path.Combine(tempDir, "t217_srv");
            string dir217Cli = Path.Combine(tempDir, "t217_cli");
            Directory.CreateDirectory(dir217Srv);
            Directory.CreateDirectory(Path.Combine(dir217Cli, "config"));
            using (UsbEngine srv217 = new UsbEngine(dir217Srv, true))
            {
                string key217 = FleetCrypto.GenerateSecretKey();
                string h217, enc217;
                srv217.BuildHubSharedPolicySnapshot(key217, out h217, out enc217);
                File.WriteAllText(Path.Combine(dir217Cli, "config", "security.json"),
                    "{\"FleetRole\":\"Agent\",\"CurrentMode\":\"Full\",\"MasterKeyEnabled\":true,\"MasterKeyUnlockActive\":true,\"MasterKeyRestoreMode\":\"Custom\",\"MasterKeyCustomSnapshot\":{\"Storage\":\"Open\",\"Mtp\":\"Open\",\"Tether\":\"Open\",\"WifiBt\":\"Open\",\"CdRom\":\"Open\",\"PortNew\":\"Open\"},\"HubPolicyAppliedHash\":\"OLD217\",\"HubInitialDefaultModeApplied\":true,\"ClientDefaultMode\":\"\"}");
                using (UsbEngine cli217 = new UsbEngine(dir217Cli, true))
                {
                    bool app217;
                    cli217.ApplyHubSharedPolicyPayload(key217, h217, enc217, out app217);
                    string raw217 = File.ReadAllText(Path.Combine(dir217Cli, "config", "security.json"));
                    if (!app217 || raw217.IndexOf("\"CurrentMode\":\"Open\"", StringComparison.Ordinal) < 0 ||
                        raw217.IndexOf("\"MasterKeyUnlockActive\":false", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("T217 failed: all-Open Custom snapshot did not normalize to CurrentMode=Open");
                        Environment.Exit(217);
                    }
                }
            }

            // Test 218 (V9-M16): Kebijakan Klien -> Kontrol Akses renders neutral (non-green) switches when Belum Diatur & AccentText contrast on Safe
            if (!testWin.VerifyClientPolicyAccessSwitchBindingForTest())
            {
                Console.Error.WriteLine("T218 failed: Kebijakan Klien Kontrol Akses switch binding / contrast check failed");
                Environment.Exit(218);
            }

            // Test 219 (V10-C1, V13-M19): ApplyRegistryKeySecurityWithWriteDac opens volatile temp HKCU key with WriteDac (never persisted to disk)
            string regSub219 = @"Software\DaysprojectUSBLockAclT219_" + Guid.NewGuid().ToString("N");
            EventHandler regCleanup219 = delegate { try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(regSub219, false); } catch { } };
            AppDomain.CurrentDomain.ProcessExit += regCleanup219;
            try
            {
                using (Microsoft.Win32.RegistryKey initK219 = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(regSub219, Microsoft.Win32.RegistryKeyPermissionCheck.ReadWriteSubTree, Microsoft.Win32.RegistryOptions.Volatile))
                {
                    if (initK219 == null) { Console.Error.WriteLine("T219.0 failed: could not create temp HKCU key"); Environment.Exit(219); }
                }
                System.Security.AccessControl.RegistrySecurity rs219 = new System.Security.AccessControl.RegistrySecurity();
                rs219.SetAccessRuleProtection(true, false);
                using (System.Security.Principal.WindowsIdentity id219 = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    rs219.AddAccessRule(new System.Security.AccessControl.RegistryAccessRule(
                        id219.User,
                        System.Security.AccessControl.RegistryRights.FullControl,
                        System.Security.AccessControl.InheritanceFlags.ContainerInherit,
                        System.Security.AccessControl.PropagationFlags.None,
                        System.Security.AccessControl.AccessControlType.Allow));
                }
                bool aclOk219 = UsbEngine.ApplyRegistryKeySecurityWithWriteDac(Microsoft.Win32.Registry.CurrentUser, regSub219, rs219);
                bool isProtected219 = false;
                using (Microsoft.Win32.RegistryKey chkK219 = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                    regSub219,
                    Microsoft.Win32.RegistryKeyPermissionCheck.ReadSubTree,
                    System.Security.AccessControl.RegistryRights.ReadPermissions))
                {
                    if (chkK219 != null)
                    {
                        isProtected219 = chkK219.GetAccessControl(System.Security.AccessControl.AccessControlSections.Access).AreAccessRulesProtected;
                    }
                }
                if (!aclOk219 || !isProtected219)
                {
                    try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(regSub219, false); } catch { }
                    Console.Error.WriteLine("T219 failed: ApplyRegistryKeySecurityWithWriteDac did not harden DACL (ok=" + aclOk219 + ", protected=" + isProtected219 + ")");
                    Environment.Exit(219);
                }
            }
            finally
            {
                try { AppDomain.CurrentDomain.ProcessExit -= regCleanup219; } catch { }
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(regSub219, false); } catch { }
            }

            // Test 220 (V10-C2, V10-M7): Strict GPO sanitization rejects wildcard/short-serial/SCSI/ExtraHardwareIds smuggling while accepting legitimate SWD/SD/BTHENUM/PROD_CLASS_10_SD
            Dictionary<string, object> bad220ShortSn = new Dictionary<string, object>
            {
                { "InstanceId", @"USB\VID_0781&PID_5581\REALSN9999" },
                { "HardwareId", "" },
                { "SerialNumber", "6" },
                { "MatchScope", "Serial" }
            };
            Dictionary<string, object> bad220AutoPort = new Dictionary<string, object>
            {
                { "InstanceId", @"USB\VID_0781&PID_5581\6&1A2B3C&0" },
                { "HardwareId", @"USB\VID_0781&PID_5581" },
                { "SerialNumber", "6&1A2B3C&0" },
                { "MatchScope", "Serial" }
            };
            Dictionary<string, object> bad220SdBroad = new Dictionary<string, object> { { "HardwareId", @"SD\VID_0" }, { "MatchScope", "Model" } };
            Dictionary<string, object> bad220StorShort = new Dictionary<string, object> { { "HardwareId", @"USBSTOR\DISK&VEN_S" }, { "MatchScope", "Model" } };
            Dictionary<string, object> bad220ScsiDisk = new Dictionary<string, object> { { "HardwareId", @"SCSI\DISK&VEN_SAMSUNG&PROD_MZVL2" }, { "MatchScope", "Model" } };
            Dictionary<string, object> bad220SnMismatch = new Dictionary<string, object>
            {
                { "InstanceId", @"USB\VID_0781&PID_5581\REALSN9999" },
                { "HardwareId", @"USB\VID_0781&PID_5581" },
                { "SerialNumber", "OTHERSN9" },
                { "MatchScope", "Serial" }
            };
            Dictionary<string, object> ok220Swd = new Dictionary<string, object>
            {
                { "InstanceId", @"SWD\WPDBUSENUM\_??_USBSTOR#DISK&VEN_SANDISK&PROD_CRUZER#12345678&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}" },
                { "MatchScope", "Model" }
            };
            Dictionary<string, object> ok220Sd = new Dictionary<string, object> { { "HardwareId", @"SD\DISK&GENERIC&SA08G&1.0" }, { "MatchScope", "Model" } };
            Dictionary<string, object> ok220Bth = new Dictionary<string, object> { { "HardwareId", @"BTHENUM\DEV_AABBCCDDEEFF" }, { "MatchScope", "Model" } };
            Dictionary<string, object> ok220Class10 = new Dictionary<string, object> { { "HardwareId", @"USBSTOR\DISK&VEN_SANDISK&PROD_CLASS_10_SD&REV_1.00" }, { "MatchScope", "Model" } };
            Dictionary<string, object> smuggle220 = new Dictionary<string, object>
            {
                { "HardwareId", @"USB\VID_0781&PID_5581" },
                { "InstanceId", @"USB\VID_0781&PID_5581\SN220GOOD" },
                { "SerialNumber", "SN220GOOD" },
                { "MatchScope", "Serial" },
                { "ExtraHardwareIds", new object[] { @"USBSTOR\DISK&VEN_SANDISK\SN220GOOD&0", @"USB\VID_CAFE&PID_BABE\EVIL9999" } }
            };
            Dictionary<string, object> cleanSwd220 = UsbEngine.SanitizeSyncedUsbPolicyEntry(ok220Swd, true);
            Dictionary<string, object> cleanSmug220 = UsbEngine.SanitizeSyncedUsbPolicyEntry(smuggle220, true);
            System.Collections.IList smugExtras220 = (cleanSmug220 != null && cleanSmug220.ContainsKey("ExtraHardwareIds")) ? (cleanSmug220["ExtraHardwareIds"] as System.Collections.IList) : null;
            if (UsbEngine.SanitizeSyncedUsbPolicyEntry(bad220ShortSn, true) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(bad220AutoPort, true) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(bad220SdBroad, true) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(bad220StorShort, false) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(bad220ScsiDisk, false) != null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(bad220SnMismatch, true) != null ||
                cleanSwd220 == null || string.IsNullOrEmpty(Convert.ToString(cleanSwd220["HardwareId"])) ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(ok220Sd, true) == null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(ok220Bth, true) == null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(ok220Class10, true) == null ||
                smugExtras220 == null || smugExtras220.Count != 1 || Convert.ToString(smugExtras220[0]).IndexOf("SN220GOOD", StringComparison.Ordinal) < 0)
            {
                Console.Error.WriteLine("T220 failed: GPO policy entry sanitization / ExtraHardwareIds binding mismatch");
                Environment.Exit(220);
            }

            // Test 221 (V10-H2, V11-H2): Random helper stop event names are unique & SignalStopAllHelpers signals dynamic stop event
            string stopA221 = SessionHelperRunner.CreateRandomHelperStopEventName();
            string stopB221 = SessionHelperRunner.CreateRandomHelperStopEventName();
            if (string.IsNullOrEmpty(stopA221) || string.IsNullOrEmpty(stopB221) || stopA221 == stopB221 ||
                !stopA221.StartsWith(SessionHelperRunner.HelperStopEventPrefix, StringComparison.Ordinal))
            {
                Console.Error.WriteLine("T221.a failed: random helper stop event name invalid");
                Environment.Exit(221);
            }
            string dynStop221 = @"Local\DaysprojectUSBLockStopT221_" + Guid.NewGuid().ToString("N");
            using (System.Threading.EventWaitHandle ev221 = new System.Threading.EventWaitHandle(false, System.Threading.EventResetMode.ManualReset, dynStop221))
            {
                SessionHelperRunner.SignalStopAllHelpers(dynStop221);
                if (!ev221.WaitOne(0))
                {
                    // Only fails if process is Admin/SYSTEM (self-test runs elevated or standard); when non-admin, owner check intentionally skips
                    bool isAdm221 = false; using (System.Security.Principal.WindowsIdentity wi221 = System.Security.Principal.WindowsIdentity.GetCurrent()) { isAdm221 = wi221 != null && new System.Security.Principal.WindowsPrincipal(wi221).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator); } if (isAdm221)
                    {
                        Console.Error.WriteLine("T221.b failed: SignalStopAllHelpers did not signal dynamic stop event");
                        Environment.Exit(221);
                    }
                }
            }

            // Test 222 (V10-H4): Former-Agent Coordinator exporting Agent .usblock resets HubInitialDefaultModeApplied & switching Hub secret key resets marker
            string dir222Srv = Path.Combine(tempDir, "t222_srv");
            string dir222New = Path.Combine(tempDir, "t222_new");
            string dir222Sw = Path.Combine(tempDir, "t222_sw");
            Directory.CreateDirectory(Path.Combine(dir222Srv, "config"));
            Directory.CreateDirectory(dir222New);
            Directory.CreateDirectory(Path.Combine(dir222Sw, "config"));
            string key222 = FleetCrypto.GenerateSecretKey();
            string bundle222 = Path.Combine(tempDir, "agent222.usblock");
            File.WriteAllText(Path.Combine(dir222Srv, "config", "security.json"),
                "{\"FleetRole\":\"Coordinator\",\"FleetHubPort\":47821,\"FleetSecretKey\":\"" + key222 + "\",\"HubInitialDefaultModeApplied\":true,\"ClientDefaultMode\":\"Safe\"}");
            using (UsbEngine srv222 = new UsbEngine(dir222Srv, true))
            {
                srv222.SaveClientPolicyDefaultMode("", "Full", false);
                srv222.ExportAgentConfigFile(bundle222);
                string h222, enc222;
                srv222.BuildHubSharedPolicySnapshot(key222, out h222, out enc222);
                using (UsbEngine cli222 = new UsbEngine(dir222New, true))
                {
                    cli222.ImportConfigFile(bundle222);
                    string preRaw222 = File.ReadAllText(Path.Combine(dir222New, "config", "security.json"));
                    bool app222;
                    cli222.ApplyHubSharedPolicyPayload(key222, h222, enc222, out app222);
                    string postRaw222 = File.ReadAllText(Path.Combine(dir222New, "config", "security.json"));
                    if (preRaw222.IndexOf("\"HubInitialDefaultModeApplied\":true", StringComparison.Ordinal) >= 0 ||
                        !app222 || postRaw222.IndexOf("\"CurrentMode\":\"Full\"", StringComparison.Ordinal) < 0)
                    {
                        Console.Error.WriteLine("T222.a failed: exported Agent bundle leaked HubInitialDefaultModeApplied=true or skipped initial ClientDefaultMode=Full");
                        Environment.Exit(222);
                    }
                }
            }
            using (UsbEngine sw222 = new UsbEngine(dir222Sw, true))
            {
                sw222.SavePinWithRecovery("4321");
                sw222.SaveFleetAndNotifyConfig("Agent", "SW222", "LAB", 47821, "http://127.0.0.1:47821", "KEY_OLD_222", false, false, false, false, false, "", "", "", "", false);
                string swSecPath222 = Path.Combine(dir222Sw, "config", "security.json");
                File.WriteAllText(swSecPath222, File.ReadAllText(swSecPath222).Replace("\"HubInitialDefaultModeApplied\":false", "\"HubInitialDefaultModeApplied\":true"));
                if (File.ReadAllText(swSecPath222).IndexOf("\"HubInitialDefaultModeApplied\":true", StringComparison.Ordinal) < 0)
                {
                    string t222s = File.ReadAllText(swSecPath222);
                    File.WriteAllText(swSecPath222, t222s.Substring(0, t222s.LastIndexOf('}')) + ",\"HubInitialDefaultModeApplied\":true}");
                }
                sw222.SaveFleetAndNotifyConfig("Agent", "SW222", "LAB", 47821, "http://127.0.0.1:47821", "KEY_NEW_222", false, false, false, false, false, "", "", "", "", false);
                string swAfter222 = File.ReadAllText(swSecPath222);
                if (swAfter222.IndexOf("\"HubInitialDefaultModeApplied\":false", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T222.b failed: switching FleetSecretKey did not reset HubInitialDefaultModeApplied");
                    Environment.Exit(222);
                }
            }

            // Test 223 (V10-M4): FinishTimedUnlockCoreLocked is a strict no-op when TimedUnlockActive==false (never downgrades Full -> stale Safe)
            string dir223 = Path.Combine(tempDir, "t223_timed");
            Directory.CreateDirectory(Path.Combine(dir223, "config"));
            string sec223Path = Path.Combine(dir223, "config", "security.json");
            File.WriteAllText(sec223Path,
                "{\"CurrentMode\":\"Full\",\"TimedUnlockActive\":false,\"TimedRestoreMode\":\"Safe\",\"IntendedStorage\":\"Locked\",\"IntendedMtp\":\"Locked\",\"IntendedTether\":\"Locked\",\"IntendedWifiBt\":\"Locked\",\"IntendedCdRom\":\"Locked\",\"IntendedPortNew\":\"Locked\"}");
            using (UsbEngine eng223 = new UsbEngine(dir223, true))
            {
                bool relockedWhenFalse223 = eng223.FinishTimedUnlockNowDryRunForTest();
                string raw223 = File.ReadAllText(sec223Path);
                File.WriteAllText(sec223Path, raw223.Replace("\"TimedUnlockActive\":false", "\"TimedUnlockActive\":true"));
                bool relockedWhenTrue223 = eng223.FinishTimedUnlockNowDryRunForTest();
                if (relockedWhenFalse223 || !relockedWhenTrue223 || raw223.IndexOf("\"CurrentMode\":\"Full\"", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T223 failed: FinishTimedUnlockCoreLocked guard mismatch (whenFalse=" + relockedWhenFalse223 + ", whenTrue=" + relockedWhenTrue223 + ")");
                    Environment.Exit(223);
                }
            }

            // Test 224 (V10-H6, V10-H7): FleetHub Stop()+Dispose() saves exactly once (never overwrites post-handover file) & locked .bak keeps _registryLoadBlocked=true
            string dir224a = Path.Combine(tempDir, "t224a");
            Directory.CreateDirectory(dir224a);
            string reg224a = Path.Combine(dir224a, "nodes.json");
            FleetHubServer hub224a = new FleetHubServer(reg224a, 0, "KEY_224A_123456", true, null, null, null);
            string err224a;
            if (!hub224a.Start(out err224a)) { Console.Error.WriteLine("T224.a0 failed: " + err224a); Environment.Exit(224); }
            hub224a.Stop();
            File.WriteAllText(reg224a, "SENTINEL_224_NEW_OWNER");
            hub224a.Dispose();
            if (File.ReadAllText(reg224a) != "SENTINEL_224_NEW_OWNER")
            {
                Console.Error.WriteLine("T224.a failed: Dispose() after Stop() overwrote registry file");
                Environment.Exit(224);
            }
            string dir224b = Path.Combine(tempDir, "t224b");
            Directory.CreateDirectory(dir224b);
            string reg224b = Path.Combine(dir224b, "nodes.json");
            string bak224b = reg224b + ".bak";
            File.WriteAllText(reg224b, "{CORRUPT_JSON");
            File.WriteAllText(bak224b, "[{\"DeviceId\":\"N224AA\",\"Status\":\"Approved\",\"MachineName\":\"PC224\"}]");
            using (FileStream lockBak224 = new FileStream(bak224b, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                FleetHubServer hub224b = new FleetHubServer(reg224b, 0, "KEY_224B_123456", true, null, null, null);
                string err224b;
                if (!hub224b.Start(out err224b)) { Console.Error.WriteLine("T224.b0 failed: " + err224b); Environment.Exit(224); }
                bool blocked224 = hub224b.IsRegistryLoadBlockedForTest;
                hub224b.Stop();
                if (!blocked224 || File.Exists(reg224b))
                {
                    Console.Error.WriteLine("T224.b failed: locked .bak did not keep _registryLoadBlocked=true (blocked=" + blocked224 + ")");
                    Environment.Exit(224);
                }
            }

        }
    }
}
#endif
