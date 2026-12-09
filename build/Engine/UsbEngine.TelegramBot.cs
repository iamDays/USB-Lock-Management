// Engine/UsbEngine.TelegramBot.cs - Two-Way Telegram Remote Control Bot (Standalone Commands, Polling & Target Helpers)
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
        // ---------------- TWO-WAY TELEGRAM REMOTE CONTROL BOT ----------------

        public static bool ParseTelegramRemoteCommand(
            string rawText,
            string myMachineName,
            string myPcTag,
            out string commandOut,
            out int durationMinutesOut,
            out bool targetedToOtherPc)
        {
            string payload;
            return ParseTelegramRemoteCommand(rawText, myMachineName, myPcTag, string.Empty, string.Empty, string.Empty, out commandOut, out durationMinutesOut, out payload, out targetedToOtherPc);
        }

        public static bool ParseTelegramRemoteCommand(
            string rawText,
            string myMachineName,
            string myPcTag,
            string myPcGroup,
            out string commandOut,
            out int durationMinutesOut,
            out string payloadTextOut,
            out bool targetedToOtherPc)
        {
            return ParseTelegramRemoteCommand(rawText, myMachineName, myPcTag, string.Empty, myPcGroup, string.Empty, out commandOut, out durationMinutesOut, out payloadTextOut, out targetedToOtherPc);
        }

        private static bool MatchesPcOrGroupTarget(string targetArg, string myMachineName, string myDeviceId, string myLegacyTag, string myPcGroup, string myPcAlias, bool allowGroupAndAll)
        {
            bool origEmpty = string.IsNullOrWhiteSpace(targetArg);
            string clean = (targetArg ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (string.IsNullOrEmpty(clean)) return origEmpty && allowGroupAndAll;
            if (allowGroupAndAll && (string.Equals(clean, "all", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(clean, "semua", StringComparison.OrdinalIgnoreCase))) return true;

            bool matchName = !string.IsNullOrEmpty(myMachineName) && string.Equals(clean, myMachineName.Trim(), StringComparison.OrdinalIgnoreCase);
            bool matchDevId = !string.IsNullOrEmpty(myDeviceId) &&
                              (string.Equals(clean, myDeviceId.Trim(), StringComparison.OrdinalIgnoreCase) ||
                               clean.StartsWith(myDeviceId.Trim() + "-", StringComparison.OrdinalIgnoreCase));
            bool matchLegacy = !string.IsNullOrEmpty(myLegacyTag) &&
                               (string.Equals(clean, myLegacyTag.Trim(), StringComparison.OrdinalIgnoreCase) ||
                                clean.StartsWith(myLegacyTag.Trim() + "-", StringComparison.OrdinalIgnoreCase));
            bool matchAlias = !string.IsNullOrEmpty(myPcAlias) && string.Equals(clean, myPcAlias.Trim(), StringComparison.OrdinalIgnoreCase);
            bool matchGroup = allowGroupAndAll && !string.IsNullOrEmpty(myPcGroup) && string.Equals(clean, myPcGroup.Trim(), StringComparison.OrdinalIgnoreCase);
            return matchName || matchDevId || matchLegacy || matchAlias || matchGroup;
        }

        public static bool ParseTelegramRemoteCommand(
            string rawText,
            string myMachineName,
            string myDeviceId,
            string myLegacyTag,
            string myPcGroup,
            string myPcAlias,
            out string commandOut,
            out int durationMinutesOut,
            out string payloadTextOut,
            out bool targetedToOtherPc)
        {
            commandOut = string.Empty;
            durationMinutesOut = 15;
            payloadTextOut = string.Empty;
            targetedToOtherPc = false;

            if (string.IsNullOrWhiteSpace(rawText)) return false;
            string trimmed = rawText.Trim();
            if (!trimmed.StartsWith("/", StringComparison.Ordinal)) return false;

            string[] parts = trimmed.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return false;

            string verb = parts[0].ToLowerInvariant();
            int atIdx = verb.IndexOf('@');
            if (atIdx > 0) verb = verb.Substring(0, atIdx);

            // Perintah manajemen identitas/grup/cabut per PC spesifik: /grup <ID> <GRUP>, /alias <ID> <ALIAS>, /cabut <ID>
            if (verb == "/grup" || verb == "/group")
            {
                if (parts.Length < 3) return false;
                if (!MatchesPcOrGroupTarget(parts[1], myMachineName, myDeviceId, myLegacyTag, myPcGroup, myPcAlias, false))
                {
                    targetedToOtherPc = true;
                    return false;
                }
                payloadTextOut = string.Join(" ", parts, 2, parts.Length - 2).Trim();
                commandOut = "SET_GROUP";
                return true;
            }
            if (verb == "/alias" || verb == "/nama")
            {
                if (parts.Length < 3) return false;
                if (!MatchesPcOrGroupTarget(parts[1], myMachineName, myDeviceId, myLegacyTag, myPcGroup, myPcAlias, false))
                {
                    targetedToOtherPc = true;
                    return false;
                }
                payloadTextOut = string.Join(" ", parts, 2, parts.Length - 2).Trim();
                commandOut = "SET_ALIAS";
                return true;
            }
            if (verb == "/cabut" || verb == "/revoke")
            {
                if (parts.Length < 2) return false;
                if (!MatchesPcOrGroupTarget(parts[1], myMachineName, myDeviceId, myLegacyTag, myPcGroup, myPcAlias, false))
                {
                    targetedToOtherPc = true;
                    return false;
                }
                commandOut = "REVOKE_PC";
                return true;
            }

            // Perintah pesan layar: /pesan <teks> atau /pesan @GRUP <teks> atau /pesan ID: <teks>
            if (verb == "/pesan" || verb == "/msg" || verb == "/alert" || verb == "/siaran")
            {
                string rest = trimmed.Length > parts[0].Length ? trimmed.Substring(parts[0].Length).Trim() : string.Empty;
                if (string.IsNullOrEmpty(rest)) return false;
                // Target-only (/pesan @LAB or /pesan PC01:) without message text must never broadcast the target token to every PC
                if (rest.IndexOfAny(new char[] { ' ', '\t', '\r', '\n' }) < 0 &&
                    (rest.StartsWith("@", StringComparison.Ordinal) || rest.EndsWith(":", StringComparison.Ordinal)))
                {
                    return false;
                }

                int spIdx = rest.IndexOfAny(new char[] { ' ', '\t', '\r', '\n' });
                if (spIdx > 0)
                {
                    string firstTok = rest.Substring(0, spIdx).Trim();
                    string afterFirst = rest.Substring(spIdx).Trim();
                    bool explicitTargetSyntax = firstTok.StartsWith("@", StringComparison.Ordinal) || firstTok.EndsWith(":", StringComparison.Ordinal);
                    // TG-L7: Only treat first token as target when explicit @/: prefix is used (never strip "Semua" from normal broadcast prose!)
                    if (explicitTargetSyntax)
                    {
                        bool matchedSelf = MatchesPcOrGroupTarget(firstTok, myMachineName, myDeviceId, myLegacyTag, myPcGroup, myPcAlias, true);
                        if (matchedSelf && !string.IsNullOrEmpty(afterFirst))
                        {
                            payloadTextOut = afterFirst;
                            commandOut = "SCREEN_MSG";
                            return true;
                        }
                        if (!matchedSelf)
                        {
                            targetedToOtherPc = true;
                            return false;
                        }
                    }
                }

                payloadTextOut = rest;
                commandOut = "SCREEN_MSG";
                return true;
            }

            int argIdx = 1;
            if (verb == "/unlock" && parts.Length >= 2)
            {
                int parsedMins;
                if (int.TryParse(parts[1], out parsedMins) && parsedMins >= 1 && parsedMins <= 240)
                {
                    durationMinutesOut = parsedMins;
                    verb = "/unlock_n";
                    argIdx = 2;
                }
                else if (parts.Length >= 3 && int.TryParse(parts[2], out parsedMins) && parsedMins >= 1 && parsedMins <= 240)
                {
                    // TG-L8: Also accept /unlock <TARGET> <MINS>
                    durationMinutesOut = parsedMins;
                    verb = "/unlock_n";
                    argIdx = 1;
                }
            }
            else if (verb.StartsWith("/unlock", StringComparison.Ordinal) && verb.Length > 7)
            {
                int suffixMins;
                if (int.TryParse(verb.Substring(7), out suffixMins) && suffixMins >= 1 && suffixMins <= 240)
                {
                    durationMinutesOut = suffixMins;
                    verb = "/unlock_n";
                }
            }

            // Filter target opsional: ID unik 6 huruf, alias, nama PC, tag lama, nama grup/ruangan, atau "all"/"semua"
            if (parts.Length > argIdx)
            {
                string targetArg = parts[argIdx].Trim();
                if (!MatchesPcOrGroupTarget(targetArg, myMachineName, myDeviceId, myLegacyTag, myPcGroup, myPcAlias, true))
                {
                    targetedToOtherPc = true;
                    return false;
                }
            }

            if (verb == "/pc" || verb == "/fleet" || verb == "/online" || verb == "/daftar") { commandOut = "FLEET_PING"; return true; }
            if (verb == "/help" || verb == "/start" || verb == "/menu" || verb == "/bantuan" || verb == "/panel" || verb == "/kontrol") { commandOut = "PANEL_HOME"; return true; }
            if (verb == "/id" || verb == "/chatid") { commandOut = "CHAT_ID"; return true; }
            if (verb == "/status" || verb == "/cek" || verb == "/info") { commandOut = "PANEL_HOME"; return true; }
            if (verb == "/log" || verb == "/logs" || verb == "/riwayat") { commandOut = "PANEL_LOGS"; return true; }
            if (verb == "/usb" || verb == "/perangkat") { commandOut = "PANEL_USB"; return true; }
            if (verb == "/wl" || verb == "/whitelist") { commandOut = "PANEL_WL"; return true; }
            if (verb == "/bl" || verb == "/blacklist") { commandOut = "PANEL_BL"; return true; }
            if (verb == "/sys" || verb == "/sistem" || verb == "/perisai") { commandOut = "PANEL_SYS"; return true; }
            if (verb == "/pin" || verb == "/pinsementara") { commandOut = "TEMP_PIN"; return true; }
            if (verb == "/otp" || verb == "/kode") { commandOut = "PANEL_OTP"; return true; }
            if (verb == "/lock" || verb == "/ketat") { commandOut = "LOCK_FULL"; return true; }
            if (verb == "/kantor" || verb == "/ujian" || verb == "/safe") { commandOut = "LOCK_SAFE"; return true; }
            if (verb == "/print" || verb == "/readonly" || verb == "/bacasaja") { commandOut = "LOCK_RO"; return true; }
            if (verb == "/unlock" || verb == "/unlock_n") { commandOut = "TIMED_UNLOCK"; return true; }
            if (verb == "/buka" || verb == "/unlockall" || verb == "/open") { commandOut = "UNLOCK_ALL"; return true; }
            if (verb == "/screen" || verb == "/foto" || verb == "/ss") { commandOut = "SCREENSHOT"; return true; }
            if (verb == "/cam" || verb == "/webcam" || verb == "/kamera") { commandOut = "WEBCAM"; return true; }
            if (verb == "/lockws" || verb == "/kuncilayar" || verb == "/winl") { commandOut = "LOCK_WS"; return true; }
            if (verb == "/shutdown" || verb == "/matikan") { commandOut = "SHUTDOWN_PC"; return true; }
            if (verb == "/restart" || verb == "/reboot") { commandOut = "RESTART_PC"; return true; }
            if (verb == "/bataldaya" || verb == "/cancelshutdown") { commandOut = "CANCEL_POWER"; return true; }

            return false;
        }

        public static bool ParseTelegramCallbackData(
            string rawData,
            string myPcTag,
            out string actionCode,
            out string reqId,
            out bool targetedToOtherPc)
        {
            string subArg;
            return ParseTelegramCallbackData(rawData, myPcTag, string.Empty, out actionCode, out reqId, out subArg, out targetedToOtherPc);
        }

        public static bool ParseTelegramCallbackData(
            string rawData,
            string myPcTag,
            out string actionCode,
            out string arg1Out,
            out string arg2Out,
            out bool targetedToOtherPc)
        {
            return ParseTelegramCallbackData(rawData, myPcTag, string.Empty, out actionCode, out arg1Out, out arg2Out, out targetedToOtherPc);
        }

        public static bool ParseTelegramCallbackData(
            string rawData,
            string myDeviceId,
            string myLegacyTag,
            out string actionCode,
            out string arg1Out,
            out string arg2Out,
            out bool targetedToOtherPc)
        {
            actionCode = string.Empty;
            arg1Out = string.Empty;
            arg2Out = string.Empty;
            targetedToOtherPc = false;
            if (string.IsNullOrWhiteSpace(rawData)) return false;

            string[] parts = rawData.Trim().Split(':');
            if (parts.Length < 2) return false;

            string act = parts[0].Trim().ToUpperInvariant();
            string tag = parts[1].Trim();

            bool matchDev = !string.IsNullOrEmpty(myDeviceId) && string.Equals(tag, myDeviceId.Trim(), StringComparison.OrdinalIgnoreCase);
            bool matchLeg = !string.IsNullOrEmpty(myLegacyTag) && string.Equals(tag, myLegacyTag.Trim(), StringComparison.OrdinalIgnoreCase);
            if ((!string.IsNullOrEmpty(myDeviceId) || !string.IsNullOrEmpty(myLegacyTag)) && !matchDev && !matchLeg)
            {
                targetedToOtherPc = true;
                return false;
            }

            if (parts.Length >= 3) arg1Out = parts[2].Trim();
            if (parts.Length >= 4) arg2Out = parts[3].Trim();

            if (act == "U15" || act == "U60" || act == "WL" || act == "BL" || act == "UB" || act == "DENY" || act == "SCR" ||
                act == "PN" || act == "PM" || act == "MD" || act == "SY" || act == "UW" || act == "NOOP" ||
                act == "EN" || act == "RV" || act == "PX")
            {
                actionCode = act;
                return true;
            }
            return false;
        }

        public static string BuildTelegramReplyKeyboard(bool isCoordinator)
        {
            if (isCoordinator)
            {
                return "{\"keyboard\":[" +
                    "[{\"text\":\"🖥 Daftar PC\"},{\"text\":\"🎛 Kontrol Massal\"}]," +
                    "[{\"text\":\"🔑 PIN Sementara\"},{\"text\":\"🔍 Cari PC\"}]," +
                    "[{\"text\":\"📢 Pesan Layar\"},{\"text\":\"📘 Bantuan\"}]" +
                    "],\"resize_keyboard\":true,\"is_persistent\":true}";
            }
            return "{\"keyboard\":[" +
                "[{\"text\":\"🎛 Panel Kontrol\"},{\"text\":\"🔑 PIN Sementara\"}]," +
                "[{\"text\":\"📸 Tangkap Bukti\"},{\"text\":\"📢 Pesan Layar\"}]" +
                "],\"resize_keyboard\":true,\"is_persistent\":true}";
        }

        public static bool TryMapReplyKeyboardToCommand(string trimmedText, bool isCoordinator, out string mappedCmdOut)
        {
            mappedCmdOut = string.Empty;
            string t = (trimmedText ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(t) || t.StartsWith("/", StringComparison.Ordinal)) return false;
            string low = t.ToLowerInvariant();
            if (isCoordinator)
            {
                if (low == "🖥 daftar pc" || low == "daftar pc") { mappedCmdOut = "HUB_PC"; return true; }
                if (low == "🎛 kontrol massal" || low == "kontrol massal" || low == "🎛 panel kontrol" || low == "panel kontrol") { mappedCmdOut = "HUB_KONTROL"; return true; }
                if (low == "🔑 pin sementara" || low == "pin sementara") { mappedCmdOut = "HUB_PIN"; return true; }
                if (low == "🔍 cari pc" || low == "cari pc") { mappedCmdOut = "HUB_FIND"; return true; }
                if (low == "📢 pesan layar" || low == "pesan layar") { mappedCmdOut = "HUB_MSG_PICK"; return true; }
                if (low == "📘 bantuan" || low == "bantuan") { mappedCmdOut = "HUB_HELP"; return true; }
                return false;
            }
            if (low == "🎛 panel kontrol" || low == "panel kontrol") { mappedCmdOut = "ST_HOME"; return true; }
            if (low == "🔑 pin sementara" || low == "pin sementara") { mappedCmdOut = "ST_PIN"; return true; }
            if (low == "📸 tangkap bukti" || low == "tangkap bukti") { mappedCmdOut = "ST_CAPTURE"; return true; }
            if (low == "📢 pesan layar" || low == "pesan layar") { mappedCmdOut = "ST_MSG"; return true; }
            if (low == "📘 bantuan" || low == "bantuan") { mappedCmdOut = "ST_HELP"; return true; }
            return false;
        }

        public static void BuildTelegramHelpPanel(bool isCoordinator, string localTag, out string htmlOut, out string markupJsonOut)
        {
            StringBuilder h = new StringBuilder();
            h.AppendLine("📘 <b>PANDUAN BOT</b>");
            h.AppendLine("────────────────────");
            if (isCoordinator)
            {
                h.AppendLine("Gunakan tombol cepat di bawah layar:");
                h.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
                h.AppendLine("🖥 <b>Daftar PC</b> — Pilih grup, cek status &amp; kontrol PC");
                h.AppendLine("🎛 <b>Kontrol Massal</b> — Ubah mode semua PC");
                h.AppendLine("🔑 <b>PIN Sementara</b> — Kode buka USB 15 menit");
                h.AppendLine("🔍 <b>Cari PC</b> — Cari via nama, grup, atau ID");
                h.AppendLine("📢 <b>Pesan Layar</b> — Kirim pesan ke layar PC");
                h.AppendLine("⚡ <b>Daya PC</b> — Hidupkan, Restart, Matikan (di Panel PC)");
                h.AppendLine("────────────────────");
                h.Append("🔒 <i>Whitelist, sistem, update &amp; log dikelola di PC Server.</i>");
                htmlOut = h.ToString();
                markupJsonOut = WrapInlineRows(new List<string> {
                    MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                });
            }
            else
            {
                h.AppendLine("Gunakan tombol cepat di bawah layar:");
                h.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
                h.AppendLine("🎛 <b>Panel Kontrol</b> — Mode USB, Kunci Win+L &amp; Daya PC");
                h.AppendLine("🔑 <b>PIN Sementara</b> — Kode buka USB 15 menit");
                h.AppendLine("📸 <b>Tangkap Bukti</b> — Ambil foto layar / webcam");
                h.AppendLine("📢 <b>Pesan Layar</b> — Tampilkan pesan di layar PC");
                h.AppendLine("────────────────────");
                h.Append("🔒 <i>Pengaturan lanjutan dikelola dari aplikasi PC ini.</i>");
                string closeCb = !string.IsNullOrEmpty(localTag) ? ("CLOSE:" + localTag.Trim()) : "CLOSE:1";
                htmlOut = h.ToString();
                markupJsonOut = WrapInlineRows(new List<string> {
                    MakeInlineRow(MakeInlineBtn("✖ Tutup", closeCb))
                });
            }
        }

        private static string MakeInlineBtn(string text, string cbData)
        {
            return string.Format("{{\"text\":\"{0}\",\"callback_data\":\"{1}\"}}",
                EscapeJsonString(text),
                EscapeJsonString(cbData));
        }

        private static string MakeInlineRow(params string[] buttons)
        {
            return "[" + string.Join(",", buttons) + "]";
        }

        private static string WrapInlineRows(List<string> rows)
        {
            return "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        private static string BuildStampedDecisionMarkup(string pcTag, string statusLabel)
        {
            string tag = string.IsNullOrEmpty(pcTag) ? "PC01" : pcTag.Trim();
            List<string> rows = new List<string>();
            rows.Add(MakeInlineRow(MakeInlineBtn("✓ " + statusLabel, "NOOP:" + tag)));
            rows.Add(MakeInlineRow(MakeInlineBtn("🎛 Panel Kontrol", "PN:" + tag + ":NEW"), MakeInlineBtn("📸 Foto Layar", "PM:" + tag + ":SCR")));
            return WrapInlineRows(rows);
        }

        private static string BuildHubStampedDecisionMarkup(string devId, string statusLabel)
        {
            string id = string.IsNullOrEmpty(devId) ? "PC01" : devId.Trim().ToUpperInvariant();
            List<string> rows = new List<string>();
            rows.Add(MakeInlineRow(MakeInlineBtn("✓ " + statusLabel, "NOOP:" + id)));
            rows.Add(MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + id), MakeInlineBtn("📸 Foto Layar", "FA:" + id + ":SCR")));
            return WrapInlineRows(rows);
        }

        private static string BuildCaptureFollowupMarkup(string pcTag, bool isWebcam)
        {
            return BuildCaptureFollowupMarkup(pcTag, isWebcam, false);
        }

        private static string BuildCaptureFollowupMarkup(string pcTag, bool isWebcam, bool isHubMode)
        {
            string tag = string.IsNullOrEmpty(pcTag) ? "PC01" : pcTag.Trim();
            List<string> rows = new List<string>();
            string pfx = isHubMode ? ("FA:" + tag + ":") : ("PM:" + tag + ":");
            if (isWebcam)
            {
                rows.Add(MakeInlineRow(MakeInlineBtn("🔄 Ambil Ulang", pfx + "CAM"), MakeInlineBtn("📸 Foto Layar", pfx + "SCR")));
            }
            else
            {
                rows.Add(MakeInlineRow(MakeInlineBtn("🔄 Ambil Ulang", pfx + "SCR"), MakeInlineBtn("📷 Foto Webcam", pfx + "CAM")));
            }
            if (isHubMode)
            {
                rows.Add(MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + tag), MakeInlineBtn("✖ Tutup", "CLOSE:1")));
            }
            else
            {
                rows.Add(MakeInlineRow(MakeInlineBtn("🎛 Panel Kontrol", "PN:" + tag + ":NEW"), MakeInlineBtn("✖ Tutup", "CLOSE:" + tag)));
            }
            return WrapInlineRows(rows);
        }

        private static string FormatModuleStateLabel(string st)
        {
            if (st == "Locked") return "Kunci";
            if (st == "ReadOnly") return "Baca Saja";
            return "Buka";
        }

        public void BuildTelegramInteractivePanel(string viewCode, out string htmlOut, out string markupJsonOut)
        {
            DashboardState ds = GetDashboardData();
            string pc = !string.IsNullOrEmpty(ds.PcAlias) ? (ds.PcAlias + " (" + Environment.MachineName + ")") : Environment.MachineName;
            string tag = GetLocalDeviceUniqueId();
            string nowClock = DateTime.Now.ToString("HH:mm");
            string view = (viewCode ?? "HOME").Trim().ToUpperInvariant();

            StringBuilder sb = new StringBuilder();
            List<string> rows = new List<string>();

            if (view == "MODS")
            {
                sb.AppendLine(string.Format("⚙️ <b>SAKLAR USB</b> · <code>{0}</code>", EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                sb.AppendLine(string.Format("Mode aktif: <b>{0}</b>", EscapeTelegramHtml(ds.LiveModeLabel)));
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>Klik tombol untuk ubah status · {0}</i>", nowClock));

                rows.Add(MakeInlineRow(
                    MakeInlineBtn("💾 Penyimpanan: " + FormatModuleStateLabel(ds.StorageState), "MD:" + tag + ":Storage"),
                    MakeInlineBtn("📱 Kabel HP: " + FormatModuleStateLabel(ds.MtpState), "MD:" + tag + ":Mtp")));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn("🌐 Tethering: " + FormatModuleStateLabel(ds.TetherState), "MD:" + tag + ":Tether"),
                    MakeInlineBtn("📡 WiFi/BT: " + FormatModuleStateLabel(ds.WifiBtState), "MD:" + tag + ":WifiBt")));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn("💿 CD/DVD: " + FormatModuleStateLabel(ds.CdRomState), "MD:" + tag + ":CdRom"),
                    MakeInlineBtn("🔌 Port Baru: " + FormatModuleStateLabel(ds.PortNewState), "MD:" + tag + ":PortNew")));
                rows.Add(MakeInlineRow(MakeInlineBtn("🛡 Pengaturan Sistem ▶", "PN:" + tag + ":SYS"), MakeInlineBtn("🔄 Segarkan", "PN:" + tag + ":MODS")));
                rows.Add(MakeInlineRow(MakeInlineBtn("◀ Panel Kontrol", "PN:" + tag + ":HOME"), MakeInlineBtn("✖ Tutup", "CLOSE:" + tag)));
            }
            else if (view == "SYS")
            {
                sb.AppendLine(string.Format("🛡 <b>PENGATURAN SISTEM</b> · <code>{0}</code>", EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                string unpInfo = ds.AntiUnplugEnabled ? (" · Anti-Cabut: <code>" + ds.AntiUnplugCount + " alat</code>") : "";
                sb.AppendLine(string.Format("Instalasi: <code>{0}</code>{1}", ds.SystemInstalled ? "Program Files" : "Portabel", unpInfo));
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>Klik tombol untuk aktif/nonaktifkan · {0}</i>", nowClock));

                rows.Add(MakeInlineRow(
                    MakeInlineBtn("🛡 Virus USB: " + (ds.MalwareShieldEnabled ? "Aktif" : "Mati"), "SY:" + tag + ":MAL"),
                    MakeInlineBtn("⚡ Anti-BadUSB: " + (ds.AntiBadUsbEnabled ? "Aktif" : "Mati"), "SY:" + tag + ":BAD")));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn("🚨 Anti-Cabut: " + (ds.AntiUnplugEnabled ? "Aktif" : "Mati"), "SY:" + tag + ":UNP"),
                    MakeInlineBtn("🔑 Regedit: " + (ds.LockRegedit ? "Kunci" : "Buka"), "SY:" + tag + ":REG")));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn("⚙️ Device Mgr: " + (ds.LockDeviceManager ? "Kunci" : "Buka"), "SY:" + tag + ":DEV"),
                    MakeInlineBtn("📊 Task Mgr: " + (ds.LockTaskManager ? "Kunci" : "Buka"), "SY:" + tag + ":TSK")));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn("💻 CMD/PS: " + (ds.LockTerminal ? "Kunci" : "Buka"), "SY:" + tag + ":TRM"),
                    MakeInlineBtn("💾 DiskPart: " + (ds.LockDiskPart ? "Kunci" : "Buka"), "SY:" + tag + ":DP")));
                rows.Add(MakeInlineRow(MakeInlineBtn("◀ Saklar USB", "PN:" + tag + ":MODS"), MakeInlineBtn("🎛 Panel Kontrol", "PN:" + tag + ":HOME")));
                rows.Add(MakeInlineRow(MakeInlineBtn("🔄 Segarkan", "PN:" + tag + ":SYS"), MakeInlineBtn("✖ Tutup", "CLOSE:" + tag)));
            }
            else if (view == "USB")
            {
                sb.AppendLine(string.Format("🔌 <b>Daftar USB ({0})</b> · <code>{1}</code>", ds.Connected.Count, EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                if (ds.Connected.Count == 0)
                {
                    sb.AppendLine("Tidak ada perangkat USB terhubung.");
                }
                else
                {
                    int addedBtns = 0;
                    int maxUsbShow = Math.Min(ds.Connected.Count, 15);
                    for (int i = 0; i < maxUsbShow; i++)
                    {
                        ConnectedUsbItem ci = ds.Connected[i];
                        string dot = ci.Active ? "🟢" : "⚪";
                        string prTag = ci.IsMasterKey ? " (Kunci Admin)" : (ci.Blacklisted ? " (Blacklist)" : (ci.Whitelisted ? " (Whitelist)" : (ci.Protected ? " (Dilindungi)" : "")));
                        sb.AppendLine(string.Format("{0} <b>{1}</b>{2}",
                            dot,
                            EscapeTelegramHtml(ci.Name),
                            prTag));

                        if (!ci.Protected && !ci.IsMasterKey && addedBtns < 4)
                        {
                            string h4 = ComputeShortHash4(ci.InstanceId);
                            string shortNm = ci.Name.Length > 14 ? (ci.Name.Substring(0, 13) + "…") : ci.Name;
                            if (!ci.Whitelisted && !ci.Blacklisted)
                            {
                                rows.Add(MakeInlineRow(
                                    MakeInlineBtn("✅ WL: " + shortNm, "UW:" + tag + ":A:" + h4),
                                    MakeInlineBtn("🚫 Blacklist", "UW:" + tag + ":B:" + h4)));
                                addedBtns++;
                            }
                        }
                    }
                    if (ds.Connected.Count > maxUsbShow)
                    {
                        sb.AppendLine(string.Format("<i>... dan {0} perangkat lainnya</i>", ds.Connected.Count - maxUsbShow));
                    }
                }
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>Daftar perangkat terhubung · {0}</i>", nowClock));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn(string.Format("✅ Whitelist ({0})", ds.Whitelist.Count), "PN:" + tag + ":WL"),
                    MakeInlineBtn(string.Format("🚫 Blacklist ({0})", ds.Blacklist.Count), "PN:" + tag + ":BL")));
                rows.Add(MakeInlineRow(MakeInlineBtn("🔄 Segarkan", "PN:" + tag + ":USB"), MakeInlineBtn("✖ Tutup", "CLOSE:" + tag)));
            }
            else if (view == "WL")
            {
                sb.AppendLine(string.Format("✅ <b>Daftar Whitelist ({0})</b> · <code>{1}</code>", ds.Whitelist.Count, EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                if (ds.Whitelist.Count == 0)
                {
                    sb.AppendLine("Whitelist kosong.");
                }
                else
                {
                    int remBtns = 0;
                    int maxWlShow = Math.Min(ds.Whitelist.Count, 15);
                    for (int i = 0; i < maxWlShow; i++)
                    {
                        WhitelistItem wi = ds.Whitelist[i];
                        string idPart = !string.IsNullOrEmpty(wi.SerialNumber) ? ("<code>SN:" + EscapeTelegramHtml(wi.SerialNumber) + "</code>") : "Semua Tipe";
                        sb.AppendLine(string.Format("{0}. <b>{1}</b> · {2} · {3}",
                            i + 1,
                            EscapeTelegramHtml(wi.Name),
                            EscapeTelegramHtml(wi.ExpiresLabel),
                            idPart));

                        if (remBtns < 5)
                        {
                            string h4 = ComputeShortHash4(wi.InstanceId);
                            string shortNm = wi.Name.Length > 20 ? (wi.Name.Substring(0, 19) + "…") : wi.Name;
                            rows.Add(MakeInlineRow(MakeInlineBtn("🗑 Hapus: " + shortNm, "UW:" + tag + ":R:" + h4)));
                            remBtns++;
                        }
                    }
                    if (ds.Whitelist.Count > maxWlShow)
                    {
                        sb.AppendLine(string.Format("<i>... dan {0} entri Whitelist lainnya</i>", ds.Whitelist.Count - maxWlShow));
                    }
                }
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>Perangkat yang diizinkan · {0}</i>", nowClock));
                rows.Add(MakeInlineRow(MakeInlineBtn("◀ Daftar USB", "PN:" + tag + ":USB"), MakeInlineBtn(string.Format("🚫 Blacklist ({0})", ds.Blacklist.Count), "PN:" + tag + ":BL")));
                rows.Add(MakeInlineRow(MakeInlineBtn("◀ Panel Kontrol", "PN:" + tag + ":HOME"), MakeInlineBtn("🔄 Segarkan", "PN:" + tag + ":WL")));
            }
            else if (view == "BL")
            {
                sb.AppendLine(string.Format("🚫 <b>Daftar Blacklist ({0})</b> · <code>{1}</code>", ds.Blacklist.Count, EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                if (ds.Blacklist.Count == 0)
                {
                    sb.AppendLine("Blacklist kosong.");
                }
                else
                {
                    int remBtns = 0;
                    int maxBlShow = Math.Min(ds.Blacklist.Count, 15);
                    for (int i = 0; i < maxBlShow; i++)
                    {
                        BlacklistItem bi = ds.Blacklist[i];
                        string idPart = !string.IsNullOrEmpty(bi.SerialNumber) ? ("<code>SN:" + EscapeTelegramHtml(bi.SerialNumber) + "</code>") : "Semua Tipe";
                        sb.AppendLine(string.Format("{0}. <b>{1}</b> · {2}",
                            i + 1,
                            EscapeTelegramHtml(bi.Name),
                            idPart));

                        if (remBtns < 5)
                        {
                            string blKey = !string.IsNullOrEmpty(bi.InstanceId) ? bi.InstanceId : bi.HardwareId;
                            string h4 = ComputeShortHash4(blKey);
                            string shortNm = bi.Name.Length > 20 ? (bi.Name.Substring(0, 19) + "…") : bi.Name;
                            rows.Add(MakeInlineRow(MakeInlineBtn("✅ Cabut: " + shortNm, "UW:" + tag + ":UB:" + h4)));
                            remBtns++;
                        }
                    }
                    if (ds.Blacklist.Count > maxBlShow)
                    {
                        sb.AppendLine(string.Format("<i>... dan {0} entri Blacklist lainnya</i>", ds.Blacklist.Count - maxBlShow));
                    }
                }
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>Perangkat yang selalu diblokir · {0}</i>", nowClock));
                rows.Add(MakeInlineRow(MakeInlineBtn("◀ Daftar USB", "PN:" + tag + ":USB"), MakeInlineBtn(string.Format("✅ Whitelist ({0})", ds.Whitelist.Count), "PN:" + tag + ":WL")));
                rows.Add(MakeInlineRow(MakeInlineBtn("◀ Panel Kontrol", "PN:" + tag + ":HOME"), MakeInlineBtn("🔄 Segarkan", "PN:" + tag + ":BL")));
            }
            else if (view == "LOGS")
            {
                sb.AppendLine(string.Format("📜 <b>DAFTAR LOG</b> · <code>{0}</code>", EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                sb.AppendLine(string.Format("Karantina: <b>{0} file</b>", ds.QuarantineItems.Count));
                sb.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
                int count = Math.Min(10, ds.LogEntries.Count);
                if (count == 0)
                {
                    sb.AppendLine("Belum ada log.");
                }
                else
                {
                    for (int i = 0; i < count; i++)
                    {
                        LogEntryItem le = ds.LogEntries[i];
                        string msgClip = le.Message ?? "";
                        if (msgClip.Length > 54) msgClip = msgClip.Substring(0, 51) + "...";
                        sb.AppendLine(string.Format("<code>{0}</code> [{1}] {2}",
                            EscapeTelegramHtml(le.Time),
                            EscapeTelegramHtml(le.Badge),
                            EscapeTelegramHtml(msgClip)));
                    }
                }
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>10 aktivitas terbaru · {0}</i>", nowClock));
                rows.Add(MakeInlineRow(MakeInlineBtn("◀ Panel Kontrol", "PN:" + tag + ":HOME"), MakeInlineBtn("🔄 Segarkan", "PN:" + tag + ":LOGS")));
                rows.Add(MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:" + tag)));
            }
            else if (view == "OTP")
            {
                bool pinActive = (ds.FleetRole == "Coordinator") ? ds.ClientPolicy.PinEnabled : ds.PinEnabled;
                sb.AppendLine(string.Format("🔑 <b>PIN SEMENTARA</b> · <code>{0}</code>", EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                if (!pinActive)
                {
                    sb.AppendLine("PIN Pengaman belum aktif.");
                    sb.AppendLine("Aktifkan di menu <b>PIN &amp; Akses</b> pada aplikasi.");
                }
                else
                {
                    string pin6 = GetCurrentServerTempPin();
                    int remS;
                    GetServerTempPinSlotAndRemainingSeconds(DateTime.UtcNow, out remS);
                    sb.AppendLine(string.Format("Kode: <code>{0}</code> · Sisa <code>{1:00}:{2:00}</code>", EscapeTelegramHtml(pin6), remS / 60, remS % 60));
                    sb.AppendLine("Sekali pakai · buka USB 15 menit.");
                }
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>Berganti otomatis tiap 5 menit · {0}</i>", nowClock));

                rows.Add(MakeInlineRow(MakeInlineBtn("⏱ Buka 15 Menit", "PM:" + tag + ":U15"), MakeInlineBtn("🔄 Perbarui PIN", "PN:" + tag + ":OTP")));
                rows.Add(MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:" + tag)));
            }
            else
            {
                // HOME View (Clean Panel Kontrol — zero duplication with bottom Reply Keyboard!)
                string statusExtra = string.Empty;
                if (ds.TimedUnlockActive)
                {
                    TimeSpan rem = ds.TimedUnlockUntilUtc - DateTime.UtcNow;
                    int rm = Math.Max(0, (int)rem.TotalMinutes);
                    int rs = Math.Max(0, rem.Seconds);
                    statusExtra = string.Format(" (<code>{0:00}:{1:00}</code>)", rm, rs);
                }

                string grpBadge = string.IsNullOrEmpty(ds.PcGroupName) ? "" : (" · Grup: <code>" + EscapeTelegramHtml(ds.PcGroupName) + "</code>");
                string bootTag = ds.IsSafeModeBoot ? (" · Boot: <b>" + EscapeTelegramHtml(ds.BootModeLabel) + "</b>") : "";
                sb.AppendLine(string.Format("🎛 <b>PANEL KONTROL</b> · <code>{0}</code>", EscapeTelegramHtml(pc)));
                sb.AppendLine("────────────────────");
                sb.AppendLine(string.Format("Mode: <b>{0}</b>{1}", EscapeTelegramHtml(ds.LiveModeLabel), statusExtra));
                sb.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
                sb.AppendLine(string.Format("User: <code>{0}</code>{1}{2}", EscapeTelegramHtml(NativeWin32.GetActiveInteractiveUserName()), grpBadge, bootTag));
                sb.AppendLine("────────────────────");
                sb.Append(string.Format("🔒 <i>Kontrol langsung PC ini · {0}</i>", nowClock));

                bool isFull = (!ds.TimedUnlockActive && !ds.MasterKeyUnlockActive && ds.LiveMode == "Full");
                bool isSafe = (!ds.TimedUnlockActive && !ds.MasterKeyUnlockActive && ds.LiveMode == "Safe");
                bool isRo   = (!ds.TimedUnlockActive && !ds.MasterKeyUnlockActive && ds.LiveMode == "ReadOnly");
                bool isOpen = (!ds.TimedUnlockActive && !ds.MasterKeyUnlockActive && ds.LiveMode == "Open");

                rows.Add(MakeInlineRow(
                    MakeInlineBtn((isFull ? "✅ " : "🔒 ") + "Mode Ketat", "PM:" + tag + ":FULL"),
                    MakeInlineBtn((isSafe ? "✅ " : "🛡 ") + "Kantor / Ujian", "PM:" + tag + ":SAFE")));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn((isRo ? "✅ " : "🖨 ") + "Tempat Print", "PM:" + tag + ":RO"),
                    MakeInlineBtn((ds.TimedUnlockActive ? "✅ " : "⏱ ") + "Buka 15 Menit", "PM:" + tag + ":U15")));
                rows.Add(MakeInlineRow(
                    MakeInlineBtn((isOpen ? "✅ " : "🔓 ") + "Buka Semua", "PM:" + tag + ":OPEN"),
                    MakeInlineBtn("🔐 Kunci Win+L", "PM:" + tag + ":LOCKWS")));
                if (ds.FleetRole != "Coordinator")
                {
                    rows.Add(MakeInlineRow(
                        MakeInlineBtn("🔄 Restart PC", "PM:" + tag + ":RSASK"),
                        MakeInlineBtn("⏻ Matikan PC", "PM:" + tag + ":SHASK")));
                }
                rows.Add(MakeInlineRow(
                    MakeInlineBtn("🔄 Segarkan", "PN:" + tag + ":HOME"),
                    MakeInlineBtn("✖ Tutup", "CLOSE:" + tag)));
            }

            htmlOut = sb.ToString().TrimEnd();
            markupJsonOut = WrapInlineRows(rows);
        }

        public void BuildTelegramFleetCard(out string htmlOut, out string markupJsonOut)
        {
            DashboardState ds = GetDashboardData();
            string pc = !string.IsNullOrEmpty(ds.PcAlias) ? (ds.PcAlias + " (" + Environment.MachineName + ")") : Environment.MachineName;
            string tag = GetLocalDeviceUniqueId();
            string grp = string.IsNullOrEmpty(ds.PcGroupName) ? "-" : ds.PcGroupName;
            htmlOut = string.Format(
                "🟢 <b>{0}</b> · {2}\n" +
                "<code>{3}</code> · USB {4} · WL {5} · BL {6}",
                EscapeTelegramHtml(pc),
                EscapeTelegramHtml(tag),
                EscapeTelegramHtml(grp),
                EscapeTelegramHtml(ds.LiveModeLabel),
                ds.Connected.Count,
                ds.Whitelist.Count,
                ds.Blacklist.Count,
                EscapeTelegramHtml(ds.BootModeLabel));

            List<string> rows = new List<string>();
            rows.Add(MakeInlineRow(
                MakeInlineBtn("🎛 Panel Kontrol", "PN:" + tag + ":NEW"),
                MakeInlineBtn("📸 Foto Layar", "PM:" + tag + ":SCR")));
            markupJsonOut = WrapInlineRows(rows);
        }

        private bool AddConnectedUsbToBlacklistByHash(string hash4, out string deviceNameOut)
        {
            deviceNameOut = string.Empty;
            if (string.IsNullOrEmpty(hash4)) return false;
            DashboardState ds = GetDashboardData();
            for (int i = 0; i < ds.Connected.Count; i++)
            {
                ConnectedUsbItem ci = ds.Connected[i];
                if (string.Equals(ComputeShortHash4(ci.InstanceId), hash4, StringComparison.OrdinalIgnoreCase))
                {
                    if (AddBlacklistEx(ci.InstanceId, ci.HasUniqueSerial ? "Serial" : "Model", "Dimasukkan lewat Panel Telegram"))
                    {
                        deviceNameOut = ci.Name;
                        return true;
                    }
                }
            }
            return false;
        }

        private bool RemoveBlacklistByHash(string hash4, out string removedNameOut)
        {
            removedNameOut = string.Empty;
            if (string.IsNullOrEmpty(hash4)) return false;
            DashboardState ds = GetDashboardData();
            for (int i = 0; i < ds.Blacklist.Count; i++)
            {
                BlacklistItem bi = ds.Blacklist[i];
                string blKey = !string.IsNullOrEmpty(bi.InstanceId) ? bi.InstanceId : bi.HardwareId;
                if (string.Equals(ComputeShortHash4(blKey), hash4, StringComparison.OrdinalIgnoreCase))
                {
                    // V21-L5: Only report success when RemoveBlacklist actually removed the entry!
                    if (RemoveBlacklist(blKey))
                    {
                        removedNameOut = bi.Name;
                        return true;
                    }
                    return false;
                }
            }
            return false;
        }

        private bool ToggleModuleFromTelegram(string modName, out string toastOut)
        {
            toastOut = "Diperbarui";
            DashboardState ds = GetDashboardData();
            if (string.Equals(modName, "Storage", StringComparison.OrdinalIgnoreCase))
            {
                string next = ds.StorageState == "Open" ? "ReadOnly" : (ds.StorageState == "ReadOnly" ? "Locked" : "Open");
                SetModule("Storage", next);
                toastOut = "Penyimpanan USB -> " + FormatModuleStateLabel(next);
                return true;
            }
            if (string.Equals(modName, "Mtp", StringComparison.OrdinalIgnoreCase))
            {
                string next = ds.MtpState == "Locked" ? "Open" : "Locked";
                SetModule("Mtp", next);
                toastOut = "Kabel HP -> " + FormatModuleStateLabel(next);
                return true;
            }
            if (string.Equals(modName, "Tether", StringComparison.OrdinalIgnoreCase))
            {
                string next = ds.TetherState == "Locked" ? "Open" : "Locked";
                SetModule("Tether", next);
                toastOut = "Tethering -> " + FormatModuleStateLabel(next);
                return true;
            }
            if (string.Equals(modName, "WifiBt", StringComparison.OrdinalIgnoreCase))
            {
                string next = ds.WifiBtState == "Locked" ? "Open" : "Locked";
                SetModule("WifiBt", next);
                toastOut = "WiFi/BT -> " + FormatModuleStateLabel(next);
                return true;
            }
            if (string.Equals(modName, "CdRom", StringComparison.OrdinalIgnoreCase))
            {
                string next = ds.CdRomState == "Locked" ? "Open" : "Locked";
                SetModule("CdRom", next);
                toastOut = "CD/DVD -> " + FormatModuleStateLabel(next);
                return true;
            }
            if (string.Equals(modName, "PortNew", StringComparison.OrdinalIgnoreCase))
            {
                string next = ds.PortNewState == "Locked" ? "Open" : "Locked";
                SetModule("PortNew", next);
                toastOut = "Port Baru -> " + FormatModuleStateLabel(next);
                return true;
            }
            return false;
        }

        private bool ToggleSystemShieldFromTelegram(string keyCode, out string toastOut)
        {
            toastOut = "Diperbarui";
            DashboardState ds = GetDashboardData();
            string k = (keyCode ?? "").Trim().ToUpperInvariant();
            if (k == "MAL")
            {
                bool next = !ds.MalwareShieldEnabled;
                SetMalwareShieldEnabled(next);
                toastOut = "Perisai Virus: " + (next ? "Aktif" : "Mati");
                return true;
            }
            if (k == "BAD")
            {
                bool next = !ds.AntiBadUsbEnabled;
                SetAntiBadUsbEnabled(next);
                toastOut = "Anti-BadUSB: " + (next ? "Aktif" : "Mati");
                return true;
            }
            if (k == "UNP")
            {
                bool next = !ds.AntiUnplugEnabled;
                int cnt = SetAntiUnplugEnabled(next);
                toastOut = next ? string.Format("Anti-Cabut Aktif ({0} alat)", cnt) : "Anti-Cabut: Mati";
                return true;
            }

            bool r = ds.LockRegedit;
            bool d = ds.LockDeviceManager;
            bool t = ds.LockTaskManager;
            bool m = ds.LockTerminal;
            bool p = ds.LockDiskPart;
            if (k == "REG") { r = !r; toastOut = "Regedit: " + (r ? "Terkunci" : "Terbuka"); }
            else if (k == "DEV") { d = !d; toastOut = "Device Mgr: " + (d ? "Terkunci" : "Terbuka"); }
            else if (k == "TSK") { t = !t; toastOut = "Task Mgr: " + (t ? "Terkunci" : "Terbuka"); }
            else if (k == "TRM") { m = !m; toastOut = "CMD/PS: " + (m ? "Terkunci" : "Terbuka"); }
            else if (k == "DP")  { p = !p; toastOut = "DiskPart: " + (p ? "Terkunci" : "Terbuka"); }
            else return false;

            SetSystemLockOptions(r, d, t, m, p);
            return true;
        }

        private bool AddConnectedUsbToWhitelistByHash(string hash4, out string deviceNameOut)
        {
            deviceNameOut = string.Empty;
            if (string.IsNullOrEmpty(hash4)) return false;
            DashboardState ds = GetDashboardData();
            for (int i = 0; i < ds.Connected.Count; i++)
            {
                ConnectedUsbItem ci = ds.Connected[i];
                if (string.Equals(ComputeShortHash4(ci.InstanceId), hash4, StringComparison.OrdinalIgnoreCase))
                {
                    if (AddWhitelistEx(ci.InstanceId, "Serial", 0))
                    {
                        deviceNameOut = ci.Name;
                        return true;
                    }
                }
            }
            return false;
        }

        private bool RemoveWhitelistByHash(string hash4, out string removedNameOut)
        {
            removedNameOut = string.Empty;
            if (string.IsNullOrEmpty(hash4)) return false;
            DashboardState ds = GetDashboardData();
            for (int i = 0; i < ds.Whitelist.Count; i++)
            {
                WhitelistItem wi = ds.Whitelist[i];
                if (string.Equals(ComputeShortHash4(wi.InstanceId), hash4, StringComparison.OrdinalIgnoreCase))
                {
                    if (!RemoveWhitelist(wi.InstanceId)) return false;
                    removedNameOut = wi.Name;
                    return true;
                }
            }
            return false;
        }

        private static bool EditTelegramHtmlMessage(string botToken, string chatId, int messageId, string htmlText, string replyMarkupJson)
        {
            string normToken = NormalizeTelegramBotToken(botToken);
            if (string.IsNullOrEmpty(normToken) || string.IsNullOrEmpty(chatId) || messageId <= 0) return false;
            if (!string.IsNullOrEmpty(htmlText) && htmlText.Length > 4000)
            {
                htmlText = SanitizeAgentTelegramHtml(htmlText, 3950);
            }

            string url = string.Format("https://api.telegram.org/bot{0}/editMessageText", normToken);
            string payload = string.IsNullOrWhiteSpace(replyMarkupJson)
                ? string.Format("{{\"chat_id\":\"{0}\",\"message_id\":{1},\"text\":\"{2}\",\"parse_mode\":\"HTML\",\"disable_web_page_preview\":true}}",
                    EscapeJsonString(chatId.Trim()), messageId, EscapeJsonString(htmlText))
                : string.Format("{{\"chat_id\":\"{0}\",\"message_id\":{1},\"text\":\"{2}\",\"parse_mode\":\"HTML\",\"disable_web_page_preview\":true,\"reply_markup\":{3}}}",
                    EscapeJsonString(chatId.Trim()), messageId, EscapeJsonString(htmlText), replyMarkupJson);

            int code;
            string body, err;
            if (PostJsonHttpDetailed(url, payload, out code, out body, out err)) return true;
            if (!string.IsNullOrEmpty(body) && body.IndexOf("message is not modified", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
            return false;
        }

        private static bool EditTelegramReplyMarkup(string botToken, string chatId, int messageId, string replyMarkupJson)
        {
            string normToken = NormalizeTelegramBotToken(botToken);
            if (string.IsNullOrEmpty(normToken) || string.IsNullOrEmpty(chatId) || messageId <= 0 || string.IsNullOrWhiteSpace(replyMarkupJson)) return false;

            string url = string.Format("https://api.telegram.org/bot{0}/editMessageReplyMarkup", normToken);
            string payload = string.Format("{{\"chat_id\":\"{0}\",\"message_id\":{1},\"reply_markup\":{2}}}",
                EscapeJsonString(chatId.Trim()), messageId, replyMarkupJson);

            int code;
            string body, err;
            if (PostJsonHttpDetailed(url, payload, out code, out body, out err)) return true;
            if (!string.IsNullOrEmpty(body) && body.IndexOf("message is not modified", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
            return false;
        }

        private static bool DeleteTelegramMessage(string botToken, string chatId, int messageId, out int httpStatusOut)
        {
            httpStatusOut = 0;
            string normToken = NormalizeTelegramBotToken(botToken);
            if (string.IsNullOrEmpty(normToken) || string.IsNullOrEmpty(chatId) || messageId <= 0) return false;
            string url = string.Format("https://api.telegram.org/bot{0}/deleteMessage", normToken);
            string payload = string.Format("{{\"chat_id\":\"{0}\",\"message_id\":{1}}}",
                EscapeJsonString(chatId.Trim()), messageId);
            string body, err;
            return PostJsonHttpDetailed(url, payload, out httpStatusOut, out body, out err);
        }

        private static void CloseTelegramPanelMessage(string botToken, string chatId, int messageId, bool isPhoto)
        {
            if (messageId <= 0) return;
            int delCode;
            if (DeleteTelegramMessage(botToken, chatId, messageId, out delCode)) return;
            // Only fallback to edit when Telegram returns HTTP 400 (e.g. >48h old or no delete perms); never double-stall on network outage / 429!
            if (delCode != 400) return;
            if (isPhoto)
            {
                EditTelegramReplyMarkup(botToken, chatId, messageId, "{\"inline_keyboard\":[]}");
            }
            else
            {
                EditTelegramHtmlMessage(botToken, chatId, messageId, "<i>Panel ditutup.</i>", "{\"inline_keyboard\":[]}");
            }
        }

        private static bool SendTelegramHtmlSimple(string botToken, string chatId, string htmlText, string replyMarkupJson)
        {
            int c;
            string b, e;
            return SendTelegramHtmlMessageDetailed(NormalizeTelegramBotToken(botToken), chatId, htmlText, replyMarkupJson, out c, out b, out e);
        }

        private void SendTelegramWelcomeWithKeyboard(string botToken, string chatId, bool isCoordinator, FleetHubServer hub)
        {
            StringBuilder h = new StringBuilder();
            h.AppendLine("🛡 <b>USB LOCK MANAGEMENT</b>");
            h.AppendLine("────────────────────");
            if (isCoordinator)
            {
                List<FleetNodeRecord> nodes = hub != null ? hub.ListNodesSnapshot() : null;
                long nowU = FleetCrypto.NowUnix();
                int onC = 0, offC = 0, pndC = 0;
                for (int i = 0; nodes != null && i < nodes.Count; i++)
                {
                    FleetNodeRecord n = nodes[i];
                    if (n == null) continue;
                    if (n.Status == "Pending" || (n.Status == "Approved" && !string.IsNullOrEmpty(n.PendingHardwareHash))) pndC++;
                    if (n.Status == "Approved") { if (n.IsOnline(nowU)) onC++; else offC++; }
                }
                h.AppendFormat("Server LAN · 🟢 <b>{0}/{1} Online</b>", onC, onC + offC);
                if (offC > 0) h.AppendFormat(" · ⚪ <b>{0} Offline</b>", offC);
                if (pndC > 0) h.AppendFormat(" · ⏳ <b>{0} Izin</b>", pndC);
                h.AppendLine();
                h.AppendLine("Gunakan tombol menu di bawah layar untuk navigasi cepat.");
            }
            else
            {
                DashboardState ds = GetDashboardData();
                string pc = !string.IsNullOrEmpty(ds.PcAlias) ? (ds.PcAlias + " (" + Environment.MachineName + ")") : Environment.MachineName;
                h.AppendFormat("PC: <code>{0}</code> · Mode: <b>{1}</b>\n", EscapeTelegramHtml(pc), EscapeTelegramHtml(ds.LiveModeLabel));
                h.AppendLine("Gunakan tombol menu di bawah layar untuk kontrol cepat.");
            }
            h.AppendLine("────────────────────");
            h.Append("🔒 <i>Akses terbatas khusus Administrator.</i>");
            SendTelegramHtmlSimple(botToken, chatId, h.ToString(), BuildTelegramReplyKeyboard(isCoordinator));
        }

        private void EditOrSendPanelView(string token, string chatId, int messageId, bool isPhotoMessage, string viewCode)
        {
            string html, markup;
            string actualView = string.Equals(viewCode, "NEW", StringComparison.OrdinalIgnoreCase) ? "HOME" : viewCode;
            BuildTelegramInteractivePanel(actualView, out html, out markup);

            if (!string.Equals(viewCode, "NEW", StringComparison.OrdinalIgnoreCase) && !isPhotoMessage && messageId > 0)
            {
                if (EditTelegramHtmlMessage(token, chatId, messageId, html, markup))
                {
                    return;
                }
            }
            SendTelegramHtmlSimple(token, chatId, html, markup);
        }

        internal static string ClampTelegramToastText(string toastText)
        {
            string s = string.IsNullOrEmpty(toastText) ? "Diproses" : toastText.Trim();
            if (s.Length > 195) s = s.Substring(0, 192) + "...";
            return s;
        }

        private static bool EditOrSendHtmlMessage(string token, string chatId, int messageId, bool isPhotoMessage, string htmlText, string replyMarkupJson)
        {
            if (messageId > 0 && !isPhotoMessage && EditTelegramHtmlMessage(token, chatId, messageId, htmlText, replyMarkupJson))
            {
                return true;
            }
            return SendTelegramHtmlSimple(token, chatId, htmlText, replyMarkupJson);
        }

        private static bool AnswerTelegramCallbackQuery(string botToken, string callbackQueryId, string toastText)
        {
            string normToken = NormalizeTelegramBotToken(botToken);
            if (string.IsNullOrEmpty(normToken) || string.IsNullOrEmpty(callbackQueryId)) return false;
            string url = string.Format("https://api.telegram.org/bot{0}/answerCallbackQuery", normToken);
            string payload = string.Format("{{\"callback_query_id\":\"{0}\",\"text\":\"{1}\"}}",
                EscapeJsonString(callbackQueryId.Trim()),
                EscapeJsonString(ClampTelegramToastText(toastText)));
            string dummy;
            return PostJsonHttp(url, payload, out dummy);
        }

        public static bool IsAuthorizedTelegramSender(
            string configuredAuthChat,
            string incomingChatId,
            string incomingChatUsername,
            string incomingFromUsername,
            out bool matchedViaUsername)
        {
            return IsAuthorizedTelegramSender(configuredAuthChat, incomingChatId, "private", incomingChatUsername, incomingFromUsername, out matchedViaUsername);
        }

        public static bool IsAuthorizedTelegramSender(
            string configuredAuthChat,
            string incomingChatId,
            string incomingChatType,
            string incomingChatUsername,
            string incomingFromUsername,
            out bool matchedViaUsername)
        {
            matchedViaUsername = false;
            if (string.IsNullOrWhiteSpace(configuredAuthChat) || string.IsNullOrWhiteSpace(incomingChatId)) return false;

            string authTrim = configuredAuthChat.Trim();
            if (string.Equals(incomingChatId.Trim(), authTrim, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Username-based matching is ONLY permitted for private 1:1 chats so an unauthorized group
            // where the admin participates can never command the bot or hijack TelegramChatId.
            if (!IsNumericTelegramChatId(authTrim) &&
                string.Equals((incomingChatType ?? string.Empty).Trim(), "private", StringComparison.OrdinalIgnoreCase))
            {
                string wantUser = ExtractTelegramUsernameClean(authTrim);
                if (!string.IsNullOrEmpty(wantUser))
                {
                    bool chatMatch = !string.IsNullOrEmpty(incomingChatUsername) && string.Equals(incomingChatUsername.Trim(), wantUser, StringComparison.OrdinalIgnoreCase);
                    bool fromMatch = !string.IsNullOrEmpty(incomingFromUsername) && string.Equals(incomingFromUsername.Trim(), wantUser, StringComparison.OrdinalIgnoreCase);
                    if (chatMatch || fromMatch)
                    {
                        matchedViaUsername = true;
                        return true;
                    }
                }
            }
            return false;
        }

        private void DispatchTelegramLiveCapture(string token, string replyTarget, string myPc, string myTag, bool isWebcam)
        {
            if (_disposed) return;
            bool isHubCap = string.Equals(NormalizeFleetRole(GetStr(LoadSecurityConfig(), "FleetRole", "Standalone")), "Coordinator", StringComparison.Ordinal);
            long nowMs = NowMonoMs();
            if (isWebcam)
            {
                long lastCam = Interlocked.Read(ref _tgLiveCamLastMs);
                if (lastCam > 0L && (nowMs - lastCam) < 4000L)
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Foto Webcam</b> · <code>{0}</code>\nTunggu beberapa detik sebelum mencoba lagi.", EscapeTelegramHtml(myPc)),
                        BuildOpenPanelOnlyMarkup(myTag, isHubCap));
                    return;
                }
                if (Interlocked.CompareExchange(ref _tgLiveCamBusy, 1, 0) != 0)
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Foto Webcam</b> · <code>{0}</code>\nSedang memproses foto sebelumnya.", EscapeTelegramHtml(myPc)),
                        BuildOpenPanelOnlyMarkup(myTag, isHubCap));
                    return;
                }
                Interlocked.Exchange(ref _tgLiveCamLastMs, nowMs);
            }
            else
            {
                long lastScr = Interlocked.Read(ref _tgLiveScrLastMs);
                if (lastScr > 0L && (nowMs - lastScr) < 3500L)
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Foto Layar</b> · <code>{0}</code>\nTunggu beberapa detik sebelum mencoba lagi.", EscapeTelegramHtml(myPc)),
                        BuildOpenPanelOnlyMarkup(myTag, isHubCap));
                    return;
                }
                if (Interlocked.CompareExchange(ref _tgLiveScrBusy, 1, 0) != 0)
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Foto Layar</b> · <code>{0}</code>\nSedang memproses foto sebelumnya.", EscapeTelegramHtml(myPc)),
                        BuildOpenPanelOnlyMarkup(myTag, isHubCap));
                    return;
                }
                Interlocked.Exchange(ref _tgLiveScrLastMs, nowMs);
            }

            // TG-M2: Offload live screenshot/webcam off PollTelegramRemoteCommandsPass so polling & emergency commands never stall!
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (_disposed) return;
                    DispatchTelegramLiveCaptureCore(token, replyTarget, myPc, myTag, isWebcam, isHubCap);
                }
                catch { }
                finally
                {
                    if (isWebcam) Interlocked.Exchange(ref _tgLiveCamBusy, 0);
                    else Interlocked.Exchange(ref _tgLiveScrBusy, 0);
                }
            });
        }

        private void DispatchTelegramLiveCaptureCore(string token, string replyTarget, string myPc, string myTag, bool isWebcam, bool isHubCap)
        {
            if (isWebcam)
            {
                bool camBusy;
                string camShot = IntrusionCaptureHelper.CaptureWebcamPng(_logDir, "TG_CAM", out camBusy);
                WriteLog("TG_CMD", "Telegram: Foto webcam diminta");
                string camMk = BuildCaptureFollowupMarkup(myTag, true, isHubCap);
                if (!string.IsNullOrEmpty(camShot) && File.Exists(camShot))
                {
                    int cStatus;
                    string cErr;
                    string capHtml = string.Format("<b>Foto Webcam</b> · <code>{0}</code> · {1}",
                        EscapeTelegramHtml(myPc), DateTime.Now.ToString("HH:mm:ss"));
                    if (!SendTelegramPhotoSync(token, replyTarget, camShot, capHtml, true, camMk, out cStatus, out cErr))
                    {
                        WriteLog("WEBCAM", "Gagal kirim foto webcam ke Telegram: " + cErr);
                        if (cStatus != 429)
                        {
                            SendTelegramHtmlSimple(token, replyTarget, capHtml + "\n<i>Gagal kirim foto: " + EscapeTelegramHtml(cErr) + "</i>", camMk);
                        }
                    }
                }
                else if (camBusy)
                {
                    SendTelegramHtmlSimple(
                        token,
                        replyTarget,
                        string.Format("<b>Webcam Sibuk</b> · <code>{0}</code>\nKamera dipakai aplikasi lain.", EscapeTelegramHtml(myPc)),
                        BuildOpenPanelOnlyMarkup(myTag, isHubCap));
                }
                else
                {
                    SendTelegramHtmlSimple(
                        token,
                        replyTarget,
                        string.Format("<b>Webcam Tidak Tersedia</b> · <code>{0}</code>\nKamera tidak terdeteksi, diblokir Mode Ketat, atau izin kamera Windows mati.", EscapeTelegramHtml(myPc)),
                        BuildOpenPanelOnlyMarkup(myTag, isHubCap));
                }
            }
            else
            {
                bool wasLock;
                string capErr;
                string shot = IntrusionCaptureHelper.CaptureDesktopPng(_logDir, "TG_SCREEN", out wasLock, out capErr);
                WriteLog("TG_CMD", "Telegram: Foto layar diminta");
                string scrMk = BuildCaptureFollowupMarkup(myTag, false, isHubCap);
                if (!string.IsNullOrEmpty(shot) && File.Exists(shot))
                {
                    int pStatus;
                    string pErr;
                    string capTitle = wasLock
                        ? "Foto Layar (Layar Kunci Windows)"
                        : "Foto Layar";
                    string capHtml = string.Format("<b>{0}</b> · <code>{1}</code>\n{2} · {3}",
                        capTitle, EscapeTelegramHtml(myPc), EscapeTelegramHtml(NativeWin32.GetActiveInteractiveUserName()), DateTime.Now.ToString("HH:mm:ss"));
                    if (!SendTelegramPhotoSync(token, replyTarget, shot, capHtml, true, scrMk, out pStatus, out pErr))
                    {
                        WriteLog("CAPTURE_ERR", "Gagal kirim foto layar ke Telegram: " + pErr);
                        if (pStatus != 429)
                        {
                            SendTelegramHtmlSimple(token, replyTarget, capHtml + "\n<i>Gagal kirim foto: " + EscapeTelegramHtml(pErr) + "</i>", scrMk);
                        }
                    }
                }
                else
                {
                    string reason = !string.IsNullOrEmpty(capErr) ? capErr : "PC di layar kunci Windows (Win+L).";
                    WriteLog("CAPTURE_ERR", "Foto layar gagal: " + reason);
                    SendTelegramHtmlSimple(
                        token,
                        replyTarget,
                        string.Format("<b>Layar Tidak Aktif</b> · <code>{0}</code>\n{1}", EscapeTelegramHtml(myPc), EscapeTelegramHtml(reason)),
                        BuildOpenPanelOnlyMarkup(myTag, isHubCap));
                }
            }
        }

        public static string BuildTelegramSharedPollQuery(int windowSize)
        {
            int w = windowSize;
            if (w < 5) w = 5;
            if (w > 50) w = 50;
            // Negative offset keeps the latest N updates intact in Telegram's queue so many PCs can share 1 Bot Token
            return string.Format("?offset=-{0}&limit={0}&timeout=0&allowed_updates=%5B%22message%22%2C%22callback_query%22%5D", w);
        }

        public static bool ShouldProcessTelegramUpdate(
            long updateId,
            long lastProcessedId,
            bool fastForwardMode,
            bool isCallbackQuery,
            bool isSafeReadCommand,
            long msgUnix,
            long nowUnix,
            bool isLastItemInBatch)
        {
            if (updateId <= 0 || updateId <= lastProcessedId) return false;

            if (fastForwardMode)
            {
                if (isCallbackQuery) return false;
                bool isRecent = (msgUnix > 0 && Math.Abs(nowUnix - msgUnix) <= 120L);
                return isLastItemInBatch && isSafeReadCommand && isRecent;
            }

            if (!isCallbackQuery && msgUnix > 0 && (nowUnix - msgUnix) > 300L)
            {
                return false;
            }

            return true;
        }

        private void SendCompactTelegramModeReply(string token, string replyTarget, string myPc, string myTag, string myGroup, string modeTitle)
        {
            string grpTag = string.IsNullOrEmpty(myGroup) ? "" : (" · <code>" + EscapeTelegramHtml(myGroup) + "</code>");
            string html = string.Format(
                "<b>{0}</b> · <code>{1}</code>{2} · {3}",
                EscapeTelegramHtml(modeTitle),
                EscapeTelegramHtml(myPc),
                grpTag,
                DateTime.Now.ToString("HH:mm:ss"));
            SendTelegramHtmlSimple(token, replyTarget, html, BuildOpenPanelOnlyMarkup(myTag));
        }


        public bool RunHubTelegramTextCommandForTest(string rawText, out bool stateChanged)
        {
            stateChanged = false;
            FleetHubServer hubRef = null;
            lock (_fleetLock) { hubRef = _fleetHub; }
            if (hubRef == null) return false;
            return TryHandleHubTelegramTextCommand(hubRef, "", "", rawText, "private", out stateChanged);
        }

        // V18-L1: Ignore slash commands explicitly addressed to a different bot (/cmd@OtherBot) in shared Telegram groups
        public static bool IsCommandTargetedAtAnotherBot(string rawText, string myBotUsername)
        {
            string trimmed = (rawText ?? string.Empty).Trim();
            if (!trimmed.StartsWith("/", StringComparison.Ordinal)) return false;
            int spIdx = trimmed.IndexOfAny(new char[] { ' ', '\t', '\r', '\n' });
            string firstTok = spIdx > 0 ? trimmed.Substring(0, spIdx) : trimmed;
            int atIdx = firstTok.IndexOf('@');
            if (atIdx <= 0 || atIdx + 1 >= firstTok.Length) return false;
            string targetBot = firstTok.Substring(atIdx + 1).Trim().TrimStart('@');
            string mine = (myBotUsername ?? string.Empty).Trim().TrimStart('@');
            if (string.IsNullOrEmpty(targetBot)) return false;
            // V19-M2: Fail-closed when a command explicitly addresses @SomeBot while our own bot username is not yet cached!
            if (string.IsNullOrEmpty(mine)) return true;
            return !string.Equals(targetBot, mine, StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsSafeReadOnlyHubCommand(string trimmedText, string chatType)
        {
            string trimmed = (trimmedText ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(trimmed)) return false;
            if (!trimmed.StartsWith("/", StringComparison.Ordinal))
            {
                string mappedKb;
                if (TryMapReplyKeyboardToCommand(trimmed, true, out mappedKb))
                {
                    return mappedKb != "HUB_MSG_PICK";
                }
                return string.Equals(chatType, "private", StringComparison.OrdinalIgnoreCase);
            }
            string[] parts = trimmed.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return false;
            string verb = parts[0].ToLowerInvariant();
            int atIdx = verb.IndexOf('@');
            if (atIdx > 0) verb = verb.Substring(0, atIdx);
            return verb == "/pc" || verb == "/fleet" || verb == "/online" || verb == "/daftar" ||
                   verb == "/start" || verb == "/menu" || verb == "/help" || verb == "/bantuan" ||
                   verb == "/batal" || verb == "/cancel" ||
                   verb == "/sync" || verb == "/sinkron" ||
                   verb == "/pin" || verb == "/pinsementara" || verb == "/otp" || verb == "/kode" ||
                   verb == "/cari" || verb == "/search" || verb == "/find" ||
                   verb == "/panel" || verb == "/status" || verb == "/kontrol" || verb == "/id" || verb == "/chatid" ||
                   verb == "/info" || verb == "/cek" || verb == "/usb" || verb == "/wl" || verb == "/bl" ||
                   verb == "/sys" || verb == "/log" || verb == "/logs" || verb == "/riwayat";
        }

        // V10-H9 / V10-M6: Unified deterministic target precedence for Coordinator Telegram commands:
        // empty/ALL/SEMUA -> isAll; exact Approved DeviceId -> isExactDevice; any Approved Group (online or offline) -> isGroup; else alias/machineName.
        internal static void ResolveTelegramTargetScope(
            FleetHubServer hub,
            string targetFilter,
            out string cleanTarget,
            out bool isAll,
            out bool isExactDevice,
            out bool isGroup)
        {
            bool origEmpty = string.IsNullOrWhiteSpace(targetFilter);
            cleanTarget = (targetFilter ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            isAll = origEmpty ||
                    string.Equals(cleanTarget, "ALL", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(cleanTarget, "SEMUA", StringComparison.OrdinalIgnoreCase);
            isExactDevice = false;
            isGroup = false;
            if (isAll || string.IsNullOrEmpty(cleanTarget) || hub == null) return;
            List<FleetNodeRecord> snap = hub.ListNodesSnapshot();
            for (int i = 0; i < snap.Count; i++)
            {
                FleetNodeRecord r = snap[i];
                if (r == null) continue;
                // V12-H6: Match ANY registered DeviceId (Approved, Pending, or Revoked) as exactDeviceOnly so a rogue Approved PC named after a Pending/Revoked DeviceId can NEVER hijack commands!
                if (string.Equals(r.DeviceId, cleanTarget, StringComparison.OrdinalIgnoreCase))
                {
                    isExactDevice = true;
                }
                if (r.Status == "Approved" && !string.IsNullOrEmpty(r.GroupName) &&
                    string.Equals(r.GroupName.Trim(), cleanTarget, StringComparison.OrdinalIgnoreCase))
                {
                    isGroup = true;
                }
            }
            if (isExactDevice) isGroup = false;
        }

        private static bool IsTargetHubGroupOrAll(FleetHubServer hub, string target)
        {
            string clean = (target ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (string.IsNullOrEmpty(clean)) return true;
            if (string.Equals(clean, "ALL", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(clean, "SEMUA", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (hub == null) return false;
            List<FleetNodeRecord> snap = hub.ListNodesSnapshot();
            for (int i = 0; i < snap.Count; i++)
            {
                FleetNodeRecord r = snap[i];
                if (r != null && r.Status == "Approved" &&
                    !string.IsNullOrEmpty(r.GroupName) &&
                    string.Equals(r.GroupName.Trim(), clean, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private bool ReplyIfAmbiguousHubTarget(FleetHubServer hub, string target, string token, string replyTarget)
        {
            return ReplyIfAmbiguousHubTarget(hub, target, token, replyTarget, false);
        }

        private bool ReplyIfAmbiguousHubTarget(FleetHubServer hub, string target, string token, string replyTarget, bool approvedOnly)
        {
            if (hub == null) return false;
            List<FleetNodeRecord> amb = hub.FindAmbiguousNameMatches(target, approvedOnly);
            if (amb == null || amb.Count < 2) return false;
            long nowAmb = FleetCrypto.NowUnix();
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat("<b>Nama PC Ganda</b> · <code>{0}</code> cocok dengan {1} PC.\nPakai <b>ID PC</b> agar tidak salah target:\n", EscapeTelegramHtml(target), amb.Count);
            for (int i = 0; i < amb.Count && i < 10; i++)
            {
                FleetNodeRecord r = amb[i];
                sb.AppendFormat("• <code>{0}</code> · {1} · IP <code>{2}</code> · {3}\n",
                    EscapeTelegramHtml(r.DeviceId),
                    EscapeTelegramHtml(r.Status),
                    EscapeTelegramHtml(string.IsNullOrEmpty(r.IpAddress) ? "-" : r.IpAddress),
                    EscapeTelegramHtml(r.IsOnline(nowAmb) ? "Online" : r.FormatOfflineAgo(nowAmb, false)));
            }
            SendTelegramHtmlSimple(token, replyTarget, sb.ToString(), null);
            return true;
        }

        internal static long ResolveEffectiveTelegramLastUpdateId(long memLastId, long diskLastId)
        {
            return memLastId >= diskLastId ? memLastId : diskLastId;
        }

        // V12-H5: Only apply in-memory cursor when bound to the exact same Bot Token (prevents permanent wedge after switching bots!)
        internal static long ResolveEffectiveTelegramLastUpdateId(long memLastId, string memToken, string activeToken, long diskLastId)
        {
            long effMem = (!string.IsNullOrEmpty(memToken) && string.Equals(memToken, activeToken, StringComparison.Ordinal)) ? memLastId : 0L;
            return effMem >= diskLastId ? effMem : diskLastId;
        }

        public bool PollTelegramRemoteCommandsPass()
        {
            if (_portable || _uninstalled) return false;
            // V14-H6: Ensure Hub & offline watchdog run for Coordinator even when Telegram polling is backed off or in-flight!
            Dictionary<string, object> preCfg = LoadSecurityConfig();
            string preRole = NormalizeFleetRole(GetStr(preCfg, "FleetRole", "Standalone"));
            if (preRole == "Coordinator")
            {
                EnsureFleetHubState();
                CheckCoordinatorOfflineAlertsPass();
            }
            if (NowMonoMs() < Interlocked.Read(ref _tgNextAllowedPollMs) || GetTelegramRateLimitRemainingMs() > 0L) return false;
            if (Interlocked.CompareExchange(ref _tgPollBusy, 1, 0) != 0) return false;

            // TG-H3: Serialize Telegram polling across Windows Service and GUI processes on the same PC
            Mutex pollMtx = null;
            bool hasPollMtx = false;
            if (!_portable)
            {
                try
                {
                    bool createdPollMtx;
                    pollMtx = CreateWorldAccessibleMutex(@"Global\Daysproject_USBLock_TgPoll_v1_" + NativeWin32.GetOrCreateAdminBootIpcToken(), out createdPollMtx);
                    if (pollMtx == null)
                    {
                        hasPollMtx = false;
                    }
                    else if (createdPollMtx)
                    {
                        hasPollMtx = true;
                    }
                    else
                    {
                        try { hasPollMtx = pollMtx.WaitOne(0); }
                        catch (AbandonedMutexException) { hasPollMtx = true; }
                    }
                }
                catch { hasPollMtx = true; }
                if (!hasPollMtx)
                {
                    try { if (pollMtx != null) pollMtx.Dispose(); } catch { }
                    Interlocked.Exchange(ref _tgPollBusy, 0);
                    return false;
                }
            }

            bool stateChanged = false;
            try
            {
                Dictionary<string, object> cfg = preCfg;
                string role = preRole;
                if (role == "Agent")
                {
                    ResetTelegramRuntimeHealthState(false);
                    return false;
                }

                string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
                string authChatId = GetStr(cfg, "TelegramChatId", "").Trim();
                bool isCoordinator = (role == "Coordinator");
                FleetHubServer hubRef = null;

                if (isCoordinator)
                {
                    lock (_fleetLock) { hubRef = _fleetHub; }
                }

                if (!GetBool(cfg, "TelegramRemoteEnabled", true))
                {
                    ResetTelegramRuntimeHealthState(false);
                    return false;
                }

                string allowedAdminIds = GetStr(cfg, "TelegramAdminIds", "");
                if (string.IsNullOrEmpty(token) || (string.IsNullOrEmpty(authChatId) && string.IsNullOrEmpty(NormalizeTelegramAdminIds(allowedAdminIds))))
                {
                    ResetTelegramRuntimeHealthState(false);
                    return false;
                }

                string myDevId = GetLocalDeviceUniqueId();
                string myPc = Environment.MachineName;
                string myLegacyTag = GetMachineOtpTag(myPc);
                string myGroup = GetStr(cfg, "PcGroupName", "");
                string myAlias = GetStr(cfg, "PcAlias", "");
                string myDisplayPc = !string.IsNullOrEmpty(myAlias) ? (myAlias + " (" + myPc + ")") : myPc;

                bool isStandaloneApproved = isCoordinator || IsStandaloneEnrolled(cfg);
                string enrollStatus = GetStr(cfg, "EnrollmentStatus", "Pending");
                if (!isCoordinator && string.Equals(enrollStatus, "Revoked", StringComparison.OrdinalIgnoreCase))
                {
                    ResetTelegramRuntimeHealthState(false);
                    return false;
                }

                EnsureTelegramCommandsRegistered(token);
                EnsureTelegramBotUsernameCached(token);
                string myBotUser = string.Empty;
                lock (_tgCacheLock)
                {
                    if (string.Equals(_tgBotUsernameToken, token, StringComparison.Ordinal) && !string.IsNullOrEmpty(_tgBotUsernameCached))
                    {
                        myBotUser = _tgBotUsernameCached;
                    }
                }

                // v4.3.8 Anti-Spam: Auto-send Standalone enrollment card ONCE per (token|chat|adminIds|nonce) once delivered; retry at most 3x (every 5 min) only on delivery failure!
                if (!isCoordinator && !isStandaloneApproved)
                {
                    string enrollKeyNow = token + "|" + authChatId + "|" + allowedAdminIds + "|" + GetStr(cfg, "EnrollmentNonce", "");
                    bool alreadyDelivered = string.Equals(_standaloneEnrollAutoSentKey, enrollKeyNow, StringComparison.Ordinal);
                    if (!alreadyDelivered && _standaloneEnrollAutoFailCount < 3 &&
                        (_standaloneEnrollLastSentUtc == DateTime.MinValue || (DateTime.UtcNow - _standaloneEnrollLastSentUtc).TotalSeconds >= 300.0))
                    {
                        List<string> enrollTargets = ResolveOutboundTelegramTargetChats(authChatId, allowedAdminIds);
                        if (enrollTargets.Count > 0)
                        {
                            bool anyEnOk = false;
                            for (int eti = 0; eti < enrollTargets.Count; eti++)
                            {
                                string enErr;
                                if (SendStandaloneEnrollmentCard(token, enrollTargets[eti], out enErr)) anyEnOk = true;
                            }
                            if (anyEnOk)
                            {
                                _standaloneEnrollAutoSentKey = enrollKeyNow;
                                _standaloneEnrollAutoFailCount = 0;
                            }
                            else
                            {
                                _standaloneEnrollAutoFailCount++;
                                _standaloneEnrollLastSentUtc = DateTime.UtcNow;
                            }
                        }
                    }
                }

                // V12-H4: In Coordinator mode, NEVER call getUpdates with positive offset unless this process exclusively owns the live FleetHub!
                if (isCoordinator && (hubRef == null || !hubRef.IsRunning))
                {
                    _tgPollHealthy = false;
                    return false;
                }

                // V11-H6 / V12-H5 / V13-M14: Atomically reconcile & update token-bound in-memory cursor under _tgCacheLock (prevents torn read/race wedge on concurrent Bot switch)
                long diskLastId = 0L;
                long.TryParse(GetStr(cfg, "TelegramLastUpdateId", "0"), out diskLastId);
                long lastId;
                lock (_tgCacheLock)
                {
                    lastId = ResolveEffectiveTelegramLastUpdateId(_tgLastUpdateIdMem, _tgLastUpdateIdToken, token, diskLastId);
                    _tgLastUpdateIdMem = lastId;
                    _tgLastUpdateIdToken = token;
                }

                bool isInitialFastForward = (lastId <= 0);
                // Coordinator is the sole Telegram poller -> fast positive offset; Standalone uses non-destructive sliding window
                string query = isCoordinator
                    ? (isInitialFastForward
                        ? "?offset=-5&limit=5&timeout=0&allowed_updates=%5B%22message%22%2C%22callback_query%22%5D"
                        : string.Format("?offset={0}&limit=25&timeout=1&allowed_updates=%5B%22message%22%2C%22callback_query%22%5D", lastId + 1L))
                    : BuildTelegramSharedPollQuery(30);

                List<Dictionary<string, object>> updates;
                int updStatus;
                string updErr;
                if (!FetchTelegramUpdatesList(token, query, out updates, out updStatus, out updErr))
                {
                    _tgPollHealthy = false;
                    _tgLastPollStatusCode = updStatus;
                    _tgLastPollError = updErr ?? string.Empty;
                    return false;
                }

                // V11-H7 / V12-H4: Re-verify Coordinator Hub ownership AFTER blocking network long-poll
                if (isCoordinator)
                {
                    bool stillOwner;
                    lock (_fleetLock) { stillOwner = hubRef != null && ReferenceEquals(hubRef, _fleetHub) && hubRef.IsRunning; }
                    if (!stillOwner)
                    {
                        return false;
                    }
                }

                _tgPollHealthy = true;
                _tgLastPollStatusCode = 200;
                _tgLastPollError = string.Empty;
                DateTime nowUtc = DateTime.UtcNow;
                bool wokeFromGap = (_tgLastSuccessPollUtc != DateTime.MinValue && (nowUtc - _tgLastSuccessPollUtc).TotalMinutes > 5.0);
                _tgLastSuccessPollUtc = nowUtc;
                bool fastForwardOnly = isInitialFastForward || wokeFromGap;

                bool multiPcMode = !isCoordinator && (!string.IsNullOrEmpty(myGroup) || _tgMultiInstanceConflict);
                int nextDelayMs = isCoordinator
                    ? 600
                    : (multiPcMode
                        ? (NextTgJitter(2600, 4400) + (_tgConflictStreak * 700))
                        : NextTgJitter(2000, 2900));
                Interlocked.Exchange(ref _tgNextAllowedPollMs, NowMonoMs() + nextDelayMs);

                long maxSeenId = lastId;
                string upgradedNumericChatId = string.Empty;
                long nowUnix = (long)(nowUtc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;

                bool lostHubOwnershipMidBatch = false;
                for (int i = 0; i < updates.Count; i++)
                {
                    if (isCoordinator)
                    {
                        bool batchOwner;
                        lock (_fleetLock) { batchOwner = hubRef != null && ReferenceEquals(hubRef, _fleetHub) && hubRef.IsRunning; }
                        if (!batchOwner)
                        {
                            lostHubOwnershipMidBatch = true;
                            break;
                        }
                    }
                    Dictionary<string, object> upd = updates[i];
                    if (upd == null) continue;

                    long updId = 0;
                    long.TryParse(GetStr(upd, "update_id", "0"), out updId);
                    if (updId <= 0 || updId <= lastId) continue;
                    if (updId > maxSeenId) maxSeenId = updId;
                    // TG-H3: Persist cursor per-update BEFORE executing non-idempotent Coordinator commands so crashes/handoffs never replay!
                    if (isCoordinator && !fastForwardOnly)
                    {
                        PersistTelegramCursorIfSameToken(token, updId, string.Empty);
                    }
                  // Per-update isolation: a throwing handler must never block the offset (re-running older commands every poll)
                  string cbQueryIdForCatch = string.Empty;
                  try
                  {

                    string incomingChatId, chatType, chatUser, fromId, fromUser, disp, text, cbQueryId, cbData;
                    long msgUnix;
                    int cbMsgId;
                    bool cbIsPhoto;
                    if (!ExtractTelegramUpdateMeta(
                        upd,
                        out incomingChatId,
                        out chatType,
                        out chatUser,
                        out fromId,
                        out fromUser,
                        out disp,
                        out text,
                        out msgUnix,
                        out cbQueryId,
                        out cbData,
                        out cbMsgId,
                        out cbIsPhoto))
                    {
                        continue;
                    }

                    bool viaUsername;
                    bool isPrimaryChat = IsAuthorizedTelegramSender(authChatId, incomingChatId, chatType, chatUser, fromUser, out viaUsername);
                    bool isAdminPrivateDm = !isPrimaryChat && IsAuthorizedTelegramAdminPrivateChat(allowedAdminIds, incomingChatId, chatType, fromId);
                    if (!isPrimaryChat && !isAdminPrivateDm)
                    {
                        continue;
                    }

                    if (isPrimaryChat)
                    {
                        RememberTelegramChatCandidateForToken(token, incomingChatId, chatType, chatUser, fromUser, disp);
                    }
                    RememberTelegramSenderCandidateForToken(token, fromId, fromUser, disp);

                    if (!IsTelegramAdminUserAuthorized(allowedAdminIds, fromId))
                    {
                        if (!string.IsNullOrEmpty(cbQueryId))
                        {
                            bool allowDenyReply = true;
                            string denyKey = string.IsNullOrEmpty(fromId) ? "anon" : fromId;
                            long nowDenyMs = NowMonoMs();
                            lock (_tgCacheLock)
                            {
                                long prevDenyMs;
                                if (_tgUnauthCbCooldown.TryGetValue(denyKey, out prevDenyMs) && (nowDenyMs - prevDenyMs) < 10000L)
                                {
                                    allowDenyReply = false;
                                }
                                else
                                {
                                    if (_tgUnauthCbCooldown.Count >= 64) _tgUnauthCbCooldown.Clear();
                                    _tgUnauthCbCooldown[denyKey] = nowDenyMs;
                                }
                            }
                            if (allowDenyReply)
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Akses ditolak: User ID Anda bukan Admin bot.");
                            }
                        }
                        continue;
                    }
                    cbQueryIdForCatch = cbQueryId;

                    if (viaUsername &&
                        string.Equals(chatType, "private", StringComparison.OrdinalIgnoreCase) &&
                        IsNumericTelegramChatId(incomingChatId))
                    {
                        upgradedNumericChatId = incomingChatId;
                        authChatId = incomingChatId;
                        stateChanged = true;
                    }

                    string replyTarget = incomingChatId;
                    bool isLastItem = (i == updates.Count - 1);
                    string nowHm = DateTime.Now.ToString("HH:mm");

                    // 1) Interactive Inline Keyboard Callbacks
                    if (!string.IsNullOrEmpty(cbQueryId) && !string.IsNullOrEmpty(cbData))
                    {
                        if (!ShouldProcessTelegramUpdate(updId, lastId, fastForwardOnly, true, false, msgUnix, nowUnix, isLastItem))
                        {
                            continue;
                        }

                        if (cbData.Trim().StartsWith("CLOSE:", StringComparison.OrdinalIgnoreCase))
                        {
                            if (!isCoordinator && !isStandaloneApproved)
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "PC ini belum disetujui Admin.");
                                continue;
                            }
                            string closeTarget = cbData.Trim().Length > 6 ? cbData.Trim().Substring(6).Trim() : "1";
                            if (!isCoordinator && !string.Equals(closeTarget, "1", StringComparison.Ordinal) &&
                                !string.Equals(closeTarget, myDevId, StringComparison.OrdinalIgnoreCase) &&
                                !string.Equals(closeTarget, myLegacyTag, StringComparison.OrdinalIgnoreCase))
                            {
                                continue;
                            }
                            ClearTelegramPendingInput(replyTarget, fromId);
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Panel ditutup");
                            CloseTelegramPanelMessage(token, replyTarget, cbMsgId, cbIsPhoto);
                            continue;
                        }

                        if (isCoordinator)
                        {
                            bool cbOwner;
                            lock (_fleetLock) { cbOwner = hubRef != null && ReferenceEquals(hubRef, _fleetHub) && hubRef.IsRunning; }
                            if (!cbOwner)
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Server LAN sedang restart layanan, coba lagi sebentar.");
                                continue;
                            }
                            bool hubChanged;
                            if (TryHandleHubTelegramCallback(hubRef, token, replyTarget, fromId, cbQueryId, cbData, cbMsgId, cbIsPhoto, out hubChanged))
                            {
                                if (hubChanged) stateChanged = true;
                                continue;
                            }
                        }

                        string cbAct, arg1, arg2;
                        bool cbOtherPc;
                        if (!ParseTelegramCallbackData(cbData, myDevId, myLegacyTag, out cbAct, out arg1, out arg2, out cbOtherPc))
                        {
                            if (isCoordinator)
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Tombol sudah tidak berlaku atau PC tidak ditemukan.");
                            }
                            continue;
                        }

                        // Standalone Enrollment Approval Callback (EN:<DevId>:OK/NO:<Nonce>)
                        if (cbAct == "EN")
                        {
                            if (isCoordinator)
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "PC ini dalam mode Server LAN");
                                continue;
                            }
                            string enDec = (arg1 ?? "").ToUpperInvariant();
                            if (enDec == "OK")
                            {
                                if (ApproveStandaloneEnrollmentFromCallback(arg2))
                                {
                                    isStandaloneApproved = true;
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "PC disetujui");
                                    if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildStampedDecisionMarkup(myDevId, "Disetujui (" + nowHm + ")"));
                                    SendTelegramHtmlSimple(token, replyTarget,
                                        string.Format("<b>PC Aktif</b> · <code>{0}</code> (<code>{1}</code>)", EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(myDevId)),
                                        BuildOpenPanelOnlyMarkup(myDevId));
                                    stateChanged = true;
                                }
                                else
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah kedaluwarsa atau tidak cocok");
                                }
                            }
                            else
                            {
                                if (RejectOrRevokeStandaloneEnrollment(arg2, false))
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Pendaftaran PC ditolak");
                                    if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✕ Ditolak (" + nowHm + ")", "NOOP:" + myDevId)) }));
                                    stateChanged = true;
                                }
                                else
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses");
                                }
                            }
                            continue;
                        }

                        if (!isStandaloneApproved)
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "PC ini belum disetujui Admin.");
                            continue;
                        }

                        if (cbAct == "RV" || cbAct == "MD" || cbAct == "SY" || cbAct == "UW")
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Fitur ini dikelola dari aplikasi di PC ini");
                            continue;
                        }

                        string myTag = myDevId;
                        if (cbAct == "NOOP")
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Keputusan ini sudah dijalankan.");
                            continue;
                        }
                        if (cbAct == "PX")
                        {
                            ClearTelegramPendingInput(replyTarget, fromId);
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Dibatalkan");
                            CloseTelegramPanelMessage(token, replyTarget, cbMsgId, cbIsPhoto);
                            continue;
                        }
                        if (cbAct == "PN")
                        {
                            ClearTelegramPendingInput(replyTarget, fromId);
                            ClearPendingStandalonePowerConfirmsForChat(replyTarget);
                            string pnView = string.IsNullOrEmpty(arg1) ? "HOME" : arg1.Trim().ToUpperInvariant();
                            if (pnView != "HOME" && pnView != "NEW" && pnView != "OTP")
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Fitur ini dikelola dari aplikasi di PC ini");
                                continue;
                            }
                            if (isCoordinator && hubRef != null)
                            {
                                if (pnView == "OTP")
                                {
                                    string pH, pM;
                                    BuildHubTempPinPanel(out pH, out pM);
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "PIN Sementara Server");
                                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pH, pM);
                                    continue;
                                }
                                FleetNodeRecord selfRec = hubRef.FindNodeByExactDeviceId(myDevId);
                                if (selfRec != null)
                                {
                                    string sH, sM;
                                    FleetHubServer.BuildHubNodeDetailPanel(selfRec, nowUnix, false, out sH, out sM);
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Panel " + selfRec.DisplayLabel);
                                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, sH, sM);
                                    continue;
                                }
                            }
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Memuat panel...");
                            EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, pnView);
                            continue;
                        }
                        if (cbAct == "PM")
                        {
                            string pm = (arg1 ?? "").ToUpperInvariant();
                            if (pm != "MSGASK") ClearTelegramPendingInput(replyTarget, fromId);
                            Action refreshPmView = delegate
                            {
                                if (isCoordinator && hubRef != null)
                                {
                                    UpsertCoordinatorSelfForTest();
                                    FleetNodeRecord selfN = hubRef.FindNodeByExactDeviceId(myDevId);
                                    if (selfN != null)
                                    {
                                        string dH, dM;
                                        FleetHubServer.BuildHubNodeDetailPanel(selfN, nowUnix, false, out dH, out dM);
                                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, dH, dM);
                                        return;
                                    }
                                }
                                EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "HOME");
                                UpsertCoordinatorSelfForTest();
                            };
                            if (pm == "FULL")
                            {
                                ApplyPreset("Full");
                                WriteLog("TG_CMD", "Panel Telegram: Mode Ketat diaktifkan");
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Mode Ketat diaktifkan");
                                refreshPmView();
                                stateChanged = true;
                            }
                            else if (pm == "SAFE")
                            {
                                ApplyPreset("Safe");
                                WriteLog("TG_CMD", "Panel Telegram: Mode Kantor / Ujian diaktifkan");
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Mode Kantor / Ujian diaktifkan");
                                refreshPmView();
                                stateChanged = true;
                            }
                            else if (pm == "RO")
                            {
                                ApplyPreset("ReadOnly");
                                WriteLog("TG_CMD", "Panel Telegram: Mode Tempat Print diaktifkan");
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Mode Tempat Print diaktifkan");
                                refreshPmView();
                                stateChanged = true;
                            }
                            else if (pm == "U15" || pm == "U60")
                            {
                                int pmMins = pm == "U60" ? 60 : 15;
                                StartTimedUnlock(pmMins);
                                WriteLog("TG_CMD", string.Format("Panel Telegram: Buka sementara {0} menit", pmMins));
                                AnswerTelegramCallbackQuery(token, cbQueryId, string.Format("USB dibuka sementara {0} menit", pmMins));
                                refreshPmView();
                                stateChanged = true;
                            }
                            else if (pm == "OPEN")
                            {
                                UnlockAll();
                                WriteLog("TG_CMD", "Panel Telegram: Semua kunci USB dibuka");
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Semua kunci USB dibuka");
                                refreshPmView();
                                stateChanged = true;
                            }
                            else if (!isCoordinator && pm == "SPWR" && !string.IsNullOrEmpty(arg2))
                            {
                                PendingTgPowerConfirm spPend = null;
                                string spTokKey = arg2.Trim().ToUpperInvariant();
                                lock (_tgCacheLock)
                                {
                                    List<string> expSp = new List<string>();
                                    foreach (KeyValuePair<string, PendingTgPowerConfirm> kv in _pendingTgPowerConfirms)
                                    {
                                        if (kv.Value == null || kv.Value.ExpiresUtc <= DateTime.UtcNow) expSp.Add(kv.Key);
                                    }
                                    for (int ei = 0; ei < expSp.Count; ei++) _pendingTgPowerConfirms.Remove(expSp[ei]);
                                    if (_pendingTgPowerConfirms.TryGetValue(spTokKey, out spPend))
                                    {
                                        if (spPend != null && spPend.IsStandaloneLocal && string.Equals(spPend.ChatId, replyTarget, StringComparison.OrdinalIgnoreCase))
                                        {
                                            _pendingTgPowerConfirms.Remove(spTokKey);
                                        }
                                        else
                                        {
                                            spPend = null;
                                        }
                                    }
                                }
                                bool spActOk = spPend != null && (spPend.Action == "Shutdown" || spPend.Action == "Restart");
                                if (spPend == null || !spActOk || spPend.ExpiresUtc <= DateTime.UtcNow)
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Konfirmasi sudah kedaluwarsa.");
                                }
                                else
                                {
                                    string spErr;
                                    bool spOk = ExecuteSystemPowerAction(spPend.Action, spPend.DelaySecs, "TG_CMD", "Perintah Telegram", spPend.Message ?? "", out spErr);
                                    AnswerTelegramCallbackQuery(token, cbQueryId, spOk ? "Perintah dijalankan" : "Gagal menjalankan perintah");
                                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto,
                                        string.Format("<b>{0} ({1} dtk)</b> · <code>{2}</code>\nStatus: {3}",
                                            spPend.Action == "Restart" ? "Restart PC" : "Matikan PC",
                                            spPend.DelaySecs,
                                            EscapeTelegramHtml(myDisplayPc),
                                            spOk ? "Dijalankan" : ("Gagal: " + EscapeTelegramHtml(spErr))),
                                        BuildOpenPanelOnlyMarkup(myTag));
                                }
                            }
                            else if (pm == "SCR")
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Mengambil foto layar...");
                                DispatchTelegramLiveCapture(token, replyTarget, myDisplayPc, myTag, false);
                            }
                            else if (pm == "CAM")
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Mengambil foto webcam...");
                                DispatchTelegramLiveCapture(token, replyTarget, myDisplayPc, myTag, true);
                            }
                            else if (pm == "LOCKWS")
                            {
                                try { NativeWin32.LockActiveUserWorkstationSmart(); } catch { }
                                WriteLog("TG_CMD", "Panel Telegram: Layar Windows dikunci (Win+L)");
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Layar Windows dikunci (Win+L)");
                            }
                            else if (!isCoordinator && (pm == "RSASK" || pm == "SHASK"))
                            {
                                string pAct = pm == "RSASK" ? "Restart" : "Shutdown";
                                string pTok = FleetCrypto.GenerateNonce6();
                                lock (_tgCacheLock)
                                {
                                    List<string> expSpCb = new List<string>();
                                    foreach (KeyValuePair<string, PendingTgPowerConfirm> kv in _pendingTgPowerConfirms)
                                    {
                                        if (kv.Value == null || kv.Value.ExpiresUtc <= DateTime.UtcNow) expSpCb.Add(kv.Key);
                                    }
                                    for (int ei = 0; ei < expSpCb.Count; ei++) _pendingTgPowerConfirms.Remove(expSpCb[ei]);
                                    if (_pendingTgPowerConfirms.Count >= 64) _pendingTgPowerConfirms.Clear();
                                    _pendingTgPowerConfirms[pTok] = new PendingTgPowerConfirm
                                    {
                                        Action = pAct,
                                        Target = myDevId,
                                        IsGroupOnly = false,
                                        IsStandaloneLocal = true,
                                        DelaySecs = 30,
                                        Message = string.Empty,
                                        ChatId = replyTarget,
                                        ExpiresUtc = DateTime.UtcNow.AddSeconds(90)
                                    };
                                }
                                string pLbl = pAct == "Restart" ? "Restart PC (30 dtk)" : "Matikan PC (30 dtk)";
                                string pHtml = string.Format(
                                    "⚠️ <b>KONFIRMASI {0}</b>\n────────────────────\nTarget: <code>{1}</code>\nLanjutkan perintah daya ini?",
                                    pAct == "Restart" ? "RESTART PC" : "MATIKAN PC",
                                    EscapeTelegramHtml(myDisplayPc));
                                string pMk = WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("✅ Ya, " + pLbl, "PM:" + myDevId + ":SPWR:" + pTok), MakeInlineBtn("✖ Batal", "PN:" + myDevId + ":HOME"))
                                });
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Konfirmasi " + pLbl);
                                EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pHtml, pMk);
                            }
                            else if (!isCoordinator && pm == "MSGASK")
                            {
                                SetTelegramPendingInput(replyTarget, fromId, "MSG_LOCAL", myDevId, 120);
                                string mHtml = string.Format(
                                    "📢 <b>PESAN LAYAR</b> · <code>{0}</code>\n" +
                                    "────────────────────\n" +
                                    "Ketik isi pesan yang akan ditampilkan di layar PC ini.\n" +
                                    "────────────────────\n" +
                                    "⏱ <i>Menunggu teks pesan Anda (2 menit)</i>",
                                    EscapeTelegramHtml(myDisplayPc));
                                string mMk = WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("◀ Panel Kontrol", "PN:" + myTag + ":HOME"), MakeInlineBtn("✖ Batal", "PX:" + myTag + ":CANCEL"))
                                });
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Ketik teks pesan layar");
                                EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, mHtml, mMk);
                            }
                            else
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Aksi panel tidak dikenali.");
                            }
                            continue;
                        }
                        if (cbAct == "MD")
                        {
                            string modToast;
                            if (ToggleModuleFromTelegram(arg1, out modToast))
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, modToast);
                                EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "MODS");
                                UpsertCoordinatorSelfForTest();
                                stateChanged = true;
                            }
                            else
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Modul tidak dikenali");
                            }
                            continue;
                        }
                        if (cbAct == "SY")
                        {
                            string sysToast;
                            if (ToggleSystemShieldFromTelegram(arg1, out sysToast))
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, sysToast);
                                EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "SYS");
                                stateChanged = true;
                            }
                            else
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Saklar tidak dikenali");
                            }
                            continue;
                        }
                        if (cbAct == "UW")
                        {
                            string uwOp = (arg1 ?? "").ToUpperInvariant();
                            if (uwOp == "A")
                            {
                                string addedNm;
                                if (AddConnectedUsbToWhitelistByHash(arg2, out addedNm))
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Ditambahkan ke Whitelist: " + addedNm);
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "USB");
                                    UpsertCoordinatorSelfForTest();
                                    stateChanged = true;
                                }
                                else
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Perangkat sudah masuk Whitelist atau dicabut");
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "USB");
                                }
                            }
                            else if (uwOp == "R")
                            {
                                string remNm;
                                if (RemoveWhitelistByHash(arg2, out remNm))
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Dihapus dari Whitelist: " + remNm);
                                    try { EnforceActiveLocksPass(); } catch { }
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "WL");
                                    UpsertCoordinatorSelfForTest();
                                    stateChanged = true;
                                }
                                else
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Item sudah dihapus");
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "WL");
                                }
                            }
                            else if (uwOp == "B")
                            {
                                string blkNm;
                                if (AddConnectedUsbToBlacklistByHash(arg2, out blkNm))
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Masuk Blacklist: " + blkNm);
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "USB");
                                    UpsertCoordinatorSelfForTest();
                                    stateChanged = true;
                                }
                                else
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Perangkat sudah di Blacklist atau dicabut");
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "USB");
                                }
                            }
                            else if (uwOp == "UB")
                            {
                                string unbNm;
                                if (RemoveBlacklistByHash(arg2, out unbNm))
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Dicabut dari Blacklist: " + unbNm);
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "BL");
                                    UpsertCoordinatorSelfForTest();
                                    stateChanged = true;
                                }
                                else
                                {
                                    AnswerTelegramCallbackQuery(token, cbQueryId, "Item sudah dicabut");
                                    EditOrSendPanelView(token, replyTarget, cbMsgId, cbIsPhoto, "BL");
                                }
                            }
                            else
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Aksi perangkat tidak dikenali.");
                            }
                            continue;
                        }

                        ClearTelegramPendingInput(replyTarget, fromId);
                        Func<string, string> stampAlert = delegate(string lbl)
                        {
                            return isCoordinator ? BuildHubStampedDecisionMarkup(myTag, lbl) : BuildStampedDecisionMarkup(myTag, lbl);
                        };
                        if (cbAct == "U15" || cbAct == "U60")
                        {
                            string myDevIdLocal = GetLocalDeviceUniqueId();
                            if (!string.IsNullOrEmpty(arg1) && IsHubApprovalAlreadyConsumed(myDevIdLocal, arg1))
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses atau kedaluwarsa");
                                if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert("Sudah Diproses"));
                                continue;
                            }
                            if (!string.IsNullOrEmpty(arg1))
                            {
                                MarkHubApprovalConsumed(myDevIdLocal, arg1);
                                RemovePendingLocalApprovalByReqId(arg1);
                            }
                            int uMins = cbAct == "U60" ? 60 : 15;
                            AnswerTelegramCallbackQuery(token, cbQueryId, string.Format("USB dibuka sementara {0} menit", uMins));
                            StartTimedUnlock(uMins);
                            WriteLog("TG_APPROVE", string.Format("Tombol Telegram: Buka sementara {0} menit disetujui", uMins));
                            if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert(string.Format("Disetujui {0} Menit ({1})", uMins, nowHm)));
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("<b>USB Dibuka {1} Menit</b> · <code>{0}</code>", EscapeTelegramHtml(myDisplayPc), uMins),
                                BuildOpenPanelOnlyMarkup(myTag, isCoordinator));
                            UpsertCoordinatorSelfForTest();
                            stateChanged = true;
                        }
                        else if (cbAct == "WL")
                        {
                            string approvedLbl;
                            if (ApproveWhitelistFromCallback(arg1, out approvedLbl))
                            {
                                if (!string.IsNullOrEmpty(arg1)) MarkHubApprovalConsumed(GetLocalDeviceUniqueId(), arg1);
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Masuk Whitelist");
                                if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert(string.Format("Masuk Whitelist ({0})", nowHm)));
                                SendTelegramHtmlSimple(token, replyTarget,
                                    string.Format("<b>Masuk Whitelist</b> · <code>{0}</code>\n<code>{1}</code>", EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(approvedLbl)),
                                    BuildOpenPanelOnlyMarkup(myTag, isCoordinator));
                                UpsertCoordinatorSelfForTest();
                                stateChanged = true;
                            }
                            else
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Perangkat sudah diproses atau tidak bisa masuk Whitelist");
                                if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert("Sudah Diproses"));
                            }
                        }
                        else if (cbAct == "BL")
                        {
                            string blLbl;
                            if (ApproveBlacklistFromCallback(arg1, out blLbl))
                            {
                                if (!string.IsNullOrEmpty(arg1)) MarkHubApprovalConsumed(GetLocalDeviceUniqueId(), arg1);
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Masuk Blacklist");
                                if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert(string.Format("Masuk Blacklist ({0})", nowHm)));
                                SendTelegramHtmlSimple(token, replyTarget,
                                    string.Format("<b>Masuk Blacklist</b> · <code>{0}</code>\n<code>{1}</code>", EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(blLbl)),
                                    BuildOpenPanelOnlyMarkup(myTag, isCoordinator));
                                UpsertCoordinatorSelfForTest();
                                stateChanged = true;
                            }
                            else
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Perangkat tidak dapat masuk Blacklist (non-USB atau sudah diproses)");
                                if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert("Tidak Berlaku / Sudah Diproses"));
                            }
                        }
                        else if (cbAct == "UB")
                        {
                            string unbNm;
                            if (RemoveBlacklistByHash(arg1, out unbNm))
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Dicabut dari Blacklist: " + unbNm);
                                if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert(string.Format("Dicabut Blacklist ({0})", nowHm)));
                                UpsertCoordinatorSelfForTest();
                                stateChanged = true;
                            }
                            else
                            {
                                AnswerTelegramCallbackQuery(token, cbQueryId, "Perangkat sudah tidak ada di Blacklist");
                                if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert("Sudah Tidak di Blacklist"));
                            }
                        }
                        else if (cbAct == "DENY")
                        {
                            // V21-M1: Purge denied reqId from local PendingUsbApprovals & mark consumed so stale WL/BL/U15 clicks on Standalone cannot resurrect it!
                            RemovePendingLocalApprovalByReqId(arg1);
                            MarkHubApprovalConsumed(GetLocalDeviceUniqueId(), arg1);
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Perangkat tetap diblokir");
                            if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, stampAlert(string.Format("Tetap Diblokir ({0})", nowHm)));
                        }
                        else if (cbAct == "SCR")
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Mengambil foto layar...");
                            DispatchTelegramLiveCapture(token, replyTarget, myDisplayPc, myTag, false);
                        }
                        else
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Aksi tombol tidak dikenali.");
                        }
                        continue;
                    }

                    // 2) Text Slash Commands & Private Chat Greetings
                    string trimmedText = (text ?? "").Trim();
                    if (IsCommandTargetedAtAnotherBot(trimmedText, myBotUser)) continue;
                    if (!isStandaloneApproved) continue;

                    if (isCoordinator)
                    {
                        bool isMutPendHub;
                        bool hasPendHub = HasTelegramPendingInput(replyTarget, fromId, out isMutPendHub);
                        bool isSafeHubCmd = IsSafeReadOnlyHubCommand(trimmedText, chatType) && !(hasPendHub && isMutPendHub && !trimmedText.StartsWith("/", StringComparison.Ordinal));
                        if (!ShouldProcessTelegramUpdate(updId, lastId, fastForwardOnly, false, isSafeHubCmd, msgUnix, nowUnix, isLastItem))
                        {
                            continue;
                        }
                        if (hubRef == null)
                        {
                            if (trimmedText.StartsWith("/", StringComparison.Ordinal))
                            {
                                SendTelegramHtmlSimple(token, replyTarget,
                                    "<b>Server LAN Tidak Aktif</b>\nPort Server LAN gagal dibuka atau layanan sedang pindah proses. Perintah ditahan. Periksa PC Server.",
                                    null);
                            }
                            continue;
                        }
                        bool hubTextChanged;
                        if (TryHandleHubTelegramTextCommand(hubRef, token, replyTarget, fromId, trimmedText, chatType, out hubTextChanged))
                        {
                            if (hubTextChanged) stateChanged = true;
                        }
                        // Strict isolation: Coordinator updates never fall through into Standalone handlers
                        continue;
                    }

                    if (!string.IsNullOrEmpty(trimmedText) && !trimmedText.StartsWith("/", StringComparison.Ordinal))
                    {
                        string stKbCmd;
                        if (TryMapReplyKeyboardToCommand(trimmedText, false, out stKbCmd))
                        {
                            bool stReadOnly = (stKbCmd != "ST_MSG");
                            if (!ShouldProcessTelegramUpdate(updId, lastId, fastForwardOnly, false, stReadOnly, msgUnix, nowUnix, isLastItem)) continue;
                            ClearTelegramPendingInput(replyTarget, fromId);
                            if (stKbCmd == "ST_HOME") { EditOrSendPanelView(token, replyTarget, 0, false, "HOME"); continue; }
                            if (stKbCmd == "ST_PIN") { EditOrSendPanelView(token, replyTarget, 0, false, "OTP"); continue; }
                            if (stKbCmd == "ST_CAPTURE")
                            {
                                string capH = string.Format(
                                    "📸 <b>TANGKAP BUKTI</b> · <code>{0}</code>\n" +
                                    "────────────────────\n" +
                                    "Pilih jenis tangkapan yang ingin diambil sekarang.\n" +
                                    "────────────────────\n" +
                                    "🔒 <i>Langsung dikirim ke chat ini.</i>",
                                    EscapeTelegramHtml(myDisplayPc));
                                string capM = WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("📸 Foto Layar", "PM:" + myDevId + ":SCR"), MakeInlineBtn("📷 Foto Webcam", "PM:" + myDevId + ":CAM")),
                                    MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:" + myDevId))
                                });
                                SendTelegramHtmlSimple(token, replyTarget, capH, capM);
                                continue;
                            }
                            if (stKbCmd == "ST_MSG")
                            {
                                SetTelegramPendingInput(replyTarget, fromId, "MSG_LOCAL", myDevId, 120);
                                string mHtml = string.Format(
                                    "📢 <b>PESAN LAYAR</b> · <code>{0}</code>\n" +
                                    "────────────────────\n" +
                                    "Ketik isi pesan yang akan ditampilkan di layar PC ini.\n" +
                                    "────────────────────\n" +
                                    "⏱ <i>Menunggu teks pesan Anda (2 menit)</i>",
                                    EscapeTelegramHtml(myDisplayPc));
                                string mMk = WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("✖ Batal", "PX:" + myDevId + ":CANCEL"))
                                });
                                SendTelegramHtmlSimple(token, replyTarget, mHtml, mMk);
                                continue;
                            }
                            if (stKbCmd == "ST_HELP")
                            {
                                string hlpH, hlpM;
                                BuildTelegramHelpPanel(false, myDevId, out hlpH, out hlpM);
                                SendTelegramHtmlSimple(token, replyTarget, hlpH, hlpM);
                                continue;
                            }
                        }

                        bool stMutPend;
                        if (HasTelegramPendingInput(replyTarget, fromId, out stMutPend))
                        {
                            if (!ShouldProcessTelegramUpdate(updId, lastId, fastForwardOnly, false, false, msgUnix, nowUnix, isLastItem)) continue;
                            string stPendMode, stPendTarget;
                            if (TryConsumeTelegramPendingInput(replyTarget, fromId, out stPendMode, out stPendTarget))
                            {
                                if (string.Equals(trimmedText, "batal", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(trimmedText, "cancel", StringComparison.OrdinalIgnoreCase))
                                {
                                    SendTelegramHtmlSimple(token, replyTarget, "<i>Dibatalkan.</i>",
                                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:" + myDevId)) }));
                                    continue;
                                }
                                if (stPendMode == "MSG_LOCAL")
                                {
                                    string cleanLocalMsg = trimmedText.Length > 300 ? trimmedText.Substring(0, 300) : trimmedText;
                                    ShowAdminBroadcastWithReply(myDisplayPc, cleanLocalMsg, replyTarget, "PENGUMUMAN");
                                    WriteLog("TG_MSG", "Pesan Admin ditampilkan di layar: " + cleanLocalMsg);
                                    SendTelegramHtmlSimple(token, replyTarget,
                                        string.Format("📢 <b>PESAN TERKIRIM</b> · <code>{0}</code>\n────────────────────\n<i>\"{1}\"</i>",
                                            EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(cleanLocalMsg)),
                                        WrapInlineRows(new List<string> {
                                            MakeInlineRow(MakeInlineBtn("🎛 Panel Kontrol", "PN:" + myDevId + ":HOME"), MakeInlineBtn("✖ Tutup", "CLOSE:" + myDevId))
                                        }));
                                    stateChanged = true;
                                    continue;
                                }
                            }
                        }
                    }
                    else if (trimmedText.StartsWith("/", StringComparison.Ordinal))
                    {
                        string[] stSlashParts = trimmedText.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        string stVerbCheck = stSlashParts[0].ToLowerInvariant();
                        int stAt = stVerbCheck.IndexOf('@');
                        if (stAt > 0) stVerbCheck = stVerbCheck.Substring(0, stAt);
                        if (stVerbCheck == "/batal" || stVerbCheck == "/cancel")
                        {
                            if (ShouldProcessTelegramUpdate(updId, lastId, fastForwardOnly, false, true, msgUnix, nowUnix, isLastItem))
                            {
                                bool ignM;
                                bool hadP = HasTelegramPendingInput(replyTarget, fromId, out ignM);
                                ClearTelegramPendingInput(replyTarget, fromId);
                                SendTelegramHtmlSimple(token, replyTarget, hadP ? "<i>Input dibatalkan.</i>" : "<i>Tidak ada input aktif.</i>",
                                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:" + myDevId)) }));
                            }
                            continue;
                        }
                        if (stSlashParts.Length == 1 && (stVerbCheck == "/pesan" || stVerbCheck == "/msg" || stVerbCheck == "/alert" || stVerbCheck == "/siaran"))
                        {
                            if (ShouldProcessTelegramUpdate(updId, lastId, fastForwardOnly, false, false, msgUnix, nowUnix, isLastItem))
                            {
                                SetTelegramPendingInput(replyTarget, fromId, "MSG_LOCAL", myDevId, 120);
                                string mHtml = string.Format(
                                    "📢 <b>PESAN LAYAR</b> · <code>{0}</code>\n" +
                                    "────────────────────\n" +
                                    "Ketik isi pesan yang akan ditampilkan di layar PC ini.\n" +
                                    "────────────────────\n" +
                                    "⏱ <i>Menunggu teks pesan Anda (2 menit)</i>",
                                    EscapeTelegramHtml(myDisplayPc));
                                string mMk = WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("✖ Batal", "PX:" + myDevId + ":CANCEL"))
                                });
                                SendTelegramHtmlSimple(token, replyTarget, mHtml, mMk);
                            }
                            continue;
                        }
                        ClearTelegramPendingInput(replyTarget, fromId);
                    }

                    string cmd;
                    int mins;
                    string payloadMsg;
                    bool otherPc;
                    bool parsed = ParseTelegramRemoteCommand(trimmedText, myPc, myDevId, myLegacyTag, myGroup, myAlias, out cmd, out mins, out payloadMsg, out otherPc);
                    if (!parsed)
                    {
                        if (otherPc || trimmedText.StartsWith("/", StringComparison.Ordinal)) continue;
                        if (string.Equals(chatType, "private", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(trimmedText))
                        {
                            if (multiPcMode)
                            {
                                string low = trimmedText.ToLowerInvariant();
                                if (low == "halo" || low == "hai" || low == "hi" || low == "menu" || low == "pc" || low == "start" || low == "status" || low == "cek")
                                {
                                    cmd = "FLEET_PING";
                                    parsed = true;
                                }
                            }
                            else
                            {
                                cmd = "PANEL_HOME";
                                parsed = true;
                            }
                        }
                    }
                    if (!parsed) continue;

                    if (multiPcMode && cmd == "PANEL_HOME" && trimmedText.StartsWith("/", StringComparison.Ordinal))
                    {
                        string[] rawToks = trimmedText.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        if (rawToks.Length == 1)
                        {
                            string vOnly = rawToks[0].ToLowerInvariant();
                            int atPos = vOnly.IndexOf('@');
                            if (atPos > 0) vOnly = vOnly.Substring(0, atPos);
                            if (vOnly == "/start" || vOnly == "/menu" || vOnly == "/help" || vOnly == "/bantuan")
                            {
                                cmd = "FLEET_PING";
                            }
                        }
                    }

                    bool isSafePanelOpen = cmd.StartsWith("PANEL_", StringComparison.Ordinal) || cmd == "CHAT_ID" || cmd == "FLEET_PING" || cmd == "TEMP_PIN";
                    if (!ShouldProcessTelegramUpdate(updId, lastId, fastForwardOnly, false, isSafePanelOpen, msgUnix, nowUnix, isLastItem))
                    {
                        continue;
                    }

                    if (multiPcMode && (cmd == "FLEET_PING" || cmd == "LOCK_FULL" || cmd == "LOCK_SAFE" || cmd == "LOCK_RO" || cmd == "TIMED_UNLOCK" || cmd == "UNLOCK_ALL" || cmd == "SCREEN_MSG"))
                    {
                        int staggerMs = (Math.Abs((myPc ?? string.Empty).GetHashCode()) % 8) * 160;
                        if (staggerMs > 0)
                        {
                            try { Thread.Sleep(staggerMs); } catch { }
                        }
                    }

                    if (cmd == "SET_GROUP" || cmd == "SET_ALIAS" || cmd == "REVOKE_PC" ||
                        cmd == "PANEL_MODS" || cmd == "PANEL_SYS" || cmd == "PANEL_USB" ||
                        cmd == "PANEL_WL" || cmd == "PANEL_BL" || cmd == "PANEL_LOGS")
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            "ℹ️ Fitur ini dikelola langsung dari aplikasi <b>USB Lock Management</b> di PC ini.",
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:" + myDevId)) }));
                        continue;
                    }
                    if (cmd == "SET_GROUP")
                    {
                        string strippedG = Regex.Replace(payloadMsg ?? "", @"[^A-Za-z0-9]", "");
                        if (string.Equals(strippedG, "ALL", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(strippedG, "SEMUA", StringComparison.OrdinalIgnoreCase))
                        {
                            SendTelegramHtmlSimple(token, replyTarget, "Nama grup <code>" + EscapeTelegramHtml(payloadMsg) + "</code> dicadangkan untuk aksi massal. Gunakan nama grup lain atau <code>-</code> untuk mengosongkan grup.", BuildOpenPanelOnlyMarkup(myDevId));
                            continue;
                        }
                        string newG = (payloadMsg == "-" || string.Equals(payloadMsg, "none", StringComparison.OrdinalIgnoreCase)) ? "" : NormalizePcGroupName(payloadMsg);
                        _gate.Wait();
                        try
                        {
                            Dictionary<string, object> lc = LoadSecurityConfig();
                            lc["PcGroupName"] = newG;
                            SaveSecurityConfig(lc);
                        }
                        finally { _gate.Release(); }
                        myGroup = newG;
                        WriteLog("GROUP", "Grup PC diperbarui dari Telegram: " + (string.IsNullOrEmpty(newG) ? "(tanpa grup)" : newG));
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>Grup Diperbarui</b> · <code>{0}</code> (<code>{1}</code>) -> <code>{2}</code>",
                                EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(myDevId), EscapeTelegramHtml(string.IsNullOrEmpty(newG) ? "-" : newG)),
                            BuildOpenPanelOnlyMarkup(myDevId));
                        stateChanged = true;
                    }
                    else if (cmd == "SET_ALIAS")
                    {
                        string newA = (payloadMsg == "-" || string.Equals(payloadMsg, "none", StringComparison.OrdinalIgnoreCase)) ? "" : NormalizePcAlias(payloadMsg);
                        _gate.Wait();
                        try
                        {
                            Dictionary<string, object> lc = LoadSecurityConfig();
                            lc["PcAlias"] = newA;
                            SaveSecurityConfig(lc);
                        }
                        finally { _gate.Release(); }
                        myAlias = newA;
                        myDisplayPc = !string.IsNullOrEmpty(myAlias) ? (myAlias + " (" + myPc + ")") : myPc;
                        WriteLog("ALIAS", "Alias PC diperbarui dari Telegram: " + (string.IsNullOrEmpty(newA) ? "(tanpa alias)" : newA));
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>Alias Diperbarui</b> · <code>{0}</code> (<code>{1}</code>)",
                                EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(myDevId)),
                            BuildOpenPanelOnlyMarkup(myDevId));
                        stateChanged = true;
                    }
                    else if (cmd == "REVOKE_PC")
                    {
                        if (isCoordinator)
                        {
                            SendTelegramHtmlSimple(token, replyTarget, "PC Server tidak bisa dicabut lewat perintah ini.", null);
                            continue;
                        }
                        RejectOrRevokeStandaloneEnrollment("", true);
                        isStandaloneApproved = false;
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>Akses Bot Dicabut</b> · <code>{0}</code> (<code>{1}</code>)", EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(myDevId)),
                            null);
                        stateChanged = true;
                    }
                    else if (cmd == "FLEET_PING")
                    {
                        string fHtml, fMarkup;
                        BuildTelegramFleetCard(out fHtml, out fMarkup);
                        SendTelegramHtmlSimple(token, replyTarget, fHtml, fMarkup);
                    }
                    else if (cmd == "SCREEN_MSG")
                    {
                        ShowAdminBroadcastWithReply(myDisplayPc, payloadMsg, replyTarget, "PENGUMUMAN");
                        WriteLog("TG_MSG", "Pesan Admin ditampilkan di layar: " + payloadMsg);
                        string echoPayload = (payloadMsg != null && payloadMsg.Length > 300) ? (payloadMsg.Substring(0, 300) + "...") : (payloadMsg ?? string.Empty);
                        string confHtml = string.Format(
                            "<b>Pesan Terkirim</b> · <code>{0}</code> (<code>{1}</code>)\n<i>\"{2}\"</i>",
                            EscapeTelegramHtml(myDisplayPc),
                            EscapeTelegramHtml(myDevId),
                            EscapeTelegramHtml(echoPayload));
                        SendTelegramHtmlSimple(token, replyTarget, confHtml, BuildOpenPanelOnlyMarkup(myDevId));
                        stateChanged = true;
                    }
                    else if (cmd.StartsWith("PANEL_", StringComparison.Ordinal))
                    {
                        string targetView = cmd.Substring(6);
                        if (!isCoordinator && !multiPcMode && targetView == "HOME")
                        {
                            string vLow = trimmedText.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)[0].ToLowerInvariant();
                            int atI = vLow.IndexOf('@');
                            if (atI > 0) vLow = vLow.Substring(0, atI);
                            if (vLow == "/start" || vLow == "/menu" || !trimmedText.StartsWith("/", StringComparison.Ordinal))
                            {
                                SendTelegramWelcomeWithKeyboard(token, replyTarget, false, null);
                                continue;
                            }
                            if (vLow == "/help" || vLow == "/bantuan")
                            {
                                string hlpH, hlpM;
                                BuildTelegramHelpPanel(false, myDevId, out hlpH, out hlpM);
                                SendTelegramHtmlSimple(token, replyTarget, hlpH, hlpM);
                                continue;
                            }
                        }
                        EditOrSendPanelView(token, replyTarget, 0, false, targetView);
                    }
                    else if (cmd == "TEMP_PIN")
                    {
                        EditOrSendPanelView(token, replyTarget, 0, false, "OTP");
                    }
                    else if (cmd == "CHAT_ID")
                    {
                        string uidPart = !string.IsNullOrEmpty(fromId)
                            ? (" · User ID: <code>" + EscapeTelegramHtml(fromId) + "</code>")
                            : string.Empty;
                        string idHtml = string.Format(
                            "<b>Info Chat &amp; PC</b>\n" +
                            "Chat ID: <code>{0}</code>{1}\n" +
                            "PC: <code>{3}</code> (<code>{2}</code>) · Grup: <code>{4}</code>",
                            EscapeTelegramHtml(incomingChatId),
                            uidPart,
                            EscapeTelegramHtml(myDevId),
                            EscapeTelegramHtml(myDisplayPc),
                            EscapeTelegramHtml(string.IsNullOrEmpty(myGroup) ? "-" : myGroup));
                        SendTelegramHtmlSimple(token, replyTarget, idHtml, BuildOpenPanelOnlyMarkup(myDevId));
                    }
                    else if (cmd == "LOCK_FULL")
                    {
                        ApplyPreset("Full");
                        WriteLog("TG_CMD", "Perintah Telegram: Mode Ketat diaktifkan");
                        if (multiPcMode) SendCompactTelegramModeReply(token, replyTarget, myDisplayPc, myDevId, myGroup, "Mode Ketat Aktif");
                        else EditOrSendPanelView(token, replyTarget, 0, false, "HOME");
                        stateChanged = true;
                    }
                    else if (cmd == "LOCK_SAFE")
                    {
                        ApplyPreset("Safe");
                        WriteLog("TG_CMD", "Perintah Telegram: Mode Kantor / Ujian diaktifkan");
                        if (multiPcMode) SendCompactTelegramModeReply(token, replyTarget, myDisplayPc, myDevId, myGroup, "Mode Kantor / Ujian Aktif");
                        else EditOrSendPanelView(token, replyTarget, 0, false, "HOME");
                        stateChanged = true;
                    }
                    else if (cmd == "LOCK_RO")
                    {
                        ApplyPreset("ReadOnly");
                        WriteLog("TG_CMD", "Perintah Telegram: Mode Tempat Print diaktifkan");
                        if (multiPcMode) SendCompactTelegramModeReply(token, replyTarget, myDisplayPc, myDevId, myGroup, "Mode Tempat Print Aktif");
                        else EditOrSendPanelView(token, replyTarget, 0, false, "HOME");
                        stateChanged = true;
                    }
                    else if (cmd == "TIMED_UNLOCK")
                    {
                        StartTimedUnlock(mins);
                        WriteLog("TG_CMD", string.Format("Perintah Telegram: Buka sementara {0} menit", mins));
                        if (multiPcMode) SendCompactTelegramModeReply(token, replyTarget, myDisplayPc, myDevId, myGroup, string.Format("Buka Sementara {0} Menit", mins));
                        else EditOrSendPanelView(token, replyTarget, 0, false, "HOME");
                        stateChanged = true;
                    }
                    else if (cmd == "UNLOCK_ALL")
                    {
                        UnlockAll();
                        WriteLog("TG_CMD", "Perintah Telegram: Semua kunci USB dibuka");
                        if (multiPcMode) SendCompactTelegramModeReply(token, replyTarget, myDisplayPc, myDevId, myGroup, "Semua Kunci USB Dibuka");
                        else EditOrSendPanelView(token, replyTarget, 0, false, "HOME");
                        stateChanged = true;
                    }
                    else if (cmd == "SCREENSHOT")
                    {
                        DispatchTelegramLiveCapture(token, replyTarget, myDisplayPc, myDevId, false);
                    }
                    else if (cmd == "WEBCAM")
                    {
                        DispatchTelegramLiveCapture(token, replyTarget, myDisplayPc, myDevId, true);
                    }
                    else if (cmd == "LOCK_WS")
                    {
                        try { NativeWin32.LockActiveUserWorkstationSmart(); } catch { }
                        WriteLog("TG_CMD", "Perintah Telegram: Layar Windows dikunci (Win+L)");
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>Layar Dikunci (Win+L)</b> · <code>{0}</code> (<code>{1}</code>)",
                                EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(myDevId)),
                            BuildOpenPanelOnlyMarkup(myDevId));
                    }
                    else if (cmd == "CANCEL_POWER")
                    {
                        string pErr;
                        bool pOk = ExecuteSystemPowerAction("Cancel", 0, "TG_CMD", "Perintah Telegram", string.Empty, out pErr);
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>Shutdown/Restart Dibatalkan</b> · <code>{0}</code> (<code>{1}</code>)\n{2}",
                                EscapeTelegramHtml(myDisplayPc),
                                EscapeTelegramHtml(myDevId),
                                pOk ? "Dijalankan" : ("Gagal: " + EscapeTelegramHtml(pErr))),
                            BuildOpenPanelOnlyMarkup(myDevId));
                    }
                    else if (cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC")
                    {
                        if (isCoordinator)
                        {
                            SendTelegramHtmlSimple(token, replyTarget, "Shutdown/Restart PC Server tidak dijalankan lewat perintah ini.", null);
                            continue;
                        }
                        // Require explicit target (ID/Nama PC) + 2-step inline confirmation for Standalone shutdown/restart
                        string[] spParts = trimmedText.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        if (spParts.Length < 2)
                        {
                            string vCmd = cmd == "RESTART_PC" ? "/restart" : "/shutdown";
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("Sebutkan ID atau nama PC untuk keamanan.\nContoh: <code>{0} {1} 30</code>",
                                    vCmd, EscapeTelegramHtml(myDevId)),
                                BuildOpenPanelOnlyMarkup(myDevId));
                        }
                        else
                        {
                            int pDelay = 30;
                            if (spParts.Length >= 3)
                            {
                                int parsedD;
                                if (int.TryParse(spParts[2].Trim(), out parsedD))
                                {
                                    pDelay = parsedD < 0 ? 0 : (parsedD > 300 ? 300 : parsedD);
                                }
                            }
                            string pAct = cmd == "RESTART_PC" ? "Restart" : "Shutdown";
                            string pTok = FleetCrypto.GenerateNonce6();
                            lock (_tgCacheLock)
                            {
                                List<string> expSp2 = new List<string>();
                                foreach (KeyValuePair<string, PendingTgPowerConfirm> kv in _pendingTgPowerConfirms)
                                {
                                    if (kv.Value == null || kv.Value.ExpiresUtc <= DateTime.UtcNow) expSp2.Add(kv.Key);
                                }
                                for (int ei = 0; ei < expSp2.Count; ei++) _pendingTgPowerConfirms.Remove(expSp2[ei]);
                                if (_pendingTgPowerConfirms.Count >= 64) _pendingTgPowerConfirms.Clear();
                                _pendingTgPowerConfirms[pTok] = new PendingTgPowerConfirm
                                {
                                    Action = pAct,
                                    Target = myDevId,
                                    IsGroupOnly = false,
                                    IsStandaloneLocal = true,
                                    DelaySecs = pDelay,
                                    Message = string.Empty,
                                    ChatId = replyTarget,
                                    ExpiresUtc = DateTime.UtcNow.AddSeconds(90)
                                };
                            }
                            string pTitle = (pAct == "Restart" ? "Restart PC" : "Matikan PC") + (pDelay <= 0 ? " (Segera)" : string.Format(" ({0} dtk)", pDelay));
                            string askMarkup = WrapInlineRows(new List<string> {
                                MakeInlineRow(MakeInlineBtn("✅ Ya, Jalankan", "PM:" + myDevId + ":SPWR:" + pTok), MakeInlineBtn("✖ Batal", "PN:" + myDevId + ":HOME"))
                            });
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("<b>Konfirmasi {0}</b> · <code>{1}</code> (<code>{2}</code>)\nLanjutkan? (berlaku 90 detik)",
                                    EscapeTelegramHtml(pTitle), EscapeTelegramHtml(myDisplayPc), EscapeTelegramHtml(myDevId)),
                                askMarkup);
                        }
                    }
                  }
                  catch (Exception exUpd)
                  {
                      if (!string.IsNullOrEmpty(cbQueryIdForCatch))
                      {
                          try { AnswerTelegramCallbackQuery(token, cbQueryIdForCatch, "Gagal memproses aksi, coba lagi."); } catch { }
                      }
                      try { WriteLog("TG_ERR", "Perintah Telegram gagal diproses (update " + updId + "): " + exUpd.Message); } catch { }
                  }
                }

                bool canPersistUpdateId = (!lostHubOwnershipMidBatch || maxSeenId > lastId);
                if (canPersistUpdateId && (maxSeenId > lastId || (isInitialFastForward && maxSeenId == 0) || !string.IsNullOrEmpty(upgradedNumericChatId)))
                {
                    long persistedId = maxSeenId > 0 ? maxSeenId : 1L;
                    PersistTelegramCursorIfSameToken(token, persistedId, upgradedNumericChatId);
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _tgPollBusy, 0);
                if (pollMtx != null)
                {
                    if (hasPollMtx) { try { pollMtx.ReleaseMutex(); } catch { } }
                    try { pollMtx.Dispose(); } catch { }
                }
            }
            return stateChanged;
        }

        private void PersistTelegramCursorIfSameToken(string expectedToken, long persistedId, string upgradedNumericChatId)
        {
            if (_uninstalled || _disposed) return;
            try { _gate.Wait(); }
            catch (ObjectDisposedException) { return; }
            try
            {
                if (_uninstalled || _disposed) return;
                Dictionary<string, object> latestCfg = LoadSecurityConfig();
                string latestTok = NormalizeTelegramBotToken(GetStr(latestCfg, "TelegramBotToken", ""));
                if (!string.Equals(latestTok, expectedToken, StringComparison.Ordinal)) return;
                long diskNowId = 0L;
                long.TryParse(GetStr(latestCfg, "TelegramLastUpdateId", "0"), out diskNowId);
                long monotonicId = ResolveEffectiveTelegramLastUpdateId(persistedId, diskNowId);
                lock (_tgCacheLock)
                {
                    _tgLastUpdateIdMem = monotonicId;
                    _tgLastUpdateIdToken = expectedToken;
                }
                latestCfg["TelegramLastUpdateId"] = monotonicId.ToString();
                if (!string.IsNullOrEmpty(upgradedNumericChatId))
                {
                    latestCfg["TelegramChatId"] = upgradedNumericChatId;
                    // TG-L2: Recompute Standalone EnrollmentSeal so upgraded numeric ChatId stays Approved
                    if (NormalizeFleetRole(GetStr(latestCfg, "FleetRole", "Standalone")) == "Standalone" &&
                        string.Equals(GetStr(latestCfg, "EnrollmentStatus", ""), "Approved", StringComparison.OrdinalIgnoreCase))
                    {
                        latestCfg["EnrollmentSeal"] = ComputeStandaloneEnrollmentSeal(GetLocalDeviceUniqueId(), ComputeLocalHardwareFingerprint(), latestTok, upgradedNumericChatId);
                    }
                    WriteLog("NOTIFY_CFG", "Chat ID Telegram otomatis diperbarui ke angka: " + upgradedNumericChatId);
                }
                SaveSecurityConfig(latestCfg);
            }
            catch { }
            finally
            {
                try { _gate.Release(); } catch (ObjectDisposedException) { }
            }
        }

    }
}
