// Fleet/FleetHubServer.TelegramAndHttp.cs - FleetHubServer Telegram 100-PC Dashboard, Registry Persistence & Minimal HTTP/1.1 Helpers
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace Daysproject.USBLock
{
    internal sealed partial class FleetHubServer
    {
        // ---------------- TELEGRAM PAGINATED 100-PC FLEET DASHBOARD ----------------

        public static void BuildPaginatedFleetDashboard(
            List<FleetNodeRecord> allNodes,
            string filterMode,
            string filterGroup,
            int page,
            long nowUnix,
            out string htmlOut,
            out string markupJsonOut)
        {
            List<FleetNodeRecord> approved = new List<FleetNodeRecord>();
            List<FleetNodeRecord> pending = new List<FleetNodeRecord>();
            Dictionary<string, int> grpOnline = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> grpTotal = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            int totalOnline = 0;
            int totalOffline = 0;
            for (int i = 0; i < allNodes.Count; i++)
            {
                FleetNodeRecord n = allNodes[i];
                if (n.Status == "Pending") { pending.Add(n); continue; }
                if (n.Status != "Approved") continue;
                if (!n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.PendingHardwareHash)) pending.Add(n);
                approved.Add(n);
                bool on = n.IsOnline(nowUnix);
                if (on) totalOnline++; else totalOffline++;
                if (!string.IsNullOrEmpty(n.GroupName))
                {
                    if (!grpTotal.ContainsKey(n.GroupName)) { grpTotal[n.GroupName] = 0; grpOnline[n.GroupName] = 0; }
                    grpTotal[n.GroupName]++;
                    if (on) grpOnline[n.GroupName]++;
                }
            }

            string fMode = string.IsNullOrEmpty(filterMode) ? "HOME" : filterMode.Trim().ToUpperInvariant();
            string fGrp = (filterGroup ?? string.Empty).Trim().ToUpperInvariant();
            bool hasGroups = grpTotal.Count > 0;

            // Stage 1: Clean Group & Category Selector (when groups exist) — prevents stacking filters + groups + 10 PCs in 1 message!
            if (fMode == "HOME" && hasGroups)
            {
                StringBuilder hg = new StringBuilder();
                hg.AppendLine("🖥 <b>DAFTAR PC</b>");
                hg.AppendLine("────────────────────");
                hg.AppendFormat("🟢 Online <b>{0}</b> · ⚪ Offline <b>{1}</b>", totalOnline, totalOffline);
                if (pending.Count > 0) hg.AppendFormat(" · ⏳ Izin <b>{0}</b>", pending.Count);
                hg.AppendLine();
                hg.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
                hg.AppendLine("Pilih grup atau kategori di bawah:");
                hg.AppendLine("────────────────────");
                hg.AppendFormat("🔒 <i>Ketuk grup untuk melihat PC · {0}</i>", DateTime.Now.ToString("HH:mm"));
                htmlOut = hg.ToString();

                List<string> gRows = new List<string>();
                List<string> gKeys = new List<string>(grpTotal.Keys);
                gKeys.Sort(StringComparer.OrdinalIgnoreCase);
                List<string> gRow = new List<string>();
                int maxGrpBtns = Math.Min(gKeys.Count, 12);
                for (int i = 0; i < maxGrpBtns; i++)
                {
                    string gk = gKeys[i];
                    string cb = "FP:G:" + gk + ":1";
                    if (Encoding.UTF8.GetByteCount(cb) <= 60)
                    {
                        gRow.Add(MakeBtn(string.Format("🏢 {0} ({1}/{2})", gk, grpOnline[gk], grpTotal[gk]), cb));
                        if (gRow.Count == 2)
                        {
                            gRows.Add("[" + string.Join(",", gRow.ToArray()) + "]");
                            gRow.Clear();
                        }
                    }
                }
                if (gRow.Count > 0) gRows.Add("[" + string.Join(",", gRow.ToArray()) + "]");

                gRows.Add("[" + MakeBtn(string.Format("📋 Semua PC ({0})", approved.Count), "FP:ALL:1") + "," + MakeBtn(string.Format("⚪ Offline ({0})", totalOffline), "FP:OFF:1") + "]");
                if (pending.Count > 0)
                {
                    gRows.Add("[" + MakeBtn(string.Format("⏳ Izin Baru ({0})", pending.Count), "FP:PND:1") + "]");
                }
                gRows.Add("[" + MakeBtn("🔄 Segarkan", "FP:HOME:1") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
                markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", gRows.ToArray()) + "]}";
                return;
            }

            List<FleetNodeRecord> filtered = new List<FleetNodeRecord>();
            string filterTitle = "Semua PC";
            string headerIcon = "🖥";
            if (fMode == "PND")
            {
                filtered.AddRange(pending);
                filterTitle = "Menunggu Izin";
                headerIcon = "⏳";
            }
            else if (fMode == "OFF")
            {
                for (int i = 0; i < approved.Count; i++)
                {
                    if (!approved[i].IsOnline(nowUnix)) filtered.Add(approved[i]);
                }
                filterTitle = "PC Offline";
                headerIcon = "⚪";
            }
            else if (fMode == "GRP" && !string.IsNullOrEmpty(fGrp))
            {
                for (int i = 0; i < approved.Count; i++)
                {
                    if (string.Equals(approved[i].GroupName, fGrp, StringComparison.OrdinalIgnoreCase)) filtered.Add(approved[i]);
                }
                filterTitle = "Grup " + fGrp;
                headerIcon = "🏢";
            }
            else
            {
                fMode = "ALL";
                filtered.AddRange(approved);
            }

            int pageSize = (fMode == "ALL") ? 8 : 6;
            int totalPages = Math.Max(1, (filtered.Count + pageSize - 1) / pageSize);
            int curPage = page;
            if (curPage < 1) curPage = 1;
            if (curPage > totalPages) curPage = totalPages;

            int startIdx = (curPage - 1) * pageSize;
            int endIdx = Math.Min(filtered.Count, startIdx + pageSize);

            int viewOnline = 0;
            int viewOffline = 0;
            for (int i = 0; i < filtered.Count; i++)
            {
                if (filtered[i].Status == "Approved")
                {
                    if (filtered[i].IsOnline(nowUnix)) viewOnline++; else viewOffline++;
                }
            }

            StringBuilder h = new StringBuilder();
            string pageSuffix = totalPages > 1 ? string.Format(" ({0}/{1})", curPage, totalPages) : "";
            h.AppendFormat("{0} <b>DAFTAR PC</b> · {1}{2}\n", headerIcon, UsbEngine.EscapeTelegramHtml(filterTitle), pageSuffix);
            h.AppendLine("────────────────────");
            if (fMode == "PND")
            {
                h.AppendFormat("⏳ Total menunggu: <b>{0} PC</b>\n", filtered.Count);
            }
            else
            {
                h.AppendFormat("🟢 Online <b>{0}</b> · ⚪ Offline <b>{1}</b>\n", viewOnline, viewOffline);
            }
            h.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");

            if (filtered.Count == 0)
            {
                h.AppendLine(fMode == "PND"
                    ? "Tidak ada PC menunggu izin."
                    : "Belum ada PC di daftar ini.");
            }
            else
            {
                for (int i = startIdx; i < endIdx; i++)
                {
                    FleetNodeRecord r = filtered[i];
                    bool on = r.IsOnline(nowUnix);
                    bool hasPendingHw = r.Status != "Pending" && !string.IsNullOrEmpty(r.PendingHardwareHash);
                    string dot = r.Status == "Pending" ? "🟡" : (hasPendingHw ? "⚠️" : (on ? "🟢" : "⚪"));
                    string roleTag = r.IsCoordinatorSelf ? " (Server)" : "";
                    string stateTxt;
                    if (r.Status == "Pending")
                    {
                        string pUsr = string.IsNullOrEmpty(r.WindowsUser) ? "-" : r.WindowsUser;
                        string pIp = string.IsNullOrEmpty(r.IpAddress) ? "-" : r.IpAddress;
                        stateTxt = string.Format("Izin baru ({0} · {1})", pUsr, pIp);
                    }
                    else if (hasPendingHw)
                    {
                        string pm = string.IsNullOrEmpty(r.PendingMachineName) ? "-" : r.PendingMachineName;
                        string pu = string.IsNullOrEmpty(r.PendingWindowsUser) ? "-" : r.PendingWindowsUser;
                        stateTxt = string.Format("HW baru: {0} ({1})", pm, pu);
                    }
                    else if (!on)
                    {
                        stateTxt = r.FormatOfflineAgo(nowUnix, true);
                    }
                    else
                    {
                        stateTxt = ShortModeLabel(r.LiveMode);
                    }
                    h.AppendFormat("{0} <b>{1}</b>{2} · {3}\n",
                        dot,
                        UsbEngine.EscapeTelegramHtml(r.DisplayLabel),
                        roleTag,
                        UsbEngine.EscapeTelegramHtml(stateTxt));
                }
            }
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Ketuk PC di bawah untuk kontrol · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString().TrimEnd();

            // Stage 2 inline keyboard: ONLY PCs in this view + pagination + clean footer (ZERO stacked group/filter clutter!)
            List<string> kbRows = new List<string>();
            if (!hasGroups && fMode == "ALL" && (totalOffline > 0 || pending.Count > 0))
            {
                List<string> miniFilter = new List<string>();
                if (totalOffline > 0) miniFilter.Add(MakeBtn(string.Format("⚪ Offline ({0})", totalOffline), "FP:OFF:1"));
                if (pending.Count > 0) miniFilter.Add(MakeBtn(string.Format("⏳ Izin ({0})", pending.Count), "FP:PND:1"));
                if (miniFilter.Count > 0) kbRows.Add("[" + string.Join(",", miniFilter.ToArray()) + "]");
            }

            Dictionary<string, int> lblCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (int i = startIdx; i < endIdx; i++)
            {
                string dl = filtered[i].DisplayLabel ?? "";
                lblCounts[dl] = lblCounts.ContainsKey(dl) ? (lblCounts[dl] + 1) : 1;
            }
            List<string> pcRow = new List<string>();
            for (int i = startIdx; i < endIdx; i++)
            {
                FleetNodeRecord r = filtered[i];
                string dl = r.DisplayLabel ?? r.DeviceId;
                bool dupLbl = lblCounts.ContainsKey(dl) && lblCounts[dl] > 1;
                string shortLbl = dl.Length > (dupLbl ? 10 : 14) ? (dl.Substring(0, dupLbl ? 9 : 13) + "…") : dl;
                if (dupLbl) shortLbl = shortLbl + " (" + r.DeviceId + ")";
                if (r.Status == "Pending" || (fMode == "PND" && !string.IsNullOrEmpty(r.PendingHardwareHash)))
                {
                    string btnTitle = r.Status == "Pending" ? ("✅ Setujui " + shortLbl) : ("✅ Setujui HW " + (string.IsNullOrEmpty(r.PendingMachineName) ? shortLbl : (r.PendingMachineName.Length > 11 ? r.PendingMachineName.Substring(0, 11) : r.PendingMachineName)));
                    kbRows.Add("[" +
                        MakeBtn(btnTitle, "HA:" + r.DeviceId + ":OK:" + r.ApprovalNonce) + "," +
                        MakeBtn("❌ Tolak", "HA:" + r.DeviceId + ":NO:" + r.ApprovalNonce) + "]");
                }
                else
                {
                    string dotBtn = r.IsOnline(nowUnix) ? "🟢 " : "⚪ ";
                    pcRow.Add(MakeBtn(dotBtn + shortLbl, "FD:" + r.DeviceId));
                    if (pcRow.Count == 2)
                    {
                        kbRows.Add("[" + string.Join(",", pcRow.ToArray()) + "]");
                        pcRow.Clear();
                    }
                }
            }
            if (pcRow.Count > 0) kbRows.Add("[" + string.Join(",", pcRow.ToArray()) + "]");

            string pgPrefix = fMode == "GRP" ? ("FP:G:" + fGrp + ":") : ("FP:" + fMode + ":");
            if (totalPages > 1)
            {
                List<string> pgBtns = new List<string>();
                if (curPage > 1) pgBtns.Add(MakeBtn("◀ Sebelumnya", pgPrefix + (curPage - 1)));
                if (curPage < totalPages) pgBtns.Add(MakeBtn("Berikutnya ▶", pgPrefix + (curPage + 1)));
                kbRows.Add("[" + string.Join(",", pgBtns.ToArray()) + "]");
            }

            if (fMode == "GRP" && !string.IsNullOrEmpty(fGrp) && filtered.Count > 0 && Encoding.UTF8.GetByteCount("FC:G:" + fGrp) <= 60)
            {
                string msgGrpCb = Encoding.UTF8.GetByteCount("FM:MSG:G:" + fGrp) <= 60 ? ("FM:MSG:G:" + fGrp) : "FM:MSG:PICK";
                kbRows.Add("[" + MakeBtn("🎛 Kontrol " + fGrp, "FC:G:" + fGrp) + "," + MakeBtn("📢 Pesan " + fGrp, msgGrpCb) + "]");
                kbRows.Add("[" + MakeBtn("◀ Pilih Grup", "FP:HOME:1") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            }
            else if (hasGroups)
            {
                kbRows.Add("[" + MakeBtn("◀ Pilih Grup", "FP:HOME:1") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            }
            else if (fMode == "OFF" || fMode == "PND" || fMode == "GRP")
            {
                kbRows.Add("[" + MakeBtn("◀ Semua PC", "FP:ALL:1") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            }
            else
            {
                kbRows.Add("[" + MakeBtn("🔄 Segarkan", pgPrefix + curPage) + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            }

            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", kbRows.ToArray()) + "]}";
        }

        public static void BuildHubNodeDetailPanel(
            FleetNodeRecord node,
            long nowUnix,
            bool confirmRevoke,
            out string htmlOut,
            out string markupJsonOut)
        {
            string id = node.DeviceId;
            string grpTxt = string.IsNullOrEmpty(node.GroupName) ? "-" : node.GroupName;
            string aliasTxt = string.IsNullOrEmpty(node.Alias) ? "-" : node.Alias;

            // TG-M10: Pending & Revoked nodes must never display 15 broken Approved-only control buttons!
            if (!node.IsCoordinatorSelf && string.Equals(node.Status, "Pending", StringComparison.OrdinalIgnoreCase))
            {
                StringBuilder hp = new StringBuilder();
                hp.AppendFormat("⏳ <b>PC MENUNGGU IZIN</b> · <code>{0}</code>\n", UsbEngine.EscapeTelegramHtml(id));
                hp.AppendLine("────────────────────");
                hp.AppendFormat("PC: <code>{0}</code> · Grup: <code>{1}</code>\n", UsbEngine.EscapeTelegramHtml(node.DisplayLabel), UsbEngine.EscapeTelegramHtml(grpTxt));
                hp.AppendFormat("IP: <code>{0}</code> · User: <code>{1}</code> · <code>{2}</code>\n",
                    UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.IpAddress) ? "-" : node.IpAddress),
                    UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.WindowsUser) ? "-" : node.WindowsUser),
                    UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.Version) ? "-" : node.Version));
                hp.AppendLine("────────────────────");
                hp.Append("🔒 <i>Setujui atau tolak permintaan akses ini.</i>");
                htmlOut = hp.ToString();
                List<string> pRows = new List<string>();
                if (!string.IsNullOrEmpty(node.ApprovalNonce))
                {
                    pRows.Add("[" + MakeBtn("✅ Setujui PC", "HA:" + id + ":OK:" + node.ApprovalNonce) + "," + MakeBtn("❌ Tolak PC", "HA:" + id + ":NO:" + node.ApprovalNonce) + "]");
                }
                pRows.Add("[" + MakeBtn("◀ Daftar PC", "FP:HOME:1") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
                markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", pRows.ToArray()) + "]}";
                return;
            }
            if (!node.IsCoordinatorSelf && !string.Equals(node.Status, "Approved", StringComparison.OrdinalIgnoreCase))
            {
                StringBuilder hr = new StringBuilder();
                hr.AppendFormat("🚫 <b>PC DICABUT</b> · <code>{0}</code>\n", UsbEngine.EscapeTelegramHtml(id));
                hr.AppendLine("────────────────────");
                hr.AppendFormat("<code>{0}</code> · Akses diputus dari Server LAN.", UsbEngine.EscapeTelegramHtml(node.DisplayLabel));
                htmlOut = hr.ToString();
                markupJsonOut = "{\"inline_keyboard\":[[" + MakeBtn("◀ Daftar PC", "FP:ALL:1") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]]}";
                return;
            }

            bool on = node.IsOnline(nowUnix);
            string connDot = on ? "🟢" : "⚪";
            string connLabel = node.IsCoordinatorSelf ? "Online (Server)" : (on ? "Online" : node.FormatOfflineAgo(nowUnix, false));

            bool nonNormalBoot = !string.IsNullOrEmpty(node.BootModeLabel) && !string.Equals(node.BootModeLabel, "Normal", StringComparison.OrdinalIgnoreCase);
            StringBuilder h = new StringBuilder();
            h.AppendFormat("🎛 <b>PANEL KONTROL</b> · <code>{0}</code>\n", UsbEngine.EscapeTelegramHtml(node.DisplayLabel));
            h.AppendLine("────────────────────");
            h.AppendFormat("{0} {1} · <b>{2}</b>\n", connDot, UsbEngine.EscapeTelegramHtml(connLabel), UsbEngine.EscapeTelegramHtml(node.LiveModeLabel));
            h.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
            h.AppendFormat("Grup: <code>{0}</code> · IP: <code>{1}</code>{2}",
                UsbEngine.EscapeTelegramHtml(grpTxt),
                UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.IpAddress) ? "lokal" : node.IpAddress),
                nonNormalBoot ? (" · Boot: <b>" + UsbEngine.EscapeTelegramHtml(node.BootModeLabel) + "</b>") : "");
            if (!string.IsNullOrEmpty(node.PendingHardwareHash))
            {
                h.Append("\n┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄\n⚠️ <b>Perubahan Hardware</b>\n");
                h.AppendFormat("Mesin baru: <code>{0}</code> · IP <code>{1}</code> · User <code>{2}</code>",
                    UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.PendingMachineName) ? "-" : node.PendingMachineName),
                    UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.PendingIpAddress) ? "-" : node.PendingIpAddress),
                    UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.PendingWindowsUser) ? "-" : node.PendingWindowsUser));
            }
            h.AppendFormat("\n────────────────────\n🔒 <i>Kontrol langsung ke PC ini · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString();

            string normNodeGrp = !string.IsNullOrEmpty(node.GroupName) ? UsbEngine.NormalizePcGroupName(node.GroupName) : string.Empty;
            bool useGrpBack = !string.IsNullOrEmpty(normNodeGrp) && Encoding.UTF8.GetByteCount("FP:G:" + normNodeGrp + ":1") <= 60;
            string backCb = useGrpBack ? ("FP:G:" + normNodeGrp + ":1") : "FP:HOME:1";
            string backLbl = useGrpBack ? ("◀ Grup " + normNodeGrp) : "◀ Daftar PC";

            List<string> rows = new List<string>();
            if (!string.IsNullOrEmpty(node.PendingHardwareHash) && !string.IsNullOrEmpty(node.ApprovalNonce))
            {
                rows.Add("[" +
                    MakeBtn("✅ Setujui HW Baru", "HA:" + id + ":OK:" + node.ApprovalNonce) + "," +
                    MakeBtn("❌ Tolak HW Baru", "HA:" + id + ":NO:" + node.ApprovalNonce) + "]");
            }
            rows.Add("[" + MakeBtn("🔒 Mode Ketat", "FA:" + id + ":FULL") + "," + MakeBtn("🛡 Kantor / Ujian", "FA:" + id + ":SAFE") + "]");
            rows.Add("[" + MakeBtn("🖨 Tempat Print", "FA:" + id + ":RO") + "," + MakeBtn("⏱ Buka 15 Menit", "FA:" + id + ":U15") + "]");
            rows.Add("[" + MakeBtn("🔓 Buka Semua", "FA:" + id + ":OPEN") + "," + MakeBtn("🔐 Kunci Win+L", "FA:" + id + ":LOCKWS") + "]");
            rows.Add("[" + MakeBtn("📸 Foto Layar", "FA:" + id + ":SCR") + "," + MakeBtn("📷 Foto Webcam", "FA:" + id + ":CAM") + "]");
            if (!node.IsCoordinatorSelf)
            {
                rows.Add("[" + MakeBtn("📢 Pesan Layar", "FM:MSG:D:" + id) + "," + MakeBtn("⚡ Kontrol Daya", "FA:" + id + ":PWRMENU") + "]");
            }
            else
            {
                rows.Add("[" + MakeBtn("📢 Pesan Layar", "FM:MSG:D:" + id) + "," + MakeBtn("🔄 Segarkan", "FD:" + id) + "]");
            }
            rows.Add("[" + MakeBtn(backLbl, backCb) + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");

            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        public static void BuildHubNodePowerPanel(
            FleetNodeRecord node,
            long nowUnix,
            out string htmlOut,
            out string markupJsonOut)
        {
            string id = node.DeviceId;
            bool on = node.IsOnline(nowUnix);
            string connDot = on ? "🟢" : "⚪";
            string connLabel = on ? "Online" : node.FormatOfflineAgo(nowUnix, false);
            StringBuilder h = new StringBuilder();
            h.AppendFormat("⚡ <b>KONTROL DAYA</b> · <code>{0}</code>\n", UsbEngine.EscapeTelegramHtml(node.DisplayLabel));
            h.AppendLine("────────────────────");
            h.AppendFormat("{0} {1} · IP: <code>{2}</code>\n", connDot, UsbEngine.EscapeTelegramHtml(connLabel), UsbEngine.EscapeTelegramHtml(string.IsNullOrEmpty(node.IpAddress) ? "-" : node.IpAddress));
            h.AppendLine("Shutdown &amp; Restart memakai jeda 30 detik.");
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Pilih aksi daya untuk PC ini · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString();

            List<string> rows = new List<string>();
            rows.Add("[" + MakeBtn("⚡ Hidupkan (WoL)", "FA:" + id + ":WAKE") + "," + MakeBtn("🔄 Restart PC", "FA:" + id + ":RESTART") + "]");
            rows.Add("[" + MakeBtn("⏻ Matikan PC", "FA:" + id + ":SHUTDOWN") + "," + MakeBtn("⏹ Batal Daya", "FA:" + id + ":CANCELPWR") + "]");
            rows.Add("[" + MakeBtn("◀ Kontrol PC", "FD:" + id) + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        private static string ShortModeLabel(string liveMode)
        {
            if (string.Equals(liveMode, "Full", StringComparison.OrdinalIgnoreCase)) return "Ketat";
            if (string.Equals(liveMode, "Safe", StringComparison.OrdinalIgnoreCase)) return "Kantor";
            if (string.Equals(liveMode, "ReadOnly", StringComparison.OrdinalIgnoreCase)) return "Print(RO)";
            if (string.Equals(liveMode, "TimedUnlock", StringComparison.OrdinalIgnoreCase)) return "Sementara";
            if (string.Equals(liveMode, "MasterKey", StringComparison.OrdinalIgnoreCase)) return "KunciAdmin";
            if (string.Equals(liveMode, "Custom", StringComparison.OrdinalIgnoreCase)) return "Manual";
            return "Terbuka";
        }

        private static string MakeBtn(string text, string cbData)
        {
            return string.Format("{{\"text\":\"{0}\",\"callback_data\":\"{1}\"}}", EscapeJson(text), EscapeJson(cbData));
        }

        // ---------------- PERSISTENCE ----------------

        private void LoadRegistryFromDisk(bool allowDiskMutation)
        {
            if (string.IsNullOrEmpty(_registryFile)) return;
            // V14-M5: Refuse to read/mutate fleet_registry.json or its .bak across a reparse point / junction
            string bakFile = _registryFile + ".bak";
            if (NativeWin32.IsPathOrAncestorReparsePoint(_registryFile, null) ||
                NativeWin32.IsPathOrAncestorReparsePoint(bakFile, null))
            {
                _registryLoadBlocked = true;
                return;
            }
            if (File.Exists(_registryFile))
            {
                int mainRes = TryLoadRegistryFile(_registryFile);
                if (mainRes == RegLoadOk)
                {
                    _registryLoadBlocked = false;
                    return;
                }
                if (mainRes == RegLoadIoError)
                {
                    // File is healthy but temporarily locked (Service hub writing, AV/backup scan): never quarantine or overwrite it.
                    // Saves stay blocked until a later successful reload (Start() after bind).
                    _registryLoadBlocked = true;
                    return;
                }
                if (!allowDiskMutation)
                {
                    // V9-H12: Pre-bind constructor must stay strictly read-only; try reading .bak into memory only, keep saves blocked until post-bind recovery.
                    if (File.Exists(bakFile)) TryLoadRegistryFile(bakFile);
                    _registryLoadBlocked = true;
                    return;
                }
                // Corrupted/truncated registry (e.g. power loss mid-write): quarantine it now that we exclusively own the port
                bool movedCorrupt = false;
                try
                {
                    string corruptName = _registryFile + ".corrupt-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
                    if (File.Exists(corruptName)) File.Delete(corruptName);
                    File.Move(_registryFile, corruptName);
                    movedCorrupt = true;
                }
                catch { }
                if (!movedCorrupt)
                {
                    _registryLoadBlocked = true;
                    return;
                }
            }
            if (File.Exists(bakFile))
            {
                int bakRes = TryLoadRegistryFile(bakFile);
                if (bakRes == RegLoadOk)
                {
                    _registryLoadBlocked = false;
                    if (allowDiskMutation) SaveRegistryToDisk(true);
                    return;
                }
                if (bakRes == RegLoadIoError)
                {
                    // V10-H7: .bak exists and may hold the only valid recovery copy, but is temporarily locked (AV/backup):
                    // keep saves blocked so an empty in-memory dictionary never overwrites or wipes the registry.
                    _registryLoadBlocked = true;
                    return;
                }
            }
            // No main file and no valid .bak (fresh Hub or corrupt file cleanly quarantined): allow future saves
            if (allowDiskMutation) _registryLoadBlocked = false;
        }

        private int TryLoadRegistryFile(string path)
        {
            string raw = null;
            for (int attempt = 0; attempt < 10; attempt++)
            {
                try
                {
                    raw = File.ReadAllText(path, Encoding.UTF8);
                    break;
                }
                catch (FileNotFoundException) { return RegLoadIoError; }
                catch (DirectoryNotFoundException) { return RegLoadIoError; }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                catch { return RegLoadIoError; }
                try { Thread.Sleep(150); } catch { }
            }
            if (raw == null) return RegLoadIoError;
            try
            {
                List<Dictionary<string, object>> arr = _json.Deserialize<List<Dictionary<string, object>>>(raw);
                if (arr == null) return RegLoadCorrupt;
                long loadNowUnix = FleetCrypto.NowUnix();
                Dictionary<string, FleetNodeRecord> loaded = new Dictionary<string, FleetNodeRecord>(StringComparer.OrdinalIgnoreCase);
                Dictionary<string, IssuedCmdMeta> loadedCmds = new Dictionary<string, IssuedCmdMeta>(StringComparer.OrdinalIgnoreCase);
                Dictionary<string, IssuedApprovalCmd> loadedApprovals = new Dictionary<string, IssuedApprovalCmd>(StringComparer.OrdinalIgnoreCase);
                {
                    {
                        for (int i = 0; i < arr.Count; i++)
                        {
                            Dictionary<string, object> d = arr[i];
                            if (d == null) continue;
                            string id = GetStr(d, "DeviceId", "").Trim().ToUpperInvariant();
                            if (string.IsNullOrEmpty(id)) continue;
                            long lastSeen = GetLong(d, "LastSeenUnix", 0);
                            bool wasOnline = GetBool(d, "WasOnlineBefore", false);
                            bool alertSent = GetBool(d, "OfflineAlertSent", false);
                            // Prevent false offline alert storm when Server starts after being off overnight:
                            // nodes already stale >= 180s before this Server session began must reconnect before alerting again.
                            if (wasOnline && !alertSent && lastSeen > 0 && (loadNowUnix - lastSeen) >= 180L)
                            {
                                wasOnline = false;
                            }
                            FleetNodeRecord rec = new FleetNodeRecord
                            {
                                DeviceId = id,
                                HardwareHash = GetStr(d, "HardwareHash", ""),
                                PendingHardwareHash = GetStr(d, "PendingHardwareHash", ""),
                                PendingIpAddress = GetStr(d, "PendingIpAddress", ""),
                                PendingMachineName = GetStr(d, "PendingMachineName", ""),
                                PendingWindowsUser = GetStr(d, "PendingWindowsUser", ""),
                                DismissedHardwareHash = GetStr(d, "DismissedHardwareHash", ""),
                                DismissedHwAtUnix = GetLong(d, "DismissedHwAtUnix", 0),
                            MachineName = GetStr(d, "MachineName", ""),
                            Alias = GetStr(d, "Alias", ""),
                            GroupName = UsbEngine.NormalizePcGroupName(GetStr(d, "GroupName", "")),
                            Status = GetStr(d, "Status", "Pending"),
                            ApprovalNonce = GetStr(d, "ApprovalNonce", ""),
                            IpAddress = GetStr(d, "IpAddress", ""),
                            MacAddress = FleetCrypto.NormalizeMacAddress(GetStr(d, "MacAddress", "")),
                            WindowsUser = GetStr(d, "WindowsUser", ""),
                            LiveMode = GetStr(d, "LiveMode", "Open"),
                            LiveModeLabel = GetStr(d, "LiveModeLabel", "TERBUKA"),
                            BootModeLabel = GetStr(d, "BootModeLabel", "Normal"),
                            Version = GetStr(d, "Version", ""),
                            PolicyHash = GetStr(d, "PolicyHash", ""),
                            WhitelistCount = GetInt(d, "WhitelistCount", 0),
                            BlacklistCount = GetInt(d, "BlacklistCount", 0),
                            FirstSeenUnix = GetLong(d, "FirstSeenUnix", 0),
                            LastSeenUnix = lastSeen,
                            WasOnlineBefore = wasOnline,
                            OfflineAlertSent = alertSent,
                            ExplicitlyOffline = GetBool(d, "ExplicitlyOffline", false),
                            OfflineReason = GetStr(d, "OfflineReason", ""),
                            OfflineSinceUnix = GetLong(d, "OfflineSinceUnix", 0),
                            LastScreenMsgReplyChatId = GetStr(d, "LastScreenMsgReplyChatId", ""),
                            LastScreenMsgReplyUnix = GetLong(d, "LastScreenMsgReplyUnix", 0)
                        };
                        if (string.IsNullOrEmpty(rec.LastScreenMsgReplyChatId) || (loadNowUnix - rec.LastScreenMsgReplyUnix) > 3600L)
                        {
                            rec.LastScreenMsgReplyChatId = string.Empty;
                            rec.LastScreenMsgReplyUnix = 0L;
                        }
                        if (d.ContainsKey("CommandQueue") && d["CommandQueue"] is ArrayList)
                        {
                            ArrayList qArr = (ArrayList)d["CommandQueue"];
                            for (int q = 0; q < qArr.Count; q++)
                            {
                                Dictionary<string, object> cd = qArr[q] as Dictionary<string, object>;
                                if (cd == null) continue;
                                string cCmd = GetStr(cd, "Cmd", "").Trim();
                                if (string.IsNullOrEmpty(cCmd)) continue;
                                long created = GetLong(cd, "CreatedUnix", loadNowUnix);
                                long age = loadNowUnix - created;
                                bool isPower = cCmd == "SHUTDOWN_PC" || cCmd == "RESTART_PC" || cCmd == "CANCEL_POWER";
                                bool isCapture = cCmd == "SCREENSHOT" || cCmd == "WEBCAM" || cCmd == "GET_INFO" || cCmd == "GET_OTP" || cCmd == "LOCK_WS";
                                bool isApproval = cCmd == "APPROVE_WL_REQ" || cCmd == "APPROVE_BL_REQ";
                                bool isUpdate = cCmd == "UPDATE_CLIENT";
                                if ((isPower && age > 90L) || ((isCapture || isApproval) && age > 180L) || (!isUpdate && age > 900L) || (isUpdate && age > 86400L)) continue;
                                string cId = GetStr(cd, "CmdId", FleetCrypto.GenerateNonce6());
                                string cReply = GetStr(cd, "ReplyChatId", "");
                                rec.CommandQueue.Add(new FleetCommandItem
                                {
                                    CmdId = cId,
                                    Cmd = cCmd,
                                    Arg1 = GetStr(cd, "Arg1", ""),
                                    Arg2 = GetStr(cd, "Arg2", ""),
                                    ReplyChatId = cReply,
                                    CreatedUnix = created
                                });
                                // Repopulate server-issued command & approval registries across Server restarts
                                loadedCmds[cId] = new IssuedCmdMeta
                                {
                                    DeviceId = id,
                                    CmdName = cCmd.ToUpperInvariant(),
                                    ReplyChatId = cReply,
                                    CreatedUnix = created
                                };
                                if (string.Equals(cCmd, "APPROVE_WL_REQ", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(cCmd, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase))
                                {
                                    loadedApprovals[cId] = new IssuedApprovalCmd
                                    {
                                        DeviceId = id,
                                        CmdName = cCmd.ToUpperInvariant(),
                                        Arg1 = GetStr(cd, "Arg1", ""),
                                        CreatedUnix = created
                                    };
                                }
                            }
                        }
                        loaded[id] = rec;
                    }
                }
                }
                // Swap in atomically only after the whole file parsed cleanly (never leave a half-filled registry)
                lock (_regLock)
                {
                    // Keep the in-memory Coordinator self record (never persisted) across a post-bind reload
                    List<FleetNodeRecord> selfRecs = new List<FleetNodeRecord>();
                    foreach (FleetNodeRecord ex in _nodes.Values)
                    {
                        if (ex != null && ex.IsCoordinatorSelf) selfRecs.Add(ex);
                    }
                    _nodes.Clear();
                    foreach (KeyValuePair<string, FleetNodeRecord> kv in loaded) _nodes[kv.Key] = kv.Value;
                    for (int s = 0; s < selfRecs.Count; s++) _nodes[selfRecs[s].DeviceId] = selfRecs[s];
                    foreach (KeyValuePair<string, IssuedCmdMeta> kv in loadedCmds) _issuedCmds[kv.Key] = kv.Value;
                    foreach (KeyValuePair<string, IssuedApprovalCmd> kv in loadedApprovals) _issuedApprovalCmds[kv.Key] = kv.Value;
                }
                return RegLoadOk;
            }
            catch
            {
                return RegLoadCorrupt;
            }
        }

        private void SaveRegistryToDisk(bool forceNow)
        {
            SaveRegistryToDisk(forceNow, false);
        }

        private void SaveRegistryToDisk(bool forceNow, bool disableFutureSaves)
        {
            if (string.IsNullOrEmpty(_registryFile) || _registryLoadBlocked)
            {
                if (disableFutureSaves) { lock (_diskLock) { _savesDisabled = true; } }
                return;
            }
            if (_savesDisabled && !disableFutureSaves) return;
            DateTime now = DateTime.UtcNow;
            if (!forceNow && (now - _lastDiskFlushUtc).TotalSeconds < 6.0) return;

            long nowUnix = FleetCrypto.NowUnix();
            List<Dictionary<string, object>> dump = new List<Dictionary<string, object>>();
            long mySaveGen;
            lock (_regLock)
            {
                if (!forceNow && (now - _lastDiskFlushUtc).TotalSeconds < 6.0) return;
                _lastDiskFlushUtc = now;
                mySaveGen = ++_regSnapshotGen;
                foreach (FleetNodeRecord r in _nodes.Values)
                {
                    if (r.IsCoordinatorSelf) continue;
                    Dictionary<string, object> d = new Dictionary<string, object>();
                    d["DeviceId"] = r.DeviceId;
                    d["HardwareHash"] = r.HardwareHash;
                    d["PendingHardwareHash"] = r.PendingHardwareHash ?? string.Empty;
                    d["PendingIpAddress"] = r.PendingIpAddress ?? string.Empty;
                    d["PendingMachineName"] = r.PendingMachineName ?? string.Empty;
                    d["PendingWindowsUser"] = r.PendingWindowsUser ?? string.Empty;
                    d["DismissedHardwareHash"] = r.DismissedHardwareHash ?? string.Empty;
                    d["DismissedHwAtUnix"] = r.DismissedHwAtUnix;
                    d["MachineName"] = r.MachineName;
                    d["Alias"] = r.Alias;
                    d["GroupName"] = r.GroupName;
                    d["Status"] = r.Status;
                    d["ApprovalNonce"] = r.ApprovalNonce;
                    d["IpAddress"] = r.IpAddress;
                    d["MacAddress"] = r.MacAddress ?? string.Empty;
                    d["WindowsUser"] = r.WindowsUser;
                    d["LiveMode"] = r.LiveMode;
                    d["LiveModeLabel"] = r.LiveModeLabel;
                    d["BootModeLabel"] = r.BootModeLabel;
                    d["Version"] = r.Version;
                    d["PolicyHash"] = r.PolicyHash;
                    d["WhitelistCount"] = r.WhitelistCount;
                    d["BlacklistCount"] = r.BlacklistCount;
                    d["FirstSeenUnix"] = r.FirstSeenUnix;
                    d["LastSeenUnix"] = r.LastSeenUnix;
                    d["WasOnlineBefore"] = r.WasOnlineBefore;
                    d["OfflineAlertSent"] = r.OfflineAlertSent;
                    d["ExplicitlyOffline"] = r.ExplicitlyOffline;
                    d["OfflineReason"] = r.OfflineReason ?? string.Empty;
                    d["OfflineSinceUnix"] = r.OfflineSinceUnix;
                    if (!string.IsNullOrEmpty(r.LastScreenMsgReplyChatId) && (nowUnix - r.LastScreenMsgReplyUnix) <= 3600L)
                    {
                        d["LastScreenMsgReplyChatId"] = r.LastScreenMsgReplyChatId;
                        d["LastScreenMsgReplyUnix"] = r.LastScreenMsgReplyUnix;
                    }
                    if (r.CommandQueue != null && r.CommandQueue.Count > 0)
                    {
                        List<Dictionary<string, object>> qDump = new List<Dictionary<string, object>>();
                        for (int q = 0; q < r.CommandQueue.Count; q++)
                        {
                            FleetCommandItem ci = r.CommandQueue[q];
                            if (ci == null || string.IsNullOrEmpty(ci.Cmd)) continue;
                            long age = nowUnix - ci.CreatedUnix;
                            bool isPower = ci.Cmd == "SHUTDOWN_PC" || ci.Cmd == "RESTART_PC" || ci.Cmd == "CANCEL_POWER";
                            bool isCapture = ci.Cmd == "SCREENSHOT" || ci.Cmd == "WEBCAM" || ci.Cmd == "GET_INFO" || ci.Cmd == "GET_OTP" || ci.Cmd == "LOCK_WS";
                            bool isApproval = ci.Cmd == "APPROVE_WL_REQ" || ci.Cmd == "APPROVE_BL_REQ";
                            bool isUpdate = ci.Cmd == "UPDATE_CLIENT";
                            if ((isPower && age > 90L) || ((isCapture || isApproval) && age > 180L) || (!isUpdate && age > 900L) || (isUpdate && age > 86400L)) continue;
                            Dictionary<string, object> cd = new Dictionary<string, object>();
                            cd["CmdId"] = ci.CmdId;
                            cd["Cmd"] = ci.Cmd;
                            cd["Arg1"] = ci.Arg1;
                            cd["Arg2"] = ci.Arg2;
                            cd["ReplyChatId"] = ci.ReplyChatId;
                            cd["CreatedUnix"] = ci.CreatedUnix;
                            qDump.Add(cd);
                        }
                        if (qDump.Count > 0) d["CommandQueue"] = qDump;
                    }
                    dump.Add(d);
                }
            }

            string payloadJson = _json.Serialize(dump);
            lock (_diskLock)
            {
                // V10-H6: Once Stop() claims the final save and freezes writes, no late thread may touch disk
                if (_savesDisabled) return;
                if (disableFutureSaves) _savesDisabled = true;
                // Snapshots are numbered under _regLock; never let an older snapshot overwrite a newer one already on disk (lost Approve/Revoke)
                if (mySaveGen < _regWrittenGen) return;
                string tmp = _registryFile + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    string dir = Path.GetDirectoryName(_registryFile);
                    if (NativeWin32.IsPathOrAncestorReparsePoint(_registryFile, null) ||
                        NativeWin32.IsPathOrAncestorReparsePoint(_registryFile + ".bak", null))
                    {
                        return;
                    }
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    byte[] pre = Encoding.UTF8.GetPreamble();
                    byte[] body = Encoding.UTF8.GetBytes(payloadJson);
                    using (FileStream fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                    {
                        fs.Write(pre, 0, pre.Length);
                        fs.Write(body, 0, body.Length);
                        fs.Flush(true);
                    }
                    if (File.Exists(_registryFile))
                    {
                        try
                        {
                            File.Replace(tmp, _registryFile, _registryFile + ".bak", true);
                        }
                        catch
                        {
                            try { File.Copy(_registryFile, _registryFile + ".bak", true); } catch { }
                            File.Copy(tmp, _registryFile, true);
                            try { File.Delete(tmp); } catch { }
                        }
                    }
                    else
                    {
                        File.Move(tmp, _registryFile);
                    }
                    _regWrittenGen = mySaveGen;
                }
                catch
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                }
            }
        }

        // ---------------- MINIMAL HTTP/1.1 SOCKET HELPERS ----------------

        private bool ReadHttpRequest(TcpClient client, NetworkStream ns, string remoteIp, out string method, out string path, out Dictionary<string, string> headers, out byte[] body, out int rejectCodeOut, out string rejectErrOut)
        {
            method = string.Empty;
            path = string.Empty;
            headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            body = new byte[0];
            rejectCodeOut = 400;
            rejectErrOut = "bad_request";

            Stopwatch sw = Stopwatch.StartNew();
            const int headerDeadlineMs = 3500;
            const int totalDeadlineMs = 12000;

            using (MemoryStream hdrBuf = new MemoryStream(2048))
            {
                byte[] chunk = new byte[4096];
                int hdrEnd = -1;

                while (hdrBuf.Length < 16384)
                {
                    int remHdr = headerDeadlineMs - (int)sw.ElapsedMilliseconds;
                    if (remHdr <= 0)
                    {
                        rejectCodeOut = 408;
                        rejectErrOut = "slow_read_timeout";
                        return false;
                    }
                    client.ReceiveTimeout = remHdr;
                    int prevLen = (int)hdrBuf.Length;
                    int n;
                    try
                    {
                        n = ns.Read(chunk, 0, Math.Min(chunk.Length, 16384 - prevLen));
                    }
                    catch (IOException ioEx)
                    {
                        SocketException se = ioEx.InnerException as SocketException;
                        if (se != null && se.SocketErrorCode == SocketError.TimedOut)
                        {
                            rejectCodeOut = 408;
                            rejectErrOut = "slow_read_timeout";
                        }
                        return false;
                    }
                    if (n <= 0) return false;
                    hdrBuf.Write(chunk, 0, n);
                    hdrEnd = FindHeaderTerminator(hdrBuf.GetBuffer(), (int)hdrBuf.Length, Math.Max(0, prevLen - 3));
                    if (hdrEnd >= 0) break;
                }
                if (hdrEnd < 0) return false;

                byte[] rawBuf = hdrBuf.GetBuffer();
                int rawLen = (int)hdrBuf.Length;
                string headerText = Encoding.ASCII.GetString(rawBuf, 0, hdrEnd);
                string[] lines = headerText.Split(new string[] { "\r\n" }, StringSplitOptions.None);
                if (lines.Length == 0) return false;

                // Reject bare LF smuggling inside header lines
                for (int i = 0; i < lines.Length; i++)
                {
                    if (lines[i].IndexOf('\n') >= 0 || lines[i].IndexOf('\r') >= 0) return false;
                }

                string[] reqLine = lines[0].Split(' ');
                if (reqLine.Length < 2) return false;
                method = reqLine[0].Trim().ToUpperInvariant();
                string rawUrl = reqLine[1].Trim();
                int qIdx = rawUrl.IndexOf('?');
                path = qIdx >= 0 ? rawUrl.Substring(0, qIdx) : rawUrl;

                bool sawTransferEncoding = false;
                bool sawContentLength = false;
                for (int i = 1; i < lines.Length; i++)
                {
                    int col = lines[i].IndexOf(':');
                    if (col > 0)
                    {
                        string k = lines[i].Substring(0, col).Trim();
                        string v = lines[i].Substring(col + 1).Trim();
                        // V12-M11: Reject ANY Transfer-Encoding header (even empty or repeated) & duplicate Content-Length headers per RFC 7230
                        if (string.Equals(k, "transfer-encoding", StringComparison.OrdinalIgnoreCase))
                        {
                            sawTransferEncoding = true;
                        }
                        if (string.Equals(k, "content-length", StringComparison.OrdinalIgnoreCase))
                        {
                            if (sawContentLength) return false;
                            sawContentLength = true;
                        }
                        headers[k] = v;
                    }
                }
                if (sawTransferEncoding) return false;

                // V12-M11 / V13-M10: Strictly validate exact known route + method + header syntax + Approved node (for >256KB) BEFORE allocating/reading body!
                bool isKnownGet = method == "GET" && (
                    path.Equals("/api/fleet/ping", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/api/fleet/policy", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/api/fleet/update", StringComparison.OrdinalIgnoreCase));
                bool isKnownPost = method == "POST" && (
                    path.Equals("/api/fleet/heartbeat", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/api/fleet/offline", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/api/fleet/result", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/api/fleet/event", StringComparison.OrdinalIgnoreCase));
                if (!isKnownGet && !isKnownPost)
                {
                    rejectCodeOut = 404;
                    rejectErrOut = "not_found";
                    return false;
                }
                string preSig = GetHeader(headers, "x-usblock-sig").Trim();
                string preTs = GetHeader(headers, "x-usblock-ts").Trim();
                string preVer = GetHeader(headers, "x-usblock-sigver").Trim();
                string preNonce = GetHeader(headers, "x-usblock-nonce").Trim();
                string preDevId = GetHeader(headers, "x-usblock-devid").Trim().ToUpperInvariant();
                bool preIsV2 = string.Equals(preVer, "2", StringComparison.Ordinal);
                if (!preIsV2 && !AllowLegacyV1)
                {
                    rejectCodeOut = 401;
                    rejectErrOut = "upgrade_required";
                    return false;
                }
                long preTsVal;
                if (string.IsNullOrWhiteSpace(preSig) || !IsHexLen64(preSig) || !long.TryParse(preTs, out preTsVal))
                {
                    rejectCodeOut = 401;
                    rejectErrOut = "invalid_signature";
                    return false;
                }
                if (preIsV2)
                {
                    if (string.IsNullOrEmpty(preNonce))
                    {
                        rejectCodeOut = 401;
                        rejectErrOut = "missing_nonce";
                        return false;
                    }
                    if (isKnownPost && !FleetCrypto.IsValidDeviceId6(preDevId))
                    {
                        rejectCodeOut = 401;
                        rejectErrOut = "missing_device_id";
                        return false;
                    }
                }

                int contentLen = 0;
                string clStr;
                if (headers.TryGetValue("content-length", out clStr))
                {
                    if (!int.TryParse((clStr ?? string.Empty).Trim(), out contentLen) || contentLen < 0)
                    {
                        return false;
                    }
                }
                if (isKnownGet && contentLen > 0)
                {
                    return false;
                }

                // Enforce per-endpoint maximum body size BEFORE allocating memory
                bool allowLargeBody = isKnownPost && (
                    path.Equals("/api/fleet/event", StringComparison.OrdinalIgnoreCase) ||
                    path.Equals("/api/fleet/result", StringComparison.OrdinalIgnoreCase));
                int maxAllowedBody = allowLargeBody ? MaxBodyBytes : MaxSmallBodyBytes;
                if (contentLen > maxAllowedBody)
                {
                    rejectCodeOut = 413;
                    rejectErrOut = "payload_too_large";
                    return false;
                }

                bool acquiredLargeReadSlot = false;
                bool acquiredIpLargeSlot = false;
                if (contentLen > MaxSmallBodyBytes)
                {
                    // V13-M10 / V14-H2: Gate >256KB allocations on Approved DevId (for V2; Legacy V1 omits DevId header so passes if AllowLegacyV1),
                    // avoid leaking HwHash pre-auth (verified post-HMAC), cap per-IP large readers (max 2) so 1 LAN peer cannot starve the pool,
                    // and wait up to 1500ms so legitimate 5-PC /screen bursts succeed without dropping 503!
                    bool preApproved = (!preIsV2 && AllowLegacyV1);
                    if (!preApproved && !string.IsNullOrEmpty(preDevId))
                    {
                        lock (_regLock)
                        {
                            FleetNodeRecord preRec;
                            if (_nodes.TryGetValue(preDevId, out preRec) &&
                                preRec != null && preRec.Status == "Approved" && !preRec.IsCoordinatorSelf)
                            {
                                preApproved = true;
                            }
                        }
                    }
                    if (!preApproved)
                    {
                        // V21-L1: Return uniform 401 Unauthorized pre-HMAC so unapproved/unknown DeviceIds cannot be enumerated against approved DeviceIds
                        rejectCodeOut = 401;
                        rejectErrOut = "invalid_signature";
                        return false;
                    }
                    if (!TryAcquireIpLargeReadSlot(remoteIp))
                    {
                        rejectCodeOut = 503;
                        rejectErrOut = "busy";
                        return false;
                    }
                    acquiredIpLargeSlot = true;
                    bool gotLargeSlot = false;
                    try { gotLargeSlot = _largeBodyReadSlots.Wait(1500); } catch { gotLargeSlot = false; }
                    if (!gotLargeSlot)
                    {
                        ReleaseIpLargeReadSlot(remoteIp);
                        acquiredIpLargeSlot = false;
                        rejectCodeOut = 503;
                        rejectErrOut = "busy";
                        return false;
                    }
                    acquiredLargeReadSlot = true;
                }

                try
                {
                    if (contentLen > 0)
                    {
                        // Incremental read into MemoryStream prevents pre-auth large heap allocation DoS
                        using (MemoryStream bodyMs = new MemoryStream(Math.Min(contentLen, 65536)))
                        {
                            int bodyStart = hdrEnd + 4;
                            int already = rawLen - bodyStart;
                            int copied = Math.Min(already, contentLen);
                            if (copied > 0) bodyMs.Write(rawBuf, bodyStart, copied);
                            int pos = copied;
                            byte[] rbuf = new byte[Math.Min(65536, Math.Max(4096, contentLen))];
                            // V19-M1: Measure body read throughput strictly AFTER acquiring _largeBodyReadSlots and after at least 1 ns.Read() (prevents false-positive 400 after Wait(1500)!)
                            Stopwatch bodySw = Stopwatch.StartNew();
                            bool didBodyRead = false;
                            while (pos < contentLen)
                            {
                                long totalEl = sw.ElapsedMilliseconds;
                                int remTotal = totalDeadlineMs - (int)totalEl;
                                if (remTotal <= 0)
                                {
                                    rejectCodeOut = acquiredLargeReadSlot ? 503 : 408;
                                    rejectErrOut = "slow_read_timeout";
                                    return false;
                                }
                                long bodyEl = bodySw.ElapsedMilliseconds;
                                if (acquiredLargeReadSlot && didBodyRead && bodyEl >= 1000L && pos < (bodyEl * 48L))
                                {
                                    rejectCodeOut = 503;
                                    rejectErrOut = "slow_read_timeout";
                                    return false;
                                }
                                client.ReceiveTimeout = acquiredLargeReadSlot ? Math.Min(remTotal, 1500) : remTotal;
                                int want = Math.Min(rbuf.Length, contentLen - pos);
                                int n;
                                try
                                {
                                    n = ns.Read(rbuf, 0, want);
                                }
                                catch (IOException ioEx)
                                {
                                    SocketException se = ioEx.InnerException as SocketException;
                                    if (se != null && se.SocketErrorCode == SocketError.TimedOut)
                                    {
                                        rejectCodeOut = acquiredLargeReadSlot ? 503 : 408;
                                        rejectErrOut = "slow_read_timeout";
                                    }
                                    return false;
                                }
                                didBodyRead = true;
                                if (n <= 0) return false;
                                bodyMs.Write(rbuf, 0, n);
                                pos += n;
                            }
                            body = bodyMs.ToArray();
                        }
                    }
                }
                finally
                {
                    if (acquiredLargeReadSlot) { try { _largeBodyReadSlots.Release(); } catch { } }
                    if (acquiredIpLargeSlot) ReleaseIpLargeReadSlot(remoteIp);
                }
                return true;
            }
        }

        private static bool IsHexLen64(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length != 64) return false;
            for (int i = 0; i < 64; i++)
            {
                char c = s[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }

        private static int FindHeaderTerminator(byte[] buf, int len, int startIdx)
        {
            for (int i = Math.Max(0, startIdx); i <= len - 4; i++)
            {
                if (buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10) return i;
            }
            return -1;
        }

        private static void WriteHttpJson(
            NetworkStream ns,
            int code,
            string reason,
            string jsonBody,
            string secretKey,
            string reqMethod,
            string reqPath,
            string reqTs,
            string reqNonce)
        {
            WriteHttpJson(ns, code, reason, jsonBody, secretKey, reqMethod, reqPath, reqTs, reqNonce, false);
        }

        private static void WriteHttpJson(
            NetworkStream ns,
            int code,
            string reason,
            string jsonBody,
            string secretKey,
            string reqMethod,
            string reqPath,
            string reqTs,
            string reqNonce,
            bool encryptBody)
        {
            string wireText = jsonBody ?? "{}";
            string encHdr = string.Empty;
            if (encryptBody && code == 200 && !string.IsNullOrWhiteSpace(secretKey))
            {
                string encWire = FleetCrypto.EncryptHubPolicyPayload(secretKey, wireText);
                if (!string.IsNullOrEmpty(encWire))
                {
                    wireText = encWire;
                    encHdr = "X-USBLock-BodyEnc: 1\r\n";
                }
            }
            byte[] payload = Encoding.UTF8.GetBytes(wireText);
            string sigHeaders = string.Empty;
            if (!string.IsNullOrWhiteSpace(secretKey) && !string.IsNullOrEmpty(reqMethod) && !string.IsNullOrEmpty(reqPath))
            {
                string respTs = FleetCrypto.NowUnix().ToString();
                string bodySha = FleetCrypto.ComputeSha256Hex(payload);
                string respSig = FleetCrypto.ComputeResponseHmac(secretKey, reqMethod, reqPath, reqTs, reqNonce, respTs, code, bodySha);
                sigHeaders = string.Format("X-USBLock-Resp-Ts: {0}\r\nX-USBLock-Resp-Sig: {1}\r\n", respTs, respSig);
            }
            string head = string.Format(
                "HTTP/1.1 {0} {1}\r\nContent-Type: application/json; charset=utf-8\r\n{2}{3}Content-Length: {4}\r\nConnection: close\r\n\r\n",
                code, reason, encHdr, sigHeaders, payload.Length);
            byte[] headBytes = Encoding.ASCII.GetBytes(head);
            ns.Write(headBytes, 0, headBytes.Length);
            ns.Write(payload, 0, payload.Length);
            ns.Flush();
        }

        private static void WriteHttpBinaryStream(
            TcpClient client,
            NetworkStream ns,
            Stream sourceStream,
            long contentLength,
            string versionTag,
            string sha256Hex,
            string secretKey,
            string reqMethod,
            string reqPath,
            string reqTs,
            string reqNonce,
            out bool headersSentOut)
        {
            headersSentOut = false;
            string sigHeaders = string.Empty;
            if (!string.IsNullOrWhiteSpace(secretKey) && !string.IsNullOrEmpty(reqMethod) && !string.IsNullOrEmpty(reqPath))
            {
                string respTs = FleetCrypto.NowUnix().ToString();
                string bodySha = (sha256Hex ?? string.Empty).Trim().ToLowerInvariant();
                string respSig = FleetCrypto.ComputeResponseHmac(secretKey, reqMethod, reqPath, reqTs, reqNonce, respTs, 200, bodySha);
                sigHeaders = string.Format("X-USBLock-Resp-Ts: {0}\r\nX-USBLock-Resp-Sig: {1}\r\n", respTs, respSig);
            }
            string head = string.Format(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-USBLock-Version: {0}\r\nX-USBLock-Sha256: {1}\r\n{2}Content-Length: {3}\r\nConnection: close\r\n\r\n",
                versionTag ?? BuildVersion.Short,
                sha256Hex ?? string.Empty,
                sigHeaders,
                contentLength);
            byte[] headBytes = Encoding.ASCII.GetBytes(head);
            ns.Write(headBytes, 0, headBytes.Length);
            headersSentOut = true;
            byte[] buf = new byte[65536];
            long remaining = contentLength;
            // V12-L6 / V13-L3: Strictly bound SendTimeout to remaining 60s wall-clock deadline so slow receivers cannot overshoot to 79s
            Stopwatch swStream = Stopwatch.StartNew();
            while (remaining > 0)
            {
                int remMs = (int)(60000L - swStream.ElapsedMilliseconds);
                if (remMs <= 0) throw new IOException("Update binary stream deadline exceeded.");
                if (client != null) { try { client.SendTimeout = Math.Min(20000, remMs); } catch { } }
                int want = (int)Math.Min(buf.Length, remaining);
                int r = sourceStream.Read(buf, 0, want);
                if (r <= 0) break;
                ns.Write(buf, 0, r);
                remaining -= r;
            }
            ns.Flush();
        }

        private static string GetHeader(Dictionary<string, string> headers, string key)
        {
            string val;
            return (headers != null && headers.TryGetValue(key, out val)) ? val : string.Empty;
        }

        private Dictionary<string, object> ParseJsonDict(byte[] body)
        {
            if (body == null || body.Length == 0) return new Dictionary<string, object>();
            try
            {
                string txt = Encoding.UTF8.GetString(body);
                return _json.Deserialize<Dictionary<string, object>>(txt);
            }
            catch { return null; }
        }

        private static string GetStr(Dictionary<string, object> d, string key, string defVal)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null) return v.ToString();
            return defVal;
        }

        private static int GetInt(Dictionary<string, object> d, string key, int defVal)
        {
            int parsed;
            if (int.TryParse(GetStr(d, key, ""), out parsed)) return parsed;
            return defVal;
        }

        private static long GetLong(Dictionary<string, object> d, string key, long defVal)
        {
            long parsed;
            if (long.TryParse(GetStr(d, key, ""), out parsed)) return parsed;
            return defVal;
        }

        private static bool GetBool(Dictionary<string, object> d, string key, bool defVal)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                if (v is bool) return (bool)v;
                bool b;
                if (bool.TryParse(v.ToString(), out b)) return b;
            }
            return defVal;
        }

        private static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return string.Empty;
            StringBuilder sb = new StringBuilder(s.Length + 8);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\') sb.Append("\\\\");
                else if (c == '"') sb.Append("\\\"");
                else if (c == '\r') sb.Append("\\r");
                else if (c == '\n') sb.Append("\\n");
                else if (c == '\t') sb.Append("\\t");
                else if (c >= 32) sb.Append(c);
            }
            return sb.ToString();
        }
    }
}
