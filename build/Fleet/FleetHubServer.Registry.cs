// Fleet/FleetHubServer.Registry.cs - FleetHubServer Node Registry, Enrollment, Command Queue & Policy Snapshot API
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
        // ---------------- REGISTRY MANAGEMENT API ----------------

        public void UpsertCoordinatorSelf(FleetNodeRecord selfRec)
        {
            if (selfRec == null || string.IsNullOrEmpty(selfRec.DeviceId)) return;
            lock (_regLock)
            {
                selfRec.IsCoordinatorSelf = true;
                selfRec.Status = "Approved";
                selfRec.LastSeenUnix = FleetCrypto.NowUnix();
                FleetNodeRecord existing;
                if (_nodes.TryGetValue(selfRec.DeviceId, out existing))
                {
                    selfRec.FirstSeenUnix = existing.FirstSeenUnix > 0 ? existing.FirstSeenUnix : selfRec.LastSeenUnix;
                }
                else
                {
                    selfRec.FirstSeenUnix = selfRec.LastSeenUnix;
                }
                _nodes[selfRec.DeviceId] = selfRec;
            }
        }

        public void GetFleetSummary(out int onlineCount, out int totalCount, out int pendingCount)
        {
            onlineCount = 0;
            totalCount = 0;
            pendingCount = 0;
            long now = FleetCrypto.NowUnix();
            lock (_regLock)
            {
                foreach (FleetNodeRecord rec in _nodes.Values)
                {
                    if (rec.Status == "Pending")
                    {
                        pendingCount++;
                    }
                    else if (rec.Status == "Approved")
                    {
                        totalCount++;
                        if (rec.IsOnline(now)) onlineCount++;
                        if (!rec.IsCoordinatorSelf && !string.IsNullOrEmpty(rec.PendingHardwareHash)) pendingCount++;
                    }
                }
            }
        }

        public void GetPolicySyncSummary(out int syncedCount, out int catchingUpOnlineCount, out int offlineCount, out int totalApproved)
        {
            syncedCount = 0;
            catchingUpOnlineCount = 0;
            offlineCount = 0;
            totalApproved = 0;
            long now = FleetCrypto.NowUnix();
            lock (_regLock)
            {
                foreach (FleetNodeRecord rec in _nodes.Values)
                {
                    if (rec.Status != "Approved") continue;
                    totalApproved++;
                    string expectedHash = ResolvePolicyHashForGroup(rec.GroupName);
                    if (rec.IsCoordinatorSelf || (!string.IsNullOrEmpty(expectedHash) && string.Equals(rec.PolicyHash, expectedHash, StringComparison.OrdinalIgnoreCase)))
                    {
                        syncedCount++;
                    }
                    else if (rec.IsOnline(now))
                    {
                        catchingUpOnlineCount++;
                    }
                    else
                    {
                        offlineCount++;
                    }
                }
            }
        }

        public static void BuildTelegramSyncStatusHtmlAndMarkup(
            string policyHash,
            bool pinEnabled,
            int wlCount,
            int blCount,
            bool schedEnabled,
            int syncedCount,
            int catchingUpCount,
            int offlineCount,
            int totalApproved,
            out string htmlOut,
            out string markupJsonOut)
        {
            string shortHash = !string.IsNullOrEmpty(policyHash) && policyHash.Length >= 8 ? policyHash.Substring(0, 8) : (policyHash ?? "-");
            StringBuilder h = new StringBuilder();
            h.AppendFormat("🔄 <b>STATUS SINKRONISASI</b> · <code>#{0}</code>\n", UsbEngine.EscapeTelegramHtml(shortHash));
            h.AppendLine("────────────────────");
            h.AppendFormat("Tersinkron: <b>{0}/{1} PC</b>", syncedCount, totalApproved);
            if (catchingUpCount > 0) h.AppendFormat(" · <b>{0}</b> proses", catchingUpCount);
            if (offlineCount > 0) h.AppendFormat(" · <b>{0}</b> Offline", offlineCount);
            h.AppendLine();
            h.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
            h.AppendFormat("🔑 PIN <code>{0}</code> · ✅ WL <code>{1}</code> · 🚫 BL <code>{2}</code> · ⏱ Jadwal <code>{3}</code>\n",
                pinEnabled ? "Aktif" : "Mati", wlCount, blCount, schedEnabled ? "Aktif" : "Mati");
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Kebijakan AES-256 · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString();

            List<string> rows = new List<string>();
            rows.Add("[" + MakeBtn("🔄 Segarkan", "FS:STAT") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        public void CheckOfflineAndRecoveredAlerts(long nowUnix, int offlineThresholdSec, out List<FleetNodeRecord> newlyOffline, out List<FleetNodeRecord> newlyRecovered)
        {
            newlyOffline = new List<FleetNodeRecord>();
            newlyRecovered = new List<FleetNodeRecord>();
            long thresh = offlineThresholdSec >= 30 ? offlineThresholdSec : 180L;
            bool dirty = false;
            lock (_regLock)
            {
                // V12-M10: Never mutate OfflineAlertSent / _recoveredNodes once Hub is stopping (prevents duplicate alerts on handover)
                if (_stopping) return;
                if (_recoveredNodes.Count > 0)
                {
                    newlyRecovered.AddRange(_recoveredNodes);
                    _recoveredNodes.Clear();
                    dirty = true;
                }
                if (nowUnix >= _graceUntilUnix)
                {
                    foreach (FleetNodeRecord rec in _nodes.Values)
                    {
                        if (rec == null || rec.IsCoordinatorSelf || rec.Status != "Approved") continue;
                        if (!rec.WasOnlineBefore || rec.OfflineAlertSent) continue;
                        long refUnix = (rec.ExplicitlyOffline && rec.OfflineSinceUnix > 0) ? rec.OfflineSinceUnix : rec.LastSeenUnix;
                        if (refUnix > 0 && (nowUnix - refUnix) >= thresh)
                        {
                            rec.OfflineAlertSent = true;
                            if (rec.OfflineSinceUnix <= 0) rec.OfflineSinceUnix = rec.LastSeenUnix;
                            newlyOffline.Add(CloneNode(rec));
                            dirty = true;
                        }
                    }
                }
            }
            if (dirty) SaveRegistryToDisk(true);
        }

        public List<FleetNodeRecord> SearchNodes(string query)
        {
            List<FleetNodeRecord> hits = new List<FleetNodeRecord>();
            string q = (query ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(q)) return hits;
            lock (_regLock)
            {
                foreach (FleetNodeRecord rec in _nodes.Values)
                {
                    if (rec == null || rec.Status == "Revoked") continue;
                    bool match =
                        (!string.IsNullOrEmpty(rec.DeviceId) && rec.DeviceId.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (!string.IsNullOrEmpty(rec.Alias) && rec.Alias.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (!string.IsNullOrEmpty(rec.MachineName) && rec.MachineName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (!string.IsNullOrEmpty(rec.GroupName) && rec.GroupName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (!string.IsNullOrEmpty(rec.IpAddress) && rec.IpAddress.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
                    if (match) hits.Add(CloneNode(rec));
                }
            }
            hits.Sort(delegate(FleetNodeRecord a, FleetNodeRecord b)
            {
                return string.Compare(a.DisplayLabel ?? "", b.DisplayLabel ?? "", StringComparison.OrdinalIgnoreCase);
            });
            return hits;
        }

        public static void BuildSearchResultsHtmlAndMarkup(
            string query,
            List<FleetNodeRecord> matches,
            long nowUnix,
            out string htmlOut,
            out string markupJsonOut)
        {
            StringBuilder h = new StringBuilder();
            string safeQuery = (query ?? string.Empty).Trim();
            if (safeQuery.Length > 48) safeQuery = safeQuery.Substring(0, 48) + "...";
            int totalHits = matches == null ? 0 : matches.Count;
            h.AppendFormat("🔍 <b>Hasil Pencarian PC</b> · <code>{0}</code> ({1})\n", UsbEngine.EscapeTelegramHtml(safeQuery), totalHits);
            h.AppendLine("────────────────────");

            List<string> kbRows = new List<string>();
            if (totalHits == 0)
            {
                h.AppendLine("Tidak ada PC yang cocok.");
            }
            else
            {
                int show = Math.Min(totalHits, 12);
                List<string> pcRow = new List<string>();
                for (int i = 0; i < show; i++)
                {
                    FleetNodeRecord r = matches[i];
                    bool on = r.IsOnline(nowUnix);
                    string dot = r.Status == "Pending" ? "🟡" : (on ? "🟢" : "⚪");
                    string st = r.Status == "Pending" ? "Menunggu izin" : (on ? ShortModeLabel(r.LiveMode) : "Offline");
                    h.AppendFormat("{0} <b>{1}</b> · {2}\n",
                        dot,
                        UsbEngine.EscapeTelegramHtml(r.DisplayLabel),
                        UsbEngine.EscapeTelegramHtml(st));

                    string shortLbl = r.DisplayLabel;
                    if (shortLbl.Length > 14) shortLbl = shortLbl.Substring(0, 13) + "…";
                    if (r.Status == "Pending")
                    {
                        kbRows.Add("[" +
                            MakeBtn("✅ Setujui " + shortLbl, "HA:" + r.DeviceId + ":OK:" + r.ApprovalNonce) + "," +
                            MakeBtn("❌ Tolak", "HA:" + r.DeviceId + ":NO:" + r.ApprovalNonce) + "]");
                    }
                    else
                    {
                        pcRow.Add(MakeBtn((on ? "🟢 " : "⚪ ") + shortLbl, "FD:" + r.DeviceId));
                        if (pcRow.Count == 2)
                        {
                            kbRows.Add("[" + string.Join(",", pcRow.ToArray()) + "]");
                            pcRow.Clear();
                        }
                    }
                }
                if (pcRow.Count > 0) kbRows.Add("[" + string.Join(",", pcRow.ToArray()) + "]");
                if (totalHits > show) h.AppendFormat("<i>+{0} lainnya</i>\n", totalHits - show);
            }
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Pilih PC untuk membuka kontrol · {0}</i>", DateTime.Now.ToString("HH:mm"));
            kbRows.Add("[" + MakeBtn("🔍 Cari Lagi", "FM:FIND") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            htmlOut = h.ToString().TrimEnd();
            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", kbRows.ToArray()) + "]}";
        }

        public static void BuildFleetBulkControlPanel(
            List<FleetNodeRecord> allNodes,
            string groupFilter,
            long nowUnix,
            out string htmlOut,
            out string markupJsonOut)
        {
            string rawGrp = (groupFilter ?? string.Empty).Trim();
            string grp = (rawGrp == "*" || string.IsNullOrEmpty(rawGrp)) ? string.Empty : UsbEngine.NormalizePcGroupName(rawGrp);
            bool isGrp = !string.IsNullOrEmpty(grp);
            int onCnt = 0;
            int offCnt = 0;
            if (allNodes != null)
            {
                for (int i = 0; i < allNodes.Count; i++)
                {
                    FleetNodeRecord n = allNodes[i];
                    if (n == null || n.Status != "Approved") continue;
                    if (isGrp && !string.Equals(n.GroupName ?? string.Empty, grp, StringComparison.OrdinalIgnoreCase)) continue;
                    if (n.IsOnline(nowUnix)) onCnt++; else offCnt++;
                }
            }

            StringBuilder h = new StringBuilder();
            if (isGrp)
            {
                h.AppendFormat("🎛 <b>KONTROL GRUP</b> · <code>{0}</code>\n", UsbEngine.EscapeTelegramHtml(grp));
            }
            else
            {
                h.AppendLine("🎛 <b>KONTROL MASSAL</b> · Semua PC");
            }
            h.AppendLine("────────────────────");
            h.AppendFormat("🟢 Online <b>{0}</b> · ⚪ Offline <b>{1}</b>\n", onCnt, offCnt);
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Pilih mode USB yang ingin diterapkan · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString();

            List<string> rows = new List<string>();
            if (isGrp && Encoding.UTF8.GetByteCount("FG:" + grp + ":OPEN") <= 60)
            {
                string msgCb = Encoding.UTF8.GetByteCount("FM:MSG:G:" + grp) <= 60 ? ("FM:MSG:G:" + grp) : "FM:MSG:PICK";
                rows.Add("[" + MakeBtn("🔒 Mode Ketat", "FG:" + grp + ":FULL") + "," + MakeBtn("🛡 Kantor / Ujian", "FG:" + grp + ":SAFE") + "]");
                rows.Add("[" + MakeBtn("🖨 Tempat Print", "FG:" + grp + ":RO") + "," + MakeBtn("⏱ Buka 15 Menit", "FG:" + grp + ":U15") + "]");
                rows.Add("[" + MakeBtn("🔓 Buka Semua", "FG:" + grp + ":OPEN") + "," + MakeBtn("📢 Pesan " + grp, msgCb) + "]");
                rows.Add("[" + MakeBtn("◀ Daftar " + grp, "FP:G:" + grp + ":1") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            }
            else
            {
                rows.Add("[" + MakeBtn("🔒 Mode Ketat", "FG:*:ASK:FULL") + "," + MakeBtn("🛡 Kantor / Ujian", "FG:*:ASK:SAFE") + "]");
                rows.Add("[" + MakeBtn("🖨 Tempat Print", "FG:*:ASK:RO") + "," + MakeBtn("⏱ Buka 15 Menit", "FG:*:ASK:U15") + "]");
                rows.Add("[" + MakeBtn("🔓 Buka Semua", "FG:*:ASK:OPEN") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            }
            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        public static void BuildFleetBulkConfirmPanel(
            string actionCode,
            int onlineCount,
            int offlineCount,
            out string htmlOut,
            out string markupJsonOut)
        {
            string actTitle = actionCode == "FULL" ? "Mode Ketat"
                : (actionCode == "SAFE" ? "Mode Kantor / Ujian"
                : (actionCode == "RO" ? "Mode Tempat Print (Baca Saja)"
                : (actionCode == "U15" ? "Buka Sementara 15 Menit"
                : "Buka Semua USB")));

            StringBuilder h = new StringBuilder();
            h.AppendLine("⚠️ <b>KONFIRMASI KONTROL MASSAL</b>");
            h.AppendLine("────────────────────");
            h.AppendFormat("Terapkan <b>{0}</b> ke semua PC?\n", UsbEngine.EscapeTelegramHtml(actTitle));
            h.AppendFormat("Target: 🟢 <b>{0} Online</b>{1}\n",
                onlineCount,
                offlineCount > 0 ? string.Format(" · ⚪ <b>{0} Offline</b>", offlineCount) : "");
            h.AppendLine("────────────────────");
            h.Append("🔒 <i>Pastikan aksi ini benar sebelum dilanjutkan.</i>");
            htmlOut = h.ToString();

            List<string> rows = new List<string>();
            rows.Add("[" + MakeBtn("✅ Ya, Terapkan", "FG:*:DO:" + actionCode) + "," + MakeBtn("✖ Batal", "FC:*") + "]");
            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        public static void BuildFleetAdminHubPanel(
            List<FleetNodeRecord> allNodes,
            long nowUnix,
            out string htmlOut,
            out string markupJsonOut)
        {
            int onCnt = 0;
            int offCnt = 0;
            int pndCnt = 0;
            if (allNodes != null)
            {
                for (int i = 0; i < allNodes.Count; i++)
                {
                    FleetNodeRecord n = allNodes[i];
                    if (n == null) continue;
                    if (n.Status == "Pending" || (n.Status == "Approved" && !string.IsNullOrEmpty(n.PendingHardwareHash))) pndCnt++;
                    if (n.Status == "Approved")
                    {
                        if (n.IsOnline(nowUnix)) onCnt++; else offCnt++;
                    }
                }
            }
            int totApp = onCnt + offCnt;

            StringBuilder h = new StringBuilder();
            h.AppendLine("⚙️ <b>PANEL ADMINISTRATOR</b>");
            h.AppendLine("────────────────────");
            h.AppendFormat("Server LAN · 🟢 <b>{0}/{1} Online</b>", onCnt, totApp);
            if (offCnt > 0) h.AppendFormat(" · ⚪ <b>{0} Offline</b>", offCnt);
            if (pndCnt > 0) h.AppendFormat(" · ⏳ <b>{0} Izin</b>", pndCnt);
            h.AppendLine();
            h.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
            h.AppendLine("📢 <b>Broadcast</b> — Pesan siaran ke layar PC");
            h.AppendLine("⏳ <b>Persetujuan</b> — PC baru &amp; perubahan HW");
            h.AppendLine("🛡 <b>Panel Lokal</b> — Kontrol langsung PC Server");
            h.AppendLine("⬆️ <b>Update Klien</b> — Perbarui agen versi lama");
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Akses terbatas khusus Administrator · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString();

            List<string> rows = new List<string>();
            rows.Add("[" + MakeBtn("📢 Broadcast", "FM:MSG:PICK") + "," + MakeBtn(string.Format("⏳ Persetujuan ({0})", pndCnt), "FP:PND:1") + "]");
            rows.Add("[" + MakeBtn("🛡 Panel Lokal", "FM:LOCAL") + "," + MakeBtn("⬆️ Update Klien", "FM:UPD") + "]");
            rows.Add("[" + MakeBtn("🔄 Segarkan", "FM:HOME") + "," + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        public static void BuildBroadcastTargetPickerPanel(
            List<FleetNodeRecord> allNodes,
            long nowUnix,
            out string htmlOut,
            out string markupJsonOut)
        {
            int onTotal = 0;
            Dictionary<string, int> grpOnline = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            if (allNodes != null)
            {
                for (int i = 0; i < allNodes.Count; i++)
                {
                    FleetNodeRecord n = allNodes[i];
                    if (n == null || n.Status != "Approved") continue;
                    bool on = n.IsOnline(nowUnix);
                    if (on) onTotal++;
                    if (!string.IsNullOrEmpty(n.GroupName))
                    {
                        string g = n.GroupName.Trim().ToUpperInvariant();
                        if (!grpOnline.ContainsKey(g)) grpOnline[g] = 0;
                        if (on) grpOnline[g] = grpOnline[g] + 1;
                    }
                }
            }

            StringBuilder h = new StringBuilder();
            h.AppendLine("📢 <b>PESAN LAYAR</b>");
            h.AppendLine("────────────────────");
            h.AppendLine("Pilih target penerima pesan siaran:");
            h.AppendLine("┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄");
            h.AppendFormat("🟢 <b>{0} PC Online</b> siap menerima pesan\n", onTotal);
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Pilih semua PC atau grup · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString();

            List<string> rows = new List<string>();
            if (onTotal > 0)
            {
                rows.Add("[" + MakeBtn(string.Format("📢 Semua PC Online ({0})", onTotal), "FM:MSG:*") + "]");
            }
            if (grpOnline.Count > 0)
            {
                List<string> gKeys = new List<string>(grpOnline.Keys);
                gKeys.Sort(StringComparer.OrdinalIgnoreCase);
                List<string> gRow = new List<string>();
                int shownG = 0;
                for (int i = 0; i < gKeys.Count && shownG < 8; i++)
                {
                    string gk = gKeys[i];
                    if (grpOnline[gk] <= 0) continue;
                    string cb = "FM:MSG:G:" + gk;
                    if (Encoding.UTF8.GetByteCount(cb) <= 60)
                    {
                        gRow.Add(MakeBtn(string.Format("🏢 {0} ({1})", gk, grpOnline[gk]), cb));
                        shownG++;
                        if (gRow.Count == 2)
                        {
                            rows.Add("[" + string.Join(",", gRow.ToArray()) + "]");
                            gRow.Clear();
                        }
                    }
                }
                if (gRow.Count > 0) rows.Add("[" + string.Join(",", gRow.ToArray()) + "]");
            }
            rows.Add("[" + MakeBtn("✖ Tutup", "CLOSE:1") + "]");
            markupJsonOut = "{\"inline_keyboard\":[" + string.Join(",", rows.ToArray()) + "]}";
        }

        public List<FleetNodeRecord> ListNodesSnapshot()
        {
            List<FleetNodeRecord> list = new List<FleetNodeRecord>();
            lock (_regLock)
            {
                foreach (FleetNodeRecord rec in _nodes.Values)
                {
                    list.Add(CloneNode(rec));
                }
            }
            list.Sort(delegate(FleetNodeRecord a, FleetNodeRecord b)
            {
                int g = string.Compare(a.GroupName ?? "", b.GroupName ?? "", StringComparison.OrdinalIgnoreCase);
                if (g != 0) return g;
                return string.Compare(a.DisplayLabel ?? "", b.DisplayLabel ?? "", StringComparison.OrdinalIgnoreCase);
            });
            return list;
        }

        public FleetNodeRecord FindNodeByTarget(string target)
        {
            string clean = (target ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (string.IsNullOrEmpty(clean)) return null;
            lock (_regLock)
            {
                FleetNodeRecord found = FindNodeLocked(clean);
                if (found != null) return CloneNode(found);
            }
            return null;
        }

        // V12-H6: Strictly resolve by exact DeviceId only (never fall back to Alias/MachineName for inline callbacks & Desktop deviceId APIs)
        public FleetNodeRecord FindNodeByExactDeviceId(string deviceId)
        {
            string clean = (deviceId ?? string.Empty).Trim().TrimStart('@').TrimEnd(':').ToUpperInvariant();
            if (string.IsNullOrEmpty(clean)) return null;
            lock (_regLock)
            {
                FleetNodeRecord rec;
                if (_nodes.TryGetValue(clean, out rec) && rec != null) return CloneNode(rec);
            }
            return null;
        }

        // Returns >= 2 matching records when a name/alias target is ambiguous (exact matching DeviceId is never ambiguous)
        public List<FleetNodeRecord> FindAmbiguousNameMatches(string target)
        {
            return FindAmbiguousNameMatches(target, false);
        }

        public List<FleetNodeRecord> FindAmbiguousNameMatches(string target, bool approvedOnly)
        {
            List<FleetNodeRecord> res = new List<FleetNodeRecord>();
            string clean = (target ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (string.IsNullOrEmpty(clean)) return res;
            lock (_regLock)
            {
                FleetNodeRecord exactRec;
                if (_nodes.TryGetValue(clean, out exactRec) && exactRec != null)
                {
                    if (!approvedOnly || exactRec.Status == "Approved" || exactRec.IsCoordinatorSelf) return res;
                }
                foreach (FleetNodeRecord r in _nodes.Values)
                {
                    if (r == null || r.Status == "Revoked") continue;
                    if (approvedOnly && r.Status != "Approved" && !r.IsCoordinatorSelf) continue;
                    if (string.Equals(r.Alias, clean, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(r.MachineName, clean, StringComparison.OrdinalIgnoreCase))
                    {
                        res.Add(CloneNode(r));
                    }
                }
            }
            if (res.Count < 2) res.Clear();
            return res;
        }

        public bool ApproveNode(string deviceId, string optionalNonce, out FleetNodeRecord approvedNode)
        {
            approvedNode = null;
            if (string.IsNullOrWhiteSpace(deviceId)) return false;
            lock (_regLock)
            {
                if (_stopping) return false;
                FleetNodeRecord rec;
                if (!_nodes.TryGetValue(deviceId.Trim(), out rec)) return false;
                if (!string.IsNullOrEmpty(optionalNonce) &&
                    (string.IsNullOrEmpty(rec.ApprovalNonce) ||
                     !string.Equals(rec.ApprovalNonce, optionalNonce.Trim(), StringComparison.OrdinalIgnoreCase)))
                {
                    return false;
                }
                bool promotedHw = !string.IsNullOrEmpty(rec.PendingHardwareHash);
                bool wasApproved = rec.Status == "Approved";
                if (promotedHw)
                {
                    rec.HardwareHash = rec.PendingHardwareHash;
                    rec.PendingHardwareHash = string.Empty;
                    if (!string.IsNullOrEmpty(rec.PendingIpAddress))
                    {
                        rec.IpAddress = rec.PendingIpAddress;
                    }
                }
                rec.Status = "Approved";
                rec.ApprovalNonce = string.Empty;
                // Only forget a dismissed hash when this approval actually changed something (no-op re-approve must not resurrect V7-M1 loop)
                if (promotedHw || !wasApproved)
                {
                    rec.DismissedHardwareHash = string.Empty;
                    rec.DismissedHwAtUnix = 0L;
                }
                ClearPendingIdentityLocked(rec);
                _lastApprovalNotifyUnix.Remove(rec.DeviceId);
                approvedNode = CloneNode(rec);
            }
            SaveRegistryToDisk(true);
            return true;
        }

        private static void StagePendingIdentityLocked(FleetNodeRecord rec, string remoteIp, string mach, string winUser)
        {
            if (rec == null) return;
            if (!string.IsNullOrEmpty(remoteIp)) rec.PendingIpAddress = remoteIp;
            if (!string.IsNullOrEmpty(mach)) rec.PendingMachineName = mach;
            if (!string.IsNullOrEmpty(winUser)) rec.PendingWindowsUser = winUser;
        }

        private static void ClearPendingIdentityLocked(FleetNodeRecord rec)
        {
            if (rec == null) return;
            rec.PendingIpAddress = string.Empty;
            rec.PendingMachineName = string.Empty;
            rec.PendingWindowsUser = string.Empty;
        }

        public void ClearApprovalNotifyCooldownForTest()
        {
            lock (_regLock)
            {
                _lastApprovalNotifyUnix.Clear();
                foreach (FleetNodeRecord r in _nodes.Values)
                {
                    if (r != null) r.DismissedHwAtUnix = 0L;
                }
            }
        }

        public bool RejectOrRevokeNode(string deviceId, string optionalNonce, out FleetNodeRecord revokedNode)
        {
            return RejectOrRevokeNode(deviceId, optionalNonce, false, out revokedNode);
        }

        // V14-M12: Atomic pendingOnly option prevents /tolak & Desktop Pending reject dialogs from revoking a PC approved concurrently
        public bool RejectOrRevokeNode(string deviceId, string optionalNonce, bool pendingOnly, out FleetNodeRecord revokedNode)
        {
            revokedNode = null;
            if (string.IsNullOrWhiteSpace(deviceId)) return false;
            lock (_regLock)
            {
                if (_stopping) return false;
                FleetNodeRecord rec;
                if (!_nodes.TryGetValue(deviceId.Trim(), out rec)) return false;
                if (rec.IsCoordinatorSelf) return false;
                if (pendingOnly && !string.Equals(rec.Status, "Pending", StringComparison.OrdinalIgnoreCase)) return false;
                if (!string.IsNullOrEmpty(optionalNonce) &&
                    (string.IsNullOrEmpty(rec.ApprovalNonce) ||
                     !string.Equals(rec.ApprovalNonce, optionalNonce.Trim(), StringComparison.OrdinalIgnoreCase)))
                {
                    return false;
                }
                rec.Status = "Revoked";
                rec.PendingHardwareHash = string.Empty;
                rec.ApprovalNonce = string.Empty;
                rec.DismissedHardwareHash = string.Empty;
                rec.DismissedHwAtUnix = 0L;
                ClearPendingIdentityLocked(rec);
                rec.CommandQueue.Clear();
                revokedNode = CloneNode(rec);
            }
            SaveRegistryToDisk(true);
            return true;
        }

        public bool DismissPendingHardwareChange(string deviceId, string optionalNonce, out FleetNodeRecord keptNode)
        {
            keptNode = null;
            if (string.IsNullOrWhiteSpace(deviceId)) return false;
            lock (_regLock)
            {
                if (_stopping) return false;
                FleetNodeRecord rec;
                if (!_nodes.TryGetValue(deviceId.Trim(), out rec)) return false;
                if (rec.Status != "Approved" || string.IsNullOrEmpty(rec.PendingHardwareHash)) return false;
                if (!string.IsNullOrEmpty(optionalNonce) &&
                    (string.IsNullOrEmpty(rec.ApprovalNonce) ||
                     !string.Equals(rec.ApprovalNonce, optionalNonce.Trim(), StringComparison.OrdinalIgnoreCase)))
                {
                    return false;
                }
                // Remember dismissed hardware and persist 15-min server-side cooldown across Hub restarts (V12-M13 / V13-M11)
                rec.DismissedHardwareHash = rec.PendingHardwareHash;
                rec.DismissedHwAtUnix = FleetCrypto.NowUnix();
                rec.PendingHardwareHash = string.Empty;
                rec.ApprovalNonce = string.Empty;
                ClearPendingIdentityLocked(rec);
                keptNode = CloneNode(rec);
            }
            SaveRegistryToDisk(true);
            return true;
        }

        // V13-M12: Atomic exact-DeviceId identity update (prevents split cross-node alias/group mutations)
        public bool SetNodeIdentityByExactDeviceId(string deviceId, string newAlias, string newGroup, out FleetNodeRecord updatedNode)
        {
            updatedNode = null;
            string cleanId = (deviceId ?? string.Empty).Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(cleanId)) return false;
            string normAlias = (newAlias == "-" || string.Equals(newAlias, "none", StringComparison.OrdinalIgnoreCase))
                ? string.Empty
                : UsbEngine.NormalizePcAlias(newAlias);
            string normGroup = (newGroup == "-" || string.Equals(newGroup, "none", StringComparison.OrdinalIgnoreCase))
                ? string.Empty
                : UsbEngine.NormalizePcGroupName(newGroup);

            lock (_regLock)
            {
                if (_stopping) return false;
                FleetNodeRecord rec;
                if (!_nodes.TryGetValue(cleanId, out rec) || rec == null) return false;
                rec.Alias = normAlias;
                rec.GroupName = normGroup;
                updatedNode = CloneNode(rec);
            }
            SaveRegistryToDisk(true);
            return true;
        }

        public bool SetNodeGroup(string target, string newGroup, out FleetNodeRecord updatedNode)
        {
            updatedNode = null;
            string cleanTarget = (target ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (string.IsNullOrEmpty(cleanTarget)) return false;
            string normGroup = (newGroup == "-" || string.Equals(newGroup, "none", StringComparison.OrdinalIgnoreCase))
                ? string.Empty
                : UsbEngine.NormalizePcGroupName(newGroup);

            lock (_regLock)
            {
                if (_stopping) return false;
                FleetNodeRecord rec = FindNodeLocked(cleanTarget);
                if (rec == null) return false;
                rec.GroupName = normGroup;
                updatedNode = CloneNode(rec);
            }
            SaveRegistryToDisk(true);
            return true;
        }

        public bool SetNodeAlias(string target, string newAlias, out FleetNodeRecord updatedNode)
        {
            updatedNode = null;
            string cleanTarget = (target ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (string.IsNullOrEmpty(cleanTarget)) return false;
            string normAlias = (newAlias == "-" || string.Equals(newAlias, "none", StringComparison.OrdinalIgnoreCase))
                ? string.Empty
                : UsbEngine.NormalizePcAlias(newAlias);

            lock (_regLock)
            {
                if (_stopping) return false;
                FleetNodeRecord rec = FindNodeLocked(cleanTarget);
                if (rec == null) return false;
                rec.Alias = normAlias;
                updatedNode = CloneNode(rec);
            }
            SaveRegistryToDisk(true);
            return true;
        }

        public static bool IsLiveOnlineOnlyCommand(string cmd)
        {
            return cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC" || cmd == "CANCEL_POWER"
                || cmd == "LOCK_WS" || cmd == "SCREEN_MSG" || cmd == "SCREENSHOT"
                || cmd == "WEBCAM" || cmd == "GET_INFO" || cmd == "GET_OTP";
        }

        public bool QueueCommandToSingleNode(string target, string cmd, string arg1, string arg2, string replyChatId, out FleetNodeRecord matchedNode, out bool isSelf)
        {
            return QueueCommandToSingleNode(target, cmd, arg1, arg2, replyChatId, false, out matchedNode, out isSelf);
        }

        public bool QueueCommandToExactDeviceId(string deviceId, string cmd, string arg1, string arg2, string replyChatId, out FleetNodeRecord matchedNode, out bool isSelf)
        {
            return QueueCommandToSingleNode(deviceId, cmd, arg1, arg2, replyChatId, true, out matchedNode, out isSelf);
        }

        // V21-H8: Remove a queued (unfetched) APPROVE_WL_REQ / APPROVE_BL_REQ when Admin overrides via DENY or U15
        public bool CancelQueuedApprovalCommand(string deviceId, string reqId)
        {
            if (string.IsNullOrEmpty(deviceId) || string.IsNullOrEmpty(reqId)) return false;
            string cleanDev = deviceId.Trim().ToUpperInvariant();
            string cleanReq = reqId.Trim();
            bool removed = false;
            lock (_regLock)
            {
                FleetNodeRecord rec;
                if (_nodes.TryGetValue(cleanDev, out rec) && rec != null && rec.CommandQueue != null && rec.CommandQueue.Count > 0)
                {
                    for (int i = rec.CommandQueue.Count - 1; i >= 0; i--)
                    {
                        FleetCommandItem ci = rec.CommandQueue[i];
                        if (ci == null) continue;
                        if ((string.Equals(ci.Cmd, "APPROVE_WL_REQ", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(ci.Cmd, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase)) &&
                            string.Equals(ci.Arg1, cleanReq, StringComparison.OrdinalIgnoreCase))
                        {
                            rec.CommandQueue.RemoveAt(i);
                            if (!string.IsNullOrEmpty(ci.CmdId))
                            {
                                _issuedApprovalCmds.Remove(ci.CmdId);
                                _issuedCmds.Remove(ci.CmdId);
                            }
                            removed = true;
                        }
                    }
                }
                List<string> staleIssued = null;
                foreach (KeyValuePair<string, IssuedApprovalCmd> kv in _issuedApprovalCmds)
                {
                    IssuedApprovalCmd ia = kv.Value;
                    if (ia != null &&
                        string.Equals(ia.DeviceId, cleanDev, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals((ia.Arg1 ?? string.Empty).Trim(), cleanReq, StringComparison.OrdinalIgnoreCase))
                    {
                        if (staleIssued == null) staleIssued = new List<string>();
                        staleIssued.Add(kv.Key);
                    }
                }
                if (staleIssued != null)
                {
                    for (int si = 0; si < staleIssued.Count; si++)
                    {
                        _issuedApprovalCmds.Remove(staleIssued[si]);
                        _issuedCmds.Remove(staleIssued[si]);
                        removed = true;
                    }
                }
            }
            if (removed) SaveRegistryToDisk(true);
            return removed;
        }

        // V21-H8: Proactively prune expired (>180s) APPROVE_WL_REQ / APPROVE_BL_REQ from offline Agents & release pending approval slots
        public int PruneExpiredQueuedApprovalCommands()
        {
            long nowUnix = FleetCrypto.NowUnix();
            List<KeyValuePair<FleetNodeRecord, FleetCommandItem>> expired = null;
            lock (_regLock)
            {
                foreach (FleetNodeRecord rec in _nodes.Values)
                {
                    if (rec == null || rec.CommandQueue == null || rec.CommandQueue.Count == 0) continue;
                    for (int i = rec.CommandQueue.Count - 1; i >= 0; i--)
                    {
                        FleetCommandItem ci = rec.CommandQueue[i];
                        if (ci == null) continue;
                        if (string.Equals(ci.Cmd, "APPROVE_WL_REQ", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(ci.Cmd, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase))
                        {
                            if ((nowUnix - ci.CreatedUnix) > 180L)
                            {
                                rec.CommandQueue.RemoveAt(i);
                                if (!string.IsNullOrEmpty(ci.CmdId))
                                {
                                    _issuedApprovalCmds.Remove(ci.CmdId);
                                    _issuedCmds.Remove(ci.CmdId);
                                }
                                if (expired == null) expired = new List<KeyValuePair<FleetNodeRecord, FleetCommandItem>>();
                                expired.Add(new KeyValuePair<FleetNodeRecord, FleetCommandItem>(CloneNode(rec), ci));
                            }
                        }
                    }
                }
            }
            if (expired == null || expired.Count == 0) return 0;
            SaveRegistryToDisk(true);
            Action<FleetNodeRecord, string, string, string, bool> failCb = ApprovalResultFailedCleanup;
            if (failCb != null)
            {
                for (int i = 0; i < expired.Count; i++)
                {
                    FleetNodeRecord en = expired[i].Key;
                    FleetCommandItem ec = expired[i].Value;
                    if (en != null && ec != null && !string.IsNullOrEmpty(ec.Arg1))
                    {
                        try { failCb(en, ec.Cmd, ec.Arg1, ec.ReplyChatId ?? string.Empty, false); } catch { }
                    }
                }
            }
            return expired.Count;
        }

        private bool QueueCommandToSingleNode(string target, string cmd, string arg1, string arg2, string replyChatId, bool exactDeviceIdOnly, out FleetNodeRecord matchedNode, out bool isSelf)
        {
            matchedNode = null;
            isSelf = false;
            long now = FleetCrypto.NowUnix();
            lock (_regLock)
            {
                if (_stopping) return false;
                string cleanT = (target ?? string.Empty).Trim();
                FleetNodeRecord rec;
                if (exactDeviceIdOnly)
                {
                    if (!_nodes.TryGetValue(cleanT.ToUpperInvariant(), out rec)) rec = null;
                }
                else
                {
                    rec = FindNodeLocked(cleanT);
                }
                if (rec == null || rec.Status != "Approved") return false;
                matchedNode = CloneNode(rec);
                bool isPowerCmd = (cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC" || cmd == "CANCEL_POWER");
                bool requiresOnline = IsLiveOnlineOnlyCommand(cmd);
                if (rec.IsCoordinatorSelf)
                {
                    isSelf = true;
                    return !isPowerCmd;
                }
                if (requiresOnline && !rec.IsOnline(now))
                {
                    return false;
                }
                EnqueueCommandLocked(rec, cmd, arg1, arg2, replyChatId, now);
            }
            SaveRegistryToDisk(true);
            return true;
        }

        public int QueueCommandToTargets(
            string targetFilter,
            string cmd,
            string arg1,
            string arg2,
            string replyChatId,
            out int onlineCount,
            out int offlineCount,
            out bool includesSelf,
            out List<FleetNodeRecord> matchedNodes)
        {
            return QueueCommandToTargets(targetFilter, cmd, arg1, arg2, replyChatId, false, false, out onlineCount, out offlineCount, out includesSelf, out matchedNodes);
        }

        public int QueueCommandToTargets(
            string targetFilter,
            string cmd,
            string arg1,
            string arg2,
            string replyChatId,
            bool excludeCoordinatorSelf,
            out int onlineCount,
            out int offlineCount,
            out bool includesSelf,
            out List<FleetNodeRecord> matchedNodes)
        {
            return QueueCommandToTargets(targetFilter, cmd, arg1, arg2, replyChatId, excludeCoordinatorSelf, false, out onlineCount, out offlineCount, out includesSelf, out matchedNodes);
        }

        public int QueueCommandToTargets(
            string targetFilter,
            string cmd,
            string arg1,
            string arg2,
            string replyChatId,
            bool excludeCoordinatorSelf,
            bool groupOnly,
            out int onlineCount,
            out int offlineCount,
            out bool includesSelf,
            out List<FleetNodeRecord> matchedNodes)
        {
            return QueueCommandToTargets(targetFilter, cmd, arg1, arg2, replyChatId, excludeCoordinatorSelf, groupOnly, false, out onlineCount, out offlineCount, out includesSelf, out matchedNodes);
        }

        public int QueueCommandToTargets(
            string targetFilter,
            string cmd,
            string arg1,
            string arg2,
            string replyChatId,
            bool excludeCoordinatorSelf,
            bool groupOnly,
            bool exactDeviceOnly,
            out int onlineCount,
            out int offlineCount,
            out bool includesSelf,
            out List<FleetNodeRecord> matchedNodes)
        {
            onlineCount = 0;
            offlineCount = 0;
            includesSelf = false;
            matchedNodes = new List<FleetNodeRecord>();

            bool origEmpty = string.IsNullOrWhiteSpace(targetFilter);
            string clean = (targetFilter ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (!origEmpty && string.IsNullOrEmpty(clean)) return 0;
            bool matchAll = !groupOnly && !exactDeviceOnly && (
                            origEmpty ||
                            string.Equals(clean, "all", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(clean, "semua", StringComparison.OrdinalIgnoreCase));
            if ((groupOnly || exactDeviceOnly) && string.IsNullOrEmpty(clean)) return 0;

            bool isPowerCmd = (cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC" || cmd == "CANCEL_POWER");
            bool requiresOnline = IsLiveOnlineOnlyCommand(cmd);
            long now = FleetCrypto.NowUnix();
            lock (_regLock)
            {
                if (_stopping) return 0;
                foreach (FleetNodeRecord rec in _nodes.Values)
                {
                    if (rec.Status != "Approved") continue;
                    bool hit = matchAll || (exactDeviceOnly
                        ? string.Equals(rec.DeviceId, clean, StringComparison.OrdinalIgnoreCase)
                        : (groupOnly
                            ? string.Equals(rec.GroupName, clean, StringComparison.OrdinalIgnoreCase)
                            : (string.Equals(rec.DeviceId, clean, StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(rec.GroupName, clean, StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(rec.Alias, clean, StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(rec.MachineName, clean, StringComparison.OrdinalIgnoreCase))));
                    if (!hit) continue;

                    if (rec.IsCoordinatorSelf && (excludeCoordinatorSelf || isPowerCmd)) continue;
                    if (requiresOnline && !rec.IsCoordinatorSelf && !rec.IsOnline(now)) continue;

                    matchedNodes.Add(CloneNode(rec));
                    if (rec.IsCoordinatorSelf)
                    {
                        includesSelf = true;
                        onlineCount++;
                    }
                    else
                    {
                        EnqueueCommandLocked(rec, cmd, arg1, arg2, replyChatId, now);
                        if (rec.IsOnline(now)) onlineCount++;
                        else offlineCount++;
                    }
                }
            }
            if (matchedNodes.Count > 0) SaveRegistryToDisk(true);
            return matchedNodes.Count;
        }

        public int QueueUpdateToOutdatedNodes(string targetFilter, string serverVersion, out int onlineCount, out int offlineCount)
        {
            return QueueUpdateToOutdatedNodes(targetFilter, serverVersion, false, false, out onlineCount, out offlineCount);
        }

        public int QueueUpdateToOutdatedNodes(string targetFilter, string serverVersion, bool groupOnly, out int onlineCount, out int offlineCount)
        {
            return QueueUpdateToOutdatedNodes(targetFilter, serverVersion, groupOnly, false, out onlineCount, out offlineCount);
        }

        public int QueueUpdateToOutdatedNodes(string targetFilter, string serverVersion, bool groupOnly, bool exactDeviceOnly, out int onlineCount, out int offlineCount)
        {
            int ignMatched;
            return QueueUpdateToOutdatedNodes(targetFilter, serverVersion, groupOnly, exactDeviceOnly, out onlineCount, out offlineCount, out ignMatched);
        }

        public int QueueUpdateToOutdatedNodes(string targetFilter, string serverVersion, bool groupOnly, bool exactDeviceOnly, out int onlineCount, out int offlineCount, out int matchedTargetsOut)
        {
            onlineCount = 0;
            offlineCount = 0;
            matchedTargetsOut = 0;
            int queued = 0;
            bool origEmpty = string.IsNullOrWhiteSpace(targetFilter);
            string clean = (targetFilter ?? string.Empty).Trim().TrimStart('@').TrimEnd(':');
            if (!origEmpty && string.IsNullOrEmpty(clean)) return 0;
            bool matchAll = !groupOnly && !exactDeviceOnly && (
                            origEmpty ||
                            string.Equals(clean, "all", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(clean, "semua", StringComparison.OrdinalIgnoreCase));
            if ((groupOnly || exactDeviceOnly) && string.IsNullOrEmpty(clean)) return 0;
            string srvVer = string.IsNullOrEmpty(serverVersion) ? BuildVersion.Short : serverVersion;
            long now = FleetCrypto.NowUnix();

            lock (_regLock)
            {
                if (_stopping) return 0;
                foreach (FleetNodeRecord rec in _nodes.Values)
                {
                    if (rec.Status != "Approved" || rec.IsCoordinatorSelf) continue;
                    bool hit = matchAll || (exactDeviceOnly
                        ? string.Equals(rec.DeviceId, clean, StringComparison.OrdinalIgnoreCase)
                        : (groupOnly
                            ? string.Equals(rec.GroupName, clean, StringComparison.OrdinalIgnoreCase)
                            : (string.Equals(rec.DeviceId, clean, StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(rec.GroupName, clean, StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(rec.Alias, clean, StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(rec.MachineName, clean, StringComparison.OrdinalIgnoreCase))));
                    if (!hit) continue;
                    matchedTargetsOut++;
                    if (!string.IsNullOrEmpty(rec.Version) && !FleetCrypto.IsNewerVersion(srvVer, rec.Version)) continue;

                    EnqueueCommandLocked(rec, "UPDATE_CLIENT", "", "", "", now);
                    queued++;
                    if (rec.IsOnline(now)) onlineCount++;
                    else offlineCount++;
                }
            }
            if (queued > 0) SaveRegistryToDisk(true);
            return queued;
        }

        private FleetNodeRecord FindNodeLocked(string clean)
        {
            FleetNodeRecord rec;
            if (_nodes.TryGetValue(clean, out rec)) return rec;
            // Name/alias collisions are common after Windows reinstall or motherboard swap (new DeviceId, same MachineName):
            // prefer Approved > Pending > Revoked, then the most recently seen record instead of dictionary insertion order.
            FleetNodeRecord best = null;
            foreach (FleetNodeRecord r in _nodes.Values)
            {
                if (r == null) continue;
                if (string.Equals(r.Alias, clean, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(r.MachineName, clean, StringComparison.OrdinalIgnoreCase))
                {
                    if (best == null || IsBetterNameMatch(r, best)) best = r;
                }
            }
            return best;
        }

        private static int NodeStatusRank(FleetNodeRecord r)
        {
            if (r.IsCoordinatorSelf || r.Status == "Approved") return 3;
            if (r.Status == "Pending") return 2;
            return 1;
        }

        private static bool IsBetterNameMatch(FleetNodeRecord cand, FleetNodeRecord cur)
        {
            int rc = NodeStatusRank(cand);
            int ru = NodeStatusRank(cur);
            if (rc != ru) return rc > ru;
            return cand.LastSeenUnix > cur.LastSeenUnix;
        }

        private void DispatchEvictedApprovalCleanupAsync(List<KeyValuePair<FleetNodeRecord, IssuedApprovalCmd>> evicted)
        {
            if (evicted == null || evicted.Count == 0) return;
            Action<FleetNodeRecord, string, string, string, bool> failCb = ApprovalResultFailedCleanup;
            if (failCb == null) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                for (int i = 0; i < evicted.Count; i++)
                {
                    FleetNodeRecord en = evicted[i].Key;
                    IssuedApprovalCmd ea = evicted[i].Value;
                    if (en != null && ea != null && !string.IsNullOrEmpty(ea.Arg1))
                    {
                        try { failCb(en, ea.CmdName, ea.Arg1, ea.ReplyChatId ?? string.Empty, false); } catch { }
                    }
                }
            });
        }

        private void EnqueueCommandLocked(FleetNodeRecord rec, string cmd, string arg1, string arg2, string replyChatId, long nowUnix)
        {
            List<KeyValuePair<FleetNodeRecord, IssuedApprovalCmd>> evictedApprovals = null;
            if (rec.CommandQueue.Count >= 20)
            {
                FleetCommandItem dropped = rec.CommandQueue[0];
                rec.CommandQueue.RemoveAt(0);
                if (dropped != null && !string.IsNullOrEmpty(dropped.CmdId))
                {
                    _issuedCmds.Remove(dropped.CmdId);
                    IssuedApprovalCmd dropApp;
                    if (_issuedApprovalCmds.TryGetValue(dropped.CmdId, out dropApp))
                    {
                        _issuedApprovalCmds.Remove(dropped.CmdId);
                        if (dropApp != null)
                        {
                            if (evictedApprovals == null) evictedApprovals = new List<KeyValuePair<FleetNodeRecord, IssuedApprovalCmd>>();
                            evictedApprovals.Add(new KeyValuePair<FleetNodeRecord, IssuedApprovalCmd>(CloneNode(rec), dropApp));
                        }
                    }
                }
            }
            string cid = FleetCrypto.GenerateNonceHex16();
            while (_issuedCmds.ContainsKey(cid))
            {
                cid = FleetCrypto.GenerateNonceHex16();
            }
            string cleanCmd = cmd ?? string.Empty;
            string cleanReply = replyChatId ?? string.Empty;
            if (string.Equals(cleanCmd, "SCREEN_MSG", StringComparison.OrdinalIgnoreCase))
            {
                rec.LastScreenMsgReplyChatId = cleanReply;
                rec.LastScreenMsgReplyUnix = nowUnix;
            }
            rec.CommandQueue.Add(new FleetCommandItem
            {
                CmdId = cid,
                Cmd = cleanCmd,
                Arg1 = arg1 ?? string.Empty,
                Arg2 = arg2 ?? string.Empty,
                ReplyChatId = cleanReply,
                CreatedUnix = nowUnix
            });
            if (_issuedCmds.Count > 1024)
            {
                List<string> staleCmds = new List<string>();
                foreach (KeyValuePair<string, IssuedCmdMeta> kv in _issuedCmds)
                {
                    if (kv.Value == null || (nowUnix - kv.Value.CreatedUnix) > 1800L) staleCmds.Add(kv.Key);
                }
                for (int i = 0; i < staleCmds.Count; i++)
                {
                    _issuedCmds.Remove(staleCmds[i]);
                    _issuedApprovalCmds.Remove(staleCmds[i]);
                }
                if (_issuedCmds.Count > 1024)
                {
                    // Evict oldest 25% instead of wiping active DESKTOP: capture & pending command mappings
                    List<KeyValuePair<string, long>> ordered = new List<KeyValuePair<string, long>>(_issuedCmds.Count);
                    foreach (KeyValuePair<string, IssuedCmdMeta> kv in _issuedCmds)
                    {
                        ordered.Add(new KeyValuePair<string, long>(kv.Key, kv.Value != null ? kv.Value.CreatedUnix : 0L));
                    }
                    ordered.Sort(delegate(KeyValuePair<string, long> a, KeyValuePair<string, long> b) { return a.Value.CompareTo(b.Value); });
                    int evictCount = Math.Max(1, ordered.Count / 4);
                    for (int i = 0; i < evictCount; i++)
                    {
                        string ek = ordered[i].Key;
                        _issuedCmds.Remove(ek);
                        IssuedApprovalCmd evApp;
                        if (_issuedApprovalCmds.TryGetValue(ek, out evApp))
                        {
                            _issuedApprovalCmds.Remove(ek);
                            FleetNodeRecord evRec;
                            if (evApp != null && !string.IsNullOrEmpty(evApp.DeviceId) && _nodes.TryGetValue(evApp.DeviceId, out evRec))
                            {
                                if (evictedApprovals == null) evictedApprovals = new List<KeyValuePair<FleetNodeRecord, IssuedApprovalCmd>>();
                                evictedApprovals.Add(new KeyValuePair<FleetNodeRecord, IssuedApprovalCmd>(CloneNode(evRec), evApp));
                            }
                        }
                    }
                }
            }
            _issuedCmds[cid] = new IssuedCmdMeta
            {
                DeviceId = rec.DeviceId ?? string.Empty,
                CmdName = cleanCmd.ToUpperInvariant(),
                ReplyChatId = cleanReply,
                CreatedUnix = nowUnix
            };
            if (string.Equals(cleanCmd, "APPROVE_WL_REQ", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(cleanCmd, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase))
            {
                if (_issuedApprovalCmds.Count > 256)
                {
                    List<string> stale = new List<string>();
                    foreach (KeyValuePair<string, IssuedApprovalCmd> kv in _issuedApprovalCmds)
                    {
                        if (kv.Value == null || (nowUnix - kv.Value.CreatedUnix) > 1800L) stale.Add(kv.Key);
                    }
                    for (int i = 0; i < stale.Count; i++) _issuedApprovalCmds.Remove(stale[i]);
                    if (_issuedApprovalCmds.Count > 256)
                    {
                        List<KeyValuePair<string, long>> ordA = new List<KeyValuePair<string, long>>(_issuedApprovalCmds.Count);
                        foreach (KeyValuePair<string, IssuedApprovalCmd> kv in _issuedApprovalCmds)
                        {
                            ordA.Add(new KeyValuePair<string, long>(kv.Key, kv.Value != null ? kv.Value.CreatedUnix : 0L));
                        }
                        ordA.Sort(delegate(KeyValuePair<string, long> a, KeyValuePair<string, long> b) { return a.Value.CompareTo(b.Value); });
                        int evA = Math.Max(1, ordA.Count / 4);
                        for (int i = 0; i < evA; i++) _issuedApprovalCmds.Remove(ordA[i].Key);
                    }
                }
                _issuedApprovalCmds[cid] = new IssuedApprovalCmd
                {
                    DeviceId = rec.DeviceId ?? string.Empty,
                    CmdName = cleanCmd.ToUpperInvariant(),
                    Arg1 = arg1 ?? string.Empty,
                    ReplyChatId = cleanReply,
                    CreatedUnix = nowUnix
                };
            }
            if (evictedApprovals != null && evictedApprovals.Count > 0)
            {
                DispatchEvictedApprovalCleanupAsync(evictedApprovals);
            }
        }

        private static FleetNodeRecord CloneNode(FleetNodeRecord r)
        {
            FleetNodeRecord copy = new FleetNodeRecord
            {
                DeviceId = r.DeviceId,
                HardwareHash = r.HardwareHash,
                PendingHardwareHash = r.PendingHardwareHash ?? string.Empty,
                PendingIpAddress = r.PendingIpAddress ?? string.Empty,
                PendingMachineName = r.PendingMachineName ?? string.Empty,
                PendingWindowsUser = r.PendingWindowsUser ?? string.Empty,
                DismissedHardwareHash = r.DismissedHardwareHash ?? string.Empty,
                DismissedHwAtUnix = r.DismissedHwAtUnix,
                MachineName = r.MachineName,
                Alias = r.Alias,
                GroupName = r.GroupName,
                Status = r.Status,
                ApprovalNonce = r.ApprovalNonce,
                IpAddress = r.IpAddress,
                MacAddress = r.MacAddress ?? string.Empty,
                WindowsUser = r.WindowsUser,
                LiveMode = r.LiveMode,
                LiveModeLabel = r.LiveModeLabel,
                BootModeLabel = r.BootModeLabel,
                Version = r.Version,
                PolicyHash = r.PolicyHash,
                WhitelistCount = r.WhitelistCount,
                BlacklistCount = r.BlacklistCount,
                FirstSeenUnix = r.FirstSeenUnix,
                LastSeenUnix = r.LastSeenUnix,
                IsCoordinatorSelf = r.IsCoordinatorSelf,
                WasOnlineBefore = r.WasOnlineBefore,
                OfflineAlertSent = r.OfflineAlertSent,
                ExplicitlyOffline = r.ExplicitlyOffline,
                OfflineReason = r.OfflineReason ?? string.Empty,
                OfflineSinceUnix = r.OfflineSinceUnix,
                LastScreenMsgReplyChatId = r.LastScreenMsgReplyChatId ?? string.Empty,
                LastScreenMsgReplyUnix = r.LastScreenMsgReplyUnix
            };
            if (r.CommandQueue != null && r.CommandQueue.Count > 0)
            {
                long snapNow = FleetCrypto.NowUnix();
                for (int i = 0; i < r.CommandQueue.Count; i++)
                {
                    FleetCommandItem c = r.CommandQueue[i];
                    if (FleetNodeRecord.IsCommandExpired(c, snapNow)) continue;
                    copy.CommandQueue.Add(new FleetCommandItem
                    {
                        CmdId = c.CmdId,
                        Cmd = c.Cmd,
                        Arg1 = c.Arg1,
                        Arg2 = c.Arg2,
                        ReplyChatId = c.ReplyChatId,
                        CreatedUnix = c.CreatedUnix
                    });
                }
            }
            return copy;
        }

    }
}
