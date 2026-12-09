// Engine/UsbEngine.TelegramHub.cs - Hub Multi-PC Telegram Callbacks & Fleet Text Commands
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
        internal bool RunHubCallbackForTest(FleetHubServer hub, string cbData)
        {
            bool dummyChanged;
            return TryHandleHubTelegramCallback(hub, string.Empty, string.Empty, string.Empty, cbData, 0, false, out dummyChanged);
        }

        private bool TryHandleHubTelegramCallback(
            FleetHubServer hub,
            string token,
            string replyTarget,
            string cbQueryId,
            string cbData,
            int cbMsgId,
            bool cbIsPhoto,
            out bool stateChanged)
        {
            return TryHandleHubTelegramCallback(hub, token, replyTarget, string.Empty, cbQueryId, cbData, cbMsgId, cbIsPhoto, out stateChanged);
        }

        private bool TryHandleHubTelegramCallback(
            FleetHubServer hub,
            string token,
            string replyTarget,
            string fromId,
            string cbQueryId,
            string cbData,
            int cbMsgId,
            bool cbIsPhoto,
            out bool stateChanged)
        {
            stateChanged = false;
            if (hub == null || string.IsNullOrWhiteSpace(cbData)) return false;

            string[] parts = cbData.Trim().Split(':');
            if (parts.Length < 2) return false;
            string p0 = parts[0].Trim().ToUpperInvariant();
            long nowUnix = FleetCrypto.NowUnix();
            string nowHm = DateTime.Now.ToString("HH:mm");

            if (p0 == "NOOP")
            {
                AnswerTelegramCallbackQuery(token, cbQueryId, "Keputusan ini sudah dijalankan.");
                return true;
            }

            if (p0 == "FM")
            {
                string fmAct = parts[1].Trim().ToUpperInvariant();
                if (fmAct == "HOME" || fmAct == "LOCAL" || fmAct == "UPD")
                {
                    ClearTelegramPendingInput(replyTarget, fromId);
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Fitur ini dikelola dari aplikasi PC Server");
                    return true;
                }
                if (fmAct == "CANCEL")
                {
                    ClearTelegramPendingInput(replyTarget, fromId);
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Dibatalkan");
                    CloseTelegramPanelMessage(token, replyTarget, cbMsgId, cbIsPhoto);
                    return true;
                }
                if (fmAct == "HELP")
                {
                    ClearTelegramPendingInput(replyTarget, fromId);
                    string hlpHtml, hlpMk;
                    BuildTelegramHelpPanel(true, GetLocalDeviceUniqueId(), out hlpHtml, out hlpMk);
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Panduan Bot");
                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, hlpHtml, hlpMk);
                    return true;
                }
                if (fmAct == "PIN")
                {
                    ClearTelegramPendingInput(replyTarget, fromId);
                    string pinHtml, pinMk;
                    BuildHubTempPinPanel(out pinHtml, out pinMk);
                    AnswerTelegramCallbackQuery(token, cbQueryId, "PIN Sementara Server");
                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pinHtml, pinMk);
                    return true;
                }
                if (fmAct == "FIND")
                {
                    SetTelegramPendingInput(replyTarget, fromId, "SEARCH", "", 120);
                    string fHtml =
                        "🔍 <b>CARI PC</b>\n" +
                        "────────────────────\n" +
                        "Ketik nama PC, grup, atau ID PC yang ingin dicari.\n" +
                        "<i>Contoh: LAB-01 atau KEUANGAN</i>\n" +
                        "────────────────────\n" +
                        "⏱ <i>Menunggu input Anda (2 menit)</i>";
                    string fMk = WrapInlineRows(new List<string> {
                        MakeInlineRow(MakeInlineBtn("✖ Batal", "FM:CANCEL"))
                    });
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Ketik kata kunci pencarian PC");
                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, fHtml, fMk);
                    return true;
                }
                if (fmAct == "MSG" && parts.Length >= 3)
                {
                    string mSub = parts[2].Trim().ToUpperInvariant();
                    if (mSub == "PICK")
                    {
                        ClearTelegramPendingInput(replyTarget, fromId);
                        string pkHtml, pkMk;
                        FleetHubServer.BuildBroadcastTargetPickerPanel(hub.ListNodesSnapshot(), nowUnix, out pkHtml, out pkMk);
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Pilih target pesan layar");
                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pkHtml, pkMk);
                        return true;
                    }
                    if (mSub == "*")
                    {
                        SetTelegramPendingInput(replyTarget, fromId, "MSG_ALL", "", 120);
                        string pHtml =
                            "📢 <b>PESAN LAYAR</b> · Semua PC\n" +
                            "────────────────────\n" +
                            "Ketik isi pesan yang akan ditampilkan ke semua PC Online.\n" +
                            "────────────────────\n" +
                            "⏱ <i>Menunggu teks pesan Anda (2 menit)</i>";
                        string pMk = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("◀ Pilih Target", "FM:MSG:PICK"), MakeInlineBtn("✖ Batal", "FM:CANCEL"))
                        });
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Ketik teks pesan siaran");
                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pHtml, pMk);
                        return true;
                    }
                    if (mSub == "G" && parts.Length >= 4)
                    {
                        string gName = NormalizePcGroupName(parts[3]);
                        SetTelegramPendingInput(replyTarget, fromId, "MSG_GRP", gName, 120);
                        string pHtml = string.Format(
                            "📢 <b>PESAN LAYAR</b> · Grup <code>{0}</code>\n" +
                            "────────────────────\n" +
                            "Ketik isi pesan yang akan ditampilkan ke grup <b>{0}</b>.\n" +
                            "────────────────────\n" +
                            "⏱ <i>Menunggu teks pesan Anda (2 menit)</i>",
                            EscapeTelegramHtml(gName));
                        string pMk = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("◀ Pilih Target", "FM:MSG:PICK"), MakeInlineBtn("✖ Batal", "FM:CANCEL"))
                        });
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Ketik teks pesan untuk grup " + gName);
                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pHtml, pMk);
                        return true;
                    }
                    if (mSub == "D" && parts.Length >= 4)
                    {
                        string dId = parts[3].Trim().ToUpperInvariant();
                        FleetNodeRecord dNode = hub.FindNodeByExactDeviceId(dId);
                        if (dNode == null || !string.Equals(dNode.Status, "Approved", StringComparison.OrdinalIgnoreCase))
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "PC tidak ditemukan atau belum disetujui");
                            return true;
                        }
                        if (!dNode.IsCoordinatorSelf && !dNode.IsOnline(nowUnix))
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "PC sedang Offline · pesan layar hanya berlaku saat Online");
                            return true;
                        }
                        string dLbl = dNode.DisplayLabel;
                        SetTelegramPendingInput(replyTarget, fromId, "MSG_PC", dId, 120);
                        string pHtml = string.Format(
                            "📢 <b>PESAN LAYAR</b> · <code>{0}</code>\n" +
                            "────────────────────\n" +
                            "Ketik isi pesan yang akan ditampilkan di layar PC ini.\n" +
                            "────────────────────\n" +
                            "⏱ <i>Menunggu teks pesan Anda (2 menit)</i>",
                            EscapeTelegramHtml(dLbl));
                        string pMk = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("◀ Kontrol PC", "FD:" + dId), MakeInlineBtn("✖ Batal", "FM:CANCEL"))
                        });
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Ketik teks pesan untuk " + dLbl);
                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pHtml, pMk);
                        return true;
                    }
                }
            }

            // Clear any armed pending prompt whenever admin navigates to another Hub callback
            ClearTelegramPendingInput(replyTarget, fromId);

            if (p0 == "FS")
            {
                AnswerTelegramCallbackQuery(token, cbQueryId, "Status sinkron dikelola di aplikasi PC Server");
                return true;
            }

            if (p0 == "FP")
            {
                string fMode = parts[1].Trim().ToUpperInvariant();
                string fGrp = string.Empty;
                int pg = 1;
                if (fMode == "G" && parts.Length >= 4)
                {
                    fMode = "GRP";
                    fGrp = parts[2].Trim().ToUpperInvariant();
                    int.TryParse(parts[3], out pg);
                }
                else if (parts.Length >= 3)
                {
                    int.TryParse(parts[2], out pg);
                }
                string dHtml, dMarkup;
                FleetHubServer.BuildPaginatedFleetDashboard(hub.ListNodesSnapshot(), fMode, fGrp, pg, nowUnix, out dHtml, out dMarkup);
                AnswerTelegramCallbackQuery(token, cbQueryId, "Daftar PC diperbarui");
                EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, dHtml, dMarkup);
                return true;
            }

            if (p0 == "FC")
            {
                string cGrp = (parts.Length >= 3 && string.Equals(parts[1], "G", StringComparison.OrdinalIgnoreCase))
                    ? parts[2].Trim().ToUpperInvariant()
                    : string.Empty;
                string cHtml, cMarkup;
                FleetHubServer.BuildFleetBulkControlPanel(hub.ListNodesSnapshot(), cGrp, nowUnix, out cHtml, out cMarkup);
                AnswerTelegramCallbackQuery(token, cbQueryId, string.IsNullOrEmpty(cGrp) ? "Panel Kontrol Semua PC" : ("Panel Kontrol " + cGrp));
                EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, cHtml, cMarkup);
                return true;
            }

            if (p0 == "FD")
            {
                FleetNodeRecord node = hub.FindNodeByExactDeviceId(parts[1]);
                if (node == null)
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "PC tidak ditemukan");
                    return true;
                }
                string pHtml, pMarkup;
                FleetHubServer.BuildHubNodeDetailPanel(node, nowUnix, false, out pHtml, out pMarkup);
                AnswerTelegramCallbackQuery(token, cbQueryId, "Panel " + node.DisplayLabel);
                EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pHtml, pMarkup);
                return true;
            }

            if (p0 == "HA" && parts.Length >= 3)
            {
                string devId = parts[1].Trim().ToUpperInvariant();
                string decision = parts[2].Trim().ToUpperInvariant();
                string nonce = parts.Length >= 4 ? parts[3].Trim() : string.Empty;
                if (string.IsNullOrEmpty(nonce))
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah kedaluwarsa atau tidak valid");
                    return true;
                }
                if (decision == "OK")
                {
                    FleetNodeRecord appNode;
                    if (hub.ApproveNode(devId, nonce, out appNode))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "PC disetujui: " + appNode.DisplayLabel);
                        if (cbMsgId > 0)
                        {
                            EditTelegramReplyMarkup(token, replyTarget, cbMsgId,
                                WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("✓ Disetujui (" + nowHm + ")", "NOOP:" + devId)),
                                    MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + devId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"))
                                }));
                        }
                        stateChanged = true;
                    }
                    else
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah kedaluwarsa atau diproses");
                    }
                }
                else
                {
                    FleetNodeRecord existingRec = hub.FindNodeByExactDeviceId(devId);
                    FleetNodeRecord rejNode;
                    if (existingRec != null && existingRec.Status == "Approved")
                    {
                        if (!string.IsNullOrEmpty(existingRec.PendingHardwareHash) &&
                            hub.DismissPendingHardwareChange(devId, nonce, out rejNode))
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Perubahan hardware ditolak; PC asli tetap aktif: " + rejNode.DisplayLabel);
                            if (cbMsgId > 0)
                            {
                                EditTelegramReplyMarkup(token, replyTarget, cbMsgId,
                                    WrapInlineRows(new List<string> {
                                        MakeInlineRow(MakeInlineBtn("✕ Perubahan HW Ditolak (" + nowHm + ")", "NOOP:" + devId)),
                                        MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + devId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"))
                                    }));
                            }
                            stateChanged = true;
                        }
                        else
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses");
                        }
                    }
                    else if (hub.RejectOrRevokeNode(devId, nonce, out rejNode))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "PC ditolak: " + rejNode.DisplayLabel);
                        if (cbMsgId > 0)
                        {
                            EditTelegramReplyMarkup(token, replyTarget, cbMsgId,
                                WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("✕ Ditolak (" + nowHm + ")", "NOOP:" + devId)),
                                    MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"))
                                }));
                        }
                        stateChanged = true;
                    }
                    else
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses");
                    }
                }
                return true;
            }

            if (p0 == "HAU" && parts.Length >= 4)
            {
                string devId = parts[1].Trim().ToUpperInvariant();
                string act = parts[2].Trim().ToUpperInvariant();
                string reqId = parts[3].Trim();
                bool targetIsSelfId = string.Equals(devId, GetLocalDeviceUniqueId(), StringComparison.OrdinalIgnoreCase);
                if (act == "DENY")
                {
                    // V19-M3 / V21-H8 / V21-M1: Purge any queued/issued APPROVE_*_REQ on Hub, unconditionally mark consumed (even for OTP_REQUEST/self cards!), and clean local PendingUsbApprovals on Coordinator-self!
                    hub.CancelQueuedApprovalCommand(devId, reqId);
                    MarkHubApprovalConsumed(devId, reqId);
                    if (targetIsSelfId) RemovePendingLocalApprovalByReqId(reqId);
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Perangkat tetap diblokir");
                    if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildHubStampedDecisionMarkup(devId, "Tetap Diblokir (" + nowHm + ")"));
                    return true;
                }
                // V12-L6: Fail closed on unknown HAU action codes instead of defaulting to TIMED_UNLOCK
                string queuedCmd = act == "WL" ? "APPROVE_WL_REQ" : (act == "BL" ? "APPROVE_BL_REQ" : (act == "U15" ? "TIMED_UNLOCK" : string.Empty));
                if (string.IsNullOrEmpty(queuedCmd))
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Kode aksi tidak dikenal");
                    return true;
                }
                // V20-H6 / V21-H8 / V21-M1: Reject stale/already-denied/already-dispatched/in-flight HAU callbacks BEFORE queueing to Agent!
                bool acquiredDispatchSlot = false;
                if (!targetIsSelfId)
                {
                    if (act == "WL" || act == "BL")
                    {
                        if (!TryBeginHubApprovalDispatch(devId, reqId))
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses atau kedaluwarsa");
                            if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildHubStampedDecisionMarkup(devId, "Sudah Diproses / Kedaluwarsa"));
                            return true;
                        }
                        acquiredDispatchSlot = true;
                    }
                    else if (act == "U15" && (IsHubApprovalAlreadyConsumed(devId, reqId) || IsHubApprovalInFlight(devId, reqId)))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses atau kedaluwarsa");
                        if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildHubStampedDecisionMarkup(devId, "Sudah Diproses / Kedaluwarsa"));
                        return true;
                    }
                }
                else if (IsHubApprovalAlreadyConsumed(devId, reqId))
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses atau kedaluwarsa");
                    if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildHubStampedDecisionMarkup(devId, "Sudah Diproses / Kedaluwarsa"));
                    return true;
                }
                FleetNodeRecord targetNode;
                bool isSelf;
                string arg1 = act == "U15" ? "15" : reqId;
                if (hub.QueueCommandToExactDeviceId(devId, queuedCmd, arg1, "", replyTarget, out targetNode, out isSelf))
                {
                    if (act == "U15")
                    {
                        // V19-M3 / V21-H8 / V21-M1: Cancel any queued approval & unconditionally mark consumed so OTP_REQUEST / self U15 cards cannot replay!
                        hub.CancelQueuedApprovalCommand(devId, reqId);
                        MarkHubApprovalConsumed(devId, reqId);
                        if (isSelf) RemovePendingLocalApprovalByReqId(reqId);
                    }
                    if (isSelf)
                    {
                        string dummyLbl;
                        bool selfOk = true;
                        if (act == "WL") selfOk = ApproveWhitelistFromCallback(reqId, out dummyLbl);
                        else if (act == "BL") selfOk = ApproveBlacklistFromCallback(reqId, out dummyLbl);
                        else StartTimedUnlock(15);
                        if (act == "WL" || act == "BL")
                        {
                            MarkHubApprovalConsumed(devId, reqId);
                        }
                        if (!selfOk)
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Permintaan sudah diproses atau kedaluwarsa");
                            if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildHubStampedDecisionMarkup(devId, "Sudah Diproses / Kedaluwarsa"));
                            return true;
                        }
                        UpsertCoordinatorSelfForTest();
                    }
                    string lbl = act == "WL" ? "Masuk Whitelist" : (act == "BL" ? "Masuk Blacklist" : "Buka 15 Menit");
                    bool targetOnlineNow = isSelf || (targetNode != null && targetNode.IsOnline(nowUnix));
                    if (!targetOnlineNow && (act == "WL" || act == "BL"))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "PC Offline · " + lbl + " diantrekan (kedaluwarsa 3 menit)");
                        if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildHubStampedDecisionMarkup(devId, "⏳ Antre " + lbl + " (" + nowHm + ")"));
                    }
                    else
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, lbl + " dikirim ke " + targetNode.DisplayLabel);
                        if (cbMsgId > 0) EditTelegramReplyMarkup(token, replyTarget, cbMsgId, BuildHubStampedDecisionMarkup(devId, lbl + " (" + nowHm + ")"));
                    }
                    stateChanged = true;
                }
                else
                {
                    if (acquiredDispatchSlot) ClearInFlightHubApprovalReq(devId, reqId);
                    AnswerTelegramCallbackQuery(token, cbQueryId, "PC tidak ditemukan atau sudah dicabut");
                }
                return true;
            }

            if (p0 == "FG" && parts.Length >= 3)
            {
                string scope = parts[1].Trim().ToUpperInvariant();
                if (scope == "*" && parts.Length >= 4)
                {
                    string phase = parts[2].Trim().ToUpperInvariant();
                    string bulkAct = parts[3].Trim().ToUpperInvariant();
                    if (phase == "ASK")
                    {
                        List<FleetNodeRecord> snapAll = hub.ListNodesSnapshot();
                        int onCnt = 0; int offCnt = 0;
                        for (int k = 0; k < snapAll.Count; k++)
                        {
                            if (snapAll[k].Status != "Approved") continue;
                            if (snapAll[k].IsOnline(nowUnix)) onCnt++; else offCnt++;
                        }
                        string cHtml, cMarkup;
                        FleetHubServer.BuildFleetBulkConfirmPanel(bulkAct, onCnt, offCnt, out cHtml, out cMarkup);
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Konfirmasi aksi semua PC");
                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, cHtml, cMarkup);
                        return true;
                    }
                    if (phase == "DO")
                    {
                        // V12-L6: Fail closed on unknown bulk action codes instead of defaulting to UNLOCK_ALL
                        string bCmd = bulkAct == "FULL" ? "LOCK_FULL" : (bulkAct == "SAFE" ? "LOCK_SAFE" : (bulkAct == "RO" ? "LOCK_RO" : (bulkAct == "U15" ? "TIMED_UNLOCK" : (bulkAct == "OPEN" ? "UNLOCK_ALL" : string.Empty))));
                        if (string.IsNullOrEmpty(bCmd))
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Kode aksi massal tidak dikenal");
                            return true;
                        }
                        string bArg = bulkAct == "U15" ? "15" : "";
                        string bTitle = bulkAct == "FULL" ? "Mode Ketat" : (bulkAct == "SAFE" ? "Mode Kantor / Ujian" : (bulkAct == "RO" ? "Mode Tempat Print" : (bulkAct == "U15" ? "Buka 15 Menit" : "Buka Semua USB")));
                        int onC, offC; bool incSelf; List<FleetNodeRecord> matchedList;
                        int totBulk = hub.QueueCommandToTargets("", bCmd, bArg, "", replyTarget, out onC, out offC, out incSelf, out matchedList);
                        if (totBulk <= 0 && !incSelf)
                        {
                            AnswerTelegramCallbackQuery(token, cbQueryId, "Tidak ada PC target aktif");
                            return true;
                        }
                        if (incSelf)
                        {
                            ExecuteLocalHubCommandImmediate(token, replyTarget, bCmd, bArg);
                            hub.UpsertCoordinatorSelf(BuildSelfFleetRecord(LoadSecurityConfig()));
                        }
                        AnswerTelegramCallbackQuery(token, cbQueryId, string.Format("{0} -> {1} PC Online", bTitle, onC));
                        string rHtml = string.Format("<b>{0}</b> · Semua PC\nDiterapkan ke <b>{1} Online</b>{2}.",
                            EscapeTelegramHtml(bTitle), onC,
                            offC > 0 ? string.Format(" · <b>{0}</b> antre Offline", offC) : "");
                        string rMarkup = WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("Panel Kontrol", "FC:*"), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) });
                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, rHtml, rMarkup);
                        stateChanged = true;
                        return true;
                    }
                }
                else if (scope != "*")
                {
                    string grpAct = parts[2].Trim().ToUpperInvariant();
                    string gCmd = grpAct == "FULL" ? "LOCK_FULL" : (grpAct == "SAFE" ? "LOCK_SAFE" : (grpAct == "RO" ? "LOCK_RO" : (grpAct == "U15" ? "TIMED_UNLOCK" : (grpAct == "OPEN" ? "UNLOCK_ALL" : string.Empty))));
                    if (string.IsNullOrEmpty(gCmd))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Kode aksi grup tidak dikenal");
                        return true;
                    }
                    string gArg = grpAct == "U15" ? "15" : "";
                    string gTitle = grpAct == "FULL" ? "Mode Ketat" : (grpAct == "SAFE" ? "Mode Kantor / Ujian" : (grpAct == "RO" ? "Mode Tempat Print" : (grpAct == "U15" ? "Buka 15 Menit" : "Buka Semua USB")));
                    int onC, offC; bool incSelf; List<FleetNodeRecord> matchedList;
                    int tot = hub.QueueCommandToTargets(scope, gCmd, gArg, "", replyTarget, false, true, out onC, out offC, out incSelf, out matchedList);
                    if (tot == 0)
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Tidak ada PC pada grup " + scope);
                        return true;
                    }
                    if (incSelf)
                    {
                        ExecuteLocalHubCommandImmediate(token, replyTarget, gCmd, gArg);
                        hub.UpsertCoordinatorSelf(BuildSelfFleetRecord(LoadSecurityConfig()));
                    }
                    AnswerTelegramCallbackQuery(token, cbQueryId, string.Format("{0} [{1}] -> {2} PC Online", gTitle, scope, onC));
                    string gHtml = string.Format("<b>{0}</b> · <code>{1}</code>\nDiterapkan ke <b>{2} Online</b>{3}.",
                        EscapeTelegramHtml(gTitle), EscapeTelegramHtml(scope), onC,
                        offC > 0 ? string.Format(" · <b>{0}</b> antre Offline", offC) : "");
                    string gMarkup = WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("Kontrol " + scope, "FC:G:" + scope), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) });
                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, gHtml, gMarkup);
                    stateChanged = true;
                    return true;
                }
            }

            if (p0 == "FPWR" && parts.Length >= 3)
            {
                string pTok = parts[1].Trim().ToUpperInvariant();
                string dec = parts[2].Trim().ToUpperInvariant();
                PendingTgPowerConfirm pending = null;
                lock (_tgCacheLock)
                {
                    List<string> expiredKeys = new List<string>();
                    foreach (KeyValuePair<string, PendingTgPowerConfirm> kv in _pendingTgPowerConfirms)
                    {
                        if (kv.Value == null || kv.Value.ExpiresUtc <= DateTime.UtcNow) expiredKeys.Add(kv.Key);
                    }
                    for (int k = 0; k < expiredKeys.Count; k++) _pendingTgPowerConfirms.Remove(expiredKeys[k]);
                    if (_pendingTgPowerConfirms.TryGetValue(pTok, out pending))
                    {
                        if (pending != null && !pending.IsStandaloneLocal && string.Equals(pending.ChatId, replyTarget, StringComparison.OrdinalIgnoreCase))
                        {
                            _pendingTgPowerConfirms.Remove(pTok);
                        }
                        else
                        {
                            pending = null;
                        }
                    }
                }
                if (pending == null)
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Konfirmasi sudah kedaluwarsa atau tidak valid.");
                    return true;
                }
                if (dec != "YES")
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Shutdown/Restart dibatalkan.");
                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, "<b>Dibatalkan</b> · Tidak ada PC yang dimatikan atau di-restart.",
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"), MakeInlineBtn("✖ Tutup", "CLOSE:1")) }));
                    return true;
                }
                int onC, offC;
                bool incSelf;
                List<FleetNodeRecord> matchedList;
                string scopeLbl = string.IsNullOrEmpty(pending.Target) ||
                                  string.Equals(pending.Target, "ALL", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(pending.Target, "SEMUA", StringComparison.OrdinalIgnoreCase)
                    ? "Semua PC Klien"
                    : pending.Target.ToUpperInvariant();
                int tot = hub.QueueCommandToTargets(pending.Target, pending.Action, pending.DelaySecs.ToString(), pending.Message ?? "", replyTarget, true, pending.IsGroupOnly, out onC, out offC, out incSelf, out matchedList);
                string titleStr = (pending.Action == "RESTART_PC" ? "Restart PC Klien" : "Matikan PC Klien") +
                                  (pending.DelaySecs <= 0 ? " (Segera)" : string.Format(" ({0} dtk)", pending.DelaySecs));
                AnswerTelegramCallbackQuery(token, cbQueryId, string.Format("{0} -> {1} PC Online", titleStr, onC));
                string doneHtml = tot > 0
                    ? string.Format("<b>{0}</b> · <code>{1}</code>\nDikirim ke <b>{2} Online</b>.", EscapeTelegramHtml(titleStr), EscapeTelegramHtml(scopeLbl), onC)
                    : string.Format("<b>{0}</b> · <code>{1}</code>\nTidak ada PC Klien Online.", EscapeTelegramHtml(titleStr), EscapeTelegramHtml(scopeLbl));
                string doneMarkup = WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) });
                EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, doneHtml, doneMarkup);
                if (tot > 0) stateChanged = true;
                return true;
            }

            if (p0 == "FA" && parts.Length >= 3)
            {
                string devId = parts[1].Trim().ToUpperInvariant();
                string act = parts[2].Trim().ToUpperInvariant();
                FleetNodeRecord curNode = hub.FindNodeByExactDeviceId(devId);
                if (curNode == null)
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "PC tidak ditemukan");
                    return true;
                }

                if (act == "RVASK" || act == "RVYES" || act == "INFO")
                {
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Fitur ini dikelola dari aplikasi PC Server");
                    return true;
                }

                if (act == "PWRMENU")
                {
                    if (curNode.IsCoordinatorSelf)
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "Kontrol daya hanya untuk PC Klien");
                        return true;
                    }
                    if (!string.Equals(curNode.Status, "Approved", StringComparison.OrdinalIgnoreCase))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "PC belum disetujui atau sudah dicabut");
                        return true;
                    }
                    string pwH, pwM;
                    FleetHubServer.BuildHubNodePowerPanel(curNode, nowUnix, out pwH, out pwM);
                    AnswerTelegramCallbackQuery(token, cbQueryId, "Kontrol Daya " + curNode.DisplayLabel);
                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pwH, pwM);
                    return true;
                }

                if (act == "SHUTDOWN" || act == "RESTART")
                {
                    // TG-M6: Check Approved & Online before offering Shutdown/Restart confirmation
                    if (curNode.IsCoordinatorSelf)
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "PC Server tidak bisa dimatikan/restart dari sini");
                        return true;
                    }
                    if (!string.Equals(curNode.Status, "Approved", StringComparison.OrdinalIgnoreCase))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "PC belum disetujui atau sudah dicabut");
                        return true;
                    }
                    if (!curNode.IsOnline(nowUnix))
                    {
                        AnswerTelegramCallbackQuery(token, cbQueryId, "PC Offline · Shutdown/Restart hanya bisa saat Online");
                        return true;
                    }
                    bool isRs = act == "RESTART";
                    string askHtml = string.Format(
                        "⚠️ <b>KONFIRMASI {0} PC</b>\n────────────────────\nTarget: <code>{1}</code> (<code>{2}</code>)\nJeda 30 detik. Lanjutkan?",
                        isRs ? "RESTART" : "MATIKAN",
                        EscapeTelegramHtml(curNode.DisplayLabel),
                        EscapeTelegramHtml(curNode.DeviceId));
                    string askMarkup = WrapInlineRows(new List<string> {
                        MakeInlineRow(
                            MakeInlineBtn(isRs ? "✅ Ya, Restart (30 dtk)" : "✅ Ya, Matikan (30 dtk)", "FA:" + devId + ":" + (isRs ? "RSDO" : "SHDO")),
                            MakeInlineBtn("✖ Batal", "FA:" + devId + ":PWRMENU"))
                    });
                    AnswerTelegramCallbackQuery(token, cbQueryId, isRs ? "Konfirmasi Restart PC" : "Konfirmasi Matikan PC");
                    EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, askHtml, askMarkup);
                    return true;
                }

                if (act == "WAKE")
                {
                    string wMsg;
                    bool wOk = SendWakeOnLanToSingleFromDesktop(devId, out wMsg);
                    AnswerTelegramCallbackQuery(token, cbQueryId, wMsg);
                    if (wOk)
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>Wake-on-LAN Dikirim</b>\n{0}", EscapeTelegramHtml(wMsg)),
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + devId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                        stateChanged = true;
                    }
                    return true;
                }

                string hubCmd = string.Empty;
                string cmdArg1 = string.Empty;
                string toast = "Perintah dikirim";
                if (act == "FULL") { hubCmd = "LOCK_FULL"; toast = "Mode Ketat"; }
                else if (act == "SAFE") { hubCmd = "LOCK_SAFE"; toast = "Mode Kantor / Ujian"; }
                else if (act == "RO") { hubCmd = "LOCK_RO"; toast = "Mode Tempat Print"; }
                else if (act == "U15") { hubCmd = "TIMED_UNLOCK"; cmdArg1 = "15"; toast = "Buka 15 Menit"; }
                else if (act == "U60") { hubCmd = "TIMED_UNLOCK"; cmdArg1 = "60"; toast = "Buka 60 Menit"; }
                else if (act == "OPEN") { hubCmd = "UNLOCK_ALL"; toast = "Buka Semua USB"; }
                else if (act == "SCR") { hubCmd = "SCREENSHOT"; toast = "Meminta foto layar..."; }
                else if (act == "CAM") { hubCmd = "WEBCAM"; toast = "Meminta foto webcam..."; }
                else if (act == "LOCKWS") { hubCmd = "LOCK_WS"; toast = "Kunci Layar (Win+L)"; }
                else if (act == "SHDO") { hubCmd = "SHUTDOWN_PC"; cmdArg1 = "30"; toast = "Matikan PC (30 dtk)"; }
                else if (act == "RSDO") { hubCmd = "RESTART_PC"; cmdArg1 = "30"; toast = "Restart PC (30 dtk)"; }
                else if (act == "CANCELPWR") { hubCmd = "CANCEL_POWER"; toast = "Batalkan Shutdown/Restart"; }
                else if (act == "OTP") { hubCmd = "GET_OTP"; toast = "Meminta PIN Sementara..."; }
                else if (act == "INFO") { hubCmd = "GET_INFO"; toast = "Meminta info USB & log..."; }

                FleetNodeRecord matched;
                bool isSelf;
                if (!string.IsNullOrEmpty(hubCmd) && hub.QueueCommandToExactDeviceId(devId, hubCmd, cmdArg1, "", replyTarget, out matched, out isSelf))
                {
                    // TG-M6: Answer callback BEFORE executing local capture/actions so spinner never times out!
                    AnswerTelegramCallbackQuery(token, cbQueryId, toast + " -> " + matched.DisplayLabel);
                    if (isSelf)
                    {
                        ExecuteLocalHubCommandImmediate(token, replyTarget, hubCmd, cmdArg1);
                        FleetNodeRecord updatedSelf = BuildSelfFleetRecord(LoadSecurityConfig());
                        hub.UpsertCoordinatorSelf(updatedSelf);
                        if (act == "FULL" || act == "SAFE" || act == "RO" || act == "U15" || act == "U60" || act == "OPEN")
                        {
                            string spHtml, spMarkup;
                            FleetHubServer.BuildHubNodeDetailPanel(updatedSelf, nowUnix, false, out spHtml, out spMarkup);
                            EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, spHtml, spMarkup);
                        }
                    }
                    else if (act == "SHDO" || act == "RSDO")
                    {
                        // TG-M6: Clear power confirmation buttons after execution and offer quick Cancel!
                        string pDoneHtml = string.Format(
                            "<b>{0}</b> · <code>{1}</code> (<code>{2}</code>)\nHitung mundur 30 detik dimulai.",
                            EscapeTelegramHtml(toast),
                            EscapeTelegramHtml(matched.DisplayLabel),
                            EscapeTelegramHtml(matched.DeviceId));
                        string pDoneMarkup = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("Batalkan Shutdown/Restart", "FA:" + devId + ":CANCELPWR")),
                            MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + devId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"))
                        });
                        EditOrSendHtmlMessage(token, replyTarget, cbMsgId, cbIsPhoto, pDoneHtml, pDoneMarkup);
                    }
                    stateChanged = true;
                }
                else
                {
                    FleetNodeRecord diagNode = hub.FindNodeByExactDeviceId(devId);
                    string failToast = (diagNode == null || !string.Equals(diagNode.Status, "Approved", StringComparison.OrdinalIgnoreCase))
                        ? "PC tidak ditemukan atau belum disetujui"
                        : (FleetHubServer.IsLiveOnlineOnlyCommand(hubCmd)
                            ? "PC sedang Offline · perintah ini hanya berlaku saat Online"
                            : "Gagal mengirim perintah ke PC");
                    AnswerTelegramCallbackQuery(token, cbQueryId, failToast);
                }
                return true;
            }

            return false;
        }

        private void ExecuteLocalHubCommandImmediate(string token, string replyTarget, string cmd, string arg1)
        {
            string myPc = Environment.MachineName;
            string myDevId = GetLocalDeviceUniqueId();
            if (cmd == "LOCK_FULL") { ApplyPreset("Full"); WriteLog("TG_CMD", "Hub Lokal: Mode Ketat diaktifkan"); }
            else if (cmd == "LOCK_SAFE") { ApplyPreset("Safe"); WriteLog("TG_CMD", "Hub Lokal: Mode Kantor / Ujian diaktifkan"); }
            else if (cmd == "LOCK_RO") { ApplyPreset("ReadOnly"); WriteLog("TG_CMD", "Hub Lokal: Mode Tempat Print diaktifkan"); }
            else if (cmd == "TIMED_UNLOCK")
            {
                int m = 15; int.TryParse(arg1, out m); if (m < 1 || m > 240) m = 15;
                StartTimedUnlock(m);
                WriteLog("TG_CMD", string.Format("Hub Lokal: Buka sementara {0} menit", m));
            }
            else if (cmd == "UNLOCK_ALL") { UnlockAll(); WriteLog("TG_CMD", "Hub Lokal: Semua kunci USB dibuka"); }
            else if (cmd == "SCREEN_MSG") { ShowAdminBroadcastWithReply(GetLocalPcDisplayName(), arg1, replyTarget, "PENGUMUMAN"); WriteLog("TG_MSG", "Pesan Admin ditampilkan: " + arg1); }
            else if (cmd == "LOCK_WS")
            {
                try { NativeWin32.LockActiveUserWorkstationSmart(); } catch { }
                WriteLog("TG_CMD", "Hub Lokal: Layar Windows dikunci (Win+L)");
                SendTelegramHtmlSimple(token, replyTarget,
                    string.Format("<b>Layar Dikunci (Win+L)</b> · <code>{0}</code> (<code>{1}</code>)", EscapeTelegramHtml(myPc), EscapeTelegramHtml(myDevId)),
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
            }
            else if (cmd == "SCREENSHOT") { DispatchTelegramLiveCapture(token, replyTarget, myPc, myDevId, false); }
            else if (cmd == "WEBCAM") { DispatchTelegramLiveCapture(token, replyTarget, myPc, myDevId, true); }
            else if (cmd == "GET_OTP")
            {
                string otpH, otpM;
                BuildHubTempPinPanel(out otpH, out otpM);
                SendTelegramHtmlSimple(token, replyTarget, otpH, otpM);
            }
            else if (cmd == "GET_INFO")
            {
                DashboardState dsInfo = GetDashboardData();
                StringBuilder sbInfo = new StringBuilder();
                sbInfo.AppendFormat("<b>Daftar USB &amp; Log</b> · <code>{0}</code> (<code>{1}</code>)\n", EscapeTelegramHtml(myPc), EscapeTelegramHtml(myDevId));
                sbInfo.AppendFormat("Mode: {0} · WL {1} · BL {2}\n\n",
                    EscapeTelegramHtml(dsInfo.LiveModeLabel), dsInfo.Whitelist.Count, dsInfo.Blacklist.Count);
                sbInfo.AppendFormat("<b>USB ({0})</b>\n", dsInfo.Connected.Count);
                if (dsInfo.Connected.Count == 0)
                {
                    sbInfo.Append("Tidak ada USB terhubung.\n");
                }
                else
                {
                    for (int ci = 0; ci < dsInfo.Connected.Count && ci < 6; ci++)
                    {
                        ConnectedUsbItem u = dsInfo.Connected[ci];
                        string st = u.Blacklisted ? "Blacklist" : (u.Whitelisted ? "Whitelist" : (u.Protected ? "Dilindungi" : (u.Active ? "Aktif" : "Mati")));
                        sbInfo.AppendFormat("{0}. {1} · {2}\n", ci + 1, EscapeTelegramHtml(u.Name), EscapeTelegramHtml(st));
                    }
                }
                sbInfo.Append("\n<b>Log Terbaru</b>\n");
                if (dsInfo.LogEntries.Count == 0)
                {
                    sbInfo.Append("<i>Belum ada log.</i>");
                }
                else
                {
                    for (int li = 0; li < dsInfo.LogEntries.Count && li < 5; li++)
                    {
                        LogEntryItem le = dsInfo.LogEntries[li];
                        string mClip = le.Message ?? string.Empty;
                        if (mClip.Length > 68) mClip = mClip.Substring(0, 65) + "...";
                        sbInfo.AppendFormat("<code>{0}</code> <b>[{1}]</b> {2}\n", EscapeTelegramHtml(le.Time), EscapeTelegramHtml(le.Badge), EscapeTelegramHtml(mClip));
                    }
                }
                string infoMarkup = WrapInlineRows(new List<string> {
                    MakeInlineRow(MakeInlineBtn("<- Kontrol PC", "FD:" + myDevId), MakeInlineBtn("Panel Lokal", "PN:" + myDevId + ":HOME")),
                    MakeInlineRow(MakeInlineBtn("<- Daftar PC", "FP:ALL:1"), MakeInlineBtn("Segarkan", "FA:" + myDevId + ":INFO"))
                });
                SendTelegramHtmlSimple(token, replyTarget, sbInfo.ToString().TrimEnd(), infoMarkup);
            }
        }

        private void BuildHubTempPinPanel(out string htmlOut, out string markupJsonOut)
        {
            DashboardState dsPin = GetDashboardData();
            StringBuilder h = new StringBuilder();
            h.AppendLine("🔑 <b>PIN SEMENTARA SERVER</b>");
            h.AppendLine("────────────────────");
            if (!dsPin.ClientPolicy.PinEnabled)
            {
                h.AppendLine("PIN Pengaman belum aktif.");
                h.AppendLine("Aktifkan di menu <b>PIN &amp; Akses</b> pada PC Server.");
            }
            else
            {
                string srvPin = GetCurrentServerTempPin();
                int remS;
                GetServerTempPinSlotAndRemainingSeconds(DateTime.UtcNow, out remS);
                h.AppendFormat("Kode: <code>{0}</code> · Sisa <code>{1:00}:{2:00}</code>\n",
                    EscapeTelegramHtml(srvPin), remS / 60, remS % 60);
                h.AppendLine("Sekali pakai per PC · buka USB 15 menit.");
            }
            h.AppendLine("────────────────────");
            h.AppendFormat("🔒 <i>Berganti otomatis tiap 5 menit · {0}</i>", DateTime.Now.ToString("HH:mm"));
            htmlOut = h.ToString();
            markupJsonOut = WrapInlineRows(new List<string> {
                MakeInlineRow(MakeInlineBtn("🔄 Segarkan", "FM:PIN"), MakeInlineBtn("✖ Tutup", "CLOSE:1"))
            });
        }

        private bool TryHandleHubTelegramTextCommand(
            FleetHubServer hub,
            string token,
            string replyTarget,
            string rawText,
            string chatType,
            out bool stateChanged)
        {
            return TryHandleHubTelegramTextCommand(hub, token, replyTarget, string.Empty, rawText, chatType, out stateChanged);
        }

        private bool TryHandleHubTelegramTextCommand(
            FleetHubServer hub,
            string token,
            string replyTarget,
            string fromId,
            string rawText,
            string chatType,
            out bool stateChanged)
        {
            stateChanged = false;
            if (hub == null) return false;
            string trimmed = (rawText ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(trimmed)) return false;

            long nowUnix = FleetCrypto.NowUnix();
            if (!trimmed.StartsWith("/", StringComparison.Ordinal))
            {
                string kbCmd;
                if (TryMapReplyKeyboardToCommand(trimmed, true, out kbCmd))
                {
                    ClearTelegramPendingInput(replyTarget, fromId);
                    if (kbCmd == "HUB_PC")
                    {
                        string dHtml, dMk;
                        FleetHubServer.BuildPaginatedFleetDashboard(hub.ListNodesSnapshot(), "HOME", "", 1, nowUnix, out dHtml, out dMk);
                        SendTelegramHtmlSimple(token, replyTarget, dHtml, dMk);
                        return true;
                    }
                    if (kbCmd == "HUB_KONTROL")
                    {
                        string cHtml, cMk;
                        FleetHubServer.BuildFleetBulkControlPanel(hub.ListNodesSnapshot(), "", nowUnix, out cHtml, out cMk);
                        SendTelegramHtmlSimple(token, replyTarget, cHtml, cMk);
                        return true;
                    }
                    if (kbCmd == "HUB_PIN")
                    {
                        string pHtml, pMk;
                        BuildHubTempPinPanel(out pHtml, out pMk);
                        SendTelegramHtmlSimple(token, replyTarget, pHtml, pMk);
                        return true;
                    }
                    if (kbCmd == "HUB_FIND")
                    {
                        SetTelegramPendingInput(replyTarget, fromId, "SEARCH", "", 120);
                        string fHtml =
                            "🔍 <b>CARI PC</b>\n" +
                            "────────────────────\n" +
                            "Ketik nama PC, grup, atau ID PC yang ingin dicari.\n" +
                            "<i>Contoh: LAB-01 atau KEUANGAN</i>\n" +
                            "────────────────────\n" +
                            "⏱ <i>Menunggu input Anda (2 menit)</i>";
                        string fMk = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("✖ Batal", "FM:CANCEL"))
                        });
                        SendTelegramHtmlSimple(token, replyTarget, fHtml, fMk);
                        return true;
                    }
                    if (kbCmd == "HUB_MSG_PICK")
                    {
                        string pkHtml, pkMk;
                        FleetHubServer.BuildBroadcastTargetPickerPanel(hub.ListNodesSnapshot(), nowUnix, out pkHtml, out pkMk);
                        SendTelegramHtmlSimple(token, replyTarget, pkHtml, pkMk);
                        return true;
                    }
                    if (kbCmd == "HUB_HELP")
                    {
                        string hlpHtml, hlpMk;
                        BuildTelegramHelpPanel(true, GetLocalDeviceUniqueId(), out hlpHtml, out hlpMk);
                        SendTelegramHtmlSimple(token, replyTarget, hlpHtml, hlpMk);
                        return true;
                    }
                }

                string pendMode, pendTarget;
                if (TryConsumeTelegramPendingInput(replyTarget, fromId, out pendMode, out pendTarget))
                {
                    if (string.Equals(trimmed, "batal", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(trimmed, "cancel", StringComparison.OrdinalIgnoreCase))
                    {
                        SendTelegramHtmlSimple(token, replyTarget, "<i>Dibatalkan.</i>",
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1")) }));
                        return true;
                    }
                    if (pendMode == "SEARCH")
                    {
                        List<FleetNodeRecord> hits = hub.SearchNodes(trimmed);
                        string sh, sm;
                        FleetHubServer.BuildSearchResultsHtmlAndMarkup(trimmed, hits, nowUnix, out sh, out sm);
                        SendTelegramHtmlSimple(token, replyTarget, sh, sm);
                        return true;
                    }
                    if (pendMode == "MSG_ALL" || pendMode == "MSG_GRP" || pendMode == "MSG_PC")
                    {
                        string cleanTxt = trimmed.Length > 300 ? trimmed.Substring(0, 300) : trimmed;
                        if (pendMode == "MSG_PC")
                        {
                            FleetNodeRecord mNode;
                            bool isSelf;
                            if (hub.QueueCommandToExactDeviceId(pendTarget, "SCREEN_MSG", cleanTxt, "", replyTarget, out mNode, out isSelf))
                            {
                                if (isSelf) ExecuteLocalHubCommandImmediate(token, replyTarget, "SCREEN_MSG", cleanTxt);
                                SendTelegramHtmlSimple(token, replyTarget,
                                    string.Format("📢 <b>PESAN TERKIRIM</b> · <code>{0}</code>\n────────────────────\n<i>\"{1}\"</i>",
                                        EscapeTelegramHtml(mNode.DisplayLabel), EscapeTelegramHtml(cleanTxt)),
                                    WrapInlineRows(new List<string> {
                                        MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + mNode.DeviceId), MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                                    }));
                                stateChanged = true;
                            }
                            else
                            {
                                SendTelegramHtmlSimple(token, replyTarget,
                                    "PC target sedang Offline atau tidak ditemukan. Pesan layar hanya berlaku saat Online.",
                                    WrapInlineRows(new List<string> {
                                        MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"), MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                                    }));
                            }
                            return true;
                        }
                        int onM, offM; bool incSelfM; List<FleetNodeRecord> matchedM;
                        string grpTarget = pendMode == "MSG_GRP" ? pendTarget : string.Empty;
                        int totM = hub.QueueCommandToTargets(grpTarget, "SCREEN_MSG", cleanTxt, "", replyTarget, false, pendMode == "MSG_GRP", out onM, out offM, out incSelfM, out matchedM);
                        string scopeLbl = pendMode == "MSG_GRP" ? ("Grup <code>" + EscapeTelegramHtml(pendTarget) + "</code>") : "Semua PC";
                        string backCb = pendMode == "MSG_GRP" ? ("FC:G:" + pendTarget) : "FC:*";
                        string backLbl = pendMode == "MSG_GRP" ? ("🎛 Kontrol " + pendTarget) : "🎛 Kontrol Massal";
                        if (totM <= 0 && !incSelfM)
                        {
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("Tidak ada PC Online pada {0}. Pesan layar hanya berlaku saat Online.", scopeLbl),
                                WrapInlineRows(new List<string> {
                                    MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"), MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                                }));
                            return true;
                        }
                        if (incSelfM) ExecuteLocalHubCommandImmediate(token, replyTarget, "SCREEN_MSG", cleanTxt);
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("📢 <b>PESAN TERKIRIM</b> · {0}\n────────────────────\nDiterima: 🟢 <b>{1} Online</b>\n<i>\"{2}\"</i>",
                                scopeLbl, onM, EscapeTelegramHtml(cleanTxt)),
                            WrapInlineRows(new List<string> {
                                MakeInlineRow(MakeInlineBtn(backLbl, backCb), MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                            }));
                        stateChanged = true;
                        return true;
                    }
                }

                if (string.Equals(chatType, "private", StringComparison.OrdinalIgnoreCase))
                {
                    SendTelegramWelcomeWithKeyboard(token, replyTarget, true, hub);
                    return true;
                }
                return false;
            }

            string[] parts = trimmed.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return false;
            string verb = parts[0].ToLowerInvariant();
            int atIdx = verb.IndexOf('@');
            if (atIdx > 0) verb = verb.Substring(0, atIdx);

            bool hadPendingBeforeSlash;
            bool ignMutSlash;
            hadPendingBeforeSlash = HasTelegramPendingInput(replyTarget, fromId, out ignMutSlash);
            ClearTelegramPendingInput(replyTarget, fromId);
            if (verb == "/batal" || verb == "/cancel")
            {
                SendTelegramHtmlSimple(token, replyTarget, hadPendingBeforeSlash ? "<i>Input dibatalkan.</i>" : "<i>Tidak ada input aktif.</i>",
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1")) }));
                return true;
            }
            if (verb == "/id" || verb == "/chatid")
            {
                string uidPart = !string.IsNullOrEmpty(fromId) ? (" · User ID: <code>" + EscapeTelegramHtml(fromId) + "</code>") : string.Empty;
                SendTelegramHtmlSimple(token, replyTarget,
                    string.Format("ℹ️ <b>INFO CHAT</b>\n────────────────────\nChat ID: <code>{0}</code>{1}\nServer: <code>{2}</code>",
                        EscapeTelegramHtml(replyTarget), uidPart, EscapeTelegramHtml(Environment.MachineName)),
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1")) }));
                return true;
            }

            // Desktop-only administrative commands (kept off Telegram to stay clean & safe)
            if (verb == "/sync" || verb == "/sinkron" || verb == "/update" || verb == "/perbarui" ||
                verb == "/cabut" || verb == "/revoke" || verb == "/setgrup" || verb == "/grup" || verb == "/group" ||
                verb == "/setalias" || verb == "/alias" || verb == "/nama" || verb == "/info" ||
                verb == "/usb" || verb == "/perangkat" || verb == "/wl" || verb == "/whitelist" ||
                verb == "/bl" || verb == "/blacklist" || verb == "/sys" || verb == "/sistem" || verb == "/perisai" ||
                verb == "/log" || verb == "/logs" || verb == "/riwayat")
            {
                SendTelegramHtmlSimple(token, replyTarget,
                    "ℹ️ Fitur ini dikelola langsung dari aplikasi <b>USB Lock Management</b> di PC Server.",
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1")) }));
                return true;
            }

            // 0) Hub Automatic Shared Policy Sync Status (/sync)
            if (verb == "/sync" || verb == "/sinkron")
            {
                RefreshHubSharedPolicySnapshotIfActive();
                DashboardState ds = GetDashboardData();
                int syncC, catchC, offC, totApp;
                hub.GetPolicySyncSummary(out syncC, out catchC, out offC, out totApp);
                string sHtml, sMarkup;
                FleetHubServer.BuildTelegramSyncStatusHtmlAndMarkup(
                    hub.SharedPolicyHash, ds.ClientPolicy.PinEnabled, ds.ClientPolicy.Whitelist.Count, ds.ClientPolicy.Blacklist.Count, ds.ClientPolicy.ScheduleEnabled,
                    syncC, catchC, offC, totApp, out sHtml, out sMarkup);
                SendTelegramHtmlSimple(token, replyTarget, sHtml, sMarkup);
                return true;
            }

            // 0A) Server-wide Temporary PIN (/pin)
            if (verb == "/pin" || verb == "/pinsementara" || verb == "/otp" || verb == "/kode")
            {
                string pHtml, pMk;
                BuildHubTempPinPanel(out pHtml, out pMk);
                SendTelegramHtmlSimple(token, replyTarget, pHtml, pMk);
                return true;
            }

            // 0B) Fast PC Search (/cari <kata>)
            if (verb == "/cari" || verb == "/search" || verb == "/find")
            {
                string q = trimmed.Length > parts[0].Length ? trimmed.Substring(parts[0].Length).Trim() : string.Empty;
                if (string.IsNullOrEmpty(q))
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        "Format: <code>/cari KATA_KUNCI</code> (nama, grup, atau ID PC).",
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    return true;
                }
                List<FleetNodeRecord> hits = hub.SearchNodes(q);
                string sh, sm;
                FleetHubServer.BuildSearchResultsHtmlAndMarkup(q, hits, nowUnix, out sh, out sm);
                SendTelegramHtmlSimple(token, replyTarget, sh, sm);
                return true;
            }

            // 0B2) Panel Kontrol (/kontrol [GRUP|ID_PC] -> Panel Kontrol Massal/Grup; /panel [ID_PC] -> Panel Lokal/PC)
            if (verb == "/panel" || verb == "/kontrol")
            {
                string targetFilter = parts.Length >= 2 ? parts[1].Trim() : string.Empty;
                if (string.IsNullOrEmpty(targetFilter))
                {
                    string cHtml, cMarkup;
                    FleetHubServer.BuildFleetBulkControlPanel(hub.ListNodesSnapshot(), "", nowUnix, out cHtml, out cMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, cHtml, cMarkup);
                    return true;
                }
                string cleanPn; bool isPnAll, isPnExactDev, isPnGroup;
                ResolveTelegramTargetScope(hub, targetFilter, out cleanPn, out isPnAll, out isPnExactDev, out isPnGroup);
                if (isPnAll)
                {
                    string cHtml, cMarkup;
                    FleetHubServer.BuildFleetBulkControlPanel(hub.ListNodesSnapshot(), "", nowUnix, out cHtml, out cMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, cHtml, cMarkup);
                    return true;
                }
                if (isPnGroup)
                {
                    string cHtml, cMarkup;
                    FleetHubServer.BuildFleetBulkControlPanel(hub.ListNodesSnapshot(), NormalizePcGroupName(cleanPn), nowUnix, out cHtml, out cMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, cHtml, cMarkup);
                    return true;
                }
                if (!isPnExactDev && ReplyIfAmbiguousHubTarget(hub, targetFilter, token, replyTarget, false)) return true;
                FleetNodeRecord pNode = isPnExactDev ? hub.FindNodeByExactDeviceId(cleanPn) : hub.FindNodeByTarget(targetFilter);
                if (pNode != null)
                {
                    string pHtml, pMarkup;
                    FleetHubServer.BuildHubNodeDetailPanel(pNode, nowUnix, false, out pHtml, out pMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, pHtml, pMarkup);
                    return true;
                }
                SendTelegramHtmlSimple(token, replyTarget,
                    string.Format("PC <code>{0}</code> tidak ditemukan. Format: <code>/panel ID_PC</code> atau buka <code>/pc</code>.", EscapeTelegramHtml(targetFilter)),
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                return true;
            }

            // 0C) Quick Fleet/PC Status (/status [ID_PC|NAMA], /cek [ID_PC|NAMA])
            if (verb == "/status" || verb == "/cek")
            {
                string targetFilter = parts.Length >= 2 ? parts[1].Trim() : string.Empty;
                if (string.IsNullOrEmpty(targetFilter))
                {
                    string dHtml, dMarkup;
                    FleetHubServer.BuildPaginatedFleetDashboard(hub.ListNodesSnapshot(), "HOME", "", 1, nowUnix, out dHtml, out dMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, dHtml, dMarkup);
                    return true;
                }
                string cleanSt; bool isStAll, isStExactDev, isStGroup;
                ResolveTelegramTargetScope(hub, targetFilter, out cleanSt, out isStAll, out isStExactDev, out isStGroup);
                if (isStAll)
                {
                    string dHtml, dMarkup;
                    FleetHubServer.BuildPaginatedFleetDashboard(hub.ListNodesSnapshot(), "ALL", "", 1, nowUnix, out dHtml, out dMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, dHtml, dMarkup);
                    return true;
                }
                if (isStGroup)
                {
                    string dHtml, dMarkup;
                    FleetHubServer.BuildPaginatedFleetDashboard(hub.ListNodesSnapshot(), "GRP", NormalizePcGroupName(cleanSt), 1, nowUnix, out dHtml, out dMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, dHtml, dMarkup);
                    return true;
                }
                if (!isStExactDev && ReplyIfAmbiguousHubTarget(hub, targetFilter, token, replyTarget, false)) return true;
                FleetNodeRecord stNode = isStExactDev ? hub.FindNodeByExactDeviceId(cleanSt) : hub.FindNodeByTarget(targetFilter);
                if (stNode != null)
                {
                    string pHtml, pMarkup;
                    FleetHubServer.BuildHubNodeDetailPanel(stNode, nowUnix, false, out pHtml, out pMarkup);
                    SendTelegramHtmlSimple(token, replyTarget, pHtml, pMarkup);
                    return true;
                }
                SendTelegramHtmlSimple(token, replyTarget,
                    string.Format("PC <code>{0}</code> tidak ditemukan. Buka <code>/pc</code>.", EscapeTelegramHtml(targetFilter)),
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1"), MakeInlineBtn("✖ Tutup", "CLOSE:1")) }));
                return true;
            }

            // 1A) Welcome & Quick Reply Keyboard (/start, /menu -> 1 clean message; /help, /bantuan -> guide)
            if (verb == "/start" || verb == "/menu")
            {
                SendTelegramWelcomeWithKeyboard(token, replyTarget, true, hub);
                return true;
            }
            if (verb == "/help" || verb == "/bantuan")
            {
                string hlpH, hlpM;
                BuildTelegramHelpPanel(true, GetLocalDeviceUniqueId(), out hlpH, out hlpM);
                SendTelegramHtmlSimple(token, replyTarget, hlpH, hlpM);
                return true;
            }

            // 1) Paginated 100-PC Fleet Dashboard (/pc, /fleet, /online, /daftar)
            if (verb == "/pc" || verb == "/fleet" || verb == "/online" || verb == "/daftar")
            {
                string fMode = "HOME";
                string fGrp = string.Empty;
                if (parts.Length >= 2)
                {
                    string arg = parts[1].Trim();
                    if (string.Equals(arg, "offline", StringComparison.OrdinalIgnoreCase) || string.Equals(arg, "off", StringComparison.OrdinalIgnoreCase)) fMode = "OFF";
                    else if (string.Equals(arg, "pending", StringComparison.OrdinalIgnoreCase) || string.Equals(arg, "izin", StringComparison.OrdinalIgnoreCase)) fMode = "PND";
                    else if (string.Equals(arg, "all", StringComparison.OrdinalIgnoreCase) || string.Equals(arg, "semua", StringComparison.OrdinalIgnoreCase)) fMode = "ALL";
                    else
                    {
                        fMode = "GRP";
                        fGrp = NormalizePcGroupName(arg);
                    }
                }
                string dHtml, dMarkup;
                FleetHubServer.BuildPaginatedFleetDashboard(hub.ListNodesSnapshot(), fMode, fGrp, 1, nowUnix, out dHtml, out dMarkup);
                SendTelegramHtmlSimple(token, replyTarget, dHtml, dMarkup);
                return true;
            }

            // 2) Approve / Reject / Revoke / Group / Alias management commands
            if (verb == "/setujui" || verb == "/approve")
            {
                if (parts.Length < 2)
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        "Format: <code>/setujui ID_PC</code>",
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("Menunggu Izin", "FP:PND:1")) }));
                    return true;
                }
            }
            if ((verb == "/setujui" || verb == "/approve") && parts.Length >= 2)
            {
                string cleanAppId = parts[1].Trim().TrimStart('@').TrimEnd(':').ToUpperInvariant();
                FleetNodeRecord app;
                if (hub.ApproveNode(cleanAppId, "", out app))
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>PC Disetujui</b> · <code>{0}</code> ({1})", EscapeTelegramHtml(app.DeviceId), EscapeTelegramHtml(app.DisplayLabel)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + app.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    stateChanged = true;
                }
                else
                {
                    FleetNodeRecord exApp = hub.FindNodeByExactDeviceId(cleanAppId);
                    if (exApp != null && string.Equals(exApp.Status, "Approved", StringComparison.OrdinalIgnoreCase))
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>PC Sudah Disetujui</b> · <code>{0}</code> ({1}) sudah aktif.", EscapeTelegramHtml(exApp.DeviceId), EscapeTelegramHtml(exApp.DisplayLabel)),
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + exApp.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    }
                    else
                    {
                        SendTelegramHtmlSimple(token, replyTarget, "ID PC tidak ditemukan di daftar menunggu: <code>" + EscapeTelegramHtml(cleanAppId) + "</code>", null);
                    }
                }
                return true;
            }
            if ((verb == "/tolak" || verb == "/cabut" || verb == "/revoke") && parts.Length < 2)
            {
                SendTelegramHtmlSimple(token, replyTarget,
                    string.Format("Format: <code>{0} ID_PC</code>", EscapeTelegramHtml(verb)),
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                return true;
            }
            if ((verb == "/tolak" || verb == "/cabut" || verb == "/revoke") && parts.Length >= 2)
            {
                if (ReplyIfAmbiguousHubTarget(hub, parts[1], token, replyTarget, false)) return true;
                FleetNodeRecord found = hub.FindNodeByTarget(parts[1]);
                FleetNodeRecord rev;
                // V12-L6 / V13-H10: /tolak on an Approved PC must NEVER fall through to RejectOrRevokeNode!
                // If PendingHardwareHash exists, dismiss it; if already cleared by a genuine heartbeat or prior dismiss, keep the Approved PC intact and direct Admin to /cabut.
                if (verb == "/tolak" && found != null && found.Status == "Approved")
                {
                    FleetNodeRecord keptHw;
                    if (!string.IsNullOrEmpty(found.PendingHardwareHash) && hub.DismissPendingHardwareChange(found.DeviceId, "", out keptHw))
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>Perubahan Hardware Ditolak</b> · <code>{0}</code> ({1})\nPC asli tetap aktif dan terhubung.", EscapeTelegramHtml(keptHw.DeviceId), EscapeTelegramHtml(keptHw.DisplayLabel)),
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + keptHw.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                        stateChanged = true;
                        return true;
                    }
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Tidak Ada Perubahan Hardware</b> · <code>{0}</code> ({1})\nPC ini masih aktif. Pencabutan izin dilakukan dari aplikasi PC Server.", EscapeTelegramHtml(found.DeviceId), EscapeTelegramHtml(found.DisplayLabel)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + found.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    return true;
                }
                bool isTolakCmd = (verb == "/tolak");
                if (found != null && hub.RejectOrRevokeNode(found.DeviceId, "", isTolakCmd, out rev))
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>{0}</b> · <code>{1}</code> ({2})\nPC ini sudah diputus dari bot.",
                            isTolakCmd ? "Pendaftaran PC Ditolak" : "Akses PC Dicabut",
                            EscapeTelegramHtml(rev.DeviceId), EscapeTelegramHtml(rev.DisplayLabel)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    stateChanged = true;
                }
                else if (isTolakCmd && found != null)
                {
                    FleetNodeRecord latestAfter = hub.FindNodeByExactDeviceId(found.DeviceId);
                    if (latestAfter != null && latestAfter.Status == "Approved")
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<b>PC Sudah Disetujui</b> · <code>{0}</code> ({1})\nPC ini sudah disetujui Admin lain. Pencabutan izin dilakukan dari aplikasi PC Server.", EscapeTelegramHtml(latestAfter.DeviceId), EscapeTelegramHtml(latestAfter.DisplayLabel)),
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + latestAfter.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    }
                    else
                    {
                        SendTelegramHtmlSimple(token, replyTarget, "PC tidak ditemukan atau itu PC Server sendiri: <code>" + EscapeTelegramHtml(parts[1]) + "</code>", null);
                    }
                }
                else
                {
                    SendTelegramHtmlSimple(token, replyTarget, "PC tidak ditemukan atau itu PC Server sendiri: <code>" + EscapeTelegramHtml(parts[1]) + "</code>", null);
                }
                return true;
            }
            if ((verb == "/grup" || verb == "/group") && parts.Length < 3)
            {
                SendTelegramHtmlSimple(token, replyTarget,
                    "Format: <code>/grup ID_PC NAMA_GRUP</code> (atau <code>-</code> untuk hapus).",
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                return true;
            }
            if ((verb == "/grup" || verb == "/group") && parts.Length >= 3)
            {
                if (ReplyIfAmbiguousHubTarget(hub, parts[1], token, replyTarget)) return true;
                string rawGrpVal = string.Join(" ", parts, 2, parts.Length - 2).Trim();
                string strippedGrpVal = Regex.Replace(rawGrpVal, @"[^A-Za-z0-9]", "");
                if (string.Equals(strippedGrpVal, "ALL", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(strippedGrpVal, "SEMUA", StringComparison.OrdinalIgnoreCase))
                {
                    SendTelegramHtmlSimple(token, replyTarget, "Nama grup <code>" + EscapeTelegramHtml(rawGrpVal) + "</code> dicadangkan untuk aksi massal. Gunakan nama grup lain atau <code>-</code> untuk mengosongkan grup.", null);
                    return true;
                }
                FleetNodeRecord upd;
                if (hub.SetNodeGroup(parts[1], rawGrpVal, out upd))
                {
                    if (upd.IsCoordinatorSelf)
                    {
                        _gate.Wait();
                        try
                        {
                            Dictionary<string, object> lc = LoadSecurityConfig();
                            lc["PcGroupName"] = upd.GroupName;
                            SaveSecurityConfig(lc);
                        }
                        finally { _gate.Release(); }
                    }
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Grup Diperbarui</b> · <code>{0}</code> ({1})\nGrup baru: <code>{2}</code>",
                            EscapeTelegramHtml(upd.DeviceId), EscapeTelegramHtml(upd.DisplayLabel),
                            EscapeTelegramHtml(string.IsNullOrEmpty(upd.GroupName) ? "-" : upd.GroupName)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + upd.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    stateChanged = true;
                }
                else
                {
                    SendTelegramHtmlSimple(token, replyTarget, "ID/Nama PC tidak ditemukan: <code>" + EscapeTelegramHtml(parts[1]) + "</code>\nFormat: <code>/grup ID_PC NAMA_GRUP</code>", null);
                }
                return true;
            }
            if ((verb == "/alias" || verb == "/nama") && parts.Length < 3)
            {
                SendTelegramHtmlSimple(token, replyTarget,
                    "Format: <code>/alias ID_PC ALIAS</code> (atau <code>-</code> untuk reset).",
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                return true;
            }
            if ((verb == "/alias" || verb == "/nama") && parts.Length >= 3)
            {
                if (ReplyIfAmbiguousHubTarget(hub, parts[1], token, replyTarget)) return true;
                string rawAliasVal = string.Join(" ", parts, 2, parts.Length - 2).Trim();
                FleetNodeRecord upd;
                if (hub.SetNodeAlias(parts[1], rawAliasVal, out upd))
                {
                    if (upd.IsCoordinatorSelf)
                    {
                        _gate.Wait();
                        try
                        {
                            Dictionary<string, object> lc = LoadSecurityConfig();
                            lc["PcAlias"] = upd.Alias;
                            SaveSecurityConfig(lc);
                        }
                        finally { _gate.Release(); }
                    }
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Alias PC Diperbarui</b> · <code>{0}</code>\nAlias baru: <code>{1}</code>",
                            EscapeTelegramHtml(upd.DeviceId),
                            EscapeTelegramHtml(string.IsNullOrEmpty(upd.Alias) ? "-" : upd.Alias)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + upd.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    stateChanged = true;
                }
                else
                {
                    SendTelegramHtmlSimple(token, replyTarget, "ID/Nama PC tidak ditemukan: <code>" + EscapeTelegramHtml(parts[1]) + "</code>\nFormat: <code>/alias ID_PC NAMA_BARU</code>", null);
                }
                return true;
            }
            // 3) Remote LAN OTA Self-Update push (/update [grup|ID_PC])
            if (verb == "/update" || verb == "/perbarui")
            {
                string targetFilter = parts.Length >= 2 ? parts[1].Trim() : string.Empty;
                string cleanUpd; bool isUpdAll, isUpdExactDev, isUpdGroup;
                ResolveTelegramTargetScope(hub, targetFilter, out cleanUpd, out isUpdAll, out isUpdExactDev, out isUpdGroup);
                if (!string.IsNullOrWhiteSpace(targetFilter) && string.IsNullOrEmpty(cleanUpd))
                {
                    SendTelegramHtmlSimple(token, replyTarget, "Target pembaruan tidak valid. Gunakan <code>/update</code>, <code>/update GRUP</code>, atau <code>/update ID_PC</code>.", null);
                    return true;
                }
                if (!isUpdAll && !isUpdGroup && !isUpdExactDev && ReplyIfAmbiguousHubTarget(hub, targetFilter, token, replyTarget, true)) return true;
                int onC, offC, matchedTargets;
                int tot = hub.QueueUpdateToOutdatedNodes(targetFilter, BuildVersion.Short, isUpdGroup, isUpdExactDev, out onC, out offC, out matchedTargets);
                string scopeLbl = isUpdAll ? "Semua PC Klien" : cleanUpd.ToUpperInvariant();
                if (tot <= 0)
                {
                    string noUpdMsg = (!isUpdAll && matchedTargets <= 0)
                        ? string.Format("<b>Pembaruan</b> · <code>{0}</code>\nTidak ada PC Klien yang cocok.", EscapeTelegramHtml(scopeLbl))
                        : string.Format("<b>Pembaruan</b> · <code>{0}</code>\nSemua PC sudah di versi <code>{1}</code>.", EscapeTelegramHtml(scopeLbl), EscapeTelegramHtml(BuildVersion.Short));
                    SendTelegramHtmlSimple(token, replyTarget,
                        noUpdMsg,
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                }
                else
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Pembaruan {0}</b> · <code>{1}</code>\nDikirim ke <b>{2} Online</b>{3}.",
                            EscapeTelegramHtml(BuildVersion.Short),
                            EscapeTelegramHtml(scopeLbl),
                            onC,
                            offC > 0 ? string.Format(" · <b>{0}</b> antre Offline", offC) : ""),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    stateChanged = true;
                }
                return true;
            }

            // 3b) Wake-on-LAN (/wake [ID_PC|GRUP], /hidupkan, /wol)
            if (verb == "/wake" || verb == "/hidupkan" || verb == "/wol")
            {
                string targetFilter = parts.Length >= 2 ? parts[1].Trim() : string.Empty;
                string cleanWake; bool isWakeAll, isWakeExactDev, isWakeGroup;
                ResolveTelegramTargetScope(hub, targetFilter, out cleanWake, out isWakeAll, out isWakeExactDev, out isWakeGroup);
                if (!string.IsNullOrWhiteSpace(targetFilter) && string.IsNullOrEmpty(cleanWake))
                {
                    SendTelegramHtmlSimple(token, replyTarget, "Target Wake-on-LAN tidak valid. Gunakan <code>/wake</code>, <code>/wake GRUP</code>, atau <code>/wake ID_PC</code>.", null);
                    return true;
                }
                if (!isWakeAll)
                {
                    if (!isWakeGroup && !isWakeExactDev && ReplyIfAmbiguousHubTarget(hub, targetFilter, token, replyTarget, true)) return true;
                    if (isWakeExactDev || !isWakeGroup)
                    {
                        FleetNodeRecord single = isWakeExactDev ? hub.FindNodeByExactDeviceId(cleanWake) : hub.FindNodeByTarget(targetFilter);
                        if (single != null && single.IsCoordinatorSelf)
                        {
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("<b>Wake-on-LAN</b>\nPC Server (<code>{0}</code>) sudah menyala. Wake-on-LAN hanya untuk PC Klien yang mati.", EscapeTelegramHtml(single.DeviceId)),
                                WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                            return true;
                        }
                        if (single != null && single.Status == "Approved")
                        {
                            string wMsg;
                            bool wOk = SendWakeOnLanToSingleFromDesktop(single.DeviceId, out wMsg);
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("<b>{0}</b>\n{1}", wOk ? "Wake-on-LAN Dikirim" : "Wake-on-LAN Gagal", EscapeTelegramHtml(wMsg)),
                                WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + single.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                            if (wOk) stateChanged = true;
                            return true;
                        }
                        // V12-H6: Never fall through to colliding Alias/MachineName when target is an exact Pending/Revoked DeviceId
                        if (isWakeExactDev)
                        {
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("<b>Wake-on-LAN</b>\nPC <code>{0}</code> belum disetujui atau sudah dicabut.", EscapeTelegramHtml(cleanWake.ToUpperInvariant())),
                                WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                            return true;
                        }
                    }
                }
                int skipNoMac, skipOn;
                int sentWol = isWakeGroup
                    ? SendWakeOnLanGroupOnlyInternal(cleanWake, out skipNoMac, out skipOn)
                    : SendWakeOnLanBulkCore(isWakeAll ? string.Empty : cleanWake, null, false, out skipNoMac, out skipOn);
                string scopeLbl = isWakeAll ? "Semua PC Klien" : cleanWake.ToUpperInvariant();
                string summary = sentWol > 0
                    ? string.Format("<b>Wake-on-LAN</b> · <code>{0}</code>\nDikirim ke <b>{1} PC Offline</b>{2}.",
                        EscapeTelegramHtml(scopeLbl), sentWol,
                        skipNoMac > 0 ? string.Format(" ({0} tanpa MAC)", skipNoMac) : "")
                    : string.Format("<b>Wake-on-LAN</b> · <code>{0}</code>\nTidak ada PC Offline dengan MAC terdaftar{1}.",
                        EscapeTelegramHtml(scopeLbl),
                        skipOn > 0 ? string.Format(" ({0} Online)", skipOn) : "");
                SendTelegramHtmlSimple(token, replyTarget, summary,
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                if (sentWol > 0) stateChanged = true;
                return true;
            }

            // 4) Screen Broadcast (/pesan <teks> or /pesan @GRUP <teks> or /pesan ID: <teks>)
            if (verb == "/pesan" || verb == "/msg" || verb == "/alert" || verb == "/siaran")
            {
                string rest = trimmed.Length > parts[0].Length ? trimmed.Substring(parts[0].Length).Trim() : string.Empty;
                if (string.IsNullOrEmpty(rest))
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        "Format: <code>/pesan TEKS</code>, <code>/pesan @GRUP TEKS</code>, atau <code>/pesan ID_PC: TEKS</code>.",
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    return true;
                }
                if (rest.IndexOfAny(new char[] { ' ', '\t', '\r', '\n' }) < 0 &&
                    (rest.StartsWith("@", StringComparison.Ordinal) || rest.EndsWith(":", StringComparison.Ordinal)))
                {
                    SendTelegramHtmlSimple(token, replyTarget, "Pesan siaran kosong. Gunakan <code>/pesan @GRUP teks</code> atau <code>/pesan teks</code>.", null);
                    return true;
                }
                string targetFilter = string.Empty;
                string msgText = rest;
                int spIdx = rest.IndexOfAny(new char[] { ' ', '\t', '\r', '\n' });
                if (spIdx > 0)
                {
                    string firstTok = rest.Substring(0, spIdx).Trim();
                    string after = rest.Substring(spIdx).Trim();
                    if ((firstTok.StartsWith("@", StringComparison.Ordinal) || firstTok.EndsWith(":", StringComparison.Ordinal)) && !string.IsNullOrEmpty(after))
                    {
                        string parsedT = firstTok.TrimStart('@').TrimEnd(':');
                        if (string.IsNullOrEmpty(parsedT))
                        {
                            SendTelegramHtmlSimple(token, replyTarget, "Target siaran tidak valid. Gunakan <code>/pesan @GRUP teks</code> atau <code>/pesan teks</code>.", null);
                            return true;
                        }
                        targetFilter = parsedT;
                        msgText = after;
                    }
                }
                string cleanMsgT; bool isMsgAll, isMsgExactDev, isMsgGroup;
                ResolveTelegramTargetScope(hub, targetFilter, out cleanMsgT, out isMsgAll, out isMsgExactDev, out isMsgGroup);
                if (!isMsgAll && !isMsgGroup && !isMsgExactDev && ReplyIfAmbiguousHubTarget(hub, targetFilter, token, replyTarget, true)) return true;
                int onC, offC;
                bool incSelf;
                List<FleetNodeRecord> matched;
                int total = hub.QueueCommandToTargets(targetFilter, "SCREEN_MSG", msgText, "", replyTarget, false, isMsgGroup, isMsgExactDev, out onC, out offC, out incSelf, out matched);
                string scopeLbl = isMsgAll ? "Semua PC" : cleanMsgT.ToUpperInvariant();
                if (total <= 0 && !incSelf)
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("<b>Siaran Layar</b> · Target: <code>{0}</code>\nTidak ada PC Online yang cocok atau PC belum disetujui.", EscapeTelegramHtml(scopeLbl)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    return true;
                }
                if (incSelf) ExecuteLocalHubCommandImmediate(token, replyTarget, "SCREEN_MSG", msgText);
                string echoMsg = msgText.Length > 300 ? (msgText.Substring(0, 300) + "...") : msgText;
                SendTelegramHtmlSimple(token, replyTarget,
                    string.Format("<b>Pesan Terkirim</b> · <code>{0}</code> (<b>{1} Online</b>{2})\n<i>\"{3}\"</i>",
                        EscapeTelegramHtml(scopeLbl), onC, offC > 0 ? string.Format(" ({0} Offline)", offC) : "", EscapeTelegramHtml(echoMsg)),
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                stateChanged = true;
                return true;
            }

            // 5) Fleet mode commands (/ketat, /kantor, /print, /unlock[N], /buka, /screen, /cam, /lockws)
            string hubCmd = string.Empty;
            string cmdArg1 = string.Empty;
            string cmdTitle = string.Empty;
            int targetIdx = 1;
            if (verb == "/lock" || verb == "/ketat") { hubCmd = "LOCK_FULL"; cmdTitle = "Mode Ketat"; }
            else if (verb == "/kantor" || verb == "/ujian" || verb == "/safe") { hubCmd = "LOCK_SAFE"; cmdTitle = "Mode Kantor / Ujian"; }
            else if (verb == "/print" || verb == "/readonly" || verb == "/bacasaja") { hubCmd = "LOCK_RO"; cmdTitle = "Mode Tempat Print"; }
            else if (verb == "/buka" || verb == "/unlockall" || verb == "/open") { hubCmd = "UNLOCK_ALL"; cmdTitle = "Buka Semua USB"; }
            else if (verb == "/screen" || verb == "/foto" || verb == "/ss") { hubCmd = "SCREENSHOT"; cmdTitle = "Foto Layar"; }
            else if (verb == "/cam" || verb == "/webcam" || verb == "/kamera") { hubCmd = "WEBCAM"; cmdTitle = "Foto Webcam"; }
            else if (verb == "/lockws" || verb == "/kuncilayar" || verb == "/winl") { hubCmd = "LOCK_WS"; cmdTitle = "Kunci Layar (Win+L)"; }
            else if (verb == "/shutdown" || verb == "/matikan") { hubCmd = "SHUTDOWN_PC"; cmdArg1 = "30"; cmdTitle = "Matikan PC Klien (30 dtk)"; }
            else if (verb == "/restart" || verb == "/reboot") { hubCmd = "RESTART_PC"; cmdArg1 = "30"; cmdTitle = "Restart PC Klien (30 dtk)"; }
            else if (verb == "/bataldaya" || verb == "/cancelshutdown") { hubCmd = "CANCEL_POWER"; cmdTitle = "Batalkan Shutdown/Restart"; }
            else if (verb == "/unlock")
            {
                int m = 15;
                int parsedM;
                if (parts.Length >= 2 && int.TryParse(parts[1], out parsedM) && parsedM >= 1 && parsedM <= 240)
                {
                    m = parsedM;
                    targetIdx = 2;
                }
                else if (parts.Length >= 3 && int.TryParse(parts[2], out parsedM) && parsedM >= 1 && parsedM <= 240)
                {
                    // TG-L8: Also accept /unlock <TARGET> <MINS>
                    m = parsedM;
                    targetIdx = 1;
                }
                hubCmd = "TIMED_UNLOCK";
                cmdArg1 = m.ToString();
                cmdTitle = string.Format("Buka Sementara {0} Menit", m);
            }
            else if (verb.StartsWith("/unlock", StringComparison.Ordinal) && verb.Length > 7)
            {
                int suffixM;
                if (int.TryParse(verb.Substring(7), out suffixM) && suffixM >= 1 && suffixM <= 240)
                {
                    hubCmd = "TIMED_UNLOCK";
                    cmdArg1 = suffixM.ToString();
                    cmdTitle = string.Format("Buka Sementara {0} Menit", suffixM);
                }
            }

            if (!string.IsNullOrEmpty(hubCmd))
            {
                string targetFilter = parts.Length > targetIdx ? parts[targetIdx].Trim() : string.Empty;
                if ((hubCmd == "SCREENSHOT" || hubCmd == "WEBCAM") && string.IsNullOrEmpty(targetFilter))
                {
                    ExecuteLocalHubCommandImmediate(token, replyTarget, hubCmd, "");
                    return true;
                }
                // V10-H9 / V10-M6: Unified precedence (ALL > Exact DeviceId > Any Approved Group > Alias/MachineName)
                string cleanScope; bool isScopeAll, isScopeExactDev, isScopeGroup;
                ResolveTelegramTargetScope(hub, targetFilter, out cleanScope, out isScopeAll, out isScopeExactDev, out isScopeGroup);
                if (!isScopeAll && !isScopeGroup && !isScopeExactDev)
                {
                    if (ReplyIfAmbiguousHubTarget(hub, targetFilter, token, replyTarget, true)) return true;
                }

                int onC, offC;
                bool incSelf;
                List<FleetNodeRecord> matched;
                if (!string.IsNullOrWhiteSpace(targetFilter) && string.IsNullOrEmpty(cleanScope))
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        string.Format("Target tidak valid. Gunakan <code>{0} ID_PC</code> atau <code>{0} GRUP</code>.", EscapeTelegramHtml(verb)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    return true;
                }
                if (hubCmd == "SCREENSHOT" || hubCmd == "WEBCAM")
                {
                    if (string.IsNullOrEmpty(cleanScope))
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("Target tidak valid. Gunakan <code>{0} ID_PC</code> atau pilih PC di <code>/pc</code>.", EscapeTelegramHtml(verb)),
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                        return true;
                    }
                    if (!isScopeAll && !isScopeGroup)
                    {
                        FleetNodeRecord single = isScopeExactDev ? hub.FindNodeByExactDeviceId(cleanScope) : hub.FindNodeByTarget(targetFilter);
                        if (single != null)
                        {
                            bool isSelf;
                            FleetNodeRecord mNode;
                            if (hub.QueueCommandToExactDeviceId(single.DeviceId, hubCmd, "", "", replyTarget, out mNode, out isSelf))
                            {
                                if (isSelf) ExecuteLocalHubCommandImmediate(token, replyTarget, hubCmd, "");
                                else SendTelegramHtmlSimple(token, replyTarget,
                                    string.Format("<b>Meminta {0}</b> · <code>{1}</code> (<code>{2}</code>)...",
                                        EscapeTelegramHtml(cmdTitle), EscapeTelegramHtml(mNode.DisplayLabel), EscapeTelegramHtml(mNode.DeviceId)),
                                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + mNode.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                                return true;
                            }
                            // V11-H8 / V12-H6: Never fall through to colliding Alias/Group when an exact DeviceId is Offline, Pending, or Revoked!
                            if (isScopeExactDev)
                            {
                                string reasonTxt = single.Status != "Approved"
                                    ? "belum disetujui atau sudah dicabut."
                                    : "sedang <b>Offline</b> · foto layar/webcam hanya tersedia saat Online.";
                                SendTelegramHtmlSimple(token, replyTarget,
                                    string.Format("<code>{0}</code> (<code>{1}</code>) {2}",
                                        EscapeTelegramHtml(single.DisplayLabel), EscapeTelegramHtml(single.DeviceId), reasonTxt),
                                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🎛 Kontrol PC", "FD:" + single.DeviceId), MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                                return true;
                            }
                        }
                        else if (isScopeExactDev)
                        {
                            SendTelegramHtmlSimple(token, replyTarget,
                                string.Format("PC <code>{0}</code> tidak ditemukan.", EscapeTelegramHtml(cleanScope.ToUpperInvariant())),
                                WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                            return true;
                        }
                    }
                    List<FleetNodeRecord> allSnap = hub.ListNodesSnapshot();
                    List<FleetNodeRecord> grpHits = new List<FleetNodeRecord>();
                    for (int k = 0; k < allSnap.Count; k++)
                    {
                        if (allSnap[k].Status != "Approved") continue;
                        if (isScopeAll || (isScopeGroup && string.Equals(allSnap[k].GroupName, cleanScope, StringComparison.OrdinalIgnoreCase)))
                        {
                            grpHits.Add(allSnap[k]);
                        }
                    }
                    if (grpHits.Count > 5)
                    {
                        string scopeName = isScopeAll ? "Semua PC" : ("Grup " + cleanScope.ToUpperInvariant());
                        string btnMarkup = isScopeAll
                            ? WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) })
                            : WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("Buka Grup " + cleanScope.ToUpperInvariant(), "FP:G:" + NormalizePcGroupName(cleanScope) + ":1")) });
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("<code>{0}</code> berisi <b>{1} PC</b>. Pilih 1 PC lewat <code>{2} ID_PC</code> atau daftar <code>/pc</code> supaya tidak kena limit Telegram.",
                                EscapeTelegramHtml(scopeName), grpHits.Count, EscapeTelegramHtml(verb)),
                            btnMarkup);
                        return true;
                    }
                }

                string cmdArg2 = string.Empty;
                if (hubCmd == "SHUTDOWN_PC" || hubCmd == "RESTART_PC")
                {
                    if (string.IsNullOrWhiteSpace(cleanScope))
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("Format: <code>{0} &lt;ID_PC|GRUP|ALL&gt; [detik 0-300] [pesan]</code>", EscapeTelegramHtml(verb)),
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                        return true;
                    }
                    int delayVal = 30;
                    if (parts.Length > targetIdx + 1)
                    {
                        int msgStart = targetIdx + 1;
                        int customSec;
                        if (int.TryParse(parts[msgStart], out customSec))
                        {
                            if (customSec < 0 || customSec > 300)
                            {
                                SendTelegramHtmlSimple(token, replyTarget,
                                    "<b>Jeda Waktu Tidak Valid</b>\nMasukkan angka detik antara <code>0</code> sampai <code>300</code>.",
                                    null);
                                return true;
                            }
                            delayVal = customSec;
                            cmdArg1 = customSec.ToString();
                            cmdTitle = (hubCmd == "RESTART_PC" ? "Restart PC Klien" : "Matikan PC Klien") + (customSec <= 0 ? " (Segera)" : string.Format(" ({0} dtk)", customSec));
                            msgStart++;
                        }
                        if (parts.Length > msgStart)
                        {
                            cmdArg2 = NormalizePowerMessage(string.Join(" ", parts, msgStart, parts.Length - msgStart));
                        }
                    }

                    // V10-H9: Use unified isScopeGroup (any Approved node in group, online OR offline) so an all-offline group
                    // NEVER falls back to an unrelated online PC whose Alias/MachineName matches the group name!
                    List<FleetNodeRecord> snapPwr = hub.ListNodesSnapshot();
                    int onlineMatches = 0;
                    for (int pi = 0; pi < snapPwr.Count; pi++)
                    {
                        FleetNodeRecord r = snapPwr[pi];
                        if (r == null || r.Status != "Approved" || r.IsCoordinatorSelf || !r.IsOnline(nowUnix)) continue;
                        bool m = isScopeAll || (isScopeExactDev
                            ? string.Equals(r.DeviceId, cleanScope, StringComparison.OrdinalIgnoreCase)
                            : (isScopeGroup
                                ? string.Equals(r.GroupName, cleanScope, StringComparison.OrdinalIgnoreCase)
                                : (string.Equals(r.DeviceId, cleanScope, StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(r.GroupName, cleanScope, StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(r.Alias, cleanScope, StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(r.MachineName, cleanScope, StringComparison.OrdinalIgnoreCase))));
                        if (m) onlineMatches++;
                    }
                    if (onlineMatches == 0)
                    {
                        SendTelegramHtmlSimple(token, replyTarget,
                            string.Format("Tidak ada PC Klien <b>Online</b> yang cocok dengan target <code>{0}</code>.", EscapeTelegramHtml(targetFilter)),
                            WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                        return true;
                    }
                    if (isScopeAll || isScopeGroup || onlineMatches > 1)
                    {
                        string tok = FleetCrypto.GenerateNonce6();
                        lock (_tgCacheLock)
                        {
                            List<string> expPwr = new List<string>();
                            foreach (KeyValuePair<string, PendingTgPowerConfirm> kv in _pendingTgPowerConfirms)
                            {
                                if (kv.Value == null || kv.Value.ExpiresUtc <= DateTime.UtcNow) expPwr.Add(kv.Key);
                            }
                            for (int ei = 0; ei < expPwr.Count; ei++) _pendingTgPowerConfirms.Remove(expPwr[ei]);
                            if (_pendingTgPowerConfirms.Count >= 64) _pendingTgPowerConfirms.Clear();
                            _pendingTgPowerConfirms[tok] = new PendingTgPowerConfirm
                            {
                                Action = hubCmd,
                                Target = targetFilter,
                                IsGroupOnly = isScopeGroup && !isScopeAll,
                                DelaySecs = delayVal,
                                Message = cmdArg2,
                                ChatId = replyTarget,
                                ExpiresUtc = DateTime.UtcNow.AddSeconds(90)
                            };
                        }
                        string scopePwr = isScopeAll ? "Semua PC Klien" : cleanScope.ToUpperInvariant();
                        string msgLine = string.IsNullOrEmpty(cmdArg2) ? "" : ("\nPesan: <i>\"" + EscapeTelegramHtml(cmdArg2) + "\"</i>");
                        string askHtml = string.Format(
                            "<b>Konfirmasi {0}</b> · <code>{1}</code> (<b>{2} Online</b>){3}\nLanjutkan? (berlaku 90 detik)",
                            EscapeTelegramHtml(cmdTitle), EscapeTelegramHtml(scopePwr), onlineMatches, msgLine);
                        string askMarkup = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("Ya, Lanjutkan", "FPWR:" + tok + ":YES"), MakeInlineBtn("Batal", "FPWR:" + tok + ":NO"))
                        });
                        SendTelegramHtmlSimple(token, replyTarget, askHtml, askMarkup);
                        return true;
                    }
                }
                int total = hub.QueueCommandToTargets(targetFilter, hubCmd, cmdArg1, cmdArg2, replyTarget, false, isScopeGroup, isScopeExactDev, out onC, out offC, out incSelf, out matched);
                if (total == 0)
                {
                    SendTelegramHtmlSimple(token, replyTarget,
                        FleetHubServer.IsLiveOnlineOnlyCommand(hubCmd)
                            ? string.Format("Tidak ada PC <b>Online</b> yang cocok dengan target <code>{0}</code>.", EscapeTelegramHtml(targetFilter))
                            : string.Format("Tidak ada PC yang cocok dengan target <code>{0}</code>.", EscapeTelegramHtml(targetFilter)),
                        WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                    return true;
                }
                if (incSelf)
                {
                    ExecuteLocalHubCommandImmediate(token, replyTarget, hubCmd, cmdArg1);
                    hub.UpsertCoordinatorSelf(BuildSelfFleetRecord(LoadSecurityConfig()));
                }
                string scopeLbl = string.IsNullOrEmpty(targetFilter) ? "Semua PC" : targetFilter.ToUpperInvariant();
                SendTelegramHtmlSimple(token, replyTarget,
                    string.Format("<b>{0}</b> · <code>{1}</code>\nDiterapkan ke <b>{2} Online</b>{3}.",
                        EscapeTelegramHtml(cmdTitle),
                        EscapeTelegramHtml(scopeLbl),
                        onC,
                        offC > 0 ? string.Format(" · <b>{0}</b> antre Offline", offC) : ""),
                    WrapInlineRows(new List<string> { MakeInlineRow(MakeInlineBtn("🖥 Daftar PC", "FP:HOME:1")) }));
                stateChanged = true;
                return true;
            }

            return false;
        }

    }
}
