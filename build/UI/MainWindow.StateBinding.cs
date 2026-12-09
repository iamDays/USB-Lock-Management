// UI/MainWindow.StateBinding.cs - Live Dashboard State Binding & UI Synchronization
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
    internal sealed partial class MainWindow
    {
        // ====================================================================
        // STATE BINDING
        // ====================================================================

        private void SwitchTab(int index)
        {
            if (index == TabClients && _navCards[TabClients] != null && _navCards[TabClients].Visibility != Visibility.Visible)
            {
                index = TabStatus;
            }
            if (index == TabClientPolicy && _navCards[TabClientPolicy] != null && _navCards[TabClientPolicy].Visibility != Visibility.Visible)
            {
                index = TabControl;
            }
            if (index == TabTelegram && _navCards[TabTelegram] != null && _navCards[TabTelegram].Visibility != Visibility.Visible)
            {
                index = TabNetwork;
            }
            string[] titles = new string[] {
                "Kontrol Akses",
                "Perangkat Terhubung",
                "Penjadwalan Otomatis",
                "Pengaturan Sistem",
                "Daftar Klien",
                "Status & Port",
                "Log Aktivitas",
                "Jaringan LAN",
                "Bot Telegram",
                "PIN & Akses",
                "Tentang",
                "Kebijakan Klien"
            };
            string[] subtitles = new string[] {
                "Atur mode kunci cepat, saklar perangkat USB, dan buka sementara untuk PC ini.",
                "Pantau perangkat USB aktif serta kelola daftar izin (Whitelist) atau blokir (Blacklist).",
                "Atur jadwal USB, daya, dan pesan layar untuk PC ini.",
                "Atur pemasangan sistem, layanan proteksi, dan kunci alat Windows untuk PC ini.",
                "Pantau semua PC Klien di jaringan LAN. Klik kanan baris PC untuk kontrol USB, layar, pesan, atau daya.",
                "Ringkasan status proteksi USB, kondisi driver Windows, dan port yang terpantau.",
                "Riwayat aktivitas kunci USB, audit salin file flashdisk, dan karantina file berbahaya.",
                "Atur peran PC (Mandiri, Server LAN, atau Klien), alamat server, dan kunci keamanan LAN.",
                "Hubungkan bot Telegram untuk notifikasi pelanggaran dan kendali jarak jauh.",
                "Kelola PIN pengaman, perangkat kunci admin, serta ekspor atau impor cadangan pengaturan.",
                "Informasi versi, fitur utama, lisensi MIT, dan kontak pengembang.",
                "Atur kebijakan untuk semua PC klien atau khusus per grup."
            };
            _activeTabIndex = index;
            _pageTitleText.Text = titles[index];
            if (_pageSubtitleText != null && index >= 0 && index < subtitles.Length)
            {
                _pageSubtitleText.Text = subtitles[index];
            }

            for (int i = 0; i < _pages.Length; i++)
            {
                bool active = (i == index);
                _pages[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;
                _navCards[i].Background = active ? UiTheme.BgCard : Brushes.Transparent;
                _navCards[i].BorderBrush = active ? UiTheme.BorderCard : Brushes.Transparent;
                if (_navActiveBars[i] != null) _navActiveBars[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;
                _navIconPaths[i].Stroke = active ? UiTheme.TextWhite : UiTheme.TextDim;
                _navLabels[i].Foreground = active ? UiTheme.TextWhite : UiTheme.TextMuted;
                _navLabels[i].FontWeight = active ? FontWeights.SemiBold : FontWeights.Medium;
            }
            if (_pages[index] != null)
            {
                _pages[index].InvalidateMeasure();
                ScrollViewer activeSv = _pages[index] as ScrollViewer;
                if (activeSv != null && activeSv.Content is UIElement)
                {
                    ((UIElement)activeSv.Content).InvalidateMeasure();
                }
            }
            if (index == TabClients)
            {
                RefreshFleetClientsList();
                if (!_isSelfTest) RefreshFleetClientsFromLiveHub();
            }
            if (index == TabPin)
            {
                UpdateServerTempPinLive(true);
            }
        }

        private void UpdateServerTempPinLive(bool forceReloadPin)
        {
            if (_currentState == null || _rowServerTempPin == null || _txtServerTempPin == null) return;
            if (!_currentState.PinEnabled || IsClientRoleActive()) return;
            if (_rowServerTempPin.Visibility != Visibility.Visible) return;

            int remSecs;
            int slot = UsbEngine.GetServerTempPinSlotAndRemainingSeconds(DateTime.UtcNow, out remSecs);
            if (!_isSelfTest && _engine != null && (forceReloadPin || slot != _lastShownTempPinSlot))
            {
                try
                {
                    string freshPin = _engine.GetCurrentServerTempPin();
                    if (!string.IsNullOrEmpty(freshPin))
                    {
                        _currentState.ServerTempPin = freshPin;
                        _txtServerTempPin.Text = freshPin;
                    }
                    _lastShownTempPinSlot = slot;
                }
                catch { }
            }
            if (_txtServerTempPinHint != null)
            {
                _txtServerTempPinHint.Text = string.Format("Sisa {0:00}:{1:00}", remSecs / 60, remSecs % 60);
            }
        }

        private static void StyleSegmentBtn(Button btn, bool active, string activeStyle)
        {
            if (!active)
            {
                btn.Background = Brushes.Transparent;
                btn.Foreground = UiTheme.TextMuted;
                btn.BorderBrush = Brushes.Transparent;
                return;
            }
            if (activeStyle == "Red")
            {
                btn.Background = UiTheme.RedBg;
                btn.Foreground = UiTheme.RedFg;
                btn.BorderBrush = UiTheme.RedBd;
            }
            else if (activeStyle == "Amber")
            {
                btn.Background = UiTheme.AmberBg;
                btn.Foreground = UiTheme.AmberFg;
                btn.BorderBrush = UiTheme.AmberBd;
            }
            else if (activeStyle == "Green")
            {
                btn.Background = UiTheme.GreenBg;
                btn.Foreground = UiTheme.GreenFg;
                btn.BorderBrush = UiTheme.GreenBd;
            }
            else if (activeStyle == "Neutral")
            {
                btn.Background = UiTheme.BgNeutralOff;
                btn.Foreground = UiTheme.TextBody;
                btn.BorderBrush = UiTheme.BorderCard;
            }
            else
            {
                // Calm elevated monochrome pill for standard Active/Selected switches (zero neon glare)
                btn.Background = UiTheme.BgNeutralOn;
                btn.Foreground = UiTheme.TextWhite;
                btn.BorderBrush = UiTheme.BorderStrong;
            }
        }

        private static void StylePresetCard(Border card, Button btn, bool isActive)
        {
            card.BorderBrush = isActive ? UiTheme.BorderStrong : UiTheme.BorderCard;
            card.Background = isActive ? UiTheme.BgCardHover : UiTheme.BgCard;
            btn.Background = isActive ? UiTheme.PrimaryBg : UiTheme.BtnSecBg;
            btn.BorderBrush = isActive ? UiTheme.PrimaryBd : UiTheme.BtnSecBd;
            btn.Foreground = isActive ? UiTheme.PrimaryFg : UiTheme.BtnSecFg;
            btn.Content = isActive ? "✓  Sedang Aktif" : "Aktifkan";
        }

        private void RefreshNotifySegment()
        {
            StyleSegmentBtn(_btnNotifyOff, !_notifyEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnNotifyOn,   _notifyEnabledDraft, "Blue");
            if (_btnRoleStandalone != null && _btnRoleCoordinator != null && _btnRoleAgent != null)
            {
                StyleSegmentBtn(_btnRoleStandalone,  _fleetRoleDraft == "Standalone",  "Blue");
                StyleSegmentBtn(_btnRoleCoordinator, _fleetRoleDraft == "Coordinator", "Blue");
                StyleSegmentBtn(_btnRoleAgent,       _fleetRoleDraft == "Agent",       "Blue");
            }
            if (_btnShotOff != null && _btnShotOn != null)
            {
                StyleSegmentBtn(_btnShotOff, !_shotOnViolationDraft, "Neutral");
                StyleSegmentBtn(_btnShotOn,   _shotOnViolationDraft, "Blue");
            }
            if (_btnCamOff != null && _btnCamOn != null)
            {
                StyleSegmentBtn(_btnCamOff, !_webcamOnViolationDraft, "Neutral");
                StyleSegmentBtn(_btnCamOn,   _webcamOnViolationDraft, "Blue");
            }
            if (_btnBootOff != null && _btnBootOn != null)
            {
                StyleSegmentBtn(_btnBootOff, !_bootNotifyDraft, "Neutral");
                StyleSegmentBtn(_btnBootOn,   _bootNotifyDraft, "Blue");
            }
            if (_btnTgBotOff != null && _btnTgBotOn != null)
            {
                StyleSegmentBtn(_btnTgBotOff, !_tgRemoteDraft, "Neutral");
                StyleSegmentBtn(_btnTgBotOn,   _tgRemoteDraft, "Blue");
            }
            if (_btnOfflineAlertOff != null && _btnOfflineAlertOn != null)
            {
                StyleSegmentBtn(_btnOfflineAlertOff, !_offlineAlertDraft, "Neutral");
                StyleSegmentBtn(_btnOfflineAlertOn,   _offlineAlertDraft, "Blue");
            }

            bool isAgent = (_fleetRoleDraft == "Agent");
            bool isCoord = (_fleetRoleDraft == "Coordinator");
            bool isStand = !isAgent && !isCoord;

            string savedRole = (_currentState != null && !string.IsNullOrEmpty(_currentState.FleetRole))
                ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole)
                : _fleetRoleDraft;
            bool savedIsAgent = (savedRole == "Agent");
            bool savedIsCoord = (savedRole == "Coordinator");

            // Sidebar visibility follows SAVED role: SERVER LAN (Daftar Klien & Kebijakan Klien) at top only on Server, Bot Telegram hidden on Klien
            if (_navServerSection != null)
            {
                _navServerSection.Visibility = savedIsCoord ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_hdrProtSection != null)
            {
                _hdrProtSection.Text = savedIsCoord ? "PC SERVER (LOKAL)" : "PROTEKSI";
                _hdrProtSection.Margin = savedIsCoord ? new Thickness(11, 13, 10, 5) : new Thickness(11, 2, 10, 5);
            }
            if (_navCards != null && _navCards.Length > TabClients && _navCards[TabClients] != null)
            {
                _navCards[TabClients].Visibility = savedIsCoord ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_navCards != null && _navCards.Length > TabClientPolicy && _navCards[TabClientPolicy] != null)
            {
                _navCards[TabClientPolicy].Visibility = savedIsCoord ? Visibility.Visible : Visibility.Collapsed;
            }
            if (!savedIsCoord && _pages != null && _pages.Length > TabClients && _pages[TabClients] != null && _pages[TabClients].Visibility == Visibility.Visible)
            {
                SwitchTab(TabControl);
            }
            if (!savedIsCoord && _pages != null && _pages.Length > TabClientPolicy && _pages[TabClientPolicy] != null && _pages[TabClientPolicy].Visibility == Visibility.Visible)
            {
                SwitchTab(TabControl);
            }
            if (_navCards != null && _navCards.Length > TabTelegram && _navCards[TabTelegram] != null)
            {
                _navCards[TabTelegram].Visibility = savedIsAgent ? Visibility.Collapsed : Visibility.Visible;
            }
            if (savedIsAgent && _pages != null && _pages.Length > TabTelegram && _pages[TabTelegram] != null && _pages[TabTelegram].Visibility == Visibility.Visible)
            {
                SwitchTab(TabNetwork);
            }

            // TG-H4: Keep Webhook URL visible in both Mandiri & Mode Server so Admin can inspect, edit, or clear it
            if (_rowWebhook != null) { _rowWebhook.Visibility = savedIsAgent ? Visibility.Collapsed : Visibility.Visible; _rowWebhook.InvalidateMeasure(); }
            if (_rowOfflineAlert != null) { _rowOfflineAlert.Visibility = savedIsCoord ? Visibility.Visible : Visibility.Collapsed; _rowOfflineAlert.InvalidateMeasure(); }
            if (_gridTgCmdServer != null) _gridTgCmdServer.Visibility = savedIsCoord ? Visibility.Visible : Visibility.Collapsed;
            if (_gridTgCmdStandalone != null) _gridTgCmdStandalone.Visibility = savedIsCoord ? Visibility.Collapsed : Visibility.Visible;
            if (_currentState != null) RefreshBotStatusBadge(_currentState);
            if (_txtTgCmdSubtitle != null)
            {
                _txtTgCmdSubtitle.Text = savedIsCoord
                    ? "Mode Server · klik perintah untuk salin"
                    : "Mode Mandiri · klik perintah untuk salin";
            }
            if (_txtTgFooterRoleHint != null)
            {
                string draftTok = GetDraftBotToken();
                string draftChat = _txtTgChatId != null ? (_txtTgChatId.Text ?? string.Empty).Trim() : string.Empty;
                string draftAdmins = _txtTgAdminIds != null ? UsbEngine.NormalizeTelegramAdminIds(_txtTgAdminIds.Text) : string.Empty;
                bool missingChat = (_notifyEnabledDraft || _tgRemoteDraft) && draftTok.Length > 0 && draftChat.Length == 0 && draftAdmins.Length == 0;
                _txtTgFooterRoleHint.Visibility = missingChat ? Visibility.Visible : Visibility.Collapsed;
                if (missingChat)
                {
                    _txtTgFooterRoleHint.Text = "Lengkapi Chat ID atau ID Admin Bot untuk mengaktifkan bot";
                }
            }

            // Tab 6 (Jaringan LAN)
            if (_cardFleetCoord != null) _cardFleetCoord.Visibility = isCoord ? Visibility.Visible : Visibility.Collapsed;
            if (_cardFleetAgent != null) _cardFleetAgent.Visibility = isAgent ? Visibility.Visible : Visibility.Collapsed;
            if (_cardFleetStandalone != null) _cardFleetStandalone.Visibility = isStand ? Visibility.Visible : Visibility.Collapsed;
            if (_btnExportAgentCfg != null) _btnExportAgentCfg.Visibility = isCoord ? Visibility.Visible : Visibility.Collapsed;
            if (_btnRequestEnrollAgent != null) _btnRequestEnrollAgent.Visibility = isAgent ? Visibility.Visible : Visibility.Collapsed;
            if (_btnRequestEnrollStand != null)
            {
                bool needStandEnroll = isStand && _currentState != null && _currentState.EnrollmentStatus != "Approved" && !string.IsNullOrEmpty(_currentState.TelegramBotToken);
                _btnRequestEnrollStand.Visibility = needStandEnroll ? Visibility.Visible : Visibility.Collapsed;
            }

            // Clear draft-vs-active role or unsaved text cue on Jaringan LAN action buttons
            bool roleChanged = !string.Equals(_fleetRoleDraft, savedRole, StringComparison.OrdinalIgnoreCase);
            bool netPending = roleChanged || _netTextDirtyByUser;
            string netCue = roleChanged ? "Perubahan peran belum diterapkan" : "Perubahan belum disimpan";
            if (_txtRolePendingCoord != null) { _txtRolePendingCoord.Text = netCue; _txtRolePendingCoord.Visibility = (isCoord && netPending) ? Visibility.Visible : Visibility.Collapsed; }
            if (_txtRolePendingAgent != null) { _txtRolePendingAgent.Text = netCue; _txtRolePendingAgent.Visibility = (isAgent && netPending) ? Visibility.Visible : Visibility.Collapsed; }
            if (_txtRolePendingStand != null) { _txtRolePendingStand.Text = netCue; _txtRolePendingStand.Visibility = (isStand && netPending) ? Visibility.Visible : Visibility.Collapsed; }
            if (_btnSaveCoord != null)
            {
                _btnSaveCoord.Content = (isCoord && roleChanged) ? "Aktifkan Mode Server" : "Simpan";
                _btnSaveCoord.Width = (isCoord && roleChanged) ? 162 : 120;
            }
            if (_btnSaveAgent != null)
            {
                _btnSaveAgent.Content = (isAgent && roleChanged) ? "Aktifkan Mode Klien" : "Simpan";
                _btnSaveAgent.Width = (isAgent && roleChanged) ? 156 : 120;
            }
            if (_btnSaveStand != null)
            {
                _btnSaveStand.Content = (isStand && roleChanged) ? "Pindah ke Mandiri" : "Simpan";
                _btnSaveStand.Width = (isStand && roleChanged) ? 148 : 120;
            }
            if (_btnExportAgentCfg != null)
            {
                _btnExportAgentCfg.IsEnabled = savedIsCoord;
            }
        }

        private void BindDashboardState(DashboardState s)
        {
            Interlocked.Increment(ref _fleetRefreshGen);
            _currentState = s;

            bool agentEnrolledOrSynced = string.Equals(s.EnrollmentStatus, "Approved", StringComparison.OrdinalIgnoreCase) ||
                                         !string.IsNullOrEmpty(s.HubPolicyHash);
            if (!_isSelfTest && !_isClosingOrDisposed && _engine != null && _engine.IsAgentWithoutPin() &&
                agentEnrolledOrSynced)
            {
                // V9-H14: Always engage _securityLocked & close owned dialogs via RequestSecurityHide (even if OwnedWindows or Win32 file picker is open)
                RequestSecurityHide();
            }
            if (IsClientRoleActive())
            {
                _globalMkActivatingDraft = false;
                _localPinActivatingDraft = false;
                CancelLocalAutomationPendingAutoSaves();
                if (_txtPinMatchHint != null)
                {
                    _txtPinMatchHint.Text = string.Empty;
                    _txtPinMatchHint.Visibility = Visibility.Collapsed;
                }
            }

            if (s.TimedUnlockActive)
            {
                TimeSpan rem = s.TimedUnlockUntilUtc - DateTime.UtcNow;
                int mins = Math.Max(0, (int)rem.TotalMinutes);
                int secs = Math.Max(0, rem.Seconds);
                _headerModeText.Text = string.Format("Buka Sementara {0:00}:{1:00}", mins, secs);
                _headerModeBadge.Background = UiTheme.BgCardAlt;
                _headerModeBadge.BorderBrush = UiTheme.BorderCard;
                _headerModeDot.Fill = UiTheme.AmberFg;
                _headerModeText.Foreground = UiTheme.TextBody;
            }
            else if (s.MasterKeyUnlockActive)
            {
                _headerModeText.Text = "Terbuka (USB Admin)";
                _headerModeBadge.Background = UiTheme.BgCardAlt;
                _headerModeBadge.BorderBrush = UiTheme.BorderCard;
                _headerModeDot.Fill = UiTheme.GreenFg;
                _headerModeText.Foreground = UiTheme.TextBody;
            }
            else if (s.LiveMode == "Open")
            {
                _headerModeText.Text = "Terbuka";
                _headerModeBadge.Background = UiTheme.BgCardAlt;
                _headerModeBadge.BorderBrush = UiTheme.BorderCard;
                _headerModeDot.Fill = UiTheme.GreenFg;
                _headerModeText.Foreground = UiTheme.TextBody;
            }
            else if (s.LiveMode == "ReadOnly")
            {
                _headerModeText.Text = "Tempat Print (Baca Saja)";
                _headerModeBadge.Background = UiTheme.BgCardAlt;
                _headerModeBadge.BorderBrush = UiTheme.BorderCard;
                _headerModeDot.Fill = UiTheme.AmberFg;
                _headerModeText.Foreground = UiTheme.TextBody;
            }
            else
            {
                _headerModeText.Text = s.LiveMode == "Full" ? "Mode Ketat" : (s.LiveMode == "Safe" ? "Mode Kantor / Ujian" : "Manual");
                _headerModeBadge.Background = UiTheme.BgCardAlt;
                _headerModeBadge.BorderBrush = UiTheme.BorderCard;
                _headerModeDot.Fill = UiTheme.RedFg;
                _headerModeText.Foreground = UiTheme.TextBody;
            }


            string trayModeCode = (s.TimedUnlockActive || s.MasterKeyUnlockActive) ? "Timed" : s.LiveMode;
            if (_tray != null) _tray.UpdateStatusText(_headerModeText.Text, trayModeCode);

            // Tab 0: Presets & 6 Modules
            StylePresetCard(_cardPreFull,  _btnPresetFull,  s.LiveMode == "Full");
            StylePresetCard(_cardPreSafe,  _btnPresetSafe,  s.LiveMode == "Safe");
            StylePresetCard(_cardPrePrint, _btnPresetPrint, s.LiveMode == "ReadOnly");

            StyleSegmentBtn(_btnStOpen, s.StorageState == "Open",     "Green");
            StyleSegmentBtn(_btnStRo,   s.StorageState == "ReadOnly", "Amber");
            StyleSegmentBtn(_btnStLock, s.StorageState == "Locked",   "Red");

            StyleSegmentBtn(_btnMtpOpen, s.MtpState == "Open",   "Green");
            StyleSegmentBtn(_btnMtpLock, s.MtpState == "Locked", "Red");

            StyleSegmentBtn(_btnTetOpen, s.TetherState == "Open",   "Green");
            StyleSegmentBtn(_btnTetLock, s.TetherState == "Locked", "Red");

            StyleSegmentBtn(_btnWifiOpen, s.WifiBtState == "Open",   "Green");
            StyleSegmentBtn(_btnWifiLock, s.WifiBtState == "Locked", "Red");

            StyleSegmentBtn(_btnCdOpen, s.CdRomState == "Open",   "Green");
            StyleSegmentBtn(_btnCdLock, s.CdRomState == "Locked", "Red");

            StyleSegmentBtn(_btnPortOpen, s.PortNewState == "Open",   "Green");
            StyleSegmentBtn(_btnPortLock, s.PortNewState == "Locked", "Red");

            // Tab 1 (Perangkat Terhubung) & Tab 9 (Perangkat Kunci Admin Terpadu)
            List<MasterKeyItem> localMks = GetEffectiveLocalMasterKeys(s);
            bool localMkOn = s.MasterKeyEnabled && localMks.Count > 0;
            if (localMkOn) _globalMkActivatingDraft = false;
            bool mkVisualOn = localMkOn || _globalMkActivatingDraft;
            if (_btnLocalMkOff != null && _btnLocalMkOn != null)
            {
                StyleSegmentBtn(_btnLocalMkOff, !mkVisualOn, "Neutral");
                StyleSegmentBtn(_btnLocalMkOn,   mkVisualOn, "Blue");
            }
            if (_pnlGlobalMkBody != null)
            {
                bool showMkBody = !IsClientRoleActive() && (localMkOn || localMks.Count > 0 || _globalMkActivatingDraft);
                _pnlGlobalMkBody.Visibility = showMkBody ? Visibility.Visible : Visibility.Collapsed;
                _pnlGlobalMkBody.Opacity = (mkVisualOn || localMks.Count == 0) ? 1.0 : 0.65;
            }

            string localDevSig = BuildLocalDevListsSignature(s, localMks, localMkOn, IsClientRoleActive());
            if (!IsDevContextMenuOpen && !string.Equals(localDevSig, _lastLocalDevListSig, StringComparison.Ordinal))
            {
                ScrollViewer svC = FindVisualScrollViewer(_lstConnectedWl);
                double offC = svC != null ? svC.VerticalOffset : 0;
                ScrollViewer svW = FindVisualScrollViewer(_lstWhitelist);
                double offW = svW != null ? svW.VerticalOffset : 0;
                ScrollViewer svB = _lstBlacklist != null ? FindVisualScrollViewer(_lstBlacklist) : null;
                double offB = svB != null ? svB.VerticalOffset : 0;
                ScrollViewer svM = _lstGlobalMkCandidates != null ? FindVisualScrollViewer(_lstGlobalMkCandidates) : null;
                double offM = svM != null ? svM.VerticalOffset : 0;

                ListBoxItem prevConnSel = _lstConnectedWl.SelectedItem as ListBoxItem;
                ConnectedUsbItem prevConnObj = prevConnSel != null ? (prevConnSel.Tag as ConnectedUsbItem) : null;
                string prevConnKey = prevConnObj != null ? prevConnObj.InstanceId : string.Empty;
                _lstConnectedWl.Items.Clear();
                ListBoxItem restoreConnSel = null;
                foreach (ConnectedUsbItem ci in s.Connected)
                {
                    ListBoxItem ciLbi = MakeConnectedListItem(ci);
                    _lstConnectedWl.Items.Add(ciLbi);
                    if (!string.IsNullOrEmpty(prevConnKey) && string.Equals(ci.InstanceId, prevConnKey, StringComparison.OrdinalIgnoreCase)) restoreConnSel = ciLbi;
                }
                if (restoreConnSel != null) _lstConnectedWl.SelectedItem = restoreConnSel;

                ListBoxItem prevWlSel = _lstWhitelist.SelectedItem as ListBoxItem;
                WhitelistItem prevWlObj = prevWlSel != null ? (prevWlSel.Tag as WhitelistItem) : null;
                string prevWlKey = prevWlObj != null ? prevWlObj.InstanceId : string.Empty;
                _lstWhitelist.Items.Clear();
                ListBoxItem restoreWlSel = null;
                foreach (WhitelistItem wi in s.Whitelist)
                {
                    ListBoxItem wiLbi = MakeWhitelistListItem(wi, false);
                    _lstWhitelist.Items.Add(wiLbi);
                    if (!string.IsNullOrEmpty(prevWlKey) && string.Equals(wi.InstanceId, prevWlKey, StringComparison.OrdinalIgnoreCase)) restoreWlSel = wiLbi;
                }
                if (restoreWlSel != null) _lstWhitelist.SelectedItem = restoreWlSel;

                if (_lstBlacklist != null)
                {
                    ListBoxItem prevBlSel = _lstBlacklist.SelectedItem as ListBoxItem;
                    BlacklistItem prevBlObj = prevBlSel != null ? (prevBlSel.Tag as BlacklistItem) : null;
                    string prevBlKey = prevBlObj != null ? (!string.IsNullOrEmpty(prevBlObj.InstanceId) ? prevBlObj.InstanceId : prevBlObj.HardwareId) : string.Empty;
                    _lstBlacklist.Items.Clear();
                    ListBoxItem restoreBlSel = null;
                    foreach (BlacklistItem bi in s.Blacklist)
                    {
                        ListBoxItem biLbi = MakeBlacklistListItem(bi, false);
                        _lstBlacklist.Items.Add(biLbi);
                        string biKey = !string.IsNullOrEmpty(bi.InstanceId) ? bi.InstanceId : bi.HardwareId;
                        if (!string.IsNullOrEmpty(prevBlKey) && string.Equals(biKey, prevBlKey, StringComparison.OrdinalIgnoreCase)) restoreBlSel = biLbi;
                    }
                    if (restoreBlSel != null) _lstBlacklist.SelectedItem = restoreBlSel;
                }
                if (_lstGlobalMkCandidates != null)
                {
                    _lstGlobalMkCandidates.Items.Clear();
                    List<ConnectedUsbItem> mkCands = new List<ConnectedUsbItem>();
                    HashSet<int> matchedKeyIdx = new HashSet<int>();
                    foreach (ConnectedUsbItem ci in s.Connected)
                    {
                        bool isMk = false;
                        for (int ki = 0; ki < localMks.Count; ki++)
                        {
                            if (IsConnectedItemMatchingMasterKeyItem(ci, localMks[ki]))
                            {
                                isMk = true;
                                matchedKeyIdx.Add(ki);
                            }
                        }
                        if (!isMk &&
                            (string.Equals(ci.ClassName, "Mouse", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(ci.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(ci.ClassName, "HIDClass", StringComparison.OrdinalIgnoreCase)))
                        {
                            continue;
                        }
                        if (IsClientRoleActive() && !isMk) continue;
                        mkCands.Add(ci);
                    }
                    mkCands.Sort(delegate(ConnectedUsbItem a, ConnectedUsbItem b)
                    {
                        bool aMk = false, bMk = false;
                        for (int ki = 0; ki < localMks.Count; ki++)
                        {
                            if (IsConnectedItemMatchingMasterKeyItem(a, localMks[ki])) aMk = true;
                            if (IsConnectedItemMatchingMasterKeyItem(b, localMks[ki])) bMk = true;
                        }
                        bool aSto, bSto;
                        FormatMasterKeyCategory(a, out aSto);
                        FormatMasterKeyCategory(b, out bSto);
                        int pa = aMk ? 0 : (aSto ? 1 : (a.HasUniqueSerial ? 2 : 3));
                        int pb = bMk ? 0 : (bSto ? 1 : (b.HasUniqueSerial ? 2 : 3));
                        if (pa != pb) return pa.CompareTo(pb);
                        return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
                    });
                    for (int ki = 0; ki < localMks.Count; ki++)
                    {
                        if (!matchedKeyIdx.Contains(ki))
                        {
                            _lstGlobalMkCandidates.Items.Add(MakeGlobalOfflineMasterKeyItem(localMks[ki], localMkOn));
                        }
                    }
                    foreach (ConnectedUsbItem ci in mkCands) _lstGlobalMkCandidates.Items.Add(MakeGlobalMasterKeyCandidateItem(ci, localMks, localMkOn));
                    if (_emptyGlobalMkCandidates != null)
                        _emptyGlobalMkCandidates.Visibility = (_lstGlobalMkCandidates.Items.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
                }

                RestoreScrollOffsetDeferred(svC, offC);
                RestoreScrollOffsetDeferred(svW, offW);
                RestoreScrollOffsetDeferred(svB, offB);
                RestoreScrollOffsetDeferred(svM, offM);
                _lastLocalDevListSig = localDevSig;
            }
            if (_btnShowConnTab != null) _btnShowConnTab.Content = string.Format("Terhubung ({0})", s.Connected.Count);
            if (_btnShowWlTab != null) _btnShowWlTab.Content = string.Format("Whitelist ({0})", s.Whitelist.Count);
            if (_btnShowBlTab != null) _btnShowBlTab.Content = string.Format("Blacklist ({0})", s.Blacklist.Count);
            SwitchConnectedDeviceSubTab(_activeLocalDevSubTab);


            // Tab 2: Otomatisasi (Jadwal & Auto-Lock)

            if (!_schedDirtyByUser && !_txtSchedStart.IsKeyboardFocused && !_txtSchedEnd.IsKeyboardFocused)
            {
                _suppressSchedTextEvents = true;
                try
                {
                    _schedEnabledDraft = s.ScheduleEnabled;
                    _txtSchedStart.Text = s.ScheduleStart;
                    _txtSchedEnd.Text = s.ScheduleEnd;
                    _schedInModeDraft = s.ScheduleInsideMode;
                    _schedOutModeDraft = s.ScheduleOutsideMode;

                    for (int d = 0; d < 7; d++) _schedDaySelected[d] = false;
                    foreach (string tok in (s.ScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _schedDaySelected[dn - 1] = true;
                    }
                    RefreshScheduleDraftControls();
                }
                finally { _suppressSchedTextEvents = false; }
            }

            if (!_idleDirtyByUser)
            {
                _idleEnabledDraft = s.IdleLockEnabled;
                _idleMinutesDraft = s.IdleLockMinutes;
                _idleTargetModeDraft = s.IdleLockTargetMode;
                RefreshIdleLockDraftControls();
            }

            if (!_pwrDirtyByUser && _txtPwrTime != null && !_txtPwrTime.IsKeyboardFocused && (_txtPwrMsg == null || !_txtPwrMsg.IsKeyboardFocused))
            {
                _suppressPwrTextEvents = true;
                try
                {
                    _pwrEnabledDraft = s.PowerScheduleEnabled;
                    _pwrActionDraft = UsbEngine.NormalizePowerScheduleAction(s.PowerScheduleAction);
                    _txtPwrTime.Text = string.IsNullOrEmpty(s.PowerScheduleTime) ? "17:30" : s.PowerScheduleTime;
                    _pwrWarnSecsDraft = UsbEngine.NormalizePowerWarnSeconds(s.PowerScheduleWarnSeconds);
                    if (_txtPwrMsg != null) _txtPwrMsg.Text = s.PowerScheduleMessage ?? string.Empty;
                    for (int d = 0; d < 7; d++) _pwrDaySelected[d] = false;
                    foreach (string tok in (s.PowerScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _pwrDaySelected[dn - 1] = true;
                    }
                    RefreshPowerScheduleDraftControls();
                }
                finally { _suppressPwrTextEvents = false; }
            }

            if (!_localWakeDirtyByUser && _txtLocalWakeTime != null && !_txtLocalWakeTime.IsKeyboardFocused)
            {
                _suppressLocalWakeTextEvents = true;
                try
                {
                    _localWakeEnabledDraft = s.LocalWakeScheduleEnabled;
                    _txtLocalWakeTime.Text = string.IsNullOrEmpty(s.LocalWakeScheduleTime) ? "07:25" : s.LocalWakeScheduleTime;
                    for (int d = 0; d < 7; d++) _localWakeDaySelected[d] = false;
                    foreach (string tok in (s.LocalWakeScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _localWakeDaySelected[dn - 1] = true;
                    }
                    RefreshLocalWakeScheduleDraftControls();
                }
                finally { _suppressLocalWakeTextEvents = false; }
            }

            if (!_msgDirtyByUser && _txtMsgTime != null && !_txtMsgTime.IsKeyboardFocused && (_txtMsgText == null || !_txtMsgText.IsKeyboardFocused))
            {
                _suppressMsgTextEvents = true;
                try
                {
                    _msgEnabledDraft = s.MsgScheduleEnabled;
                    _txtMsgTime.Text = string.IsNullOrEmpty(s.MsgScheduleTime) ? "16:50" : s.MsgScheduleTime;
                    if (_txtMsgText != null) _txtMsgText.Text = s.MsgScheduleText ?? string.Empty;
                    for (int d = 0; d < 7; d++) _msgDaySelected[d] = false;
                    foreach (string tok in (s.MsgScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _msgDaySelected[dn - 1] = true;
                    }
                    RefreshMsgScheduleDraftControls();
                }
                finally { _suppressMsgTextEvents = false; }
            }

            // Tab 3: Kunci Sistem, System Install, Guard & Active Shields
            if (_pillSysInstall != null && _txtSysInstallPill != null)
            {
                if (s.ServerUpdateAvailable && !string.IsNullOrEmpty(s.FleetServerVersion))
                {
                    _pillSysInstall.Background = UiTheme.AmberBg;
                    _pillSysInstall.BorderBrush = UiTheme.AmberBd;
                    _txtSysInstallPill.Foreground = UiTheme.AmberFg;
                    _txtSysInstallPill.Text = "Versi " + s.FleetServerVersion + " Tersedia";
                }
                else
                {
                    _pillSysInstall.Background = s.SystemInstalled ? UiTheme.GreenBg : UiTheme.BgCardAlt;
                    _pillSysInstall.BorderBrush = s.SystemInstalled ? UiTheme.GreenBd : UiTheme.BorderCard;
                    _txtSysInstallPill.Foreground = s.SystemInstalled ? UiTheme.GreenFg : UiTheme.TextMuted;
                    _txtSysInstallPill.Text = s.SystemInstalled ? "Terpasang di Sistem" : "Mode Portabel";
                }
            }
            if (_btnSysUninstall != null)
            {
                _btnSysUninstall.Visibility = s.SystemInstalled ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_btnSysInstall != null)
            {
                if (s.ServerUpdateAvailable && !string.IsNullOrEmpty(s.FleetServerVersion))
                {
                    _btnSysInstall.Content = "Perbarui ke " + (s.FleetServerVersion ?? string.Empty).Replace("_", "__");
                }
                else
                {
                    _btnSysInstall.Content = s.SystemInstalled ? "Perbarui Sistem" : "Pasang ke Sistem";
                }
            }

            StyleSegmentBtn(_btnGuardOff, !s.GuardTaskInstalled, "Neutral");
            StyleSegmentBtn(_btnGuardOn,   s.GuardTaskInstalled, "Blue");

            StyleSegmentBtn(_btnTrayOff, !s.MinimizeToTray, "Neutral");
            StyleSegmentBtn(_btnTrayOn,   s.MinimizeToTray, "Blue");

            StyleSegmentBtn(_btnMalwareOff, !s.MalwareShieldEnabled, "Neutral");
            StyleSegmentBtn(_btnMalwareOn,   s.MalwareShieldEnabled, "Blue");

            StyleSegmentBtn(_btnBadUsbOff, !s.AntiBadUsbEnabled, "Neutral");
            StyleSegmentBtn(_btnBadUsbOn,   s.AntiBadUsbEnabled, "Blue");
            if (_badUsbGuard != null) _badUsbGuard.SyncProtectionState(s.AntiBadUsbEnabled);

            if (_btnUnplugOff != null && _btnUnplugOn != null)
            {
                StyleSegmentBtn(_btnUnplugOff, !s.AntiUnplugEnabled, "Neutral");
                StyleSegmentBtn(_btnUnplugOn,   s.AntiUnplugEnabled, "Blue");
            }
            if (_pillUnplugCount != null && _txtUnplugPill != null)
            {
                _pillUnplugCount.Visibility = s.AntiUnplugEnabled ? Visibility.Visible : Visibility.Collapsed;
                _txtUnplugPill.Text = string.Format("{0} alat dipantau", s.AntiUnplugCount);
                _pillUnplugCount.ToolTip = string.IsNullOrEmpty(s.AntiUnplugSummary) ? null : ("Dipantau: " + s.AntiUnplugSummary);
            }

            StyleSegmentBtn(_btnSysRegOpen, !s.LockRegedit, "Green");
            StyleSegmentBtn(_btnSysRegLock,  s.LockRegedit, "Red");

            StyleSegmentBtn(_btnSysDevOpen, !s.LockDeviceManager, "Green");
            StyleSegmentBtn(_btnSysDevLock,  s.LockDeviceManager, "Red");

            StyleSegmentBtn(_btnSysTaskOpen, !s.LockTaskManager, "Green");
            StyleSegmentBtn(_btnSysTaskLock,  s.LockTaskManager, "Red");

            StyleSegmentBtn(_btnSysTermOpen, !s.LockTerminal, "Green");
            StyleSegmentBtn(_btnSysTermLock,  s.LockTerminal, "Red");

            StyleSegmentBtn(_btnSysDpOpen, !s.LockDiskPart, "Green");
            StyleSegmentBtn(_btnSysDpLock,  s.LockDiskPart, "Red");

            // Tab 3: Status & Port
            _txtConnectedCount.Text = string.Format("{0} perangkat aktif", s.Connected.Count);
            string stConnSig = BuildStatusConnectedSignature(s.Connected);
            if (!IsDevContextMenuOpen && !string.Equals(stConnSig, _lastStatusConnectedSig, StringComparison.Ordinal))
            {
                _pnlConnected.Children.Clear();
                if (s.Connected.Count == 0)
                {
                    _pnlConnected.Children.Add(new TextBlock { Text = "Tidak ada perangkat USB eksternal.", Foreground = UiTheme.TextDim, FontSize = 12, Margin = new Thickness(18, 13, 18, 13) });
                }
                else
                {
                    for (int i = 0; i < s.Connected.Count; i++)
                    {
                        if (i > 0) _pnlConnected.Children.Add(MakeTableDivider());
                        _pnlConnected.Children.Add(MakeConnectedStatusTableRow(s.Connected[i]));
                    }
                }
                _lastStatusConnectedSig = stConnSig;
            }

            _txtPortsCount.Text = string.Format("{0} jalur utama", s.Ports.Count);
            _pnlPorts.Children.Clear();
            if (s.Ports.Count == 0)
            {
                _pnlPorts.Children.Add(new TextBlock { Text = "Pengontrol USB tidak terdeteksi.", Foreground = UiTheme.TextDim, FontSize = 12, Margin = new Thickness(18, 13, 18, 13) });
            }
            else
            {
                for (int i = 0; i < s.Ports.Count; i++)
                {
                    if (i > 0) _pnlPorts.Children.Add(MakeTableDivider());
                    _pnlPorts.Children.Add(MakePortTableRow(s.Ports[i]));
                }
            }

            _txtDriversCount.Text = string.Format("{0} layanan dipantau", s.Drivers.Count);
            _pnlDriversLeft.Children.Clear();
            _pnlDriversRight.Children.Clear();
            int halfDrv = (s.Drivers.Count + 1) / 2;
            for (int i = 0; i < s.Drivers.Count; i++)
            {
                if (i < halfDrv)
                {
                    if (_pnlDriversLeft.Children.Count > 0) _pnlDriversLeft.Children.Add(MakeTableDivider());
                    _pnlDriversLeft.Children.Add(MakeDriverTableRow(s.Drivers[i]));
                }
                else
                {
                    if (_pnlDriversRight.Children.Count > 0) _pnlDriversRight.Children.Add(MakeTableDivider());
                    _pnlDriversRight.Children.Add(MakeDriverTableRow(s.Drivers[i]));
                }
            }

            // Tab 5/6/7: Bot Telegram, Jaringan LAN & PIN
            SyncRoleScopedUi(s.FleetRole);
            UpdateHeaderRoleBadge();
            if (!IsClientContextMenuOpen) RefreshFleetClientsList();
            BindClientPolicyState(s);
            BindLocalPinState(s);

            if (_badgeFleetStatus != null && _dotFleetStatus != null && _txtFleetStatus != null)
            {
                string idLbl = string.IsNullOrEmpty(s.DeviceUniqueId) ? "------" : s.DeviceUniqueId;
                _badgeFleetStatus.Background = UiTheme.BgCardAlt;
                _badgeFleetStatus.BorderBrush = UiTheme.BorderCard;
                if (s.FleetRole == "Coordinator")
                {
                    _dotFleetStatus.Fill = UiTheme.GreenFg;
                    _txtFleetStatus.Foreground = UiTheme.TextBody;
                    _txtFleetStatus.Text = s.FleetHubRunning
                        ? string.Format("ID: {0} · Server · {1}/{2} Online", idLbl, s.FleetHubOnlineCount, s.FleetHubTotalCount)
                        : string.Format("ID: {0} · Server", idLbl);
                }
                else if (s.EnrollmentStatus == "Approved")
                {
                    _dotFleetStatus.Fill = UiTheme.GreenFg;
                    _txtFleetStatus.Foreground = UiTheme.TextBody;
                    _txtFleetStatus.Text = s.FleetRole == "Agent"
                        ? string.Format("ID: {0} · {1}", idLbl, s.FleetAgentConnected ? "Terhubung Server" : "Disetujui (Server Offline)")
                        : string.Format("ID: {0} · Terverifikasi", idLbl);
                }
                else if (s.EnrollmentStatus == "Revoked")
                {
                    _dotFleetStatus.Fill = UiTheme.RedFg;
                    _txtFleetStatus.Foreground = UiTheme.RedFg;
                    _txtFleetStatus.Text = string.Format("ID: {0} · Dicabut / Ditolak", idLbl);
                }
                else
                {
                    _dotFleetStatus.Fill = UiTheme.AmberFg;
                    _txtFleetStatus.Foreground = UiTheme.TextMuted;
                    _txtFleetStatus.Text = string.Format("ID: {0} · Menunggu Izin Admin", idLbl);
                }
            }

            if (_txtAgentStatusDetail != null)
            {
                if (s.EnrollmentStatus == "Approved")
                {
                    _txtAgentStatusDetail.Foreground = UiTheme.GreenFg;
                    _txtAgentStatusDetail.Text = string.Format("Disetujui ({0}) · {1}",
                        s.DeviceUniqueId, s.FleetAgentConnected ? "Terhubung ke Server" : "Menunggu Server...");
                }
                else if (s.EnrollmentStatus == "Revoked")
                {
                    _txtAgentStatusDetail.Foreground = UiTheme.RedFg;
                    _txtAgentStatusDetail.Text = string.Format("Akses dicabut ({0}) · Klik Minta Izin Admin.", s.DeviceUniqueId);
                }
                else
                {
                    _txtAgentStatusDetail.Foreground = UiTheme.TextMuted;
                    _txtAgentStatusDetail.Text = string.Format("Menunggu persetujuan Admin ({0}).", s.DeviceUniqueId);
                }
            }

            RefreshBotStatusBadge(s);

            bool anyNotifyFocused = _txtTgToken.IsKeyboardFocused ||
                                    (_pwdTgToken != null && _pwdTgToken.IsKeyboardFocused) ||
                                    _txtTgChatId.IsKeyboardFocused ||
                                    (_txtTgAdminIds != null && _txtTgAdminIds.IsKeyboardFocused) ||
                                    _txtWebhookUrl.IsKeyboardFocused ||
                                    (_txtPcGroup != null && _txtPcGroup.IsKeyboardFocused) ||
                                    (_txtPcAlias != null && _txtPcAlias.IsKeyboardFocused) ||
                                    (_txtHubPort != null && _txtHubPort.IsKeyboardFocused) ||
                                    (_txtAgentHubUrl != null && _txtAgentHubUrl.IsKeyboardFocused) ||
                                    (_pwdAgentFleetKey != null && _pwdAgentFleetKey.IsKeyboardFocused) ||
                                    (_txtAgentFleetKey != null && _txtAgentFleetKey.IsKeyboardFocused);

            if (!_notifyDirtyByUser && !anyNotifyFocused)
            {
                _suppressNotifyEvents = true;
                try
                {
                    _fleetRoleDraft = s.FleetRole;
                    _notifyEnabledDraft = s.NotifyEnabled;
                    _shotOnViolationDraft = s.ScreenshotOnViolation;
                    _webcamOnViolationDraft = s.WebcamOnViolation;
                    _bootNotifyDraft = s.BootNotifyEnabled;
                    _tgRemoteDraft = s.TelegramRemoteEnabled;
                    _offlineAlertDraft = s.OfflineAlertEnabled;
                    SetDraftBotToken(s.TelegramBotToken);
                    _txtTgChatId.Text = s.TelegramChatId;
                    if (_txtTgAdminIds != null) _txtTgAdminIds.Text = s.TelegramAdminIds;
                    _txtWebhookUrl.Text = s.WebhookUrl;
                    if (_txtPcGroup != null) _txtPcGroup.Text = s.PcGroupName;
                    if (_txtPcAlias != null) _txtPcAlias.Text = s.PcAlias;
                    if (_txtHubPort != null) _txtHubPort.Text = s.FleetHubPort.ToString();
                    if (_txtHubLanAddr != null) _txtHubLanAddr.Text = s.FleetHubLanAddress;
                    if (_txtHubKeyReadonly != null) _txtHubKeyReadonly.Text = string.IsNullOrEmpty(s.FleetSecretKey) ? "(Otomatis dibuat saat Simpan)" : s.FleetSecretKey;
                    if (_txtAgentHubUrl != null) _txtAgentHubUrl.Text = s.FleetHubUrl;
                    if (_txtAgentFleetKey != null) _txtAgentFleetKey.Text = s.FleetSecretKey;
                    if (_pwdAgentFleetKey != null) _pwdAgentFleetKey.Password = s.FleetSecretKey ?? string.Empty;
                }
                finally
                {
                    _suppressNotifyEvents = false;
                }
                RefreshNotifySegment();
            }

            // Tab 6: Log Aktivitas, Riwayat Forensik USB & Karantina
            StyleSegmentBtn(_btnAuditOff, !s.FileAuditEnabled, "Neutral");
            StyleSegmentBtn(_btnAuditOn,   s.FileAuditEnabled, "Blue");
            PopulateFilteredLogs();
            PopulateUsbHistoryList();
            PopulateQuarantineList();
            RefreshLogHeaderSubtitle();
        }

        private static Border MakeTableDivider()
        {
            return new Border { Height = 1, Background = UiTheme.BorderSubtle, Margin = new Thickness(18, 0, 18, 0) };
        }

        private UIElement MakeConnectedStatusTableRow(ConnectedUsbItem ci)
        {
            Border row = new Border { Padding = new Thickness(18, 9, 18, 9), Background = Brushes.Transparent };
            Grid g = MakeConnectedTableGrid();

            TextBlock cName = new TextBlock { Text = ci.Name, Foreground = UiTheme.TextWhite, FontSize = 12.5, FontWeight = FontWeights.Medium, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 0, 10, 0) };
            Grid.SetColumn(cName, 0); g.Children.Add(cName);

            TextBlock cClass = new TextBlock { Text = ci.ClassName, Foreground = UiTheme.TextMuted, FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(cClass, 1); g.Children.Add(cClass);

            TextBlock cHw = new TextBlock { Text = ci.HardwareId, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(cHw, 2); g.Children.Add(cHw);

            string protStr = ci.IsMasterKey ? "Kunci Admin" : (ci.Blacklisted ? "Blacklist" : (ci.Whitelisted ? "Whitelist" : (ci.Protected ? "Dilindungi" : "-")));
            Brush protFg = ci.IsMasterKey ? UiTheme.AmberFg : (ci.Blacklisted ? UiTheme.RedFg : (ci.Whitelisted ? UiTheme.AccentText : (ci.Protected ? UiTheme.GreenFg : UiTheme.TextDim)));
            TextBlock cProt = new TextBlock { Text = protStr, Foreground = protFg, FontSize = 11.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(cProt, 3); g.Children.Add(cProt);

            Border stPill = MakeSmallStatePill(ci.Active ? "Aktif" : "Mati", ci.Active);
            stPill.HorizontalAlignment = HorizontalAlignment.Right;
            Grid.SetColumn(stPill, 4); g.Children.Add(stPill);

            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
            TrackDevContextMenuLifecycle(cm);
            MenuItem miCopyAll = new MenuItem { Header = "Salin Nama & Hardware ID" };
            miCopyAll.Click += delegate
            {
                string info = !string.IsNullOrEmpty(ci.SerialNumber)
                    ? string.Format("{0} · {1} · SN:{2}", ci.Name, ci.HardwareId, ci.SerialNumber)
                    : string.Format("{0} · {1}", ci.Name, ci.HardwareId);
                CopyTextSafe(info, "Info perangkat disalin");
            };
            cm.Items.Add(miCopyAll);
            if (!string.IsNullOrEmpty(ci.HardwareId))
            {
                MenuItem miCopyHw = new MenuItem { Header = "Salin Hardware ID" };
                miCopyHw.Click += delegate { CopyTextSafe(ci.HardwareId, "Hardware ID disalin"); };
                cm.Items.Add(miCopyHw);
            }
            if (!string.IsNullOrEmpty(ci.SerialNumber))
            {
                MenuItem miCopySn = new MenuItem { Header = "Salin Nomor Serial" };
                miCopySn.Click += delegate { CopyTextSafe(ci.SerialNumber, "Nomor serial disalin"); };
                cm.Items.Add(miCopySn);
            }
            row.ContextMenu = cm;

            row.Child = g;
            return row;
        }

        private static Border MakeSmallStatePill(string text, bool isGood)
        {
            return new Border
            {
                Background = isGood ? UiTheme.GreenBg : UiTheme.RedBg,
                BorderBrush = isGood ? UiTheme.GreenBd : UiTheme.RedBd,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = text,
                    Foreground = isGood ? UiTheme.GreenFg : UiTheme.RedFg,
                    FontSize = 11,
                    FontWeight = FontWeights.SemiBold
                }
            };
        }

        private static List<MasterKeyItem> GetEffectiveLocalMasterKeys(DashboardState s)
        {
            List<MasterKeyItem> res = new List<MasterKeyItem>();
            if (s == null) return res;
            if (s.MasterKeys != null && s.MasterKeys.Count > 0)
            {
                res.AddRange(s.MasterKeys);
                return res;
            }
            if (!string.IsNullOrEmpty(s.MasterKeyHardwareId) || !string.IsNullOrEmpty(s.MasterKeyInstanceId) || !string.IsNullOrEmpty(s.MasterKeySerial))
            {
                res.Add(new MasterKeyItem
                {
                    Name = s.MasterKeyName,
                    HardwareId = s.MasterKeyHardwareId,
                    Serial = s.MasterKeySerial,
                    InstanceId = s.MasterKeyInstanceId
                });
            }
            return res;
        }

        private bool IsConnectedItemInLocalMasterKeyList(ConnectedUsbItem ci)
        {
            if (ci == null) return false;
            if (ci.IsMasterKey) return true;
            List<MasterKeyItem> keys = GetEffectiveLocalMasterKeys(_currentState);
            for (int i = 0; i < keys.Count; i++)
            {
                if (IsConnectedItemMatchingMasterKeyItem(ci, keys[i])) return true;
            }
            return false;
        }

        private ListBoxItem MakeConnectedListItem(ConnectedUsbItem ci)
        {
            bool isMk = IsConnectedItemInLocalMasterKeyList(ci);
            bool isCli = IsClientRoleActive();
            DockPanel dock = new DockPanel();

            string rightNote;
            if (isMk)
            {
                rightNote = "Kunci Admin";
            }
            else if (ci.Blacklisted)
            {
                if (isCli)
                {
                    List<BlacklistItem> curBl = _currentState != null ? _currentState.Blacklist : null;
                    bool blSrv = HasMatchingServerBlacklist(ci, curBl);
                    bool blLoc = FindMatchingBlacklistItem(ci, curBl, true) != null;
                    rightNote = (blSrv && blLoc) ? "Blacklist · Server & Lokal" : (blSrv ? "Blacklist · Server" : (blLoc ? "Blacklist · Lokal" : "Blacklist"));
                }
                else
                {
                    rightNote = "Blacklist";
                }
            }
            else if (ci.Whitelisted)
            {
                if (isCli)
                {
                    List<WhitelistItem> curWl = _currentState != null ? _currentState.Whitelist : null;
                    bool wlSrv = HasMatchingServerWhitelist(ci, curWl);
                    bool wlLoc = FindMatchingWhitelistItem(ci, curWl, true) != null;
                    rightNote = (wlSrv && wlLoc) ? "Whitelist · Server & Lokal" : (wlSrv ? "Whitelist · Server" : (wlLoc ? "Whitelist · Lokal" : "Whitelist"));
                }
                else
                {
                    rightNote = "Whitelist";
                }
            }
            else
            {
                rightNote = ci.Protected ? "Dilindungi" : string.Empty;
            }
            Brush rightFg = isMk ? UiTheme.AmberFg : (ci.Blacklisted ? UiTheme.RedFg : (ci.Whitelisted ? UiTheme.AccentText : UiTheme.GreenFg));
            if (!string.IsNullOrEmpty(rightNote))
            {
                TextBlock tag = new TextBlock
                {
                    Text = rightNote,
                    Foreground = rightFg,
                    FontSize = 11.5,
                    FontWeight = FontWeights.SemiBold,
                    VerticalAlignment = VerticalAlignment.Center
                };
                DockPanel.SetDock(tag, Dock.Right);
                dock.Children.Add(tag);
            }

            string icoPath = isMk ? UiIcons.Key : (ci.Blacklisted ? UiIcons.Alert : (ci.Whitelisted ? UiIcons.ShieldCheck : UiIcons.UsbPort));
            Brush icoBrush = isMk ? UiTheme.AmberFg : (ci.Blacklisted ? UiTheme.RedFg : (ci.Whitelisted ? UiTheme.AccentText : UiTheme.TextDim));
            StackPanel left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(UiIcons.Make(icoPath, 14, icoBrush, 1.9));
            left.Children.Add(MakeMasterKeyCategoryChip(ci));
            left.Children.Add(new TextBlock { Text = ci.Name, Foreground = UiTheme.TextWhite, FontSize = 12.5, FontWeight = FontWeights.Medium, Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center });
            string idInfo = ci.HasUniqueSerial ? ("SN:" + ci.SerialNumber) : ci.HardwareId;
            left.Children.Add(new TextBlock { Text = idInfo, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center });
            dock.Children.Add(left);

            ListBoxItem lbi = new ListBoxItem();
            lbi.Tag = ci;
            lbi.Content = dock;
            if (CanMutateLocalDevicesInCurrentRole())
            {
                lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
                lbi.ContextMenu = BuildConnectedDeviceWlBlMenu(ci, ci.Whitelisted, ci.Blacklisted, isMk, false);
            }
            return lbi;
        }

        private static UIElement MakeSearchClearChip(TextBox targetBox)
        {
            TextBlock glyph = new TextBlock
            {
                Text = "×",
                Foreground = UiTheme.TextDim,
                FontSize = 14,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, -1, 0, 0)
            };
            Border chip = new Border
            {
                Width = 20,
                Height = 20,
                CornerRadius = new CornerRadius(4),
                Background = Brushes.Transparent,
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(4, 0, 0, 0),
                Visibility = Visibility.Collapsed,
                ToolTip = "Hapus pencarian (Esc)",
                Child = glyph
            };
            chip.MouseEnter += delegate
            {
                chip.Background = UiTheme.BgCardHover;
                glyph.Foreground = UiTheme.TextWhite;
            };
            chip.MouseLeave += delegate
            {
                chip.Background = Brushes.Transparent;
                glyph.Foreground = UiTheme.TextDim;
            };
            chip.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs me)
            {
                me.Handled = true;
                if (targetBox != null)
                {
                    targetBox.Clear();
                    targetBox.Focus();
                }
            };
            return chip;
        }

        private static void UpdatePinInlineValidation(PasswordBox pwd1, PasswordBox pwd2, TextBlock hintTb, bool collapseWhenEmpty = false)
        {
            if (pwd1 == null || pwd2 == null || hintTb == null) return;
            string p1 = pwd1.Password ?? string.Empty;
            string p2 = pwd2.Password ?? string.Empty;
            if (p1.Length == 0 && p2.Length == 0)
            {
                pwd1.BorderBrush = UiTheme.BorderCard;
                pwd2.BorderBrush = UiTheme.BorderCard;
                hintTb.Text = string.Empty;
                hintTb.Foreground = UiTheme.TextDim;
                if (collapseWhenEmpty) hintTb.Visibility = Visibility.Collapsed;
                return;
            }
            if (collapseWhenEmpty) hintTb.Visibility = Visibility.Visible;
            if (p1.Trim().Length < 4)
            {
                pwd1.BorderBrush = UiTheme.AmberBd;
                pwd2.BorderBrush = UiTheme.BorderCard;
                hintTb.Text = "Minimal 4 karakter";
                hintTb.Foreground = UiTheme.AmberFg;
                return;
            }
            if (p2.Length == 0)
            {
                pwd1.BorderBrush = UiTheme.BorderCard;
                pwd2.BorderBrush = UiTheme.BorderCard;
                hintTb.Text = "Ketik ulang PIN untuk konfirmasi";
                hintTb.Foreground = UiTheme.TextDim;
                return;
            }
            if (p1 != p2)
            {
                pwd1.BorderBrush = UiTheme.BorderCard;
                pwd2.BorderBrush = UiTheme.RedBd;
                hintTb.Text = "Konfirmasi PIN belum cocok";
                hintTb.Foreground = UiTheme.RedFg;
                return;
            }
            pwd1.BorderBrush = UiTheme.GreenBd;
            pwd2.BorderBrush = UiTheme.GreenBd;
            hintTb.Text = "PIN cocok · tekan Enter atau Simpan";
            hintTb.Foreground = UiTheme.GreenFg;
        }

        private static string FormatMasterKeyCategory(ConnectedUsbItem ci, out bool isStorage)
        {
            isStorage = false;
            if (ci == null) return "USB";
            string cls = (ci.ClassName ?? string.Empty).Trim();
            string hw = (ci.HardwareId ?? string.Empty).Trim();
            if (string.Equals(cls, "DiskDrive", StringComparison.OrdinalIgnoreCase) ||
                hw.IndexOf("USBSTOR", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                isStorage = true;
                return "Penyimpanan";
            }
            if (string.Equals(cls, "Camera", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(cls, "Image", StringComparison.OrdinalIgnoreCase))
            {
                return "Kamera";
            }
            if (string.Equals(cls, "Net", StringComparison.OrdinalIgnoreCase))
            {
                return "Jaringan";
            }
            if (string.Equals(cls, "Bluetooth", StringComparison.OrdinalIgnoreCase))
            {
                return "Bluetooth";
            }
            if (string.Equals(cls, "MEDIA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(cls, "AudioEndpoint", StringComparison.OrdinalIgnoreCase))
            {
                return "Audio";
            }
            if (string.Equals(cls, "WPD", StringComparison.OrdinalIgnoreCase))
            {
                return "HP / MTP";
            }
            if (string.Equals(cls, "Mouse", StringComparison.OrdinalIgnoreCase))
            {
                return "Mouse";
            }
            if (string.Equals(cls, "Keyboard", StringComparison.OrdinalIgnoreCase))
            {
                return "Keyboard";
            }
            if (string.Equals(cls, "HIDClass", StringComparison.OrdinalIgnoreCase))
            {
                return "Input";
            }
            if (string.Equals(cls, "Printer", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(cls, "USBPrint", StringComparison.OrdinalIgnoreCase))
            {
                return "Printer";
            }
            return string.IsNullOrEmpty(cls) ? "USB" : cls;
        }

        private static Border MakeMasterKeyCategoryChip(ConnectedUsbItem ci)
        {
            bool isStorage;
            string cat = FormatMasterKeyCategory(ci, out isStorage);
            return new Border
            {
                Background = isStorage ? UiTheme.GreenBg : UiTheme.BgCardAlt,
                BorderBrush = isStorage ? UiTheme.GreenBd : UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Margin = new Thickness(8, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = cat,
                    Foreground = isStorage ? UiTheme.GreenFg : UiTheme.TextDim,
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold
                }
            };
        }

        private static Border MakePolicySourceChip(bool isFromServer, bool isBlacklist)
        {
            Brush bg = isFromServer ? UiTheme.BgCardAlt : (isBlacklist ? UiTheme.AmberBg : UiTheme.GreenBg);
            Brush bd = isFromServer ? UiTheme.BorderCard : (isBlacklist ? UiTheme.AmberBd : UiTheme.GreenBd);
            Brush fg = isFromServer ? UiTheme.TextMuted : (isBlacklist ? UiTheme.AmberFg : UiTheme.GreenFg);
            return new Border
            {
                Background = bg,
                BorderBrush = bd,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = isFromServer ? "Server" : "Lokal",
                    Foreground = fg,
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold
                }
            };
        }

        private ListBoxItem MakeWhitelistListItem(WhitelistItem wi, bool isClientPolicy)
        {
            DockPanel dock = new DockPanel();
            bool isAgentLocalList = !isClientPolicy && IsClientRoleActive();

            StackPanel rightMeta = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (isAgentLocalList)
            {
                rightMeta.Children.Add(MakePolicySourceChip(wi.IsFromServer, false));
            }
            string scopeText = (wi.MatchScope == "Serial") ? "Serial Unik" : "Semua Tipe";
            Brush scopeFg = (wi.MatchScope == "Serial") ? UiTheme.AccentText : UiTheme.TextMuted;
            rightMeta.Children.Add(new TextBlock
            {
                Text = scopeText,
                Foreground = scopeFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
            rightMeta.Children.Add(new TextBlock
            {
                Text = wi.ExpiresLabel,
                Foreground = wi.IsTemporary ? UiTheme.AmberFg : UiTheme.TextDim,
                FontSize = 11.5,
                FontWeight = wi.IsTemporary ? FontWeights.SemiBold : FontWeights.Normal,
                VerticalAlignment = VerticalAlignment.Center
            });
            DockPanel.SetDock(rightMeta, Dock.Right);
            dock.Children.Add(rightMeta);

            StackPanel left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(UiIcons.Make(UiIcons.ShieldCheck, 14, UiTheme.AccentText, 1.9));
            left.Children.Add(new TextBlock { Text = wi.Name, Foreground = UiTheme.TextWhite, FontSize = 12.5, FontWeight = FontWeights.Medium, Margin = new Thickness(9, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center });
            string hwAndSer = (!string.IsNullOrEmpty(wi.SerialNumber) && wi.MatchScope == "Serial")
                ? ("SN:" + wi.SerialNumber)
                : wi.HardwareId;
            left.Children.Add(new TextBlock { Text = hwAndSer, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center });
            dock.Children.Add(left);

            ListBoxItem lbi = new ListBoxItem { Tag = wi, Content = dock };
            bool canMutateWl = isClientPolicy
                ? !IsActiveClientPolicyGroupReadOnly()
                : (CanMutateLocalDevicesInCurrentRole() && (!IsClientRoleActive() || !wi.IsFromServer));
            if (canMutateWl)
            {
                string remInst = wi.InstanceId;
                string remName = wi.Name;
                lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
                ContextMenu cm = new ContextMenu();
                cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
                TrackDevContextMenuLifecycle(cm);
                MenuItem miRem = new MenuItem
                {
                    Header = isAgentLocalList ? "Hapus dari Whitelist (Lokal)" : "Hapus dari Whitelist",
                    Foreground = UiTheme.RedFg
                };
                miRem.Click += delegate
                {
                    if (isClientPolicy) RemoveCpWhitelistItem(remInst, remName);
                    else RemoveLocalWhitelistItem(remInst, remName);
                };
                cm.Items.Add(miRem);
                lbi.ContextMenu = cm;
            }
            else if (isAgentLocalList && CanMutateLocalDevicesInCurrentRole() && wi.IsFromServer)
            {
                lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
                ContextMenu cm = new ContextMenu();
                cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
                TrackDevContextMenuLifecycle(cm);
                cm.Items.Add(new MenuItem { Header = "Dikelola oleh PC Server", IsEnabled = false });
                lbi.ContextMenu = cm;
            }
            return lbi;
        }

        private ListBoxItem MakeBlacklistListItem(BlacklistItem bi, bool isClientPolicy)
        {
            DockPanel dock = new DockPanel();
            bool isAgentLocalList = !isClientPolicy && IsClientRoleActive();

            StackPanel rightMeta = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (isAgentLocalList)
            {
                rightMeta.Children.Add(MakePolicySourceChip(bi.IsFromServer, true));
            }
            string scopeText = (bi.MatchScope == "Serial") ? "Serial Unik" : "Semua Tipe";
            rightMeta.Children.Add(new TextBlock
            {
                Text = scopeText,
                Foreground = UiTheme.RedFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            DockPanel.SetDock(rightMeta, Dock.Right);
            dock.Children.Add(rightMeta);

            StackPanel left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(UiIcons.Make(UiIcons.Alert, 14, UiTheme.RedFg, 1.9));
            left.Children.Add(new TextBlock { Text = bi.Name, Foreground = UiTheme.TextWhite, FontSize = 12.5, FontWeight = FontWeights.Medium, Margin = new Thickness(9, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center });
            string hwAndSer = (!string.IsNullOrEmpty(bi.SerialNumber) && bi.MatchScope == "Serial")
                ? ("SN:" + bi.SerialNumber)
                : bi.HardwareId;
            left.Children.Add(new TextBlock { Text = hwAndSer, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center });
            dock.Children.Add(left);

            ListBoxItem lbi = new ListBoxItem { Tag = bi, Content = dock };
            bool canMutateBl = isClientPolicy
                ? !IsActiveClientPolicyGroupReadOnly()
                : (CanMutateLocalDevicesInCurrentRole() && (!IsClientRoleActive() || !bi.IsFromServer));
            if (canMutateBl)
            {
                string remKey = !string.IsNullOrEmpty(bi.InstanceId) ? bi.InstanceId : bi.HardwareId;
                string remName = bi.Name;
                lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
                ContextMenu cm = new ContextMenu();
                cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
                TrackDevContextMenuLifecycle(cm);
                MenuItem miRev = new MenuItem
                {
                    Header = isAgentLocalList ? "Cabut dari Blacklist (Lokal)" : "Cabut dari Blacklist",
                    Foreground = UiTheme.GreenFg
                };
                miRev.Click += delegate
                {
                    if (isClientPolicy) RemoveCpBlacklistItem(remKey, remName);
                    else RemoveLocalBlacklistItem(remKey, remName);
                };
                cm.Items.Add(miRev);
                lbi.ContextMenu = cm;
            }
            else if (isAgentLocalList && CanMutateLocalDevicesInCurrentRole() && bi.IsFromServer)
            {
                lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
                ContextMenu cm = new ContextMenu();
                cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
                TrackDevContextMenuLifecycle(cm);
                cm.Items.Add(new MenuItem { Header = "Dikelola oleh PC Server", IsEnabled = false });
                lbi.ContextMenu = cm;
            }
            return lbi;
        }

        private static UIElement MakeDriverTableRow(DriverItem di)
        {
            Border row = new Border { Padding = new Thickness(18, 8.5, 18, 8.5) };
            DockPanel dock = new DockPanel();

            Border pill = MakeSmallStatePill(di.Locked ? "Terkunci" : "Terbuka", !di.Locked);
            DockPanel.SetDock(pill, Dock.Right);
            dock.Children.Add(pill);

            StackPanel left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
            left.Children.Add(new TextBlock { Text = di.Name, Foreground = UiTheme.TextWhite, FontFamily = UiTheme.MonoFont, FontSize = 12, FontWeight = FontWeights.SemiBold, Width = 92 });
            left.Children.Add(new TextBlock { Text = di.Desc, Foreground = UiTheme.TextMuted, FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis });
            dock.Children.Add(left);

            row.Child = dock;
            return row;
        }

        private static UIElement MakePortTableRow(PortItem pi)
        {
            Border row = new Border { Padding = new Thickness(18, 8.5, 18, 8.5) };
            Grid g = MakePortTableGrid();

            TextBlock pName = new TextBlock
            {
                Text = pi.Name,
                Foreground = UiTheme.TextWhite,
                FontSize = 12.5,
                FontWeight = FontWeights.Medium,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(pName, 0);
            g.Children.Add(pName);

            string roleStr = (pi.Name != null && pi.Name.IndexOf("Root Hub", StringComparison.OrdinalIgnoreCase) >= 0) ? "Root Hub" : "Host Controller";
            TextBlock pRole = new TextBlock
            {
                Text = roleStr,
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(pRole, 1);
            g.Children.Add(pRole);

            string protStr = pi.Protected ? "Dilindungi" : "-";
            Brush protFg = pi.Protected ? UiTheme.GreenFg : UiTheme.TextDim;
            TextBlock pProt = new TextBlock
            {
                Text = protStr,
                Foreground = protFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(pProt, 2);
            g.Children.Add(pProt);

            Border pill = MakeSmallStatePill(pi.Active ? "Aktif" : "Mati", pi.Active);
            pill.HorizontalAlignment = HorizontalAlignment.Right;
            Grid.SetColumn(pill, 3);
            g.Children.Add(pill);

            row.Child = g;
            return row;
        }

        private void PopulateFilteredLogs()
        {
            if (_lstLogs == null || _currentState == null || IsLogContextMenuOpen) return;
            string q = (_txtLogFilter != null ? _txtLogFilter.Text : string.Empty).Trim();

            int total = _currentState.LogEntries.Count;
            string firstKey = total > 0 ? (_currentState.LogEntries[0].Time + "|" + _currentState.LogEntries[0].Badge + "|" + _currentState.LogEntries[0].Message) : "";
            string lastKey = total > 1 ? (_currentState.LogEntries[total - 1].Time + "|" + _currentState.LogEntries[total - 1].Message) : "";
            string sig = total + "|" + q + "|" + firstKey + "|" + lastKey;
            if (string.Equals(sig, _lastLogsSig, StringComparison.Ordinal) && _lstLogs.Items.Count > 0)
            {
                if (_logSubViewIndex == 0) RefreshLogHeaderSubtitle();
                return;
            }
            _lastLogsSig = sig;

            ScrollViewer svLogs = FindVisualScrollViewer(_lstLogs);
            double prevOffset = svLogs != null ? svLogs.VerticalOffset : 0.0;
            int prevSelIdx = _lstLogs.SelectedIndex;

            _lstLogs.Items.Clear();
            int shown = 0;

            foreach (LogEntryItem entry in _currentState.LogEntries)
            {
                if (!string.IsNullOrEmpty(q))
                {
                    bool match = entry.Message.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 entry.Badge.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 entry.Time.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!match) continue;
                }
                _lstLogs.Items.Add(MakeStructuredLogItem(entry));
                shown++;
            }

            _lastFilteredLogCount = shown;
            if (_logSubViewIndex == 0)
            {
                RefreshLogHeaderSubtitle();
            }

            if (shown == 0)
            {
                ListBoxItem empty = new ListBoxItem { IsHitTestVisible = false };
                empty.Content = new TextBlock
                {
                    Text = string.IsNullOrEmpty(q) ? "Belum ada log." : "Tidak ada log yang cocok.",
                    Foreground = UiTheme.TextDim,
                    FontSize = 12,
                    Margin = new Thickness(4, 4, 4, 4)
                };
                _lstLogs.Items.Add(empty);
            }
            else
            {
                if (prevSelIdx >= 0 && prevSelIdx < _lstLogs.Items.Count) _lstLogs.SelectedIndex = prevSelIdx;
                RestoreScrollOffsetDeferred(svLogs, prevOffset);
            }
        }

        private void PopulateUsbHistoryList()
        {
            if (_lstUsbHistory == null || _currentState == null || IsUsbHistContextMenuOpen) return;

            System.Text.StringBuilder sbSig = new System.Text.StringBuilder();
            sbSig.Append(_currentState.UsbHistory.Count).Append('|').Append(IsClientRoleActive() ? '1' : '0').Append(CanMutateLocalDevicesInCurrentRole() ? 'W' : 'R');
            for (int i = 0; i < _currentState.UsbHistory.Count; i++)
            {
                UsbHistoryItem hi = _currentState.UsbHistory[i];
                sbSig.Append('|').Append(hi.DeviceKey).Append('#').Append(hi.LastSeen).Append('#').Append(hi.PlugCount).Append('#').Append(hi.LastStatus);
            }
            string sig = sbSig.ToString();
            if (string.Equals(sig, _lastUsbHistSig, StringComparison.Ordinal))
            {
                if (_emptyUsbHistory != null)
                    _emptyUsbHistory.Visibility = (_currentState.UsbHistory.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
                return;
            }
            _lastUsbHistSig = sig;

            ScrollViewer svHist = FindVisualScrollViewer(_lstUsbHistory);
            double prevOffset = svHist != null ? svHist.VerticalOffset : 0.0;
            ListBoxItem prevItem = _lstUsbHistory.SelectedItem as ListBoxItem;
            UsbHistoryItem prevHi = prevItem != null ? (prevItem.Tag as UsbHistoryItem) : null;
            string prevKey = prevHi != null ? prevHi.DeviceKey : string.Empty;

            _lstUsbHistory.Items.Clear();
            ListBoxItem restoreItem = null;
            foreach (UsbHistoryItem hi in _currentState.UsbHistory)
            {
                ListBoxItem lbi = MakeUsbHistoryListItem(hi);
                _lstUsbHistory.Items.Add(lbi);
                if (!string.IsNullOrEmpty(prevKey) && string.Equals(hi.DeviceKey, prevKey, StringComparison.OrdinalIgnoreCase))
                {
                    restoreItem = lbi;
                }
            }
            if (restoreItem != null) _lstUsbHistory.SelectedItem = restoreItem;
            RestoreScrollOffsetDeferred(svHist, prevOffset);
            if (_emptyUsbHistory != null)
            {
                _emptyUsbHistory.Visibility = (_currentState.UsbHistory.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
            }
        }

        private ListBoxItem MakeUsbHistoryListItem(UsbHistoryItem hi)
        {
            Grid g = MakeHistoryTableGrid();

            TextBlock tLast = new TextBlock { Text = hi.LastSeen, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(tLast, 0); g.Children.Add(tLast);

            TextBlock tName = new TextBlock { Text = hi.Name, Foreground = UiTheme.TextWhite, FontSize = 12, FontWeight = FontWeights.Medium, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            Grid.SetColumn(tName, 1); g.Children.Add(tName);

            TextBlock tCat = new TextBlock { Text = hi.ClassName, Foreground = UiTheme.TextMuted, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(tCat, 2); g.Children.Add(tCat);

            string idSer = !string.IsNullOrEmpty(hi.SerialNumber) ? (hi.HardwareId + " · SN:" + hi.SerialNumber) : hi.HardwareId;
            TextBlock tHw = new TextBlock { Text = idSer, Foreground = UiTheme.TextMuted, FontFamily = UiTheme.MonoFont, FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            Grid.SetColumn(tHw, 3); g.Children.Add(tHw);

            TextBlock tUsr = new TextBlock { Text = hi.LastUser, Foreground = UiTheme.TextDim, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            Grid.SetColumn(tUsr, 4); g.Children.Add(tUsr);

            TextBlock tCnt = new TextBlock { Text = hi.PlugCount + "x", Foreground = UiTheme.TextBody, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(tCnt, 5); g.Children.Add(tCnt);

            bool isRejected = string.Equals(hi.LastStatus, "Ditolak", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(hi.LastStatus, "Blacklist", StringComparison.OrdinalIgnoreCase);
            Border stPill = MakeSmallStatePill(string.IsNullOrEmpty(hi.LastStatus) ? "Tercatat" : hi.LastStatus, !isRejected);
            stPill.HorizontalAlignment = HorizontalAlignment.Right;
            Grid.SetColumn(stPill, 6); g.Children.Add(stPill);

            ListBoxItem lbi = new ListBoxItem();
            lbi.Padding = new Thickness(12, 6, 12, 6);
            lbi.Tag = hi;
            lbi.Content = g;
            lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };

            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
            MenuItem miCopyAll = new MenuItem { Header = "Salin Nama & Hardware ID" };
            miCopyAll.Click += delegate { CopyTextSafe(hi.Name + " · " + idSer, "Info perangkat disalin"); };
            cm.Items.Add(miCopyAll);
            if (!string.IsNullOrEmpty(hi.HardwareId))
            {
                MenuItem miCopyHw = new MenuItem { Header = "Salin Hardware ID" };
                miCopyHw.Click += delegate { CopyTextSafe(hi.HardwareId, "Hardware ID disalin"); };
                cm.Items.Add(miCopyHw);
            }
            if (!string.IsNullOrEmpty(hi.SerialNumber))
            {
                MenuItem miCopySn = new MenuItem { Header = "Salin Nomor Serial" };
                miCopySn.Click += delegate { CopyTextSafe(hi.SerialNumber, "Nomor serial disalin"); };
                cm.Items.Add(miCopySn);
            }
            if (CanMutateLocalDevicesInCurrentRole())
            {
                cm.Items.Add(new Separator());
                MenuItem miBl = new MenuItem { Header = IsClientRoleActive() ? "Blacklist Perangkat Ini (Lokal)" : "Blacklist Perangkat Ini", Foreground = UiTheme.RedFg };
                miBl.Click += OnBlacklistFromHistoryClick;
                cm.Items.Add(miBl);
            }
            TrackContextMenuSet(_openUsbHistMenus, cm);
            lbi.ContextMenu = cm;
            return lbi;
        }

        private void PopulateQuarantineList()
        {
            if (_lstQuarantine == null || _currentState == null) return;
            System.Text.StringBuilder sbSig = new System.Text.StringBuilder();
            sbSig.Append(_currentState.QuarantineItems.Count);
            for (int i = 0; i < _currentState.QuarantineItems.Count; i++)
            {
                QuarantineItem qi = _currentState.QuarantineItems[i];
                sbSig.Append('|').Append(qi.QuarantineFileName).Append('#').Append(qi.SizeLabel);
            }
            string sig = sbSig.ToString();
            if (string.Equals(sig, _lastQuarSig, StringComparison.Ordinal))
            {
                if (_emptyQuarantine != null)
                    _emptyQuarantine.Visibility = (_currentState.QuarantineItems.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
                UpdateQuarantineButtonStates();
                return;
            }
            _lastQuarSig = sig;

            ScrollViewer svQ = FindVisualScrollViewer(_lstQuarantine);
            double prevOffset = svQ != null ? svQ.VerticalOffset : 0.0;
            ListBoxItem prevItem = _lstQuarantine.SelectedItem as ListBoxItem;
            QuarantineItem prevQi = prevItem != null ? (prevItem.Tag as QuarantineItem) : null;
            string prevKey = prevQi != null ? prevQi.QuarantineFileName : string.Empty;

            _lstQuarantine.Items.Clear();
            ListBoxItem restoreItem = null;
            foreach (QuarantineItem qi in _currentState.QuarantineItems)
            {
                ListBoxItem lbi = MakeQuarantineListItem(qi);
                _lstQuarantine.Items.Add(lbi);
                if (!string.IsNullOrEmpty(prevKey) && string.Equals(qi.QuarantineFileName, prevKey, StringComparison.OrdinalIgnoreCase))
                {
                    restoreItem = lbi;
                }
            }
            if (restoreItem != null) _lstQuarantine.SelectedItem = restoreItem;
            RestoreScrollOffsetDeferred(svQ, prevOffset);
            if (_emptyQuarantine != null)
            {
                _emptyQuarantine.Visibility = (_currentState.QuarantineItems.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
            }
            UpdateQuarantineButtonStates();
        }

        private static ListBoxItem MakeQuarantineListItem(QuarantineItem qi)
        {
            Grid g = MakeQuarantineTableGrid();

            TextBlock tAt = new TextBlock { Text = qi.QuarantinedAt, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(tAt, 0); g.Children.Add(tAt);

            TextBlock tNm = new TextBlock { Text = qi.OriginalName, Foreground = UiTheme.RedFg, FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            Grid.SetColumn(tNm, 1); g.Children.Add(tNm);

            string originStr = !string.IsNullOrEmpty(qi.OriginalPath) ? ("[" + qi.DriveTag + "]  " + qi.OriginalPath) : ("[" + qi.DriveTag + "]");
            TextBlock tPath = new TextBlock { Text = originStr, Foreground = UiTheme.TextMuted, FontFamily = UiTheme.MonoFont, FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            Grid.SetColumn(tPath, 2); g.Children.Add(tPath);

            TextBlock tSz = new TextBlock { Text = qi.SizeLabel, Foreground = UiTheme.TextBody, FontFamily = UiTheme.MonoFont, FontSize = 11.5, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(tSz, 3); g.Children.Add(tSz);

            ListBoxItem lbi = new ListBoxItem();
            lbi.Padding = new Thickness(12, 6.5, 12, 6.5);
            lbi.Tag = qi;
            lbi.Content = g;
            return lbi;
        }

        private ListBoxItem MakeStructuredLogItem(LogEntryItem item)
        {
            Brush tagBg = UiTheme.BgCardAlt;
            Brush tagBd = UiTheme.BorderSubtle;
            Brush tagFg = UiTheme.TextMuted;

            if (item.Level == "Danger") { tagBg = UiTheme.RedBg; tagBd = UiTheme.RedBd; tagFg = UiTheme.RedFg; }
            else if (item.Level == "Warn") { tagBg = UiTheme.AmberBg; tagBd = UiTheme.AmberBd; tagFg = UiTheme.AmberFg; }
            else if (item.Level == "Success") { tagBg = UiTheme.GreenBg; tagBd = UiTheme.GreenBd; tagFg = UiTheme.GreenFg; }

            DockPanel row = new DockPanel();
            TextBlock ts = new TextBlock
            {
                Text = item.Time,
                Foreground = UiTheme.TextDim,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Width = 104,
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(ts, Dock.Left);
            row.Children.Add(ts);

            Border badge = new Border
            {
                Background = tagBg,
                BorderBrush = tagBd,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Width = 74,
                Padding = new Thickness(4, 1, 4, 1),
                Margin = new Thickness(0, 0, 12, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = item.Badge,
                    Foreground = tagFg,
                    FontSize = 10,
                    FontWeight = FontWeights.Bold,
                    HorizontalAlignment = HorizontalAlignment.Center
                }
            };
            DockPanel.SetDock(badge, Dock.Left);
            row.Children.Add(badge);

            row.Children.Add(new TextBlock
            {
                Text = item.Message,
                Foreground = item.Level == "Danger" ? UiTheme.RedFg : UiTheme.TextBody,
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            });

            ListBoxItem lbi = new ListBoxItem();
            lbi.Padding = new Thickness(8, 4.5, 8, 4.5);
            lbi.Tag = item;
            lbi.Content = row;
            lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
            MenuItem miCopyLine = new MenuItem { Header = "Salin Baris Log" };
            miCopyLine.Click += delegate { CopyTextSafe(string.Format("[{0}] [{1}] {2}", item.Time, item.Badge, item.Message), "Baris log disalin"); };
            cm.Items.Add(miCopyLine);
            MenuItem miCopyMsg = new MenuItem { Header = "Salin Pesan" };
            miCopyMsg.Click += delegate { CopyTextSafe(item.Message ?? string.Empty, "Pesan log disalin"); };
            cm.Items.Add(miCopyMsg);
            TrackContextMenuSet(_openLogMenus, cm);
            lbi.ContextMenu = cm;
            return lbi;
        }

    }
}
