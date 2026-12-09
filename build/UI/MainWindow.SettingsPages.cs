// UI/MainWindow.SettingsPages.cs - Status & Port, Telegram Bot, LAN Network & PIN/Backup Pages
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
        // TAB 5: STATUS & PORT (BALANCED FULL-WIDTH TABLES & 2x3 DRIVER GRID)
        // ====================================================================

        private UIElement BuildStatusPage()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(24, 14, 24, 16), 780, Visibility.Visible);

            // 1. Full-Width Table Card: Perangkat USB Terhubung
            Border devCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel devOuter = new StackPanel();
            devOuter.Children.Add(MakeTableCardHeaderWithCount("Perangkat USB Terhubung", out _txtConnectedCount));

            Border devColStrip = MakeColumnStripBorder();
            Grid colHdrGrid = MakeConnectedTableGrid();
            AddTableHeaderCell(colHdrGrid, 0, "NAMA PERANGKAT");
            AddTableHeaderCell(colHdrGrid, 1, "KATEGORI");
            AddTableHeaderCell(colHdrGrid, 2, "HARDWARE ID");
            AddTableHeaderCell(colHdrGrid, 3, "PROTEKSI");
            TextBlock stColHdr = new TextBlock { Text = "STATUS", Foreground = UiTheme.TextDim, FontSize = 10.5, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Right };
            Grid.SetColumn(stColHdr, 4);
            colHdrGrid.Children.Add(stColHdr);
            devColStrip.Child = colHdrGrid;
            devOuter.Children.Add(devColStrip);

            _pnlConnected = new StackPanel();
            devOuter.Children.Add(_pnlConnected);
            devCard.Child = devOuter;
            main.Children.Add(devCard);

            // 2. Full-Width Table Card: Port USB (Root Hub & Host Controller) - Columns aligned with Card 1!
            Border portCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel portOuter = new StackPanel();
            portOuter.Children.Add(MakeTableCardHeaderWithCount("Port USB (Root Hub & Controller)", out _txtPortsCount));

            Border portColStrip = MakeColumnStripBorder();
            Grid portHdrGrid = MakePortTableGrid();
            AddTableHeaderCell(portHdrGrid, 0, "NAMA PENGONTROL");
            AddTableHeaderCell(portHdrGrid, 1, "TIPE JALUR");
            AddTableHeaderCell(portHdrGrid, 2, "PROTEKSI");
            TextBlock ptStHdr = new TextBlock { Text = "STATUS", Foreground = UiTheme.TextDim, FontSize = 10.5, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Right };
            Grid.SetColumn(ptStHdr, 3);
            portHdrGrid.Children.Add(ptStHdr);
            portColStrip.Child = portHdrGrid;
            portOuter.Children.Add(portColStrip);

            _pnlPorts = new StackPanel();
            portOuter.Children.Add(_pnlPorts);
            portCard.Child = portOuter;
            main.Children.Add(portCard);

            // 3. Full-Width Symmetric 2x3 Grid Card: Driver & Layanan Windows
            Border drvCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel drvOuter = new StackPanel();
            drvOuter.Children.Add(MakeTableCardHeaderWithCount("Driver & Layanan", out _txtDriversCount));

            Grid drvSplit = new Grid();
            drvSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            drvSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1) });
            drvSplit.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _pnlDriversLeft = new StackPanel();
            Grid.SetColumn(_pnlDriversLeft, 0);
            drvSplit.Children.Add(_pnlDriversLeft);

            Border drvCenterLine = new Border { Background = UiTheme.BorderSubtle };
            Grid.SetColumn(drvCenterLine, 1);
            drvSplit.Children.Add(drvCenterLine);

            _pnlDriversRight = new StackPanel();
            Grid.SetColumn(_pnlDriversRight, 2);
            drvSplit.Children.Add(_pnlDriversRight);

            drvOuter.Children.Add(drvSplit);
            drvCard.Child = drvOuter;
            main.Children.Add(drvCard);

            sv.Content = main;
            return sv;
        }

        private static Border MakeColumnStripBorder()
        {
            return new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(18, 6.5, 18, 6.5)
            };
        }

        private static Grid MakeConnectedTableGrid()
        {
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.6, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(120) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(120) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(80) });
            return g;
        }

        private static Grid MakePortTableGrid()
        {
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(120) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(80) });
            return g;
        }

        private static void AddTableHeaderCell(Grid g, int col, string text)
        {
            TextBlock tb = new TextBlock { Text = text, Foreground = UiTheme.TextDim, FontSize = 10.5, FontWeight = FontWeights.Bold };
            Grid.SetColumn(tb, col);
            g.Children.Add(tb);
        }

        private static Border MakeTableCardHeaderWithCount(string title, out TextBlock countTextOut)
        {
            Border hdrBar = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(18, 11, 18, 10.5)
            };
            DockPanel dock = new DockPanel();
            countTextOut = new TextBlock { Text = string.Empty, Foreground = UiTheme.TextDim, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(countTextOut, Dock.Right);
            dock.Children.Add(countTextOut);
            dock.Children.Add(new TextBlock { Text = title, Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
            hdrBar.Child = dock;
            return hdrBar;
        }

        // ====================================================================
        // TAB 5: BOT TELEGRAM & NOTIFIKASI
        // ====================================================================

        private UIElement BuildTelegramPage()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(24, 14, 24, 16), 820, Visibility.Visible);

            // Card 1: Bot Telegram & Notifikasi
            Border tgCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 8), new Thickness(0));
            StackPanel tgOuter = new StackPanel();

            Border tgTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 8, 20, 8)
            };
            DockPanel tgHdr = new DockPanel();

            Border tgChip = UiIcons.MakeSubtleChip(UiIcons.MessageCircle, 32, 15.5, UiTheme.TextBody);
            tgChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(tgChip, Dock.Left);
            tgHdr.Children.Add(tgChip);

            _btnNotifyOff = UiTheme.MakeSegmentBtn("Mati", 58);
            _btnNotifyOff.Click += delegate
            {
                _notifyEnabledDraft = false;
                _notifyDirtyByUser = true;
                RefreshNotifySegment();
                QueueAutoSaveTelegram(180);
            };
            _btnNotifyOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnNotifyOn.Click += delegate
            {
                if (!_notifyEnabledDraft && (_currentState == null || !_currentState.NotifyEnabled))
                {
                    _tgRemoteDraft = true;
                }
                _notifyEnabledDraft = true;
                _notifyDirtyByUser = true;
                RefreshNotifySegment();
                QueueAutoSaveTelegram(180);
            };
            Border notifySeg = UiTheme.WrapSegmentedGroup(_btnNotifyOff, _btnNotifyOn);
            DockPanel.SetDock(notifySeg, Dock.Right);
            tgHdr.Children.Add(notifySeg);

            _badgeBotStatus = UiTheme.MakeStatusBadge(out _dotBotStatus, out _txtBotStatus);
            _badgeBotStatus.Height = 28;
            _badgeBotStatus.Padding = new Thickness(10, 0, 10, 0);
            _badgeBotStatus.Margin = new Thickness(0, 0, 8, 0);
            _txtBotStatus.Text = "Bot Belum Diatur";
            _txtBotStatus.MaxWidth = 320;
            _txtBotStatus.TextTrimming = TextTrimming.CharacterEllipsis;

            Button btnTestNotif = UiTheme.MakeSecondaryButton("Tes Kirim", new Thickness(11, 0, 11, 0));
            btnTestNotif.Height = 28;
            btnTestNotif.FontSize = 11.5;
            btnTestNotif.Margin = new Thickness(0, 0, 8, 0);
            btnTestNotif.ToolTip = "Kirim pesan tes ke Telegram";
            btnTestNotif.Click += OnTestNotificationClick;
            DockPanel.SetDock(btnTestNotif, Dock.Right);
            tgHdr.Children.Add(btnTestNotif);

            DockPanel.SetDock(_badgeBotStatus, Dock.Right);
            tgHdr.Children.Add(_badgeBotStatus);

            _txtTgSavedBadge = new TextBlock
            {
                Text = "Tersimpan",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            DockPanel.SetDock(_txtTgSavedBadge, Dock.Right);
            tgHdr.Children.Add(_txtTgSavedBadge);

            StackPanel tgTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
            tgTitleCol.Children.Add(new TextBlock { Text = "Bot Telegram", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            tgTitleCol.Children.Add(new TextBlock { Text = "Notifikasi pelanggaran dan kendali jarak jauh · tersimpan otomatis", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            tgHdr.Children.Add(tgTitleCol);
            tgTop.Child = tgHdr;
            tgOuter.Children.Add(tgTop);

            Border tgBody = new Border { Padding = new Thickness(20, 8, 20, 8) };
            StackPanel tgFields = new StackPanel();

            // Row 1: Token Bot (masked by default with Lihat / Sembunyikan toggle)
            DockPanel tokenRowHost = new DockPanel();
            _btnToggleTgToken = UiTheme.MakeSecondaryButton("Lihat", new Thickness(0));
            _btnToggleTgToken.Width = 116;
            _btnToggleTgToken.Height = 34;
            _btnToggleTgToken.Margin = new Thickness(8, 0, 0, 0);
            _btnToggleTgToken.ToolTip = "Tampilkan atau sembunyikan Token Bot di layar";
            _btnToggleTgToken.Click += delegate
            {
                _tgTokenVisible = !_tgTokenVisible;
                _suppressNotifyEvents = true;
                try
                {
                    if (_tgTokenVisible)
                    {
                        _txtTgToken.Text = _pwdTgToken.Password ?? string.Empty;
                        _pwdTgToken.Visibility = Visibility.Collapsed;
                        _txtTgToken.Visibility = Visibility.Visible;
                        _btnToggleTgToken.Content = "Sembunyikan";
                    }
                    else
                    {
                        _pwdTgToken.Password = _txtTgToken.Text ?? string.Empty;
                        _txtTgToken.Visibility = Visibility.Collapsed;
                        _pwdTgToken.Visibility = Visibility.Visible;
                        _btnToggleTgToken.Content = "Lihat";
                    }
                }
                finally { _suppressNotifyEvents = false; }
            };
            DockPanel.SetDock(_btnToggleTgToken, Dock.Right);
            tokenRowHost.Children.Add(_btnToggleTgToken);

            Grid tokenInputHost = new Grid();
            _pwdTgToken = MakeUniformPasswordBox();
            _pwdTgToken.PasswordChanged += delegate
            {
                if (_suppressNotifyEvents) return;
                _suppressNotifyEvents = true;
                try { _txtTgToken.Text = _pwdTgToken.Password ?? string.Empty; }
                finally { _suppressNotifyEvents = false; }
                _notifyDirtyByUser = true;
                _tgTextDirtyByUser = true;
                RefreshNotifySegment();
                QueueAutoSaveTelegram(650);
            };
            _pwdTgToken.LostFocus += delegate { if (_tgTextDirtyByUser) QueueAutoSaveTelegram(80); };
            _pwdTgToken.KeyDown += delegate(object s, KeyEventArgs ke) { if (ke.Key == Key.Enter) { QueueAutoSaveTelegram(50); ke.Handled = true; } };
            _txtTgToken = MakeUniformTextBox();
            _txtTgToken.Visibility = Visibility.Collapsed;
            _txtTgToken.TextChanged += delegate
            {
                if (_suppressNotifyEvents) return;
                _suppressNotifyEvents = true;
                try { _pwdTgToken.Password = _txtTgToken.Text ?? string.Empty; }
                finally { _suppressNotifyEvents = false; }
                _notifyDirtyByUser = true;
                _tgTextDirtyByUser = true;
                RefreshNotifySegment();
                QueueAutoSaveTelegram(650);
            };
            _txtTgToken.LostFocus += delegate { if (_tgTextDirtyByUser) QueueAutoSaveTelegram(80); };
            _txtTgToken.KeyDown += delegate(object s, KeyEventArgs ke) { if (ke.Key == Key.Enter) { QueueAutoSaveTelegram(50); ke.Handled = true; } };
            tokenInputHost.Children.Add(_pwdTgToken);
            tokenInputHost.Children.Add(_txtTgToken);
            tokenRowHost.Children.Add(tokenInputHost);
            tgFields.Children.Add(MakeUniformElementRow("Token Bot", "Token API dari @BotFather", tokenRowHost));

            // Row 2: Chat ID + Ambil ID
            DockPanel chatIdRowHost = new DockPanel();
            Button btnDetectChatId = UiTheme.MakeSecondaryButton("Ambil ID", new Thickness(0));
            btnDetectChatId.Width = 116;
            btnDetectChatId.Height = 34;
            btnDetectChatId.Margin = new Thickness(8, 0, 0, 0);
            btnDetectChatId.ToolTip = "Ambil Chat ID otomatis setelah Anda kirim /start ke bot Telegram";
            btnDetectChatId.Click += OnDetectTelegramChatIdClick;
            DockPanel.SetDock(btnDetectChatId, Dock.Right);
            chatIdRowHost.Children.Add(btnDetectChatId);

            _txtTgChatId = MakeUniformTextBox();
            _txtTgChatId.TextChanged += delegate
            {
                if (_suppressNotifyEvents) return;
                _notifyDirtyByUser = true;
                _tgTextDirtyByUser = true;
                RefreshNotifySegment();
                QueueAutoSaveTelegram(650);
            };
            _txtTgChatId.LostFocus += delegate { if (_tgTextDirtyByUser) QueueAutoSaveTelegram(80); };
            _txtTgChatId.KeyDown += delegate(object s, KeyEventArgs ke) { if (ke.Key == Key.Enter) { QueueAutoSaveTelegram(50); ke.Handled = true; } };
            chatIdRowHost.Children.Add(_txtTgChatId);
            tgFields.Children.Add(MakeUniformElementRow("Chat ID", "ID chat pribadi atau grup tujuan", chatIdRowHost));

            // Row 3: ID Admin Grup (optional security filter for Telegram Group chats)
            DockPanel adminIdHost = new DockPanel();
            Button btnDetectAdminId = UiTheme.MakeSecondaryButton("ID Saya", new Thickness(0));
            btnDetectAdminId.Width = 116;
            btnDetectAdminId.Height = 34;
            btnDetectAdminId.Margin = new Thickness(8, 0, 0, 0);
            btnDetectAdminId.ToolTip = "Ambil User ID Anda dari pesan terakhir ke bot";
            btnDetectAdminId.Click += OnDetectAdminUserIdClick;
            DockPanel.SetDock(btnDetectAdminId, Dock.Right);
            adminIdHost.Children.Add(btnDetectAdminId);

            _txtTgAdminIds = MakeUniformTextBox();
            _txtTgAdminIds.FontFamily = UiTheme.MonoFont;
            _txtTgAdminIds.FontSize = 12;
            _txtTgAdminIds.ToolTip = "Kosong = semua anggota chat utama bisa mengontrol. Isi User ID admin (pisah koma) agar hanya admin tersebut yang bisa mengontrol di grup maupun lewat pesan privat langsung ke bot.";
            _txtTgAdminIds.TextChanged += delegate
            {
                if (_suppressNotifyEvents) return;
                _notifyDirtyByUser = true;
                _tgTextDirtyByUser = true;
                RefreshNotifySegment();
                QueueAutoSaveTelegram(650);
            };
            _txtTgAdminIds.LostFocus += delegate { if (_tgTextDirtyByUser) QueueAutoSaveTelegram(80); };
            _txtTgAdminIds.KeyDown += delegate(object s, KeyEventArgs ke) { if (ke.Key == Key.Enter) { QueueAutoSaveTelegram(50); ke.Handled = true; } };
            adminIdHost.Children.Add(_txtTgAdminIds);
            tgFields.Children.Add(MakeUniformElementRow("ID Admin Bot", "Opsional · grup & chat privat (pisah koma)", adminIdHost));

            // Row 4A: Webhook URL (optional, Standalone mode)
            _txtWebhookUrl = MakeUniformTextBox();
            _txtWebhookUrl.TextChanged += delegate
            {
                if (_suppressNotifyEvents) return;
                _notifyDirtyByUser = true;
                _tgTextDirtyByUser = true;
                RefreshNotifySegment();
                QueueAutoSaveTelegram(650);
            };
            _txtWebhookUrl.LostFocus += delegate { if (_tgTextDirtyByUser) QueueAutoSaveTelegram(80); };
            _txtWebhookUrl.KeyDown += delegate(object s, KeyEventArgs ke) { if (ke.Key == Key.Enter) { QueueAutoSaveTelegram(50); ke.Handled = true; } };
            _rowWebhook = MakeUniformFieldRow("Webhook URL", "Opsional · Discord, Slack, atau server", _txtWebhookUrl);
            tgFields.Children.Add(_rowWebhook);

            // Row 4B: Peringatan Offline (Server mode, crisp single-line inset bar aligned with 2x2 grid below)
            Border offlineBar = new Border
            {
                Height = 34,
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 0, 3, 0)
            };
            DockPanel offlineDock = new DockPanel();
            _btnOfflineAlertOff = UiTheme.MakeSegmentBtn("Mati", 46);
            _btnOfflineAlertOff.Height = 24;
            _btnOfflineAlertOff.Padding = new Thickness(10, 1, 10, 1);
            _btnOfflineAlertOff.Click += delegate { _offlineAlertDraft = false; _notifyDirtyByUser = true; RefreshNotifySegment(); QueueAutoSaveTelegram(180); };
            _btnOfflineAlertOn = UiTheme.MakeSegmentBtn("Aktif", 46);
            _btnOfflineAlertOn.Height = 24;
            _btnOfflineAlertOn.Padding = new Thickness(10, 1, 10, 1);
            _btnOfflineAlertOn.Click += delegate { _offlineAlertDraft = true; _notifyDirtyByUser = true; RefreshNotifySegment(); QueueAutoSaveTelegram(180); };
            Border offlineSeg = UiTheme.WrapSegmentedGroup(_btnOfflineAlertOff, _btnOfflineAlertOn);
            offlineSeg.VerticalAlignment = VerticalAlignment.Center;
            DockPanel.SetDock(offlineSeg, Dock.Right);
            offlineDock.Children.Add(offlineSeg);
            offlineDock.Children.Add(new TextBlock
            {
                Text = "Hanya saat PC Klien terputus tak wajar >3 menit (shutdown/sleep normal diabaikan)",
                Foreground = UiTheme.TextBody,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new Thickness(0, 0, 10, 0)
            });
            offlineBar.Child = offlineDock;
            _rowOfflineAlert = MakeUniformElementRow("Peringatan Offline", "Hanya putus tak wajar (>3 mnt)", offlineBar);
            _rowOfflineAlert.Visibility = Visibility.Collapsed;
            tgFields.Children.Add(_rowOfflineAlert);

            // Row 5: Opsi Bukti & Remote (clean symmetrical 2x2 inset toggle tile grid)
            Grid captureGrid = new Grid();
            captureGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            captureGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            captureGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            captureGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            captureGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(6) });
            captureGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border tileShot = MakeTelegramToggleTile(
                "Foto Layar", "Foto layar saat pelanggaran",
                out _btnShotOff, out _btnShotOn,
                delegate(bool val) { _shotOnViolationDraft = val; _notifyDirtyByUser = true; RefreshNotifySegment(); QueueAutoSaveTelegram(180); });
            Grid.SetRow(tileShot, 0); Grid.SetColumn(tileShot, 0);
            captureGrid.Children.Add(tileShot);

            Border tileCam = MakeTelegramToggleTile(
                "Foto Webcam", "Foto kamera tambahan saat pelanggaran",
                out _btnCamOff, out _btnCamOn,
                delegate(bool val) { _webcamOnViolationDraft = val; _notifyDirtyByUser = true; RefreshNotifySegment(); QueueAutoSaveTelegram(180); });
            Grid.SetRow(tileCam, 0); Grid.SetColumn(tileCam, 2);
            captureGrid.Children.Add(tileCam);

            Border tileBoot = MakeTelegramToggleTile(
                "Laporan Boot", "Boot normal (Safe Mode selalu melapor)",
                out _btnBootOff, out _btnBootOn,
                delegate(bool val) { _bootNotifyDraft = val; _notifyDirtyByUser = true; RefreshNotifySegment(); QueueAutoSaveTelegram(180); });
            Grid.SetRow(tileBoot, 2); Grid.SetColumn(tileBoot, 0);
            captureGrid.Children.Add(tileBoot);

            Border tileRemote = MakeTelegramToggleTile(
                "Kontrol Remote", "Terima perintah lewat chat bot",
                out _btnTgBotOff, out _btnTgBotOn,
                delegate(bool val) { _tgRemoteDraft = val; _notifyDirtyByUser = true; RefreshNotifySegment(); QueueAutoSaveTelegram(180); });
            Grid.SetRow(tileRemote, 2); Grid.SetColumn(tileRemote, 2);
            captureGrid.Children.Add(tileRemote);

            Grid rowCapture = new Grid { Margin = new Thickness(0) };
            rowCapture.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(242) });
            rowCapture.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            rowCapture.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            StackPanel capLeft = new StackPanel { VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 5, 0, 0) };
            capLeft.Children.Add(new TextBlock { Text = "Opsi Bukti & Remote", Foreground = UiTheme.TextBody, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            capLeft.Children.Add(new TextBlock { Text = "Pelanggaran, boot, dan kendali bot", Foreground = UiTheme.TextDim, FontSize = 11 });
            Grid.SetColumn(capLeft, 0);
            rowCapture.Children.Add(capLeft);
            Grid.SetColumn(captureGrid, 2);
            rowCapture.Children.Add(captureGrid);
            tgFields.Children.Add(rowCapture);

            _txtTgFooterRoleHint = new TextBlock
            {
                Text = string.Empty,
                Foreground = UiTheme.AmberFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(258, 8, 0, 0),
                Visibility = Visibility.Collapsed
            };
            tgFields.Children.Add(_txtTgFooterRoleHint);

            tgBody.Child = tgFields;
            tgOuter.Children.Add(tgBody);
            tgCard.Child = tgOuter;
            main.Children.Add(tgCard);

            // Card 2: Ringkasan Perintah Cepat Telegram (structured 2x4 clickable inset table)
            Border cmdCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel cmdOuter = new StackPanel();
            Border cmdTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 7, 20, 7)
            };
            Grid cmdHdr = new Grid();
            cmdHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            cmdHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock cmdTitle = new TextBlock { Text = "Perintah Cepat Telegram", Foreground = UiTheme.TextWhite, FontSize = 13, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(cmdTitle, 0);
            cmdHdr.Children.Add(cmdTitle);
            _txtTgCmdSubtitle = new TextBlock { Text = "Mode Mandiri · klik perintah untuk salin", Foreground = UiTheme.TextDim, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Stretch, TextAlignment = TextAlignment.Right };
            Grid.SetColumn(_txtTgCmdSubtitle, 1);
            cmdHdr.Children.Add(_txtTgCmdSubtitle);
            cmdTop.Child = cmdHdr;
            cmdOuter.Children.Add(cmdTop);

            Border cmdBody = new Border { Padding = new Thickness(16, 8, 16, 8) };
            Grid cmdHost = new Grid();

            _gridTgCmdServer = BuildQuickCommandGrid(new string[,] {
                { "/menu",            "Tampilkan menu tombol cepat" },
                { "/pc",              "Daftar PC & grup" },
                { "/kontrol [GRUP]",  "Kontrol massal semua PC / grup" },
                { "/cari NAMA",       "Cari PC via nama atau grup" },
                { "/pin",             "PIN Sementara (buka 15 menit)" },
                { "/pesan TEKS",      "Kirim pesan ke layar PC" },
                { "/restart ID",      "Restart PC Klien (jeda 30 detik)" },
                { "/shutdown ID",     "Matikan PC Klien (jeda 30 detik)" }
            });
            _gridTgCmdServer.Visibility = Visibility.Collapsed;
            cmdHost.Children.Add(_gridTgCmdServer);

            _gridTgCmdStandalone = BuildQuickCommandGrid(new string[,] {
                { "/menu",            "Tampilkan menu tombol cepat" },
                { "/panel",           "Panel kontrol PC ini" },
                { "/pin",             "PIN Sementara (buka 15 menit)" },
                { "/ketat",           "Aktifkan Mode Ketat" },
                { "/kantor",          "Aktifkan Mode Kantor / Ujian" },
                { "/unlock15",        "Buka USB sementara 15 menit" },
                { "/screen",          "Ambil foto layar" },
                { "/pesan TEKS",      "Tampilkan pesan di layar PC" }
            });
            cmdHost.Children.Add(_gridTgCmdStandalone);

            cmdBody.Child = cmdHost;
            cmdOuter.Children.Add(cmdBody);
            cmdCard.Child = cmdOuter;
            main.Children.Add(cmdCard);

            sv.Content = main;
            return sv;
        }

        private static Border MakeTelegramToggleTile(string title, string subtitle, out Button btnOff, out Button btnOn, Action<bool> onToggle)
        {
            Border tile = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(11, 5, 7, 5)
            };
            DockPanel dock = new DockPanel();

            btnOff = UiTheme.MakeSegmentBtn("Mati", 46);
            btnOff.Click += delegate { if (onToggle != null) onToggle(false); };
            btnOn = UiTheme.MakeSegmentBtn("Aktif", 46);
            btnOn.Click += delegate { if (onToggle != null) onToggle(true); };
            Border seg = UiTheme.WrapSegmentedGroup(btnOff, btnOn);
            seg.VerticalAlignment = VerticalAlignment.Center;
            DockPanel.SetDock(seg, Dock.Right);
            dock.Children.Add(seg);

            StackPanel txtCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
            txtCol.Children.Add(new TextBlock
            {
                Text = title,
                Foreground = UiTheme.TextWhite,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            txtCol.Children.Add(new TextBlock
            {
                Text = subtitle,
                Foreground = UiTheme.TextDim,
                FontSize = 10.5,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            dock.Children.Add(txtCol);
            tile.Child = dock;
            return tile;
        }

        private UIElement BuildQuickCommandGrid(string[,] cmds)
        {
            Border box = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7)
            };

            Grid cmdGrid = new Grid();
            cmdGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cmdGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1) });
            cmdGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            int rows = cmds.GetLength(0) / 2;
            for (int r = 0; r < rows; r++)
            {
                if (r > 0)
                {
                    cmdGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1) });
                }
                cmdGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            }

            // Center vertical divider
            Border midV = new Border { Background = UiTheme.BorderSubtle };
            Grid.SetColumn(midV, 1);
            Grid.SetRow(midV, 0);
            Grid.SetRowSpan(midV, rows * 2 - 1);
            cmdGrid.Children.Add(midV);

            // Horizontal row dividers
            for (int r = 1; r < rows; r++)
            {
                Border hLine = new Border { Background = UiTheme.BorderSubtle };
                Grid.SetRow(hLine, r * 2 - 1);
                Grid.SetColumn(hLine, 0);
                Grid.SetColumnSpan(hLine, 3);
                cmdGrid.Children.Add(hLine);
            }

            for (int r = 0; r < rows; r++)
            {
                int gridRow = r * 2;
                for (int c = 0; c < 2; c++)
                {
                    int idx = r * 2 + c;
                    string cmdStr = cmds[idx, 0];
                    string descStr = cmds[idx, 1];

                    Border cellBg = new Border
                    {
                        Background = Brushes.Transparent,
                        Padding = new Thickness(12, 5.5, 12, 5.5),
                        Cursor = Cursors.Hand,
                        ToolTip = "Klik untuk menyalin: " + cmdStr
                    };
                    cellBg.MouseEnter += delegate { cellBg.Background = UiTheme.BgCardHover; };
                    cellBg.MouseLeave += delegate { cellBg.Background = Brushes.Transparent; };
                    cellBg.MouseLeftButtonDown += delegate
                    {
                        CopyTextSafe(cmdStr, "Perintah disalin: " + cmdStr);
                    };

                    DockPanel cell = new DockPanel();
                    Border cmdPill = new Border
                    {
                        Background = UiTheme.BgInput,
                        BorderBrush = UiTheme.BorderCard,
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(5),
                        Padding = new Thickness(8, 3, 8, 3),
                        MinWidth = 136,
                        Margin = new Thickness(0, 0, 12, 0),
                        VerticalAlignment = VerticalAlignment.Center,
                        Child = new TextBlock
                        {
                            Text = cmdStr,
                            FontFamily = UiTheme.MonoFont,
                            FontSize = 11.5,
                            FontWeight = FontWeights.SemiBold,
                            Foreground = UiTheme.AccentText,
                            HorizontalAlignment = HorizontalAlignment.Center
                        }
                    };
                    DockPanel.SetDock(cmdPill, Dock.Left);
                    cell.Children.Add(cmdPill);

                    cell.Children.Add(new TextBlock
                    {
                        Text = descStr,
                        FontSize = 11.5,
                        Foreground = UiTheme.TextBody,
                        TextTrimming = TextTrimming.CharacterEllipsis,
                        VerticalAlignment = VerticalAlignment.Center
                    });

                    cellBg.Child = cell;
                    Grid.SetRow(cellBg, gridRow);
                    Grid.SetColumn(cellBg, c == 0 ? 0 : 2);
                    cmdGrid.Children.Add(cellBg);
                }
            }

            box.Child = cmdGrid;
            return box;
        }

        private string GetDraftBotToken()
        {
            string raw = _tgTokenVisible
                ? (_txtTgToken != null ? _txtTgToken.Text : string.Empty)
                : (_pwdTgToken != null ? _pwdTgToken.Password : (_txtTgToken != null ? _txtTgToken.Text : string.Empty));
            return UsbEngine.NormalizeTelegramBotToken(raw ?? string.Empty);
        }

        private void SetDraftBotToken(string token)
        {
            string v = token ?? string.Empty;
            if (_txtTgToken != null) _txtTgToken.Text = v;
            if (_pwdTgToken != null) _pwdTgToken.Password = v;
        }

        // ====================================================================
        // TAB 6: JARINGAN LAN (SERVER & KLIEN)
        // ====================================================================

        private UIElement BuildFleetPage()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(24, 14, 24, 16), 660, Visibility.Visible);

            // Card 1: Peran & Identitas PC
            Border idCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel idOuter = new StackPanel();

            Border idTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 12, 20, 12)
            };
            DockPanel idHdr = new DockPanel();

            Border idChip = UiIcons.MakeSubtleChip(UiIcons.Globe, 32, 15.5, UiTheme.TextBody);
            idChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(idChip, Dock.Left);
            idHdr.Children.Add(idChip);

            _badgeFleetStatus = new Border
            {
                CornerRadius = new CornerRadius(11),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 4, 10, 4),
                VerticalAlignment = VerticalAlignment.Center,
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderCard
            };
            StackPanel flBadgeRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _dotFleetStatus = new Ellipse { Width = 6, Height = 6, Fill = UiTheme.TextDim, Margin = new Thickness(0, 0, 6, 0) };
            _txtFleetStatus = new TextBlock { Text = "ID: ------ · Menunggu Izin", FontSize = 11.5, FontWeight = FontWeights.SemiBold, Foreground = UiTheme.TextBody };
            flBadgeRow.Children.Add(_dotFleetStatus);
            flBadgeRow.Children.Add(_txtFleetStatus);
            _badgeFleetStatus.Child = flBadgeRow;
            DockPanel.SetDock(_badgeFleetStatus, Dock.Right);
            idHdr.Children.Add(_badgeFleetStatus);

            StackPanel idTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            idTitleCol.Children.Add(new TextBlock { Text = "Peran & Identitas PC", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            idTitleCol.Children.Add(new TextBlock { Text = "Pilih peran PC ini di jaringan.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextWrapping = TextWrapping.Wrap });
            idHdr.Children.Add(idTitleCol);
            idTop.Child = idHdr;
            idOuter.Children.Add(idTop);

            Border idBody = new Border { Padding = new Thickness(20, 13, 20, 13) };
            StackPanel idFields = new StackPanel();

            _btnRoleStandalone = UiTheme.MakeSegmentBtn("Mandiri", 88);
            _btnRoleStandalone.Click += delegate { _fleetRoleDraft = "Standalone"; _notifyDirtyByUser = true; RefreshNotifySegment(); };
            _btnRoleCoordinator = UiTheme.MakeSegmentBtn("Server", 88);
            _btnRoleCoordinator.Click += delegate { _fleetRoleDraft = "Coordinator"; _notifyDirtyByUser = true; RefreshNotifySegment(); };
            _btnRoleAgent = UiTheme.MakeSegmentBtn("Klien", 88);
            _btnRoleAgent.Click += delegate { _fleetRoleDraft = "Agent"; _notifyDirtyByUser = true; RefreshNotifySegment(); };
            Border roleSeg = UiTheme.WrapSegmentedGroup(_btnRoleStandalone, _btnRoleCoordinator, _btnRoleAgent);
            roleSeg.HorizontalAlignment = HorizontalAlignment.Left;
            idFields.Children.Add(MakeUniformElementRow("Peran PC", "Mandiri, Server LAN, atau Klien", roleSeg));

            // Nama PC & Grup side by side on a wide spacious row
            Grid aliasGroupGrid = new Grid { VerticalAlignment = VerticalAlignment.Center };
            aliasGroupGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            aliasGroupGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            aliasGroupGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            aliasGroupGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            aliasGroupGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _txtPcAlias = MakeUniformTextBox();
            _txtPcAlias.FontFamily = UiTheme.MonoFont;
            _txtPcAlias.FontSize = 12;
            _txtPcAlias.ToolTip = "Nama tampilan PC di Daftar Klien & Telegram (contoh: MEJA-01, KASIR-1)";
            _txtPcAlias.TextChanged += delegate { if (_suppressNotifyEvents) return; _notifyDirtyByUser = true; _netTextDirtyByUser = true; RefreshNotifySegment(); };
            Grid.SetColumn(_txtPcAlias, 0);
            aliasGroupGrid.Children.Add(_txtPcAlias);

            TextBlock lblGrpInline = new TextBlock { Text = "Grup:", Foreground = UiTheme.TextBody, FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(lblGrpInline, 2);
            aliasGroupGrid.Children.Add(lblGrpInline);

            _txtPcGroup = MakeUniformTextBox();
            _txtPcGroup.FontFamily = UiTheme.MonoFont;
            _txtPcGroup.FontSize = 12;
            _txtPcGroup.ToolTip = "Label ruangan/grup untuk kontrol banyak PC (contoh: LAB-1, KASIR, KANTOR)";
            _txtPcGroup.TextChanged += delegate { if (_suppressNotifyEvents) return; _notifyDirtyByUser = true; _netTextDirtyByUser = true; RefreshNotifySegment(); };
            Grid.SetColumn(_txtPcGroup, 4);
            aliasGroupGrid.Children.Add(_txtPcGroup);

            FrameworkElement rowIdent = MakeUniformElementRow("Nama PC & Grup", "Tampil di Daftar Klien & Telegram", aliasGroupGrid) as FrameworkElement;
            if (rowIdent != null) rowIdent.Margin = new Thickness(0);
            idFields.Children.Add(rowIdent);

            idBody.Child = idFields;
            idOuter.Children.Add(idBody);
            idCard.Child = idOuter;
            main.Children.Add(idCard);

            // Card 2A: Server LAN (spacious, 1 field per row, zero clipping)
            Border coordCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel coordOuter = new StackPanel();
            Border coordTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 12, 20, 12) };
            StackPanel coordHdr = new StackPanel();
            coordHdr.Children.Add(new TextBlock { Text = "Pengaturan Server", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            coordHdr.Children.Add(new TextBlock { Text = "Kelola semua PC Klien di LAN dan sinkronkan kebijakan otomatis.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextWrapping = TextWrapping.Wrap });
            coordTop.Child = coordHdr;
            coordOuter.Children.Add(coordTop);

            Border coordBody = new Border { Padding = new Thickness(20, 13, 20, 15) };
            StackPanel coordFields = new StackPanel();

            StackPanel portInline = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtHubPort = MakeUniformTextBox();
            _txtHubPort.Width = 104;
            _txtHubPort.FontFamily = UiTheme.MonoFont;
            _txtHubPort.FontSize = 12;
            _txtHubPort.TextAlignment = TextAlignment.Center;
            _txtHubPort.TextChanged += delegate { if (_suppressNotifyEvents) return; _notifyDirtyByUser = true; _netTextDirtyByUser = true; RefreshNotifySegment(); };
            portInline.Children.Add(_txtHubPort);
            portInline.Children.Add(new TextBlock { Text = "TCP lokal (Firewall otomatis)", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
            coordFields.Children.Add(MakeUniformElementRow("Port Server", "Default 47821", portInline));

            DockPanel lanRowHost = new DockPanel();
            Button btnCopyLan = UiTheme.MakeSecondaryButton("Salin", new Thickness(0));
            btnCopyLan.Width = 116;
            btnCopyLan.Height = 34;
            btnCopyLan.Margin = new Thickness(8, 0, 0, 0);
            btnCopyLan.Click += delegate
            {
                string addr = _txtHubLanAddr != null ? (_txtHubLanAddr.Text ?? string.Empty).Trim() : string.Empty;
                if (!string.IsNullOrEmpty(addr)) CopyTextSafe(addr, "Alamat Server disalin");
            };
            DockPanel.SetDock(btnCopyLan, Dock.Right);
            lanRowHost.Children.Add(btnCopyLan);

            _txtHubLanAddr = MakeUniformTextBox();
            _txtHubLanAddr.FontFamily = UiTheme.MonoFont;
            _txtHubLanAddr.FontSize = 12;
            _txtHubLanAddr.IsReadOnly = true;
            lanRowHost.Children.Add(_txtHubLanAddr);
            coordFields.Children.Add(MakeUniformElementRow("Alamat Server", "Masukkan di PC Klien", lanRowHost));

            DockPanel keyRowHost = new DockPanel();
            Button btnCopyKey = UiTheme.MakeSecondaryButton("Salin", new Thickness(0));
            btnCopyKey.Width = 116;
            btnCopyKey.Height = 34;
            btnCopyKey.Margin = new Thickness(8, 0, 0, 0);
            btnCopyKey.Click += delegate
            {
                string k = _currentState != null ? (_currentState.FleetSecretKey ?? string.Empty).Trim() : string.Empty;
                if (string.IsNullOrEmpty(k))
                {
                    ModernDialog.ShowWarn(this, "Belum Disimpan", "Klik Simpan dulu agar Kunci Koneksi dibuat otomatis.");
                    return;
                }
                CopyTextSafe(k, "Kunci Koneksi disalin");
            };
            DockPanel.SetDock(btnCopyKey, Dock.Right);
            keyRowHost.Children.Add(btnCopyKey);

            _txtHubKeyReadonly = MakeUniformTextBox();
            _txtHubKeyReadonly.FontFamily = UiTheme.MonoFont;
            _txtHubKeyReadonly.FontSize = 12;
            _txtHubKeyReadonly.IsReadOnly = true;
            keyRowHost.Children.Add(_txtHubKeyReadonly);
            FrameworkElement rowHubKey = MakeUniformElementRow("Kunci Koneksi", "Autentikasi & enkripsi LAN", keyRowHost) as FrameworkElement;
            if (rowHubKey != null) rowHubKey.Margin = new Thickness(0, 0, 0, 4);
            coordFields.Children.Add(rowHubKey);

            coordFields.Children.Add(new Border
            {
                Height = 1,
                Background = UiTheme.BorderSubtle,
                Margin = new Thickness(0, 8, 0, 11)
            });

            DockPanel coordFooter = new DockPanel();
            StackPanel coordBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(coordBtns, Dock.Right);
            _btnExportAgentCfg = UiTheme.MakeSecondaryButton("Buat File Klien", new Thickness(14, 0, 14, 0));
            _btnExportAgentCfg.Height = 34;
            _btnExportAgentCfg.Margin = new Thickness(0, 0, 8, 0);
            _btnExportAgentCfg.ToolTip = "Ekspor file .usblock khusus PC Klien (berisi Alamat Server & Kunci Koneksi, tanpa Token Bot)";
            _btnExportAgentCfg.Click += OnExportAgentConfigClick;
            coordBtns.Children.Add(_btnExportAgentCfg);

            _btnSaveCoord = MakeUniformActionButton("Simpan", UiTheme.PrimaryBg, UiTheme.PrimaryFg, UiTheme.PrimaryBd);
            _btnSaveCoord.Click += OnSaveNotificationClick;
            coordBtns.Children.Add(_btnSaveCoord);
            coordFooter.Children.Add(coordBtns);

            _txtRolePendingCoord = new TextBlock
            {
                Text = "Perubahan peran belum diterapkan",
                Foreground = UiTheme.AmberFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            coordFooter.Children.Add(_txtRolePendingCoord);
            coordFields.Children.Add(coordFooter);

            coordBody.Child = coordFields;
            coordOuter.Children.Add(coordBody);
            coordCard.Child = coordOuter;
            _cardFleetCoord = coordCard;
            _cardFleetCoord.Visibility = Visibility.Collapsed;
            main.Children.Add(_cardFleetCoord);

            // Card 2B: Klien (Koneksi ke Server LAN)
            Border agCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel agOuter = new StackPanel();
            Border agTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 12, 20, 12) };
            StackPanel agHdr = new StackPanel();
            agHdr.Children.Add(new TextBlock { Text = "Koneksi ke Server LAN", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            agHdr.Children.Add(new TextBlock { Text = "Terhubung ke PC Server tanpa Token Bot di PC ini.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            agTop.Child = agHdr;
            agOuter.Children.Add(agTop);

            Border agBody = new Border { Padding = new Thickness(20, 13, 20, 15) };
            StackPanel agFields = new StackPanel();

            DockPanel agentUrlHost = new DockPanel();
            Button btnTestHub = UiTheme.MakeSecondaryButton("Tes Koneksi", new Thickness(0));
            btnTestHub.Width = 116;
            btnTestHub.Height = 34;
            btnTestHub.Margin = new Thickness(8, 0, 0, 0);
            btnTestHub.Click += OnTestHubConnectionClick;
            DockPanel.SetDock(btnTestHub, Dock.Right);
            agentUrlHost.Children.Add(btnTestHub);

            _txtAgentHubUrl = MakeUniformTextBox();
            _txtAgentHubUrl.FontFamily = UiTheme.MonoFont;
            _txtAgentHubUrl.ToolTip = "Alamat IP & port PC Server di LAN (contoh: http://192.168.1.10:47821)";
            _txtAgentHubUrl.TextChanged += delegate { if (_suppressNotifyEvents) return; _notifyDirtyByUser = true; _netTextDirtyByUser = true; RefreshNotifySegment(); };
            agentUrlHost.Children.Add(_txtAgentHubUrl);
            agFields.Children.Add(MakeUniformElementRow("Alamat Server", "Contoh: http://192.168.1.10:47821", agentUrlHost));

            DockPanel agentKeyHost = new DockPanel();
            _btnToggleAgentKey = UiTheme.MakeSecondaryButton("Lihat", new Thickness(0));
            _btnToggleAgentKey.Width = 116;
            _btnToggleAgentKey.Height = 34;
            _btnToggleAgentKey.Margin = new Thickness(8, 0, 0, 0);
            _btnToggleAgentKey.ToolTip = "Tampilkan atau sembunyikan Kunci Koneksi Server LAN";
            _btnToggleAgentKey.Click += delegate
            {
                _agentKeyVisible = !_agentKeyVisible;
                _suppressNotifyEvents = true;
                try
                {
                    if (_agentKeyVisible)
                    {
                        _txtAgentFleetKey.Text = _pwdAgentFleetKey.Password ?? string.Empty;
                        _pwdAgentFleetKey.Visibility = Visibility.Collapsed;
                        _txtAgentFleetKey.Visibility = Visibility.Visible;
                        _btnToggleAgentKey.Content = "Sembunyikan";
                    }
                    else
                    {
                        _pwdAgentFleetKey.Password = _txtAgentFleetKey.Text ?? string.Empty;
                        _txtAgentFleetKey.Visibility = Visibility.Collapsed;
                        _pwdAgentFleetKey.Visibility = Visibility.Visible;
                        _btnToggleAgentKey.Content = "Lihat";
                    }
                }
                finally { _suppressNotifyEvents = false; }
            };
            DockPanel.SetDock(_btnToggleAgentKey, Dock.Right);
            agentKeyHost.Children.Add(_btnToggleAgentKey);

            Grid agentKeyInputHost = new Grid();
            _pwdAgentFleetKey = MakeUniformPasswordBox();
            _pwdAgentFleetKey.ToolTip = "Kunci Koneksi dari PC Server (tersembunyi)";
            _pwdAgentFleetKey.PasswordChanged += delegate
            {
                if (_suppressNotifyEvents) return;
                _suppressNotifyEvents = true;
                try { _txtAgentFleetKey.Text = _pwdAgentFleetKey.Password ?? string.Empty; }
                finally { _suppressNotifyEvents = false; }
                _notifyDirtyByUser = true;
                _netTextDirtyByUser = true;
                RefreshNotifySegment();
            };
            _txtAgentFleetKey = MakeUniformTextBox();
            _txtAgentFleetKey.FontFamily = UiTheme.MonoFont;
            _txtAgentFleetKey.Visibility = Visibility.Collapsed;
            _txtAgentFleetKey.ToolTip = "Kunci Koneksi dari PC Server (otomatis terisi jika impor .usblock Klien)";
            _txtAgentFleetKey.TextChanged += delegate
            {
                if (_suppressNotifyEvents) return;
                _suppressNotifyEvents = true;
                try { _pwdAgentFleetKey.Password = _txtAgentFleetKey.Text ?? string.Empty; }
                finally { _suppressNotifyEvents = false; }
                _notifyDirtyByUser = true;
                _netTextDirtyByUser = true;
                RefreshNotifySegment();
            };
            agentKeyInputHost.Children.Add(_pwdAgentFleetKey);
            agentKeyInputHost.Children.Add(_txtAgentFleetKey);
            agentKeyHost.Children.Add(agentKeyInputHost);
            agFields.Children.Add(MakeUniformElementRow("Kunci Koneksi", "Dari PC Server (tersembunyi)", agentKeyHost));

            _txtAgentStatusDetail = new TextBlock
            {
                Text = "Simpan lalu tunggu persetujuan Admin.",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
            Border agentStatusStrip = new Border
            {
                Height = 34,
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(11, 0, 11, 0),
                Child = _txtAgentStatusDetail
            };
            FrameworkElement rowAgStatus = MakeUniformElementRow("Status Koneksi", "Persetujuan di Server / Telegram", agentStatusStrip) as FrameworkElement;
            if (rowAgStatus != null) rowAgStatus.Margin = new Thickness(0, 0, 0, 4);
            agFields.Children.Add(rowAgStatus);

            agFields.Children.Add(new Border
            {
                Height = 1,
                Background = UiTheme.BorderSubtle,
                Margin = new Thickness(0, 8, 0, 11)
            });

            DockPanel agFooter = new DockPanel();
            StackPanel agBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(agBtns, Dock.Right);
            _btnRequestEnrollAgent = UiTheme.MakeSecondaryButton("Minta Izin Admin", new Thickness(14, 0, 14, 0));
            _btnRequestEnrollAgent.Height = 34;
            _btnRequestEnrollAgent.Margin = new Thickness(0, 0, 8, 0);
            _btnRequestEnrollAgent.ToolTip = "Kirim ulang permintaan izin pendaftaran PC ini ke PC Server (Daftar Klien) & Telegram Admin";
            _btnRequestEnrollAgent.Click += OnRequestEnrollmentClick;
            agBtns.Children.Add(_btnRequestEnrollAgent);

            _btnSaveAgent = MakeUniformActionButton("Simpan", UiTheme.PrimaryBg, UiTheme.PrimaryFg, UiTheme.PrimaryBd);
            _btnSaveAgent.Click += OnSaveNotificationClick;
            agBtns.Children.Add(_btnSaveAgent);
            agFooter.Children.Add(agBtns);

            _txtRolePendingAgent = new TextBlock
            {
                Text = "Perubahan peran belum diterapkan",
                Foreground = UiTheme.AmberFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            agFooter.Children.Add(_txtRolePendingAgent);
            agFields.Children.Add(agFooter);

            agBody.Child = agFields;
            agOuter.Children.Add(agBody);
            agCard.Child = agOuter;
            _cardFleetAgent = agCard;
            _cardFleetAgent.Visibility = Visibility.Collapsed;
            main.Children.Add(_cardFleetAgent);

            // Card 2C: Standalone Info Card
            Border stCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel stOuter = new StackPanel();
            Border stTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 12, 20, 12) };
            StackPanel stHdr = new StackPanel();
            stHdr.Children.Add(new TextBlock { Text = "Mode Mandiri", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            stHdr.Children.Add(new TextBlock { Text = "Berdiri sendiri tanpa jaringan Server/Klien.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            stTop.Child = stHdr;
            stOuter.Children.Add(stTop);

            Border stBody = new Border { Padding = new Thickness(20, 13, 20, 15) };
            StackPanel stStack = new StackPanel();
            Border stNote = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14, 10, 14, 10),
                Margin = new Thickness(0, 0, 0, 12)
            };
            stNote.Child = new TextBlock
            {
                Text = "Untuk mengelola banyak PC sekaligus, pilih Server di PC utama lalu pilih Klien di komputer lain.",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                LineHeight = 18,
                TextWrapping = TextWrapping.Wrap
            };
            stStack.Children.Add(stNote);

            DockPanel stFooter = new DockPanel();
            StackPanel stBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(stBtns, Dock.Right);
            _btnRequestEnrollStand = UiTheme.MakeSecondaryButton("Minta Izin Admin", new Thickness(14, 0, 14, 0));
            _btnRequestEnrollStand.Height = 34;
            _btnRequestEnrollStand.Margin = new Thickness(0, 0, 8, 0);
            _btnRequestEnrollStand.Visibility = Visibility.Collapsed;
            _btnRequestEnrollStand.ToolTip = "Kirim ulang permintaan izin pendaftaran PC ini ke Telegram Admin";
            _btnRequestEnrollStand.Click += OnRequestEnrollmentClick;
            stBtns.Children.Add(_btnRequestEnrollStand);

            _btnSaveStand = MakeUniformActionButton("Simpan", UiTheme.PrimaryBg, UiTheme.PrimaryFg, UiTheme.PrimaryBd);
            _btnSaveStand.Click += OnSaveNotificationClick;
            stBtns.Children.Add(_btnSaveStand);
            stFooter.Children.Add(stBtns);

            _txtRolePendingStand = new TextBlock
            {
                Text = "Perubahan peran belum diterapkan",
                Foreground = UiTheme.AmberFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            stFooter.Children.Add(_txtRolePendingStand);
            stStack.Children.Add(stFooter);

            stBody.Child = stStack;
            stOuter.Children.Add(stBody);
            stCard.Child = stOuter;
            _cardFleetStandalone = stCard;
            main.Children.Add(_cardFleetStandalone);

            sv.Content = main;
            return sv;
        }

        // ====================================================================
        // TAB 7: PIN & CADANGAN PENGATURAN
        // ====================================================================

        private UIElement BuildPinAndBackupPage()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(24, 14, 24, 16), 740, Visibility.Visible);
            main.Children.Add(MakeManagedByServerBanner("Mode Klien · PIN dikelola dari PC Server."));

            // Card 1: PIN Pengaman (+ live 6-digit PIN Sementara readout in Standalone mode when PIN is active)
            Border pinCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel pinOuter = new StackPanel();

            Border pinTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel pinHdr = new DockPanel();

            Border pinChip = UiIcons.MakeSubtleChip(UiIcons.Key, 32, 15.5, UiTheme.TextBody);
            pinChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(pinChip, Dock.Left);
            pinHdr.Children.Add(pinChip);

            _btnLocalPinOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnLocalPinOff.Click += OnLocalPinSwitchOffClick;
            _btnLocalPinOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnLocalPinOn.Click += OnLocalPinSwitchOnClick;
            Border pinSeg = UiTheme.WrapSegmentedGroup(_btnLocalPinOff, _btnLocalPinOn);
            pinSeg.VerticalAlignment = VerticalAlignment.Center;
            _clientReadOnlyTargets.Add(pinSeg);
            DockPanel.SetDock(pinSeg, Dock.Right);
            pinHdr.Children.Add(pinSeg);

            StackPanel pinTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            pinTitleCol.Children.Add(new TextBlock { Text = "PIN Pengaman", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            _txtLocalPinSubtitle = new TextBlock { Text = "Kunci akses pengaturan di PC ini.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            pinTitleCol.Children.Add(_txtLocalPinSubtitle);
            pinHdr.Children.Add(pinTitleCol);
            pinTop.Child = pinHdr;
            pinOuter.Children.Add(pinTop);

            Border pinBody = new Border { Padding = new Thickness(20, 12, 20, 12) };
            StackPanel pinFields = new StackPanel();
            _pinEditFieldsContainer = pinFields;
            _clientReadOnlyTargets.Add(_pinEditFieldsContainer);

            // Row 1: Atur PIN (PIN lama [jika aktif] + PIN baru + Konfirmasi + Simpan)
            Grid pinInputRow = new Grid();
            _colLocalPinOld = new ColumnDefinition { Width = new GridLength(0) };
            _colLocalPinOldGap = new ColumnDefinition { Width = new GridLength(0) };
            pinInputRow.ColumnDefinitions.Add(_colLocalPinOld);
            pinInputRow.ColumnDefinitions.Add(_colLocalPinOldGap);
            pinInputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pinInputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            pinInputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pinInputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            pinInputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(116) });

            _pwdOld = MakeUniformPasswordBox();
            _pwdNew1 = MakeUniformPasswordBox();
            _pwdNew2 = MakeUniformPasswordBox();

            Grid pOldHost = new Grid { Visibility = Visibility.Collapsed };
            TextBlock pOldPh = new TextBlock { Text = "PIN lama", Foreground = UiTheme.TextDim, FontSize = 12, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
            pOldHost.Children.Add(_pwdOld);
            pOldHost.Children.Add(pOldPh);
            Grid.SetColumn(pOldHost, 0);
            pinInputRow.Children.Add(pOldHost);
            _localPinOldHost = pOldHost;

            Grid p1Host = new Grid();
            TextBlock p1Ph = new TextBlock { Text = "PIN baru", Foreground = UiTheme.TextDim, FontSize = 12, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
            p1Host.Children.Add(_pwdNew1);
            p1Host.Children.Add(p1Ph);
            Grid.SetColumn(p1Host, 2);
            pinInputRow.Children.Add(p1Host);

            Grid p2Host = new Grid();
            TextBlock p2Ph = new TextBlock { Text = "Konfirmasi PIN", Foreground = UiTheme.TextDim, FontSize = 12, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
            p2Host.Children.Add(_pwdNew2);
            p2Host.Children.Add(p2Ph);
            Grid.SetColumn(p2Host, 4);
            pinInputRow.Children.Add(p2Host);

            _btnSavePin = MakeUniformActionButton("Simpan", UiTheme.PrimaryBg, UiTheme.PrimaryFg, UiTheme.PrimaryBd);
            _btnSavePin.Click += OnSavePinClick;
            Grid.SetColumn(_btnSavePin, 6);
            pinInputRow.Children.Add(_btnSavePin);

            _txtPinMatchHint = new TextBlock
            {
                Text = string.Empty,
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                Margin = new Thickness(232, 4, 0, 0),
                Visibility = Visibility.Collapsed
            };
            _pwdOld.PasswordChanged += delegate
            {
                pOldPh.Visibility = string.IsNullOrEmpty(_pwdOld.Password) ? Visibility.Visible : Visibility.Collapsed;
                _pwdOld.BorderBrush = UiTheme.BorderCard;
            };
            _pwdNew1.PasswordChanged += delegate
            {
                p1Ph.Visibility = string.IsNullOrEmpty(_pwdNew1.Password) ? Visibility.Visible : Visibility.Collapsed;
                UpdatePinInlineValidation(_pwdNew1, _pwdNew2, _txtPinMatchHint, true);
            };
            _pwdNew2.PasswordChanged += delegate
            {
                p2Ph.Visibility = string.IsNullOrEmpty(_pwdNew2.Password) ? Visibility.Visible : Visibility.Collapsed;
                UpdatePinInlineValidation(_pwdNew1, _pwdNew2, _txtPinMatchHint, true);
            };
            _pwdOld.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter) { _pwdNew1.Focus(); ke.Handled = true; }
            };
            _pwdNew1.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter) { _pwdNew2.Focus(); ke.Handled = true; }
            };
            _pwdNew2.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter) { OnSavePinClick(_btnSavePin, null); ke.Handled = true; }
            };

            Grid pinRow = new Grid { Margin = new Thickness(0) };
            pinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(216) });
            pinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            pinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel pinLeft = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            pinLeft.Children.Add(new TextBlock { Text = "Atur PIN", Foreground = UiTheme.TextBody, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            pinLeft.Children.Add(new TextBlock { Text = "Minimal 4 karakter", Foreground = UiTheme.TextDim, FontSize = 11 });
            Grid.SetColumn(pinLeft, 0);
            pinRow.Children.Add(pinLeft);

            pinInputRow.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(pinInputRow, 2);
            pinRow.Children.Add(pinInputRow);

            pinFields.Children.Add(pinRow);
            pinFields.Children.Add(_txtPinMatchHint);

            // Row 2: Live 6-digit PIN Sementara (visible only in Standalone mode when PIN is active)
            StackPanel tempPinSection = new StackPanel { Visibility = Visibility.Collapsed };
            tempPinSection.Children.Add(new Border
            {
                Height = 1,
                Background = UiTheme.BorderSubtle,
                Margin = new Thickness(0, 11, 0, 11)
            });

            DockPanel tempPinHost = new DockPanel();
            Button btnGenLocalTemp = MakeUniformActionButton("Buat Baru", UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd);
            btnGenLocalTemp.Margin = new Thickness(8, 0, 0, 0);
            btnGenLocalTemp.ToolTip = "Buat PIN Sementara baru";
            btnGenLocalTemp.Click += OnGenerateLocalTempPinClick;
            DockPanel.SetDock(btnGenLocalTemp, Dock.Right);
            tempPinHost.Children.Add(btnGenLocalTemp);

            StackPanel tempCodeInline = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtServerTempPin = MakeUniformTextBox();
            _txtServerTempPin.Width = 136;
            _txtServerTempPin.IsReadOnly = true;
            _txtServerTempPin.TextAlignment = TextAlignment.Center;
            _txtServerTempPin.FontFamily = UiTheme.MonoFont;
            _txtServerTempPin.FontSize = 15;
            _txtServerTempPin.FontWeight = FontWeights.Bold;
            _txtServerTempPin.Foreground = UiTheme.TextWhite;
            _txtServerTempPin.ToolTip = "Sekali pakai · sama dengan /pin Telegram";
            tempCodeInline.Children.Add(_txtServerTempPin);

            _txtServerTempPinHint = new TextBlock
            {
                Text = "Sisa 05:00",
                Foreground = UiTheme.TextDim,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Margin = new Thickness(12, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            tempCodeInline.Children.Add(_txtServerTempPinHint);
            tempPinHost.Children.Add(tempCodeInline);

            Grid tempPinRow = new Grid { Margin = new Thickness(0) };
            tempPinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(216) });
            tempPinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            tempPinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel tempPinLeft = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            tempPinLeft.Children.Add(new TextBlock { Text = "PIN Sementara", Foreground = UiTheme.TextBody, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            tempPinLeft.Children.Add(new TextBlock { Text = "Berlaku 5 menit · buka USB 15 menit", Foreground = UiTheme.TextDim, FontSize = 11 });
            Grid.SetColumn(tempPinLeft, 0);
            tempPinRow.Children.Add(tempPinLeft);

            tempPinHost.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(tempPinHost, 2);
            tempPinRow.Children.Add(tempPinHost);

            tempPinSection.Children.Add(tempPinRow);
            _rowServerTempPin = tempPinSection;
            pinFields.Children.Add(_rowServerTempPin);

            pinBody.Child = pinFields;
            pinOuter.Children.Add(pinBody);
            pinCard.Child = pinOuter;
            main.Children.Add(pinCard);

            // Card 2: Perangkat Kunci Admin (Unified Global Master Key — Server + semua Klien saat mode Server)
            Border mkCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel mkOuter = new StackPanel();

            Border mkTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel mkHdr = new DockPanel();
            Border mkChip = UiIcons.MakeSubtleChip(UiIcons.Key, 32, 15.5, UiTheme.AccentText);
            mkChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(mkChip, Dock.Left);
            mkHdr.Children.Add(mkChip);

            _btnLocalMkOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnLocalMkOff.Click += OnLocalMkSwitchOffClick;
            _btnLocalMkOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnLocalMkOn.Click += OnLocalMkSwitchOnClick;
            _segLocalMkSwitch = UiTheme.WrapSegmentedGroup(_btnLocalMkOff, _btnLocalMkOn);
            _segLocalMkSwitch.VerticalAlignment = VerticalAlignment.Center;
            _clientReadOnlyTargets.Add(_segLocalMkSwitch);
            DockPanel.SetDock(_segLocalMkSwitch, Dock.Right);
            mkHdr.Children.Add(_segLocalMkSwitch);

            StackPanel mkTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            mkTitleCol.Children.Add(new TextBlock { Text = "Perangkat Kunci Admin", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            _txtGlobalMkSubtitle = new TextBlock
            {
                Text = "Buka USB & lewati PIN saat menancap · klik kanan untuk tambah atau hapus.",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(0, 1, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            mkTitleCol.Children.Add(_txtGlobalMkSubtitle);
            mkHdr.Children.Add(mkTitleCol);
            mkTop.Child = mkHdr;
            mkOuter.Children.Add(mkTop);

            _pnlGlobalMkBody = new Border { Padding = new Thickness(16, 12, 16, 12), Visibility = Visibility.Collapsed };
            Grid mkListHost = new Grid { Height = 176 };
            _lstGlobalMkCandidates = MakeModernListBox();
            _lstGlobalMkCandidates.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Delete && !IsClientRoleActive())
                {
                    ListBoxItem lbi = _lstGlobalMkCandidates.SelectedItem as ListBoxItem;
                    if (lbi == null) return;
                    MasterKeyItem mk = lbi.Tag as MasterKeyItem;
                    if (mk != null) { ke.Handled = true; RemoveLocalMasterKeyItem(mk.Name, mk.InstanceId, mk.HardwareId, mk.Serial); return; }
                    ConnectedUsbItem ci = lbi.Tag as ConnectedUsbItem;
                    if (ci != null && IsConnectedItemInLocalMasterKeyList(ci)) { ke.Handled = true; RemoveLocalMasterKeyItem(ci.Name, ci.InstanceId, ci.HardwareId, ci.SerialNumber); }
                }
            };
            mkListHost.Children.Add(_lstGlobalMkCandidates);

            _emptyGlobalMkCandidates = new TextBlock
            {
                Text = "Belum ada perangkat USB terhubung. Colokkan flashdisk lalu klik kanan untuk menjadikannya Kunci Admin.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            mkListHost.Children.Add(_emptyGlobalMkCandidates);
            _pnlGlobalMkBody.Child = mkListHost;
            mkOuter.Children.Add(_pnlGlobalMkBody);

            mkCard.Child = mkOuter;
            main.Children.Add(mkCard);

            // Card 3: Cadangan Pengaturan (.usblock) — compact single-row card matching Kunci Sistem
            Border bkCard = UiTheme.MakeCard(new Thickness(0), new Thickness(20, 12, 20, 12));
            DockPanel bkDock = new DockPanel();

            Border bkChip = UiIcons.MakeSubtleChip(UiIcons.HardDrive, 32, 15.5, UiTheme.TextBody);
            bkChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(bkChip, Dock.Left);
            bkDock.Children.Add(bkChip);

            StackPanel bkBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(bkBtns, Dock.Right);

            _btnExportCfg = MakeUniformActionButton("Ekspor", UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd);
            _btnExportCfg.Margin = new Thickness(0, 0, 8, 0);
            _btnExportCfg.ToolTip = "Ekspor cadangan pengaturan (.usblock terenkripsi AES-256)";
            _btnExportCfg.Click += OnExportConfigClick;
            _clientReadOnlyTargets.Add(_btnExportCfg);
            bkBtns.Children.Add(_btnExportCfg);

            Button btnImportCfg = MakeUniformActionButton("Impor", UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd);
            btnImportCfg.ToolTip = "Impor pengaturan atau file konfigurasi PC Klien (.usblock)";
            btnImportCfg.Click += OnImportConfigClick;
            bkBtns.Children.Add(btnImportCfg);
            bkDock.Children.Add(bkBtns);

            StackPanel bkTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            bkTitleCol.Children.Add(new TextBlock { Text = "Cadangan Pengaturan (.usblock)", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            _txtBackupRoleNote = new TextBlock
            {
                Text = "Ekspor atau impor konfigurasi terenkripsi AES-256.",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(0, 1, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            bkTitleCol.Children.Add(_txtBackupRoleNote);
            bkDock.Children.Add(bkTitleCol);

            bkCard.Child = bkDock;
            main.Children.Add(bkCard);

            sv.Content = main;
            return sv;
        }

        private static TextBox MakeUniformTextBox()
        {
            TextBox tb = UiTheme.MakeStyledTextBox();
            tb.Height = 34;
            tb.Padding = new Thickness(11, 0, 11, 0);
            tb.VerticalContentAlignment = VerticalAlignment.Center;
            return tb;
        }

        private static PasswordBox MakeUniformPasswordBox()
        {
            PasswordBox pb = UiTheme.MakeStyledPasswordBox();
            pb.Height = 34;
            pb.Padding = new Thickness(11, 0, 11, 0);
            pb.VerticalContentAlignment = VerticalAlignment.Center;
            return pb;
        }

        private static Button MakeUniformActionButton(string text, Brush bg, Brush fg, Brush border)
        {
            Button b = UiTheme.MakeButton(text, bg, fg, border, new Thickness(0));
            b.Width = 116;
            b.Height = 34;
            return b;
        }

        private static UIElement MakeUniformFieldRow(string label, string hint, Control inputControl)
        {
            Grid row = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(242) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(new TextBlock { Text = label, Foreground = UiTheme.TextBody, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            left.Children.Add(new TextBlock { Text = hint, Foreground = UiTheme.TextDim, FontSize = 11 });
            Grid.SetColumn(left, 0);
            row.Children.Add(left);

            inputControl.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(inputControl, 2);
            row.Children.Add(inputControl);

            return row;
        }

    }
}
