// UI/MainWindow.LogsAndAbout.cs - Activity Logs, USB Forensics, Quarantine, About Page & Shared Row/Card Builders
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
        // TAB 6: LOG AKTIVITAS, RIWAYAT FORENSIK USB & MANAJER KARANTINA
        // ====================================================================

        private UIElement BuildLogPage()
        {
            DockPanel pageWrap = new DockPanel { Margin = new Thickness(24, 14, 24, 16) };
            UIElement logCliBanner = MakeManagedByServerBanner("Mode Klien · Audit file & hapus log dikelola dari PC Server.");
            DockPanel.SetDock(logCliBanner, Dock.Top);
            pageWrap.Children.Add(logCliBanner);

            // Outer Top Bar: Responsive Sub-Tabs + Audit File USB switch (wraps cleanly below 640px)
            Grid outerSubBar = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            outerSubBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            outerSubBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            outerSubBar.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            outerSubBar.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            DockPanel.SetDock(outerSubBar, Dock.Top);

            _btnSubLogs = UiTheme.MakeSegmentBtn("Log Aktivitas", 108);
            _btnSubLogs.Click += delegate { SwitchLogSubView(0); };
            _btnSubHistory = UiTheme.MakeSegmentBtn("Riwayat USB", 102);
            _btnSubHistory.Click += delegate { SwitchLogSubView(1); };
            _btnSubQuarantine = UiTheme.MakeSegmentBtn("Karantina File", 108);
            _btnSubQuarantine.Click += delegate { SwitchLogSubView(2); };
            Border subSeg = UiTheme.WrapSegmentedGroup(_btnSubLogs, _btnSubHistory, _btnSubQuarantine);
            subSeg.HorizontalAlignment = HorizontalAlignment.Left;
            Grid.SetRow(subSeg, 0);
            Grid.SetColumn(subSeg, 0);
            outerSubBar.Children.Add(subSeg);

            StackPanel auditWrap = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right };
            auditWrap.Children.Add(new TextBlock
            {
                Text = "Audit File USB",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 9, 0),
                VerticalAlignment = VerticalAlignment.Center
            });

            _btnAuditOff = UiTheme.MakeSegmentBtn("Mati", 52);
            _btnAuditOff.Click += delegate
            {
                if (IsClientRoleActive()) return;
                RunAsync("Mematikan audit file...", delegate
                {
                    _engine.SetFileAuditEnabled(false);
                    if (_fileAuditor != null) _fileAuditor.SyncMountedUsbDrives();
                }, "Audit file USB dimatikan");
            };
            _btnAuditOn = UiTheme.MakeSegmentBtn("Aktif", 54);
            _btnAuditOn.Click += delegate
            {
                if (IsClientRoleActive()) return;
                RunAsync("Mengaktifkan audit file...", delegate
                {
                    _engine.SetFileAuditEnabled(true);
                    if (_fileAuditor != null) _fileAuditor.SyncMountedUsbDrives();
                }, "Audit file USB aktif");
            };
            Border auditSeg = UiTheme.WrapSegmentedGroup(_btnAuditOff, _btnAuditOn);
            auditWrap.Children.Add(auditSeg);
            _pnlAuditFileControls = auditWrap;
            _clientReadOnlyTargets.Add(_pnlAuditFileControls);
            Grid.SetRow(auditWrap, 0);
            Grid.SetColumn(auditWrap, 1);
            outerSubBar.Children.Add(auditWrap);

            outerSubBar.SizeChanged += delegate
            {
                bool narrow = outerSubBar.ActualWidth > 10 && outerSubBar.ActualWidth < 590;
                Grid.SetRow(auditWrap, narrow ? 1 : 0);
                Grid.SetColumn(auditWrap, narrow ? 0 : 1);
                Grid.SetColumnSpan(auditWrap, narrow ? 2 : 1);
                auditWrap.HorizontalAlignment = narrow ? HorizontalAlignment.Left : HorizontalAlignment.Right;
                auditWrap.Margin = narrow ? new Thickness(0, 8, 0, 0) : new Thickness(0);
            };
            pageWrap.Children.Add(outerSubBar);

            // Main Card with Clean Separated Header Bar + Content Area
            Grid g = new Grid();
            Border logCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            DockPanel logDock = new DockPanel();

            Border logHdrBorder = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(16, 10, 16, 10)
            };
            DockPanel.SetDock(logHdrBorder, Dock.Top);
            Grid logHdr = new Grid();
            logHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            logHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            logHdr.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            logHdr.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // Right Action Buttons (swaps cleanly per sub-view)
            Grid rightHost = new Grid { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right };
            Grid.SetRow(rightHost, 0);
            Grid.SetColumn(rightHost, 1);

            // 1) Actions for Log Aktivitas
            _pnlToolsLogs = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnExportCsv = UiTheme.MakeSecondaryButton("Ekspor", new Thickness(15, 0, 15, 0));
            btnExportCsv.Height = 32;
            btnExportCsv.Margin = new Thickness(0, 0, 8, 0);
            btnExportCsv.Click += OnExportLogsCsvClick;
            _pnlToolsLogs.Children.Add(btnExportCsv);

            _btnClearLog = UiTheme.MakeSecondaryButton("Bersihkan", new Thickness(14, 0, 14, 0));
            _btnClearLog.Height = 32;
            _btnClearLog.Click += delegate
            {
                if (IsClientRoleActive()) return;
                if (!ModernDialog.Confirm(this, "Bersihkan Log", "Hapus semua catatan log saat ini?")) return;
                RunAsync("Membersihkan log...", delegate { _engine.ClearLogs(); }, "Log dibersihkan");
            };
            _clientReadOnlyTargets.Add(_btnClearLog);
            _pnlToolsLogs.Children.Add(_btnClearLog);
            rightHost.Children.Add(_pnlToolsLogs);

            // 2) Actions for Riwayat USB
            _pnlToolsHistory = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Visibility = Visibility.Collapsed };
            _btnHistBlacklist = UiTheme.MakeDangerButton("Blacklist", new Thickness(14, 0, 14, 0));
            _btnHistBlacklist.Height = 32;
            _btnHistBlacklist.Margin = new Thickness(0, 0, 8, 0);
            _btnHistBlacklist.IsEnabled = false;
            _btnHistBlacklist.ToolTip = "Blokir permanen perangkat terpilih dari riwayat meskipun sudah dicabut";
            _btnHistBlacklist.Click += OnBlacklistFromHistoryClick;
            _pnlToolsHistory.Children.Add(_btnHistBlacklist);

            Button btnExportHist = UiTheme.MakeSecondaryButton("Ekspor CSV", new Thickness(15, 0, 15, 0));
            btnExportHist.Height = 32;
            btnExportHist.Margin = new Thickness(0, 0, 8, 0);
            btnExportHist.Click += OnExportHistoryCsvClick;
            _pnlToolsHistory.Children.Add(btnExportHist);

            _btnClearHist = UiTheme.MakeDangerButton("Hapus Riwayat", new Thickness(14, 0, 14, 0));
            _btnClearHist.Height = 32;
            _btnClearHist.Click += delegate
            {
                if (IsClientRoleActive()) return;
                if (!ModernDialog.Confirm(this, "Hapus Riwayat USB", "Bersihkan seluruh catatan riwayat koneksi perangkat USB?")) return;
                RunAsync("Membersihkan riwayat...", delegate { _engine.ClearUsbHistory(); }, "Riwayat USB dibersihkan");
            };
            _clientReadOnlyTargets.Add(_btnClearHist);
            _pnlToolsHistory.Children.Add(_btnClearHist);
            rightHost.Children.Add(_pnlToolsHistory);

            // 3) Actions for Karantina File
            _pnlToolsQuarantine = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Visibility = Visibility.Collapsed };
            _btnQuarRestore = UiTheme.MakePrimaryButton("Pulihkan File", new Thickness(15, 0, 15, 0));
            _btnQuarRestore.Height = 32;
            _btnQuarRestore.Margin = new Thickness(0, 0, 8, 0);
            _btnQuarRestore.IsEnabled = false;
            _btnQuarRestore.Click += OnRestoreQuarantineClick;
            _clientReadOnlyTargets.Add(_btnQuarRestore);
            _pnlToolsQuarantine.Children.Add(_btnQuarRestore);

            _btnQuarDelete = UiTheme.MakeDangerButton("Hapus", new Thickness(15, 0, 15, 0));
            _btnQuarDelete.Height = 32;
            _btnQuarDelete.Margin = new Thickness(0, 0, 8, 0);
            _btnQuarDelete.IsEnabled = false;
            _btnQuarDelete.Click += OnDeleteQuarantineClick;
            _clientReadOnlyTargets.Add(_btnQuarDelete);
            _pnlToolsQuarantine.Children.Add(_btnQuarDelete);

            _btnQuarClearAll = UiTheme.MakeSecondaryButton("Kosongkan", new Thickness(14, 0, 14, 0));
            _btnQuarClearAll.Height = 32;
            _btnQuarClearAll.IsEnabled = false;
            _btnQuarClearAll.Click += OnClearQuarantineClick;
            _clientReadOnlyTargets.Add(_btnQuarClearAll);
            _pnlToolsQuarantine.Children.Add(_btnQuarClearAll);
            rightHost.Children.Add(_pnlToolsQuarantine);

            logHdr.Children.Add(rightHost);

            // Left: Spacious Search Box (Tab 0) + Crisp Count Label
            StackPanel logLeft = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            Border searchWrap = new Border
            {
                Background = UiTheme.BgInput,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Height = 32,
                Padding = new Thickness(10, 0, 6, 0),
                Margin = new Thickness(0, 0, 12, 0),
                Width = 280
            };
            DockPanel searchInner = new DockPanel { VerticalAlignment = VerticalAlignment.Center };
            UIElement sIco = UiIcons.Make(UiIcons.Search, 13, UiTheme.TextDim, 2.0);
            DockPanel.SetDock(sIco, Dock.Left);
            searchInner.Children.Add(sIco);

            Grid searchBoxGrid = new Grid();
            TextBlock searchHint = new TextBlock
            {
                Text = "Cari log...",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                Margin = new Thickness(7, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false
            };
            _txtLogFilter = new TextBox
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = UiTheme.TextWhite,
                CaretBrush = UiTheme.TextWhite,
                FontSize = 12,
                Padding = new Thickness(6, 0, 4, 0),
                VerticalContentAlignment = VerticalAlignment.Center
            };
            UIElement btnClearLogSearch = MakeSearchClearChip(_txtLogFilter);
            DockPanel.SetDock(btnClearLogSearch, Dock.Right);
            searchInner.Children.Add(btnClearLogSearch);

            _txtLogFilter.TextChanged += delegate
            {
                bool empty = string.IsNullOrEmpty(_txtLogFilter.Text);
                searchHint.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
                btnClearLogSearch.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
                PopulateFilteredLogs();
            };
            _txtLogFilter.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape && !string.IsNullOrEmpty(_txtLogFilter.Text))
                {
                    _txtLogFilter.Clear();
                    ke.Handled = true;
                }
            };
            searchBoxGrid.Children.Add(searchHint);
            searchBoxGrid.Children.Add(_txtLogFilter);
            searchInner.Children.Add(searchBoxGrid);
            searchWrap.Child = searchInner;
            _pnlLogSearchWrap = searchWrap;
            logLeft.Children.Add(searchWrap);

            _txtLogSubCount = new TextBlock
            {
                Text = "0 / 200 log",
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center
            };
            logLeft.Children.Add(_txtLogSubCount);
            Grid.SetRow(logLeft, 0);
            Grid.SetColumn(logLeft, 0);
            logHdr.Children.Add(logLeft);
            logHdrBorder.SizeChanged += delegate
            {
                bool narrow = logHdrBorder.ActualWidth > 10 && logHdrBorder.ActualWidth < 660;
                Grid.SetRow(rightHost, narrow ? 1 : 0);
                Grid.SetColumn(rightHost, narrow ? 0 : 1);
                Grid.SetColumnSpan(rightHost, narrow ? 2 : 1);
                rightHost.HorizontalAlignment = narrow ? HorizontalAlignment.Left : HorizontalAlignment.Right;
                rightHost.Margin = narrow ? new Thickness(0, 8, 0, 0) : new Thickness(0);
                searchWrap.Width = narrow ? 220 : 280;
            };
            logHdrBorder.Child = logHdr;
            logDock.Children.Add(logHdrBorder);

            // Content Views Host inside padded body
            Border logBodyWrap = new Border { Padding = new Thickness(12, 10, 12, 12) };
            Grid viewsBody = new Grid();

            // View 0: Structured Logs
            _lstLogs = MakeModernListBox();
            _viewLogsHost = _lstLogs;
            viewsBody.Children.Add(_viewLogsHost);

            // View 1: USB Forensic Device History
            DockPanel histPanel = new DockPanel { Visibility = Visibility.Collapsed };
            Border histHdrStrip = MakeColumnStripBorder();
            histHdrStrip.CornerRadius = new CornerRadius(6, 6, 0, 0);
            histHdrStrip.BorderThickness = new Thickness(1, 1, 1, 0);
            Grid hhGrid = MakeHistoryTableGrid();
            AddTableHeaderCell(hhGrid, 0, "TERAKHIR DICOLOK");
            AddTableHeaderCell(hhGrid, 1, "NAMA PERANGKAT");
            AddTableHeaderCell(hhGrid, 2, "KATEGORI");
            AddTableHeaderCell(hhGrid, 3, "HARDWARE ID & SERIAL");
            AddTableHeaderCell(hhGrid, 4, "AKUN PENGGUNA");
            AddTableHeaderCell(hhGrid, 5, "COLOK");
            TextBlock hhSt = new TextBlock { Text = "STATUS", Foreground = UiTheme.TextDim, FontSize = 10.5, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Right };
            Grid.SetColumn(hhSt, 6);
            hhGrid.Children.Add(hhSt);
            histHdrStrip.Child = hhGrid;
            DockPanel.SetDock(histHdrStrip, Dock.Top);
            histPanel.Children.Add(histHdrStrip);

            Grid histListWrap = new Grid();
            _lstUsbHistory = MakeModernListBox();
            _lstUsbHistory.SelectionChanged += delegate
            {
                if (_btnHistBlacklist != null) _btnHistBlacklist.IsEnabled = CanMutateLocalDevicesInCurrentRole() && (_lstUsbHistory.SelectedItem != null);
            };
            histListWrap.Children.Add(_lstUsbHistory);
            _emptyUsbHistory = new TextBlock
            {
                Text = "Belum ada riwayat perangkat USB.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            histListWrap.Children.Add(_emptyUsbHistory);
            histPanel.Children.Add(histListWrap);
            histPanel.Visibility = Visibility.Visible;
            // V19-M10: Allow horizontal scroll below 740px so the 7-column forensic USB history table never crushes columns
            ScrollViewer histScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Visibility = Visibility.Collapsed,
                Content = histPanel
            };
            histPanel.HorizontalAlignment = HorizontalAlignment.Left;
            Action syncHistWidth = delegate
            {
                double vp = histScroll.ViewportWidth;
                if (vp <= 10.0) return;
                double w = Math.Floor(vp);
                histPanel.Width = w < 860 ? 860 : w;
            };
            histScroll.SizeChanged += delegate { syncHistWidth(); };
            histScroll.Loaded += delegate { syncHistWidth(); };
            histScroll.ScrollChanged += delegate(object s, ScrollChangedEventArgs se)
            {
                if (Math.Abs(se.ViewportWidthChange) > 0.1 || double.IsNaN(histPanel.Width)) syncHistWidth();
            };
            _viewHistoryHost = histScroll;
            viewsBody.Children.Add(_viewHistoryHost);

            // View 2: Quarantine File Manager
            DockPanel quarPanel = new DockPanel { Visibility = Visibility.Visible };
            Border quarHdrStrip = MakeColumnStripBorder();
            quarHdrStrip.CornerRadius = new CornerRadius(6, 6, 0, 0);
            quarHdrStrip.BorderThickness = new Thickness(1, 1, 1, 0);
            Grid qhGrid = MakeQuarantineTableGrid();
            AddTableHeaderCell(qhGrid, 0, "WAKTU KARANTINA");
            AddTableHeaderCell(qhGrid, 1, "NAMA FILE ASLI");
            AddTableHeaderCell(qhGrid, 2, "ASAL DRIVE & LOKASI AWAL");
            TextBlock qhSz = new TextBlock { Text = "UKURAN", Foreground = UiTheme.TextDim, FontSize = 10.5, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Right };
            Grid.SetColumn(qhSz, 3);
            qhGrid.Children.Add(qhSz);
            quarHdrStrip.Child = qhGrid;
            DockPanel.SetDock(quarHdrStrip, Dock.Top);
            quarPanel.Children.Add(quarHdrStrip);

            Grid quarListWrap = new Grid();
            _lstQuarantine = MakeModernListBox();
            _lstQuarantine.SelectionChanged += delegate { UpdateQuarantineButtonStates(); };
            quarListWrap.Children.Add(_lstQuarantine);
            _emptyQuarantine = new TextBlock
            {
                Text = "Karantina kosong.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false
            };
            quarListWrap.Children.Add(_emptyQuarantine);
            quarPanel.Children.Add(quarListWrap);
            // V20-H13: Allow horizontal scroll below 640px so Quarantine table columns never crush
            ScrollViewer quarScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Visibility = Visibility.Collapsed,
                Content = quarPanel
            };
            quarPanel.HorizontalAlignment = HorizontalAlignment.Left;
            Action syncQuarWidth = delegate
            {
                double vp = quarScroll.ViewportWidth;
                if (vp <= 10.0) return;
                double w = Math.Floor(vp);
                quarPanel.Width = w < 640 ? 640 : w;
            };
            quarScroll.SizeChanged += delegate { syncQuarWidth(); };
            quarScroll.Loaded += delegate { syncQuarWidth(); };
            quarScroll.ScrollChanged += delegate(object s, ScrollChangedEventArgs se)
            {
                if (Math.Abs(se.ViewportWidthChange) > 0.1 || double.IsNaN(quarPanel.Width)) syncQuarWidth();
            };
            _viewQuarantineHost = quarScroll;
            viewsBody.Children.Add(_viewQuarantineHost);

            logBodyWrap.Child = viewsBody;
            logDock.Children.Add(logBodyWrap);
            SwitchLogSubView(0);

            logCard.Child = logDock;
            g.Children.Add(logCard);
            pageWrap.Children.Add(g);
            return pageWrap;
        }

        private static Grid MakeHistoryTableGrid()
        {
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(122) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.25, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(90) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.35, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(145) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(56) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(94) });
            return g;
        }

        private static Grid MakeQuarantineTableGrid()
        {
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(124) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.5, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(86) });
            return g;
        }

        private void SwitchLogSubView(int subIndex)
        {
            _logSubViewIndex = subIndex;
            StyleSegmentBtn(_btnSubLogs,       subIndex == 0, "Blue");
            StyleSegmentBtn(_btnSubHistory,    subIndex == 1, "Blue");
            StyleSegmentBtn(_btnSubQuarantine, subIndex == 2, "Blue");

            if (_viewLogsHost != null)       _viewLogsHost.Visibility       = subIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (_viewHistoryHost != null)    _viewHistoryHost.Visibility    = subIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            if (_viewQuarantineHost != null) _viewQuarantineHost.Visibility = subIndex == 2 ? Visibility.Visible : Visibility.Collapsed;

            if (_pnlLogSearchWrap != null)     _pnlLogSearchWrap.Visibility     = subIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (_pnlAuditFileControls != null) _pnlAuditFileControls.Visibility = subIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (_pnlToolsLogs != null)         _pnlToolsLogs.Visibility         = subIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (_pnlToolsHistory != null)      _pnlToolsHistory.Visibility      = subIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            if (_pnlToolsQuarantine != null)   _pnlToolsQuarantine.Visibility   = subIndex == 2 ? Visibility.Visible : Visibility.Collapsed;

            RefreshLogHeaderSubtitle();
        }

        private void RefreshLogHeaderSubtitle()
        {
            if (_txtLogSubCount == null || _currentState == null) return;
            if (_logSubViewIndex == 0)
            {
                string q = (_txtLogFilter != null ? _txtLogFilter.Text : string.Empty).Trim();
                _txtLogSubCount.Text = string.IsNullOrEmpty(q)
                    ? string.Format("{0} / {1} log", _currentState.LogEntries.Count, UsbEngine.MaxLogEntries)
                    : string.Format("{0} hasil", _lastFilteredLogCount);
            }
            else if (_logSubViewIndex == 1)
            {
                _txtLogSubCount.Text = string.Format("{0} perangkat tercatat", _currentState.UsbHistory.Count);
            }
            else
            {
                _txtLogSubCount.Text = string.Format("{0} file dikarantina", _currentState.QuarantineItems.Count);
            }
        }

        private void UpdateQuarantineButtonStates()
        {
            if (IsClientRoleActive())
            {
                if (_btnQuarRestore != null) _btnQuarRestore.IsEnabled = false;
                if (_btnQuarDelete != null) _btnQuarDelete.IsEnabled = false;
                if (_btnQuarClearAll != null) _btnQuarClearAll.IsEnabled = false;
                return;
            }
            bool hasSel = (_lstQuarantine != null && _lstQuarantine.SelectedItem != null);
            bool hasAny = (_currentState != null && _currentState.QuarantineItems.Count > 0);
            if (_btnQuarRestore != null) _btnQuarRestore.IsEnabled = hasSel;
            if (_btnQuarDelete != null)  _btnQuarDelete.IsEnabled  = hasSel;
            if (_btnQuarClearAll != null) _btnQuarClearAll.IsEnabled = hasAny;
        }

        // ====================================================================
        // TAB 6: TENTANG APLIKASI & KONTAK PENGEMBANG
        // ====================================================================

        private UIElement BuildAboutPage()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(24, 14, 24, 16), 740, Visibility.Visible);

            // 1. Card Pengenalan Aplikasi & Lisensi Open Source
            Border appCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel appOuter = new StackPanel();

            Border appTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 13, 20, 12)
            };
            DockPanel appHdr = new DockPanel();

            Border appBadgeIcon = new Border
            {
                Width = 36,
                Height = 36,
                CornerRadius = new CornerRadius(8),
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 13, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = UiIcons.Make(UiIcons.Lock, 17, UiTheme.TextWhite, 2.0)
            };
            DockPanel.SetDock(appBadgeIcon, Dock.Left);
            appHdr.Children.Add(appBadgeIcon);

            StackPanel appRightTags = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            appRightTags.Children.Add(MakeAboutMetaTag("Open Source · MIT License", UiTheme.BgCardAlt, UiTheme.TextBody, UiTheme.BorderCard, new Thickness(0, 0, 6, 0)));
            appRightTags.Children.Add(MakeAboutMetaTag("Versi " + BuildVersion.Short, UiTheme.BgCardAlt, UiTheme.TextWhite, UiTheme.BorderCard, new Thickness(0, 0, 6, 0)));
            appRightTags.Children.Add(MakeAboutMetaTag("Windows 10 / 11 x64", UiTheme.BgCardAlt, UiTheme.TextMuted, UiTheme.BorderSubtle, new Thickness(0)));
            DockPanel.SetDock(appRightTags, Dock.Right);
            appHdr.Children.Add(appRightTags);

            StackPanel appTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            appTitleCol.Children.Add(new TextBlock { Text = "USB Lock Management", Foreground = UiTheme.TextWhite, FontSize = 14.5, FontWeight = FontWeights.Bold, TextTrimming = TextTrimming.CharacterEllipsis });
            appTitleCol.Children.Add(new TextBlock { Text = "Pengendali keamanan perangkat & port USB Windows", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            appHdr.Children.Add(appTitleCol);
            appTop.Child = appHdr;
            appOuter.Children.Add(appTop);

            Border appBody = new Border { Padding = new Thickness(20, 13, 20, 14) };
            StackPanel appContent = new StackPanel();

            appContent.Children.Add(new TextBlock
            {
                Text = "Mengatur izin perangkat dan port USB di level driver Windows untuk kantor, ruang ujian, lab, dan tempat print.",
                Foreground = UiTheme.TextBody,
                FontSize = 12.5,
                LineHeight = 18.5,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 12)
            });

            Border featBox = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7)
            };
            Grid featGrid = new Grid();
            featGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            featGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1) });
            featGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            featGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            featGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1) });
            featGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            featGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1) });
            featGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border featMidLine = new Border { Background = UiTheme.BorderSubtle };
            Grid.SetColumn(featMidLine, 1);
            Grid.SetRow(featMidLine, 0);
            Grid.SetRowSpan(featMidLine, 5);
            featGrid.Children.Add(featMidLine);

            Border featHLine1 = new Border { Background = UiTheme.BorderSubtle };
            Grid.SetRow(featHLine1, 1);
            Grid.SetColumn(featHLine1, 0);
            Grid.SetColumnSpan(featHLine1, 3);
            featGrid.Children.Add(featHLine1);

            Border featHLine2 = new Border { Background = UiTheme.BorderSubtle };
            Grid.SetRow(featHLine2, 3);
            Grid.SetColumn(featHLine2, 0);
            Grid.SetColumnSpan(featHLine2, 3);
            featGrid.Children.Add(featHLine2);

            AddAboutFeatureGridCell(featGrid, 0, 0, "6 Saklar Perangkat & Baca Saja", "Atur penyimpanan USB (Baca Saja), MTP HP, tethering, WiFi/BT, CD/DVD & port baru.");
            AddAboutFeatureGridCell(featGrid, 0, 2, "Kunci Admin, Jadwal & Win+L", "Buka lewat flashdisk admin, jadwal jam kerja, dan auto-lock saat diam atau Win+L.");
            AddAboutFeatureGridCell(featGrid, 2, 0, "Perisai Virus, Karantina & BadUSB", "Karantina autorun/shortcut (.lnk) yang bisa dipulihkan, plus blokir BadUSB.");
            AddAboutFeatureGridCell(featGrid, 2, 2, "Windows Service & Anti-Bypass", "Aktif sebelum login, proteksi hapus di Program Files, dan kunci alat sistem Windows.");
            AddAboutFeatureGridCell(featGrid, 4, 0, "PIN, PIN Sementara & Pemulihan", "Proteksi PIN, kode pemulihan darurat, PIN 5 menit, dan sinkronisasi kebijakan klien.");
            AddAboutFeatureGridCell(featGrid, 4, 2, "Server LAN, Telegram & Audit", "Kelola PC Klien lewat LAN atau Bot Telegram, lengkap dengan foto layar, webcam, dan riwayat USB.");

            featBox.Child = featGrid;
            appContent.Children.Add(featBox);
            appBody.Child = appContent;
            appOuter.Children.Add(appBody);

            // Open Source MIT License Footer Strip inside Card 1
            Border licBar = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(20, 9.5, 20, 9.5)
            };
            DockPanel licDock = new DockPanel();

            Border licChip = UiIcons.MakeSubtleChip(UiIcons.Code, 28, 13.5, UiTheme.GreenFg);
            licChip.Margin = new Thickness(0, 0, 11, 0);
            DockPanel.SetDock(licChip, Dock.Left);
            licDock.Children.Add(licChip);

            Button btnReadLicense = UiTheme.MakeButton("Lihat Lisensi", UiTheme.BgCardAlt, UiTheme.TextBody, UiTheme.BorderCard, new Thickness(0));
            btnReadLicense.Width = 104;
            btnReadLicense.Height = 29;
            btnReadLicense.FontSize = 11.5;
            btnReadLicense.Click += delegate { ShowMitLicenseDialog(); };
            DockPanel.SetDock(btnReadLicense, Dock.Right);
            licDock.Children.Add(btnReadLicense);

            TextBlock licTxt = new TextBlock
            {
                Text = "MIT License · Copyright (c) 2026 Daysproject · Open Source, bebas digunakan dengan atribusi.",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            licDock.Children.Add(licTxt);
            licBar.Child = licDock;
            appOuter.Children.Add(licBar);

            appCard.Child = appOuter;
            main.Children.Add(appCard);

            // 2. Card Pengembang & Kontak Resmi
            Border devCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel devOuter = new StackPanel();

            Border devTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11.5, 20, 11.5)
            };
            DockPanel devHdr = new DockPanel();

            Border devChip = UiIcons.MakeSubtleChip(UiIcons.User, 31, 15, UiTheme.TextBody);
            devChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(devChip, Dock.Left);
            devHdr.Children.Add(devChip);

            Border devBrandTag = MakeAboutMetaTag("Daysproject", UiTheme.BgCardAlt, UiTheme.TextBody, UiTheme.BorderCard, new Thickness(0));
            DockPanel.SetDock(devBrandTag, Dock.Right);
            devHdr.Children.Add(devBrandTag);

            StackPanel devTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            devTitleCol.Children.Add(new TextBlock { Text = "Pengembang & Kontak", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            devTitleCol.Children.Add(new TextBlock { Text = "Kode sumber, profil, dan kontak resmi", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            devHdr.Children.Add(devTitleCol);
            devTop.Child = devHdr;
            devOuter.Children.Add(devTop);

            // Row 1: GitHub (https://github.com/iamDays)
            const string ghUrl = "https://github.com/iamDays";
            devOuter.Children.Add(MakeAboutContactRow(
                UiIcons.Github, UiTheme.TextBody,
                "GitHub (Kode Sumber & Rilis)", ghUrl, UiTheme.TextWhite,
                "Salin Tautan", "Buka GitHub",
                UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd,
                delegate { CopyTextSafe(ghUrl, "Tautan GitHub disalin"); },
                delegate { OpenExternalUrl(ghUrl); }
            ));
            devOuter.Children.Add(MakeTableDivider());

            // Row 2: Website (https://profile.daysproject.my.id)
            const string webUrl = "https://profile.daysproject.my.id";
            devOuter.Children.Add(MakeAboutContactRow(
                UiIcons.Globe, UiTheme.TextBody,
                "Website & Profil", webUrl, UiTheme.TextWhite,
                "Salin Tautan", "Buka Website",
                UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd,
                delegate { CopyTextSafe(webUrl, "Tautan website disalin"); },
                delegate { OpenExternalUrl(webUrl); }
            ));
            devOuter.Children.Add(MakeTableDivider());

            // Row 3: WhatsApp (085811978726)
            const string waNumber = "085811978726";
            const string waUrl = "https://wa.me/6285811978726";
            devOuter.Children.Add(MakeAboutContactRow(
                UiIcons.MessageCircle, UiTheme.TextBody,
                "WhatsApp", waNumber, UiTheme.TextWhite,
                "Salin Nomor", "Chat WhatsApp",
                UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd,
                delegate { CopyTextSafe(waNumber, "Nomor WhatsApp disalin"); },
                delegate { OpenExternalUrl(waUrl); }
            ));

            devCard.Child = devOuter;
            main.Children.Add(devCard);

            sv.Content = main;
            return sv;
        }

        private static UIElement MakeAboutContactRow(
            string iconPath, Brush iconFg,
            string label, string valueText, Brush valueFg,
            string copyBtnLabel, string openBtnLabel,
            Brush openBg, Brush openFg, Brush openBd,
            RoutedEventHandler onCopy, RoutedEventHandler onOpen)
        {
            Border row = new Border { Padding = new Thickness(20, 9.5, 20, 9.5) };
            DockPanel dock = new DockPanel();

            Border chip = UiIcons.MakeSubtleChip(iconPath, 30, 14.5, iconFg);
            chip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(chip, Dock.Left);
            dock.Children.Add(chip);

            StackPanel btns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnCopy = UiTheme.MakeButton(copyBtnLabel, UiTheme.BgCardAlt, UiTheme.TextBody, UiTheme.BorderCard, new Thickness(0));
            btnCopy.Width = 104;
            btnCopy.Height = 31;
            btnCopy.Margin = new Thickness(0, 0, 8, 0);
            btnCopy.Click += onCopy;
            btns.Children.Add(btnCopy);

            Button btnOpen = UiTheme.MakeButton(openBtnLabel, openBg, openFg, openBd, new Thickness(0));
            btnOpen.Width = 124;
            btnOpen.Height = 31;
            btnOpen.Click += onOpen;
            btns.Children.Add(btnOpen);

            DockPanel.SetDock(btns, Dock.Right);
            dock.Children.Add(btns);

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            left.Children.Add(new TextBlock { Text = label, Foreground = UiTheme.TextMuted, FontSize = 11 });
            left.Children.Add(new TextBlock { Text = valueText, Foreground = valueFg, FontFamily = UiTheme.MonoFont, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            dock.Children.Add(left);

            row.Child = dock;
            return row;
        }

        private void ShowMitLicenseDialog()
        {
            const string mitText =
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
            ModernDialog.ShowInfo(this, "Lisensi Open Source (MIT License)", mitText);
        }

        private static Border MakeAboutMetaTag(string text, Brush bg, Brush fg, Brush bd, Thickness margin)
        {
            return new Border
            {
                Background = bg,
                BorderBrush = bd,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 3, 9, 3),
                Margin = margin,
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock { Text = text, Foreground = fg, FontSize = 11, FontWeight = FontWeights.SemiBold }
            };
        }

        private static void AddAboutFeatureGridCell(Grid g, int row, int col, string title, string desc)
        {
            StackPanel sp = new StackPanel { Margin = new Thickness(16, 8.5, 16, 8.5), VerticalAlignment = VerticalAlignment.Center };
            sp.Children.Add(new TextBlock { Text = title, Foreground = UiTheme.TextWhite, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            sp.Children.Add(new TextBlock { Text = desc, Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1.5, 0, 0), TextWrapping = TextWrapping.Wrap });
            Grid.SetRow(sp, row);
            Grid.SetColumn(sp, col);
            g.Children.Add(sp);
        }

        private void CopyTextSafe(string text, string doneNotice)
        {
            if (!_isSelfTest && (_securityLocked || !IsVisible)) return;
            try
            {
                Clipboard.SetText(text);
                ShowTransientNotice(doneNotice, UiTheme.GreenFg, true);
            }
            catch (Exception ex)
            {
                ModernDialog.ShowError(this, "Gagal Menyalin", ex.Message);
            }
        }

        private void OpenExternalUrl(string url)
        {
            if (_securityLocked || !IsVisible || string.IsNullOrWhiteSpace(url)) return;
            try
            {
                // V18-M11: Never launch default browser with elevated Administrator token; use medium-integrity Explorer shell or clipboard fallback
                if (NativeWin32.TryLaunchUrlNonElevated(url)) return;
                bool copied = false;
                try { Clipboard.SetText(url); copied = true; } catch { }
                ModernDialog.ShowInfo(
                    this,
                    copied ? "Tautan Disalin" : "Buka Tautan Manual",
                    copied
                        ? ("Agar browser tidak berjalan sebagai Administrator, tautan disalin ke Clipboard. Tempel di browser Anda:\r\n\r\n" + url)
                        : ("Agar browser tidak berjalan sebagai Administrator, salin lalu buka tautan ini di browser Anda:\r\n\r\n" + url));
            }
            catch (Exception ex)
            {
                ModernDialog.ShowError(this, "Gagal Membuka Tautan", ex.Message);
            }
        }

        // ====================================================================
        // GROUPED ROW & PRESET CARD BUILDERS
        // ====================================================================

        private static TextBlock MakeSectionHeader(string text)
        {
            return new TextBlock
            {
                Text = text,
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(2, 0, 0, 8)
            };
        }

        private Border MakePresetCard(
            string iconPath,
            string title,
            string rightTag,
            string key1, Brush key1Fg, string val1,
            string key2, Brush key2Fg, string val2,
            out Button btnOut,
            RoutedEventHandler onClick)
        {
            Border card = UiTheme.MakeCard(new Thickness(0), new Thickness(15, 13, 15, 13));
            DockPanel dock = new DockPanel();

            Button btn = UiTheme.MakeButton("Aktifkan", UiTheme.BgCardAlt, UiTheme.TextWhite, UiTheme.BorderCard, new Thickness(10, 0, 10, 0));
            btn.Height = 32;
            btn.Margin = new Thickness(0, 11, 0, 0);
            btn.Click += onClick;
            DockPanel.SetDock(btn, Dock.Bottom);
            dock.Children.Add(btn);
            btnOut = btn;

            StackPanel top = new StackPanel();

            DockPanel hdr = new DockPanel { Margin = new Thickness(0, 0, 0, 9) };
            Border chip = UiIcons.MakeSubtleChip(iconPath, 27, 14, UiTheme.TextBody);
            chip.Margin = new Thickness(0, 0, 9, 0);
            DockPanel.SetDock(chip, Dock.Left);
            hdr.Children.Add(chip);

            Border tagBd = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 1.5, 6, 1.5),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock { Text = rightTag, Foreground = UiTheme.TextDim, FontSize = 10.5, FontWeight = FontWeights.SemiBold }
            };
            DockPanel.SetDock(tagBd, Dock.Right);
            hdr.Children.Add(tagBd);

            hdr.Children.Add(new TextBlock { Text = title, ToolTip = title, Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            top.Children.Add(hdr);

            Grid spec = new Grid();
            spec.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(44) });
            spec.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            spec.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            spec.RowDefinitions.Add(new RowDefinition { Height = new GridLength(3) });
            spec.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            TextBlock k1 = new TextBlock { Text = key1, Foreground = key1Fg, FontSize = 11.5, FontWeight = FontWeights.SemiBold };
            Grid.SetRow(k1, 0); Grid.SetColumn(k1, 0); spec.Children.Add(k1);

            TextBlock v1 = new TextBlock { Text = val1, Foreground = UiTheme.TextBody, FontSize = 11.5, TextWrapping = TextWrapping.Wrap };
            Grid.SetRow(v1, 0); Grid.SetColumn(v1, 1); spec.Children.Add(v1);

            TextBlock k2 = new TextBlock { Text = key2, Foreground = key2Fg, FontSize = 11.5, FontWeight = FontWeights.SemiBold };
            Grid.SetRow(k2, 2); Grid.SetColumn(k2, 0); spec.Children.Add(k2);

            TextBlock v2 = new TextBlock { Text = val2, Foreground = UiTheme.TextMuted, FontSize = 11.5, TextWrapping = TextWrapping.Wrap };
            Grid.SetRow(v2, 2); Grid.SetColumn(v2, 1); spec.Children.Add(v2);

            top.Children.Add(spec);
            dock.Children.Add(top);
            card.Child = dock;
            return card;
        }

        private UIElement MakeStorageGroupRow()
        {
            Border row = new Border { Padding = new Thickness(15, 8.5, 15, 8.5), Background = Brushes.Transparent };
            DockPanel dock = new DockPanel();

            Border chip = UiIcons.MakeSubtleChip(UiIcons.HardDrive, 31, 15, UiTheme.TextMuted);
            chip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(chip, Dock.Left);
            dock.Children.Add(chip);

            _btnStOpen = UiTheme.MakeSegmentBtn("Buka", 62);
            _btnStOpen.Click += delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Membuka penyimpanan...", delegate { _engine.SetModule("Storage", "Open"); }, "Penyimpanan USB dibuka"); };

            _btnStRo = UiTheme.MakeSegmentBtn("Baca Saja", 76);
            _btnStRo.Click += delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Menyetel Baca Saja...", delegate { _engine.SetModule("Storage", "ReadOnly"); }, "Penyimpanan USB disetel Baca Saja"); };

            _btnStLock = UiTheme.MakeSegmentBtn("Kunci", 62);
            _btnStLock.Click += delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Mengunci penyimpanan...", delegate { _engine.SetModule("Storage", "Locked"); }, "Penyimpanan USB dikunci"); };

            Border seg = UiTheme.WrapSegmentedGroup(_btnStOpen, _btnStRo, _btnStLock);
            DockPanel.SetDock(seg, Dock.Right);
            dock.Children.Add(seg);

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            left.Children.Add(new TextBlock { Text = "Penyimpanan USB & Kartu SD", Foreground = UiTheme.TextWhite, FontSize = 13, FontWeight = FontWeights.SemiBold });
            left.Children.Add(new TextBlock { Text = "Flashdisk, HDD/SSD eksternal, dan Kartu SD", Foreground = UiTheme.TextMuted, FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis });

            dock.Children.Add(left);
            row.Child = dock;
            return row;
        }

        private UIElement MakeBinaryGroupRow(
            string iconData,
            string title, string subtitle,
            string labelBtnLeft, string labelBtnRight,
            out Button btnLeftOut, out Button btnRightOut,
            RoutedEventHandler onLeft, RoutedEventHandler onRight)
        {
            Border row = new Border { Padding = new Thickness(15, 7.5, 15, 7.5), Background = Brushes.Transparent };
            DockPanel dock = new DockPanel();

            Border chip = UiIcons.MakeSubtleChip(iconData, 31, 15, UiTheme.TextMuted);
            chip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(chip, Dock.Left);
            dock.Children.Add(chip);

            btnLeftOut = UiTheme.MakeSegmentBtn(labelBtnLeft, 62);
            btnLeftOut.Click += onLeft;

            btnRightOut = UiTheme.MakeSegmentBtn(labelBtnRight, 62);
            btnRightOut.Click += onRight;

            Border seg = UiTheme.WrapSegmentedGroup(btnLeftOut, btnRightOut);
            DockPanel.SetDock(seg, Dock.Right);
            dock.Children.Add(seg);

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            left.Children.Add(new TextBlock { Text = title, Foreground = UiTheme.TextWhite, FontSize = 13, FontWeight = FontWeights.SemiBold });
            left.Children.Add(new TextBlock { Text = subtitle, Foreground = UiTheme.TextMuted, FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis });

            dock.Children.Add(left);
            row.Child = dock;
            return row;
        }

        private static ListBox MakeModernListBox()
        {
            return new ListBox
            {
                Background = UiTheme.BgInput,
                Foreground = UiTheme.TextWhite,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(5),
                FontSize = 12.5
            };
        }

    }
}
