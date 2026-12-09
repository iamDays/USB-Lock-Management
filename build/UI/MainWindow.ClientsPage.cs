// UI/MainWindow.ClientsPage.cs - Server LAN Fleet Clients Management Table, Bulk/Single Actions & Power Menu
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
        // TAB 4: DAFTAR KLIEN (KHUSUS MODE SERVER — KONTROL LAN 100% OFFLINE/ONLINE)
        // ====================================================================

        internal static void ArrangeResponsiveToolbar(Grid g, FrameworkElement leftEl, FrameworkElement rightEl)
        {
            if (g == null || leftEl == null || rightEl == null) return;
            double avail = g.ActualWidth;
            if (avail <= 10.0) return;
            double authoredRightMax;
            if (rightEl.Tag is double)
            {
                authoredRightMax = (double)rightEl.Tag;
            }
            else
            {
                authoredRightMax = (!double.IsInfinity(rightEl.MaxWidth) && rightEl.MaxWidth > 0.0)
                    ? rightEl.MaxWidth
                    : double.PositiveInfinity;
                rightEl.Tag = authoredRightMax;
            }
            // V21-M13: Clear prior wrapped MaxWidth cap BEFORE Measure while respecting authored rightEl cap!
            leftEl.MaxWidth = double.PositiveInfinity;
            rightEl.MaxWidth = authoredRightMax;
            leftEl.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            rightEl.Measure(new Size(authoredRightMax, double.PositiveInfinity));
            bool needWrap = (leftEl.DesiredSize.Width + rightEl.DesiredSize.Width + 14.0) > avail;
            if (needWrap)
            {
                Grid.SetColumnSpan(leftEl, 2);
                leftEl.MaxWidth = avail;
                Grid.SetRow(rightEl, 1);
                Grid.SetColumn(rightEl, 0);
                Grid.SetColumnSpan(rightEl, 2);
                rightEl.MaxWidth = Math.Min(authoredRightMax, avail);
                rightEl.HorizontalAlignment = HorizontalAlignment.Left;
                rightEl.Margin = new Thickness(0, 8, 0, 0);
            }
            else
            {
                Grid.SetColumnSpan(leftEl, 1);
                leftEl.MaxWidth = double.PositiveInfinity;
                Grid.SetRow(rightEl, 0);
                Grid.SetColumn(rightEl, 1);
                Grid.SetColumnSpan(rightEl, 1);
                rightEl.MaxWidth = authoredRightMax;
                rightEl.HorizontalAlignment = HorizontalAlignment.Right;
                rightEl.Margin = new Thickness(0);
            }
        }

        private static Grid BuildResponsiveToolbarGrid(FrameworkElement leftEl, FrameworkElement rightEl, Thickness margin)
        {
            Grid g = new Grid { Margin = margin };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            leftEl.HorizontalAlignment = HorizontalAlignment.Left;
            leftEl.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetRow(leftEl, 0);
            Grid.SetColumn(leftEl, 0);
            g.Children.Add(leftEl);

            rightEl.HorizontalAlignment = HorizontalAlignment.Right;
            rightEl.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetRow(rightEl, 0);
            Grid.SetColumn(rightEl, 1);
            g.Children.Add(rightEl);

            g.SizeChanged += delegate { ArrangeResponsiveToolbar(g, leftEl, rightEl); };
            g.Loaded += delegate { ArrangeResponsiveToolbar(g, leftEl, rightEl); };
            return g;
        }

        private UIElement BuildClientsPage()
        {
            DockPanel page = new DockPanel { Margin = new Thickness(24, 14, 24, 16) };

            // 1. Top Toolbar: Quick Status Filters + Group Dropdown + Search + Bulk Action (wraps cleanly down to 760px without clipping)
            WrapPanel rightTools = new WrapPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _clientsRightTools = rightTools;

            Border searchWrap = new Border
            {
                Background = UiTheme.BgInput,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Height = 32,
                Width = 186,
                Margin = new Thickness(0, 0, 8, 0),
                Padding = new Thickness(9, 0, 6, 0)
            };
            DockPanel searchDock = new DockPanel();
            Border sIco = new Border
            {
                Margin = new Thickness(0, 0, 7, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = UiIcons.Make(UiIcons.Search, 13, UiTheme.TextDim, 2.0)
            };
            DockPanel.SetDock(sIco, Dock.Left);
            searchDock.Children.Add(sIco);

            Grid searchInputHost = new Grid { VerticalAlignment = VerticalAlignment.Center };
            TextBlock searchHint = new TextBlock
            {
                Text = "Cari nama, grup, ID, IP...",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false
            };
            _txtClientSearch = new TextBox
            {
                Background = Brushes.Transparent,
                Foreground = UiTheme.TextWhite,
                CaretBrush = UiTheme.TextWhite,
                BorderThickness = new Thickness(0),
                FontSize = 12,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            UIElement btnClearClientSearch = MakeSearchClearChip(_txtClientSearch);
            DockPanel.SetDock(btnClearClientSearch, Dock.Right);
            searchDock.Children.Add(btnClearClientSearch);

            _txtClientSearch.TextChanged += delegate
            {
                bool empty = string.IsNullOrEmpty(_txtClientSearch.Text);
                searchHint.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
                btnClearClientSearch.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
                RefreshFleetClientsList();
            };
            _txtClientSearch.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape && !string.IsNullOrEmpty(_txtClientSearch.Text))
                {
                    _txtClientSearch.Clear();
                    ke.Handled = true;
                }
            };
            searchInputHost.Children.Add(searchHint);
            searchInputHost.Children.Add(_txtClientSearch);
            searchDock.Children.Add(searchInputHost);
            searchWrap.Child = searchDock;
            rightTools.Children.Add(searchWrap);

            _btnClientGroupFilter = UiTheme.MakeIconButton(UiIcons.Globe, "Grup: Semua", true, UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd, new Thickness(10, 0, 9, 0));
            _btnClientGroupFilter.Height = 32;
            _btnClientGroupFilter.MaxWidth = 220;
            _btnClientGroupFilter.FontSize = 12;
            _btnClientGroupFilter.Margin = new Thickness(0, 0, 8, 0);
            _btnClientGroupFilter.Click += OnClientGroupFilterMenuClick;
            rightTools.Children.Add(_btnClientGroupFilter);

            _btnClientBulk = UiTheme.MakeIconButton(UiIcons.Zap, "Aksi Massal", true, UiTheme.PrimaryBg, UiTheme.PrimaryFg, UiTheme.PrimaryBd, new Thickness(12, 0, 10, 0));
            _btnClientBulk.Height = 32;
            _btnClientBulk.FontSize = 12;
            _btnClientBulk.ToolTip = "Kirim perintah sekaligus ke semua PC Klien atau grup terpilih";
            _btnClientBulk.Click += OnClientBulkMenuClick;
            rightTools.Children.Add(_btnClientBulk);

            _btnClientFilterAll = UiTheme.MakeSegmentBtn("Semua (0)", 76);
            _btnClientFilterAll.Click += delegate { _clientFilterMode = "ALL"; RefreshFleetClientsList(); };
            _btnClientFilterOn = UiTheme.MakeSegmentBtn("Online (0)", 76);
            _btnClientFilterOn.Click += delegate { _clientFilterMode = "ON"; RefreshFleetClientsList(); };
            _btnClientFilterOff = UiTheme.MakeSegmentBtn("Offline (0)", 76);
            _btnClientFilterOff.Click += delegate { _clientFilterMode = "OFF"; RefreshFleetClientsList(); };
            _btnClientFilterPnd = UiTheme.MakeSegmentBtn("Menunggu (0)", 94);
            _btnClientFilterPnd.Click += delegate { _clientFilterMode = "PND"; RefreshFleetClientsList(); };
            _btnClientFilterRev = UiTheme.MakeSegmentBtn("Dicabut (0)", 80);
            _btnClientFilterRev.Visibility = Visibility.Collapsed;
            _btnClientFilterRev.Click += delegate { _clientFilterMode = "REV"; RefreshFleetClientsList(); };
            Border filterSeg = UiTheme.WrapSegmentedGroup(_btnClientFilterAll, _btnClientFilterOn, _btnClientFilterOff, _btnClientFilterPnd, _btnClientFilterRev);
            filterSeg.HorizontalAlignment = HorizontalAlignment.Left;
            ScrollViewer filterScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                HorizontalAlignment = HorizontalAlignment.Left,
                Content = filterSeg
            };
            _clientsFilterSeg = filterScroll;

            _clientsTopBarGrid = BuildResponsiveToolbarGrid(filterScroll, rightTools, new Thickness(0, 0, 0, 10));
            DockPanel.SetDock(_clientsTopBarGrid, Dock.Top);
            page.Children.Add(_clientsTopBarGrid);

            // 2. Center Card: Column Header + Client List (exact 20px left & right alignment between header and rows)
            Border listCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            DockPanel listDock = new DockPanel();

            Border colHdr = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(7, 7, 0, 0),
                Padding = new Thickness(20, 9, 20, 9)
            };
            DockPanel.SetDock(colHdr, Dock.Top);
            Grid hdrGrid = MakeFleetClientColumnsGrid();
            AddClientColHeader(hdrGrid, 0, "Komputer & Status");
            AddClientColHeader(hdrGrid, 1, "Grup & ID");
            AddClientColHeader(hdrGrid, 2, "IP LAN & Pengguna");
            AddClientColHeader(hdrGrid, 3, "Sinkron & Versi");
            AddClientColHeader(hdrGrid, 4, "Mode USB", HorizontalAlignment.Right);
            colHdr.Child = hdrGrid;
            listDock.Children.Add(colHdr);

            Grid listHost = new Grid { Margin = new Thickness(0) };
            _lstFleetClients = MakeModernListBox();
            _lstFleetClients.BorderThickness = new Thickness(0);
            _lstFleetClients.Background = Brushes.Transparent;
            _lstFleetClients.Padding = new Thickness(8, 6, 8, 6);
            _lstFleetClients.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            ScrollViewer.SetHorizontalScrollBarVisibility(_lstFleetClients, ScrollBarVisibility.Disabled);
            _lstFleetClients.SelectionChanged += delegate
            {
                if (_suppressClientSelChanged) return;
                FleetNodeRecord sel = GetSelectedFleetClient();
                _clientSelectedDeviceId = sel != null ? sel.DeviceId : string.Empty;
            };
            listHost.Children.Add(_lstFleetClients);

            _emptyFleetClients = new TextBlock
            {
                Text = "Belum ada PC Klien terhubung.",
                Foreground = UiTheme.TextDim,
                FontSize = 12.5,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            listHost.Children.Add(_emptyFleetClients);
            listDock.Children.Add(listHost);

            // V20-H13: Allow horizontal scroll below 760px so the 5-column client management table never crushes columns on narrow/high-DPI windows
            ScrollViewer clientsTblScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = listDock
            };
            listDock.HorizontalAlignment = HorizontalAlignment.Left;
            Action syncClientsTblWidth = delegate
            {
                double vp = clientsTblScroll.ViewportWidth;
                if (vp <= 10.0) return;
                double w = Math.Floor(vp);
                listDock.Width = w < 760 ? 760 : w;
            };
            clientsTblScroll.SizeChanged += delegate { syncClientsTblWidth(); };
            clientsTblScroll.Loaded += delegate { syncClientsTblWidth(); };
            clientsTblScroll.ScrollChanged += delegate(object s, ScrollChangedEventArgs se)
            {
                if (Math.Abs(se.ViewportWidthChange) > 0.1 || double.IsNaN(listDock.Width)) syncClientsTblWidth();
            };

            listCard.Child = clientsTblScroll;
            page.Children.Add(listCard);
            return page;
        }

        private static Grid MakeFleetClientColumnsGrid()
        {
            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.95, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.20, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.30, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(126) });
            return g;
        }

        private static void AddClientColHeader(Grid g, int col, string text, HorizontalAlignment align = HorizontalAlignment.Left)
        {
            TextBlock tb = new TextBlock
            {
                Text = text,
                Foreground = UiTheme.TextDim,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = align,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(tb, col);
            g.Children.Add(tb);
        }

        private FleetNodeRecord GetSelectedFleetClient()
        {
            if (_lstFleetClients == null) return null;
            ListBoxItem lbi = _lstFleetClients.SelectedItem as ListBoxItem;
            return lbi != null ? (lbi.Tag as FleetNodeRecord) : null;
        }

        private void UpdateClientsNavPendingBadge(List<FleetNodeRecord> nodes)
        {
            if (_badgeNavPending == null || _txtNavPending == null) return;
            int cPnd = 0;
            if (nodes != null)
            {
                for (int i = 0; i < nodes.Count; i++)
                {
                    if (IsNodePendingApproval(nodes[i])) cPnd++;
                }
            }
            bool showPnd = (_currentState != null && _currentState.FleetRole == "Coordinator" && cPnd > 0);
            _badgeNavPending.Visibility = showPnd ? Visibility.Visible : Visibility.Collapsed;
            if (showPnd) _txtNavPending.Text = cPnd.ToString();
        }

        private void RefreshFleetClientsFromLiveHub()
        {
            if (_isClosingOrDisposed || _isBusy || _currentState == null || _currentState.FleetRole != "Coordinator") return;
            long myGen = Interlocked.Increment(ref _fleetRefreshGen);
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string polHash;
                    List<FleetNodeRecord> live = _engine.GetFleetNodesSnapshot(out polHash);
                    if (_isClosingOrDisposed || Thread.VolatileRead(ref _fleetRefreshGen) != myGen) return;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_isClosingOrDisposed || _isBusy || Thread.VolatileRead(ref _fleetRefreshGen) != myGen ||
                            _currentState == null || _currentState.FleetRole != "Coordinator") return;
                        _currentState.FleetNodes = live;
                        if (!string.IsNullOrEmpty(polHash)) _currentState.FleetSharedPolicyHash = polHash;
                        bool clientsVisible = (_pages != null && _pages.Length > TabClients && _pages[TabClients] != null &&
                                               _pages[TabClients].Visibility == Visibility.Visible);
                        if (clientsVisible)
                        {
                            if (!IsClientContextMenuOpen) RefreshFleetClientsList();
                            else { UpdateClientsNavPendingBadge(live); UpdateHeaderRoleBadge(); }
                        }
                        else
                        {
                            UpdateClientsNavPendingBadge(live);
                            UpdateHeaderRoleBadge();
                        }

                    }));
                }
                catch { }
            });
        }

        private void RefreshFleetClientsList()
        {
            if (_lstFleetClients == null || _currentState == null) return;

            List<FleetNodeRecord> all = _currentState.FleetNodes ?? new List<FleetNodeRecord>();
            string srvPolicyHash = _currentState.FleetSharedPolicyHash ?? _currentState.HubPolicyHash ?? string.Empty;
            long nowUnix = FleetCrypto.NowUnix();

            int cAll = 0, cOn = 0, cOff = 0, cPnd = 0, cRev = 0;
            for (int i = 0; i < all.Count; i++)
            {
                FleetNodeRecord n = all[i];
                if (string.Equals(n.Status, "Revoked", StringComparison.OrdinalIgnoreCase))
                {
                    cRev++;
                    continue;
                }
                cAll++;
                if (string.Equals(n.Status, "Pending", StringComparison.OrdinalIgnoreCase))
                {
                    cPnd++;
                }
                else
                {
                    if (!n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.PendingHardwareHash)) cPnd++;
                    if (n.IsOnline(nowUnix)) cOn++;
                    else cOff++;
                }
            }
            if (_clientFilterMode == "REV" && cRev == 0) _clientFilterMode = "ALL";

            if (_btnClientFilterAll != null) _btnClientFilterAll.Content = string.Format("Semua ({0})", cAll);
            if (_btnClientFilterOn != null) _btnClientFilterOn.Content = string.Format("Online ({0})", cOn);
            if (_btnClientFilterOff != null) _btnClientFilterOff.Content = string.Format("Offline ({0})", cOff);
            if (_btnClientFilterPnd != null) _btnClientFilterPnd.Content = string.Format("Menunggu ({0})", cPnd);
            if (_btnClientFilterRev != null)
            {
                _btnClientFilterRev.Content = string.Format("Dicabut ({0})", cRev);
                _btnClientFilterRev.Visibility = (cRev > 0 || _clientFilterMode == "REV") ? Visibility.Visible : Visibility.Collapsed;
            }

            StyleSegmentBtn(_btnClientFilterAll, _clientFilterMode == "ALL", "Blue");
            StyleSegmentBtn(_btnClientFilterOn,  _clientFilterMode == "ON",  "Green");
            StyleSegmentBtn(_btnClientFilterOff, _clientFilterMode == "OFF", "Blue");
            StyleSegmentBtn(_btnClientFilterPnd, _clientFilterMode == "PND", "Amber");
            if (_btnClientFilterRev != null) StyleSegmentBtn(_btnClientFilterRev, _clientFilterMode == "REV", "Red");

            if (_badgeNavPending != null && _txtNavPending != null)
            {
                bool showPnd = (_currentState.FleetRole == "Coordinator" && cPnd > 0);
                _badgeNavPending.Visibility = showPnd ? Visibility.Visible : Visibility.Collapsed;
                if (showPnd) _txtNavPending.Text = cPnd.ToString();
            }
            UpdateHeaderRoleBadge();

            if (!string.IsNullOrEmpty(_clientGroupFilter))
            {
                bool grpStillExists = false;
                for (int i = 0; i < all.Count; i++)
                {
                    if (!string.Equals(all[i].Status, "Revoked", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(all[i].GroupName ?? string.Empty, _clientGroupFilter, StringComparison.OrdinalIgnoreCase))
                    {
                        grpStillExists = true;
                        break;
                    }
                }
                if (!grpStillExists) _clientGroupFilter = string.Empty;
            }

            if (_btnClientGroupFilter != null)
            {
                string grpLbl = string.IsNullOrEmpty(_clientGroupFilter) ? "Grup: Semua" : ("Grup: " + _clientGroupFilter);
                SetIconButtonLabel(_btnClientGroupFilter, grpLbl);
                _btnClientGroupFilter.ToolTip = grpLbl;
            }
            // V16-M16: Arrange responsive toolbar AFTER updating group filter label so long group names never briefly overflow
            ArrangeResponsiveToolbar(_clientsTopBarGrid, _clientsFilterSeg, _clientsRightTools);

            string q = _txtClientSearch != null ? (_txtClientSearch.Text ?? string.Empty).Trim().ToLowerInvariant() : string.Empty;
            List<FleetNodeRecord> filtered = new List<FleetNodeRecord>();
            for (int i = 0; i < all.Count; i++)
            {
                FleetNodeRecord n = all[i];
                bool isRev = string.Equals(n.Status, "Revoked", StringComparison.OrdinalIgnoreCase);
                if (_clientFilterMode == "REV")
                {
                    if (!isRev) continue;
                }
                else
                {
                    if (isRev) continue;
                }
                bool isPnd = !isRev && string.Equals(n.Status, "Pending", StringComparison.OrdinalIgnoreCase);
                bool hasPendingHw = !isRev && !isPnd && !n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.PendingHardwareHash);
                bool isOn = !isRev && !isPnd && n.IsOnline(nowUnix);

                if (_clientFilterMode == "ON" && !isOn) continue;
                if (_clientFilterMode == "OFF" && (isPnd || isOn)) continue;
                if (_clientFilterMode == "PND" && !isPnd && !hasPendingHw) continue;

                if (!string.IsNullOrEmpty(_clientGroupFilter) &&
                    !string.Equals(n.GroupName ?? string.Empty, _clientGroupFilter, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!string.IsNullOrEmpty(q))
                {
                    string hay = string.Format("{0} {1} {2} {3} {4} {5} {6}",
                        n.DisplayLabel, n.MachineName, n.DeviceId, n.GroupName, n.IpAddress, n.MacAddress, n.WindowsUser).ToLowerInvariant();
                    if (hay.IndexOf(q, StringComparison.Ordinal) < 0) continue;
                }
                filtered.Add(n);
            }

            filtered.Sort(delegate(FleetNodeRecord a, FleetNodeRecord b)
            {
                int pa = IsNodePendingApproval(a) ? 0 : (a.IsOnline(nowUnix) ? 1 : 2);
                int pb = IsNodePendingApproval(b) ? 0 : (b.IsOnline(nowUnix) ? 1 : 2);
                if (pa != pb) return pa.CompareTo(pb);
                if (a.IsCoordinatorSelf != b.IsCoordinatorSelf) return a.IsCoordinatorSelf ? -1 : 1;
                return string.Compare(a.DisplayLabel, b.DisplayLabel, StringComparison.OrdinalIgnoreCase);
            });

            string keepId = _clientSelectedDeviceId;
            // V13-L6: Skip clearing/rebuilding Fleet ListBoxItems when visible row content is identical (preserves keyboard focus & tooltips)
            System.Text.StringBuilder sigSb = new System.Text.StringBuilder(512);
            sigSb.Append(_clientFilterMode ?? "").Append('|').Append(_clientGroupFilter ?? "").Append('|')
                 .Append(q ?? "").Append('|').Append(srvPolicyHash ?? "").Append('|').Append(filtered.Count).Append(';');
            for (int i = 0; i < filtered.Count; i++)
            {
                FleetNodeRecord fn = filtered[i];
                bool fnPnd = string.Equals(fn.Status, "Pending", StringComparison.OrdinalIgnoreCase);
                bool fnOn = !fnPnd && fn.IsOnline(nowUnix);
                string fnExpHash = srvPolicyHash;
                bool fnGrpPol = false;
                if (!fn.IsCoordinatorSelf && !string.IsNullOrEmpty(fn.GroupName) &&
                    _currentState.GroupClientPolicies != null &&
                    _currentState.GroupClientPolicies.ContainsKey(fn.GroupName))
                {
                    fnExpHash = _currentState.GroupClientPolicies[fn.GroupName].PolicyHash;
                    fnGrpPol = true;
                }
                int fnActiveQ = fn.IsCoordinatorSelf ? 0 : fn.CountActiveQueuedCommands(nowUnix);
                string fnOffLbl = (!fnPnd && !fnOn) ? fn.FormatOfflineAgo(nowUnix, false) : string.Empty;
                sigSb.Append(fn.DeviceId ?? "").Append('|').Append(fn.Status ?? "").Append('|')
                     .Append(fn.IsCoordinatorSelf ? '1' : '0').Append(fnOn ? '1' : '0').Append(fnGrpPol ? 'G' : 'D').Append('|')
                     .Append(fn.DisplayLabel ?? "").Append('|').Append(fn.Alias ?? "").Append('|').Append(fn.MachineName ?? "").Append('|')
                     .Append(fn.GroupName ?? "").Append('|').Append(fn.IpAddress ?? "").Append('|').Append(fn.MacAddress ?? "").Append('|')
                     .Append(fn.WindowsUser ?? "").Append('|').Append(fn.Version ?? "").Append('|').Append(fn.LiveMode ?? "").Append('|')
                     .Append(fn.PolicyHash ?? "").Append('|').Append(fnExpHash ?? "").Append('|')
                     .Append(fn.PendingHardwareHash ?? "").Append('|').Append(fn.PendingMachineName ?? "").Append('|')
                     .Append(fn.PendingIpAddress ?? "").Append('|').Append(fn.PendingWindowsUser ?? "").Append('|')
                     .Append(fnActiveQ).Append('|').Append(fnOffLbl).Append('|')
                     .Append((!fnPnd && !fnOn) ? fn.LastSeenUnix : 0L).Append(';');
            }
            string fleetSig = sigSb.ToString();
            bool needRebuildRows = !string.Equals(fleetSig, _lastFleetClientsSig, StringComparison.Ordinal) ||
                                   _lstFleetClients.Items.Count != filtered.Count;
            if (needRebuildRows)
            {
                ScrollViewer listSv = FindVisualScrollViewer(_lstFleetClients);
                double savedVOffset = listSv != null ? listSv.VerticalOffset : 0.0;

                _suppressClientSelChanged = true;
                try
                {
                    _lstFleetClients.Items.Clear();
                    ListBoxItem toSelect = null;
                    for (int i = 0; i < filtered.Count; i++)
                    {
                        ListBoxItem row = MakeFleetClientRow(filtered[i], nowUnix, srvPolicyHash);
                        _lstFleetClients.Items.Add(row);
                        if (!string.IsNullOrEmpty(keepId) && string.Equals(filtered[i].DeviceId, keepId, StringComparison.OrdinalIgnoreCase))
                        {
                            toSelect = row;
                        }
                    }
                    if (toSelect != null)
                    {
                        _lstFleetClients.SelectedItem = toSelect;
                    }
                    else if (!string.IsNullOrEmpty(keepId))
                    {
                        _clientSelectedDeviceId = string.Empty;
                    }
                    _lastFleetClientsSig = fleetSig;
                }
                finally
                {
                    _suppressClientSelChanged = false;
                }
                RestoreScrollOffsetDeferred(listSv, savedVOffset);
            }
            else
            {
                // V14-C1: ALWAYS refresh ListBoxItem.Tag with the latest FleetNodeRecord (fresh LastSeenUnix!) even when row UI is cached
                for (int i = 0; i < filtered.Count && i < _lstFleetClients.Items.Count; i++)
                {
                    ListBoxItem rowItem = _lstFleetClients.Items[i] as ListBoxItem;
                    if (rowItem != null) rowItem.Tag = filtered[i];
                }
                if (!string.IsNullOrEmpty(keepId))
                {
                    // Keep selection in sync when keepId was set externally (e.g. tray balloon click)
                    ListBoxItem curSel = _lstFleetClients.SelectedItem as ListBoxItem;
                    FleetNodeRecord curRec = curSel != null ? (curSel.Tag as FleetNodeRecord) : null;
                    if (curRec == null || !string.Equals(curRec.DeviceId, keepId, StringComparison.OrdinalIgnoreCase))
                    {
                        _suppressClientSelChanged = true;
                        try
                        {
                            ListBoxItem match = null;
                            for (int i = 0; i < _lstFleetClients.Items.Count; i++)
                            {
                                ListBoxItem item = _lstFleetClients.Items[i] as ListBoxItem;
                                FleetNodeRecord r = item != null ? (item.Tag as FleetNodeRecord) : null;
                                if (r != null && string.Equals(r.DeviceId, keepId, StringComparison.OrdinalIgnoreCase))
                                {
                                    match = item;
                                    break;
                                }
                            }
                            if (match != null) _lstFleetClients.SelectedItem = match;
                            else _clientSelectedDeviceId = string.Empty;
                        }
                        finally { _suppressClientSelChanged = false; }
                    }
                }
            }

            if (_emptyFleetClients != null)
            {
                if (filtered.Count == 0)
                {
                    _emptyFleetClients.Text = (cAll == 0 && cRev == 0)
                        ? "Belum ada PC Klien terhubung."
                        : "Tidak ada PC yang cocok.";
                    _emptyFleetClients.Visibility = Visibility.Visible;
                }
                else
                {
                    _emptyFleetClients.Visibility = Visibility.Collapsed;
                }
            }

        }

        private ListBoxItem MakeFleetClientRow(FleetNodeRecord n, long nowUnix, string srvPolicyHash)
        {
            bool isRev = string.Equals(n.Status, "Revoked", StringComparison.OrdinalIgnoreCase);
            bool isPnd = !isRev && string.Equals(n.Status, "Pending", StringComparison.OrdinalIgnoreCase);
            bool hasPendingHw = !isRev && !isPnd && !n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.PendingHardwareHash);
            bool isOn = !isRev && !isPnd && n.IsOnline(nowUnix);

            Grid g = MakeFleetClientColumnsGrid();
            g.Margin = new Thickness(0);

            // Col 0: Dot + DisplayLabel + Server pill + live/offline status (DockPanel bounds width so CharacterEllipsis works)
            DockPanel c0 = new DockPanel { LastChildFill = true, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
            Ellipse statusDot = new Ellipse
            {
                Width = 8,
                Height = 8,
                Fill = isRev ? UiTheme.RedFg : ((isPnd || hasPendingHw) ? UiTheme.AmberFg : (isOn ? UiTheme.GreenFg : UiTheme.TextDim)),
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(statusDot, Dock.Left);
            c0.Children.Add(statusDot);
            StackPanel nameStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            DockPanel nameTop = new DockPanel { LastChildFill = true, VerticalAlignment = VerticalAlignment.Center };
            if (n.IsCoordinatorSelf)
            {
                Border srvPill = new Border
                {
                    Background = UiTheme.BgCardAlt,
                    BorderBrush = UiTheme.BorderCard,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(4),
                    Padding = new Thickness(5, 0.5, 5, 1),
                    Margin = new Thickness(7, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock { Text = "Server", Foreground = UiTheme.AccentText, FontSize = 10, FontWeight = FontWeights.SemiBold }
                };
                DockPanel.SetDock(srvPill, Dock.Right);
                nameTop.Children.Add(srvPill);
            }
            nameTop.Children.Add(new TextBlock
            {
                Text = n.DisplayLabel,
                Foreground = UiTheme.TextWhite,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            nameStack.Children.Add(nameTop);

            string subLeft = isRev
                ? "Akses dicabut / ditolak · klik kanan untuk setujui ulang"
                : (isPnd
                    ? "Menunggu persetujuan Admin"
                    : (isOn ? "Online" : n.FormatOfflineAgo(nowUnix, false)));
            if (hasPendingHw)
            {
                string pmRow = string.IsNullOrEmpty(n.PendingMachineName) ? "-" : n.PendingMachineName;
                string piRow = string.IsNullOrEmpty(n.PendingIpAddress) ? "-" : n.PendingIpAddress;
                subLeft += string.Format(" · HW Baru: {0} ({1})", pmRow, piRow);
            }
            int activeQ = (isRev || n.IsCoordinatorSelf) ? 0 : n.CountActiveQueuedCommands(nowUnix);
            if (activeQ > 0)
            {
                subLeft += string.Format(" · {0} perintah antre", activeQ);
            }
            TextBlock subLeftTb = new TextBlock
            {
                Text = subLeft,
                Foreground = isRev ? UiTheme.RedFg : ((isPnd || hasPendingHw) ? UiTheme.AmberFg : (isOn ? UiTheme.GreenFg : UiTheme.TextDim)),
                FontSize = 11,
                Margin = new Thickness(0, 1, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            nameStack.Children.Add(subLeftTb);
            c0.Children.Add(nameStack);
            Grid.SetColumn(c0, 0);
            g.Children.Add(c0);

            // Col 1: Group + DeviceId
            StackPanel c1 = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            c1.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(n.GroupName) ? "-" : n.GroupName,
                Foreground = UiTheme.TextBody,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            c1.Children.Add(new TextBlock
            {
                Text = n.DeviceId,
                Foreground = UiTheme.TextDim,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11
            });
            Grid.SetColumn(c1, 1);
            g.Children.Add(c1);

            // Col 2: IP + Windows User
            StackPanel c2 = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            c2.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(n.IpAddress) ? "-" : n.IpAddress,
                Foreground = UiTheme.TextBody,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            c2.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(n.WindowsUser) ? "-" : n.WindowsUser,
                Foreground = UiTheme.TextDim,
                FontSize = 11,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            Grid.SetColumn(c2, 2);
            g.Children.Add(c2);

            // Col 3: Policy Sync (per-group aware) + App Version
            StackPanel c3 = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            string expectedHash = srvPolicyHash;
            bool usesGroupPolicy = false;
            if (!n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.GroupName) &&
                _currentState != null && _currentState.GroupClientPolicies != null &&
                _currentState.GroupClientPolicies.ContainsKey(n.GroupName))
            {
                expectedHash = _currentState.GroupClientPolicies[n.GroupName].PolicyHash;
                usesGroupPolicy = true;
            }
            bool synced = n.IsCoordinatorSelf || (!string.IsNullOrEmpty(expectedHash) && string.Equals(n.PolicyHash, expectedHash, StringComparison.OrdinalIgnoreCase));
            string syncTxt = isRev
                ? "Dicabut"
                : (isPnd
                    ? "Belum Sinkron"
                    : (n.IsCoordinatorSelf ? "Sumber Kebijakan" : (synced ? (usesGroupPolicy ? "Sinkron · Grup" : "Sinkron") : "Menunggu Sinkron")));
            Brush syncBrush = isRev ? UiTheme.RedFg : (isPnd ? UiTheme.TextDim : (n.IsCoordinatorSelf ? UiTheme.TextMuted : (synced ? UiTheme.GreenFg : UiTheme.AmberFg)));
            TextBlock syncTb = new TextBlock
            {
                Text = syncTxt,
                Foreground = syncBrush,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            if (usesGroupPolicy)
            {
                syncTb.ToolTip = "Menggunakan kebijakan khusus Grup " + n.GroupName;
            }
            c3.Children.Add(syncTb);
            bool needAppUpd = !isRev && !isPnd && !n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.Version) &&
                              FleetCrypto.IsNewerVersion(BuildVersion.Short, n.Version);
            c3.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(n.Version) ? "-" : (needAppUpd ? (n.Version + " · Ada Pembaruan") : n.Version),
                Foreground = needAppUpd ? UiTheme.AmberFg : UiTheme.TextDim,
                FontFamily = UiTheme.MonoFont,
                FontSize = 10.5,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            Grid.SetColumn(c3, 3);
            g.Children.Add(c3);

            // Col 4: Mode USB Pill
            string modeShort;
            Brush pillBg, pillFg, pillBd;
            if (isRev)
            {
                modeShort = "Dicabut";
                pillBg = UiTheme.RedBg; pillFg = UiTheme.RedFg; pillBd = UiTheme.RedBd;
            }
            else if (isPnd)
            {
                modeShort = "Menunggu Izin";
                pillBg = UiTheme.AmberBg; pillFg = UiTheme.AmberFg; pillBd = UiTheme.AmberBd;
            }
            else if (n.LiveMode == "Full")
            {
                modeShort = "Mode Ketat";
                pillBg = UiTheme.RedBg; pillFg = UiTheme.RedFg; pillBd = UiTheme.RedBd;
            }
            else if (n.LiveMode == "Safe")
            {
                modeShort = "Mode Kantor";
                pillBg = UiTheme.BgCardAlt; pillFg = UiTheme.AccentText; pillBd = UiTheme.BorderCard;
            }
            else if (n.LiveMode == "ReadOnly")
            {
                modeShort = "Tempat Print";
                pillBg = UiTheme.AmberBg; pillFg = UiTheme.AmberFg; pillBd = UiTheme.AmberBd;
            }
            else if (n.LiveMode == "Custom")
            {
                modeShort = "Manual";
                pillBg = UiTheme.BgCardAlt; pillFg = UiTheme.TextBody; pillBd = UiTheme.BorderCard;
            }
            else
            {
                modeShort = "Terbuka";
                pillBg = UiTheme.GreenBg; pillFg = UiTheme.GreenFg; pillBd = UiTheme.GreenBd;
            }
            Border modePill = new Border
            {
                Background = pillBg,
                BorderBrush = pillBd,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 3, 9, 3),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock { Text = modeShort, Foreground = pillFg, FontSize = 11, FontWeight = FontWeights.SemiBold }
            };
            Grid.SetColumn(modePill, 4);
            g.Children.Add(modePill);

            ListBoxItem lbi = new ListBoxItem
            {
                Tag = n,
                Content = g,
                Padding = new Thickness(11, 5.5, 11, 5.5),
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            };
            List<string> tipLines = new List<string>();
            tipLines.Add(string.Format("{0} [{1}]", n.DisplayLabel, n.DeviceId));
            if (!isPnd && !isOn && n.LastSeenUnix > 0) tipLines.Add("Terakhir online: " + n.FormatLastSeenLocal());
            if (!n.IsCoordinatorSelf)
            {
                tipLines.Add(string.IsNullOrEmpty(n.MacAddress)
                    ? "MAC LAN: Belum tercatat (perlu online 1x untuk WoL)"
                    : ("MAC LAN: " + n.MacAddress + " (Siap Wake-on-LAN)"));
            }
            if (hasPendingHw)
            {
                tipLines.Add(string.Format("Perubahan hardware menunggu persetujuan Admin: PC Baru {0} · IP {1} · Pengguna {2} (klik kanan untuk Setujui / Tolak)",
                    string.IsNullOrEmpty(n.PendingMachineName) ? "-" : n.PendingMachineName,
                    string.IsNullOrEmpty(n.PendingIpAddress) ? "-" : n.PendingIpAddress,
                    string.IsNullOrEmpty(n.PendingWindowsUser) ? "-" : n.PendingWindowsUser));
            }
            if (activeQ > 0) tipLines.Add(string.Format("Antrean aktif: {0} perintah menunggu klien menyala", activeQ));
            lbi.ToolTip = string.Join("\n", tipLines.ToArray());

            string rowDevId = n.DeviceId;
            lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
            lbi.MouseDoubleClick += delegate(object ds, MouseButtonEventArgs me)
            {
                if (me.ChangedButton != MouseButton.Left) return;
                lbi.IsSelected = true;
                FleetNodeRecord liveNode = FindLiveFleetNodeById(rowDevId) ?? (lbi.Tag as FleetNodeRecord) ?? n;
                if (string.Equals(liveNode.Status, "Pending", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(liveNode.Status, "Revoked", StringComparison.OrdinalIgnoreCase))
                {
                    bool wasRev = string.Equals(liveNode.Status, "Revoked", StringComparison.OrdinalIgnoreCase);
                    if (ModernDialog.Confirm(this, wasRev ? "Setujui Ulang PC Klien" : "Setujui PC Klien",
                        string.Format("{0} akses untuk {1} [{2}]?", wasRev ? "Setujui ulang" : "Setujui", liveNode.DisplayLabel, liveNode.DeviceId)))
                    {
                        TriggerClientApprove(liveNode);
                    }
                }
                else
                {
                    OpenEditClientIdentityDialog(liveNode);
                }
            };
            lbi.ContextMenu = BuildClientRowContextMenu(n);
            return lbi;
        }

        internal FleetNodeRecord FindLiveFleetNodeById(string deviceId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || _currentState == null || _currentState.FleetNodes == null) return null;
            for (int i = 0; i < _currentState.FleetNodes.Count; i++)
            {
                FleetNodeRecord r = _currentState.FleetNodes[i];
                if (r != null && string.Equals(r.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase)) return r;
            }
            return null;
        }

        internal FleetNodeRecord GetFleetRowTagForTest(int index)
        {
            if (_lstFleetClients == null || index < 0 || index >= _lstFleetClients.Items.Count) return null;
            ListBoxItem item = _lstFleetClients.Items[index] as ListBoxItem;
            return item != null ? (item.Tag as FleetNodeRecord) : null;
        }

        internal void BindDashboardStateForTest(DashboardState s)
        {
            BindDashboardState(s);
        }

        internal void SetClientFilterForTest(string mode)
        {
            _clientFilterMode = mode ?? "ALL";
            RefreshFleetClientsList();
        }

        internal int GetFleetListCountForTest()
        {
            return _lstFleetClients != null ? _lstFleetClients.Items.Count : 0;
        }

        internal bool IsRevokedFilterVisibleForTest()
        {
            return _btnClientFilterRev != null && _btnClientFilterRev.Visibility == Visibility.Visible;
        }

        internal void SetLogFilterTextForTest(string q)
        {
            if (_txtLogFilter != null) _txtLogFilter.Text = q ?? string.Empty;
            PopulateFilteredLogs();
        }

        internal string GetLogSubtitleForTest()
        {
            return _txtLogSubCount != null ? (_txtLogSubCount.Text ?? string.Empty) : string.Empty;
        }

        internal void ForceLayoutAtWidthForTest(double width, double height)
        {
            Width = width;
            Height = height;
            Measure(new Size(width, height));
            Arrange(new Rect(0, 0, width, height));
            UpdateLayout();
            ArrangeResponsiveToolbar(_clientsTopBarGrid, _clientsFilterSeg, _clientsRightTools);
            ArrangeResponsiveToolbar(_cpTopBarGrid, _cpSegBar, _btnCpGroupScope);
            Measure(new Size(width, height));
            Arrange(new Rect(0, 0, width, height));
            UpdateLayout();
        }

        internal bool AreTopToolbarsUnclippedForTest(out string detailOut)
        {
            detailOut = string.Empty;
            if (_clientsTopBarGrid != null && _clientsFilterSeg != null && _clientsRightTools != null)
            {
                double avail = _clientsTopBarGrid.ActualWidth;
                if (avail > 10.0)
                {
                    if (_clientsFilterSeg.ActualWidth > avail + 1.0 || _clientsRightTools.ActualWidth > avail + 1.0)
                    {
                        detailOut = string.Format("Clients toolbar overflow: left={0:F0}, right={1:F0}, avail={2:F0}",
                            _clientsFilterSeg.ActualWidth, _clientsRightTools.ActualWidth, avail);
                        return false;
                    }
                    if (Grid.GetRow(_clientsRightTools) == 0 && (_clientsFilterSeg.ActualWidth + _clientsRightTools.ActualWidth) > avail + 1.0)
                    {
                        detailOut = string.Format("Clients toolbar same-row clip: sum={0:F0} > avail={1:F0}",
                            _clientsFilterSeg.ActualWidth + _clientsRightTools.ActualWidth, avail);
                        return false;
                    }
                }
            }
            if (_cpTopBarGrid != null && _cpSegBar != null && _btnCpGroupScope != null)
            {
                double avail = _cpTopBarGrid.ActualWidth;
                if (avail > 10.0)
                {
                    if (_cpSegBar.ActualWidth > avail + 1.0 || _btnCpGroupScope.ActualWidth > avail + 1.0)
                    {
                        detailOut = string.Format("ClientPolicy toolbar overflow: left={0:F0}, right={1:F0}, avail={2:F0}",
                            _cpSegBar.ActualWidth, _btnCpGroupScope.ActualWidth, avail);
                        return false;
                    }
                    if (Grid.GetRow(_btnCpGroupScope) == 0 && (_cpSegBar.ActualWidth + _btnCpGroupScope.ActualWidth) > avail + 1.0)
                    {
                        detailOut = string.Format("ClientPolicy toolbar same-row clip: sum={0:F0} > avail={1:F0}",
                            _cpSegBar.ActualWidth + _btnCpGroupScope.ActualWidth, avail);
                        return false;
                    }
                }
            }
            return true;
        }

        private static ScrollViewer FindVisualScrollViewer(DependencyObject root)
        {
            if (root == null) return null;
            int cnt = VisualTreeHelper.GetChildrenCount(root);
            for (int i = 0; i < cnt; i++)
            {
                DependencyObject ch = VisualTreeHelper.GetChild(root, i);
                ScrollViewer sv = ch as ScrollViewer;
                if (sv != null) return sv;
                ScrollViewer deep = FindVisualScrollViewer(ch);
                if (deep != null) return deep;
            }
            return null;
        }

        private static bool HasAnyOpenContextMenu(HashSet<ContextMenu> set)
        {
            if (set == null || set.Count == 0) return false;
            List<ContextMenu> closed = null;
            foreach (ContextMenu cm in set)
            {
                if (cm == null || !cm.IsOpen)
                {
                    if (closed == null) closed = new List<ContextMenu>();
                    closed.Add(cm);
                }
            }
            if (closed != null)
            {
                for (int i = 0; i < closed.Count; i++) set.Remove(closed[i]);
            }
            return set.Count > 0;
        }

        private static void TrackContextMenuSet(HashSet<ContextMenu> set, ContextMenu cm)
        {
            if (set == null || cm == null) return;
            cm.Opened += delegate { set.Add(cm); };
            cm.Closed += delegate { set.Remove(cm); };
            cm.Unloaded += delegate { set.Remove(cm); };
        }

        private static void CloseTrackedMenuSet(HashSet<ContextMenu> set)
        {
            if (set == null || set.Count == 0) return;
            List<ContextMenu> snap = new List<ContextMenu>(set);
            set.Clear();
            for (int i = 0; i < snap.Count; i++)
            {
                try { if (snap[i] != null && snap[i].IsOpen) snap[i].IsOpen = false; } catch { }
            }
        }

        private void CloseAllTrackedContextMenus()
        {
            CloseTrackedMenuSet(_openClientMenus);
            CloseTrackedMenuSet(_openDevMenus);
            CloseTrackedMenuSet(_openUsbHistMenus);
            CloseTrackedMenuSet(_openLogMenus);
            CloseTrackedMenuSet(_openMiscMenus);
        }

        private void RestoreScrollOffsetDeferred(ScrollViewer sv, double offset)
        {
            if (sv == null || offset <= 0.0) return;
            double target = offset;
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(delegate
            {
                if (!_isClosingOrDisposed && sv != null)
                {
                    try { sv.ScrollToVerticalOffset(target); } catch { }
                }
            }));
        }

        private void TrackClientContextMenuLifecycle(ContextMenu cm)
        {
            TrackContextMenuSet(_openClientMenus, cm);
        }

        private void TrackDevContextMenuLifecycle(ContextMenu cm)
        {
            TrackContextMenuSet(_openDevMenus, cm);
        }

        private ContextMenu BuildClientRowContextMenu(FleetNodeRecord node)
        {
            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
            TrackClientContextMenuLifecycle(cm);
            if (node == null) return cm;

            FleetNodeRecord target = node;
            bool isRev = string.Equals(target.Status, "Revoked", StringComparison.OrdinalIgnoreCase);
            bool isPnd = !isRev && string.Equals(target.Status, "Pending", StringComparison.OrdinalIgnoreCase);
            bool isOn = !isRev && !isPnd && target.IsOnline(FleetCrypto.NowUnix());
            string devId = target.DeviceId;
            // V14-C1: Always resolve the latest FleetNodeRecord by DeviceId at click time (never use a cached row's stale LastSeenUnix!)
            Func<FleetNodeRecord> liveTarget = delegate { return FindLiveFleetNodeById(devId) ?? target; };

            if (isRev)
            {
                MenuItem miReApprove = new MenuItem { Header = "Setujui Ulang PC", Foreground = UiTheme.GreenFg, FontWeight = FontWeights.SemiBold };
                miReApprove.Click += delegate { TriggerClientApprove(liveTarget()); };
                cm.Items.Add(miReApprove);

                cm.Items.Add(new Separator());
                MenuItem miCopyRev = new MenuItem { Header = "Salin ID & IP" };
                miCopyRev.Click += delegate { CopyClientIdAndIp(liveTarget()); };
                cm.Items.Add(miCopyRev);
                return cm;
            }

            if (isPnd)
            {
                MenuItem miApprove = new MenuItem { Header = "Setujui PC", Foreground = UiTheme.GreenFg };
                miApprove.Click += delegate { TriggerClientApprove(liveTarget()); };
                cm.Items.Add(miApprove);

                MenuItem miReject = new MenuItem { Header = "Tolak", Foreground = UiTheme.RedFg };
                miReject.Click += delegate { TriggerClientRejectOrRevoke(liveTarget()); };
                cm.Items.Add(miReject);

                cm.Items.Add(new Separator());
                MenuItem miCopyPnd = new MenuItem { Header = "Salin ID & IP" };
                miCopyPnd.Click += delegate { CopyClientIdAndIp(liveTarget()); };
                cm.Items.Add(miCopyPnd);
                return cm;
            }

            if (!target.IsCoordinatorSelf && !string.IsNullOrEmpty(target.PendingHardwareHash))
            {
                string hwNewIdent = (!string.IsNullOrEmpty(target.PendingMachineName) || !string.IsNullOrEmpty(target.PendingIpAddress))
                    ? string.Format(" (baru: {0} · {1})",
                        string.IsNullOrEmpty(target.PendingMachineName) ? "-" : target.PendingMachineName,
                        string.IsNullOrEmpty(target.PendingIpAddress) ? "-" : target.PendingIpAddress)
                    : string.Empty;
                MenuItem miApproveHw = new MenuItem { Header = ("Setujui Perubahan Hardware" + hwNewIdent).Replace("_", "__"), Foreground = UiTheme.GreenFg, FontWeight = FontWeights.SemiBold };
                miApproveHw.Click += delegate { TriggerClientApprove(liveTarget()); };
                cm.Items.Add(miApproveHw);

                MenuItem miDismissHw = new MenuItem { Header = "Tolak Perubahan Hardware", Foreground = UiTheme.RedFg };
                miDismissHw.Click += delegate { TriggerClientDismissPendingHw(liveTarget()); };
                cm.Items.Add(miDismissHw);

                cm.Items.Add(new Separator());
            }

            MenuItem miModes = new MenuItem { Header = "Mode USB" };
            Action<string, string, string> addMode = delegate(string label, string cmd, string arg1)
            {
                MenuItem sub = new MenuItem { Header = label };
                sub.Click += delegate { SendSingleClientCommandUi(devId, cmd, arg1); };
                miModes.Items.Add(sub);
            };
            addMode("Mode Ketat", "LOCK_FULL", "");
            addMode("Mode Kantor", "LOCK_SAFE", "");
            addMode("Tempat Print", "LOCK_RO", "");
            miModes.Items.Add(new Separator());
            addMode("Buka 15 Menit", "TIMED_UNLOCK", "15");
            addMode("Buka 60 Menit", "TIMED_UNLOCK", "60");
            addMode("Buka Semua", "UNLOCK_ALL", "");
            cm.Items.Add(miModes);

            cm.Items.Add(new Separator());

            MenuItem miShot = new MenuItem { Header = "Foto Layar", IsEnabled = isOn };
            miShot.Click += delegate { SendSingleClientCommandUi(devId, "SCREENSHOT", ""); };
            cm.Items.Add(miShot);

            MenuItem miCam = new MenuItem { Header = "Webcam", IsEnabled = isOn };
            miCam.Click += delegate { SendSingleClientCommandUi(devId, "WEBCAM", ""); };
            cm.Items.Add(miCam);

            MenuItem miMsg = new MenuItem { Header = "Kirim Pesan...", IsEnabled = isOn };
            miMsg.Click += delegate { TriggerClientSendMessage(liveTarget()); };
            cm.Items.Add(miMsg);

            MenuItem miLockWs = new MenuItem { Header = "Kunci Layar", IsEnabled = isOn };
            miLockWs.Click += delegate { TriggerClientLockWs(liveTarget()); };
            cm.Items.Add(miLockWs);

            if (!target.IsCoordinatorSelf)
            {
                MenuItem miPower = new MenuItem
                {
                    Header = "Daya PC",
                    Foreground = isOn ? UiTheme.RedFg : UiTheme.GreenFg
                };
                BuildClientPowerMenuItems(miPower.Items, target, isOn);
                cm.Items.Add(miPower);
            }

            cm.Items.Add(new Separator());

            MenuItem miEdit = new MenuItem { Header = "Ubah Nama & Grup..." };
            miEdit.Click += delegate { OpenEditClientIdentityDialog(liveTarget()); };
            cm.Items.Add(miEdit);

            if (!target.IsCoordinatorSelf && !string.IsNullOrEmpty(target.Version) && FleetCrypto.IsNewerVersion(BuildVersion.Short, target.Version))
            {
                MenuItem miUpd = new MenuItem { Header = "Perbarui ke " + BuildVersion.Short };
                miUpd.Click += delegate { SendSingleClientCommandUi(devId, "UPDATE_CLIENT", ""); };
                cm.Items.Add(miUpd);
            }

            MenuItem miCopy = new MenuItem { Header = "Salin ID & IP" };
            miCopy.Click += delegate { CopyClientIdAndIp(liveTarget()); };
            cm.Items.Add(miCopy);

            if (!target.IsCoordinatorSelf)
            {
                cm.Items.Add(new Separator());
                MenuItem miRevoke = new MenuItem { Header = "Cabut Akses", Foreground = UiTheme.RedFg };
                miRevoke.Click += delegate { TriggerClientRejectOrRevoke(liveTarget()); };
                cm.Items.Add(miRevoke);
            }
            return cm;
        }

        private void CopyClientIdAndIp(FleetNodeRecord node)
        {
            if (node == null) return;
            string ip = string.IsNullOrEmpty(node.IpAddress) ? "-" : node.IpAddress;
            string macPart = string.IsNullOrEmpty(node.MacAddress) ? string.Empty : (" · MAC: " + node.MacAddress);
            CopyTextSafe(string.Format("{0} [{1}] · {2}{3}", node.DisplayLabel, node.DeviceId, ip, macPart), "Info ID & IP PC disalin");
        }

        private void OpenEditClientIdentityDialog(FleetNodeRecord sel)
        {
            if (sel == null || _securityLocked || !IsVisible) return;
            PromptInputDialog dlg = new PromptInputDialog(
                this,
                "Ubah Identitas PC",
                string.Format("ID Unik: {0} ({1})", sel.DeviceId, sel.MachineName),
                "Nama PC (Alias)",
                sel.Alias,
                false,
                "Grup / Ruangan (contoh: LAB-1, KASIR)",
                sel.GroupName,
                "Simpan");
            dlg.ShowDialog();
            if (!dlg.Confirmed) return;
            string err = string.Empty;
            bool ok = false;
            string newA = dlg.Value1;
            string newG = dlg.Value2;
            RunAsyncWithCallback(
                "Memperbarui identitas PC...",
                delegate { ok = _engine.UpdateFleetNodeIdentityFromDesktop(sel.DeviceId, newA, newG, out err); },
                "",
                delegate
                {
                    if (ok) ShowTransientNotice("Nama & grup PC diperbarui", UiTheme.GreenFg, true);
                    else ModernDialog.ShowWarn(this, "Gagal Memperbarui", err);
                });
        }

        private static void SetIconButtonLabel(Button btn, string newText)
        {
            if (btn == null) return;
            Panel panel = btn.Content as Panel;
            if (panel == null) return;
            for (int i = 0; i < panel.Children.Count; i++)
            {
                TextBlock tb = panel.Children[i] as TextBlock;
                if (tb != null) { tb.Text = newText; break; }
            }
        }

        private void OnClientGroupFilterMenuClick(object sender, RoutedEventArgs e)
        {
            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());

            MenuItem miAll = new MenuItem { Header = "Semua Grup" };
            miAll.Click += delegate { _clientGroupFilter = string.Empty; RefreshFleetClientsList(); };
            cm.Items.Add(miAll);

            HashSet<string> groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (_currentState != null && _currentState.FleetNodes != null)
            {
                for (int i = 0; i < _currentState.FleetNodes.Count; i++)
                {
                    FleetNodeRecord fn = _currentState.FleetNodes[i];
                    if (fn == null || string.Equals(fn.Status, "Revoked", StringComparison.OrdinalIgnoreCase)) continue;
                    string g = (fn.GroupName ?? string.Empty).Trim();
                    if (!string.IsNullOrEmpty(g)) groups.Add(g);
                }
            }
            List<string> sorted = new List<string>(groups);
            sorted.Sort(StringComparer.OrdinalIgnoreCase);
            if (sorted.Count > 0) cm.Items.Add(new Separator());
            for (int i = 0; i < sorted.Count; i++)
            {
                string grpName = sorted[i];
                MenuItem mi = new MenuItem { Header = grpName.Replace("_", "__") };
                mi.Click += delegate { _clientGroupFilter = grpName; RefreshFleetClientsList(); };
                cm.Items.Add(mi);
            }

            TrackClientContextMenuLifecycle(cm);
            cm.PlacementTarget = _btnClientGroupFilter;
            cm.IsOpen = true;
        }

        private void TriggerClientApprove(FleetNodeRecord sel)
        {
            if (sel == null || _securityLocked || !IsVisible) return;
            bool isHwApproval = string.Equals(sel.Status, "Approved", StringComparison.OrdinalIgnoreCase) &&
                                !string.IsNullOrEmpty(sel.PendingHardwareHash);
            if (isHwApproval)
            {
                string pm = string.IsNullOrEmpty(sel.PendingMachineName) ? "-" : sel.PendingMachineName;
                string pi = string.IsNullOrEmpty(sel.PendingIpAddress) ? "-" : sel.PendingIpAddress;
                string pu = string.IsNullOrEmpty(sel.PendingWindowsUser) ? "-" : sel.PendingWindowsUser;
                string msg = string.Format(
                    "Setujui perubahan hardware untuk {0} [{1}]?\n\n" +
                    "Identitas mesin baru yang meminta:\n" +
                    "• Komputer: {2}\n• IP LAN: {3}\n• Pengguna Windows: {4}\n\n" +
                    "Pastikan ini PC asli setelah ganti komponen atau reinstall, bukan kloningan.",
                    sel.DisplayLabel, sel.DeviceId, pm, pi, pu);
                if (!ModernDialog.Confirm(this, "Setujui Perubahan Hardware", msg))
                {
                    return;
                }
            }
            string devId = sel.DeviceId;
            string lbl = string.Empty;
            bool ok = false;
            RunAsyncWithCallback(
                "Menyetujui PC Klien...",
                delegate { ok = _engine.ApproveFleetNodeFromDesktop(devId, out lbl); },
                "",
                delegate
                {
                    if (ok) ShowTransientNotice("PC disetujui: " + lbl, UiTheme.GreenFg, true);
                    else ModernDialog.ShowWarn(this, "Gagal Menyetujui", "PC sudah diproses sebelumnya atau tidak ditemukan.");
                });
        }

        private void TriggerClientDismissPendingHw(FleetNodeRecord sel)
        {
            if (sel == null || _securityLocked || !IsVisible) return;
            string pm = string.IsNullOrEmpty(sel.PendingMachineName) ? "-" : sel.PendingMachineName;
            string pi = string.IsNullOrEmpty(sel.PendingIpAddress) ? "-" : sel.PendingIpAddress;
            string pu = string.IsNullOrEmpty(sel.PendingWindowsUser) ? "-" : sel.PendingWindowsUser;
            if (!ModernDialog.Confirm(
                this,
                "Tolak Perubahan Hardware",
                string.Format(
                    "Tolak permintaan perubahan hardware untuk {0} [{1}]?\n\n" +
                    "Permintaan dari: {2} (IP {3} · Pengguna {4}).\n" +
                    "PC asli tetap disetujui dengan identitas hardware sebelumnya.",
                    sel.DisplayLabel, sel.DeviceId, pm, pi, pu)))
            {
                return;
            }
            string devId = sel.DeviceId;
            string lbl = string.Empty;
            bool ok = false;
            RunAsyncWithCallback(
                "Menolak perubahan hardware...",
                delegate { ok = _engine.DismissFleetNodePendingHwFromDesktop(devId, out lbl); },
                "",
                delegate
                {
                    if (ok) ShowTransientNotice("Perubahan hardware ditolak: " + lbl, UiTheme.AmberFg, true);
                    else ModernDialog.ShowWarn(this, "Gagal", "Tidak ada perubahan hardware tertunda untuk PC tersebut.");
                });
        }

        private void TriggerClientRejectOrRevoke(FleetNodeRecord sel)
        {
            if (sel == null || _securityLocked || !IsVisible) return;
            if (sel.IsCoordinatorSelf)
            {
                ModernDialog.ShowWarn(this, "Tidak Dapat Dicabut", "PC Server sendiri tidak dapat dicabut dari daftar.");
                return;
            }
            bool isPnd = string.Equals(sel.Status, "Pending", StringComparison.OrdinalIgnoreCase);
            string title = isPnd ? "Tolak PC Klien" : "Cabut Akses PC Klien";
            string msg = isPnd
                ? string.Format("Tolak permintaan izin dari {0} [{1}]?", sel.DisplayLabel, sel.DeviceId)
                : string.Format("Cabut akses {0} [{1}] dari Server LAN? PC ini harus meminta izin ulang untuk terhubung kembali.", sel.DisplayLabel, sel.DeviceId);
            if (!ModernDialog.Confirm(this, title, msg)) return;

            string devId = sel.DeviceId;
            string lbl = string.Empty;
            bool ok = false;
            RunAsyncWithCallback(
                "Memproses pencabutan...",
                delegate { ok = _engine.RejectOrRevokeFleetNodeFromDesktop(devId, isPnd, out lbl); },
                "",
                delegate
                {
                    if (ok)
                    {
                        _clientSelectedDeviceId = string.Empty;
                        ShowTransientNotice((isPnd ? "PC ditolak: " : "Akses dicabut: ") + lbl, UiTheme.AmberFg, true);
                    }
                    else
                    {
                        ModernDialog.ShowWarn(this, "Gagal", isPnd
                            ? "Gagal menolak: PC sudah disetujui Admin lain atau tidak ditemukan."
                            : "PC tidak ditemukan atau tidak dapat dicabut.");
                    }
                });
        }

        private void SendSingleClientCommandUi(string deviceId, string cmd, string arg1)
        {
            SendSingleClientCommandUi(deviceId, cmd, arg1, string.Empty);
        }

        private void SendSingleClientCommandUi(string deviceId, string cmd, string arg1, string arg2)
        {
            string msg = string.Empty;
            bool ok = false;
            RunAsyncWithCallback(
                "Mengirim perintah ke PC...",
                delegate { ok = _engine.SendFleetCommandToSingleFromDesktop(deviceId, cmd, arg1, arg2, out msg); },
                "",
                delegate
                {
                    ShowTransientNotice(msg, ok ? UiTheme.GreenFg : UiTheme.AmberFg, true);
                });
        }

        private void TriggerClientSendMessage(FleetNodeRecord sel)
        {
            if (sel == null || _securityLocked || !IsVisible) return;
            FleetNodeRecord liveSel = FindLiveFleetNodeById(sel.DeviceId) ?? sel;
            if (!liveSel.IsCoordinatorSelf && !liveSel.IsOnline(FleetCrypto.NowUnix()))
            {
                ShowTransientNotice(liveSel.DisplayLabel + " sedang Offline · pesan layar hanya tersedia saat PC Online", UiTheme.AmberFg, true);
                return;
            }
            PromptInputDialog dlg = new PromptInputDialog(
                this,
                "Kirim Pesan ke Layar PC",
                string.Format("Target: {0} [{1}]", liveSel.DisplayLabel, liveSel.DeviceId),
                "Isi Pesan Peringatan",
                "",
                true,
                null,
                null,
                "Kirim Pesan");
            dlg.ShowDialog();
            if (!dlg.Confirmed || string.IsNullOrWhiteSpace(dlg.Value1)) return;
            SendSingleClientCommandUi(liveSel.DeviceId, "SCREEN_MSG", dlg.Value1);
        }

        private void TriggerClientLockWs(FleetNodeRecord sel)
        {
            if (sel == null || _securityLocked || !IsVisible) return;
            FleetNodeRecord liveSel = FindLiveFleetNodeById(sel.DeviceId) ?? sel;
            if (!liveSel.IsCoordinatorSelf && !liveSel.IsOnline(FleetCrypto.NowUnix()))
            {
                ShowTransientNotice(liveSel.DisplayLabel + " sedang Offline · Kunci Layar hanya tersedia saat PC Online", UiTheme.AmberFg, true);
                return;
            }
            if (!ModernDialog.Confirm(this, "Kunci Layar Windows (Win+L)", string.Format("Kunci layar Windows pada {0} [{1}] sekarang?", liveSel.DisplayLabel, liveSel.DeviceId)))
            {
                return;
            }
            SendSingleClientCommandUi(liveSel.DeviceId, "LOCK_WS", "");
        }

        private void BuildClientPowerMenuItems(ItemCollection items, FleetNodeRecord node, bool isOnline)
        {
            if (items == null || node == null) return;
            FleetNodeRecord target = node;
            string devId = target.DeviceId;
            Func<FleetNodeRecord> liveTarget = delegate { return FindLiveFleetNodeById(devId) ?? target; };
            bool hasMac = !string.IsNullOrEmpty(target.MacAddress);

            if (!isOnline)
            {
                MenuItem miWake = new MenuItem
                {
                    Header = hasMac ? "Hidupkan (WoL)" : "Hidupkan (WoL) · Tanpa MAC",
                    Foreground = UiTheme.GreenFg,
                    IsEnabled = hasMac
                };
                miWake.ToolTip = hasMac
                    ? ("Kirim paket Wake-on-LAN ke " + target.MacAddress)
                    : "Nyalakan PC sekali saat online agar MAC Address tercatat otomatis";
                miWake.Click += delegate { TriggerClientWakeOnLanUi(liveTarget()); };
                items.Add(miWake);
                return;
            }

            MenuItem miResTimer = new MenuItem { Header = "Restart (Timer & Pesan)..." };
            miResTimer.Click += delegate { TriggerClientPowerTimerDialogUi(liveTarget(), "RESTART_PC"); };
            items.Add(miResTimer);

            MenuItem miSdnTimer = new MenuItem { Header = "Matikan PC (Timer & Pesan)...", Foreground = UiTheme.RedFg };
            miSdnTimer.Click += delegate { TriggerClientPowerTimerDialogUi(liveTarget(), "SHUTDOWN_PC"); };
            items.Add(miSdnTimer);

            items.Add(new Separator());

            MenuItem miResNow = new MenuItem { Header = "Restart Segera" };
            miResNow.Click += delegate { TriggerClientPowerActionUi(liveTarget(), "RESTART_PC", 0, "Restart segera"); };
            items.Add(miResNow);

            MenuItem miSdnNow = new MenuItem { Header = "Matikan Segera", Foreground = UiTheme.RedFg };
            miSdnNow.Click += delegate { TriggerClientPowerActionUi(liveTarget(), "SHUTDOWN_PC", 0, "Matikan segera"); };
            items.Add(miSdnNow);

            items.Add(new Separator());

            MenuItem miCancel = new MenuItem { Header = "Batalkan Timer" };
            miCancel.Click += delegate { TriggerClientPowerActionUi(liveTarget(), "CANCEL_POWER", 0, "Batalkan timer daya"); };
            items.Add(miCancel);
        }

        private void TriggerClientPowerTimerDialogUi(FleetNodeRecord node, string cmd)
        {
            if (node == null || node.IsCoordinatorSelf || _securityLocked || !IsVisible) return;
            FleetNodeRecord liveNode = FindLiveFleetNodeById(node.DeviceId) ?? node;
            bool isRestart = (cmd == "RESTART_PC");
            PowerTimerDialog dlg = new PowerTimerDialog(
                this,
                isRestart,
                string.Format("Target: {0} [{1}]", liveNode.DisplayLabel, liveNode.DeviceId));
            dlg.ShowDialog();
            if (!dlg.Confirmed) return;
            SendSingleClientCommandUi(liveNode.DeviceId, cmd, dlg.DelaySeconds.ToString(), dlg.MessageText);
        }

        private void TriggerClientPowerActionUi(FleetNodeRecord node, string cmd, int delaySecs, string actionLabel)
        {
            if (node == null || node.IsCoordinatorSelf || _securityLocked || !IsVisible) return;
            FleetNodeRecord liveNode = FindLiveFleetNodeById(node.DeviceId) ?? node;
            if (cmd != "CANCEL_POWER")
            {
                string verb = cmd == "RESTART_PC" ? "Restart" : "Matikan";
                string timing = delaySecs <= 0 ? "sekarang juga" : string.Format("dalam {0} detik", delaySecs);
                string body = string.Format("{0} PC Klien {1} [{2}] {3}?\nSemua aplikasi yang terbuka di PC Klien akan ditutup.",
                    verb, liveNode.DisplayLabel, liveNode.DeviceId, timing);
                if (!ModernDialog.Confirm(this, "Konfirmasi Daya PC Klien", body)) return;
            }
            SendSingleClientCommandUi(liveNode.DeviceId, cmd, delaySecs.ToString(), string.Empty);
        }

        private void TriggerClientWakeOnLanUi(FleetNodeRecord node)
        {
            if (node == null || node.IsCoordinatorSelf || _securityLocked || !IsVisible) return;
            string devId = node.DeviceId;
            string msg = string.Empty;
            bool ok = false;
            RunAsyncWithCallback(
                "Mengirim paket Wake-on-LAN...",
                delegate { ok = _engine.SendWakeOnLanToSingleFromDesktop(devId, out msg); },
                "",
                delegate
                {
                    ShowTransientNotice(msg, ok ? UiTheme.GreenFg : UiTheme.AmberFg, true);
                });
        }

        private void OnClientBulkMenuClick(object sender, RoutedEventArgs e)
        {
            string grpScope = _clientGroupFilter;
            string scopeTitle = string.IsNullOrEmpty(grpScope) ? "Semua Klien" : ("Grup " + grpScope);

            // Compute exact eligible client counts in active scope (PC Server is always excluded from bulk client actions)
            long nowU = FleetCrypto.NowUnix();
            List<FleetNodeRecord> allNodes = (_currentState != null && _currentState.FleetNodes != null) ? _currentState.FleetNodes : new List<FleetNodeRecord>();
            int cliTotal = 0, cliOnline = 0, cliOffline = 0, cliOfflineWol = 0, cliOutdated = 0;
            for (int i = 0; i < allNodes.Count; i++)
            {
                FleetNodeRecord n = allNodes[i];
                if (n == null || n.IsCoordinatorSelf) continue;
                if (!string.Equals(n.Status, "Approved", StringComparison.OrdinalIgnoreCase)) continue;
                if (!string.IsNullOrEmpty(grpScope) && !string.Equals(n.GroupName ?? string.Empty, grpScope, StringComparison.OrdinalIgnoreCase)) continue;

                cliTotal++;
                bool isOn = n.IsOnline(nowU);
                if (isOn) cliOnline++;
                else
                {
                    cliOffline++;
                    if (!string.IsNullOrEmpty(n.MacAddress)) cliOfflineWol++;
                }
                if (!string.IsNullOrEmpty(n.Version) && FleetCrypto.IsNewerVersion(BuildVersion.Short, n.Version))
                {
                    cliOutdated++;
                }
            }

            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());

            MenuItem miScopeHdr = new MenuItem
            {
                Header = string.Format("Target: {0} · {1} Online / {2} PC", scopeTitle, cliOnline, cliTotal).Replace("_", "__"),
                IsEnabled = false,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold
            };
            cm.Items.Add(miScopeHdr);
            cm.Items.Add(new Separator());

            Action<string, string, string> executeBulk = delegate(string label, string cmd, string arg1)
            {
                string finalArg = arg1;
                string finalArg2 = string.Empty;
                bool isOnlineOnly = (cmd == "SCREEN_MSG" || cmd == "LOCK_WS" || cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC" || cmd == "CANCEL_POWER");

                if (cmd == "SCREEN_MSG")
                {
                    PromptInputDialog dlg = new PromptInputDialog(
                        this,
                        "Kirim Pesan Massal",
                        string.Format("Target: {0} PC Klien Online ({1}) · PC Server dikecualikan.", cliOnline, scopeTitle),
                        "Isi Pesan ke Layar Klien",
                        "",
                        true,
                        null,
                        null,
                        "Kirim Pesan");
                    dlg.ShowDialog();
                    if (!dlg.Confirmed || string.IsNullOrWhiteSpace(dlg.Value1)) return;
                    finalArg = dlg.Value1;
                }
                else if (cmd == "SHUTDOWN_PC" || cmd == "RESTART_PC")
                {
                    PowerTimerDialog pDlg = new PowerTimerDialog(
                        this,
                        cmd == "RESTART_PC",
                        string.Format("Target: {0} PC Klien Online ({1}) · PC Server dikecualikan.", cliOnline, scopeTitle));
                    pDlg.ShowDialog();
                    if (!pDlg.Confirmed) return;
                    finalArg = pDlg.DelaySeconds.ToString();
                    finalArg2 = pDlg.MessageText;
                }
                else if (cmd != "CANCEL_POWER")
                {
                    string confirmDetail;
                    if (cmd == "UPDATE_CLIENT")
                    {
                        confirmDetail = string.Format("Perbarui {0} PC Klien ke {1} pada {2}?\nPC Online langsung diperbarui; PC Offline akan diperbarui saat menyala.", cliOutdated, BuildVersion.Short, scopeTitle);
                    }
                    else if (isOnlineOnly)
                    {
                        confirmDetail = string.Format("Jalankan \"{0}\" ke {1} PC Klien Online pada {2}?\nPC Server dan PC Offline dikecualikan.", label, cliOnline, scopeTitle);
                    }
                    else
                    {
                        confirmDetail = cliOffline > 0
                            ? string.Format("Terapkan \"{0}\" ke {1} PC Klien ({2})?\n{3} Online berjalan langsung, {4} Offline antre saat menyala. PC Server dikecualikan.", label, cliTotal, scopeTitle, cliOnline, cliOffline)
                            : string.Format("Terapkan \"{0}\" ke {1} PC Klien Online ({2})?\nPC Server dikecualikan.", label, cliOnline, scopeTitle);
                    }
                    if (!ModernDialog.Confirm(this, "Konfirmasi Aksi Massal", confirmDetail)) return;
                }

                int onC = 0, offC = 0, tot = 0;
                RunAsyncWithCallback(
                    "Mengirim aksi massal...",
                    delegate { tot = _engine.SendFleetBulkCommandFromDesktop(grpScope, cmd, finalArg, finalArg2, out onC, out offC); },
                    "",
                    delegate
                    {
                        if (tot <= 0)
                        {
                            if (cmd == "UPDATE_CLIENT")
                            {
                                ShowTransientNotice("Semua PC Klien sudah memakai versi terbaru (" + BuildVersion.Short + ")", UiTheme.GreenFg, true);
                            }
                            else if (isOnlineOnly)
                            {
                                ShowTransientNotice("Tidak ada PC Klien Online di " + scopeTitle, UiTheme.AmberFg, true);
                            }
                            else
                            {
                                ModernDialog.ShowWarn(this, "Tidak Ada Target", "Belum ada PC Klien disetujui di " + scopeTitle + ".");
                            }
                        }
                        else
                        {
                            string detail = offC > 0
                                ? string.Format("{0}: {1} Online, {2} antre Offline", label, onC, offC)
                                : string.Format("{0}: dikirim ke {1} PC Online", label, onC);
                            ShowTransientNotice(detail, UiTheme.GreenFg, true);
                        }
                    });
            };

            // 1. Submenu Mode USB
            MenuItem miBulkMode = new MenuItem { Header = "Mode USB", IsEnabled = cliTotal > 0 };
            Action<string, string, string> addBulkMode = delegate(string label, string cmd, string arg1)
            {
                MenuItem sub = new MenuItem { Header = label };
                sub.Click += delegate { executeBulk(label, cmd, arg1); };
                miBulkMode.Items.Add(sub);
            };
            addBulkMode("Mode Ketat", "LOCK_FULL", "");
            addBulkMode("Mode Kantor", "LOCK_SAFE", "");
            addBulkMode("Tempat Print", "LOCK_RO", "");
            miBulkMode.Items.Add(new Separator());
            addBulkMode("Buka 15 Menit", "TIMED_UNLOCK", "15");
            addBulkMode("Buka 60 Menit", "TIMED_UNLOCK", "60");
            addBulkMode("Buka Semua", "UNLOCK_ALL", "");
            cm.Items.Add(miBulkMode);

            cm.Items.Add(new Separator());

            // 2. Online-only interactive actions
            MenuItem miBulkMsg = new MenuItem
            {
                Header = cliOnline > 0 ? string.Format("Kirim Pesan ({0} Online)...", cliOnline) : "Kirim Pesan (0 Online)",
                IsEnabled = cliOnline > 0
            };
            miBulkMsg.Click += delegate { executeBulk("Kirim Pesan", "SCREEN_MSG", ""); };
            cm.Items.Add(miBulkMsg);

            MenuItem miBulkLockWs = new MenuItem
            {
                Header = cliOnline > 0 ? string.Format("Kunci Layar ({0} Online)", cliOnline) : "Kunci Layar (0 Online)",
                IsEnabled = cliOnline > 0
            };
            miBulkLockWs.Click += delegate { executeBulk("Kunci Layar", "LOCK_WS", ""); };
            cm.Items.Add(miBulkLockWs);

            // 3. Submenu Daya PC
            MenuItem miBulkPower = new MenuItem
            {
                Header = "Daya PC",
                Foreground = cliOnline > 0 ? UiTheme.RedFg : (cliOfflineWol > 0 ? UiTheme.GreenFg : UiTheme.TextMuted),
                IsEnabled = (cliOnline > 0 || cliOfflineWol > 0)
            };
            if (cliOffline > 0)
            {
                MenuItem miBulkWake = new MenuItem
                {
                    Header = cliOfflineWol > 0
                        ? string.Format("Hidupkan Offline · WoL ({0} PC)", cliOfflineWol)
                        : "Hidupkan Offline · Tanpa MAC",
                    Foreground = UiTheme.GreenFg,
                    IsEnabled = cliOfflineWol > 0
                };
                miBulkWake.Click += delegate
                {
                    if (!ModernDialog.Confirm(this, "Hidupkan PC Klien (Wake-on-LAN)", string.Format("Kirim Wake-on-LAN ke {0} PC Klien Offline di {1}?", cliOfflineWol, scopeTitle))) return;
                    int sent = 0, noMac = 0, alreadyOn = 0;
                    RunAsyncWithCallback(
                        "Mengirim Wake-on-LAN massal...",
                        delegate { sent = _engine.SendWakeOnLanBulkFromDesktop(grpScope, out noMac, out alreadyOn); },
                        "",
                        delegate
                        {
                            if (sent > 0)
                            {
                                string extra = noMac > 0 ? string.Format(" ({0} belum ada MAC)", noMac) : string.Empty;
                                ShowTransientNotice(string.Format("Wake-on-LAN dikirim ke {0} PC Offline{1}", sent, extra), UiTheme.GreenFg, true);
                            }
                            else if (noMac > 0)
                            {
                                ShowTransientNotice(string.Format("{0} PC Offline belum memiliki MAC Address tercatat", noMac), UiTheme.AmberFg, true);
                            }
                            else
                            {
                                ShowTransientNotice("Tidak ada PC Klien Offline di " + scopeTitle, UiTheme.AmberFg, true);
                            }
                        });
                };
                miBulkPower.Items.Add(miBulkWake);
                if (cliOnline > 0) miBulkPower.Items.Add(new Separator());
            }
            if (cliOnline > 0)
            {
                MenuItem miResBulk = new MenuItem { Header = string.Format("Restart ({0} Online)...", cliOnline) };
                miResBulk.Click += delegate { executeBulk("Restart Klien", "RESTART_PC", "30"); };
                miBulkPower.Items.Add(miResBulk);

                MenuItem miSdnBulk = new MenuItem { Header = string.Format("Matikan PC ({0} Online)...", cliOnline), Foreground = UiTheme.RedFg };
                miSdnBulk.Click += delegate { executeBulk("Matikan PC Klien", "SHUTDOWN_PC", "30"); };
                miBulkPower.Items.Add(miSdnBulk);

                miBulkPower.Items.Add(new Separator());

                MenuItem miCancelBulk = new MenuItem { Header = "Batalkan Timer" };
                miCancelBulk.Click += delegate { executeBulk("Batalkan Timer", "CANCEL_POWER", "0"); };
                miBulkPower.Items.Add(miCancelBulk);
            }
            cm.Items.Add(miBulkPower);

            cm.Items.Add(new Separator());

            // 4. Update outdated clients
            MenuItem miBulkUpd = new MenuItem
            {
                Header = cliOutdated > 0
                    ? string.Format("Perbarui ke {0} ({1} PC)", BuildVersion.Short, cliOutdated)
                    : "Semua Klien Terbaru",
                IsEnabled = cliOutdated > 0
            };
            miBulkUpd.Click += delegate { executeBulk("Perbarui Aplikasi", "UPDATE_CLIENT", ""); };
            cm.Items.Add(miBulkUpd);

            TrackClientContextMenuLifecycle(cm);
            cm.PlacementTarget = _btnClientBulk;
            cm.IsOpen = true;
        }

        private void OnDesktopFleetCaptureReceived(DesktopFleetCaptureResult res)
        {
            if (res == null) return;
            Dispatcher.BeginInvoke(new Action(delegate
            {
                if (_isClosingOrDisposed) return;
                string kind = res.IsWebcam ? "Foto Webcam" : "Foto Layar";
                if (!IsVisible || WindowState == WindowState.Minimized || _securityLocked || _securityHidePending || _isPinDialogOpen)
                {
                    // Window is locked in tray or minimized: never pop the client's image (with Retake button) without PIN; show it after RestoreFromTray
                    bool okImg = res.Ok && !string.IsNullOrEmpty(res.SavedImagePath) && File.Exists(res.SavedImagePath);
                    if (okImg) { _pendingCaptureResult = res; _pendingCaptureUtc = DateTime.UtcNow; }
                    if (_tray != null)
                    {
                        _lastBalloonTargetTab = -1;
                        _tray.ShowBalloon(BuildVersion.AppTitle,
                            okImg ? (kind + " dari " + res.DisplayLabel + " siap. Buka aplikasi untuk melihat.")
                                  : (kind + " dari " + res.DisplayLabel + " tidak tersedia."),
                            !okImg);
                    }
                    return;
                }
                if (res.Ok && !string.IsNullOrEmpty(res.SavedImagePath) && File.Exists(res.SavedImagePath))
                {
                    string devId = res.DeviceId;
                    bool isCam = res.IsWebcam;
                    ImagePreviewDialog prev = new ImagePreviewDialog(
                        this,
                        string.Format("{0} · {1} [{2}]", kind, res.DisplayLabel, res.DeviceId),
                        res.SummaryText,
                        res.SavedImagePath,
                        isCam,
                        delegate { SendSingleClientCommandUi(devId, isCam ? "WEBCAM" : "SCREENSHOT", ""); });
                    prev.ShowDialog();
                }
                else
                {
                    string reason = !string.IsNullOrEmpty(res.SummaryText)
                        ? res.SummaryText
                        : (res.IsWebcam ? "Webcam tidak tersedia di PC Klien." : "Layar PC Klien gagal diambil.");
                    ModernDialog.ShowWarn(this, kind + " Tidak Tersedia", reason);
                }
            }));
        }

        private void OnDesktopFleetAlertReceived(DesktopFleetAlertEvent ev)
        {
            if (ev == null) return;
            Dispatcher.BeginInvoke(new Action(delegate
            {
                if (_isClosingOrDisposed) return;
                bool isCoordNow = _currentState != null && _currentState.FleetRole == "Coordinator";
                bool isLogAlert = string.Equals(ev.Kind, "USER_REPLY", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(ev.Kind, "POWER_CANCEL", StringComparison.OrdinalIgnoreCase);
                if (isCoordNow) RefreshFleetClientsFromLiveHub();
                _lastBalloonTargetTab = (!isCoordNow || isLogAlert) ? TabLogs : TabClients;
                _lastBalloonTargetDeviceId = ev.DeviceId ?? string.Empty;
                if (_tray != null)
                {
                    _tray.ShowBalloon(ev.Title, ev.Message, ev.IsWarning);
                }
                if (isLogAlert && IsVisible && _activeTabIndex == TabLogs && !_isBusy)
                {
                    RefreshDashboardDataAsync();
                }
                if (string.Equals(ev.Kind, "ENROLL", StringComparison.OrdinalIgnoreCase))
                {
                    ShowTransientNotice("PC Klien baru menunggu izin: " + ev.DisplayLabel, UiTheme.AmberFg, true);
                }
                else if (string.Equals(ev.Kind, "OTP_REQUEST", StringComparison.OrdinalIgnoreCase))
                {
                    ShowTransientNotice("Permintaan buka USB 15m dari " + ev.DisplayLabel, UiTheme.AmberFg, true);
                }
                else if (string.Equals(ev.Kind, "OFFLINE", StringComparison.OrdinalIgnoreCase))
                {
                    ShowTransientNotice((ev.Title ?? "PC Klien Offline") + ": " + ev.DisplayLabel, ev.IsWarning ? UiTheme.RedFg : UiTheme.AmberFg, true);
                }
                else if (string.Equals(ev.Kind, "RECOVERED", StringComparison.OrdinalIgnoreCase))
                {
                    ShowTransientNotice("PC Kembali Online: " + ev.DisplayLabel, UiTheme.GreenFg, true);
                }
                else if (string.Equals(ev.Kind, "USER_REPLY", StringComparison.OrdinalIgnoreCase))
                {
                    ShowTransientNotice("Balasan pesan baru dari " + ev.DisplayLabel, UiTheme.GreenFg, true);
                }
                else if (string.Equals(ev.Kind, "POWER_CANCEL", StringComparison.OrdinalIgnoreCase))
                {
                    ShowTransientNotice("Jadwal daya dibatalkan pengguna: " + ev.DisplayLabel, UiTheme.AmberFg, true);
                }
            }));
        }

    }
}
