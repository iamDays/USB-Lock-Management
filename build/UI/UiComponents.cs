// UI/UiComponents.cs - Neutral Graphite Native Design System, Icons & Dialogs
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Ellipse = System.Windows.Shapes.Ellipse;

namespace Daysproject.USBLock
{
    // ========================================================================
    // 1. VECTOR ICONS (24x24 COORDINATE SPACE)
    // ========================================================================

    internal static class UiIcons
    {
        public const string Shield      = "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z";
        public const string ShieldCheck = "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12l2 2 4-4";
        public const string Lock        = "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z M7 11V7a5 5 0 0 1 10 0v4";
        public const string Unlock      = "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z M7 11V7a5 5 0 0 1 9.9-1";
        public const string Sliders     = "M4 21v-7 M4 10V3 M12 21v-9 M12 8V3 M20 21v-5 M20 12V3 M1 14h6 M9 8h6 M17 16h6";
        public const string Cpu         = "M6 4h12a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z M9 9h6v6H9z M9 1v3 M15 1v3 M9 20v3 M15 20v3 M20 9h3 M20 14h3 M1 9h3 M1 14h3";
        public const string Activity    = "M22 12h-4l-3 9L9 3l-3 9H2";
        public const string FileText    = "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M16 13H8 M16 17H8 M10 9H8";
        public const string HardDrive   = "M22 12H2 M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z M6 16h.01 M10 16h.01";
        public const string Smartphone  = "M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z M12 18h.01";
        public const string Globe       = "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20z M2 12h20 M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z";
        public const string Wifi        = "M5 12.55a11 11 0 0 1 14.08 0 M1.42 9a16 16 0 0 1 21.16 0 M8.53 16.11a6 6 0 0 1 6.95 0 M12 20h.01";
        public const string Disc        = "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20z M12 9a3 3 0 1 0 0 6 3 3 0 1 0 0-6z";
        public const string UsbPort     = "M4 9h16v6H4z M7 12h3 M14 12h3";
        public const string Clock       = "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20z M12 6v6l4 2";
        public const string Refresh     = "M23 4v6h-6 M1 20v-6h6 M3.51 9a9 9 0 0 1 14.85-3.36L23 10 M1 14l4.64 4.36A9 9 0 0 0 20.49 15";
        public const string Key         = "M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4";
        public const string Search      = "M11 3a8 8 0 1 0 0 16 8 8 0 1 0 0-16z M21 21l-4.35-4.35";
        public const string Alert         = "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z M12 9v4 M12 17h.01";
        public const string Info          = "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20z M12 16v-4 M12 8h.01";
        public const string User          = "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2 M12 3a4 4 0 1 0 0 8 4 4 0 1 0 0-8z";
        public const string MessageCircle = "M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z";
        public const string Github        = "M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22";
        public const string Code          = "M16 18l6-6-6-6 M8 6l-6 6 6 6";
        public const string Terminal      = "M4 17l6-6-6-6 M12 19h8";
        public const string Camera        = "M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z M12 9a4 4 0 1 0 0 8 4 4 0 1 0 0-8z";
        public const string Monitor       = "M3 4h18a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z M8 21h8 M12 18v3";
        public const string Zap           = "M13 2L3 14h9l-1 8 10-12h-9l1-8z";
        public const string ExternalLink  = "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6 M15 3h6v6 M10 14L21 3";
        public const string ChevronDown   = "M6 9l6 6 6-6";
        public const string Power         = "M18.36 6.64a9 9 0 1 1-12.73 0 M12 2v10";

        public static UIElement Make(string pathData, double size, Brush strokeBrush, double thickness)
        {
            System.Windows.Shapes.Path p = new System.Windows.Shapes.Path();
            p.Data = Geometry.Parse(pathData);
            p.Stroke = strokeBrush;
            p.StrokeThickness = thickness;
            p.StrokeStartLineCap = PenLineCap.Round;
            p.StrokeEndLineCap = PenLineCap.Round;
            p.StrokeLineJoin = PenLineJoin.Round;

            Canvas c = new Canvas { Width = 24, Height = 24 };
            c.Children.Add(p);

            Viewbox vb = new Viewbox
            {
                Width = size,
                Height = size,
                Stretch = Stretch.Uniform,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center,
                Child = c
            };
            return vb;
        }

        public static Border MakeSubtleChip(string pathData, double boxSize, double iconSize, Brush iconBrush)
        {
            Border b = new Border
            {
                Width = boxSize,
                Height = boxSize,
                CornerRadius = new CornerRadius(7),
                Background = UiTheme.BgIconBox,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                VerticalAlignment = VerticalAlignment.Center,
                Child = Make(pathData, iconSize, iconBrush, 1.9)
            };
            return b;
        }
    }

    // ========================================================================
    // 2. NEUTRAL GRAPHITE THEME & GLOBAL CONTROL STYLES
    // ========================================================================

    internal static class UiTheme
    {
        // Layered Graphite Surfaces (Calm Monochrome Dark System)
        public static readonly SolidColorBrush BgSidebar    = BrushHex("#0E1014");
        public static readonly SolidColorBrush BgMain       = BrushHex("#12151A");
        public static readonly SolidColorBrush BgHeader     = BrushHex("#14171D");
        public static readonly SolidColorBrush BgCard       = BrushHex("#181C22");
        public static readonly SolidColorBrush BgCardHover  = BrushHex("#1E232B");
        public static readonly SolidColorBrush BgCardAlt    = BrushHex("#14171C");
        public static readonly SolidColorBrush BgIconBox    = BrushHex("#12151B");
        public static readonly SolidColorBrush BgSegment    = BrushHex("#101318");
        public static readonly SolidColorBrush BgNeutralOff = BrushHex("#20252F");
        public static readonly SolidColorBrush BgNeutralOn  = BrushHex("#2C3442");
        public static readonly SolidColorBrush BgInput      = BrushHex("#0F1217");

        // Borders & Calm Monochrome Button Tokens
        public static readonly SolidColorBrush BorderSubtle = BrushHex("#21262F");
        public static readonly SolidColorBrush BorderCard   = BrushHex("#2B313D");
        public static readonly SolidColorBrush BorderStrong = BrushHex("#465063");

        public static readonly SolidColorBrush PrimaryBg    = BrushHex("#E4E6EB");
        public static readonly SolidColorBrush PrimaryFg    = BrushHex("#101217");
        public static readonly SolidColorBrush PrimaryBd    = BrushHex("#D2D6DF");

        public static readonly SolidColorBrush BtnSecBg     = BrushHex("#1E232C");
        public static readonly SolidColorBrush BtnSecFg     = BrushHex("#D6DAE3");
        public static readonly SolidColorBrush BtnSecBd     = BrushHex("#2E3543");

        public static readonly SolidColorBrush BtnDangerBg  = BrushHex("#1C191C");
        public static readonly SolidColorBrush BtnDangerFg  = BrushHex("#D9959A");
        public static readonly SolidColorBrush BtnDangerBd  = BrushHex("#3F2A2E");

        // Desaturated Slate Accent (low glare, zero neon)
        public static readonly SolidColorBrush Accent       = BrushHex("#334155");
        public static readonly SolidColorBrush AccentBorder = BrushHex("#475569");
        public static readonly SolidColorBrush AccentSoftBg = BrushHex("#1C232F");
        public static readonly SolidColorBrush AccentText   = BrushHex("#B9C4D4");

        // Typography
        public static readonly SolidColorBrush TextWhite    = BrushHex("#F2F3F5");
        public static readonly SolidColorBrush TextBody     = BrushHex("#D2D6DF");
        public static readonly SolidColorBrush TextMuted    = BrushHex("#8E96A4");
        public static readonly SolidColorBrush TextDim      = BrushHex("#677080");

        // Desaturated Semantic States (soft sage, muted rose, warm sand)
        public static readonly SolidColorBrush GreenBg      = BrushHex("#14211B");
        public static readonly SolidColorBrush GreenBd      = BrushHex("#243E31");
        public static readonly SolidColorBrush GreenFg      = BrushHex("#87C3A4");

        public static readonly SolidColorBrush RedBg        = BrushHex("#231618");
        public static readonly SolidColorBrush RedBd        = BrushHex("#46282C");
        public static readonly SolidColorBrush RedFg        = BrushHex("#DA9A9F");

        public static readonly SolidColorBrush AmberBg      = BrushHex("#221C13");
        public static readonly SolidColorBrush AmberBd      = BrushHex("#473A23");
        public static readonly SolidColorBrush AmberFg      = BrushHex("#DCC086");

        public static readonly FontFamily AppFont  = new FontFamily("Segoe UI");
        public static readonly FontFamily MonoFont = new FontFamily("Consolas");

        private static ControlTemplate _roundedBtnTemplate;
        private static ControlTemplate _segmentBtnTemplate;
        private static ResourceDictionary _globalResources;

        public static SolidColorBrush BrushHex(string hex)
        {
            Color c = (Color)ColorConverter.ConvertFromString(hex);
            SolidColorBrush b = new SolidColorBrush(c);
            b.Freeze();
            return b;
        }

        public static void AttachWindowChrome(Window w)
        {
            if (w == null) return;
            w.Resources.MergedDictionaries.Add(GetGlobalResources());
            w.UseLayoutRounding = true;
            w.SnapsToDevicePixels = true;
            TextOptions.SetTextFormattingMode(w, TextFormattingMode.Display);
            TextOptions.SetTextRenderingMode(w, TextRenderingMode.ClearType);
            w.SourceInitialized += delegate
            {
                HwndSource src = PresentationSource.FromVisual(w) as HwndSource;
                if (src != null) NativeWin32.ApplyDarkWindowFrame(src.Handle);
            };
        }

        public static ResourceDictionary GetGlobalResources()
        {
            if (_globalResources == null)
            {
                const string xaml =
                    "<ResourceDictionary xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' " +
                    "                    xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>" +

                    "  <Style x:Key='ModernThumb' TargetType='Thumb'>" +
                    "    <Setter Property='SnapsToDevicePixels' Value='True'/>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='IsTabStop' Value='False'/>" +
                    "    <Setter Property='Focusable' Value='False'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='Thumb'>" +
                    "          <Border x:Name='Tb' Background='#2D3340' CornerRadius='3'/>" +
                    "          <ControlTemplate.Triggers>" +
                    "            <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Tb' Property='Background' Value='#434C5E'/></Trigger>" +
                    "            <Trigger Property='IsDragging' Value='True'><Setter TargetName='Tb' Property='Background' Value='#566175'/></Trigger>" +
                    "          </ControlTemplate.Triggers>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style x:Key='InvisiblePageBtn' TargetType='RepeatButton'>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='IsTabStop' Value='False'/>" +
                    "    <Setter Property='Focusable' Value='False'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value><ControlTemplate TargetType='RepeatButton'><Border Background='Transparent'/></ControlTemplate></Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='ScrollBar'>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='SnapsToDevicePixels' Value='True'/>" +
                    "    <Style.Triggers>" +
                    "      <Trigger Property='Orientation' Value='Vertical'>" +
                    "        <Setter Property='Width' Value='7'/>" +
                    "        <Setter Property='Height' Value='Auto'/>" +
                    "        <Setter Property='Margin' Value='2,2,2,2'/>" +
                    "        <Setter Property='Template'>" +
                    "          <Setter.Value>" +
                    "            <ControlTemplate TargetType='ScrollBar'>" +
                    "              <Grid Background='Transparent'>" +
                    "                <Track x:Name='PART_Track' IsDirectionReversed='True'>" +
                    "                  <Track.DecreaseRepeatButton><RepeatButton Style='{StaticResource InvisiblePageBtn}' Command='ScrollBar.PageUpCommand'/></Track.DecreaseRepeatButton>" +
                    "                  <Track.Thumb><Thumb Style='{StaticResource ModernThumb}'/></Track.Thumb>" +
                    "                  <Track.IncreaseRepeatButton><RepeatButton Style='{StaticResource InvisiblePageBtn}' Command='ScrollBar.PageDownCommand'/></Track.IncreaseRepeatButton>" +
                    "                </Track>" +
                    "              </Grid>" +
                    "            </ControlTemplate>" +
                    "          </Setter.Value>" +
                    "        </Setter>" +
                    "      </Trigger>" +
                    "      <Trigger Property='Orientation' Value='Horizontal'>" +
                    "        <Setter Property='Height' Value='7'/>" +
                    "        <Setter Property='Width' Value='Auto'/>" +
                    "        <Setter Property='Margin' Value='2,2,2,2'/>" +
                    "        <Setter Property='Template'>" +
                    "          <Setter.Value>" +
                    "            <ControlTemplate TargetType='ScrollBar'>" +
                    "              <Grid Background='Transparent'>" +
                    "                <Track x:Name='PART_Track' IsDirectionReversed='False'>" +
                    "                  <Track.DecreaseRepeatButton><RepeatButton Style='{StaticResource InvisiblePageBtn}' Command='ScrollBar.PageLeftCommand'/></Track.DecreaseRepeatButton>" +
                    "                  <Track.Thumb><Thumb Style='{StaticResource ModernThumb}'/></Track.Thumb>" +
                    "                  <Track.IncreaseRepeatButton><RepeatButton Style='{StaticResource InvisiblePageBtn}' Command='ScrollBar.PageRightCommand'/></Track.IncreaseRepeatButton>" +
                    "                </Track>" +
                    "              </Grid>" +
                    "            </ControlTemplate>" +
                    "          </Setter.Value>" +
                    "        </Setter>" +
                    "      </Trigger>" +
                    "    </Style.Triggers>" +
                    "  </Style>" +

                    "  <Style TargetType='TextBox'>" +
                    "    <Setter Property='SnapsToDevicePixels' Value='True'/>" +
                    "    <Setter Property='SelectionBrush' Value='#3B4A66'/>" +
                    "    <Setter Property='VerticalContentAlignment' Value='Center'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='TextBox'>" +
                    "          <Border x:Name='Bd' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='{TemplateBinding BorderThickness}' Padding='{TemplateBinding Padding}' CornerRadius='6'>" +
                    "            <ScrollViewer x:Name='PART_ContentHost' Margin='0' VerticalAlignment='{TemplateBinding VerticalContentAlignment}'/>" +
                    "          </Border>" +
                    "          <ControlTemplate.Triggers>" +
                    "            <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Bd' Property='BorderBrush' Value='#3A4252'/></Trigger>" +
                    "            <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='Bd' Property='BorderBrush' Value='#546178'/></Trigger>" +
                    "            <Trigger Property='IsEnabled' Value='False'><Setter TargetName='Bd' Property='Opacity' Value='0.45'/></Trigger>" +
                    "          </ControlTemplate.Triggers>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='PasswordBox'>" +
                    "    <Setter Property='SnapsToDevicePixels' Value='True'/>" +
                    "    <Setter Property='SelectionBrush' Value='#3B4A66'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='PasswordBox'>" +
                    "          <Border x:Name='Bd' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='{TemplateBinding BorderThickness}' Padding='{TemplateBinding Padding}' CornerRadius='6'>" +
                    "            <ScrollViewer x:Name='PART_ContentHost' Margin='0' VerticalAlignment='Center'/>" +
                    "          </Border>" +
                    "          <ControlTemplate.Triggers>" +
                    "            <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Bd' Property='BorderBrush' Value='#3A4252'/></Trigger>" +
                    "            <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='Bd' Property='BorderBrush' Value='#546178'/></Trigger>" +
                    "            <Trigger Property='IsEnabled' Value='False'><Setter TargetName='Bd' Property='Opacity' Value='0.45'/></Trigger>" +
                    "          </ControlTemplate.Triggers>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='ListBox'>" +
                    "    <Setter Property='SnapsToDevicePixels' Value='True'/>" +
                    "    <Setter Property='ScrollViewer.HorizontalScrollBarVisibility' Value='Disabled'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='ListBox'>" +
                    "          <Border Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='{TemplateBinding BorderThickness}' CornerRadius='6'>" +
                    "            <ScrollViewer Focusable='False' Padding='{TemplateBinding Padding}'>" +
                    "              <ItemsPresenter SnapsToDevicePixels='{TemplateBinding SnapsToDevicePixels}'/>" +
                    "            </ScrollViewer>" +
                    "          </Border>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='ListBoxItem'>" +
                    "    <Setter Property='SnapsToDevicePixels' Value='True'/>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='HorizontalContentAlignment' Value='Stretch'/>" +
                    "    <Setter Property='Padding' Value='10,6.5'/>" +
                    "    <Setter Property='Margin' Value='0,0,0,2'/>" +
                    "    <Setter Property='Cursor' Value='Hand'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='ListBoxItem'>" +
                    "          <Border x:Name='ItemBd' Background='Transparent' BorderBrush='Transparent' BorderThickness='1' CornerRadius='5' Padding='{TemplateBinding Padding}'>" +
                    "            <ContentPresenter HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}' VerticalAlignment='Center'/>" +
                    "          </Border>" +
                    "          <ControlTemplate.Triggers>" +
                    "            <Trigger Property='IsMouseOver' Value='True'>" +
                    "              <Setter TargetName='ItemBd' Property='Background' Value='#181C24'/>" +
                    "            </Trigger>" +
                    "            <Trigger Property='IsSelected' Value='True'>" +
                    "              <Setter TargetName='ItemBd' Property='Background' Value='#202632'/>" +
                    "              <Setter TargetName='ItemBd' Property='BorderBrush' Value='#3A4456'/>" +
                    "            </Trigger>" +
                    "          </ControlTemplate.Triggers>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='ContextMenu'>" +
                    "    <Setter Property='SnapsToDevicePixels' Value='True'/>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='HasDropShadow' Value='True'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='ContextMenu'>" +
                    "          <Border Background='#171A21' BorderBrush='#2D3442' BorderThickness='1' CornerRadius='8' Padding='4' MinWidth='176'>" +
                    "            <StackPanel IsItemsHost='True' KeyboardNavigation.DirectionalNavigation='Cycle'/>" +
                    "          </Border>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='MenuItem'>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='Foreground' Value='#F4F4F5'/>" +
                    "    <Setter Property='FontSize' Value='12'/>" +
                    "    <Setter Property='Cursor' Value='Hand'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='MenuItem'>" +
                    "          <Grid>" +
                    "            <Border x:Name='MiBd' Background='Transparent' CornerRadius='5' Padding='10,6' Margin='0,0.5'>" +
                    "              <DockPanel>" +
                    "                <Path x:Name='SubArrow' DockPanel.Dock='Right' Data='M0,0 L3.5,3.5 L0,7' Stroke='#7E8798' StrokeThickness='1.4' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' VerticalAlignment='Center' Margin='14,0,0,0' Visibility='Collapsed'/>" +
                    "                <ContentPresenter ContentSource='Header' RecognizesAccessKey='True' VerticalAlignment='Center'/>" +
                    "              </DockPanel>" +
                    "            </Border>" +
                    "            <Popup x:Name='PART_Popup' Placement='Right' HorizontalOffset='2' VerticalOffset='-4' IsOpen='{TemplateBinding IsSubmenuOpen}' AllowsTransparency='True' Focusable='False' PopupAnimation='Fade'>" +
                    "              <Border Background='#171A21' BorderBrush='#2D3442' BorderThickness='1' CornerRadius='8' Padding='4' MinWidth='176'>" +
                    "                <StackPanel IsItemsHost='True' KeyboardNavigation.DirectionalNavigation='Cycle'/>" +
                    "              </Border>" +
                    "            </Popup>" +
                    "          </Grid>" +
                    "          <ControlTemplate.Triggers>" +
                    "            <Trigger Property='HasItems' Value='True'>" +
                    "              <Setter TargetName='SubArrow' Property='Visibility' Value='Visible'/>" +
                    "            </Trigger>" +
                    "            <Trigger Property='IsSubmenuOpen' Value='True'>" +
                    "              <Setter TargetName='MiBd' Property='Background' Value='#232833'/>" +
                    "              <Setter TargetName='SubArrow' Property='Stroke' Value='#CBD5E1'/>" +
                    "            </Trigger>" +
                    "            <MultiTrigger>" +
                    "              <MultiTrigger.Conditions>" +
                    "                <Condition Property='IsHighlighted' Value='True'/>" +
                    "                <Condition Property='IsEnabled' Value='True'/>" +
                    "              </MultiTrigger.Conditions>" +
                    "              <Setter TargetName='MiBd' Property='Background' Value='#232833'/>" +
                    "            </MultiTrigger>" +
                    "            <Trigger Property='IsEnabled' Value='False'>" +
                    "              <Setter TargetName='MiBd' Property='Opacity' Value='0.44'/>" +
                    "              <Setter Property='Cursor' Value='Arrow'/>" +
                    "            </Trigger>" +
                    "          </ControlTemplate.Triggers>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style x:Key='{x:Static MenuItem.SeparatorStyleKey}' TargetType='Separator'>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value><ControlTemplate TargetType='Separator'><Border Height='1' Background='#272D38' Margin='6,3'/></ControlTemplate></Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='Separator'>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value><ControlTemplate TargetType='Separator'><Border Height='1' Background='#272D38' Margin='6,3'/></ControlTemplate></Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "  <Style TargetType='ToolTip'>" +
                    "    <Setter Property='OverridesDefaultStyle' Value='True'/>" +
                    "    <Setter Property='Foreground' Value='#F4F4F5'/>" +
                    "    <Setter Property='FontSize' Value='11.5'/>" +
                    "    <Setter Property='Template'>" +
                    "      <Setter.Value>" +
                    "        <ControlTemplate TargetType='ToolTip'>" +
                    "          <Border Background='#1C2028' BorderBrush='#323947' BorderThickness='1' CornerRadius='5' Padding='9,5'>" +
                    "            <ContentPresenter/>" +
                    "          </Border>" +
                    "        </ControlTemplate>" +
                    "      </Setter.Value>" +
                    "    </Setter>" +
                    "  </Style>" +

                    "</ResourceDictionary>";

                _globalResources = (ResourceDictionary)XamlReader.Parse(xaml);
            }
            return _globalResources;
        }

        private static ImageSource _cachedExeIcon;

        public static ImageSource LoadExeIcon()
        {
            if (_cachedExeIcon != null) return _cachedExeIcon;
            try
            {
                string exePath = Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                {
                    using (System.Drawing.Icon ico = System.Drawing.Icon.ExtractAssociatedIcon(exePath))
                    {
                        if (ico != null)
                        {
                            BitmapSource src = Imaging.CreateBitmapSourceFromHIcon(
                                ico.Handle,
                                Int32Rect.Empty,
                                BitmapSizeOptions.FromEmptyOptions()
                            );
                            if (src.CanFreeze) src.Freeze();
                            _cachedExeIcon = src;
                            return _cachedExeIcon;
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        public static ControlTemplate GetRoundedButtonTemplate()
        {
            if (_roundedBtnTemplate == null)
            {
                const string xaml =
                    "<ControlTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' " +
                    "                 xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='Button'>" +
                    "  <Border x:Name='Bd' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' " +
                    "          BorderThickness='{TemplateBinding BorderThickness}' CornerRadius='6' Padding='{TemplateBinding Padding}'>" +
                    "    <ContentPresenter HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}' VerticalAlignment='Center' RecognizesAccessKey='True'/>" +
                    "  </Border>" +
                    "  <ControlTemplate.Triggers>" +
                    "    <Trigger Property='IsMouseOver' Value='True'>" +
                    "      <Setter TargetName='Bd' Property='Opacity' Value='0.88'/>" +
                    "    </Trigger>" +
                    "    <Trigger Property='IsPressed' Value='True'>" +
                    "      <Setter TargetName='Bd' Property='Opacity' Value='0.74'/>" +
                    "    </Trigger>" +
                    "    <Trigger Property='IsEnabled' Value='False'>" +
                    "      <Setter TargetName='Bd' Property='Opacity' Value='0.36'/>" +
                    "    </Trigger>" +
                    "  </ControlTemplate.Triggers>" +
                    "</ControlTemplate>";
                _roundedBtnTemplate = (ControlTemplate)XamlReader.Parse(xaml);
            }
            return _roundedBtnTemplate;
        }

        public static ControlTemplate GetSegmentButtonTemplate()
        {
            if (_segmentBtnTemplate == null)
            {
                const string xaml =
                    "<ControlTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' " +
                    "                 xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='Button'>" +
                    "  <Border x:Name='Bd' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}' " +
                    "          BorderThickness='{TemplateBinding BorderThickness}' CornerRadius='4.5' Padding='{TemplateBinding Padding}'>" +
                    "    <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>" +
                    "  </Border>" +
                    "  <ControlTemplate.Triggers>" +
                    "    <Trigger Property='IsMouseOver' Value='True'>" +
                    "      <Setter TargetName='Bd' Property='Opacity' Value='0.90'/>" +
                    "    </Trigger>" +
                    "    <Trigger Property='IsPressed' Value='True'>" +
                    "      <Setter TargetName='Bd' Property='Opacity' Value='0.75'/>" +
                    "    </Trigger>" +
                    "    <Trigger Property='IsEnabled' Value='False'>" +
                    "      <Setter TargetName='Bd' Property='Opacity' Value='0.45'/>" +
                    "    </Trigger>" +
                    "  </ControlTemplate.Triggers>" +
                    "</ControlTemplate>";
                _segmentBtnTemplate = (ControlTemplate)XamlReader.Parse(xaml);
            }
            return _segmentBtnTemplate;
        }

        public static Button MakeButton(string text, Brush bg, Brush fg, Brush border, Thickness pad)
        {
            Button b = new Button();
            b.Content = text;
            b.FontFamily = AppFont;
            b.FontSize = 12.5;
            b.FontWeight = FontWeights.SemiBold;
            b.Background = bg;
            b.Foreground = fg;
            b.BorderBrush = border;
            b.BorderThickness = new Thickness(1);
            b.Padding = pad;
            b.Cursor = Cursors.Hand;
            b.HorizontalContentAlignment = HorizontalAlignment.Center;
            b.Template = GetRoundedButtonTemplate();
            return b;
        }

        public static Button MakePrimaryButton(string text, Thickness pad)
        {
            return MakeButton(text, PrimaryBg, PrimaryFg, PrimaryBd, pad);
        }

        public static Button MakeSecondaryButton(string text, Thickness pad)
        {
            return MakeButton(text, BtnSecBg, BtnSecFg, BtnSecBd, pad);
        }

        public static Button MakeDangerButton(string text, Thickness pad)
        {
            return MakeButton(text, BtnDangerBg, BtnDangerFg, BtnDangerBd, pad);
        }

        public static Button MakeIconButton(string iconData, string text, bool withChevron, Brush bg, Brush fg, Brush border, Thickness pad)
        {
            // V17-M10: Use 3-column Grid (Auto, *, Auto) so long labels trim with CharacterEllipsis without clipping the icon or chevron
            Grid g = new Grid();
            g.VerticalAlignment = VerticalAlignment.Center;
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            if (withChevron) g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            UIElement ico = UiIcons.Make(iconData, 13.5, fg, 2.0);
            Grid.SetColumn(ico, 0);
            g.Children.Add(ico);

            TextBlock tb = new TextBlock();
            tb.Text = text;
            tb.Margin = new Thickness(6.5, 0, withChevron ? 5 : 0, 0);
            tb.VerticalAlignment = VerticalAlignment.Center;
            tb.TextTrimming = TextTrimming.CharacterEllipsis;
            Grid.SetColumn(tb, 1);
            g.Children.Add(tb);

            if (withChevron)
            {
                UIElement chev = UiIcons.Make(UiIcons.ChevronDown, 11.5, fg, 2.0);
                chev.Opacity = 0.78;
                Grid.SetColumn(chev, 2);
                g.Children.Add(chev);
            }

            Button b = MakeButton(null, bg, fg, border, pad);
            b.Content = g;
            return b;
        }

        public static Button MakeSegmentBtn(string text, double minWidth)
        {
            Button b = new Button();
            b.Content = text;
            b.MinWidth = minWidth;
            b.FontFamily = AppFont;
            b.FontSize = 12;
            b.FontWeight = FontWeights.SemiBold;
            b.Background = Brushes.Transparent;
            b.Foreground = TextMuted;
            b.BorderBrush = Brushes.Transparent;
            b.BorderThickness = new Thickness(1);
            b.Padding = new Thickness(10, 4.5, 10, 4.5);
            b.Cursor = Cursors.Hand;
            b.Template = GetSegmentButtonTemplate();
            return b;
        }

        public static Border WrapSegmentedGroup(params Button[] btns)
        {
            StackPanel sp = new StackPanel();
            sp.Orientation = Orientation.Horizontal;
            for (int i = 0; i < btns.Length; i++)
            {
                if (i > 0) btns[i].Margin = new Thickness(2, 0, 0, 0);
                sp.Children.Add(btns[i]);
            }

            Border wrap = new Border();
            wrap.Background = BgSegment;
            wrap.BorderBrush = BorderCard;
            wrap.BorderThickness = new Thickness(1);
            wrap.CornerRadius = new CornerRadius(6);
            wrap.Padding = new Thickness(2.5);
            wrap.VerticalAlignment = VerticalAlignment.Center;
            wrap.Child = sp;
            return wrap;
        }

        public static TextBox MakeStyledTextBox()
        {
            TextBox tb = new TextBox();
            tb.Background = BgInput;
            tb.Foreground = TextWhite;
            tb.CaretBrush = TextWhite;
            tb.BorderBrush = BorderCard;
            tb.BorderThickness = new Thickness(1);
            tb.Padding = new Thickness(10, 6.5, 10, 6.5);
            tb.FontSize = 12.5;
            return tb;
        }

        public static PasswordBox MakeStyledPasswordBox()
        {
            PasswordBox pb = new PasswordBox();
            pb.Background = BgInput;
            pb.Foreground = TextWhite;
            pb.CaretBrush = TextWhite;
            pb.BorderBrush = BorderCard;
            pb.BorderThickness = new Thickness(1);
            pb.Padding = new Thickness(10, 6.5, 10, 6.5);
            pb.FontSize = 13;
            return pb;
        }

        public static Border MakeCard(Thickness margin, Thickness padding)
        {
            Border b = new Border();
            b.Background = BgCard;
            b.BorderBrush = BorderCard;
            b.BorderThickness = new Thickness(1);
            b.CornerRadius = new CornerRadius(8);
            b.Margin = margin;
            b.Padding = padding;
            return b;
        }

        public static Border MakeInsetGroup(UIElement[] rows, Thickness margin)
        {
            StackPanel sp = new StackPanel();
            for (int i = 0; i < rows.Length; i++)
            {
                if (i > 0)
                {
                    sp.Children.Add(new Border
                    {
                        Height = 1,
                        Background = BorderSubtle,
                        Margin = new Thickness(14, 0, 14, 0)
                    });
                }
                sp.Children.Add(rows[i]);
            }

            Border b = new Border
            {
                Background = BgCard,
                BorderBrush = BorderCard,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Margin = margin,
                Child = sp
            };
            return b;
        }

        public static Border MakeStatusBadge(out Ellipse dotOut, out TextBlock labelOut)
        {
            Ellipse dot = new Ellipse
            {
                Width = 6,
                Height = 6,
                Margin = new Thickness(0, 0, 6, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            dotOut = dot;

            TextBlock tb = new TextBlock
            {
                FontFamily = AppFont,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            labelOut = tb;

            StackPanel sp = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
            sp.Children.Add(dot);
            sp.Children.Add(tb);

            Border b = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 4, 10, 4),
                VerticalAlignment = VerticalAlignment.Center,
                Child = sp
            };
            return b;
        }
    }

    // ========================================================================
    // 3. FRAMELESS SINGLE-SURFACE DARK DIALOGS
    // ========================================================================

    internal sealed class ModernDialog : Window
    {
        public bool Confirmed { get; private set; }

        internal ModernDialog(Window owner, string title, string message, string kind, bool yesNo)
        {
            if (owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized)
            {
                Owner = owner;
                WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
                Topmost = true;
            }

            bool isLong = (message != null && message.Length > 200);
            Title = BuildVersion.AppTitle;
            Width = isLong ? 510 : 410;
            SizeToContent = SizeToContent.Height;
            // V18-L4 / V19-L2: Cap ModernDialog height against WorkArea without jumping upward on small displays
            double waH = SystemParameters.WorkArea.Height > 220 ? SystemParameters.WorkArea.Height - 60 : 480;
            MaxHeight = Math.Max(260, waH);
            ResizeMode = ResizeMode.NoResize;
            Background = UiTheme.BgHeader;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            Brush icoFg = UiTheme.AccentText;
            string icoPath = UiIcons.Info;
            if (kind == "Error") { icoFg = UiTheme.RedFg; icoPath = UiIcons.Alert; }
            else if (kind == "Warn") { icoFg = UiTheme.AmberFg; icoPath = UiIcons.Alert; }
            else if (kind == "Success") { icoFg = UiTheme.GreenFg; icoPath = UiIcons.ShieldCheck; }

            Grid outer = new Grid();
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            Border body = new Border { Padding = new Thickness(24, 20, 24, 18) };
            Grid bodyGrid = new Grid();
            bodyGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            bodyGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // V18-L4: 2-column Grid header so long titles wrap cleanly instead of clipping horizontally
            Grid hdrRow = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            hdrRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            UIElement ico = UiIcons.Make(icoPath, 17.5, icoFg, 2.0);
            Border icoSlot = new Border { Margin = new Thickness(0, 2, 10, 0), VerticalAlignment = VerticalAlignment.Top, Child = ico };
            Grid.SetColumn(icoSlot, 0);
            hdrRow.Children.Add(icoSlot);

            TextBlock hdrTxt = new TextBlock
            {
                Text = title,
                Foreground = UiTheme.TextWhite,
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.Wrap
            };
            Grid.SetColumn(hdrTxt, 1);
            hdrRow.Children.Add(hdrTxt);
            Grid.SetRow(hdrRow, 0);
            bodyGrid.Children.Add(hdrRow);

            ScrollViewer msgScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = new TextBlock
                {
                    Text = message,
                    Foreground = UiTheme.TextBody,
                    FontSize = 12.5,
                    LineHeight = 19,
                    TextWrapping = TextWrapping.Wrap
                }
            };
            Grid.SetRow(msgScroll, 1);
            bodyGrid.Children.Add(msgScroll);
            body.Child = bodyGrid;
            Grid.SetRow(body, 0);
            outer.Children.Add(body);

            Border footer = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(24, 12, 24, 12)
            };
            StackPanel btnRow = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right
            };

            if (yesNo)
            {
                Button btnNo = UiTheme.MakeSecondaryButton("Batal", new Thickness(0));
                btnNo.Width = 88;
                btnNo.Height = 32;
                btnNo.Margin = new Thickness(0, 0, 8, 0);
                btnNo.Click += delegate { Confirmed = false; Close(); };
                btnRow.Children.Add(btnNo);

                Button btnYes = UiTheme.MakePrimaryButton("Ya", new Thickness(0));
                btnYes.Width = 88;
                btnYes.Height = 32;
                btnYes.Click += delegate { Confirmed = true; Close(); };
                btnRow.Children.Add(btnYes);
            }
            else
            {
                Button btnOk = UiTheme.MakePrimaryButton(isLong ? "Tutup" : "Oke", new Thickness(0));
                btnOk.Width = 92;
                btnOk.Height = 32;
                btnOk.Click += delegate { Confirmed = true; Close(); };
                btnRow.Children.Add(btnOk);
            }

            footer.Child = btnRow;
            Grid.SetRow(footer, 1);
            outer.Children.Add(footer);
            Content = outer;

            KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape) { Confirmed = false; Close(); }
                else if (ke.Key == Key.Enter && !yesNo) { Confirmed = true; Close(); }
            };
        }

        public static void ShowInfo(Window owner, string title, string message)
        {
            new ModernDialog(owner, title, message, "Info", false).ShowDialog();
        }

        public static void ShowSuccess(Window owner, string title, string message)
        {
            new ModernDialog(owner, title, message, "Success", false).ShowDialog();
        }

        public static void ShowWarn(Window owner, string title, string message)
        {
            new ModernDialog(owner, title, message, "Warn", false).ShowDialog();
        }

        public static void ShowError(Window owner, string title, string message)
        {
            new ModernDialog(owner, title, message, "Error", false).ShowDialog();
        }

        public static bool Confirm(Window owner, string title, string message)
        {
            ModernDialog d = new ModernDialog(owner, title, message, "Warn", true);
            d.ShowDialog();
            return d.Confirmed;
        }
    }

    internal sealed class RecoveryCodeDialog : Window
    {
        public RecoveryCodeDialog(Window owner, string recoveryCode)
        {
            if (owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized)
            {
                Owner = owner;
                WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
            }

            Title = BuildVersion.AppTitle;
            Width = 430;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            Background = UiTheme.BgHeader;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            StackPanel outer = new StackPanel();

            Border body = new Border { Padding = new Thickness(24, 20, 24, 18) };
            StackPanel stack = new StackPanel();

            StackPanel hdr = new StackPanel { Orientation = Orientation.Horizontal };
            Border icoSlot = new Border
            {
                Margin = new Thickness(0, 1, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = UiIcons.Make(UiIcons.Key, 17.5, UiTheme.AccentText, 2.0)
            };
            hdr.Children.Add(icoSlot);
            hdr.Children.Add(new TextBlock
            {
                Text = "Simpan Kode Pemulihan",
                Foreground = UiTheme.TextWhite,
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            stack.Children.Add(hdr);

            stack.Children.Add(new TextBlock
            {
                Text = "Simpan kode ini di tempat aman. Hanya tampil sekali untuk reset PIN jika lupa.",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                LineHeight = 18,
                Margin = new Thickness(0, 8, 0, 14),
                TextWrapping = TextWrapping.Wrap
            });

            TextBox codeBox = UiTheme.MakeStyledTextBox();
            codeBox.Text = recoveryCode;
            codeBox.IsReadOnly = true;
            codeBox.Height = 44;
            codeBox.FontFamily = UiTheme.MonoFont;
            codeBox.FontSize = 18.5;
            codeBox.FontWeight = FontWeights.Bold;
            codeBox.Foreground = UiTheme.TextWhite;
            codeBox.Background = UiTheme.BgSidebar;
            codeBox.BorderBrush = UiTheme.BorderSubtle;
            codeBox.TextAlignment = TextAlignment.Center;
            codeBox.VerticalContentAlignment = VerticalAlignment.Center;
            codeBox.Padding = new Thickness(12, 0, 12, 0);
            stack.Children.Add(codeBox);

            body.Child = stack;
            outer.Children.Add(body);

            Border footer = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(24, 12, 24, 12)
            };
            DockPanel footDock = new DockPanel();

            TextBlock copiedInfo = new TextBlock
            {
                Text = string.Empty,
                Foreground = UiTheme.GreenFg,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center
            };

            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(btnRow, Dock.Right);

            Button btnCopy = UiTheme.MakeSecondaryButton("Salin Kode", new Thickness(0));
            btnCopy.Width = 98;
            btnCopy.Height = 32;
            btnCopy.Margin = new Thickness(0, 0, 8, 0);
            btnCopy.Click += delegate
            {
                try
                {
                    Clipboard.SetText(recoveryCode);
                    copiedInfo.Text = "Disalin ke Clipboard";
                }
                catch { }
            };
            btnRow.Children.Add(btnCopy);

            Button btnDone = UiTheme.MakePrimaryButton("Selesai", new Thickness(0));
            btnDone.Width = 92;
            btnDone.Height = 32;
            btnDone.Click += delegate { Close(); };
            btnRow.Children.Add(btnDone);

            footDock.Children.Add(btnRow);
            footDock.Children.Add(copiedInfo);
            footer.Child = footDock;
            outer.Children.Add(footer);

            Content = outer;
            KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape || ke.Key == Key.Enter) Close();
            };
        }
    }

    internal sealed class PinLoginWindow : Window
    {
        private readonly UsbEngine _engine;
        private readonly bool _isTrayPrompt;
        private readonly PasswordBox _pwdBox;
        private readonly TextBox _recBox;
        private readonly TextBlock _subText;
        private readonly TextBlock _capsText;
        private readonly TextBlock _errText;
        private readonly Button _btnCancel;
        private readonly Button _btnSubmit;
        private readonly TextBlock _lnkToggleRecovery;
        private readonly TextBlock _lnkEmergencyOtp;
        private readonly DispatcherTimer _lockoutTimer;
        private bool _recoveryMode;
        private bool _wasLockedOut;
        private int _syncLockoutBusy;
        private int _uiStateGen;
        private bool _submitting;
        private volatile bool _windowClosed;
        private volatile bool _abortedBySecurityHide;

        public bool Authenticated { get; private set; }
        public bool UnlockedUsbOnlyViaOtp { get; private set; }
        internal bool IsAbortedBySecurityHideForTest { get { return _abortedBySecurityHide; } }

        // V18-H6: Called by MainWindow.TryApplySecurityHide() so an open PIN dialog is cleanly closed instead of silently poisoned
        public void CancelForSecurityHide()
        {
            _abortedBySecurityHide = true;
            Interlocked.Increment(ref _uiStateGen);
            Authenticated = false;
            UnlockedUsbOnlyViaOtp = false;
            try { if (_lockoutTimer != null) _lockoutTimer.Stop(); } catch { }
            if (!_submitting && !_windowClosed)
            {
                try { Close(); } catch { }
            }
        }

        public PinLoginWindow(UsbEngine engine, bool isTrayPrompt)
            : this(engine, isTrayPrompt, true)
        {
        }

        public PinLoginWindow(UsbEngine engine, bool isTrayPrompt, bool allowEmergencyOtp)
        {
            _engine = engine;
            _isTrayPrompt = isTrayPrompt;
            Title = BuildVersion.AppTitle;
            // V17-M11: Ensure Agent Recovery Mode footer ("Kembali ke PIN" + "PIN Sementara" + "Keluar" + "Masuk Darurat") fits cleanly without clipping
            Width = 484;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Topmost = isTrayPrompt;
            Background = UiTheme.BgHeader;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            StackPanel outer = new StackPanel();

            Border body = new Border { Padding = new Thickness(24, 20, 24, 18) };
            StackPanel stack = new StackPanel();

            StackPanel hdr = new StackPanel { Orientation = Orientation.Horizontal };
            Border icoSlot = new Border
            {
                Margin = new Thickness(0, 1, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = UiIcons.Make(UiIcons.Lock, 17.5, UiTheme.AccentText, 2.0)
            };
            hdr.Children.Add(icoSlot);
            hdr.Children.Add(new TextBlock
            {
                Text = "Masukkan PIN",
                Foreground = UiTheme.TextWhite,
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            stack.Children.Add(hdr);

            _subText = new TextBlock
            {
                Text = "Masukkan PIN untuk membuka pengaturan aplikasi.",
                Foreground = UiTheme.TextMuted,
                FontSize = 12.5,
                Margin = new Thickness(0, 7, 0, 12),
                TextWrapping = TextWrapping.Wrap
            };
            stack.Children.Add(_subText);

            _pwdBox = UiTheme.MakeStyledPasswordBox();
            _pwdBox.Height = 38;
            _pwdBox.FontSize = 14.5;
            _pwdBox.Padding = new Thickness(12, 0, 12, 0);
            _pwdBox.VerticalContentAlignment = VerticalAlignment.Center;
            _pwdBox.KeyDown += OnInputKeyDown;
            stack.Children.Add(_pwdBox);

            _recBox = UiTheme.MakeStyledTextBox();
            _recBox.Height = 38;
            _recBox.FontFamily = UiTheme.MonoFont;
            _recBox.FontSize = 14;
            _recBox.Padding = new Thickness(12, 0, 12, 0);
            _recBox.VerticalContentAlignment = VerticalAlignment.Center;
            _recBox.Visibility = Visibility.Collapsed;
            _recBox.KeyDown += OnInputKeyDown;
            stack.Children.Add(_recBox);

            _capsText = new TextBlock
            {
                Text = "Caps Lock aktif",
                Foreground = UiTheme.AmberFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 6, 0, 0),
                Visibility = Visibility.Collapsed
            };
            stack.Children.Add(_capsText);

            _errText = new TextBlock
            {
                Foreground = UiTheme.RedFg,
                FontSize = 12,
                Margin = new Thickness(0, 8, 0, 0),
                TextWrapping = TextWrapping.Wrap,
                Visibility = Visibility.Collapsed,
                Text = string.Empty
            };
            stack.Children.Add(_errText);

            body.Child = stack;
            outer.Children.Add(body);

            Border footer = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(24, 12, 24, 12)
            };
            DockPanel footDock = new DockPanel();

            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(btnRow, Dock.Right);

            _btnCancel = UiTheme.MakeSecondaryButton(isTrayPrompt ? "Batal" : "Keluar", new Thickness(0));
            _btnCancel.Width = 84;
            _btnCancel.Height = 32;
            _btnCancel.Margin = new Thickness(0, 0, 8, 0);
            _btnCancel.Click += delegate { if (_submitting) return; Authenticated = false; Close(); };
            btnRow.Children.Add(_btnCancel);

            _btnSubmit = UiTheme.MakePrimaryButton("Buka", new Thickness(14, 0, 14, 0));
            _btnSubmit.MinWidth = 92;
            _btnSubmit.Height = 32;
            _btnSubmit.Click += delegate { HandleSubmit(); };
            btnRow.Children.Add(_btnSubmit);
            footDock.Children.Add(btnRow);

            StackPanel leftLinks = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };

            _lnkToggleRecovery = new TextBlock
            {
                Text = "Lupa PIN?",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center,
                Cursor = Cursors.Hand,
                Margin = new Thickness(0, 0, 12, 0),
                Visibility = (engine != null && engine.HasRecoveryKey()) ? Visibility.Visible : Visibility.Collapsed
            };
            _lnkToggleRecovery.MouseEnter += delegate { if (!_submitting) _lnkToggleRecovery.Foreground = UiTheme.AccentText; };
            _lnkToggleRecovery.MouseLeave += delegate { _lnkToggleRecovery.Foreground = UiTheme.TextMuted; };
            _lnkToggleRecovery.MouseLeftButtonDown += delegate { if (_submitting) return; ToggleRecoveryMode(!_recoveryMode); };
            leftLinks.Children.Add(_lnkToggleRecovery);

            _lnkEmergencyOtp = new TextBlock
            {
                Text = "PIN Sementara",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center,
                Cursor = Cursors.Hand,
                Visibility = allowEmergencyOtp ? Visibility.Visible : Visibility.Collapsed
            };
            _lnkEmergencyOtp.MouseEnter += delegate { if (!_submitting) _lnkEmergencyOtp.Foreground = UiTheme.AccentText; };
            _lnkEmergencyOtp.MouseLeave += delegate { _lnkEmergencyOtp.Foreground = UiTheme.TextMuted; };
            _lnkEmergencyOtp.MouseLeftButtonDown += delegate
            {
                if (_submitting || _abortedBySecurityHide) return;
                EmergencyOtpDialog otpDlg = new EmergencyOtpDialog(this, _engine);
                otpDlg.ShowDialog();
                if (_abortedBySecurityHide)
                {
                    Authenticated = false;
                    UnlockedUsbOnlyViaOtp = false;
                    if (!_windowClosed) { try { Close(); } catch { } }
                    return;
                }
                if (otpDlg.UnlockedViaOtp)
                {
                    UnlockedUsbOnlyViaOtp = true;
                    Authenticated = false;
                    Close();
                }
            };
            leftLinks.Children.Add(_lnkEmergencyOtp);

            footDock.Children.Add(leftLinks);

            footer.Child = footDock;
            outer.Children.Add(footer);

            Content = outer;

            _lockoutTimer = new DispatcherTimer();
            _lockoutTimer.Interval = TimeSpan.FromMilliseconds(500);
            _lockoutTimer.Tick += delegate { SyncLockoutUiAsync(); };

            Loaded += delegate
            {
                SyncLockoutUiAsync();
                UpdateCapsLockWarning();
                _lockoutTimer.Start();
                if (_pwdBox.IsEnabled) _pwdBox.Focus();
            };
            Activated += delegate { UpdateCapsLockWarning(); };
            PreviewKeyDown += delegate(object ks, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape)
                {
                    if (!_submitting)
                    {
                        Authenticated = false;
                        Close();
                    }
                    ke.Handled = true;
                    return;
                }
                UpdateCapsLockWarning();
            };
            PreviewKeyUp += delegate { UpdateCapsLockWarning(); };
            Closing += delegate(object cs, System.ComponentModel.CancelEventArgs ce)
            {
                if (_submitting) ce.Cancel = true;
            };
            Closed += delegate
            {
                _windowClosed = true;
                Interlocked.Increment(ref _uiStateGen);
                _lockoutTimer.Stop();
            };
        }

        private void SetSecondaryControlsEnabled(bool enabled)
        {
            if (_btnCancel != null) _btnCancel.IsEnabled = enabled;
            if (_lnkToggleRecovery != null)
            {
                _lnkToggleRecovery.IsEnabled = enabled;
                _lnkToggleRecovery.Opacity = enabled ? 1.0 : 0.45;
            }
            if (_lnkEmergencyOtp != null)
            {
                _lnkEmergencyOtp.IsEnabled = enabled;
                _lnkEmergencyOtp.Opacity = enabled ? 1.0 : 0.45;
            }
        }

        private void UpdateCapsLockWarning()
        {
            if (_capsText == null) return;
            bool capsOn = false;
            try { capsOn = Keyboard.IsKeyToggled(Key.CapsLock); } catch { }
            _capsText.Visibility = (!_recoveryMode && capsOn) ? Visibility.Visible : Visibility.Collapsed;
        }

        internal void SyncLockoutUiForTest()
        {
            SyncLockoutUi();
        }

        // V13-M18 / V14-H5: Offload 500ms disk/PnP lockout & MasterKey polling with generation + mode guard
        private void SyncLockoutUiAsync()
        {
            if (_windowClosed || _submitting || _engine == null) return;
            if (Interlocked.CompareExchange(ref _syncLockoutBusy, 1, 0) != 0) return;
            int myGen = Thread.VolatileRead(ref _uiStateGen);
            bool recMode = _recoveryMode;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (_windowClosed || Thread.VolatileRead(ref _uiStateGen) != myGen) return;
                    bool agentNoPin = _engine.IsAgentWithoutPin();
                    bool pinReq = !agentNoPin && _engine.IsPinRequired();
                    int remSecs = (pinReq && !agentNoPin)
                        ? (recMode ? _engine.GetRecoveryLockoutRemainingSeconds() : _engine.GetPinLockoutRemainingSeconds())
                        : 0;
                    if (_windowClosed || Thread.VolatileRead(ref _uiStateGen) != myGen) return;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_windowClosed || _submitting || Thread.VolatileRead(ref _uiStateGen) != myGen || _recoveryMode != recMode) return;
                        ApplyLockoutUiState(agentNoPin, pinReq, remSecs);
                    }));
                }
                catch { }
                finally { Interlocked.Exchange(ref _syncLockoutBusy, 0); }
            });
        }

        private void SyncLockoutUi()
        {
            bool agentNoPin = _engine != null && _engine.IsAgentWithoutPin();
            bool pinReq = _engine == null || (!agentNoPin && _engine.IsPinRequired());
            int remSecs = (_engine != null && pinReq && !agentNoPin)
                ? (_recoveryMode ? _engine.GetRecoveryLockoutRemainingSeconds() : _engine.GetPinLockoutRemainingSeconds())
                : 0;
            ApplyLockoutUiState(agentNoPin, pinReq, remSecs);
        }

        private void ApplyLockoutUiState(bool agentNoPin, bool pinReq, int remSecs)
        {
            if (_abortedBySecurityHide)
            {
                if (_lockoutTimer != null) _lockoutTimer.Stop();
                Authenticated = false;
                if (!_windowClosed) { try { Close(); } catch { } }
                return;
            }
            if (agentNoPin)
            {
                _lockoutTimer.Stop();
                Authenticated = false;
                Close();
                return;
            }
            if (!pinReq)
            {
                _lockoutTimer.Stop();
                Authenticated = true;
                Close();
                return;
            }

            if (remSecs > 0)
            {
                _wasLockedOut = true;
                _pwdBox.IsEnabled = !_recoveryMode ? false : _pwdBox.IsEnabled;
                _recBox.IsEnabled = _recoveryMode ? false : _recBox.IsEnabled;
                _btnSubmit.IsEnabled = false;
                _errText.Text = string.Format("Terlalu banyak percobaan salah. Tunggu {0} detik lagi.", remSecs);
                _errText.Visibility = Visibility.Visible;
            }
            else if (_wasLockedOut || (!_submitting && !_btnSubmit.IsEnabled))
            {
                _wasLockedOut = false;
                _pwdBox.IsEnabled = true;
                _recBox.IsEnabled = true;
                _btnSubmit.IsEnabled = true;
                _errText.Text = string.Empty;
                _errText.Visibility = Visibility.Collapsed;
                if (_recoveryMode) _recBox.Focus();
                else _pwdBox.Focus();
            }
        }

        private void ToggleRecoveryMode(bool recMode)
        {
            if (_submitting) return;
            Interlocked.Increment(ref _uiStateGen);
            _recoveryMode = recMode;
            _errText.Text = string.Empty;
            _errText.Visibility = Visibility.Collapsed;
            if (_recoveryMode)
            {
                bool isAgent = _engine != null && _engine.IsAgentRoleActive();
                _subText.Text = isAgent
                    ? "Masukkan kode pemulihan Server (XXXX-XXXX-XXXX) untuk masuk darurat. Kebijakan PC Server tetap berlaku."
                    : "Masukkan kode pemulihan (XXXX-XXXX-XXXX) untuk menghapus PIN.";
                _pwdBox.Visibility = Visibility.Collapsed;
                _recBox.Visibility = Visibility.Visible;
                _btnSubmit.Content = isAgent ? "Masuk Darurat" : "Reset PIN";
                _lnkToggleRecovery.Text = "Kembali ke PIN";
                SyncLockoutUi();
                UpdateCapsLockWarning();
                if (_recBox.IsEnabled) _recBox.Focus();
            }
            else
            {
                _subText.Text = "Masukkan PIN untuk membuka pengaturan aplikasi.";
                _recBox.Visibility = Visibility.Collapsed;
                _pwdBox.Visibility = Visibility.Visible;
                _btnSubmit.Content = "Buka";
                _lnkToggleRecovery.Text = "Lupa PIN?";
                SyncLockoutUi();
                UpdateCapsLockWarning();
                if (_pwdBox.IsEnabled) _pwdBox.Focus();
            }
        }

        private void OnInputKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) HandleSubmit();
            else if (e.Key == Key.Escape)
            {
                if (!_submitting)
                {
                    Authenticated = false;
                    Close();
                }
                e.Handled = true;
            }
        }

        private void HandleSubmit()
        {
            if (_submitting || _windowClosed || _engine == null) return;
            Interlocked.Increment(ref _uiStateGen);
            _submitting = true;
            _btnSubmit.IsEnabled = false;
            _pwdBox.IsEnabled = false;
            _recBox.IsEnabled = false;
            SetSecondaryControlsEnabled(false);

            if (_recoveryMode)
            {
                string code = _recBox.Text ?? string.Empty;
                // V13-M18 / V14-H5 / V14-L9: Run PBKDF2 + _gate.Wait() off WPF UI thread while holding _submitting across success modal
                ThreadPool.QueueUserWorkItem(delegate
                {
                    int preLock = 0;
                    bool isAgent = false;
                    bool resetOk = false;
                    bool agentNoPinAfter = false;
                    int postLock = 0;
                    try
                    {
                        preLock = _engine.GetRecoveryLockoutRemainingSeconds();
                        if (preLock <= 0)
                        {
                            isAgent = _engine.IsAgentRoleActive();
                            resetOk = _engine.ResetPinWithRecoveryKey(code);
                            if (resetOk) agentNoPinAfter = _engine.IsAgentWithoutPin();
                            else postLock = _engine.GetRecoveryLockoutRemainingSeconds();
                        }
                    }
                    catch { }
                    if (_windowClosed) return;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        Interlocked.Increment(ref _uiStateGen);
                        if (_windowClosed || _abortedBySecurityHide)
                        {
                            _submitting = false;
                            Authenticated = false;
                            if (!_windowClosed) { try { Close(); } catch { } }
                            return;
                        }
                        if (preLock > 0)
                        {
                            _submitting = false;
                            SetSecondaryControlsEnabled(true);
                            ApplyLockoutUiState(false, true, preLock);
                            return;
                        }
                        if (resetOk)
                        {
                            // Keep _submitting=true & stop timer across modal so no in-flight SyncLockoutUiAsync can close owner mid-dialog!
                            _lockoutTimer.Stop();
                            try
                            {
                                if (isAgent)
                                {
                                    ModernDialog.ShowSuccess(this, "Masuk Darurat Berhasil", "Kode pemulihan diterima. PIN dan Pengaturan Sistem tetap mengikuti kebijakan PC Server.");
                                }
                                else
                                {
                                    ModernDialog.ShowSuccess(this, "PIN Dihapus", "PIN lama sudah dihapus. Buat PIN baru di menu PIN & Akses jika diperlukan.");
                                }
                            }
                            finally
                            {
                                _submitting = false;
                            }
                            Authenticated = !_abortedBySecurityHide && !agentNoPinAfter;
                            Close();
                            return;
                        }
                        _submitting = false;
                        SetSecondaryControlsEnabled(true);
                        if (postLock > 0)
                        {
                            ApplyLockoutUiState(false, true, postLock);
                            return;
                        }
                        _pwdBox.IsEnabled = true;
                        _recBox.IsEnabled = true;
                        _btnSubmit.IsEnabled = true;
                        _errText.Text = "Kode pemulihan salah.";
                        _errText.Visibility = Visibility.Visible;
                        _recBox.SelectAll();
                        _recBox.Focus();
                    }));
                });
                return;
            }

            string input = _pwdBox.Password ?? string.Empty;
            ThreadPool.QueueUserWorkItem(delegate
            {
                int preLock = 0;
                bool ok = false;
                int lockSecs = 0;
                int remTries = 0;
                try
                {
                    preLock = _engine.GetPinLockoutRemainingSeconds();
                    if (preLock <= 0)
                    {
                        ok = _engine.VerifyPinAttempt(input, out lockSecs, out remTries);
                    }
                }
                catch { }
                if (_windowClosed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    Interlocked.Increment(ref _uiStateGen);
                    _submitting = false;
                    SetSecondaryControlsEnabled(true);
                    if (_windowClosed || _abortedBySecurityHide)
                    {
                        Authenticated = false;
                        if (!_windowClosed) { try { Close(); } catch { } }
                        return;
                    }
                    if (preLock > 0)
                    {
                        ApplyLockoutUiState(false, true, preLock);
                        return;
                    }
                    if (ok)
                    {
                        _lockoutTimer.Stop();
                        Authenticated = true;
                        Close();
                        return;
                    }
                    _pwdBox.Clear();
                    if (lockSecs > 0)
                    {
                        ApplyLockoutUiState(false, true, lockSecs);
                        return;
                    }
                    _pwdBox.IsEnabled = true;
                    _recBox.IsEnabled = true;
                    _btnSubmit.IsEnabled = true;
                    _errText.Text = string.Format("PIN salah. Tersisa {0} percobaan lagi.", remTries);
                    _errText.Visibility = Visibility.Visible;
                    _pwdBox.Focus();
                }));
            });
        }
    }

    // ========================================================================
    // 4. TEMPORARY PIN (15 MIN) & ADMIN PERMISSION REQUEST DIALOG
    // ========================================================================

    internal sealed class EmergencyOtpDialog : Window
    {
        private readonly UsbEngine _engine;
        private readonly TextBox _txtReason;
        private readonly TextBox _txtOtpInput;
        private readonly TextBlock _txtLockoutFeedback;
        private readonly TextBlock _txtFeedback;
        private readonly Button _btnUnlock;
        private readonly Button _btnClose;
        private readonly Button _btnSendReq;
        private readonly System.Windows.Threading.DispatcherTimer _watchTimer;
        private bool _initialTimedUnlock;
        private bool _otpSubmitting;
        private bool _reqSending;
        private int _pollInFlight;
        private int _otpPollGen;
        private volatile bool _dialogClosed;
        private volatile bool _abortedBySecurityHide;

        public bool UnlockedViaOtp { get; private set; }
        internal bool IsAbortedBySecurityHideForTest { get { return _abortedBySecurityHide; } }
        internal bool IsOtpSubmittingForTest { get { return _otpSubmitting; } }
        internal void SetOtpSubmittingForTest(bool submitting) { _otpSubmitting = submitting; }

        // V19-H18: Abort any in-flight OTP verification/poll and close immediately on Win+L / IdleLock security hide
        public void CancelForSecurityHide()
        {
            _abortedBySecurityHide = true;
            _dialogClosed = true;
            Interlocked.Increment(ref _otpPollGen);
            try { if (_watchTimer != null) _watchTimer.Stop(); } catch { }
            _otpSubmitting = false;
            try { Close(); } catch { }
        }

        public EmergencyOtpDialog(Window owner, UsbEngine engine)
        {
            _engine = engine;
            _initialTimedUnlock = (_engine != null && _engine.IsTimedUnlockCurrentlyActive());
            if (owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized)
            {
                Owner = owner;
                WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
                Topmost = true;
            }

            Title = BuildVersion.AppTitle;
            Width = 436;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            Background = UiTheme.BgHeader;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            StackPanel outer = new StackPanel();
            Border body = new Border { Padding = new Thickness(24, 20, 24, 18) };
            StackPanel stack = new StackPanel();

            StackPanel hdr = new StackPanel { Orientation = Orientation.Horizontal };
            hdr.Children.Add(new Border
            {
                Margin = new Thickness(0, 1, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = UiIcons.Make(UiIcons.Key, 17.5, UiTheme.TextBody, 2.0)
            });
            hdr.Children.Add(new TextBlock
            {
                Text = "PIN Sementara & Minta Izin",
                Foreground = UiTheme.TextWhite,
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            stack.Children.Add(hdr);

            stack.Children.Add(new TextBlock
            {
                Text = "Masukkan PIN Sementara 6 digit (buka USB 15 menit), atau kirim permintaan izin ke Admin.",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                LineHeight = 18,
                Margin = new Thickness(0, 7, 0, 14),
                TextWrapping = TextWrapping.Wrap
            });

            // Row 1: 6-digit Temporary PIN Entry (Offline / Direct from Server or /pin)
            stack.Children.Add(new TextBlock { Text = "PIN Sementara (6 Digit)", Foreground = UiTheme.TextBody, FontSize = 11.5, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 5) });
            _txtOtpInput = UiTheme.MakeStyledTextBox();
            _txtOtpInput.Height = 40;
            _txtOtpInput.Padding = new Thickness(12, 0, 12, 0);
            _txtOtpInput.Margin = new Thickness(0, 0, 0, 14);
            _txtOtpInput.FontFamily = UiTheme.MonoFont;
            _txtOtpInput.FontSize = 16;
            _txtOtpInput.FontWeight = FontWeights.Bold;
            _txtOtpInput.TextAlignment = TextAlignment.Center;
            _txtOtpInput.VerticalContentAlignment = VerticalAlignment.Center;
            _txtOtpInput.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter) SubmitOtp();
                else if (ke.Key == Key.Escape)
                {
                    if (!_otpSubmitting) Close();
                    ke.Handled = true;
                }
            };
            stack.Children.Add(_txtOtpInput);

            // Row 2: Request permission directly from Admin (Server LAN / Telegram, no PIN needed)
            stack.Children.Add(new TextBlock { Text = "Minta Izin ke Admin (Tanpa PIN)", Foreground = UiTheme.TextBody, FontSize = 11.5, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 5) });
            Grid reqGrid = new Grid();
            reqGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            reqGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            reqGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(124) });

            _txtReason = UiTheme.MakeStyledTextBox();
            _txtReason.Height = 35;
            _txtReason.Padding = new Thickness(10, 0, 10, 0);
            _txtReason.VerticalContentAlignment = VerticalAlignment.Center;
            _txtReason.Text = "Salin dokumen kerja";
            Grid.SetColumn(_txtReason, 0);
            reqGrid.Children.Add(_txtReason);

            _btnSendReq = UiTheme.MakeSecondaryButton("Kirim ke Admin", new Thickness(0));
            _btnSendReq.Height = 35;
            _btnSendReq.Click += delegate
            {
                if (_engine == null || _otpSubmitting || _reqSending || _dialogClosed) return;
                _reqSending = true;
                _btnSendReq.IsEnabled = false;
                string r = _txtReason.Text;
                ShowFeedback("Mengirim permintaan ke Admin...", UiTheme.TextMuted);
                System.Threading.ThreadPool.QueueUserWorkItem(delegate
                {
                    string err = string.Empty;
                    bool ok = false;
                    try { ok = _engine.RequestPermissionViaTelegram(r, out err); }
                    catch (Exception ex) { err = ex.Message; }
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        _reqSending = false;
                        if (_dialogClosed || _abortedBySecurityHide || !IsLoaded) return;
                        if (!_otpSubmitting) _btnSendReq.IsEnabled = true;
                        if (ok) ShowFeedback("Permintaan terkirim. Menunggu persetujuan Admin (USB terbuka otomatis)...", UiTheme.GreenFg);
                        else ShowFeedback(string.IsNullOrEmpty(err) ? "Gagal mengirim permintaan ke Admin." : err, UiTheme.AmberFg);
                    }));
                });
            };
            Grid.SetColumn(_btnSendReq, 2);
            reqGrid.Children.Add(_btnSendReq);
            stack.Children.Add(reqGrid);

            _txtLockoutFeedback = new TextBlock
            {
                Foreground = UiTheme.RedFg,
                FontSize = 11.5,
                Margin = new Thickness(0, 10, 0, 0),
                TextWrapping = TextWrapping.Wrap,
                Visibility = Visibility.Collapsed
            };
            stack.Children.Add(_txtLockoutFeedback);

            _txtFeedback = new TextBlock
            {
                Foreground = UiTheme.RedFg,
                FontSize = 11.5,
                Margin = new Thickness(0, 8, 0, 0),
                TextWrapping = TextWrapping.Wrap,
                Visibility = Visibility.Collapsed
            };
            stack.Children.Add(_txtFeedback);

            body.Child = stack;
            outer.Children.Add(body);

            Border footer = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(24, 12, 24, 12)
            };
            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };

            _btnClose = UiTheme.MakeSecondaryButton("Batal", new Thickness(0));
            _btnClose.Width = 86;
            _btnClose.Height = 32;
            _btnClose.Margin = new Thickness(0, 0, 8, 0);
            _btnClose.Click += delegate { if (!_otpSubmitting) Close(); };
            btnRow.Children.Add(_btnClose);

            _btnUnlock = UiTheme.MakePrimaryButton("Buka 15 Menit", new Thickness(0));
            _btnUnlock.Width = 118;
            _btnUnlock.Height = 32;
            _btnUnlock.Click += delegate { SubmitOtp(); };
            btnRow.Children.Add(_btnUnlock);

            footer.Child = btnRow;
            outer.Children.Add(footer);
            Content = outer;
            KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape)
                {
                    if (!_otpSubmitting) Close();
                    ke.Handled = true;
                }
            };
            Closing += delegate(object s, System.ComponentModel.CancelEventArgs ce)
            {
                if (_otpSubmitting && !_abortedBySecurityHide) ce.Cancel = true;
            };

            _watchTimer = new System.Windows.Threading.DispatcherTimer();
            _watchTimer.Interval = TimeSpan.FromSeconds(1.0);
            _watchTimer.Tick += delegate { PollLiveStatus(); };

            Loaded += delegate
            {
                PollLiveStatus();
                _watchTimer.Start();
                if (_txtOtpInput.IsEnabled) _txtOtpInput.Focus();
            };
            Closed += delegate
            {
                _dialogClosed = true;
                Interlocked.Increment(ref _otpPollGen);
                _watchTimer.Stop();
            };
        }

        private void ApplyOtpLockoutUi(int remSecs)
        {
            if (remSecs > 0)
            {
                _txtOtpInput.IsEnabled = false;
                _btnUnlock.IsEnabled = false;
                _txtLockoutFeedback.Text = string.Format("Terlalu banyak percobaan salah. Tunggu {0} detik lagi.", remSecs);
                _txtLockoutFeedback.Visibility = Visibility.Visible;
            }
            else if (!_otpSubmitting && !_txtOtpInput.IsEnabled)
            {
                _txtOtpInput.IsEnabled = true;
                _btnUnlock.IsEnabled = true;
                _txtLockoutFeedback.Visibility = Visibility.Collapsed;
                _txtOtpInput.Focus();
            }
        }

        private void PollLiveStatus()
        {
            // V14-H4: Never poll or touch UI while async SubmitOtp() is running, and offload engine disk checks off UI thread!
            if (_engine == null || _dialogClosed || _abortedBySecurityHide || _otpSubmitting || UnlockedViaOtp) return;
            if (Interlocked.CompareExchange(ref _pollInFlight, 1, 0) != 0) return;
            int myGen = Thread.VolatileRead(ref _otpPollGen);
            bool initTimed = _initialTimedUnlock;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (_dialogClosed || _abortedBySecurityHide || Thread.VolatileRead(ref _otpPollGen) != myGen) return;
                    bool timedNow = !initTimed && _engine.IsTimedUnlockCurrentlyActive();
                    int remSecs = timedNow ? 0 : _engine.GetPinLockoutRemainingSeconds();
                    if (_dialogClosed || _abortedBySecurityHide || Thread.VolatileRead(ref _otpPollGen) != myGen) return;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_dialogClosed || _abortedBySecurityHide || !IsLoaded || _otpSubmitting || UnlockedViaOtp || Thread.VolatileRead(ref _otpPollGen) != myGen) return;
                        if (timedNow)
                        {
                            _watchTimer.Stop();
                            UnlockedViaOtp = true;
                            ModernDialog.ShowSuccess(this, "Izin Disetujui Admin", "Permintaan disetujui Admin. Akses USB dibuka 15 menit lalu terkunci otomatis.");
                            Close();
                            return;
                        }
                        ApplyOtpLockoutUi(remSecs);
                    }));
                }
                catch { }
                finally { Interlocked.Exchange(ref _pollInFlight, 0); }
            });
        }

        private void ShowFeedback(string text, Brush fg)
        {
            _txtFeedback.Text = text;
            _txtFeedback.Foreground = fg;
            _txtFeedback.Visibility = Visibility.Visible;
        }

        private void SubmitOtp()
        {
            if (_engine == null || _otpSubmitting || _dialogClosed) return;
            Interlocked.Increment(ref _otpPollGen);
            _otpSubmitting = true;
            _btnUnlock.IsEnabled = false;
            _txtOtpInput.IsEnabled = false;
            if (_btnClose != null) _btnClose.IsEnabled = false;
            if (_btnSendReq != null) _btnSendReq.IsEnabled = false;
            string code = _txtOtpInput.Text ?? string.Empty;
            // V13-M18 / V14-H4: Offload VerifyAndConsumeEmergencyOtp (_gate.Wait + disk/PnP unlock) off WPF UI thread
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool ok = false;
                int lockSecs = 0;
                try { ok = _engine.VerifyAndConsumeEmergencyOtp(code, 15, out lockSecs); } catch { }
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    Interlocked.Increment(ref _otpPollGen);
                    if (_dialogClosed || _abortedBySecurityHide || !IsLoaded)
                    {
                        _otpSubmitting = false;
                        try { if (IsLoaded && !_dialogClosed) Close(); } catch { }
                        return;
                    }
                    if (ok)
                    {
                        // Keep _otpSubmitting=true across success modal so PollLiveStatus never shows a duplicate modal!
                        _watchTimer.Stop();
                        UnlockedViaOtp = true;
                        try
                        {
                            ModernDialog.ShowSuccess(this, "PIN Sementara Diterima", "Akses USB dibuka 15 menit lalu terkunci otomatis.");
                        }
                        finally
                        {
                            _otpSubmitting = false;
                        }
                        Close();
                    }
                    else if (lockSecs > 0)
                    {
                        _otpSubmitting = false;
                        if (_btnClose != null) _btnClose.IsEnabled = true;
                        if (_btnSendReq != null && !_reqSending) _btnSendReq.IsEnabled = true;
                        ApplyOtpLockoutUi(lockSecs);
                    }
                    else
                    {
                        _otpSubmitting = false;
                        _txtOtpInput.IsEnabled = true;
                        _btnUnlock.IsEnabled = true;
                        if (_btnClose != null) _btnClose.IsEnabled = true;
                        if (_btnSendReq != null && !_reqSending) _btnSendReq.IsEnabled = true;
                        ShowFeedback("PIN Sementara salah, kedaluwarsa, atau sudah dipakai.", UiTheme.RedFg);
                        _txtOtpInput.SelectAll();
                        _txtOtpInput.Focus();
                    }
                }));
            });
        }
    }

    // ========================================================================
    // 5. REUSABLE TEXT / IDENTITY INPUT MODAL (SCREEN BROADCAST & EDIT NODE)
    // ========================================================================

    internal sealed class PromptInputDialog : Window
    {
        private readonly TextBox _txt1;
        private readonly PasswordBox _pwd1;
        private readonly TextBox _txt2;
        public bool Confirmed { get; private set; }
        public string Value1 { get { return _pwd1 != null ? (_pwd1.Password ?? string.Empty) : (_txt1 != null ? (_txt1.Text ?? string.Empty).Trim() : string.Empty); } }
        public string Value2 { get { return _txt2 != null ? (_txt2.Text ?? string.Empty).Trim() : string.Empty; } }

        public PromptInputDialog(
            Window owner,
            string title,
            string subtitle,
            string label1,
            string initial1,
            bool multiline1,
            string label2,
            string initial2,
            string okButtonText)
            : this(owner, title, subtitle, label1, initial1, multiline1, false, label2, initial2, okButtonText)
        {
        }

        public PromptInputDialog(
            Window owner,
            string title,
            string subtitle,
            string label1,
            string initial1,
            bool multiline1,
            bool isPassword1,
            string label2,
            string initial2,
            string okButtonText)
        {
            if (owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized)
            {
                Owner = owner;
                WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
            }

            Title = BuildVersion.AppTitle;
            Width = 440;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            Background = UiTheme.BgHeader;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            StackPanel outer = new StackPanel();
            Border body = new Border { Padding = new Thickness(24, 20, 24, 18) };
            StackPanel stack = new StackPanel();

            stack.Children.Add(new TextBlock
            {
                Text = title ?? string.Empty,
                Foreground = UiTheme.TextWhite,
                FontSize = 15,
                FontWeight = FontWeights.SemiBold
            });

            if (!string.IsNullOrEmpty(subtitle))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = subtitle,
                    Foreground = UiTheme.TextMuted,
                    FontSize = 12,
                    LineHeight = 18,
                    Margin = new Thickness(0, 6, 0, 14),
                    TextWrapping = TextWrapping.Wrap
                });
            }

            stack.Children.Add(new TextBlock
            {
                Text = label1 ?? string.Empty,
                Foreground = UiTheme.TextBody,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 5)
            });

            if (isPassword1)
            {
                _pwd1 = UiTheme.MakeStyledPasswordBox();
                _pwd1.Height = 36;
                _pwd1.Padding = new Thickness(10, 0, 10, 0);
                _pwd1.VerticalContentAlignment = VerticalAlignment.Center;
                if (!string.IsNullOrEmpty(initial1)) _pwd1.Password = initial1;
                stack.Children.Add(_pwd1);
            }
            else
            {
                _txt1 = UiTheme.MakeStyledTextBox();
                _txt1.Text = initial1 ?? string.Empty;
                if (multiline1)
                {
                    _txt1.Height = 84;
                    _txt1.AcceptsReturn = true;
                    _txt1.TextWrapping = TextWrapping.Wrap;
                    _txt1.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
                    _txt1.VerticalContentAlignment = VerticalAlignment.Top;
                    _txt1.Padding = new Thickness(10, 8, 10, 8);
                }
                else
                {
                    _txt1.Height = 36;
                    _txt1.Padding = new Thickness(10, 0, 10, 0);
                    _txt1.VerticalContentAlignment = VerticalAlignment.Center;
                }
                stack.Children.Add(_txt1);
            }

            if (!string.IsNullOrEmpty(label2))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = label2,
                    Foreground = UiTheme.TextBody,
                    FontSize = 11.5,
                    FontWeight = FontWeights.SemiBold,
                    Margin = new Thickness(0, 12, 0, 5)
                });
                _txt2 = UiTheme.MakeStyledTextBox();
                _txt2.Height = 36;
                _txt2.Padding = new Thickness(10, 0, 10, 0);
                _txt2.VerticalContentAlignment = VerticalAlignment.Center;
                _txt2.Text = initial2 ?? string.Empty;
                stack.Children.Add(_txt2);
            }

            body.Child = stack;
            outer.Children.Add(body);

            Border footer = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(24, 12, 24, 12)
            };
            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };

            Button btnCancel = UiTheme.MakeSecondaryButton("Batal", new Thickness(0));
            btnCancel.Width = 86;
            btnCancel.Height = 32;
            btnCancel.Margin = new Thickness(0, 0, 8, 0);
            btnCancel.Click += delegate { Confirmed = false; Close(); };
            btnRow.Children.Add(btnCancel);

            Button btnOk = UiTheme.MakePrimaryButton(string.IsNullOrEmpty(okButtonText) ? "Simpan" : okButtonText, new Thickness(14, 0, 14, 0));
            btnOk.MinWidth = 96;
            btnOk.Height = 32;
            btnOk.Click += delegate { Confirmed = true; Close(); };
            btnRow.Children.Add(btnOk);

            footer.Child = btnRow;
            outer.Children.Add(footer);
            Content = outer;

            KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape) { Confirmed = false; Close(); }
                else if (ke.Key == Key.Enter && !multiline1) { Confirmed = true; Close(); }
            };
            Loaded += delegate
            {
                if (_pwd1 != null)
                {
                    _pwd1.SelectAll();
                    _pwd1.Focus();
                }
                else if (_txt1 != null)
                {
                    _txt1.SelectAll();
                    _txt1.Focus();
                }
            };
        }
    }

    // ========================================================================
    // 5b. POWER TIMER & PRE-ACTION MESSAGE DIALOG (RESTART / SHUTDOWN)
    // ========================================================================

    internal sealed class PowerTimerDialog : Window
    {
        private static readonly int[] DelayOptions = new int[] { 15, 30, 60, 180, 300 };
        private static readonly string[] DelayLabels = new string[] { "15 dtk", "30 dtk", "1 mnt", "3 mnt", "5 mnt" };
        private readonly Button[] _delayBtns = new Button[5];
        private readonly TextBox _txtMsg;
        private readonly bool _isRestart;
        public bool Confirmed { get; private set; }
        public int DelaySeconds { get; private set; }
        public string MessageText { get { return _txtMsg != null ? (_txtMsg.Text ?? string.Empty).Trim() : string.Empty; } }

        public PowerTimerDialog(Window owner, bool isRestart, string targetSummary)
        {
            _isRestart = isRestart;
            DelaySeconds = 30;

            if (owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized)
            {
                Owner = owner;
                WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
            }

            Title = BuildVersion.AppTitle;
            Width = 496;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            Background = UiTheme.BgHeader;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            StackPanel outer = new StackPanel();
            Border body = new Border { Padding = new Thickness(24, 20, 24, 18) };
            StackPanel stack = new StackPanel();

            stack.Children.Add(new TextBlock
            {
                Text = isRestart ? "Restart PC dengan Timer & Pesan" : "Matikan PC dengan Timer & Pesan",
                Foreground = UiTheme.TextWhite,
                FontSize = 15,
                FontWeight = FontWeights.SemiBold
            });

            if (!string.IsNullOrEmpty(targetSummary))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = targetSummary,
                    Foreground = UiTheme.TextMuted,
                    FontSize = 12,
                    LineHeight = 18,
                    Margin = new Thickness(0, 5, 0, 14),
                    TextWrapping = TextWrapping.Wrap
                });
            }

            stack.Children.Add(new TextBlock
            {
                Text = "Hitung Mundur (Timer)",
                Foreground = UiTheme.TextBody,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 6)
            });

            for (int i = 0; i < DelayOptions.Length; i++)
            {
                int secVal = DelayOptions[i];
                Button b = UiTheme.MakeSegmentBtn(DelayLabels[i], 76);
                b.Click += delegate
                {
                    DelaySeconds = secVal;
                    RefreshDelaySelection();
                };
                _delayBtns[i] = b;
            }
            Border seg = UiTheme.WrapSegmentedGroup(_delayBtns);
            seg.HorizontalAlignment = HorizontalAlignment.Left;
            stack.Children.Add(seg);
            RefreshDelaySelection();

            stack.Children.Add(new TextBlock
            {
                Text = "Pesan ke Layar Pengguna",
                Foreground = UiTheme.TextBody,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 14, 0, 6)
            });

            _txtMsg = UiTheme.MakeStyledTextBox();
            _txtMsg.Height = 82;
            _txtMsg.MaxLength = 220;
            _txtMsg.AcceptsReturn = true;
            _txtMsg.TextWrapping = TextWrapping.Wrap;
            _txtMsg.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            _txtMsg.VerticalContentAlignment = VerticalAlignment.Top;
            _txtMsg.Padding = new Thickness(10, 8, 10, 8);
            _txtMsg.Text = isRestart
                ? "Simpan pekerjaan Anda. PC akan di-restart oleh Administrator IT."
                : "Simpan pekerjaan Anda. PC akan dimatikan oleh Administrator IT.";
            stack.Children.Add(_txtMsg);

            stack.Children.Add(new TextBlock
            {
                Text = "Pesan dan hitung mundur tampil di layar PC Klien sebelum dijalankan.",
                Foreground = UiTheme.TextDim,
                FontSize = 11,
                Margin = new Thickness(0, 6, 0, 0),
                TextWrapping = TextWrapping.Wrap
            });

            body.Child = stack;
            outer.Children.Add(body);

            Border footer = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(24, 12, 24, 12)
            };
            StackPanel btnRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };

            Button btnCancel = UiTheme.MakeSecondaryButton("Batal", new Thickness(0));
            btnCancel.Width = 86;
            btnCancel.Height = 32;
            btnCancel.Margin = new Thickness(0, 0, 8, 0);
            btnCancel.Click += delegate { Confirmed = false; Close(); };
            btnRow.Children.Add(btnCancel);

            Button btnOk = isRestart
                ? UiTheme.MakePrimaryButton("Restart PC", new Thickness(16, 0, 16, 0))
                : UiTheme.MakeDangerButton("Matikan PC", new Thickness(16, 0, 16, 0));
            btnOk.MinWidth = 104;
            btnOk.Height = 32;
            btnOk.Click += delegate { Confirmed = true; Close(); };
            btnRow.Children.Add(btnOk);

            footer.Child = btnRow;
            outer.Children.Add(footer);
            Content = outer;

            KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape) { Confirmed = false; Close(); }
            };
            Loaded += delegate
            {
                _txtMsg.Focus();
                _txtMsg.CaretIndex = _txtMsg.Text.Length;
            };
        }

        private void RefreshDelaySelection()
        {
            Brush actBg = _isRestart ? UiTheme.AmberBg : UiTheme.RedBg;
            Brush actBd = _isRestart ? UiTheme.AmberBd : UiTheme.RedBd;
            Brush actFg = _isRestart ? UiTheme.AmberFg : UiTheme.RedFg;
            for (int i = 0; i < _delayBtns.Length; i++)
            {
                Button b = _delayBtns[i];
                if (b == null) continue;
                bool active = DelayOptions[i] == DelaySeconds;
                b.Background = active ? actBg : Brushes.Transparent;
                b.BorderBrush = active ? actBd : Brushes.Transparent;
                b.Foreground = active ? actFg : UiTheme.TextMuted;
                b.FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
            }
        }
    }

    // ========================================================================
    // 6. SERVER DESKTOP LIVE IMAGE PREVIEW DIALOG (SCREENSHOT / WEBCAM)
    // ========================================================================

    internal sealed class ImagePreviewDialog : Window
    {
        private readonly string _imagePath;
        private readonly string _defaultSaveName;
        private readonly bool _actualIsJpeg;
        private readonly Action _onRetake;

        internal static bool IsJpegImageFile(string path, bool fallbackIsJpeg)
        {
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                try
                {
                    byte[] hdr = new byte[8];
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        int n = fs.Read(hdr, 0, hdr.Length);
                        if (n >= 3 && hdr[0] == 0xFF && hdr[1] == 0xD8 && hdr[2] == 0xFF) return true;
                        if (n >= 8 && hdr[0] == 0x89 && hdr[1] == 0x50 && hdr[2] == 0x4E && hdr[3] == 0x47) return false;
                    }
                }
                catch { }
            }
            if (!string.IsNullOrEmpty(path))
            {
                if (path.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase)) return true;
                if (path.EndsWith(".png", StringComparison.OrdinalIgnoreCase)) return false;
            }
            return fallbackIsJpeg;
        }

        private Action _toggleZoomAction;
        private Image _previewImgRef;

        internal Stretch ToggleZoomAndReadStretchForTest()
        {
            if (_toggleZoomAction != null) _toggleZoomAction();
            return _previewImgRef != null ? _previewImgRef.Stretch : Stretch.None;
        }

        public ImagePreviewDialog(Window owner, string title, string subtitle, string imagePath, bool isWebcam, Action onRetake)
        {
            _imagePath = imagePath ?? string.Empty;
            _onRetake = onRetake;
            _actualIsJpeg = IsJpegImageFile(_imagePath, isWebcam);
            _defaultSaveName = (isWebcam ? "webcam_" : "layar_") + DateTime.Now.ToString("yyyyMMdd_HHmmss") + (_actualIsJpeg ? ".jpg" : ".png");

            if (owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized)
            {
                Owner = owner;
                WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
            }

            Title = title ?? BuildVersion.AppTitle;
            // V19-L2: Clamp ImagePreviewDialog dimensions against WorkArea so footer never clips behind taskbar on 1366x768 @ 150% DPI
            double ipWaW = SystemParameters.WorkArea.Width > 360 ? SystemParameters.WorkArea.Width - 40 : 880;
            double ipWaH = SystemParameters.WorkArea.Height > 300 ? SystemParameters.WorkArea.Height - 40 : 590;
            Width = Math.Min(880, ipWaW);
            Height = Math.Min(590, ipWaH);
            // V20-H13: Ensure MinWidth/MinHeight never exceed clamped Width/Height on small/high-DPI monitors
            MinWidth = Math.Min(Width, 640);
            MinHeight = Math.Min(Height, 440);
            Background = UiTheme.BgMain;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            DockPanel root = new DockPanel();

            Border hdr = new Border
            {
                Background = UiTheme.BgHeader,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 12, 20, 12)
            };
            DockPanel.SetDock(hdr, Dock.Top);
            StackPanel hdrStack = new StackPanel();
            hdrStack.Children.Add(new TextBlock
            {
                Text = title ?? "Pratinjau Gambar",
                Foreground = UiTheme.TextWhite,
                FontSize = 14.5,
                FontWeight = FontWeights.SemiBold
            });
            if (!string.IsNullOrEmpty(subtitle))
            {
                hdrStack.Children.Add(new TextBlock
                {
                    Text = subtitle,
                    Foreground = UiTheme.TextMuted,
                    FontSize = 11.5,
                    Margin = new Thickness(0, 2, 0, 0),
                    TextTrimming = TextTrimming.CharacterEllipsis
                });
            }
            hdr.Child = hdrStack;
            root.Children.Add(hdr);

            System.Windows.Media.Imaging.BitmapImage loadedBitmap = null;
            string loadErr = null;
            if (!string.IsNullOrEmpty(_imagePath) && File.Exists(_imagePath))
            {
                try
                {
                    using (FileStream imgFs = new FileStream(_imagePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        System.Windows.Media.Imaging.BitmapImage bi = new System.Windows.Media.Imaging.BitmapImage();
                        bi.BeginInit();
                        bi.CacheOption = System.Windows.Media.Imaging.BitmapCacheOption.OnLoad;
                        bi.StreamSource = imgFs;
                        bi.EndInit();
                        bi.Freeze();
                        loadedBitmap = bi;
                    }
                }
                catch (Exception ex) { loadErr = ex.Message; }
            }

            bool zoomedActual = false;
            ScrollViewer imgScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Background = Brushes.Transparent
            };
            Image imgControl = null;

            TextBlock footStatus = new TextBlock
            {
                Text = loadedBitmap != null ? "Klik 2x gambar untuk zoom · Esc tutup" : "Tekan Esc untuk menutup",
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new Thickness(0, 0, 12, 0)
            };

            Button btnZoom = UiTheme.MakeSecondaryButton("Zoom 100%", new Thickness(12, 0, 12, 0));
            btnZoom.Height = 32;
            btnZoom.Margin = new Thickness(0, 0, 8, 0);
            btnZoom.IsEnabled = (loadedBitmap != null);

            Action toggleZoom = delegate
            {
                if (loadedBitmap == null || imgControl == null) return;
                zoomedActual = !zoomedActual;
                if (zoomedActual)
                {
                    imgScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
                    imgScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
                    // V20-M12: Use Stretch.Fill when sizing Image to PixelWidth x PixelHeight so 72-DPI JPEGs are never cropped 25% on right/bottom!
                    imgControl.Stretch = Stretch.Fill;
                    imgControl.Width = loadedBitmap.PixelWidth;
                    imgControl.Height = loadedBitmap.PixelHeight;
                    btnZoom.Content = "Pas Layar";
                }
                else
                {
                    imgScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
                    imgScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;
                    imgControl.Stretch = Stretch.Uniform;
                    imgControl.Width = double.NaN;
                    imgControl.Height = double.NaN;
                    btnZoom.Content = "Zoom 100%";
                }
            };
            _toggleZoomAction = toggleZoom;
            btnZoom.Click += delegate { toggleZoom(); };

            Border footer = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel.SetDock(footer, Dock.Bottom);
            DockPanel footDock = new DockPanel();

            StackPanel footRight = new StackPanel { Orientation = Orientation.Horizontal };
            DockPanel.SetDock(footRight, Dock.Right);

            if (_onRetake != null)
            {
                Button btnRetake = UiTheme.MakeSecondaryButton("Ambil Ulang", new Thickness(13, 0, 13, 0));
                btnRetake.Height = 32;
                btnRetake.Margin = new Thickness(0, 0, 8, 0);
                btnRetake.Click += delegate
                {
                    Close();
                    try { _onRetake(); } catch { }
                };
                footRight.Children.Add(btnRetake);
            }

            footRight.Children.Add(btnZoom);

            Button btnCopyImg = UiTheme.MakeSecondaryButton("Salin Gambar", new Thickness(13, 0, 13, 0));
            btnCopyImg.Height = 32;
            btnCopyImg.Margin = new Thickness(0, 0, 8, 0);
            btnCopyImg.IsEnabled = (loadedBitmap != null);
            btnCopyImg.Click += delegate
            {
                if (loadedBitmap == null) return;
                try
                {
                    Clipboard.SetImage(loadedBitmap);
                    footStatus.Foreground = UiTheme.GreenFg;
                    footStatus.Text = "Gambar disalin ke Clipboard";
                }
                catch (Exception ex)
                {
                    ModernDialog.ShowError(this, "Gagal Menyalin", ex.Message);
                }
            };
            footRight.Children.Add(btnCopyImg);

            Button btnSave = UiTheme.MakeSecondaryButton("Simpan...", new Thickness(13, 0, 13, 0));
            btnSave.Height = 32;
            btnSave.Margin = new Thickness(0, 0, 8, 0);
            btnSave.IsEnabled = !string.IsNullOrEmpty(_imagePath) && File.Exists(_imagePath);
            btnSave.Click += delegate
            {
                if (string.IsNullOrEmpty(_imagePath) || !File.Exists(_imagePath)) return;
                Microsoft.Win32.SaveFileDialog sfd = new Microsoft.Win32.SaveFileDialog();
                sfd.FileName = _defaultSaveName;
                sfd.Filter = _actualIsJpeg ? "Gambar JPEG (*.jpg)|*.jpg|Semua File (*.*)|*.*" : "Gambar PNG (*.png)|*.png|Semua File (*.*)|*.*";
                if (sfd.ShowDialog(this) == true)
                {
                    // V10-M10: Re-check visibility/owner state after Win32 modal dialog returns (Win+L / Server PIN-off may have closed us)
                    if (!IsLoaded || !IsVisible || (Owner != null && !Owner.IsVisible)) return;
                    // V17-H7 / V18-L4: Reject symlink/junction on BOTH source and destination and offload File.Copy off WPF UI thread
                    string srcImg = _imagePath;
                    string dstImg = sfd.FileName;
                    if (NativeWin32.IsPathOrAncestorReparsePoint(srcImg, null, true) ||
                        NativeWin32.IsPathOrAncestorReparsePoint(dstImg, null, true))
                    {
                        ModernDialog.ShowError(this, "Jalur Tidak Aman", "Lokasi sumber atau tujuan ditolak karena terdeteksi symlink/junction.");
                        return;
                    }
                    btnSave.IsEnabled = false;
                    footStatus.Foreground = UiTheme.TextMuted;
                    footStatus.Text = "Menyimpan gambar...";
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        Exception copyEx = null;
                        try
                        {
                            // V19-M10: Handle-verified copy refusing symlinks, junctions, and NTFS hard links (Links > 1)
                            string copyErr;
                            if (!NativeWin32.SafeCopyFileNoReparseOrHardLink(srcImg, dstImg, out copyErr))
                            {
                                throw new IOException(string.IsNullOrEmpty(copyErr) ? "Gagal menyalin gambar." : copyErr);
                            }
                        }
                        catch (Exception ex)
                        {
                            copyEx = ex;
                        }
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (!IsLoaded) return;
                            btnSave.IsEnabled = !string.IsNullOrEmpty(_imagePath) && File.Exists(_imagePath);
                            if (!IsVisible || (Owner != null && !Owner.IsVisible)) return;
                            if (copyEx != null)
                            {
                                footStatus.Foreground = UiTheme.RedFg;
                                footStatus.Text = "Gagal menyimpan gambar";
                                ModernDialog.ShowError(this, "Gagal Menyimpan", copyEx.Message);
                            }
                            else
                            {
                                footStatus.Foreground = UiTheme.GreenFg;
                                footStatus.Text = "Gambar tersimpan";
                                ModernDialog.ShowSuccess(this, "Gambar Disimpan", "Disimpan ke:\r\n" + dstImg);
                            }
                        }));
                    });
                }
            };
            footRight.Children.Add(btnSave);

            Button btnClose = UiTheme.MakePrimaryButton("Tutup", new Thickness(18, 0, 18, 0));
            btnClose.Height = 32;
            btnClose.Click += delegate { Close(); };
            footRight.Children.Add(btnClose);

            footDock.Children.Add(footRight);
            footDock.Children.Add(footStatus);
            footer.Child = footDock;
            root.Children.Add(footer);

            Border viewport = new Border
            {
                Background = UiTheme.BgInput,
                Padding = new Thickness(14)
            };
            if (loadedBitmap != null)
            {
                imgControl = new Image
                {
                    Source = loadedBitmap,
                    Stretch = Stretch.Uniform,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center,
                    Cursor = Cursors.Hand
                };
                RenderOptions.SetBitmapScalingMode(imgControl, BitmapScalingMode.HighQuality);
                imgControl.MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs me)
                {
                    if (me.ClickCount == 2) toggleZoom();
                };
                _previewImgRef = imgControl;
                imgScroll.Content = imgControl;
                viewport.Child = imgScroll;
            }
            else if (!string.IsNullOrEmpty(loadErr))
            {
                viewport.Child = new TextBlock
                {
                    Text = "Gagal memuat gambar: " + loadErr,
                    Foreground = UiTheme.RedFg,
                    FontSize = 12.5,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
            }
            else
            {
                viewport.Child = new TextBlock
                {
                    Text = "File gambar tidak tersedia.",
                    Foreground = UiTheme.TextMuted,
                    FontSize = 12.5,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
            }
            root.Children.Add(viewport);
            Content = root;

            KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Escape) Close();
            };
        }
    }
}
