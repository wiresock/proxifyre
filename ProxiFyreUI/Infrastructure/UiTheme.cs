using Microsoft.Win32;
using System;
using System.Drawing;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Windows.Forms;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// The appearance the user asked for. System follows the Windows light/dark apps setting;
    /// Light and Dark force a palette.
    /// </summary>
    public enum UiThemeMode
    {
        System = 0,
        Light = 1,
        Dark = 2
    }

    /// <summary>
    /// A resolved light or dark palette plus the logic that paints WinForms controls with it.
    /// The light palette is the stock WinForms appearance, so applying it restores the default
    /// look after a dark session.
    /// </summary>
    public sealed class UiTheme
    {
        private static UiTheme _current;

        /// <summary>
        /// The palette the running UI uses. MainForm resolves it once from its settings at
        /// startup and it then stays fixed until the next start, so the themed controls, the
        /// colors already applied to the control tree, and the short-lived child dialogs (rule
        /// editor, process picker, input dialogs, message boxes) can never disagree, even when
        /// Windows switches between light and dark while the GUI is open. Until MainForm sets
        /// it (e.g. a message box shown before the main window exists) it follows the Windows
        /// setting, read once.
        /// </summary>
        public static UiTheme Current
        {
            get { return _current ?? (_current = Resolve(UiThemeMode.System)); }
            set { _current = value ?? throw new ArgumentNullException(nameof(value)); }
        }

        public static UiTheme Light { get; } = new UiTheme(false);

        public static UiTheme Dark { get; } = new UiTheme(true);

        public bool IsDark { get; }

        /// <summary>Form, tab page, panel, and group box background.</summary>
        public Color Background { get; }

        /// <summary>Text box, list box, combo box, and grid background.</summary>
        public Color Surface { get; }

        public Color Text { get; }

        public Color SubtleText { get; }

        public Color ButtonBackground { get; }

        public Color GridLine { get; }

        /// <summary>Border color for buttons, group boxes, tabs, and the window frame in dark mode.</summary>
        public Color BorderColor { get; }

        public Color Selection { get; }

        public Color SelectionText { get; }

        public Color Success { get; }

        public Color Error { get; }

        public Color Warning { get; }

        /// <summary>Background for grid rows that carry validation warnings.</summary>
        public Color WarningBackground { get; }

        // Shared renderer that draws tool strips and context menus with the dark palette. Only
        // used in dark mode; light mode resets strips to the default (system) renderer.
        private ToolStripProfessionalRenderer _toolStripRenderer;

        // Owner-draw handlers for controls whose chrome is drawn by the OS (tab headers, group
        // box borders) and can't be recolored with a plain BackColor. Kept per theme so the
        // closures capture the right palette.
        private DrawItemEventHandler _tabDrawHandler;
        private PaintEventHandler _buttonPaintHandler;
        private PaintEventHandler _checkBoxPaintHandler;
        private DrawItemEventHandler _comboBoxDrawItemHandler;

        // Hooked to each control's HandleCreated so the OS dark-scrollbar attribute is applied
        // even when the native handle is created after ApplyTo runs (e.g. from the constructor).
        private static readonly EventHandler DarkScrollbarHandler = OnControlHandleCreatedInDarkMode;

        // Protected in Control, and the grids are stock DataGridViews.
        private static readonly PropertyInfo DoubleBufferedProperty = typeof(Control).GetProperty(
            "DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic);

        private UiTheme(bool isDark)
        {
            IsDark = isDark;
            if (isDark)
            {
                Background = Color.FromArgb(0x20, 0x21, 0x24);    // #202124 main window background
                Surface = Color.FromArgb(0x29, 0x2A, 0x2D);       // #292A2D table and content area
                Text = Color.FromArgb(0xE6, 0xE6, 0xE6);          // #E6E6E6 main text
                SubtleText = Color.FromArgb(0xA0, 0xA1, 0xA5);    // #A0A1A5 secondary/disabled text
                ButtonBackground = Color.FromArgb(0x35, 0x36, 0x3A); // #35363A buttons and tab surfaces
                GridLine = Color.FromArgb(0x50, 0x51, 0x58);      // #505158 gridlines
                BorderColor = Color.FromArgb(0x50, 0x51, 0x58);   // #505158 borders
                Selection = Color.FromArgb(0x16, 0x77, 0xC8);     // #1677C8 selected table row
                SelectionText = Color.White;                       // #FFFFFF selected-row text
                Success = Color.FromArgb(120, 200, 120);
                Error = Color.FromArgb(230, 120, 120);
                Warning = Color.FromArgb(220, 180, 90);
                WarningBackground = Color.FromArgb(70, 62, 38);
            }
            else
            {
                Background = SystemColors.Control;
                Surface = SystemColors.Window;
                Text = SystemColors.ControlText;
                SubtleText = SystemColors.GrayText;
                ButtonBackground = SystemColors.Control;
                GridLine = SystemColors.ControlDark;
                BorderColor = SystemColors.ControlDark;
                Selection = SystemColors.Highlight;
                SelectionText = SystemColors.HighlightText;
                Success = Color.DarkGreen;
                Error = Color.DarkRed;
                Warning = Color.DarkGoldenrod;
                WarningBackground = Color.FromArgb(255, 249, 222);
            }
        }

        /// <summary>
        /// Resolves a requested mode to a concrete palette. System reads the current Windows
        /// personalization on every call; callers that paint use <see cref="Current"/>, which
        /// is resolved once, instead of calling this repeatedly.
        /// </summary>
        public static UiTheme Resolve(UiThemeMode mode)
        {
            return Resolve(mode, SystemInformation.HighContrast, GetSystemUsesDarkTheme, GetWindowsBuildNumber());
        }

        /// <summary>
        /// Windows 10 version 1809, the first build on which the window frame and title bar
        /// can be drawn dark (see <see cref="SetImmersiveDarkMode"/>).
        /// </summary>
        internal const int FirstBuildWithDarkWindowFrame = 17763;

        /// <summary>
        /// The resolution rule behind <see cref="Resolve(UiThemeMode)"/>, with the Windows
        /// state passed in. When a Windows high-contrast theme is active, System resolves to
        /// the light palette whatever the apps mode says: the light palette is made of system
        /// colors and stock controls, so it follows the user's contrast scheme, while the dark
        /// palette is fixed RGB values that would override it. System also resolves to the
        /// light palette on Windows builds before
        /// <see cref="FirstBuildWithDarkWindowFrame"/>: the apps mode setting is older than
        /// the dark window frame, and following it there would put a dark client area into a
        /// light title bar without the user having asked this application for it. An explicit
        /// Dark choice is still honored in both cases.
        /// </summary>
        internal static UiTheme Resolve(UiThemeMode mode, bool highContrast, Func<bool> systemUsesDarkTheme,
            int windowsBuildNumber)
        {
            switch (mode)
            {
                case UiThemeMode.Dark:
                    return Dark;
                case UiThemeMode.Light:
                    return Light;
                default:
                    return !highContrast &&
                           windowsBuildNumber >= FirstBuildWithDarkWindowFrame &&
                           systemUsesDarkTheme()
                        ? Dark
                        : Light;
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct OsVersionInfo
        {
            public int Size;
            public int MajorVersion;
            public int MinorVersion;
            public int BuildNumber;
            public int PlatformId;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string ServicePack;
        }

        [DllImport("ntdll.dll")]
        private static extern int RtlGetVersion(ref OsVersionInfo versionInfo);

        /// <summary>
        /// The build number of the running Windows (7601 for Windows 7 SP1, 17763 for
        /// Windows 10 version 1809), or 0 when it cannot be read. Unlike
        /// Environment.OSVersion, RtlGetVersion does not depend on the compatibility section
        /// of the manifest of the process that hosts this assembly.
        /// </summary>
        internal static int GetWindowsBuildNumber()
        {
            try
            {
                var info = new OsVersionInfo { Size = Marshal.SizeOf(typeof(OsVersionInfo)) };
                return RtlGetVersion(ref info) == 0 ? info.BuildNumber : 0;
            }
            catch (EntryPointNotFoundException)
            {
                return 0;
            }
            catch (DllNotFoundException)
            {
                return 0;
            }
        }

        private const string PersonalizeKeyPath =
            @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

        private const int WtsCurrentSession = -1;
        internal const int WtsUserName = 5;
        internal const int WtsDomainName = 7;

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(
            IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        /// <summary>
        /// Reads the Windows "Let apps use light or dark mode" personalization
        /// (AppsUseLightTheme; 0 means dark) of the user whose desktop the GUI is shown on.
        /// The GUI runs elevated, and when a standard user elevates with a separate
        /// administrator account the process's own HKEY_CURRENT_USER is that administrator's,
        /// not the desktop user's. Falls back to the process account when the desktop user
        /// cannot be determined, and to light when the value is missing or unreadable (older
        /// Windows builds, locked-down accounts).
        /// </summary>
        public static bool GetSystemUsesDarkTheme()
        {
            try
            {
                var sid = GetOtherDesktopUserSid();
                if (sid != null)
                {
                    // Present only while that user's registry hive is loaded, which it is
                    // while they are signed in.
                    using (var hive = Registry.Users.OpenSubKey(sid))
                    {
                        if (hive != null)
                        {
                            using (var key = hive.OpenSubKey(PersonalizeKeyPath))
                                return ReadUsesDarkTheme(key);
                        }
                    }
                }
            }
            catch
            {
                // Fall back to the process account below.
            }

            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(PersonalizeKeyPath))
                    return ReadUsesDarkTheme(key);
            }
            catch
            {
                return false;
            }
        }

        internal static bool ReadUsesDarkTheme(RegistryKey personalizeKey)
        {
            var value = personalizeKey?.GetValue("AppsUseLightTheme");
            return value is int intValue && intValue == 0;
        }

        /// <summary>
        /// The SID of the user signed in to this process's session when that is a different
        /// account than the one the process runs as; null when they are the same account or
        /// the session has no user.
        /// </summary>
        private static string GetOtherDesktopUserSid()
        {
            var user = QuerySessionString(WtsUserName);
            if (string.IsNullOrEmpty(user))
                return null;
            var domain = QuerySessionString(WtsDomainName) ?? string.Empty;
            if (string.Equals(user, Environment.UserName, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(domain, Environment.UserDomainName, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            return FindUserHive(Registry.Users, user, domain);
        }

        /// <summary>
        /// Finds the loaded registry hive (named by SID) of a signed-in user by the user and
        /// domain names recorded in the hive's volatile environment at sign-in. This is a
        /// local registry read: unlike a name-to-SID lookup it cannot wait on an unreachable
        /// domain controller. Returns null when no hive, or more than one, fits.
        /// </summary>
        internal static string FindUserHive(RegistryKey users, string user, string domain)
        {
            string byName = null;
            var byNameCount = 0;
            foreach (var hive in users.GetSubKeyNames())
            {
                try
                {
                    using (var environment = users.OpenSubKey(hive + @"\Volatile Environment"))
                    {
                        if (!string.Equals(environment?.GetValue("USERNAME") as string, user,
                                StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        if (string.Equals(environment.GetValue("USERDOMAIN") as string ?? string.Empty,
                                domain ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                        {
                            return hive;
                        }

                        byName = hive;
                        byNameCount++;
                    }
                }
                catch (SecurityException)
                {
                    // Not readable for this account; not the hive of a signed-in user we can use.
                }
                catch (UnauthorizedAccessException)
                {
                }
            }

            // The recorded domain can differ in form from the session's (for example for
            // accounts tied to an online identity); a unique user name is still unambiguous.
            return byNameCount == 1 ? byName : null;
        }

        /// <summary>
        /// A string property of this process's terminal session, or null when unavailable.
        /// </summary>
        internal static string QuerySessionString(int infoClass)
        {
            if (!WTSQuerySessionInformation(IntPtr.Zero, WtsCurrentSession, infoClass, out var buffer, out _))
                return null;
            try
            {
                return Marshal.PtrToStringUni(buffer);
            }
            finally
            {
                WTSFreeMemory(buffer);
            }
        }

        /// <summary>
        /// Paints <paramref name="root"/> and every control it contains with this theme.
        /// Controls that carry deliberate colors (hint labels, warnings) must re-apply those
        /// afterwards from the palette.
        /// </summary>
        public void ApplyTo(Control root)
        {
            if (root == null)
                return;

            ApplyToControlRecursive(root);
        }

        /// <summary>
        /// Themes a menu strip or context menu. These are components, not part of a form's
        /// control tree, so <see cref="ApplyTo"/> never reaches them.
        /// </summary>
        public void ApplyToToolStrip(ToolStrip strip)
        {
            if (strip == null)
                return;

            ThemeToolStrip(strip);
        }

        /// <summary>
        /// Asks the desktop window manager to draw the form's title bar and window frame in the
        /// dark theme (Windows 10 1809+). No-op on older builds or before the handle exists.
        /// </summary>
        public void ApplyToForm(Form form)
        {
            if (form == null || !form.IsHandleCreated)
                return;

            SetImmersiveDarkMode(form.Handle, IsDark);
        }

        /// <summary>
        /// Prepares a form's window for this theme. The title bar and the window frame are
        /// drawn by the desktop window manager and can only be themed once the native handle
        /// exists, which for a form themed in its constructor is later than this call. In the
        /// dark theme the form is also kept out of sight until its first frame is painted: a
        /// new window has no content until its controls have handled their first paint
        /// messages, one by one, and until then it shows as a white flash that fills in piece
        /// by piece.
        /// </summary>
        internal void PrepareForm(Form form)
        {
            ApplyToForm(form);
            // Shared handlers, removed before they are added, for the same reasons as in
            // ApplyDarkScrollbars.
            form.HandleCreated -= DarkFormHandleHandler;
            form.Shown -= DarkFormShownHandler;
            if (IsDark)
            {
                form.HandleCreated += DarkFormHandleHandler;
                form.Shown += DarkFormShownHandler;
            }
        }

        private static readonly EventHandler DarkFormHandleHandler = OnFormHandleCreatedInDarkMode;
        private static readonly EventHandler DarkFormShownHandler = OnFormShownInDarkMode;

        private static void OnFormHandleCreatedInDarkMode(object sender, EventArgs e)
        {
            var form = (Form)sender;
            Dark.ApplyToForm(form);
            // Shown is raised only once. A handle that is re-created later must not be cloaked,
            // because nothing would uncloak it.
            if (form.TopLevel && !form.RecreatingHandle)
                SetCloak(form.Handle, true);
        }

        // Runs before the form's own work in OnShown (after base.OnShown) and before any later
        // Shown handler. It has to: a dialog inherits the cloak of its owner, so a message box
        // shown by that work would be invisible and the application would look hung.
        private static void OnFormShownInDarkMode(object sender, EventArgs e)
        {
            PaintAndUncloak((Form)sender);
        }

        /// <summary>
        /// Brings a hidden form back. It has to be painted again, and Shown is not raised for
        /// it a second time, so in the dark theme it is cloaked here until that is done.
        /// <paramref name="show"/> makes the form visible.
        /// </summary>
        internal void ShowAgain(Form form, Action show)
        {
            if (!IsDark || form.Visible || !form.IsHandleCreated)
            {
                show();
                return;
            }

            SetCloak(form.Handle, true);
            try
            {
                show();
            }
            finally
            {
                PaintAndUncloak(form);
            }
        }

        /// <summary>
        /// Paints the form and every control in it now, instead of when their paint messages
        /// arrive, and then lets the desktop window manager show the finished frame.
        /// </summary>
        private static void PaintAndUncloak(Form form)
        {
            if (!form.IsHandleCreated)
                return;

            var handle = form.Handle;
            try
            {
                RedrawWindow(handle, IntPtr.Zero, IntPtr.Zero,
                    RdwInvalidate | RdwErase | RdwAllChildren | RdwUpdateNow);
            }
            finally
            {
                SetCloak(handle, false);
            }
        }

        /// <summary>
        /// Shows every open form that is still cloaked, however far it is painted. For an
        /// exception that interrupts <see cref="PaintAndUncloak"/>, on the UI thread.
        /// </summary>
        internal static void UncloakOpenForms()
        {
            foreach (Form form in Application.OpenForms)
            {
                if (form.IsHandleCreated)
                    SetCloak(form.Handle, false);
            }
        }

        /// <summary>
        /// Cloaks or uncloaks a window: a cloaked window is visible to itself and paints as
        /// usual, but the desktop window manager does not show it. Returns false where that is
        /// not supported (Windows 7); the window is then simply shown as it is painted.
        /// </summary>
        internal static bool SetCloak(IntPtr handle, bool cloak)
        {
            int value = cloak ? 1 : 0;
            return DwmSetWindowAttribute(handle, DwmCloak, ref value, sizeof(int)) == 0;
        }

        /// <summary>
        /// Sets the DWM immersive dark mode attribute on a window. The documented attribute
        /// (20) exists from Windows 10 2004; builds 1809 to 1909 use the earlier, undocumented
        /// attribute 19 for the same thing, so it is tried when the first one is rejected.
        /// Older builds reject both and keep the light frame.
        /// </summary>
        internal static void SetImmersiveDarkMode(IntPtr handle, bool dark)
        {
            if (handle == IntPtr.Zero)
                return;

            int value = dark ? 1 : 0;
            if (DwmSetWindowAttribute(handle, DwmUseImmersiveDarkMode, ref value, sizeof(int)) != 0)
                DwmSetWindowAttribute(handle, DwmUseImmersiveDarkModeBefore2004, ref value, sizeof(int));
        }

        /// <summary>
        /// Asks the desktop window manager to draw the control's native scrollbars in the dark
        /// theme (Windows 10 2004+). RichTextBox, ListBox, and similar controls draw their
        /// scrollbars via the OS, so the immersive dark mode attribute recolors them.
        /// Managed-drawn scrollbars (e.g. DataGridView) are unaffected and need owner drawing.
        /// No-op before the handle exists; the HandleCreated hook covers later-created handles.
        /// </summary>
        private void ApplyDarkScrollbars(Control control)
        {
            if (control.IsHandleCreated)
                ApplyDarkScrollbarsToHandle(control.Handle);
            // One shared handler, removed before it is added: a control themed more than once
            // (a grid is visited twice per pass) must not collect a handler per visit, and the
            // light theme must take the dark theme's handler off again.
            control.HandleCreated -= DarkScrollbarHandler;
            if (IsDark)
                control.HandleCreated += DarkScrollbarHandler;
        }

        private static void OnControlHandleCreatedInDarkMode(object sender, EventArgs e)
        {
            if (sender is Control control)
                Dark.ApplyDarkScrollbarsToHandle(control.Handle);
        }

        /// <summary>
        /// Recolors a control's native scrollbars in dark mode using both the immersive dark
        /// mode DWM attribute (Windows 10 2004+) and the SetWindowTheme dark sub-app (Windows
        /// 10 1903+). Either API alone can be ignored depending on the build, so both are set.
        /// </summary>
        private void ApplyDarkScrollbarsToHandle(IntPtr handle)
        {
            if (handle == IntPtr.Zero)
                return;

            SetImmersiveDarkMode(handle, IsDark);
            if (IsDark)
                SetWindowTheme(handle, "DarkMode_Explorer", null);
        }

        private DrawItemEventHandler TabDrawHandler
        {
            get
            {
                if (_tabDrawHandler == null)
                    _tabDrawHandler = OnTabDrawItem;
                return _tabDrawHandler;
            }
        }

        private PaintEventHandler ButtonPaintHandler
        {
            get
            {
                if (_buttonPaintHandler == null)
                    _buttonPaintHandler = OnButtonPaint;
                return _buttonPaintHandler;
            }
        }

        private PaintEventHandler CheckBoxPaintHandler
        {
            get
            {
                if (_checkBoxPaintHandler == null)
                    _checkBoxPaintHandler = OnCheckBoxPaint;
                return _checkBoxPaintHandler;
            }
        }

        private DrawItemEventHandler ComboBoxDrawItemHandler
        {
            get
            {
                if (_comboBoxDrawItemHandler == null)
                    _comboBoxDrawItemHandler = OnComboBoxDrawItem;
                return _comboBoxDrawItemHandler;
            }
        }

        private void OnTabDrawItem(object sender, DrawItemEventArgs e)
        {
            var tabControl = (TabControl)sender;
            if (e.Index < 0 || e.Index >= tabControl.TabPages.Count)
                return;

            var rect = tabControl.GetTabRect(e.Index);
            var selected = e.Index == tabControl.SelectedIndex;
            using (var background = new SolidBrush(ButtonBackground))
                e.Graphics.FillRectangle(background, rect);
            using (var border = new Pen(BorderColor))
                e.Graphics.DrawRectangle(border, rect.X, rect.Y, rect.Width - 1, rect.Height - 1);

            if (selected)
            {
                // A short accent line along the bottom edge marks the active tab.
                using (var accent = new Pen(Selection, 2))
                    e.Graphics.DrawLine(accent, rect.X, rect.Bottom - 2, rect.Right - 1, rect.Bottom - 2);
            }

            var page = tabControl.TabPages[e.Index];
            using (var textBrush = new SolidBrush(selected ? Text : SubtleText))
            {
                var size = e.Graphics.MeasureString(page.Text, tabControl.Font);
                var x = rect.X + (rect.Width - size.Width) / 2f;
                var y = rect.Y + (rect.Height - size.Height) / 2f;
                e.Graphics.DrawString(page.Text, tabControl.Font, textBrush, x, y);
            }
        }

        private void OnButtonPaint(object sender, PaintEventArgs e)
        {
            var button = (Button)sender;
            // An enabled flat button already renders correctly from its BackColor, ForeColor
            // and FlatAppearance, including the hover, pressed, focus and default-button
            // visuals; painting over it here would erase those. Only the disabled state needs
            // help: the stock renderer derives an unreadable text color from the dark surface.
            if (button.Enabled)
                return;

            var rect = button.ClientRectangle;
            using (var background = new SolidBrush(Color.FromArgb(0x2A, 0x2B, 0x2F)))
                e.Graphics.FillRectangle(background, rect);
            using (var border = new Pen(BorderColor))
                e.Graphics.DrawRectangle(border, 0, 0, rect.Width - 1, rect.Height - 1);
            TextRenderer.DrawText(e.Graphics, button.Text, button.Font, rect, SubtleText,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }

        private void OnCheckBoxPaint(object sender, PaintEventArgs e)
        {
            var checkBox = (CheckBox)sender;
            var glyphSize = Math.Max(13, checkBox.Font.Height - 4);
            var glyphRect = new Rectangle(0, (checkBox.ClientSize.Height - glyphSize) / 2, glyphSize, glyphSize);
            using (var background = new SolidBrush(Surface))
                e.Graphics.FillRectangle(background, glyphRect);
            using (var border = new Pen(BorderColor))
                e.Graphics.DrawRectangle(border, glyphRect);
            if (checkBox.Checked)
            {
                using (var check = new Pen(Selection, 2))
                {
                    e.Graphics.DrawLines(check, new[]
                    {
                        new Point(glyphRect.Left + 2, glyphRect.Top + glyphSize / 2),
                        new Point(glyphRect.Left + glyphSize / 2 - 1, glyphRect.Bottom - 3),
                        new Point(glyphRect.Right - 2, glyphRect.Top + 2)
                    });
                }
            }
        }

        // Items are data (rule ids, application paths), not captions: an ampersand is shown
        // as is, like the stock combo box does, instead of marking a mnemonic.
        private const TextFormatFlags ComboBoxItemFlags =
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
            TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;

        private void OnComboBoxDrawItem(object sender, DrawItemEventArgs e)
        {
            var comboBox = (ComboBox)sender;
            if (e.Index < 0 || e.Index >= comboBox.Items.Count)
            {
                // A combo box with no selection still gets its closed box drawn (index -1).
                // Fill it, or the light stock face stays visible.
                using (var background = new SolidBrush(comboBox.Enabled ? Surface : Color.FromArgb(0x23, 0x24, 0x26)))
                    e.Graphics.FillRectangle(background, e.Bounds);
                return;
            }

            // GetItemText honors DisplayMember and FormatString like the stock drawing does.
            var text = comboBox.GetItemText(comboBox.Items[e.Index]);

            if (!comboBox.DroppedDown)
            {
                // Closed display box: draw the item on the surface with no highlight, dimmed
                // like a disabled text box when the combo box is disabled.
                var enabled = comboBox.Enabled;
                using (var background = new SolidBrush(enabled ? Surface : Color.FromArgb(0x23, 0x24, 0x26)))
                    e.Graphics.FillRectangle(background, e.Bounds);
                TextRenderer.DrawText(e.Graphics, text, comboBox.Font, e.Bounds, enabled ? Text : SubtleText,
                    ComboBoxItemFlags);
                return;
            }

            // Open list: drive the highlight from the item's own state so only the selected
            // row (which follows the pointer in a DropDownList) is lit. Comparing against
            // SelectedIndex left stale highlights behind as the pointer moved, making several
            // rows look selected.
            bool highlighted = (e.State & DrawItemState.Selected) != 0;
            using (var background = new SolidBrush(highlighted ? Selection : Surface))
                e.Graphics.FillRectangle(background, e.Bounds);
            var textColor = highlighted ? SelectionText : Text;
            TextRenderer.DrawText(e.Graphics, text, comboBox.Font, e.Bounds, textColor,
                ComboBoxItemFlags);
        }

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int attributeValue, int attributeSize);

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
        private static extern int SetWindowTheme(IntPtr hwnd, string subAppName, string subIdList);

        private const int DwmUseImmersiveDarkMode = 20;
        private const int DwmUseImmersiveDarkModeBefore2004 = 19;
        private const int DwmCloak = 13;

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RedrawWindow(IntPtr hwnd, IntPtr updateRect, IntPtr updateRegion, uint flags);

        private const uint RdwInvalidate = 0x0001;
        private const uint RdwErase = 0x0004;
        private const uint RdwAllChildren = 0x0080;
        private const uint RdwUpdateNow = 0x0100;

        private void ApplyToControlRecursive(Control control)
        {
            ApplyToControl(control);
            // DarkTextBox manages its inner TextBox's colors itself (enabled/readonly state);
            // recursing into it would let the plain TextBox case overwrite those colors.
            if (control is DarkTextBox)
                return;
            foreach (Control child in control.Controls)
                ApplyToControlRecursive(child);
        }

        private DataGridViewCellStyle WithHeaderColors(DataGridViewCellStyle style)
        {
            return new DataGridViewCellStyle(style)
            {
                BackColor = Background,
                ForeColor = Text,
                SelectionBackColor = Selection,
                SelectionForeColor = SelectionText
            };
        }

        private void ThemeToolStrip(ToolStrip strip)
        {
            if (IsDark)
            {
                strip.BackColor = Background;
                strip.ForeColor = Text;
                strip.Renderer = ToolStripRenderer;
            }
            else
            {
                strip.BackColor = Color.Empty;
                strip.ForeColor = Color.Empty;
                // Restore the stock render mode rather than clearing the renderer: a null
                // renderer means the manager's professional renderer, but a StatusStrip is
                // system-rendered by default.
                strip.RenderMode = strip is StatusStrip
                    ? ToolStripRenderMode.System
                    : ToolStripRenderMode.ManagerRenderMode;
            }
        }

        private ToolStripProfessionalRenderer ToolStripRenderer
        {
            get
            {
                if (_toolStripRenderer == null)
                    _toolStripRenderer = new DarkToolStripRenderer(this);
                return _toolStripRenderer;
            }
        }

        /// <summary>
        /// Forces a control to a dark surface: sets UseVisualStyleBackColor to false (where the
        /// property exists) so the OS visual style does not override the BackColor, then sets
        /// the BackColor to the dark background. Applied as a blanket before per-type refinement
        /// so no control is left with the OS-default white surface.
        /// </summary>
        private void ForceDarkSurface(Control control)
        {
            var property = control.GetType().GetProperty("UseVisualStyleBackColor");
            if (property != null && property.CanWrite)
                property.SetValue(control, false, null);
            control.BackColor = Background;
        }

        private void ApplyToControl(Control control)
        {
            // A grid paints itself cell by cell. A ListBox is painted by Windows, so the property
            // has no effect on it.
            if (control is DataGridView)
                DoubleBufferedProperty.SetValue(control, true, null);

            if (IsDark)
            {
                // Blanket: force every control to a dark surface so no OS-default white shows
                // through. The per-type switch below refines specific controls afterwards.
                ForceDarkSurface(control);
                switch (control)
                {
                    case Form form:
                        form.BackColor = Background;
                        form.ForeColor = Text;
                        PrepareForm(form);
                        break;
                    case DataGridView grid:
                        grid.BackgroundColor = Surface;
                        grid.GridColor = GridLine;
                        // Remove the harsh white outer frame the OS draws around the grid.
                        grid.BorderStyle = BorderStyle.None;
                        grid.DefaultCellStyle.BackColor = Surface;
                        grid.DefaultCellStyle.ForeColor = Text;
                        grid.DefaultCellStyle.SelectionBackColor = Selection;
                        grid.DefaultCellStyle.SelectionForeColor = SelectionText;
                        grid.EnableHeadersVisualStyles = false;
                        grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
                        // Recolor copies of the existing header styles rather than replacing
                        // them: the stock column header style also carries wrapping, alignment
                        // and the font, and a bare style would stop header text from wrapping.
                        grid.ColumnHeadersDefaultCellStyle = WithHeaderColors(grid.ColumnHeadersDefaultCellStyle);
                        grid.RowHeadersDefaultCellStyle = WithHeaderColors(grid.RowHeadersDefaultCellStyle);
                        // Force dark scrollbars on the grid's native handle (Windows 10 1903+).
                        ApplyDarkScrollbars(grid);
                        break;
                    case ComboBox comboBox:
                        comboBox.BackColor = Surface;
                        comboBox.ForeColor = Text;
                        comboBox.DrawMode = DrawMode.OwnerDrawFixed;
                        comboBox.DrawItem -= ComboBoxDrawItemHandler;
                        comboBox.DrawItem += ComboBoxDrawItemHandler;
                        break;
                    case RichTextBox richTextBox:
                        richTextBox.BackColor = Surface;
                        richTextBox.ForeColor = Text;
                        // Remove the light 3D frame the OS draws around the box; it lives in
                        // the non-client area and cannot be recolored. A DarkBorderPanel host
                        // supplies a themed border instead.
                        richTextBox.BorderStyle = BorderStyle.None;
                        break;
                    case DarkTextBox darkTextBox:
                        // DarkTextBox (a Panel wrapping a borderless TextBox) manages its own
                        // colors and border; refresh them for the current theme.
                        darkTextBox.RefreshThemeColors();
                        break;
                    case TextBox textBox:
                        textBox.BackColor = Surface;
                        textBox.ForeColor = Text;
                        break;
                    case ListBox listBox:
                        listBox.BackColor = Surface;
                        listBox.ForeColor = Text;
                        // Remove the light etched frame the OS draws around the list. A
                        // DarkListBox keeps a 1px frame, which it repaints in the border
                        // color; without any frame the list is invisible on its page, which
                        // has the same surface color.
                        listBox.BorderStyle = listBox is DarkListBox ? BorderStyle.FixedSingle : BorderStyle.None;
                        break;
                    case GroupBox groupBox:
                        // DarkGroupBox (a GroupBox subclass) owner-draws its own border and
                        // caption in dark mode; only the surface and text colors are set here.
                        groupBox.BackColor = Surface;
                        groupBox.ForeColor = Text;
                        break;
                    case Button button:
                        button.UseVisualStyleBackColor = false;
                        button.FlatStyle = FlatStyle.Flat;
                        button.FlatAppearance.BorderColor = BorderColor;
                        button.FlatAppearance.BorderSize = 1;
                        button.FlatAppearance.MouseOverBackColor = Color.FromArgb(0x42, 0x43, 0x48); // #424348
                        button.FlatAppearance.MouseDownBackColor = Color.FromArgb(0x2A, 0x2B, 0x2F); // #2A2B2F
                        button.BackColor = ButtonBackground;
                        button.ForeColor = Text;
                        button.Paint -= ButtonPaintHandler;
                        button.Paint += ButtonPaintHandler;
                        break;
                    case Label label:
                        // No explicit BackColor: the label takes its container's color, which
                        // is the window background on the form but the lighter surface on tab
                        // pages and group boxes. A fixed color shows as a darker box there.
                        label.BackColor = Color.Empty;
                        label.ForeColor = Text;
                        break;
                    case CheckBox checkBox:
                        checkBox.UseVisualStyleBackColor = false;
                        // As for labels: follow the container's color.
                        checkBox.BackColor = Color.Empty;
                        checkBox.ForeColor = Text;
                        checkBox.Paint -= CheckBoxPaintHandler;
                        checkBox.Paint += CheckBoxPaintHandler;
                        break;
                    case TabControl tabControl:
                        tabControl.BackColor = Surface;
                        tabControl.DrawMode = TabDrawMode.OwnerDrawFixed;
                        tabControl.DrawItem -= TabDrawHandler;
                        tabControl.DrawItem += TabDrawHandler;
                        (tabControl as DarkTabControl)?.ApplyTheme(true);
                        break;
                    case TabPage tabPage:
                        tabPage.UseVisualStyleBackColor = false;
                        tabPage.BackColor = Surface;
                        tabPage.ForeColor = Text;
                        break;
                    case ToolStrip toolStrip:
                        // Covers StatusStrip (a ToolStrip) too. The stock renderer draws a
                        // light system border (a white top line); the themed professional
                        // renderer draws it with the dark palette.
                        ThemeToolStrip(toolStrip);
                        break;
                    case DarkBorderPanel borderPanel:
                        borderPanel.ApplyTheme(this);
                        break;
                    case Panel panel:
                        // Layout panels (toolbars, button rows) follow their container's color
                        // like labels do.
                        panel.BackColor = Color.Empty;
                        break;
                    case ProgressBar progressBar:
                        progressBar.BackColor = Surface;
                        (progressBar as DarkProgressBar)?.ApplyTheme(this);
                        break;
                    case NumericUpDown numericUpDown:
                        numericUpDown.BackColor = Surface;
                        numericUpDown.ForeColor = Text;
                        // The border style is kept: it reserves the 2px ring around the inner
                        // edit and spin buttons in which DarkNumericUpDown paints its themed
                        // border over the light stock one, and it keeps the stock height.
                        // Without it the children cover the whole client area and clip that
                        // border away.
                        break;
                }
            }
            else
            {
                // Restore the stock appearance; Color.Empty means "use the control default".
                switch (control)
                {
                    case Form form:
                        form.BackColor = Color.Empty;
                        form.ForeColor = Color.Empty;
                        PrepareForm(form);
                        break;
                    case DataGridView grid:
                        // DataGridView rejects Color.Empty for these, so restore the stock
                        // defaults rather than an empty value.
                        // The cell and header styles are left as they are: they hold the stock
                        // defaults (header wrapping, alignment, font), not just colors, and a
                        // bare replacement style would drop those.
                        grid.BackgroundColor = SystemColors.Window;
                        grid.GridColor = SystemColors.ControlDark;
                        grid.EnableHeadersVisualStyles = true;
                        grid.BorderStyle = BorderStyle.FixedSingle;
                        break;
                    case ComboBox comboBox:
                        comboBox.BackColor = Color.Empty;
                        comboBox.ForeColor = Color.Empty;
                        comboBox.DrawMode = DrawMode.Normal;
                        comboBox.DrawItem -= ComboBoxDrawItemHandler;
                        break;
                    case RichTextBox richTextBox:
                        // Not Color.Empty: a read-only RichTextBox falls back to the gray
                        // control color, while the log view is designed with a window-colored
                        // surface.
                        richTextBox.BackColor = Surface;
                        richTextBox.ForeColor = Color.Empty;
                        richTextBox.BorderStyle = BorderStyle.Fixed3D;
                        break;
                    case DarkTextBox darkTextBox:
                        // Restore stock colors for the inner TextBox in light mode.
                        darkTextBox.RefreshThemeColors();
                        break;
                    case TextBox textBox:
                        textBox.BackColor = Color.Empty;
                        textBox.ForeColor = Color.Empty;
                        break;
                    case ListBox listBox:
                        listBox.BackColor = Color.Empty;
                        listBox.ForeColor = Color.Empty;
                        listBox.BorderStyle = BorderStyle.Fixed3D;
                        break;
                    case GroupBox groupBox:
                        groupBox.BackColor = Color.Empty;
                        groupBox.ForeColor = Color.Empty;
                        break;
                    case Button button:
                        button.FlatStyle = FlatStyle.Standard;
                        button.FlatAppearance.BorderColor = Color.Empty;
                        button.FlatAppearance.BorderSize = 0;
                        button.FlatAppearance.MouseOverBackColor = Color.Empty;
                        button.FlatAppearance.MouseDownBackColor = Color.Empty;
                        button.BackColor = Color.Empty;
                        button.ForeColor = Color.Empty;
                        // Last: assigning BackColor (even Color.Empty) turns this off, and
                        // without it the button loses its themed face and hover fill.
                        button.UseVisualStyleBackColor = true;
                        button.Paint -= ButtonPaintHandler;
                        break;
                    case Label label:
                        label.ForeColor = Color.Empty;
                        break;
                    case CheckBox checkBox:
                        checkBox.BackColor = Color.Empty;
                        checkBox.ForeColor = Color.Empty;
                        // Last: assigning BackColor turns this off.
                        checkBox.UseVisualStyleBackColor = true;
                        checkBox.Paint -= CheckBoxPaintHandler;
                        break;
                    case TabControl tabControl:
                        tabControl.BackColor = Color.Empty;
                        tabControl.DrawMode = TabDrawMode.Normal;
                        tabControl.DrawItem -= TabDrawHandler;
                        (tabControl as DarkTabControl)?.ApplyTheme(false);
                        break;
                    case TabPage tabPage:
                        tabPage.BackColor = Color.Empty;
                        tabPage.ForeColor = Color.Empty;
                        // Last: assigning BackColor turns this off, which would leave the page
                        // gray instead of the themed tab surface.
                        tabPage.UseVisualStyleBackColor = true;
                        break;
                    case ToolStrip toolStrip:
                        // Covers StatusStrip (a ToolStrip) too. ThemeToolStrip restores the
                        // stock renderer and colors in light mode.
                        ThemeToolStrip(toolStrip);
                        break;
                    case DarkBorderPanel borderPanel:
                        borderPanel.ApplyTheme(this);
                        break;
                    case Panel panel:
                        panel.BackColor = Color.Empty;
                        break;
                    case ProgressBar progressBar:
                        progressBar.BackColor = Color.Empty;
                        (progressBar as DarkProgressBar)?.ApplyTheme(this);
                        break;
                    case NumericUpDown numericUpDown:
                        numericUpDown.BackColor = Color.Empty;
                        numericUpDown.ForeColor = Color.Empty;
                        numericUpDown.BorderStyle = BorderStyle.Fixed3D;
                        break;
                }
            }

            // Recolor native scrollbars (RichTextBox, ListBox, ...) via the OS immersive dark
            // mode attribute. Applied to every control so no scrollable surface is missed.
            ApplyDarkScrollbars(control);
        }

        /// <summary>
        /// Draws tool strips and context menus with the dark palette. The default professional
        /// renderer uses light system colors, so a dark menu needs an explicit color table.
        /// </summary>
        /// <summary>
        /// A professional renderer that replaces the light 3D border the stock renderer draws
        /// around a StatusStrip (a white top line in dark mode) with a single dark line. Other
        /// tool strips and menus keep the stock professional rendering with the dark palette.
        /// </summary>
        private sealed class DarkToolStripRenderer : ToolStripProfessionalRenderer
        {
            private readonly UiTheme _theme;

            public DarkToolStripRenderer(UiTheme theme)
                : base(new DarkProfessionalColorTable(theme))
            {
                _theme = theme;
            }

            protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
            {
                if (e.ToolStrip is StatusStrip)
                {
                    using (var pen = new Pen(_theme.BorderColor))
                        e.Graphics.DrawLine(
                            pen,
                            e.AffectedBounds.Left,
                            e.AffectedBounds.Top,
                            e.AffectedBounds.Right - 1,
                            e.AffectedBounds.Top);
                    return;
                }

                base.OnRenderToolStripBorder(e);
            }

            protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
            {
                // The stock renderers draw a disabled item's text in the system gray whatever
                // color is asked for, which is close to unreadable on the dark menu.
                if (e.Item == null || e.Item.Enabled || e.TextDirection != ToolStripTextDirection.Horizontal)
                {
                    base.OnRenderItemText(e);
                    return;
                }

                TextRenderer.DrawText(e.Graphics, e.Text, e.TextFont, e.TextRectangle, _theme.SubtleText, e.TextFormat);
            }
        }

        private sealed class DarkProfessionalColorTable : ProfessionalColorTable
        {
            private readonly UiTheme _theme;

            public DarkProfessionalColorTable(UiTheme theme)
            {
                _theme = theme;
            }

            public override Color ToolStripGradientBegin => _theme.Background;
            public override Color ToolStripGradientMiddle => _theme.Background;
            public override Color ToolStripGradientEnd => _theme.Background;
            public override Color ToolStripBorder => _theme.GridLine;
            public override Color ToolStripDropDownBackground => _theme.Background;
            public override Color ImageMarginGradientBegin => _theme.Background;
            public override Color ImageMarginGradientMiddle => _theme.Background;
            public override Color ImageMarginGradientEnd => _theme.Background;
            public override Color MenuBorder => _theme.GridLine;
            public override Color MenuItemSelected => _theme.Selection;
            public override Color MenuItemSelectedGradientBegin => _theme.Selection;
            public override Color MenuItemSelectedGradientEnd => _theme.Selection;
            public override Color MenuItemPressedGradientBegin => _theme.Selection;
            public override Color MenuItemPressedGradientEnd => _theme.Selection;
            public override Color MenuItemBorder => _theme.GridLine;
            public override Color SeparatorDark => _theme.GridLine;
            public override Color SeparatorLight => _theme.GridLine;
        }
    }
}
