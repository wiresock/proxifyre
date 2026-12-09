using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ProxiFyreUI.Infrastructure
{
    public static class DarkThemeHelper
    {
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

        public static readonly Color BackgroundColor = Color.FromArgb(32, 32, 32);
        public static readonly Color HeaderColor = Color.FromArgb(25, 25, 25);
        public static readonly Color SurfaceColor = Color.FromArgb(43, 43, 43);
        public static readonly Color SurfaceHoverColor = Color.FromArgb(56, 56, 56);
        public static readonly Color DisabledSurfaceColor = Color.FromArgb(36, 36, 36);
        public static readonly Color BorderColor = Color.FromArgb(68, 68, 68);
        public static readonly Color TextColor = Color.FromArgb(240, 240, 240);
        public static readonly Color MutedTextColor = Color.FromArgb(150, 150, 150);
        public static readonly Color AccentColor = Color.FromArgb(0, 120, 212);

        public static Color SuccessTextColor => IsDarkActive ? Color.FromArgb(108, 203, 95) : Color.DarkGreen;
        public static Color ErrorTextColor => IsDarkActive ? Color.FromArgb(255, 153, 164) : Color.DarkRed;
        public static Color WarningTextColor => IsDarkActive ? Color.FromArgb(252, 225, 0) : Color.DarkGoldenrod;
        public static Color DefaultTextColor => IsDarkActive ? TextColor : SystemColors.ControlText;
        public static Color DisabledRowTextColor => IsDarkActive ? MutedTextColor : SystemColors.GrayText;
        public static Color WarningRowBackColor => IsDarkActive ? Color.FromArgb(66, 56, 24) : Color.FromArgb(255, 249, 222);

        public static bool IsDarkActive { get; private set; }
        public static event Action ThemeChanged;

        private static readonly List<WeakReference<Form>> _trackedForms = new List<WeakReference<Form>>();
        private static readonly List<WeakReference<ContextMenuStrip>> _trackedMenus = new List<WeakReference<ContextMenuStrip>>();
        private static readonly HashSet<Control> _attachedControls = new HashSet<Control>();
        private static readonly HashSet<Control> _scrollbarHookedControls = new HashSet<Control>();
        private static bool _themeSwitchScheduled;

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("uxtheme.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hwnd, string pszSubAppName, string pszSubIdList);

        [DllImport("user32.dll")]
        private static extern IntPtr GetWindowDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("user32.dll")]
        private static extern bool RedrawWindow(IntPtr hWnd, IntPtr lprcUpdate, IntPtr hrgnUpdate, uint flags);

        private const uint RDW_INVALIDATE = 0x0001;
        private const uint RDW_ERASE = 0x0004;
        private const uint RDW_ALLCHILDREN = 0x0080;
        private const uint RDW_UPDATENOW = 0x0100;
        private const uint RDW_FRAME = 0x0400;

        public static bool IsSystemDarkModeEnabled()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    var value = key?.GetValue("AppsUseLightTheme");
                    if (value is int intValue)
                        return intValue == 0;
                }
            }
            catch { }
            return false;
        }

        public static void ApplyIfSystemDark(Form form)
        {
            if (form == null) return;

            TrackForm(form);
            IsDarkActive = IsSystemDarkModeEnabled();

            if (IsDarkActive)
            {
                form.BackColor = BackgroundColor;
                form.ForeColor = TextColor;

                double targetOpacity = form.Opacity > 0 ? form.Opacity : 1.0;
                form.Opacity = 0;

                EventHandler onShown = null;
                onShown = (s, e) =>
                {
                    form.Shown -= onShown;
                    try
                    {
                        form.Update();
                    }
                    finally
                    {
                        form.Opacity = targetOpacity;
                    }
                };
                form.Shown += onShown;
            }

            AttachOnce(form, () => new FormThemeWindowHook(form));

            if (!IsDarkActive)
                return;

            EnableDarkTitleBar(form.Handle);
            EnableDoubleBuffering(form);
            ApplyDarkToControl(form);
        }

        public static void ApplyToContextMenu(ContextMenuStrip menu)
        {
            if (menu == null) return;
            TrackMenu(menu);
            ApplyCurrentThemeToMenu(menu);
        }

        private static void ScheduleThemeRefresh(Form sourceForm)
        {
            if (_themeSwitchScheduled) return;
            _themeSwitchScheduled = true;

            Action refreshAction = () =>
            {
                _themeSwitchScheduled = false;
                try
                {
                    bool newDark = IsSystemDarkModeEnabled();
                    if (newDark == IsDarkActive)
                        return;

                    IsDarkActive = newDark;

                    for (int i = _trackedForms.Count - 1; i >= 0; i--)
                    {
                        if (_trackedForms[i].TryGetTarget(out var form) && !form.IsDisposed)
                        {
                            try
                            {
                                ApplyCurrentThemeToForm(form);
                            }
                            catch { }
                        }
                        else
                        {
                            _trackedForms.RemoveAt(i);
                        }
                    }

                    for (int i = _trackedMenus.Count - 1; i >= 0; i--)
                    {
                        if (_trackedMenus[i].TryGetTarget(out var menu) && !menu.IsDisposed)
                        {
                            try
                            {
                                ApplyCurrentThemeToMenu(menu);
                            }
                            catch { }
                        }
                        else
                        {
                            _trackedMenus.RemoveAt(i);
                        }
                    }

                    try
                    {
                        ThemeChanged?.Invoke();
                    }
                    catch { }
                }
                catch { }
            };

            if (sourceForm != null && !sourceForm.IsDisposed && sourceForm.IsHandleCreated)
            {
                sourceForm.BeginInvoke(refreshAction);
            }
            else
            {
                refreshAction();
            }
        }

        private static void TrackForm(Form form)
        {
            foreach (var wr in _trackedForms)
                if (wr.TryGetTarget(out var f) && ReferenceEquals(f, form))
                    return;

            _trackedForms.Add(new WeakReference<Form>(form));
        }

        private static void TrackMenu(ContextMenuStrip menu)
        {
            foreach (var wr in _trackedMenus)
                if (wr.TryGetTarget(out var m) && ReferenceEquals(m, menu))
                    return;

            _trackedMenus.Add(new WeakReference<ContextMenuStrip>(menu));
        }

        private static void ApplyCurrentThemeToMenu(ContextMenuStrip menu)
        {
            if (IsDarkActive)
            {
                menu.Renderer = new DarkToolStripRenderer();
                menu.ForeColor = TextColor;
            }
            else
            {
                menu.RenderMode = ToolStripRenderMode.ManagerRenderMode;
                menu.ForeColor = SystemColors.ControlText;
            }
            menu.Invalidate();
        }

        private static void ApplyCurrentThemeToForm(Form form)
        {
            if (form == null || form.IsDisposed) return;

            if (IsDarkActive)
            {
                if (form.IsHandleCreated)
                    SetTitleBarDarkMode(form.Handle, true);
                EnableDoubleBuffering(form);
                ApplyDarkToControl(form);
            }
            else
            {
                if (form.IsHandleCreated)
                    SetTitleBarDarkMode(form.Handle, false);
                RestoreLightToControl(form);
            }

            if (form.IsHandleCreated)
            {
                RedrawWindow(form.Handle, IntPtr.Zero, IntPtr.Zero,
                    RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW | RDW_FRAME);
            }
        }

        private static void AttachOnce(Control control, Action createHook)
        {
            if (control == null || control.IsDisposed) return;
            if (_attachedControls.Contains(control)) return;

            _attachedControls.Add(control);
            createHook();
            control.Disposed += (s, e) =>
            {
                if (s is Control c)
                    _attachedControls.Remove(c);
            };
        }

        private static void EnableDarkTitleBar(IntPtr handle)
        {
            SetTitleBarDarkMode(handle, true);
        }

        private static void SetTitleBarDarkMode(IntPtr handle, bool dark)
        {
            if (handle == IntPtr.Zero) return;
            int useDark = dark ? 1 : 0;
            if (DwmSetWindowAttribute(handle, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int)) != 0)
            {
                DwmSetWindowAttribute(handle, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref useDark, sizeof(int));
            }
        }

        private static void SetScrollbarTheme(Control control, bool dark)
        {
            if (control == null || control.IsDisposed) return;

            if (control.IsHandleCreated)
            {
                try { SetWindowTheme(control.Handle, dark ? "DarkMode_Explorer" : "Explorer", null); }
                catch { }
            }

            if (!_scrollbarHookedControls.Contains(control))
            {
                _scrollbarHookedControls.Add(control);
                control.HandleCreated += (s, e) =>
                {
                    if (s is Control c && c.IsHandleCreated)
                    {
                        try { SetWindowTheme(c.Handle, IsDarkActive ? "DarkMode_Explorer" : "Explorer", null); }
                        catch { }
                    }
                };
                control.Disposed += (s, e) =>
                {
                    if (s is Control c)
                        _scrollbarHookedControls.Remove(c);
                };
            }

            foreach (Control child in control.Controls)
            {
                if (child is ScrollBar || child.GetType().Name.Contains("UpDown"))
                    SetScrollbarTheme(child, dark);
            }
        }

        private static void ApplyDarkToControl(Control parent)
        {
            parent.BackColor = BackgroundColor;
            parent.ForeColor = TextColor;

            foreach (Control control in parent.Controls)
            {
                if (control is Button btn)
                {
                    StyleButtonDark(btn);
                }
                else if (control is ComboBox cb)
                {
                    StyleComboBoxDark(cb);
                }
                else if (control is NumericUpDown nud)
                {
                    nud.BackColor = SurfaceColor;
                    nud.ForeColor = TextColor;
                    nud.BorderStyle = BorderStyle.FixedSingle;
                    SetScrollbarTheme(nud, true);
                    foreach (Control sub in nud.Controls)
                    {
                        sub.BackColor = SurfaceColor;
                        sub.ForeColor = TextColor;
                        SetScrollbarTheme(sub, true);
                    }
                    AttachOnce(nud, () => new DarkBorderWindowPainter(nud));
                }
                else if (control is TextBox || control is RichTextBox || control is ListBox)
                {
                    StyleTextInputDark(control);
                    SetScrollbarTheme(control, true);
                    AttachOnce(control, () => new DarkBorderWindowPainter(control));
                }
                else if (control is DataGridView dgv)
                {
                    StyleDataGridViewDark(dgv);
                    SetScrollbarTheme(dgv, true);
                    AttachOnce(dgv, () => new DarkBorderWindowPainter(dgv));
                }
                else if (control is TabControl tabControl)
                {
                    StyleTabControlDark(tabControl);
                }
                else if (control is StatusStrip statusStrip)
                {
                    statusStrip.Renderer = new DarkToolStripRenderer();
                    statusStrip.BackColor = HeaderColor;
                    statusStrip.ForeColor = TextColor;
                    statusStrip.SizingGrip = false;
                }
                else if (control is Label lbl)
                {
                    StyleLabelDark(lbl);
                }
                else if (control is CheckBox chk)
                {
                    StyleCheckBoxDark(chk);
                }
                else if (control is GroupBox || control is Panel || control is FlowLayoutPanel || control is TabPage)
                {
                    control.BackColor = (control.Name == "headerPanel" || control.Name == "actionPanel")
                        ? HeaderColor
                        : BackgroundColor;
                    control.ForeColor = TextColor;
                    if (control is TabPage tp)
                        tp.UseVisualStyleBackColor = false;
                    if (control is TabPage || control is Panel)
                        SetScrollbarTheme(control, true);
                }

                EnableDoubleBuffering(control);

                if (control is TabControl tc)
                {
                    foreach (TabPage page in tc.TabPages)
                    {
                        page.UseVisualStyleBackColor = false;
                        page.BackColor = BackgroundColor;
                        page.ForeColor = TextColor;
                        SetScrollbarTheme(page, true);
                        ApplyDarkToControl(page);
                    }
                }
                else if (control.HasChildren && !(control is NumericUpDown))
                {
                    ApplyDarkToControl(control);
                }
            }
        }

        private static void RestoreLightToControl(Control parent)
        {
            parent.BackColor = SystemColors.Control;
            parent.ForeColor = SystemColors.ControlText;

            foreach (Control control in parent.Controls)
            {
                if (control is Button btn)
                {
                    btn.FlatStyle = FlatStyle.Standard;
                    btn.UseVisualStyleBackColor = true;
                    btn.ForeColor = SystemColors.ControlText;
                }
                else if (control is ComboBox cb)
                {
                    cb.FlatStyle = FlatStyle.Standard;
                    cb.BackColor = SystemColors.Window;
                    cb.ForeColor = SystemColors.WindowText;
                    SetScrollbarTheme(cb, false);
                }
                else if (control is NumericUpDown nud)
                {
                    nud.BackColor = SystemColors.Window;
                    nud.ForeColor = SystemColors.WindowText;
                    SetScrollbarTheme(nud, false);
                    foreach (Control sub in nud.Controls)
                    {
                        sub.BackColor = SystemColors.Window;
                        sub.ForeColor = SystemColors.WindowText;
                        SetScrollbarTheme(sub, false);
                    }
                }
                else if (control is TextBox || control is RichTextBox || control is ListBox)
                {
                    control.BackColor = SystemColors.Window;
                    control.ForeColor = SystemColors.WindowText;
                    SetScrollbarTheme(control, false);
                }
                else if (control is DataGridView dgv)
                {
                    dgv.BackgroundColor = SystemColors.AppWorkspace;
                    dgv.GridColor = SystemColors.ControlDark;
                    dgv.EnableHeadersVisualStyles = true;
                    dgv.DefaultCellStyle.BackColor = SystemColors.Window;
                    dgv.DefaultCellStyle.ForeColor = SystemColors.ControlText;
                    dgv.DefaultCellStyle.SelectionBackColor = SystemColors.Highlight;
                    dgv.DefaultCellStyle.SelectionForeColor = SystemColors.HighlightText;
                    SetScrollbarTheme(dgv, false);
                }
                else if (control is TabControl tabControl)
                {
                    foreach (TabPage page in tabControl.TabPages)
                    {
                        page.UseVisualStyleBackColor = false;
                        page.BackColor = Color.White;
                        page.ForeColor = SystemColors.ControlText;
                        SetScrollbarTheme(page, false);
                        RestoreLightToControl(page);
                    }
                    tabControl.Invalidate(true);
                }
                else if (control is StatusStrip statusStrip)
                {
                    statusStrip.RenderMode = ToolStripRenderMode.ManagerRenderMode;
                    statusStrip.BackColor = SystemColors.Control;
                    statusStrip.ForeColor = SystemColors.ControlText;
                }
                else if (control is Label lbl)
                {
                    if (lbl.ForeColor == MutedTextColor)
                        lbl.ForeColor = SystemColors.GrayText;
                    else if (lbl.ForeColor == ErrorTextColor)
                        lbl.ForeColor = Color.DarkRed;
                    else if (lbl.ForeColor == WarningTextColor)
                        lbl.ForeColor = Color.DarkGoldenrod;
                    else if (lbl.ForeColor == TextColor)
                        lbl.ForeColor = SystemColors.ControlText;
                }
                else if (control is CheckBox chk)
                {
                    if (chk.ForeColor == ErrorTextColor)
                        chk.ForeColor = Color.DarkRed;
                    else if (chk.ForeColor == TextColor)
                        chk.ForeColor = SystemColors.ControlText;
                }
                else if (control is GroupBox || control is Panel || control is FlowLayoutPanel || control is TabPage)
                {
                    if (control is TabPage tp)
                    {
                        tp.UseVisualStyleBackColor = false;
                        tp.BackColor = Color.White;
                    }
                    else
                    {
                        control.BackColor = SystemColors.Control;
                    }
                    control.ForeColor = SystemColors.ControlText;
                    if (control is TabPage || control is Panel)
                        SetScrollbarTheme(control, false);
                }

                if (!(control is TabControl) && control.HasChildren && !(control is NumericUpDown))
                {
                    RestoreLightToControl(control);
                }
            }
        }

        private static void StyleButtonDark(Button btn)
        {
            btn.FlatStyle = FlatStyle.Flat;
            btn.FlatAppearance.BorderColor = BorderColor;
            btn.FlatAppearance.MouseOverBackColor = SurfaceHoverColor;
            btn.BackColor = btn.Enabled ? SurfaceColor : DisabledSurfaceColor;
            btn.ForeColor = btn.Enabled ? TextColor : MutedTextColor;

            btn.EnabledChanged -= Button_EnabledChanged;
            btn.EnabledChanged += Button_EnabledChanged;
            btn.Paint -= Button_Paint;
            btn.Paint += Button_Paint;
        }

        private static void Button_EnabledChanged(object sender, EventArgs e)
        {
            if (!IsDarkActive) return;
            if (sender is Button btn)
            {
                btn.BackColor = btn.Enabled ? SurfaceColor : DisabledSurfaceColor;
                btn.ForeColor = btn.Enabled ? TextColor : MutedTextColor;
                btn.Invalidate();
            }
        }

        private static void Button_Paint(object sender, PaintEventArgs e)
        {
            if (!IsDarkActive) return;
            if (sender is Button btn && !btn.Enabled)
            {
                using (var brush = new SolidBrush(DisabledSurfaceColor))
                    e.Graphics.FillRectangle(brush, btn.ClientRectangle);
                using (var pen = new Pen(BorderColor))
                    e.Graphics.DrawRectangle(pen, 0, 0, btn.Width - 1, btn.Height - 1);

                TextRenderer.DrawText(
                    e.Graphics,
                    btn.Text,
                    btn.Font,
                    btn.ClientRectangle,
                    MutedTextColor,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            }
        }

        private static void StyleTextInputDark(Control control)
        {
            control.BackColor = control.Enabled ? SurfaceColor : DisabledSurfaceColor;
            control.ForeColor = control.Enabled ? TextColor : MutedTextColor;
            if (control is TextBox tb) tb.BorderStyle = BorderStyle.FixedSingle;
            if (control is RichTextBox rtb) rtb.BorderStyle = BorderStyle.FixedSingle;
            if (control is ListBox lb) lb.BorderStyle = BorderStyle.FixedSingle;

            control.EnabledChanged -= Control_EnabledChanged;
            control.EnabledChanged += Control_EnabledChanged;
        }

        private static void StyleLabelDark(Label lbl)
        {
            if (lbl.ForeColor == SystemColors.GrayText)
                lbl.ForeColor = MutedTextColor;
            else if (lbl.ForeColor == Color.DarkRed)
                lbl.ForeColor = ErrorTextColor;
            else if (lbl.ForeColor == Color.DarkGoldenrod)
                lbl.ForeColor = WarningTextColor;

            lbl.Paint -= Label_Paint;
            lbl.Paint += Label_Paint;
            lbl.EnabledChanged -= InvalidateOnEnabledChanged;
            lbl.EnabledChanged += InvalidateOnEnabledChanged;
        }

        private static void InvalidateOnEnabledChanged(object sender, EventArgs e)
        {
            if (sender is Control c) c.Invalidate();
        }

        private static void Label_Paint(object sender, PaintEventArgs e)
        {
            if (!IsDarkActive) return;
            if (sender is Label lbl && !lbl.Enabled)
            {
                using (var brush = new SolidBrush(lbl.BackColor))
                    e.Graphics.FillRectangle(brush, lbl.ClientRectangle);

                var flags = TextFormatFlags.WordBreak | TextFormatFlags.Left;
                if (lbl.TextAlign == ContentAlignment.MiddleLeft || lbl.TextAlign == ContentAlignment.MiddleCenter || lbl.TextAlign == ContentAlignment.MiddleRight)
                    flags |= TextFormatFlags.VerticalCenter;

                TextRenderer.DrawText(
                    e.Graphics,
                    lbl.Text,
                    lbl.Font,
                    lbl.ClientRectangle,
                    MutedTextColor,
                    flags);
            }
        }

        private static void StyleCheckBoxDark(CheckBox chk)
        {
            if (chk.ForeColor == Color.DarkRed)
                chk.ForeColor = ErrorTextColor;

            chk.Paint -= CheckBox_Paint;
            chk.Paint += CheckBox_Paint;
            chk.EnabledChanged -= InvalidateOnEnabledChanged;
            chk.EnabledChanged += InvalidateOnEnabledChanged;
        }

        private static void CheckBox_Paint(object sender, PaintEventArgs e)
        {
            if (!IsDarkActive) return;
            if (sender is CheckBox chk && !chk.Enabled)
            {
                var boxSize = 13;
                var boxRect = new Rectangle(0, (chk.Height - boxSize) / 2, boxSize, boxSize);
                var textRect = new Rectangle(boxSize + 4, 0, chk.Width - boxSize - 4, chk.Height);

                using (var brush = new SolidBrush(chk.BackColor))
                    e.Graphics.FillRectangle(brush, textRect);

                using (var brush = new SolidBrush(DisabledSurfaceColor))
                    e.Graphics.FillRectangle(brush, boxRect);
                using (var pen = new Pen(BorderColor))
                    e.Graphics.DrawRectangle(pen, boxRect);

                TextRenderer.DrawText(
                    e.Graphics,
                    chk.Text,
                    chk.Font,
                    textRect,
                    MutedTextColor,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
            }
        }

        private static void Control_EnabledChanged(object sender, EventArgs e)
        {
            if (!IsDarkActive) return;
            if (sender is Control c)
            {
                c.BackColor = c.Enabled ? SurfaceColor : DisabledSurfaceColor;
                c.ForeColor = c.Enabled ? TextColor : MutedTextColor;
                c.Invalidate();
            }
        }

        private static void StyleComboBoxDark(ComboBox cb)
        {
            cb.FlatStyle = FlatStyle.Flat;
            cb.BackColor = cb.Enabled ? SurfaceColor : DisabledSurfaceColor;
            cb.ForeColor = cb.Enabled ? TextColor : MutedTextColor;
            cb.DrawMode = DrawMode.OwnerDrawFixed;
            cb.DrawItem -= ComboBox_DrawItem;
            cb.DrawItem += ComboBox_DrawItem;
            cb.EnabledChanged -= Control_EnabledChanged;
            cb.EnabledChanged += Control_EnabledChanged;

            if (cb.IsHandleCreated) { try { SetWindowTheme(cb.Handle, "", ""); } catch { } }
            SetScrollbarTheme(cb, true);
            AttachOnce(cb, () => new DarkComboBoxPainter(cb));
        }

        private static void ComboBox_DrawItem(object sender, DrawItemEventArgs e)
        {
            if (!(sender is ComboBox cb)) return;

            var isDisabled = !cb.Enabled;
            var isSelected = (e.State & DrawItemState.Selected) == DrawItemState.Selected && !isDisabled;

            Color back;
            Color fore;
            if (IsDarkActive)
            {
                back = isDisabled ? DisabledSurfaceColor : (isSelected ? AccentColor : SurfaceColor);
                fore = isDisabled ? MutedTextColor : TextColor;
            }
            else
            {
                back = isDisabled ? SystemColors.Control : (isSelected ? SystemColors.Highlight : SystemColors.Window);
                fore = isDisabled ? SystemColors.GrayText : (isSelected ? SystemColors.HighlightText : SystemColors.WindowText);
            }

            using (var brush = new SolidBrush(back))
                e.Graphics.FillRectangle(brush, e.Bounds);

            if (e.Index >= 0 && e.Index < cb.Items.Count)
            {
                var text = cb.GetItemText(cb.Items[e.Index]);
                TextRenderer.DrawText(
                    e.Graphics,
                    text,
                    cb.Font,
                    e.Bounds,
                    fore,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }
        }

        private static void StyleDataGridViewDark(DataGridView dgv)
        {
            dgv.BackgroundColor = BackgroundColor;
            dgv.GridColor = BorderColor;
            dgv.BorderStyle = BorderStyle.FixedSingle;
            dgv.EnableHeadersVisualStyles = false;

            dgv.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
            dgv.ColumnHeadersDefaultCellStyle.BackColor = HeaderColor;
            dgv.ColumnHeadersDefaultCellStyle.ForeColor = TextColor;
            dgv.ColumnHeadersDefaultCellStyle.SelectionBackColor = HeaderColor;

            dgv.DefaultCellStyle.BackColor = SurfaceColor;
            dgv.DefaultCellStyle.ForeColor = TextColor;
            dgv.DefaultCellStyle.SelectionBackColor = AccentColor;
            dgv.DefaultCellStyle.SelectionForeColor = Color.White;
        }

        private static void StyleTabControlDark(TabControl tabControl)
        {
            if (tabControl.DrawMode != TabDrawMode.OwnerDrawFixed)
                tabControl.DrawMode = TabDrawMode.OwnerDrawFixed;

            if (tabControl.IsHandleCreated)
            {
                try { SetWindowTheme(tabControl.Handle, "", ""); }
                catch { }
            }

            tabControl.DrawItem -= TabControl_DrawItem;
            tabControl.DrawItem += TabControl_DrawItem;

            AttachOnce(tabControl, () => new TabControlDarkBorderPainter(tabControl));
            tabControl.Invalidate(true);
        }

        private static void TabControl_DrawItem(object sender, DrawItemEventArgs e)
        {
            var tabControl = (TabControl)sender;
            if (e.Index < 0 || e.Index >= tabControl.TabPages.Count) return;

            var page = tabControl.TabPages[e.Index];
            var isSelected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;

            Color backColor = IsDarkActive
                ? (isSelected ? SurfaceColor : HeaderColor)
                : (isSelected ? Color.White : Color.FromArgb(240, 240, 240));
            Color textColor = IsDarkActive
                ? (isSelected ? TextColor : MutedTextColor)
                : Color.FromArgb(30, 30, 30);

            using (var backBrush = new SolidBrush(backColor))
            {
                e.Graphics.FillRectangle(backBrush, e.Bounds);
            }

            if (IsDarkActive && isSelected)
            {
                using (var accentBrush = new SolidBrush(AccentColor))
                {
                    e.Graphics.FillRectangle(accentBrush, e.Bounds.X, e.Bounds.Bottom - 3, e.Bounds.Width, 3);
                }
            }

            TextRenderer.DrawText(
                e.Graphics,
                page.Text,
                tabControl.Font,
                e.Bounds,
                textColor,
                backColor,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
        }

        private sealed class DarkBorderWindowPainter : NativeWindow
        {
            private const int WM_NCPAINT = 0x0085;
            private const int WM_PAINT = 0x000F;
            private readonly Control _control;

            public DarkBorderWindowPainter(Control control)
            {
                _control = control;
                if (_control.IsHandleCreated && Handle != _control.Handle)
                    AssignHandle(_control.Handle);
                _control.HandleCreated += (s, e) =>
                {
                    if (Handle != _control.Handle)
                        AssignHandle(_control.Handle);
                };
                _control.HandleDestroyed += (s, e) => ReleaseHandle();
            }

            protected override void WndProc(ref Message m)
            {
                base.WndProc(ref m);

                if (IsDarkActive && (m.Msg == WM_NCPAINT || m.Msg == WM_PAINT) && _control.IsHandleCreated)
                {
                    IntPtr hdc = GetWindowDC(_control.Handle);
                    if (hdc != IntPtr.Zero)
                    {
                        try
                        {
                            using (var g = Graphics.FromHdc(hdc))
                            using (var pen = new Pen(BorderColor, 1))
                            {
                                g.DrawRectangle(pen, 0, 0, _control.Width - 1, _control.Height - 1);
                            }
                        }
                        finally
                        {
                            ReleaseDC(_control.Handle, hdc);
                        }
                    }
                }
            }
        }

        private sealed class DarkComboBoxPainter : NativeWindow
        {
            private const int WM_PAINT = 0x000F;
            private const int WM_ERASEBKGND = 0x0014;
            private const int WM_MOUSEMOVE = 0x0200;
            private const int WM_MOUSELEAVE = 0x02A3;
            private const int WM_SETFOCUS = 0x0007;
            private const int WM_KILLFOCUS = 0x0008;

            [StructLayout(LayoutKind.Sequential)]
            private struct RECT
            {
                public int Left;
                public int Top;
                public int Right;
                public int Bottom;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct PAINTSTRUCT
            {
                public IntPtr hdc;
                public bool fErase;
                public RECT rcPaint;
                public bool fRestore;
                public bool fIncUpdate;
                [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
                public byte[] rgbReserved;
            }

            [DllImport("user32.dll")]
            private static extern IntPtr BeginPaint(IntPtr hWnd, out PAINTSTRUCT lpPaint);

            [DllImport("user32.dll")]
            private static extern bool EndPaint(IntPtr hWnd, [In] ref PAINTSTRUCT lpPaint);

            private readonly ComboBox _cb;
            private bool _isHovered;

            public DarkComboBoxPainter(ComboBox cb)
            {
                _cb = cb;
                if (_cb.IsHandleCreated)
                    Attach();
                _cb.HandleCreated += (s, e) => Attach();
                _cb.HandleDestroyed += (s, e) => ReleaseHandle();
                _cb.MouseEnter += (s, e) => { _isHovered = true; if (IsDarkActive) _cb.Invalidate(); };
                _cb.MouseLeave += (s, e) => { _isHovered = false; if (IsDarkActive) _cb.Invalidate(); };
            }

            private void Attach()
            {
                if (_cb.IsHandleCreated && Handle != _cb.Handle)
                    AssignHandle(_cb.Handle);

                if (_cb.IsHandleCreated)
                {
                    try { SetWindowTheme(_cb.Handle, IsDarkActive ? "" : "Explorer", null); }
                    catch { }
                }
            }

            private void RenderDarkComboBox(Graphics targetGraphics)
            {
                int w = Math.Max(1, _cb.Width);
                int h = Math.Max(1, _cb.Height);

                using (var buffer = new Bitmap(w, h, System.Drawing.Imaging.PixelFormat.Format32bppRgb))
                using (var g = Graphics.FromImage(buffer))
                {
                    g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

                    var isDisabled = !_cb.Enabled;
                    var back = isDisabled ? DisabledSurfaceColor : SurfaceColor;
                    var fore = isDisabled ? MutedTextColor : TextColor;
                    var btnBack = isDisabled ? DisabledSurfaceColor : (_isHovered || _cb.DroppedDown ? SurfaceHoverColor : HeaderColor);
                    var borderCol = (!isDisabled && (_isHovered || _cb.Focused || _cb.DroppedDown)) ? AccentColor : BorderColor;
                    int buttonWidth = SystemInformation.VerticalScrollBarWidth;

                    var fullRect = new Rectangle(0, 0, w, h);
                    var buttonRect = new Rectangle(w - buttonWidth, 1, buttonWidth - 1, h - 2);
                    var textRect = new Rectangle(4, 1, Math.Max(0, w - buttonWidth - 6), h - 2);

                    using (var backBrush = new SolidBrush(back))
                        g.FillRectangle(backBrush, fullRect);

                    using (var btnBrush = new SolidBrush(btnBack))
                        g.FillRectangle(btnBrush, buttonRect);

                    using (var borderPen = new Pen(borderCol, 1))
                    {
                        g.DrawLine(borderPen, buttonRect.Left, 1, buttonRect.Left, h - 2);
                        g.DrawRectangle(borderPen, 0, 0, w - 1, h - 1);
                    }

                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    int cx = buttonRect.Left + buttonRect.Width / 2;
                    int cy = buttonRect.Top + buttonRect.Height / 2;
                    using (var arrowPen = new Pen(fore, 1.5f))
                    {
                        g.DrawLines(arrowPen, new[]
                        {
                            new Point(cx - 4, cy - 2),
                            new Point(cx, cy + 2),
                            new Point(cx + 4, cy - 2)
                        });
                    }

                    string text = _cb.SelectedIndex >= 0
                        ? _cb.GetItemText(_cb.Items[_cb.SelectedIndex])
                        : _cb.Text;

                    TextRenderer.DrawText(
                        g,
                        text,
                        _cb.Font,
                        textRect,
                        fore,
                        back,
                        TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

                    targetGraphics.DrawImageUnscaled(buffer, 0, 0);
                }
            }

            protected override void WndProc(ref Message m)
            {
                if (IsDarkActive && m.Msg == WM_ERASEBKGND)
                {
                    m.Result = (IntPtr)1;
                    return;
                }

                if (IsDarkActive && m.Msg == WM_PAINT && _cb.IsHandleCreated)
                {
                    PAINTSTRUCT ps;
                    IntPtr hdc = BeginPaint(_cb.Handle, out ps);
                    if (hdc != IntPtr.Zero)
                    {
                        try
                        {
                            using (var g = Graphics.FromHdc(hdc))
                            {
                                RenderDarkComboBox(g);
                            }
                        }
                        finally
                        {
                            EndPaint(_cb.Handle, ref ps);
                        }
                    }
                    m.Result = IntPtr.Zero;
                    return;
                }

                base.WndProc(ref m);

                if (IsDarkActive && _cb.IsHandleCreated &&
                    (m.Msg == WM_MOUSEMOVE || m.Msg == WM_MOUSELEAVE || m.Msg == WM_SETFOCUS || m.Msg == WM_KILLFOCUS))
                {
                    using (var g = Graphics.FromHwnd(_cb.Handle))
                    {
                        RenderDarkComboBox(g);
                    }
                }
            }
        }

        private sealed class FormThemeWindowHook : NativeWindow
        {
            private const int WM_ERASEBKGND = 0x0014;
            private const int WM_SHOWWINDOW = 0x0018;
            private const int WM_SETTINGCHANGE = 0x001A;
            private const int GWL_EXSTYLE = -20;
            private const int WS_EX_COMPOSITED = 0x02000000;

            [DllImport("user32.dll", SetLastError = true)]
            private static extern int GetWindowLong(IntPtr hWnd, int nIndex);

            [DllImport("user32.dll")]
            private static extern int SetWindowLong(IntPtr hWnd, int nIndex, int dwNewLong);

            private readonly Form _form;
            private bool _isRevealing;

            public FormThemeWindowHook(Form form)
            {
                _form = form;
                if (_form.IsHandleCreated)
                    Attach();
                _form.HandleCreated += (s, e) => Attach();
                _form.HandleDestroyed += (s, e) => ReleaseHandle();
            }

            private void Attach()
            {
                if (_form.IsHandleCreated && Handle != _form.Handle)
                    AssignHandle(_form.Handle);

                if (IsDarkActive)
                {
                    try
                    {
                        int exStyle = GetWindowLong(_form.Handle, GWL_EXSTYLE);
                        SetWindowLong(_form.Handle, GWL_EXSTYLE, exStyle | WS_EX_COMPOSITED);
                    }
                    catch { }
                }
            }

            private void RevealAfterFirstPaint()
            {
                if (_isRevealing || _form.IsDisposed || !_form.IsHandleCreated)
                    return;

                _isRevealing = true;
                double targetOpacity = _form.Opacity > 0 ? _form.Opacity : 1.0;
                _form.Opacity = 0;

                _form.BeginInvoke((Action)(() =>
                {
                    try
                    {
                        if (!_form.IsDisposed && _form.IsHandleCreated)
                        {
                            _form.Invalidate(true);
                            _form.Update();
                        }
                    }
                    finally
                    {
                        if (!_form.IsDisposed)
                            _form.Opacity = targetOpacity;
                        _isRevealing = false;
                    }
                }));
            }

            protected override void WndProc(ref Message m)
            {
                if (IsDarkActive && m.Msg == WM_SHOWWINDOW && m.WParam != IntPtr.Zero)
                {
                    RevealAfterFirstPaint();
                }

                if (IsDarkActive && m.Msg == WM_ERASEBKGND && m.WParam != IntPtr.Zero)
                {
                    using (var g = Graphics.FromHdc(m.WParam))
                    using (var brush = new SolidBrush(BackgroundColor))
                    {
                        g.FillRectangle(brush, _form.ClientRectangle);
                    }
                    m.Result = (IntPtr)1;
                    return;
                }

                base.WndProc(ref m);

                if (m.Msg == WM_SETTINGCHANGE && m.LParam.ToInt64() > 0xFFFF)
                {
                    string settingName = Marshal.PtrToStringAuto(m.LParam);
                    if (string.Equals(settingName, "ImmersiveColorSet", StringComparison.OrdinalIgnoreCase))
                    {
                        ScheduleThemeRefresh(_form);
                    }
                }
            }
        }

        private static void EnableDoubleBuffering(Control control)
        {
            try
            {
                var prop = typeof(Control).GetProperty(
                    "DoubleBuffered",
                    System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                prop?.SetValue(control, true, null);
            }
            catch { }
        }

        private sealed class TabControlDarkBorderPainter : NativeWindow
        {
            private const int WM_PAINT = 0x000F;
            private const int WM_ERASEBKGND = 0x0014;

            [StructLayout(LayoutKind.Sequential)]
            private struct RECT
            {
                public int Left;
                public int Top;
                public int Right;
                public int Bottom;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct PAINTSTRUCT
            {
                public IntPtr hdc;
                public bool fErase;
                public RECT rcPaint;
                public bool fRestore;
                public bool fIncUpdate;
                [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
                public byte[] rgbReserved;
            }

            [DllImport("user32.dll")]
            private static extern IntPtr BeginPaint(IntPtr hWnd, out PAINTSTRUCT lpPaint);

            [DllImport("user32.dll")]
            private static extern bool EndPaint(IntPtr hWnd, [In] ref PAINTSTRUCT lpPaint);

            private readonly TabControl _tab;

            public TabControlDarkBorderPainter(TabControl tab)
            {
                _tab = tab;
                if (_tab.IsHandleCreated)
                    Attach();
                _tab.HandleCreated += (s, e) => Attach();
                _tab.HandleDestroyed += (s, e) => ReleaseHandle();
            }

            private void Attach()
            {
                if (_tab.IsHandleCreated && Handle != _tab.Handle)
                    AssignHandle(_tab.Handle);

                if (_tab.IsHandleCreated)
                {
                    try { SetWindowTheme(_tab.Handle, "", ""); }
                    catch { }
                }
            }

            protected override void WndProc(ref Message m)
            {
                if (m.Msg == WM_ERASEBKGND)
                {
                    m.Result = (IntPtr)1;
                    return;
                }

                if (m.Msg == WM_PAINT && _tab.IsHandleCreated)
                {
                    PAINTSTRUCT ps;
                    IntPtr hdc = BeginPaint(_tab.Handle, out ps);
                    if (hdc != IntPtr.Zero)
                    {
                        try
                        {
                            int w = Math.Max(1, _tab.Width);
                            int h = Math.Max(1, _tab.Height);

                            Color bgCol = IsDarkActive ? BackgroundColor : SystemColors.Control;
                            Color hdrCol = IsDarkActive ? HeaderColor : SystemColors.Control;
                            Color activeTabCol = IsDarkActive ? SurfaceColor : Color.White;
                            Color inactiveTabCol = IsDarkActive ? HeaderColor : Color.FromArgb(240, 240, 240);
                            Color activeTextCol = IsDarkActive ? TextColor : Color.FromArgb(25, 25, 25);
                            Color inactiveTextCol = IsDarkActive ? MutedTextColor : Color.FromArgb(95, 95, 95);
                            Color borderCol = IsDarkActive ? BorderColor : Color.FromArgb(217, 217, 217);
                            Color pageGapCol = IsDarkActive ? BackgroundColor : Color.White;

                            using (var buffer = new Bitmap(w, h, System.Drawing.Imaging.PixelFormat.Format32bppRgb))
                            using (var g = Graphics.FromImage(buffer))
                            {
                                g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

                                using (var bgBrush = new SolidBrush(bgCol))
                                    g.FillRectangle(bgBrush, 0, 0, w, h);

                                if (_tab.TabCount > 0)
                                {
                                    var display = _tab.DisplayRectangle;
                                    var firstTab = _tab.GetTabRect(0);
                                    var headerBottom = firstTab.Bottom;

                                    using (var headerBrush = new SolidBrush(hdrCol))
                                        g.FillRectangle(headerBrush, 0, 0, w, headerBottom + 2);

                                    for (int i = 0; i < _tab.TabCount; i++)
                                    {
                                        var tabRect = _tab.GetTabRect(i);
                                        var isSelected = (i == _tab.SelectedIndex);
                                        var drawRect = new Rectangle(tabRect.X, tabRect.Y, tabRect.Width, headerBottom - tabRect.Y);
                                        var tabBack = isSelected ? activeTabCol : inactiveTabCol;

                                        using (var backBrush = new SolidBrush(tabBack))
                                            g.FillRectangle(backBrush, drawRect);

                                        if (isSelected)
                                        {
                                            if (IsDarkActive)
                                            {
                                                using (var accentBrush = new SolidBrush(AccentColor))
                                                    g.FillRectangle(accentBrush, drawRect.X, drawRect.Bottom - 3, drawRect.Width, 3);
                                            }
                                            else
                                            {
                                                using (var borderPen = new Pen(borderCol))
                                                {
                                                    g.DrawLine(borderPen, drawRect.Left, drawRect.Top, drawRect.Right - 1, drawRect.Top);
                                                    g.DrawLine(borderPen, drawRect.Left, drawRect.Top, drawRect.Left, drawRect.Bottom);
                                                    g.DrawLine(borderPen, drawRect.Right - 1, drawRect.Top, drawRect.Right - 1, drawRect.Bottom);
                                                }
                                            }
                                        }
                                        else
                                        {
                                            if (IsDarkActive)
                                            {
                                                using (var sepPen = new Pen(borderCol))
                                                    g.DrawLine(sepPen, drawRect.Right - 1, drawRect.Y + 4, drawRect.Right - 1, drawRect.Bottom - 4);
                                            }
                                            else
                                            {
                                                using (var borderPen = new Pen(borderCol))
                                                    g.DrawRectangle(borderPen, drawRect.Left, drawRect.Top + 1, drawRect.Width - 1, drawRect.Height - 2);
                                            }
                                        }

                                        TextRenderer.DrawText(
                                            g,
                                            _tab.TabPages[i].Text,
                                            _tab.Font,
                                            drawRect,
                                            isSelected ? activeTextCol : inactiveTextCol,
                                            tabBack,
                                            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
                                    }

                                    using (var gapBrush = new SolidBrush(pageGapCol))
                                    {
                                        int topGap = Math.Max(0, display.Top - headerBottom);
                                        if (topGap > 0)
                                            g.FillRectangle(gapBrush, 0, headerBottom, w, topGap);

                                        if (display.Left > 0)
                                            g.FillRectangle(gapBrush, 0, headerBottom, display.Left, h - headerBottom);

                                        int rightGap = Math.Max(0, w - display.Right);
                                        if (rightGap > 0)
                                            g.FillRectangle(gapBrush, display.Right, headerBottom, rightGap, h - headerBottom);

                                        int bottomGap = Math.Max(0, h - display.Bottom);
                                        if (bottomGap > 0)
                                            g.FillRectangle(gapBrush, 0, display.Bottom, w, bottomGap);
                                    }

                                    using (var borderPen = new Pen(borderCol, 1))
                                    {
                                        g.DrawRectangle(
                                            borderPen,
                                            Math.Max(0, display.Left - 1),
                                            Math.Max(0, display.Top - 1),
                                            Math.Min(w - 1, display.Width + 1),
                                            Math.Min(h - 1, display.Height + 1));
                                    }
                                }

                                using (var screenG = Graphics.FromHdc(hdc))
                                    screenG.DrawImageUnscaled(buffer, 0, 0);
                            }
                        }
                        finally
                        {
                            EndPaint(_tab.Handle, ref ps);
                        }
                    }

                    m.Result = IntPtr.Zero;
                    return;
                }

                base.WndProc(ref m);
            }
        }

        private sealed class DarkToolStripRenderer : ToolStripProfessionalRenderer
        {
            public DarkToolStripRenderer() : base(new DarkColorTable()) { }

            protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
            {
                if (!e.Item.Enabled)
                    e.TextColor = MutedTextColor;
                else if (e.Item.Selected)
                    e.TextColor = Color.White;
                else
                    e.TextColor = TextColor;

                base.OnRenderItemText(e);
            }

            protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
            {
                using (var pen = new Pen(BorderColor))
                {
                    if (e.ToolStrip is ContextMenuStrip)
                        e.Graphics.DrawRectangle(pen, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
                    else
                        e.Graphics.DrawLine(pen, 0, 0, e.ToolStrip.Width, 0);
                }
            }
        }

        private sealed class DarkColorTable : ProfessionalColorTable
        {
            public override Color ToolStripDropDownBackground => SurfaceColor;
            public override Color ImageMarginGradientBegin => SurfaceColor;
            public override Color ImageMarginGradientMiddle => SurfaceColor;
            public override Color ImageMarginGradientEnd => SurfaceColor;
            public override Color MenuBorder => BorderColor;
            public override Color MenuItemBorder => AccentColor;
            public override Color MenuItemSelected => AccentColor;
            public override Color MenuStripGradientBegin => HeaderColor;
            public override Color MenuStripGradientEnd => HeaderColor;
            public override Color StatusStripGradientBegin => HeaderColor;
            public override Color StatusStripGradientEnd => HeaderColor;
            public override Color SeparatorDark => BorderColor;
            public override Color SeparatorLight => BorderColor;
        }
    }
}
