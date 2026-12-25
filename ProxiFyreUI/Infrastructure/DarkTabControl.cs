using System;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// A TabControl that takes over its own painting in dark mode. The stock WinForms TabControl
    /// hardcodes light-mode system colors for the background, the 3D border around the tab page
    /// body, and the tab headers, so a plain BackColor cannot remove the white chrome. This
    /// control sets UserPaint and draws the background, page border, and tab headers with the
    /// dark palette. In light mode it defers to the stock WinForms painting so the default
    /// look is restored after a dark session.
    /// </summary>
    public class DarkTabControl : TabControl
    {
        private const int WmSetFont = 0x0030;
        private const int TcmSetPadding = 0x132B;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr handle);

        // The GDI font handed to the native tab control while this control paints itself.
        private IntPtr _nativeFont;

        public DarkTabControl()
        {
            // UserPaint is toggled by ApplyTheme: it must be OFF in light mode so the OS
            // draws the stock tab headers (with UserPaint on, base.OnPaint paints nothing and
            // the tabs vanish). It is ON in dark mode so we own the painting.
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.ResizeRedraw |
                ControlStyles.OptimizedDoubleBuffer,
                true);
        }

        /// <summary>
        /// Enables or disables owner painting. Called by the theme applier whenever the mode
        /// changes so the control can fall back to stock WinForms painting in light mode.
        /// </summary>
        public void ApplyTheme(bool dark)
        {
            SetStyle(ControlStyles.UserPaint, dark);
            UpdateStyles();
            if (IsHandleCreated && dark)
            {
                SetNativeFont();
                // The header height may have changed; a resize makes the base class drop its
                // cached page rectangle and lay the pages out again.
                var size = Size;
                Size = new Size(size.Width + 1, size.Height);
                Size = size;
            }
            Invalidate();
        }

        // WinForms does not give a control that paints itself (UserPaint) its font: the native
        // tab control would keep the stock System font and size the headers for it, while
        // OnPaint draws the captions in this control's font into those rectangles, clipping
        // them when the two differ (most visibly at high display scaling). So the font is
        // sent here whenever the base class skips it.
        protected override void OnHandleCreated(EventArgs e)
        {
            if (IsHandleCreated && GetStyle(ControlStyles.UserPaint))
            {
                // As in the base class, the padding goes first so the tab control honors both
                // of its dimensions when it measures the headers for the new font.
                var padding = Padding;
                SendMessage(Handle, TcmSetPadding, IntPtr.Zero,
                    (IntPtr)((padding.Y << 16) | (padding.X & 0xFFFF)));
                SetNativeFont();
            }

            // Lays out the pages for the header size that results.
            base.OnHandleCreated(e);
        }

        protected override void OnFontChanged(EventArgs e)
        {
            if (IsHandleCreated && GetStyle(ControlStyles.UserPaint))
                SetNativeFont();

            // Drops the cached page rectangle and lays the pages out again.
            base.OnFontChanged(e);
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            base.OnHandleDestroyed(e);
            ReleaseNativeFont();
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            ReleaseNativeFont();
        }

        private void SetNativeFont()
        {
            var font = Font.ToHfont();
            SendMessage(Handle, WmSetFont, font, (IntPtr)1);
            // The previous handle is no longer selected into the control.
            ReleaseNativeFont();
            _nativeFont = font;
        }

        private void ReleaseNativeFont()
        {
            if (_nativeFont == IntPtr.Zero)
                return;
            DeleteObject(_nativeFont);
            _nativeFont = IntPtr.Zero;
        }

        // The selected tab header shows the keyboard focus cue, so it must be repainted when
        // the focus moves.
        protected override void OnGotFocus(EventArgs e)
        {
            base.OnGotFocus(e);
            Invalidate();
        }

        protected override void OnLostFocus(EventArgs e)
        {
            base.OnLostFocus(e);
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var theme = UiTheme.Current;
            if (!theme.IsDark)
            {
                // Stock appearance in light mode. (Normally not reached because UserPaint is
                // off, but kept as a safety net.)
                base.OnPaint(e);
                return;
            }

            // 1. Fill the entire control background (removes the white strip behind the tabs).
            using (var background = new SolidBrush(theme.Background))
                e.Graphics.FillRectangle(background, ClientRectangle);

            // 2. Draw a subtle dark border around the tab page area.
            var pageRect = DisplayRectangle;
            pageRect.Inflate(1, 1);
            ControlPaint.DrawBorder(e.Graphics, pageRect, theme.BorderColor, ButtonBorderStyle.Solid);

            // 3. Draw each tab header.
            for (int i = 0; i < TabCount; i++)
            {
                var tabRect = GetTabRect(i);
                var isSelected = i == SelectedIndex;

                var tabColor = isSelected ? theme.ButtonBackground : theme.Background;
                using (var tabBrush = new SolidBrush(tabColor))
                    e.Graphics.FillRectangle(tabBrush, tabRect);

                ControlPaint.DrawBorder(e.Graphics, tabRect, theme.BorderColor, ButtonBorderStyle.Solid);

                // A short accent line along the bottom edge marks the active tab.
                if (isSelected)
                {
                    using (var accent = new Pen(theme.Selection, 2))
                        e.Graphics.DrawLine(accent, tabRect.Left, tabRect.Bottom - 2, tabRect.Right - 1, tabRect.Bottom - 2);
                }

                TextRenderer.DrawText(
                    e.Graphics,
                    TabPages[i].Text,
                    Font,
                    tabRect,
                    isSelected ? theme.Text : theme.SubtleText,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);

                // Like the stock tab control: outline the selected header while the tab strip
                // itself has the keyboard focus (arrow keys then switch tabs).
                if (isSelected && Focused && ShowFocusCues)
                {
                    var focusRect = Rectangle.Inflate(tabRect, -3, -3);
                    if (focusRect.Width > 0 && focusRect.Height > 0)
                        ControlPaint.DrawFocusRectangle(e.Graphics, focusRect, theme.Text, tabColor);
                }
            }
        }
    }
}
