using System;
using System.Drawing;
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
            Invalidate();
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
