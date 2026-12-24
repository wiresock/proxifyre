using System;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// A ComboBox that removes the light-mode drop-down arrow button in dark mode by painting
    /// its own dark arrow over the OS-drawn one. The stock ComboBox draws the arrow box via
    /// Windows visual styles and ignores BackColor, so it must be overpainted. In light mode it
    /// defers to the stock WinForms appearance.
    /// </summary>
    public class DarkComboBox : ComboBox
    {
        private const int WmPaint = 0x000F;

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);

            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (!theme.IsDark || m.Msg != WmPaint)
                return;

            using (var g = Graphics.FromHwnd(Handle))
            {
                // Fill the outer ring with the border color. The native (visual-style) border
                // is 2px (a light outer line plus a white inner highlight) and is drawn even
                // in dark mode, so painting a 2px ring opaquely fully covers it instead of
                // leaving a bright line.
                using (var borderBrush = new SolidBrush(theme.BorderColor))
                {
                    g.FillRectangle(borderBrush, 0, 0, Width, 2);            // top
                    g.FillRectangle(borderBrush, 0, Height - 2, Width, 2);   // bottom
                    g.FillRectangle(borderBrush, 0, 0, 2, Height);           // left
                    g.FillRectangle(borderBrush, Width - 2, 0, 2, Height);   // right
                }

                // Cover the white arrow button on the right, inside the 2px border ring. The
                // native button's left edge is a bright vertical line (white plus light gray)
                // sitting just left of the button face, so extend the fill 1px past the
                // button on both sides to fully swallow that line without shifting the arrow.
                int buttonWidth = SystemInformation.VerticalScrollBarWidth;
                var arrowRect = new Rectangle(Width - buttonWidth - 3, 2, buttonWidth + 1, Height - 4);
                using (var brush = new SolidBrush(Enabled ? theme.ButtonBackground : Color.FromArgb(0x26, 0x26, 0x28)))
                    g.FillRectangle(brush, arrowRect);

                // Draw a custom chevron arrow.
                var center = new Point(arrowRect.Left + arrowRect.Width / 2, arrowRect.Top + arrowRect.Height / 2);
                var arrowPoints = new[]
                {
                    new Point(center.X - 4, center.Y - 2),
                    new Point(center.X + 4, center.Y - 2),
                    new Point(center.X, center.Y + 3)
                };
                using (var arrowBrush = new SolidBrush(Enabled ? theme.Text : theme.SubtleText))
                    g.FillPolygon(arrowBrush, arrowPoints);
            }
        }
    }

    /// <summary>
    /// A RichTextBox that replaces the native 3D sunken border (gray top/left, white
    /// bottom/right) with a themed border in dark mode. The RichEdit control reserves its
    /// 2px border in the non-client area (via WM_NCCALCSIZE) and keeps it light even when
    /// BackColor is dark, so a client-area overpaint cannot reach it. Instead, in dark mode
    /// the non-client border is removed (client == full window) and a 2px themed ring is
    /// drawn in the client area. In light mode it defers to the stock WinForms appearance.
    /// </summary>
    public class DarkRichTextBox : RichTextBox
    {
        private const int WmPaint = 0x000F;
        private const int WmNcCalcSize = 0x0083;

        [StructLayout(LayoutKind.Sequential)]
        private struct NcCalcSizeParams
        {
            public Rect Rgrc0;
            public Rect Rgrc1;
            public Rect Rgrc2;
            public IntPtr Lppos;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Rect
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        protected override void WndProc(ref Message m)
        {
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);

            // In dark mode, collapse the non-client area so RichEdit cannot reserve its light
            // 2px border strip; the client then fills the whole window and we draw our own ring.
            // Handle all WM_NCCALCSIZE sizing passes (the control sends several during creation).
            if (theme.IsDark && m.Msg == WmNcCalcSize && m.WParam != new IntPtr(2))
            {
                var p = (NcCalcSizeParams)Marshal.PtrToStructure(m.LParam, typeof(NcCalcSizeParams));
                p.Rgrc0 = p.Rgrc1;
                Marshal.StructureToPtr(p, m.LParam, false);
                m.Result = IntPtr.Zero;
                return;
            }

            base.WndProc(ref m);

            if (theme.IsDark && m.Msg == WmPaint)
            {
                using (var g = Graphics.FromHwnd(Handle))
                using (var borderBrush = new SolidBrush(theme.BorderColor))
                {
                    int w = ClientSize.Width;
                    int h = ClientSize.Height;
                    g.FillRectangle(borderBrush, 0, 0, w, 2);            // top
                    g.FillRectangle(borderBrush, 0, h - 2, w, 2);        // bottom
                    g.FillRectangle(borderBrush, 0, 0, 2, h);            // left
                    g.FillRectangle(borderBrush, w - 2, 0, 2, h);        // right
                }
            }
        }
    }

    /// <summary>
    /// A text box that draws a crisp, theme-aware border by wrapping a borderless
    /// <see cref="TextBox"/> inside a <see cref="Panel"/>. This completely bypasses
    /// Windows' native border drawing (which stays white in dark mode) and gives full
    /// control over the border color, including a focus accent. In light mode it defers
    /// to the stock WinForms appearance.
    /// </summary>
    public class DarkTextBox : Panel
    {
        public TextBox InnerTextBox { get; } = new TextBox();

        public DarkTextBox()
        {
            Padding = new Padding(5, 4, 5, 4);

            InnerTextBox.BorderStyle = BorderStyle.None;
            InnerTextBox.Dock = DockStyle.Fill;
            InnerTextBox.TabStop = false;
            // A single-line (windowed) TextBox throws ArgumentException if BackColor is set
            // to a custom color. Setting Multiline=true makes it a non-windowed control that
            // accepts any BackColor; the Panel's fixed height keeps it visually one line.
            // Note: Color.Transparent is NOT acceptable here - a multiline TextBox does not
            // support transparent backgrounds on .NET Framework and throws ArgumentException.
            // The inner box is opaque and RefreshThemeColors keeps its BackColor in sync with
            // the panel's surface so the two are visually indistinguishable.
            InnerTextBox.Multiline = true;

            FontChanged += (s, e) => { InnerTextBox.Font = Font; };
            EnabledChanged += (s, e) => { InnerTextBox.Enabled = Enabled; RefreshThemeColors(); Invalidate(); };

            InnerTextBox.Enter += (s, e) => Invalidate();
            InnerTextBox.Leave += (s, e) => Invalidate();
            InnerTextBox.TextChanged += (s, e) => OnTextChanged(EventArgs.Empty);

            Controls.Add(InnerTextBox);
        }

        // --- Forwarded properties (only those not present on Panel) ---

        public override string Text
        {
            get { return InnerTextBox.Text; }
            set { InnerTextBox.Text = value; }
        }

        public bool ReadOnly
        {
            get { return InnerTextBox.ReadOnly; }
            set
            {
                InnerTextBox.ReadOnly = value;
                RefreshThemeColors();
                Invalidate();
            }
        }

        public bool Multiline
        {
            get { return InnerTextBox.Multiline; }
            set { InnerTextBox.Multiline = value; }
        }

        public ScrollBars ScrollBars
        {
            get { return InnerTextBox.ScrollBars; }
            set { InnerTextBox.ScrollBars = value; }
        }

        public bool UseSystemPasswordChar
        {
            get { return InnerTextBox.UseSystemPasswordChar; }
            set { InnerTextBox.UseSystemPasswordChar = value; }
        }

        public char PasswordChar
        {
            get { return InnerTextBox.PasswordChar; }
            set { InnerTextBox.PasswordChar = value; }
        }

        public void SelectAll()
        {
            InnerTextBox.SelectAll();
        }

        /// <summary>
        /// The designer assigns TabIndex to this panel, while the inner text box has
        /// TabStop=false so it is skipped by tab navigation. When tab order lands here,
        /// move the actual focus into the inner box so typing works immediately.
        /// </summary>
        protected override void OnGotFocus(EventArgs e)
        {
            base.OnGotFocus(e);
            if (Enabled && !InnerTextBox.Focused)
                InnerTextBox.Focus();
        }

        /// <summary>
        /// Applies the current theme's colors to the inner text box based on its
        /// enabled/readonly state.
        /// </summary>
        public void RefreshThemeColors()
        {
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (!theme.IsDark)
            {
                BackColor = SystemColors.Window;
                InnerTextBox.BackColor = SystemColors.Window;
                InnerTextBox.ForeColor = SystemColors.WindowText;
                return;
            }

            var disabled = !Enabled || ReadOnly;
            var bg = disabled ? Color.FromArgb(0x23, 0x24, 0x26) : theme.Surface;
            BackColor = bg;
            InnerTextBox.BackColor = bg;
            InnerTextBox.ForeColor = disabled ? theme.SubtleText : theme.Text;
        }

        // --- Painting ---

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);

            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            var rect = new Rectangle(0, 0, Width - 1, Height - 1);

            if (theme.IsDark)
            {
                var borderColor = InnerTextBox.Focused ? theme.Selection : theme.BorderColor;
                using (var pen = new Pen(borderColor))
                    e.Graphics.DrawRectangle(pen, rect);
            }
            else
            {
                ControlPaint.DrawBorder(e.Graphics, ClientRectangle, SystemColors.ControlDark, ButtonBorderStyle.Solid);
            }
        }
    }

    /// <summary>
    /// A NumericUpDown that draws a theme-aware border and replaces the light system spin
    /// buttons (which stay white in dark mode) with dark arrows. The spin buttons are a child
    /// window, so they are overpainted from their own Paint event. In light mode it defers to
    /// the stock WinForms appearance.
    /// </summary>
    public class DarkNumericUpDown : NumericUpDown
    {
        private const int WmPaint = 0x000F;

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Control upDown = null;
            foreach (Control child in Controls)
            {
                if (child.GetType().Name == "UpDownButtons")
                {
                    upDown = child;
                    break;
                }
            }
            if (upDown != null)
                upDown.Paint += OnUpDownButtonsPaint;
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);

            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (!theme.IsDark || m.Msg != WmPaint)
                return;

            using (var g = Graphics.FromHwnd(Handle))
                ControlPaint.DrawBorder(g, ClientRectangle, theme.BorderColor, ButtonBorderStyle.Solid);
        }

        private void OnUpDownButtonsPaint(object sender, PaintEventArgs e)
        {
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (!theme.IsDark)
                return;

            // The Paint event comes from the UpDownButtons child window, so its graphics are
            // clipped to (and measured in) the child's client area, not the NumericUpDown's.
            var buttons = (Control)sender;
            var g = e.Graphics;
            var width = buttons.Width;
            var height = buttons.Height;

            using (var brush = new SolidBrush(Enabled ? theme.ButtonBackground : Color.FromArgb(0x26, 0x26, 0x28)))
                g.FillRectangle(brush, new Rectangle(0, 0, width, height));

            using (var pen = new Pen(theme.BorderColor))
                g.DrawLine(pen, 0, 0, 0, height - 1);

            var scale = Font.Height / 15f;
            var centerX = width / 2f;
            var upCenterY = height / 4f;
            var downCenterY = height * 3f / 4f;
            using (var brush = new SolidBrush(Enabled ? theme.Text : theme.SubtleText))
            {
                g.FillPolygon(brush, new[]
                {
                    new PointF(centerX - 4f * scale, upCenterY + 2f * scale),
                    new PointF(centerX + 4f * scale, upCenterY + 2f * scale),
                    new PointF(centerX, upCenterY - 3f * scale)
                });
                g.FillPolygon(brush, new[]
                {
                    new PointF(centerX - 4f * scale, downCenterY - 2f * scale),
                    new PointF(centerX + 4f * scale, downCenterY - 2f * scale),
                    new PointF(centerX, downCenterY + 3f * scale)
                });
            }
        }
    }

    /// <summary>
    /// A Label that draws readable muted text in dark mode when disabled, instead of the etched
    /// Win32 drop shadow WinForms hardcodes (SystemColors.GrayText) when Enabled is false. In
    /// light mode or when enabled it defers to the stock WinForms appearance.
    /// </summary>
    public class DarkLabel : Label
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (theme.IsDark && !Enabled)
            {
                TextRenderer.DrawText(
                    e.Graphics,
                    Text,
                    Font,
                    ClientRectangle,
                    theme.SubtleText,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
                return;
            }

            base.OnPaint(e);
        }
    }

    /// <summary>
    /// A DataGridViewCheckBoxCell that paints its own box and check mark in dark mode. The
    /// stock cell draws a light system checkbox (white in dark mode) that cannot be recolored
    /// through cell styles, so it is taken over here. In light mode it defers to the stock
    /// WinForms appearance.
    /// </summary>
    public class DarkCheckBoxCell : DataGridViewCheckBoxCell
    {
        protected override void Paint(
            Graphics graphics,
            Rectangle clipBounds,
            Rectangle cellBounds,
            int rowIndex,
            DataGridViewElementStates cellState,
            object value,
            object formattedValue,
            string errorText,
            DataGridViewCellStyle cellStyle,
            DataGridViewAdvancedBorderStyle advancedBorderStyle,
            DataGridViewPaintParts paintParts)
        {
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (!theme.IsDark)
            {
                base.Paint(
                    graphics, clipBounds, cellBounds, rowIndex, cellState, value, formattedValue,
                    errorText, cellStyle, advancedBorderStyle, paintParts);
                return;
            }

            var g = graphics;

            using (var background = new SolidBrush(cellStyle.BackColor))
                g.FillRectangle(background, cellBounds);

            float scale = cellStyle.Font.Height / 15f;
            int boxSize = Math.Max(9, (int)Math.Round(13 * scale));
            var boxRect = new Rectangle(
                cellBounds.Left + (cellBounds.Width - boxSize) / 2,
                cellBounds.Top + (cellBounds.Height - boxSize) / 2,
                boxSize, boxSize);

            using (var fill = new SolidBrush(theme.Surface))
                g.FillRectangle(fill, boxRect);
            using (var pen = new Pen(theme.BorderColor))
                g.DrawRectangle(pen, boxRect);

            if (value is bool isChecked && isChecked)
            {
                using (var pen = new Pen(cellStyle.ForeColor, Math.Max(1.5f, 2f * scale)))
                {
                    g.DrawLines(pen, new[]
                    {
                        new PointF(boxRect.Left + 2.5f * scale, boxRect.Top + 6.5f * scale),
                        new PointF(boxRect.Left + 5f * scale, boxRect.Top + 10f * scale),
                        new PointF(boxRect.Left + 10.5f * scale, boxRect.Top + 3.5f * scale)
                    });
                }
            }

            if (IsInEditMode)
                ControlPaint.DrawFocusRectangle(g, boxRect);
        }
    }

    /// <summary>
    /// A CheckBox that paints its own box, check mark, and caption in dark mode. The stock
    /// CheckBox draws a light system box (white in dark mode) and renders disabled captions in
    /// near-black, so both states are taken over here. In light mode it defers to the stock
    /// WinForms appearance.
    /// </summary>
    public class DarkCheckBox : CheckBox
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (!theme.IsDark || Appearance != Appearance.Normal)
            {
                base.OnPaint(e);
                return;
            }

            var g = e.Graphics;
            using (var background = new SolidBrush(BackColor))
                g.FillRectangle(background, ClientRectangle);

            // The stock 9pt box is 13x13 with a 4px gap to the caption; scale with the font so
            // the control matches the stock metrics at every DPI.
            float scale = Font.Height / 15f;
            int boxSize = Math.Max(9, (int)Math.Round(13 * scale));
            int textGap = Math.Max(2, (int)Math.Round(4 * scale));
            var boxRect = new Rectangle(1, (Height - boxSize) / 2, boxSize, boxSize);

            var fillColor = Enabled ? theme.Surface : Color.FromArgb(0x23, 0x24, 0x26);
            var borderColor = Enabled ? theme.BorderColor : Color.FromArgb(0x3A, 0x3B, 0x40);
            var checkColor = Enabled ? theme.Text : theme.SubtleText;
            var textColor = Enabled ? ForeColor : theme.SubtleText;

            using (var fill = new SolidBrush(fillColor))
                g.FillRectangle(fill, boxRect);
            using (var pen = new Pen(borderColor))
                g.DrawRectangle(pen, boxRect);

            if (Checked)
            {
                using (var pen = new Pen(checkColor, Math.Max(1.5f, 2f * scale)))
                {
                    g.DrawLines(pen, new[]
                    {
                        new PointF(boxRect.Left + 2.5f * scale, boxRect.Top + 6.5f * scale),
                        new PointF(boxRect.Left + 5f * scale, boxRect.Top + 10f * scale),
                        new PointF(boxRect.Left + 10.5f * scale, boxRect.Top + 3.5f * scale)
                    });
                }
            }

            var textRect = new Rectangle(boxRect.Right + textGap, 0, Width - boxRect.Right - textGap, Height);
            TextRenderer.DrawText(
                g,
                Text,
                Font,
                textRect,
                textColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }
    }

    /// <summary>
    /// A GroupBox that draws a subtle dark border and caption in dark mode instead of the light
    /// system border. The stock GroupBox border is drawn by the OS visual style and cannot be
    /// recolored with a plain BackColor, so this control takes over painting. In light mode it
    /// defers to the stock WinForms appearance.
    /// </summary>
    public class DarkGroupBox : GroupBox
    {
        public DarkGroupBox()
        {
            SetStyle(
                ControlStyles.UserPaint |
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer,
                true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (!theme.IsDark)
            {
                base.OnPaint(e);
                return;
            }

            // Fill the background.
            using (var background = new SolidBrush(BackColor))
                e.Graphics.FillRectangle(background, ClientRectangle);

            // Draw the border with a gap in the top line for the caption.
            using (var border = new Pen(theme.BorderColor))
            {
                var top = Font.Height / 2;
                var left = 1;
                var right = Width - 2;
                var bottom = Height - 2;

                var textSize = e.Graphics.MeasureString(Text, Font);
                var gapStart = 7;
                var gapEnd = (int)(gapStart + textSize.Width) + 3;

                e.Graphics.DrawLine(border, left, top, gapStart, top);
                e.Graphics.DrawLine(border, gapEnd, top, right, top);
                e.Graphics.DrawLine(border, left, top, left, bottom);
                e.Graphics.DrawLine(border, right, top, right, bottom);
                e.Graphics.DrawLine(border, left, bottom, right, bottom);
            }

            // Draw the caption.
            TextRenderer.DrawText(
                e.Graphics,
                Text,
                Font,
                new Rectangle(7, 0, Width - 14, Font.Height),
                ForeColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
        }
    }
}
