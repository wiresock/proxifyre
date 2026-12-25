using System;
using System.Drawing;
using System.Media;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// A drop-in replacement for <see cref="MessageBox.Show"/> that renders a themed dialog
    /// instead of the system-owned Win32 message box (which is always light and ignores the
    /// app's dark palette). The method signatures mirror <see cref="MessageBox.Show"/> so call
    /// sites can be swapped with a find-and-replace. With the light palette the system
    /// message box already has the right look, so messages go to <see cref="MessageBox.Show"/>
    /// itself and the light UI keeps the stock box and its behavior. Of the
    /// <see cref="MessageBoxOptions"/>, RightAlign and RtlReading are applied to the themed
    /// dialog; DefaultDesktopOnly and ServiceNotification ask for a box on another desktop,
    /// which only the system message box can show, so those go to the system box as well.
    /// </summary>
    public static class DarkMessageBox
    {
        // What the MessageBox.Show overloads without an options argument pass.
        private const MessageBoxOptions NoOptions = 0;

        private const MessageBoxOptions SystemOnlyOptions =
            MessageBoxOptions.DefaultDesktopOnly | MessageBoxOptions.ServiceNotification;

        public static DialogResult Show(string text)
            => Show(null, text, string.Empty, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(string text, string caption)
            => Show(null, text, caption, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(string text, string caption, MessageBoxButtons buttons)
            => Show(null, text, caption, buttons, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
            => Show(null, text, caption, buttons, icon, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(IWin32Window owner, string text)
            => Show(owner, text, string.Empty, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(IWin32Window owner, string text, string caption)
            => Show(owner, text, caption, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons)
            => Show(owner, text, caption, buttons, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
            => Show(owner, text, caption, buttons, icon, MessageBoxDefaultButton.Button1, NoOptions);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton)
            => Show(owner, text, caption, buttons, icon, defaultButton, NoOptions);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton, MessageBoxOptions options)
        {
            if (UsesSystemMessageBox(UiTheme.Current, options))
                return MessageBox.Show(owner, text, caption, buttons, icon, defaultButton, options);

            using (var form = new DarkMessageBoxForm(text, caption, buttons, icon, defaultButton, owner, options))
            {
                return owner != null ? form.ShowDialog(owner) : form.ShowDialog();
            }
        }

        /// <summary>
        /// Whether a message is shown by the system message box instead of the themed dialog:
        /// always with the light palette, and with the dark one only for the options that ask
        /// for a box on another desktop.
        /// </summary>
        internal static bool UsesSystemMessageBox(UiTheme theme, MessageBoxOptions options)
        {
            if (theme == null)
                throw new ArgumentNullException(nameof(theme));

            return !theme.IsDark || (options & SystemOnlyOptions) != 0;
        }
    }

    /// <summary>
    /// The themed dialog behind <see cref="DarkMessageBox"/>. It reproduces the standard
    /// message box layout (icon, wrapped text, right-aligned buttons) with the active palette
    /// and a dark title bar, and answers the keyboard like the native message box: the
    /// requested default button has the initial focus (so Enter and Space choose it), Esc
    /// only ever chooses Cancel (or OK when OK is the only button), the Yes/No/Retry/Abort/
    /// Ignore buttons answer to their initial letter, Ctrl+C copies the message, and the
    /// sound of the icon is played. The dialog never grows past the screen: a long message is
    /// first given more width and then scrolls, so the buttons always stay reachable.
    /// </summary>
    internal sealed class DarkMessageBoxForm : Form
    {
        // Layout metrics at 96 DPI. The form auto-scales them (AutoScaleMode.Dpi), exactly like
        // the designer-built dialogs, so they follow the monitor's scaling.
        private const int LayoutPadding = 12;
        private const int IconSize = 32;
        private const int IconGap = 12;
        private const int TextButtonGap = 12;
        private const int MaxTextWidth = 420;
        // The wrap width a message is given when it would not fit the screen at MaxTextWidth.
        private const int WideTextWidth = 720;
        // The share of the monitor's working area the dialog may cover.
        private const float MaxScreenShare = 0.8f;
        private const int MinClientWidth = 280;
        // The classic button size. It is the minimum: the buttons grow with the message font
        // (see MeasureButtonSize), which follows the Windows text size setting.
        private const int ButtonWidth = 75;
        private const int ButtonHeight = 23;
        private const int ButtonGap = 8;
        // The room between a caption and the edge of its button, on each side. With the stock
        // 9pt message font at 100% scaling this gives exactly the classic 75x23 button.
        private const int ButtonTextMarginX = 8;
        private const int ButtonTextMarginY = 4;

        // The flags a Label draws wrapped, mnemonic-free text with, so the measured block is
        // the block the label needs.
        private const TextFormatFlags TextMeasureFlags =
            TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl |
            TextFormatFlags.Left | TextFormatFlags.NoPrefix;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StockIconInfo
        {
            public uint Size;
            public IntPtr Icon;
            public int SystemImageIndex;
            public int IconIndex;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string Path;
        }

        [DllImport("shell32.dll", ExactSpelling = true)]
        private static extern int SHGetStockIconInfo(int stockIconId, uint flags, ref StockIconInfo info);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int SHDefExtractIconW(
            string iconFile, int iconIndex, uint flags, out IntPtr largeIcon, IntPtr smallIcon, uint iconSize);

        [DllImport("user32.dll")]
        private static extern bool DestroyIcon(IntPtr icon);

        [DllImport("user32.dll")]
        private static extern bool IsIconic(IntPtr hwnd);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hwnd);

        private readonly bool _isDark;
        private readonly bool _rightAlign;
        private readonly Font _font;
        private Bitmap _iconBitmap;
        private Panel _scrollPanel;
        private Label _messageLabel;
        private readonly string _messageText;
        private readonly MessageBoxButtons _buttons;
        private readonly MessageBoxIcon _icon;

        public DarkMessageBoxForm(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton, IWin32Window owner = null, MessageBoxOptions options = 0)
        {
            var theme = UiTheme.Current;
            _isDark = theme.IsDark;
            _messageText = text ?? string.Empty;
            _buttons = buttons;
            _icon = icon;

            SuspendLayout();

            Text = caption ?? string.Empty;
            // SystemFonts returns a new font on every call; it is disposed with the form.
            // Without one the form keeps the process default font.
            _font = CreateMessageFont();
            if (_font != null)
                Font = _font;
            // A plain form is not announced like the system message box: mark it as a dialog
            // and give assistive technology the message itself, not only the title and the
            // focused button.
            AccessibleRole = AccessibleRole.Dialog;
            AccessibleDescription = _messageText;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowIcon = false;
            ShowInTaskbar = false;
            // Centering on a minimized or hidden owner would use its parked off-screen
            // rectangle and put the dialog in a corner; center on the owner's monitor then,
            // as the system message box does.
            StartPosition = CanCenterOn(owner) ? FormStartPosition.CenterParent : FormStartPosition.CenterScreen;
            if ((options & MessageBoxOptions.RtlReading) != 0)
                RightToLeft = RightToLeft.Yes;
            // Right-to-left reading already puts the text on the right.
            _rightAlign = (options & MessageBoxOptions.RightAlign) != 0 && RightToLeft != RightToLeft.Yes;
            // Like the native box, a prompt without a Cancel choice has no working close box;
            // it has to be answered. (Alt+F4 still reaches the form: see OnFormClosing.)
            ControlBox = GetCancelResult(buttons) != DialogResult.None;

            BackColor = _isDark ? theme.Background : SystemColors.Control;
            ForeColor = _isDark ? theme.Text : SystemColors.ControlText;

            BuildLayout(theme, _messageText, buttons, icon, defaultButton, owner);

            ResumeLayout(false);
            PerformLayout();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (_isDark)
                UiTheme.SetImmersiveDarkMode(Handle, true);
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
            {
                // Neither is owned by a control: a PictureBox does not dispose its image, and
                // a form does not dispose the font assigned to it.
                _iconBitmap?.Dispose();
                _iconBitmap = null;
                _font?.Dispose();
            }
        }

        protected override void OnLoad(EventArgs e)
        {
            // Positions the dialog, which can move it to a monitor with another DPI.
            base.OnLoad(e);
            FitMessage();
        }

        protected override void OnDpiChanged(DpiChangedEventArgs e)
        {
            base.OnDpiChanged(e);
            FitMessage();
        }

        /// <summary>
        /// Makes room for the message as it wraps now. The layout is measured once, in the
        /// font for the system DPI; on a monitor with another DPI the label and the font are
        /// scaled separately, and text widths do not scale linearly, so a line can wrap once
        /// more than measured and push the last one out of the label.
        /// </summary>
        internal void FitMessage()
        {
            var needed = TextRenderer.MeasureText(_messageLabel.Text, _messageLabel.Font,
                new Size(_messageLabel.Width, int.MaxValue), TextMeasureFlags).Height;
            var missing = needed - _messageLabel.Height;
            if (missing <= 0)
                return;

            _messageLabel.Height = needed;
            // Inside the scrolling area only the scroll range grows.
            if (_scrollPanel != null)
                return;

            foreach (Control control in Controls)
            {
                if (control is Button)
                    control.Top += missing;
            }
            // Grow in both directions, so the dialog stays centered.
            Top -= missing / 2;
            ClientSize = new Size(ClientSize.Width, ClientSize.Height + missing);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            GetSound(_icon).Play();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            // Closing without pressing a button (Alt+F4; the close box is hidden) reaches a
            // modal form as DialogResult.Cancel. A prompt with no Cancel choice must not be
            // dismissed that way: it would return a result its callers never offered.
            if (DialogResult == DialogResult.Cancel &&
                (e.CloseReason == CloseReason.UserClosing || e.CloseReason == CloseReason.None))
            {
                var cancelResult = GetCancelResult(_buttons);
                if (cancelResult == DialogResult.None)
                    e.Cancel = true;
                else
                    // The close box of an OK-only box answers OK, as in the native box, not a
                    // Cancel the button set never offered.
                    DialogResult = cancelResult;
            }

            base.OnFormClosing(e);
        }

        /// <summary>
        /// The system message box font, or null when it cannot be created. On the legacy font
        /// configurations WinFormsFontBootstrap guards against, the SystemFonts fallback chain
        /// can end in GDI+'s generic sans-serif family and throw; the caller then keeps the
        /// bootstrapped process default font.
        /// </summary>
        private static Font CreateMessageFont()
        {
            try
            {
                return SystemFonts.MessageBoxFont;
            }
            catch (ArgumentException)
            {
                return null;
            }
            catch (ExternalException)
            {
                return null;
            }
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            // The native message box copies its caption, text and buttons on Ctrl+C; error
            // messages are routinely pasted into bug reports this way.
            if (keyData == (Keys.Control | Keys.C) || keyData == (Keys.Control | Keys.Insert))
            {
                CopyToClipboard();
                return true;
            }

            // A message too long for the screen scrolls; the focus stays on the buttons, so
            // the paging keys scroll the text.
            if (_scrollPanel != null && ScrollText(keyData))
                return true;

            return base.ProcessCmdKey(ref msg, keyData);
        }

        private bool ScrollText(Keys keyData)
        {
            var page = Math.Max(1, _scrollPanel.ClientSize.Height - Font.Height);
            // AutoScrollPosition reads back negated and is assigned as a positive offset.
            var current = -_scrollPanel.AutoScrollPosition.Y;
            int target;
            switch (keyData)
            {
                case Keys.PageDown:
                    target = current + page;
                    break;
                case Keys.PageUp:
                    target = current - page;
                    break;
                case Keys.Control | Keys.Home:
                    target = 0;
                    break;
                case Keys.Control | Keys.End:
                    target = int.MaxValue / 2;
                    break;
                default:
                    return false;
            }

            _scrollPanel.AutoScrollPosition = new Point(0, Math.Max(0, target));
            return true;
        }

        private void CopyToClipboard()
        {
            const string separator = "---------------------------";
            var builder = new StringBuilder();
            builder.AppendLine(separator);
            builder.AppendLine(Text);
            builder.AppendLine(separator);
            builder.AppendLine(_messageText);
            builder.AppendLine(separator);
            foreach (var result in GetButtonResults(_buttons))
                builder.Append(GetButtonText(result).Replace("&", string.Empty)).Append("   ");
            builder.AppendLine();
            builder.AppendLine(separator);

            try
            {
                Clipboard.SetText(builder.ToString());
            }
            catch (ExternalException)
            {
                // The clipboard is held by another process; copying is best effort.
            }
        }

        private static SystemSound GetSound(MessageBoxIcon icon)
        {
            switch (icon)
            {
                case MessageBoxIcon.Error:
                    return SystemSounds.Hand;
                case MessageBoxIcon.Warning:
                    return SystemSounds.Exclamation;
                case MessageBoxIcon.Question:
                    return SystemSounds.Question;
                case MessageBoxIcon.Information:
                    return SystemSounds.Asterisk;
                default:
                    return SystemSounds.Beep;
            }
        }

        /// <summary>The results of the buttons a button set shows, left to right.</summary>
        internal static DialogResult[] GetButtonResults(MessageBoxButtons buttons)
        {
            switch (buttons)
            {
                case MessageBoxButtons.OKCancel:
                    return new[] { DialogResult.OK, DialogResult.Cancel };
                case MessageBoxButtons.YesNo:
                    return new[] { DialogResult.Yes, DialogResult.No };
                case MessageBoxButtons.YesNoCancel:
                    return new[] { DialogResult.Yes, DialogResult.No, DialogResult.Cancel };
                case MessageBoxButtons.RetryCancel:
                    return new[] { DialogResult.Retry, DialogResult.Cancel };
                case MessageBoxButtons.AbortRetryIgnore:
                    return new[] { DialogResult.Abort, DialogResult.Retry, DialogResult.Ignore };
                default:
                    return new[] { DialogResult.OK };
            }
        }

        /// <summary>
        /// The result of the button that has the initial focus and answers Enter: the
        /// requested default button, or the first one when the set has fewer buttons.
        /// </summary>
        internal static DialogResult GetDefaultResult(MessageBoxButtons buttons, MessageBoxDefaultButton defaultButton)
        {
            var results = GetButtonResults(buttons);
            var index = defaultButton == MessageBoxDefaultButton.Button2 ? 1 :
                defaultButton == MessageBoxDefaultButton.Button3 ? 2 : 0;
            return results[index < results.Length ? index : 0];
        }

        /// <summary>
        /// The result Esc and the close box produce, or None when the button set has no way to
        /// decline without choosing (Yes/No and Abort/Retry/Ignore), in which case Esc does
        /// nothing, as in the native box. Esc must never pick an affirmative answer.
        /// </summary>
        internal static DialogResult GetCancelResult(MessageBoxButtons buttons)
        {
            var results = GetButtonResults(buttons);
            if (Array.IndexOf(results, DialogResult.Cancel) >= 0)
                return DialogResult.Cancel;
            return results.Length == 1 ? results[0] : DialogResult.None;
        }

        private void BuildLayout(UiTheme theme, string text, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton, IWin32Window owner)
        {
            var hasIcon = icon != MessageBoxIcon.None;
            var textLeft = LayoutPadding + (hasIcon ? IconSize + IconGap : 0);

            // Set up auto-scaling first, as the designer-built dialogs do; with layout
            // suspended the controls added below are scaled once, when layout resumes.
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;

            // The font is sized in points, so the text is measured in device pixels and
            // converted back to the 96 DPI units the rest of the layout is expressed in, using
            // the very factor the form is about to scale the layout by.
            var scale = CurrentAutoScaleDimensions.Width / AutoScaleDimensions.Width;

            var results = GetButtonResults(buttons);
            // All buttons share one size, large enough for the widest caption in this font.
            var buttonSize = MeasureButtonSize(results, Font, scale);
            var buttonsWidth = results.Length * buttonSize.Width + (results.Length - 1) * ButtonGap;

            // The room the monitor leaves for the text, in the same units. The dialog must
            // never grow past the screen: the buttons sit at its bottom edge and would become
            // unreachable.
            var available = GetAvailableClientSize(owner, scale, out var screenScale);
            var maxTextWidth = Math.Max(1, available.Width - textLeft - LayoutPadding);
            var maxTextHeight = Math.Max(1,
                available.Height - LayoutPadding * 2 - TextButtonGap - buttonSize.Height);

            // Measuring with a preferred width wraps long messages instead of producing an
            // absurdly wide dialog. A message too tall for the screen at that width is given
            // more width, and if that is still not enough it scrolls.
            var textSize = MeasureText(text, Math.Min(MaxTextWidth, maxTextWidth), scale);
            if (textSize.Height > maxTextHeight)
                textSize = MeasureText(text, Math.Min(WideTextWidth, maxTextWidth), scale);
            var scrolls = textSize.Height > maxTextHeight;
            var scrollBarWidth = 0;
            if (scrolls)
            {
                scrollBarWidth = (int)Math.Ceiling(SystemInformation.VerticalScrollBarWidth / scale) + 1;
                textSize = MeasureText(text,
                    Math.Max(1, Math.Min(WideTextWidth, maxTextWidth) - scrollBarWidth), scale);
            }

            var viewWidth = textSize.Width + scrollBarWidth;
            var viewHeight = Math.Min(textSize.Height, maxTextHeight);

            // The dialog must be wide enough for the text block (icon column, text, and the
            // padding on both sides) or the button row, whichever is larger.
            var clientWidth = Math.Max(MinClientWidth,
                Math.Max(textLeft + viewWidth + LayoutPadding, buttonsWidth + LayoutPadding * 2));
            var contentHeight = Math.Max(viewHeight, hasIcon ? IconSize : 0);
            var clientHeight = LayoutPadding + contentHeight + TextButtonGap + buttonSize.Height + LayoutPadding;

            if (hasIcon)
            {
                // Sized in pixels for the monitor the dialog opens on, so the picture box
                // shows it 1:1 instead of stretching the 32px icon.
                _iconBitmap = CreateIconBitmap(icon, (int)Math.Round(IconSize * screenScale));
                Controls.Add(new PictureBox
                {
                    Image = _iconBitmap,
                    SizeMode = PictureBoxSizeMode.Zoom,
                    Location = new Point(LayoutPadding, LayoutPadding),
                    Size = new Size(IconSize, IconSize),
                    BackColor = BackColor,
                    TabStop = false
                });
            }

            // The text area spans everything right of the icon column, which is never narrower
            // than the measured text, so the text wraps exactly as it was measured.
            var textArea = new Rectangle(textLeft, LayoutPadding, clientWidth - textLeft - LayoutPadding, contentHeight);
            var label = new Label
            {
                Text = text,
                AutoSize = false,
                ForeColor = ForeColor,
                BackColor = BackColor,
                UseMnemonic = false,
                TextAlign = _rightAlign ? ContentAlignment.TopRight : ContentAlignment.TopLeft,
                // Draw with the renderer the text was measured with.
                UseCompatibleTextRendering = false
            };
            _messageLabel = label;
            if (scrolls)
            {
                label.Location = Point.Empty;
                label.Size = new Size(textArea.Width - scrollBarWidth, textSize.Height);
                _scrollPanel = new Panel
                {
                    AutoScroll = true,
                    Bounds = textArea,
                    BackColor = BackColor,
                    TabStop = false
                };
                _scrollPanel.Controls.Add(label);
                // Gives the panel's native scrollbar the dark theme.
                if (_isDark)
                    theme.ApplyTo(_scrollPanel);
                Controls.Add(_scrollPanel);
            }
            else
            {
                label.Bounds = textArea;
                Controls.Add(label);
            }

            var defaultResult = GetDefaultResult(buttons, defaultButton);
            var cancelResult = GetCancelResult(buttons);
            var buttonX = clientWidth - LayoutPadding - buttonsWidth;
            var buttonY = clientHeight - LayoutPadding - buttonSize.Height;
            for (var i = 0; i < results.Length; i++)
            {
                var button = CreateButton(theme, results[i], buttonSize);
                button.Location = new Point(buttonX, buttonY);
                button.TabIndex = i;
                buttonX += buttonSize.Width + ButtonGap;
                Controls.Add(button);

                if (results[i] == defaultResult)
                {
                    // AcceptButton alone is not enough: the focused button answers Enter and
                    // Space, and focus would otherwise start on the first button.
                    AcceptButton = button;
                    ActiveControl = button;
                }
                if (results[i] == cancelResult)
                    CancelButton = button;
            }

            ClientSize = new Size(clientWidth, clientHeight);
        }

        private static bool CanCenterOn(IWin32Window owner)
        {
            var control = owner as Control;
            if (control != null)
            {
                if (!control.IsHandleCreated || control.InvokeRequired)
                    return true;
                owner = control.TopLevelControl ?? control;
            }

            var handle = owner?.Handle ?? IntPtr.Zero;
            return handle == IntPtr.Zero || (IsWindowVisible(handle) && !IsIconic(handle));
        }

        /// <summary>
        /// Measures wrapped text and returns its size in 96 DPI units. The extra unit absorbs
        /// the rounding of the scaled label bounds: a label even 1px narrower than measured
        /// would re-wrap and clip its last line.
        /// </summary>
        private Size MeasureText(string text, int wrapWidth, float scale)
        {
            var measured = TextRenderer.MeasureText(text, Font,
                new Size((int)Math.Round(wrapWidth * scale), int.MaxValue), TextMeasureFlags);
            return new Size(
                (int)Math.Ceiling(measured.Width / scale) + 1,
                (int)Math.Ceiling(measured.Height / scale) + 1);
        }

        /// <summary>
        /// The client size, in 96 DPI units, the dialog may take on the monitor it will open
        /// on (the owner's, else the primary one): a share of the working area, which leaves
        /// room for the title bar and window frame.
        /// </summary>
        private static Size GetAvailableClientSize(IWin32Window owner, float scale, out float screenScale)
        {
            var screen = Screen.PrimaryScreen;
            screenScale = scale;
            var ownerControl = owner as Control;
            if (ownerControl != null && ownerControl.IsHandleCreated && !ownerControl.InvokeRequired)
            {
                screen = Screen.FromControl(ownerControl);
                // With per-monitor DPI the dialog is rescaled for the owner's monitor when it
                // opens there, so that monitor's scale decides what fits.
                screenScale = ownerControl.DeviceDpi / 96f;
            }

            var area = screen.WorkingArea;
            return new Size(
                Math.Max(MinClientWidth, (int)(area.Width * MaxScreenShare / screenScale)),
                Math.Max(ButtonHeight * 4, (int)(area.Height * MaxScreenShare / screenScale)));
        }

        /// <summary>
        /// The size, in 96 DPI units, every button of a set gets: the classic 75x23, or
        /// larger when a caption needs more room in the given font. The message font follows
        /// the Windows text size setting, which the form's DPI scaling knows nothing about,
        /// so a fixed size would clip the captions of a user who enlarged the text.
        /// </summary>
        internal static Size MeasureButtonSize(DialogResult[] results, Font font, float scale)
        {
            var width = ButtonWidth;
            var height = ButtonHeight;
            foreach (var result in results)
            {
                // Measured like a button draws its caption: on one line, with the ampersand
                // marking the mnemonic instead of taking up room.
                var caption = TextRenderer.MeasureText(GetButtonText(result), font,
                    new Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine);
                width = Math.Max(width, (int)Math.Ceiling(caption.Width / scale) + 2 * ButtonTextMarginX);
                height = Math.Max(height, (int)Math.Ceiling(caption.Height / scale) + 2 * ButtonTextMarginY);
            }

            return new Size(width, height);
        }

        private Button CreateButton(UiTheme theme, DialogResult result, Size size)
        {
            var button = new Button
            {
                Text = GetButtonText(result),
                // Clicking a button with a DialogResult closes the modal dialog with it.
                DialogResult = result,
                Size = size,
                TabStop = true
            };
            // In light mode the button is left stock: assigning BackColor, even to the system
            // color, turns UseVisualStyleBackColor off and with it the themed button face.
            if (_isDark)
            {
                button.FlatStyle = FlatStyle.Flat;
                button.BackColor = theme.ButtonBackground;
                button.ForeColor = theme.Text;
                button.FlatAppearance.BorderColor = theme.BorderColor;
                button.FlatAppearance.BorderSize = 1;
                button.FlatAppearance.MouseOverBackColor = Color.FromArgb(0x42, 0x43, 0x48);
                button.FlatAppearance.MouseDownBackColor = Color.FromArgb(0x2A, 0x2B, 0x2F);
            }
            return button;
        }

        internal static string GetButtonText(DialogResult result)
        {
            switch (result)
            {
                // The mnemonics of the native box; OK and Cancel have none (Enter and Esc).
                case DialogResult.Cancel: return "Cancel";
                case DialogResult.Yes: return "&Yes";
                case DialogResult.No: return "&No";
                case DialogResult.Retry: return "&Retry";
                case DialogResult.Abort: return "&Abort";
                case DialogResult.Ignore: return "&Ignore";
                default: return "OK";
            }
        }

        /// <summary>
        /// The icon as a bitmap of the given pixel size. SystemIcons only has the 32px icons;
        /// above that the system's larger artwork is loaded, falling back to the 32px icon
        /// (which the picture box then stretches) where that is not available.
        /// </summary>
        internal static Bitmap CreateIconBitmap(MessageBoxIcon icon, int pixelSize)
        {
            if (pixelSize > IconSize)
            {
                var handle = IntPtr.Zero;
                try
                {
                    var info = new StockIconInfo { Size = (uint)Marshal.SizeOf(typeof(StockIconInfo)) };
                    // Flags 0: only the location (file and resource index) of the stock icon.
                    if (SHGetStockIconInfo(GetStockIconId(icon), 0, ref info) == 0 &&
                        SHDefExtractIconW(info.Path, info.IconIndex, 0, out handle, IntPtr.Zero, (uint)pixelSize) == 0 &&
                        handle != IntPtr.Zero)
                    {
                        using (var scaled = Icon.FromHandle(handle))
                            return scaled.ToBitmap();
                    }
                }
                catch (EntryPointNotFoundException)
                {
                }
                catch (DllNotFoundException)
                {
                }
                catch (ArgumentException)
                {
                    // The icon could not be converted; use the stock one.
                }
                finally
                {
                    if (handle != IntPtr.Zero)
                        DestroyIcon(handle);
                }
            }

            return GetIcon(icon).ToBitmap();
        }

        // SHSTOCKICONID values of the icons the message box uses.
        private static int GetStockIconId(MessageBoxIcon icon)
        {
            switch (icon)
            {
                case MessageBoxIcon.Information:
                    return 79; // SIID_INFO
                case MessageBoxIcon.Warning:
                    return 78; // SIID_WARNING
                case MessageBoxIcon.Error:
                    return 80; // SIID_ERROR
                case MessageBoxIcon.Question:
                    return 23; // SIID_HELP
                default:
                    return 2;  // SIID_APPLICATION
            }
        }

        private static Icon GetIcon(MessageBoxIcon icon)
        {
            switch (icon)
            {
                case MessageBoxIcon.Information:
                    return SystemIcons.Information;
                case MessageBoxIcon.Warning:
                    return SystemIcons.Warning;
                case MessageBoxIcon.Error:
                    return SystemIcons.Error;
                case MessageBoxIcon.Question:
                    return SystemIcons.Question;
                default:
                    return SystemIcons.Application;
            }
        }
    }
}
