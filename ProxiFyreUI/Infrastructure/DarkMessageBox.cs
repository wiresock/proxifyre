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
    /// sites can be swapped with a find-and-replace.
    /// </summary>
    public static class DarkMessageBox
    {
        public static DialogResult Show(string text)
            => Show(null, text, string.Empty, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(string text, string caption)
            => Show(null, text, caption, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(string text, string caption, MessageBoxButtons buttons)
            => Show(null, text, caption, buttons, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
            => Show(null, text, caption, buttons, icon, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(IWin32Window owner, string text)
            => Show(owner, text, string.Empty, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(IWin32Window owner, string text, string caption)
            => Show(owner, text, caption, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons)
            => Show(owner, text, caption, buttons, MessageBoxIcon.None, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
            => Show(owner, text, caption, buttons, icon, MessageBoxDefaultButton.Button1, MessageBoxOptions.RightAlign);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton)
            => Show(owner, text, caption, buttons, icon, defaultButton, MessageBoxOptions.RightAlign);

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton, MessageBoxOptions options)
        {
            using (var form = new DarkMessageBoxForm(text, caption, buttons, icon, defaultButton))
            {
                return owner != null ? form.ShowDialog(owner) : form.ShowDialog();
            }
        }
    }

    /// <summary>
    /// The themed dialog behind <see cref="DarkMessageBox"/>. It reproduces the standard
    /// message box layout (icon, wrapped text, right-aligned buttons) with the active palette
    /// and a dark title bar, and answers the keyboard like the native message box: the
    /// requested default button has the initial focus (so Enter and Space choose it), Esc
    /// only ever chooses Cancel (or OK when OK is the only button), the Yes/No/Retry/Abort/
    /// Ignore buttons answer to their initial letter, Ctrl+C copies the message, and the
    /// sound of the icon is played.
    /// </summary>
    internal sealed class DarkMessageBoxForm : Form
    {
        private const int DwmUseImmersiveDarkMode = 20;

        // Layout metrics at 96 DPI. The form auto-scales them (AutoScaleMode.Dpi), exactly like
        // the designer-built dialogs, so they follow the monitor's scaling.
        private const int LayoutPadding = 12;
        private const int IconSize = 32;
        private const int IconGap = 12;
        private const int TextButtonGap = 12;
        private const int MaxTextWidth = 420;
        private const int MinClientWidth = 280;
        private const int ButtonWidth = 75;
        private const int ButtonHeight = 23;
        private const int ButtonGap = 8;

        // The flags a Label draws wrapped, mnemonic-free text with, so the measured block is
        // the block the label needs.
        private const TextFormatFlags TextMeasureFlags =
            TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl |
            TextFormatFlags.Left | TextFormatFlags.NoPrefix;

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int attributeValue, int attributeSize);

        private readonly bool _isDark;
        private readonly string _messageText;
        private readonly MessageBoxButtons _buttons;
        private readonly MessageBoxIcon _icon;

        public DarkMessageBoxForm(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton)
        {
            var theme = UiTheme.Current;
            _isDark = theme.IsDark;
            _messageText = text ?? string.Empty;
            _buttons = buttons;
            _icon = icon;

            SuspendLayout();

            Text = caption ?? string.Empty;
            Font = SystemFonts.MessageBoxFont;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowIcon = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            // Like the native box, a prompt without a Cancel choice has no working close box;
            // it has to be answered. (Alt+F4 still reaches the form: see OnFormClosing.)
            ControlBox = GetCancelResult(buttons) != DialogResult.None;

            BackColor = _isDark ? theme.Background : SystemColors.Control;
            ForeColor = _isDark ? theme.Text : SystemColors.ControlText;

            BuildLayout(theme, _messageText, buttons, icon, defaultButton);

            ResumeLayout(false);
            PerformLayout();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (_isDark)
            {
                int value = 1;
                DwmSetWindowAttribute(Handle, DwmUseImmersiveDarkMode, ref value, sizeof(int));
            }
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
                GetCancelResult(_buttons) == DialogResult.None &&
                (e.CloseReason == CloseReason.UserClosing || e.CloseReason == CloseReason.None))
            {
                e.Cancel = true;
            }

            base.OnFormClosing(e);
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

            return base.ProcessCmdKey(ref msg, keyData);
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

        private void BuildLayout(UiTheme theme, string text, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton)
        {
            var hasIcon = icon != MessageBoxIcon.None;
            var textLeft = LayoutPadding + (hasIcon ? IconSize + IconGap : 0);

            // Set up auto-scaling first, as the designer-built dialogs do; with layout
            // suspended the controls added below are scaled once, when layout resumes.
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;

            // The font is sized in points, so the text is measured in device pixels and
            // converted back to the 96 DPI units the rest of the layout is expressed in, using
            // the very factor the form is about to scale the layout by. Measuring with a
            // preferred width wraps long messages instead of producing an absurdly wide
            // dialog. The extra unit absorbs the rounding of the scaled label bounds: a label
            // even 1px narrower than measured would re-wrap and clip its last line.
            var scale = CurrentAutoScaleDimensions.Width / AutoScaleDimensions.Width;
            var measured = TextRenderer.MeasureText(text, Font,
                new Size((int)Math.Round(MaxTextWidth * scale), int.MaxValue), TextMeasureFlags);
            var textWidth = (int)Math.Ceiling(measured.Width / scale) + 1;
            var textHeight = (int)Math.Ceiling(measured.Height / scale) + 1;

            var results = GetButtonResults(buttons);
            var buttonsWidth = results.Length * ButtonWidth + (results.Length - 1) * ButtonGap;

            // The dialog must be wide enough for the text block (icon column, text, and the
            // padding on both sides) or the button row, whichever is larger.
            var clientWidth = Math.Max(MinClientWidth,
                Math.Max(textLeft + textWidth + LayoutPadding, buttonsWidth + LayoutPadding * 2));
            var contentHeight = Math.Max(textHeight, hasIcon ? IconSize : 0);
            var clientHeight = LayoutPadding + contentHeight + TextButtonGap + ButtonHeight + LayoutPadding;

            if (hasIcon)
            {
                Controls.Add(new PictureBox
                {
                    Image = GetIcon(icon).ToBitmap(),
                    SizeMode = PictureBoxSizeMode.Zoom,
                    Location = new Point(LayoutPadding, LayoutPadding),
                    Size = new Size(IconSize, IconSize),
                    BackColor = BackColor,
                    TabStop = false
                });
            }

            // The label spans everything right of the icon column, which is never narrower
            // than the measured text, so the text wraps exactly as it was measured.
            Controls.Add(new Label
            {
                Text = text,
                AutoSize = false,
                Location = new Point(textLeft, LayoutPadding),
                Size = new Size(clientWidth - textLeft - LayoutPadding, contentHeight),
                ForeColor = ForeColor,
                BackColor = BackColor,
                UseMnemonic = false,
                // Draw with the renderer the text was measured with.
                UseCompatibleTextRendering = false
            });

            var defaultResult = GetDefaultResult(buttons, defaultButton);
            var cancelResult = GetCancelResult(buttons);
            var buttonX = clientWidth - LayoutPadding - buttonsWidth;
            var buttonY = clientHeight - LayoutPadding - ButtonHeight;
            for (var i = 0; i < results.Length; i++)
            {
                var button = CreateButton(theme, results[i]);
                button.Location = new Point(buttonX, buttonY);
                button.TabIndex = i;
                buttonX += ButtonWidth + ButtonGap;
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

        private Button CreateButton(UiTheme theme, DialogResult result)
        {
            var button = new Button
            {
                Text = GetButtonText(result),
                // Clicking a button with a DialogResult closes the modal dialog with it.
                DialogResult = result,
                Size = new Size(ButtonWidth, ButtonHeight),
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

        private static string GetButtonText(DialogResult result)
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
