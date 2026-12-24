using System;
using System.Drawing;
using System.Runtime.InteropServices;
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
    /// and a dark title bar, and maps Esc/Enter to the correct buttons.
    /// </summary>
    internal sealed class DarkMessageBoxForm : Form
    {
        private const int DwmUseImmersiveDarkMode = 20;

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int attributeValue, int attributeSize);

        private readonly string _text;
        private readonly string _caption;
        private readonly MessageBoxButtons _buttons;
        private readonly MessageBoxIcon _icon;
        private readonly MessageBoxDefaultButton _defaultButton;

        public DarkMessageBoxForm(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton defaultButton)
        {
            _text = text ?? string.Empty;
            _caption = caption ?? string.Empty;
            _buttons = buttons;
            _icon = icon;
            _defaultButton = defaultButton;

            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            var isDark = theme.IsDark;

            Text = _caption;
            Font = SystemFonts.MessageBoxFont;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowIcon = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;

            BackColor = isDark ? theme.Background : SystemColors.Control;
            ForeColor = isDark ? theme.Text : SystemColors.ControlText;

            BuildLayout(theme, isDark);
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            var theme = UiTheme.Resolve(UiTheme.CurrentMode);
            if (theme.IsDark)
            {
                int value = 1;
                DwmSetWindowAttribute(Handle, DwmUseImmersiveDarkMode, ref value, sizeof(int));
            }
        }

        private void BuildLayout(UiTheme theme, bool isDark)
        {
            var padding = 12;
            var iconSize = 32;
            var iconGap = 12;
            var hasIcon = _icon != MessageBoxIcon.None;
            var iconLeft = hasIcon ? iconSize + iconGap : 0;

            // Measure the text with a preferred width so long messages wrap instead of
            // producing an absurdly wide dialog.
            var preferredTextWidth = 420;
            var measured = TextRenderer.MeasureText(_text, Font, new Size(preferredTextWidth, 0),
                TextFormatFlags.WordBreak | TextFormatFlags.Left | TextFormatFlags.NoPrefix);
            var textWidth = Math.Min(measured.Width, preferredTextWidth);
            var textHeight = measured.Height;

            var buttonWidth = 75;
            var buttonHeight = 23;
            var buttonGap = 8;
            var buttonCount = GetButtonNames(_buttons).Length;
            var buttonsWidth = buttonCount * buttonWidth + Math.Max(0, buttonCount - 1) * buttonGap;

            // The dialog must be wide enough for the text block or the button row, whichever
            // is larger, plus the icon column and padding.
            var textBlockWidth = iconLeft + textWidth + padding;
            var buttonsBlockWidth = buttonsWidth + padding * 2;
            var clientWidth = Math.Max(280, Math.Max(textBlockWidth, buttonsBlockWidth));
            var clientHeight = padding + Math.Max(textHeight, hasIcon ? iconSize : 0) + 12 + buttonHeight + padding;

            ClientSize = new Size(clientWidth, clientHeight);

            if (hasIcon)
            {
                var iconBox = new PictureBox
                {
                    Image = GetIcon(_icon).ToBitmap(),
                    SizeMode = PictureBoxSizeMode.CenterImage,
                    Location = new Point(padding, padding),
                    Size = new Size(iconSize, iconSize),
                    BackColor = BackColor,
                    TabStop = false
                };
                Controls.Add(iconBox);
            }

            var label = new Label
            {
                Text = _text,
                AutoSize = false,
                Location = new Point(padding + iconLeft, padding),
                Size = new Size(clientWidth - padding - iconLeft - padding, textHeight),
                ForeColor = ForeColor,
                BackColor = BackColor,
                UseMnemonic = false
            };
            Controls.Add(label);

            var buttonY = clientHeight - padding - buttonHeight;
            var buttonX = clientWidth - padding - buttonsWidth;
            var buttons = CreateButtons(theme, isDark, buttonWidth, buttonHeight);
            foreach (var button in buttons)
            {
                button.Location = new Point(buttonX, buttonY);
                buttonX += buttonWidth + buttonGap;
                Controls.Add(button);
            }

            SetAcceptAndCancel(buttons);
        }

        private Button[] CreateButtons(UiTheme theme, bool isDark, int width, int height)
        {
            var names = GetButtonNames(_buttons);
            var result = new Button[names.Length];
            for (var i = 0; i < names.Length; i++)
            {
                result[i] = CreateButton(names[i], theme, isDark, width, height);
            }
            return result;
        }

        private static string[] GetButtonNames(MessageBoxButtons buttons)
        {
            switch (buttons)
            {
                case MessageBoxButtons.OK:
                    return new[] { "OK" };
                case MessageBoxButtons.OKCancel:
                    return new[] { "OK", "Cancel" };
                case MessageBoxButtons.YesNo:
                    return new[] { "Yes", "No" };
                case MessageBoxButtons.YesNoCancel:
                    return new[] { "Yes", "No", "Cancel" };
                case MessageBoxButtons.RetryCancel:
                    return new[] { "Retry", "Cancel" };
                case MessageBoxButtons.AbortRetryIgnore:
                    return new[] { "Abort", "Retry", "Ignore" };
                default:
                    return new[] { "OK" };
            }
        }

        private Button CreateButton(string text, UiTheme theme, bool isDark, int width, int height)
        {
            var button = new Button
            {
                Text = text,
                Size = new Size(width, height),
                TabStop = true,
                UseVisualStyleBackColor = !isDark,
                BackColor = isDark ? theme.ButtonBackground : SystemColors.Control,
                ForeColor = isDark ? theme.Text : SystemColors.ControlText,
                FlatStyle = isDark ? FlatStyle.Flat : FlatStyle.Standard,
                Font = Font
            };
            if (isDark)
            {
                button.FlatAppearance.BorderColor = theme.BorderColor;
                button.FlatAppearance.BorderSize = 1;
            }
            button.Click += (s, e) =>
            {
                DialogResult = ButtonTextToResult(text);
                Close();
            };
            return button;
        }

        private static DialogResult ButtonTextToResult(string text)
        {
            switch (text)
            {
                case "OK": return DialogResult.OK;
                case "Cancel": return DialogResult.Cancel;
                case "Yes": return DialogResult.Yes;
                case "No": return DialogResult.No;
                case "Retry": return DialogResult.Retry;
                case "Abort": return DialogResult.Abort;
                case "Ignore": return DialogResult.Ignore;
                default: return DialogResult.None;
            }
        }

        private void SetAcceptAndCancel(Button[] buttons)
        {
            // Determine which button is the default (Enter) and which is Cancel (Esc),
            // mirroring the native message box behavior for the given button set.
            string acceptText = null;
            string cancelText = null;
            switch (_buttons)
            {
                case MessageBoxButtons.OK:
                    acceptText = "OK";
                    cancelText = "OK";
                    break;
                case MessageBoxButtons.OKCancel:
                    acceptText = "OK";
                    cancelText = "Cancel";
                    break;
                case MessageBoxButtons.YesNo:
                    acceptText = _defaultButton == MessageBoxDefaultButton.Button2 ? "No" : "Yes";
                    cancelText = _defaultButton == MessageBoxDefaultButton.Button2 ? "No" : "Yes";
                    break;
                case MessageBoxButtons.YesNoCancel:
                    acceptText = _defaultButton == MessageBoxDefaultButton.Button2 ? "No" :
                        _defaultButton == MessageBoxDefaultButton.Button3 ? "Cancel" : "Yes";
                    cancelText = "Cancel";
                    break;
                case MessageBoxButtons.RetryCancel:
                    acceptText = "Retry";
                    cancelText = "Cancel";
                    break;
                case MessageBoxButtons.AbortRetryIgnore:
                    acceptText = _defaultButton == MessageBoxDefaultButton.Button2 ? "Retry" :
                        _defaultButton == MessageBoxDefaultButton.Button3 ? "Ignore" : "Abort";
                    cancelText = null;
                    break;
            }

            foreach (var button in buttons)
            {
                if (button.Text == acceptText)
                    AcceptButton = button;
                if (button.Text == cancelText)
                    CancelButton = button;
            }

            // If there is no explicit cancel button, Esc still closes the dialog as Cancel.
            if (CancelButton == null)
                CancelButton = buttons.Length > 0 ? buttons[buttons.Length - 1] : null;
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
